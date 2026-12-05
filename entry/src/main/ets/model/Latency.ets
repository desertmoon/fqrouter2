/**
 * TCP handshake time to each node's server port.
 *
 * This is the number a user reads as "how far away is this server": one round
 * trip plus whatever the server takes to accept. It deliberately does not dial
 * through the proxy — that would add the node's own handshake (a cold Hysteria2
 * dial is a QUIC handshake plus an HTTP/3 auth round trip plus a TCPRequest
 * round trip, measured at 2.6-3.9 s) and the list would rank nodes by protocol
 * setup cost rather than by distance.
 *
 * Probes run one at a time. Creating several TCPSockets at once in this process
 * makes connect() reject with 115 (EINPROGRESS) instead of waiting for the
 * handshake, which turned every reachable node into "timed out". Sequentially
 * the same code measures 223.5.5.5:80 in 47 ms. A 32-node pass costs a few
 * seconds and it runs off the UI thread anyway.
 *
 * Probes must not run while the tunnel is up. This process owns the VPN but has
 * no VpnConnection handle to protect a socket with, so a connect() made here
 * would be captured by our own TUN and the relay would dial the same node again
 * — the recursion that makes the tunnel appear to hang. The page therefore only
 * probes while disconnected and keeps the last values afterwards.
 */
import { socket } from '@kit.NetworkKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { createDialer, Dialer } from '../proxy/Dialer';
import { Hy2Dialer } from '../proxy/Hy2Dialer';
import { isIpLiteral, resolveHostAddresses } from './HostResolver';
import { Stream } from '../proxy/Stream';
import { ProxyNode } from './Types';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-latency';

/** Per-probe timeout for a TCP handshake; anything slower is useless to show. */
const PROBE_TIMEOUT = 3000;
/**
 * Per-probe timeout for a Hysteria2 dial, and how many run at once.
 *
 * A cold dial is a QUIC handshake (1-2 RTT, retransmitted on loss), the HTTP/3
 * auth round trip and the TCPRequest round trip over a cross-border link. On
 * the nodes that work this measured 2.6-3.9 s, but several ktm nodes needed
 * longer than 8 s and were reported as dead even though a real connect to them
 * succeeds with the dialer's own 15 s budget — so the probe uses the same 15 s.
 * That would make a serial pass over 13 nodes take minutes, and unlike the TCP
 * probes these do not go through @ohos.net.socket, so they can run a few at a
 * time without tripping the EINPROGRESS problem.
 */
const HY2_PROBE_TIMEOUT = 15000;
const HY2_PROBE_CONCURRENCY = 3;
/** Host and port a Hysteria2 probe asks the node to reach. */
const PROBE_HOST = 'www.gstatic.com';
const PROBE_PORT = 443;

/** One node's measurement. */
export class LatencyResult {
  id: string = '';
  /** Milliseconds, or -1 when the node could not be reached. */
  ms: number = -1;
}

/** Reject if `promise` has not settled within `timeoutMs`. */
function withTimeout<T>(promise: Promise<T>, timeoutMs: number, what: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error(`${what} timed out`));
      }
    }, timeoutMs);
    promise.then((value) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve(value);
      }
    }).catch((e: Object) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(e);
      }
    });
  });
}

/** Connect once to `ip:port` and return how long the handshake took. */
async function probeOne(ip: string, port: number): Promise<number> {
  const tcp = socket.constructTCPSocketInstance();
  try {
    await tcp.bind({ address: '0.0.0.0', family: 1, port: 0 });
    await tcp.getSocketFd();
    const startedAt = Date.now();
    await withTimeout(tcp.connect({ address: { address: ip, port, family: 1 }, timeout: PROBE_TIMEOUT }),
      PROBE_TIMEOUT, `probe ${ip}:${port}`);
    const elapsed = Date.now() - startedAt;
    await tcp.close();
    return elapsed;
  } catch (e) {
    // A refused connection still proves the host is reachable, but there is no
    // handshake time to report and the node would fail anyway, so it counts as
    // unreachable.
    const err = e as BusinessError;
    hilog.debug(DOMAIN, TAG, 'probe %{public}s:%{public}d failed: %{public}s',
      ip, port, err.message === undefined ? String(e) : err.message);
    try {
      await tcp.close();
    } catch (ignored) {
      // Closing a socket that never connected is allowed to fail.
    }
    return -1;
  }
}

/**
 * Time a Hysteria2 node.
 *
 * Its port speaks QUIC over UDP, so a TCP handshake to it can never succeed and
 * would mark every working node as "timed out". What is measured instead is a
 * real dial: QUIC handshake, HTTP/3 auth and the TCPRequest round trip. That is
 * several round trips rather than one, so the number is larger than the TCP
 * column for other nodes — but it is the delay a page load actually pays before
 * its first byte, which is what the column is for.
 */
async function probeHysteria2(node: ProxyNode): Promise<number> {
  let dialer: Dialer;
  try {
    dialer = createDialer(node);
  } catch (e) {
    return -1;
  }
  const invalid = dialer.validate();
  if (invalid !== '') {
    hilog.debug(DOMAIN, TAG, 'hy2 node %{public}s is not usable: %{public}s', node.id, invalid);
    return -1;
  }
  const startedAt = Date.now();
  // The dialer's own timeout is passed down so a probe stops handshaking
  // instead of lingering for the dialer's 15 s default.
  const attempt: Promise<Stream> = dialer instanceof Hy2Dialer
    ? dialer.dial(PROBE_HOST, PROBE_PORT, HY2_PROBE_TIMEOUT)
    : dialer.dial(PROBE_HOST, PROBE_PORT);
  // Never walk away from a dial. A Hysteria2 dial holds a pooled QUIC
  // connection, and the native layer caps them at 32; abandoning one on a
  // timeout leaks the handle, and after a few passes every later probe fails
  // with "too many hy2 clients". So whatever the dial eventually produces is
  // closed, whether the probe is still waiting for it or not.
  let settled = false;
  attempt.then((stream: Stream) => {
    if (!settled) {
      settled = true;
      return;
    }
    // The probe already gave up; release the connection it was waiting for.
    stream.close();
  }).catch((_e: Object) => { /* the probe reports its own failure */ });
  try {
    const stream = await withTimeout(attempt, HY2_PROBE_TIMEOUT + 500,
      `hy2 probe ${node.host}:${node.port}`);
    settled = true;
    const elapsed = Date.now() - startedAt;
    stream.close();
    return elapsed;
  } catch (e) {
    const err = e as BusinessError;
    hilog.debug(DOMAIN, TAG, 'hy2 probe %{public}s (%{public}s:%{public}d) failed: %{public}s',
      node.id, node.host, node.port, err.message === undefined ? String(e) : err.message);
    return -1;
  }
}

/** Measure one node, resolving its hostname first when it is not a literal. */
async function probeNode(node: ProxyNode): Promise<number> {
  if (node.type === 'Hysteria2') {
    return probeHysteria2(node);
  }
  if (isIpLiteral(node.host)) {
    return probeOne(node.host, node.port);
  }
  // The same resolver the dialer uses, so a node that cannot be resolved here
  // could not have been dialled either — reporting it as unreachable is right.
  const addresses = await resolveHostAddresses(node.host);
  if (addresses.length === 0) {
    return -1;
  }
  return probeOne(addresses[0], node.port);
}

/**
 * Measure every node in sequence.
 *
 * Results stream back through `onResult` as they land, so the list fills in
 * progressively instead of staying blank until the slowest node times out.
 */
export async function measureLatencies(
  nodes: ProxyNode[],
  onResult: (result: LatencyResult) => void): Promise<void> {
  const report = (node: ProxyNode, ms: number): void => {
    const result = new LatencyResult();
    result.id = node.id;
    result.ms = ms;
    onResult(result);
    hilog.info(DOMAIN, TAG, 'probe %{public}s (%{public}s:%{public}d) = %{public}d ms',
      node.id, node.host, node.port, ms);
  };

  // TCP probes first, one at a time (see the header comment on EINPROGRESS).
  for (const node of nodes) {
    if (node.type === 'Hysteria2') {
      continue;
    }
    report(node, await probeNode(node));
  }

  // Then the Hysteria2 dials, a few at a time because each one can spend the
  // full 15 s handshaking.
  const hy2Nodes = nodes.filter((node: ProxyNode) => node.type === 'Hysteria2');
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < hy2Nodes.length) {
      const node = hy2Nodes[next];
      next++;
      report(node, await probeNode(node));
    }
  };
  const workers: Promise<void>[] = [];
  for (let i = 0; i < HY2_PROBE_CONCURRENCY && i < hy2Nodes.length; i++) {
    workers.push(worker());
  }
  await Promise.all(workers);
}
