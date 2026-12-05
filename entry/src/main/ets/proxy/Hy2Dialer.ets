/*
 * Hysteria2 dialer.
 *
 * Uses quicly (QUIC v1) + picotls (TLS v1.3) with ALPN=h3, then the native
 * HTTP/3 layer authenticates with POST /auth (expects 233) and opens one
 * bidirectional stream per proxied TCP connection, framed with a TCPRequest
 * and acknowledged by a TCPResponse. Both live in hy2_client.c, so this class
 * only wires the node credentials and the requested target into Hy2Stream.
 */
import { Stream } from './Stream';
import { Hy2Stream, Hy2UdpSocket } from './Hy2Stream';
import { ProxyNode } from '../model/Types';
import { hilog } from '@kit.PerformanceAnalysisKit';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-dialer';

export class Hy2Dialer {
  private node: ProxyNode;
  private protect: ((fd: number) => Promise<void>) | undefined = undefined;

  constructor(node: ProxyNode) {
    this.node = node;
  }

  setProtect(protect: ((fd: number) => Promise<void>) | undefined): void {
    this.protect = protect;
  }

  validate(): string {
    if (!this.node.host || this.node.port <= 0) return 'Hysteria2 节点缺少 host/port';
    if (!this.node.password || this.node.password.length === 0) return 'Hysteria2 节点缺少 password';
    return '';
  }

  /**
   * Addresses worth trying for this node, most-likely first.
   *
   * The address resolved before the tunnel came up goes first (a lookup made
   * from inside the VPN process costs ~4 s through our own relay and the
   * resolver gives up with EAI_AGAIN first), but the host name is always kept
   * as the last candidate: these endpoints sit behind GSLB, so a cached answer
   * goes stale within minutes and then times out while a fresh lookup would
   * have succeeded. SNI keeps using the original name either way.
   */
  private candidateEndpoints(): string[] {
    const list: string[] = [];
    if (this.node.resolvedHosts !== undefined) {
      for (const address of this.node.resolvedHosts) {
        if (!list.includes(address)) {
          list.push(address);
        }
      }
    }
    if (!list.includes(this.node.host)) {
      list.push(this.node.host);
    }
    return list;
  }

  async dial(host: string, port: number, timeoutMs: number = 15000): Promise<Stream> {
    const err = this.validate();
    if (err.length > 0) {
      hilog.error(DOMAIN, TAG, 'hy2 dial preflight failed: %{public}s', err);
      throw new Error(err);
    }
    const sni = this.node.sni && this.node.sni.length > 0 ? this.node.sni : this.node.host;
    const password: string = this.node.password !== undefined ? this.node.password : '';
    const candidates: string[] = this.candidateEndpoints();
    let lastError: Error | undefined = undefined;
    for (const endpoint of candidates) {
      hilog.info(DOMAIN, TAG, 'hy2 dial start for %{public}s:%{public}d via node %{public}s:%{public}d sni=%{public}s',
        host, port, endpoint, this.node.port, sni);
      // First try the pooled QUIC connection for this node. If opening a stream
      // on it fails the connection is probably closing, so retry once on a
      // freshly handshaked one instead of failing the whole dial.
      for (const fresh of [false, true]) {
        try {
          const stream = await Hy2Stream.connect(
            {
              host: endpoint,
              port: this.node.port,
              sni,
              password: password,
              targetHost: host,
              targetPort: port,
            },
            this.protect,
            timeoutMs,
            fresh
          );
          hilog.info(DOMAIN, TAG, 'hy2 stream open to %{public}s:%{public}d via %{public}s:%{public}d',
            host, port, endpoint, this.node.port);
          return stream;
        } catch (e) {
          if (e instanceof Error) {
            hilog.error(DOMAIN, TAG, 'hy2 connect failed fresh=%{public}s (Error name=%{public}s msg=%{public}s stack=%{public}s)',
              String(fresh), e.name, e.message, e.stack !== undefined ? e.stack : 'no-stack');
            lastError = new Error(`${e.name}: ${e.message}`);
          } else {
            hilog.error(DOMAIN, TAG, 'hy2 connect failed fresh=%{public}s (non-error type=%{public}s toString=%{public}s json=%{public}s)',
              String(fresh), typeof e, String(e), JSON.stringify(e));
            lastError = new Error(String(e));
          }
        }
      }
    }
    throw lastError !== undefined ? lastError : new Error('hy2 dial: no candidate address');
  }

  /**
   * Opens the datagram channel to this node.
   *
   * Hysteria2 relays UDP as UDPMessage frames on the same QUIC connection that
   * carries the TCP streams, so this hands back a socket bound to the pooled
   * connection rather than a new tunnel: one QUIC connection serves every UDP
   * flow the user's apps create.
   */
  async dialUdp(): Promise<Hy2UdpSocket> {
    const err = this.validate();
    if (err.length > 0) {
      hilog.error(DOMAIN, TAG, 'hy2 udp preflight failed: %{public}s', err);
      throw new Error(err);
    }
    const sni = this.node.sni && this.node.sni.length > 0 ? this.node.sni : this.node.host;
    const password: string = this.node.password !== undefined ? this.node.password : '';
    const candidates: string[] = this.candidateEndpoints();
    let lastError: Error | undefined = undefined;
    for (const endpoint of candidates) {
      for (const fresh of [false, true]) {
        try {
          const udp = await Hy2UdpSocket.open(
            {
              host: endpoint,
              port: this.node.port,
              sni,
              password: password,
              targetHost: '',
              targetPort: 0,
            },
            this.protect,
            15000,
            fresh
          );
          hilog.info(DOMAIN, TAG, 'hy2 udp channel open via %{public}s:%{public}d',
            endpoint, this.node.port);
          return udp;
        } catch (e) {
          const reason = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
          hilog.error(DOMAIN, TAG, 'hy2 udp connect failed fresh=%{public}s: %{public}s',
            String(fresh), reason);
          lastError = new Error(reason);
        }
      }
    }
    throw lastError !== undefined ? lastError : new Error('hy2 udp: no candidate address');
  }
}
