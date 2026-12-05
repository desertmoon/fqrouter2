/**
 * The TUN relay: reads IP packets from the VPN's file descriptor, terminates TCP
 * locally (a tiny userspace stack), and tunnels each connection through the
 * selected proxy.
 *
 * Only what a proxy needs is implemented: handshake, ordered delivery, ACKs, and
 * FIN/RST. There is no congestion control or window scaling, which is fine
 * because the physical link does the real transport and the TUN is a loopback of
 * sorts. UDP cannot be tunnelled over the TCP-only proxy, so the only datagram
 * flow that matters is relayed separately: DNS queries are re-sent over a
 * protected socket on the underlying network (see forwardDns).
 */
import { fileIo } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { socket } from '@kit.NetworkKit';
import { Dialer, createDialer, VlessDialer } from './Dialer';
import { DohClient } from './DohClient';
import { Hy2Dialer } from './Hy2Dialer';
import { VmessDialer } from './VmessDialer';
import { Hy2UdpSocket, Hy2UdpReply } from './Hy2Stream';
import { Stream } from './Stream';
import {
  IpPacket, TcpSegment, UdpDatagram,
  parseIpPacket, parseTcp, parseUdp,
  buildTcpPacket, buildUdpPacket, buildIcmpPortUnreachable,
  PROTO_TCP, PROTO_UDP,
  TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN
} from './Packet';
import { ProxyNode } from '../model/Types';
import { CnRanges } from '../model/CnRanges';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-relay';

const MTU = 1500;
const READ_BUFFER = 32768;
/** How long a half-open connection may wait for the client's ACK. */
const HANDSHAKE_TIMEOUT = 20000;
/** Idle time before a quiet connection is torn down. */
const IDLE_TIMEOUT = 300000;
/**
 * How long one upstream read may block. Every read occupies a libuv pool thread,
 * and that pool has only four, so a long blocking read lets a handful of quiet
 * flows starve every write queued behind them. Poll instead and keep the reads
 * short: an empty result simply means "nothing yet" unless the peer really closed.
 */
const READ_POLL_MS = 0;
/** Idle backoff for the read pump, in milliseconds. */
const IDLE_POLL_MIN_MS = 40;
const IDLE_POLL_MAX_MS = 400;
/** How long a relayed DNS query may wait for its answer. */
const DNS_TIMEOUT = 5000;
/**
 * A UDP flow is kept alive this long after its last datagram. QUIC reuses one
 * socket for a whole browsing session, so tearing it down eagerly would cost a
 * handshake per page instead of per session.
 */
const UDP_IDLE_TIMEOUT = 120000;
/**
 * Resolvers used for queries that must not be answered by the local network.
 *
 * The resolver the client is configured with is almost always a domestic one, and
 * those answers are poisoned for exactly the names the tunnel exists to reach -
 * google.com.hk comes back as a Facebook address, so the browser then dutifully
 * opens a TLS connection to Facebook and the page stays blank. The fix is to ask
 * a resolver on the far side of the tunnel instead, which means DNS over TCP to a
 * public resolver through the node (plain DNS on 53 works over TCP too, RFC 1035
 * section 4.2.2, and every proxy here can carry a TCP stream).
 */
const TUNNEL_DNS_SERVERS: string[] = ['8.8.8.8', '1.1.1.1'];
/**
 * The DoH endpoint used when a node drops port 53.
 *
 * Some nodes silently block outbound TCP 53 while carrying 443 perfectly, so the
 * plain DNS-over-TCP path above simply times out on them. DoH on 443 goes through
 * the same stream. The host name has to be resolved before it can be dialled, and
 * the system resolver gets this particular name right even when the tunnel exists
 * precisely because other names are poisoned.
 */
const DOH_HOST = 'dns.google';
/** How long a tunnelled answer is reused. DNS TTLs are longer, but a minute is enough. */
const DNS_CACHE_TTL = 60000;
/** QTYPE for IPv6 addresses. The tunnel carries IPv4 only, so these are answered empty. */
const DNS_TYPE_AAAA = 28;
/**
 * How long one tunnelled lookup may take before the local resolver is used.
 *
 * The browser budgets about five seconds for the whole connection setup, DNS
 * included, and reports ERR_NAME_NOT_RESOLVED the moment that expires. Anything
 * close to that budget is therefore already too late: the point of tunnelling
 * DNS is to answer before the client gives up, not to wait for a resolver that
 * never replies.
 */
const DNS_QUERY_TIMEOUT = 3500;
/**
 * How long the client waits for a tunnelled answer before the local resolver
 * replies instead.
 *
 * This used to be 700 ms, chosen while the tunnelled path was plain DNS over
 * TCP: nodes that blocked port 53 never answered at all, so waiting longer only
 * cost the client its whole budget. The tunnelled path is DoH over 443 now, and
 * the situation is the opposite: a warm connection answers in 100-300 ms, while
 * the only slow case is waiting for a pool slot whose handshake is still in
 * flight (about 2.5 s). At 700 ms the local resolver therefore wins exactly the
 * lookups that matter - the cold-start burst - and hands the browser poisoned
 * answers: the log shows the browser receiving udpDnsIpList [142.251.*] from the
 * tunnel and ipList [31.13.*] from the fallback, and connecting to the latter.
 *
 * So the fallback is now a genuine last resort rather than a race: it fires
 * below the browser's own budget, and only when the tunnel has nothing to say.
 */
const DNS_CLIENT_WAIT_MS = 3000;
/**
 * A REALITY handshake blocks a libuv pool thread for its whole duration, and that
 * pool only has four threads. A browser opens dozens of connections at once, so
 * letting them all dial at the same time just queues them behind each other and
 * every flow waits tens of seconds. Keep a small number actually dialling and make
 * the rest wait for a slot: the client's SYN is simply answered late, which TCP
 * tolerates, instead of being refused and retried in a tight loop.
 */
const MAX_CONCURRENT_DIALS = 64;

interface ConnectionKey {
  srcAddress: string;
  srcPort: number;
  dstAddress: string;
  dstPort: number;
}

function keyOf(parts: ConnectionKey): string {
  return `${parts.srcAddress}:${parts.srcPort}>${parts.dstAddress}:${parts.dstPort}`;
}

/**
 * DIAG: render the first bytes of a chunk as hex so the log shows whether what we
 * hand the client is still a well formed TLS record (0x16 handshake / 0x17 app
 * data) or Vision padding that leaked out of the unpadder.
 */
function hexPrefix(data: Uint8Array, count: number): string {
  const limit = Math.min(count, data.length);
  let out = '';
  for (let i = 0; i < limit; i++) {
    const byte = data[i].toString(16);
    out += byte.length === 1 ? `0${byte}` : byte;
    if (i + 1 < limit) {
      out += ' ';
    }
  }
  return out;
}

/** One tunnelled TCP connection and the sequence numbers the client expects. */
class TcpConnection {
  /**
   * Monotonic per-connection id.
   *
   * The client opens several connections to the same address at once (a page
   * load does this routinely), and every relay log line is keyed by address, so
   * without this the lines from concurrent connections interleave and a broken
   * one cannot be told apart from a healthy one.
   */
  static nextSerial: number = 1;
  serial: number = TcpConnection.nextSerial++;
  key: ConnectionKey;
  stream: Stream | undefined = undefined;
  /** Next sequence number we send to the client. */
  sendSeq: number = 1;
  /** Next sequence number we expect from the client. */
  recvSeq: number = 0;
  established: boolean = false;
  closing: boolean = false;
  lastActiveAt: number = Date.now();
  sentToClient: number = 0;
  receivedFromClient: number = 0;

  constructor(key: ConnectionKey, clientSeq: number) {
    this.key = key;
    this.recvSeq = (clientSeq + 1) >>> 0;
  }
}

/** One relayed UDP flow: a socket kept alive for as long as the client uses it. */
class UdpFlow {
  key: ConnectionKey;
  socket: socket.UDPSocket | undefined = undefined;
  lastActiveAt: number = Date.now();
  /** False until bind() and protect() have finished; sends before that are dropped. */
  ready: boolean = false;
  /** DIAG: how many replies have been logged for this flow (capped). */
  replies: number = 0;
  /** True when this flow travels through the Hysteria2 QUIC datagram channel. */
  tunnelled: boolean = false;
  /** Hysteria2 session id, valid only while tunnelled. */
  session: number = 0;
  /** The shared Hysteria2 datagram channel this flow rides on. */
  hy2: Hy2UdpSocket | undefined = undefined;

  constructor(key: ConnectionKey) {
    this.key = key;
  }
}

export interface RelayListener {
  /**
   * Called with the number of bytes carried, so the UI can show traffic.
   *
   * `upload` is true for bytes travelling from the client into the proxy: the
   * list shows the two directions separately, the way the Android build does.
   */
  onTraffic(bytes: number, upload: boolean): void;
  onError(message: string): void;
}

export class TunRelay {
  private fd: number = -1;
  /** Dials currently dialling; see MAX_CONCURRENT_DIALS. */
  private inflightDials: number = 0;
  /** Connections parked until a dial slot frees up. */
  private dialQueue: TcpConnection[] = [];
  /**
   * VpnConnection.protect(). Native transports must call this on their raw socket
   * before connecting, otherwise the proxy's own packets are captured by the TUN
   * and the tunnel loops on itself.
   */
  private protect: ((fd: number) => Promise<void>) | undefined = undefined;
  private dialer: Dialer | undefined = undefined;
  private node: ProxyNode | undefined = undefined;
  /** Domestic destination ranges; those connections are dialled directly. */
  private domestic: CnRanges | undefined = undefined;
  private connections: Map<string, TcpConnection> = new Map<string, TcpConnection>();
  /** Relayed datagram flows (DNS and QUIC), keyed like TCP connections. */
  private udpFlows: Map<string, UdpFlow> = new Map<string, UdpFlow>();
  /** The shared Hysteria2 datagram channel, opened on first tunnelled datagram. */
  private hy2Udp: Hy2UdpSocket | undefined = undefined;
  private hy2UdpPromise: Promise<Hy2UdpSocket> | undefined = undefined;
  private hy2UdpPumping: boolean = false;
  /** Session of the startup UDP probe, so its reply can be logged and then forgotten. */
  private probeSession: number = 0;
  /** Maps a Hysteria2 session id back to the flow that created it. */
  private hy2Sessions: Map<number, ConnectionKey> = new Map<number, ConnectionKey>();
  /** Answers obtained through the tunnel, keyed by the question without its ID. */
  private dnsCache: Map<string, DnsCacheEntry> = new Map<string, DnsCacheEntry>();
  /** In-flight tunnelled lookups, so a burst of identical queries shares one. */
  private dnsPending: Map<string, Promise<Uint8Array | undefined>> = new Map<string, Promise<Uint8Array | undefined>>();
  /** DNS lookups waiting for a datagram reply, keyed like dnsCache. */
  private dnsPendingSessions: Map<string, number> = new Map<string, number>();
  /**
   * Which client flow asked each pending question, keyed by the question section.
   *
   * The native layer keys a UDP session by *destination address*, so every
   * concurrent lookup sent to the same resolver shares one Session ID and a
   * reply's ID therefore says nothing about who asked. Matching on the question
   * section instead is exact: the answer echoes the question it answers.
   */
  private dnsPendingQuestions: Map<string, PendingDns> = new Map<string, PendingDns>();
  /** Pending fallback timers for tunnelled lookups, keyed like dnsCache. */
  private dnsFallbackTimers: Map<string, number> = new Map<string, number>();
  /**
   * Lookups whose client has already been answered from the local resolver.
   *
   * A tunnelled answer that lands after this must not be written back a second
   * time: two responses to one transaction ID is a protocol error the resolver
   * reports as a malformed reply. It is still worth caching, because it is the
   * correct answer and the next lookup for the same name gets it immediately.
   */
  private dnsLocalAnswered: Set<string> = new Set<string>();
  /** Lifetime count of failed tunnelled lookups; logged, never used to back off. */
  private dnsTunnelFailures: number = 0;
  private running: boolean = false;
  private listener: RelayListener;
  private readBuffer: ArrayBuffer = new ArrayBuffer(READ_BUFFER);

  constructor(listener: RelayListener) {
    this.listener = listener;
  }

  setNode(node: ProxyNode): void {
    this.node = node;
    this.dialer = createDialer(node);
    if (this.dialer instanceof VlessDialer || this.dialer instanceof Hy2Dialer ||
        this.dialer instanceof VmessDialer) {
      this.dialer.setProtect(this.protect);
    }
  }

  /** Installed before setNode() so the dialer can protect its sockets. */
  setProtect(protect: (fd: number) => Promise<void>): void {
    this.protect = protect;
    if (this.dialer instanceof VlessDialer || this.dialer instanceof Hy2Dialer ||
        this.dialer instanceof VmessDialer) {
      this.dialer.setProtect(protect);
    }
  }

  /**
   * Give the relay the domestic address table. Connections whose destination is
   * inside it are dialled on the underlying network instead of through the node.
   */
  setDomesticRanges(ranges: CnRanges | undefined): void {
    this.domestic = ranges;
  }

  /** Start pumping packets. Resolves once the loop has been scheduled. */
  start(fd: number): void {
    if (this.running) {
      return;
    }
    this.fd = fd;
    this.running = true;
    this.loop();
    this.sweeper();
    this.probeHy2Udp();
    this.warmUpDns();
  }

  /**
   * Open the DoH connections before the first lookup needs one.
   *
   * A lookup costs a TLS handshake the first time, and a handshake through a
   * proxy node is a round trip to the far side. The browser's DNS budget is
   * shorter than that, so without pre-warming every first lookup loses the race to
   * the domestic resolver and the page goes off to whatever address the resolver
   * made up. Pre-warming moves that cost to startup, where nobody is waiting on a
   * single answer yet.
   */
  private warmUpDns(): void {
    if (this.dialer === undefined) {
      return;
    }
    const dialer = this.dialer;
    DohClient.warmUp(dialer, DOH_HOST).catch((e: Error) => {
      hilog.debug(DOMAIN, TAG, 'doh warm-up failed: %{public}s', JSON.stringify(e));
    });
  }

  /**
   * Self-check for the Hysteria2 datagram path.
   *
   * No browser on this device sends QUIC, so in normal use the UDPMessage
   * channel is never exercised and a broken one would stay invisible until a
   * user happened to run a QUIC-only app. Resolving a well known name through
   * the tunnel proves the whole chain - session ids, datagram framing, and the
   * server's own resolver - and costs a single datagram at startup.
   *
   * The reply is logged from pumpHy2Udp() rather than read here: the pump owns
   * the channel's read side, and a second reader would steal its datagrams.
   */
  private async probeHy2Udp(): Promise<void> {
    if (this.node === undefined || this.node.type !== 'Hysteria2') {
      return;
    }
    try {
      const udp = await this.ensureHy2Udp();
      // One A query for example.com, relayed to a public resolver abroad.
      const query = new Uint8Array([
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d,
        0x00, 0x00, 0x01, 0x00, 0x01
      ]);
      const session = await udp.send('8.8.8.8', 53, query);
      this.probeSession = session;
      hilog.info(DOMAIN, TAG, 'hy2 udp probe sent, session=%{public}d', session);
    } catch (e) {
      const reason = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      hilog.warn(DOMAIN, TAG, 'hy2 udp probe failed: %{public}s', reason);
    }
  }

  stop(): void {
    this.running = false;
    for (const connection of this.connections.values()) {
      if (connection.stream !== undefined) {
        const stream = connection.stream;
        connection.stream = undefined;
        stream.close().catch((e: Error) => {
          hilog.debug(DOMAIN, TAG, 'stream close failed: %{public}s', JSON.stringify(e));
        });
      }
    }
    this.connections.clear();
    for (const flow of this.udpFlows.values()) {
      this.closeUdpFlow(flow);
    }
    this.udpFlows.clear();
    this.hy2Sessions.clear();
    this.dnsCache.clear();
    this.dnsPending.clear();
    this.dnsPendingSessions.clear();
    this.dnsPendingQuestions.clear();
    this.dnsLocalAnswered.clear();
    this.dnsTunnelFailures = 0;
    // The DoH connections are shared across lookups and hold a tunnel stream each,
    // so they have to be torn down here rather than left to time out on their own.
    DohClient.closeAll();
    const channel = this.hy2Udp;
    this.hy2Udp = undefined;
    this.hy2UdpPromise = undefined;
    if (channel !== undefined) {
      channel.close();
    }
    if (this.fd >= 0) {
      try {
        fileIo.closeSync(this.fd);
      } catch (e) {
        hilog.debug(DOMAIN, TAG, 'close tun failed: %{public}s', JSON.stringify(e));
      }
      this.fd = -1;
    }
  }

  private async loop(): Promise<void> {
    while (this.running && this.fd >= 0) {
      let length = 0;
      try {
        length = fileIo.readSync(this.fd, this.readBuffer);
      } catch (e) {
        // EAGAIN simply means no packet is queued yet.
        await sleep(5);
        continue;
      }
      if (length <= 0) {
        await sleep(5);
        continue;
      }
      const packet = new Uint8Array(this.readBuffer.slice(0, length));
      try {
        this.handlePacket(packet);
      } catch (e) {
        hilog.warn(DOMAIN, TAG, 'packet handling failed: %{public}s', JSON.stringify(e));
      }
      // Yield so socket callbacks can run; without this the loop starves them.
      await sleep(0);
    }
  }

  private handlePacket(raw: Uint8Array): void {
    const packet = parseIpPacket(raw);
    if (packet === undefined) {
      return;
    }
    if (packet.protocol === PROTO_TCP) {
      const tcp = parseTcp(packet);
      if (tcp !== undefined) {
        this.handleTcp(packet, tcp);
      }
      return;
    }
    if (packet.protocol === PROTO_UDP) {
      const udp = parseUdp(packet);
      if (udp !== undefined) {
        this.handleUdp(packet, udp);
      }
    }
  }

  private handleTcp(packet: IpPacket, tcp: TcpSegment): void {
    const key: ConnectionKey = {
      srcAddress: packet.srcAddress, srcPort: tcp.srcPort,
      dstAddress: packet.dstAddress, dstPort: tcp.dstPort
    };
    const id = keyOf(key);
    const existing = this.connections.get(id);

    // DIAG: log every SYN so we can see which destinations the client asks for and
    // which of them never make it into the relay (a missing SYN means the route,
    // not the relay, is at fault).
    if ((tcp.flags & TCP_SYN) !== 0 && (tcp.flags & TCP_ACK) === 0) {
      hilog.info(DOMAIN, TAG, 'syn on %{public}s:%{public}d known %{public}s',
        key.dstAddress, key.dstPort, existing === undefined ? 'no' : 'yes');
    }

    if ((tcp.flags & TCP_SYN) !== 0) {
      if (existing !== undefined) {
        return;
      }
      const connection = new TcpConnection(key, tcp.seq);
      this.connections.set(id, connection);
      this.openConnection(connection);
      return;
    }
    if (existing === undefined) {
      // A stray segment for a connection we never saw; tell the client to reset.
      this.writeTcp(key, tcp.seq + Math.max(0, tcp.dataLength), tcp.ack, TCP_RST | TCP_ACK, new Uint8Array(0));
      return;
    }
    existing.lastActiveAt = Date.now();

    if ((tcp.flags & TCP_RST) !== 0 || (tcp.flags & TCP_FIN) !== 0) {
      this.closeConnection(existing);
      return;
    }
    if (tcp.dataLength === 0 && (tcp.flags & TCP_ACK) !== 0) {
      // DIAG: a bare ACK tells us the client accepted our bytes. If these stop at
      // the SYN-ACK sequence the client is rejecting the data we write into the TUN.
      hilog.info(DOMAIN, TAG, 'client ack %{public}d (sent up to %{public}d) on %{public}s:%{public}d',
        tcp.ack, existing.sendSeq, key.dstAddress, key.dstPort);
    }
    if (tcp.dataLength > 0) {
      // DIAG: the client only sends payload once it accepted our SYN-ACK.
      hilog.info(DOMAIN, TAG, 'client payload %{public}d bytes on #%{public}d %{public}s:%{public}d',
        tcp.dataLength, existing.serial, key.dstAddress, key.dstPort);
      const payload = packet.raw.slice(tcp.dataOffset, tcp.dataOffset + tcp.dataLength);
      // DIAG: the client's first bytes should be a TLS ClientHello (0x16 0x03 0x01).
      hilog.info(DOMAIN, TAG, 'client head [%{public}s] on #%{public}d %{public}s:%{public}d',
        hexPrefix(payload, 16), existing.serial, key.dstAddress, key.dstPort);
      existing.recvSeq = (tcp.seq + tcp.dataLength) >>> 0;
      existing.receivedFromClient += payload.length;
      this.listener.onTraffic(payload.length, true);
      this.pushToStream(existing, payload);
      // Acknowledge immediately; the stream write is what actually matters.
      this.writeTcp(key, existing.sendSeq, existing.recvSeq, TCP_ACK, new Uint8Array(0));
    }
  }

  private async openConnection(connection: TcpConnection): Promise<void> {
    const dialer = this.dialer;
    if (dialer === undefined) {
      this.writeTcp(connection.key, 0, connection.recvSeq, TCP_RST | TCP_ACK, new Uint8Array(0));
      this.connections.delete(keyOf(connection.key));
      return;
    }
    // Domestic hosts are reachable already: routing them through a foreign node
    // adds a full handshake per connection for nothing. The system's own probes
    // all point at domestic CDNs, so proxying them also starved the dial queue.
    const direct = this.domestic !== undefined && this.domestic.contains(connection.key.dstAddress);
    // Park the connection when every dial slot is busy. The client just waits for
    // its SYN-ACK a little longer, which TCP is designed for; refusing it with a RST
    // made the browser retry instantly and starve the queue it was waiting on.
    if (!direct && this.inflightDials >= MAX_CONCURRENT_DIALS) {
      this.dialQueue.push(connection);
      // DIAG: how deep the backlog gets tells us whether the queue or the dial
      // latency is what starves the client's real connections.
      hilog.info(DOMAIN, TAG, 'queued %{public}s:%{public}d depth %{public}d',
        connection.key.dstAddress, connection.key.dstPort, this.dialQueue.length);
      return;
    }
    if (!direct) {
      this.inflightDials++;
    }
    const dialStartedAt = Date.now();
    try {
      const stream = direct
        ? await Stream.connectTcp(connection.key.dstAddress, connection.key.dstPort, 15000, this.protect)
        : await dialer.dial(connection.key.dstAddress, connection.key.dstPort);
      if (direct) {
        hilog.info(DOMAIN, TAG, 'direct %{public}s:%{public}d took %{public}d ms',
          connection.key.dstAddress, connection.key.dstPort, Date.now() - dialStartedAt);
      }
      // FIX: the client can abort (RST/FIN) while the dial is still in flight, which
      // deletes this connection from the map. Storing the stream on that orphaned
      // object made it unreachable, so its native handle was never released and the
      // fixed size handle table ran dry - every later dial then failed with
      // "too many REALITY connections".
      // Compare identity, not just presence: the client may have reset and opened a
      // *new* connection to the same address:port while this dial was in flight, and
      // has() would then be true, attaching the stream to a discarded object.
      if (connection.closing || this.connections.get(keyOf(connection.key)) !== connection) {
        hilog.debug(DOMAIN, TAG, 'dial %{public}s:%{public}d finished after the client gave up',
          connection.key.dstAddress, connection.key.dstPort);
        await stream.close();
        return;
      }
      connection.stream = stream;
      connection.established = true;
      // SYN-ACK: our first byte is sequence number 1.
      this.writeTcp(connection.key, connection.sendSeq, connection.recvSeq, TCP_SYN | TCP_ACK, new Uint8Array(0));
      connection.sendSeq = (connection.sendSeq + 1) >>> 0;
      // DIAG: prove the relay side of the tunnel is up and which flow it serves.
      hilog.info(DOMAIN, TAG, 'relay up #%{public}d %{public}s:%{public}d',
        connection.serial, connection.key.dstAddress, connection.key.dstPort);
      this.pumpFromStream(connection);
    } catch (e) {
      const message = e instanceof Error ? e.message : JSON.stringify(e);
      hilog.warn(DOMAIN, TAG, 'dial %{public}s:%{public}d failed: %{public}s',
        connection.key.dstAddress, connection.key.dstPort, message);
      this.listener.onError(message);
      this.writeTcp(connection.key, 0, connection.recvSeq, TCP_RST | TCP_ACK, new Uint8Array(0));
      this.connections.delete(keyOf(connection.key));
    } finally {
      if (!direct) {
        this.inflightDials--;
        this.pumpDialQueue();
      }
    }
  }

  /** Start the next parked connection now that a dial slot is free. */
  private pumpDialQueue(): void {
    while (this.running && this.inflightDials < MAX_CONCURRENT_DIALS && this.dialQueue.length > 0) {
      const next = this.dialQueue.shift();
      if (next === undefined) {
        return;
      }
      // The client may have given up while this one sat in the queue.
      if (next.closing || this.connections.get(keyOf(next.key)) !== next) {
        continue;
      }
      this.openConnection(next);
    }
  }

  /** Copy everything the upstream sends back into the TUN. */
  private async pumpFromStream(connection: TcpConnection): Promise<void> {
    const stream = connection.stream;
    if (stream === undefined) {
      return;
    }
    try {
      let idleMs = IDLE_POLL_MIN_MS;
      while (this.running && !connection.closing) {
        // Poll with a zero timeout so the native read returns immediately instead
        // of blocking one of the four libuv pool threads. Sleeping happens here,
        // on the ArkTS side, where it costs no pool thread at all - a REALITY
        // handshake needs those threads and was starving behind idle flows.
        const chunk = await stream.readSome(MTU - 40, READ_POLL_MS);
        if (chunk.length === 0) {
          if (!stream.peerClosed) {
            // Back off while the flow stays quiet, so a hundred idle connections
            // cost a handful of polls per second instead of hundreds.
            await sleep(idleMs);
            idleMs = Math.min(idleMs * 2, IDLE_POLL_MAX_MS);
            continue;
          }
          // DIAG: distinguish "peer closed" from "decoder produced nothing".
          hilog.info(DOMAIN, TAG, 'upstream empty on #%{public}d %{public}s:%{public}d after %{public}d bytes',
            connection.serial, connection.key.dstAddress, connection.key.dstPort, connection.sentToClient);
          break;
        }
        hilog.info(DOMAIN, TAG, 'upstream %{public}d bytes on #%{public}d %{public}s:%{public}d',
          chunk.length, connection.serial, connection.key.dstAddress, connection.key.dstPort);
        // DIAG: what the client is about to receive, byte for byte.
        hilog.info(DOMAIN, TAG, 'upstream head [%{public}s] on #%{public}d %{public}s:%{public}d',
          hexPrefix(chunk, 16), connection.serial, connection.key.dstAddress, connection.key.dstPort);
        connection.lastActiveAt = Date.now();
        connection.sentToClient += chunk.length;
        this.listener.onTraffic(chunk.length, false);
        this.writeTcp(connection.key, connection.sendSeq, connection.recvSeq, TCP_ACK | TCP_PSH, chunk);
        connection.sendSeq = (connection.sendSeq + chunk.length) >>> 0;
        // Data is flowing again, so go back to polling eagerly.
        idleMs = IDLE_POLL_MIN_MS;
      }
    } catch (e) {
      hilog.debug(DOMAIN, TAG, 'upstream read ended: %{public}s', JSON.stringify(e));
    }
    // Upstream closed: send FIN so the client tears down its side too.
    if (!connection.closing) {
      connection.closing = true;
      this.writeTcp(connection.key, connection.sendSeq, connection.recvSeq, TCP_FIN | TCP_ACK, new Uint8Array(0));
      connection.sendSeq = (connection.sendSeq + 1) >>> 0;
    }
    // FIX: the upstream is gone, so release the dialer stream and the native
    // handle right away. Leaving them for the 5 minute idle sweeper exhausted the
    // 32 slot native handle table within seconds of a browser opening tabs, which
    // surfaced as "too many REALITY connections" and stalled every new flow.
    this.closeConnection(connection);
  }

  private async pushToStream(connection: TcpConnection, payload: Uint8Array): Promise<void> {
    const stream = connection.stream;
    if (stream === undefined) {
      return;
    }
    try {
      await stream.write(payload);
    } catch (e) {
      hilog.debug(DOMAIN, TAG, 'upstream write failed: %{public}s', JSON.stringify(e));
      this.closeConnection(connection);
    }
  }

  private closeConnection(connection: TcpConnection): void {
    connection.closing = true;
    const stream = connection.stream;
    connection.stream = undefined;
    this.connections.delete(keyOf(connection.key));
    if (stream !== undefined) {
      // Close releases the native handle; without it the fixed size handle table
      // fills up and every later dial fails with "too many REALITY connections".
      stream.close().catch((e: Error) => {
        hilog.debug(DOMAIN, TAG, 'stream close failed: %{public}s', JSON.stringify(e));
      });
    }
  }

  private handleUdp(packet: IpPacket, udp: UdpDatagram): void {
    const payload = packet.raw.slice(udp.dataOffset, udp.dataOffset + udp.dataLength);
    const key: ConnectionKey = {
      srcAddress: packet.srcAddress, srcPort: udp.srcPort,
      dstAddress: packet.dstAddress, dstPort: udp.dstPort
    };
    // Datagrams have three possible routes:
    //  - domestic destinations (including DNS) go straight out on a protected
    //    socket, exactly like domestic TCP does;
    //  - with a Hysteria2 node everything else is relayed as UDPMessage frames
    //    inside the QUIC connection, which is the only transport here that can
    //    carry UDP at all;
    //  - with VLESS/REALITY there is no datagram channel, so the datagram is
    //    relayed directly instead (QUIC to the target still works, it just
    //    bypasses the proxy).
    // Anything that fits none of those gets a proper ICMP port-unreachable
    // instead of silence, so the client learns immediately rather than after its
    // retransmit timer.
    // DNS is resolved on the physical network when the resolver is domestic:
    // those answers are only meaningful here, and sending them to a proxy in
    // another country would add latency for nothing. A *foreign* resolver is the
    // opposite case - it is usually unreachable from this network (8.8.8.8 is
    // blocked here) and its answers are meant for whoever asked from abroad, so
    // it has to go through the tunnel just like any other foreign datagram.
    const domestic = this.domestic !== undefined && this.domestic.contains(key.dstAddress);
    const isDns = udp.dstPort === 53;
    if (isDns) {
      // A lookup of the node's own hostname must not go through the tunnel. The
      // node's transport has to resolve that name before it can carry anything,
      // so relaying the lookup through the tunnel deadlocks: the transport waits
      // for the answer, and the answer waits for the transport. Letting this one
      // name out on the physical network breaks the cycle. The answer is only an
      // address for our own proxy, so a poisoned one costs a failed dial, not a
      // hijacked page.
      const asked = dnsQuestionName(payload);
      if (asked.length > 0 && this.node !== undefined && asked === this.node.host.toLowerCase()) {
        hilog.info(DOMAIN, TAG, 'dns %{public}d bytes for %{public}s (node host, going direct)',
          payload.length, asked);
        this.forwardUdp(key, payload, packet.raw);
        return;
      }
      // Name resolution is the one datagram flow that must not be answered
      // locally: the configured resolver is a domestic one and its answers are
      // poisoned for exactly the names the tunnel exists to reach. Ask a resolver
      // on the far side instead and hand that answer back as if it came from the
      // client's own resolver.
      hilog.info(DOMAIN, TAG, 'dns %{public}d bytes for %{public}s:%{public}d',
        payload.length, key.dstAddress, key.dstPort);
      this.resolveThroughTunnel(key, payload);
      return;
    }
    if (!domestic && this.node !== undefined && this.node.type === 'Hysteria2') {
      hilog.info(DOMAIN, TAG, 'udp %{public}d bytes to %{public}s:%{public}d via hy2',
        payload.length, key.dstAddress, key.dstPort);
      this.tunnelUdp(key, payload, packet.raw);
      return;
    }
    if (domestic || udp.dstPort === 443) {
      // DIAG: without this we cannot tell whether the browser is trying QUIC at all.
      hilog.info(DOMAIN, TAG, 'udp %{public}d bytes to %{public}s:%{public}d',
        payload.length, key.dstAddress, key.dstPort);
      this.forwardUdp(key, payload, packet.raw);
      return;
    }
    hilog.debug(DOMAIN, TAG, 'drop udp %{public}s:%{public}d', packet.dstAddress, udp.dstPort);
    this.writeIcmpUnreachable(key, packet.raw);
  }

  /**
   * Relay one datagram through the Hysteria2 QUIC connection.
   *
   * The channel is opened lazily and shared by every tunnelled flow: it is one
   * QUIC connection to the server, and the native layer tags each datagram with a
   * per-target Session ID so replies can be routed back to the right flow.
   */
  private tunnelUdp(key: ConnectionKey, payload: Uint8Array, raw: Uint8Array): void {
    const id = keyOf(key);
    const existing = this.udpFlows.get(id);
    if (existing !== undefined) {
      existing.lastActiveAt = Date.now();
      this.sendTunnelledUdp(existing, payload);
      return;
    }
    const flow = new UdpFlow(key);
    flow.tunnelled = true;
    this.udpFlows.set(id, flow);
    this.openHy2UdpFlow(flow, payload, raw);
  }

  private async openHy2UdpFlow(flow: UdpFlow, payload: Uint8Array, raw: Uint8Array): Promise<void> {
    const id = keyOf(flow.key);
    try {
      const udp = await this.ensureHy2Udp();
      // The flow may have been swept while the handshake was in flight.
      if (this.udpFlows.get(id) !== flow) {
        return;
      }
      flow.hy2 = udp;
      flow.ready = true;
      this.sendTunnelledUdp(flow, payload);
    } catch (e) {
      const reason = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      hilog.warn(DOMAIN, TAG, 'hy2 udp %{public}s:%{public}d failed: %{public}s',
        flow.key.dstAddress, flow.key.dstPort, reason);
      this.udpFlows.delete(id);
      // Tell the client instead of letting it wait out its timeout.
      this.writeIcmpUnreachable(flow.key, raw);
    }
  }

  /** Opens (once) the shared Hysteria2 datagram channel and starts its reply pump. */
  private ensureHy2Udp(): Promise<Hy2UdpSocket> {
    if (this.hy2UdpPromise === undefined) {
      const dialer = this.dialer;
      if (!(dialer instanceof Hy2Dialer)) {
        return Promise.reject(new Error('no Hysteria2 dialer'));
      }
      this.hy2UdpPromise = dialer.dialUdp().then((udp: Hy2UdpSocket) => {
        this.hy2Udp = udp;
        this.pumpHy2Udp(udp);
        return udp;
      }).catch((e: Error) => {
        // Let the next datagram retry the handshake instead of caching the failure.
        this.hy2UdpPromise = undefined;
        throw e;
      });
    }
    return this.hy2UdpPromise;
  }

  private sendTunnelledUdp(flow: UdpFlow, payload: Uint8Array): void {
    const udp = flow.hy2;
    if (udp === undefined || !flow.ready) {
      return;
    }
    udp.send(flow.key.dstAddress, flow.key.dstPort, payload).then((session: number) => {
      if (flow.session !== session) {
        flow.session = session;
        this.hy2Sessions.set(session, flow.key);
      }
    }).catch((e: Error) => {
      hilog.debug(DOMAIN, TAG, 'hy2 udp send failed: %{public}s', String(e));
    });
  }

  /** Reads replies off the shared channel and writes them back into the TUN. */
  private async pumpHy2Udp(udp: Hy2UdpSocket): Promise<void> {
    if (this.hy2UdpPumping) {
      return;
    }
    this.hy2UdpPumping = true;
    while (this.running && this.hy2Udp === udp && !udp.isDead()) {
      const reply: Hy2UdpReply | undefined = await udp.recv(2048, 1000);
      if (reply === undefined) {
        continue;
      }
      if (reply.data.length === 0) {
        continue;
      }
      this.listener.onTraffic(reply.data.length, false);
      // A tunnelled DNS answer is matched by the question it echoes, never by the
      // Session ID: the native layer keys a session by destination address, so
      // every concurrent lookup to one resolver comes back under the same ID.
      const asked = dnsQuestionKey(reply.data);
      const pending = asked.length > 0 ? this.dnsPendingQuestions.get(asked) : undefined;
      if (pending !== undefined) {
        this.dnsPendingQuestions.delete(asked);
        this.clearDnsFallback(dnsCacheKey(pending.query));
        this.dnsCache.set(dnsCacheKey(pending.query), new DnsCacheEntry(reply.data, Date.now()));
        hilog.info(DOMAIN, TAG, 'tunnelled dns answered: %{public}d bytes, %{public}s',
          reply.data.length, dnsAnswerAddresses(reply.data).join(','));
        if (this.dnsLocalAnswered.delete(dnsCacheKey(pending.query))) {
          hilog.info(DOMAIN, TAG, 'tunnelled dns for %{public}s arrived late, cached for next time',
            pending.key.dstAddress);
          continue;
        }
        this.writeUdp(pending.key, dnsWithId(reply.data, pending.query));
        continue;
      }
      const key = this.hy2Sessions.get(reply.session);
      if (key === undefined) {
        if (reply.session === this.probeSession) {
          hilog.info(DOMAIN, TAG, 'hy2 udp probe ok: %{public}d bytes came back', reply.data.length);
          this.probeSession = 0;
        }
        // A reply for a flow that has already been swept; nothing to write to.
        continue;
      }
      this.writeUdp(key, reply.data);
    }
    this.hy2UdpPumping = false;
    if (udp.isDead() && this.hy2Udp === udp) {
      // Drop the channel so the next datagram starts a fresh handshake instead of
      // writing into a connection the server has already closed.
      hilog.warn(DOMAIN, TAG, 'hy2 udp channel closed, will re-handshake on demand');
      this.hy2Udp = undefined;
      this.hy2UdpPromise = undefined;
      for (const flow of this.udpFlows.values()) {
        if (flow.tunnelled) {
          flow.ready = false;
          flow.session = 0;
          flow.hy2 = undefined;
        }
      }
      this.hy2Sessions.clear();
    }
  }

  /**
   * Answer a DNS query from a resolver on the far side of the tunnel.
   *
   * The client's resolver is a domestic one, and those answers are poisoned for
   * the names that matter here - google.com.hk comes back as a Facebook address,
   * so the browser opens TLS to Facebook and the page never paints. Asking a
   * public resolver *through the node* sidesteps that, and we hand the answer back
   * to the client as if its own resolver had produced it.
   *
   * Two transports, because the nodes disagree about what they will forward: a
   * Hysteria2 node relays UDP, so the query rides a QUIC datagram and the reply
   * comes back through the datagram pump; the TCP-based nodes block outbound 53
   * outright, and for those the query goes over a TCP DNS stream (RFC 1035 4.2.2)
   * inside the tunnel.
   */
  private resolveThroughTunnel(key: ConnectionKey, query: Uint8Array): void {
    // AAAA lookups are answered here, without asking anyone: the tunnel carries
    // IPv4 only (the QUIC and REALITY sockets are AF_INET, and the tun route
    // config sets isIPv6Accepted = false), so an IPv6 address is unusable. Left
    // alone, the client would get a real AAAA record from dns.google, prefer it
    // per RFC 6724, and every connection would fail - i.ytimg.com is the one that
    // bites, because YouTube thumbnails are the first thing on the page and they
    // all come from there. An empty NOERROR tells the client "no AAAA", which is
    // exactly true for this tunnel, and it falls back to the A record.
    if (dnsQuestionType(query) === DNS_TYPE_AAAA) {
      hilog.info(DOMAIN, TAG, 'dns aaaa %{public}s answered empty, the tunnel is ipv4 only',
        dnsQuestionName(query));
      this.writeUdp(key, dnsEmptyAnswer(query));
      return;
    }
    const cacheKey = dnsCacheKey(query);
    const cached = this.dnsCache.get(cacheKey);
    if (cached !== undefined && Date.now() - cached.at < DNS_CACHE_TTL) {
      this.writeUdp(key, dnsWithId(cached.answer, query));
      return;
    }
    // Note: there used to be a "give up and forward to the local resolver for five
    // minutes" branch here. It was wrong while the tunnelled path was plain DNS over
    // TCP: every node that drops outbound 53 produced three timeouts, the branch
    // armed, and from then on every lookup was answered by the domestic resolver -
    // which answers google.com.hk with a Facebook address, so the browser opened TLS
    // to Facebook and the page never painted. The tunnelled path now speaks DoH over
    // 443, which works on exactly those nodes, so a run of failures is far more
    // likely to be transient (a stream torn down mid-handshake) than a statement
    // about the node. Never stop asking the tunnel; let the per-query fallback
    // timer decide what this one client hears.
    if (this.node !== undefined && this.node.type === 'Hysteria2') {
      // Arm the fallback before anything async runs. Opening the datagram channel
      // costs a full QUIC handshake, and if that handshake fails the client would
      // otherwise sit through it before the local resolver is even tried.
      this.armDnsFallback(key, query, cacheKey);
      this.resolveViaHy2Datagram(key, query, cacheKey).then((sent: boolean) => {
        if (!sent) {
          this.resolveViaTcpStream(key, query, cacheKey);
        }
      }).catch(() => {
        this.resolveViaTcpStream(key, query, cacheKey);
      });
      return;
    }
    this.resolveViaTcpStream(key, query, cacheKey);
  }

  /**
   * Make sure a tunnelled lookup cannot hang the client.
   *
   * The datagram reply is written back by the pump, so a lost datagram would
   * otherwise leave the browser waiting out its own retransmit timer with nothing
   * to show. If no answer lands in time, make one more attempt over DoH and then
   * hand the client SERVFAIL.
   *
   * It used to forward the query to the configured resolver instead, and that was
   * actively harmful: the resolver here is a domestic one, and it answers the
   * names this tunnel exists for with poisoned addresses - www.youtube.com comes
   * back as 69.171.235.22, which is Facebook. The browser then opened TLS to
   * Facebook, the node could not reach it, and the page never painted. A SERVFAIL
   * costs the client one retransmit and keeps the poisoned address out of its
   * cache; by then the tunnelled answer has usually landed in dnsCache and the
   * retry is served from there.
   *
   * This waits only DNS_CLIENT_WAIT_MS, not the full query timeout: the tunnelled
   * lookup carries on in the background and still populates the cache when it
   * lands, so the retry gets the correct answer instead of blocking every page
   * load for the length of a resolver that never replies.
   */
  private armDnsFallback(key: ConnectionKey, query: Uint8Array, cacheKey: string): void {
    if (this.dnsFallbackTimers.has(cacheKey)) {
      return;
    }
    // A new attempt is in flight for this question, so any "already answered" mark
    // from a previous attempt is stale: the client retried with a fresh transaction
    // ID and is waiting again. Clearing it here is what lets the retry be answered
    // by the tunnel if the answer lands this time.
    this.dnsLocalAnswered.delete(cacheKey);
    const timer = setTimeout(() => {
      this.dnsFallbackTimers.delete(cacheKey);
      const session = this.dnsPendingSessions.get(cacheKey);
      if (session !== undefined) {
        this.dnsPendingSessions.delete(cacheKey);
        this.hy2Sessions.delete(session);
      }
      this.dnsPendingQuestions.delete(dnsQuestionKey(query));
      // Remember that this client has its answer, so a tunnelled reply that
      // arrives later corrects the cache instead of writing a second response
      // for the same transaction ID.
      this.dnsLocalAnswered.add(cacheKey);
      this.resolveViaDoh(key, query, cacheKey).then((answer: Uint8Array | undefined) => {
        if (answer !== undefined && answer.length > 0) {
          hilog.info(DOMAIN, TAG, 'tunnelled dns for %{public}s was slow, doh answered it',
            key.dstAddress);
          // Leave the dnsLocalAnswered mark in place: the datagram reply may still
          // be in flight, and writing it too would answer one transaction twice.
          this.dnsCache.set(cacheKey, new DnsCacheEntry(answer, Date.now()));
          this.writeUdp(key, dnsWithId(answer, query));
          return;
        }
        hilog.warn(DOMAIN, TAG, 'tunnelled dns for %{public}s still pending, answering SERVFAIL',
          key.dstAddress);
        this.noteDnsTunnelFailure();
        this.writeUdp(key, dnsServfail(query));
      }).catch(() => {
        hilog.warn(DOMAIN, TAG, 'tunnelled dns for %{public}s still pending, answering SERVFAIL',
          key.dstAddress);
        this.noteDnsTunnelFailure();
        this.writeUdp(key, dnsServfail(query));
      });
    }, DNS_CLIENT_WAIT_MS);
    this.dnsFallbackTimers.set(cacheKey, timer);
  }

  /** Disarm the fallback for a lookup that has been answered. */
  private clearDnsFallback(cacheKey: string): void {
    const timer = this.dnsFallbackTimers.get(cacheKey);
    if (timer === undefined) {
      return;
    }
    clearTimeout(timer);
    this.dnsFallbackTimers.delete(cacheKey);
  }

  /**
   * Count a failed tunnelled lookup, for the log only.
   *
   * This deliberately does not disable the tunnelled path. It used to: three
   * failures in a row meant five minutes of answering every lookup from the
   * domestic resolver. That made sense when the tunnelled path was plain DNS over
   * TCP and a node either forwarded 53 or never would, but DoH rides 443, and the
   * failures that still happen are transient - a stream torn down mid-handshake, a
   * node that dropped one connection. Disabling the only source of unpoisoned
   * answers because of three unlucky lookups is how a page ends up resolving
   * google.com.hk to a Facebook address for the next five minutes.
   */
  private noteDnsTunnelFailure(): void {
    this.dnsTunnelFailures++;
    if (this.dnsTunnelFailures % 3 === 0) {
      hilog.warn(DOMAIN, TAG, 'tunnelled dns has failed %{public}d times, still asking the tunnel',
        this.dnsTunnelFailures);
    }
  }

  /** Ask a public resolver over a TCP DNS stream carried by the tunnel. */
  private resolveViaTcpStream(key: ConnectionKey, query: Uint8Array, cacheKey: string): void {
    // Arm the fallback first for the same reason the datagram path does: the
    // browser gives a lookup about five seconds, and a node that silently drops
    // outbound 53 would otherwise burn the whole DNS_QUERY_TIMEOUT before the
    // local resolver is tried.
    this.armDnsFallback(key, query, cacheKey);
    let pending = this.dnsPending.get(cacheKey);
    if (pending === undefined) {
      pending = this.resolveTunnelDns(key, query, cacheKey);
      this.dnsPending.set(cacheKey, pending);
      // Clear the in-flight marker whatever happens, so a failed lookup can be
      // retried instead of being remembered as permanently broken.
      pending.then((answer: Uint8Array | undefined) => {
        this.dnsPending.delete(cacheKey);
        if (answer !== undefined) {
          this.dnsCache.set(cacheKey, new DnsCacheEntry(answer, Date.now()));
        }
      }).catch(() => {
        this.dnsPending.delete(cacheKey);
      });
    }
    pending.then((answer: Uint8Array | undefined) => {
      this.clearDnsFallback(cacheKey);
      if (answer !== undefined) {
        // The local resolver may already have answered this client while the
        // tunnelled lookup was still in flight. Sending a second response with
        // the same transaction ID would only confuse the resolver, so in that
        // case the tunnelled answer is used to correct the cache and nothing
        // more; the next lookup gets it immediately.
        if (this.dnsLocalAnswered.delete(cacheKey)) {
          hilog.info(DOMAIN, TAG, 'tunnelled dns for %{public}s arrived late, cached for next time',
            key.dstAddress);
          return;
        }
        this.writeUdp(key, dnsWithId(answer, query));
      } else {
        // Every tunnelled transport failed. Answer SERVFAIL rather than asking the
        // configured resolver: that resolver poisons exactly the names this tunnel
        // exists for, and the browser would cache the wrong address for minutes.
        hilog.warn(DOMAIN, TAG, 'tunnelled dns failed for %{public}s, answering SERVFAIL',
          key.dstAddress);
        this.noteDnsTunnelFailure();
        this.dnsLocalAnswered.delete(cacheKey);
        this.writeUdp(key, dnsServfail(query));
      }
    }).catch(() => {
      this.clearDnsFallback(cacheKey);
      this.dnsLocalAnswered.delete(cacheKey);
      this.noteDnsTunnelFailure();
      this.writeUdp(key, dnsServfail(query));
    });
  }

  /**
   * The tunnelled lookup itself: DoH first, then plain DNS over TCP.
   *
   * DoH rides port 443, which every node carries, so it is the path that works on
   * a node that drops 53. The plain path stays as the fallback because it is
   * cheaper (no TLS handshake) and some nodes pass 53 happily.
   */
  private async resolveTunnelDns(key: ConnectionKey, query: Uint8Array,
                                 cacheKey: string): Promise<Uint8Array | undefined> {
    // Race the two transports instead of trying them one after the other. DoH
    // rides port 443, which every node carries, while plain DNS over TCP is one
    // round trip cheaper and is what a node that does not drop 53 answers.
    // Sequencing them meant paying the full timeout of whichever one this node
    // does not support before trying the one it does, and that is longer than
    // the client's entire DNS budget.
    const doh: Promise<Uint8Array | undefined> = this.resolveViaDoh(key, query, cacheKey);
    const tcp: Promise<Uint8Array | undefined> = this.queryTunnelResolvers(query);
    return new Promise<Uint8Array | undefined>((resolve: (value: Uint8Array | undefined) => void) => {
      let settled: boolean = false;
      const settle = (answer: Uint8Array | undefined): void => {
        if (settled || answer === undefined) {
          return;
        }
        settled = true;
        resolve(answer);
      };
      const finish = (): void => {
        if (!settled) {
          settled = true;
          resolve(undefined);
        }
      };
      doh.then(settle).catch(finish);
      tcp.then(settle).catch(finish);
      // Both promises report back, so the caller is never left waiting; the
      // loser of the race simply resolves into a settled promise and is ignored.
      Promise.all<Uint8Array | undefined>([doh, tcp]).then(finish).catch(finish);
    });
  }

  /**
   * Ask the DoH endpoint, which speaks HTTPS over the same tunnel stream.
   *
   * Kept separate from resolveViaTcpStream so a DoH failure is nothing more than a
   * fallback: the caller never learns which path answered.
   */
  private async resolveViaDoh(key: ConnectionKey, query: Uint8Array,
                              cacheKey: string): Promise<Uint8Array | undefined> {
    const dialer = this.dialer;
    if (dialer === undefined) {
      return undefined;
    }
    try {
      const answer = await DohClient.query(dialer, DOH_HOST, query, DNS_QUERY_TIMEOUT);
      if (answer !== undefined) {
        // The byte count says nothing about whether the answer is usable: a
        // lookup that comes back with an empty answer section still counts as
        // bytes and the browser then fails with ERR_NAME_NOT_RESOLVED. Log the
        // name that was asked and the addresses that came back.
        const asked = dnsQuestionName(query);
        const addresses = dnsAnswerAddresses(answer);
        hilog.info(DOMAIN, TAG, 'tunnelled doh %{public}s -> [%{public}s] (%{public}d bytes)',
          asked, addresses.join(','), answer.length);
      }
      return answer;
    } catch (e) {
      hilog.warn(DOMAIN, TAG, 'tunnelled doh for %{public}s failed: %{public}s',
        key.dstAddress, JSON.stringify(e));
      return undefined;
    }
  }

  /**
   * Ask every tunnelled resolver at once; the first answer wins.
   *
   * Asking them in turn cost two full timeouts before the local resolver was
   * even considered, and the browser gives a lookup about five seconds before it
   * reports ERR_NAME_NOT_RESOLVED. Racing them keeps the worst case at one
   * timeout instead of one per resolver, which is the difference between a page
   * that loads and a page that never paints.
   */
  private async queryTunnelResolvers(query: Uint8Array): Promise<Uint8Array | undefined> {
    const dialer = this.dialer;
    if (dialer === undefined) {
      return undefined;
    }
    const attempts: Promise<Uint8Array | undefined>[] = [];
    for (const server of TUNNEL_DNS_SERVERS) {
      attempts.push(this.queryOneResolver(dialer, server, query));
    }
    // Wait for the first success, but only give up once every attempt has failed:
    // one resolver being blocked says nothing about the others.
    return new Promise<Uint8Array | undefined>((resolve) => {
      let remaining = attempts.length;
      let settled = false;
      for (const attempt of attempts) {
        attempt.then((answer: Uint8Array | undefined) => {
          if (settled) {
            return;
          }
          if (answer !== undefined) {
            settled = true;
            resolve(answer);
            return;
          }
          remaining--;
          if (remaining === 0) {
            settled = true;
            resolve(undefined);
          }
        }).catch(() => {
          if (settled) {
            return;
          }
          remaining--;
          if (remaining === 0) {
            settled = true;
            resolve(undefined);
          }
        });
      }
    });
  }

  /** One DNS-over-TCP lookup against a single resolver, undefined on failure. */
  private async queryOneResolver(dialer: Dialer, server: string,
                                  query: Uint8Array): Promise<Uint8Array | undefined> {
    let stream: Stream | undefined = undefined;
    try {
      stream = await dialer.dial(server, 53);
      // DNS over TCP is length prefixed with a 16 bit big endian field.
      const framed = new Uint8Array(query.length + 2);
      framed[0] = (query.length >> 8) & 0xFF;
      framed[1] = query.length & 0xFF;
      framed.set(query, 2);
      await stream.write(framed);
      // One deadline for both reads: the browser gives a lookup about five
      // seconds in total, so spending it twice on two halves of one answer would
      // already be too late.
      const deadline = Date.now() + DNS_QUERY_TIMEOUT;
      const header = await stream.readExactly(2, DNS_QUERY_TIMEOUT);
      const length = (header[0] << 8) | header[1];
      if (length < 12 || length > 4096) {
        throw new Error(`implausible answer length ${length}`);
      }
      const answer = await stream.readExactly(length, Math.max(1, deadline - Date.now()));
      hilog.info(DOMAIN, TAG, 'tunnelled dns via %{public}s: %{public}d bytes, %{public}s',
        server, answer.length, dnsAnswerAddresses(answer).join(','));
      return answer;
    } catch (e) {
      const reason = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      hilog.warn(DOMAIN, TAG, 'tunnelled dns via %{public}s failed: %{public}s', server, reason);
      return undefined;
    } finally {
      if (stream !== undefined) {
        await stream.close().catch(() => {});
      }
    }
  }

  /**
   * Send a DNS query through the Hysteria2 QUIC datagram channel.
   *
   * Hysteria2 is the only transport here that carries UDP, and the servers behind
   * the nodes block outbound TCP 53, so plain DNS-over-TCP through a node times
   * out. A QUIC datagram to a public resolver does work (verified end to end), and
   * the reply comes back on the same channel; the existing reply pump routes it to
   * the client by Session ID, so all this has to do is register that mapping.
   */
  private async resolveViaHy2Datagram(key: ConnectionKey, query: Uint8Array, cacheKey: string): Promise<boolean> {
    try {
      const udp = await this.ensureHy2Udp();
      const asked = dnsQuestionKey(query);
      if (asked.length === 0) {
        // No parseable question: no way to tell the answer apart from any other
        // lookup's answer, so leave this one to the TCP path.
        return false;
      }
      for (const server of TUNNEL_DNS_SERVERS) {
        const session = await udp.send(server, 53, query);
        if (session > 0) {
          this.hy2Sessions.set(session, key);
          this.dnsPendingSessions.set(cacheKey, session);
          this.dnsPendingQuestions.set(asked, new PendingDns(key, query));
          hilog.info(DOMAIN, TAG, 'dns %{public}d bytes via hy2 datagram to %{public}s, session=%{public}d',
            query.length, server, session);
          return true;
        }
      }
    } catch (e) {
      const reason = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      hilog.warn(DOMAIN, TAG, 'dns via hy2 datagram failed: %{public}s', reason);
      this.noteDnsTunnelFailure();
    }
    return false;
  }

  /**
   * Relay one datagram over the physical network and feed replies back into the
   * TUN. One socket is kept per flow: QUIC sends many datagrams over the same
   * 4-tuple, and a fresh socket per packet would drop every reply that arrived
   * after its query had already returned.
   */
  private forwardUdp(key: ConnectionKey, payload: Uint8Array, raw: Uint8Array): void {
    const id = keyOf(key);
    const existing = this.udpFlows.get(id);
    if (existing !== undefined) {
      existing.lastActiveAt = Date.now();
      this.sendUdp(existing, payload);
      return;
    }
    const flow = new UdpFlow(key);
    this.udpFlows.set(id, flow);
    this.openUdpFlow(flow, payload, raw);
  }

  private async openUdpFlow(flow: UdpFlow, payload: Uint8Array, raw: Uint8Array): Promise<void> {
    const id = keyOf(flow.key);
    let udp: socket.UDPSocket | undefined = undefined;
    try {
      udp = socket.constructUDPSocketInstance();
      await udp.bind({ address: '0.0.0.0', family: 1, port: 0 });
      if (this.protect !== undefined) {
        // Same reason as for the TCP transports: an unprotected socket would have
        // its own packets captured by the TUN and loop back into this function.
        const fd = await udp.getSocketFd();
        if (fd >= 0) {
          await this.protect(fd);
        }
      }
      const socketInUse = udp;
      socketInUse.on('message', (info: socket.SocketMessageInfo) => {
        const reply = new Uint8Array(info.message);
        // DIAG: confirms replies actually come back on the relayed socket.
        if (flow.replies < 8) {
          flow.replies++;
          hilog.info(DOMAIN, TAG, 'udp reply %{public}d bytes from %{public}s:%{public}d',
            reply.length, flow.key.dstAddress, flow.key.dstPort);
          if (flow.key.dstPort === 53) {
            hilog.info(DOMAIN, TAG, 'dns reply in %{public}d bytes head [%{public}s]',
              reply.length, hexPrefix(reply, 14));
          }
        }
        this.listener.onTraffic(reply.length, false);
        this.writeUdp(flow.key, reply);
      });
      // The flow may have been swept while bind/protect were in flight.
      if (this.udpFlows.get(id) !== flow) {
        await socketInUse.close();
        return;
      }
      flow.socket = socketInUse;
      flow.ready = true;
      this.sendUdp(flow, payload);
    } catch (e) {
      const reason = e instanceof Error ? `${e.name}: ${e.message}` : JSON.stringify(e);
      hilog.warn(DOMAIN, TAG, 'udp %{public}s:%{public}d failed: %{public}s',
        flow.key.dstAddress, flow.key.dstPort, reason);
      this.udpFlows.delete(id);
      if (udp !== undefined) {
        udp.close().catch((e: Error) => {
          hilog.debug(DOMAIN, TAG, 'udp socket close failed: %{public}s', JSON.stringify(e));
        });
      }
      // Tell the client instead of letting it wait out its timeout.
      this.writeIcmpUnreachable(flow.key, raw);
    }
  }

  private sendUdp(flow: UdpFlow, payload: Uint8Array): void {
    const udp = flow.socket;
    if (udp === undefined || !flow.ready) {
      return;
    }
    if (flow.key.dstPort === 53) {
      // DIAG: the browser reports "failed to parse dns", so record exactly what
      // went out and what came back; the transaction ID and question must match.
      hilog.info(DOMAIN, TAG, 'dns query out %{public}d bytes head [%{public}s]',
        payload.length, hexPrefix(payload, 14));
    }
    udp.send({
      data: payload.buffer as ArrayBuffer,
      address: { address: flow.key.dstAddress, family: 1, port: flow.key.dstPort }
    }).catch((e: Error) => {
      hilog.debug(DOMAIN, TAG, 'udp send failed: %{public}s', JSON.stringify(e));
    });
  }

  /** Answer a datagram we cannot carry with an ICMP port-unreachable. */
  private writeIcmpUnreachable(key: ConnectionKey, offending: Uint8Array): void {
    if (this.fd < 0) {
      return;
    }
    const packet = buildIcmpPortUnreachable(key.dstAddress, key.srcAddress, offending);
    try {
      fileIo.writeSync(this.fd, packet.buffer);
    } catch (e) {
      hilog.debug(DOMAIN, TAG, 'tun write failed: %{public}s', JSON.stringify(e));
    }
  }

  /** Write a TCP segment back into the TUN addressed to the client. */
  private writeTcp(key: ConnectionKey, seq: number, ack: number, flags: number, payload: Uint8Array): void {
    if (this.fd < 0) {
      return;
    }
    // Responses travel from the original destination back to the original source.
    const packet = buildTcpPacket(
      key.dstAddress, key.srcAddress, key.dstPort, key.srcPort,
      seq, ack, flags, payload
    );
    try {
      fileIo.writeSync(this.fd, packet.buffer);
    } catch (e) {
      hilog.debug(DOMAIN, TAG, 'tun write failed: %{public}s', JSON.stringify(e));
    }
  }

  private writeUdp(key: ConnectionKey, payload: Uint8Array): void {
    if (this.fd < 0) {
      return;
    }
    const packet = buildUdpPacket(key.dstAddress, key.srcAddress, key.dstPort, key.srcPort, payload);
    if (key.dstPort === 53) {
      // DIAG: the packet as the client will see it, header included.
      hilog.info(DOMAIN, TAG, 'dns reply written %{public}d bytes to %{public}s head [%{public}s]',
        packet.length, key.srcAddress, hexPrefix(packet, 42));
    }
    try {
      fileIo.writeSync(this.fd, packet.buffer);
    } catch (e) {
      hilog.debug(DOMAIN, TAG, 'tun write failed: %{public}s', JSON.stringify(e));
    }
  }

  /** Release one relayed datagram flow and its socket. */
  private closeUdpFlow(flow: UdpFlow): void {
    flow.ready = false;
    if (flow.tunnelled) {
      // The QUIC connection stays; only this flow's Session ID is dropped, which
      // lets the server expire its own binding for that target.
      if (flow.session !== 0) {
        this.hy2Sessions.delete(flow.session);
        const udp = flow.hy2;
        if (udp !== undefined) {
          udp.closeSession(flow.session);
        }
        flow.session = 0;
      }
      flow.hy2 = undefined;
      return;
    }
    const udp = flow.socket;
    flow.socket = undefined;
    if (udp !== undefined) {
      udp.close().catch((e: Error) => {
        hilog.debug(DOMAIN, TAG, 'udp socket close failed: %{public}s', JSON.stringify(e));
      });
    }
  }

  /** Drop connections that have gone quiet for too long. */
  private sweeper(): void {
    const timer = setInterval(() => {
      if (!this.running) {
        clearInterval(timer);
        return;
      }
      const now = Date.now();
      const idle: TcpConnection[] = [];
      this.connections.forEach((connection: TcpConnection) => {
        if (now - connection.lastActiveAt > IDLE_TIMEOUT) {
          idle.push(connection);
        }
      });
      for (const connection of idle) {
        this.closeConnection(connection);
      }
      const idleFlows: UdpFlow[] = [];
      this.udpFlows.forEach((flow: UdpFlow) => {
        if (now - flow.lastActiveAt > UDP_IDLE_TIMEOUT) {
          idleFlows.push(flow);
        }
      });
      for (const flow of idleFlows) {
        this.udpFlows.delete(keyOf(flow.key));
        this.closeUdpFlow(flow);
      }
    }, 30000);
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });
}

/** One cached DNS answer, keyed by the question so the query ID can be rewritten. */
class DnsCacheEntry {
  answer: Uint8Array = new Uint8Array(0);
  at: number = 0;

  constructor(answer: Uint8Array, at: number) {
    this.answer = answer;
    this.at = at;
  }
}

/**
 * A DNS lookup riding a QUIC datagram, remembered by its question.
 *
 * The query is kept because the answer's transaction ID has to be rewritten to
 * the one the client chose before the bytes can go back into the TUN.
 */
class PendingDns {
  key: ConnectionKey;
  query: Uint8Array;
  at: number = 0;

  constructor(key: ConnectionKey, query: Uint8Array) {
    this.key = key;
    this.query = query;
    this.at = Date.now();
  }
}

/**
 * The question section of a DNS message, hex encoded.
 *
 * An answer repeats the question verbatim (RFC 1035 4.1.2), so this is the one
 * part of the message that identifies *which* lookup a reply belongs to. The
 * transaction ID cannot serve that purpose: the native datagram layer keys its
 * sessions by destination address, so several lookups to one resolver share an
 * ID and replies would be handed to whichever flow registered last.
 */
function dnsQuestionKey(message: Uint8Array): string {
  const end = dnsQuestionEnd(message);
  if (end < 0) {
    return '';
  }
  let out = '';
  for (let i = 12; i < end; i++) {
    const byte = message[i].toString(16);
    out += byte.length === 1 ? `0${byte}` : byte;
  }
  return out;
}

/**
 * Cache key for a DNS message: everything but the 16 bit transaction ID, so the
 * same question asked again (with a fresh ID) still hits the cache.
 */
function dnsCacheKey(message: Uint8Array): string {
  let out = '';
  for (let i = 2; i < message.length; i++) {
    const byte = message[i].toString(16);
    out += byte.length === 1 ? `0${byte}` : byte;
  }
  return out;
}

/** Copy an answer and rewrite its transaction ID to the one the client used. */
function dnsWithId(answer: Uint8Array, query: Uint8Array): Uint8Array {
  const copy = answer.slice();
  if (copy.length >= 2 && query.length >= 2) {
    copy[0] = query[0];
    copy[1] = query[1];
  }
  return copy;
}

/**
 * A SERVFAIL reply carrying the client's own question and nothing else.
 *
 * Handing the client an error is the point. The alternative - answering from the
 * configured resolver - produced poisoned addresses that the browser then cached
 * and dialled for the lifetime of the record. A SERVFAIL costs one retransmit, by
 * which time the tunnelled answer has usually landed in dnsCache, and it never
 * teaches the client a wrong address.
 *
 * Truncating at the end of the question also drops any OPT record the client sent;
 * that is legal for an error reply and keeps this from having to re-serialise one.
 */
function dnsServfail(query: Uint8Array): Uint8Array {
  const questionEnd = dnsQuestionEnd(query);
  if (questionEnd < 0 || query.length < 12) {
    // Malformed beyond repair: echo the first 12 bytes so the client at least sees
    // a message with its transaction ID and an error rcode.
    const fallback = new Uint8Array(12);
    fallback.set(query.subarray(0, Math.min(query.length, 12)));
    fallback[2] = 0x80;
    fallback[3] = 0x02;
    return fallback;
  }
  const reply = query.slice(0, questionEnd);
  // QR = 1, keep the client's opcode and RD bit, clear AA/TC.
  reply[2] = (query[2] & 0x79) | 0x80;
  // RA = 1 (we are a recursive resolver from the client's point of view), rcode = 2.
  reply[3] = 0x82;
  reply[6] = 0;
  reply[7] = 0;
  reply[8] = 0;
  reply[9] = 0;
  reply[10] = 0;
  reply[11] = 0;
  return reply;
}

/** QTYPE of the first question, or 0 when the message is malformed. */
function dnsQuestionType(message: Uint8Array): number {
  const end = dnsQuestionEnd(message);
  if (end < 0) {
    return 0;
  }
  // QTYPE sits immediately before QCLASS, so it is the last four bytes' first pair.
  return (message[end - 4] << 8) | message[end - 3];
}

/**
 * A NOERROR reply with an empty answer section.
 *
 * Used for AAAA: the tunnel carries IPv4 only, so saying "there is no AAAA record"
 * is the truth, and it makes the client fall back to the A record instead of
 * dialling an IPv6 address the tun cannot route.
 */
function dnsEmptyAnswer(query: Uint8Array): Uint8Array {
  const questionEnd = dnsQuestionEnd(query);
  if (questionEnd < 0 || query.length < 12) {
    const fallback = new Uint8Array(12);
    fallback.set(query.subarray(0, Math.min(query.length, 12)));
    fallback[2] = 0x80;
    fallback[3] = 0x00;
    return fallback;
  }
  const reply = query.slice(0, questionEnd);
  // QR = 1, keep opcode and RD, clear AA/TC, rcode 0 (NOERROR).
  reply[2] = (query[2] & 0x79) | 0x80;
  reply[3] = 0x80;
  reply[6] = 0;
  reply[7] = 0;
  reply[8] = 0;
  reply[9] = 0;
  reply[10] = 0;
  reply[11] = 0;
  return reply;
}

/** Offset just past the question section, or -1 when the message is malformed. */
function dnsQuestionEnd(message: Uint8Array): number {
  if (message.length < 12) {
    return -1;
  }
  let offset = 12;
  while (offset < message.length) {
    const labels = message[offset];
    if (labels === 0) {
      offset += 1;
      // QTYPE and QCLASS follow the root label.
      return offset + 4 <= message.length ? offset + 4 : -1;
    }
    if ((labels & 0xC0) !== 0) {
      // A compression pointer cannot legally appear in the question, and one here
      // means we mis-parsed; bail out rather than loop.
      return -1;
    }
    offset += 1 + labels;
  }
  return -1;
}

/**
 * The name being asked about, lowercased, or an empty string.
 *
 * Only the first question is read: every query this app sees has exactly one, and
 * a longer question section would be a malformed message anyway.
 */
function dnsQuestionName(message: Uint8Array): string {
  if (message.length < 13) {
    return '';
  }
  let offset = 12;
  let name = '';
  while (offset < message.length) {
    const labels = message[offset];
    if (labels === 0) {
      return name;
    }
    if ((labels & 0xC0) !== 0 || offset + 1 + labels > message.length) {
      return '';
    }
    if (name.length > 0) {
      name += '.';
    }
    for (let i = 0; i < labels; i++) {
      name += String.fromCharCode(message[offset + 1 + i]);
    }
    offset += 1 + labels;
  }
  return '';
}

/**
 * The IPv4 addresses in the answer section. Used to decide whether a locally
 * obtained answer is trustworthy: a poisoned reply points somewhere outside the
 * domestic table, which is exactly what we must not hand to the browser.
 */
function dnsAnswerAddresses(message: Uint8Array): string[] {
  const addresses: string[] = [];
  const questionEnd = dnsQuestionEnd(message);
  if (questionEnd < 0 || message.length < 12) {
    return addresses;
  }
  const total = (message[6] << 8) | message[7];
  let offset = questionEnd;
  for (let index = 0; index < total; index++) {
    // NAME: either a compression pointer or a sequence of labels.
    while (offset < message.length) {
      const labels = message[offset];
      if (labels === 0) {
        offset += 1;
        break;
      }
      if ((labels & 0xC0) === 0xC0) {
        offset += 2;
        break;
      }
      offset += 1 + labels;
    }
    if (offset + 10 > message.length) {
      return addresses;
    }
    const type = (message[offset] << 8) | message[offset + 1];
    const length = (message[offset + 8] << 8) | message[offset + 9];
    offset += 10;
    if (offset + length > message.length) {
      return addresses;
    }
    if (type === 1 && length === 4) {
      addresses.push(`${message[offset]}.${message[offset + 1]}.${message[offset + 2]}.${message[offset + 3]}`);
    }
    offset += length;
  }
  return addresses;
}
