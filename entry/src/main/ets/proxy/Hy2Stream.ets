/*
 * Hy2Stream — a proxied TCP connection carried over Hysteria2 (QUIC + HTTP/3).
 *
 * Hysteria2 multiplexes every proxied TCP connection onto ONE QUIC connection:
 * each target is a fresh bidirectional stream on the shared connection. Creating
 * a QUIC connection per dial (which is what this file used to do) meant one
 * handshake + one POST /auth + one poll thread + one UDP socket per TCP flow —
 * with a browser open that is dozens of connections per second, and the resulting
 * hilog storm got the VPN process frozen by the resource scheduler.
 *
 * So connections are pooled per endpoint and reference counted:
 *   acquire()  -> reuse the pooled QUIC connection, or create+auth a new one
 *   release()  -> drop the reference; the last one closes the QUIC connection
 *
 * Native flow for a new connection:
 *   native.hy2Create(host, port, sni, password) -> handle
 *   native.hy2SocketFd(handle) -> fd  (ArkTS protect(fd) BEFORE connect)
 *   await native.hy2Connect(handle, timeout)   QUIC handshake + POST /auth (233)
 * and per stream:
 *   await native.hy2OpenStream(handle, targetHost, targetPort) -> stream
 *   native.hy2Write / hy2Read ... hy2CloseStream
 *
 * All Hysteria2 framing lives in native code: the TCPRequest/TCPResponse
 * exchange happens inside hy2OpenStream, so after it returns this object is a
 * plain byte pipe to the requested TCP target.
 */
import { hilog } from '@kit.PerformanceAnalysisKit';
import { Stream } from './Stream';
import realityNative from 'libfqreality.so';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-hy2';

/** The subset of the native hy2 exports this class uses. */
interface Hy2Native {
  hy2Create(host: string, port: number, sni: string, password: string): number;
  hy2SocketFd(handle: number): number;
  hy2Connect(handle: number, timeoutMs: number): Promise<void>;
  hy2OpenStream(handle: number, host: string, port: number): Promise<number>;
  hy2Write(handle: number, stream: number, data: ArrayBuffer): Promise<number>;
  hy2Read(handle: number, stream: number, capacity: number, timeoutMs: number): Promise<ArrayBuffer>;
  hy2CloseStream(handle: number, stream: number): Promise<void>;
  hy2StreamEof(handle: number, stream: number): Promise<number>;
  hy2Close(handle: number): Promise<void>;
  hy2State(handle: number): number;
  hy2GetLastError(): string;
  hy2UdpSend(handle: number, host: string, port: number, data: ArrayBuffer): Promise<number>;
  hy2UdpRecv(handle: number, capacity: number, timeoutMs: number): Promise<Hy2UdpDatagram>;
  hy2UdpClose(handle: number, session: number): void;
}

/** One datagram handed back by hy2UdpRecv; an empty `data` means idle timeout. */
interface Hy2UdpDatagram {
  session: number;
  data: ArrayBuffer;
}

const native: Hy2Native = realityNative as Hy2Native;

/** Where to connect (the Hysteria2 server) and what to reach through it. */
export interface Hy2ConnectOptions {
  host: string;
  port: number;
  sni: string;
  password: string;
  targetHost: string;
  targetPort: number;
}

/** A pooled QUIC connection to one Hysteria2 server. */
class Hy2Connection {
  key: string;
  handle: number;
  refs: number = 0;
  dead: boolean = false;

  constructor(key: string, handle: number) {
    this.key = key;
    this.handle = handle;
  }
}

/** endpoint key: two dials to the same server share one QUIC connection */
function endpointKey(options: Hy2ConnectOptions): string {
  return `${options.host}:${options.port}|${options.sni}|${options.password}`;
}

/*
 * The native state constant that means "handshake done, usable". Anything else
 * (IDLE/CONNECTING/CLOSED) means the pooled handle must not be reused: a server
 * that closed an idle connection leaves it CLOSED while our pool still holds it,
 * and every later dial would then fail inside hy2OpenStream instead of simply
 * handshaking again.
 */
const HY2_STATE_READY: number = 2;

/** True when the pooled connection can still carry new streams. */
function isAlive(conn: Hy2Connection): boolean {
  if (conn.dead) return false;
  const state = native.hy2State(conn.handle);
  if (state !== HY2_STATE_READY) {
    hilog.warn(DOMAIN, TAG, 'hy2 connection handle=%{public}d is state=%{public}d, dropping it',
      conn.handle, state);
    conn.dead = true;
    return false;
  }
  return true;
}

/*
 * Promise-valued so that concurrent dials to the same endpoint wait for the one
 * in-flight handshake instead of racing to create several connections.
 */
const connections: Map<string, Promise<Hy2Connection>> = new Map<string, Promise<Hy2Connection>>();

/*
 * The connection each key currently resolves to. release() compares identities
 * against this map: a stream belonging to a connection that has already been
 * replaced (the endpoint moved to another address, or the old one died) must not
 * evict the replacement.
 */
const liveConnections: Map<string, Hy2Connection> = new Map<string, Hy2Connection>();

async function openConnection(
  options: Hy2ConnectOptions,
  protect: ((fd: number) => Promise<void>) | undefined,
  timeoutMs: number
): Promise<Hy2Connection> {
  hilog.info(DOMAIN, TAG, 'hy2Create(%{public}s:%{public}d sni=%{public}s)',
    options.host, options.port, options.sni);
  const h = native.hy2Create(options.host, options.port, options.sni, options.password);
  if (h < 0) {
    const err = native.hy2GetLastError();
    hilog.error(DOMAIN, TAG, 'hy2Create failed handle=%{public}d err=%{public}s', h, err);
    throw new Error(`hy2Create: ${err}`);
  }

  // ArkTS must protect BEFORE the QUIC handshake starts, otherwise the QUIC
  // datagrams are captured by our own TUN and the handshake never leaves.
  const fd = native.hy2SocketFd(h);
  hilog.info(DOMAIN, TAG, 'hy2SocketFd(%{public}d) returned %{public}d, protect=%{public}s',
    h, fd, protect === undefined ? 'none' : 'installed');
  if (protect !== undefined && fd >= 0) {
    try {
      await protect(fd);
      hilog.info(DOMAIN, TAG, 'hy2 protect(%{public}d) succeeded', fd);
    } catch (e) {
      hilog.warn(DOMAIN, TAG, 'hy2 protect failed: %{public}s', String(e));
    }
  }

  // Blocks until the QUIC handshake AND POST /auth (233 HyOK) are done.
  hilog.info(DOMAIN, TAG, 'hy2Connect(%{public}d, timeoutMs=%{public}d) ...', h, timeoutMs);
  await native.hy2Connect(h, timeoutMs);
  hilog.info(DOMAIN, TAG, 'hy2Connect(%{public}d) ready', h);
  return new Hy2Connection(endpointKey(options), h);
}

/**
 * Drop a dead connection from the pool. Its native handle is closed only once no
 * stream references it any more, otherwise the streams still holding a reference
 * would read from a freed handle.
 */
function evict(conn: Hy2Connection): void {
  connections.delete(conn.key);
  if (liveConnections.get(conn.key) === conn) liveConnections.delete(conn.key);
  if (conn.refs <= 0) {
    native.hy2Close(conn.handle).catch((_e: Object) => { /* ignore */ });
  }
}

/** Reuse the pooled connection for this endpoint, or handshake a new one. */
async function acquire(
  options: Hy2ConnectOptions,
  protect: ((fd: number) => Promise<void>) | undefined,
  timeoutMs: number,
  fresh: boolean
): Promise<Hy2Connection> {
  const key = endpointKey(options);
  const pending = fresh ? undefined : connections.get(key);
  if (pending !== undefined) {
    try {
      const conn = await pending;
      if (isAlive(conn)) {
        conn.refs++;
        hilog.info(DOMAIN, TAG, 'hy2 reusing connection handle=%{public}d refs=%{public}d',
          conn.handle, conn.refs);
        return conn;
      }
      evict(conn);
    } catch (e) {
      connections.delete(key);
      hilog.warn(DOMAIN, TAG, 'pooled hy2 connection failed, dialling again: %{public}s', String(e));
    }
  }
  const created = openConnection(options, protect, timeoutMs);
  connections.set(key, created);
  try {
    const conn = await created;
    conn.refs++;
    liveConnections.set(key, conn);
    return conn;
  } catch (e) {
    connections.delete(key);
    throw e as Error;
  }
}

/** Drop a reference; the last holder closes the QUIC connection. */
function release(conn: Hy2Connection): void {
  conn.refs--;
  if (conn.refs > 0) {
    hilog.info(DOMAIN, TAG, 'hy2 connection handle=%{public}d still used by %{public}d stream(s)',
      conn.handle, conn.refs);
    return;
  }
  // Only tear down the pool entry if this connection is still the live one for
  // its key; a replacement may already have taken its place.
  if (liveConnections.get(conn.key) === conn) {
    liveConnections.delete(conn.key);
    connections.delete(conn.key);
  }
  hilog.info(DOMAIN, TAG, 'hy2 connection handle=%{public}d idle, closing', conn.handle);
  native.hy2Close(conn.handle).catch((_e: Object) => { /* already gone */ });
}

export class Hy2Stream extends Stream {
  private conn: Hy2Connection;
  private stream: number;

  private static pending: Hy2Stream[] = [];

  constructor(conn: Hy2Connection, stream: number) {
    super();
    this.conn = conn;
    this.stream = stream;
  }

  // static connect — full QUIC handshake flow (pooled per endpoint)
  static async connect(
    options: Hy2ConnectOptions,
    protect: ((fd: number) => Promise<void>) | undefined,
    timeoutMs: number = 15000,
    fresh: boolean = false
  ): Promise<Hy2Stream> {
    const conn = await acquire(options, protect, timeoutMs, fresh);

    // Sends the TCPRequest frame and waits for the proxy's TCPResponse.
    // The native side rejects with hy2GetLastError() when the proxy refuses.
    let s = -1;
    try {
      s = await native.hy2OpenStream(conn.handle, options.targetHost, options.targetPort);
    } catch (e) {
      const err = e instanceof Error ? e.message : String(e);
      hilog.error(DOMAIN, TAG, 'hy2OpenStream(%{public}s:%{public}d) failed err=%{public}s',
        options.targetHost, options.targetPort, err);
      // A failed open leaves the connection in an unknown state, so never hand
      // it to the next dial: the server may have closed it, in which case every
      // later stream would fail the same way until the app is restarted.
      conn.dead = true;
      evict(conn);
      release(conn);
      throw new Error(`hy2OpenStream ${options.targetHost}:${options.targetPort}: ${err}`);
    }
    if (s < 0) {
      const err = native.hy2GetLastError();
      hilog.error(DOMAIN, TAG, 'hy2OpenStream(%{public}s:%{public}d) returned %{public}d err=%{public}s',
        options.targetHost, options.targetPort, s, err);
      conn.dead = true;
      evict(conn);
      release(conn);
      throw new Error(`hy2OpenStream: ${err}`);
    }
    hilog.info(DOMAIN, TAG, 'hy2 stream %{public}d opened to %{public}s:%{public}d on handle %{public}d',
      s, options.targetHost, options.targetPort, conn.handle);
    const stream = new Hy2Stream(conn, s);
    Hy2Stream.pending.push(stream);
    return stream;
  }

  static closeAll(): void {
    for (const s of Hy2Stream.pending) {
      // hy2CloseStream/hy2Close are async work; the promises are intentionally
      // not awaited because closeAll is called from synchronous teardown paths.
      native.hy2CloseStream(s.conn.handle, s.stream).catch((_e: Object) => { /* ignore */ });
      native.hy2Close(s.conn.handle).catch((_e: Object) => { /* ignore */ });
    }
    Hy2Stream.pending = [];
    connections.clear();
    liveConnections.clear();
  }

  // Stream interface — write
  async write(data: Uint8Array): Promise<void> {
    if (this.closed) throw new Error('hy2 stream closed');
    const copy = data.slice();
    try {
      await native.hy2Write(this.conn.handle, this.stream, copy.buffer as ArrayBuffer);
    } catch (e) {
      // Same reasoning as readSome: a write that fails on the native side means
      // the connection is no longer usable, so keep it out of the pool.
      this.conn.dead = true;
      this.closed = true;
      hilog.warn(DOMAIN, TAG, 'hy2 write failed, dropping connection handle=%{public}d: %{public}s',
        this.conn.handle, String(e));
      throw e as Error;
    }
  }

  // Stream interface — read up to capacity bytes, blocking up to timeoutMs
  async readSome(capacity: number, timeoutMs: number = 30000): Promise<Uint8Array> {
    if (this.closed) return new Uint8Array(0);
    let buf: ArrayBuffer;
    try {
      buf = await native.hy2Read(this.conn.handle, this.stream, capacity, timeoutMs);
    } catch (e) {
      // A read error means the stream or the QUIC connection is gone. Mark it so
      // the pool does not hand a dead connection to the next dial.
      this.conn.dead = true;
      this.closed = true;
      hilog.warn(DOMAIN, TAG, 'hy2 read failed, dropping connection handle=%{public}d: %{public}s',
        this.conn.handle, String(e));
      return new Uint8Array(0);
    }
    if (buf === undefined || buf.byteLength === 0) {
      // An empty read is normally just "nothing buffered yet": the relay polls
      // with a zero timeout and sleeps on the ArkTS side. Reporting that as EOF
      // made the relay FIN every idle flow a few milliseconds after it started,
      // so ask the native side whether the peer really finished the stream.
      if (await this.peerFinished()) {
        this.closed = true;
      }
      return new Uint8Array(0);
    }
    return new Uint8Array(buf);
  }

  // True once the peer has finished (or reset) this stream. Any failure to ask
  // is treated as "not finished" so a transient native hiccup cannot tear down a
  // healthy connection.
  private async peerFinished(): Promise<boolean> {
    try {
      const eof = await native.hy2StreamEof(this.conn.handle, this.stream);
      return eof !== 0;
    } catch (_e) {
      return false;
    }
  }

  // Stream.peerClosed drives the relay's FIN decision, so it must reflect the
  // peer's FIN rather than "this object was closed at some point".
  get peerClosed(): boolean {
    return this.closed;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      // Only the stream is torn down here: the QUIC connection stays pooled and
      // keeps serving the other proxied flows that share it.
      await native.hy2CloseStream(this.conn.handle, this.stream);
    } catch (_e) { /* native may already be closed */ }
    release(this.conn);
    const idx = Hy2Stream.pending.indexOf(this);
    if (idx >= 0) Hy2Stream.pending.splice(idx, 1);
  }
}

/*
 * Hysteria2 UDP relay.
 *
 * UDP has no stream: the native layer assigns a Session ID per target address
 * and puts it in every UDPMessage datagram, so replies come back tagged with the
 * ID of the flow that caused them. This class owns that mapping and exposes it
 * as send()/recv(), which TunRelay drives from its UDP flows.
 *
 * All datagrams for one proxy endpoint share the pooled QUIC connection, exactly
 * like TCP streams do — a QUIC connection is a single UDP socket to the server,
 * so creating one per UDP flow would defeat the whole point of the pool.
 */
export class Hy2UdpSocket {
  private conn: Hy2Connection;
  private sessions: Map<number, ConnectionKeyLite> = new Map<number, ConnectionKeyLite>();
  private closed: boolean = false;
  /** Set once the QUIC connection fails; further recv() calls return immediately. */
  private dead: boolean = false;

  constructor(conn: Hy2Connection) {
    this.conn = conn;
  }

  /** Acquires (or handshakes) the pooled QUIC connection for this endpoint. */
  static async open(
    options: Hy2ConnectOptions,
    protect: ((fd: number) => Promise<void>) | undefined,
    timeoutMs: number = 15000,
    fresh: boolean = false
  ): Promise<Hy2UdpSocket> {
    const conn = await acquire(options, protect, timeoutMs, fresh);
    hilog.info(DOMAIN, TAG, 'hy2 udp socket ready on handle %{public}d', conn.handle);
    return new Hy2UdpSocket(conn);
  }

  /**
   * Sends one datagram to `host:port` through the proxy.
   * Returns the native Session ID so the caller can match later replies.
   */
  async send(host: string, port: number, payload: Uint8Array): Promise<number> {
    if (this.closed || this.dead) throw new Error('hy2 udp socket closed');
    const copy = payload.slice();
    const session = await native.hy2UdpSend(this.conn.handle, host, port, copy.buffer as ArrayBuffer);
    if (session < 0) {
      // A refused send means the native connection can no longer carry
      // datagrams; evict it so the next tunnelUdp() handshakes again.
      this.dead = true;
      this.conn.dead = true;
      evict(this.conn);
      throw new Error(`hy2UdpSend ${host}:${port}: ${native.hy2GetLastError()}`);
    }
    this.sessions.set(session, { host: host, port: port });
    return session;
  }

  /**
   * Waits up to timeoutMs for one reply. Returns undefined when nothing arrived
   * (idle poll, not an error) so the caller can loop without treating it as a
   * failure the way a rejected promise would.
   */
  async recv(capacity: number, timeoutMs: number): Promise<Hy2UdpReply | undefined> {
    if (this.closed || this.dead) return undefined;
    let packet: Hy2UdpDatagram;
    try {
      packet = await native.hy2UdpRecv(this.conn.handle, capacity, timeoutMs);
    } catch (e) {
      // The QUIC connection is gone. Mark the channel dead so the reader loop
      // stops instead of re-polling a handle that will never produce anything:
      // an immediate -1 here used to spin the loop thousands of times a second.
      this.dead = true;
      this.conn.dead = true;
      evict(this.conn);
      hilog.warn(DOMAIN, TAG, 'hy2UdpRecv failed, dropping connection: %{public}s', String(e));
      return undefined;
    }
    if (packet === undefined || packet.data.byteLength === 0) return undefined;
    const target = this.sessions.get(packet.session);
    const reply = new Hy2UdpReply();
    reply.session = packet.session;
    reply.host = target !== undefined ? target.host : '';
    reply.port = target !== undefined ? target.port : 0;
    reply.data = new Uint8Array(packet.data);
    return reply;
  }

  /** True once the underlying QUIC connection has failed; the channel is unusable. */
  isDead(): boolean {
    return this.dead || this.closed;
  }

  /** Drops one session slot; the proxy expires its own binding. */
  closeSession(session: number): void {
    this.sessions.delete(session);
    try {
      native.hy2UdpClose(this.conn.handle, session);
    } catch (_e) { /* native may already be gone */ }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const session of this.sessions.keys()) {
      try {
        native.hy2UdpClose(this.conn.handle, session);
      } catch (_e) { /* ignore */ }
    }
    this.sessions.clear();
    release(this.conn);
  }
}

/** A datagram handed back by Hy2UdpSocket.recv(), tagged with its origin. */
export class Hy2UdpReply {
  session: number = 0;
  host: string = '';
  port: number = 0;
  data: Uint8Array = new Uint8Array(0);
}

/** The address pair a session was created for. */
interface ConnectionKeyLite {
  host: string;
  port: number;
}
