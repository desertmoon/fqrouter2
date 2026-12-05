/**
 * REALITY transport.
 *
 * Xray's REALITY authenticates a client by hiding an encrypted session id inside a
 * TLS 1.3 ClientHello, which means the handshake cannot go through the platform TLS
 * stack: the session id has to be rewritten after the message is built but before it
 * is hashed. That hook only exists in the native picotls build, so the whole
 * connection lives behind `libfqreality.so` and this class is a thin promise wrapper
 * that presents the same `Stream` surface as the ArkTS transports.
 */
import { hilog } from '@kit.PerformanceAnalysisKit';
import { Stream } from './Stream';
// hvigor packages entry/libs/<abi>/*.so automatically, so this resolves to
// libfqreality.so without any build-profile change.
import realityNative from 'libfqreality.so';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-reality';

/** The subset of the native module this app uses. */
interface RealityNative {
  create(
    host: string,
    port: number,
    serverName: string,
    publicKey: string,
    shortId: string,
    flow?: string,
    uuid?: string
  ): number;

  beginVision(handle: number): Promise<void>;

  openSocket(handle: number): Promise<number>;

  handshake(handle: number, timeoutMs: number): Promise<void>;

  read(handle: number, capacity: number, timeoutMs: number): Promise<ArrayBuffer>;

  write(handle: number, data: ArrayBuffer): Promise<number>;

  close(handle: number): Promise<void>;

  socketFd(handle: number): number;

  eof(handle: number): number;
}

const native: RealityNative = realityNative as RealityNative;

/** A Stream whose bytes travel through a native REALITY tunnel. */
export class RealityStream extends Stream {
  private handle: number = -1;
  private closedNative: boolean = false;

  private constructor() {
    super();
  }

  /**
   * Open a REALITY tunnel to `host:port`.
   *
   * `protect` is called with the raw socket fd before it is connected: without it
   * the proxy's own packets are captured by the TUN and the tunnel loops.
   */
  static async connect(options: RealityConnectOptions): Promise<RealityStream> {
    const stream = new RealityStream();
    const handle = native.create(
      options.host,
      options.port,
      options.serverName,
      options.publicKey,
      options.shortId,
      options.flow,
      options.uuid
    );
    if (handle < 0) {
      throw new Error('REALITY: native create failed');
    }
    stream.handle = handle;
    // DIAG: pair this with the "handle closed" line to spot native handle leaks.
    hilog.info(DOMAIN, TAG, 'handle %{public}d open for %{public}s:%{public}d',
      handle, options.host, options.port);
    try {
      await native.openSocket(handle);
      const fd = native.socketFd(handle);
      if (fd < 0) {
        throw new Error('REALITY: no socket');
      }
      if (options.protect !== undefined) {
        await options.protect(fd);
      }
      await native.handshake(handle, options.timeoutMs ?? 15000);
      hilog.info(DOMAIN, TAG, 'REALITY tunnel to %{public}s:%{public}d established', options.host, options.port);
      return stream;
    } catch (e) {
      await stream.close();
      throw e instanceof Error ? e : new Error(`REALITY: ${JSON.stringify(e)}`);
    }
  }

  /**
   * Switch the tunnel to XTLS Vision framing. Must be called after the VLESS
   * request header has been written and before the first payload byte: the first
   * Vision block is what hides that header from a passive observer.
   */
  async beginVision(): Promise<void> {
    if (this.closedNative) {
      throw new Error('beginVision on closed REALITY stream');
    }
    await native.beginVision(this.handle);
  }

  async write(data: Uint8Array): Promise<void> {
    if (this.closedNative) {
      throw new Error('write on closed REALITY stream');
    }
    const copy = data.slice();
    const written = await native.write(this.handle, copy.buffer as ArrayBuffer);
    this.sent += written;
  }

  async readSome(maxBytes: number, timeoutMs: number): Promise<Uint8Array> {
    if (this.closedNative) {
      return new Uint8Array(0);
    }
    const buffer = await native.read(this.handle, maxBytes, timeoutMs);
    const chunk = new Uint8Array(buffer);
    this.received += chunk.length;
    return chunk;
  }

  async readExactly(count: number, timeoutMs: number): Promise<Uint8Array> {
    const out = new Uint8Array(count);
    let filled = 0;
    const deadline = Date.now() + timeoutMs;
    while (filled < count) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`read ${count} bytes timed out`);
      }
      const chunk = await this.readSome(count - filled, remaining);
      if (chunk.length === 0) {
        break;
      }
      out.set(chunk, filled);
      filled += chunk.length;
    }
    return filled === count ? out : out.slice(0, filled);
  }

  get isClosed(): boolean {
    return this.closedNative;
  }

  /**
   * Whether the peer already closed the tunnel. A read that returns no bytes only
   * means its timeout expired, so the relay polls with a short timeout and asks
   * this to decide between "nothing yet" and "the flow is over".
   */
  get peerClosed(): boolean {
    if (this.closedNative) {
      return true;
    }
    return native.eof(this.handle) !== 0;
  }

  async close(): Promise<void> {
    if (this.closedNative) {
      return;
    }
    this.closedNative = true;
    if (this.handle >= 0) {
      // DIAG: every open needs a matching close or the 256 slot native table fills up.
      hilog.info(DOMAIN, TAG, 'handle %{public}d closed', this.handle);
      try {
        await native.close(this.handle);
      } catch (e) {
        hilog.debug(DOMAIN, TAG, 'close failed: %{public}s', JSON.stringify(e));
      }
      this.handle = -1;
    }
  }
}

export interface RealityConnectOptions {
  host: string;
  port: number;
  serverName: string;
  publicKey: string;
  shortId: string;
  /** "xtls-rprx-vision" enables Vision framing; omit for plain VLESS. */
  flow?: string;
  /** VLESS user id, required by Vision to frame its first block. */
  uuid?: string;
  timeoutMs?: number;
  /** VpnConnection.protect(), so the socket bypasses the tunnel. */
  protect?: (fd: number) => Promise<void>;
}
