/**
 * VMess (AEAD) transport on top of an ordinary Stream.
 *
 * The protocol itself lives in native code (entry/src/main/cpp/vmess_client.c)
 * because every byte that moves is encrypted and chunked, and doing that through
 * ArkTS promises would put an await between the two halves of one record. This
 * class only owns the ordering: open the carrier (TCP, optionally TLS and
 * WebSocket), write the sealed request header, then translate every read and
 * write through the native session.
 *
 * Nothing here knows about the proxy node's own address -- `targetHost` is the
 * address the *far* side should connect to, exactly like the VLESS request head.
 */

import { hilog } from '@kit.PerformanceAnalysisKit';
import { util } from '@kit.ArkTS';
import { Stream, utf8, fromUtf8 } from './Stream';
import realityNative from 'libfqreality.so';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-vmess';

/** Chunk payloads are capped natively; larger writes are split into several. */
const MAX_CHUNK = 16384;

interface VmessResponseHeaderResult {
  status: number;
  consumed: number;
}

interface VmessChunkResult {
  status: number;
  consumed: number;
  payload?: ArrayBuffer;
}

interface VmessNative {
  vmessCreate(uuid: string): number;
  vmessHeader(handle: number, host: string, port: number): ArrayBuffer;
  vmessEncode(handle: number, data: ArrayBuffer): ArrayBuffer;
  vmessParseResponse(handle: number, data: ArrayBuffer): VmessResponseHeaderResult;
  vmessDecode(handle: number, data: ArrayBuffer): VmessChunkResult;
  vmessFree(handle: number): void;
}

const native: VmessNative = realityNative as VmessNative;

export interface VmessConnectOptions {
  /** Address of the VMess server itself. */
  host: string;
  port: number;
  uuid: string;
  /** Destination the server should dial. */
  targetHost: string;
  targetPort: number;
  /** Wrap the carrier in TLS before anything else. */
  tls: boolean;
  sni: string;
  alpn: string;
  insecure: boolean;
  network: string;
  wsPath: string;
  wsHost: string;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) {
    return b;
  }
  if (b.length === 0) {
    return a;
  }
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function toArrayBuffer(data: Uint8Array): ArrayBuffer {
  return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
}

function splitList(value: string): string[] {
  const out: string[] = [];
  for (const part of value.split(',')) {
    const item = part.trim();
    if (item.length > 0) {
      out.push(item);
    }
  }
  return out;
}

export class VmessStream extends Stream {
  private carrier: Stream;
  private handle: number = -1;
  /** Bytes decrypted but not yet handed to the reader. */
  private plain: Uint8Array = new Uint8Array(0);
  /** Bytes received from the carrier that the decoder could not consume yet. */
  private cipher: Uint8Array = new Uint8Array(0);
  private headerDone: boolean = false;
  private eof: boolean = false;
  private failure: string = '';

  private constructor(carrier: Stream, handle: number) {
    super();
    this.carrier = carrier;
    this.handle = handle;
  }

  static async connect(options: VmessConnectOptions,
                        protect?: (fd: number) => Promise<void>): Promise<VmessStream> {
    const stream = await Stream.connectTcp(options.host, options.port, 15000, protect);
    // The share link leaves `tls` empty for these nodes, which means the carrier
    // is plain TCP. VMess has no REALITY mode, so TLS here is ordinary TLS.
    if (options.tls) {
      const serverName = options.sni.length > 0 ? options.sni : options.host;
      await stream.startTls(serverName, splitList(options.alpn), options.insecure);
    }

    if (options.network === 'ws') {
      await VmessStream.upgradeWebSocket(stream, options);
    }

    const handle = native.vmessCreate(options.uuid);
    if (handle < 0) {
      await stream.close();
      throw new Error(`vmess: session could not be created for uuid ${options.uuid}`);
    }

    const self = new VmessStream(stream, handle);
    try {
      const header = native.vmessHeader(handle, options.targetHost, options.targetPort);
      await stream.write(new Uint8Array(header));
    } catch (e) {
      native.vmessFree(handle);
      await stream.close();
      throw e as Error;
    }
    hilog.info(DOMAIN, TAG, 'vmess session %{public}d opened to %{public}s:%{public}d',
      handle, options.targetHost, options.targetPort);
    return self;
  }

  private static async upgradeWebSocket(stream: Stream, options: VmessConnectOptions): Promise<void> {
    const path = options.wsPath.length > 0 ? options.wsPath : '/';
    const host = options.wsHost.length > 0 ? options.wsHost : options.host;
    const keyBytes = new Uint8Array(16);
    for (let i = 0; i < keyBytes.length; i++) {
      keyBytes[i] = Math.floor(Math.random() * 256);
    }
    const key = new util.Base64Helper().encodeToStringSync(keyBytes);
    const request = [
      `GET ${path} HTTP/1.1`,
      `Host: ${host}`,
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Key: ${key}`,
      'Sec-WebSocket-Version: 13',
      '',
      ''
    ].join('\r\n');
    await stream.write(utf8(request));
    const head = await VmessStream.readHead(stream, 10000);
    if (!head.startsWith('HTTP/1.1 101') && !head.startsWith('HTTP/1.0 101')) {
      throw new Error(`vmess websocket upgrade rejected: ${head.split('\r\n')[0]}`);
    }
    stream.enableWebSocket();
  }

  /**
   * Read up to the blank line ending the upgrade response.
   *
   * The 101 and the first WebSocket frame can share a TCP segment, so anything
   * after the head is pushed back into the stream: it is already frame data and
   * dropping it would truncate the first frame.
   */
  private static async readHead(stream: Stream, timeoutMs: number): Promise<string> {
    const deadline = Date.now() + timeoutMs;
    let buffer = new Uint8Array(0);
    while (Date.now() < deadline) {
      const chunk = await stream.readSome(4096, Math.max(100, deadline - Date.now()));
      if (chunk.length === 0) {
        break;
      }
      buffer = concat(buffer, chunk);
      let end = -1;
      for (let i = 0; i + 3 < buffer.length; i++) {
        if (buffer[i] === 13 && buffer[i + 1] === 10 && buffer[i + 2] === 13 && buffer[i + 3] === 10) {
          end = i + 4;
          break;
        }
      }
      if (end >= 0) {
        if (end < buffer.length) {
          stream.pushBack(buffer.slice(end));
        }
        return fromUtf8(buffer.slice(0, end));
      }
    }
    return fromUtf8(buffer);
  }

  async write(data: Uint8Array): Promise<void> {
    if (this.closed) {
      throw new Error('vmess stream closed');
    }
    if (data.length === 0) {
      return;
    }
    this.sent += data.length;
    try {
      for (let offset = 0; offset < data.length; offset += MAX_CHUNK) {
        const slice = data.slice(offset, Math.min(offset + MAX_CHUNK, data.length));
        const sealed = native.vmessEncode(this.handle, toArrayBuffer(slice));
        /* No per-chunk logging here: this runs for every write on every session,
         * and hilog writes are synchronous, so a busy page would spend more time
         * in the logger than in the tunnel. */
        await this.carrier.write(new Uint8Array(sealed));
      }
    } catch (e) {
      this.closed = true;
      hilog.warn(DOMAIN, TAG, 'vmess write failed on session %{public}d: %{public}s',
        this.handle, String(e));
      throw e as Error;
    }
  }

  async readSome(capacity: number, timeoutMs: number = 0): Promise<Uint8Array> {
    if (this.plain.length === 0 && !this.eof && !this.closed) {
      await this.pump(capacity, timeoutMs);
    }
    if (this.plain.length === 0) {
      return new Uint8Array(0);
    }
    const take = Math.min(capacity, this.plain.length);
    const out = this.plain.slice(0, take);
    this.plain = take === this.plain.length ? new Uint8Array(0) : this.plain.slice(take);
    this.received += take;
    return out;
  }

  /**
   * Pull one carrier read and decrypt as much of it as possible.
   *
   * A zero timeout is a poll: the relay calls this in a loop with its own sleep
   * backoff, so returning "nothing yet" must not be reported as an error.
   */
  private async pump(capacity: number, timeoutMs: number): Promise<void> {
    for (let round = 0; round < 8; round++) {
      if (this.cipher.length > 0) {
        const progressed = this.drain(capacity);
        if (progressed || this.plain.length > 0 || this.eof) {
          return;
        }
      }
      const chunk = await this.carrier.readSome(MAX_CHUNK, round === 0 ? timeoutMs : 0);
      if (chunk.length === 0) {
        if (this.carrier.peerClosed) {
          this.eof = true;
        }
        return;
      }
      this.cipher = concat(this.cipher, chunk);
    }
  }

  /** Decrypt whatever complete records `cipher` holds. Returns true if it made progress. */
  private drain(capacity: number): boolean {
    let progressed = false;
    while (this.cipher.length > 0) {
      if (!this.headerDone) {
        const result = native.vmessParseResponse(this.handle, toArrayBuffer(this.cipher));
        if (result.status < 0) {
          this.fail('response header could not be decrypted');
          return true;
        }
        if (result.status === 0) {
          return progressed;
        }
        this.cipher = this.cipher.slice(result.consumed);
        this.headerDone = true;
        progressed = true;
        continue;
      }
      const chunk = native.vmessDecode(this.handle, toArrayBuffer(this.cipher));
      if (chunk.status < 0) {
        this.fail('response chunk could not be decrypted');
        return true;
      }
      if (chunk.status === 0) {
        return progressed;
      }
      this.cipher = this.cipher.slice(chunk.consumed);
      progressed = true;
      const payload = chunk.payload;
      if (payload === undefined || payload.byteLength === 0) {
        // A zero length chunk is the protocol's end-of-stream marker.
        this.eof = true;
        this.closed = true;
        return true;
      }
      const bytes = new Uint8Array(payload);
      const room = capacity - this.plain.length;
      if (room <= 0) {
        // Keep the record for the next call rather than dropping it.
        this.cipher = concat(bytes, this.cipher);
        return true;
      }
      this.plain = concat(this.plain, bytes);
      if (this.plain.length >= capacity) {
        return true;
      }
    }
    return progressed;
  }

  private fail(reason: string): void {
    this.failure = reason;
    this.closed = true;
    this.eof = true;
    hilog.warn(DOMAIN, TAG, 'vmess session %{public}d failed: %{public}s', this.handle, reason);
  }

  /** Relay decision input: only a real end-of-stream counts, not an idle poll. */
  get peerClosed(): boolean {
    return this.closed && this.plain.length === 0;
  }

  get lastError(): string {
    return this.failure.length > 0 ? this.failure : this.carrier.lastError;
  }

  async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    if (this.handle >= 0) {
      try {
        // Tell the server this direction is finished before tearing the carrier
        // down, otherwise it waits for the rest of a request that will never come.
        const terminator = native.vmessEncode(this.handle, new ArrayBuffer(0));
        await this.carrier.write(new Uint8Array(terminator));
      } catch (_e) {
        // The carrier may already be gone; the close below still has to happen.
      }
      native.vmessFree(this.handle);
      this.handle = -1;
    }
    await this.carrier.close();
  }
}
