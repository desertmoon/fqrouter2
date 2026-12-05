/**
 * Upstream transports: a small abstraction over the TCP and TLS sockets HarmonyOS
 * provides, so the proxy dialers do not care which one they run on.
 */
import { socket } from '@kit.NetworkKit';
import { util } from '@kit.ArkTS';
import { BusinessError } from '@kit.BasicServicesKit';
import { hilog } from '@kit.PerformanceAnalysisKit';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-stream';

/** One decoded RFC 6455 frame; `consumed` is the offset just past it. */
interface WebSocketFrame {
  opcode: number;
  fin: boolean;
  payload: Uint8Array;
  consumed: number;
}

/** A connected byte stream with a blocking-ish read() built on the event API. */
export class Stream {  private tcp: socket.TCPSocket | undefined = undefined;
  private tls: socket.TLSSocket | undefined = undefined;
  private pending: Uint8Array[] = [];
  private pendingBytes: number = 0;
  protected closed: boolean = false;
  private waiter: (() => void) | undefined = undefined;
  private errorText: string = '';

  // WebSocket mode. A WS tunnel carries the very same proxy protocol, only
  // wrapped in RFC 6455 frames, so the transport stays one object: enabling this
  // swaps the byte pipe for a frame pipe and nothing above it has to change.
  private ws: boolean = false;
  private wsBuffer: Uint8Array = new Uint8Array(0);
  private wsFragments: Uint8Array[] = [];
  private wsFragmentBytes: number = 0;
  private wsSendChain: Promise<void> = Promise.resolve();

  // VLESS answers with a two byte header (version, addon length) followed by that
  // many addon bytes. Xray writes that header into a buffered writer and only
  // flushes it together with the first response payload, so waiting for it right
  // after the request header deadlocks: the peer has nothing to send until the
  // browser talks, and the browser stays quiet until the SYN-ACK that only goes
  // out once dial() has returned. The header is therefore stripped lazily here,
  // from whatever the first response bytes turn out to be.
  private vlessHeaderState: number = 0;
  private vlessHeaderCarry: Uint8Array = new Uint8Array(0);
  private vlessAddonRemaining: number = 0;

  /** Total bytes written, used for the traffic counter. */
  sent: number = 0;
  received: number = 0;

  static async connectTcp(host: string, port: number, timeoutMs: number,
                          protect?: (fd: number) => Promise<void>): Promise<Stream> {
    const tcp = socket.constructTCPSocketInstance();
    const stream = new Stream();
    stream.tcp = tcp;
    tcp.on('message', (info: socket.SocketMessageInfo) => {
      stream.push(new Uint8Array(info.message));
    });
    tcp.on('close', () => {
      stream.closed = true;
      stream.wake();
    });
    tcp.on('error', (err: BusinessError) => {
      stream.errorText = `tcp error ${err.code}: ${err.message}`;
      stream.closed = true;
      stream.wake();
    });
    await tcp.bind({ address: '0.0.0.0', family: 1, port: 0 });
    // EXPERIMENT C: protect the socket *before* connecting. getSocketFd() is
    // documented as valid once bind() succeeded, and connecting an unprotected
    // socket would route the SYN back into our own TUN, where the relay would
    // try to dial the same node again (infinite recursion, "connect timed out").
    if (protect !== undefined) {
      try {
        const fd = await tcp.getSocketFd();
        if (fd >= 0) {
          await protect(fd);
        } else {
          hilog.warn(DOMAIN, TAG, 'getSocketFd returned %{public}d, dialling unprotected', fd);
        }
      } catch (e) {
        hilog.warn(DOMAIN, TAG, 'protect failed, dialling unprotected: %{public}s', JSON.stringify(e));
      }
    }
    await Stream.withTimeout(tcp.connect({ address: { address: host, port, family: 1 }, timeout: timeoutMs }), timeoutMs, `connect ${host}:${port}`);
    return stream;
  }

  /** Upgrade an existing TCP stream to TLS. */
  async startTls(host: string, alpn: string[], insecure: boolean): Promise<void> {
    if (this.tcp === undefined) {
      throw new Error('tls needs a tcp stream');
    }
    const tls = socket.constructTLSSocketInstance(this.tcp);
    this.tls = tls;
    const options: socket.TLSConnectOptions = {
      address: { address: host, port: 443, family: 1 },
      secureOptions: {},
      ALPNProtocols: alpn.length > 0 ? alpn : ['http/1.1'],
      // HarmonyOS validates against the system trust store; nodes using a
      // self-signed certificate must be marked insecure by the user.
      skipRemoteValidation: insecure
    };
    tls.on('message', (info: socket.SocketMessageInfo) => {
      this.push(new Uint8Array(info.message));
    });
    tls.on('close', () => {
      this.closed = true;
      this.wake();
    });
    tls.on('error', (err: BusinessError) => {
      this.errorText = `tls error ${err.code}: ${err.message}`;
      this.closed = true;
      this.wake();
    });
    await Stream.withTimeout(tls.connect(options), 15000, `tls ${host}`);
  }

  private static withTimeout<T>(promise: Promise<T>, timeoutMs: number, what: string): Promise<T> {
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
      }).catch((err: Object) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`${what} failed: ${JSON.stringify(err)}`));
        }
      });
    });
  }

  /**
   * Put bytes back at the head of the read queue.
   *
   * Used by protocol upgrades: the reader that consumes an HTTP head cannot know
   * where the head ends until it has seen the terminating blank line, and by then
   * it may already hold bytes belonging to the layer above.
   */
  pushBack(data: Uint8Array): void {
    if (data.length === 0) {
      return;
    }
    if (this.ws) {
      this.feedWebSocket(data);
      return;
    }
    this.pending.unshift(data);
    this.pendingBytes += data.length;
    this.received += data.length;
    this.wake();
  }

  private push(chunk: Uint8Array): void {
    if (chunk.length === 0) {
      return;
    }
    if (this.ws) {
      this.feedWebSocket(chunk);
      return;
    }
    this.pushPayload(chunk);
  }

  /** Deliver already-unwrapped application bytes to the readers. */
  private pushPayload(chunk: Uint8Array): void {
    const body = this.stripVlessHeader(chunk);
    if (body.length === 0) {
      return;
    }
    this.pending.push(body);
    this.pendingBytes += body.length;
    this.received += body.length;
    this.wake();
  }

  /** Ask the stream to drop the VLESS response header from the first reply chunk. */
  expectVlessResponseHeader(): void {
    this.vlessHeaderState = 2;
    this.vlessHeaderCarry = new Uint8Array(0);
    this.vlessAddonRemaining = 0;
  }

  /**
   * Remove the VLESS response header, buffering across chunks until it is whole.
   *
   * Only the first reply carries it, so this is a one-shot filter that turns
   * itself off once the addon block has been consumed.
   */
  private stripVlessHeader(chunk: Uint8Array): Uint8Array {
    if (this.vlessHeaderState === 0) {
      return chunk;
    }
    const merged = new Uint8Array(this.vlessHeaderCarry.length + chunk.length);
    merged.set(this.vlessHeaderCarry, 0);
    merged.set(chunk, this.vlessHeaderCarry.length);
    let offset = 0;
    if (this.vlessHeaderState === 2) {
      if (merged.length < 2) {
        this.vlessHeaderCarry = merged;
        return new Uint8Array(0);
      }
      if (merged[0] !== 0) {
        // Not a VLESS reply after all; stop filtering and hand the bytes over.
        this.vlessHeaderState = 0;
        this.vlessHeaderCarry = new Uint8Array(0);
        return merged;
      }
      this.vlessAddonRemaining = merged[1];
      offset = 2;
      this.vlessHeaderState = 1;
    }
    const take = Math.min(this.vlessAddonRemaining, merged.length - offset);
    this.vlessAddonRemaining -= take;
    offset += take;
    if (this.vlessAddonRemaining > 0) {
      this.vlessHeaderCarry = merged.slice(offset);
      return new Uint8Array(0);
    }
    this.vlessHeaderState = 0;
    this.vlessHeaderCarry = new Uint8Array(0);
    return offset >= merged.length ? new Uint8Array(0) : merged.slice(offset);
  }

  private wake(): void {
    const waiter = this.waiter;
    this.waiter = undefined;
    if (waiter !== undefined) {
      waiter();
    }
  }

  get isClosed(): boolean {
    return this.closed && this.pendingBytes === 0;
  }

  /**
   * Whether the peer closed the transport. readSome() returns no bytes both when
   * the peer is gone and when its timeout simply expired, so a poller has to ask
   * this instead of treating an empty read as an end of stream.
   */
  get peerClosed(): boolean {
    return this.closed;
  }

  get lastError(): string {
    return this.errorText;
  }

  async write(data: Uint8Array): Promise<void> {
    if (this.closed) {
      throw new Error(`write on closed stream${this.errorText.length > 0 ? `: ${this.errorText}` : ''}`);
    }
    this.sent += data.length;
    if (this.ws) {
      // Chunked so that one oversized write does not produce a frame the server
      // has to buffer in full before it can forward anything.
      const CHUNK = 16384;
      for (let offset = 0; offset < data.length; offset += CHUNK) {
        const slice = data.slice(offset, Math.min(offset + CHUNK, data.length));
        await this.sendChainRaw(Stream.encodeFrame(0x2, slice));
      }
      return;
    }
    const buffer = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
    if (this.tls !== undefined) {
      await this.tls.send(buffer);
    } else if (this.tcp !== undefined) {
      await this.tcp.send({ data: buffer });
    } else {
      throw new Error('stream not connected');
    }
  }

  /** Read exactly `count` bytes, or fewer when the peer closes first. */
  async readExactly(count: number, timeoutMs: number): Promise<Uint8Array> {
    const deadline = Date.now() + timeoutMs;
    while (this.pendingBytes < count) {
      if (this.closed) {
        break;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`read ${count} bytes timed out`);
      }
      await this.waitForData(remaining);
    }
    const take = Math.min(count, this.pendingBytes);
    const out = new Uint8Array(take);
    let written = 0;
    while (written < take) {
      const head = this.pending[0];
      const needed = take - written;
      if (head.length <= needed) {
        out.set(head, written);
        written += head.length;
        this.pending.shift();
      } else {
        out.set(head.slice(0, needed), written);
        this.pending[0] = head.slice(needed);
        written += needed;
      }
    }
    this.pendingBytes -= take;
    return out;
  }

  private waitForData(timeoutMs: number): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      let done = false;
      const timer = setTimeout(() => {
        if (!done) {
          done = true;
          this.waiter = undefined;
          reject(new Error('read timed out'));
        }
      }, timeoutMs);
      this.waiter = () => {
        if (!done) {
          done = true;
          clearTimeout(timer);
          resolve();
        }
      };
    });
  }

  /** Read whatever is available, waiting at most `timeoutMs` for the first byte. */
  async readSome(maxBytes: number, timeoutMs: number): Promise<Uint8Array> {
    if (this.pendingBytes === 0) {
      if (this.closed) {
        return new Uint8Array(0);
      }
      try {
        await this.waitForData(timeoutMs);
      } catch (e) {
        // A poll timeout means "nothing yet", not "the stream died". The relay
        // polls with a zero timeout and relies on an empty result to back off;
        // throwing here would tear the connection down after every quiet tick.
        return new Uint8Array(0);
      }
    }
    return this.readExactly(Math.min(maxBytes, this.pendingBytes), 1000);
  }

  /**
   * Switch the transport into WebSocket mode. Call this once the HTTP upgrade
   * has been acknowledged: every byte after that point is a RFC 6455 frame.
   *
   * The 101 response and the first frame often arrive in the same TCP segment,
   * so whatever the header reader left behind is already frame data and has to
   * go through the decoder instead of being handed out as payload.
   */
  enableWebSocket(): void {
    if (this.ws) {
      return;
    }
    this.ws = true;
    if (this.pendingBytes > 0) {
      const leftover = new Uint8Array(this.pendingBytes);
      let written = 0;
      for (const part of this.pending) {
        leftover.set(part, written);
        written += part.length;
      }
      this.pending = [];
      this.pendingBytes = 0;
      this.feedWebSocket(leftover);
    }
  }

  /**
   * Split the raw socket feed into frames and hand only the payloads upwards.
   *
   * A server is free to coalesce frames and to fragment a message, and a TLS
   * record boundary has nothing to do with a frame boundary, so the decoder has
   * to keep a carry-over buffer. Without it a payload split across two reads is
   * silently corrupted, which surfaces much later as a protocol error.
   */
  private feedWebSocket(chunk: Uint8Array): void {
    const merged = new Uint8Array(this.wsBuffer.length + chunk.length);
    merged.set(this.wsBuffer, 0);
    merged.set(chunk, this.wsBuffer.length);
    let offset = 0;
    for (;;) {
      const frame = Stream.decodeFrame(merged, offset);
      if (frame === undefined) {
        break;
      }
      offset = frame.consumed;
      if (frame.opcode === 0x8) {
        // Close frame: the peer is done, surface it as an ordinary close.
        this.closed = true;
        this.wake();
        break;
      }
      if (frame.opcode === 0x9) {
        // Ping: the peer expects a pong, otherwise it may drop the connection.
        this.sendControlFrame(0xA, frame.payload);
        continue;
      }
      if (frame.opcode === 0xA) {
        continue;
      }
      if (frame.opcode === 0x0) {
        // Continuation of a fragmented binary message.
        if (frame.payload.length > 0) {
          this.wsFragments.push(frame.payload);
          this.wsFragmentBytes += frame.payload.length;
        }
        if (frame.fin && this.wsFragmentBytes > 0) {
          const whole = new Uint8Array(this.wsFragmentBytes);
          let written = 0;
          for (const part of this.wsFragments) {
            whole.set(part, written);
            written += part.length;
          }
          this.wsFragments = [];
          this.wsFragmentBytes = 0;
          this.pushPayload(whole);
        }
        continue;
      }
      // Binary (0x2) or text (0x1). Proxy traffic is binary; a text frame is
      // still unwrapped the same way because the payload is what matters.
      if (frame.fin) {
        if (this.wsFragmentBytes > 0) {
          this.wsFragments.push(frame.payload);
          this.wsFragmentBytes += frame.payload.length;
          const whole = new Uint8Array(this.wsFragmentBytes);
          let written = 0;
          for (const part of this.wsFragments) {
            whole.set(part, written);
            written += part.length;
          }
          this.wsFragments = [];
          this.wsFragmentBytes = 0;
          this.pushPayload(whole);
        } else {
          this.pushPayload(frame.payload);
        }
      } else {
        this.wsFragments.push(frame.payload);
        this.wsFragmentBytes += frame.payload.length;
      }
    }
    this.wsBuffer = offset >= merged.length ? new Uint8Array(0) : merged.slice(offset);
  }

  /**
   * Parse one frame at `offset`, or return undefined when the bytes seen so far
   * do not yet hold a whole frame.
   *
   * The client masks every frame it sends (RFC 6455 section 5.3) and a compliant
   * server closes the connection when it receives an unmasked one, so the mask
   * bit is not optional here.
   */
  private static decodeFrame(buffer: Uint8Array, offset: number): WebSocketFrame | undefined {
    const available = buffer.length - offset;
    if (available < 2) {
      return undefined;
    }
    const b0 = buffer[offset];
    const b1 = buffer[offset + 1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let length = b1 & 0x7f;
    let cursor = offset + 2;
    if (length === 126) {
      if (available < 4) {
        return undefined;
      }
      length = (buffer[cursor] << 8) | buffer[cursor + 1];
      cursor += 2;
    } else if (length === 127) {
      if (available < 10) {
        return undefined;
      }
      // Node payloads never approach 4 GiB, so the high word is ignored.
      length = (buffer[cursor + 4] << 24) | (buffer[cursor + 5] << 16) |
        (buffer[cursor + 6] << 8) | buffer[cursor + 7];
      cursor += 8;
    }
    let mask: Uint8Array | undefined = undefined;
    if (masked) {
      if (buffer.length - cursor < 4) {
        return undefined;
      }
      mask = buffer.slice(cursor, cursor + 4);
      cursor += 4;
    }
    if (buffer.length - cursor < length) {
      return undefined;
    }
    const payload = buffer.slice(cursor, cursor + length);
    if (mask !== undefined) {
      for (let i = 0; i < payload.length; i++) {
        payload[i] = payload[i] ^ mask[i & 3];
      }
    }
    const frame: WebSocketFrame = { opcode: opcode, fin: fin, payload: payload, consumed: cursor + length };
    return frame;
  }

  /** Wrap `data` in one binary frame. Payloads above 64 KiB get the 64-bit form. */
  private static encodeFrame(opcode: number, data: Uint8Array): Uint8Array {
    const length = data.length;
    let headerSize = 2;
    if (length > 65535) {
      headerSize = 10;
    } else if (length > 125) {
      headerSize = 4;
    }
    const frame = new Uint8Array(headerSize + 4 + length);
    frame[0] = 0x80 | opcode; // FIN plus opcode
    let cursor = 1;
    if (length > 65535) {
      frame[cursor++] = 0x80 | 127;
      frame[cursor++] = 0;
      frame[cursor++] = 0;
      frame[cursor++] = 0;
      frame[cursor++] = 0;
      frame[cursor++] = (length >>> 24) & 0xff;
      frame[cursor++] = (length >>> 16) & 0xff;
      frame[cursor++] = (length >>> 8) & 0xff;
      frame[cursor++] = length & 0xff;
    } else if (length > 125) {
      frame[cursor++] = 0x80 | 126;
      frame[cursor++] = (length >>> 8) & 0xff;
      frame[cursor++] = length & 0xff;
    } else {
      frame[cursor++] = 0x80 | length;
    }
    const mask = new Uint8Array(4);
    for (let i = 0; i < 4; i++) {
      mask[i] = Math.floor(Math.random() * 256);
    }
    frame.set(mask, cursor);
    cursor += 4;
    for (let i = 0; i < length; i++) {
      frame[cursor + i] = data[i] ^ mask[i & 3];
    }
    return frame;
  }

  private sendControlFrame(opcode: number, data: Uint8Array): void {
    const frame = Stream.encodeFrame(opcode, data);
    this.sendChainRaw(frame).catch((err: Object) => {
      hilog.debug(DOMAIN, TAG, 'websocket control frame failed: %{public}s', JSON.stringify(err));
    });
  }

  /**
   * Serialise raw socket writes. Two overlapping send() calls on the same socket
   * interleave their frames, which the server decodes as garbage, so every write
   * is chained behind the previous one.
   */
  private sendChainRaw(data: Uint8Array): Promise<void> {
    const next = this.wsSendChain.then(() => this.writeRaw(data));
    this.wsSendChain = next.then(() => {}, () => {});
    return next;
  }

  private async writeRaw(data: Uint8Array): Promise<void> {
    if (this.closed) {
      throw new Error(`write on closed stream${this.errorText.length > 0 ? `: ${this.errorText}` : ''}`);
    }
    const buffer = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
    if (this.tls !== undefined) {
      await this.tls.send(buffer);
    } else if (this.tcp !== undefined) {
      await this.tcp.send({ data: buffer });
    } else {
      throw new Error('stream not connected');
    }
  }

  async close(): Promise<void> {
    this.closed = true;
    try {
      if (this.tls !== undefined) {
        await this.tls.close();
      }
      if (this.tcp !== undefined) {
        await this.tcp.close();
      }
    } catch (e) {
      hilog.debug(DOMAIN, TAG, 'close failed: %{public}s', JSON.stringify(e));
    }
  }

  /** Raw fd for VpnConnection.protect(), so the socket bypasses the tunnel. */
  async socketFd(): Promise<number> {
    if (this.tcp === undefined) {
      return -1;
    }
    try {
      return await this.tcp.getSocketFd();
    } catch (e) {
      hilog.warn(DOMAIN, TAG, 'getSocketFd failed: %{public}s', JSON.stringify(e));
      return -1;
    }
  }
}

export function toBase64(bytes: Uint8Array): string {
  const helper = new util.Base64Helper();
  return helper.encodeToStringSync(bytes);
}

export function utf8(text: string): Uint8Array {
  return new util.TextEncoder().encodeInto(text);
}

export function fromUtf8(bytes: Uint8Array): string {
  return new util.TextDecoder('utf-8').decodeToString(bytes);
}
