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

/** A connected byte stream with a blocking-ish read() built on the event API. */
export class Stream {
  private tcp: socket.TCPSocket | undefined = undefined;
  private tls: socket.TLSSocket | undefined = undefined;
  private pending: Uint8Array[] = [];
  private pendingBytes: number = 0;
  private closed: boolean = false;
  private waiter: (() => void) | undefined = undefined;
  private errorText: string = '';

  /** Total bytes written, used for the traffic counter. */
  sent: number = 0;
  received: number = 0;

  static async connectTcp(host: string, port: number, timeoutMs: number): Promise<Stream> {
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

  private push(chunk: Uint8Array): void {
    if (chunk.length === 0) {
      return;
    }
    this.pending.push(chunk);
    this.pendingBytes += chunk.length;
    this.received += chunk.length;
    this.wake();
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

  get lastError(): string {
    return this.errorText;
  }

  async write(data: Uint8Array): Promise<void> {
    if (this.closed) {
      throw new Error(`write on closed stream${this.errorText.length > 0 ? `: ${this.errorText}` : ''}`);
    }
    this.sent += data.length;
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
      await this.waitForData(timeoutMs);
    }
    return this.readExactly(Math.min(maxBytes, this.pendingBytes), 1000);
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
