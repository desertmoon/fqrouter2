/**
 * Outbound proxy dialers.
 *
 * Each dialer turns (host, port) into a `Stream` that carries the raw bytes of the
 * target connection. Everything above this layer (the TUN relay) only sees
 * streams, so adding a protocol means adding one class here.
 *
 * Protocols implemented in ArkTS: VLESS (tcp / tls / ws / reality), HTTP CONNECT,
 * SOCKS5. REALITY needs a hand-built ClientHello, so its TLS lives in the native
 * module. Hysteria2 needs QUIC, which ArkTS does not expose, so it is rejected
 * with a clear message instead of silently failing.
 */
import { util } from '@kit.ArkTS';
import { Stream, utf8, fromUtf8 } from './Stream';
import { RealityStream } from './RealityStream';
import { ProxyNode } from '../model/Types';

/** The only flow Xray's REALITY supports today. */
const VISION_FLOW = 'xtls-rprx-vision';

/** True when the node asks for XTLS Vision framing. */
export function isVisionFlow(flow: string | undefined): boolean {
  return flow !== undefined && flow.trim().toLowerCase() === VISION_FLOW;
}

/**
 * VLESS addons carrying the flow: protobuf field 1 (Flow, wire type 2) as
 * `0x0A <len> <utf8>`. The server refuses an empty flow for Vision accounts, so
 * this message is what tells it we speak the same protocol.
 */
function visionAddons(): Uint8Array {
  const flow = utf8(VISION_FLOW);
  const addons = new Uint8Array(2 + flow.length);
  addons[0] = 0x0a;
  addons[1] = flow.length;
  addons.set(flow, 2);
  return addons;
}

export interface Dialer {
  /** Open a connection to host:port through this proxy. */
  dial(host: string, port: number): Promise<Stream>;
  /** True when the node's configuration is complete enough to try. */
  validate(): string;
}

/** Bytes -> lowercase hex, used for the VLESS uuid. */
function hex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

/** Parse a canonical 8-4-4-4-12 uuid into its 16 raw bytes. */
export function uuidToBytes(uuid: string): Uint8Array {
  const clean = uuid.replace(/-/g, '');
  if (clean.length !== 32 || !/^[0-9a-fA-F]+$/.test(clean)) {
    return new Uint8Array(0);
  }
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    bytes[i] = parseInt(clean.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function isIpv4(text: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(text);
}

function isIpv6(text: string): boolean {
  return text.includes(':') && !text.includes('.');
}

/** SOCKS-style address encoding, reused by the VLESS request header. */
function encodeAddress(host: string): Uint8Array {
  if (isIpv4(host)) {
    const parts = host.split('.');
    const out = new Uint8Array(5);
    out[0] = 1;
    for (let i = 0; i < 4; i++) {
      out[i + 1] = parseInt(parts[i], 10);
    }
    return out;
  }
  if (isIpv6(host)) {
    // Expand the shorthand form into 8 groups of two bytes.
    const halves = host.split('::');
    const head = halves[0].length > 0 ? halves[0].split(':') : [];
    const tail = halves.length > 1 && halves[1].length > 0 ? halves[1].split(':') : [];
    const groups: string[] = head.slice();
    for (let i = 0; i < 8 - head.length - tail.length; i++) {
      groups.push('0');
    }
    for (const group of tail) {
      groups.push(group);
    }
    const out = new Uint8Array(17);
    out[0] = 3;
    for (let i = 0; i < 8; i++) {
      const value = parseInt(groups[i], 16);
      out[1 + i * 2] = (value >> 8) & 0xff;
      out[2 + i * 2] = value & 0xff;
    }
    return out;
  }
  const name = utf8(host);
  const out = new Uint8Array(1 + 1 + name.length);
  out[0] = 2;
  out[1] = name.length;
  out.set(name, 2);
  return out;
}

// ---------------------------------------------------------------------- VLESS

export class VlessDialer implements Dialer {
  private node: ProxyNode;
  private protect: ((fd: number) => Promise<void>) | undefined = undefined;

  constructor(node: ProxyNode) {
    this.node = node;
  }

  /** Set by the VPN extension so REALITY sockets can bypass the TUN. */
  setProtect(protect: ((fd: number) => Promise<void>) | undefined): void {
    this.protect = protect;
  }

  validate(): string {
    if (uuidToBytes(this.node.uuid ?? '').length === 0) {
      return 'UUID 格式不正确';
    }
    if (!this.node.host || this.node.port <= 0) {
      return '服务器地址或端口无效';
    }
    const security = (this.node.security ?? 'none').toLowerCase();
    if (security === 'reality') {
      if (!this.node.publicKey || this.node.publicKey.length === 0) {
        return 'REALITY 缺少公钥';
      }
      if (!this.node.shortId || this.node.shortId.length === 0) {
        return 'REALITY 缺少 shortId';
      }
    }
    return '';
  }

  async dial(host: string, port: number): Promise<Stream> {
    const error = this.validate();
    if (error.length > 0) {
      throw new Error(error);
    }
    const security = (this.node.security ?? 'none').toLowerCase();
    const network = (this.node.network ?? 'tcp').toLowerCase();
    if (security === 'reality') {
      return this.dialReality(host, port);
    }
    const useTls = security === 'tls';
    const serverPort = useTls && network === 'ws' ? this.node.port : this.node.port;

    const stream = await Stream.connectTcp(this.node.host, serverPort, 15000);
    if (useTls) {
      await stream.startTls(
        this.node.sni && this.node.sni.length > 0 ? this.node.sni : this.node.host,
        splitList(this.node.alpn ?? ''),
        this.node.insecure === true
      );
    }
    if (network === 'ws') {
      await this.upgradeWebSocket(stream);
    }
    await this.sendRequest(stream, host, port);
    return stream;
  }

  /**
   * REALITY runs the handshake natively and then speaks the ordinary VLESS
   * protocol on top, so everything after the tunnel opens is unchanged.
   */
  private async dialReality(host: string, port: number): Promise<Stream> {
    const sni = this.node.sni && this.node.sni.length > 0 ? this.node.sni : this.node.host;
    const vision = isVisionFlow(this.node.flow);
    const stream = await RealityStream.connect({
      host: this.node.host,
      port: this.node.port,
      serverName: sni,
      publicKey: this.node.publicKey ?? '',
      shortId: this.node.shortId ?? '',
      flow: vision ? VISION_FLOW : undefined,
      uuid: this.node.uuid ?? '',
      timeoutMs: 15000,
      protect: this.protect
    });
    // reality_client_read already removes the VLESS reply header natively.
    await this.writeRequest(stream, host, port, vision);
    if (vision) {
      // The first Vision block hides the request header we just wrote; payload
      // must not go out before it.
      await stream.beginVision();
    }
    return stream;
  }

  /** Perform the WebSocket upgrade the VLESS server expects. */
  private async upgradeWebSocket(stream: Stream): Promise<void> {
    const path = this.node.wsPath && this.node.wsPath.length > 0 ? this.node.wsPath : '/';
    const host = this.node.wsHost && this.node.wsHost.length > 0 ? this.node.wsHost : this.node.host;
    const key = base64Random(16);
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
    const head = await readHttpHead(stream, 10000);
    if (!head.startsWith('HTTP/1.1 101') && !head.startsWith('HTTP/1.0 101')) {
      throw new Error(`websocket upgrade rejected: ${head.split('\r\n')[0]}`);
    }
  }

  private async sendRequest(stream: Stream, host: string, port: number): Promise<void> {
    await this.writeRequest(stream, host, port, false);

    // The server answers with version, addons length, addons.
    const head = await stream.readExactly(2, 15000);
    if (head.length < 2) {
      throw new Error('VLESS server closed before replying');
    }
    if (head[0] !== 0) {
      throw new Error(`unexpected VLESS version ${head[0]}`);
    }
    const addonLength = head[1];
    if (addonLength > 0) {
      await stream.readExactly(addonLength, 5000);
    }
  }

  /**
   * Write only the VLESS request header. The REALITY transport strips the reply
   * header inside the native layer, so it must not read it here as well.
   */
  private async writeRequest(stream: Stream, host: string, port: number, vision: boolean): Promise<void> {
    const uuid = uuidToBytes(this.node.uuid ?? '');
    const address = encodeAddress(host);
    // A Vision server only accepts clients that declare the flow in the addons,
    // and it refuses an empty flow outright. The addons are a protobuf message
    // (field 1 = Flow), prefixed by its length.
    const addons = vision ? visionAddons() : new Uint8Array(0);
    const header = new Uint8Array(1 + 16 + 1 + addons.length + 1 + 2 + address.length);
    let offset = 0;
    header[offset++] = 0; // version
    header.set(uuid, offset);
    offset += 16;
    header[offset++] = addons.length;
    if (addons.length > 0) {
      header.set(addons, offset);
      offset += addons.length;
    }
    header[offset++] = 1; // command: TCP
    header[offset++] = (port >> 8) & 0xff;
    header[offset++] = port & 0xff;
    header.set(address, offset);
    await stream.write(header);
  }
}

// --------------------------------------------------------------- HTTP CONNECT

export class HttpConnectDialer implements Dialer {
  private node: ProxyNode;

  constructor(node: ProxyNode) {
    this.node = node;
  }

  validate(): string {
    if (!this.node.host || this.node.port <= 0) {
      return '服务器地址或端口无效';
    }
    return '';
  }

  async dial(host: string, port: number): Promise<Stream> {
    const error = this.validate();
    if (error.length > 0) {
      throw new Error(error);
    }
    const stream = await Stream.connectTcp(this.node.host, this.node.port, 15000);
    if (this.node.insecure !== true) {
      // Port 443 proxies are TLS-wrapped; everything else speaks plain CONNECT.
      if (this.node.port === 443) {
        await stream.startTls(this.node.host, ['http/1.1'], false);
      }
    } else if (this.node.port === 443) {
      await stream.startTls(this.node.host, ['http/1.1'], true);
    }
    const lines = [`CONNECT ${host}:${port} HTTP/1.1`, `Host: ${host}:${port}`];
    if (this.node.password && this.node.password.length > 0) {
      const token = new util.Base64Helper().encodeToStringSync(utf8(`:${this.node.password}`));
      lines.push(`Proxy-Authorization: Basic ${token}`);
    }
    lines.push('', '');
    await stream.write(utf8(lines.join('\r\n')));
    const head = await readHttpHead(stream, 15000);
    const status = head.split('\r\n')[0];
    if (!status.includes(' 200')) {
      throw new Error(`proxy refused: ${status}`);
    }
    return stream;
  }
}

// --------------------------------------------------------------------- SOCKS5

export class Socks5Dialer implements Dialer {
  private node: ProxyNode;

  constructor(node: ProxyNode) {
    this.node = node;
  }

  validate(): string {
    if (!this.node.host || this.node.port <= 0) {
      return '服务器地址或端口无效';
    }
    return '';
  }

  async dial(host: string, port: number): Promise<Stream> {
    const error = this.validate();
    if (error.length > 0) {
      throw new Error(error);
    }
    const stream = await Stream.connectTcp(this.node.host, this.node.port, 15000);
    // Only the no-auth method is offered; SOCKS5 servers that demand a password
    // are rejected rather than half-negotiated.
    await stream.write(new Uint8Array([5, 1, 0]));
    const choice = await stream.readExactly(2, 10000);
    if (choice.length < 2 || choice[0] !== 5) {
      throw new Error('not a SOCKS5 server');
    }
    if (choice[1] !== 0) {
      throw new Error(`SOCKS5 auth method ${choice[1]} not supported`);
    }
    const address = encodeAddress(host);
    const request = new Uint8Array(3 + address.length + 2);
    request[0] = 5;
    request[1] = 1; // CONNECT
    request[2] = 0;
    request.set(address, 3);
    request[3 + address.length] = (port >> 8) & 0xff;
    request[4 + address.length] = port & 0xff;
    await stream.write(request);

    const reply = await stream.readExactly(4, 15000);
    if (reply.length < 4 || reply[1] !== 0) {
      throw new Error(`SOCKS5 connect failed with code ${reply.length > 1 ? reply[1] : -1}`);
    }
    // Skip the bound address, whose length depends on the address type.
    if (reply[3] === 1) {
      await stream.readExactly(4 + 2, 5000);
    } else if (reply[3] === 4) {
      await stream.readExactly(16 + 2, 5000);
    } else {
      const length = await stream.readExactly(1, 5000);
      await stream.readExactly(length[0] + 2, 5000);
    }
    return stream;
  }
}

// -------------------------------------------------------------------- helpers

export function createDialer(node: ProxyNode): Dialer {
  switch (node.type) {
    case 'VLESS':
      return new VlessDialer(node);
    case 'HTTP':
      return new HttpConnectDialer(node);
    case 'Shadowsocks':
      return new Socks5Dialer(node);
    case 'Hysteria2':
      throw new Error('Hysteria2 需要 QUIC，当前 ArkTS 运行时未提供');
    default:
      throw new Error(`不支持的协议 ${node.type}`);
  }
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

function base64Random(count: number): string {
  const bytes = new Uint8Array(count);
  for (let i = 0; i < count; i++) {
    bytes[i] = Math.floor(Math.random() * 256);
  }
  return new util.Base64Helper().encodeToStringSync(bytes);
}

/** Read up to the blank line that ends an HTTP response head. */
async function readHttpHead(stream: Stream, timeoutMs: number): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  let text = '';
  while (Date.now() < deadline) {
    const chunk = await stream.readSome(4096, Math.max(100, deadline - Date.now()));
    if (chunk.length === 0) {
      break;
    }
    text += fromUtf8(chunk);
    if (text.includes('\r\n\r\n')) {
      break;
    }
  }
  return text;
}
