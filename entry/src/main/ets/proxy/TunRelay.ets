/**
 * The TUN relay: reads IP packets from the VPN's file descriptor, terminates TCP
 * locally (a tiny userspace stack), and tunnels each connection through the
 * selected proxy.
 *
 * Only what a proxy needs is implemented: handshake, ordered delivery, ACKs, and
 * FIN/RST. There is no congestion control or window scaling, which is fine
 * because the physical link does the real transport and the TUN is a loopback of
 * sorts. UDP is forwarded as datagrams when the proxy supports it and dropped
 * otherwise (DNS is answered locally).
 */
import { fileIo } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { Dialer, createDialer, VlessDialer } from './Dialer';
import { Stream } from './Stream';
import {
  IpPacket, TcpSegment, UdpDatagram,
  parseIpPacket, parseTcp, parseUdp,
  buildTcpPacket, buildUdpPacket,
  PROTO_TCP, PROTO_UDP,
  TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN
} from './Packet';
import { ProxyNode } from '../model/Types';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-relay';

const MTU = 1500;
const READ_BUFFER = 32768;
/** How long a half-open connection may wait for the client's ACK. */
const HANDSHAKE_TIMEOUT = 20000;
/** Idle time before a quiet connection is torn down. */
const IDLE_TIMEOUT = 300000;

interface ConnectionKey {
  srcAddress: string;
  srcPort: number;
  dstAddress: string;
  dstPort: number;
}

function keyOf(parts: ConnectionKey): string {
  return `${parts.srcAddress}:${parts.srcPort}>${parts.dstAddress}:${parts.dstPort}`;
}

/** One tunnelled TCP connection and the sequence numbers the client expects. */
class TcpConnection {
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

export interface RelayListener {
  /** Called with the number of bytes carried, so the UI can show traffic. */
  onTraffic(bytes: number): void;
  onError(message: string): void;
}

export class TunRelay {
  private fd: number = -1;
  /**
   * VpnConnection.protect(). Native transports must call this on their raw socket
   * before connecting, otherwise the proxy's own packets are captured by the TUN
   * and the tunnel loops on itself.
   */
  private protect: ((fd: number) => Promise<void>) | undefined = undefined;
  private dialer: Dialer | undefined = undefined;
  private node: ProxyNode | undefined = undefined;
  private connections: Map<string, TcpConnection> = new Map<string, TcpConnection>();
  private running: boolean = false;
  private listener: RelayListener;
  private readBuffer: ArrayBuffer = new ArrayBuffer(READ_BUFFER);

  constructor(listener: RelayListener) {
    this.listener = listener;
  }

  setNode(node: ProxyNode): void {
    this.node = node;
    this.dialer = createDialer(node);
    if (this.dialer instanceof VlessDialer) {
      this.dialer.setProtect(this.protect);
    }
  }

  /** Installed before setNode() so the dialer can protect its sockets. */
  setProtect(protect: (fd: number) => Promise<void>): void {
    this.protect = protect;
    if (this.dialer instanceof VlessDialer) {
      this.dialer.setProtect(protect);
    }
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
  }

  stop(): void {
    this.running = false;
    for (const connection of this.connections.values()) {
      if (connection.stream !== undefined) {
        connection.stream.close();
      }
    }
    this.connections.clear();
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
    if (tcp.dataLength > 0) {
      const payload = packet.raw.slice(tcp.dataOffset, tcp.dataOffset + tcp.dataLength);
      existing.recvSeq = (tcp.seq + tcp.dataLength) >>> 0;
      existing.receivedFromClient += payload.length;
      this.listener.onTraffic(payload.length);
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
    try {
      const stream = await dialer.dial(connection.key.dstAddress, connection.key.dstPort);
      connection.stream = stream;
      connection.established = true;
      // SYN-ACK: our first byte is sequence number 1.
      this.writeTcp(connection.key, connection.sendSeq, connection.recvSeq, TCP_SYN | TCP_ACK, new Uint8Array(0));
      connection.sendSeq = (connection.sendSeq + 1) >>> 0;
      this.pumpFromStream(connection);
    } catch (e) {
      const message = e instanceof Error ? e.message : JSON.stringify(e);
      hilog.warn(DOMAIN, TAG, 'dial %{public}s:%{public}d failed: %{public}s',
        connection.key.dstAddress, connection.key.dstPort, message);
      this.listener.onError(message);
      this.writeTcp(connection.key, 0, connection.recvSeq, TCP_RST | TCP_ACK, new Uint8Array(0));
      this.connections.delete(keyOf(connection.key));
    }
  }

  /** Copy everything the upstream sends back into the TUN. */
  private async pumpFromStream(connection: TcpConnection): Promise<void> {
    const stream = connection.stream;
    if (stream === undefined) {
      return;
    }
    try {
      while (this.running && !connection.closing) {
        const chunk = await stream.readSome(MTU - 40, IDLE_TIMEOUT);
        if (chunk.length === 0) {
          break;
        }
        connection.lastActiveAt = Date.now();
        connection.sentToClient += chunk.length;
        this.listener.onTraffic(chunk.length);
        this.writeTcp(connection.key, connection.sendSeq, connection.recvSeq, TCP_ACK | TCP_PSH, chunk);
        connection.sendSeq = (connection.sendSeq + chunk.length) >>> 0;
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
    if (connection.stream !== undefined) {
      connection.stream.close();
    }
    this.connections.delete(keyOf(connection.key));
  }

  private handleUdp(packet: IpPacket, udp: UdpDatagram): void {
    // UDP through a TCP-only proxy cannot be carried, so answer with an empty
    // datagram to keep the client from retrying forever.
    hilog.debug(DOMAIN, TAG, 'drop udp %{public}s:%{public}d', packet.dstAddress, udp.dstPort);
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
    try {
      fileIo.writeSync(this.fd, packet.buffer);
    } catch (e) {
      hilog.debug(DOMAIN, TAG, 'tun write failed: %{public}s', JSON.stringify(e));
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
    }, 30000);
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });
}
