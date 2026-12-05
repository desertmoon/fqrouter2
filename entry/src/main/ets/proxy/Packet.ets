/**
 * Minimal IPv4/IPv6 + TCP/UDP packet reader/writer.
 *
 * The VPN extension owns a TUN file descriptor and therefore has to speak IP
 * itself: read a packet, decide what it is, and write responses back. Only the
 * fields a userspace relay needs are parsed.
 */

export const PROTO_TCP = 6;
export const PROTO_ICMP = 1;
export const PROTO_UDP = 17;

export const TCP_FIN = 0x01;
export const TCP_SYN = 0x02;
export const TCP_RST = 0x04;
export const TCP_PSH = 0x08;
export const TCP_ACK = 0x10;

/** ICMP type 3 code 3: the network is reachable but the port is not listening. */
export const ICMP_PORT_UNREACHABLE = 3;

/** A parsed IPv4 or IPv6 datagram. */
export interface IpPacket {
  version: number;
  /** Protocol number for v4, next-header for v6. */
  protocol: number;
  srcAddress: string;
  dstAddress: string;
  /** Offset of the transport header inside the raw buffer. */
  payloadOffset: number;
  /** Transport payload length. */
  payloadLength: number;
  raw: Uint8Array;
}

export interface TcpSegment {
  srcPort: number;
  dstPort: number;
  seq: number;
  ack: number;
  flags: number;
  window: number;
  /** Offset of the TCP payload inside the IP packet's raw buffer. */
  dataOffset: number;
  dataLength: number;
}

export interface UdpDatagram {
  srcPort: number;
  dstPort: number;
  dataOffset: number;
  dataLength: number;
}

function readU16(data: Uint8Array, offset: number): number {
  return (data[offset] << 8) | data[offset + 1];
}

function readU32(data: Uint8Array, offset: number): number {
  return ((data[offset] << 24) | (data[offset + 1] << 16) | (data[offset + 2] << 8) | data[offset + 3]) >>> 0;
}

function writeU16(data: Uint8Array, offset: number, value: number): void {
  data[offset] = (value >> 8) & 0xff;
  data[offset + 1] = value & 0xff;
}

function writeU32(data: Uint8Array, offset: number, value: number): void {
  data[offset] = (value >>> 24) & 0xff;
  data[offset + 1] = (value >>> 16) & 0xff;
  data[offset + 2] = (value >>> 8) & 0xff;
  data[offset + 3] = value & 0xff;
}

/** Dotted quad for v4, compressed-free hex groups for v6. */
export function formatAddress(bytes: Uint8Array): string {
  if (bytes.length === 4) {
    return `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
  }
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(readU16(bytes, i).toString(16));
  }
  return groups.join(':');
}

/** Parse a textual address into bytes; returns an empty array when invalid. */
export function parseAddress(text: string): Uint8Array {
  if (text.includes('.')) {
    const parts = text.split('.');
    if (parts.length !== 4) {
      return new Uint8Array(0);
    }
    const bytes = new Uint8Array(4);
    for (let i = 0; i < 4; i++) {
      const value = parseInt(parts[i], 10);
      if (isNaN(value) || value < 0 || value > 255) {
        return new Uint8Array(0);
      }
      bytes[i] = value;
    }
    return bytes;
  }
  if (!text.includes(':')) {
    return new Uint8Array(0);
  }
  const halves = text.split('::');
  const head = halves[0].length > 0 ? halves[0].split(':') : [];
  const tail = halves.length > 1 && halves[1].length > 0 ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 && head.length !== 8) {
    return new Uint8Array(0);
  }
  if (halves.length > 1 && missing < 0) {
    return new Uint8Array(0);
  }
  const groups: string[] = head.slice();
  for (let i = 0; i < missing; i++) {
    groups.push('0');
  }
  for (const group of tail) {
    groups.push(group);
  }
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const value = parseInt(groups[i], 16);
    if (isNaN(value)) {
      return new Uint8Array(0);
    }
    writeU16(bytes, i * 2, value);
  }
  return bytes;
}

export function parseIpPacket(raw: Uint8Array): IpPacket | undefined {
  if (raw.length < 20) {
    return undefined;
  }
  const version = raw[0] >> 4;
  if (version === 4) {
    const headerLength = (raw[0] & 0x0f) * 4;
    const totalLength = readU16(raw, 2);
    if (headerLength < 20 || totalLength < headerLength || totalLength > raw.length) {
      return undefined;
    }
    return {
      version: 4,
      protocol: raw[9],
      srcAddress: formatAddress(raw.slice(12, 16)),
      dstAddress: formatAddress(raw.slice(16, 20)),
      payloadOffset: headerLength,
      payloadLength: totalLength - headerLength,
      raw
    };
  }
  if (version === 6) {
    if (raw.length < 40) {
      return undefined;
    }
    const payloadLength = readU16(raw, 4);
    return {
      version: 6,
      protocol: raw[6],
      srcAddress: formatAddress(raw.slice(8, 24)),
      dstAddress: formatAddress(raw.slice(24, 40)),
      payloadOffset: 40,
      payloadLength,
      raw
    };
  }
  return undefined;
}

export function parseTcp(packet: IpPacket): TcpSegment | undefined {
  const base = packet.payloadOffset;
  const raw = packet.raw;
  if (packet.payloadLength < 20 || base + 20 > raw.length) {
    return undefined;
  }
  const dataOffset = ((raw[base + 12] >> 4) * 4);
  if (dataOffset < 20 || base + dataOffset > raw.length) {
    return undefined;
  }
  return {
    srcPort: readU16(raw, base),
    dstPort: readU16(raw, base + 2),
    seq: readU32(raw, base + 4),
    ack: readU32(raw, base + 8),
    flags: raw[base + 13],
    window: readU16(raw, base + 14),
    dataOffset: base + dataOffset,
    dataLength: packet.payloadLength - dataOffset
  };
}

export function parseUdp(packet: IpPacket): UdpDatagram | undefined {
  const base = packet.payloadOffset;
  const raw = packet.raw;
  if (packet.payloadLength < 8 || base + 8 > raw.length) {
    return undefined;
  }
  const length = readU16(raw, base + 4);
  const dataLength = Math.max(0, Math.min(length - 8, raw.length - base - 8));
  return {
    srcPort: readU16(raw, base),
    dstPort: readU16(raw, base + 2),
    dataOffset: base + 8,
    dataLength
  };
}

/**
 * Build an ICMP port-unreachable carrying the datagram that provoked it.
 *
 * The tunnel only proxies TCP, so a UDP flow that is not DNS cannot be carried.
 * Silently dropping it makes the client wait for its own timeout, and a browser
 * trying HTTP/3 spends seconds on QUIC before falling back to TCP. A proper
 * unreachable tells it immediately, which is what a real network would do.
 */
export function buildIcmpPortUnreachable(
  srcAddress: string, dstAddress: string,
  offending: Uint8Array
): Uint8Array {
  const src = parseAddress(srcAddress);
  const dst = parseAddress(dstAddress);
  // ICMP header 8 bytes, then the IP header plus the first 8 payload bytes of the
  // packet that caused the error, which is all a client needs to match it.
  const quoted = Math.min(20 + 8, offending.length);
  const total = 20 + 8 + quoted;
  const packet = new Uint8Array(total);
  packet[0] = 0x45;
  writeU16(packet, 2, total);
  writeU16(packet, 6, 0x4000);
  packet[8] = 64;
  packet[9] = PROTO_ICMP;
  packet.set(src, 12);
  packet.set(dst, 16);
  writeU16(packet, 10, checksum(packet.slice(0, 20)));

  const base = 20;
  packet[base] = ICMP_PORT_UNREACHABLE;
  packet[base + 1] = 3;
  writeU16(packet, base + 2, 0);
  writeU16(packet, base + 4, 0);
  packet.set(offending.slice(0, quoted), base + 8);
  writeU16(packet, base + 2, checksum(packet.slice(base, total)));
  return packet;
}

function checksum(data: Uint8Array): number {
  let sum = 0;
  for (let i = 0; i + 1 < data.length; i += 2) {
    sum += (data[i] << 8) | data[i + 1];
  }
  if (data.length % 2 === 1) {
    sum += data[data.length - 1] << 8;
  }
  while ((sum >> 16) !== 0) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return (~sum) & 0xffff;
}

/** Build a TCP segment inside a fresh IPv4 header addressed to `srcAddress`. */
export function buildTcpPacket(
  srcAddress: string, dstAddress: string,
  srcPort: number, dstPort: number,
  seq: number, ack: number, flags: number,
  payload: Uint8Array
): Uint8Array {
  const src = parseAddress(srcAddress);
  const dst = parseAddress(dstAddress);
  const tcpLength = 20 + payload.length;
  const total = 20 + tcpLength;
  const packet = new Uint8Array(total);
  packet[0] = 0x45;
  packet[1] = 0;
  writeU16(packet, 2, total);
  writeU16(packet, 4, 0);
  writeU16(packet, 6, 0x4000);
  packet[8] = 64;
  packet[9] = PROTO_TCP;
  writeU16(packet, 10, 0);
  packet.set(src, 12);
  packet.set(dst, 16);
  writeU16(packet, 10, checksum(packet.slice(0, 20)));

  const base = 20;
  writeU16(packet, base, srcPort);
  writeU16(packet, base + 2, dstPort);
  writeU32(packet, base + 4, seq);
  writeU32(packet, base + 8, ack);
  packet[base + 12] = 0x50;
  packet[base + 13] = flags;
  writeU16(packet, base + 14, 65535);
  writeU16(packet, base + 16, 0);
  writeU16(packet, base + 18, 0);
  packet.set(payload, base + 20);

  // Pseudo header: src, dst, zero, protocol, tcp length.
  const pseudo = new Uint8Array(12 + tcpLength);
  pseudo.set(src, 0);
  pseudo.set(dst, 4);
  pseudo[9] = PROTO_TCP;
  writeU16(pseudo, 10, tcpLength);
  pseudo.set(packet.slice(base, base + tcpLength), 12);
  writeU16(packet, base + 16, checksum(pseudo));
  return packet;
}

/** Build a UDP datagram inside a fresh IPv4 header addressed to `srcAddress`. */
export function buildUdpPacket(
  srcAddress: string, dstAddress: string,
  srcPort: number, dstPort: number,
  payload: Uint8Array
): Uint8Array {
  const src = parseAddress(srcAddress);
  const dst = parseAddress(dstAddress);
  const udpLength = 8 + payload.length;
  const total = 20 + udpLength;
  const packet = new Uint8Array(total);
  packet[0] = 0x45;
  writeU16(packet, 2, total);
  writeU16(packet, 6, 0x4000);
  packet[8] = 64;
  packet[9] = PROTO_UDP;
  packet.set(src, 12);
  packet.set(dst, 16);
  writeU16(packet, 10, checksum(packet.slice(0, 20)));

  const base = 20;
  writeU16(packet, base, srcPort);
  writeU16(packet, base + 2, dstPort);
  writeU16(packet, base + 4, udpLength);
  writeU16(packet, base + 6, 0);
  packet.set(payload, base + 8);

  const pseudo = new Uint8Array(12 + udpLength);
  pseudo.set(src, 0);
  pseudo.set(dst, 4);
  pseudo[9] = PROTO_UDP;
  writeU16(pseudo, 10, udpLength);
  pseudo.set(packet.slice(base, base + udpLength), 12);
  const sum = checksum(pseudo);
  writeU16(packet, base + 6, sum === 0 ? 0xffff : sum);
  return packet;
}
