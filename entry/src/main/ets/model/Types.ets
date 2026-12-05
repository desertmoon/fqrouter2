/**
 * Proxy / subscription data model shared by the UI and the VPN extension.
 */

export type ProxyType = 'VLESS' | 'Hysteria2' | 'Shadowsocks' | 'HTTP' | 'VMess';

/** A single proxy node, mirroring the fields fqrouter3 stores in private_servers. */
export interface ProxyNode {
  /** Stable id, also used as the key in the persisted map. */
  id: string;
  name: string;
  type: ProxyType;
  host: string;
  port: number;

  // VLESS / VMess
  uuid?: string;
  flow?: string;
  network?: string;
  security?: string;
  sni?: string;
  alpn?: string;
  fingerprint?: string;
  publicKey?: string;
  shortId?: string;
  spiderX?: string;
  wsPath?: string;
  wsHost?: string;
  grpcService?: string;
  xhttpPath?: string;
  xhttpMode?: string;

  // Hysteria2
  password?: string;
  obfs?: string;
  obfsPassword?: string;
  up?: string;
  down?: string;
  congestion?: string;
  udpIdleTimeout?: number;

  // shared
  pinSha256?: string;
  insecure?: boolean;

  /**
   * IPv4 literals for `host`, resolved *before* the tunnel comes up.
   *
   * Once the TUN is installed every name lookup made inside this process is
   * captured by our own relay: the query goes out on a protected socket and the
   * answer is written back into the TUN, which measured ~4 s per round trip and
   * made the system resolver give up with EAI_AGAIN. The native dialers therefore
   * receive these addresses instead of the name, while `host` is still used for SNI.
   * Several entries are kept because a GSLB answer can point at a node that does
   * not answer QUIC; the dialer walks the list until one handshake succeeds.
   */
  resolvedHosts?: string[];

  /** Set when the node came from a subscription; lets a refresh replace it exactly. */
  subscriptionId?: string;
}

/** A subscription: a URL plus the ids of the nodes it produced. */
export interface Subscription {
  id: string;
  url: string;
  nodeIds: string[];
  importedAt: number;
}

/** Persisted application state. */
export interface AppConfig {
  nodes: ProxyNode[];
  subscriptions: Subscription[];
  /** Index of the node the user picked, -1 when none. */
  selectedNode: number;
  /** Whether the user asked for the VPN to be up. */
  enabled: boolean;
  /** Traffic counters, keyed by node id, in bytes. */
  traffic: Record<string, number>;
}

export function emptyConfig(): AppConfig {
  return {
    nodes: [],
    subscriptions: [],
    selectedNode: -1,
    enabled: false,
    traffic: {}
  };
}

/** Human readable label, e.g. "VLESS us.example.com:443". */
export function describeNode(node: ProxyNode): string {
  if (node.name && node.name.length > 0) {
    return node.name;
  }
  return `${node.type} ${node.host}:${node.port}`;
}
