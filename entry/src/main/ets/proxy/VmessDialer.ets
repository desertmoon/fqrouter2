/*
 * VmessDialer — VMess (AEAD) nodes, e.g. the ones ktm hands out.
 *
 * VMess has no REALITY-style pre-connect protect requirement: the carrier is a
 * plain TCP (optionally TLS + WebSocket) socket, so Stream.connectTcp() protects
 * it before connecting exactly like the VLESS non-REALITY path does.
 */
import { hilog } from '@kit.PerformanceAnalysisKit';
import { Stream } from './Stream';
import { Dialer } from './Dialer';
import { ProxyNode } from '../model/Types';
import { VmessStream } from './VmessStream';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-vmess';

export class VmessDialer implements Dialer {
  private node: ProxyNode;
  private protect: ((fd: number) => Promise<void>) | undefined = undefined;

  constructor(node: ProxyNode) {
    this.node = node;
  }

  setProtect(protect: ((fd: number) => Promise<void>) | undefined): void {
    this.protect = protect;
  }

  validate(): string {
    const uuid = this.node.uuid !== undefined ? this.node.uuid : '';
    if (uuid.length === 0) {
      return 'VMess 缺少 UUID';
    }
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
    const uuid: string = this.node.uuid !== undefined ? this.node.uuid : '';
    const network: string = (this.node.network !== undefined ? this.node.network : 'tcp').toLowerCase();
    const security: string = (this.node.security !== undefined ? this.node.security : '').toLowerCase();
    const wsPath: string = this.node.wsPath !== undefined ? this.node.wsPath : '/';
    const wsHost: string = this.node.wsHost !== undefined ? this.node.wsHost : '';
    const sni: string = this.node.sni !== undefined ? this.node.sni : '';
    const alpn: string = this.node.alpn !== undefined ? this.node.alpn : '';

    // Same reason as the VLESS dialer: prefer the address resolved before the
    // tunnel came up, because a lookup made inside the tunnel is captured by our
    // own relay and times the system resolver out.
    //
    // The host name is appended as the last candidate, never replaced by the
    // pre-resolved list: providers front these endpoints with GSLB, so a cached
    // answer goes stale within minutes and then times out while a fresh lookup
    // would have succeeded. Since DNS inside the tunnel is forwarded to the
    // physical resolver, that last attempt can still resolve.
    const candidates: string[] = [];
    if (this.node.resolvedHosts !== undefined) {
      for (const address of this.node.resolvedHosts) {
        if (!candidates.includes(address)) {
          candidates.push(address);
        }
      }
    }
    if (!candidates.includes(this.node.host)) {
      candidates.push(this.node.host);
    }
    let lastError: Error = new Error('VMess: no candidate address');
    for (const endpoint of candidates) {
      try {
        hilog.info(DOMAIN, TAG, 'vmess dial start for %{public}s:%{public}d via node %{public}s:%{public}d',
          host, port, endpoint, this.node.port);
        return await VmessStream.connect({
          host: endpoint,
          port: this.node.port,
          uuid: uuid,
          targetHost: host,
          targetPort: port,
          tls: security === 'tls',
          sni: sni,
          alpn: alpn,
          insecure: this.node.insecure === true,
          network: network,
          wsPath: wsPath,
          wsHost: wsHost
        }, this.protect);
      } catch (e) {
        lastError = e instanceof Error ? e : new Error(String(e));
        hilog.warn(DOMAIN, TAG, 'vmess dial via %{public}s failed: %{public}s',
          endpoint, lastError.message);
      }
    }
    throw lastError;
  }
}
