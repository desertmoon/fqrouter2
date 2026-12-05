/**
 * Subscription import: fetch a URL, parse it, and merge the result into the
 * stored node list.
 *
 * Refresh replaces the nodes a subscription produced before, so a provider that
 * removes a server does not leave a dead entry behind. Nodes added by hand are
 * never touched.
 */
import { http } from '@kit.NetworkKit';
import { util } from '@kit.ArkTS';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { parseSubscription, ParseResult } from './Subscription';
import { ProxyNode, Subscription } from './Types';
import { Store } from './Store';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-subs';
const TIMEOUT_MS = 20000;
const MAX_BYTES = 4 * 1024 * 1024;
/**
 * Resolvers used for subscription downloads.
 *
 * The system resolver on a phone that has ever run another VPN can be left
 * pointing at that VPN's fake-ip range (198.18.0.0/15), which turns a
 * subscription host into an address that cannot be dialled from here - the
 * download then times out with no hint about why. Asking these directly keeps
 * the import working regardless of what the system resolver says.
 */
const DNS_SERVERS: string[] = ['223.5.5.5', '119.29.29.29'];

export interface ImportResult {
  ok: boolean;
  message: string;
  added: number;
  skipped: number;
}

export class SubscriptionService {
  /** Download and import `url`, returning a message suitable for the UI. */
  static async import(store: Store, url: string): Promise<ImportResult> {
    const trimmed = url.trim();
    if (trimmed.length === 0) {
      return { ok: false, message: '订阅地址必填', added: 0, skipped: 0 };
    }
    if (!trimmed.startsWith('http://') && !trimmed.startsWith('https://')) {
      return { ok: false, message: '订阅地址必须以 http:// 或 https:// 开头', added: 0, skipped: 0 };
    }
    let body = '';
    try {
      body = await SubscriptionService.download(trimmed);
    } catch (e) {
      const reason = e instanceof Error ? e.message : JSON.stringify(e);
      hilog.error(DOMAIN, TAG, 'download %{public}s failed: %{public}s', trimmed, reason);
      return { ok: false, message: `下载失败：${reason}`, added: 0, skipped: 0 };
    }
    if (body.length > MAX_BYTES) {
      return { ok: false, message: '订阅内容过大', added: 0, skipped: 0 };
    }
    const parsed: ParseResult = parseSubscription(body);
    if (parsed.nodes.length === 0) {
      const detail = parsed.problems.length > 0 ? parsed.problems.join('; ') : 'unrecognised subscription format';
      return { ok: false, message: `没有可导入的节点：${detail}`, added: 0, skipped: 0 };
    }
    const subscriptionId = `sub-${Date.now()}`;
    const added = SubscriptionService.merge(store, subscriptionId, trimmed, parsed.nodes);
    hilog.info(DOMAIN, TAG, 'imported %{public}d node(s) from %{public}s', added, trimmed);
    return { ok: true, message: `已导入 ${added} 个节点`, added, skipped: parsed.problems.length };
  }

  /** Re-download every subscription and replace its nodes. */
  static async refreshAll(store: Store): Promise<ImportResult> {
    const config = store.get();
    if (config.subscriptions.length === 0) {
      return { ok: false, message: '还没有订阅', added: 0, skipped: 0 };
    }
    const failures: string[] = [];
    let total = 0;
    for (const subscription of config.subscriptions) {
      try {
        const body = await SubscriptionService.download(subscription.url);
        const parsed = parseSubscription(body);
        if (parsed.nodes.length === 0) {
          failures.push(`${subscription.url}: 没有可导入的节点`);
          continue;
        }
        total += SubscriptionService.merge(store, subscription.id, subscription.url, parsed.nodes);
      } catch (e) {
        const reason = e instanceof Error ? e.message : JSON.stringify(e);
        failures.push(`${subscription.url}: ${reason}`);
      }
    }
    if (failures.length > 0) {
      return { ok: false, message: `部分订阅刷新失败：\n${failures.join('\n')}`, added: total, skipped: failures.length };
    }
    return { ok: true, message: `已刷新 ${total} 个节点`, added: total, skipped: 0 };
  }

  /** Remove a subscription together with the nodes it created. */
  static remove(store: Store, subscriptionId: string): void {
    const config = store.get();
    const keptNodes: ProxyNode[] = [];
    const keptSubs: Subscription[] = [];
    for (const node of config.nodes) {
      if (node.subscriptionId !== subscriptionId) {
        keptNodes.push(node);
      }
    }
    for (const subscription of config.subscriptions) {
      if (subscription.id !== subscriptionId) {
        keptSubs.push(subscription);
      }
    }
    store.setNodes(keptNodes);
    store.setSubscriptions(keptSubs);
  }

  /**
   * Replace the nodes belonging to `subscriptionId` with `nodes`, leaving every
   * other node alone. Returns the number of nodes added.
   */
  private static merge(store: Store, subscriptionId: string, url: string, nodes: ProxyNode[]): number {
    const config = store.get();
    const kept: ProxyNode[] = [];
    for (const node of config.nodes) {
      if (node.subscriptionId !== subscriptionId) {
        kept.push(node);
      }
    }
    const nodeIds: string[] = [];
    for (let i = 0; i < nodes.length; i++) {
      const node = nodes[i];
      const id = `${subscriptionId}-${i}`;
      node.id = id;
      node.subscriptionId = subscriptionId;
      kept.push(node);
      nodeIds.push(id);
    }
    store.setNodes(kept);

    const subscriptions: Subscription[] = [];
    let replaced = false;
    for (const subscription of config.subscriptions) {
      if (subscription.id === subscriptionId) {
        subscriptions.push({ id: subscriptionId, url, nodeIds, importedAt: Date.now() });
        replaced = true;
      } else {
        subscriptions.push(subscription);
      }
    }
    if (!replaced) {
      subscriptions.push({ id: subscriptionId, url, nodeIds, importedAt: Date.now() });
    }
    store.setSubscriptions(subscriptions);
    return nodes.length;
  }

  private static async download(url: string): Promise<string> {
    const request = http.createHttp();
    try {
      const response = await request.request(url, {
        method: http.RequestMethod.GET,
        connectTimeout: TIMEOUT_MS,
        readTimeout: TIMEOUT_MS,
        header: { 'User-Agent': 'fqrouter2/2.0.0' },
        dnsServers: DNS_SERVERS
      });
      if (response.responseCode !== 200) {
        throw new Error(`HTTP ${response.responseCode}`);
      }
      if (typeof response.result === 'string') {
        return response.result;
      }
      if (response.result instanceof ArrayBuffer) {
        return new util.TextDecoder('utf-8').decodeToString(new Uint8Array(response.result));
      }
      return JSON.stringify(response.result);
    } finally {
      request.destroy();
    }
  }
}
