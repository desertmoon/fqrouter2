/**
 * Persistence for the app config, plus small helpers around the app sandbox.
 *
 * HarmonyOS gives each app a private files directory; we keep a single JSON file
 * there. Writes go through a temp file + rename so a crash mid-write cannot leave
 * a truncated config behind.
 */
import { fileIo } from '@kit.CoreFileKit';
import { common } from '@kit.AbilityKit';
import { util } from '@kit.ArkTS';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { AppConfig, emptyConfig, ProxyNode, Subscription } from './Types';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-store';
const CONFIG_FILE = 'fqrouter2.json';

export class Store {
  private static instance: Store | undefined = undefined;
  private config: AppConfig = emptyConfig();
  private filePath: string = '';
  private ready: boolean = false;

  static getInstance(): Store {
    if (Store.instance === undefined) {
      Store.instance = new Store();
    }
    return Store.instance;
  }

  /** Must be called once with an ability context before any read/write. */
  init(context: common.Context): void {
    if (this.ready) {
      return;
    }
    this.filePath = `${context.filesDir}/${CONFIG_FILE}`;
    this.ready = true;
    this.load();
  }

  get path(): string {
    return this.filePath;
  }

  load(): AppConfig {
    try {
      if (!fileIo.accessSync(this.filePath)) {
        hilog.info(DOMAIN, TAG, 'no config yet, starting empty');
        this.config = emptyConfig();
        return this.config;
      }
      const stat = fileIo.statSync(this.filePath);
      const buffer = new ArrayBuffer(stat.size);
      const file = fileIo.openSync(this.filePath, fileIo.OpenMode.READ_ONLY);
      try {
        fileIo.readSync(file.fd, buffer);
      } finally {
        fileIo.closeSync(file);
      }
      const text = new util.TextDecoder('utf-8').decodeToString(new Uint8Array(buffer));
      const parsed = JSON.parse(text) as AppConfig;
      this.config = Store.normalize(parsed);
      hilog.info(DOMAIN, TAG, 'loaded %{public}d node(s)', this.config.nodes.length);
    } catch (e) {
      hilog.error(DOMAIN, TAG, 'load failed: %{public}s', JSON.stringify(e));
      this.config = emptyConfig();
    }
    return this.config;
  }

  /** Fill in fields an older config file may lack. */
  private static normalize(parsed: AppConfig): AppConfig {
    const config = emptyConfig();
    if (parsed === null || parsed === undefined) {
      return config;
    }
    config.nodes = Array.isArray(parsed.nodes) ? parsed.nodes : [];
    config.subscriptions = Array.isArray(parsed.subscriptions) ? parsed.subscriptions : [];
    config.selectedNode = typeof parsed.selectedNode === 'number' ? parsed.selectedNode : -1;
    config.enabled = parsed.enabled === true;
    config.traffic = parsed.traffic !== undefined && parsed.traffic !== null ? parsed.traffic : {};
    return config;
  }

  get(): AppConfig {
    return this.config;
  }

  save(): void {
    const text = JSON.stringify(this.config);
    const tmpPath = `${this.filePath}.tmp`;
    try {
      const file = fileIo.openSync(tmpPath, fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
      try {
        fileIo.writeSync(file.fd, text);
        fileIo.fsyncSync(file.fd);
      } finally {
        fileIo.closeSync(file);
      }
      fileIo.renameSync(tmpPath, this.filePath);
    } catch (e) {
      hilog.error(DOMAIN, TAG, 'save failed: %{public}s', JSON.stringify(e));
    }
  }

  setNodes(nodes: ProxyNode[]): void {
    this.config.nodes = nodes;
    if (this.config.selectedNode >= nodes.length) {
      this.config.selectedNode = nodes.length > 0 ? 0 : -1;
    }
    this.save();
  }

  setSubscriptions(subs: Subscription[]): void {
    this.config.subscriptions = subs;
    this.save();
  }

  selectNode(index: number): void {
    this.config.selectedNode = index;
    this.save();
  }

  /**
   * Persist a node's freshly resolved addresses.
   *
   * The address cache has to survive into the VPN extension process, which reads
   * the store from disk; keeping it only in this process's copy would be lost the
   * moment the extension starts.
   */
  updateNode(node: ProxyNode): void {
    const index = this.config.nodes.findIndex((candidate: ProxyNode) => candidate.id === node.id);
    if (index < 0) {
      return;
    }
    this.config.nodes[index] = node;
    this.save();
  }

  setEnabled(enabled: boolean): void {
    this.config.enabled = enabled;
    this.save();
  }

  addTraffic(nodeId: string, bytes: number): void {
    const current = this.config.traffic[nodeId] ?? 0;
    this.config.traffic[nodeId] = current + bytes;
  }

  /** Format a byte count the way the proxy list shows it. */
  static formatBytes(bytes: number): string {
    if (bytes < 1024) {
      return `${bytes} B`;
    }
    if (bytes < 1024 * 1024) {
      return `${(bytes / 1024).toFixed(2)} KB`;
    }
    if (bytes < 1024 * 1024 * 1024) {
      return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
    }
    return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
  }
}
