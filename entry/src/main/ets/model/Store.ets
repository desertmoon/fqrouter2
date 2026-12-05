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

/**
 * Which parts of the config a save() call is allowed to overwrite.
 *
 * Two processes hold a Store at the same time: the page edits nodes and
 * subscriptions, the VPN extension counts traffic. Each one only owns some of
 * the fields, so each save has to say which ones it means.
 */
export enum StoreField {
  None = 0,
  Nodes = 1,
  Subscriptions = 2,
  Selected = 4,
  Enabled = 8,
  All = 15
}

export class Store {
  private static instance: Store | undefined = undefined;
  private config: AppConfig = emptyConfig();
  private filePath: string = '';
  private ready: boolean = false;
  /**
   * Traffic counters as this process last flushed them to disk.
   *
   * Only the extension accumulates traffic, and it holds its own Store instance
   * for the whole life of the tunnel. To merge its counters into a file the UI
   * process may have rewritten meanwhile, we need to know how much of the running
   * total is already on disk: the difference is what still has to be added.
   */
  private trafficFlushed: Record<string, number> = {};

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
        this.trafficFlushed = {};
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
      this.trafficFlushed = Store.copyTraffic(this.config.traffic);
      hilog.info(DOMAIN, TAG, 'loaded %{public}d node(s)', this.config.nodes.length);
    } catch (e) {
      hilog.error(DOMAIN, TAG, 'load failed: %{public}s', JSON.stringify(e));
      this.config = emptyConfig();
      this.trafficFlushed = {};
    }
    return this.config;
  }

  private static copyTraffic(traffic: Record<string, number>): Record<string, number> {
    const copy: Record<string, number> = {};
    for (const key of Object.keys(traffic)) {
      copy[key] = traffic[key];
    }
    return copy;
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

  /**
   * Write the config back, merging with whatever another process may have saved.
   *
   * Both the page and the VPN extension hold a Store, and each only edits part of
   * the config. Writing our whole copy would resurrect the node list the other
   * process has since replaced -- that is exactly how an imported subscription
   * disappeared on the next restart: the extension had loaded the file before the
   * import, and its save() on shutdown put the old 19 nodes back.
   *
   * So: re-read the file, keep its values for every field we do not own, and only
   * add the traffic deltas (only the extension accumulates, and it knows how much
   * it already flushed).
   */
  save(fields: StoreField = StoreField.All): void {
    let merged: AppConfig = this.config;
    if (fields !== StoreField.All) {
      merged = this.mergeWithDisk(fields);
      this.config = merged;
    }
    const text = JSON.stringify(merged);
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
      this.trafficFlushed = Store.copyTraffic(merged.traffic);
    } catch (e) {
      hilog.error(DOMAIN, TAG, 'save failed: %{public}s', JSON.stringify(e));
    }
  }

  /** Read the file (if any) and overlay the fields this process owns. */
  private mergeWithDisk(fields: StoreField): AppConfig {
    let onDisk: AppConfig | undefined = undefined;
    try {
      if (fileIo.accessSync(this.filePath)) {
        const stat = fileIo.statSync(this.filePath);
        const buffer = new ArrayBuffer(stat.size);
        const file = fileIo.openSync(this.filePath, fileIo.OpenMode.READ_ONLY);
        try {
          fileIo.readSync(file.fd, buffer);
        } finally {
          fileIo.closeSync(file);
        }
        const text = new util.TextDecoder('utf-8').decodeToString(new Uint8Array(buffer));
        onDisk = Store.normalize(JSON.parse(text) as AppConfig);
      }
    } catch (e) {
      hilog.warn(DOMAIN, TAG, 'could not re-read before save: %{public}s', JSON.stringify(e));
      onDisk = undefined;
    }
    const merged = onDisk !== undefined ? onDisk : emptyConfig();
    if ((fields & StoreField.Nodes) !== 0) {
      merged.nodes = this.config.nodes;
    }
    if ((fields & StoreField.Subscriptions) !== 0) {
      merged.subscriptions = this.config.subscriptions;
    }
    if ((fields & StoreField.Selected) !== 0) {
      merged.selectedNode = this.config.selectedNode;
    }
    if ((fields & StoreField.Enabled) !== 0) {
      merged.enabled = this.config.enabled;
    }
    merged.traffic = Store.mergeTraffic(onDisk !== undefined ? onDisk.traffic : {}, this.config.traffic, this.trafficFlushed);
    return merged;
  }

  /**
   * Add only the traffic this process produced since its last flush.
   *
   * The extension counts bytes for the whole tunnel, so its totals grow; the file
   * may meanwhile have been rewritten by the page. Adding (ours - flushed) to the
   * file's value keeps both correct without double counting.
   */
  private static mergeTraffic(onDisk: Record<string, number>, ours: Record<string, number>,
    flushed: Record<string, number>): Record<string, number> {
    const merged = Store.copyTraffic(onDisk);
    for (const key of Object.keys(ours)) {
      const delta = ours[key] - (flushed[key] ?? 0);
      if (delta !== 0) {
        merged[key] = (merged[key] ?? 0) + delta;
      }
    }
    return merged;
  }

  setNodes(nodes: ProxyNode[]): void {
    this.config.nodes = nodes;
    if (this.config.selectedNode >= nodes.length) {
      this.config.selectedNode = nodes.length > 0 ? 0 : -1;
    }
    this.save(StoreField.Nodes | StoreField.Selected);
  }

  setSubscriptions(subs: Subscription[]): void {
    this.config.subscriptions = subs;
    this.save(StoreField.Subscriptions);
  }

  selectNode(index: number): void {
    this.config.selectedNode = index;
    this.save(StoreField.Selected);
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
    this.save(StoreField.Nodes);
  }

  setEnabled(enabled: boolean): void {
    this.config.enabled = enabled;
    this.save(StoreField.Enabled);
  }

  /**
   * Count bytes for a node.
   *
   * Deliberately not persisted: the extension calls this for every packet, and a
   * write per packet would be pointless. The counter reaches the file on the next
   * save(), which adds the difference against the last flushed value.
   */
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
