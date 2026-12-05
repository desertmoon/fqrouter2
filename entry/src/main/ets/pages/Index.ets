/**
 * Main page: connection switch, selected node, proxy list, and subscription
 * management. Everything lives on one scrollable page, mirroring the Android
 * app's home screen.
 */
import { common, Want } from '@kit.AbilityKit';
import { promptAction } from '@kit.ArkUI';
import { connection, vpnExtension } from '@kit.NetworkKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { Store } from '../model/Store';
import { describeNode, ProxyNode, ProxyType, Subscription } from '../model/Types';
import { SubscriptionService, ImportResult } from '../model/SubscriptionService';
import { createDialer } from '../proxy/Dialer';
import { isIpLiteral, resolveHostAddresses } from '../model/HostResolver';
import { formatSpeed, NodeTraffic, trafficOf, TRAFFIC_FILE, TrafficBook } from '../model/Traffic';
import { LatencyResult, measureLatencies } from '../model/Latency';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-ui';
/** How long after connecting the VPN net is allowed to not exist yet. */
const VPN_SETTLE_MS = 4000;
/** Consecutive one-second checks with no VPN bearer before believing it. */
const VPN_MISSING_CHECKS = 3;

@Entry
@Component
struct Index {
  @State nodes: ProxyNode[] = [];
  @State subscriptions: Subscription[] = [];
  @State selected: number = -1;
  @State vpnEnabled: boolean = false;
  @State vpnState: string = 'disconnected';
  @State statusText: string = '未连接';
  @State subscriptionUrl: string = '';
  @State busy: boolean = false;
  @State trafficText: string = '0 B';
  /** Per-node counters, refreshed by the extension once a second. */
  @State trafficRows: NodeTraffic[] = [];
  /** TCP handshake time per node id, in ms; -1 means unreachable. */
  @State latencies: Map<string, number> = new Map();
  @State errorText: string = '';

  private store: Store = Store.getInstance();
  private context: common.UIAbilityContext | undefined = undefined;
  private pollTimer: number = -1;
  /** When the current "connected" state was first observed, 0 when settled. */
  private connectedAt: number = 0;
  /** Consecutive checks that found no VPN bearer. */
  private missingChecks: number = 0;
  /** True while a measurement pass is running, so passes cannot overlap. */
  private probing: boolean = false;

  aboutToAppear(): void {
    this.context = getContext(this) as common.UIAbilityContext;
    this.store.init(this.context);
    this.reload();
    this.vpnState = AppStorage.get<string>('vpnState') ?? 'disconnected';
    this.startPolling();
  }

  aboutToDisappear(): void {
    if (this.pollTimer !== -1) {
      clearInterval(this.pollTimer);
      this.pollTimer = -1;
    }
  }

  /**
   * The VPN extension runs in its own process and reports the real outcome
   * through AppStorage. Without polling, the page would keep showing whatever
   * state the start request optimistically assumed.
   */
  private startPolling(): void {
    this.pollTimer = setInterval(() => {
      const state = AppStorage.get<string>('vpnState');
      const error = AppStorage.get<string>('vpnError');
      let dirty = false;
      if (state !== undefined && state !== this.vpnState) {
        this.vpnState = state;
        dirty = true;
      }
      if (error !== undefined && error.length > 0 && error !== this.errorText) {
        this.errorText = error;
        dirty = true;
      }
      const traffic = AppStorage.get<number>('vpnTraffic');
      if (traffic !== undefined) {
        this.trafficText = Store.formatBytes(traffic);
        dirty = true;
      }
      // The extension counts bytes in its own process, so it publishes the
      // per-node table through a file in the shared sandbox rather than through
      // AppStorage, which does not cross a process boundary.
      if (this.context !== undefined) {
        this.trafficRows = TrafficBook.read(`${this.context.filesDir}/${TRAFFIC_FILE}`);
      }
      // AppStorage only carries what the extension managed to write before it
      // went away: when the process is killed (by the system, or a crash) it
      // never gets to report anything, so the page kept claiming "已连接" over a
      // tunnel that no longer existed. The TUN interface is the ground truth —
      // if it is gone, the tunnel is gone, whatever the last reported state was.
      if (this.vpnState === 'connected') {
        if (this.vpnInterfacePresent()) {
          this.missingChecks = 0;
          this.connectedAt = 0;
        } else if (this.connectedAt === 0) {
          // The network stack registers the VPN net a moment after create()
          // returns, so the first checks after connecting see no bearer and
          // must not be read as "the tunnel died".
          this.connectedAt = Date.now();
          this.missingChecks = 0;
        } else if (Date.now() - this.connectedAt > VPN_SETTLE_MS) {
          this.missingChecks++;
          if (this.missingChecks >= VPN_MISSING_CHECKS) {
            hilog.warn(DOMAIN, TAG, 'vpn interface disappeared, marking the tunnel as disconnected');
            this.vpnState = 'disconnected';
            this.vpnEnabled = false;
            this.errorText = 'VPN 已断开';
            AppStorage.setOrCreate('vpnState', 'disconnected');
            AppStorage.setOrCreate('vpnError', this.errorText);
            this.store.setEnabled(false);
            this.missingChecks = 0;
            this.connectedAt = 0;
            dirty = true;
          }
        }
      }
      if (dirty) {
        this.updateStatus();
      }
    }, 1000);
  }

  /**
   * Whether a VPN bearer network is still up.
   *
   * The extension names its interface multitun-vpnN, but the numbering depends
   * on how many VPNs came before it, so the bearer type is what gets checked
   * rather than the name. Any failure to ask is reported as "present": a
   * transient error must not tear down a working tunnel in the UI.
   */
  private vpnInterfacePresent(): boolean {
    try {
      const nets = connection.getAllNetsSync();
      for (const net of nets) {
        const capabilities = connection.getNetCapabilitiesSync(net);
        if (capabilities.bearerTypes.indexOf(connection.NetBearType.BEARER_VPN) >= 0) {
          return true;
        }
      }
      return false;
    } catch (e) {
      const err = e as BusinessError;
      hilog.warn(DOMAIN, TAG, 'could not list networks: %{public}s', err.message ?? JSON.stringify(e));
      return true;
    }
  }

  private reload(): void {
    const config = this.store.get();
    this.nodes = config.nodes.slice();
    this.subscriptions = config.subscriptions.slice();
    this.selected = config.selectedNode;
    // config.enabled is only a hint that the user wanted the VPN on last time.
    // AppStorage.vpnState is per-process, so after a restart there is no live
    // VPN to match it: showing "connecting" forever would be a lie.
    const liveState = AppStorage.get<string>('vpnState');
    this.vpnEnabled = liveState === 'connected';
    this.updateStatus();
    this.measureAll();
  }

  /**
   * Measure every node, unless the tunnel is up.
   *
   * A connect() from this process would be captured by our own TUN (only the
   * extension can protect a socket), so probing while connected would send the
   * relay chasing the same node again. The values from before the tunnel came
   * up stay on screen instead.
   */
  private measureAll(): void {
    if (this.probing || this.vpnEnabled || this.nodes.length === 0) {
      return;
    }
    this.probing = true;
    const targets: ProxyNode[] = this.nodes.slice();
    measureLatencies(targets, (result: LatencyResult) => {
      // Reassign rather than mutate: @State on a Map only notifies on a new
      // reference, and the list has to redraw as each probe lands.
      const updated = new Map(this.latencies);
      updated.set(result.id, result.ms);
      this.latencies = updated;
    }).then(() => {
      this.probing = false;
      hilog.info(DOMAIN, TAG, 'latency pass done for %{public}d node(s)', targets.length);
    }).catch((e: Object) => {
      this.probing = false;
      hilog.warn(DOMAIN, TAG, 'latency pass failed: %{public}s', JSON.stringify(e));
    });
  }

  private updateStatus(): void {
    if (this.vpnState === 'connected') {
      this.statusText = '已连接';
    } else if (this.vpnState === 'failed') {
      this.statusText = '连接失败';
    } else if (this.vpnEnabled) {
      this.statusText = '正在连接…';
    } else {
      this.statusText = '未连接';
    }
    const config = this.store.get();
    let total = 0;
    for (const node of config.nodes) {
      total += config.traffic[node.id] ?? 0;
    }
    this.trafficText = Store.formatBytes(total);
  }

  /**
   * Cache the node's IPv4 addresses before the tunnel takes over DNS.
   *
   * The VPN extension runs behind the TUN it creates, so any name lookup it does
   * travels through that tunnel and deadlocks: the tunnel needs the address to
   * come up, and the lookup needs the tunnel to reach a resolver. Doing it here,
   * in the UI process on the physical network, breaks the cycle.
   */
  private async resolveNodeHost(node: ProxyNode): Promise<void> {
    if (isIpLiteral(node.host)) {
      return;
    }
    const found = await resolveHostAddresses(node.host);
    if (found.length === 0) {
      return;
    }
    node.resolvedHosts = found;
    this.store.updateNode(node);
  }

  /** Ask the system to start our VPN extension ability. */
  private async connect(): Promise<void> {
    if (this.selected < 0 || this.selected >= this.nodes.length) {
      promptAction.showToast({ message: '请先选择一个节点' });
      return;
    }
    const node = this.nodes[this.selected];
    const problem = this.validateNode(node);
    if (problem.length > 0) {
      promptAction.showToast({ message: problem });
      return;
    }
    this.busy = true;
    this.errorText = '';
    try {
      this.store.selectNode(this.selected);
      this.store.setEnabled(true);
      // Resolve the node name here, in the UI process, while the physical network
      // still answers DNS. The extension runs behind the TUN and cannot look names
      // up at all: its queries go through the tunnel it is trying to build, so it
      // times out with EAI_AGAIN and the node is never dialled.
      await this.resolveNodeHost(node);
      const want: Want = {
        bundleName: 'fq.router2.app',
        moduleName: 'entry',
        abilityName: 'FqVpnExtension'
      };
      hilog.info(DOMAIN, TAG, 'requesting vpn extension start');
      // The system may wait for a user authorization dialog that never shows up
      // on every device, leaving this promise unsettled forever. The timeout
      // only releases the UI: the extension reports the real outcome through
      // AppStorage.vpnState, so a timeout must not be read as success.
      let timedOut = false;
      await Promise.race([
        vpnExtension.startVpnExtensionAbility(want),
        new Promise<void>((resolve: () => void) => {
          setTimeout(() => {
            timedOut = true;
            hilog.warn(DOMAIN, TAG, 'startVpnExtensionAbility did not settle within 10s');
            resolve();
          }, 10000);
        })
      ]);
      if (timedOut) {
        this.errorText = '系统未响应 VPN 授权请求';
        this.vpnState = 'failed';
        this.store.setEnabled(false);
        this.vpnEnabled = false;
        promptAction.showToast({ message: this.errorText });
      } else {
        this.vpnState = 'connected';
        this.vpnEnabled = true;
        // The extension writes vpnError when it fails and nobody clears it
        // afterwards, so a tunnel that is now healthy kept showing the message
        // from the previous attempt right under "已连接".
        this.errorText = '';
        AppStorage.setOrCreate('vpnState', 'connected');
        AppStorage.setOrCreate('vpnError', '');
        this.connectedAt = 0;
        this.missingChecks = 0;
      }
    } catch (e) {
      const err = e as BusinessError;
      this.errorText = `启动失败：${err.code ?? ''} ${err.message ?? JSON.stringify(e)}`;
      hilog.error(DOMAIN, TAG, 'start vpn failed: %{public}s', this.errorText);
      this.vpnState = 'failed';
      this.store.setEnabled(false);
      this.vpnEnabled = false;
    } finally {
      this.busy = false;
      this.updateStatus();
    }
  }

  /**
   * Select a node, restarting the tunnel when one is already up.
   *
   * The extension reads the node once, when it starts, and keeps that snapshot
   * for the life of the TUN. Saving a new selection without restarting leaves
   * the old node carrying the traffic while the UI claims otherwise, so a
   * switch while connected is a disconnect followed by a connect.
   */
  private async selectNode(index: number): Promise<void> {
    if (index === this.selected || this.busy) {
      return;
    }
    const wasEnabled = this.vpnEnabled;
    this.selected = index;
    this.store.selectNode(index);
    if (!wasEnabled) {
      this.updateStatus();
      return;
    }
    hilog.info(DOMAIN, TAG, 'node switched while connected, restarting the tunnel');
    await this.disconnect();
    await this.connect();
  }

  private async disconnect(): Promise<void> {
    this.busy = true;
    try {
      const want: Want = { bundleName: 'fq.router2.app', abilityName: 'FqVpnExtension' };
      await vpnExtension.stopVpnExtensionAbility(want);
    } catch (e) {
      hilog.warn(DOMAIN, TAG, 'stop vpn failed: %{public}s', JSON.stringify(e));
    }
    this.store.setEnabled(false);
    this.vpnEnabled = false;
    this.vpnState = 'disconnected';
    this.connectedAt = 0;
    this.missingChecks = 0;
    AppStorage.setOrCreate('vpnState', 'disconnected');
    this.busy = false;
    this.updateStatus();
  }

  /** Reject a node before the VPN starts rather than failing inside it. */
  private validateNode(node: ProxyNode): string {
    try {
      return createDialer(node).validate();
    } catch (e) {
      return e instanceof Error ? e.message : JSON.stringify(e);
    }
  }

  private async importSubscription(): Promise<void> {
    this.busy = true;
    const result: ImportResult = await SubscriptionService.import(this.store, this.subscriptionUrl);
    this.busy = false;
    promptAction.showToast({ message: result.message });
    if (result.ok) {
      this.subscriptionUrl = '';
      this.reload();
    }
  }

  private async refreshSubscriptions(): Promise<void> {
    this.busy = true;
    const result = await SubscriptionService.refreshAll(this.store);
    this.busy = false;
    promptAction.showToast({ message: result.message });
    this.reload();
  }

  /**
   * The four traffic columns of the Android list, folded onto one line.
   *
   * A phone row is too narrow for a real table, so each direction shows its
   * speed first and the bytes it has carried second, marked with an arrow.
   * Nodes with no traffic yet still get the line, in the secondary colour, so
   * the list does not jump as soon as the first byte arrives.
   */
  /** "32 ms", or "—" until the first probe lands. */
  private latencyText(node: ProxyNode): string {
    const ms = this.latencies.get(node.id);
    if (ms === undefined) {
      return '—';
    }
    if (ms < 0) {
      return '超时';
    }
    return `${ms} ms`;
  }

  /** Green under 100 ms, amber under 300, red beyond, grey when unknown. */
  private latencyColor(node: ProxyNode): ResourceColor {
    const ms = this.latencies.get(node.id);
    if (ms === undefined) {
      return $r('app.color.text_secondary');
    }
    if (ms < 0) {
      return $r('app.color.danger');
    }
    if (ms < 100) {
      return $r('app.color.success');
    }
    if (ms < 300) {
      return $r('app.color.warning');
    }
    return $r('app.color.danger');
  }

  @Builder
  trafficLine(node: ProxyNode) {
    Row() {
      Text(this.latencyText(node))
        .fontSize(11)
        .fontColor(this.latencyColor(node))
      Text(`↓ ${formatSpeed(trafficOf(this.trafficRows, node.id).rxSpeed)}`)
        .fontSize(11)
        .fontColor($r('app.color.text_secondary'))
      Text(` ${Store.formatBytes(trafficOf(this.trafficRows, node.id).rxBytes)}`)
        .fontSize(11)
        .fontColor($r('app.color.text_secondary'))
      Text(`  ↑ ${formatSpeed(trafficOf(this.trafficRows, node.id).txSpeed)}`)
        .fontSize(11)
        .fontColor($r('app.color.text_secondary'))
        .margin({ left: 8 })
      Text(` ${Store.formatBytes(trafficOf(this.trafficRows, node.id).txBytes)}`)
        .fontSize(11)
        .fontColor($r('app.color.text_secondary'))
    }
    .margin({ top: 3 })
    .width('100%')
  }

  build() {
    Column() {
      // ---- status card ----
      Column() {
        Text(this.statusText)
          .fontSize(28)
          .fontWeight(FontWeight.Bold)
          .fontColor(this.vpnState === 'connected' ? $r('app.color.success') : $r('app.color.text_primary'))
        Text(this.selected >= 0 && this.selected < this.nodes.length
          ? describeNode(this.nodes[this.selected]) : '未选择节点')
          .fontSize(14)
          .fontColor($r('app.color.text_secondary'))
          .margin({ top: 6 })
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(`流量 ${this.trafficText}`)
          .fontSize(12)
          .fontColor($r('app.color.text_secondary'))
          .margin({ top: 4 })

        Button(this.vpnEnabled ? '断开' : '连接')
          .width('70%')
          .height(44)
          .margin({ top: 18 })
          .backgroundColor(this.vpnEnabled ? $r('app.color.danger') : $r('app.color.primary'))
          .enabled(!this.busy)
          .onClick(() => {
            if (this.vpnEnabled) {
              this.disconnect();
            } else {
              this.connect();
            }
          })
      }
      .width('100%')
      .padding(20)
      .backgroundColor(Color.White)
      .borderRadius(16)

      if (this.errorText.length > 0) {
        Text(this.errorText)
          .fontSize(12)
          .fontColor($r('app.color.danger'))
          .width('100%')
          .padding({ left: 8, right: 8, top: 6 })
      }

      // ---- node list ----
      Row() {
        Text('节点').fontSize(16).fontWeight(FontWeight.Medium)
        Blank()
        Text(`${this.nodes.length} 个`).fontSize(12).fontColor($r('app.color.text_secondary'))
      }
      .width('100%')
      .padding({ left: 8, right: 8, top: 18, bottom: 6 })

      List({ space: 8 }) {
        ForEach(this.nodes, (node: ProxyNode, index: number) => {
          ListItem() {
            Row() {
              Column() {
                Text(describeNode(node)).fontSize(15).maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                Text(`${node.type} · ${node.host}:${node.port}`)
                  .fontSize(12)
                  .fontColor($r('app.color.text_secondary'))
                  .margin({ top: 2 })
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                this.trafficLine(node)
              }
              .alignItems(HorizontalAlign.Start)
              .layoutWeight(1)

              if (this.selected === index) {
                Text('✓').fontSize(18).fontColor($r('app.color.primary'))
              }
            }
            .width('100%')
            .padding(12)
            .backgroundColor(Color.White)
            .borderRadius(12)
            .onClick(() => {
              this.selectNode(index);
            })
          }
        }, (node: ProxyNode) => node.id)
      }
      .layoutWeight(1)
      .width('100%')

      // ---- subscription section ----
      Column() {
        Row() {
          Text('订阅').fontSize(16).fontWeight(FontWeight.Medium)
          Blank()
          if (this.subscriptions.length > 0) {
            Text('刷新全部')
              .fontSize(13)
              .fontColor($r('app.color.primary'))
              .onClick(() => this.refreshSubscriptions())
          }
        }
        .width('100%')

        Row() {
          TextInput({ placeholder: 'https://example.com/api/v1/client/subscribe?token=...', text: this.subscriptionUrl })
            .layoutWeight(1)
            .height(40)
            .fontSize(13)
            .onChange((value: string) => {
              this.subscriptionUrl = value;
            })
          Button('导入')
            .height(40)
            .margin({ left: 8 })
            .enabled(!this.busy)
            .onClick(() => this.importSubscription())
        }
        .width('100%')
        .margin({ top: 8 })

        ForEach(this.subscriptions, (subscription: Subscription) => {
          Row() {
            Text(subscription.url)
              .fontSize(11)
              .fontColor($r('app.color.text_secondary'))
              .layoutWeight(1)
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
            Text(`${subscription.nodeIds.length} 个`)
              .fontSize(11)
              .fontColor($r('app.color.text_secondary'))
            Text('删除')
              .fontSize(12)
              .fontColor($r('app.color.danger'))
              .margin({ left: 10 })
              .onClick(() => {
                SubscriptionService.remove(this.store, subscription.id);
                this.reload();
              })
          }
          .width('100%')
          .padding({ top: 6 })
        }, (subscription: Subscription) => subscription.id)
      }
      .width('100%')
      .padding(16)
      .backgroundColor(Color.White)
      .borderRadius(16)
      .margin({ top: 12 })
    }
    .width('100%')
    .height('100%')
    .padding(16)
    .backgroundColor($r('app.color.page_background'))
  }
}
