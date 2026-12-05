/**
 * The VPN extension: owns the TUN device and the relay that feeds it.
 *
 * Lifecycle is driven by the UI: it calls vpnExtension.startVpnExtensionAbility()
 * with this ability's name, the system starts us, we create the TUN, and the UI
 * observes state through AppStorage.
 */
import { VpnExtensionAbility } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';
import { vpnExtension, connection } from '@kit.NetworkKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { TunRelay } from '../proxy/TunRelay';
import { Store } from '../model/Store';
import { ProxyNode } from '../model/Types';
import { RelayListener } from '../proxy/TunRelay';

/** Adapts relay callbacks to the store plus AppStorage, so the UI sees traffic. */
class VpnRelayListener implements RelayListener {
  private store: Store;
  private nodeId: string;
  onTrafficCallback: (bytes: number) => void = () => {};
  onErrorCallback: (message: string) => void = () => {};

  constructor(store: Store, nodeId: string) {
    this.store = store;
    this.nodeId = nodeId;
  }

  onTraffic(bytes: number): void {
    this.store.addTraffic(this.nodeId, bytes);
    this.onTrafficCallback(bytes);
  }

  onError(message: string): void {
    this.onErrorCallback(message);
  }
}

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-vpn';

/** Address handed to the TUN; the relay answers on it. */
const TUN_ADDRESS = '10.25.1.2';
const TUN_PREFIX = 24;
const TUN_DNS = '10.25.1.2';

export default class FqVpnExtension extends VpnExtensionAbility {
  private vpnConnection: vpnExtension.VpnConnection | undefined = undefined;
  private relay: TunRelay | undefined = undefined;
  private tunFd: number = -1;
  private trafficTotal: number = 0;

  onCreate(want: Want): void {
    hilog.info(DOMAIN, TAG, 'onCreate');
    this.startRelay();
  }

  onDestroy(): void {
    hilog.info(DOMAIN, TAG, 'onDestroy');
    this.stopRelay();
  }

  private async startRelay(): Promise<void> {
    const store = Store.getInstance();
    store.init(this.context);
    const config = store.get();
    const node: ProxyNode | undefined = config.selectedNode >= 0 ? config.nodes[config.selectedNode] : undefined;
    if (node === undefined) {
      hilog.error(DOMAIN, TAG, 'no node selected');
      AppStorage.setOrCreate('vpnError', '请先选择一个节点');
      return;
    }

    try {
      this.vpnConnection = vpnExtension.createVpnConnection(this.context);
      // generateVpnId() only exists for the multi-VPN feature (API 20+) and is
      // missing from some runtimes even when the SDK level is new enough. It is
      // optional: without a vpnId the system creates a single default VPN.
      let vpnId: string | undefined = undefined;
      try {
        vpnId = await this.vpnConnection.generateVpnId();
      } catch (idError) {
        hilog.warn(DOMAIN, TAG, 'generateVpnId unavailable: %{public}s', JSON.stringify(idError));
      }
      this.tunFd = await this.vpnConnection.create(this.buildConfig(vpnId));
      hilog.info(DOMAIN, TAG, 'tun fd is %{public}d', this.tunFd);
      AppStorage.setOrCreate('vpnFd', this.tunFd);
      AppStorage.setOrCreate('vpnState', 'connected');
      AppStorage.setOrCreate('vpnNode', node.name.length > 0 ? node.name : `${node.type} ${node.host}:${node.port}`);

      const listener = new VpnRelayListener(store, node.id);
      listener.onTrafficCallback = (bytes: number) => {
        this.trafficTotal += bytes;
        AppStorage.setOrCreate('vpnTraffic', this.trafficTotal);
      };
      listener.onErrorCallback = (message: string) => {
        AppStorage.setOrCreate('vpnError', message);
      };
      this.relay = new TunRelay(listener);
      // REALITY sockets are created natively, so they must be protected before
      // they connect or the proxy's own traffic re-enters the TUN.
      const vpnConnection = this.vpnConnection;
      this.relay.setProtect(async (fd: number): Promise<void> => {
        await vpnConnection.protect(fd);
      });
      this.relay.setNode(node);
      this.relay.start(this.tunFd);
    } catch (e) {
      const message = e instanceof Error ? e.message : JSON.stringify(e);
      hilog.error(DOMAIN, TAG, 'start failed: %{public}s', message);
      AppStorage.setOrCreate('vpnError', message);
      AppStorage.setOrCreate('vpnState', 'failed');
    }
  }

  /** Everything the system needs to route traffic into our TUN. */
  private buildConfig(vpnId: string | undefined): vpnExtension.VpnConfig {
    const destination: connection.LinkAddress = {
      address: { address: '0.0.0.0', family: 1 },
      prefixLength: 0
    };
    const gateway: connection.NetAddress = { address: '0.0.0.0', family: 1 };
    const defaultRoute: connection.RouteInfo = {
      // The tun interface name is assigned by netmanager when create() runs, so
      // it cannot be known in advance. An empty interface name means "this VPN
      // interface", which is how the system binds the route to multitun-vpnN.
      interface: '',
      destination,
      gateway,
      hasGateway: false,
      isDefaultRoute: true
    };
    const routes: connection.RouteInfo[] = [defaultRoute];
    return {
      vpnId,
      addresses: [
        { address: { address: TUN_ADDRESS, family: 1 }, prefixLength: TUN_PREFIX }
      ],
      routes,
      dnsAddresses: [TUN_DNS],
      mtu: 1500,
      isIPv4Accepted: true,
      isIPv6Accepted: false,
      isBlocking: false
    };
  }

  private stopRelay(): void {
    if (this.relay !== undefined) {
      this.relay.stop();
      this.relay = undefined;
    }
    if (this.vpnConnection !== undefined) {
      this.vpnConnection.destroy().catch((err: Object) => {
        hilog.warn(DOMAIN, TAG, 'destroy failed: %{public}s', JSON.stringify(err));
      });
      this.vpnConnection = undefined;
    }
    this.tunFd = -1;
    AppStorage.setOrCreate('vpnState', 'disconnected');
    Store.getInstance().save();
  }
}
