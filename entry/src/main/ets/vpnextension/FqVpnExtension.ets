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
import { Hy2Stream } from '../proxy/Hy2Stream';
import { Store, StoreField } from '../model/Store';
import { ProxyNode } from '../model/Types';
import { RelayListener } from '../proxy/TunRelay';
import { loadCnRanges } from '../model/CnRanges';
import { TRAFFIC_FILE, TrafficBook } from '../model/Traffic';

/**
 * Adapts relay callbacks to the store, so the UI sees traffic.
 *
 * Two views of the same bytes are published, through two channels because the
 * extension runs in its own process: the running total goes out on AppStorage
 * for the status card, and the per-node table goes into a file for the list's
 * four traffic columns, since AppStorage does not cross a process boundary.
 * The file write is throttled inside TrafficBook so a busy tunnel does not
 * serialise JSON on every copied chunk.
 */
class VpnRelayListener implements RelayListener {
  private store: Store;
  private nodeId: string;
  private book: TrafficBook = TrafficBook.getInstance();
  /** Where the page reads the per-node table from; see TrafficBook.flushIfDue. */
  private trafficPath: string;
  onTrafficCallback: (bytes: number) => void = () => {};
  onErrorCallback: (message: string) => void = () => {};

  constructor(store: Store, nodeId: string, filesDir: string) {
    this.store = store;
    this.nodeId = nodeId;
    this.trafficPath = `${filesDir}/${TRAFFIC_FILE}`;
  }

  onTraffic(bytes: number, upload: boolean): void {
    this.store.addTraffic(this.nodeId, bytes);
    this.book.record(this.nodeId, bytes, upload);
    this.book.flushIfDue(this.trafficPath);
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

/**
 * True for an address a proxy endpoint can never legitimately live at.
 *
 * Some devices put a fake-ip resolver in front of DNS: it answers every name with
 * an address from 198.18.0.0/15 (the benchmarking range) and expects the tunnel
 * to map it back. A proxy endpoint must be reached on the physical network, so
 * such an answer is poison here — dialling it connects to nothing.
 */
function isUnroutableAnswer(address: string): boolean {
  const parts = address.split('.');
  if (parts.length !== 4) {
    return true;
  }
  const octets: number[] = [];
  for (const part of parts) {
    const value = Number.parseInt(part, 10);
    if (!Number.isFinite(value) || value < 0 || value > 255) {
      return true;
    }
    octets.push(value);
  }
  const a = octets[0];
  const b = octets[1];
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 198.18.0.0/15: fake-ip space, never a real endpoint.
  if (a === 198 && (b === 18 || b === 19)) return true;
  return false;
}

/** True for a plain IPv4 dotted quad, which needs no lookup. */
function isIpLiteral(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    const value = Number.parseInt(part, 10);
    if (!Number.isFinite(value) || value < 0 || value > 255 || `${value}` !== part) {
      return false;
    }
  }
  return true;
}

export default class FqVpnExtension extends VpnExtensionAbility {
  private vpnConnection: vpnExtension.VpnConnection | undefined = undefined;
  private relay: TunRelay | undefined = undefined;
  private tunFd: number = -1;
  private trafficTotal: number = 0;
  /** Drives the per-node speed decay while the tunnel is up. */
  private trafficTimer: number = -1;

  onCreate(want: Want): void {
    hilog.info(DOMAIN, TAG, 'onCreate');
    this.startRelay();
  }

  onDestroy(): void {
    hilog.info(DOMAIN, TAG, 'onDestroy');
    this.stopRelay();
  }

  /**
   * Fill in node.resolvedHost while the underlying network still answers DNS.
   *
   * Called from startRelay() *before* vpnConnection.create(), i.e. before the TUN
   * takes over name resolution for this process. Numeric hosts are left alone.
   */
  private async resolveNodeHost(node: ProxyNode): Promise<void> {
    if (isIpLiteral(node.host)) {
      return;
    }
    try {
      const addresses = await connection.getAddressesByName(node.host);
      const found: string[] = [];
      const rejected: string[] = [];
      for (const address of addresses) {
        // family 1 == IPv4. The QUIC and REALITY sockets are built for IPv4
        // (AF_INET / family:1), so an IPv6 answer is not usable here.
        if (address.family !== 1 || address.address.length === 0) {
          continue;
        }
        if (isUnroutableAnswer(address.address)) {
          if (!rejected.includes(address.address)) {
            rejected.push(address.address);
          }
          continue;
        }
        if (!found.includes(address.address)) {
          found.push(address.address);
        }
      }
      if (rejected.length > 0) {
        // A fake-ip answer here would send the dialer to an address that only the
        // resolver's own tunnel knows about, so it is dropped rather than tried.
        hilog.warn(DOMAIN, TAG, 'ignoring unroutable answer(s) %{public}s for %{public}s',
          rejected.join(','), node.host);
      }
      if (found.length > 0) {
        node.resolvedHosts = found;
        hilog.info(DOMAIN, TAG, 'resolved %{public}s to %{public}s before the tunnel came up',
          node.host, found.join(','));
        return;
      }
      // Leave any previously good answer in place: overwriting it with nothing is
      // how the dialer ends up resolving inside the tunnel and failing outright.
      hilog.warn(DOMAIN, TAG, 'no routable IPv4 answer for %{public}s, keeping %{public}s',
        node.host, node.resolvedHosts !== undefined ? node.resolvedHosts.join(',') : 'none');
    } catch (e) {
      const message = e instanceof Error ? `${e.name}: ${e.message}` : JSON.stringify(e);
      hilog.warn(DOMAIN, TAG, 'pre-resolve of %{public}s failed: %{public}s', node.host, message);
    }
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
      // Resolve the node name while the physical resolver still works. After
      // create() the TUN owns DNS for this process, and a lookup costs ~4 s of
      // round trip through our own relay, which makes the resolver fail with
      // EAI_AGAIN before the answer lands.
      await this.resolveNodeHost(node);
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

      const listener = new VpnRelayListener(store, node.id, this.context.filesDir);
      // Start the per-node table from zero: it describes this tunnel, and the
      // page reads it straight from the file.
      const trafficPath = `${this.context.filesDir}/${TRAFFIC_FILE}`;
      TrafficBook.getInstance().reset(trafficPath);
      // Speeds are only recomputed when bytes arrive, so a finished transfer
      // would keep showing its last rate. Tick once a second to let the average
      // fall back to zero and to publish while nothing is moving.
      this.trafficTimer = setInterval(() => {
        TrafficBook.getInstance().tick(trafficPath);
      }, 1000);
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
      // Domestic destinations are dialled directly, so the node only carries the
      // flows that actually need it.
      this.relay.setDomesticRanges(loadCnRanges(this.context));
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
    // EXPERIMENT G: a single 0.0.0.0/0 RouteInfo is accepted but never installs on
    // this device, so the tunnel captures nothing but the directly connected
    // 10.25.1.0/24 subnet (only the resolver's UDP shows up in the counters).
    // Splitting the default route into two halves covers the whole IPv4 space
    // without relying on the 0.0.0.0/0 special case.
    const lowerHalf: connection.RouteInfo = {
      interface: '',
      destination: {
        address: { address: '0.0.0.0', family: 1 },
        prefixLength: 1
      },
      gateway,
      hasGateway: false,
      isDefaultRoute: false
    };
    const upperHalf: connection.RouteInfo = {
      interface: '',
      destination: {
        address: { address: '128.0.0.0', family: 1 },
        prefixLength: 1
      },
      gateway,
      hasGateway: false,
      isDefaultRoute: false
    };
    void defaultRoute;
    const routes: connection.RouteInfo[] = [lowerHalf, upperHalf];
    return {
      vpnId,
      addresses: [
        { address: { address: TUN_ADDRESS, family: 1 }, prefixLength: TUN_PREFIX }
      ],
      routes,
      // Point the system resolver at the TUN so lookups actually reach the relay.
      // Leaving this out makes apps use the carrier's resolver directly, whose
      // answers for the names this tunnel exists to reach are poisoned (asking for
      // google.com.hk returns a Facebook address). The relay now forwards every
      // datagram it is given, so advertising ourselves as the resolver no longer
      // blackholes anything: DNS is intercepted in handleUdp and answered from the
      // far side, and only a failed lookup falls back to the physical resolver.
      dnsAddresses: [TUN_DNS],
      mtu: 1500,
      isIPv4Accepted: true,
      isIPv6Accepted: false,
      isBlocking: false
    };
  }

  private stopRelay(): void {
    if (this.trafficTimer !== -1) {
      clearInterval(this.trafficTimer);
      this.trafficTimer = -1;
    }
    if (this.relay !== undefined) {
      this.relay.stop();
      this.relay = undefined;
    }
    // The relay closes the streams it owns, but the pooled Hysteria2 QUIC
    // connections outlive individual streams; close them explicitly so the next
    // start does not inherit a half-dead connection (and its poll thread).
    Hy2Stream.closeAll();
    if (this.vpnConnection !== undefined) {
      this.vpnConnection.destroy().catch((err: Object) => {
        hilog.warn(DOMAIN, TAG, 'destroy failed: %{public}s', JSON.stringify(err));
      });
      this.vpnConnection = undefined;
    }
    this.tunFd = -1;
    AppStorage.setOrCreate('vpnState', 'disconnected');
    // This process owns nothing but the traffic counters, so it must not write its
    // copy of the config back: the page may have imported a subscription while the
    // tunnel was up, and this Store loaded the file before that happened. Saving
    // with StoreField.None re-reads the file and only folds in our byte counts.
    Store.getInstance().save(StoreField.None);
  }
}
