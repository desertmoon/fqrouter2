/**
 * Resolve a node's hostname from the UI process, before the tunnel exists.
 *
 * The VPN extension cannot do this itself: it runs behind the TUN it is about to
 * create, so its lookups travel through that tunnel and deadlock - the tunnel
 * needs the address to come up, and the lookup needs the tunnel to reach a
 * resolver. Asking here, on the physical network, breaks the cycle.
 *
 * Neither @ohos.net.connection ({"code":2100002,"message":"Failed to connect to
 * the service"}) nor a raw UDP socket works from a UI process on this device, so
 * this goes over DNS-over-HTTPS through @ohos.net.http, the same module the
 * subscription importer already uses successfully.
 */
import { http } from '@kit.NetworkKit';
import { hilog } from '@kit.PerformanceAnalysisKit';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-resolver';

/**
 * DoH endpoints tried in order; the first answer wins.
 *
 * The domestic one comes first because it is the one that reliably answers on a
 * domestic network; the others only help when it is blocked.
 */
const DOH_ENDPOINTS: string[] = [
  'https://dns.alidns.com/resolve',
  'https://dns.google/resolve',
  'https://cloudflare-dns.com/dns-query'
];
/** One endpoint may not take longer than this. */
const QUERY_TIMEOUT = 4000;

/** The subset of a DoH JSON answer this needs. */
interface DohAnswer {
  name?: string;
  type?: number;
  data?: string;
}

interface DohResponse {
  Status?: number;
  Answer?: DohAnswer[];
}

/**
 * Reject addresses that cannot be reached from the physical network.
 *
 * A resolver in front of another VPN hands out fake-ip addresses
 * (198.18.0.0/15) that only mean something inside that tunnel. Caching one here
 * makes every later dial go to an address that does not exist.
 */
export function isUnroutableAnswer(address: string): boolean {
  const parts = address.split('.');
  if (parts.length !== 4) {
    return true;
  }
  const values: number[] = [];
  for (const part of parts) {
    const value = Number.parseInt(part, 10);
    if (!Number.isFinite(value) || value < 0 || value > 255) {
      return true;
    }
    values.push(value);
  }
  const a = values[0];
  const b = values[1];
  if (a === 0 || a === 10 || a === 127 || a >= 224) {
    return true;
  }
  if (a === 169 && b === 254) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return true;
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return true;
  }
  return false;
}

/** True for a dotted-quad literal, which needs no lookup. */
export function isIpLiteral(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    if (part.length === 0 || part.length > 3) {
      return false;
    }
    for (let i = 0; i < part.length; i++) {
      const code = part.charCodeAt(i);
      if (code < 0x30 || code > 0x39) {
        return false;
      }
    }
    if (Number.parseInt(part, 10) > 255) {
      return false;
    }
  }
  return true;
}

/** Ask one DoH endpoint for the A records of `host`. */
async function queryOne(endpoint: string, host: string): Promise<string[]> {
  const request = http.createHttp();
  try {
    const response = await request.request(`${endpoint}?name=${host}&type=A`, {
      method: http.RequestMethod.GET,
      header: { 'Accept': 'application/dns-json' },
      connectTimeout: QUERY_TIMEOUT,
      readTimeout: QUERY_TIMEOUT,
      expectDataType: http.HttpDataType.STRING
    });
    if (response.responseCode !== 200) {
      hilog.warn(DOMAIN, TAG, 'doh %{public}s answered %{public}d', endpoint, response.responseCode);
      return [];
    }
    const body = typeof response.result === 'string' ? response.result : '';
    if (body.length === 0) {
      return [];
    }
    const parsed = JSON.parse(body) as DohResponse;
    const answers = parsed.Answer;
    if (answers === undefined) {
      return [];
    }
    const found: string[] = [];
    for (const answer of answers) {
      // type 1 == A. CNAME (5) entries in the chain are ignored.
      if (answer.type !== 1 || answer.data === undefined) {
        continue;
      }
      if (!found.includes(answer.data)) {
        found.push(answer.data);
      }
    }
    return found;
  } catch (e) {
    hilog.warn(DOMAIN, TAG, 'doh %{public}s failed: %{public}s', endpoint, JSON.stringify(e));
    return [];
  } finally {
    request.destroy();
  }
}

/**
 * Look up the routable IPv4 addresses of `host`, or an empty array.
 *
 * The extension dials IPv4 only (every socket here is AF_INET), so an AAAA
 * answer would be useless and is not requested.
 */
export async function resolveHostAddresses(host: string): Promise<string[]> {
  if (isIpLiteral(host)) {
    return [host];
  }
  for (const endpoint of DOH_ENDPOINTS) {
    const answers = await queryOne(endpoint, host);
    const usable = answers.filter((address: string) => !isUnroutableAnswer(address));
    if (usable.length > 0) {
      hilog.info(DOMAIN, TAG, 'resolved %{public}s via %{public}s to %{public}s',
        host, endpoint, usable.join(','));
      return usable;
    }
  }
  hilog.warn(DOMAIN, TAG, 'no routable answer for %{public}s', host);
  return [];
}
