/**
 * Chinese mainland IPv4 address ranges, used to decide whether a destination
 * should bypass the tunnel.
 *
 * Sending domestic traffic through a Hong Kong RELAY node is both slow and
 * pointless: the same hosts are reachable directly, and every one of them costs
 * a full REALITY handshake. Worse, the system's own background probes all point
 * at domestic CDNs, so they filled the dial queue and starved the connections
 * the user actually asked for.
 *
 * The table is generated from APNIC's delegation file (`delegated-apnic-latest`,
 * records `apnic|CN|ipv4`), merged into contiguous [start, end] pairs and stored
 * as decimal text in `resources/rawfile/cn_ranges.txt`, one `start end` per line.
 */
import { util } from '@kit.ArkTS';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { resourceManager } from '@kit.LocalizationKit';
import { common } from '@kit.AbilityKit';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-cn';

/** Sorted, disjoint inclusive ranges; `starts[i] <= ends[i] < starts[i + 1]`. */
export class CnRanges {
  private starts: Uint32Array = new Uint32Array(0);
  private ends: Uint32Array = new Uint32Array(0);

  get size(): number {
    return this.starts.length;
  }

  /** Parse the `start end` per line table. Malformed lines are skipped. */
  static parse(text: string): CnRanges {
    const ranges = new CnRanges();
    const starts: number[] = [];
    const ends: number[] = [];
    for (const rawLine of text.split('\n')) {
      const line = rawLine.trim();
      if (line.length === 0 || line.startsWith('#')) {
        continue;
      }
      const parts = line.split(/\s+/);
      if (parts.length !== 2) {
        continue;
      }
      const start = Number.parseInt(parts[0], 10);
      const end = Number.parseInt(parts[1], 10);
      if (!Number.isFinite(start) || !Number.isFinite(end) || start > end) {
        continue;
      }
      starts.push(start);
      ends.push(end);
    }
    ranges.starts = Uint32Array.from(starts);
    ranges.ends = Uint32Array.from(ends);
    return ranges;
  }

  /** True when the dotted-quad IPv4 address falls inside a domestic range. */
  contains(address: string): boolean {
    const value = ipv4ToNumber(address);
    if (value < 0) {
      return false;
    }
    let low = 0;
    let high = this.starts.length - 1;
    while (low <= high) {
      const mid = (low + high) >> 1;
      if (value < this.starts[mid]) {
        high = mid - 1;
      } else if (value > this.ends[mid]) {
        low = mid + 1;
      } else {
        return true;
      }
    }
    return false;
  }
}

/** Dotted quad to host-order integer, or -1 when the text is not IPv4. */
export function ipv4ToNumber(address: string): number {
  const parts = address.split('.');
  if (parts.length !== 4) {
    return -1;
  }
  let value = 0;
  for (const part of parts) {
    const octet = Number.parseInt(part, 10);
    if (!Number.isFinite(octet) || octet < 0 || octet > 255 || `${octet}` !== part) {
      return -1;
    }
    value = value * 256 + octet;
  }
  return value;
}

let cached: CnRanges | undefined = undefined;

/**
 * Load the table from the module's rawfile. The result is cached: the VPN
 * extension starts and stops often, and parsing 4000 lines each time is waste.
 */
export function loadCnRanges(context: common.Context): CnRanges | undefined {
  if (cached !== undefined) {
    return cached;
  }
  try {
    const manager: resourceManager.ResourceManager = context.resourceManager;
    const bytes: Uint8Array = manager.getRawFileContentSync('cn_ranges.txt');
    const text = util.TextDecoder.create('utf-8').decodeToString(bytes);
    cached = CnRanges.parse(text);
    hilog.info(DOMAIN, TAG, 'loaded %{public}d domestic ranges', cached.size);
    return cached;
  } catch (e) {
    const message = e instanceof Error ? e.message : JSON.stringify(e);
    hilog.warn(DOMAIN, TAG, 'domestic ranges unavailable, everything goes through the node: %{public}s', message);
    return undefined;
  }
}
