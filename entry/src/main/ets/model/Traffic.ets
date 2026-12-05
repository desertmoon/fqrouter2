/**
 * Per-node byte counters and the rate they are currently moving at.
 *
 * The Android build gets this for free: every proxied socket is wrapped in a
 * stat.Counter that timestamps each rx/tx event, and the proxy list sums the
 * events inside a ten minute window. HarmonyOS has no such wrapper — the relay
 * knows the direction only where it moves the bytes — so the counting lives
 * here and the relay reports `(bytes, upload)` as it copies.
 *
 * Speeds are a decaying average rather than a window sum: a phone screen
 * refreshes the list once a second, and an average over ten minutes would show
 * "12 KB/s" long after the transfer finished. The counters themselves are
 * cumulative for the whole session, matching what the Android list shows in its
 * "total" columns.
 */

import { fileIo } from '@kit.CoreFileKit';
import { util } from '@kit.ArkTS';
import { hilog } from '@kit.PerformanceAnalysisKit';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-traffic';

/** File the extension writes and the page reads; both see the same sandbox. */
export const TRAFFIC_FILE = 'traffic.json';

/** One node's counters, as published to the UI. */
export class NodeTraffic {
  id: string = '';
  rxBytes: number = 0;
  txBytes: number = 0;
  /** Bytes per second. */
  rxSpeed: number = 0;
  txSpeed: number = 0;
}

/** Last rate sample for one node; never leaves this file. */
class Sample {
  rxBytes: number = 0;
  txBytes: number = 0;
  at: number = 0;
}

/** How often the table is handed to the UI, in ms. */
const PUBLISH_INTERVAL_MS = 1000;
/**
 * Shortest span a rate may be measured over, in ms.
 *
 * Two packets can arrive in the same millisecond, and dividing by that span
 * reports gigabytes per second for a moment. Holding the previous sample until
 * a quarter second has passed keeps the number readable without making it lag.
 */
const MIN_SAMPLE_MS = 250;
/** Weight of the newest measurement in the decaying average. */
const SMOOTHING = 0.4;

export class TrafficBook {
  private static instance: TrafficBook | undefined = undefined;

  static getInstance(): TrafficBook {
    if (TrafficBook.instance === undefined) {
      TrafficBook.instance = new TrafficBook();
    }
    return TrafficBook.instance;
  }

  private book: Map<string, NodeTraffic> = new Map();
  private samples: Map<string, Sample> = new Map();
  private publishedAt: number = 0;

  /** Count `bytes` that just crossed the tunnel for `nodeId`. */
  record(nodeId: string, bytes: number, upload: boolean): void {
    if (nodeId.length === 0 || bytes <= 0) {
      return;
    }
    let traffic = this.book.get(nodeId);
    if (traffic === undefined) {
      traffic = new NodeTraffic();
      traffic.id = nodeId;
      this.book.set(nodeId, traffic);
    }
    if (upload) {
      traffic.txBytes += bytes;
    } else {
      traffic.rxBytes += bytes;
    }
    this.updateSpeed(nodeId, traffic);
  }

  private updateSpeed(nodeId: string, traffic: NodeTraffic): void {
    const now = Date.now();
    let sample = this.samples.get(nodeId);
    if (sample === undefined) {
      sample = new Sample();
      sample.rxBytes = traffic.rxBytes;
      sample.txBytes = traffic.txBytes;
      sample.at = now;
      this.samples.set(nodeId, sample);
      return;
    }
    const elapsed = now - sample.at;
    if (elapsed < MIN_SAMPLE_MS) {
      return;
    }
    const rxDelta = traffic.rxBytes - sample.rxBytes;
    const txDelta = traffic.txBytes - sample.txBytes;
    sample.rxBytes = traffic.rxBytes;
    sample.txBytes = traffic.txBytes;
    sample.at = now;
    // Both directions are smoothed on every sample so an idle direction decays
    // to zero instead of freezing at the last burst it saw.
    traffic.rxSpeed = traffic.rxSpeed * (1 - SMOOTHING) + (rxDelta * 1000 / elapsed) * SMOOTHING;
    traffic.txSpeed = traffic.txSpeed * (1 - SMOOTHING) + (txDelta * 1000 / elapsed) * SMOOTHING;
  }

  /**
   * Decay the speeds of nodes that have gone quiet, then publish.
   *
   * Speeds are only recomputed when bytes arrive, so without this a finished
   * transfer would keep showing its last rate forever. Called once a second by
   * the extension for as long as the tunnel is up.
   */
  tick(path: string): void {
    const now = Date.now();
    this.book.forEach((traffic: NodeTraffic, nodeId: string) => {
      const sample = this.samples.get(nodeId);
      if (sample === undefined || now - sample.at < MIN_SAMPLE_MS) {
        return;
      }
      // Nothing has been counted since the last sample, so the true rate for
      // this interval is zero; let the average fall towards it.
      traffic.rxSpeed = traffic.rxSpeed * (1 - SMOOTHING);
      traffic.txSpeed = traffic.txSpeed * (1 - SMOOTHING);
      if (traffic.rxSpeed < 1) {
        traffic.rxSpeed = 0;
      }
      if (traffic.txSpeed < 1) {
        traffic.txSpeed = 0;
      }
      sample.at = now;
    });
    this.flushIfDue(path);
  }

  /** Everything known, in node order, for the list to render. */
  rows(): NodeTraffic[] {
    const rows: NodeTraffic[] = [];
    this.book.forEach((traffic: NodeTraffic) => {
      rows.push(traffic);
    });
    return rows;
  }

  /**
   * Write the table to `path`, at most once per publish interval.
   *
   * The counters live in the VPN extension's process, which is not the process
   * drawing the list: AppStorage is per-process, so the only way across is the
   * filesystem. The relay calls this once per copied chunk, hence the throttle
   * here rather than in every caller.
   */
  flushIfDue(path: string, force: boolean = false): void {
    const now = Date.now();
    if (!force && now - this.publishedAt < PUBLISH_INTERVAL_MS) {
      return;
    }
    this.publishedAt = now;
    try {
      const file = fileIo.openSync(path, fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
      try {
        fileIo.writeSync(file.fd, JSON.stringify(this.rows()));
      } finally {
        fileIo.closeSync(file);
      }
    } catch (e) {
      hilog.warn(DOMAIN, TAG, 'traffic flush failed: %{public}s', JSON.stringify(e));
    }
  }

  /** The file as it was last read, so an unchanged second costs no parsing. */
  private static lastText: string = '';

  /**
   * Read what the extension last wrote, or nothing if it has not yet.
   *
   * Returns the same array instance while the file is unchanged, so assigning
   * it to a @State field does not re-render the list every second for nothing.
   */
  static read(path: string): NodeTraffic[] {
    let text = '';
    try {
      if (!fileIo.accessSync(path)) {
        return [];
      }
      const stat = fileIo.statSync(path);
      if (stat.size === 0) {
        return [];
      }
      const buffer = new ArrayBuffer(stat.size);
      const file = fileIo.openSync(path, fileIo.OpenMode.READ_ONLY);
      try {
        fileIo.readSync(file.fd, buffer);
      } finally {
        fileIo.closeSync(file);
      }
      text = new util.TextDecoder('utf-8').decodeToString(new Uint8Array(buffer));
    } catch (e) {
      hilog.debug(DOMAIN, TAG, 'traffic read failed: %{public}s', JSON.stringify(e));
      return [];
    }
    if (text === TrafficBook.lastText) {
      return TrafficBook.lastRows;
    }
    const rows: NodeTraffic[] = [];
    try {
      const parsed = JSON.parse(text) as NodeTraffic[];
      parsed.forEach((entry: NodeTraffic) => {
        const row = new NodeTraffic();
        row.id = entry.id;
        row.rxBytes = entry.rxBytes;
        row.txBytes = entry.txBytes;
        row.rxSpeed = entry.rxSpeed;
        row.txSpeed = entry.txSpeed;
        rows.push(row);
      });
    } catch (e) {
      hilog.debug(DOMAIN, TAG, 'traffic parse failed: %{public}s', JSON.stringify(e));
      return TrafficBook.lastRows;
    }
    TrafficBook.lastText = text;
    TrafficBook.lastRows = rows;
    return rows;
  }

  private static lastRows: NodeTraffic[] = [];

  /**
   * Forget every counter and blank the published table.
   *
   * Called when a tunnel comes up: the counters describe one session, and the
   * node ids change whenever a subscription is refreshed, so carrying them over
   * would leave rows for nodes that no longer exist. The status card's running
   * total lives in the config instead and is not affected.
   */
  reset(path: string): void {
    this.book.clear();
    this.samples.clear();
    this.flushIfDue(path, true);
  }
}

/** Speed for the list, e.g. "12.34 KB/s". */
export function formatSpeed(bytesPerSecond: number): string {
  if (bytesPerSecond < 0) {
    return '0.00 KB/s';
  }
  const kb = bytesPerSecond / 1024;
  if (kb < 1000) {
    return `${kb.toFixed(2)} KB/s`;
  }
  return `${(kb / 1024).toFixed(2)} MB/s`;
}

/** The row for `nodeId`, or a zeroed one so the list can always render. */
export function trafficOf(rows: NodeTraffic[], nodeId: string): NodeTraffic {
  for (let i = 0; i < rows.length; i++) {
    if (rows[i].id === nodeId) {
      return rows[i];
    }
  }
  return new NodeTraffic();
}
