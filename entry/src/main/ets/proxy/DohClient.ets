/**
 * DNS-over-HTTPS (RFC 8484) carried by an ordinary tunnel stream.
 *
 * Some nodes drop outbound TCP 53 on the floor, so the relay's DNS-over-TCP path
 * times out on them, while port 443 through the same node works. Speaking DoH to a
 * public resolver fixes that - except that neither @ohos.net.http (system network
 * stack) nor socket.constructTLSSocketInstance (needs a real TCPSocket) can run on
 * top of our own Stream. The TLS 1.3 record layer therefore lives in native code
 * (entry/src/main/cpp/doh_client.c) and this class only pumps bytes: what the
 * stream returns goes into dohPush(), and whatever comes back is written to the
 * stream.
 *
 * Connections are shared per host, in a small pool: a page load asks a dozen names
 * at once, one TLS handshake through a proxy node costs a round trip to the far
 * side, and HTTP/1.1 has no multiplexing - a single connection would answer those
 * names one after another, which is slower than the client's own DNS budget and
 * hands every lookup to the poisoned local resolver by default.
 */
import { hilog } from '@kit.PerformanceAnalysisKit';
import { Dialer } from './Dialer';
import { Stream } from './Stream';
import realityNative from 'libfqreality.so';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-doh';

/** Port the DoH endpoint listens on; 443 is the only one that gets through. */
const DOH_PORT = 443;
/** How long one read may block while waiting for the peer. */
const READ_POLL_MS = 100;
/** Read size: one TLS record plus its header is well under this. */
const READ_SIZE = 16384;
/**
 * How many connections one host may keep open.
 *
 * Every connection answers exactly one query, so this is really "how many names
 * a page load may resolve without paying a handshake". A single page asks for a
 * dozen names at once, and through a node each handshake costs seconds, so a
 * pool smaller than that leaves the surplus queries waiting past the client's
 * whole DNS budget. The handshakes run in the background, so the cost is
 * latency on the very first page rather than anything the user waits on twice.
 */
const POOL_SIZE = 12;
/**
 * How long the start-up handshake may take.
 *
 * Generous on purpose: it runs once, in the background, while the user is still
 * waiting for the tunnel to come up, so there is nothing to protect from a slow
 * node here. Real lookups use the relay's own, much shorter budget.
 */
const DNS_WARMUP_TIMEOUT = 8000;
/**
 * How many warm-up handshakes may run at once.
 *
 * Opening all POOL_SIZE at once does not make them finish sooner: the handshakes
 * travel the same node and the same uplink, so twelve of them starve each other
 * and the pool ends up emptier than if a few had been allowed to complete. Four
 * at a time keeps the pipe busy without the pile-up.
 */
const DNS_WARMUP_CONCURRENCY = 4;

interface DohNative {
  dohCreate(host: string): number;
  dohPush(handle: number, input: ArrayBuffer | null): ArrayBuffer;
  dohRequest(handle: number, body: ArrayBuffer): ArrayBuffer;
  dohBody(handle: number): ArrayBuffer;
  dohReady(handle: number): boolean;
  dohDone(handle: number): boolean;
  dohError(handle: number): string;
  dohClose(handle: number): void;
}

const native: DohNative = realityNative as DohNative;

/** Connections that have completed a handshake and are still usable. */
const pools: Map<string, DohClient[]> = new Map<string, DohClient[]>();
/** Connections being opened right now, so a burst shares each handshake. */
const opening: Map<string, Promise<DohClient | undefined>> = new Map<string, Promise<DohClient | undefined>>();
/** Next free slot number per host, so concurrent opens do not share a slot. */
const slotSeq: Map<string, number> = new Map<string, number>();
/** Background handshakes started to replace a connection a lookup consumed. */
const replacing: Map<string, number> = new Map<string, number>();

/**
 * The per-host concurrency limiter.
 *
 * HTTP/1.1 keep-alive means the response body of one request is still in the
 * socket when the next request would be written, so one connection may only serve
 * one query at a time. This lets POOL_SIZE queries run at once and parks the rest,
 * which is what keeps the answers inside the client's DNS budget.
 */
class HostGate {
  active: number = 0;
  waiters: Array<() => void> = [];
  stopped: boolean = false;

  async enter(): Promise<void> {
    if (this.stopped) {
      return;
    }
    if (this.active < POOL_SIZE) {
      this.active++;
      return;
    }
    await new Promise<void>((resolve: () => void) => {
      this.waiters.push(resolve);
    });
    this.active++;
  }

  leave(): void {
    if (this.active > 0) {
      this.active--;
    }
    const next = this.waiters.shift();
    if (next !== undefined) {
      next();
    }
  }
}

const gates: Map<string, HostGate> = new Map<string, HostGate>();

/** Copy a typed array into an ArrayBuffer of exactly its own bytes. */
function toArrayBuffer(data: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(data.length);
  copy.set(data);
  return copy.buffer;
}

/** The pool for one host, created on demand. */
function poolOf(host: string): DohClient[] {
  let pool = pools.get(host);
  if (pool === undefined) {
    pool = [];
    pools.set(host, pool);
  }
  return pool;
}

function gateOf(host: string): HostGate {
  let gate = gates.get(host);
  if (gate === undefined) {
    gate = new HostGate();
    gates.set(host, gate);
  }
  return gate;
}

export class DohClient {
  private host: string;
  private handle: number;
  private stream: Stream;
  private dead: boolean = false;
  private busy: boolean = false;

  private constructor(host: string, handle: number, stream: Stream) {
    this.host = host;
    this.handle = handle;
    this.stream = stream;
  }

  /**
   * Resolve one DNS message over DoH, or undefined when the tunnelled endpoint
   * cannot be reached - the caller then falls back to the plain DNS paths.
   */
  static async query(dialer: Dialer, host: string, body: Uint8Array,
                     timeoutMs: number): Promise<Uint8Array | undefined> {
    const gate = gateOf(host);
    await gate.enter();
    let client: DohClient | undefined = undefined;
    try {
      client = await DohClient.acquire(dialer, host);
      if (client === undefined) {
        return undefined;
      }
      const answer = await client.exchange(body, timeoutMs);
      // The connection answered one query, which is all it is good for: the
      // server rotates keys after the first response and the record announcing
      // it never arrives in a form we can authenticate, so a second request on
      // the same connection fails. Retiring it here keeps the pool honest and
      // lets the next lookup start on a connection that already speaks.
      DohClient.discard(host, client);
      client = undefined;
      // Retiring it also shrinks the pool, and a fresh connection costs a full
      // handshake through the node - seconds on a slow one, which is longer than
      // the client's whole DNS budget. Start the replacement now, in the
      // background, so the next lookup finds a connection that already speaks
      // instead of paying that handshake inside its own deadline.
      DohClient.refill(dialer, host);
      if (answer === undefined) {
        return undefined;
      }
      hilog.info(DOMAIN, TAG, 'doh %{public}s answered %{public}d bytes', host, answer.length);
      return answer;
    } catch (e) {
      const reason = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      hilog.warn(DOMAIN, TAG, 'doh %{public}s failed: %{public}s', host, reason);
      // A timeout or a protocol error leaves the connection in a state the native
      // side cannot recover from: the request stays marked in flight, so every
      // later lookup on it would sit there until its own deadline. Throwing the
      // connection away makes the next lookup start from a fresh handshake.
      if (client !== undefined) {
        DohClient.discard(host, client);
      }
      return undefined;
    } finally {
      if (client !== undefined) {
        client.busy = false;
      }
      gate.leave();
    }
  }

  /**
   * Open the shared connections before the first lookup needs them.
   *
   * A TLS handshake through a proxy node costs a round trip to the far side - two
   * or three hundred milliseconds on a good day, seconds when the node is slow. The
   * first lookups of a page load would otherwise spend that time inside the client's
   * own DNS budget, and the per-query fallback timer would answer them from the
   * domestic resolver first, which is exactly the poisoned answer this whole class
   * exists to avoid. Paying the handshakes once at startup means every real lookup
   * finds a connection that already speaks.
   *
   * Failure is not reported: the next lookup simply opens a connection itself.
   */
  static async warmUp(dialer: Dialer, host: string): Promise<void> {
    // Only the first batch is warmed eagerly. Twelve handshakes through one node
    // take over ten seconds however they are scheduled (measured: 13.7 s in
    // batches of four), and the first real lookups arrive within two, so a full
    // pool can never be ready in time. Four connections answer the opening
    // queries; refill() tops the pool up afterwards, a batch at a time, using
    // the lookups themselves as the signal that more connections are wanted.
    let ready = 0;
    const eager = Math.min(DNS_WARMUP_CONCURRENCY, POOL_SIZE);
    for (let index = 0; index < eager; index++) {
      if (await DohClient.warmOne(dialer, host)) {
        ready++;
      }
    }
    if (ready > 0) {
      hilog.info(DOMAIN, TAG, 'doh %{public}s warmed up, %{public}d of %{public}d connections', host, ready, POOL_SIZE);
    }
  }

  /**
   * Open one connection and drive its handshake to completion.
   *
   * The handshake only advances as bytes flow, and nothing flows until a request is
   * written, so a real query is the cheapest way to get the connection to the point
   * where it can answer. The answer itself is thrown away.
   */
  private static async warmOne(dialer: Dialer, host: string): Promise<boolean> {
    let client: DohClient | undefined = undefined;
    try {
      // Deliberately not acquire(): that hands back an idle connection when one
      // exists, which would make warming up a no-op the moment the pool has a
      // single free connection. Warming up is about the *number* of connections
      // that already speak, so this always opens a new one.
      client = await DohClient.open(dialer, host);
      if (client === undefined) {
        return false;
      }
      client.busy = true;
      await client.prime(DNS_WARMUP_TIMEOUT);
      return true;
    } catch (e) {
      const reason = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      hilog.info(DOMAIN, TAG, 'doh %{public}s warm-up skipped: %{public}s', host, reason);
      if (client !== undefined) {
        DohClient.discard(host, client);
      }
      return false;
    } finally {
      if (client !== undefined) {
        client.busy = false;
      }
    }
  }

  /**
   * Start background handshakes until the pool is back at full strength.
   *
   * Called whenever a lookup retires the connection it used. The replacement is
   * not awaited: the lookup has its answer already, and blocking on a handshake
   * would just move the cost back into the next caller's deadline.
   */
  private static refill(dialer: Dialer, host: string): void {
    const pool = poolOf(host);
    let live = 0;
    for (const client of pool) {
      if (!client.dead) {
        live++;
      }
    }
    const pending = replacing.get(host) ?? 0;
    const wanted = POOL_SIZE - live - pending;
    if (wanted <= 0) {
      return;
    }
    // Capped at DNS_WARMUP_CONCURRENCY: refill() can be asked for eight at once
    // right after the first page retires several connections, and eight
    // simultaneous handshakes through one node finish later than four that are
    // allowed to complete first.
    const batch = Math.min(wanted, DNS_WARMUP_CONCURRENCY);
    replacing.set(host, pending + batch);
    hilog.info(DOMAIN, TAG, 'doh %{public}s refilling %{public}d of %{public}d connections', host, batch, POOL_SIZE);
    for (let index = 0; index < batch; index++) {
      DohClient.warmOne(dialer, host).then((ok: boolean) => {
        const left = (replacing.get(host) ?? 1) - 1;
        if (left <= 0) {
          replacing.delete(host);
        } else {
          replacing.set(host, left);
        }
        if (!ok) {
          hilog.info(DOMAIN, TAG, 'doh %{public}s replacement did not come up', host);
        }
      }).catch(() => {
        replacing.delete(host);
      });
    }
  }

  /** How many usable connections a host currently has. */
  static size(host: string): number {
    const pool = pools.get(host);
    if (pool === undefined) {
      return 0;
    }
    let live = 0;
    for (const client of pool) {
      if (!client.dead) {
        live++;
      }
    }
    return live;
  }

  /** Close every shared connection; called from TunRelay.stop(). */
  static closeAll(): void {
    pools.forEach((pool: DohClient[]) => {
      for (const client of pool) {
        client.kill();
      }
    });
    pools.clear();
    opening.clear();
    slotSeq.clear();
    replacing.clear();
    // Any lookup still parked behind the gate must be let go, otherwise it would
    // wait for a release that never comes once the relay has stopped.
    gates.forEach((gate: HostGate) => {
      gate.stopped = true;
      const waiters = gate.waiters;
      gate.waiters = [];
      for (const wake of waiters) {
        wake();
      }
    });
  }

  /** Reuse an idle connection, or open one while the pool has room. */
  private static async acquire(dialer: Dialer, host: string): Promise<DohClient | undefined> {
    const pool = poolOf(host);
    for (;;) {
      for (const client of pool) {
        if (!client.dead && !client.busy) {
          client.busy = true;
          return client;
        }
      }
      let usable = 0;
      for (const client of pool) {
        if (!client.dead) {
          usable++;
        }
      }
      if (usable >= POOL_SIZE) {
        // Every connection is speaking and the gate bounds concurrency to POOL_SIZE,
        // so this is only reached while another lookup is finishing.
        await sleep(20);
        continue;
      }
      // A fresh slot per attempt: several lookups can decide to open a connection at
      // the same moment, and they must not all attach to one handshake and then take
      // turns corrupting each other's HTTP/1.1 framing.
      const seq = slotSeq.get(host) ?? 0;
      slotSeq.set(host, seq + 1);
      const slot = `${host}#${seq}`;
      let pending = opening.get(slot);
      if (pending === undefined) {
        pending = DohClient.open(dialer, host);
        opening.set(slot, pending);
      }
      try {
        const client = await pending;
        if (client === undefined || client.dead) {
          return undefined;
        }
        if (client.busy) {
          // Someone else claimed this connection while the handshake was in flight.
          continue;
        }
        client.busy = true;
        return client;
      } finally {
        if (opening.get(slot) === pending) {
          opening.delete(slot);
        }
      }
    }
  }

  private static async open(dialer: Dialer, host: string): Promise<DohClient | undefined> {
    const handle = native.dohCreate(host);
    if (handle < 0) {
      throw new Error('dohCreate failed');
    }
    let stream: Stream | undefined = undefined;
    try {
      stream = await dialer.dial(host, DOH_PORT);
      const client = new DohClient(host, handle, stream);
      // Emitting the ClientHello straight away saves a round trip: it rides the
      // same flight as the dial's last packet instead of waiting for the first
      // query to ask for it.
      const hello = native.dohPush(handle, null);
      if (hello.byteLength > 0) {
        await stream.write(new Uint8Array(hello));
      }
      poolOf(host).push(client);
      hilog.info(DOMAIN, TAG, 'doh %{public}s dialled through the tunnel', host);
      return client;
    } catch (e) {
      if (stream !== undefined) {
        await stream.close().catch(() => {});
      }
      native.dohClose(handle);
      const reason = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      hilog.warn(DOMAIN, TAG, 'doh %{public}s could not be opened: %{public}s', host, reason);
      return undefined;
    }
  }

  /** Forget a connection that misbehaved, so the next lookup dials afresh. */
  private static discard(host: string, client: DohClient): void {
    const pool = pools.get(host);
    if (pool !== undefined) {
      const at = pool.indexOf(client);
      if (at >= 0) {
        pool.splice(at, 1);
      }
    }
    client.kill();
  }

  /**
   * Drive the handshake to completion without spending a query on it.
   *
   * Every connection answers exactly one query, so a probe would consume the very
   * thing warming up is supposed to preserve. Feeding the peer's bytes until
   * dohReady() flips costs nothing but a few reads.
   */
  private async prime(timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (this.dead) {
        return false;
      }
      const reason = native.dohError(this.handle);
      if (reason.length > 0) {
        throw new Error(`doh: ${reason}`);
      }
      if (native.dohReady(this.handle)) {
        return true;
      }
      const chunk = await this.stream.readSome(READ_SIZE, READ_POLL_MS);
      if (chunk.length === 0) {
        if (this.stream.peerClosed) {
          throw new Error('doh: the node closed the stream');
        }
        continue;
      }
      const out = native.dohPush(this.handle, toArrayBuffer(chunk));
      if (out.byteLength > 0) {
        await this.stream.write(new Uint8Array(out));
      }
    }
    throw new Error('doh: the handshake timed out');
  }

  /**
   * Drive one request to completion.
   *
   * The handshake may still be in progress when this starts: dohRequest() returns
   * an empty buffer until the connection is up, which is exactly the signal that
   * more peer bytes are needed first.
   */
  private async exchange(body: Uint8Array, timeoutMs: number): Promise<Uint8Array | undefined> {
    const deadline = Date.now() + timeoutMs;
    // The body is copied once rather than per iteration; it is the same bytes every time.
    const payload = toArrayBuffer(body);
    let requested = false;
    // The deadline only gates *waiting for more bytes*. Checking it as the loop
    // condition threw away answers that had already arrived: dohPush parses the
    // response inside the body, and the next thing the loop did was test the
    // clock, so a reply that landed on the last iteration was discarded and the
    // query reported as timed out even though "HTTP/1.1 200 OK" was in hand.
    for (;;) {
      if (this.dead) {
        return undefined;
      }
      // Checked every pass: a record that fails to decrypt still yields plaintext from
      // earlier records, so waiting for an empty read would hide the failure.
      const reason = native.dohError(this.handle);
      if (reason.length > 0) {
        throw new Error(`doh: ${reason}`);
      }
      if (!requested) {
        const request = native.dohRequest(this.handle, payload);
        if (request.byteLength > 0) {
          await this.stream.write(new Uint8Array(request));
          requested = true;
        }
      } else if (native.dohDone(this.handle)) {
        // dohBody() hands over at most one scratch buffer's worth per call, so a
        // large answer has to be drained in a loop rather than read once.
        const parts: Uint8Array[] = [];
        let total = 0;
        for (;;) {
          const part = new Uint8Array(native.dohBody(this.handle));
          if (part.length === 0) {
            break;
          }
          parts.push(part);
          total += part.length;
        }
        if (total === 0) {
          throw new Error('doh: empty response body');
        }
        const answer = new Uint8Array(total);
        let at = 0;
        for (const part of parts) {
          answer.set(part, at);
          at += part.length;
        }
        return answer;
      }

      if (Date.now() >= deadline) {
        break;
      }
      const chunk = await this.stream.readSome(READ_SIZE, READ_POLL_MS);
      if (chunk.length === 0) {
        // An empty read is only a poll timeout unless the node hung up on us.
        if (this.stream.peerClosed) {
          throw new Error('doh: the node closed the stream');
        }
        continue;
      }
      const follow = native.dohPush(this.handle, toArrayBuffer(chunk));
      if (follow.byteLength > 0) {
        await this.stream.write(new Uint8Array(follow));
      }
    }
    throw new Error('doh: the query timed out');
  }

  /** Tear the connection down; safe to call more than once. */
  private kill(): void {
    if (this.dead) {
      return;
    }
    this.dead = true;
    native.dohClose(this.handle);
    this.stream.close().catch((e: Error) => {
      hilog.debug(DOMAIN, TAG, 'doh %{public}s stream close failed: %{public}s',
        this.host, JSON.stringify(e));
    });
  }
}

/** Yield for a moment so a lookup can wait for a connection to free up. */
function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve: () => void) => {
    setTimeout(resolve, ms);
  });
}
