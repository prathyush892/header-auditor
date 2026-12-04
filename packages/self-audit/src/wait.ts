/**
 * Waits for freshly started servers to answer. In CI the dashboard and the
 * API are started in the background a moment before the audit runs; scanning
 * before they listen would fail with "connection refused" and tell us nothing.
 *
 * Any HTTP response counts as "up" (even a 404 or 500): readiness is about
 * the socket answering, grading is the audit's job.
 */

export type Probe = (url: string, timeoutMs: number) => Promise<boolean>;

export interface WaitOptions {
  /** Total time to wait for every target. */
  readonly timeoutMs: number;
  readonly intervalMs?: number;
  /** Injected in tests. */
  readonly probe?: Probe;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly now?: () => number;
}

export const DEFAULT_WAIT_INTERVAL_MS = 500;
const PROBE_TIMEOUT_MS = 2_000;

/** One GET, redirects not followed, body discarded. True if anything answered. */
export const httpProbe: Probe = async (url, timeoutMs) => {
  try {
    const response = await fetch(url, {
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    await response.body?.cancel();
    return true;
  } catch {
    return false;
  }
};

const realSleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

/**
 * Resolves with the targets that never answered (empty = all up). Never
 * throws for a slow server; the caller decides what a timeout means.
 */
export async function waitForTargets(
  urls: readonly string[],
  options: WaitOptions,
): Promise<string[]> {
  const {
    timeoutMs,
    intervalMs = DEFAULT_WAIT_INTERVAL_MS,
    probe = httpProbe,
    sleep = realSleep,
    now = Date.now,
  } = options;
  if (!Number.isFinite(timeoutMs) || timeoutMs < 0) {
    throw new RangeError("timeoutMs must be a non-negative number");
  }
  if (!Number.isFinite(intervalMs) || intervalMs <= 0) {
    throw new RangeError("intervalMs must be a positive number");
  }
  const deadline = now() + timeoutMs;
  let pending = [...urls];
  for (;;) {
    const budget = Math.min(PROBE_TIMEOUT_MS, Math.max(1, deadline - now()));
    const rounds = await Promise.all(
      pending.map(async (url) => ({ url, up: await probe(url, budget) })),
    );
    pending = rounds.filter((r) => !r.up).map((r) => r.url);
    if (pending.length === 0 || now() >= deadline) return pending;
    await sleep(Math.min(intervalMs, Math.max(0, deadline - now())));
  }
}
