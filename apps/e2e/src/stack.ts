/**
 * Everything the browser test needs behind the dashboard, in one process:
 *
 *   mock target  127.0.0.1:<targetPort>  the site that gets scanned
 *   API          127.0.0.1:<apiPort>     the real Fastify app, in-memory stores
 *   worker       in process              the real scan processor and engine
 *
 * Compared to `apps/web/scripts/dev-api.mjs` (canned headers, no network),
 * this runs the *real* worker pipeline: `createScanProcessor` claims the scan,
 * `runEngine` fetches the mock target over TCP, and the result goes through
 * the same mapping (`storedReport`, `engineFindingRows`) as in production.
 * Only Postgres and Redis are swapped for in-memory equivalents.
 *
 * The engine keeps its SSRF guard on (`allowPrivate: false`) and may reach
 * exactly one address, the mock target's, through core's allow-list.
 */
import {
  MemoryAlertStore,
  MemoryAuthStore,
  MemoryScanStore,
  MemoryShareStore,
  MemorySiteStore,
  type PasswordHasher,
  type ScanQueue,
  start,
} from "@header-auditor/api";
import { createScanProcessor, type ProcessorLogger } from "@header-auditor/worker";

import { MemoryScanBridge } from "./bridge.js";
import { assertLoopbackHost, E2eConfigError } from "./loopback.js";
import { type HeaderSource, type MockTarget, startMockTarget } from "./mock-target.js";

export interface StackOptions {
  /** Loopback address for every server. Default 127.0.0.1. */
  readonly host?: string;
  /** 0 picks a free port. The dashboard's build expects 3001 (API_INTERNAL_URL). */
  readonly apiPort: number;
  readonly targetPort: number;
  /** The mock target's home page headers. Default: the fixed E2E profile. */
  readonly targetHeaders?: HeaderSource;
  /** The dashboard origin the browser uses; the API's CSRF origin check trusts only this. */
  readonly webOrigin: string;
  /** Per-phase engine budget. */
  readonly scanTimeoutMs?: number;
  /** API log level. Default "warn". */
  readonly logLevel?: string;
  /** Tests inject a cheap argon2 cost; the default is production's. */
  readonly hasher?: PasswordHasher;
  readonly logger?: ProcessorLogger;
}

export interface RunningStack {
  readonly apiUrl: string;
  readonly target: MockTarget;
  /** Resolves when every scan handed to the in-process worker has finished. */
  idle(): Promise<void>;
  close(): Promise<void>;
}

export const DEFAULT_SCAN_TIMEOUT_MS = 10_000;
/** A RUNNING scan older than this may be re-claimed (same idea as the worker's config). */
const STALE_AFTER_MS = 5 * 60_000;

/** JSON lines on stderr, like the real worker's pino output. */
export const stderrLogger: ProcessorLogger = {
  info: (object, message) => {
    writeLog("info", object, message);
  },
  warn: (object, message) => {
    writeLog("warn", object, message);
  },
  error: (object, message) => {
    writeLog("error", object, message);
  },
};

function writeLog(level: string, object: Record<string, unknown>, message: string): void {
  const err = object.err instanceof Error ? object.err.message : object.err;
  process.stderr.write(
    `${JSON.stringify({ level, msg: message, ...object, ...(err === undefined ? {} : { err }) })}\n`,
  );
}

export function validateWebOrigin(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new E2eConfigError(`web origin must be an absolute URL, got ${JSON.stringify(value)}`);
  }
  if (url.protocol !== "http:" || url.origin !== value) {
    throw new E2eConfigError(
      `web origin must be a plain http origin, got ${JSON.stringify(value)}`,
    );
  }
  // The browser may use the name; the servers themselves bind to an address.
  if (url.hostname !== "localhost") assertLoopbackHost(url.hostname);
  return value;
}

/** The env the API's zod config sees. Built from scratch: nothing leaks in from the shell. */
export function apiEnv(options: {
  host: string;
  apiPort: number;
  webOrigin: string;
  logLevel: string;
}): Record<string, string> {
  return {
    NODE_ENV: "development",
    LOG_LEVEL: options.logLevel,
    API_HOST: options.host,
    API_PORT: String(options.apiPort),
    API_ALLOWED_ORIGINS: options.webOrigin,
    // Plain http on loopback: browsers drop Secure cookies there.
    AUTH_COOKIE_SECURE: "false",
    // The target is an IP literal on loopback. Refused in production by config.
    SITES_ALLOW_PRIVATE_TARGETS: "true",
  };
}

export async function startStack(options: StackOptions): Promise<RunningStack> {
  const host = options.host ?? "127.0.0.1";
  assertLoopbackHost(host);
  const webOrigin = validateWebOrigin(options.webOrigin);
  const logger = options.logger ?? stderrLogger;

  const target = await startMockTarget({
    host,
    port: options.targetPort,
    ...(options.targetHeaders === undefined ? {} : { headers: options.targetHeaders }),
  });

  const siteStore = new MemorySiteStore();
  const scanStore = new MemoryScanStore(siteStore);
  const processScan = createScanProcessor({
    store: new MemoryScanBridge(scanStore),
    logger,
    engine: {
      timeoutMs: options.scanTimeoutMs ?? DEFAULT_SCAN_TIMEOUT_MS,
      allowPrivate: false,
      allowAddresses: [host],
    },
    staleAfterMs: STALE_AFTER_MS,
  });

  const inFlight = new Set<Promise<void>>();
  const queue: ScanQueue = {
    enqueue(scanId) {
      // Like BullMQ: enqueue returns once the job is accepted, the work runs later.
      const job = new Promise<void>((resolve) => setImmediate(resolve))
        .then(() => processScan({ scanId }))
        .then(
          () => undefined,
          (error: unknown) => {
            logger.error({ scanId, err: error }, "e2e worker: scan job failed");
          },
        )
        .finally(() => inFlight.delete(job));
      inFlight.add(job);
      return Promise.resolve();
    },
  };

  let app: Awaited<ReturnType<typeof start>>;
  try {
    app = await start({
      env: apiEnv({
        host,
        apiPort: options.apiPort,
        webOrigin,
        logLevel: options.logLevel ?? "warn",
      }),
      handleSignals: false,
      auth: {
        store: new MemoryAuthStore(),
        pruneIntervalMs: 0,
        ...(options.hasher === undefined ? {} : { hasher: options.hasher }),
      },
      sites: { store: siteStore },
      scans: { store: scanStore, queue },
      sharing: { store: new MemoryShareStore(siteStore, scanStore) },
      alerts: { store: new MemoryAlertStore(siteStore) },
    });
  } catch (error) {
    await target.close();
    throw error;
  }

  const address = app.server.address();
  const apiPort = typeof address === "object" && address !== null ? address.port : options.apiPort;

  const idle = async (): Promise<void> => {
    while (inFlight.size > 0) await Promise.all([...inFlight]);
  };

  return {
    apiUrl: `http://${host}:${String(apiPort)}`,
    target,
    idle,
    close: async () => {
      await app.close();
      await idle();
      await target.close();
    },
  };
}
