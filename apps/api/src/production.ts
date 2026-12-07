/**
 * Production composition root: the one place that turns environment variables
 * into a fully wired API.
 *
 *   node apps/api/dist/main.js
 *
 * `server.ts` knows how to listen and shut down; `app.ts` knows how to build
 * routes from injected stores. This module picks the *real* implementations:
 * Prisma stores on Postgres, the BullMQ producer on Redis, the c-ares domain
 * verifier, and readiness checks for both connections. Tests and the e2e
 * stack inject in-memory stores instead and never touch this file.
 */
import { createPrismaClient, type PrismaClient } from "@header-auditor/db";
import {
  DEFAULT_QUEUE_PREFIX,
  isQueuePrefix,
  parseRedisUrl,
  RedisUrlError,
  redisConnectionOptions,
  SCAN_QUEUE_NAME,
} from "@header-auditor/queue";
import { Queue } from "bullmq";
import type { FastifyInstance } from "fastify";
import { z } from "zod";

import { createPrismaAlertStore } from "./alerts/prisma-store.js";
import { createPrismaAuthStore } from "./auth/prisma-store.js";
import { type ApiConfig, type Env, loadConfig } from "./config.js";
import type { HealthCheck } from "./health.js";
import { createPrismaScanStore } from "./scans/prisma-store.js";
import { createBullScanQueue, type BullQueueLike } from "./scans/queue.js";
import { start, type StartOptions } from "./server.js";
import { createPrismaShareStore } from "./sharing/prisma-store.js";
import { createPrismaSiteStore } from "./sites/prisma-store.js";
import { createVerifierFromConfig, type DomainVerifier } from "./verification/index.js";

export class InfraConfigError extends Error {
  override readonly name = "InfraConfigError";

  constructor(readonly problems: readonly string[]) {
    super(`Invalid API infrastructure configuration:\n  - ${problems.join("\n  - ")}`);
  }
}

/** Pool size per API process. Small: each request uses one connection briefly. */
export const DEFAULT_DB_MAX_CONNECTIONS = 10;

/**
 * The connection settings the API needs on top of `loadConfig()`. Kept
 * separate because tests and the e2e stack build the app without any of
 * them. Values are validated here but never echoed in errors: both URLs
 * normally hold passwords.
 */
export interface InfraConfig {
  readonly databaseUrl: string;
  readonly redisUrl: string;
  readonly queuePrefix: string;
  readonly dbMaxConnections: number;
}

const infraSchema = z.object({
  DATABASE_URL: z
    .string({ error: "is required" })
    .refine((value) => /^postgres(ql)?:\/\//.test(value), "must start with postgres://"),
  REDIS_URL: z.string({ error: "is required" }).superRefine((value, ctx) => {
    try {
      parseRedisUrl(value);
    } catch (error) {
      ctx.addIssue({
        code: "custom",
        message: error instanceof RedisUrlError ? error.message : "is invalid",
      });
    }
  }),
  QUEUE_PREFIX: z
    .string()
    .refine(isQueuePrefix, "must be 1-64 letters, digits, '.', '_' or '-'")
    .default(DEFAULT_QUEUE_PREFIX),
  API_DB_MAX_CONNECTIONS: z
    .string()
    .trim()
    .regex(/^\d+$/, "must be a whole number")
    .transform(Number)
    .pipe(z.number().int().min(1).max(100))
    .default(DEFAULT_DB_MAX_CONNECTIONS),
});

export const INFRA_CONFIG_KEYS = Object.keys(infraSchema.shape) as readonly string[];

export function loadInfraConfig(env: Env): InfraConfig {
  const result = infraSchema.safeParse({
    DATABASE_URL: nonEmpty(env.DATABASE_URL),
    REDIS_URL: nonEmpty(env.REDIS_URL),
    QUEUE_PREFIX: nonEmpty(env.QUEUE_PREFIX),
    API_DB_MAX_CONNECTIONS: nonEmpty(env.API_DB_MAX_CONNECTIONS),
  });
  if (!result.success) {
    throw new InfraConfigError(
      result.error.issues.map((issue) => `${issue.path.join(".")}: ${issue.message}`),
    );
  }
  return {
    databaseUrl: result.data.DATABASE_URL,
    redisUrl: result.data.REDIS_URL,
    queuePrefix: result.data.QUEUE_PREFIX,
    dbMaxConnections: result.data.API_DB_MAX_CONNECTIONS,
  };
}

/** An empty variable means "not set" (`FOO=` in an env file), so defaults apply. */
function nonEmpty(value: string | undefined): string | undefined {
  return value === undefined || value.trim() === "" ? undefined : value;
}

/** What the composition needs from the outside world; tests pass fakes. */
export interface ProductionDeps {
  readonly prisma: PrismaClient;
  readonly queue: BullQueueLike;
  /** Resolves when Redis answers; used by /health/ready. */
  readonly pingRedis: () => Promise<void>;
  /** Releases every connection; called once when the app closes. */
  readonly close: () => Promise<void>;
  /** Defaults to the c-ares verifier built from `config.sites.verification`. */
  readonly verifier?: DomainVerifier;
}

export type ProductionAppOptions = Omit<StartOptions, "env" | "handleSignals">;

/** Every feature on, backed by Postgres and Redis. Pure: no I/O until a request arrives. */
export function productionAppOptions(
  config: ApiConfig,
  deps: ProductionDeps,
): ProductionAppOptions {
  const { prisma } = deps;
  const sites = createPrismaSiteStore(prisma);
  const scans = createPrismaScanStore(prisma);
  return {
    auth: { store: createPrismaAuthStore(prisma) },
    sites: {
      store: sites,
      verification: {
        verifier: deps.verifier ?? createVerifierFromConfig(config.sites.verification),
      },
    },
    scans: { store: scans, queue: createBullScanQueue(deps.queue) },
    sharing: { store: createPrismaShareStore(prisma) },
    alerts: { store: createPrismaAlertStore(prisma) },
    healthChecks: productionHealthChecks(deps),
    onClose: deps.close,
  };
}

/** Readiness = both stateful dependencies answer. Liveness (/health) checks neither. */
export function productionHealthChecks(
  deps: Pick<ProductionDeps, "prisma" | "pingRedis">,
): HealthCheck[] {
  return [
    {
      name: "database",
      check: async () => {
        await deps.prisma.$queryRaw`SELECT 1`;
      },
    },
    { name: "redis", check: () => deps.pingRedis() },
  ];
}

/** Runs every closer even if one fails, then reports the first failure. */
export async function closeAll(closers: readonly (() => Promise<void>)[]): Promise<void> {
  const results = await Promise.allSettled(closers.map((close) => close()));
  const failed = results.find((result) => result.status === "rejected");
  if (failed !== undefined) throw failed.reason;
}

export interface MainOptions {
  /** Install SIGTERM/SIGINT handlers. Default true; tests turn it off. */
  readonly handleSignals?: boolean;
}

/**
 * Validates all configuration, connects to Postgres and Redis (failing fast
 * if either is unreachable, so a bad deploy never reports healthy), then
 * listens. Connections opened before a failure are closed again.
 */
export async function main(
  env: Env = process.env,
  options: MainOptions = {},
): Promise<FastifyInstance> {
  const config = loadConfig(env);
  const infra = loadInfraConfig(env);

  const prisma = createPrismaClient({
    databaseUrl: infra.databaseUrl,
    maxConnections: infra.dbMaxConnections,
  });
  try {
    await prisma.$connect();
    await prisma.$queryRaw`SELECT 1`;
  } catch (error) {
    await prisma.$disconnect().catch(() => undefined);
    throw error;
  }

  // Redis second, once Postgres is known good: closing a queue whose
  // connection is still being established races ioredis' handshake.
  const queue = new Queue(SCAN_QUEUE_NAME, {
    connection: redisConnectionOptions(infra.redisUrl, "producer"),
    prefix: infra.queuePrefix,
  });
  const close = () => closeAll([() => queue.close(), () => prisma.$disconnect()]);

  try {
    await queue.waitUntilReady();
    return await start({
      env,
      handleSignals: options.handleSignals ?? true,
      ...productionAppOptions(config, {
        prisma,
        queue,
        // One cheap round trip on BullMQ's own connection. The producer
        // connection doesn't queue commands while Redis is down, so this
        // fails at once rather than waiting for the readiness timeout.
        pingRedis: async () => {
          await queue.isPaused();
        },
        close,
      }),
    });
  } catch (error) {
    await close().catch(() => undefined);
    throw error;
  }
}
