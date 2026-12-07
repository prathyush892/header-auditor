/**
 * The production composition root: config parsing, readiness checks, and a
 * full start against real Postgres (PGlite over the wire protocol) and a real
 * Redis, both on 127.0.0.1. No other network traffic: sites are added but
 * never scanned (no worker runs here).
 */
import { SCAN_QUEUE_NAME, type ScanJobData } from "@header-auditor/queue";
import { Queue } from "bullmq";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import type { PrismaClient } from "@header-auditor/db";

import { ConfigError } from "../src/config.js";
import { startupErrorMessage } from "../src/main.js";
import {
  closeAll,
  DEFAULT_DB_MAX_CONNECTIONS,
  INFRA_CONFIG_KEYS,
  InfraConfigError,
  loadInfraConfig,
  main,
  productionAppOptions,
  productionHealthChecks,
} from "../src/production.js";
import { startTestRedis, type TestRedis } from "../../worker/test/helpers/redis.js";
import { ORIGIN } from "./helpers/auth.js";
import { createTestApp, testConfig } from "./helpers/app.js";
import { startTestDatabase, type TestDatabase } from "./helpers/database.js";

const DB_URL = "postgresql://ha:s3cret-db-pass@db.internal:5432/ha";
const REDIS_URL = "redis://:s3cret-redis-pass@redis.internal:6379";

function problemsOf(env: Record<string, string>): readonly string[] {
  try {
    loadInfraConfig(env);
  } catch (error) {
    expect(error).toBeInstanceOf(InfraConfigError);
    return (error as InfraConfigError).problems;
  }
  throw new Error("expected loadInfraConfig to throw");
}

describe("loadInfraConfig", () => {
  it("reads both URLs and applies defaults", () => {
    expect(loadInfraConfig({ DATABASE_URL: DB_URL, REDIS_URL })).toEqual({
      databaseUrl: DB_URL,
      redisUrl: REDIS_URL,
      queuePrefix: "header-auditor",
      dbMaxConnections: DEFAULT_DB_MAX_CONNECTIONS,
    });
  });

  it("accepts postgres://, rediss:// and explicit settings", () => {
    const config = loadInfraConfig({
      DATABASE_URL: "postgres://u:p@h/db?sslmode=require",
      REDIS_URL: "rediss://:p@h:6380",
      QUEUE_PREFIX: "ha-prod",
      API_DB_MAX_CONNECTIONS: " 25 ",
    });
    expect(config.queuePrefix).toBe("ha-prod");
    expect(config.dbMaxConnections).toBe(25);
  });

  it("requires DATABASE_URL and REDIS_URL, treating empty as unset", () => {
    const problems = problemsOf({ DATABASE_URL: "", REDIS_URL: "  " });
    expect(problems).toHaveLength(2);
    expect(problems[0]).toMatch(/^DATABASE_URL: /);
    expect(problems[1]).toMatch(/^REDIS_URL: /);
  });

  it("rejects wrong schemes without echoing the value", () => {
    const problems = problemsOf({
      DATABASE_URL: "mysql://root:hunter2@db/x",
      REDIS_URL: "http://:hunter2@redis",
    });
    expect(problems.join("\n")).not.toContain("hunter2");
    expect(problems.join("\n")).toContain("DATABASE_URL: must start with postgres://");
    expect(problems.join("\n")).toContain("REDIS_URL");
  });

  it.each(["0", "101", "ten", "-1", "2.5"])("rejects API_DB_MAX_CONNECTIONS=%s", (value) => {
    const problems = problemsOf({ DATABASE_URL: DB_URL, REDIS_URL, API_DB_MAX_CONNECTIONS: value });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatch(/^API_DB_MAX_CONNECTIONS: /);
  });

  it.each(["has space", "a/b", "x".repeat(65)])("rejects QUEUE_PREFIX=%s", (value) => {
    expect(problemsOf({ DATABASE_URL: DB_URL, REDIS_URL, QUEUE_PREFIX: value })[0]).toMatch(
      /^QUEUE_PREFIX: /,
    );
  });

  it("documents every key in .env.example", async () => {
    const { readFile } = await import("node:fs/promises");
    const example = await readFile(new URL("../../../.env.example", import.meta.url), "utf8");
    const lines = example.split("\n");
    for (const key of INFRA_CONFIG_KEYS) {
      expect(
        lines.some((line) => line.startsWith(`${key}=`)),
        key,
      ).toBe(true);
    }
  });
});

describe("closeAll", () => {
  it("runs every closer even when one fails, then rejects with the first error", async () => {
    const calls: string[] = [];
    const first = new Error("queue close failed");
    await expect(
      closeAll([
        () => {
          calls.push("queue");
          return Promise.reject(first);
        },
        () => {
          calls.push("db");
          return Promise.reject(new Error("second"));
        },
        () => {
          calls.push("other");
          return Promise.resolve();
        },
      ]),
    ).rejects.toBe(first);
    expect(calls).toEqual(["queue", "db", "other"]);
  });

  it("resolves when everything closes", async () => {
    await expect(closeAll([() => Promise.resolve()])).resolves.toBeUndefined();
  });
});

describe("startupErrorMessage", () => {
  it("passes configuration errors through (they never contain values)", () => {
    const error = new InfraConfigError(["DATABASE_URL: is required"]);
    expect(startupErrorMessage(error)).toBe(error.message);
    const apiError = new ConfigError(["API_PORT: bad"]);
    expect(startupErrorMessage(apiError)).toBe(apiError.message);
  });

  it("drops a driver message that quotes a URL, keeping class and code", () => {
    const error = Object.assign(new Error("connect failed for postgresql://ha:s3cret@db:5432/ha"), {
      code: "ECONNREFUSED",
    });
    const message = startupErrorMessage(error);
    expect(message).toBe("Error (ECONNREFUSED)");
    expect(message).not.toContain("s3cret");
  });

  it("keeps a plain message", () => {
    expect(startupErrorMessage(new TypeError("boom"))).toBe("TypeError: boom");
    expect(startupErrorMessage("string")).toBe("unknown error");
  });
});

describe("productionHealthChecks", () => {
  it("checks the database with SELECT 1 and Redis with the injected ping", async () => {
    const queryRaw = vi.fn(() => Promise.resolve([{ "?column?": 1 }]));
    const pingRedis = vi.fn(() => Promise.resolve());
    const checks = productionHealthChecks({
      prisma: { $queryRaw: queryRaw } as unknown as PrismaClient,
      pingRedis,
    });
    expect(checks.map((check) => check.name)).toEqual(["database", "redis"]);
    for (const check of checks) await check.check(new AbortController().signal);
    expect(queryRaw).toHaveBeenCalledTimes(1);
    expect(String((queryRaw.mock.calls[0] as unknown[])[0])).toContain("SELECT 1");
    expect(pingRedis).toHaveBeenCalledTimes(1);
  });

  it("propagates failures", async () => {
    const [database] = productionHealthChecks({
      prisma: {
        $queryRaw: () => Promise.reject(new Error("down")),
      } as unknown as PrismaClient,
      pingRedis: () => Promise.resolve(),
    });
    await expect(database?.check(new AbortController().signal)).rejects.toThrow("down");
  });
});

describe("productionAppOptions", () => {
  it("enables every feature and wires the close hook", () => {
    const close = vi.fn(() => Promise.resolve());
    const options = productionAppOptions(testConfig(), {
      prisma: {} as PrismaClient,
      queue: { add: () => Promise.resolve() },
      pingRedis: () => Promise.resolve(),
      close,
    });
    expect(options.auth).toBeDefined();
    expect(options.sites?.verification?.verifier).toBeDefined();
    expect(options.scans).toBeDefined();
    expect(options.sharing).toBeDefined();
    expect(options.alerts).toBeDefined();
    expect(options.healthChecks?.map((check) => check.name)).toEqual(["database", "redis"]);
    expect(options.onClose).toBe(close);
  });
});

describe("client IP behind the dashboard proxy (API_TRUSTED_PROXIES)", () => {
  // Fly's edge proxy appends the real client address to X-Forwarded-For; the
  // dashboard forwards the header as is; the API's socket peer is the dashboard.
  async function ipSeen(env: Record<string, string>, forwardedFor: string): Promise<string> {
    const { app } = await createTestApp({
      env,
      setup: (instance) => {
        instance.get("/test/ip", (request) => ({ ip: request.ip }));
      },
    });
    try {
      const response = await app.inject({
        url: "/test/ip",
        remoteAddress: "fdaa:0:1::5",
        headers: { "x-forwarded-for": forwardedFor },
      });
      return response.json<{ ip: string }>().ip;
    } finally {
      await app.close();
    }
  }

  it("takes the address the trusted proxy added, not one the client made up", async () => {
    expect(await ipSeen({ API_TRUSTED_PROXIES: "fdaa::/16" }, "6.6.6.6, 203.0.113.9")).toBe(
      "203.0.113.9",
    );
  });

  it("ignores X-Forwarded-For from a peer that isn't a trusted proxy", async () => {
    expect(await ipSeen({ API_TRUSTED_PROXIES: "10.0.0.0/8" }, "6.6.6.6")).toBe("fdaa:0:1::5");
  });

  it("API_TRUST_PROXY=true would believe the forged entry (why the list exists)", async () => {
    expect(await ipSeen({ API_TRUST_PROXY: "true" }, "6.6.6.6, 203.0.113.9")).toBe("6.6.6.6");
  });

  it("uses the socket address by default", async () => {
    expect(await ipSeen({}, "6.6.6.6")).toBe("fdaa:0:1::5");
  });
});

describe("main (Postgres + Redis on 127.0.0.1)", () => {
  let database: TestDatabase;
  let redis: TestRedis;
  let app: FastifyInstance | undefined;

  function env(overrides: Record<string, string> = {}): Record<string, string> {
    return {
      NODE_ENV: "test",
      LOG_LEVEL: "silent",
      API_HOST: "127.0.0.1",
      API_PORT: "0",
      API_ALLOWED_ORIGINS: ORIGIN,
      AUTH_COOKIE_SECURE: "false",
      DATABASE_URL: database.url,
      REDIS_URL: redis.url,
      QUEUE_PREFIX: redis.prefix,
      API_DB_MAX_CONNECTIONS: "2",
      ...overrides,
    };
  }

  beforeAll(async () => {
    [database, redis] = await Promise.all([startTestDatabase(), startTestRedis()]);
  }, 60_000);

  afterEach(async () => {
    await app?.close();
    app = undefined;
  });

  afterAll(async () => {
    await Promise.all([database.stop(), redis.stop()]);
  });

  it("serves the whole API from Postgres and enqueues scans in Redis", async () => {
    app = await main(env(), { handleSignals: false });

    const ready = await app.inject("/health/ready");
    expect(ready.statusCode, ready.body).toBe(200);
    expect(ready.json()).toEqual({ status: "ok", checks: { database: "ok", redis: "ok" } });

    const registered = await app.inject({
      method: "POST",
      url: "/auth/register",
      headers: { origin: ORIGIN },
      payload: { email: "owner@example.com", password: "correct horse battery staple" },
    });
    expect(registered.statusCode, registered.body).toBe(201);
    const cookie = String(registered.headers["set-cookie"]).split(";")[0] ?? "";
    const csrf = registered.json<{ csrfToken: string }>().csrfToken;
    const headers = { origin: ORIGIN, cookie, "x-csrf-token": csrf };

    const site: LightMyRequestResponse = await app.inject({
      method: "POST",
      url: "/sites",
      headers,
      payload: { name: "Blog", url: "blog.example.com" },
    });
    expect(site.statusCode, site.body).toBe(201);
    const siteId = site.json<{ id: string }>().id;

    const scan = await app.inject({ method: "POST", url: `/sites/${siteId}/scans`, headers });
    expect(scan.statusCode, scan.body).toBe(202);
    const scanId = scan.json<{ id: string }>().id;

    // The row is in Postgres...
    const rows = await database.db.query<{ status: string }>(
      `SELECT status::text AS status FROM scans WHERE id = $1`,
      [scanId],
    );
    expect(rows.rows).toEqual([{ status: "QUEUED" }]);

    // ...and the job is in Redis, under the configured prefix, for the worker.
    const queue = new Queue<ScanJobData>(SCAN_QUEUE_NAME, {
      connection: { url: redis.url },
      prefix: redis.prefix,
    });
    try {
      const job = await queue.getJob(scanId);
      expect(job?.data).toEqual({ scanId });
    } finally {
      await queue.close();
    }
  });

  it("closes its connections when the app closes", async () => {
    app = await main(env(), { handleSignals: false });
    const running = app;
    app = undefined;
    await expect(running.close()).resolves.toBeUndefined();
  });

  it("fails fast, naming the variable, when configuration is invalid", async () => {
    await expect(main(env({ REDIS_URL: "" }), { handleSignals: false })).rejects.toThrow(
      /REDIS_URL/,
    );
    await expect(
      main(env({ AUTH_COOKIE_SECURE: "false", NODE_ENV: "production" }), {
        handleSignals: false,
      }),
    ).rejects.toThrow(/AUTH_COOKIE_SECURE/);
  });

  it("refuses to start when Postgres is unreachable", async () => {
    await expect(
      main(env({ DATABASE_URL: "postgres://u:p@127.0.0.1:1/none?sslmode=disable" }), {
        handleSignals: false,
      }),
    ).rejects.toThrow();
  }, 20_000);
});
