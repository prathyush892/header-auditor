import { EventEmitter } from "node:events";
import { existsSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import { describe, expect, it } from "vitest";

import {
  isEntryPoint,
  migrateCommand,
  PACKAGE_ROOT,
  parseCliArgs,
  prepareCommand,
  prepareEngines,
  prismaCliPath,
  runMigrations,
  type SpawnLike,
} from "../src/migrate.js";

const URL_WITH_PASSWORD = "postgresql://ha:s3cret-pass@db.internal:5432/ha";

interface SpawnCall {
  command: string;
  args: readonly string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
}

/** A fake child process that exits with `code` (or emits `error`) on the next tick. */
function fakeSpawn(outcome: { code?: number | null; error?: Error }): {
  spawn: SpawnLike;
  calls: SpawnCall[];
} {
  const calls: SpawnCall[] = [];
  const spawn: SpawnLike = (command, args, options) => {
    calls.push({ command, args, cwd: options.cwd, env: options.env });
    const child = new EventEmitter();
    setImmediate(() => {
      if (outcome.error !== undefined) child.emit("error", outcome.error);
      else child.emit("exit", outcome.code ?? null);
    });
    return child;
  };
  return { spawn, calls };
}

describe("migrateCommand", () => {
  it("runs `prisma migrate deploy` with this node binary from the package root", () => {
    const command = migrateCommand("/x/prisma/build/index.js");
    expect(command).toEqual({
      command: process.execPath,
      args: ["/x/prisma/build/index.js", "migrate", "deploy"],
      cwd: PACKAGE_ROOT,
    });
  });

  it("resolves the real Prisma CLI, next to prisma.config.ts and the migrations", () => {
    /* eslint-disable security/detect-non-literal-fs-filename -- fixed paths inside this package */
    expect(existsSync(prismaCliPath())).toBe(true);
    expect(existsSync(join(PACKAGE_ROOT, "prisma.config.ts"))).toBe(true);
    expect(existsSync(join(PACKAGE_ROOT, "prisma", "migrations"))).toBe(true);
    /* eslint-enable security/detect-non-literal-fs-filename */
  });
});

describe("runMigrations", () => {
  it("refuses a missing DATABASE_URL with exit code 2, without spawning", async () => {
    const { spawn, calls } = fakeSpawn({ code: 0 });
    const lines: string[] = [];
    const code = await runMigrations({ env: {}, spawn, log: (l) => lines.push(l) });
    expect(code).toBe(2);
    expect(calls).toHaveLength(0);
    expect(lines.join("\n")).toContain("DATABASE_URL is not set");
  });

  it("refuses a non-Postgres URL without printing it", async () => {
    const { spawn, calls } = fakeSpawn({ code: 0 });
    const lines: string[] = [];
    const code = await runMigrations({
      env: { DATABASE_URL: "mysql://root:hunter2@db/x" },
      spawn,
      log: (l) => lines.push(l),
    });
    expect(code).toBe(2);
    expect(calls).toHaveLength(0);
    expect(lines.join("\n")).not.toContain("hunter2");
  });

  it("passes the environment through and logs a redacted target", async () => {
    const { spawn, calls } = fakeSpawn({ code: 0 });
    const lines: string[] = [];
    const env = { DATABASE_URL: URL_WITH_PASSWORD, PATH: "/usr/bin" };
    const code = await runMigrations({
      env,
      spawn,
      command: { command: "node", args: ["cli.js", "migrate", "deploy"], cwd: "/pkg" },
      log: (l) => lines.push(l),
    });
    expect(code).toBe(0);
    expect(calls).toEqual([
      { command: "node", args: ["cli.js", "migrate", "deploy"], cwd: "/pkg", env },
    ]);
    expect(lines.join("\n")).toContain("db.internal");
    expect(lines.join("\n")).not.toContain("s3cret-pass");
  });

  it("returns Prisma's exit code", async () => {
    const { spawn } = fakeSpawn({ code: 1 });
    const code = await runMigrations({
      env: { DATABASE_URL: URL_WITH_PASSWORD },
      spawn,
      log: () => undefined,
    });
    expect(code).toBe(1);
  });

  it("treats death by signal as failure", async () => {
    const { spawn } = fakeSpawn({ code: null });
    const code = await runMigrations({
      env: { DATABASE_URL: URL_WITH_PASSWORD },
      spawn,
      log: () => undefined,
    });
    expect(code).toBe(1);
  });

  it("rejects when the CLI can't be started", async () => {
    const { spawn } = fakeSpawn({ error: new Error("ENOENT") });
    await expect(
      runMigrations({ env: { DATABASE_URL: URL_WITH_PASSWORD }, spawn, log: () => undefined }),
    ).rejects.toThrow("ENOENT");
  });
});

describe("isEntryPoint", () => {
  it("matches the script itself and a symlink to it (pnpm-deployed images)", () => {
    const dir = mkdtempSync(join(tmpdir(), "migrate-entry-"));
    try {
      const real = join(dir, "migrate.js");
      const link = join(dir, "link.js");
      /* eslint-disable security/detect-non-literal-fs-filename -- a fresh temp directory */
      writeFileSync(real, "");
      symlinkSync(real, link);
      /* eslint-enable security/detect-non-literal-fs-filename */
      const url = pathToFileURL(real).href;
      expect(isEntryPoint(real, url)).toBe(true);
      expect(isEntryPoint(link, url)).toBe(true);
      expect(isEntryPoint(join(dir, "other.js"), url)).toBe(false);
      expect(isEntryPoint(undefined, url)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("prepare mode (image build)", () => {
  it("runs `prisma version`, which needs no database", async () => {
    expect(prepareCommand("/x/cli.js")).toEqual({
      command: process.execPath,
      args: ["/x/cli.js", "version"],
      cwd: PACKAGE_ROOT,
    });
    const { spawn, calls } = fakeSpawn({ code: 0 });
    expect(await prepareEngines({ env: {}, spawn })).toBe(0);
    expect(calls[0]?.args.at(-1)).toBe("version");
  });

  it("parses the command line", () => {
    expect(parseCliArgs([])).toBe("migrate");
    expect(parseCliArgs(["--prepare"])).toBe("prepare");
    expect(parseCliArgs(["--reset"])).toBeUndefined();
    expect(parseCliArgs(["--prepare", "x"])).toBeUndefined();
  });
});
