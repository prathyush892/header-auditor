/**
 * Applies the committed migrations: `prisma migrate deploy`, run from this
 * package's directory so prisma.config.ts and prisma/migrations are found.
 *
 *   node node_modules/@header-auditor/db/dist/migrate.js     (in the API image)
 *   pnpm --filter @header-auditor/db migrate:deploy          (in the repo)
 *
 * `migrate deploy` only applies pending, already-reviewed migrations: it
 * never generates SQL, resets a database or prompts, so it is the one Prisma
 * command that is safe to run unattended on every release. It takes an
 * advisory lock, so two releases racing each other apply each migration once.
 *
 * `--prepare` (no database needed) runs `prisma version` instead, which
 * downloads Prisma's schema engine for this platform. The Dockerfile runs it
 * at build time: the engine is then part of the image, and a release never
 * depends on downloading a binary from the internet at deploy time.
 *
 * Exit code: Prisma's own (0 when up to date), 2 for configuration errors.
 */
import { spawn as nodeSpawn } from "node:child_process";
import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { DatabaseConfigError, parseDatabaseUrl, redactDatabaseUrl } from "./config.js";

/** This package's root (one level up from src/ or dist/). */
export const PACKAGE_ROOT = fileURLToPath(new URL("..", import.meta.url));

/** Absolute path of the Prisma CLI entry, resolved like `import "prisma"` would be. */
export function prismaCliPath(): string {
  const require = createRequire(import.meta.url);
  const manifest = require.resolve("prisma/package.json");
  // `manifest` is resolved by Node's own resolver from a fixed specifier.
  // eslint-disable-next-line security/detect-non-literal-require
  const { bin } = require(manifest) as { bin?: Record<string, string> | string };
  const entry = typeof bin === "string" ? bin : bin?.prisma;
  if (entry === undefined) throw new Error("prisma/package.json has no `prisma` bin entry");
  return join(dirname(manifest), entry);
}

export interface MigrateCommand {
  readonly command: string;
  readonly args: readonly string[];
  readonly cwd: string;
}

export function migrateCommand(cliPath: string = prismaCliPath()): MigrateCommand {
  return {
    command: process.execPath,
    args: [cliPath, "migrate", "deploy"],
    cwd: PACKAGE_ROOT,
  };
}

/** `prisma version`: resolves (and if missing, downloads) the schema engine. */
export function prepareCommand(cliPath: string = prismaCliPath()): MigrateCommand {
  return { command: process.execPath, args: [cliPath, "version"], cwd: PACKAGE_ROOT };
}

export type SpawnLike = (
  command: string,
  args: readonly string[],
  options: { cwd: string; env: NodeJS.ProcessEnv; stdio: "inherit" },
) => {
  once(event: "exit", listener: (code: number | null) => void): unknown;
  once(event: "error", listener: (error: Error) => void): unknown;
};

export interface RunMigrationsOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly spawn?: SpawnLike;
  readonly command?: MigrateCommand;
  readonly log?: (line: string) => void;
}

/**
 * Validates DATABASE_URL (without ever printing its password), then runs the
 * Prisma CLI with inherited stdio and resolves to its exit code.
 */
export async function runMigrations(options: RunMigrationsOptions = {}): Promise<number> {
  const env = options.env ?? process.env;
  const log = options.log ?? ((line: string) => process.stderr.write(`${line}\n`));
  let target: string;
  try {
    target = redactDatabaseUrl(parseDatabaseUrl(env.DATABASE_URL));
  } catch (error) {
    if (error instanceof DatabaseConfigError) {
      log(`migrate: ${error.message}`);
      return 2;
    }
    throw error;
  }
  log(`migrate: applying pending migrations to ${target}`);
  return runCommand(options.command ?? migrateCommand(), env, options.spawn);
}

/** Downloads the schema engine at image build time (see the file comment). */
export function prepareEngines(options: Omit<RunMigrationsOptions, "log"> = {}): Promise<number> {
  return runCommand(options.command ?? prepareCommand(), options.env ?? process.env, options.spawn);
}

function runCommand(
  { command, args, cwd }: MigrateCommand,
  env: NodeJS.ProcessEnv,
  spawnOption: SpawnLike | undefined,
): Promise<number> {
  const spawn: SpawnLike = spawnOption ?? nodeSpawn;
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, env, stdio: "inherit" });
    child.once("error", reject);
    child.once("exit", (code) => {
      // No code means the child was killed by a signal: that is a failure.
      resolve(code ?? 1);
    });
  });
}

/**
 * In a pnpm-deployed image this file is reached through a symlink
 * (node_modules/@header-auditor/db -> .pnpm/...), while `import.meta.url` is
 * the resolved path, so both sides are compared after resolving symlinks.
 */
export function isEntryPoint(argv1: string | undefined, moduleUrl: string): boolean {
  if (argv1 === undefined) return false;
  try {
    // argv[1] is the path this process was started with, not request input.
    // eslint-disable-next-line security/detect-non-literal-fs-filename
    return pathToFileURL(realpathSync(argv1)).href === moduleUrl;
  } catch {
    return false;
  }
}

export type CliMode = "migrate" | "prepare";

export function parseCliArgs(args: readonly string[]): CliMode | undefined {
  if (args.length === 0) return "migrate";
  if (args.length === 1 && args[0] === "--prepare") return "prepare";
  return undefined;
}

if (isEntryPoint(process.argv[1], import.meta.url)) {
  const mode = parseCliArgs(process.argv.slice(2));
  if (mode === undefined) {
    process.stderr.write("usage: migrate.js [--prepare]\n");
    process.exit(2);
  }
  (mode === "prepare" ? prepareEngines() : runMigrations()).then(
    (code) => process.exit(code),
    (error: unknown) => {
      process.stderr.write(
        `migrate: could not run prisma: ${error instanceof Error ? error.message : String(error)}\n`,
      );
      process.exit(1);
    },
  );
}
