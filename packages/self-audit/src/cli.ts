/**
 * `header-auditor-self-audit [options] <url>...`
 *
 * Exit codes: 0 every target meets the policy, 1 at least one doesn't (or
 * couldn't be scanned), 2 usage error or a target never came up.
 */
import { parseArgs } from "node:util";

import { auditTargets, DEFAULT_TARGET_TIMEOUT_MS, outcomePassed, type Scanner } from "./audit.js";
import { formatOutcome, formatSummary, toJson } from "./format.js";
import { DEFAULT_POLICY, GRADES, isGrade } from "./policy.js";
import { parseTargets, UsageError } from "./targets.js";
import { type Probe, waitForTargets } from "./wait.js";

export const EXIT_OK = 0;
export const EXIT_POLICY_FAILED = 1;
export const EXIT_USAGE = 2;

/** Upper bounds so a typo can't make CI hang for hours. */
const MAX_TIMEOUT_MS = 120_000;
const MAX_WAIT_MS = 600_000;

export const USAGE = `Usage: header-auditor-self-audit [options] <url>...

Scans header-auditor's own running dashboard/API (loopback URLs only) with
its own engine and fails unless every target meets the policy.

Options:
  --min-grade <A-F>     lowest acceptable grade (default ${DEFAULT_POLICY.minGrade})
  --allow-failed-checks pass even if a single check fails, as long as the grade is met
  --assume-https        grade as if served over HTTPS (HSTS counts), for apps behind a TLS proxy
  --timeout-ms <n>      per-target scan timeout (default ${String(DEFAULT_TARGET_TIMEOUT_MS)})
  --wait-ms <n>         wait up to n ms for the targets to start answering (default 0)
  --json                print a JSON result instead of text
  -h, --help            show this help`;

export interface Io {
  readonly out: (line: string) => void;
  readonly err: (line: string) => void;
}

export interface CliDeps {
  readonly scan?: Scanner;
  readonly probe?: Probe;
}

interface ParsedArgs {
  readonly help: boolean;
  readonly urls: string[];
  readonly minGrade: (typeof GRADES)[number];
  readonly failOnFailedCheck: boolean;
  readonly assumeHttps: boolean;
  readonly timeoutMs: number;
  readonly waitMs: number;
  readonly json: boolean;
}

function parseMs(name: string, raw: string | undefined, fallback: number, max: number): number {
  if (raw === undefined) return fallback;
  if (!/^\d+$/.test(raw)) throw new UsageError(`--${name} must be a whole number of milliseconds`);
  const value = Number(raw);
  if (value > max) throw new UsageError(`--${name} must be at most ${String(max)}`);
  return value;
}

export function parseCliArgs(argv: readonly string[]): ParsedArgs {
  let parsed;
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      strict: true,
      options: {
        "min-grade": { type: "string" },
        "allow-failed-checks": { type: "boolean", default: false },
        "assume-https": { type: "boolean", default: false },
        "timeout-ms": { type: "string" },
        "wait-ms": { type: "string" },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
    });
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  const { values, positionals } = parsed;
  if (values.help) {
    return {
      help: true,
      urls: [],
      minGrade: DEFAULT_POLICY.minGrade,
      failOnFailedCheck: true,
      assumeHttps: false,
      timeoutMs: DEFAULT_TARGET_TIMEOUT_MS,
      waitMs: 0,
      json: false,
    };
  }
  const minGrade = (values["min-grade"] ?? DEFAULT_POLICY.minGrade).toUpperCase();
  if (!isGrade(minGrade)) throw new UsageError(`--min-grade must be one of ${GRADES.join(", ")}`);
  const timeoutMs = parseMs(
    "timeout-ms",
    values["timeout-ms"],
    DEFAULT_TARGET_TIMEOUT_MS,
    MAX_TIMEOUT_MS,
  );
  if (timeoutMs === 0) throw new UsageError("--timeout-ms must be greater than 0");
  return {
    help: false,
    urls: parseTargets(positionals),
    minGrade,
    failOnFailedCheck: !values["allow-failed-checks"],
    assumeHttps: values["assume-https"],
    timeoutMs,
    waitMs: parseMs("wait-ms", values["wait-ms"], 0, MAX_WAIT_MS),
    json: values.json,
  };
}

export async function main(argv: readonly string[], io: Io, deps: CliDeps = {}): Promise<number> {
  let args: ParsedArgs;
  try {
    args = parseCliArgs(argv);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    io.err(`self-audit: ${error.message}`);
    io.err(USAGE);
    return EXIT_USAGE;
  }
  if (args.help) {
    io.out(USAGE);
    return EXIT_OK;
  }

  if (args.waitMs > 0) {
    const down = await waitForTargets(args.urls, {
      timeoutMs: args.waitMs,
      ...(deps.probe === undefined ? {} : { probe: deps.probe }),
    });
    if (down.length > 0) {
      io.err(`self-audit: not answering after ${String(args.waitMs)} ms: ${down.join(", ")}`);
      return EXIT_USAGE;
    }
  }

  const outcomes = await auditTargets(args.urls, {
    policy: { minGrade: args.minGrade, failOnFailedCheck: args.failOnFailedCheck },
    assumeHttps: args.assumeHttps,
    timeoutMs: args.timeoutMs,
    ...(deps.scan === undefined ? {} : { scan: deps.scan }),
  });

  if (args.json) {
    io.out(JSON.stringify(toJson(outcomes), null, 2));
  } else {
    for (const outcome of outcomes) io.out(formatOutcome(outcome));
    io.out(formatSummary(outcomes));
  }
  return outcomes.every(outcomePassed) ? EXIT_OK : EXIT_POLICY_FAILED;
}
