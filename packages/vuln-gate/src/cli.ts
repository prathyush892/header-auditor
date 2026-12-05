/**
 * `header-auditor-vuln-gate [options]`
 *
 * Exit codes: 0 nothing blocking, 1 at least one blocking finding,
 * 2 usage error or an unreadable/invalid report or exceptions file.
 */
import { readFile, stat } from "node:fs/promises";
import { parseArgs } from "node:util";

import { InputError, UsageError } from "./errors.js";
import { parseExceptions, type VulnException } from "./exceptions.js";
import {
  isThreshold,
  THRESHOLDS,
  type Source,
  type Threshold,
  type VulnFinding,
} from "./finding.js";
import { formatText, toJson } from "./format.js";
import { PARSERS } from "./parsers/index.js";
import { DEFAULT_FAIL_ON, evaluate, type GatePolicy } from "./policy.js";

export const EXIT_OK = 0;
export const EXIT_BLOCKING = 1;
export const EXIT_USAGE = 2;

/** Reports are machine output of a few MB at most; refuse anything absurd. */
export const MAX_INPUT_BYTES = 50 * 1024 * 1024;

export const USAGE = `Usage: header-auditor-vuln-gate [options]

Applies one policy to vulnerability reports from pnpm audit, pip-audit and
Trivy, and exits non-zero if anything at or above the threshold is left
that isn't covered by a reviewed, unexpired exception.

Reports (each repeatable, at least one required):
  --pnpm-audit <file>   output of \`pnpm audit --json\`
  --pip-audit <file>    output of \`pip-audit --format json\`
  --trivy <file>        output of \`trivy image --format json\`

Options:
  --fail-on <level>     ${THRESHOLDS.join(" | ")} (default ${DEFAULT_FAIL_ON}); unknown severity counts as high
  --ignore-unfixed      don't block on findings with no fixed release yet
  --exceptions <file>   JSON file of reviewed exceptions (id, package?, reason, expires)
  --json                print a JSON result instead of text
  -h, --help            show this help`;

export interface Io {
  readonly out: (line: string) => void;
  readonly err: (line: string) => void;
}

export interface CliDeps {
  readonly readText?: (path: string) => Promise<string>;
  readonly now?: () => Date;
}

interface ReportArg {
  readonly source: Source;
  readonly path: string;
}

interface ParsedArgs {
  readonly help: boolean;
  readonly reports: readonly ReportArg[];
  readonly failOn: Threshold;
  readonly ignoreUnfixed: boolean;
  readonly exceptionsPath: string | null;
  readonly json: boolean;
}

export function parseCliArgs(argv: readonly string[]): ParsedArgs {
  let parsed;
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: false,
      strict: true,
      options: {
        "pnpm-audit": { type: "string", multiple: true },
        "pip-audit": { type: "string", multiple: true },
        trivy: { type: "string", multiple: true },
        "fail-on": { type: "string" },
        "ignore-unfixed": { type: "boolean", default: false },
        exceptions: { type: "string" },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
    });
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  const { values } = parsed;
  const reports: ReportArg[] = [
    ...(values["pnpm-audit"] ?? []).map((path) => ({ source: "pnpm-audit" as const, path })),
    ...(values["pip-audit"] ?? []).map((path) => ({ source: "pip-audit" as const, path })),
    ...(values.trivy ?? []).map((path) => ({ source: "trivy" as const, path })),
  ];
  const failOn = (values["fail-on"] ?? DEFAULT_FAIL_ON).toLowerCase();
  if (!isThreshold(failOn))
    throw new UsageError(`--fail-on must be one of ${THRESHOLDS.join(", ")}`);
  if (!values.help && reports.length === 0) {
    throw new UsageError("give at least one report (--pnpm-audit, --pip-audit or --trivy)");
  }
  if (reports.some((report) => report.path.trim() === "")) {
    throw new UsageError("report paths must not be empty");
  }
  return {
    help: values.help,
    reports,
    failOn,
    ignoreUnfixed: values["ignore-unfixed"],
    exceptionsPath: values.exceptions ?? null,
    json: values.json,
  };
}

/** Read a local file with a size cap. Paths come from the CI config, not users. */
export async function readTextFile(path: string): Promise<string> {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- path is a CLI argument naming a local report
  const info = await stat(path);
  if (!info.isFile()) throw new InputError(`${path} is not a file`);
  if (info.size > MAX_INPUT_BYTES) {
    throw new InputError(`${path} is larger than ${String(MAX_INPUT_BYTES)} bytes`);
  }
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- see above
  return readFile(path, "utf8");
}

async function readJson(
  path: string,
  readText: (path: string) => Promise<string>,
): Promise<unknown> {
  let text: string;
  try {
    text = await readText(path);
  } catch (error) {
    if (error instanceof InputError) throw error;
    const code = (error as NodeJS.ErrnoException).code;
    throw new InputError(`cannot read ${path}${code === undefined ? "" : ` (${code})`}`);
  }
  if (text.trim() === "") throw new InputError(`${path} is empty`);
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new InputError(`${path} is not valid JSON`);
  }
}

async function loadFindings(
  reports: readonly ReportArg[],
  readText: (path: string) => Promise<string>,
): Promise<VulnFinding[]> {
  const findings: VulnFinding[] = [];
  for (const report of reports) {
    const raw = await readJson(report.path, readText);
    try {
      findings.push(...PARSERS[report.source](raw));
    } catch (error) {
      if (error instanceof InputError) throw new InputError(`${report.path}: ${error.message}`);
      throw error;
    }
  }
  return findings;
}

async function loadExceptions(
  path: string | null,
  readText: (path: string) => Promise<string>,
  now: Date,
): Promise<VulnException[]> {
  if (path === null) return [];
  const raw = await readJson(path, readText);
  try {
    return parseExceptions(raw, now);
  } catch (error) {
    if (error instanceof InputError) throw new InputError(`${path}: ${error.message}`);
    throw error;
  }
}

export async function main(argv: readonly string[], io: Io, deps: CliDeps = {}): Promise<number> {
  let args: ParsedArgs;
  try {
    args = parseCliArgs(argv);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    io.err(`vuln-gate: ${error.message}`);
    io.err(USAGE);
    return EXIT_USAGE;
  }
  if (args.help) {
    io.out(USAGE);
    return EXIT_OK;
  }

  const readText = deps.readText ?? readTextFile;
  const now = (deps.now ?? (() => new Date()))();
  let policy: GatePolicy;
  let findings: VulnFinding[];
  try {
    policy = {
      failOn: args.failOn,
      ignoreUnfixed: args.ignoreUnfixed,
      exceptions: await loadExceptions(args.exceptionsPath, readText, now),
      now,
    };
    findings = await loadFindings(args.reports, readText);
  } catch (error) {
    if (!(error instanceof InputError)) throw error;
    io.err(`vuln-gate: ${error.message}`);
    return EXIT_USAGE;
  }

  const result = evaluate(findings, policy);
  if (args.json) {
    io.out(JSON.stringify(toJson(result, policy), null, 2));
  } else {
    for (const line of formatText(result, policy)) io.out(line);
  }
  return result.passed ? EXIT_OK : EXIT_BLOCKING;
}
