/**
 * Scans each target with the real engine (`scanUrl` from @header-auditor/core)
 * and applies the policy. Targets are scanned one after another: there are a
 * handful, and sequential output is easier to read in a CI log.
 */
import {
  buildReport,
  isScanError,
  runAll,
  scanUrl,
  type Report,
  type ScanOptions,
  type ScanResult,
} from "@header-auditor/core";

import { type AuditPolicy, DEFAULT_POLICY, evaluateReport } from "./policy.js";
import { LOOPBACK_ALLOW_LIST } from "./targets.js";

export type Scanner = (url: string, options: ScanOptions) => Promise<ScanResult>;

export interface AuditOptions {
  readonly policy?: AuditPolicy;
  /**
   * Grade as if the response had come over HTTPS. In CI the app runs over
   * plain http on 127.0.0.1, where the engine marks HSTS "not applicable" and
   * leaves it out of the score. Production sits behind a TLS proxy, so this
   * makes HSTS (and Secure cookies) count, as they will for real visitors.
   */
  readonly assumeHttps?: boolean;
  /** Per-target time budget. */
  readonly timeoutMs?: number;
  /** Injected in tests; defaults to core's `scanUrl`. */
  readonly scan?: Scanner;
}

export const DEFAULT_TARGET_TIMEOUT_MS = 10_000;

export type TargetOutcome =
  | {
      readonly kind: "graded";
      readonly url: string;
      readonly report: Report;
      /** Empty when the target passed. */
      readonly problems: readonly string[];
    }
  | { readonly kind: "error"; readonly url: string; readonly error: string };

export function outcomePassed(outcome: TargetOutcome): boolean {
  return outcome.kind === "graded" && outcome.problems.length === 0;
}

/** Re-grades the same headers with HTTPS-only checks switched on. */
export function regradeAsHttps(result: ScanResult): Report {
  const { report } = result;
  return buildReport(report.url, report.statusCode, runAll(result.headers, { isHttps: true }));
}

function describeError(error: unknown): string {
  if (isScanError(error)) return `${error.code}: ${error.message}`;
  return error instanceof Error ? error.message : String(error);
}

export async function auditTarget(url: string, options: AuditOptions = {}): Promise<TargetOutcome> {
  const scan = options.scan ?? scanUrl;
  let result: ScanResult;
  try {
    result = await scan(url, {
      // Loopback only; see targets.ts. Not `allowPrivate`.
      allowAddresses: LOOPBACK_ALLOW_LIST,
      timeoutMs: options.timeoutMs ?? DEFAULT_TARGET_TIMEOUT_MS,
      // Header grading only; skip reading page bodies.
      maxBodyBytes: 0,
    });
  } catch (error) {
    return { kind: "error", url, error: describeError(error) };
  }
  const report = options.assumeHttps === true ? regradeAsHttps(result) : result.report;
  return {
    kind: "graded",
    url,
    report,
    problems: evaluateReport(report, options.policy ?? DEFAULT_POLICY),
  };
}

export async function auditTargets(
  urls: readonly string[],
  options: AuditOptions = {},
): Promise<TargetOutcome[]> {
  const outcomes: TargetOutcome[] = [];
  for (const url of urls) outcomes.push(await auditTarget(url, options));
  return outcomes;
}
