/**
 * `pnpm audit --json` (npm v6 audit format): advisories keyed by id, each
 * with the installed versions and dependency paths that match it.
 */
import { z } from "zod";

import type { Severity, VulnFinding } from "../finding.js";
import { parseWith } from "./shared.js";

const advisorySchema = z.object({
  id: z.union([z.number(), z.string()]),
  github_advisory_id: z.string().nullish(),
  cves: z.array(z.string()).nullish(),
  module_name: z.string().min(1),
  severity: z.string(),
  title: z.string().nullish(),
  url: z.string().nullish(),
  patched_versions: z.string().nullish(),
  findings: z.array(z.object({ version: z.string(), paths: z.array(z.string()).nullish() })).min(1),
});

/**
 * `advisories` is required: when the registry can't be reached pnpm prints a
 * JSON error object instead, and that must not read as a clean report.
 */
const reportSchema = z.object({
  advisories: z.record(z.string(), advisorySchema),
});

const SEVERITY: Readonly<Record<string, Severity>> = {
  critical: "critical",
  high: "high",
  moderate: "medium",
  low: "low",
  info: "low",
};

/** npm writes "<0.0.0" when no patched release exists. */
function fixedIn(patched: string | null | undefined): string | null {
  if (patched === null || patched === undefined) return null;
  const trimmed = patched.trim();
  return trimmed === "" || trimmed === "<0.0.0" ? null : trimmed;
}

export function parsePnpmAudit(raw: unknown): VulnFinding[] {
  const report = parseWith(reportSchema, raw, "pnpm audit");
  const findings: VulnFinding[] = [];
  for (const advisory of Object.values(report.advisories)) {
    const ghsa = advisory.github_advisory_id ?? null;
    const id = ghsa ?? `NPM-${String(advisory.id)}`;
    const aliases = [...(advisory.cves ?? [])].filter((alias) => alias !== id);
    for (const finding of advisory.findings) {
      findings.push({
        source: "pnpm-audit",
        id,
        aliases,
        package: advisory.module_name,
        version: finding.version,
        severity: SEVERITY[advisory.severity.toLowerCase()] ?? "unknown",
        fixedIn: fixedIn(advisory.patched_versions),
        title: advisory.title ?? "",
        location: (finding.paths ?? [])[0] ?? advisory.module_name,
        url: advisory.url ?? null,
      });
    }
  }
  return findings;
}
