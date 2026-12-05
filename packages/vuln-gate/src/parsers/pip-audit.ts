/**
 * `pip-audit --format json`. pip-audit reports no severity, so every
 * finding is `unknown`, which the policy ranks with `high` (fail closed).
 */
import { z } from "zod";

import type { VulnFinding } from "../finding.js";
import { parseWith } from "./shared.js";

const vulnSchema = z.object({
  id: z.string().min(1),
  fix_versions: z.array(z.string()).nullish(),
  aliases: z.array(z.string()).nullish(),
  description: z.string().nullish(),
});

const reportSchema = z.object({
  dependencies: z.array(
    z.object({
      name: z.string().min(1),
      // Skipped dependencies (e.g. not on PyPI) have no version and no vulns.
      version: z.string().nullish(),
      vulns: z.array(vulnSchema).nullish(),
    }),
  ),
});

/** First line of the description, capped, as a title. */
function titleFrom(description: string | null | undefined): string {
  const firstLine = (description ?? "").trim().split("\n")[0] ?? "";
  return firstLine.length > 120 ? `${firstLine.slice(0, 117)}...` : firstLine;
}

export function parsePipAudit(raw: unknown): VulnFinding[] {
  const report = parseWith(reportSchema, raw, "pip-audit");
  const findings: VulnFinding[] = [];
  for (const dependency of report.dependencies) {
    // pip-audit can list the same advisory twice for one package.
    const seen = new Set<string>();
    for (const vuln of dependency.vulns ?? []) {
      if (seen.has(vuln.id)) continue;
      seen.add(vuln.id);
      const fixes = vuln.fix_versions ?? [];
      findings.push({
        source: "pip-audit",
        id: vuln.id,
        aliases: (vuln.aliases ?? []).filter((alias) => alias !== vuln.id),
        package: dependency.name,
        version: dependency.version ?? "unknown",
        severity: "unknown",
        fixedIn: fixes.length > 0 ? fixes.join(", ") : null,
        title: titleFrom(vuln.description),
        location: dependency.name,
        url: null,
      });
    }
  }
  return findings;
}
