/**
 * `trivy image --format json` (schema version 2): one entry in `Results`
 * per scanned target (OS packages, a language lockfile inside the image...),
 * each with an optional `Vulnerabilities` list.
 */
import { z } from "zod";

import type { Severity, VulnFinding } from "../finding.js";
import { parseWith } from "./shared.js";

const vulnSchema = z.object({
  VulnerabilityID: z.string().min(1),
  PkgName: z.string().min(1),
  InstalledVersion: z.string().nullish(),
  FixedVersion: z.string().nullish(),
  Severity: z.string().nullish(),
  Title: z.string().nullish(),
  PrimaryURL: z.string().nullish(),
});

const reportSchema = z.object({
  SchemaVersion: z.literal(2),
  ArtifactName: z.string().nullish(),
  Results: z
    .array(
      z.object({
        Target: z.string(),
        Vulnerabilities: z.array(vulnSchema).nullish(),
      }),
    )
    .nullish(),
});

const SEVERITY: Readonly<Record<string, Severity>> = {
  CRITICAL: "critical",
  HIGH: "high",
  MEDIUM: "medium",
  LOW: "low",
};

export function parseTrivy(raw: unknown): VulnFinding[] {
  const report = parseWith(reportSchema, raw, "Trivy");
  const artifact = report.ArtifactName ?? "";
  const findings: VulnFinding[] = [];
  for (const result of report.Results ?? []) {
    // OS results already name the image ("postgres:17-alpine (alpine 3.22)");
    // file targets inside it ("usr/local/bin/gosu") don't.
    const location =
      artifact === "" || result.Target.startsWith(artifact)
        ? result.Target
        : `${artifact}: ${result.Target}`;
    for (const vuln of result.Vulnerabilities ?? []) {
      const fixed = vuln.FixedVersion?.trim() ?? "";
      findings.push({
        source: "trivy",
        id: vuln.VulnerabilityID,
        aliases: [],
        package: vuln.PkgName,
        version: vuln.InstalledVersion ?? "unknown",
        severity: SEVERITY[(vuln.Severity ?? "").toUpperCase()] ?? "unknown",
        fixedIn: fixed === "" ? null : fixed,
        title: vuln.Title ?? "",
        location,
        url: vuln.PrimaryURL ?? null,
      });
    }
  }
  return findings;
}
