import type { Source, VulnFinding } from "../finding.js";
import { parsePipAudit } from "./pip-audit.js";
import { parsePnpmAudit } from "./pnpm-audit.js";
import { parseTrivy } from "./trivy.js";

export const PARSERS: Readonly<Record<Source, (raw: unknown) => VulnFinding[]>> = {
  "pnpm-audit": parsePnpmAudit,
  "pip-audit": parsePipAudit,
  trivy: parseTrivy,
};

export { parsePipAudit, parsePnpmAudit, parseTrivy };
