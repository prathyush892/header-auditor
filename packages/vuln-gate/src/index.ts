/**
 * @header-auditor/vuln-gate: one CI policy for three vulnerability scanners.
 * pnpm audit (npm dependencies), pip-audit (the Python CLI) and Trivy
 * (container images) are normalised into one finding shape, then judged
 * against a severity threshold and a file of reviewed, expiring exceptions.
 */
export { InputError, UsageError } from "./errors.js";
export {
  exceptionMatches,
  isExpired,
  isIsoDate,
  isoDay,
  MAX_EXCEPTION_DAYS,
  parseExceptions,
  type VulnException,
} from "./exceptions.js";
export {
  compareFindings,
  findingIds,
  isThreshold,
  meetsThreshold,
  SEVERITIES,
  SOURCES,
  THRESHOLDS,
  type Severity,
  type Source,
  type Threshold,
  type VulnFinding,
} from "./finding.js";
export { formatText, toJson } from "./format.js";
export { PARSERS, parsePipAudit, parsePnpmAudit, parseTrivy } from "./parsers/index.js";
export {
  dedupe,
  DEFAULT_FAIL_ON,
  evaluate,
  type AcceptedFinding,
  type GatePolicy,
  type GateResult,
} from "./policy.js";
export {
  EXIT_BLOCKING,
  EXIT_OK,
  EXIT_USAGE,
  main,
  MAX_INPUT_BYTES,
  parseCliArgs,
  readTextFile,
  USAGE,
  type CliDeps,
  type Io,
} from "./cli.js";
