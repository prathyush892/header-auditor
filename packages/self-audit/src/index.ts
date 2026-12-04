/**
 * @header-auditor/self-audit: the scanner grades its own dashboard and API.
 * CI starts both on 127.0.0.1 and runs the `header-auditor-self-audit` bin;
 * the build fails unless every page earns the required grade.
 */
export {
  auditTarget,
  auditTargets,
  DEFAULT_TARGET_TIMEOUT_MS,
  outcomePassed,
  regradeAsHttps,
  type AuditOptions,
  type Scanner,
  type TargetOutcome,
} from "./audit.js";
export {
  EXIT_OK,
  EXIT_POLICY_FAILED,
  EXIT_USAGE,
  main,
  parseCliArgs,
  USAGE,
  type Io,
} from "./cli.js";
export { formatOutcome, formatSummary, toJson, type JsonOutcome } from "./format.js";
export {
  DEFAULT_POLICY,
  evaluateReport,
  GRADES,
  isGrade,
  meetsGrade,
  type AuditPolicy,
} from "./policy.js";
export { LOOPBACK_ALLOW_LIST, parseTarget, parseTargets, UsageError } from "./targets.js";
export { httpProbe, waitForTargets, type Probe, type WaitOptions } from "./wait.js";
