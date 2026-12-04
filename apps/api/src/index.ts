/**
 * @header-auditor/api: Fastify REST API with session auth and owner-scoped
 * sites, and the producer side of the scan queue.
 */
export * from "./alerts/index.js";
export * from "./auth/index.js";
export * from "./scans/index.js";
export * from "./schedules/index.js";
export * from "./sharing/index.js";
export * from "./sites/index.js";
export * from "./verification/index.js";
export { buildApp, type BuildAppOptions } from "./app.js";
export {
  API_PERMISSIONS_POLICY,
  API_SECURITY_HEADERS,
  HELMET_OPTIONS,
  HSTS_MAX_AGE_SECONDS,
} from "./security-headers.js";
export {
  type AlertsConfig,
  type ApiConfig,
  type AuthConfig,
  CONFIG_KEYS,
  ConfigError,
  type Env,
  isBindableHost,
  loadConfig,
  LOG_LEVELS,
  type LogLevel,
  NODE_ENVS,
  type NodeEnv,
  normalizeDnsServer,
  normalizeOrigin,
  type ScansConfig,
  type SharingConfig,
  type SitesConfig,
  type VerificationConfig,
} from "./config.js";
export {
  AppError,
  type AppErrorOptions,
  type ClassifiedError,
  classifyError,
  type ErrorBody,
  type ErrorDetail,
  errorBody,
  errorHandler,
  INTERNAL_ERROR_MESSAGE,
  notFoundHandler,
} from "./errors.js";
export {
  type CheckStatus,
  type HealthCheck,
  HealthCheckTimeoutError,
  type ReadinessResult,
  registerHealthRoutes,
  runCheck,
  validateHealthChecks,
} from "./health.js";
export {
  generateRequestId,
  loggerOptions,
  REDACT_PATHS,
  REDACTED,
  REDACTED_SHARE_ID,
  redactSharePath,
  REQUEST_ID_HEADER,
  serializeRequest,
  stripQuery,
} from "./logger.js";
export {
  createShutdown,
  type ShutdownOptions,
  type ShutdownSignal,
  start,
  type StartOptions,
} from "./server.js";
