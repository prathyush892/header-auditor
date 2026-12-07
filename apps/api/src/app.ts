/**
 * Builds the Fastify instance without listening on a port.
 *
 * Keeping construction separate from `listen()` is what makes the API
 * testable: tests call `buildApp()` and drive it with `app.inject()`, which
 * runs the full request lifecycle (hooks, validation, error handler,
 * serialization) in memory, with no sockets and no port conflicts.
 */
import Fastify, { type FastifyInstance } from "fastify";

import { type AlertsOptions, registerAlertRoutes } from "./alerts/routes.js";
import { type AuthOptions, registerAuth } from "./auth/plugin.js";
import type { ApiConfig } from "./config.js";
import { errorHandler, notFoundHandler } from "./errors.js";
import { type HealthCheck, registerHealthRoutes } from "./health.js";
import { registerScanRoutes, type ScansOptions } from "./scans/routes.js";
import { registerSecurityHeaders } from "./security-headers.js";
import { registerShareRoutes, type SharingOptions } from "./sharing/routes.js";
import { registerSiteRoutes, type SitesOptions } from "./sites/routes.js";
import {
  generateRequestId,
  type LoggerOverrides,
  loggerOptions,
  REQUEST_ID_HEADER,
} from "./logger.js";

export interface BuildAppOptions {
  readonly config: ApiConfig;
  /** Dependency checks for /health/ready (database, Redis, ...). */
  readonly healthChecks?: readonly HealthCheck[];
  readonly logger?: LoggerOverrides;
  /** Enables /auth/* routes and session/CSRF hooks. Omit for a bare skeleton. */
  readonly auth?: AuthOptions;
  /** Enables /sites routes. Requires `auth`: every site belongs to a signed-in user. */
  readonly sites?: SitesOptions;
  /** Enables /sites/:id/scans routes. Requires `sites`. */
  readonly scans?: ScansOptions;
  /** Enables share links (/sites/:id/share) and public reports/badges (/public/*). Requires `sites`. */
  readonly sharing?: SharingOptions;
  /** Enables alert rules (/sites/:id/alerts). Requires `sites`. */
  readonly alerts?: AlertsOptions;
  /**
   * Runs once when the app closes, after in-flight requests have finished:
   * where the production entry point releases the Postgres pool and the Redis
   * connection it opened. Errors propagate to `app.close()`.
   */
  readonly onClose?: () => Promise<void>;
}

export async function buildApp(options: BuildAppOptions): Promise<FastifyInstance> {
  const { config } = options;
  if (options.sites !== undefined && options.auth === undefined) {
    throw new TypeError("buildApp: `sites` requires `auth` (sites are owned by signed-in users)");
  }
  if (options.scans !== undefined && options.sites === undefined) {
    throw new TypeError("buildApp: `scans` requires `sites` (scans belong to a site)");
  }
  if (options.sharing !== undefined && options.sites === undefined) {
    throw new TypeError("buildApp: `sharing` requires `sites` (a share link belongs to a site)");
  }
  if (options.alerts !== undefined && options.sites === undefined) {
    throw new TypeError("buildApp: `alerts` requires `sites` (an alert rule belongs to a site)");
  }
  const app = Fastify({
    logger: loggerOptions(config, options.logger),
    genReqId: generateRequestId,
    trustProxy: typeof config.trustProxy === "boolean" ? config.trustProxy : [...config.trustProxy],
    bodyLimit: config.bodyLimitBytes,
    requestTimeout: config.requestTimeoutMs,
    // While closing, new requests get 503 so load balancers drain this instance.
    return503OnClosing: true,
    routerOptions: { maxParamLength: 200 },
  });

  // First, so every response (404s, errors, rate-limit refusals) has them.
  await registerSecurityHeaders(app);

  app.addHook("onRequest", async (request, reply) => {
    void reply.header(REQUEST_ID_HEADER, request.id);
    // API responses are per-user data; never let a shared cache keep them.
    void reply.header("cache-control", "no-store");
  });

  // JSON only. Fastify also parses text/plain by default, and text/plain is a
  // CORS "simple" content type: a cross-site <form> or fetch can send it
  // without a preflight. Dropping the parser turns those into 415s.
  app.removeContentTypeParser("text/plain");

  app.setErrorHandler(errorHandler);
  app.setNotFoundHandler(notFoundHandler);

  if (options.auth !== undefined) await registerAuth(app, config, options.auth);
  if (options.sites !== undefined) registerSiteRoutes(app, config.sites, options.sites);
  if (options.scans !== undefined) registerScanRoutes(app, config.scans, options.scans);
  if (options.sharing !== undefined) registerShareRoutes(app, config.sharing, options.sharing);
  if (options.alerts !== undefined) registerAlertRoutes(app, config.alerts, options.alerts);

  registerHealthRoutes(app, {
    checks: options.healthChecks ?? [],
    timeoutMs: config.readinessTimeoutMs,
  });

  const { onClose } = options;
  if (onClose !== undefined) {
    app.addHook("onClose", async () => {
      await onClose();
    });
  }

  return app;
}
