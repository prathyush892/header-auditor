#!/usr/bin/env node
/**
 * Starts the E2E stack for Playwright's `webServer` (see playwright.config.ts).
 *
 *   E2E_API_PORT     default 3001 (the dashboard build proxies /api there)
 *   E2E_TARGET_PORT  default 3102
 *   E2E_WEB_ORIGIN   default http://localhost:3000
 *
 * Refuses NODE_ENV=production: in-memory stores and a loopback scan target
 * are a test fixture, not a deployment.
 */
import { DEFAULT_API_PORT, DEFAULT_TARGET_PORT, DEFAULT_WEB_ORIGIN } from "./defaults.js";
import { E2eConfigError, parsePort } from "./loopback.js";
import { startStack } from "./stack.js";

async function main(): Promise<void> {
  if (process.env.NODE_ENV === "production") {
    throw new E2eConfigError("refusing to start with NODE_ENV=production");
  }
  const stack = await startStack({
    apiPort: parsePort("E2E_API_PORT", process.env.E2E_API_PORT, DEFAULT_API_PORT),
    targetPort: parsePort("E2E_TARGET_PORT", process.env.E2E_TARGET_PORT, DEFAULT_TARGET_PORT),
    webOrigin: process.env.E2E_WEB_ORIGIN ?? DEFAULT_WEB_ORIGIN,
    logLevel: process.env.E2E_LOG_LEVEL ?? "warn",
  });
  process.stderr.write(`e2e stack: API ${stack.apiUrl}, mock target ${stack.target.origin}\n`);
  for (const signal of ["SIGTERM", "SIGINT"] as const) {
    process.once(signal, () => {
      void stack.close().finally(() => process.exit(0));
    });
  }
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`e2e stack: ${message}\n`);
  process.exit(error instanceof E2eConfigError ? 2 : 1);
});
