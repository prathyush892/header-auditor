/**
 * Production entry point (what the container runs):
 *
 *   node apps/api/dist/main.js
 *
 * Needs DATABASE_URL and REDIS_URL on top of the API_* settings. Exits 1
 * with a message naming the bad variable (never its value) if configuration
 * is invalid or Postgres/Redis can't be reached at startup.
 */
import { pathToFileURL } from "node:url";

import { ConfigError } from "./config.js";
import { InfraConfigError, main } from "./production.js";

export function startupErrorMessage(error: unknown): string {
  if (error instanceof ConfigError || error instanceof InfraConfigError) return error.message;
  if (error instanceof Error) {
    const code = (error as { code?: unknown }).code;
    const label = typeof code === "string" ? `${error.name} (${code})` : error.name;
    // Driver errors can quote the connection string, password included: a
    // message containing any URL is dropped, and the class and code remain.
    return /[a-z][a-z0-9+.-]*:\/\//i.test(error.message) || error.message === ""
      ? label
      : `${label}: ${error.message}`;
  }
  return "unknown error";
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  return entry !== undefined && import.meta.url === pathToFileURL(entry).href;
}

if (isMainModule()) {
  main().catch((error: unknown) => {
    process.stderr.write(`api failed to start: ${startupErrorMessage(error)}\n`);
    process.exit(1);
  });
}
