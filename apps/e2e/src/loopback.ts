/**
 * Guards that keep the E2E stack on this machine. Everything it starts binds
 * to, and everything it scans is on, an IPv4 loopback address.
 */
import { isIPv4 } from "node:net";

export class E2eConfigError extends Error {
  override readonly name = "E2eConfigError";
}

/** True for a dotted-quad address in 127.0.0.0/8. */
export function isLoopbackIPv4(host: string): boolean {
  return isIPv4(host) && host.split(".")[0] === "127";
}

export function assertLoopbackHost(host: string): void {
  if (!isLoopbackIPv4(host)) {
    throw new E2eConfigError(
      `refusing to use ${JSON.stringify(host)}: E2E servers are loopback-only (127.0.0.0/8)`,
    );
  }
}

/** Parses a TCP port from an env value; `fallback` when unset or blank. */
export function parsePort(name: string, value: string | undefined, fallback: number): number {
  if (value === undefined || value.trim() === "") return fallback;
  const trimmed = value.trim();
  if (!/^\d{1,5}$/.test(trimmed)) {
    throw new E2eConfigError(`${name} must be a port number, got ${JSON.stringify(value)}`);
  }
  const port = Number(trimmed);
  if (port < 1 || port > 65_535) {
    throw new E2eConfigError(`${name} must be between 1 and 65535, got ${trimmed}`);
  }
  return port;
}
