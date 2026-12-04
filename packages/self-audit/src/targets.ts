/**
 * Which URLs the self-audit may scan: our own app, running on this machine.
 *
 * The audit is a CI gate, not a general scanner, so it refuses anything that
 * isn't a loopback http(s) URL. That keeps a typo or a hostile pull request
 * from turning the CI job into a scanner of somebody else's site, and it lets
 * the scan run with an address allow-list of exactly 127.0.0.0/8 and ::1
 * rather than the blanket `allowPrivate` switch.
 */
import { isIP } from "node:net";

/** The only addresses the scanner is allowed to connect to. */
export const LOOPBACK_ALLOW_LIST: readonly string[] = ["127.0.0.0/8", "::1"];

export class UsageError extends Error {
  override readonly name = "UsageError";
}

function isLoopbackHost(hostname: string): boolean {
  if (hostname === "localhost") return true;
  // URL keeps the brackets around IPv6 literals.
  const host =
    hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
  if (isIP(host) === 6) return host === "::1";
  if (isIP(host) === 4) return host.startsWith("127.");
  return false;
}

/**
 * Parses and checks one target. Returns the normalised URL string.
 * @throws UsageError for anything that isn't a loopback http(s) URL.
 */
export function parseTarget(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new UsageError(`not an absolute URL: ${JSON.stringify(raw)}`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new UsageError(`only http and https are supported, got ${url.protocol} in ${url.href}`);
  }
  if (url.username !== "" || url.password !== "") {
    throw new UsageError("target URLs must not contain credentials");
  }
  if (!isLoopbackHost(url.hostname)) {
    throw new UsageError(
      `refusing to scan ${url.host}: the self-audit only scans this machine (localhost, 127.0.0.0/8, ::1)`,
    );
  }
  return url.href;
}

/** Parses every target; the list must be non-empty and free of duplicates. */
export function parseTargets(raw: readonly string[]): string[] {
  if (raw.length === 0) throw new UsageError("give at least one URL to audit");
  const parsed = raw.map(parseTarget);
  const seen = new Set<string>();
  for (const url of parsed) {
    if (seen.has(url)) throw new UsageError(`duplicate target: ${url}`);
    seen.add(url);
  }
  return parsed;
}
