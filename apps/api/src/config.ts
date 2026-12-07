/**
 * API configuration, read from the environment once at startup and validated
 * with zod.
 *
 * A bad value (typo'd port, unknown log level) must stop the process before it
 * binds a socket, with a message that names the variable but never echoes its
 * value: some of these variables will hold secrets in later steps.
 */
import { isIP } from "node:net";

import { z } from "zod";

export class ConfigError extends Error {
  override readonly name = "ConfigError";

  constructor(readonly problems: readonly string[]) {
    super(`Invalid API configuration:\n  - ${problems.join("\n  - ")}`);
  }
}

export const LOG_LEVELS = ["fatal", "error", "warn", "info", "debug", "trace", "silent"] as const;
export type LogLevel = (typeof LOG_LEVELS)[number];

export const NODE_ENVS = ["development", "test", "production"] as const;
export type NodeEnv = (typeof NODE_ENVS)[number];

const KIB = 1024;
const MIB = 1024 * KIB;

/** "true"/"false"/"1"/"0" (any case). Anything else is an error, not `false`. */
const booleanFlag = z
  .string()
  .trim()
  .toLowerCase()
  .pipe(z.enum(["true", "false", "1", "0"]))
  .transform((value) => value === "true" || value === "1");

const integer = (min: number, max: number) =>
  z
    .string()
    .trim()
    .regex(/^\d+$/, "must be a whole number")
    .transform(Number)
    .pipe(z.number().int().min(min).max(max));

const LABEL_CHARS = /^[A-Za-z0-9-]+$/;

/** RFC 1123 label: 1-63 letters, digits or hyphens, not starting/ending with "-". */
function isHostLabel(label: string): boolean {
  return (
    label.length >= 1 &&
    label.length <= 63 &&
    LABEL_CHARS.test(label) &&
    !label.startsWith("-") &&
    !label.endsWith("-")
  );
}

/** Hostname (RFC 1123 labels) or IP literal; IPv6 may be wrapped in brackets. */
export function isBindableHost(value: string): boolean {
  const unbracketed = value.replace(/^\[(.*)\]$/, "$1");
  if (isIP(unbracketed) !== 0) return true;
  if (value.length > 253) return false;
  return value.split(".").every(isHostLabel);
}

/**
 * Host to bind. Deliberately strict: no scheme, port, path or whitespace, which
 * catches "http://0.0.0.0:3001"-style mistakes.
 */
const host = z
  .string()
  .trim()
  .refine(isBindableHost, "must be a hostname or IP address (no scheme or port)")
  .transform((value) => value.replace(/^\[(.*)\]$/, "$1"));

/** proxy-addr's named ranges: 127.0.0.1/8 + ::1, link-local, unique-local (fc00::/7, 10/8, ...). */
export const TRUSTED_PROXY_KEYWORDS: readonly string[] = ["loopback", "linklocal", "uniquelocal"];

/** An IP address or CIDR subnet (e.g. 10.0.0.0/8, fdaa::/16), or a proxy-addr keyword. */
export function isTrustedProxyEntry(value: string): boolean {
  if (TRUSTED_PROXY_KEYWORDS.includes(value)) return true;
  const [address, prefix, ...rest] = value.split("/");
  if (address === undefined || rest.length > 0) return false;
  const family = isIP(address);
  if (family === 0) return false;
  if (prefix === undefined) return true;
  if (!/^\d{1,3}$/.test(prefix)) return false;
  return Number(prefix) <= (family === 4 ? 32 : 128);
}

const trustedProxyList = z.string().transform((value, ctx) => {
  const entries = value
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "");
  if (entries.length === 0) return undefined;
  for (const entry of entries) {
    if (!isTrustedProxyEntry(entry)) {
      ctx.addIssue({
        code: "custom",
        message: `${JSON.stringify(entry)} is not an IP address, CIDR subnet or one of ${TRUSTED_PROXY_KEYWORDS.join(", ")}`,
      });
      return z.NEVER;
    }
  }
  return entries;
});

/**
 * A browser origin: scheme + host + optional port, nothing else. Compared
 * byte-for-byte against the `Origin` request header, so it is normalised
 * through the URL parser (lower-case host, default port dropped).
 */
export function normalizeOrigin(value: string): string | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return undefined;
  if (url.username !== "" || url.password !== "") return undefined;
  if (url.pathname !== "/" || url.search !== "" || url.hash !== "") return undefined;
  // Reject "https://a.test/" written with a trailing path-ish suffix the parser tolerated.
  if (!/^https?:\/\/[^/?#]+\/?$/i.test(value)) return undefined;
  return url.origin;
}

const originList = z.string().transform((value, ctx) => {
  const origins: string[] = [];
  for (const [index, raw] of value.split(",").entries()) {
    const entry = raw.trim();
    if (entry === "") continue;
    const origin = normalizeOrigin(entry);
    if (origin === undefined) {
      ctx.addIssue({
        code: "custom",
        message: `entry ${String(index + 1)} must be an http(s) origin such as https://dashboard.example.org`,
      });
      return z.NEVER;
    }
    if (!origins.includes(origin)) origins.push(origin);
  }
  if (origins.length === 0) {
    ctx.addIssue({ code: "custom", message: "must list at least one origin" });
    return z.NEVER;
  }
  return origins;
});

/**
 * A nameserver for `dns.Resolver#setServers`: an IP literal with an optional
 * port, `[v6]:port` for IPv6 with a port. Hostnames are refused on purpose:
 * resolving the resolver would need a resolver.
 */
export function normalizeDnsServer(value: string): string | undefined {
  if (value.startsWith("[")) {
    const close = value.indexOf("]");
    if (close === -1) return undefined;
    const ip = value.slice(1, close);
    const rest = value.slice(close + 1);
    if (isIP(ip) !== 6) return undefined;
    if (rest === "") return ip;
    const port = rest.startsWith(":") ? parsePort(rest.slice(1)) : undefined;
    return port === undefined ? undefined : `[${ip}]:${String(port)}`;
  }
  if (isIP(value) !== 0) return value;
  const colon = value.lastIndexOf(":");
  if (colon === -1) return undefined;
  const ip = value.slice(0, colon);
  const port = parsePort(value.slice(colon + 1));
  // Only IPv4 takes a bare ":port"; IPv6 needs brackets to be unambiguous.
  if (isIP(ip) !== 4 || port === undefined) return undefined;
  return `${ip}:${String(port)}`;
}

function parsePort(text: string): number | undefined {
  if (!/^\d{1,5}$/.test(text)) return undefined;
  const port = Number(text);
  return port >= 1 && port <= 65_535 ? port : undefined;
}

const dnsServerList = z.string().transform((value, ctx) => {
  const servers: string[] = [];
  for (const [index, raw] of value.split(",").entries()) {
    const entry = raw.trim();
    if (entry === "") continue;
    const server = normalizeDnsServer(entry);
    if (server === undefined) {
      ctx.addIssue({
        code: "custom",
        message: `entry ${String(index + 1)} must be an IP address with an optional port, e.g. 9.9.9.9 or 127.0.0.1:5353`,
      });
      return z.NEVER;
    }
    if (!servers.includes(server)) servers.push(server);
  }
  if (servers.length === 0) {
    ctx.addIssue({ code: "custom", message: "must list at least one server" });
    return z.NEVER;
  }
  return servers;
});

const envSchema = z.object({
  NODE_ENV: z.enum(NODE_ENVS).default("development"),
  LOG_LEVEL: z.enum(LOG_LEVELS).default("info"),
  // Loopback by default: exposing the API is an explicit decision (containers set 0.0.0.0).
  API_HOST: host.default("127.0.0.1"),
  API_PORT: integer(0, 65_535).default(3001),
  API_TRUST_PROXY: booleanFlag.default(false),
  // Addresses/subnets of the proxies in front of the API. The client IP is the
  // first X-Forwarded-For entry, read from the right, that is *not* one of
  // them. Safer than API_TRUST_PROXY=true, which believes the whole header,
  // including whatever the client wrote into it.
  API_TRUSTED_PROXIES: trustedProxyList.optional(),
  API_BODY_LIMIT_BYTES: integer(KIB, 10 * MIB).default(MIB),
  API_REQUEST_TIMEOUT_MS: integer(1_000, 120_000).default(30_000),
  API_SHUTDOWN_TIMEOUT_MS: integer(1_000, 60_000).default(10_000),
  API_READINESS_TIMEOUT_MS: integer(100, 30_000).default(2_000),
  // Browser origins allowed to make state-changing requests (CSRF defence).
  API_ALLOWED_ORIGINS: originList.default(["http://localhost:3000"]),
  // Off only for plain-http local development; refused in production.
  AUTH_COOKIE_SECURE: booleanFlag.default(true),
  AUTH_SESSION_TTL_HOURS: integer(1, 720).default(168),
  AUTH_SESSION_IDLE_MINUTES: integer(5, 43_200).default(720),
  AUTH_RATE_LIMIT_WINDOW_SECONDS: integer(10, 86_400).default(900),
  AUTH_RATE_LIMIT_PER_ACCOUNT: integer(1, 1_000).default(10),
  AUTH_RATE_LIMIT_PER_IP: integer(1, 100_000).default(100),
  // Cap on sites per account, so one user can't fill the database or the scan queue.
  SITES_MAX_PER_USER: integer(1, 10_000).default(50),
  // Accept IP literals and localhost as site URLs. Dev/e2e only; refused in production.
  SITES_ALLOW_PRIVATE_TARGETS: booleanFlag.default(false),
  // Ownership checks per account per window (each one sends a DNS query).
  SITES_VERIFY_ATTEMPTS_PER_WINDOW: integer(1, 1_000).default(10),
  SITES_VERIFY_WINDOW_SECONDS: integer(10, 86_400).default(600),
  // Nameservers for ownership checks; unset means the system resolver.
  SITES_VERIFICATION_DNS_SERVERS: dnsServerList.optional(),
  SITES_VERIFICATION_DNS_TIMEOUT_MS: integer(100, 30_000).default(3_000),
  // Queued + running scans one account may have at once (the queue is shared).
  SCANS_MAX_ACTIVE_PER_USER: integer(1, 100).default(5),
  // After this long, a scan still marked queued/running stops blocking new scans.
  SCANS_ACTIVE_WINDOW_MINUTES: integer(1, 1_440).default(15),
  // Unauthenticated public report and badge requests per client IP per window.
  PUBLIC_RATE_LIMIT_PER_IP: integer(1, 100_000).default(120),
  PUBLIC_RATE_LIMIT_WINDOW_SECONDS: integer(1, 3_600).default(60),
  // How long browsers and proxies may cache a badge. Turning sharing off takes
  // up to this long to reach images already embedded elsewhere.
  PUBLIC_BADGE_MAX_AGE_SECONDS: integer(0, 86_400).default(300),
  // Alert rules (email/webhook) one site may have.
  ALERTS_MAX_RULES_PER_SITE: integer(1, 50).default(10),
});

type ParsedEnv = z.infer<typeof envSchema>;

/** Rules that span several variables. Each returns a problem string or undefined. */
function crossFieldProblems(env: ParsedEnv): string[] {
  const problems: string[] = [];
  if (env.NODE_ENV === "production" && !env.AUTH_COOKIE_SECURE) {
    problems.push("AUTH_COOKIE_SECURE: must be true in production");
  }
  if (env.AUTH_SESSION_IDLE_MINUTES > env.AUTH_SESSION_TTL_HOURS * 60) {
    problems.push("AUTH_SESSION_IDLE_MINUTES: must not exceed AUTH_SESSION_TTL_HOURS");
  }
  if (env.NODE_ENV === "production" && env.SITES_ALLOW_PRIVATE_TARGETS) {
    problems.push("SITES_ALLOW_PRIVATE_TARGETS: must be false in production");
  }
  if (env.API_TRUST_PROXY && env.API_TRUSTED_PROXIES !== undefined) {
    problems.push("API_TRUSTED_PROXIES: set either it or API_TRUST_PROXY=true, not both");
  }
  return problems;
}

/** Environment variable names the API reads; nothing else is looked at. */
export const CONFIG_KEYS = Object.keys(
  envSchema.shape,
) as readonly (keyof typeof envSchema.shape)[];

export interface ApiConfig {
  readonly nodeEnv: NodeEnv;
  readonly logLevel: LogLevel;
  readonly host: string;
  readonly port: number;
  /**
   * Fastify's `trustProxy`: false (use the socket address), true (trust the
   * whole X-Forwarded-For chain) or the addresses/subnets of trusted proxies.
   */
  readonly trustProxy: boolean | readonly string[];
  readonly bodyLimitBytes: number;
  readonly requestTimeoutMs: number;
  readonly shutdownTimeoutMs: number;
  readonly readinessTimeoutMs: number;
  /** Normalised origins (e.g. "https://app.example.com") trusted for unsafe requests. */
  readonly allowedOrigins: readonly string[];
  readonly auth: AuthConfig;
  readonly sites: SitesConfig;
  readonly scans: ScansConfig;
  readonly sharing: SharingConfig;
  readonly alerts: AlertsConfig;
}

export interface AlertsConfig {
  readonly maxRulesPerSite: number;
  /** Same switch as sites: accept localhost/IP webhook hosts in dev and e2e only. */
  readonly allowPrivateTargets: boolean;
}

export interface SharingConfig {
  readonly rateLimit: {
    readonly windowMs: number;
    /** Public report + badge requests per client IP per window. */
    readonly perIp: number;
  };
  /** `Cache-Control: max-age` for a badge of a shared site. */
  readonly badgeMaxAgeSeconds: number;
}

export interface ScansConfig {
  readonly maxActivePerUser: number;
  readonly activeWindowMs: number;
}

export interface SitesConfig {
  readonly maxPerUser: number;
  /** Allow IP-literal and localhost site URLs (development and e2e tests only). */
  readonly allowPrivateTargets: boolean;
  readonly verification: VerificationConfig;
}

export interface VerificationConfig {
  /** Ownership checks one account may run per window. */
  readonly attemptsPerWindow: number;
  readonly windowMs: number;
  /** Nameservers to query (`ip` or `ip:port`); undefined means the system resolver. */
  readonly dnsServers: readonly string[] | undefined;
  /** Per-attempt DNS timeout. */
  readonly dnsTimeoutMs: number;
}

export interface AuthConfig {
  /** Secure cookie flag; also selects the `__Host-` cookie prefix. */
  readonly cookieSecure: boolean;
  /** Absolute session lifetime from login. */
  readonly sessionTtlMs: number;
  /** A session unused for this long is expired. */
  readonly sessionIdleMs: number;
  readonly rateLimit: {
    readonly windowMs: number;
    /** Login attempts per email address per window. */
    readonly perAccount: number;
    /** Login + registration attempts per client IP per window. */
    readonly perIp: number;
  };
}

export type Env = Readonly<Record<string, string | undefined>>;

/**
 * Copies only the keys we know about, treating empty strings as unset so that
 * `API_PORT=` in a .env file means "use the default" rather than "port 0".
 */
function pickKnownKeys(env: Env): Record<string, string> {
  const known = new Set<string>(CONFIG_KEYS);
  return Object.fromEntries(
    Object.entries(env).filter(
      (entry): entry is [string, string] =>
        known.has(entry[0]) && entry[1] !== undefined && entry[1].trim() !== "",
    ),
  );
}

function describeIssue(issue: z.core.$ZodIssue): string {
  const key = issue.path.map(String).join(".") || "<root>";
  // Zod's own messages for enums list the allowed options, never the input.
  return `${key}: ${issue.message}`;
}

/** Validates the environment and returns a frozen, typed config. Throws ConfigError. */
export function loadConfig(env: Env = process.env): ApiConfig {
  const result = envSchema.safeParse(pickKnownKeys(env));
  if (!result.success) {
    throw new ConfigError(result.error.issues.map(describeIssue));
  }
  const parsed = result.data;
  const problems = crossFieldProblems(parsed);
  if (problems.length > 0) throw new ConfigError(problems);
  return Object.freeze({
    nodeEnv: parsed.NODE_ENV,
    logLevel: parsed.LOG_LEVEL,
    host: parsed.API_HOST,
    port: parsed.API_PORT,
    trustProxy:
      parsed.API_TRUSTED_PROXIES === undefined
        ? parsed.API_TRUST_PROXY
        : Object.freeze([...parsed.API_TRUSTED_PROXIES]),
    bodyLimitBytes: parsed.API_BODY_LIMIT_BYTES,
    requestTimeoutMs: parsed.API_REQUEST_TIMEOUT_MS,
    shutdownTimeoutMs: parsed.API_SHUTDOWN_TIMEOUT_MS,
    readinessTimeoutMs: parsed.API_READINESS_TIMEOUT_MS,
    allowedOrigins: Object.freeze([...parsed.API_ALLOWED_ORIGINS]),
    auth: Object.freeze({
      cookieSecure: parsed.AUTH_COOKIE_SECURE,
      sessionTtlMs: parsed.AUTH_SESSION_TTL_HOURS * 3_600_000,
      sessionIdleMs: parsed.AUTH_SESSION_IDLE_MINUTES * 60_000,
      rateLimit: Object.freeze({
        windowMs: parsed.AUTH_RATE_LIMIT_WINDOW_SECONDS * 1_000,
        perAccount: parsed.AUTH_RATE_LIMIT_PER_ACCOUNT,
        perIp: parsed.AUTH_RATE_LIMIT_PER_IP,
      }),
    }),
    sites: Object.freeze({
      maxPerUser: parsed.SITES_MAX_PER_USER,
      allowPrivateTargets: parsed.SITES_ALLOW_PRIVATE_TARGETS,
      verification: Object.freeze({
        attemptsPerWindow: parsed.SITES_VERIFY_ATTEMPTS_PER_WINDOW,
        windowMs: parsed.SITES_VERIFY_WINDOW_SECONDS * 1_000,
        dnsServers:
          parsed.SITES_VERIFICATION_DNS_SERVERS === undefined
            ? undefined
            : Object.freeze([...parsed.SITES_VERIFICATION_DNS_SERVERS]),
        dnsTimeoutMs: parsed.SITES_VERIFICATION_DNS_TIMEOUT_MS,
      }),
    }),
    scans: Object.freeze({
      maxActivePerUser: parsed.SCANS_MAX_ACTIVE_PER_USER,
      activeWindowMs: parsed.SCANS_ACTIVE_WINDOW_MINUTES * 60_000,
    }),
    sharing: Object.freeze({
      rateLimit: Object.freeze({
        windowMs: parsed.PUBLIC_RATE_LIMIT_WINDOW_SECONDS * 1_000,
        perIp: parsed.PUBLIC_RATE_LIMIT_PER_IP,
      }),
      badgeMaxAgeSeconds: parsed.PUBLIC_BADGE_MAX_AGE_SECONDS,
    }),
    alerts: Object.freeze({
      maxRulesPerSite: parsed.ALERTS_MAX_RULES_PER_SITE,
      allowPrivateTargets: parsed.SITES_ALLOW_PRIVATE_TARGETS,
    }),
  });
}
