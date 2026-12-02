/**
 * Typed client for the header-auditor API.
 *
 * - Every response is validated against a zod schema before it is returned.
 * - The CSRF token is kept in memory (never localStorage) and sent as
 *   `x-csrf-token` on unsafe methods. It comes from login/register/session.
 * - The session itself is an httpOnly cookie that JavaScript can't read; the
 *   browser attaches it because the dashboard reaches the API on its own
 *   origin (`/api/*` is proxied by Next.js, see next.config.ts).
 * - Requests time out, and failures surface as ApiError / ApiNetworkError /
 *   ApiResponseError (see errors.ts).
 */
import type { z } from "zod";

import {
  ApiError,
  ApiNetworkError,
  ApiResponseError,
  parseRetryAfter,
  UNEXPECTED_RESPONSE,
} from "./errors";
import {
  type Credentials,
  type CurrentSession,
  currentSessionSchema,
  errorBodySchema,
  type Health,
  healthSchema,
  type ListScansOptions,
  type ListSitesOptions,
  type NewSite,
  type PublicReport,
  publicReportSchema,
  type Scan,
  type ScanDetail,
  scanDetailSchema,
  type ScanPage,
  scanPageSchema,
  scanSchema,
  type SessionResponse,
  sessionResponseSchema,
  type Share,
  shareSchema,
  type Site,
  type SiteChanges,
  type SitePage,
  sitePageSchema,
  siteSchema,
} from "./schemas";

/** Browser-facing prefix that next.config.ts proxies to the API. */
export const API_PROXY_PREFIX = "/api";
export const CSRF_HEADER = "x-csrf-token";
export const REQUEST_ID_HEADER = "x-request-id";
export const DEFAULT_TIMEOUT_MS = 15_000;

/** Site ids are UUIDs (Postgres prints them lower-case). */
const SITE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const MAX_SITES_PAGE_SIZE = 100;

/** True for something that can be a site id; anything else can't exist, so don't ask. */
export function isSiteId(value: string): boolean {
  return SITE_ID.test(value);
}

function sitePath(id: string, suffix = ""): string {
  if (!isSiteId(id)) throw new TypeError("Invalid site id");
  return `/sites/${id.toLowerCase()}${suffix}`;
}

function pagedPath(base: string, options: ListSitesOptions): string {
  const params: string[] = [];
  if (options.limit !== undefined) {
    if (
      !Number.isInteger(options.limit) ||
      options.limit < 1 ||
      options.limit > MAX_SITES_PAGE_SIZE
    ) {
      throw new RangeError(`limit must be an integer from 1 to ${String(MAX_SITES_PAGE_SIZE)}`);
    }
    params.push(`limit=${String(options.limit)}`);
  }
  if (options.cursor !== undefined) {
    if (options.cursor === "") throw new TypeError("cursor must not be empty");
    params.push(`cursor=${encodeURIComponent(options.cursor)}`);
  }
  return params.length === 0 ? base : `${base}?${params.join("&")}`;
}

/** `/sites?limit=20&cursor=...`, with the cursor percent-encoded. */
export function sitesListPath(options: ListSitesOptions = {}): string {
  return pagedPath("/sites", options);
}

/** `/sites/:id/scans?limit=&cursor=`; throws TypeError for a malformed site id. */
export function scansListPath(siteId: string, options: ListScansOptions = {}): string {
  return pagedPath(sitePath(siteId, "/scans"), options);
}

/** Share ids are 32 random bytes in base64url (43 characters, no padding). */
const SHARE_ID = /^[A-Za-z0-9_-]{43}$/;

/** True for something that can be a share id; anything else can't exist, so don't ask. */
export function isShareId(value: string): boolean {
  return SHARE_ID.test(value);
}

/** `/public/reports/:shareId`; throws TypeError for a malformed id. */
export function publicReportPath(shareId: string): string {
  if (!isShareId(shareId)) throw new TypeError("Invalid share id");
  return `/public/reports/${shareId}`;
}

/** `/public/badges/:shareId.svg` (relative to the API); throws TypeError for a malformed id. */
export function badgePath(shareId: string): string {
  if (!isShareId(shareId)) throw new TypeError("Invalid share id");
  return `/public/badges/${shareId}.svg`;
}

/** `/sites/:id/scans/:scanId`; both ids must be UUIDs. */
export function scanPath(siteId: string, scanId: string): string {
  if (!isSiteId(scanId)) throw new TypeError("Invalid scan id");
  return sitePath(siteId, `/scans/${scanId.toLowerCase()}`);
}

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
const UNSAFE_METHODS: ReadonlySet<HttpMethod> = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** Paths are fixed strings built by this module, never URLs from user input. */
const PATH_PART = /^\/(?!\/)[A-Za-z0-9\-._~/%]*$/;
const QUERY_PART = /^[A-Za-z0-9\-._~%=&]*$/;

/** `/sites/abc?cursor=x` is fine; `//host`, `/a b`, `/x#y` and `?a?b` are not. */
export function isValidApiPath(path: string): boolean {
  const [pathname = "", query, ...rest] = path.split("?");
  if (rest.length > 0) return false;
  return PATH_PART.test(pathname) && (query === undefined || QUERY_PART.test(query));
}

/** `application/json`, `application/problem+json`, with or without parameters. */
export function isJsonContentType(value: string | null): boolean {
  const essence = (value ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
  return (
    essence === "application/json" ||
    (essence.startsWith("application/") && essence.endsWith("+json"))
  );
}

export interface ApiClientOptions {
  /** `/api` in the browser (same origin), or an absolute `http(s)://` URL. */
  readonly baseUrl: string;
  readonly fetch?: typeof fetch;
  readonly timeoutMs?: number;
  /** Called when the API says the session is gone (401 AUTH_REQUIRED). */
  readonly onUnauthorized?: () => void;
}

export interface CallOptions {
  readonly signal?: AbortSignal;
}

export interface ApiClient {
  /** Current CSRF token, or null when signed out. */
  readonly csrfToken: string | null;
  health(options?: CallOptions): Promise<Health>;
  register(credentials: Credentials, options?: CallOptions): Promise<SessionResponse>;
  login(credentials: Credentials, options?: CallOptions): Promise<SessionResponse>;
  /** The signed-in session, or null when there is none (a 401 is not an error here). */
  session(options?: CallOptions): Promise<CurrentSession | null>;
  logout(options?: CallOptions): Promise<void>;
  logoutAll(options?: CallOptions): Promise<void>;
  /** One page of the signed-in user's sites, newest first. */
  listSites(list?: ListSitesOptions, options?: CallOptions): Promise<SitePage>;
  getSite(id: string, options?: CallOptions): Promise<Site>;
  createSite(site: NewSite, options?: CallOptions): Promise<Site>;
  updateSite(id: string, changes: SiteChanges, options?: CallOptions): Promise<Site>;
  deleteSite(id: string, options?: CallOptions): Promise<void>;
  /** Asks the API to look up the site's DNS TXT record now. */
  verifySite(id: string, options?: CallOptions): Promise<Site>;
  /**
   * Queues a manual scan (202). Rejects with ApiError `SCAN_IN_PROGRESS` (409)
   * when the site already has one queued or running, `SCAN_LIMIT_REACHED` (429)
   * at the per-user cap, or `QUEUE_UNAVAILABLE` (503).
   */
  startScan(siteId: string, options?: CallOptions): Promise<Scan>;
  /** One page of a site's scan history (summaries, no findings), newest first. */
  listScans(siteId: string, list?: ListScansOptions, options?: CallOptions): Promise<ScanPage>;
  /** A scan's status and, once it has succeeded, its findings. */
  getScan(siteId: string, scanId: string, options?: CallOptions): Promise<ScanDetail>;
  /** Whether the site's report is public, and its share id. */
  getShare(siteId: string, options?: CallOptions): Promise<Share>;
  /**
   * Turns the public link on, keeping an existing one. Rejects with ApiError
   * `SITE_NOT_VERIFIED` (409) until the domain is verified.
   */
  enableShare(siteId: string, options?: CallOptions): Promise<Share>;
  /** Replaces the link; the old one stops working. `SHARING_DISABLED` (409) when off. */
  rotateShare(siteId: string, options?: CallOptions): Promise<Share>;
  /** Turns the public link off (idempotent). */
  disableShare(siteId: string, options?: CallOptions): Promise<void>;
  /** The public report behind a share id; `REPORT_NOT_FOUND` (404) for any dead link. */
  getPublicReport(shareId: string, options?: CallOptions): Promise<PublicReport>;
}

interface RequestSpec<T> {
  readonly method: HttpMethod;
  readonly path: string;
  readonly body?: unknown;
  /** Omit for endpoints that answer 204 No Content. */
  readonly schema?: z.ZodType<T>;
  readonly signal?: AbortSignal | undefined;
}

/** `/api/` → `/api`; rejects anything that isn't a path or an http(s) URL. */
export function normalizeBaseUrl(baseUrl: string): string {
  const trimmed = baseUrl.trim().replace(/\/+$/, "");
  if (trimmed === "" || trimmed.startsWith("/")) {
    if (trimmed.startsWith("//")) throw new TypeError("baseUrl must not be protocol-relative");
    return trimmed;
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new TypeError(
      `baseUrl must be a path or an absolute URL, got ${JSON.stringify(baseUrl)}`,
    );
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new TypeError(`baseUrl must use http or https, got ${url.protocol}`);
  }
  if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") {
    throw new TypeError("baseUrl must not contain credentials, a query or a fragment");
  }
  return trimmed;
}

function isAbortError(error: unknown, name: "AbortError" | "TimeoutError"): boolean {
  return error instanceof Error && error.name === name;
}

export function createApiClient(options: ApiClientOptions): ApiClient {
  const baseUrl = normalizeBaseUrl(options.baseUrl);
  const fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    throw new RangeError("timeoutMs must be a positive integer");
  }
  let csrfToken: string | null = null;

  async function send(spec: RequestSpec<unknown>): Promise<Response> {
    if (!isValidApiPath(spec.path)) throw new TypeError(`Invalid API path: ${spec.path}`);
    const headers = new Headers({ accept: "application/json" });
    if (spec.body !== undefined) headers.set("content-type", "application/json");
    if (UNSAFE_METHODS.has(spec.method) && csrfToken !== null) {
      headers.set(CSRF_HEADER, csrfToken);
    }
    const timeout = AbortSignal.timeout(timeoutMs);
    const signal = spec.signal === undefined ? timeout : AbortSignal.any([spec.signal, timeout]);
    try {
      return await fetchImpl(`${baseUrl}${spec.path}`, {
        method: spec.method,
        headers,
        ...(spec.body === undefined ? {} : { body: JSON.stringify(spec.body) }),
        // Same-origin only: the session cookie must never ride along to another site.
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        signal,
      });
    } catch (error) {
      // The caller cancelled (navigated away): not a failure, let it propagate as-is.
      if (spec.signal?.aborted === true && !timeout.aborted) throw error;
      const timedOut = timeout.aborted || isAbortError(error, "TimeoutError");
      throw new ApiNetworkError(timedOut ? "Request timed out" : "Network request failed", {
        timedOut,
        cause: error,
      });
    }
  }

  async function readJson(response: Response, path: string): Promise<unknown> {
    const type = response.headers.get("content-type") ?? "";
    if (!isJsonContentType(type)) {
      throw new ApiResponseError(`Expected JSON from ${path}, got ${type || "no content type"}`, {
        status: response.status,
        path,
      });
    }
    try {
      return await response.json();
    } catch (error) {
      throw new ApiResponseError(`Invalid JSON from ${path}`, {
        status: response.status,
        path,
        cause: error,
      });
    }
  }

  async function toApiError(response: Response): Promise<ApiError> {
    const headerRequestId = response.headers.get(REQUEST_ID_HEADER);
    const retryAfterSeconds = parseRetryAfter(response.headers.get("retry-after"));
    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      // Not JSON (a proxy's HTML error page, an empty body): handled below.
    }
    const parsed = errorBodySchema.safeParse(body);
    if (!parsed.success) {
      return new ApiError({
        status: response.status,
        code: UNEXPECTED_RESPONSE,
        message: `Unexpected ${String(response.status)} response`,
        requestId: headerRequestId,
        retryAfterSeconds,
      });
    }
    const { code, message, requestId, details } = parsed.data.error;
    return new ApiError({
      status: response.status,
      code,
      message,
      requestId: requestId === "" ? headerRequestId : requestId,
      ...(details === undefined ? {} : { details }),
      retryAfterSeconds,
    });
  }

  async function request<T>(spec: RequestSpec<T>, retried = false): Promise<T> {
    const response = await send(spec);
    if (!response.ok) {
      const error = await toApiError(response);
      if (error.status === 401 && error.code === "AUTH_REQUIRED") {
        // Only "unexpected" when we believed we were signed in; probing
        // /auth/session while signed out is the normal way to find out.
        const wasSignedIn = csrfToken !== null;
        csrfToken = null;
        if (wasSignedIn) options.onUnauthorized?.();
      }
      // The CSRF check runs before the route handler, so nothing happened on
      // the server and one retry with a fresh token is safe. A stale token
      // means the session changed (e.g. signed in again in another tab).
      if (error.code === "CSRF_TOKEN_INVALID" && !retried) {
        const current = await fetchSession(spec.signal);
        if (current !== null) return request(spec, true);
      }
      throw error;
    }
    if (spec.schema === undefined) {
      // Drain the body so the connection can be reused.
      await response.arrayBuffer().catch(() => undefined);
      return undefined as T;
    }
    const json = await readJson(response, spec.path);
    const parsed = spec.schema.safeParse(json);
    if (!parsed.success) {
      throw new ApiResponseError(`Unexpected response shape from ${spec.path}`, {
        status: response.status,
        path: spec.path,
        cause: parsed.error,
      });
    }
    return parsed.data;
  }

  /** Like `request`, but a malformed site id rejects instead of throwing synchronously. */
  async function siteRequest<T>(
    id: string,
    suffix: string,
    spec: Omit<RequestSpec<T>, "path">,
  ): Promise<T> {
    const path = sitePath(id, suffix);
    return await request({ ...spec, path });
  }

  /** `request` with a path built by `build`; a TypeError from it becomes a rejection. */
  async function requestAt<T>(build: () => string, spec: Omit<RequestSpec<T>, "path">) {
    const path = build();
    return await request({ ...spec, path });
  }

  async function fetchSession(signal: AbortSignal | undefined): Promise<CurrentSession | null> {
    try {
      const current = await request(
        { method: "GET", path: "/auth/session", schema: currentSessionSchema, signal },
        true,
      );
      csrfToken = current.csrfToken;
      return current;
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        csrfToken = null;
        return null;
      }
      throw error;
    }
  }

  async function startSession(
    path: "/auth/register" | "/auth/login",
    credentials: Credentials,
    signal: AbortSignal | undefined,
  ): Promise<SessionResponse> {
    const result = await request({
      method: "POST",
      path,
      body: { email: credentials.email, password: credentials.password },
      schema: sessionResponseSchema,
      signal,
    });
    csrfToken = result.csrfToken;
    return result;
  }

  async function endSession(path: "/auth/logout" | "/auth/logout-all", signal?: AbortSignal) {
    try {
      await request({ method: "POST", path, signal });
    } finally {
      // Signed out locally even if the request failed; the cookie is the source of truth.
      csrfToken = null;
    }
  }

  return {
    get csrfToken() {
      return csrfToken;
    },
    health: (call = {}) =>
      request({ method: "GET", path: "/health", schema: healthSchema, signal: call.signal }),
    register: (credentials, call = {}) => startSession("/auth/register", credentials, call.signal),
    login: (credentials, call = {}) => startSession("/auth/login", credentials, call.signal),
    session: (call = {}) => fetchSession(call.signal),
    logout: (call = {}) => endSession("/auth/logout", call.signal),
    logoutAll: (call = {}) => endSession("/auth/logout-all", call.signal),
    listSites: (list = {}, call = {}) =>
      request({
        method: "GET",
        path: sitesListPath(list),
        schema: sitePageSchema,
        signal: call.signal,
      }),
    getSite: (id, call = {}) =>
      siteRequest(id, "", { method: "GET", schema: siteSchema, signal: call.signal }),
    createSite: (site, call = {}) =>
      request({
        method: "POST",
        path: "/sites",
        // Exactly these two fields: the API rejects unknown keys, and a new
        // site can't start on a schedule before it is verified anyway.
        body: { name: site.name, url: site.url },
        schema: siteSchema,
        signal: call.signal,
      }),
    updateSite: (id, changes, call = {}) => {
      const body: Record<string, string> = {};
      if (changes.name !== undefined) body.name = changes.name;
      if (changes.schedule !== undefined) body.schedule = changes.schedule;
      if (Object.keys(body).length === 0) {
        return Promise.reject(new TypeError("updateSite needs at least one change"));
      }
      return siteRequest(id, "", {
        method: "PATCH",
        body,
        schema: siteSchema,
        signal: call.signal,
      });
    },
    deleteSite: (id, call = {}) =>
      siteRequest<undefined>(id, "", { method: "DELETE", signal: call.signal }),
    verifySite: (id, call = {}) =>
      siteRequest(id, "/verify", { method: "POST", schema: siteSchema, signal: call.signal }),
    // No body: the API rejects options it doesn't know, and there are none yet.
    startScan: (siteId, call = {}) =>
      siteRequest(siteId, "/scans", { method: "POST", schema: scanSchema, signal: call.signal }),
    listScans: (siteId, list = {}, call = {}) =>
      requestAt(() => scansListPath(siteId, list), {
        method: "GET",
        schema: scanPageSchema,
        signal: call.signal,
      }),
    getScan: (siteId, scanId, call = {}) =>
      requestAt(() => scanPath(siteId, scanId), {
        method: "GET",
        schema: scanDetailSchema,
        signal: call.signal,
      }),
    getShare: (siteId, call = {}) =>
      siteRequest(siteId, "/share", { method: "GET", schema: shareSchema, signal: call.signal }),
    enableShare: (siteId, call = {}) =>
      siteRequest(siteId, "/share", { method: "PUT", schema: shareSchema, signal: call.signal }),
    rotateShare: (siteId, call = {}) =>
      siteRequest(siteId, "/share/rotate", {
        method: "POST",
        schema: shareSchema,
        signal: call.signal,
      }),
    disableShare: (siteId, call = {}) =>
      siteRequest<undefined>(siteId, "/share", { method: "DELETE", signal: call.signal }),
    getPublicReport: (shareId, call = {}) =>
      requestAt(() => publicReportPath(shareId), {
        method: "GET",
        schema: publicReportSchema,
        signal: call.signal,
      }),
  };
}
