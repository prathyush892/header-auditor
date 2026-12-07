/**
 * The dashboard's public origin, for redirects the server builds itself.
 *
 * Next.js middleware needs an absolute `Location`, and the request URL it
 * gives us carries the *server's* own host (`localhost:3000` under
 * `next start` or in a container), not the one the browser used. Behind a
 * real domain that sends signed-out visitors to `https://localhost:3000/login`.
 * The Host / X-Forwarded-Host headers would fix that but are client-controlled
 * (host-header injection), so the origin is configured instead:
 *
 *   WEB_PUBLIC_ORIGIN=https://audit.example.com
 *
 * Unset (local development) keeps the request URL, which is right there.
 */
export const PUBLIC_ORIGIN_ENV = "WEB_PUBLIC_ORIGIN";

export class PublicOriginError extends Error {
  override readonly name = "PublicOriginError";
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * A bare origin (scheme, host, optional port). https is required except for
 * loopback hosts, so a production deploy can't silently redirect to http.
 */
export function parsePublicOrigin(value: string | undefined): string | undefined {
  const raw = value?.trim() ?? "";
  if (raw === "") return undefined;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new PublicOriginError(`${PUBLIC_ORIGIN_ENV} must be an absolute URL`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new PublicOriginError(`${PUBLIC_ORIGIN_ENV} must use https`);
  }
  if (url.protocol === "http:" && !LOOPBACK_HOSTS.has(url.hostname)) {
    throw new PublicOriginError(`${PUBLIC_ORIGIN_ENV} must use https (http only for localhost)`);
  }
  if (url.username !== "" || url.password !== "") {
    throw new PublicOriginError(`${PUBLIC_ORIGIN_ENV} must not contain credentials`);
  }
  if ((url.pathname !== "/" && url.pathname !== "") || url.search !== "" || url.hash !== "") {
    throw new PublicOriginError(`${PUBLIC_ORIGIN_ENV} must be an origin only (no path or query)`);
  }
  return url.origin;
}

let cached: { readonly raw: string | undefined; readonly origin: string | undefined } | undefined;

/** `parsePublicOrigin(process.env.WEB_PUBLIC_ORIGIN)`, parsed once per value. */
export function configuredPublicOrigin(
  // Read at request time, not inlined at build time, so one image serves any
  // domain. The key is the constant above.
  // eslint-disable-next-line security/detect-object-injection
  value: string | undefined = process.env[PUBLIC_ORIGIN_ENV],
): string | undefined {
  if (cached === undefined || cached.raw !== value) {
    cached = { raw: value, origin: parsePublicOrigin(value) };
  }
  return cached.origin;
}

/**
 * Absolute URL for a same-site redirect to `path` (which must start with a
 * single `/`). Uses the configured public origin when there is one,
 * otherwise the request's own URL.
 */
export function absoluteRedirectUrl(
  path: string,
  requestUrl: URL | string,
  publicOrigin: string | undefined,
): URL {
  if (!path.startsWith("/") || path.startsWith("//") || path.startsWith("/\\")) {
    throw new TypeError("redirect path must be a rooted path on this site");
  }
  return new URL(path, publicOrigin ?? requestUrl);
}
