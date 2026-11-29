/**
 * Node's fetch has no cookie jar, so this plays the browser for contract
 * tests: it keeps the session cookie and sends `Origin` on unsafe requests,
 * like a page on the dashboard's origin would.
 */
export const ORIGIN = "http://localhost:3000";

export interface Browser {
  readonly fetch: typeof fetch;
  readonly cookies: Map<string, string>;
}

export function browserLikeFetch(origin: string | null = ORIGIN): Browser {
  const cookies = new Map<string, string>();
  const wrapped: typeof fetch = async (input, init = {}) => {
    const headers = new Headers(init.headers);
    if (cookies.size > 0) {
      headers.set("cookie", [...cookies].map(([k, v]) => `${k}=${v}`).join("; "));
    }
    if (origin !== null && init.method !== undefined && init.method !== "GET") {
      headers.set("origin", origin);
    }
    const response = await fetch(input, { ...init, headers });
    for (const line of response.headers.getSetCookie()) {
      const [pair = "", ...attributes] = line.split(";");
      const eq = pair.indexOf("=");
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      const expired = attributes.some((a) => /^\s*max-age=0\b/i.test(a)) || value === "";
      if (expired) cookies.delete(name);
      else cookies.set(name, value);
    }
    return response;
  };
  return { fetch: wrapped, cookies };
}
