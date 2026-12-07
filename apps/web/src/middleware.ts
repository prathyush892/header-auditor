/**
 * Runs before every page render and does two things:
 *
 * 1. Content-Security-Policy with a per-request nonce (src/lib/csp.ts). The
 *    nonce goes on the *request* headers too: that is where Next.js looks for
 *    it when it renders its inline scripts, and where server components can
 *    read it (`x-nonce`).
 * 2. Optimistic gate for signed-in pages: no session cookie at all → straight
 *    to /login, without rendering the app shell first. This is a UX shortcut,
 *    not access control. Every API call is authorised by the API itself.
 */
import { type NextRequest, NextResponse } from "next/server";

import { buildCsp, CSP_HEADER, generateNonce, NONCE_HEADER } from "./lib/csp";
import { absoluteRedirectUrl, configuredPublicOrigin } from "./lib/public-origin";
import { loginUrlFor } from "./lib/redirect";
import { hasSessionCookie } from "./lib/session-cookie";

const DASHBOARD_PREFIX = "/dashboard";

export function isDashboardPath(pathname: string): boolean {
  return pathname === DASHBOARD_PREFIX || pathname.startsWith(`${DASHBOARD_PREFIX}/`);
}

export function middleware(request: NextRequest): NextResponse {
  const nonce = generateNonce();
  const csp = buildCsp({ nonce, development: process.env.NODE_ENV === "development" });

  const { pathname, search } = request.nextUrl;
  if (isDashboardPath(pathname) && !hasSessionCookie(request.cookies)) {
    // Next.js needs an absolute Location here. It is built from the
    // configured WEB_PUBLIC_ORIGIN (or, in local development, the request's
    // own URL), never from the Host header, so a forged Host can't turn this
    // into a redirect to another site.
    const redirect = NextResponse.redirect(
      absoluteRedirectUrl(
        loginUrlFor(`${pathname}${search}`),
        request.nextUrl,
        configuredPublicOrigin(),
      ),
    );
    redirect.headers.set(CSP_HEADER, csp);
    return redirect;
  }

  const requestHeaders = new Headers(request.headers);
  // Overwrite, never append: a client-sent x-nonce must not reach the app.
  requestHeaders.set(NONCE_HEADER, nonce);
  requestHeaders.set(CSP_HEADER, csp);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set(CSP_HEADER, csp);
  return response;
}

export const config = {
  matcher: [
    {
      // Pages only: not the /api proxy (the API sets its own, stricter
      // headers), not hashed static assets, not the favicon. This is the
      // pattern from the Next.js CSP guide; the matcher is compiled at build
      // time, so it has to stay a literal.
      source: "/((?!api|_next/static|_next/image|favicon.ico).*)",
      // Prefetches are not rendered as documents; skip the work.
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
