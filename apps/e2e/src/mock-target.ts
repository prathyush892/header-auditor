/**
 * The site the end-to-end test scans: a tiny HTTP server on 127.0.0.1 with a
 * fixed, deliberately imperfect set of security headers.
 *
 * It is the only "website" the E2E stack ever talks to. The headers are a
 * typical half-configured production site, so the report has findings in
 * several severities to render, and `expectedGrade()` can say ahead of time
 * which grade the dashboard must show.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

import { buildReport, HeaderMap, runAll, type Report } from "@header-auditor/core";

import { assertLoopbackHost } from "./loopback.js";

/**
 * Response headers of the mock target's home page. The values are distinctive
 * (`e2e-mock`) so a test can find them quoted back in the report and know the
 * scanner really fetched this server, not canned data.
 */
export const MOCK_TARGET_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "content-type": "text/html; charset=utf-8",
  "x-content-type-options": "nosniff",
  "x-frame-options": "SAMEORIGIN",
  "referrer-policy": "no-referrer",
  server: "e2e-mock/1.0",
  "x-powered-by": "e2e-mock-framework",
  "set-cookie": "e2e_session=mock; Path=/; HttpOnly",
});

const HOME_PAGE = `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>E2E mock target</title></head>
  <body><h1>E2E mock target</h1><p>Served on 127.0.0.1 for the browser test.</p></body>
</html>
`;

const ROBOTS_TXT = "User-agent: *\nDisallow:\n";

/**
 * The header report the engine should produce for the home page. The target
 * is plain http, so HTTPS-only checks (HSTS, Secure cookies) don't count,
 * exactly as in the worker.
 */
export function expectedReport(url: string): Report {
  return buildReport(
    url,
    200,
    runAll(new HeaderMap({ ...MOCK_TARGET_HEADERS }), { isHttps: false }),
  );
}

export interface MockTarget {
  /** Origin to type into the add-site form, e.g. `http://127.0.0.1:3102`. */
  readonly origin: string;
  readonly port: number;
  /** Paths requested so far, in order (method and path, no query string). */
  readonly requests: readonly string[];
  close(): Promise<void>;
}

/**
 * Where the home page's headers come from; read on every request, so a caller
 * can change what the next scan sees (the README screenshots do).
 */
export type HeaderSource = () => Readonly<Record<string, string>>;

const fixedHeaders: HeaderSource = () => MOCK_TARGET_HEADERS;

export interface MockTargetOptions {
  readonly host?: string;
  /** 0 picks a free port. */
  readonly port?: number;
  /** Home page headers. Default: always `MOCK_TARGET_HEADERS`. */
  readonly headers?: HeaderSource;
}

function pathOf(request: IncomingMessage): string {
  const raw = request.url ?? "/";
  const query = raw.indexOf("?");
  return query === -1 ? raw : raw.slice(0, query);
}

function send(
  request: IncomingMessage,
  response: ServerResponse,
  status: number,
  headers: Readonly<Record<string, string>>,
  body: string,
): void {
  response.writeHead(status, { ...headers, "content-length": Buffer.byteLength(body) });
  // HEAD gets the same headers and no body.
  response.end(request.method === "HEAD" ? undefined : body);
}

export function handleMockRequest(
  request: IncomingMessage,
  response: ServerResponse,
  headers: HeaderSource = fixedHeaders,
): void {
  if (request.method !== "GET" && request.method !== "HEAD") {
    send(request, response, 405, { allow: "GET, HEAD", "content-type": "text/plain" }, "");
    return;
  }
  switch (pathOf(request)) {
    case "/":
      send(request, response, 200, headers(), HOME_PAGE);
      return;
    case "/robots.txt":
      send(request, response, 200, { "content-type": "text/plain; charset=utf-8" }, ROBOTS_TXT);
      return;
    default:
      send(request, response, 404, { "content-type": "text/plain; charset=utf-8" }, "Not found\n");
  }
}

function listen(server: Server, host: string, port: number): Promise<AddressInfo> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolve(server.address() as AddressInfo);
    });
  });
}

export async function startMockTarget(options: MockTargetOptions = {}): Promise<MockTarget> {
  const host = options.host ?? "127.0.0.1";
  assertLoopbackHost(host);
  const requests: string[] = [];
  const headers = options.headers ?? fixedHeaders;
  const server = createServer((request, response) => {
    requests.push(`${request.method ?? "?"} ${pathOf(request)}`);
    handleMockRequest(request, response, headers);
  });
  const address = await listen(server, host, options.port ?? 0);
  return {
    origin: `http://${host}:${String(address.port)}`,
    port: address.port,
    requests,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.closeAllConnections();
        server.close((error) => {
          if (error === undefined) resolve();
          else reject(error);
        });
      }),
  };
}
