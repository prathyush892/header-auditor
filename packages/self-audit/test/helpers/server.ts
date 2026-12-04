/** A tiny HTTP server on 127.0.0.1 with fixed header sets to audit. */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

export const GOOD_HEADERS: Record<string, string> = {
  "content-type": "text/html; charset=utf-8",
  "strict-transport-security": "max-age=63072000; includeSubDomains",
  "content-security-policy":
    "default-src 'self'; script-src 'self' 'nonce-AAAAAAAAAAAAAAAAAAAAAA==' 'strict-dynamic'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "cross-origin-opener-policy": "same-origin",
};

function without(headers: Record<string, string>, name: string): Record<string, string> {
  return Object.fromEntries(Object.entries(headers).filter(([key]) => key !== name));
}

type Handler = (req: IncomingMessage, res: ServerResponse) => void;

const ROUTES = new Map<string, Handler>([
  ["/good", (_req, res) => res.writeHead(200, GOOD_HEADERS).end("<!doctype html><p>ok")],
  [
    "/no-hsts",
    (_req, res) => res.writeHead(200, without(GOOD_HEADERS, "strict-transport-security")).end("ok"),
  ],
  [
    // Graded as HTTPS: 90/100, an A, yet X-Content-Type-Options is a FAIL.
    "/a-with-fail",
    (_req, res) => res.writeHead(200, without(GOOD_HEADERS, "x-content-type-options")).end("ok"),
  ],
  ["/bare", (_req, res) => res.writeHead(200, { "x-powered-by": "Express" }).end("bare")],
  ["/broken", (_req, res) => res.writeHead(500, GOOD_HEADERS).end("boom")],
  ["/to-good", (_req, res) => res.writeHead(302, { location: "/good" }).end()],
]);

export interface TestServer {
  readonly server: Server;
  readonly base: string;
  readonly port: number;
  close(): Promise<void>;
}

export async function startServer(): Promise<TestServer> {
  const server = createServer((req, res) => {
    const handler = ROUTES.get(req.url ?? "/");
    if (handler === undefined) res.writeHead(404, GOOD_HEADERS).end("not found");
    else handler(req, res);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    server,
    port,
    base: `http://127.0.0.1:${String(port)}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => {
          resolve();
        });
      }),
  };
}

/** A port that nothing listens on (bound, then released). */
export async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((resolve) => s.listen(0, "127.0.0.1", resolve));
  const { port } = s.address() as AddressInfo;
  await new Promise<void>((resolve) => {
    s.close(() => {
      resolve();
    });
  });
  return port;
}
