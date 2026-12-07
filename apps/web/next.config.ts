import { fileURLToPath } from "node:url";

import type { NextConfig } from "next";

import {
  API_PROXY_PREFIX,
  headerRules,
  parseApiInternalUrl,
  parseNextOutput,
} from "./src/lib/server-config";

const apiOrigin = parseApiInternalUrl(process.env.API_INTERNAL_URL);
const output = parseNextOutput(process.env.NEXT_OUTPUT);

const config: NextConfig = {
  reactStrictMode: true,
  ...(output === undefined
    ? {}
    : {
        output,
        // Trace from the workspace root, so files imported from other
        // workspace packages and pnpm's node_modules/.pnpm are included.
        outputFileTracingRoot: fileURLToPath(new URL("../../", import.meta.url)),
      }),
  // `X-Powered-By: Next.js` is exactly the info-disclosure header our own scanner flags.
  poweredByHeader: false,
  // The workspace runs ESLint from the root (`pnpm lint`); don't lint twice.
  eslint: { ignoreDuringBuilds: true },
  async headers() {
    return Promise.resolve(
      headerRules().map((rule) => ({ source: rule.source, headers: [...rule.headers] })),
    );
  },
  // The browser only ever talks to its own origin. `/api/*` is forwarded to
  // the API server-side, so the session cookie is first-party, SameSite works
  // as intended, and the API needs no CORS at all.
  async rewrites() {
    return Promise.resolve([
      { source: `${API_PROXY_PREFIX}/:path*`, destination: `${apiOrigin}/:path*` },
    ]);
  },
};

export default config;
