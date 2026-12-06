/**
 * Browser end-to-end test (roadmap step 26).
 *
 *   pnpm build                                        # the dashboard runs as a production build
 *   pnpm --filter @header-auditor/e2e e2e
 *
 * Playwright starts two servers, both on 127.0.0.1 only:
 *   - the E2E stack (dist/bin.js): API on :3001, in-process worker, mock target on :3102
 *   - the dashboard: `next start` on :3000, which proxies /api to :3001
 *
 * Nothing outside this machine is contacted. Locally, already-running servers
 * are reused; in CI they are always started fresh.
 */
import { defineConfig, devices } from "@playwright/test";

import { DEFAULT_API_PORT, DEFAULT_WEB_ORIGIN } from "./src/defaults.js";

const CI = process.env.CI !== undefined && process.env.CI !== "";
const WEB_ORIGIN = DEFAULT_WEB_ORIGIN;

export default defineConfig({
  testDir: "./tests",
  // One flow, sharing one set of servers; order and isolation matter more than speed.
  fullyParallel: false,
  workers: 1,
  // A flaky end-to-end test is a bug to fix, not to retry until green.
  retries: 0,
  forbidOnly: CI,
  timeout: 60_000,
  expect: { timeout: 15_000 },
  reporter: CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: WEB_ORIGIN,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "off",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: "node dist/bin.js",
      url: `http://127.0.0.1:${String(DEFAULT_API_PORT)}/health`,
      env: { E2E_WEB_ORIGIN: WEB_ORIGIN },
      reuseExistingServer: !CI,
      timeout: 30_000,
      stdout: "pipe",
      stderr: "pipe",
    },
    {
      command: "pnpm --filter @header-auditor/web start",
      // Node may resolve "localhost" to ::1; the server listens on 127.0.0.1.
      url: "http://127.0.0.1:3000/login",
      env: { NEXT_TELEMETRY_DISABLED: "1" },
      reuseExistingServer: !CI,
      timeout: 60_000,
      stdout: "pipe",
      stderr: "pipe",
    },
  ],
});
