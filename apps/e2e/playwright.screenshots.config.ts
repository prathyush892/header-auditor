/**
 * Regenerates the README screenshots and demo GIF (docs/images/).
 *
 *   pnpm build
 *   pnpm --filter @header-auditor/e2e screenshots
 *
 * Not part of CI: the images are committed, and this only needs rerunning when
 * the dashboard changes. Like the E2E test, everything runs on 127.0.0.1: the
 * spec starts the stack in process (so it can switch the mock target's
 * headers between scans) and Playwright starts the dashboard.
 */
import { defineConfig, devices } from "@playwright/test";

import { DEFAULT_WEB_ORIGIN } from "./src/defaults.js";

export default defineConfig({
  testDir: "./screenshots",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 120_000,
  expect: { timeout: 15_000 },
  reporter: "list",
  outputDir: "test-results/screenshots",
  use: {
    ...devices["Desktop Chrome"],
    baseURL: DEFAULT_WEB_ORIGIN,
    viewport: { width: 1280, height: 860 },
    deviceScaleFactor: 2,
    colorScheme: "light",
    locale: "en-US",
    timezoneId: "America/Toronto",
  },
  webServer: {
    command: "pnpm --filter @header-auditor/web start",
    url: "http://127.0.0.1:3000/login",
    env: { NEXT_TELEMETRY_DISABLED: "1" },
    reuseExistingServer: false,
    timeout: 60_000,
    stdout: "pipe",
    stderr: "pipe",
  },
});
