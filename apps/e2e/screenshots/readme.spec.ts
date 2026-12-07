/**
 * Takes the README screenshots and records the demo video (see
 * playwright.screenshots.config.ts). Every image shows real scans: the mock
 * target on 127.0.0.1 serves one demo profile per scan, the real engine grades
 * it, and the dashboard renders what the API stored.
 */
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { createPasswordHasher } from "@header-auditor/api";
import { expect, type Page, test } from "@playwright/test";

import { DEFAULT_API_PORT, DEFAULT_TARGET_PORT, DEFAULT_WEB_ORIGIN } from "../src/defaults.js";
import {
  DEMO_PROFILES,
  demoHeaders,
  type DemoProfileName,
  demoReport,
} from "../src/demo-profiles.js";
import { type RunningStack, startStack } from "../src/stack.js";

const IMAGES = fileURLToPath(new URL("../../../docs/images/", import.meta.url));
const VIDEO = fileURLToPath(new URL("../test-results/screenshots/scan-flow.webm", import.meta.url));
const PASSWORD = "correct horse battery staple";
const SITE_NAME = "Demo storefront";

const demo = demoHeaders();
let stack: RunningStack;

test.beforeAll(async () => {
  // IMAGES is a fixed path inside the repo, not input.
  // eslint-disable-next-line security/detect-non-literal-fs-filename
  mkdirSync(IMAGES, { recursive: true });
  stack = await startStack({
    apiPort: DEFAULT_API_PORT,
    // Fixed, so the address in the screenshots doesn't change on every run.
    targetPort: DEFAULT_TARGET_PORT,
    targetHeaders: demo.source,
    webOrigin: DEFAULT_WEB_ORIGIN,
    logLevel: "warn",
    // A cheap hash: these accounts exist for a few seconds in memory.
    hasher: createPasswordHasher({ memoryCost: 1024, timeCost: 1, parallelism: 1 }),
  });
});

test.afterAll(async () => {
  await stack.close();
});

const image = (name: string): string => `${IMAGES}${name}`;

async function signUp(page: Page, email: string, typingDelay = 0): Promise<void> {
  await page.goto("/register");
  await page.getByLabel("Email").pressSequentially(email, { delay: typingDelay });
  await page.getByLabel("Password").pressSequentially(PASSWORD, { delay: typingDelay / 2 });
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("heading", { name: "Sites", level: 1 })).toBeVisible();
}

async function addSite(page: Page, typingDelay = 0): Promise<void> {
  await page.getByRole("link", { name: "Add site" }).click();
  await page
    .getByLabel("Site address")
    .pressSequentially(stack.target.origin, { delay: typingDelay });
  await page.getByLabel("Name (optional)").pressSequentially(SITE_NAME, { delay: typingDelay });
  await page.getByRole("button", { name: "Add site" }).click();
  await expect(page.getByRole("heading", { name: SITE_NAME, level: 1 })).toBeVisible();
}

/** Switches the target to `profile`, scans it and waits for the report. Returns its URL. */
async function scan(page: Page, profile: DemoProfileName): Promise<string> {
  demo.use(profile);
  const { grade } = demoReport(profile);
  await page.getByRole("button", { name: "Scan now" }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  await expect(page.getByRole("img", { name: `Grade ${grade}` }).first()).toBeVisible();
  return page.url();
}

test("README screenshots", async ({ page }) => {
  await signUp(page, "screenshots@example.com");
  await addSite(page);
  const siteUrl = page.url();

  const reports = new Map<DemoProfileName, string>();
  for (const profile of DEMO_PROFILES) {
    reports.set(profile.name, await scan(page, profile.name));
    await page.goto(siteUrl);
    await expect(page.getByRole("heading", { name: SITE_NAME, level: 1 })).toBeVisible();
  }

  await test.step("site page: grade history", async () => {
    await expect(page.getByRole("img", { name: /^Score history: 4 scans/ })).toBeVisible();
    // The scan list and the chart; the settings panels below add nothing here.
    await page.screenshot({
      path: image("site-history.png"),
      fullPage: true,
      clip: { x: 0, y: 0, width: 1280, height: 1200 },
    });
  });

  await test.step("report page: findings and fixes", async () => {
    await page.goto(reports.get("basics") ?? "");
    await expect(
      page.getByRole("heading", { name: "Fix all header issues at once" }),
    ).toBeVisible();
    await page.screenshot({ path: image("scan-report.png") });
  });

  await test.step("compare page: what got worse", async () => {
    await page.goto(`${siteUrl}/compare`);
    await expect(page.getByText(/Content-Security-Policy/).first()).toBeVisible();
    await page.screenshot({ path: image("scan-compare.png"), fullPage: true });
  });
});

test("demo video: sign up, add a site, scan, read the report", async ({ browser }) => {
  const context = await browser.newContext({
    baseURL: DEFAULT_WEB_ORIGIN,
    viewport: { width: 1100, height: 700 },
    recordVideo: {
      dir: fileURLToPath(new URL("../test-results/screenshots/", import.meta.url)),
      size: { width: 1100, height: 700 },
    },
    colorScheme: "light",
    locale: "en-US",
    timezoneId: "America/Toronto",
  });
  const page = await context.newPage();
  await signUp(page, "demo@example.com", 25);
  await page.waitForTimeout(600);
  await addSite(page, 25);
  await page.waitForTimeout(600);
  await scan(page, "basics");
  await page.waitForTimeout(1200);
  await page.mouse.wheel(0, 500);
  await page.waitForTimeout(1500);
  await page.mouse.wheel(0, 700);
  await page.waitForTimeout(1500);
  const video = page.video();
  await context.close();
  await video?.saveAs(VIDEO);
});
