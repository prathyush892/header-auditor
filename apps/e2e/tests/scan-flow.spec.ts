/**
 * The whole product in one pass, as a user sees it:
 * sign up -> add a site -> scan it -> read the report.
 *
 * The site is the mock target from the E2E stack (127.0.0.1:3102), scanned by
 * the real engine. The expected grade is computed from the same header
 * profile with the same engine, so the test checks that what the dashboard
 * shows is what the scanner found, end to end.
 */
import { randomUUID } from "node:crypto";

import { expect, type Page, test } from "@playwright/test";

import { DEFAULT_TARGET_PORT } from "../src/defaults.js";
import { parsePort } from "../src/loopback.js";
import { expectedReport } from "../src/mock-target.js";

const TARGET_PORT = parsePort("E2E_TARGET_PORT", process.env.E2E_TARGET_PORT, DEFAULT_TARGET_PORT);
const TARGET_ORIGIN = `http://127.0.0.1:${String(TARGET_PORT)}`;
const PASSWORD = "correct horse battery staple";

/**
 * Signed out, `GET /api/auth/session` answering 401 is how the dashboard
 * learns there is no session; Chromium logs every 4xx as a console error.
 */
function isExpectedSessionProbe(text: string, url: string): boolean {
  return text.includes("status of 401") && new URL(url).pathname === "/api/auth/session";
}

/** Console errors and uncaught exceptions; a CSP violation shows up here too. */
function collectPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (message) => {
    if (message.type() !== "error") return;
    const { url } = message.location();
    if (url !== "" && isExpectedSessionProbe(message.text(), url)) return;
    errors.push(`${message.text()} (${url})`);
  });
  page.on("pageerror", (error) => {
    errors.push(error.message);
  });
  return errors;
}

test("sign up, add a site, scan the mock target and read the report", async ({ page, context }) => {
  const errors = collectPageErrors(page);
  const email = `e2e-${randomUUID()}@example.com`;
  const expected = expectedReport(`${TARGET_ORIGIN}/`);

  await test.step("sign up", async () => {
    await page.goto("/register");
    await expect(page.getByRole("heading", { name: "Create your account" })).toBeVisible();
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page).toHaveURL(/\/dashboard$/);
    await expect(page.getByRole("heading", { name: "Sites", level: 1 })).toBeVisible();
    await expect(page.getByRole("heading", { name: "No sites yet" })).toBeVisible();
  });

  await test.step("the session cookie is HttpOnly and SameSite", async () => {
    const cookies = await context.cookies();
    const session = cookies.find((cookie) => cookie.name.includes("session"));
    expect(session, `cookies: ${cookies.map((c) => c.name).join(", ")}`).toBeDefined();
    expect(session?.httpOnly).toBe(true);
    expect(session?.sameSite).not.toBe("None");
  });

  await test.step("add the mock target as a site", async () => {
    await page.getByRole("link", { name: "Add site" }).click();
    await expect(page.getByRole("heading", { name: "Add a site" })).toBeVisible();
    await page.getByLabel("Site address").fill(TARGET_ORIGIN);
    await page.getByLabel("Name (optional)").fill("E2E mock target");
    await page.getByRole("button", { name: "Add site" }).click();
    await expect(page).toHaveURL(/\/dashboard\/sites\/[0-9a-f-]{36}$/);
    await expect(page.getByRole("heading", { name: "E2E mock target", level: 1 })).toBeVisible();
    await expect(page.getByText("No scans yet.")).toBeVisible();
  });

  await test.step("scan it", async () => {
    await page.getByRole("button", { name: "Scan now" }).click();
    await expect(page).toHaveURL(/\/dashboard\/sites\/[0-9a-f-]{36}\/scans\/[0-9a-f-]{36}$/);
    // The report page polls until the worker has stored the result.
    await expect(page.getByRole("img", { name: `Grade ${expected.grade}` })).toBeVisible();
  });

  await test.step("read the report", async () => {
    const summary = page.getByRole("region", { name: "Summary" });
    await expect(summary.getByRole("heading", { name: `${TARGET_ORIGIN}/` })).toBeVisible();
    await expect(summary).toContainText(`Score ${String(expected.score)}/100`);
    await expect(summary).toContainText("Manual scan");

    // Every failing header check from the engine is listed by name.
    const failing = expected.findings.filter((f) => f.status === "fail");
    expect(failing.length).toBeGreaterThan(0);
    for (const finding of failing) {
      await expect(page.getByRole("heading", { name: finding.check, exact: true })).toBeVisible();
    }
    // The detail quotes the mock target's own headers: this came from a real fetch.
    await expect(page.getByText(/Exposes Server: e2e-mock\/1\.0/)).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Fix all header issues at once" }),
    ).toBeVisible();
  });

  await test.step("the report survives a reload and shows up in the site's history", async () => {
    await page.reload();
    await expect(page.getByRole("img", { name: `Grade ${expected.grade}` })).toBeVisible();
    await page.getByRole("link", { name: "← Back to site" }).click();
    await expect(page.getByRole("heading", { name: "E2E mock target", level: 1 })).toBeVisible();
    // The history row links to the report and carries its grade and score.
    const row = page
      .getByRole("link")
      .filter({ has: page.getByRole("img", { name: `Grade ${expected.grade}` }) });
    await expect(row).toContainText(`${String(expected.score)}/100`);
  });

  expect(errors, "console errors or CSP violations").toEqual([]);
});

test("the dashboard requires a session", async ({ page }) => {
  await page.goto("/dashboard");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
});
