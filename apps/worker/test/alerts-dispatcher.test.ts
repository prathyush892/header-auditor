/**
 * The whole alert path after a scan: rules -> plan -> claim -> send ->
 * record. Email goes to an in-memory sender; webhooks go to a local HTTPS
 * receiver on 127.0.0.1. The processor tests at the bottom check that alerts
 * run only after a saved success and can never fail a scan.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { createAlertDispatcher, type FinishedScan } from "../src/alerts/dispatcher.js";
import { EMAIL_ERRORS, type EmailMessage, type EmailSender } from "../src/alerts/email.js";
import type { AlertRule, CertificateFacts } from "../src/alerts/evaluate.js";
import { MemoryWorkerAlertStore } from "../src/alerts/store.js";
import { httpStatusError, verifySignature } from "../src/alerts/webhook.js";
import { createScanProcessor } from "../src/processor.js";
import { MemoryWorkerScanStore } from "../src/store.js";
import { TestPki } from "./helpers/core.js";
import { fakeResult, SCAN_ID, TestLogger } from "./helpers/fixtures.js";
import { startWebhookReceiver, type WebhookReceiver } from "./helpers/receivers.js";

const SECRET = "AbcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";
const NOW = new Date("2026-12-02T12:00:00.000Z");
const DAY = 86_400_000;
const SITE_ID = "00000000-0000-4000-8000-000000000001";

let receiver: WebhookReceiver;
let ca: string;

beforeAll(async () => {
  const pki = new TestPki();
  const root = pki.createCa();
  ca = root.cert;
  receiver = await startWebhookReceiver(
    pki.issue({ commonName: "hooks.test", sans: ["DNS:hooks.test"], issuer: root }),
  );
});

afterAll(async () => {
  await receiver.close();
});

beforeEach(() => {
  receiver.received.length = 0;
  receiver.respond = () => ({ status: 204 });
});

class MemoryEmail implements EmailSender {
  readonly sent: EmailMessage[] = [];
  fail = false;
  send(message: EmailMessage): Promise<void> {
    if (this.fail) return Promise.reject(new Error("550 mailbox unavailable"));
    this.sent.push(message);
    return Promise.resolve();
  }
  close(): void {}
}

function hookUrl(): string {
  return `https://hooks.test:${String(receiver.port)}/services/SECRETPATH`;
}

function setup(options: { email?: boolean } = {}) {
  const store = new MemoryWorkerAlertStore();
  const logger = new TestLogger();
  const email = new MemoryEmail();
  store.sites.set(SITE_ID, { id: SITE_ID, name: "Shop", url: "https://shop.example.com" });
  const dispatch = createAlertDispatcher({
    store,
    logger,
    webhook: {
      timeoutMs: 3_000,
      allowPrivate: true,
      ca,
      resolver: (host) =>
        Promise.resolve(
          host === "hooks.test" ? [{ address: "127.0.0.1", family: 4 as const }] : [],
        ),
    },
    ...(options.email === false ? {} : { email }),
    now: () => NOW,
  });
  let n = 0;
  function scan(grade: FinishedScan["grade"], certificate: CertificateFacts | null = null) {
    n += 1;
    const scanId = `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
    store.scans.set(scanId, {
      scanId,
      siteId: SITE_ID,
      createdAt: new Date(NOW.getTime() + n * 60_000),
      grade,
      score: 90 - n,
    });
    return { scanId, grade, score: 90 - n, finishedAt: NOW, certificate } satisfies FinishedScan;
  }
  function rule(r: Omit<AlertRule, "id">, enabled = true): string {
    const id = crypto.randomUUID();
    store.rules.set(id, { ...r, id, siteId: SITE_ID, enabled });
    return id;
  }
  return { store, logger, email, dispatch, scan, rule };
}

const EMAIL_DROP: Omit<AlertRule, "id"> = {
  kind: "GRADE_DROP",
  channel: "EMAIL",
  target: "owner@example.test",
  certExpiryDays: null,
  webhookSecret: null,
};

const cert = (days: number): CertificateFacts => ({
  validTo: new Date(NOW.getTime() + days * DAY),
  subjectCommonName: "shop.example.com",
  issuer: "Example CA",
});

describe("createAlertDispatcher", () => {
  it("emails and posts a signed webhook when the grade drops, once", async () => {
    const t = setup();
    t.rule(EMAIL_DROP);
    t.rule({ ...EMAIL_DROP, channel: "WEBHOOK", target: hookUrl(), webhookSecret: SECRET });
    await t.dispatch(t.scan("A"));
    const dropped = t.scan("C");

    expect(await t.dispatch(dropped)).toEqual({ planned: 2, sent: 2, failed: 0, skipped: 0 });
    expect(t.email.sent).toEqual([
      expect.objectContaining({
        to: "owner@example.test",
        subject: "[header-auditor] Shop: grade dropped from A to C",
      }),
    ]);
    const [hook] = receiver.received;
    const payload = JSON.parse(hook?.body ?? "{}") as Record<string, unknown>;
    expect(payload).toMatchObject({
      type: "grade_drop",
      scan: { id: dropped.scanId, grade: "C" },
      previous: { grade: "A" },
    });
    expect(
      verifySignature(
        SECRET,
        String(hook?.headers["x-header-auditor-signature"]),
        hook?.body ?? "",
        NOW,
      ),
    ).toBe(true);

    // The same scan processed again (a redelivered job) sends nothing more.
    expect(await t.dispatch(dropped)).toEqual({ planned: 2, sent: 0, failed: 0, skipped: 2 });
    expect(t.email.sent).toHaveLength(1);
    expect(receiver.received).toHaveLength(1);
  });

  it("warns once per certificate, not on every daily scan", async () => {
    const t = setup();
    t.rule({ ...EMAIL_DROP, kind: "CERT_EXPIRY", certExpiryDays: 14 });
    expect((await t.dispatch(t.scan("A", cert(30)))).planned).toBe(0);
    expect((await t.dispatch(t.scan("A", cert(10)))).sent).toBe(1);
    expect((await t.dispatch(t.scan("A", cert(10)))).skipped).toBe(1);
    expect(t.email.sent.map((m) => m.subject)).toEqual([
      "[header-auditor] Shop: TLS certificate expires in 10 days",
    ]);
    // A renewed certificate that is somehow short-lived again is a new alert.
    expect((await t.dispatch(t.scan("A", cert(12)))).sent).toBe(1);
  });

  it("records a failed webhook and retries it on a later scan of the same certificate", async () => {
    const t = setup();
    const id = t.rule({
      kind: "CERT_EXPIRY",
      channel: "WEBHOOK",
      target: hookUrl(),
      certExpiryDays: 14,
      webhookSecret: SECRET,
    });
    receiver.respond = () => ({ status: 503 });
    expect((await t.dispatch(t.scan("A", cert(5)))).failed).toBe(1);
    expect(t.store.deliveries).toMatchObject([
      { ruleId: id, status: "FAILED", attempts: 1, error: httpStatusError(503) },
    ]);
    receiver.respond = () => ({ status: 200 });
    expect((await t.dispatch(t.scan("A", cert(5)))).sent).toBe(1);
    expect(t.store.deliveries).toMatchObject([{ status: "SENT", attempts: 2, error: null }]);
  });

  it("records 'not configured' for email rules when SMTP isn't set up", async () => {
    const t = setup({ email: false });
    t.rule(EMAIL_DROP);
    await t.dispatch(t.scan("A"));
    expect((await t.dispatch(t.scan("F"))).failed).toBe(1);
    expect(t.store.deliveries[0]?.error).toBe(EMAIL_ERRORS.notConfigured);
  });

  it("keeps going when the store fails for one rule", async () => {
    const t = setup();
    const broken = t.rule(EMAIL_DROP);
    t.rule({ ...EMAIL_DROP, target: "second@example.test" });
    const claim = t.store.claimDelivery.bind(t.store);
    t.store.claimDelivery = (ruleId, ...rest) =>
      ruleId === broken ? Promise.reject(new Error("connection reset")) : claim(ruleId, ...rest);
    await t.dispatch(t.scan("A"));
    expect(await t.dispatch(t.scan("F"))).toEqual({ planned: 2, sent: 1, failed: 1, skipped: 0 });
    expect(t.logger.messages()).toContain("alert handling error");
  });

  it("ignores disabled rules and sites without rules", async () => {
    const t = setup();
    expect(await t.dispatch(t.scan("F"))).toEqual({ planned: 0, sent: 0, failed: 0, skipped: 0 });
    t.rule(EMAIL_DROP, false);
    expect((await t.dispatch(t.scan("F"))).planned).toBe(0);
  });

  it("never logs a webhook URL, a secret or an email address", async () => {
    const t = setup();
    t.rule(EMAIL_DROP);
    t.rule({ ...EMAIL_DROP, channel: "WEBHOOK", target: hookUrl(), webhookSecret: SECRET });
    t.email.fail = true;
    await t.dispatch(t.scan("A"));
    await t.dispatch(t.scan("D"));
    const logged = JSON.stringify(
      t.logger.entries.map((e) => ({ ...e, object: { ...e.object, err: undefined } })),
    );
    expect(t.logger.messages()).toContain("alert sent");
    expect(t.logger.messages()).toContain("alert delivery failed");
    expect(logged).not.toContain("SECRETPATH");
    expect(logged).not.toContain(SECRET);
    expect(logged).not.toContain("owner@example.test");
  });
});

describe("processor + alerts", () => {
  function processorWith(alerts: Parameters<typeof createScanProcessor>[0]["alerts"]) {
    const store = new MemoryWorkerScanStore();
    const logger = new TestLogger();
    store.add({ id: SCAN_ID, requestedUrl: "https://shop.example.com" });
    const process = createScanProcessor({
      store,
      logger,
      engine: { timeoutMs: 5_000, allowPrivate: false },
      staleAfterMs: 300_000,
      now: () => NOW,
      run: () => Promise.resolve(fakeResult()),
      ...(alerts === undefined ? {} : { alerts }),
    });
    return { store, logger, process };
  }

  it("dispatches after the result is saved, with the scan's grade", async () => {
    const seen: FinishedScan[] = [];
    let savedFirst = false;
    const t = processorWith((scan) => {
      savedFirst = t.store.scans.get(SCAN_ID)?.status === "SUCCEEDED";
      seen.push(scan);
      return Promise.resolve({ planned: 0, sent: 0, failed: 0, skipped: 0 });
    });
    expect(await t.process({ scanId: SCAN_ID })).toBe("succeeded");
    expect(savedFirst).toBe(true);
    expect(seen).toEqual([
      {
        scanId: SCAN_ID,
        grade: fakeResult().grade,
        score: fakeResult().score,
        finishedAt: NOW,
        // fakeResult's TLS section errored, so there is no certificate to judge.
        certificate: null,
      },
    ]);
  });

  it("keeps the scan a success when alerting throws", async () => {
    const t = processorWith(() => Promise.reject(new Error("database went away")));
    expect(await t.process({ scanId: SCAN_ID })).toBe("succeeded");
    expect(t.store.scans.get(SCAN_ID)?.status).toBe("SUCCEEDED");
    expect(t.logger.messages()).toContain("alert dispatch failed");
  });

  it("does not alert on a failed scan", async () => {
    const store = new MemoryWorkerScanStore();
    store.add({ id: SCAN_ID, requestedUrl: "https://shop.example.com" });
    let calls = 0;
    const process = createScanProcessor({
      store,
      logger: new TestLogger(),
      engine: { timeoutMs: 5_000, allowPrivate: false },
      staleAfterMs: 300_000,
      run: () => Promise.reject(new Error("engine bug")),
      alerts: () => {
        calls += 1;
        return Promise.resolve({ planned: 0, sent: 0, failed: 0, skipped: 0 });
      },
    });
    expect(await process({ scanId: SCAN_ID })).toBe("failed");
    expect(calls).toBe(0);
  });
});
