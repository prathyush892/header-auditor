/** SMTP delivery through nodemailer to a minimal SMTP server on 127.0.0.1. */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { createSmtpSender, EMAIL_ERRORS, sendEmail } from "../src/alerts/email.js";
import { startSmtpReceiver, type SmtpReceiver } from "./helpers/receivers.js";

let smtp: SmtpReceiver;

beforeAll(async () => {
  smtp = await startSmtpReceiver();
});

afterAll(async () => {
  await smtp.close();
});

beforeEach(() => {
  smtp.mails.length = 0;
  smtp.rejectRecipients = false;
});

function sender() {
  return createSmtpSender({
    url: `smtp://127.0.0.1:${String(smtp.port)}`,
    from: "Header Auditor <alerts@example.test>",
    timeoutMs: 3_000,
  });
}

const MESSAGE = {
  to: "owner@example.test",
  subject: "[header-auditor] Shop: grade dropped from B to D",
  text: "The latest scan graded D.",
};

describe("sendEmail", () => {
  it("delivers a plain-text message from the configured sender", async () => {
    const s = sender();
    try {
      expect(await sendEmail(s, MESSAGE, () => undefined)).toEqual({ ok: true });
    } finally {
      s.close();
    }
    expect(smtp.mails).toHaveLength(1);
    const [mail] = smtp.mails;
    expect(mail?.from).toContain("alerts@example.test");
    expect(mail?.to).toEqual([expect.stringContaining("owner@example.test")]);
    expect(mail?.data).toContain("Subject: [header-auditor] Shop: grade dropped from B to D");
    expect(mail?.data).toMatch(/Content-Type: text\/plain/i);
    expect(mail?.data).not.toMatch(/text\/html/i);
  });

  it("returns a fixed reason when the server refuses, and reports the error", async () => {
    smtp.rejectRecipients = true;
    const errors: unknown[] = [];
    const s = sender();
    try {
      expect(await sendEmail(s, MESSAGE, (e) => errors.push(e))).toEqual({
        ok: false,
        error: EMAIL_ERRORS.failed,
      });
    } finally {
      s.close();
    }
    expect(errors).toHaveLength(1);
  });

  it("records 'not configured' when there is no SMTP server", async () => {
    expect(await sendEmail(undefined, MESSAGE, () => undefined)).toEqual({
      ok: false,
      error: EMAIL_ERRORS.notConfigured,
    });
  });
});
