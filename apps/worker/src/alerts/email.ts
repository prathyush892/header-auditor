/**
 * Email delivery over SMTP (nodemailer). The server comes from the operator's
 * configuration (ALERT_SMTP_URL), never from a user, so unlike webhooks there
 * is no SSRF surface here. The recipient is always the account's own address
 * (the API sets it), so alerts can't be pointed at strangers.
 */
import { createTransport } from "nodemailer";

import type { DeliveryResult } from "./webhook.js";

export interface EmailMessage {
  readonly to: string;
  readonly subject: string;
  readonly text: string;
}

export interface EmailSender {
  /** Throws when the server refused or couldn't be reached. */
  send(message: EmailMessage): Promise<void>;
  close(): void;
}

export interface SmtpOptions {
  /** smtp://user:pass@host:587 (STARTTLS) or smtps://user:pass@host:465. */
  readonly url: string;
  readonly from: string;
  readonly timeoutMs: number;
}

export const EMAIL_ERRORS = {
  notConfigured: "Email alerts are not configured on this server.",
  failed: "The alert email could not be sent.",
} as const;

export function createSmtpSender(options: SmtpOptions): EmailSender {
  const transport = createTransport(
    {
      url: options.url,
      connectionTimeout: options.timeoutMs,
      greetingTimeout: options.timeoutMs,
      socketTimeout: options.timeoutMs,
    },
    { from: options.from },
  );
  return {
    async send(message) {
      await transport.sendMail({
        to: message.to,
        subject: message.subject,
        text: message.text,
        // Plain text only: nothing in an alert needs markup.
        disableFileAccess: true,
        disableUrlAccess: true,
      });
    },
    close() {
      transport.close();
    },
  };
}

/** Sends one alert email; never throws. */
export async function sendEmail(
  sender: EmailSender | undefined,
  message: EmailMessage,
  onError: (error: unknown) => void,
): Promise<DeliveryResult> {
  if (sender === undefined) return { ok: false, error: EMAIL_ERRORS.notConfigured };
  try {
    await sender.send(message);
    return { ok: true };
  } catch (error) {
    onError(error);
    return { ok: false, error: EMAIL_ERRORS.failed };
  }
}
