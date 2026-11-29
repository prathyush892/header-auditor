/**
 * Copy for the "prove you own this domain" step: snippets to paste into a DNS
 * provider or a terminal, and the result of `POST /sites/:id/verify` turned
 * into something a person can act on. Pure, so it is unit-tested.
 *
 * The record itself (name and value) always comes from the API; the dashboard
 * never builds it, so the two can't disagree about what to publish.
 */
import { ApiError, describeError, type VerificationRecord } from "./api";

/** A DNS name the snippets may embed: LDH labels, underscores, dots. Nothing to escape. */
const SAFE_DNS_NAME = /^[A-Za-z0-9_.-]{1,253}$/;
/** TXT value characters that need no escaping inside a quoted zone-file string. */
const SAFE_TXT_VALUE = /^[\x21\x23-\x5b\x5d-\x7e]{1,255}$/;

export const SUGGESTED_TTL_SECONDS = 300;

function assertSafe(record: VerificationRecord): void {
  // The API only ever sends `_header-auditor-challenge.<host>` and
  // `header-auditor-verification=<hex>`. Refuse anything else rather than
  // put it into a command someone will paste into a shell.
  if (!SAFE_DNS_NAME.test(record.name) || !SAFE_TXT_VALUE.test(record.value)) {
    throw new RangeError("Unexpected characters in the verification record");
  }
}

/** One line for a BIND-style zone file (some providers accept an import). */
export function zoneFileLine(record: VerificationRecord): string {
  assertSafe(record);
  return `${record.name}. ${String(SUGGESTED_TTL_SECONDS)} IN TXT "${record.value}"`;
}

/** A command that shows what public DNS currently returns for the record. */
export function digCommand(record: VerificationRecord): string {
  assertSafe(record);
  return `dig +short TXT ${record.name}`;
}

/**
 * Many DNS panels want the name relative to the zone ("Host" field) and add
 * the domain themselves. We can't know where the zone starts (`example.co.uk`
 * vs `shop.example.co.uk`), so this only offers the common case: the record's
 * name relative to the host's last two labels, phrased as "if your zone is
 * X, enter Y". It is shown next to the full name, never instead of it.
 */
export function hostFieldHint(
  record: VerificationRecord,
  siteHostname: string,
): { readonly zone: string; readonly host: string } | null {
  const labels = siteHostname.toLowerCase().split(".");
  if (labels.length < 2 || labels.some((label) => label === "")) return null;
  const zone = labels.slice(-2).join(".");
  const suffix = `.${zone}`;
  const name = record.name.toLowerCase();
  return name.endsWith(suffix) ? { zone, host: name.slice(0, -suffix.length) } : null;
}

export type VerifyOutcome =
  | { readonly kind: "missing"; readonly message: string }
  | { readonly kind: "mismatch"; readonly message: string }
  | { readonly kind: "retry-later"; readonly message: string }
  | { readonly kind: "unsupported"; readonly message: string }
  | { readonly kind: "error"; readonly message: string };

/** What to tell the user when "Check now" didn't verify the site. */
export function verifyFailure(error: unknown): VerifyOutcome {
  if (!(error instanceof ApiError)) return { kind: "error", message: describeError(error) };
  switch (error.code) {
    case "VERIFICATION_RECORD_MISSING":
      return {
        kind: "missing",
        message:
          "We couldn't find the TXT record yet. If you just added it, DNS can take a few minutes (sometimes longer) to update. Check the name and try again.",
      };
    case "VERIFICATION_TOKEN_MISMATCH":
      return {
        kind: "mismatch",
        message:
          "We found a header-auditor record, but its value is different. Replace it with the value shown here (an old site or a typo is the usual cause).",
      };
    case "VERIFICATION_DNS_UNAVAILABLE":
      return {
        kind: "retry-later",
        message:
          "The DNS lookup failed on our side, so we couldn't tell either way. Try again in a minute.",
      };
    case "VERIFICATION_UNSUPPORTED":
      return { kind: "unsupported", message: error.message };
    default:
      return { kind: "error", message: describeError(error) };
  }
}
