/**
 * The add-site form's logic: input checks, a preview of what will be scanned,
 * and API errors turned into field messages. Pure, so it is unit-tested
 * without rendering.
 *
 * The checks mirror apps/api/src/sites (name length, http/https origins) to
 * give instant feedback. They are a convenience: the API normalises and
 * validates again (including the SSRF-related refusals of IPs, localhost and
 * reserved names, which depend on server config), and its answer wins.
 */
import { ApiError, describeError, fieldErrors, type Schedule, type Site } from "./api";

export const SITE_NAME_MAX_LENGTH = 100;
export const SITE_URL_MAX_LENGTH = 2_048;

export type SiteField = "name" | "url";
export type SiteFieldErrors = Readonly<Partial<Record<SiteField | "_form", string>>>;

export interface SiteInput {
  readonly name: string;
  readonly url: string;
}

/** What the scanner will look at for this input, or why it can't. */
export type UrlPreview =
  | {
      readonly ok: true;
      readonly origin: string;
      readonly hostname: string;
      readonly droppedPath: boolean;
    }
  | { readonly ok: false; readonly reason: string };

// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const HAS_SCHEME = /^[a-z][a-z0-9+.-]*:/i;

/**
 * `example.com/blog` → `https://example.com` (paths are dropped: a site is an
 * origin). A bare host gets `https://`, like the API does.
 */
export function previewSiteUrl(raw: string): UrlPreview {
  const input = raw.trim();
  if (input === "") return { ok: false, reason: "Enter the site's address." };
  if (input.length > SITE_URL_MAX_LENGTH) return { ok: false, reason: "That address is too long." };
  if (CONTROL_CHARS.test(input) || /\s/.test(input)) {
    return { ok: false, reason: "The address must not contain spaces." };
  }
  // "localhost:3000" parses as scheme "localhost:", so only treat it as a
  // scheme when it is followed by "//".
  const withScheme = HAS_SCHEME.test(input) && input.includes("://") ? input : `https://${input}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    return { ok: false, reason: "Enter a valid address, like https://example.com." };
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return { ok: false, reason: "Only http:// and https:// sites can be scanned." };
  }
  if (url.username !== "" || url.password !== "") {
    return { ok: false, reason: "Leave out the username and password." };
  }
  if (url.hostname === "") return { ok: false, reason: "Enter a host name." };
  return {
    ok: true,
    origin: url.origin,
    hostname: url.hostname,
    droppedPath: url.pathname !== "/" || url.search !== "" || url.hash !== "",
  };
}

/** NFC + trim, as the API does. An empty name defaults to the host name. */
export function normalizeSiteName(name: string, fallbackHostname: string): string {
  const normalized = name.normalize("NFC").trim();
  return normalized === "" ? fallbackHostname : normalized;
}

/** Field problems, or `{}`; on success `request` is what to send. */
export function prepareNewSite(input: SiteInput): {
  readonly errors: SiteFieldErrors;
  readonly request?: SiteInput;
} {
  const errors: Partial<Record<SiteField, string>> = {};
  const preview = previewSiteUrl(input.url);
  if (!preview.ok) errors.url = preview.reason;
  const name = normalizeSiteName(input.name, preview.ok ? preview.hostname : "");
  // `.length` (UTF-16 units), because that's what the API's zod `max()` counts.
  if (name.length > SITE_NAME_MAX_LENGTH) {
    errors.name = `Use at most ${String(SITE_NAME_MAX_LENGTH)} characters.`;
  } else if (CONTROL_CHARS.test(name)) {
    errors.name = "The name must not contain control characters.";
  }
  if (Object.keys(errors).length > 0 || !preview.ok) return { errors };
  return { errors: {}, request: { name, url: preview.origin } };
}

function sentence(message: string): string {
  const text = message.charAt(0).toUpperCase() + message.slice(1);
  return /[.!?]$/.test(text) ? text : `${text}.`;
}

const FIELDS: readonly SiteField[] = ["name", "url"];

/** Errors from `POST /sites`, placed next to the input they're about. */
export function createSiteErrorMessages(error: unknown): SiteFieldErrors {
  if (!(error instanceof ApiError)) return { _form: describeError(error) };
  switch (error.code) {
    case "SITE_EXISTS":
      return { url: "You've already added this site." };
    case "SITE_LIMIT_REACHED":
      return { _form: `${sentence(error.message)} Remove a site you no longer need first.` };
    case "VALIDATION_FAILED": {
      const grouped = fieldErrors(error);
      const result: Partial<Record<SiteField, string>> = {};
      for (const field of FIELDS) {
        // eslint-disable-next-line security/detect-object-injection -- field is a fixed literal
        const messages = grouped[field];
        if (messages !== undefined && messages.length > 0) {
          // eslint-disable-next-line security/detect-object-injection -- field is a fixed literal
          result[field] = messages.map(sentence).join(" ");
        }
      }
      return Object.keys(result).length > 0 ? result : { _form: describeError(error) };
    }
    default:
      return { _form: describeError(error) };
  }
}

export type SiteStatus = "verified" | "pending" | "unsupported";

/** `unsupported`: the host has no DNS name to verify (IP, localhost; dev setups only). */
export function siteStatus(site: Pick<Site, "verified" | "verificationRecord">): SiteStatus {
  if (site.verified) return "verified";
  return site.verificationRecord === null ? "unsupported" : "pending";
}

export const SCHEDULE_LABELS: Readonly<Record<Schedule, string>> = {
  none: "Manual only",
  daily: "Daily",
  weekly: "Weekly",
};

/** Errors from `PATCH /sites/:id` when changing the schedule. */
export function scheduleErrorMessage(error: unknown): string {
  if (error instanceof ApiError && error.code === "SITE_NOT_VERIFIED") {
    return "Verify this domain before turning on scheduled scans.";
  }
  return describeError(error);
}
