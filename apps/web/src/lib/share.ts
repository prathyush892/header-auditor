/**
 * Public share links as the dashboard presents them: the report page URL,
 * the badge URL, and copy-paste embed snippets.
 *
 * Every URL is built from the dashboard's own origin and a share id that
 * passed `isShareId`, so nothing a server or a query string says can turn a
 * snippet into a link to somewhere else.
 */
import { API_PROXY_PREFIX, ApiError, badgePath, describeError, isShareId } from "./api";

/** The public report page, outside /dashboard so no sign-in is needed. */
export const PUBLIC_REPORT_PREFIX = "/r";

export interface ShareLinks {
  /** Public report page, e.g. https://dash.example.com/r/<id> */
  readonly reportUrl: string;
  /** Badge image, served by the API through the dashboard's /api proxy. */
  readonly badgeUrl: string;
  /** Badge that links to the report, for a README. */
  readonly markdown: string;
  /** Same, for an HTML page. */
  readonly html: string;
}

/** `https://dash.example.com/` → `https://dash.example.com`; throws for non-http(s). */
export function normalizeOrigin(origin: string): string {
  const url = new URL(origin);
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new TypeError(`origin must be http(s), got ${url.protocol}`);
  }
  return url.origin;
}

export function publicReportHref(shareId: string): string {
  if (!isShareId(shareId)) throw new TypeError("Invalid share id");
  return `${PUBLIC_REPORT_PREFIX}/${shareId}`;
}

export function shareLinks(origin: string, shareId: string): ShareLinks {
  const base = normalizeOrigin(origin);
  const reportUrl = `${base}${publicReportHref(shareId)}`;
  const badgeUrl = `${base}${API_PROXY_PREFIX}${badgePath(shareId)}`;
  const alt = "Security headers grade";
  return {
    reportUrl,
    badgeUrl,
    markdown: `[![${alt}](${badgeUrl})](${reportUrl})`,
    // The share id is [A-Za-z0-9_-] and the origin went through URL, so none
    // of these values can contain a quote or angle bracket.
    html: `<a href="${reportUrl}"><img src="${badgeUrl}" alt="${alt}"></a>`,
  };
}

export function shareErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "SITE_NOT_VERIFIED") return "Verify this domain before sharing its report.";
    if (error.code === "SHARING_DISABLED") return "Sharing is off. Turn it on to get a link.";
  }
  return describeError(error);
}
