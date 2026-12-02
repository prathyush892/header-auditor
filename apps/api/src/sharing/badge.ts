/**
 * The embeddable grade badge: a small, self-contained SVG.
 *
 * The markup is built from constants and a closed set of messages (a grade
 * letter, "no scan", "not found"), and every text node is XML-escaped anyway,
 * so nothing a scan returns can end up as markup. It has no scripts, no
 * external references and no `style` attributes, which lets it be served
 * under the API's `default-src 'none'` CSP unchanged.
 */
import type { ScanGrade } from "../scans/store.js";

export type BadgeState =
  | { readonly kind: "graded"; readonly grade: ScanGrade; readonly score: number }
  | { readonly kind: "no-scan" }
  | { readonly kind: "not-found" };

export const BADGE_LABEL = "security headers";

/** Each background keeps white 11px text at a WCAG AA contrast ratio (4.5:1 or more). */
export const BADGE_COLORS: Readonly<Record<ScanGrade | "none", string>> = {
  A: "#047857",
  B: "#4d7c0f",
  C: "#a16207",
  D: "#c2410c",
  F: "#b91c1c",
  none: "#475569",
};

const LABEL_COLOR = "#334155";
const HEIGHT = 20;
const PADDING = 6;
/** Rough advance width of an 11px sans-serif character; badges don't need exact metrics. */
const CHAR_WIDTH = 6.5;

const XML_ESCAPES: Readonly<Record<string, string>> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&apos;",
};

export function escapeXml(value: string): string {
  // eslint-disable-next-line security/detect-object-injection -- ch is one of the five matched characters
  return value.replace(/[&<>"']/g, (ch) => XML_ESCAPES[ch] ?? ch);
}

function textWidth(text: string): number {
  return Math.ceil(text.length * CHAR_WIDTH) + PADDING * 2;
}

export function badgeMessage(state: BadgeState): string {
  switch (state.kind) {
    case "graded":
      return `${state.grade} (${String(state.score)}/100)`;
    case "no-scan":
      return "no scan yet";
    case "not-found":
      return "not found";
  }
}

export function badgeColor(state: BadgeState): string {
  return state.kind === "graded" ? BADGE_COLORS[state.grade] : BADGE_COLORS.none;
}

export function renderBadge(state: BadgeState): string {
  const message = badgeMessage(state);
  const color = badgeColor(state);
  const labelWidth = textWidth(BADGE_LABEL);
  const messageWidth = textWidth(message);
  const width = labelWidth + messageWidth;
  const title = escapeXml(`${BADGE_LABEL}: ${message}`);
  const label = escapeXml(BADGE_LABEL);
  const value = escapeXml(message);
  const labelX = labelWidth / 2;
  const valueX = labelWidth + messageWidth / 2;
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${String(width)}" height="${String(HEIGHT)}"`,
    ` viewBox="0 0 ${String(width)} ${String(HEIGHT)}" role="img" aria-label="${title}">`,
    `<title>${title}</title>`,
    `<rect width="${String(labelWidth)}" height="${String(HEIGHT)}" rx="3" fill="${LABEL_COLOR}"/>`,
    `<rect x="${String(labelWidth)}" width="${String(messageWidth)}" height="${String(HEIGHT)}" rx="3" fill="${color}"/>`,
    `<rect x="${String(labelWidth)}" width="4" height="${String(HEIGHT)}" fill="${color}"/>`,
    `<g fill="#ffffff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">`,
    `<text x="${String(labelX)}" y="14">${label}</text>`,
    `<text x="${String(valueX)}" y="14">${value}</text>`,
    `</g>`,
    `</svg>`,
  ].join("");
}
