/**
 * Pure parts of public sharing: share ids, the badge SVG, the redacted
 * public report shape, and masking share ids in logs.
 */
import { describe, expect, it } from "vitest";

import { redactSharePath, serializeRequest } from "../src/logger.js";
import { BADGE_COLORS, badgeMessage, escapeXml, renderBadge } from "../src/sharing/badge.js";
import {
  badgeStateFor,
  shareIdFromBadgeFile,
  toPublicReport,
  toPublicShare,
} from "../src/sharing/routes.js";
import { setShareOutcome } from "../src/sharing/store.js";
import { generateShareId, isShareId, SHARE_ID_LENGTH } from "../src/sharing/token.js";

const ID = "AbcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";

describe("share ids", () => {
  it("are 43 base64url characters (32 random bytes)", () => {
    const id = generateShareId();
    expect(id).toHaveLength(SHARE_ID_LENGTH);
    expect(id).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(isShareId(id)).toBe(true);
    expect(Buffer.from(id, "base64url")).toHaveLength(32);
  });

  it("don't repeat", () => {
    const ids = new Set(Array.from({ length: 1_000 }, generateShareId));
    expect(ids.size).toBe(1_000);
  });

  it("rejects anything else before it reaches a query", () => {
    expect(isShareId(ID)).toBe(true);
    for (const bad of [
      "",
      ID.slice(1),
      `${ID}A`,
      `${ID.slice(1)}=`,
      `${ID.slice(1)}+`,
      `${ID.slice(1)}/`,
      `${ID.slice(1)}.`,
      `${ID.slice(1)}\n`,
      "00000000-0000-4000-8000-000000000000",
      "../../../../../../../../../../../../etc/passwd",
    ]) {
      expect(isShareId(bad), JSON.stringify(bad)).toBe(false);
    }
  });

  it("parses badge file names", () => {
    expect(shareIdFromBadgeFile(`${ID}.svg`)).toBe(ID);
    expect(shareIdFromBadgeFile(ID)).toBeNull();
    expect(shareIdFromBadgeFile(`${ID}.png`)).toBeNull();
    expect(shareIdFromBadgeFile(`${ID}.svg.svg`)).toBeNull();
    expect(shareIdFromBadgeFile(".svg")).toBeNull();
    expect(shareIdFromBadgeFile(`x${ID}.svg`)).toBeNull();
  });
});

describe("badge", () => {
  it("shows the grade and score", () => {
    const svg = renderBadge({ kind: "graded", grade: "B", score: 81 });
    expect(svg).toMatch(/^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
    expect(svg).toContain(">B (81/100)</text>");
    expect(svg).toContain(`fill="${BADGE_COLORS.B}"`);
    expect(svg).toContain('role="img"');
    expect(svg).toContain("<title>security headers: B (81/100)</title>");
  });

  it("has distinct states for no scan and a dead link", () => {
    expect(badgeMessage({ kind: "no-scan" })).toBe("no scan yet");
    expect(badgeMessage({ kind: "not-found" })).toBe("not found");
    expect(renderBadge({ kind: "not-found" })).toContain(`fill="${BADGE_COLORS.none}"`);
  });

  it("contains nothing active: no script, no external reference, no style", () => {
    for (const state of [
      { kind: "graded", grade: "A", score: 100 },
      { kind: "no-scan" },
      { kind: "not-found" },
    ] as const) {
      const svg = renderBadge(state);
      expect(svg).not.toMatch(/<script|href|<style|style=|<foreignObject|on[a-z]+=/i);
      // Only the SVG namespace URL appears.
      expect(svg.match(/https?:\/\//g)).toEqual(["http://"]);
    }
  });

  it("gets wider for a longer message", () => {
    const width = (svg: string) => Number(/width="(\d+)"/.exec(svg)?.[1]);
    expect(width(renderBadge({ kind: "no-scan" }))).toBeGreaterThan(
      width(renderBadge({ kind: "graded", grade: "A", score: 9 })),
    );
  });

  it("escapes XML special characters", () => {
    expect(escapeXml(`<a href="x">&'</a>`)).toBe(
      "&lt;a href=&quot;x&quot;&gt;&amp;&apos;&lt;/a&gt;",
    );
  });

  it("keeps white text readable on every background (WCAG AA, 4.5:1)", () => {
    const luminance = (hex: string) => {
      const [r, g, b] = [1, 3, 5].map((i) => {
        const c = parseInt(hex.slice(i, i + 2), 16) / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      }) as [number, number, number];
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    for (const color of Object.values(BADGE_COLORS)) {
      const ratio = 1.05 / (luminance(color) + 0.05);
      expect(ratio, color).toBeGreaterThanOrEqual(4.5);
    }
  });
});

describe("public shapes", () => {
  const at = new Date("2026-12-01T10:00:00.000Z");

  it("reports whether sharing is on", () => {
    expect(toPublicShare({ shareId: ID, sharedAt: at, verified: true })).toEqual({
      enabled: true,
      shareId: ID,
      sharedAt: at.toISOString(),
      verified: true,
    });
    expect(toPublicShare({ shareId: null, sharedAt: null, verified: false })).toEqual({
      enabled: false,
      shareId: null,
      sharedAt: null,
      verified: false,
    });
  });

  it("lower-cases enums and drops the finding position", () => {
    const report = toPublicReport({
      url: "https://shop.example.com",
      scan: {
        grade: "C",
        score: 64,
        finalUrl: "https://shop.example.com/",
        engineVersion: "1.0.0",
        createdAt: at,
        finishedAt: at,
        findings: [
          {
            category: "WELL_KNOWN",
            check: "security.txt",
            status: "WARN",
            detail: "missing",
            weight: 5,
            score: 0,
            recommendation: "Publish one",
            position: 7,
          },
        ],
      },
    });
    expect(report.scan?.findings).toEqual([
      {
        category: "well_known",
        check: "security.txt",
        status: "warn",
        detail: "missing",
        weight: 5,
        score: 0,
        recommendation: "Publish one",
      },
    ]);
    expect(Object.keys(report).sort()).toEqual(["scan", "url"]);
    expect(Object.keys(report.scan ?? {}).sort()).toEqual([
      "createdAt",
      "engineVersion",
      "finalUrl",
      "findings",
      "finishedAt",
      "grade",
      "score",
    ]);
  });

  it("picks the badge state", () => {
    expect(badgeStateFor(null)).toEqual({ kind: "not-found" });
    expect(badgeStateFor({ url: "https://a.example", scan: null })).toEqual({ kind: "no-scan" });
  });

  it("maps store outcomes", () => {
    const shared = { shareId: ID, sharedAt: at, verified: true };
    const off = { shareId: null, sharedAt: null, verified: true };
    expect(setShareOutcome(null, "enable")).toEqual({ kind: "site_not_found" });
    expect(setShareOutcome({ ...off, verified: false }, "enable")).toEqual({
      kind: "not_verified",
    });
    expect(setShareOutcome(off, "rotate")).toEqual({ kind: "not_shared" });
    expect(setShareOutcome(shared, "rotate")).toEqual({ kind: "ok", share: shared });
  });
});

describe("share ids in logs", () => {
  it("masks the id in public report and badge paths", () => {
    expect(redactSharePath(`/public/reports/${ID}`)).toBe("/public/reports/[share-id]");
    expect(redactSharePath(`/public/badges/${ID}.svg`)).toBe("/public/badges/[share-id]");
    expect(redactSharePath("/sites/abc/share")).toBe("/sites/abc/share");
    expect(redactSharePath(`/x/public/reports/${ID}`)).toBe(`/x/public/reports/${ID}`);
  });

  it("applies to the request serializer, after the query is stripped", () => {
    expect(
      serializeRequest({ method: "GET", url: `/public/badges/${ID}.svg?ref=readme`, ip: "::1" }),
    ).toEqual({ method: "GET", url: "/public/badges/[share-id]", remoteAddress: "::1" });
  });
});
