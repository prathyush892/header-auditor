import { describe, expect, it } from "vitest";

import { InputError } from "../src/errors.js";
import {
  exceptionMatches,
  isExpired,
  isIsoDate,
  MAX_EXCEPTION_DAYS,
  parseExceptions,
} from "../src/exceptions.js";
import { makeFinding } from "./helpers.js";

const NOW = new Date("2026-12-04T15:00:00Z");
const REASON = "dev-only dependency of eslint; never bundled or run on user input";

function file(...exceptions: Record<string, unknown>[]): unknown {
  return { exceptions };
}

describe("isIsoDate", () => {
  it.each([
    ["2026-12-31", true],
    ["2028-02-29", true],
    ["2026-02-30", false],
    ["2026-13-01", false],
    ["2026-1-01", false],
    ["31/12/2026", false],
    ["2026-12-31T00:00:00Z", false],
  ])("%s → %s", (value, expected) => {
    expect(isIsoDate(value)).toBe(expected);
  });
});

describe("parseExceptions", () => {
  it("accepts a valid file and an empty list", () => {
    const parsed = parseExceptions(
      file({
        id: "GHSA-g3hv-75wg-m249",
        package: "minimatch",
        reason: REASON,
        expires: "2027-01-15",
      }),
      NOW,
    );
    expect(parsed).toHaveLength(1);
    expect(parseExceptions({ $comment: "none yet", exceptions: [] }, NOW)).toEqual([]);
  });

  it.each([
    [{ id: "GHSA-1", reason: REASON }, /expires/],
    [{ id: "GHSA-1", reason: "because", expires: "2027-01-01" }, /explain the decision/],
    [{ id: "GHSA-1", reason: REASON, expires: "next month" }, /YYYY-MM-DD/],
    [{ id: "not an id!", reason: REASON, expires: "2027-01-01" }, /advisory id/],
    [{ id: "GHSA-1", reason: REASON, expires: "2027-01-01", until: "x" }, /until|Unrecognized/i],
  ])("rejects %j", (entry, message) => {
    expect(() => parseExceptions(file(entry), NOW)).toThrow(message);
  });

  it("rejects a file without an exceptions list", () => {
    expect(() => parseExceptions({ ignore: [] }, NOW)).toThrow(InputError);
  });

  it(`rejects expiries more than ${String(MAX_EXCEPTION_DAYS)} days out`, () => {
    const ok = { id: "GHSA-1", reason: REASON, expires: "2027-03-04" }; // exactly 90 days
    const tooFar = { id: "GHSA-2", reason: REASON, expires: "2027-03-05" };
    expect(parseExceptions(file(ok), NOW)).toHaveLength(1);
    expect(() => parseExceptions(file(tooFar), NOW)).toThrow(/more than 90 days/);
  });

  it("rejects duplicates (case-insensitive id, same package)", () => {
    const entry = { id: "GHSA-abcd", reason: REASON, expires: "2027-01-01" };
    expect(() => parseExceptions(file(entry, { ...entry, id: "ghsa-ABCD" }), NOW)).toThrow(
      /duplicate/,
    );
    expect(parseExceptions(file(entry, { ...entry, package: "other" }), NOW)).toHaveLength(2);
  });

  it("allows an already expired entry to load so it can be reported", () => {
    const parsed = parseExceptions(
      file({ id: "GHSA-1", reason: REASON, expires: "2026-01-01" }),
      NOW,
    );
    expect(parsed[0] && isExpired(parsed[0], NOW)).toBe(true);
  });
});

describe("isExpired", () => {
  const exception = { id: "GHSA-1", reason: REASON, expires: "2026-12-04" };
  it("is in force through its expiry day and expired the day after", () => {
    expect(isExpired(exception, new Date("2026-12-04T23:59:59Z"))).toBe(false);
    expect(isExpired(exception, new Date("2026-12-05T00:00:00Z"))).toBe(true);
  });
});

describe("exceptionMatches", () => {
  const finding = makeFinding();

  it("matches the primary id or any alias, ignoring case", () => {
    const base = { reason: REASON, expires: "2027-01-01" };
    expect(exceptionMatches({ ...base, id: "ghsa-aaaa-bbbb-cccc" }, finding)).toBe(true);
    expect(exceptionMatches({ ...base, id: "CVE-2026-200001" }, finding)).toBe(true);
    expect(exceptionMatches({ ...base, id: "CVE-2026-999999" }, finding)).toBe(false);
  });

  it("is limited to one package when the exception names one", () => {
    const base = { id: "GHSA-aaaa-bbbb-cccc", reason: REASON, expires: "2027-01-01" };
    expect(exceptionMatches({ ...base, package: "example-parser" }, finding)).toBe(true);
    expect(exceptionMatches({ ...base, package: "other" }, finding)).toBe(false);
  });
});
