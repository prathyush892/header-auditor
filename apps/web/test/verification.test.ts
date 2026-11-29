import { describe, expect, it } from "vitest";

import { ApiError, type VerificationRecord } from "@/lib/api";
import { digCommand, hostFieldHint, verifyFailure, zoneFileLine } from "@/lib/verification";

const TOKEN = "0123456789abcdef".repeat(4);
const RECORD: VerificationRecord = {
  name: "_header-auditor-challenge.www.example.com",
  type: "TXT",
  value: `header-auditor-verification=${TOKEN}`,
};

function apiError(code: string, status = 422) {
  return new ApiError({ status, code, message: `${code} from api`, requestId: "r1" });
}

describe("snippets", () => {
  it("builds a zone file line with an absolute name and quoted value", () => {
    expect(zoneFileLine(RECORD)).toBe(
      `_header-auditor-challenge.www.example.com. 300 IN TXT "header-auditor-verification=${TOKEN}"`,
    );
  });

  it("builds a dig command", () => {
    expect(digCommand(RECORD)).toBe("dig +short TXT _header-auditor-challenge.www.example.com");
  });

  it.each([
    ["a shell substitution in the name", { ...RECORD, name: "$(rm -rf ~).example.com" }],
    ["a command separator in the name", { ...RECORD, name: "a.example.com; curl x" }],
    ["a space in the name", { ...RECORD, name: "a example.com" }],
    ["a quote in the value", { ...RECORD, value: 'x" ; rm' }],
    ["a backslash in the value", { ...RECORD, value: "x\\y" }],
    ["an empty value", { ...RECORD, value: "" }],
  ])("refuses %s", (_label, record) => {
    expect(() => digCommand(record)).toThrow(RangeError);
    expect(() => zoneFileLine(record)).toThrow(RangeError);
  });
});

describe("hostFieldHint", () => {
  it("gives the name relative to the last two labels", () => {
    expect(hostFieldHint(RECORD, "www.example.com")).toEqual({
      zone: "example.com",
      host: "_header-auditor-challenge.www",
    });
  });

  it("handles an apex site", () => {
    const record = { ...RECORD, name: "_header-auditor-challenge.example.com" };
    expect(hostFieldHint(record, "Example.com")).toEqual({
      zone: "example.com",
      host: "_header-auditor-challenge",
    });
  });

  it.each([
    ["a single label", "localhost"],
    ["an empty label", "example..com"],
    ["a record for another domain", "www.other.org"],
  ])("returns null for %s", (_label, hostname) => {
    expect(hostFieldHint(RECORD, hostname)).toBeNull();
  });
});

describe("verifyFailure", () => {
  it.each([
    ["VERIFICATION_RECORD_MISSING", "missing", /couldn't find the TXT record/],
    ["VERIFICATION_TOKEN_MISMATCH", "mismatch", /value is different/],
    ["VERIFICATION_DNS_UNAVAILABLE", "retry-later", /Try again in a minute/],
    ["VERIFICATION_UNSUPPORTED", "unsupported", /VERIFICATION_UNSUPPORTED from api/],
  ])("%s → %s", (code, kind, message) => {
    const outcome = verifyFailure(apiError(code, code.endsWith("UNAVAILABLE") ? 503 : 422));
    expect(outcome.kind).toBe(kind);
    expect(outcome.message).toMatch(message);
  });

  it("explains rate limiting with the wait", () => {
    const error = new ApiError({
      status: 429,
      code: "RATE_LIMITED",
      message: "x",
      retryAfterSeconds: 120,
    });
    expect(verifyFailure(error)).toEqual({
      kind: "error",
      message: "Too many attempts. Try again in 2 minutes.",
    });
  });

  it("handles a thrown non-API error", () => {
    expect(verifyFailure(new Error("boom")).kind).toBe("error");
  });
});
