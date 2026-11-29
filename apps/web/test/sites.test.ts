import { describe, expect, it } from "vitest";

import { ApiError, ApiNetworkError } from "@/lib/api";
import {
  createSiteErrorMessages,
  normalizeSiteName,
  prepareNewSite,
  previewSiteUrl,
  SCHEDULE_LABELS,
  scheduleErrorMessage,
  SITE_NAME_MAX_LENGTH,
  siteStatus,
} from "@/lib/sites";

function apiError(code: string, status = 400, details?: { path: string; message: string }[]) {
  return new ApiError({
    status,
    code,
    message: `${code.toLowerCase()} message`,
    requestId: "r1",
    ...(details === undefined ? {} : { details }),
    retryAfterSeconds: null,
  });
}

describe("previewSiteUrl", () => {
  it.each([
    ["example.com", "https://example.com", false],
    ["  https://Example.COM/  ", "https://example.com", false],
    ["http://example.com:8080", "http://example.com:8080", false],
    ["https://example.com:443", "https://example.com", false],
    ["example.com/blog?x=1", "https://example.com", true],
    ["https://example.com/#top", "https://example.com", true],
    ["bücher.example", "https://xn--bcher-kva.example", false],
    ["localhost:3000", "https://localhost:3000", false],
  ])("%j → %s", (input, origin, droppedPath) => {
    expect(previewSiteUrl(input)).toMatchObject({ ok: true, origin, droppedPath });
  });

  it.each([
    ["", "Enter the site's address."],
    ["exa mple.com", "The address must not contain spaces."],
    ["https://example.com/\u0000", "The address must not contain spaces."],
    ["ftp://example.com", "Only http:// and https:// sites can be scanned."],
    ["javascript://alert(1)", "Only http:// and https:// sites can be scanned."],
    ["https://user:pw@example.com", "Leave out the username and password."],
    ["https://", "Enter a valid address, like https://example.com."],
    [`https://${"a".repeat(2_050)}.com`, "That address is too long."],
  ])("rejects %j", (input, reason) => {
    expect(previewSiteUrl(input)).toEqual({ ok: false, reason });
  });
});

describe("normalizeSiteName", () => {
  it("trims, NFC-normalises and falls back to the host", () => {
    expect(normalizeSiteName("  Café  ", "x")).toBe("Café");
    expect(normalizeSiteName("   ", "www.example.com")).toBe("www.example.com");
  });
});

describe("prepareNewSite", () => {
  it("sends the origin and a default name", () => {
    expect(prepareNewSite({ name: "", url: "www.example.com/pricing" })).toEqual({
      errors: {},
      request: { name: "www.example.com", url: "https://www.example.com" },
    });
  });

  it("reports both fields at once", () => {
    const result = prepareNewSite({ name: "x".repeat(SITE_NAME_MAX_LENGTH + 1), url: "ftp://a" });
    expect(result.request).toBeUndefined();
    expect(Object.keys(result.errors).sort()).toEqual(["name", "url"]);
  });

  it("accepts a name of exactly the maximum length", () => {
    const name = "x".repeat(SITE_NAME_MAX_LENGTH);
    expect(prepareNewSite({ name, url: "example.com" }).request?.name).toBe(name);
  });

  it("rejects control characters in the name", () => {
    expect(prepareNewSite({ name: "a\u0007b", url: "example.com" }).errors.name).toMatch(
      /control characters/,
    );
  });
});

describe("createSiteErrorMessages", () => {
  it("puts a duplicate on the url field", () => {
    expect(createSiteErrorMessages(apiError("SITE_EXISTS", 409))).toEqual({
      url: "You've already added this site.",
    });
  });

  it("explains the quota", () => {
    const messages = createSiteErrorMessages(apiError("SITE_LIMIT_REACHED", 409));
    expect(messages._form).toMatch(/^Site_limit_reached message\. Remove a site/);
  });

  it("maps validation details to fields and ignores unknown paths", () => {
    const error = apiError("VALIDATION_FAILED", 400, [
      { path: "url", message: "must be a public domain name" },
      { path: "url", message: "is too long" },
      { path: "schedule", message: "nope" },
    ]);
    expect(createSiteErrorMessages(error)).toEqual({
      url: "Must be a public domain name. Is too long.",
    });
  });

  it("falls back to a form message when no detail matches a field", () => {
    const error = apiError("VALIDATION_FAILED", 400, [{ path: "<root>", message: "bad" }]);
    expect(createSiteErrorMessages(error)).toEqual({ _form: "validation_failed message" });
  });

  it("describes network errors", () => {
    expect(createSiteErrorMessages(new ApiNetworkError("x", { timedOut: true }))._form).toMatch(
      /too long/,
    );
  });
});

describe("siteStatus", () => {
  const record = { name: "n", type: "TXT" as const, value: "v" };
  it.each([
    [{ verified: true, verificationRecord: record }, "verified"],
    [{ verified: false, verificationRecord: record }, "pending"],
    [{ verified: false, verificationRecord: null }, "unsupported"],
  ] as const)("%j → %s", (site, status) => {
    expect(siteStatus(site)).toBe(status);
  });
});

describe("schedules", () => {
  it("labels every schedule", () => {
    expect(Object.keys(SCHEDULE_LABELS).sort()).toEqual(["daily", "none", "weekly"]);
  });

  it("explains SITE_NOT_VERIFIED", () => {
    expect(scheduleErrorMessage(apiError("SITE_NOT_VERIFIED", 409))).toMatch(/Verify this domain/);
    expect(scheduleErrorMessage(apiError("OTHER", 409))).toBe("other message");
  });
});
