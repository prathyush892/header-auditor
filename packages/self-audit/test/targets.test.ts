import { describe, expect, it } from "vitest";

import { parseTarget, parseTargets, UsageError } from "../src/targets.js";

describe("parseTarget", () => {
  it.each([
    "http://127.0.0.1:3000/",
    "http://127.0.0.2/login",
    "http://localhost:3000/dashboard",
    "https://[::1]:8443/",
  ])("accepts loopback URL %s", (url) => {
    expect(parseTarget(url)).toBe(new URL(url).href);
  });

  it.each([
    ["a public host", "https://example.com/"],
    ["a private address", "http://10.0.0.5/"],
    ["the metadata address", "http://169.254.169.254/"],
    ["a name that merely contains localhost", "http://localhost.evil.example/"],
    ["an IPv4-mapped IPv6 address", "http://[::ffff:7f00:1]/"],
    ["the unspecified address", "http://0.0.0.0:3000/"],
  ])("refuses %s", (_label, url) => {
    expect(() => parseTarget(url)).toThrow(UsageError);
  });

  it.each([
    ["not a URL", "127.0.0.1:3000"],
    ["another scheme", "file:///etc/passwd"],
    ["credentials", "http://user:pw@127.0.0.1/"],
  ])("refuses %s", (_label, url) => {
    expect(() => parseTarget(url)).toThrow(UsageError);
  });
});

describe("parseTargets", () => {
  it("needs at least one URL", () => {
    expect(() => parseTargets([])).toThrow(/at least one/);
  });

  it("rejects duplicates after normalisation", () => {
    expect(() => parseTargets(["http://127.0.0.1:3000", "http://127.0.0.1:3000/"])).toThrow(
      /duplicate/,
    );
  });

  it("keeps the given order", () => {
    expect(parseTargets(["http://127.0.0.1/b", "http://127.0.0.1/a"])).toEqual([
      "http://127.0.0.1/b",
      "http://127.0.0.1/a",
    ]);
  });
});
