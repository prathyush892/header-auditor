import { describe, expect, it } from "vitest";

import { assertLoopbackHost, E2eConfigError, isLoopbackIPv4, parsePort } from "../src/loopback.js";

describe("isLoopbackIPv4", () => {
  it.each(["127.0.0.1", "127.1.2.3", "127.255.255.254"])("accepts %s", (host) => {
    expect(isLoopbackIPv4(host)).toBe(true);
  });

  it.each([
    "0.0.0.0",
    "10.0.0.1",
    "128.0.0.1",
    "localhost",
    "::1",
    "127.0.0.1.nip.io",
    "",
    "127.1",
  ])("rejects %s", (host) => {
    expect(isLoopbackIPv4(host)).toBe(false);
  });
});

describe("assertLoopbackHost", () => {
  it("throws a config error for anything that would listen beyond this machine", () => {
    expect(() => {
      assertLoopbackHost("0.0.0.0");
    }).toThrow(E2eConfigError);
    expect(() => {
      assertLoopbackHost("127.0.0.1");
    }).not.toThrow();
  });
});

describe("parsePort", () => {
  it("falls back when unset or blank", () => {
    expect(parsePort("P", undefined, 3001)).toBe(3001);
    expect(parsePort("P", "  ", 3001)).toBe(3001);
  });

  it("parses a valid port", () => {
    expect(parsePort("P", " 8080 ", 1)).toBe(8080);
    expect(parsePort("P", "65535", 1)).toBe(65_535);
  });

  it.each(["0", "65536", "-1", "80a", "1e3", "3.5", "123456"])("rejects %s", (value) => {
    expect(() => parsePort("E2E_API_PORT", value, 1)).toThrow(/E2E_API_PORT/);
  });
});
