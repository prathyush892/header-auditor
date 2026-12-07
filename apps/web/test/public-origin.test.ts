import { describe, expect, it } from "vitest";

import {
  absoluteRedirectUrl,
  configuredPublicOrigin,
  parsePublicOrigin,
  PublicOriginError,
} from "@/lib/public-origin";

describe("parsePublicOrigin", () => {
  it("is undefined when unset or blank", () => {
    expect(parsePublicOrigin(undefined)).toBeUndefined();
    expect(parsePublicOrigin("   ")).toBeUndefined();
  });

  it("normalises an https origin", () => {
    expect(parsePublicOrigin("https://Audit.Example.com/")).toBe("https://audit.example.com");
    expect(parsePublicOrigin(" https://audit.example.com:8443 ")).toBe(
      "https://audit.example.com:8443",
    );
  });

  it.each(["http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000"])(
    "allows plain http for loopback %s",
    (value) => {
      expect(parsePublicOrigin(value)).toBe(value);
    },
  );

  it.each([
    ["not a url", /absolute URL/],
    ["http://audit.example.com", /https/],
    ["ftp://audit.example.com", /https/],
    ["javascript:alert(1)", /https/],
    ["https://user:pw@audit.example.com", /credentials/],
    ["https://audit.example.com/app", /origin only/],
    ["https://audit.example.com/?x=1", /origin only/],
    ["https://audit.example.com/#x", /origin only/],
  ])("rejects %s", (value, message) => {
    expect(() => parsePublicOrigin(value)).toThrow(PublicOriginError);
    expect(() => parsePublicOrigin(value)).toThrow(message);
  });
});

describe("configuredPublicOrigin", () => {
  it("parses the value it is given and re-parses when it changes", () => {
    expect(configuredPublicOrigin("https://a.example")).toBe("https://a.example");
    expect(configuredPublicOrigin("https://a.example")).toBe("https://a.example");
    expect(configuredPublicOrigin("https://b.example")).toBe("https://b.example");
    expect(configuredPublicOrigin(undefined)).toBeUndefined();
  });
});

describe("absoluteRedirectUrl", () => {
  const requestUrl = new URL("http://localhost:3000/dashboard");

  it("prefers the public origin", () => {
    expect(absoluteRedirectUrl("/login?next=%2Fx", requestUrl, "https://a.example").href).toBe(
      "https://a.example/login?next=%2Fx",
    );
  });

  it("falls back to the request URL", () => {
    expect(absoluteRedirectUrl("/login", requestUrl, undefined).href).toBe(
      "http://localhost:3000/login",
    );
  });

  it.each(["login", "//evil.example/login", "/\\evil.example", "https://evil.example/"])(
    "refuses %s, which could leave the site",
    (path) => {
      expect(() => absoluteRedirectUrl(path, requestUrl, "https://a.example")).toThrow(TypeError);
    },
  );
});
