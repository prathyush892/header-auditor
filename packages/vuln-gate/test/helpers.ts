import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import type { VulnFinding } from "../src/finding.js";

export function fixturePath(name: string): string {
  return fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
}

export function loadFixture(name: string): unknown {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- fixture name from this test suite
  return JSON.parse(readFileSync(fixturePath(name), "utf8")) as unknown;
}

export function makeFinding(overrides: Partial<VulnFinding> = {}): VulnFinding {
  return {
    source: "pnpm-audit",
    id: "GHSA-aaaa-bbbb-cccc",
    aliases: ["CVE-2026-200001"],
    package: "example-parser",
    version: "2.3.0",
    severity: "high",
    fixedIn: ">=2.4.1",
    title: "example",
    location: "apps__api>example-parser",
    url: null,
    ...overrides,
  };
}
