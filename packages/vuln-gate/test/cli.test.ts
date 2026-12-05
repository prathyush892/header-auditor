import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { EXIT_BLOCKING, EXIT_OK, EXIT_USAGE, main, parseCliArgs, USAGE } from "../src/cli.js";
import { UsageError } from "../src/errors.js";
import { fixturePath } from "./helpers.js";

const NOW = new Date("2026-12-04T12:00:00Z");
const REASON = "fixture: accepted for the purpose of this test only";
const dir = mkdtempSync(join(tmpdir(), "vuln-gate-"));
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

function write(name: string, content: unknown): string {
  const path = join(dir, name);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- temp dir created by this test
  writeFileSync(path, typeof content === "string" ? content : JSON.stringify(content));
  return path;
}

async function run(argv: string[]): Promise<{ code: number; out: string[]; err: string[] }> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await main(
    argv,
    { out: (line) => out.push(line), err: (line) => err.push(line) },
    { now: () => NOW },
  );
  return { code, out, err };
}

describe("parseCliArgs", () => {
  it("collects repeated reports of each kind", () => {
    const args = parseCliArgs(["--trivy", "a.json", "--trivy", "b.json", "--pip-audit", "p.json"]);
    expect(args.reports).toEqual([
      { source: "pip-audit", path: "p.json" },
      { source: "trivy", path: "a.json" },
      { source: "trivy", path: "b.json" },
    ]);
    expect(args.failOn).toBe("high");
  });

  it.each([
    [[], /at least one report/],
    [["--trivy", "a", "--fail-on", "severe"], /--fail-on/],
    [["--trivy", "a", "extra"], /positional|Unexpected argument/i],
    [["--nope"], /Unknown option/],
    [["--trivy", " "], /must not be empty/],
  ])("rejects %j", (argv, message) => {
    expect(() => parseCliArgs(argv)).toThrow(UsageError);
    expect(() => parseCliArgs(argv)).toThrow(message);
  });

  it("accepts --fail-on in any case", () => {
    expect(parseCliArgs(["--trivy", "a", "--fail-on", "CRITICAL"]).failOn).toBe("critical");
  });
});

describe("main", () => {
  it("prints help", async () => {
    const result = await run(["--help"]);
    expect(result.code).toBe(EXIT_OK);
    expect(result.out).toEqual([USAGE]);
  });

  it("exits 2 with usage on bad arguments", async () => {
    const result = await run([]);
    expect(result.code).toBe(EXIT_USAGE);
    expect(result.err[0]).toMatch(/at least one report/);
  });

  it("passes on clean reports", async () => {
    const result = await run([
      "--pnpm-audit",
      fixturePath("pnpm-audit-clean.json"),
      "--trivy",
      fixturePath("trivy-clean.json"),
    ]);
    expect(result.code).toBe(EXIT_OK);
    expect(result.out.at(-1)).toMatch(/^vuln-gate passed: 0 blocking/);
  });

  it("passes when only below-threshold findings exist (today's real minimatch case)", async () => {
    const report = write("moderate-only.json", {
      advisories: {
        "1": {
          id: 1,
          github_advisory_id: "GHSA-g3hv-75wg-m249",
          module_name: "minimatch",
          severity: "moderate",
          patched_versions: ">=11.0.1",
          findings: [{ version: "10.2.6", paths: [".>eslint>minimatch"] }],
        },
      },
    });
    const result = await run(["--pnpm-audit", report]);
    expect(result.code).toBe(EXIT_OK);
    expect(result.out.join("\n")).toMatch(/below\s+medium\s+minimatch@10\.2\.6/);
  });

  it("fails on blocking findings across all three scanners", async () => {
    const result = await run([
      "--pnpm-audit",
      fixturePath("pnpm-audit.json"),
      "--pip-audit",
      fixturePath("pip-audit.json"),
      "--trivy",
      fixturePath("trivy.json"),
    ]);
    expect(result.code).toBe(EXIT_BLOCKING);
    const text = result.out.join("\n");
    expect(text).toMatch(/BLOCKING\s+critical\s+abandoned-lib@0\.1\.0/);
    expect(text).toMatch(/BLOCKING\s+unknown\s+jinja2@2\.11\.0\s+PYSEC-2021-66/);
    expect(text).toMatch(/BLOCKING\s+high\s+libexample@3\.5\.1-r0/);
    expect(result.out.at(-1)).toBe(
      "vuln-gate FAILED: 6 blocking, 0 accepted, 0 without a fix (ignored), 2 below high",
    );
  });

  it("applies exceptions and --ignore-unfixed, and passes once all are handled", async () => {
    const exceptions = write("exceptions.json", {
      exceptions: [
        {
          id: "GHSA-aaaa-bbbb-cccc",
          package: "example-parser",
          reason: REASON,
          expires: "2027-01-31",
        },
        { id: "CVE-2020-28493", reason: REASON, expires: "2026-12-31" },
        { id: "CVE-2026-300001", reason: REASON, expires: "2026-12-04" },
      ],
    });
    const result = await run([
      "--pnpm-audit",
      fixturePath("pnpm-audit.json"),
      "--pip-audit",
      fixturePath("pip-audit.json"),
      "--trivy",
      fixturePath("trivy.json"),
      "--exceptions",
      exceptions,
      "--ignore-unfixed",
    ]);
    expect(result.err).toEqual([]);
    expect(result.code).toBe(EXIT_OK);
    expect(result.out.at(-1)).toBe(
      "vuln-gate passed: 0 blocking, 4 accepted, 2 without a fix (ignored), 2 below high",
    );
    expect(result.out.join("\n")).toMatch(/until 2027-01-31: fixture: accepted/);
  });

  it("warns about expired and unused exceptions", async () => {
    const exceptions = write("stale.json", {
      exceptions: [
        { id: "GHSA-aaaa-bbbb-cccc", reason: REASON, expires: "2026-11-30" },
        { id: "GHSA-zzzz-zzzz-zzzz", reason: REASON, expires: "2027-01-01" },
      ],
    });
    const result = await run([
      "--pnpm-audit",
      fixturePath("pnpm-audit.json"),
      "--exceptions",
      exceptions,
    ]);
    expect(result.code).toBe(EXIT_BLOCKING);
    const text = result.out.join("\n");
    expect(text).toMatch(/exception for GHSA-aaaa-bbbb-cccc expired on 2026-11-30/);
    expect(text).toMatch(/exception for GHSA-zzzz-zzzz-zzzz matched no finding/);
  });

  it("prints JSON with --json", async () => {
    const result = await run(["--trivy", fixturePath("trivy.json"), "--json"]);
    expect(result.code).toBe(EXIT_BLOCKING);
    const parsed = JSON.parse(result.out.join("\n")) as {
      passed: boolean;
      policy: unknown;
      blocking: { id: string }[];
    };
    expect(parsed.passed).toBe(false);
    expect(parsed.policy).toEqual({ failOn: "high", ignoreUnfixed: false });
    expect(parsed.blocking.map((f) => f.id)).toEqual(["CVE-2026-300002", "CVE-2026-300001"]);
  });

  describe("fails closed (exit 2) on input it can't trust", () => {
    it.each([
      [
        "a missing report",
        () => join(dir, "missing.json"),
        /cannot read .*missing\.json \(ENOENT\)/,
      ],
      ["an empty report", () => write("empty.json", "  \n"), /is empty/],
      ["invalid JSON", () => write("broken.json", "{ nope"), /not valid JSON/],
      ["pnpm's error object", () => fixturePath("pnpm-audit-error.json"), /not a pnpm audit JSON/],
      [
        "a directory",
        () => {
          const path = join(dir, "a-dir");
          // eslint-disable-next-line security/detect-non-literal-fs-filename -- temp dir created by this test
          mkdirSync(path, { recursive: true });
          return path;
        },
        /is not a file/,
      ],
    ])("%s", async (_label, makePath, message) => {
      const result = await run(["--pnpm-audit", makePath()]);
      expect(result.code).toBe(EXIT_USAGE);
      expect(result.err.join("\n")).toMatch(message);
      expect(result.out).toEqual([]);
    });

    it("a report given to the wrong flag", async () => {
      const result = await run(["--trivy", fixturePath("pnpm-audit.json")]);
      expect(result.code).toBe(EXIT_USAGE);
      expect(result.err[0]).toMatch(/not a Trivy JSON report/);
    });

    it("an invalid exceptions file", async () => {
      const exceptions = write("bad-exceptions.json", {
        exceptions: [{ id: "GHSA-1", reason: REASON, expires: "2030-01-01" }],
      });
      const result = await run([
        "--trivy",
        fixturePath("trivy-clean.json"),
        "--exceptions",
        exceptions,
      ]);
      expect(result.code).toBe(EXIT_USAGE);
      expect(result.err[0]).toMatch(
        /bad-exceptions\.json: exception for GHSA-1 .* more than 90 days/,
      );
    });
  });
});
