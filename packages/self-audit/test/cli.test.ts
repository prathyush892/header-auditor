import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { EXIT_OK, EXIT_POLICY_FAILED, EXIT_USAGE, main, parseCliArgs } from "../src/cli.js";
import { UsageError } from "../src/targets.js";
import { freePort, startServer, type TestServer } from "./helpers/server.js";

let srv: TestServer;

beforeAll(async () => {
  srv = await startServer();
});

afterAll(async () => {
  await srv.close();
});

function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return {
    io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l) },
    out,
    err,
  };
}

describe("parseCliArgs", () => {
  it("defaults to grade A, failing checks not allowed, http grading, no wait", () => {
    expect(parseCliArgs(["http://127.0.0.1:3000/"])).toMatchObject({
      minGrade: "A",
      failOnFailedCheck: true,
      assumeHttps: false,
      waitMs: 0,
      json: false,
    });
  });

  it("reads every option", () => {
    expect(
      parseCliArgs([
        "--min-grade",
        "b",
        "--allow-failed-checks",
        "--assume-https",
        "--timeout-ms",
        "5000",
        "--wait-ms",
        "60000",
        "--json",
        "http://localhost:3000/",
      ]),
    ).toMatchObject({
      minGrade: "B",
      failOnFailedCheck: false,
      assumeHttps: true,
      timeoutMs: 5000,
      waitMs: 60000,
      json: true,
    });
  });

  it.each([
    [["--min-grade", "E", "http://127.0.0.1/"]],
    [["--timeout-ms", "abc", "http://127.0.0.1/"]],
    [["--timeout-ms", "0", "http://127.0.0.1/"]],
    [["--timeout-ms", "999999", "http://127.0.0.1/"]],
    [["--wait-ms", "-5", "http://127.0.0.1/"]],
    [["--nope", "http://127.0.0.1/"]],
    [[]],
    [["https://example.com/"]],
  ])("refuses %j", (argv) => {
    expect(() => parseCliArgs(argv)).toThrow(UsageError);
  });
});

describe("main", () => {
  it("exits 0 and prints PASS when every target meets the policy", async () => {
    const c = capture();
    expect(await main([`${srv.base}/good`, `${srv.base}/missing`], c.io)).toBe(EXIT_OK);
    expect(c.out[0]).toMatch(
      /^PASS +http:\/\/127\.0\.0\.1:\d+\/good +grade A \(100\/100\), HTTP 200$/,
    );
    expect(c.out.at(-1)).toBe("self-audit passed: 2/2 targets meet the policy");
  });

  it("exits 1 and lists the problems when one target falls short", async () => {
    const c = capture();
    expect(await main([`${srv.base}/good`, `${srv.base}/bare`], c.io)).toBe(EXIT_POLICY_FAILED);
    const text = c.out.join("\n");
    expect(text).toContain(`FAIL  ${srv.base}/bare`);
    expect(text).toContain("- grade F");
    expect(c.out.at(-1)).toBe("self-audit FAILED: 1 of 2 targets fall short");
  });

  it("can be told to grade as HTTPS", async () => {
    const c = capture();
    expect(await main(["--assume-https", `${srv.base}/no-hsts`], c.io)).toBe(EXIT_POLICY_FAILED);
    expect(c.out.join("\n")).toContain("Strict-Transport-Security: Header missing.");
  });

  it("prints machine-readable JSON with --json", async () => {
    const c = capture();
    expect(await main(["--json", `${srv.base}/good`, `${srv.base}/broken`], c.io)).toBe(
      EXIT_POLICY_FAILED,
    );
    const parsed = JSON.parse(c.out.join("\n")) as { passed: boolean; targets: unknown[] };
    expect(parsed.passed).toBe(false);
    expect(parsed.targets).toEqual([
      {
        url: `${srv.base}/good`,
        passed: true,
        grade: "A",
        score: 100,
        statusCode: 200,
        problems: [],
      },
      expect.objectContaining({ passed: false, statusCode: 500 }),
    ]);
  });

  it("exits 1 when a target can't be scanned", async () => {
    const c = capture();
    const url = `http://127.0.0.1:${String(await freePort())}/`;
    expect(await main(["--timeout-ms", "2000", url], c.io)).toBe(EXIT_POLICY_FAILED);
    expect(c.out[0]).toMatch(/^ERROR /);
  });

  it("exits 2 with usage on bad arguments, scanning nothing", async () => {
    const c = capture();
    expect(await main(["https://example.com/"], c.io)).toBe(EXIT_USAGE);
    expect(c.err[0]).toMatch(/refusing to scan example\.com/);
    expect(c.out).toEqual([]);
  });

  it("exits 2 when a target never comes up within --wait-ms", async () => {
    const c = capture();
    const code = await main(["--wait-ms", "50", "http://127.0.0.1:1/"], c.io, {
      probe: () => Promise.resolve(false),
    });
    expect(code).toBe(EXIT_USAGE);
    expect(c.err[0]).toMatch(/not answering after 50 ms: http:\/\/127\.0\.0\.1:1\//);
  });

  it("waits, then audits, when the target comes up", async () => {
    const c = capture();
    let calls = 0;
    const code = await main(["--wait-ms", "5000", `${srv.base}/good`], c.io, {
      probe: () => Promise.resolve(++calls >= 2),
    });
    expect(code).toBe(EXIT_OK);
    expect(calls).toBe(2);
  });

  it("prints help and exits 0", async () => {
    const c = capture();
    expect(await main(["--help"], c.io)).toBe(EXIT_OK);
    expect(c.out[0]).toMatch(/^Usage: header-auditor-self-audit/);
  });
});
