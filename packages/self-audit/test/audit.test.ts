import { Status, type ScanOptions } from "@header-auditor/core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { auditTarget, auditTargets, outcomePassed, type TargetOutcome } from "../src/audit.js";
import { LOOPBACK_ALLOW_LIST } from "../src/targets.js";
import { freePort, startServer, type TestServer } from "./helpers/server.js";

let srv: TestServer;

beforeAll(async () => {
  srv = await startServer();
});

afterAll(async () => {
  await srv.close();
});

function graded(outcome: TargetOutcome) {
  if (outcome.kind !== "graded") throw new Error(`expected a graded outcome, got ${outcome.error}`);
  return outcome;
}

describe("auditTarget against a local server", () => {
  it("passes a page with every recommended header", async () => {
    const outcome = graded(await auditTarget(`${srv.base}/good`));
    expect(outcome.report.grade).toBe("A");
    expect(outcome.problems).toEqual([]);
    expect(outcomePassed(outcome)).toBe(true);
  });

  it("fails a bare page and says why", async () => {
    const outcome = graded(await auditTarget(`${srv.base}/bare`));
    expect(outcome.report.grade).toBe("F");
    expect(outcome.problems[0]).toMatch(/^grade F \(\d+\/100\) is below the required A$/);
    expect(outcome.problems.some((p) => p.startsWith("Content-Security-Policy:"))).toBe(true);
  });

  it("fails a page whose grade is fine but one check fails", async () => {
    const outcome = graded(await auditTarget(`${srv.base}/a-with-fail`, { assumeHttps: true }));
    expect(outcome.report.grade).toBe("A");
    expect(outcome.report.score).toBe(90);
    expect(outcomePassed(outcome)).toBe(false);
    expect(outcome.problems).toEqual(["X-Content-Type-Options: Header missing."]);
  });

  it("fails a 500 even though its headers are perfect", async () => {
    const outcome = graded(await auditTarget(`${srv.base}/broken`));
    expect(outcome.problems).toEqual(["HTTP 500: the page itself is failing"]);
  });

  it("follows redirects and grades where they land", async () => {
    const outcome = graded(await auditTarget(`${srv.base}/to-good`));
    expect(outcome.report.url).toBe(`${srv.base}/good`);
    expect(outcomePassed(outcome)).toBe(true);
  });

  it("reports an unreachable target as an error, not a crash", async () => {
    const outcome = await auditTarget(`http://127.0.0.1:${String(await freePort())}/`, {
      timeoutMs: 2_000,
    });
    expect(outcome.kind).toBe("error");
    expect(outcomePassed(outcome)).toBe(false);
  });
});

describe("assumeHttps", () => {
  it("leaves HSTS out of the score over plain http by default", async () => {
    const outcome = graded(await auditTarget(`${srv.base}/no-hsts`));
    const hsts = outcome.report.findings.find((f) => f.check === "Strict-Transport-Security");
    expect(hsts?.status).toBe(Status.Info);
    expect(outcomePassed(outcome)).toBe(true);
  });

  it("makes a missing HSTS header count, as it will behind TLS", async () => {
    const outcome = graded(await auditTarget(`${srv.base}/no-hsts`, { assumeHttps: true }));
    expect(outcomePassed(outcome)).toBe(false);
    expect(outcome.problems).toContain("Strict-Transport-Security: Header missing.");
  });

  it("gives full marks when HSTS is there", async () => {
    const outcome = graded(await auditTarget(`${srv.base}/good`, { assumeHttps: true }));
    expect(outcome.report.score).toBe(100);
    expect(outcomePassed(outcome)).toBe(true);
  });
});

describe("scan options", () => {
  it("allows loopback addresses only, never every private range", async () => {
    let seen: ScanOptions | undefined;
    await auditTarget("http://127.0.0.1/", {
      scan: (_url, options) => {
        seen = options;
        return Promise.reject(new Error("stop"));
      },
      timeoutMs: 1234,
    });
    expect(seen?.allowAddresses).toEqual(LOOPBACK_ALLOW_LIST);
    expect(seen?.allowPrivate).toBeUndefined();
    expect(seen?.timeoutMs).toBe(1234);
    expect(seen?.maxBodyBytes).toBe(0);
  });

  it("turns a thrown error into an error outcome with its message", async () => {
    const outcome = await auditTarget("http://127.0.0.1/", {
      scan: () => Promise.reject(new Error("socket hang up")),
    });
    expect(outcome).toEqual({ kind: "error", url: "http://127.0.0.1/", error: "socket hang up" });
  });
});

describe("auditTargets", () => {
  it("audits every target in order", async () => {
    const outcomes = await auditTargets([`${srv.base}/good`, `${srv.base}/bare`]);
    expect(outcomes.map((o) => [o.url, outcomePassed(o)])).toEqual([
      [`${srv.base}/good`, true],
      [`${srv.base}/bare`, false],
    ]);
  });
});
