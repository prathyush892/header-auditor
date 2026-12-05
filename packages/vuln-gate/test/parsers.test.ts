import { describe, expect, it } from "vitest";

import { InputError } from "../src/errors.js";
import { PARSERS, parsePipAudit, parsePnpmAudit, parseTrivy } from "../src/parsers/index.js";
import { loadFixture } from "./helpers.js";

describe("parsePnpmAudit", () => {
  const findings = parsePnpmAudit(loadFixture("pnpm-audit.json"));

  it("emits one finding per advisory and installed version", () => {
    expect(findings).toHaveLength(4);
    expect(findings.filter((f) => f.package === "example-parser").map((f) => f.version)).toEqual([
      "2.3.0",
      "1.9.9",
    ]);
  });

  it("uses the GHSA id with CVEs as aliases and maps moderate to medium", () => {
    const minimatch = findings.find((f) => f.package === "minimatch");
    expect(minimatch).toMatchObject({
      source: "pnpm-audit",
      id: "GHSA-g3hv-75wg-m249",
      aliases: ["CVE-2026-118764"],
      severity: "medium",
      fixedIn: ">=11.0.1",
      location: ".>eslint>minimatch",
    });
  });

  it("falls back to an NPM- id and treats <0.0.0 as no fix", () => {
    const abandoned = findings.find((f) => f.package === "abandoned-lib");
    expect(abandoned).toMatchObject({ id: "NPM-1300002", severity: "critical", fixedIn: null });
  });

  it("reads a clean report as no findings", () => {
    expect(parsePnpmAudit(loadFixture("pnpm-audit-clean.json"))).toEqual([]);
  });

  it("refuses pnpm's error object instead of reading it as clean", () => {
    expect(() => parsePnpmAudit(loadFixture("pnpm-audit-error.json"))).toThrow(InputError);
  });

  it("maps an unrecognised severity to unknown", () => {
    const raw = {
      advisories: {
        "1": {
          id: 1,
          module_name: "x",
          severity: "severe",
          findings: [{ version: "1.0.0" }],
        },
      },
    };
    expect(parsePnpmAudit(raw)[0]).toMatchObject({ severity: "unknown", location: "x" });
  });
});

describe("parsePipAudit", () => {
  const findings = parsePipAudit(loadFixture("pip-audit.json"));

  it("dedupes repeated advisories and skips unaudited dependencies", () => {
    expect(findings).toHaveLength(1);
  });

  it("has no severity, so marks it unknown", () => {
    expect(findings[0]).toMatchObject({
      source: "pip-audit",
      id: "PYSEC-2021-66",
      aliases: ["GHSA-g3rq-g295-4j3m", "CVE-2020-28493"],
      package: "jinja2",
      version: "2.11.0",
      severity: "unknown",
      fixedIn: "2.11.3",
    });
  });

  it("caps long descriptions into a one-line title", () => {
    const raw = {
      dependencies: [
        { name: "p", version: "1", vulns: [{ id: "PYSEC-1", description: "x".repeat(300) }] },
      ],
    };
    const [finding] = parsePipAudit(raw);
    expect(finding?.title).toHaveLength(120);
    expect(finding?.fixedIn).toBeNull();
  });

  it("refuses something that isn't a pip-audit report", () => {
    expect(() => parsePipAudit({ vulns: [] })).toThrow(/not a pip-audit JSON report/);
  });
});

describe("parseTrivy", () => {
  const findings = parseTrivy(loadFixture("trivy.json"));

  it("flattens every result's vulnerabilities and tolerates results without any", () => {
    expect(findings.map((f) => f.id)).toEqual([
      "CVE-2026-300001",
      "CVE-2026-300002",
      "CVE-2026-300003",
    ]);
  });

  it("maps severity, fix and location", () => {
    expect(findings[0]).toMatchObject({
      source: "trivy",
      package: "libexample",
      severity: "high",
      fixedIn: "3.5.2-r0",
      location: "postgres:17-alpine (alpine 3.22.2)",
    });
    expect(findings[1]).toMatchObject({ severity: "critical", fixedIn: null });
    expect(findings[2]).toMatchObject({ severity: "low", fixedIn: null });
  });

  it("prefixes file targets inside the image with the image name", () => {
    const raw = {
      SchemaVersion: 2,
      ArtifactName: "redis:7.4-alpine",
      Results: [
        {
          Target: "usr/local/bin/gosu",
          Vulnerabilities: [
            {
              VulnerabilityID: "CVE-9",
              PkgName: "stdlib",
              Severity: "HIGH",
              FixedVersion: "1.25.4",
            },
          ],
        },
      ],
    };
    expect(parseTrivy(raw)[0]?.location).toBe("redis:7.4-alpine: usr/local/bin/gosu");
  });

  it("reads a clean image as no findings", () => {
    expect(parseTrivy(loadFixture("trivy-clean.json"))).toEqual([]);
  });

  it("refuses an unknown schema version", () => {
    expect(() => parseTrivy({ SchemaVersion: 1, Results: [] })).toThrow(/SchemaVersion/);
  });

  it("maps UNKNOWN severity to unknown", () => {
    const raw = {
      SchemaVersion: 2,
      Results: [
        {
          Target: "t",
          Vulnerabilities: [{ VulnerabilityID: "CVE-1", PkgName: "p", Severity: "UNKNOWN" }],
        },
      ],
    };
    expect(parseTrivy(raw)[0]).toMatchObject({ severity: "unknown", location: "t" });
  });
});

describe("PARSERS", () => {
  it("has a parser for every source", () => {
    expect(Object.keys(PARSERS).sort()).toEqual(["pip-audit", "pnpm-audit", "trivy"]);
  });

  it.each([null, 42, "text", []])("rejects %j", (raw) => {
    for (const parse of Object.values(PARSERS)) expect(() => parse(raw)).toThrow(InputError);
  });
});
