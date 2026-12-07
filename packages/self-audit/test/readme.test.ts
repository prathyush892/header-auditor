/**
 * Docs that can't drift: every relative link and image in the top-level
 * Markdown files points at something that exists, the README keeps the
 * sections a reader (or an interviewer) looks for, and its project layout and
 * architecture diagram name every workspace package that actually exists.
 * Text-based on purpose: no Markdown parser dependency.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const root = new URL("../../../", import.meta.url);
const path = (name: string): string => fileURLToPath(new URL(name, root));
// Fixed repository files named in this test, not user input.
// eslint-disable-next-line security/detect-non-literal-fs-filename
const read = (name: string): string => readFileSync(path(name), "utf8");
// eslint-disable-next-line security/detect-non-literal-fs-filename
const exists = (name: string): boolean => existsSync(path(name));
// eslint-disable-next-line security/detect-non-literal-fs-filename
const list = (name: string): string[] => readdirSync(path(name));
// eslint-disable-next-line security/detect-non-literal-fs-filename
const stat = (name: string) => statSync(path(name));
const dirs = (name: string): string[] =>
  list(name).filter((entry) => stat(`${name}/${entry}`).isDirectory());

const DOCS = ["README.md", "SECURITY.md", "ROADMAP.md", "docs/deploy.md"] as const;

/** Markdown outside fenced code blocks (links inside code aren't links). */
function prose(markdown: string): string {
  return markdown.replace(/^```[^\n]*\n[\s\S]*?^```$/gm, "");
}

/** Targets of `[text](target)` and `![alt](target)`, without the #fragment. */
function linkTargets(markdown: string): string[] {
  const targets: string[] = [];
  for (const match of prose(markdown).matchAll(/!?\[[^\]]*\]\(([^)\s]+)\)/g)) {
    const target = match[1] ?? "";
    targets.push(target);
  }
  return targets;
}

const isRelative = (target: string): boolean =>
  !/^[a-z][a-z0-9+.-]*:/i.test(target) && !target.startsWith("#");

/** The text of a `## heading` section, up to the next `## `. */
function section(markdown: string, heading: string): string {
  const start = markdown.indexOf(`\n## ${heading}\n`);
  if (start === -1) return "";
  const end = markdown.indexOf("\n## ", start + 4);
  return markdown.slice(start, end === -1 ? undefined : end);
}

/** GitHub's anchor for a heading: lowercase, punctuation dropped, spaces to dashes. */
function anchor(heading: string): string {
  return heading
    .toLowerCase()
    .replace(/[^\w\s-]/g, "")
    .replace(/\s/g, "-");
}

describe("markdown helpers", () => {
  it("find links and images but not ones inside code blocks", () => {
    const md = "See [a](a.md) and ![b](img/b.png#x).\n```\n[c](c.md)\n```\n[d](https://x.test)";
    expect(linkTargets(md)).toEqual(["a.md", "img/b.png#x", "https://x.test"]);
  });

  it("computes GitHub heading anchors", () => {
    expect(anchor("Python CLI")).toBe("python-cli");
    expect(anchor("Design decisions")).toBe("design-decisions");
  });
});

describe.each(DOCS)("%s", (file) => {
  it("has only relative links that resolve to files in the repo", () => {
    const base = file.includes("/") ? file.slice(0, file.lastIndexOf("/") + 1) : "";
    const broken = linkTargets(read(file))
      .filter(isRelative)
      .map((target) => target.split("#")[0] ?? "")
      .filter((target) => target !== "" && !exists(`${base}${target}`));
    expect(broken).toEqual([]);
  });
});

describe("README", () => {
  const readme = read("README.md");

  it.each(["Screenshots", "Architecture", "Threat model", "Design decisions", "Project layout"])(
    "has a %s section",
    (heading) => {
      expect(section(readme, heading).length).toBeGreaterThan(200);
    },
  );

  it("has a table of contents whose anchors all exist", () => {
    const headings = [...readme.matchAll(/^## (.+)$/gm)].map((m) => anchor(m[1] ?? ""));
    const anchors = [...section(readme, "Contents").matchAll(/\]\(#([^)]+)\)/g)].map((m) => m[1]);
    expect(anchors.length).toBeGreaterThan(5);
    for (const target of anchors) expect(headings).toContain(target);
  });

  it("shows the committed screenshots and GIF, each with alt text", () => {
    const images = [...prose(readme).matchAll(/!\[([^\]]*)\]\(([^)]+)\)/g)];
    const paths = images.map((m) => m[2]);
    expect(paths).toEqual(
      expect.arrayContaining([
        "docs/images/scan-flow.gif",
        "docs/images/site-history.png",
        "docs/images/scan-compare.png",
        "docs/images/scan-report.png",
      ]),
    );
    for (const image of images) expect((image[1] ?? "").length).toBeGreaterThan(10);
  });

  it("keeps the images small enough for a README", () => {
    for (const name of list("docs/images")) {
      const bytes = stat(`docs/images/${name}`).size;
      expect(bytes, name).toBeLessThan(2_000_000);
    }
  });

  it("lists every workspace package in the project layout", () => {
    const layout = section(readme, "Project layout");
    for (const group of ["apps", "packages"]) {
      for (const name of dirs(group)) expect(layout, `${group}/${name}`).toContain(`${name}/`);
    }
  });

  it("draws every runtime component in the architecture diagram", () => {
    const diagram = /```mermaid\n([\s\S]*?)```/.exec(section(readme, "Architecture"))?.[1] ?? "";
    expect(diagram).toContain("flowchart");
    for (const component of [
      "apps/web",
      "apps/api",
      "apps/worker",
      "packages/core",
      "packages/db",
      "packages/queue",
      "PostgreSQL",
      "Redis",
    ]) {
      expect(diagram, component).toContain(component);
    }
    for (const name of dirs("apps").filter((dir) => dir !== "e2e")) {
      expect(diagram, `apps/${name}`).toContain(`apps/${name}`);
    }
  });

  it("names SSRF in the threat model, the scanner's main risk", () => {
    expect(section(readme, "Threat model")).toMatch(/SSRF/);
    expect(section(readme, "Threat model")).toMatch(/DNS rebinding/);
  });
});
