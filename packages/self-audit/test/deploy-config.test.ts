/**
 * Static checks on the deployment files: Dockerfile, .dockerignore, the
 * compose "app" profile and the Fly.io configs. The runtime behaviour is
 * tested by CI's `docker` job (build, start, smoke test); these catch the
 * mistakes that still *work*, such as a stage that runs as root, a secret
 * committed into a config file, or a command that points at a file the
 * build no longer produces. Text-based on purpose: no YAML/TOML dependency.
 */
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const root = new URL("../../../", import.meta.url);
const path = (name: string): string => fileURLToPath(new URL(name, root));
// Fixed repository files named in this test, not user input.
// eslint-disable-next-line security/detect-non-literal-fs-filename
const read = (name: string): string => readFileSync(path(name), "utf8");
// eslint-disable-next-line security/detect-non-literal-fs-filename
const exists = (name: string): boolean => existsSync(path(name));

interface Stage {
  readonly name: string;
  readonly from: string;
  readonly lines: readonly string[];
}

/** Dockerfile instructions with continuation lines joined and comments dropped. */
function instructions(dockerfile: string): string[] {
  const out: string[] = [];
  let current = "";
  for (const raw of dockerfile.split("\n")) {
    const line = raw.trim();
    if (line.startsWith("#") || (line === "" && current === "")) continue;
    if (line.endsWith("\\")) {
      current += `${line.slice(0, -1)} `;
      continue;
    }
    current += line;
    if (current.trim() !== "") out.push(current.trim());
    current = "";
  }
  return out;
}

function stages(dockerfile: string): Stage[] {
  const result: { name: string; from: string; lines: string[] }[] = [];
  for (const line of instructions(dockerfile)) {
    const words = line.split(/\s+/);
    if (words[0]?.toUpperCase() === "FROM" && words[1] !== undefined) {
      const named = words.length === 4 && words[2]?.toUpperCase() === "AS";
      result.push({ name: named ? (words[3] ?? "") : "", from: words[1], lines: [] });
      continue;
    }
    result.at(-1)?.lines.push(line);
  }
  return result;
}

/** `[section]` → key → value for the flat parts of a fly.toml. */
function tomlSections(toml: string): Map<string, Map<string, string>> {
  const sections = new Map<string, Map<string, string>>([["", new Map()]]);
  let section = "";
  for (const raw of toml.split("\n")) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const header = /^\[{1,2}([^\]]+)\]{1,2}$/.exec(line);
    if (header?.[1] !== undefined) {
      section = header[1].trim();
      if (!sections.has(section)) sections.set(section, new Map());
      continue;
    }
    const pair = /^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/.exec(line);
    if (pair?.[1] !== undefined && pair[2] !== undefined) {
      sections.get(section)?.set(pair[1], pair[2].replace(/^"(.*)"$/, "$1"));
    }
  }
  return sections;
}

const SECRET_NAME = /(PASSWORD|SECRET|TOKEN|DATABASE_URL|REDIS_URL|SMTP_URL|PRIVATE_KEY)/;

const dockerfile = read("Dockerfile");
const allStages = stages(dockerfile);
const RUNTIME_TARGETS = ["api", "worker", "web"] as const;

function stage(name: string): Stage {
  const found = allStages.find((s) => s.name === name);
  if (found === undefined) throw new Error(`Dockerfile has no stage ${name}`);
  return found;
}

describe("Dockerfile", () => {
  it("has the build stage and one target per runtime image", () => {
    expect(allStages.map((s) => s.name)).toEqual(["build", "runtime", ...RUNTIME_TARGETS]);
  });

  it("uses the Node major in .nvmrc, on Debian slim", () => {
    const major = read(".nvmrc").trim();
    const arg = dockerfile.split("\n").find((line) => line.startsWith("ARG NODE_IMAGE="));
    const tag = arg?.slice("ARG NODE_IMAGE=node:".length) ?? "";
    expect(arg).toMatch(/^ARG NODE_IMAGE=node:[\d.]+-bookworm-slim$/);
    expect(tag.split(/[.-]/)[0]).toBe(major);
    expect(dockerfile).not.toMatch(/:latest\b/);
  });

  it("installs the pnpm version package.json pins", () => {
    const { packageManager } = JSON.parse(read("package.json")) as { packageManager: string };
    const version = packageManager.replace(/^pnpm@/, "");
    expect(dockerfile).toContain(`ARG PNPM_VERSION=${version}`);
  });

  it.each(RUNTIME_TARGETS)("%s runs as the unprivileged node user", (target) => {
    const users = stage(target).lines.filter((line) => /^USER\s/i.test(line));
    expect(users).toEqual(["USER node"]);
    const lines = stage(target).lines;
    const userIndex = lines.indexOf("USER node");
    const cmdIndex = lines.findIndex((line) => line.startsWith("CMD "));
    expect(userIndex).toBeGreaterThanOrEqual(0);
    expect(cmdIndex).toBeGreaterThan(userIndex);
  });

  it.each(RUNTIME_TARGETS)("%s starts with an exec-form CMD (signals reach node)", (target) => {
    const cmd = stage(target).lines.find((line) => line.startsWith("CMD "));
    expect(cmd).toMatch(/^CMD \["node", "[^"]+\.js"\]$/);
  });

  it("runtime stages build on `runtime`, which removes npm, corepack and yarn", () => {
    for (const target of RUNTIME_TARGETS) expect(stage(target).from).toBe("runtime");
    const removal = stage("runtime").lines.join("\n");
    for (const tool of ["npm", "corepack", "yarn"]) expect(removal).toContain(tool);
  });

  it("runtime stages copy build output only, never the repository", () => {
    for (const target of RUNTIME_TARGETS) {
      const copies = stage(target).lines.filter((line) => line.startsWith("COPY"));
      expect(copies.length, target).toBeGreaterThan(0);
      for (const copy of copies) expect(copy, target).toMatch(/^COPY --from=build /);
    }
  });

  it("the services that listen have a HEALTHCHECK", () => {
    for (const target of ["api", "web"]) {
      expect(stage(target).lines.some((line) => line.startsWith("HEALTHCHECK "))).toBe(true);
    }
  });

  it("never bakes a secret into an image", () => {
    for (const line of instructions(dockerfile)) {
      if (!/^(ENV|ARG)\s/.test(line)) continue;
      expect(line).not.toMatch(SECRET_NAME);
    }
    expect(dockerfile).not.toMatch(/^ADD\s/m);
  });

  it("fetches Prisma's schema engine at build time", () => {
    expect(stage("build").lines.join("\n")).toContain("migrate.js --prepare");
  });
});

describe(".dockerignore", () => {
  const ignore = read(".dockerignore")
    .split("\n")
    .map((line) => line.trim());

  it("keeps real configuration and VCS data out of the build context", () => {
    for (const entry of [".env", ".env.*", ".git", "**/node_modules"]) {
      expect(ignore).toContain(entry);
    }
    expect(ignore).toContain("!.env.example");
  });
});

describe("docker-compose.yml app profile", () => {
  const compose = read("docker-compose.yml");
  const services = new Map<string, string>();
  {
    const body = compose.split(/^services:\n/m)[1]?.split(/^volumes:/m)[0] ?? "";
    for (const chunk of body.split(/^(?= {2}[a-z][\w-]*:\s*$)/m)) {
      const name = /^ {2}([a-z][\w-]*):/.exec(chunk)?.[1];
      if (name !== undefined) services.set(name, chunk);
    }
  }
  const appServices = ["migrate", "api", "scheduler", "worker", "web"];

  it("defines every process, in the app profile", () => {
    for (const name of appServices) {
      expect(services.get(name), name).toMatch(/profiles: \[app\]/);
    }
    for (const name of ["postgres", "redis"]) expect(services.get(name)).not.toMatch(/profiles:/);
  });

  it("hardens every application container", () => {
    for (const name of appServices) {
      const service = services.get(name) ?? "";
      expect(service, name).toMatch(/read_only: true/);
      expect(service, name).toMatch(/cap_drop: \[ALL\]/);
      expect(service, name).toMatch(/security_opt: (\*hardened|&hardened)/);
    }
  });

  it("publishes only the dashboard, on loopback", () => {
    for (const name of ["migrate", "api", "scheduler", "worker"]) {
      expect(services.get(name), name).not.toMatch(/ports:/);
    }
    expect(services.get("web")).toMatch(/- "127\.0\.0\.1:\$\{WEB_PORT:-3000\}:3000"/);
  });

  it("starts the API only after migrations succeeded", () => {
    expect(services.get("api")).toMatch(/migrate:\n\s+condition: service_completed_successfully/);
  });
});

describe("Fly.io configs", () => {
  const api = tomlSections(read("deploy/fly/api.toml"));
  const worker = tomlSections(read("deploy/fly/worker.toml"));
  const web = tomlSections(read("deploy/fly/web.toml"));
  const configs = { api, worker, web };

  it.each(Object.entries(configs))("%s builds an existing Dockerfile target", (name, toml) => {
    expect(toml.get("build")?.get("build-target")).toBe(name);
  });

  it.each(Object.entries(configs))("%s keeps secrets out of [env]", (_name, toml) => {
    for (const key of toml.get("env")?.keys() ?? []) expect(key).not.toMatch(SECRET_NAME);
  });

  it("only the dashboard has a public service", () => {
    expect(web.has("http_service")).toBe(true);
    expect(web.get("http_service")?.get("force_https")).toBe("true");
    expect(api.has("http_service")).toBe(false);
    expect(worker.has("http_service")).toBe(false);
  });

  it("agrees on the dashboard origin and the API's private address", () => {
    const publicOrigin = web.get("env")?.get("WEB_PUBLIC_ORIGIN");
    expect(publicOrigin).toMatch(/^https:\/\//);
    expect(api.get("env")?.get("API_ALLOWED_ORIGINS")).toBe(publicOrigin);
    const apiApp = api.get("")?.get("app");
    const port = api.get("env")?.get("API_PORT");
    expect(web.get("build.args")?.get("API_INTERNAL_URL")).toBe(
      `http://${apiApp ?? ""}.internal:${port ?? ""}`,
    );
    expect(api.get("env")?.get("API_HOST")).toBe("::");
  });

  it("runs production settings", () => {
    expect(api.get("env")?.get("NODE_ENV")).toBe("production");
    expect(worker.get("env")?.get("NODE_ENV")).toBe("production");
    expect(api.get("env")?.get("AUTH_COOKIE_SECURE")).toBe("true");
    expect(worker.get("env")?.get("WORKER_ALLOW_PRIVATE_TARGETS")).toBe("false");
  });

  it("migrates in the release step", () => {
    expect(api.get("deploy")?.get("release_command")).toBe(
      "node node_modules/@header-auditor/db/dist/migrate.js",
    );
  });
});

describe("entry points named in deploy files exist in the source", () => {
  // dist/<x>.js inside an image is compiled from src/<x>.ts in that package.
  const entries: [file: string, command: string, source: string][] = [
    [
      "Dockerfile (api)",
      stage("api").lines.find((l) => l.startsWith("CMD")) ?? "",
      "apps/api/src/main.ts",
    ],
    [
      "Dockerfile (worker)",
      stage("worker").lines.find((l) => l.startsWith("CMD")) ?? "",
      "apps/worker/src/main.ts",
    ],
    ["deploy/fly/api.toml", read("deploy/fly/api.toml"), "apps/api/src/schedules/main.ts"],
    ["docker-compose.yml", read("docker-compose.yml"), "packages/db/src/migrate.ts"],
    ["Dockerfile (build)", stage("build").lines.join("\n"), "packages/db/src/migrate.ts"],
  ];

  it.each(entries)("%s → %s", (_file, _text, source) => {
    expect(exists(source), source).toBe(true);
  });

  it("the commands reference those compiled paths", () => {
    expect(stage("api").lines).toContain('CMD ["node", "dist/main.js"]');
    expect(stage("worker").lines).toContain('CMD ["node", "dist/main.js"]');
    expect(stage("web").lines).toContain('CMD ["node", "apps/web/server.js"]');
    expect(read("deploy/fly/api.toml")).toContain('scheduler = "node dist/schedules/main.js"');
    expect(read("docker-compose.yml")).toContain(
      'command: ["node", "node_modules/@header-auditor/db/dist/migrate.js"]',
    );
    expect(read("docker-compose.yml")).toContain('command: ["node", "dist/schedules/main.js"]');
  });
});
