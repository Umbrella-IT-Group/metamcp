/**
 * Supply-chain pinning guard for the fork's build and deploy path.
 *
 * A mutable action tag or a floating base-image tag lets whoever controls (or
 * compromises) an upstream tag move new code into a build that runs with
 * packages:write and id-token:write, or shift the deployed image out from
 * under a digest nobody reviewed. So every `uses:` in .github/workflows is
 * pinned to a full 40-char commit SHA, the root Dockerfile base image is
 * pinned to a sha256 digest, and its Node comes from a digest-pinned official
 * node image at an exact version, one at or above its major's
 * CVE-2026-111497 fixed build, that every CI setup-node step, the dev images
 * and backend's @types/node agree with. No Dockerfile pipes a downloaded
 * script into a shell, pnpm is installed at the exact `packageManager`
 * version, the runner image defaults to production and holds neither a
 * package manager nor a development package, `.dockerignore` keeps
 * nested env files out of the build context, and the workflows keep ref names
 * out of shell source and registry write access out of pull-request jobs.
 * This reads those files from source and fails the moment any of them drifts
 * back to a moving reference, including in a workflow added later. Same
 * source-reading technique as the cors() call-site guard in
 * routers/cors-policy.test.ts.
 */
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

// apps/backend/src -> repo root.
const REPO_ROOT = path.resolve(import.meta.dirname, "../../..");
const WORKFLOWS_DIR = path.join(REPO_ROOT, ".github", "workflows");
const DOCKERFILE = path.join(REPO_ROOT, "Dockerfile");
const DEPENDABOT = path.join(REPO_ROOT, ".github", "dependabot.yml");
const DOCKERIGNORE = path.join(REPO_ROOT, ".dockerignore");
const ROOT_PACKAGE_JSON = path.join(REPO_ROOT, "package.json");
const PNPM_LOCK = path.join(REPO_ROOT, "pnpm-lock.yaml");

/** Directories that never hold a Dockerfile this repo owns. */
const SKIPPED_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  ".turbo",
  "dist",
  "build",
  "coverage",
]);

/**
 * Every Dockerfile in the repo (`Dockerfile`, `Dockerfile.dev`, ...), as repo-relative paths.
 * `Dockerfile.dockerignore` is the ignore list BuildKit reads beside a
 * Dockerfile (`.oss-scanner/` has one), not a Dockerfile, so it is not walked.
 */
function dockerfiles(dir = REPO_ROOT): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIPPED_DIRS.has(entry.name)) {
        found.push(...dockerfiles(path.join(dir, entry.name)));
      }
    } else if (/^Dockerfile(\.(?!dockerignore$)|$)/.test(entry.name)) {
      found.push(path.relative(REPO_ROOT, path.join(dir, entry.name)));
    }
  }
  return found.sort();
}

/** Everything under the top-level `jobs:` key, where only job names sit at two spaces of indent. */
function jobsSection(source: string): string {
  const at = source.search(/^jobs:\s*$/m);
  if (at === -1) throw new Error("no jobs: section");
  return source.slice(at);
}

/** The text of one top-level job in a workflow file (from `  name:` to the next job). */
function jobBlock(source: string, job: string): string {
  const lines = jobsSection(source).split("\n");
  const start = lines.findIndex((l) => l === `  ${job}:`);
  if (start === -1) throw new Error(`no job named ${job}`);
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    if (/^ {2}[A-Za-z0-9_-]+:\s*$/.test(lines[i])) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join("\n");
}

/** The script text of every `run:` step in a workflow file. */
function runScripts(source: string): string[] {
  const lines = source.split("\n");
  const scripts: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)(?:-\s*)?run:\s*(.*)$/);
    if (!m) continue;
    const indent = m[1].length;
    if (!/^[|>][+-]?$/.test(m[2].trim())) {
      scripts.push(m[2]);
      continue;
    }
    const body: string[] = [];
    for (
      let j = i + 1;
      j < lines.length &&
      (lines[j].trim() === "" ||
        lines[j].length - lines[j].trimStart().length > indent);
      j++
    ) {
      body.push(lines[j]);
    }
    scripts.push(body.join("\n"));
  }
  return scripts;
}

function workflowFiles(): string[] {
  return readdirSync(WORKFLOWS_DIR).filter(
    (f) => f.endsWith(".yml") || f.endsWith(".yaml"),
  );
}

/** Every `uses:` reference across the workflow files, with its raw line. */
const USES: { file: string; line: string; ref: string }[] = [];
for (const file of workflowFiles()) {
  const source = readFileSync(path.join(WORKFLOWS_DIR, file), "utf8");
  for (const line of source.split("\n")) {
    const m = line.match(/^\s*(?:-\s*)?uses:\s*(\S+)/);
    if (m) USES.push({ file, line, ref: m[1] });
  }
}

/**
 * Every version of every package in `pnpm-lock.yaml`'s `packages:` section,
 * by name. A key reads `  name@1.2.3:` or `  '@scope/name@1.2.3':`; the
 * peer-suffixed copies live under `snapshots:` and are not read.
 */
function lockedVersions(): Map<string, string[]> {
  const source = readFileSync(PNPM_LOCK, "utf8");
  const start = source.search(/^packages:\s*$/m);
  const end = source.search(/^snapshots:\s*$/m);
  if (start === -1 || end === -1) throw new Error("no packages: section");
  const found = new Map<string, string[]>();
  for (const line of source.slice(start, end).split("\n")) {
    const m = line.match(/^ {2}'?(@?[^@'\s]+)@(\d+\.\d+\.\d+[^':\s]*)'?:$/);
    if (m) found.set(m[1], [...(found.get(m[1]) ?? []), m[2]]);
  }
  return found;
}

/** One Dockerfile stage: its base, its name, and its instructions. */
type Stage = { from: string; name: string; instructions: string[] };

/** The root Dockerfile by stage, comments dropped and continuation lines joined. */
function dockerfileStages(): Stage[] {
  const stages: Stage[] = [];
  const instructions = readFileSync(DOCKERFILE, "utf8")
    .split("\n")
    .filter((l) => !l.trimStart().startsWith("#"))
    .join("\n")
    .replace(/\\\n/g, " ")
    .split("\n")
    .map((l) => l.replace(/\s+/g, " ").trim())
    .filter(Boolean);
  for (const line of instructions) {
    const m = line.match(/^FROM (\S+)(?: AS (\S+))?$/i);
    if (m) stages.push({ from: m[1], name: m[2] ?? "", instructions: [] });
    // A form this does not read must not pass as part of the stage above it.
    else if (/^FROM\b/i.test(line)) throw new Error(`unread stage: ${line}`);
    else stages.at(-1)?.instructions.push(line);
  }
  return stages;
}

function stage(name: string): Stage {
  const found = dockerfileStages().find((s) => s.name === name);
  if (!found) throw new Error(`Dockerfile has no ${name} stage`);
  return found;
}

/** The sources of every COPY in a stage, by the stage they come from ("" is the build context). */
function copySources(from: Stage): Map<string, string[]> {
  const found = new Map<string, string[]>();
  for (const line of from.instructions) {
    if (!/^(?:COPY|ADD) /i.test(line)) continue;
    const words = line.split(" ").slice(1);
    const source = words.find((w) => w.startsWith("--from="))?.slice(7) ?? "";
    const paths = words.filter((w) => !w.startsWith("--")).slice(0, -1);
    found.set(source, [...(found.get(source) ?? []), ...paths]);
  }
  return found;
}

/**
 * Every package a `--prod --no-optional` install of the given workspaces puts
 * on disk, by name: their `dependencies` in the lockfile, followed through the
 * `dependencies` of each package. Lines are read by indentation, which pnpm
 * writes the same way every time.
 */
function productionPackages(workspaces: string[]): Set<string> {
  const deps = new Map<string, string[]>();
  let owner = "";
  let inDependencies = false;
  let name = "";
  for (const line of readFileSync(PNPM_LOCK, "utf8").split("\n")) {
    const key = line.match(/^ {2}'?([^ '].*?)'?:(?: \{\})?$/);
    if (key) {
      owner = key[1];
      inDependencies = false;
      continue;
    }
    const section = line.match(/^ {4}(\w+):$/);
    if (section) {
      inDependencies = section[1] === "dependencies";
      continue;
    }
    if (!inDependencies) continue;
    // Under importers a dependency is a block with a `version:` line; under
    // snapshots it is one `name: version` line.
    const block = line.match(/^ {6}'?([^ '].*?)'?:$/);
    if (block) {
      name = block[1];
      continue;
    }
    const version =
      line.match(/^ {8}version: (.+)$/)?.[1] ??
      line.match(/^ {6}'?[^ '].*?'?: (.+)$/)?.[1];
    if (!version) continue;
    const dep = line.match(/^ {6}'?([^ '].*?)'?: /)?.[1] ?? name;
    const target = version.startsWith("link:")
      ? path.posix.join(owner, version.slice(5))
      : `${dep}@${version}`;
    deps.set(owner, [...(deps.get(owner) ?? []), target]);
  }
  const reached = new Set<string>();
  const queue = [...workspaces];
  for (let at = queue.shift(); at !== undefined; at = queue.shift()) {
    if (reached.has(at)) continue;
    reached.add(at);
    queue.push(...(deps.get(at) ?? []));
  }
  return new Set(
    [...reached]
      .map((k) => k.match(/^(@?[^@]+)@/)?.[1])
      .filter((n): n is string => n !== undefined),
  );
}

/** Whole-number comparison of `major.minor.patch` (a pre-release suffix is ignored). */
function atLeast(version: string, floor: string): boolean {
  const a = version.split("-")[0].split(".").map(Number);
  const b = floor.split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] > b[i];
  }
  return true;
}

/**
 * Locked packages that must stay at or above the release that closes a
 * published advisory. All three arrive through another package, so a root
 * `pnpm.overrides` entry is what holds them, and an override that is dropped
 * or loosened would let the next lockfile regeneration resolve the vulnerable
 * release again without any other check noticing. Two things are read: the
 * lockfile, the thing the image installs from, and the override itself,
 * because a loosened override leaves the lockfile unchanged until someone
 * regenerates it.
 */
const LOCKED_FLOORS: { name: string; floor: string; advisory: string }[] = [
  {
    name: "vite",
    floor: "7.3.8",
    advisory: "SNYK-JS-VITE-23188818 (critical, test tooling through vitest)",
  },
  {
    name: "express-rate-limit",
    floor: "8.7.2",
    advisory:
      "SNYK-JS-EXPRESSRATELIMIT-22552228 (through @modelcontextprotocol/sdk)",
  },
  {
    name: "@hono/node-server",
    floor: "2.1.3",
    advisory: "GHSA-rmxm-3fg6-px4f (through @modelcontextprotocol/sdk)",
  },
  {
    name: "semver",
    floor: "6.3.2",
    advisory: "GHSA-rfgr-cjwv-66j6 (lint tooling through eslint-plugin-react)",
  },
];

/** The root `pnpm.overrides` entries that name one package, as [key, range]. */
function rootOverridesFor(name: string): [string, string][] {
  const pkg = JSON.parse(readFileSync(ROOT_PACKAGE_JSON, "utf8")) as {
    pnpm?: { overrides?: Record<string, string> };
  };
  return Object.entries(pkg.pnpm?.overrides ?? {}).filter(
    ([key]) => key === name || key.startsWith(`${name}@`),
  );
}

/**
 * The lowest release a caret, tilde, `>=` or exact range admits, or null for
 * a range shape this guard does not read (which then fails the test, so a new
 * shape is looked at instead of passing unread).
 */
function rangeFloor(range: string): string | null {
  const m = range.trim().match(/^(?:\^|~|>=)?\s*(\d+\.\d+\.\d+)$/);
  return m ? m[1] : null;
}

describe("supply-chain pinning", () => {
  it("finds the workflow uses: references it is meant to be guarding", () => {
    // A regex that silently matched nothing would make the pin assertions
    // below pass without checking anything.
    expect(USES.length).toBeGreaterThanOrEqual(10);
  });

  it("pins every external action to a full commit SHA", () => {
    for (const { file, ref } of USES) {
      // Local composite actions (./path) carry no version to pin.
      if (ref.startsWith("./")) continue;
      const version = ref.split("@")[1];
      expect(version, `${file}: ${ref} is not @<40-hex-sha>`).toMatch(
        /^[0-9a-f]{40}$/,
      );
    }
  });

  it("gives every SHA-pinned action a trailing version comment", () => {
    for (const { file, line, ref } of USES) {
      if (ref.startsWith("./")) continue;
      expect(
        line,
        `${file}: ${ref} pinned SHA has no # version comment`,
      ).toMatch(/@[0-9a-f]{40}\s+#\s*v?\d/);
    }
  });

  it("digest-pins every external Dockerfile base image", () => {
    const dockerfile = readFileSync(DOCKERFILE, "utf8");
    // `FROM base AS ...` re-references an internal stage, not a registry
    // image; only external images need a digest.
    const stages = new Set(
      [...dockerfile.matchAll(/^FROM\s+\S+\s+AS\s+(\S+)/gim)].map((m) =>
        m[1].toLowerCase(),
      ),
    );
    const external = [...dockerfile.matchAll(/^FROM\s+(\S+)/gim)]
      .map((m) => m[1])
      .filter((img) => !stages.has(img.toLowerCase()));

    expect(external.length).toBeGreaterThanOrEqual(1);
    for (const img of external) {
      expect(img, `Dockerfile FROM ${img} is not digest-pinned`).toMatch(
        /@sha256:[0-9a-f]{64}$/,
      );
    }
  });

  it("takes Node from a digest-pinned official node image at an exact version", () => {
    const dockerfile = readFileSync(DOCKERFILE, "utf8");
    // `FROM node:24` or a bare `apt-get install nodejs` takes whatever release
    // is current at build time; the pinned form names an exact version and the
    // digest that fixes its contents.
    expect(dockerfile, "Dockerfile has no pinned official node image").toMatch(
      /^FROM node:\d+\.\d+\.\d+-[a-z0-9.-]+@sha256:[0-9a-f]{64}\s+AS\s+\S+/im,
    );
    for (const { instructions } of dockerfileStages()) {
      for (const line of instructions) {
        expect(
          line,
          "Dockerfile installs Node from a package repository",
        ).not.toMatch(/apt-get install[^&;|]*\bnode(?:js)?\b/);
      }
    }
  });

  it("finds the Dockerfiles it is meant to be guarding", () => {
    // A walk that silently matched nothing would make the Dockerfile
    // assertions below pass without checking anything.
    expect(dockerfiles()).toEqual(
      expect.arrayContaining([
        "Dockerfile",
        "Dockerfile.dev",
        ".devcontainer/Dockerfile",
        ".oss-scanner/Dockerfile",
      ]),
    );
  });

  it("never pipes a downloaded script into a shell in any Dockerfile", () => {
    // `curl ... | bash` runs whatever the URL serves at build time with the
    // build's privileges, outside the lockfile, the digest pins and review.
    const pipedToShell = /\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|da|z|k)?sh\b/;
    const shellFromSubstitution =
      /\b(?:ba|da|z|k)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b/;
    for (const rel of dockerfiles()) {
      const source = readFileSync(path.join(REPO_ROOT, rel), "utf8");
      // Join backslash continuations so a pipe on the next physical line of
      // the same RUN is still seen next to its curl; drop comment lines.
      const instructions = source
        .replace(/\\\n/g, " ")
        .split("\n")
        .filter((l) => !l.trimStart().startsWith("#"));
      for (const line of instructions) {
        expect(line, `${rel} pipes a script into a shell`).not.toMatch(
          pipedToShell,
        );
        expect(line, `${rel} runs a shell on a downloaded script`).not.toMatch(
          shellFromSubstitution,
        );
      }
    }
  });

  it("recognises a piped setup script, so the refusal above bites", () => {
    // Control for the matcher itself: the exact shapes the guard must refuse.
    const pipedToShell = /\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|da|z|k)?sh\b/;
    for (const line of [
      "RUN curl -fsSL https://example.test/setup_24.x | bash -",
      "RUN curl -fsSL https://example.test/setup.sh | sh",
      "RUN wget -qO- https://example.test/setup.sh | sudo -E bash -",
    ]) {
      expect(line).toMatch(pipedToShell);
    }
    expect("RUN apt-get update | grep -c shell-utils").not.toMatch(
      pipedToShell,
    );
  });

  it("installs pnpm at exactly the packageManager version in every Dockerfile", () => {
    // A newer pnpm than the `packageManager` field fetches the version the
    // field names, into the home directory, on every invocation, so the image
    // would depend on the network at start and not be what was built.
    const pkg = JSON.parse(readFileSync(ROOT_PACKAGE_JSON, "utf8")) as {
      packageManager?: string;
    };
    const declared = pkg.packageManager?.match(/^pnpm@(\d+\.\d+\.\d+)$/)?.[1];
    expect(
      declared,
      "package.json packageManager is not pnpm@x.y.z",
    ).toBeTruthy();
    for (const rel of dockerfiles()) {
      const source = readFileSync(path.join(REPO_ROOT, rel), "utf8");
      const installs = [...source.matchAll(/npm install -g\s+pnpm@(\S+)/g)].map(
        (m) => m[1],
      );
      expect(installs.length, `${rel} does not install pnpm`).toBeGreaterThan(
        0,
      );
      for (const version of installs) {
        expect(version, `${rel} installs pnpm@${version}`).toBe(declared);
      }
    }
  });

  it("defaults the runner image to NODE_ENV=production", () => {
    expect(
      stage("runner").instructions,
      "runner stage does not default NODE_ENV",
    ).toContain("ENV NODE_ENV=production");
    // The builder needs the development dependency set, and the production
    // install is explicit about --prod: a NODE_ENV in a build stage would
    // change what either of them installs.
    for (const { name, instructions } of dockerfileStages()) {
      if (name === "runner") continue;
      for (const line of instructions) {
        expect(line, `${name} stage sets NODE_ENV`).not.toMatch(
          /^(?:ENV|ARG) .*\bNODE_ENV\b/,
        );
      }
    }
  });

  describe("what the published image is made of", () => {
    it("ends in the runner stage, on plain Debian of the node image's release", () => {
      const stages = dockerfileStages();
      expect(stages.at(-1)?.name).toBe("runner");
      const release = stage("base").from.match(/^node:[\d.]+-(\w+)-slim@/)?.[1];
      expect(release, "node image names no Debian release").toBeTruthy();
      // The node image would bring npm, npx, corepack and yarn, and its binary
      // is linked against that release's C library.
      expect(stage("runner").from).toMatch(
        new RegExp(`^debian:${release}-slim@sha256:[0-9a-f]{64}$`),
      );
    });

    it("copies from another stage only what the gateway runs", () => {
      // Listed one by one. `COPY --from=builder /app/node_modules` is how
      // vitest, eslint and every build tool were published until 2026-12.
      const sources = copySources(stage("runner"));
      expect(Object.fromEntries(sources)).toEqual({
        base: ["/usr/local/bin/node"],
        "prod-deps": [
          "/app/node_modules",
          "/app/apps/backend",
          "/app/packages",
        ],
        builder: [
          "/app/packages/trpc/dist",
          "/app/packages/zod-types/dist",
          "/app/apps/backend/dist",
          "/app/apps/backend/drizzle",
          "/app/apps/frontend/dist",
          "/app/apps/frontend/public",
        ],
        "": ["docker-entrypoint.sh", "scripts"],
      });
    });

    it("copies between stages only, never from an unpinned image", () => {
      const names = dockerfileStages().map((s) => s.name);
      for (const s of dockerfileStages()) {
        for (const source of copySources(s).keys()) {
          if (source)
            expect(names, `${s.name} copies from it`).toContain(source);
        }
      }
    });

    it("installs three Debian packages and runs no package manager", () => {
      const runs = stage("runner").instructions.filter((l) =>
        l.startsWith("RUN "),
      );
      const installs = runs.filter((l) => /\bapt(?:-get)? .*install\b/.test(l));
      expect(installs).toEqual([
        "RUN apt-get update && apt-get install -y --no-install-recommends " +
          "ca-certificates curl postgresql-client && rm -rf /var/lib/apt/lists/*",
      ]);
      for (const line of runs) {
        // The leak check names them in order to refuse them.
        if (line.includes("*/node_modules/$name")) continue;
        expect(line).not.toMatch(/\b(?:npm|npx|pnpm|yarn|corepack|pip3?)\b/);
      }
    });

    it("installs the backend's production packages alone, from the lockfile", () => {
      const { from, instructions } = stage("prod-deps");
      // Not `FROM deps` or `FROM builder`, whose node_modules hold everything.
      expect(from).toBe("base");
      const sources = copySources(stage("prod-deps"));
      expect([...sources.keys()]).toEqual([""]);
      // apps/frontend/package.json here would install the whole frontend.
      expect(sources.get("")).toEqual([
        "package.json",
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
        "apps/backend/package.json",
        "packages/trpc/package.json",
        "packages/zod-types/package.json",
      ]);
      // --no-optional leaves out better-auth's optional peers (vitest, react).
      // --ignore-scripts: an install script could fetch past the lockfile.
      expect(instructions.filter((l) => l.startsWith("RUN "))).toEqual([
        "RUN pnpm install --prod --frozen-lockfile --no-optional --ignore-scripts",
      ]);
    });

    it("checks the finished files for build tools and package managers", () => {
      // The only place that sees what the install flags really produced: they
      // do nothing, silently, once they stop matching.
      const check = stage("runner").instructions.find((l) =>
        l.includes("*/node_modules/$name"),
      );
      expect(check, "runner stage has no leak check").toBeTruthy();
      for (const name of [
        "npm",
        "corepack",
        "pnpm",
        "yarn",
        "turbo",
        "tsup",
        "typescript",
        "eslint",
        "prettier",
        "vite",
        "vitest",
        "rollup",
        "sharp",
        "'@img/*'",
        "esbuild",
        "'@esbuild/*'",
        "tsx",
        "drizzle-kit",
        "next",
        "'@next/*'",
        "react-dom",
      ]) {
        expect(check?.split(/[ ;]+/), `leak check skips ${name}`).toContain(
          name,
        );
      }
      expect(check).toContain("exit 1");
    });

    it("has no workspace's development package among the production ones", () => {
      const production = productionPackages([
        "apps/backend",
        "packages/trpc",
        "packages/zod-types",
      ]);
      // A parser that stopped following the lockfile would pass everything.
      expect(production.size).toBeGreaterThan(100);
      for (const name of ["better-auth", "express", "pg-protocol", "wrappy"]) {
        expect(production, `did not reach ${name}`).toContain(name);
      }
      const development = new Set<string>();
      for (const dir of ["", "apps", "packages"]) {
        const at = path.join(REPO_ROOT, dir);
        const manifests = dir
          ? readdirSync(at).map((d) => path.join(at, d, "package.json"))
          : [ROOT_PACKAGE_JSON];
        for (const manifest of manifests) {
          const { devDependencies = {} } = JSON.parse(
            readFileSync(manifest, "utf8"),
          ) as { devDependencies?: Record<string, string> };
          for (const name of Object.keys(devDependencies)) {
            if (!name.startsWith("@repo/")) development.add(name);
          }
        }
      }
      expect(development).toContain("vitest");
      expect([...production].filter((n) => development.has(n))).toEqual([]);
    });
  });

  it("keeps env files out of the build context at any depth", () => {
    const lines = readFileSync(DOCKERIGNORE, "utf8")
      .split("\n")
      .map((l) => l.trim());
    expect(lines).toContain("**/.env");
    expect(lines).toContain("**/.env.*");
  });

  describe("the Node the image ships", () => {
    // Node 20 reached end of life on 2026-04-30 and carries CVE-2026-111497
    // (the Brotli decoder bundled in the binary, reachable through Express 5's
    // request-body decompression and fetch() response decoding) with no 20.x
    // fix (#284). A supported line is only acceptable at or above the build
    // that fixed it. A major missing from this table fails until someone looks
    // up its fixed build and adds it, so moving to a new major is a reviewed
    // step rather than a silent one.
    const FIXED_FLOOR_BY_MAJOR: Record<number, [number, number, number]> = {
      22: [22, 23, 4],
      24: [24, 22, 1],
      26: [26, 12, 1],
    };

    function pinnedNode(): [number, number, number] {
      const dockerfile = readFileSync(DOCKERFILE, "utf8");
      const m = dockerfile.match(/^FROM node:(\d+)\.(\d+)\.(\d+)-/im);
      if (!m) throw new Error("Dockerfile has no pinned official node image");
      return [Number(m[1]), Number(m[2]), Number(m[3])];
    }

    function atLeast(
      v: [number, number, number],
      floor: [number, number, number],
    ): boolean {
      for (let i = 0; i < 3; i++) {
        if (v[i] !== floor[i]) return v[i] > floor[i];
      }
      return true;
    }

    it("is a supported line at or above its CVE-2026-111497 fixed build", () => {
      const version = pinnedNode();
      const floor = FIXED_FLOOR_BY_MAJOR[version[0]];
      if (!floor) {
        throw new Error(
          `Dockerfile pins Node ${version.join(".")}, a major with no known fixed build (EOL or not yet reviewed)`,
        );
      }
      expect(
        atLeast(version, floor),
        `Dockerfile pins Node ${version.join(".")}, below the fixed ${floor.join(".")}`,
      ).toBe(true);
    });

    it("is the same digest-pinned node image in every Dockerfile", () => {
      // A dev image on a different Node than the gateway runs would hide a
      // runtime difference until it reached the image.
      const reference = (rel: string): string => {
        const source = readFileSync(path.join(REPO_ROOT, rel), "utf8");
        const refs = [
          ...source.matchAll(/^FROM (node:\S+@sha256:[0-9a-f]{64})\s/gim),
        ];
        expect(refs.length, `${rel} has no digest-pinned node stage`).toBe(1);
        return refs[0][1];
      };
      const pinned = reference("Dockerfile");
      for (const rel of ["Dockerfile.dev", ".devcontainer/Dockerfile"]) {
        expect(reference(rel), `${rel} uses a different node image`).toBe(
          pinned,
        );
      }
    });

    it("is the exact Node every CI setup-node step runs", () => {
      // CI exists to catch what the image would hit, so it runs the same
      // build rather than whatever the newest release of a major is that day.
      const pinned = pinnedNode().join(".");
      const versions: { file: string; version: string }[] = [];
      for (const file of workflowFiles()) {
        const source = readFileSync(path.join(WORKFLOWS_DIR, file), "utf8");
        for (const m of source.matchAll(/^\s*node-version:\s*(\S+)/gm)) {
          versions.push({ file, version: m[1].replace(/^["']|["']$/g, "") });
        }
      }
      expect(versions.length).toBeGreaterThanOrEqual(3);
      for (const { file, version } of versions) {
        expect(version, `${file}: setup-node runs Node ${version}`).toBe(
          pinned,
        );
      }
    });

    it("is the major the backend's @types/node describes", () => {
      const [major] = pinnedNode();
      const pkg = JSON.parse(
        readFileSync(path.join(REPO_ROOT, "apps/backend/package.json"), "utf8"),
      ) as { devDependencies?: Record<string, string> };
      const range = pkg.devDependencies?.["@types/node"] ?? "";
      expect(
        range,
        `apps/backend @types/node is ${range}, the image runs Node ${major}`,
      ).toMatch(new RegExp(`^\\^${major}\\.`));
    });
  });

  it("never expands a ref or event value inside a workflow run script", () => {
    // `${{ ... }}` is substituted into the script text before the shell
    // parses it, so free-form values (branch and tag names, PR titles) must
    // reach a script through `env:` and be expanded quoted.
    const forbidden =
      /\$\{\{\s*(?:github\.(?:ref_name|ref|head_ref|base_ref|event\.)|inputs\.)/;
    let scripts = 0;
    for (const file of workflowFiles()) {
      const source = readFileSync(path.join(WORKFLOWS_DIR, file), "utf8");
      for (const script of runScripts(source)) {
        scripts++;
        expect(
          script,
          `${file}: a run script substitutes a ref or event expression`,
        ).not.toMatch(forbidden);
      }
    }
    expect(scripts).toBeGreaterThanOrEqual(5);
  });

  it("passes the ref name to the tag-publisher script through env", () => {
    const source = readFileSync(
      path.join(WORKFLOWS_DIR, "docker-publish.yml"),
      "utf8",
    );
    expect(source).toMatch(
      /env:\s*\n\s+REF_NAME: \$\{\{ github\.ref_name \}\}/,
    );
    expect(source).toMatch(/"\$REF_NAME"/);
    expect(source).not.toMatch(/[^"]\$REF_NAME[^"]/);
  });

  it("does not let the tag publisher write the :latest tag", () => {
    // `:latest` is what the deploy image bump follows, and only the umbrella
    // build may write it.
    const source = readFileSync(
      path.join(WORKFLOWS_DIR, "docker-publish.yml"),
      "utf8",
    );
    const tagLines = source
      .split("\n")
      .filter((l) => l.trimStart().startsWith("type="));
    expect(tagLines.length).toBeGreaterThan(0);
    for (const line of tagLines) {
      expect(line, "docker-publish.yml tags :latest").not.toMatch(/latest/);
    }
  });

  describe("the umbrella image build", () => {
    const source = readFileSync(
      path.join(WORKFLOWS_DIR, "umbrella-build.yml"),
      "utf8",
    );

    it("builds pull requests in a job with a read-only token", () => {
      const build = jobBlock(source, "build");
      expect(build).toMatch(/if: github\.event_name == 'pull_request'/);
      expect(build).toMatch(/permissions:\s*\n\s+contents: read\s*(\n|$)/);
      for (const write of [
        "packages: write",
        "id-token: write",
        "attestations: write",
        "contents: write",
      ]) {
        expect(build, `build job holds ${write}`).not.toContain(write);
      }
      expect(build).not.toContain("docker/login-action");
      expect(build).not.toContain("attest-build-provenance");
      expect(build).toMatch(/push: false/);
    });

    it("keeps registry write access in the push-only publish job", () => {
      const publish = jobBlock(source, "publish");
      expect(publish).toMatch(/github\.event_name == 'push'/);
      expect(publish).toContain("refs/heads/umbrella");
      expect(publish).toContain("packages: write");
      expect(publish).toContain("id-token: write");
      expect(publish).toMatch(/push: true/);
      expect(publish).not.toMatch(/pull_request/);
    });

    it("has no third job that could write the registry", () => {
      const jobs = [
        ...jobsSection(source).matchAll(/^ {2}([A-Za-z0-9_-]+):\s*$/gm),
      ].map((m) => m[1]);
      expect(jobs).toEqual(["build", "publish"]);
    });
  });

  it("watches the docker ecosystem in dependabot so digests get bump PRs", () => {
    const dependabot = readFileSync(DEPENDABOT, "utf8");
    expect(dependabot).toMatch(/package-ecosystem:\s*"docker"/);
  });

  // The gateway serves its own pages. better-auth lists the web framework the
  // pages used to run on as an optional peer, so without the root override
  // pnpm locks it again, and its image library with it.
  it("keeps the old web framework and its image library out of the lockfile", () => {
    const locked = [...lockedVersions().keys()];
    expect(locked).toContain("better-auth");
    expect(
      locked.filter((name) => /^(next|sharp|@next\/.*|@img\/.*)$/.test(name)),
    ).toEqual([]);
  });

  describe("locked dependency floors", () => {
    const locked = lockedVersions();

    it("finds the lockfile packages it is meant to be guarding", () => {
      // A key pattern that matched nothing would make every floor below pass
      // on an empty list.
      expect(locked.size).toBeGreaterThan(500);
      for (const { name } of LOCKED_FLOORS) {
        expect(locked.get(name)?.length ?? 0, name).toBeGreaterThan(0);
      }
    });

    it("compares versions numerically, not as text", () => {
      expect(atLeast("7.3.10", "7.3.8")).toBe(true);
      expect(atLeast("7.3.7", "7.3.8")).toBe(false);
      expect(atLeast("8.0.0", "7.9.9")).toBe(true);
      expect(atLeast("1.19.19", "2.1.3")).toBe(false);
    });

    it.each(LOCKED_FLOORS)(
      "locks no $name below $floor ($advisory)",
      ({ name, floor }) => {
        const below = (locked.get(name) ?? []).filter(
          (v) => !atLeast(v, floor),
        );
        expect(below).toEqual([]);
      },
    );

    it("reads the lowest release an override range admits", () => {
      expect(rangeFloor("^7.3.8")).toBe("7.3.8");
      expect(rangeFloor("~3.1.8")).toBe("3.1.8");
      expect(rangeFloor(">=2.1.3")).toBe("2.1.3");
      expect(rangeFloor("8.7.2")).toBe("8.7.2");
      expect(rangeFloor("*")).toBeNull();
      expect(rangeFloor(">=7.0.0 <7.3.8")).toBeNull();
    });

    it.each(LOCKED_FLOORS)(
      "holds $name at $floor or above in the root override",
      ({ name, floor }) => {
        const held = rootOverridesFor(name);
        expect(held.length, `no pnpm.overrides entry for ${name}`).toBe(1);
        for (const [key, range] of held) {
          const lowest = rangeFloor(range);
          expect(
            lowest,
            `${key}: ${range} is not a range this guard reads`,
          ).not.toBeNull();
          expect(
            atLeast(lowest ?? "0.0.0", floor),
            `${key}: ${range} admits a release below ${floor}`,
          ).toBe(true);
        }
      },
    );
  });
});
