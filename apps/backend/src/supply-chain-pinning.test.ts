/**
 * Supply-chain pinning guard for the fork's build and deploy path.
 *
 * A mutable action tag or a floating base-image tag lets whoever controls (or
 * compromises) an upstream tag move new code into a build that runs with
 * packages:write and id-token:write, or shift the deployed image out from
 * under a digest nobody reviewed. So every `uses:` in .github/workflows is
 * pinned to a full 40-char commit SHA, the root Dockerfile base image is
 * pinned to a sha256 digest, and its Node install names an exact version,
 * one at or above its major's CVE-2026-111497 fixed build, that every CI
 * setup-node step, the dev images and backend's @types/node agree with.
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

  it("pins the Dockerfile Node install to an exact version", () => {
    const dockerfile = readFileSync(DOCKERFILE, "utf8");
    // Bare `apt-get install -y nodejs` takes whatever release of the major
    // is current at build time; the pinned form names the nodesource
    // version explicitly.
    expect(dockerfile, "Dockerfile installs a floating nodejs").toMatch(
      /apt-get install -y nodejs=\d+\.\d+\.\d+/,
    );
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
      const m = dockerfile.match(
        /apt-get install -y nodejs=(\d+)\.(\d+)\.(\d+)-\d+nodesource\d+/,
      );
      if (!m) throw new Error("Dockerfile has no pinned nodesource nodejs");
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

    it("adds the nodesource repository for the same major it pins", () => {
      // setup_<major>.x adds the apt source; a pin from another major would
      // fail the build, and a mismatch in the dev images would hand
      // developers a different runtime than the gateway runs.
      const [major] = pinnedNode();
      for (const rel of [
        "Dockerfile",
        "Dockerfile.dev",
        ".devcontainer/Dockerfile",
      ]) {
        const source = readFileSync(path.join(REPO_ROOT, rel), "utf8");
        const setups = [...source.matchAll(/nodesource\.com\/setup_(\d+)\.x/g)];
        expect(setups.length, `${rel} has no nodesource setup line`).toBe(1);
        expect(
          Number(setups[0][1]),
          `${rel} adds nodesource setup_${setups[0][1]}.x, the image pins Node ${major}`,
        ).toBe(major);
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

  it("watches the docker ecosystem in dependabot so digests get bump PRs", () => {
    const dependabot = readFileSync(DEPENDABOT, "utf8");
    expect(dependabot).toMatch(/package-ecosystem:\s*"docker"/);
  });
});
