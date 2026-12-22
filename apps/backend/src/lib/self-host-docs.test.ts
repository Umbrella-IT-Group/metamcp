/**
 * The self-hoster documents must keep telling the truth about what an upgrade
 * needs: `UPGRADING.md` (what stops working and what to set), `example.env`
 * (every variable a deployment may have to set) and the links that make the
 * first reachable from the README and from the rule that tells a contributor to
 * add a row.
 *
 * WHY THIS IS A TEST. `UMBRELLA_FORK.md` is the full patch ledger and is far too
 * large to read as an upgrade guide, so a self-hoster had to find out from a
 * failure (every stdio server silently stopped listing tools after #251; a
 * server with a bearer token could not be saved without `M365_TOKEN_KEK`,
 * #153). A hand-kept list rots the way the ledger did unless something fails
 * when it drifts, so the rules here are mechanical and cheap:
 *  - the secret variables turbo passes through are documented in `example.env`;
 *  - `M365_TOKEN_KEK` is documented there as required for ANY server bearer
 *    token, not only the Microsoft 365 broker it is named after;
 *  - every `UPGRADING.md` row names a dated fork PR that exists in the ledger,
 *    rows stay in date order, and every `NAME=value` it tells an operator to set
 *    is a variable `example.env` documents;
 *  - the two seed rows (#251, #153) stay;
 *  - the README and AGENTS.md link the file.
 *
 * What this cannot do is notice a break nobody wrote a row for. That is what
 * the AGENTS.md rule is for: a behavior change that stops an existing install
 * working gets a row in `UPGRADING.md` in the same pull request.
 *
 * Static, no database: runs in the default suite.
 */

import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

// apps/backend/src/lib -> repository root
const ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../..",
);

/** Read a repository file, or "" when it does not exist, so a missing file
 * fails the assertion that names it instead of throwing ENOENT. */
function read(name: string): string {
  const file = path.join(ROOT, name);
  return existsSync(file) ? readFileSync(file, "utf-8") : "";
}

const exampleEnv = read("example.env");
const upgrading = read("UPGRADING.md");
const ledger = read("UMBRELLA_FORK.md");

/** True when example.env assigns `name`, live or as a commented example. */
function exampleEnvDocuments(name: string): boolean {
  return new RegExp(`^#?\\s*${name}=`, "m").test(exampleEnv);
}

interface UpgradeRow {
  since: string;
  what: string;
  action: string;
  pr: number | null;
  date: string | null;
}

/** The rows of the table in UPGRADING.md (header and separator excluded). */
function upgradeRows(): UpgradeRow[] {
  return upgrading
    .split("\n")
    .filter((line) => line.startsWith("|"))
    .filter((line) => !/^\|\s*-/.test(line) && !/^\|\s*Since\s*\|/.test(line))
    .map((line) => {
      const cells = line
        .split("|")
        .slice(1, -1)
        .map((c) => c.trim());
      const pr = /\/pull\/(\d+)\)/.exec(cells[0] ?? "");
      const date = /(\d{4}-\d{2}-\d{2})/.exec(cells[0] ?? "");
      return {
        since: cells[0] ?? "",
        what: cells[1] ?? "",
        action: cells[2] ?? "",
        pr: pr ? Number(pr[1]) : null,
        date: date ? date[1] : null,
      };
    });
}

describe("example.env documents what a deployment has to set", () => {
  it("documents every secret turbo.json passes through to the container", () => {
    const turbo = JSON.parse(
      read("turbo.json")
        .split("\n")
        .filter((line) => !/^\s*\/\//.test(line))
        .join("\n"),
    ) as { globalPassThroughEnv: string[] };
    expect(turbo.globalPassThroughEnv.length).toBeGreaterThan(0);
    const undocumented = turbo.globalPassThroughEnv.filter(
      (name) => !exampleEnvDocuments(name),
    );
    expect(undocumented).toEqual([]);
  });

  it("documents M365_TOKEN_KEK as required for any server bearer token", () => {
    expect(exampleEnvDocuments("M365_TOKEN_KEK")).toBe(true);
    // The comment block above the assignment is what an operator reads.
    const at = exampleEnv.search(/^#?\s*M365_TOKEN_KEK=/m);
    const block = at < 0 ? "" : exampleEnv.slice(Math.max(0, at - 2500), at);
    expect(block).toMatch(/bearer token/i);
    expect(block).toMatch(/32 bytes/);
    expect(block).toMatch(/openssl rand -base64 32/);
  });
});

describe("UPGRADING.md", () => {
  it("exists with the three-column table", () => {
    expect(existsSync(path.join(ROOT, "UPGRADING.md"))).toBe(true);
    expect(upgrading).toMatch(
      /^\| Since \| What stops working \| Action needed \|$/m,
    );
  });

  it("gives every row a dated fork PR that is in the patch ledger", () => {
    const rows = upgradeRows();
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) {
      expect(row.pr, `no PR link in: ${row.since}`).not.toBeNull();
      expect(row.date, `no date in: ${row.since}`).not.toBeNull();
      expect(row.what, `empty "what stops working" for #${row.pr}`).not.toBe(
        "",
      );
      expect(row.action, `empty action for #${row.pr}`).not.toBe("");
      expect(
        ledger.includes(`/pull/${row.pr})`),
        `#${row.pr} is not a row in the UMBRELLA_FORK.md patch table`,
      ).toBe(true);
    }
  });

  it("keeps rows in date order, newest last, like the ledger", () => {
    const dates = upgradeRows().map((r) => r.date ?? "");
    expect(dates).toEqual([...dates].sort());
  });

  it("keeps the stdio (#251) and server bearer token (#153) rows", () => {
    const byPr = new Map(upgradeRows().map((r) => [r.pr, r]));
    expect(byPr.has(251), "no row for #251 (stdio default-deny)").toBe(true);
    expect(byPr.has(153), "no row for #153 (encrypted bearer tokens)").toBe(
      true,
    );
    expect(byPr.get(251)?.action).toContain("ALLOW_STDIO_SERVERS=true");
    expect(byPr.get(153)?.action).toContain("M365_TOKEN_KEK");
  });

  it("only tells an operator to set variables example.env documents", () => {
    const named = new Set<string>();
    for (const row of upgradeRows()) {
      for (const m of row.action.matchAll(/`([A-Z][A-Z0-9_]+)=[^`]*`/g)) {
        named.add(m[1]);
      }
    }
    expect(named.size).toBeGreaterThan(0);
    const undocumented = [...named].filter((n) => !exampleEnvDocuments(n));
    expect(undocumented).toEqual([]);
  });
});

describe("the upgrade doc is reachable and kept current", () => {
  it("is linked from the README", () => {
    expect(read("README.md")).toContain("(UPGRADING.md)");
  });

  it("is named in the AGENTS.md rule for behavior changes", () => {
    expect(read("AGENTS.md")).toContain("UPGRADING.md");
  });

  it("keeps every build it says to stay on out of the image sweep", () => {
    const pinned = [
      ...upgrading.matchAll(
        /ghcr\.io\/umbrella-it-group\/metamcp:([0-9a-f]{40})\b/g,
      ),
    ].map((m) => m[1]);
    expect(pinned.length).toBeGreaterThan(0);
    const excluded =
      /^\s*exclude-tags:\s*(\S+)$/m
        .exec(read(".github/workflows/ghcr-cleanup.yml"))?.[1]
        .split(",") ?? [];
    expect(excluded).toContain("latest");
    expect(pinned.filter((tag) => !excluded.includes(tag))).toEqual([]);
  });
});
