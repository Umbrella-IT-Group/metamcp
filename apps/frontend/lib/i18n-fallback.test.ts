import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { getTranslation, loadTranslations } from "./i18n";

const FRONTEND = path.join(__dirname, "..");

// The files whose translation keys are checked.
const FILES = [
  "app/[locale]/(sidebar)/mcp-servers/[uuid]/components/tool-management.tsx",
];

const KEY_LITERAL = /["'`]((?:mcp-servers|settings):[A-Za-z0-9_.-]+)["'`]/g;

const keysUsed = FILES.flatMap((file) => {
  const source = readFileSync(path.join(FRONTEND, file), "utf8");
  return [...source.matchAll(KEY_LITERAL)].map((match) => match[1] as string);
});

describe("translation keys used by the server page's tool list", () => {
  it("finds the keys it is meant to check", () => {
    expect(keysUsed.length).toBeGreaterThan(15);
    expect(keysUsed).toContain("mcp-servers:tools.refreshTools");
    expect(keysUsed).toContain("mcp-servers:toolListTruncated.pageCap");
  });

  it("every key resolves to text", async () => {
    const dictionary = await loadTranslations();
    const unresolved = [...new Set(keysUsed)].filter(
      (key) => getTranslation(dictionary, key) === key,
    );
    expect(unresolved).toEqual([]);
  });
});

// The reset-on-progress setting works (the SDK resets its timer on progress),
// so its label no longer says it is under development.
describe("the reset-on-progress label", () => {
  it("is not marked under development", () => {
    const settings = JSON.parse(
      readFileSync(
        path.join(FRONTEND, "public", "locales", "en", "settings.json"),
        "utf8",
      ),
    ) as Record<string, string>;
    expect(settings.mcpResetTimeoutOnProgress).toBeTypeOf("string");
    expect(settings.mcpResetTimeoutOnProgress).not.toMatch(/development/i);
  });
});
