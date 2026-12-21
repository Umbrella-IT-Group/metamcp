import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { getTranslation, loadTranslations } from "@/lib/i18n";

const FRONTEND = path.join(__dirname, "..", "..");
const INSPECTOR_DIR = "app/[locale]/(sidebar)/mcp-inspector";

// The files this change owns that look up translation keys.
const FILES = [
  `${INSPECTOR_DIR}/page.tsx`,
  `${INSPECTOR_DIR}/components/inspector.tsx`,
  `${INSPECTOR_DIR}/components/inspector-server-info.tsx`,
  `${INSPECTOR_DIR}/components/inspector-target-notice.tsx`,
  `${INSPECTOR_DIR}/components/rpc-traffic-panel.tsx`,
  "lib/inspector/inspector-target.ts",
];

const KEY_LITERAL = /["'`]((?:inspector|mcp-servers):[A-Za-z0-9_.-]+)["'`]/g;

const keysUsed = FILES.flatMap((file) => {
  const source = readFileSync(path.join(FRONTEND, file), "utf8");
  return [...source.matchAll(KEY_LITERAL)].map((match) => match[1] as string);
});

describe("translation keys used by the inspector targets and traffic log", () => {
  it("finds the keys it is meant to check", () => {
    expect(keysUsed.length).toBeGreaterThan(40);
    expect(keysUsed).toContain("inspector:inspectorTarget.endpointLabel");
    expect(keysUsed).toContain("inspector:inspectorTraffic.privacyNote");
    expect(keysUsed).toContain("inspector:inspectorServerInfo.gatewayNote");
  });

  it("every key resolves to text", async () => {
    const dictionary = await loadTranslations();
    const unresolved = [...new Set(keysUsed)].filter(
      (key) => getTranslation(dictionary, key) === key,
    );
    expect(unresolved).toEqual([]);
  });
});
