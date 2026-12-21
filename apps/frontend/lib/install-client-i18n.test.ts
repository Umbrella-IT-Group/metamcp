// A code path that names an install-dialog key the text file does not have
// shows operators the raw key name.
import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { getTranslation, loadTranslations } from "./i18n";

const FRONTEND = path.join(__dirname, "..");

// The files that name install-dialog strings.
const SOURCES = [
  "components/install-snippet-panel.tsx",
  "components/install-client-dialog.tsx",
  "app/[locale]/(sidebar)/endpoints/endpoints-list.tsx",
];

const USED_KEYS = [
  ...new Set(
    SOURCES.flatMap((file) =>
      [
        ...readFileSync(path.join(FRONTEND, file), "utf8").matchAll(
          /inspector:installClient\.([A-Za-z0-9]+)/g,
        ),
      ].map((m) => m[1]!),
    ),
  ),
];

describe("install dialog strings", () => {
  it("finds the keys the code uses", () => {
    // A guard on the scan itself: an empty list would make the case below
    // pass without checking anything.
    expect(USED_KEYS.length).toBeGreaterThan(20);
  });

  it("resolves every key the code uses to text", async () => {
    const dictionary = await loadTranslations();
    for (const key of USED_KEYS) {
      const full = `inspector:installClient.${key}`;
      const text = getTranslation(dictionary, full);
      expect(text, full).not.toBe(full);
      expect(text.length, full).toBeGreaterThan(0);
    }
  });
});
