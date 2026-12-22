/**
 * The theme is applied twice: by public/theme-init.js before the app loads and
 * by the provider after. They have to agree, or a reload flashes one theme and
 * settles on the other.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { runInNewContext } from "node:vm";

import { afterEach, describe, expect, it, vi } from "vitest";

import { applyTheme, storedTheme } from "./theme-provider";

const SCRIPT = readFileSync(
  path.join(__dirname, "../../public/theme-init.js"),
  "utf8",
);

/** A browser with this stored choice and this system preference. */
function browser(stored: string | null | Error, systemDark: boolean) {
  const classes = new Set<string>(["app"]);
  const root = {
    classList: {
      add: (name: string) => classes.add(name),
      remove: (...names: string[]) => names.forEach((n) => classes.delete(n)),
    },
    style: { colorScheme: "" },
  };
  const matchMedia = () => ({ matches: systemDark });
  return {
    globals: {
      localStorage: {
        getItem: (key: string) => {
          if (stored instanceof Error) throw stored;
          return key === "theme" ? stored : null;
        },
      },
      matchMedia,
      window: { matchMedia },
      document: { documentElement: root },
    },
    result: () => ({
      classes: [...classes].sort(),
      colorScheme: root.style.colorScheme,
    }),
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe.each([true, false])("with a dark system: %s", (systemDark) => {
  const system = systemDark ? "dark" : "light";

  it.each([
    [null, system],
    ["system", system],
    ["something else", system],
    ["light", "light"],
    ["dark", "dark"],
  ])("a stored %j gives %s, before and after load", (stored, theme) => {
    const expected = { classes: ["app", theme], colorScheme: theme };

    const before = browser(stored, systemDark);
    runInNewContext(SCRIPT, before.globals);
    expect(before.result()).toEqual(expected);

    const after = browser(stored, systemDark);
    for (const [name, value] of Object.entries(after.globals)) {
      vi.stubGlobal(name, value);
    }
    applyTheme(storedTheme());
    expect(after.result()).toEqual(expected);
  });
});

describe("with storage switched off", () => {
  it("leaves the page to the app, which follows the system", () => {
    const off = browser(new Error("denied"), true);

    expect(() => runInNewContext(SCRIPT, off.globals)).not.toThrow();
    expect(off.result().classes).toEqual(["app"]);

    vi.stubGlobal("localStorage", off.globals.localStorage);
    expect(storedTheme()).toBe("system");
  });
});
