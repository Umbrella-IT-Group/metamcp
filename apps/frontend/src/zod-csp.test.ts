/**
 * Under `script-src 'self'` zod's `new Function` probe is reported as a policy
 * violation, so the static entry turns it off before anything builds a schema.
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

describe("zod under the pages' policy", () => {
  it("compiles no code to build and parse a schema", async () => {
    await import("./zod-csp");
    const compiled = vi.fn();
    vi.stubGlobal(
      "Function",
      new Proxy(Function, {
        construct(target, args) {
          compiled();
          return Reflect.construct(target, args) as object;
        },
      }),
    );

    z.object({ name: z.string() }).parse({ name: "x" });

    vi.unstubAllGlobals();
    expect(compiled).not.toHaveBeenCalled();
  });

  it("is imported ahead of the app", () => {
    const main = readFileSync(path.join(__dirname, "main.tsx"), "utf8");
    const at = (needle: string) => {
      const index = main.indexOf(needle);
      expect(index, needle).toBeGreaterThan(-1);
      return index;
    };

    expect(at('import "./zod-csp";')).toBeLessThan(at('from "./routes";'));
    expect(at('import "./zod-csp";')).toBeLessThan(at('from "react-dom'));
  });
});
