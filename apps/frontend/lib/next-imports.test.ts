/**
 * Pages, components and hooks reach the framework through two modules of ours,
 * so replacing it touches those and nothing else. A stray import would still
 * compile and only fail in the browser.
 */
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

const FRONTEND = path.join(__dirname, "..");

const MAY_IMPORT_NEXT = [
  "app/layout.tsx", // the framework's document shell: title, fonts, env script
  "lib/navigation.tsx",
  "lib/runtime-config.ts",
];

const sources = ["app", "components", "hooks", "lib", "src"]
  .flatMap((dir) =>
    readdirSync(path.join(FRONTEND, dir), {
      recursive: true,
      encoding: "utf8",
    }).map((file) => `${dir}/${file.split(path.sep).join("/")}`),
  )
  .filter((file) => /\.tsx?$/.test(file) && !/\.test\.tsx?$/.test(file))
  .sort();

const imports = sources.flatMap((file) =>
  [
    ...readFileSync(path.join(FRONTEND, file), "utf8").matchAll(
      /(?:\bfrom|\bimport)\s*\(?\s*["']([^"']+)["']/g,
    ),
  ].map((match) => ({ file, specifier: match[1]! })),
);

describe("the frontend's imports", () => {
  it("take Next only in the files listed here", () => {
    const found = imports
      .filter(({ specifier }) =>
        /^(next($|\/)|next-runtime-env$)/.test(specifier),
      )
      .map(({ file }) => file);

    expect([...new Set(found)]).toEqual(MAY_IMPORT_NEXT);
  });

  // A build swaps these modules by their exact specifier, which a relative
  // path would not match.
  it("name our two modules by their @/ path", () => {
    const relative = imports.filter(
      ({ file, specifier }) =>
        specifier.startsWith(".") &&
        /^lib\/(navigation|runtime-config)$/.test(
          path.posix.join(path.posix.dirname(file), specifier),
        ),
    );

    expect(relative).toEqual([]);
  });
});
