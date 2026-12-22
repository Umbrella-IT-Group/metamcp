/**
 * The static build takes its own routing and settings modules by their exact
 * import path. If "@/" matched first, the framework's would be bundled and
 * every page would fail in the browser.
 */
import { existsSync } from "node:fs";
import path from "node:path";

import { CALLBACK_PAGE, PUBLIC_PAGES, SIGNED_IN_PAGES } from "@repo/zod-types";
import { describe, expect, it } from "vitest";

import config from "./vite.config";

const aliases = config.resolve!.alias as {
  find: RegExp;
  replacement: string;
}[];

function resolve(specifier: string): string {
  const alias = aliases.find(({ find }) => find.test(specifier));
  return alias ? specifier.replace(alias.find, alias.replacement) : specifier;
}

const here = (file: string) => path.join(__dirname, file);

describe("vite.config aliases", () => {
  it.each([
    ["@/lib/navigation", "lib/navigation.vite.tsx"],
    ["@/lib/runtime-config", "lib/runtime-config.vite.ts"],
  ])("swaps %s for %s", (specifier, file) => {
    expect(resolve(specifier)).toBe(here(file));
    expect(existsSync(here(file))).toBe(true);
  });

  it.each(["@/lib/env", "@/lib/navigation-state", "@/components/ui/button"])(
    "resolves %s under the app",
    (specifier) => {
      expect(resolve(specifier)).toBe(here(specifier.slice(2)));
    },
  );

  it("leaves scoped packages alone", () => {
    expect(resolve("@repo/zod-types")).toBe("@repo/zod-types");
  });
});

describe("vite.config dev proxy", () => {
  // Vite tests a key that starts with "^" against the URL as it arrived.
  const patterns = Object.keys(config.server!.proxy!).map((k) => new RegExp(k));
  const proxied = (url: string) => patterns.some((p) => p.test(url));

  it.each([
    "/health",
    "/health?x=1",
    "/health/upstream",
    "/trpc/frontend/config.getAuthProviders?batch=1",
    "/mcp-proxy/server/mcp",
    "/metamcp/name/mcp",
    "/oauth/authorize?client_id=x",
    "/.well-known/oauth-authorization-server",
    "/m365/enroll",
    "/api/auth/get-session",
    "/api/auth?x=1",
  ])("sends %s to the backend", (url) => {
    expect(proxied(url)).toBe(true);
  });

  it("keeps every page for itself", () => {
    const pages = [...PUBLIC_PAGES, ...SIGNED_IN_PAGES]
      .flatMap((page) => [page, `/en${page === "/" ? "" : page}`])
      .concat(CALLBACK_PAGE, "/oauth-clients?x=1", "/api/authx");

    expect(pages.filter(proxied)).toEqual([]);
  });
});
