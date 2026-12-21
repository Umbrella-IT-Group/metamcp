import { describe, expect, it } from "vitest";

import { isInspectorPage } from "./inspector-connect-src";

const locales = ["en", "zh", "ko"] as const;

describe("isInspectorPage", () => {
  it.each([
    "/en/mcp-servers",
    "/en/mcp-servers/93e10dc7-5e71-4c55-b198-011c577fd84e",
    "/zh/mcp-servers/abc",
    "/ko/mcp-inspector",
    "/en/mcp-inspector?server=abc",
    "/mcp-servers/abc",
    "/mcp-inspector",
  ])("is true for %s", (pathname) => {
    expect(isInspectorPage(pathname.split("?")[0]!, locales)).toBe(true);
  });

  it.each([
    "/",
    "/en",
    "/en/namespaces/abc",
    "/en/consent",
    "/en/login",
    "/en/settings",
    "/en/mcp-servers-old",
    "/en/x/mcp-servers",
    "/fr/mcp-servers",
    "/fe-oauth/callback",
  ])("is false for %s", (pathname) => {
    expect(isInspectorPage(pathname, locales)).toBe(false);
  });
});
