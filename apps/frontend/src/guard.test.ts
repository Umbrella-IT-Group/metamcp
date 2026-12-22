import { describe, expect, it } from "vitest";

import { signedOutRedirect } from "./guard";

const session =
  (data: unknown, error: unknown = null) =>
  async () => ({
    data,
    error,
  });

describe("signedOutRedirect", () => {
  it("sends a signed-out visitor to sign in, keeping the query", async () => {
    expect(
      await signedOutRedirect(session(null), "/consent", "?areq=a.b"),
    ).toBe("/en/login?callbackUrl=%2Fconsent%3Fareq%3Da.b");
  });

  it("adds no question mark to a path without a query", async () => {
    expect(await signedOutRedirect(session(null), "/mcp-servers", "")).toBe(
      "/en/login?callbackUrl=%2Fmcp-servers",
    );
  });

  it("leaves a signed-in visitor where they are", async () => {
    expect(
      await signedOutRedirect(session({ user: {} }), "/settings", ""),
    ).toBeNull();
  });

  it("does not sign anyone out because the check failed", async () => {
    expect(
      await signedOutRedirect(session(null, { status: 502 }), "/settings", ""),
    ).toBeNull();
  });
});
