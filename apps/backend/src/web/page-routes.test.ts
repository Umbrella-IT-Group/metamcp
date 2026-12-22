/** The page list the server and the web app share (@repo/zod-types). */
import { classifyPage } from "@repo/zod-types";
import { describe, expect, it } from "vitest";

describe("classifyPage", () => {
  it.each([
    ["/", "/en"],
    ["/login", "/en/login"],
    ["/namespaces/a.b", "/en/namespaces/a.b"],
    ["/consent", "/en/consent"],
  ])("sends %s to %s", (from, to) => {
    expect(classifyPage(from)).toEqual({ kind: "add-locale", to });
  });

  it.each(["/en/login", "/en/register", "/en/cors-error"])(
    "%s needs no session",
    (path) => {
      expect(classifyPage(path)).toMatchObject({ kind: "public" });
    },
  );

  it.each([
    "/en",
    "/en/mcp-servers",
    "/en/namespaces",
    "/en/endpoints",
    "/en/api-keys",
    "/en/oauth-clients",
    "/en/settings",
    "/en/access",
    "/en/access-groups",
    "/en/live-logs",
    "/en/consent",
  ])("%s needs a session", (path) => {
    expect(classifyPage(path)).toMatchObject({ kind: "protected" });
  });

  it("reads the record id from a detail page", () => {
    expect(classifyPage("/en/mcp-servers/1234")).toEqual({
      kind: "protected",
      bare: "/mcp-servers/1234",
      route: "/mcp-servers/:uuid",
      params: { uuid: "1234" },
    });
  });

  it("knows the OAuth callback", () => {
    expect(classifyPage("/fe-oauth/callback")).toEqual({ kind: "callback" });
  });

  it.each([
    "/en/nope",
    "/en/mcp-servers/a/b",
    "/en/mcp-servers/.",
    "/en/mcp-servers/..",
    "/en/mcp-servers/.%2E",
  ])("%s is under the language segment and no page", (path) => {
    expect(classifyPage(path)).toEqual({ kind: "unknown" });
  });

  it.each(["/nope", "/english", "/en-GB/login", "/fe-oauth/callback/x"])(
    "%s is not the app's",
    (path) => {
      expect(classifyPage(path)).toBeNull();
    },
  );
});
