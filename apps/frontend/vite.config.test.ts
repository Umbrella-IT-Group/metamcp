/** The development server: what it keeps, what it hands to the gateway. */
import { CALLBACK_PAGE, PUBLIC_PAGES, SIGNED_IN_PAGES } from "@repo/zod-types";
import { describe, expect, it } from "vitest";

import config, { allowedHosts, devDocument } from "./vite.config";

describe("vite.config dev server", () => {
  it("listens where the gateway does, and nowhere else instead", () => {
    expect(config.server).toMatchObject({
      host: "0.0.0.0",
      port: 12008,
      strictPort: true,
    });
  });

  it("answers to the host name of APP_URL", () => {
    expect(
      allowedHosts({ APP_URL: "https://gateway.example.test:8443/" }),
    ).toEqual(["gateway.example.test"]);
    expect(allowedHosts({})).toEqual([]);
  });

  it("writes the title and the published settings into the document", () => {
    const transform = devDocument({
      NEXT_PUBLIC_APP_URL: "https://gateway.example.test",
      NEXT_PUBLIC_BRANDING_PRODUCT_NAME: "Acme <Gateway>",
      BETTER_AUTH_SECRET: "not-for-the-browser",
    }).transformIndexHtml as (html: string) => string;

    const html = transform("<head><!--app-head--></head>");

    expect(html).toContain("<title>Acme &lt;Gateway></title>");
    const data = html.match(/id="app-config">(.*)<\/script>/)![1]!;
    expect(JSON.parse(data)).toEqual({
      NEXT_PUBLIC_APP_URL: "https://gateway.example.test",
      NEXT_PUBLIC_BRANDING_PRODUCT_NAME: "Acme <Gateway>",
    });
    expect(data).not.toContain("<");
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
