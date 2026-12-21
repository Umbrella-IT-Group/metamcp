/**
 * The middleware bypass set is expressed twice: once as the config.matcher
 * literal Next uses to decide whether to invoke the middleware at all, and once
 * as shouldBypassMiddleware, the in-body early return. They must agree, or a
 * path slips through one gate and is caught by the other. The bug these guard
 * against: bare-prefix matching (`startsWith("/oauth")`) swallowed the fork's
 * /oauth-clients admin page because its route shares the "/oauth" prefix of the
 * bypassed backend routes, so the locale redirect never ran and the page 404'd.
 * The second test compiles the ACTUAL matcher literal and asserts it and
 * shouldBypassMiddleware decide the same table, so the two can never drift.
 */

import { readdirSync } from "node:fs";
import path from "node:path";

import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The middleware asks the backend whether the cookie holds a session. Stand in
// for that one network call so the real middleware body can run.
const session = vi.hoisted(() => ({ value: null as unknown, calls: 0 }));
vi.mock("@better-fetch/fetch", () => ({
  betterFetch: async () => {
    session.calls += 1;
    return { data: session.value };
  },
}));

import { config, middleware } from "../middleware";
import {
  CSP_ONLY_PREFIXES,
  MIDDLEWARE_BYPASS_PREFIXES,
  shouldBypassMiddleware,
  STATIC_ASSET_FILES,
  STATIC_ASSET_PREFIXES,
} from "./middleware-bypass";

// [pathname, expected shouldBypassMiddleware result]. A bypassed path is one the
// middleware must NOT run on (framework internals, backend routes, static
// files); everything else is a localized page the middleware must process.
const TABLE: ReadonlyArray<readonly [string, boolean]> = [
  // The defect: a page whose route shares a prefix with a bypassed backend
  // route must still route through the middleware (locale redirect + auth).
  ["/oauth-clients", false],
  ["/en/oauth-clients", false],
  // The backend OAuth routes the prefix exists for: must stay bypassed.
  ["/oauth", true],
  ["/oauth/authorize", true],
  ["/oauth/token", true],
  // The Inspector's OAuth callback is a page: it runs the middleware (which
  // gives it the CSP) but is neither locale-redirected nor sign-in gated, see
  // the middleware body tests below.
  ["/fe-oauth/callback", false],
  ["/fe-oauth", false],
  // Other real sidebar pages that must not be swallowed by a shared prefix.
  ["/api-keys", false],
  ["/en/api-keys", false],
  ["/mcp-servers", false],
  ["/access-groups", false],
  // A former rewrite prefix with no backend route behind it: it is an ordinary
  // page path now, so the middleware runs (locale redirect, then auth).
  ["/service", false],
  ["/service/search", false],
  ["/service/anything", false],
  // Backend / framework / rewrite routes: bypassed.
  ["/api/auth/get-session", true],
  ["/trpc/frontend/example", true],
  ["/mcp-proxy/server", true],
  ["/metamcp/x/mcp", true],
  ["/.well-known/oauth-authorization-server", true],
  ["/m365/enroll", true],
  ["/health", true],
  ["/health/upstream", true],
  ["/_next/static/chunk", true],
  // Static assets: an allowlist of real files, not "any path with a dot".
  ["/favicon.ico", true],
  ["/icon.png", true],
  ["/umbrella-bug.png", true],
  ["/globe.svg", true],
  ["/locales/en/common.json", true],
  ["/branding/logo.png", true],
  // The defect: a PAGE whose last segment contains a dot is not a static file,
  // so it must run the middleware (CSP, locale redirect, sign-in gate).
  ["/en/mcp-servers/a.b", false],
  ["/en/namespaces/a.b", false],
  ["/en/mcp-servers/a.b/edit", false],
  ["/mcp-servers/a.b", false],
  ["/en/login.x", false],
  // A dot in a name that is not on the list is not an asset either.
  ["/other.png", false],
  ["/favicon.ico.html", false],
  ["/en/favicon.ico", false],
  ["/locales.js", false],
  ["/x.js", false],
  // The root is deliberately NOT bypassed: the middleware routes it to login or
  // the dashboard by session state, it is not a static/backend path.
  ["/", false],
];

describe("shouldBypassMiddleware", () => {
  it.each(TABLE)("%s -> bypass=%s", (pathname, expected) => {
    expect(shouldBypassMiddleware(pathname)).toBe(expected);
  });

  it("matches each bypass prefix on a segment boundary, not a bare prefix", () => {
    for (const prefix of MIDDLEWARE_BYPASS_PREFIXES) {
      // The prefix itself and any sub-path under it are bypassed.
      expect(shouldBypassMiddleware(prefix)).toBe(true);
      expect(shouldBypassMiddleware(prefix + "/sub")).toBe(true);
      // A DIFFERENT segment that merely starts with the prefix word is NOT
      // bypassed.
      expect(shouldBypassMiddleware(prefix + "-clients")).toBe(false);
    }
    for (const prefix of STATIC_ASSET_PREFIXES) {
      expect(shouldBypassMiddleware(prefix + "/sub/file.json")).toBe(true);
      expect(shouldBypassMiddleware(prefix + "-clients")).toBe(false);
    }
  });

  it("names every top-level file in public/, so a new asset is not redirected", () => {
    const publicDir = path.join(__dirname, "..", "public");
    const files = readdirSync(publicDir, { withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => "/" + entry.name);
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      expect(STATIC_ASSET_FILES, file).toContain(file);
      expect(shouldBypassMiddleware(file), file).toBe(true);
    }
    // The directories under public/ must be named too.
    const dirs = readdirSync(publicDir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => "/" + entry.name);
    for (const dir of dirs) {
      expect(STATIC_ASSET_PREFIXES, dir).toContain(dir);
    }
  });

  it("lists no file that is not on disk (the app-directory metadata files aside)", () => {
    const publicDir = path.join(__dirname, "..", "public");
    const appDir = path.join(__dirname, "..", "app");
    const onDisk = new Set([
      ...readdirSync(publicDir).map((name) => "/" + name),
      ...readdirSync(appDir).map((name) => "/" + name),
    ]);
    for (const file of STATIC_ASSET_FILES) {
      expect(onDisk.has(file), file).toBe(true);
    }
  });

  it("matches each CSP-only prefix on a segment boundary", () => {
    for (const prefix of CSP_ONLY_PREFIXES) {
      expect(shouldBypassMiddleware(prefix + "/sub")).toBe(false);
      expect(shouldBypassMiddleware(prefix + "-clients")).toBe(false);
    }
  });
});

describe("config.matcher agrees with shouldBypassMiddleware", () => {
  // Next invokes the middleware only when the matcher MATCHES the path, so a
  // matched path is one that is NOT bypassed. Compile the literal Next actually
  // ships and hold it to the same table as the function.
  const matcher = config.matcher[0];
  const matcherRegex = new RegExp("^" + matcher + "$");

  it("is a single literal string (Next requires a static matcher)", () => {
    expect(Array.isArray(config.matcher)).toBe(true);
    expect(config.matcher).toHaveLength(1);
    expect(typeof matcher).toBe("string");
  });

  it.each(TABLE)(
    "%s: matcher match === not bypassed (%s)",
    (pathname, expectedBypass) => {
      const matcherRuns = matcherRegex.test(pathname);
      expect(matcherRuns).toBe(!expectedBypass);
      // And the function's own answer is consistent with the matcher's.
      expect(shouldBypassMiddleware(pathname)).toBe(!matcherRuns);
    },
  );
});

describe("the middleware body", () => {
  const run = (url: string, cookie = "") =>
    middleware(
      new NextRequest(`http://localhost:3000${url}`, {
        headers: cookie ? { cookie } : {},
      }),
    );

  const nonceOf = (csp: string | null) =>
    /'nonce-([^']+)'/.exec(csp ?? "")?.[1];

  beforeEach(() => {
    session.value = null;
    session.calls = 0;
  });

  it.each(["/en/mcp-servers/a.b", "/en/namespaces/a.b"])(
    "gives the page %s a nonce policy once signed in, and does not skip it",
    async (url) => {
      session.value = { user: { id: "u1" } };
      const response = await run(url, "better-auth.session_token=x");

      expect(session.calls).toBe(1);
      const csp = response.headers.get("content-security-policy");
      expect(csp).toContain("script-src 'self' 'nonce-");
      const scriptSrc = (csp ?? "")
        .split(";")
        .map((d) => d.trim())
        .find((d) => d.startsWith("script-src"));
      expect(scriptSrc).not.toContain("unsafe-inline");
      // The same nonce is on the request headers the renderer reads.
      expect(response.headers.get("x-middleware-request-x-nonce")).toBe(
        nonceOf(csp),
      );
    },
  );

  const connectSrcOf = (csp: string | null) =>
    (csp ?? "")
      .split(";")
      .map((d) => d.trim())
      .find((d) => d.startsWith("connect-src"));

  it.each([
    "/en/mcp-servers",
    "/en/mcp-servers/93e10dc7-5e71-4c55-b198-011c577fd84e",
    "/en/mcp-inspector",
  ])(
    "lets the Inspector page %s reach an upstream authorization server",
    async (url) => {
      session.value = { user: { id: "u1" } };
      const csp = (await run(url, "better-auth.session_token=x")).headers.get(
        "content-security-policy",
      );

      expect(connectSrcOf(csp)).toBe("connect-src 'self' https:");
      // Only connect-src widens; script-src stays nonce-only.
      expect(csp).toContain("script-src 'self' 'nonce-");
      expect(csp).toContain("form-action 'self'");
    },
  );

  it.each(["/en/namespaces/abc", "/en/settings", "/en/mcp-servers-old"])(
    "keeps connect-src 'self' on the non-Inspector page %s",
    async (url) => {
      session.value = { user: { id: "u1" } };
      const csp = (await run(url, "better-auth.session_token=x")).headers.get(
        "content-security-policy",
      );

      expect(connectSrcOf(csp)).toBe("connect-src 'self'");
    },
  );

  it("sends a signed-out visitor to a dotted page to login, like any page", async () => {
    const response = await run("/en/mcp-servers/a.b");
    expect(session.calls).toBe(1);
    expect(response.status).toBe(307);
    const location = new URL(response.headers.get("location") ?? "");
    expect(location.pathname).toBe("/en/login");
    expect(location.searchParams.get("callbackUrl")).toBe("/mcp-servers/a.b");
  });

  it("serves /fe-oauth/callback with a nonce policy, no locale redirect and no session check", async () => {
    const response = await run("/fe-oauth/callback?code=abc&state=s");

    expect(response.status).toBe(200);
    expect(response.headers.get("location")).toBeNull();
    expect(session.calls).toBe(0);
    const csp = response.headers.get("content-security-policy");
    const nonce = nonceOf(csp);
    expect(nonce).toBeTruthy();
    expect(csp).toContain(`script-src 'self' 'nonce-${nonce}'`);
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("form-action 'self'");
    // The renderer gets the same nonce, so Next and the root layout can stamp
    // their inline scripts with it.
    expect(response.headers.get("x-middleware-request-x-nonce")).toBe(nonce);
    expect(
      response.headers.get("x-middleware-request-content-security-policy"),
    ).toBe(csp);
  });

  it("mints a different nonce for each request", async () => {
    const a = nonceOf(
      (await run("/fe-oauth/callback")).headers.get("content-security-policy"),
    );
    const b = nonceOf(
      (await run("/fe-oauth/callback")).headers.get("content-security-policy"),
    );
    expect(a).not.toBe(b);
  });

  it.each([
    "/favicon.ico",
    "/umbrella-bug.png",
    "/locales/en/common.json",
    "/oauth/token",
    "/m365/callback",
  ])("does not touch %s", async (url) => {
    const response = await run(url);
    expect(response.headers.get("content-security-policy")).toBeNull();
    expect(response.headers.get("location")).toBeNull();
    expect(session.calls).toBe(0);
  });
});
