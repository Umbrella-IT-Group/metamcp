/**
 * The web app as this process serves it: which paths are pages, what each
 * answer carries, and that every other request passes through untouched. Run
 * over a real socket, with the request path sent exactly as written.
 */
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { brotliDecompressSync, gunzipSync } from "node:zlib";

import express from "express";
import helmet from "helmet";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { normalisePath } from "@/lib/front-door";

import { createWebRouter } from "./index";
import { ROOT_FILES } from "./static";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const ROOT = mkdtempSync(path.join(os.tmpdir(), "web-router-"));
// A hidden directory above the app, as in a worktree under a dot folder.
const FRONTEND = path.join(ROOT, ".hidden", "frontend");
const SCRIPT = `console.log(${JSON.stringify("asset ".repeat(500))});`;
const TEMPLATE =
  '<!doctype html><html><head><meta charset="utf-8">\n<!--app-head-->\n</head><body><div id="root"></div></body></html>';

function file(relative: string, content: string) {
  const target = path.join(FRONTEND, relative);
  mkdirSync(path.dirname(target), { recursive: true });
  writeFileSync(target, content);
}

file("dist/index.html", TEMPLATE);
file("dist/assets/index-abc123.js", SCRIPT);
file("dist/assets/index-abc123.css", "body{color:red}");
file("public/umbrella-bug.png", "png-bytes");
file("public/locales/en/common.json", '{"loading":"Loading..."}');
file("public/branding/logo.png", "mounted-logo");
file("public/favicon.ico", "ico-bytes");
file("public/icon.png", "icon-bytes");
file("public/theme-init.js", "theme-script");
file("secret.txt", "outside public");

const sessions = vi.fn(async (cookie: string | undefined) =>
  Boolean(cookie?.includes("session=good")),
);

const ENV = {
  NODE_ENV: "production",
  NEXT_PUBLIC_APP_URL: "https://gateway.example.test",
  BETTER_AUTH_SECRET: "not-for-the-browser",
};

let server: http.Server;
let port: number;

function start(env: NodeJS.ProcessEnv) {
  const app = express();
  app.set("case sensitive routing", true);
  app.use(normalisePath);
  app.use(
    createWebRouter({ frontendDir: FRONTEND, hasSession: sessions, env }),
  );
  // What follows in the gateway: helmet and the backend's own routes.
  app.use(helmet());
  app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });
  app.get("/oauth/authorize", (_req, res) => {
    res.send("authorize");
  });
  return new Promise<http.Server>((resolve) => {
    const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
  });
}

beforeAll(async () => {
  server = await start(ENV);
  port = (server.address() as AddressInfo).port;
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
  rmSync(ROOT, { recursive: true, force: true });
});

interface Answer {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

function get(
  target: string,
  {
    method = "GET",
    headers = {},
    on = port,
  }: {
    method?: string;
    headers?: Record<string, string>;
    on?: number;
  } = {},
): Promise<Answer> {
  return new Promise((resolve, reject) => {
    http
      .request(
        { host: "127.0.0.1", port: on, path: target, method, headers },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (chunk: Buffer) => chunks.push(chunk));
          res.on("end", () =>
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks),
            }),
          );
        },
      )
      .on("error", reject)
      .end();
  });
}

const signedIn = { headers: { cookie: "session=good" } };

const BASE_HEADERS = {
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "strict-transport-security": "max-age=63072000; includeSubDomains",
};

const areq = `${Buffer.from(
  JSON.stringify({ redirect_uri: "https://client.example.test/cb" }),
).toString("base64url")}.00`;

const directive = (answer: Answer, name: string) =>
  String(answer.headers["content-security-policy"])
    .split("; ")
    .find((part) => part.startsWith(`${name} `));

describe("documents", () => {
  it("sends a public page with every header and no validator", async () => {
    const answer = await get("/en/login");

    expect(answer.status).toBe(200);
    expect(answer.headers).toMatchObject({
      ...BASE_HEADERS,
      "content-type": "text/html; charset=utf-8",
      "cache-control":
        "private, no-cache, no-store, max-age=0, must-revalidate",
      "content-length": String(answer.body.length),
    });
    expect(answer.headers.etag).toBeUndefined();
    expect(directive(answer, "script-src")).toBe("script-src 'self'");
    expect(directive(answer, "form-action")).toBe("form-action 'self'");
    expect(directive(answer, "connect-src")).toBe("connect-src 'self'");
    expect(answer.body.toString()).toContain('<div id="root">');
  });

  it("answers HEAD with the same headers and no body", async () => {
    const full = await get("/en/login");
    const head = await get("/en/login", { method: "HEAD" });

    expect(head.status).toBe(200);
    expect(head.body).toHaveLength(0);
    expect(head.headers["content-length"]).toBe(String(full.body.length));
    expect(head.headers["content-security-policy"]).toBe(
      full.headers["content-security-policy"],
    );
  });

  it.each([
    ["/", "/en"],
    ["/login", "/en/login"],
    ["/oauth-clients", "/en/oauth-clients"],
    ["/mcp-servers/abc?tab=tools", "/en/mcp-servers/abc?tab=tools"],
  ])("adds the language segment to %s", async (from, to) => {
    sessions.mockClear();

    const answer = await get(from);

    expect(answer.status).toBe(307);
    expect(answer.headers.location).toBe(to);
    expect(answer.headers).toMatchObject(BASE_HEADERS);
    expect(sessions).not.toHaveBeenCalled();
  });

  it("sends a visitor without a session to sign in, keeping the query", async () => {
    const answer = await get("/en/mcp-servers?x=1&y=%20z");

    expect(answer.status).toBe(307);
    expect(answer.headers.location).toBe(
      "/en/login?callbackUrl=%2Fmcp-servers%3Fx%3D1%26y%3D%2Bz",
    );
    expect(answer.headers).toMatchObject(BASE_HEADERS);
    expect(answer.headers["content-security-policy"]).toBeUndefined();
  });

  it("keeps a consent request through sign-in", async () => {
    const answer = await get(`/en/consent?areq=${areq}`);

    expect(answer.headers.location).toBe(
      `/en/login?${new URLSearchParams({ callbackUrl: `/consent?areq=${areq}` })}`,
    );
  });

  it("asks about the session with the request's cookie, and serves the page", async () => {
    sessions.mockClear();
    const answer = await get("/en", signedIn);

    expect(answer.status).toBe(200);
    expect(sessions).toHaveBeenCalledWith("session=good");
  });

  it("lets the consent page submit to its redirect origin only", async () => {
    const consent = await get(`/en/consent?areq=${areq}`, signedIn);
    const elsewhere = await get(`/en/login?areq=${areq}`);

    expect(directive(consent, "form-action")).toBe(
      "form-action 'self' https://client.example.test",
    );
    expect(directive(elsewhere, "form-action")).toBe("form-action 'self'");
  });

  it("serves the OAuth callback without a session and lets it connect out", async () => {
    sessions.mockClear();
    const answer = await get("/fe-oauth/callback?code=abc&state=def");

    expect(answer.status).toBe(200);
    expect(directive(answer, "connect-src")).toBe("connect-src 'self' https:");
    expect(directive(answer, "script-src")).toBe("script-src 'self'");
    expect(sessions).not.toHaveBeenCalled();
  });

  it.each([
    "/en/nope",
    "/en/LOGIN",
    "/en/fe-oauth/callback",
    "/en/mcp-servers/..",
    "/en/namespaces/%2e%2E",
  ])("answers 404 with the app for %s", async (target) => {
    const answer = await get(target, signedIn);

    expect(answer.status).toBe(404);
    expect(answer.body.toString()).toContain('<div id="root">');
  });

  it.each([
    "/nope",
    "/LOGIN",
    "/fr/login",
    "/EN/login",
    "/robots.txt",
    "/api",
    "/fe-oauth",
    "/fe-oauth/other",
    "/_next/static/chunk.js",
  ])("leaves %s to the rest of the gateway", async (target) => {
    const answer = await get(target);

    expect(answer.status).toBe(404);
    expect(answer.body.toString()).not.toContain('<div id="root">');
  });

  it.each(["POST", "PUT", "DELETE", "OPTIONS"])(
    "does not answer %s for a page",
    async (method) => {
      expect((await get("/en/login", { method })).status).toBe(404);
    },
  );

  it("passes a backend request through with none of its headers", async () => {
    const answer = await get("/health");

    expect(answer.status).toBe(200);
    expect(answer.headers["permissions-policy"]).toBeUndefined();
    // helmet's own values, not this module's.
    expect(answer.headers["x-frame-options"]).toBe("SAMEORIGIN");
    expect((await get("/oauth/authorize")).body.toString()).toBe("authorize");
  });

  it("leaves HSTS off outside production", async () => {
    const development = await start({ ...ENV, NODE_ENV: "development" });
    const on = (development.address() as AddressInfo).port;

    const answer = await get("/en/login", { on });

    expect(answer.headers["x-frame-options"]).toBe("DENY");
    expect(answer.headers["strict-transport-security"]).toBeUndefined();
    await new Promise((resolve) => development.close(resolve));
  });

  it("refuses to start in production without a build", () => {
    expect(() =>
      createWebRouter({
        frontendDir: path.join(ROOT, "nothing"),
        hasSession: sessions,
        env: ENV,
      }),
    ).toThrow(/index\.html/);
  });

  it("starts without a build elsewhere, and serves no pages", async () => {
    const app = express();
    app.use(
      createWebRouter({
        frontendDir: path.join(ROOT, "nothing"),
        hasSession: sessions,
        env: { NODE_ENV: "development" },
      }),
    );
    app.get("/health", (_req, res) => {
      res.json({ status: "ok" });
    });
    const unbuilt = await new Promise<http.Server>((resolve) => {
      const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
    });
    const on = (unbuilt.address() as AddressInfo).port;

    expect((await get("/en/login", { on })).status).toBe(404);
    expect((await get("/health", { on })).status).toBe(200);
    await new Promise((resolve) => unbuilt.close(resolve));
  });
});

describe("files", () => {
  it.each([
    ["br", "br", brotliDecompressSync],
    ["gzip, deflate, br, zstd", "br", brotliDecompressSync],
    ["gzip", "gzip", gunzipSync],
    ["identity", undefined, (body: Buffer) => body],
    ["br;q=0, gzip", "gzip", gunzipSync],
  ])(
    "sends an asset for Accept-Encoding %s as %s",
    async (accept, encoding, decode) => {
      const answer = await get("/assets/index-abc123.js", {
        headers: { "accept-encoding": accept },
      });

      expect(answer.status).toBe(200);
      expect(answer.headers["content-encoding"]).toBe(encoding);
      expect(answer.headers).toMatchObject({
        ...BASE_HEADERS,
        "content-type": "text/javascript; charset=utf-8",
        "cache-control": "public, max-age=31536000, immutable",
        vary: "Accept-Encoding",
        "content-length": String(answer.body.length),
      });
      expect(decode(answer.body).toString()).toBe(SCRIPT);
    },
  );

  it("names a stylesheet's type", async () => {
    const answer = await get("/assets/index-abc123.css");

    expect(answer.headers["content-type"]).toBe("text/css; charset=utf-8");
  });

  it.each([
    ["/favicon.ico", "ico-bytes"],
    ["/icon.png", "icon-bytes"],
    ["/theme-init.js", "theme-script"],
    ["/umbrella-bug.png", "png-bytes"],
    ["/locales/en/common.json", '{"loading":"Loading..."}'],
    ["/branding/logo.png", "mounted-logo"],
  ])("serves %s without a session", async (target, content) => {
    const answer = await get(target);

    expect(answer.status).toBe(200);
    expect(answer.body.toString()).toBe(content);
    expect(answer.headers).toMatchObject({
      ...BASE_HEADERS,
      "cache-control": "public, max-age=0",
    });
  });

  it("names every file at the top of public/", () => {
    // A file that is not named there answers 404.
    const shipped = readdirSync(
      path.resolve(import.meta.dirname, "../../../frontend/public"),
      { withFileTypes: true },
    )
      .filter((entry) => entry.isFile())
      .map((entry) => entry.name);

    expect(shipped).toContain("theme-init.js");
    expect([...ROOT_FILES].sort()).toEqual(shipped.sort());
  });

  it("serves a logo mounted after the start", async () => {
    file("public/branding/later.png", "later");

    expect((await get("/branding/later.png")).body.toString()).toBe("later");
  });

  it.each([
    "/assets/../secret.txt",
    "/assets/%2e%2e/secret.txt",
    "/assets/..%2f..%2fsecret.txt",
    "/assets/../../secret.txt",
    "/assets/%2e%2e/%2e%2e/secret.txt",
    "/locales/../../secret.txt",
    "/locales/%2e%2e/%2e%2e/secret.txt",
    "/branding/..%2f..%2fsecret.txt",
    "/branding/%2e%2e%2f%2e%2e%2fsecret.txt",
  ])("never leaves its directories: %s", async (target) => {
    const answer = await get(target);

    expect(answer.status).not.toBe(200);
    expect(answer.body.toString()).not.toContain("outside public");
  });

  it.each([
    "/assets",
    "/assets/missing.js",
    "/ASSETS/index-abc123.js",
    "/Favicon.ico",
    "/LOCALES/en/common.json",
    "/Branding/logo.png",
    "/locales",
    "/branding/missing.png",
  ])("answers 404 for %s", async (target) => {
    expect((await get(target)).status).toBe(404);
  });

  it("does not take a POST for a file", async () => {
    for (const target of ["/favicon.ico", "/assets/index-abc123.js"]) {
      expect((await get(target, { method: "POST" })).status).toBe(404);
    }
  });
});

describe("the backend's own prefixes", () => {
  it.each([
    "/health",
    "/health/upstream",
    "/oauth/authorize",
    "/oauth/register",
    "/oauth/consent/info",
    "/oauth/callback",
    "/.well-known/oauth-authorization-server",
    "/api/auth/get-session",
    "/m365/enroll",
    "/m365/callback",
    "/trpc/frontend.config.getSignupDisabled",
    "/mcp-proxy/server/mcp",
    "/mcp-proxy/metamcp/abc/mcp",
    "/metamcp",
    "/metamcp/name/mcp",
  ])("%s is not a page", async (target) => {
    const { classifyPage } = await import("@repo/zod-types");

    expect(classifyPage(target)).toBeNull();
  });
});
