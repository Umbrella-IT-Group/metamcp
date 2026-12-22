/**
 * The contract of the gateway's public port: what a client, a browser or a
 * probe gets back. A black box over HTTP, skipped unless CONTRACT_BASE_URL
 * names a running gateway. `.github/contract/run.sh` starts one from an image
 * and runs this against it.
 *
 *   CONTRACT_BASE_URL        for example http://127.0.0.1:12008
 *   CONTRACT_APP_ORIGIN      the gateway's APP_URL (default: the base origin)
 *   CONTRACT_EMAIL, CONTRACT_PASSWORD   an administrator
 *   CONTRACT_OPEN_ENDPOINT   an endpoint served without authentication
 *   CONTRACT_KEYED_ENDPOINT  an endpoint that asks for a key or a token
 *   CONTRACT_REQUIRE_ALL=1   a missing setting fails instead of skipping
 *
 * The gateway has to run with NODE_ENV=production, as the image does. Point it
 * at the gateway itself: a proxy in front may answer a raw path, an unusual
 * Host or an oversized body in its own way.
 *
 * Only behaviour that callers depend on belongs here. Framing, compression,
 * connection reuse and cache headers on files are left out on purpose.
 */
import http, { type IncomingHttpHeaders } from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";

import { describe, expect, it } from "vitest";

const env = process.env;
const RUN = Boolean(env.CONTRACT_BASE_URL);
// The placeholder is never requested: without a base URL every case is skipped.
const BASE = new URL(env.CONTRACT_BASE_URL || "http://unset.invalid");
const ORIGIN = env.CONTRACT_APP_ORIGIN ?? BASE.origin;
const OPEN = env.CONTRACT_OPEN_ENDPOINT ?? "contract-open";
const KEYED = env.CONTRACT_KEYED_ENDPOINT ?? "contract-keyed";

/** `it`, or a skip when a setting the case needs is not there. */
function itWith(settings: string[], name: string, run: () => Promise<void>) {
  const missing = settings.filter((setting) => !env[setting]);
  const skip = missing.length > 0 && env.CONTRACT_REQUIRE_ALL !== "1";
  (skip ? it.skip : it)(name, async () => {
    expect(missing, "settings missing for this case").toEqual([]);
    await run();
  });
}
const SIGN_IN = ["CONTRACT_EMAIL", "CONTRACT_PASSWORD"];

interface Options {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  /** A Host header to send instead of the gateway's own; null sends none. */
  host?: string | null;
  /** Resolve on the response head and drop the connection (a stream). */
  headOnly?: boolean;
  /** Send the head and the first byte of the body, and never finish it. */
  unfinished?: boolean;
  timeoutMs?: number;
}

interface Answer {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}

/**
 * One request on its own connection, with the target written on the request
 * line as given: fetch would rewrite a backslash or a dot segment, and will
 * not send another Host.
 */
function send(target: string, options: Options = {}): Promise<Answer> {
  const headers: Record<string, string> = { ...options.headers };
  if (typeof options.host === "string") headers.host = options.host;
  if (options.body !== undefined) {
    headers["content-length"] = String(Buffer.byteLength(options.body));
  }
  return new Promise((resolve, reject) => {
    const req = (BASE.protocol === "https:" ? https : http).request(
      {
        hostname: BASE.hostname.replace(/^\[|\]$/g, ""),
        port: BASE.port || undefined,
        servername: BASE.hostname,
        method: options.method ?? "GET",
        path: target,
        headers,
        setHost: options.host === undefined,
        agent: false,
        signal: AbortSignal.timeout(options.timeoutMs ?? 20_000),
      },
      (res) => {
        const answer = (body: string) => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body,
          });
          if (options.headOnly || options.unfinished) req.destroy();
        };
        if (options.headOnly) return answer("");
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => (body += chunk));
        res.on("end", () => answer(body));
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    if (options.unfinished) req.write("{");
    else req.end(options.body);
  });
}

/**
 * A request as HTTP/1.0 without a Host header, which Node's client cannot
 * send. The gateway closes the connection after the answer.
 */
function sendWithoutHost(target: string, body: string): Promise<Answer> {
  const request = [
    `POST ${target} HTTP/1.0`,
    "Content-Type: application/json",
    "Accept: application/json, text/event-stream",
    `Content-Length: ${Buffer.byteLength(body)}`,
    "",
    body,
  ].join("\r\n");
  const secure = BASE.protocol === "https:";
  const to = {
    host: BASE.hostname.replace(/^\[|\]$/g, ""),
    port: Number(BASE.port) || (secure ? 443 : 80),
  };
  return new Promise((resolve, reject) => {
    const socket = secure
      ? tls.connect({ ...to, servername: BASE.hostname })
      : net.connect(to);
    let received = "";
    socket.setTimeout(20_000, () => socket.destroy(new Error("no answer")));
    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => (received += chunk));
    socket.on("error", reject);
    socket.on("end", () => {
      const at = received.indexOf("\r\n\r\n");
      const [status, ...lines] = received.slice(0, at).split("\r\n");
      resolve({
        status: Number(status?.split(" ")[1]),
        headers: Object.fromEntries(
          lines.map((line) => {
            const colon = line.indexOf(":");
            return [
              line.slice(0, colon).toLowerCase(),
              line.slice(colon + 1).trim(),
            ];
          }),
        ),
        body: received.slice(at + 4),
      });
    });
    socket.write(request);
  });
}

const json = (answer: Answer) => JSON.parse(answer.body);
const JSON_TYPE = { "content-type": "application/json" };

/** A Location on this gateway: one leading slash, or a full URL to it. */
function onSite(location = ""): string {
  if (/^https?:\/\//.test(location)) {
    const url = new URL(location);
    expect([BASE.host, new URL(ORIGIN).host]).toContain(url.host);
    return url.pathname + url.search;
  }
  // `//host` and `/\host` are read by a browser as another origin.
  expect(location).toMatch(/^\/(?![/\\])/);
  return location;
}

/** Follow redirects of the given statuses and say where they stop. */
async function follow(
  target: string,
  statuses: number[],
  options: Options = {},
) {
  let path = target;
  let hops = 0;
  for (; hops < 6; hops++) {
    const answer = await send(path, options);
    if (!statuses.includes(answer.status)) return { path, hops, answer };
    path = onSite(answer.headers.location);
  }
  throw new Error(`${target} is still redirecting after ${hops} hops`);
}

const MCP_HEADERS = {
  ...JSON_TYPE,
  accept: "application/json, text/event-stream",
};

const rpc = (method: string, params?: object, id?: number) =>
  JSON.stringify({ jsonrpc: "2.0", method, params, id });

const initialize = rpc(
  "initialize",
  {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "front-door-contract", version: "1" },
  },
  1,
);

/** The JSON-RPC message of a reply sent as one SSE event or as plain JSON. */
function message(answer: Answer) {
  const data = /^data: (.*)$/m.exec(answer.body);
  return JSON.parse(data ? data[1] : answer.body);
}

/** Open a session on the open endpoint, check the reply, return its headers. */
async function openSession(host?: string) {
  const answer = await send(`/metamcp/${OPEN}/mcp`, {
    method: "POST",
    headers: MCP_HEADERS,
    body: initialize,
    host,
  });
  expect(answer.status).toBe(200);
  expect(answer.headers["content-type"]).toContain("text/event-stream");
  expect(message(answer).result.protocolVersion).toBeDefined();
  const id = answer.headers["mcp-session-id"] as string;
  expect(id).toBeTruthy();
  return {
    ...MCP_HEADERS,
    "mcp-session-id": id,
    "mcp-protocol-version": "2025-06-18",
  };
}

let signedIn: Promise<string> | undefined;

/** The session cookie of the administrator, signing in on first use. */
function cookie(): Promise<string> {
  signedIn ??= (async () => {
    const answer = await send("/api/auth/sign-in/email", {
      method: "POST",
      headers: { ...JSON_TYPE, origin: ORIGIN },
      body: JSON.stringify({
        email: env.CONTRACT_EMAIL,
        password: env.CONTRACT_PASSWORD,
      }),
    });
    expect(answer.status).toBe(200);
    const set = answer.headers["set-cookie"] ?? [];
    expect(set.join("\n")).toMatch(/session_token=[^;]+;.*HttpOnly/i);
    return set.map((value) => value.split(";")[0]).join("; ");
  })();
  return signedIn;
}

describe.skipIf(!RUN)("front door contract", { timeout: 60_000 }, () => {
  describe("health", () => {
    it("answers the liveness probe", async () => {
      const answer = await send("/health");
      expect(answer.status).toBe(200);
      expect(answer.headers["content-type"]).toContain("application/json");
      expect(json(answer)).toEqual({ status: "ok" });
      expect(answer.headers["x-content-type-options"]).toBe("nosniff");
      expect(answer.headers["x-powered-by"]).toBeUndefined();

      const head = await send("/health", { method: "HEAD" });
      expect(head.status).toBe(200);
      expect(head.body).toBe("");
    });

    it("answers the upstream rollup without per-server detail", async () => {
      const answer = await send("/health/upstream");
      expect(answer.status).toBe(200);
      expect(json(answer)).toHaveProperty("healthy");
      expect(json(answer)).not.toHaveProperty("servers");
    });

    it("is 404 under /health otherwise", async () => {
      expect((await send("/health/nope")).status).toBe(404);
    });
  });

  describe("route case", () => {
    it.each([
      ["GET", "/health/UPSTREAM"],
      ["GET", "/health/Upstream"],
      ["GET", "/m365/ENROLL"],
      ["GET", "/m365/CALLBACK"],
      ["GET", "/m365/Status"],
      ["POST", "/m365/DISCONNECT"],
    ])("%s %s is not a route", async (method, target) => {
      expect((await send(target, { method })).status).toBe(404);
    });

    it.each([
      ["GET", "/HEALTH"],
      ["GET", "/M365/status"],
      ["POST", "/OAuth/token"],
      ["POST", `/METAMCP/${OPEN}/mcp`],
      ["GET", "/TRPC/frontend.mcpServers.list"],
      ["GET", "/MCP-PROXY/server/mcp"],
      ["GET", "/api/AUTH/get-session"],
    ])("%s %s reaches no route", async (method, target) => {
      const answer = await send(target, {
        method,
        headers: MCP_HEADERS,
        body: method === "POST" ? initialize : undefined,
      });
      expect(answer.status).toBe(404);
      expect(answer.headers["mcp-session-id"]).toBeUndefined();
    });
  });

  describe("plain paths", () => {
    it.each([
      ["POST", `/metamcp/${OPEN}/mcp/`, `/metamcp/${OPEN}/mcp`],
      ["POST", `//metamcp//${OPEN}/mcp`, `/metamcp/${OPEN}/mcp`],
      ["POST", `/metamcp/${OPEN}//mcp/`, `/metamcp/${OPEN}/mcp`],
      ["POST", `/metamcp\\${OPEN}\\mcp`, `/metamcp/${OPEN}/mcp`],
      ["GET", "/health/", "/health"],
      ["GET", "//health", "/health"],
      ["GET", "/health\\upstream", "/health/upstream"],
      ["GET", "/health/?a=1&b=2", "/health?a=1&b=2"],
      [
        "GET",
        "/.well-known/oauth-authorization-server/",
        "/.well-known/oauth-authorization-server",
      ],
      ["GET", "//evil.example.test/a", "/evil.example.test/a"],
      ["GET", "/\\evil.example.test", "/evil.example.test"],
      ["GET", "/%2F%2Fevil.example.test/", "/%2F%2Fevil.example.test"],
      ["GET", "///", "/"],
    ])("%s %s is sent on to %s by 308", async (method, target, expected) => {
      const stopped = await follow(target, [308], {
        method,
        headers: MCP_HEADERS,
        body: method === "POST" ? "{}" : undefined,
      });
      expect(stopped.hops).toBeGreaterThan(0);
      expect(stopped.path).toBe(expected);
    });
  });

  describe("tRPC", () => {
    it.each([
      ["/trpc/frontend.mcpServers.list", 401, "UNAUTHORIZED"],
      ["/trpc/frontend.nope.nope", 404, "NOT_FOUND"],
      ["/trpc", 404, "NOT_FOUND"],
    ])("%s answers %i %s", async (target, status, code) => {
      const answer = await send(target);
      expect(answer.status).toBe(status);
      expect(json(answer).error.data.code).toBe(code);
    });
  });

  describe("auth API", () => {
    it("reads no session for an anonymous caller", async () => {
      const answer = await send("/api/auth/get-session");
      expect(answer.status).toBe(200);
      expect(answer.body).toBe("null");
    });

    it("does not depend on a usable Host", async () => {
      const answer = await send("/api/auth/get-session", {
        host: "not a host",
      });
      expect(answer.status).toBe(200);
      expect(answer.body).toBe("null");
    });

    it("grants its own origin a credentialed preflight and no other", async () => {
      const preflight = (origin: string) =>
        send("/api/auth/sign-in/email", {
          method: "OPTIONS",
          headers: { origin, "access-control-request-method": "POST" },
        });

      const own = await preflight(ORIGIN);
      expect(own.status).toBe(204);
      expect(own.headers["access-control-allow-origin"]).toBe(ORIGIN);
      expect(own.headers["access-control-allow-credentials"]).toBe("true");

      const other = await preflight("https://evil.example.test");
      expect(other.headers["access-control-allow-origin"]).toBeUndefined();
    });
  });

  describe("OAuth and discovery", () => {
    it("publishes the authorization server under APP_URL", async () => {
      const answer = await send("/.well-known/oauth-authorization-server");
      expect(answer.status).toBe(200);
      expect(json(answer)).toMatchObject({
        issuer: `${ORIGIN}/`,
        authorization_endpoint: `${ORIGIN}/oauth/authorize`,
        token_endpoint: `${ORIGIN}/oauth/token`,
      });
      expect((await send("/.well-known/openid-configuration")).status).toBe(
        404,
      );
    });

    itWith(
      ["CONTRACT_KEYED_ENDPOINT"],
      "publishes an endpoint as a protected resource and challenges for it",
      async () => {
        const resource = `metamcp/${KEYED}/mcp`;
        const metadata = `${ORIGIN}/.well-known/oauth-protected-resource/${resource}`;
        const document = await send(
          `/.well-known/oauth-protected-resource/${resource}`,
        );
        expect(json(document).resource).toBe(`${ORIGIN}/${resource}`);

        const refused = await send(`/${resource}`, {
          method: "POST",
          headers: MCP_HEADERS,
          body: initialize,
        });
        expect(refused.status).toBe(401);
        expect(refused.headers["www-authenticate"]).toContain(
          `resource_metadata="${metadata}"`,
        );
      },
    );

    it("refuses bad OAuth requests with their error codes", async () => {
      const token = await send("/oauth/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "grant_type=nope",
      });
      expect(token.status).toBe(400);
      expect(json(token).error).toBe("unsupported_grant_type");

      const authorize = await send("/oauth/authorize");
      expect(authorize.status).toBe(400);
      expect(json(authorize).error).toBe("unsupported_response_type");

      const register = await send("/oauth/register", {
        method: "POST",
        headers: JSON_TYPE,
        body: JSON.stringify({ redirect_uris: [] }),
      });
      expect(register.status).toBe(400);
      expect(json(register).error).toBe("invalid_redirect_uri");
    });

    it("asks for a sign-in on the M365 routes", async () => {
      const answer = await send("/m365/status");
      expect(answer.status).toBe(401);
      expect(json(answer)).toEqual({ error: "authentication_required" });
    });
  });

  describe("body limits", () => {
    it("refuses a declared body over 10 MiB without reading it", async () => {
      const answer = await send(`/metamcp/${OPEN}/mcp`, {
        method: "POST",
        headers: {
          ...MCP_HEADERS,
          "content-length": String(10 * 1024 * 1024 + 1),
        },
        unfinished: true,
      });
      expect(answer.status).toBe(413);
      expect(json(answer)).toEqual({ error: "bad_request" });
    });

    it("holds a plain route to 64 KiB of JSON", async () => {
      const answer = await send("/health", {
        method: "POST",
        headers: JSON_TYPE,
        body: JSON.stringify({ pad: "a".repeat(70 * 1024) }),
      });
      expect(answer.status).toBe(413);
    });
  });

  describe("MCP", () => {
    itWith(["CONTRACT_OPEN_ENDPOINT"], "carries a whole session", async () => {
      const session = await openSession();
      const url = `/metamcp/${OPEN}/mcp`;
      const post = (body: string) =>
        send(url, { method: "POST", headers: session, body });

      expect((await post(rpc("notifications/initialized"))).status).toBe(202);

      const tools = await post(rpc("tools/list", undefined, 2));
      expect(tools.status).toBe(200);
      expect(message(tools).result.tools).toBeInstanceOf(Array);

      // The server's own stream. Its head may wait for the first keepalive.
      const stream = await send(url, {
        headers: { ...session, accept: "text/event-stream" },
        headOnly: true,
        timeoutMs: 40_000,
      });
      expect(stream.status).toBe(200);
      expect(stream.headers["content-type"]).toContain("text/event-stream");

      const closed = await send(url, { method: "DELETE", headers: session });
      expect(closed.status).toBe(200);

      const after = await post(rpc("ping", undefined, 3));
      expect(after.status).toBe(404);
      expect(json(after).error).toBe("Session not found");
    });

    // The MCP transport is given the gateway's own Host, so none of these is
    // refused.
    const publicHost = new URL(ORIGIN).hostname;
    for (const [label, host] of [
      ["with the default port spelled out", `${publicHost}:443`],
      ["in upper case", publicHost.toUpperCase()],
      ["that is an IPv6 address with a port", "[::1]:12008"],
      ["that is an IPv6 address alone", "[2001:db8::1]"],
      ["that is an IPv6 address written out in full", "[0:0:0:0:0:0:0:1]"],
      ["that no URL can be made of", "not a host"],
    ]) {
      itWith(
        ["CONTRACT_OPEN_ENDPOINT"],
        `opens a session for a Host ${label}`,
        async () => {
          const session = await openSession(host);
          const closed = await send(`/metamcp/${OPEN}/mcp`, {
            method: "DELETE",
            headers: session,
            host,
          });
          expect(closed.status).toBe(200);
        },
      );
    }

    itWith(
      ["CONTRACT_OPEN_ENDPOINT"],
      "opens a session for an HTTP/1.0 request with no Host",
      async () => {
        const answer = await sendWithoutHost(
          `/metamcp/${OPEN}/mcp`,
          initialize,
        );
        expect(answer.status).toBe(200);
        const id = answer.headers["mcp-session-id"] as string;
        expect(id).toBeTruthy();
        await send(`/metamcp/${OPEN}/mcp`, {
          method: "DELETE",
          headers: { ...MCP_HEADERS, "mcp-session-id": id },
        });
      },
    );

    it("answers 400 to an HTTP/1.1 request with no Host", async () => {
      const answer = await send(`/metamcp/${OPEN}/mcp`, {
        method: "POST",
        headers: MCP_HEADERS,
        body: initialize,
        host: null,
      });
      expect(answer.status).toBe(400);
      expect(answer.headers["mcp-session-id"]).toBeUndefined();
    });

    itWith(
      ["CONTRACT_OPEN_ENDPOINT"],
      "lists the tools as OpenAPI and says SSE is gone",
      async () => {
        const openapi = await send(`/metamcp/${OPEN}/api/openapi.json`);
        expect(openapi.status).toBe(200);
        expect(json(openapi).openapi).toBe("3.1.0");
        expect((await send(`/metamcp/${OPEN}/sse`)).status).toBe(410);
      },
    );

    it("names the public endpoint service", async () => {
      const answer = await send("/metamcp");
      expect(answer.status).toBe(200);
      expect(json(answer).service).toBe("public-endpoints");
    });

    it("keeps the MCP proxy behind a sign-in", async () => {
      const answer = await send("/mcp-proxy/server/mcp");
      expect(answer.status).toBe(401);
      expect(json(answer).error).toBe("Authentication required");
    });
  });

  describe("signed in", () => {
    itWith(SIGN_IN, "refuses a wrong password", async () => {
      const answer = await send("/api/auth/sign-in/email", {
        method: "POST",
        headers: { ...JSON_TYPE, origin: ORIGIN },
        body: JSON.stringify({
          email: env.CONTRACT_EMAIL,
          password: "not-the-password-at-all",
        }),
      });
      expect(answer.status).toBe(401);
      expect(json(answer).code).toBe("INVALID_EMAIL_OR_PASSWORD");
    });

    itWith(SIGN_IN, "reads the session back on each surface", async () => {
      const headers = { cookie: await cookie(), origin: ORIGIN };

      const session = await send("/api/auth/get-session", { headers });
      expect(json(session).user.email.toLowerCase()).toBe(
        String(env.CONTRACT_EMAIL).toLowerCase(),
      );

      const trpc = await send("/trpc/frontend.mcpServers.list", { headers });
      expect(trpc.status).toBe(200);
      expect(json(trpc).result.data.success).toBe(true);

      // Past the sign-in and administrator checks: there is no such session.
      for (const host of [undefined, "not a host"]) {
        const proxy = await send("/mcp-proxy/server/mcp", { headers, host });
        expect(proxy.status).toBe(404);
        expect(proxy.body).toContain("Session not found");
      }
    });
  });

  describe("pages", () => {
    const directives = (answer: Answer) =>
      new Map(
        String(answer.headers["content-security-policy"])
          .split(";")
          .map((directive) => directive.trim().split(/\s+/))
          .map(([name, ...sources]) => [name, sources]),
      );

    async function page(target: string, headers?: Record<string, string>) {
      const answer = await send(target, { headers });
      expect(answer.status).toBe(200);
      expect(answer.headers["content-type"]).toContain("text/html");
      return answer;
    }

    it("sends a visitor from the root to the sign-in page", async () => {
      const stopped = await follow("/", [307, 308]);
      expect(stopped.path).toBe("/en/login?callbackUrl=%2F");
      expect(stopped.answer.status).toBe(200);
    });

    it.each([
      ["/mcp-servers?x=1", "/en/mcp-servers?x=1"],
      ["/en/mcp-servers?x=1", "/en/login?callbackUrl=%2Fmcp-servers%3Fx%3D1"],
    ])("redirects %s to %s", async (target, expected) => {
      const answer = await send(target);
      expect(answer.status).toBe(307);
      expect(onSite(answer.headers.location)).toBe(expected);
    });

    it("serves the sign-in page with the security headers", async () => {
      const answer = await page("/en/login");
      expect(answer.headers).toMatchObject({
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=(), microphone=(), geolocation=()",
      });
      expect(answer.headers["cache-control"]).toContain("no-store");

      const policy = directives(answer);
      expect(policy.get("default-src")).toEqual(["'self'"]);
      expect(policy.get("frame-ancestors")).toEqual(["'none'"]);
      expect(policy.get("form-action")).toEqual(["'self'"]);
      expect(policy.get("connect-src")).toEqual(["'self'"]);
      expect(policy.get("script-src")).toContain("'self'");
      expect(policy.get("script-src")).not.toContain("'unsafe-inline'");
      expect(policy.get("script-src")).not.toContain("'unsafe-eval'");
    });

    it("serves the script the sign-in page loads, and the one before it", async () => {
      const answer = await page("/en/login");
      const scripts = [...answer.body.matchAll(/<script[^>]* src="([^"]+)"/g)];
      expect(scripts.map(([, src]) => src)).toEqual([
        "/theme-init.js",
        expect.stringMatching(/^\/assets\/.+\.js$/),
      ]);
      for (const [, src] of scripts) {
        const script = await send(String(src));
        expect(script.status).toBe(200);
        expect(script.headers["content-type"]).toContain("javascript");
      }
    });

    it.each([
      ["GET", "/en/nope"],
      ["GET", "/nope"],
      ["GET", "/robots.txt"],
      ["GET", "/en/mcp-servers/.."],
      ["GET", "/_next/static/chunk.js"],
      ["POST", "/en/login"],
      ["POST", "/register"],
    ])("answers 404 to %s %s", async (method, target) => {
      expect((await send(target, { method })).status).toBe(404);
    });

    it.each(["/en/register", "/en/cors-error"])(
      "serves %s without a session",
      async (target) => {
        await page(target);
      },
    );

    it("lets the tool server OAuth callback connect out", async () => {
      const answer = await page("/fe-oauth/callback?code=a&state=b");
      expect(directives(answer).get("connect-src")).toEqual([
        "'self'",
        "https:",
      ]);
    });

    itWith(SIGN_IN, "serves a signed-in page and consent", async () => {
      const headers = { cookie: await cookie() };
      await page("/en/mcp-servers", headers);

      const request = Buffer.from(
        JSON.stringify({ redirect_uri: "https://client.example.test/cb" }),
      ).toString("base64url");
      const consent = await page(
        `/en/consent?areq=${request}.${"0".repeat(64)}`,
        headers,
      );
      expect(directives(consent).get("form-action")).toEqual([
        "'self'",
        "https://client.example.test",
      ]);
    });

    it.each([
      ["/favicon.ico", "image/"],
      ["/umbrella-bug.png", "image/png"],
      ["/locales/en/common.json", "application/json"],
    ])("serves the file %s", async (target, type) => {
      const answer = await send(target);
      expect(answer.status).toBe(200);
      expect(answer.headers["content-type"]).toContain(type);
    });

    it("is 404 for a logo that is not mounted", async () => {
      expect((await send("/branding/nope.png")).status).toBe(404);
    });
  });
});
