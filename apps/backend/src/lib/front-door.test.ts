/**
 * The backend answers a public path as the web server in front of it does:
 * one plain form of each path, route prefixes in their exact case, an exit
 * when the port cannot be had, and no dependence on the caller's Host header
 * for the request URLs it builds for itself.
 *
 * The behaviour over a whole gateway is in
 * ../contract/front-door.contract.test.ts. This file holds what needs no
 * gateway, plus the wiring in ../index, which calls `app.listen()` at module
 * scope and so can only be read.
 */
import { readFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";

import express from "express";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

const { authHandlerMock } = vi.hoisted(() => ({ authHandlerMock: vi.fn() }));

vi.mock("../auth", () => ({ auth: { handler: authHandlerMock } }));
vi.mock("../utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));
vi.mock("../db/repositories/users.repo", () => ({
  usersRepository: { isDisabled: vi.fn(async () => false) },
}));

const { INTERNAL_REQUEST_BASE, exitOnListenError, normalisePath } =
  await import("./front-door");
const { createContext } = await import("../trpc");
const { authApiRelay } = await import("../routers/auth-relay");
const { betterAuthMcpMiddleware } = await import(
  "../middleware/better-auth-mcp.middleware"
);

describe("normalisePath", () => {
  let server: http.Server;
  let port: number;

  beforeAll(async () => {
    const app = express();
    app.use(normalisePath);
    app.use((req, res) => {
      res.status(200).json({ routed: req.url });
    });
    await new Promise<void>((resolve) => {
      server = app.listen(0, "127.0.0.1", () => resolve());
    });
    port = (server.address() as net.AddressInfo).port;
  });

  afterAll(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  // http.request puts `path` on the request line as given. fetch would rewrite
  // a backslash or a dot segment before a byte left the client.
  function send(
    method: string,
    target: string,
  ): Promise<{ status: number; location?: string; body: string }> {
    return new Promise((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port, method, path: target },
        (res) => {
          let body = "";
          res.on("data", (chunk) => (body += chunk));
          res.on("end", () =>
            resolve({
              status: res.statusCode ?? 0,
              location: res.headers.location,
              body,
            }),
          );
        },
      );
      req.on("error", reject);
      req.end();
    });
  }

  it.each([
    ["GET", "//evil.example/a", "/evil.example/a"],
    ["GET", "/\\evil.example", "/evil.example"],
    ["GET", "\\\\evil.example", null],
    ["GET", "/\\/evil.example", "/evil.example"],
    ["GET", "///", "/"],
    ["GET", "/health/", "/health"],
    ["GET", "//health", "/health"],
    ["GET", "/health\\upstream", "/health/upstream"],
    ["GET", "/a//b//?c=//d&e=%20+x", "/a/b?c=//d&e=%20+x"],
    ["GET", "/%2F%2Fevil.example/", "/%2F%2Fevil.example"],
    ["POST", "/metamcp/x/mcp/", "/metamcp/x/mcp"],
    ["DELETE", "/metamcp//x/mcp", "/metamcp/x/mcp"],
  ])("%s %s", async (method, target, location) => {
    // A target that does not start with a slash is not a path: Node or the
    // router refuses it, and nothing may redirect to it.
    const response = await send(method, target);
    if (location === null) {
      expect(response.status).not.toBe(308);
      expect(response.location).toBeUndefined();
      return;
    }
    expect(response.status).toBe(308);
    expect(response.location).toBe(location);
  });

  it.each([
    "/",
    "/health",
    "/metamcp/x/mcp",
    "/oauth/authorize?redirect_uri=http://localhost:1/cb/",
    "/a?b=\\c//d/",
    "/%2F%5C",
  ])("leaves %s alone", async (target) => {
    const response = await send("GET", target);
    expect(response.status).toBe(200);
    expect(JSON.parse(response.body)).toEqual({ routed: target });
  });

  it("leaves an absolute-form target to the router", async () => {
    const response = await send("GET", "http://gateway.example.test//health/");
    expect(response.status).toBe(200);
  });
});

describe("exitOnListenError", () => {
  const listening = (server: net.Server) =>
    new Promise((resolve) => server.once("listening", resolve));

  it("exits 1 when the port is taken, and starts nothing", async () => {
    const holder = net.createServer().listen(0);
    await listening(holder);
    const { port } = holder.address() as net.AddressInfo;

    const exit = vi
      .spyOn(process, "exit")
      .mockImplementation((() => undefined) as never);
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const onListening = vi.fn();
    try {
      express().listen(port, exitOnListenError(onListening));
      await vi.waitFor(() => expect(exit).toHaveBeenCalledWith(1));
      expect(onListening).not.toHaveBeenCalled();
      expect(errors.mock.calls.flat().join(" ")).toContain("EADDRINUSE");
    } finally {
      exit.mockRestore();
      errors.mockRestore();
      await new Promise((resolve) => holder.close(resolve));
    }
  });

  it("runs the start-up work once the port is held", async () => {
    const onListening = vi.fn();
    const server = express().listen(0, exitOnListenError(onListening));
    await vi.waitFor(() => expect(onListening).toHaveBeenCalledTimes(1));
    await new Promise((resolve) => server.close(resolve));
  });
});

/**
 * Behind the web server this process saw one Host, always valid. Reached
 * directly it sees the caller's, and `new URL` throws on a value such as this.
 */
describe("request URLs built in this process", () => {
  const BAD_HOST = "not a host";
  const session = () =>
    new Response(JSON.stringify({ user: { id: "u" }, session: { id: "s" } }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  const askedUrl = () => (authHandlerMock.mock.calls[0][0] as Request).url;
  const fakeRes = () => {
    const res = {
      statusCode: 200,
      status: vi.fn((code: number) => {
        res.statusCode = code;
        return res;
      }),
      setHeader: vi.fn(),
      json: vi.fn(),
      send: vi.fn(),
    };
    return res;
  };

  it("the tRPC context reads a session whatever the Host is", async () => {
    authHandlerMock.mockReset().mockResolvedValue(session());

    const ctx = await createContext({
      req: {
        headers: { host: BAD_HOST, cookie: "c=1" },
      } as unknown as express.Request,
      res: {} as express.Response,
    });

    expect(ctx.user?.id).toBe("u");
    expect(askedUrl()).toBe(`${INTERNAL_REQUEST_BASE}/api/auth/get-session`);
  });

  it("the /api/auth relay forwards whatever the Host is", async () => {
    authHandlerMock.mockReset().mockResolvedValue(session());
    const res = fakeRes();

    await authApiRelay(
      {
        path: "/api/auth/get-session",
        url: "/api/auth/get-session?x=1",
        method: "GET",
        headers: { host: BAD_HOST },
      } as unknown as express.Request,
      res as unknown as express.Response,
      vi.fn(),
    );

    expect(res.statusCode).toBe(200);
    expect(askedUrl()).toBe(
      `${INTERNAL_REQUEST_BASE}/api/auth/get-session?x=1`,
    );
  });

  it("the MCP proxy session check passes whatever the Host is", async () => {
    authHandlerMock.mockReset().mockResolvedValue(session());
    const next = vi.fn();

    await betterAuthMcpMiddleware(
      {
        headers: { host: BAD_HOST, cookie: "c=1" },
      } as unknown as express.Request,
      fakeRes() as unknown as express.Response,
      next,
    );

    expect(next).toHaveBeenCalledTimes(1);
    expect(askedUrl()).toBe(`${INTERNAL_REQUEST_BASE}/api/auth/get-session`);
  });
});

describe("index.ts wiring", () => {
  const source = readFileSync(
    path.resolve(import.meta.dirname, "../index.ts"),
    "utf8",
  );
  // Statements only, so that a comment naming a call does not count.
  const at = (statement: RegExp) => {
    const found = source.search(statement);
    expect(found, `index.ts no longer has ${statement}`).toBeGreaterThan(-1);
    return found;
  };

  it("matches route prefixes by case from before the first mount", () => {
    expect(at(/^app\.set\("case sensitive routing", true\);$/m)).toBeLessThan(
      at(/^app\.(use|get)\(/m),
    );
  });

  it("normalises the path after the audit context, ahead of every route", () => {
    const normaliser = at(/^app\.use\(normalisePath\);$/m);
    expect(at(/^app\.use\(auditContextMiddleware\);$/m)).toBeLessThan(
      normaliser,
    );
    expect(normaliser).toBeLessThan(at(/^app\.use\(declaredLengthGuard\);$/m));
    expect(normaliser).toBeLessThan(at(/^app\.use\(oauthRouter\);$/m));
  });

  it("hands a listen error to the exit", () => {
    at(/app\.listen\(12009, exitOnListenError\(onListening\)\)/);
  });
});
