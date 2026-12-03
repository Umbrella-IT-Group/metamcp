/**
 * Every backend response must carry a security-header baseline, not only the
 * per-router /trpc and /mcp-proxy legs. index.ts now mounts helmet app-wide
 * ahead of the routers so /api/auth, /health and /metamcp answer with nosniff,
 * frame denial and a default CSP too.
 *
 * index.ts calls app.listen() at module scope and cannot be imported by a test
 * (the same constraint that moved the body-parser wiring into a module and is
 * pinned the same way in x-powered-by.test.ts). So this pins the mechanism the
 * one line relies on over a real socket: an app with the app-wide helmet
 * emits the baseline on a plain route, and a default app (the pre-fix control)
 * does not. Deleting the app-wide mount reintroduces the control behaviour.
 */

import { readFileSync } from "node:fs";
import http from "node:http";
import type { Server } from "node:http";
import path from "node:path";

import express from "express";
import helmet from "helmet";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

process.env.APP_URL = "https://gateway.example.test";

const { declaredLengthGuard, globalBodyParser } = await import(
  "./lib/global-body-parser"
);
const { MCP_REQUEST_BODY_LIMIT_BYTES } = await import(
  "./lib/metamcp/mcp-request-body-limit"
);

async function startApp(withHelmet: boolean): Promise<{
  server: Server;
  baseUrl: string;
}> {
  const app = express();
  if (withHelmet) {
    // The same app-wide mount index.ts uses, ahead of the route below.
    app.use(helmet());
  }
  app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });

  const server = await new Promise<Server>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

let hardened: { server: Server; baseUrl: string };
let control: { server: Server; baseUrl: string };

beforeAll(async () => {
  hardened = await startApp(true);
  control = await startApp(false);
});

afterAll(async () => {
  await new Promise((resolve) => hardened.server.close(resolve));
  await new Promise((resolve) => control.server.close(resolve));
});

describe("app-wide security headers", () => {
  it("adds the baseline to a plain route the way index.ts does", async () => {
    const response = await fetch(`${hardened.baseUrl}/health`);
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(response.headers.get("x-frame-options")).toBe("SAMEORIGIN");
    expect(response.headers.get("content-security-policy")).toBeTruthy();
  });

  it("a default app carries none of it, so the test guards a real change", async () => {
    const response = await fetch(`${control.baseUrl}/health`);
    expect(response.headers.get("x-content-type-options")).toBeNull();
    expect(response.headers.get("x-frame-options")).toBeNull();
    expect(response.headers.get("content-security-policy")).toBeNull();
  });
});

/**
 * helmet has to sit AHEAD of the body policy, not just ahead of the routers:
 * the declared-length guard and the body parsers answer some requests
 * themselves (413 from the headers alone, 400 on a malformed body), and an
 * answer sent before helmet runs leaves the baseline off exactly the responses
 * a client sees when it sends something wrong.
 */
describe("app-wide security headers on early refusals", () => {
  async function startPolicyApp(helmetFirst: boolean): Promise<{
    server: Server;
    port: number;
  }> {
    const app = express();
    if (helmetFirst) app.use(helmet());
    app.use(declaredLengthGuard);
    app.use(globalBodyParser);
    if (!helmetFirst) app.use(helmet());
    app.post("/trpc/echo", (_req, res) => {
      res.json({ ok: true });
    });
    const server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const address = server.address();
    return {
      server,
      port: typeof address === "object" && address ? address.port : 0,
    };
  }

  /** A request that only DECLARES an oversized body: the guard answers from the headers. */
  function declareOversizedBody(port: number): Promise<http.IncomingMessage> {
    return new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port,
          method: "POST",
          path: "/trpc/echo",
          headers: {
            "content-type": "application/json",
            "content-length": String(MCP_REQUEST_BODY_LIMIT_BYTES + 1),
          },
        },
        (res) => {
          res.resume();
          resolve(res);
          req.destroy();
        },
      );
      req.on("error", reject);
      req.flushHeaders();
    });
  }

  it("a 413 from the declared-length guard carries the baseline", async () => {
    const { server, port } = await startPolicyApp(true);
    try {
      const res = await declareOversizedBody(port);
      expect(res.statusCode).toBe(413);
      expect(res.headers["x-content-type-options"]).toBe("nosniff");
      expect(res.headers["x-frame-options"]).toBe("SAMEORIGIN");
      expect(res.headers["content-security-policy"]).toBeTruthy();
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it("the same 413 is bare when helmet is mounted after the guard", async () => {
    const { server, port } = await startPolicyApp(false);
    try {
      const res = await declareOversizedBody(port);
      expect(res.statusCode).toBe(413);
      expect(res.headers["x-content-type-options"]).toBeUndefined();
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it("index.ts mounts helmet before the declared-length guard and the body parser", () => {
    // index.ts cannot be imported (it listens at module scope), so the order
    // of its registrations is read from source, as the behaviour above is only
    // as good as the file that wires it.
    const source = readFileSync(
      path.resolve(import.meta.dirname, "index.ts"),
      "utf8",
    );
    const at = (needle: string): number => {
      const i = source.indexOf(needle);
      expect(i, `index.ts no longer contains ${needle}`).toBeGreaterThan(-1);
      return i;
    };
    expect(at("app.use(helmet());")).toBeLessThan(
      at("app.use(declaredLengthGuard);"),
    );
    expect(at("app.use(declaredLengthGuard);")).toBeLessThan(
      at("app.use(globalBodyParser);"),
    );
    // The audit context stays the first registration.
    expect(at("app.use(auditContextMiddleware);")).toBeLessThan(
      at("app.use(helmet());"),
    );
  });
});
