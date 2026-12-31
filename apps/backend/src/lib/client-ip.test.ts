/**
 * Whose word counts for a caller's address (`CLIENT_IP_TRUSTED_PROXIES`).
 *
 * Unset, the CF-Connecting-IP header is taken from every caller, with one
 * warning at start. Set, it is taken only on a connection from a proxy on the
 * list, and any other request has the address of its connection. The second half
 * of this file asks every reader of the address over a real connection, because
 * that is where the address of the connection comes from.
 */

import { readdirSync, readFileSync } from "node:fs";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";

import express from "express";
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

const { loggerMock } = vi.hoisted(() => ({
  loggerMock: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));
vi.mock("@/utils/logger", () => ({ default: loggerMock }));

import type { AuditAttributedRequest } from "@/lib/audit/audit-emitter";
import { resolveCallerContext } from "@/lib/metamcp/caller-context";
import { auditContextMiddleware } from "@/middleware/audit-context.middleware";
import { authSigninRateLimitMiddleware } from "@/middleware/auth-signin-rate-limit.middleware";
import { createTrpcRateLimitMiddleware } from "@/middleware/trpc-rate-limit.middleware";
import {
  rateLimitAuth,
  rateLimitRegistration,
  rateLimitToken,
} from "@/routers/oauth/utils";

import {
  AuthRateLimiter,
  getAdminKeyRateLimitIdentifier,
  getAuthRateLimitIdentifier,
  getPublicOAuthRateLimitIdentifier,
} from "./auth-rate-limiter";
import {
  CLIENT_IP_TRUSTED_PROXIES_ENV,
  initTrustedProxies,
  resolveClientIp,
} from "./client-ip";

const PROXY = "172.18.0.1";
const NEIGHBOUR = "172.18.0.9";
const CLAIMED = "203.0.113.7";

const from = (remoteAddress: string | undefined, claimed?: string) =>
  resolveClientIp({
    headers: claimed === undefined ? {} : { "cf-connecting-ip": claimed },
    socket: { remoteAddress },
  });

beforeEach(() => {
  vi.clearAllMocks();
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("CLIENT_IP_TRUSTED_PROXIES unset", () => {
  it.each([undefined, "", " , "])(
    "takes the header from every caller and warns once (%j)",
    (value) => {
      vi.stubEnv(CLIENT_IP_TRUSTED_PROXIES_ENV, value);

      expect(from(NEIGHBOUR, CLAIMED)).toBe(CLAIMED);
      expect(from(NEIGHBOUR)).toBeUndefined();

      initTrustedProxies();
      expect(loggerMock.warn).toHaveBeenCalledTimes(1);
      expect(loggerMock.warn.mock.calls[0][0]).toContain(
        CLIENT_IP_TRUSTED_PROXIES_ENV,
      );
    },
  );
});

describe("CLIENT_IP_TRUSTED_PROXIES set", () => {
  it("takes the header from a proxy on the list, by address or network", () => {
    for (const list of [PROXY, "2001:db8::1, 172.18.0.0/30"]) {
      vi.stubEnv(CLIENT_IP_TRUSTED_PROXIES_ENV, list);
      expect(from(PROXY, CLAIMED)).toBe(CLAIMED);
      // How the same proxy looks on a socket that also takes IPv6.
      expect(from(`::ffff:${PROXY}`, CLAIMED)).toBe(CLAIMED);
    }
  });

  it("gives everybody else the address of their connection", () => {
    vi.stubEnv(CLIENT_IP_TRUSTED_PROXIES_ENV, PROXY);
    expect(from(NEIGHBOUR, CLAIMED)).toBe(NEIGHBOUR);
    expect(from(NEIGHBOUR)).toBe(NEIGHBOUR);
    expect(from("2001:db8::9", CLAIMED)).toBe("2001:db8::9");
  });

  it("does not make up an address when there is none", () => {
    vi.stubEnv(CLIENT_IP_TRUSTED_PROXIES_ENV, PROXY);
    // The proxy itself, without the header, and a connection that is gone.
    expect(from(PROXY)).toBeUndefined();
    expect(from(undefined, CLAIMED)).toBeUndefined();
  });

  it("says at start which proxies count, and does not warn", () => {
    vi.stubEnv(CLIENT_IP_TRUSTED_PROXIES_ENV, `${PROXY}, 2001:db8::/64`);
    initTrustedProxies();
    expect(loggerMock.warn).not.toHaveBeenCalled();
    expect(loggerMock.info.mock.calls[0][0]).toContain(
      "172.18.0.1/32, 2001:db8::/64",
    );
  });

  it.each(["cloudflared", `${PROXY},172.18.0.1/16`, "172.18.0.1/33"])(
    "stops the start on an entry it cannot read (%s)",
    (list) => {
      vi.stubEnv(CLIENT_IP_TRUSTED_PROXIES_ENV, list);
      expect(() => initTrustedProxies()).toThrow(CLIENT_IP_TRUSTED_PROXIES_ENV);
    },
  );
});

describe("every reader of the address, over a real connection", () => {
  let server: Server;
  let baseUrl: string;

  beforeAll(async () => {
    const app = express();
    app.use(auditContextMiddleware);
    app.get("/who", (req, res) => {
      const endpoint = { uuid: "e" } as Parameters<
        typeof getAuthRateLimitIdentifier
      >[1];
      res.json({
        audit: (req as AuditAttributedRequest).auditClientIp,
        toolCall: resolveCallerContext(req as AuditAttributedRequest).callerIp,
        // A route outside the audit middleware reads the request itself.
        toolCallUnstamped: resolveCallerContext({
          headers: req.headers,
          socket: req.socket,
        }).callerIp,
        failedKey: getAuthRateLimitIdentifier(req, endpoint),
        failedAdminKey: getAdminKeyRateLimitIdentifier(req),
        failedRevoke: getPublicOAuthRateLimitIdentifier(req),
      });
    });
    const served: express.RequestHandler = (_req, res) => {
      res.json({});
    };
    app.post("/authorize", rateLimitAuth, served);
    app.post("/token", rateLimitToken, served);
    app.post("/register", rateLimitRegistration, served);
    app.post(
      "/trpc",
      createTrpcRateLimitMiddleware(new AuthRateLimiter(5, 60_000)),
      served,
    );
    app.use(authSigninRateLimitMiddleware);
    app.post("/api/auth/sign-in/email", served);
    server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  const who = async () =>
    (
      await fetch(`${baseUrl}/who`, {
        headers: { "CF-Connecting-IP": CLAIMED },
      })
    ).json();
  const readBy = (ip: string) => ({
    audit: ip,
    toolCall: ip,
    toolCallUnstamped: ip,
    failedKey: `${ip}:e`,
    failedAdminKey: `trpc-admin-key:${ip}`,
    failedRevoke: `oauth-public:revoke:${ip}`,
  });

  it("the header, when the connection is a listed proxy's", async () => {
    vi.stubEnv(CLIENT_IP_TRUSTED_PROXIES_ENV, "127.0.0.1");
    expect(await who()).toEqual(readBy(CLAIMED));
  });

  it("the connection, when it is not", async () => {
    vi.stubEnv(CLIENT_IP_TRUSTED_PROXIES_ENV, PROXY);
    expect(await who()).toEqual(readBy("127.0.0.1"));
  });

  it.each([
    "/authorize",
    "/token",
    "/register",
    "/trpc",
    "/api/auth/sign-in/email",
  ])(
    "a new header with each request does not dodge the limit of %s",
    async (route) => {
      vi.stubEnv(CLIENT_IP_TRUSTED_PROXIES_ENV, PROXY);
      const statuses: number[] = [];
      for (let i = 1; i <= 31; i++) {
        const response = await fetch(baseUrl + route, {
          method: "POST",
          headers: { "CF-Connecting-IP": `203.0.113.${i}` },
        });
        statuses.push(response.status);
      }
      expect(statuses[0]).toBe(200);
      expect(statuses.at(-1)).toBe(429);
    },
  );

  it("nothing reads the header beside lib/client-ip", () => {
    const src = path.resolve(import.meta.dirname, "..");
    const readers = readdirSync(src, { recursive: true, encoding: "utf-8" })
      .filter(
        (file) => /\.ts$/.test(file) && !/\.test\.ts$|-fixture\.ts$/.test(file),
      )
      .filter((file) =>
        /["']cf-connecting-ip["']|\[CLIENT_IP_HEADER\]/i.test(
          readFileSync(path.join(src, file), "utf-8"),
        ),
      );
    expect(readers).toEqual([path.join("lib", "client-ip.ts")]);
  });
});
