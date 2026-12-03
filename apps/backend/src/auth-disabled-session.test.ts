/**
 * `users.disabled` on better-auth's own self-service surface: a locked
 * account's EXISTING session cookie must not reach update-user,
 * change-password, unlink-account and the rest of `/api/auth/*`.
 *
 * Half one (no new session) is auth-disabled-login.test.ts; the tRPC context,
 * the OAuth authorize handler and the M365 router carry the other halves. This
 * is the hook in `hooks.before` that covers the routes better-auth serves
 * itself. The session lookup is replaced here so the routing rule can be driven
 * over every path; auth.disabled-session.integration.test.ts drives the REAL
 * handler, a real cookie and a real database.
 */

import { APIError } from "better-auth/api";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { isDisabledMock, getSessionFromCtxMock } = vi.hoisted(() => ({
  isDisabledMock: vi.fn(),
  getSessionFromCtxMock: vi.fn(),
}));

vi.mock("better-auth/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("better-auth/api")>()),
  getSessionFromCtx: getSessionFromCtxMock,
}));

vi.mock("./db/repositories/users.repo", () => ({
  usersRepository: { isDisabled: isDisabledMock },
}));
vi.mock("./db/index", () => ({ db: {}, pool: {} }));
vi.mock("./lib/config.service", () => ({
  configService: {
    isSignupDisabled: vi.fn().mockResolvedValue(false),
    isSsoSignupDisabled: vi.fn().mockResolvedValue(false),
    isBasicAuthDisabled: vi.fn().mockResolvedValue(false),
  },
}));
vi.mock("./lib/audit/auth-hook-audit", () => ({
  emitSignupDenied: vi.fn(),
  emitSignupCreated: vi.fn(),
  emitSessionCreated: vi.fn(),
  emitSessionRevoked: vi.fn(),
}));
vi.mock("./utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

process.env.BETTER_AUTH_SECRET ??= "test-secret-not-a-real-key";
process.env.APP_URL ??= "http://localhost:12008";

type BeforeHook = (ctx: {
  path: string;
  headers?: Headers;
  body?: unknown;
}) => Promise<unknown>;

async function getBeforeHook(): Promise<BeforeHook> {
  const { auth } = await import("./auth");
  const hook = (auth.options as unknown as { hooks?: { before?: BeforeHook } })
    .hooks?.before;
  if (!hook) throw new Error("auth.options.hooks.before is not configured");
  return hook;
}

const call = async (path: string) =>
  (await getBeforeHook())({ path, headers: new Headers() });

const REFUSED_PATHS = [
  "/update-user",
  "/change-password",
  "/change-email",
  "/delete-user",
  "/unlink-account",
  "/link-social",
  "/set-password",
  "/list-sessions",
  "/revoke-session",
  "/revoke-sessions",
  "/revoke-other-sessions",
  "/list-accounts",
  "/account-info",
  "/get-access-token",
  "/refresh-token",
  "/update-session",
  "/oauth2/link",
  // A route a later better-auth release adds: refused until someone decides.
  "/some-route-added-in-a-point-release",
];

const SESSION_INDEPENDENT = [
  "/sign-out",
  "/get-session",
  "/sign-in/email",
  "/sign-in/social",
  "/sign-in/oauth2",
  "/sign-up/email",
  "/callback/oidc",
  "/request-password-reset",
  "/reset-password",
  "/reset-password/:token",
  "/ok",
  "/error",
];

beforeEach(() => {
  vi.clearAllMocks();
  getSessionFromCtxMock.mockResolvedValue({
    session: { id: "session-1" },
    user: { id: "user-1" },
  });
  isDisabledMock.mockResolvedValue(true);
});

describe("hooks.before: a disabled account's session on self-service routes", () => {
  it.each(REFUSED_PATHS)("refuses %s with a 403 APIError", async (path) => {
    const err = await call(path).then(
      () => {
        throw new Error("hook resolved but should have thrown");
      },
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(APIError);
    expect((err as APIError).statusCode).toBe(403);
    expect((err as APIError).body?.message).toBe(
      "This account has been disabled.",
    );
    expect(isDisabledMock).toHaveBeenCalledWith("user-1");
  });

  it.each(SESSION_INDEPENDENT)(
    "leaves %s alone, without even resolving the session",
    async (path) => {
      await expect(call(path)).resolves.toBeUndefined();
      expect(getSessionFromCtxMock).not.toHaveBeenCalled();
      expect(isDisabledMock).not.toHaveBeenCalled();
    },
  );

  it("lets an ENABLED account through every refused path", async () => {
    isDisabledMock.mockResolvedValue(false);
    for (const path of REFUSED_PATHS) {
      await expect(call(path)).resolves.toBeUndefined();
    }
  });

  it("passes a request that carries no session", async () => {
    getSessionFromCtxMock.mockResolvedValue(null);
    await expect(call("/update-user")).resolves.toBeUndefined();
    expect(isDisabledMock).not.toHaveBeenCalled();
  });

  it("refuses when the account lookup fails: a database fault does not open the surface", async () => {
    isDisabledMock.mockRejectedValue(new Error("connection lost"));
    await expect(call("/update-user")).rejects.toThrow("connection lost");
  });

  it("does not resolve a session for a call that carries no headers (a direct server-side call)", async () => {
    await expect(
      (await getBeforeHook())({ path: "/update-user" }),
    ).resolves.toBeUndefined();
    expect(getSessionFromCtxMock).not.toHaveBeenCalled();
  });

  it("does not match a path by a prefix it was not given", async () => {
    // `/sign-in` the bare segment is not an endpoint; only the `/sign-in/`
    // family is exempt, so a lookalike route is refused rather than assumed.
    await expect(call("/sign-in-extra")).rejects.toBeInstanceOf(APIError);
    await expect(call("/callbacks")).rejects.toBeInstanceOf(APIError);
    await expect(call("/sign-outside")).rejects.toBeInstanceOf(APIError);
  });
});
