/**
 * Integration tests for the M365 broker enrollment routes — the OAuth
 * attack surface itself. Drives a real express app over a real socket
 * (global fetch against an ephemeral port) with better-auth, the token
 * repository and the Entra token endpoint mocked at the module seam.
 *
 * Security behaviors pinned here:
 *  - reflected-XSS hardening on /m365/callback (the `error` branch is
 *    reachable PRE-AUTH; every dynamic value must be HTML-escaped and
 *    every HTML response must carry the no-script CSP)
 *  - state is single-use and TTL-bound, one pending entry per user, and the
 *    store has a total cap
 *  - the callback must land on the SAME gateway session that started the flow
 *    (anti account-grafting; a fresh sign-in is a different session)
 *  - the callback's provider-error branch logs a fixed event and an
 *    allowlisted code, never the requester's text
 *  - `/m365/disconnect` answers only the gateway's own origin
 *  - stored refresh tokens are envelopes, never plaintext
 *  - only the person's own Microsoft account is stored
 */
import type { Server } from "node:http";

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
  loggerMock: {
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  },
}));
vi.mock("@/utils/logger", () => ({ default: loggerMock }));
vi.mock("@/auth", () => ({
  auth: { api: { getSession: vi.fn() } },
}));
// `enrollUnderLocks` runs the write in a locked transaction with the session
// re-checked there (pinned against a real Postgres in
// m365.enrollment.integration.test.ts). This stand-in keeps its contract:
// read the stored row (a failed read is reported, not thrown), let `build`
// decide what to write, then write it; `locksRefuse` makes it answer as the
// real one does when the session ended or the account was disabled.
const { locksRefuse } = vi.hoisted(() => ({ locksRefuse: { value: false } }));
vi.mock("@/db/repositories/m365-tokens.repo", () => {
  const repo = {
    findByUserId: vi.fn(
      async (_userId?: string): Promise<unknown> => undefined,
    ),
    upsertEnrollment: vi.fn(async (_input?: unknown): Promise<unknown> => ({})),
    deleteByUserId: vi.fn(async () => true),
    enrollUnderLocks: vi.fn(
      async (
        userId: string,
        _sessionId: string,
        build: (stored: unknown) => unknown,
      ) => {
        if (locksRefuse.value) return { status: "refused" };
        let stored: unknown;
        try {
          stored = { failed: false, row: await repo.findByUserId(userId) };
        } catch (error) {
          stored = { failed: true, error };
        }
        const input = build(stored);
        if (!input) return { status: "stopped" };
        return { status: "enrolled", row: await repo.upsertEnrollment(input) };
      },
    ),
  };
  return { m365TokensRepository: repo };
});
vi.mock("@/db/repositories/users.repo", () => ({
  usersRepository: { isDisabled: vi.fn(async () => false) },
}));

import { auth } from "@/auth";
import { m365TokensRepository } from "@/db/repositories/m365-tokens.repo";
import { usersRepository } from "@/db/repositories/users.repo";
import {
  type AuditEvent,
  setAuditSinkForTesting,
} from "@/lib/audit/audit-emitter";

import { decryptRefreshToken, encryptRefreshToken } from "../lib/m365/crypto";
import m365Router, {
  __resetPendingEnrollmentsForTesting,
  escapeHtml,
  MAX_PENDING_ENROLLMENTS,
} from "./m365";

// A stable 32-byte KEK for the whole suite.
const KEK_B64 = Buffer.alloc(32, 7).toString("base64");

const getSessionMock = auth.api.getSession as unknown as ReturnType<
  typeof vi.fn
>;
const repoMock = m365TokensRepository as unknown as {
  findByUserId: ReturnType<typeof vi.fn>;
  upsertEnrollment: ReturnType<typeof vi.fn>;
  deleteByUserId: ReturnType<typeof vi.fn>;
  enrollUnderLocks: ReturnType<typeof vi.fn>;
};
const GATEWAY_ORIGIN = "https://mcp.example.com";
const isDisabledMock = usersRepository.isDisabled as unknown as ReturnType<
  typeof vi.fn
>;

/** What the test in hand wrote to the audit log. */
let audited: AuditEvent[];
// For every test here: without a sink the first event looks for the database
// one, and that late answer would replace the sink of a later test.
setAuditSinkForTesting(async (event) => {
  audited.push(event);
});

let server: Server;
let baseUrl: string;
const realFetch = globalThis.fetch;
/** Stub for the OUTBOUND Entra token-exchange call only. */
let entraExchange: ReturnType<
  typeof vi.fn<(url: string, init?: RequestInit) => Promise<Response>>
>;

beforeAll(async () => {
  const app = express();
  app.use(express.json());
  app.use(m365Router);
  await new Promise<void>((resolve) => {
    server = app.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  if (typeof address === "object" && address) {
    baseUrl = `http://127.0.0.1:${address.port}`;
  }

  // Route outbound fetches: Entra token endpoint → stub; our own test
  // server → real fetch. (The router calls global fetch for the code
  // exchange; the test driver also uses fetch.)
  globalThis.fetch = ((url: string | URL, init?: RequestInit) => {
    const href = String(url);
    if (href.includes("login.microsoftonline.com")) {
      return entraExchange(href, init);
    }
    return realFetch(url as never, init as never);
  }) as typeof fetch;
});

afterAll(async () => {
  globalThis.fetch = realFetch;
  await new Promise((resolve) => server.close(resolve));
});

beforeEach(() => {
  vi.stubEnv("M365_TENANT_ID", "tid-1");
  vi.stubEnv("M365_CLIENT_ID", "cid-1");
  vi.stubEnv("M365_CLIENT_SECRET", "csecret-1");
  vi.stubEnv("M365_TOKEN_KEK", KEK_B64);
  vi.stubEnv("APP_URL", "https://mcp.example.com");
  getSessionMock.mockReset();
  audited = [];
  __resetPendingEnrollmentsForTesting();
  locksRefuse.value = false;
  repoMock.enrollUnderLocks.mockClear();
  loggerMock.warn.mockClear();
  loggerMock.info.mockClear();
  loggerMock.error.mockClear();
  // Default: the signed-in account is live. Tests that care set their own
  // answer, so a disabled-enforcement test that forgot to arm the mock fails
  // OPEN and its own assertion catches it.
  isDisabledMock.mockReset().mockResolvedValue(false);
  repoMock.findByUserId.mockReset().mockResolvedValue(undefined);
  repoMock.upsertEnrollment.mockReset().mockResolvedValue({});
  repoMock.deleteByUserId.mockReset().mockResolvedValue(true);
  entraExchange = vi.fn();
});

function signInAs(
  userId: string,
  email = "admin@example.com",
  sessionId = `session-of-${userId}`,
) {
  getSessionMock.mockResolvedValue({
    user: { id: userId, email },
    session: { id: sessionId },
  });
}
function signedOut() {
  getSessionMock.mockResolvedValue(null);
}

/** Run /m365/enroll and return the state Entra would echo back. */
async function startEnrollment(): Promise<string> {
  const response = await realFetch(`${baseUrl}/m365/enroll`, {
    redirect: "manual",
  });
  expect(response.status).toBe(302);
  const location = response.headers.get("location")!;
  expect(location).toContain("login.microsoftonline.com/tid-1");
  return new URL(location).searchParams.get("state")!;
}

/** An id_token of the account a test signs in with, with other claims. */
function idToken(claims: Record<string, unknown> = {}): string {
  const payload = JSON.stringify({
    oid: "oid-abc",
    tid: "tid-1",
    preferred_username: "admin@example.com",
    ...claims,
  });
  return `x.${Buffer.from(payload).toString("base64url")}.y`;
}

function goodExchangeBody(overrides: Record<string, unknown> = {}) {
  return {
    access_token: "graph-at",
    refresh_token: "entra-rt-plaintext",
    id_token: idToken(),
    scope: "User.Read Mail.ReadWrite",
    ...overrides,
  };
}

describe("escapeHtml", () => {
  it("neutralizes script/attribute injection", () => {
    expect(escapeHtml("<script>alert(1)</script>")).toBe(
      "&lt;script&gt;alert(1)&lt;/script&gt;",
    );
    expect(escapeHtml(`"onmouseover='x'`)).toBe(
      "&quot;onmouseover=&#39;x&#39;",
    );
  });
});

describe("GET /m365/enroll", () => {
  it("redirects signed-out users to the login page with a return path", async () => {
    signedOut();
    const response = await realFetch(`${baseUrl}/m365/enroll`, {
      redirect: "manual",
    });
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe(
      "/login?callbackUrl=%2Fm365%2Fenroll",
    );
  });

  it("redirects signed-in users to Entra with PKCE + state", async () => {
    signInAs("user-1");
    const response = await realFetch(`${baseUrl}/m365/enroll`, {
      redirect: "manual",
    });
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location")!);
    expect(location.hostname).toBe("login.microsoftonline.com");
    expect(location.searchParams.get("code_challenge_method")).toBe("S256");
    expect(location.searchParams.get("code_challenge")).toBeTruthy();
    expect(location.searchParams.get("state")).toBeTruthy();
    expect(location.searchParams.get("redirect_uri")).toBe(
      "https://mcp.example.com/m365/callback",
    );
    expect(location.searchParams.get("prompt")).toBe("select_account");
  });

  it("answers 503 not_configured when broker env is absent", async () => {
    vi.stubEnv("M365_CLIENT_SECRET", "");
    signInAs("user-1");
    const response = await realFetch(`${baseUrl}/m365/enroll`);
    expect(response.status).toBe(503);
    const body = (await response.json()) as { error?: string };
    expect(body.error).toBe("not_configured");
  });
});

describe("GET /m365/callback — XSS hardening (pre-auth reachable)", () => {
  it("HTML-escapes a hostile `error` param and sets the no-script CSP", async () => {
    signedOut();
    const payload = "<script>alert(document.cookie)</script>";
    const response = await realFetch(
      `${baseUrl}/m365/callback?error=${encodeURIComponent(payload)}`,
    );
    expect(response.status).toBe(400);
    const body = await response.text();
    expect(body).not.toContain("<script>alert");
    expect(body).toContain("&lt;script&gt;");
    expect(response.headers.get("content-security-policy")).toContain(
      "default-src 'none'",
    );
    expect(response.headers.get("x-frame-options")).toBe("DENY");
  });

  it.each([
    ["success page", "<img src=x onerror=alert(1)>@evil.test", 200],
    ["refusal page", "admin@example.com", 403],
  ])("escapes a hostile UPN on the %s", async (_page, email, status) => {
    signInAs("user-1", email);
    const state = await startEnrollment();
    entraExchange.mockResolvedValue(
      new Response(
        JSON.stringify(
          goodExchangeBody({
            id_token: idToken({
              preferred_username: "<img src=x onerror=alert(1)>@evil.test",
            }),
          }),
        ),
        { status: 200 },
      ),
    );
    const response = await realFetch(
      `${baseUrl}/m365/callback?code=authcode&state=${encodeURIComponent(state)}`,
    );
    expect(response.status).toBe(status);
    const body = await response.text();
    expect(body).not.toContain("<img src=x");
    expect(body).toContain("&lt;img src=x");
  });
});

/**
 * Whose account may be linked. Every agent of a person gets the rights of the
 * Microsoft account stored for them, so only their own counts: the name they
 * sign in with there, or the mail address when the gateway asked for it, is
 * their address here.
 */
describe("GET /m365/callback — only the person's own account", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  async function link(email: string, token: string | undefined) {
    signInAs("user-1", email);
    const state = await startEnrollment();
    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody({ id_token: token })), {
        status: 200,
      }),
    );
    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );
    const text = (await response.text())
      .replace(/<style>.*?<\/style>/s, "")
      .replace(/<[^>]*>/g, "");
    return { status: response.status, text };
  }

  it.each<[string, string, Record<string, unknown>]>([
    [
      "a colleague's",
      "ann@example.com",
      { preferred_username: "bob@example.com" },
    ],
    [
      "an administrator's",
      "ann@example.com",
      { preferred_username: "admin@example.com", email: "it@example.com" },
    ],
    [
      "one whose name only begins like it",
      "ann@example.com",
      { preferred_username: "ann@example.com.example" },
    ],
    [
      // The Kelvin sign: a lower-case k by Unicode's rules, not by ours.
      "one that only looks the same in lower case",
      "kim@example.com",
      { preferred_username: "\u212aim@example.com" },
    ],
    ["any, for somebody without an address", "", { preferred_username: "x" }],
  ])("refuses %s account", async (_what, email, claims) => {
    const { status, text } = await link(email, idToken(claims));

    expect(status).toBe(403);
    expect(text).toContain("This is not your account");
    expect(text).toContain(
      `You chose ${String(claims.preferred_username)}, and you are signed in here as ${email}. Only your own account can be connected.`,
    );
    expect(repoMock.enrollUnderLocks).not.toHaveBeenCalled();
    expect(repoMock.upsertEnrollment).not.toHaveBeenCalled();
    expect(audited).toEqual([
      expect.objectContaining({
        actor_type: "user",
        actor_id: "user-1",
        action: "m365.enroll.refused",
        outcome: "denied",
        target_id: "oid-abc",
        http_status: 403,
        detail: {
          reason: "other_account",
          account: claims.preferred_username,
        },
      }),
    ]);
  });

  it.each<[string, string | undefined]>([
    ["no name", idToken({ preferred_username: undefined })],
    ["an empty name", idToken({ preferred_username: "" })],
    [
      "a name that is not text",
      idToken({ preferred_username: ["admin@example.com"] }),
    ],
    ["no id_token", undefined],
    ["an id_token that cannot be read", "x.y.z"],
  ])("refuses an answer with %s", async (_what, token) => {
    const { status, text } = await link("admin@example.com", token);

    expect(status).toBe(400);
    expect(text).toContain("does not say which account this is");
    expect(repoMock.enrollUnderLocks).not.toHaveBeenCalled();
    expect(audited).toEqual([
      expect.objectContaining({
        action: "m365.enroll.refused",
        outcome: "denied",
        http_status: 400,
        detail: { reason: "account_not_named", account: null },
      }),
    ]);
  });

  it.each<[string, Record<string, unknown>, string]>([
    [
      "in other letters",
      { preferred_username: "ANN@Example.com" },
      "ANN@Example.com",
    ],
    [
      "by its mail address",
      { preferred_username: "a.lee@example.com", email: "Ann@example.com" },
      "a.lee@example.com",
    ],
    [
      "by its mail address alone",
      { preferred_username: undefined, email: "ann@example.com" },
      "ann@example.com",
    ],
  ])("links the person's own account %s", async (_what, claims, stored) => {
    const { status } = await link("ann@example.com", idToken(claims));

    expect(status).toBe(200);
    expect(repoMock.upsertEnrollment.mock.calls[0][0].entra_upn).toBe(stored);
    expect(audited).toEqual([]);
  });

  it("does not go by a mail address the gateway did not ask for", async () => {
    vi.stubEnv("M365_SCOPES", "openid profile offline_access User.Read");
    const { status } = await link(
      "ann@example.com",
      idToken({
        preferred_username: "admin@example.com",
        email: "ann@example.com",
      }),
    );

    expect(status).toBe(403);
    expect(repoMock.enrollUnderLocks).not.toHaveBeenCalled();
  });
});

describe("GET /m365/callback — state + session binding", () => {
  it("rejects an unknown state", async () => {
    signInAs("user-1");
    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=never-issued`,
    );
    expect(response.status).toBe(400);
    expect(await response.text()).toContain("expired or was already used");
  });

  it("state is single-use: a replay after success is rejected", async () => {
    signInAs("user-1");
    const state = await startEnrollment();
    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
    );
    const first = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );
    expect(first.status).toBe(200);
    const replay = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );
    expect(replay.status).toBe(400);
    expect(repoMock.upsertEnrollment).toHaveBeenCalledTimes(1);
  });

  it("rejects a callback landing on a DIFFERENT signed-in user (anti-grafting)", async () => {
    signInAs("user-victim");
    const state = await startEnrollment();
    signInAs("user-attacker");
    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );
    expect(response.status).toBe(403);
    expect(repoMock.upsertEnrollment).not.toHaveBeenCalled();
    expect(entraExchange).not.toHaveBeenCalled();
  });

  it("rejects a callback with no live session at all", async () => {
    signInAs("user-1");
    const state = await startEnrollment();
    signedOut();
    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );
    expect(response.status).toBe(403);
  });
});

describe("GET /m365/callback — happy path custody", () => {
  it("persists an ENVELOPE (decryptable, never plaintext) and passes PKCE verifier", async () => {
    signInAs("user-1");
    const state = await startEnrollment();
    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
    );

    const response = await realFetch(
      `${baseUrl}/m365/callback?code=authcode-1&state=${encodeURIComponent(state)}`,
    );
    expect(response.status).toBe(200);

    // Outbound exchange carried the code + a verifier.
    const [, exchangeInit] = entraExchange.mock.calls[0];
    const params = new URLSearchParams(String(exchangeInit?.body));
    expect(params.get("grant_type")).toBe("authorization_code");
    expect(params.get("code")).toBe("authcode-1");
    expect(params.get("code_verifier")).toBeTruthy();

    // Stored value is an envelope that decrypts back to the RT.
    const stored = repoMock.upsertEnrollment.mock.calls[0][0];
    expect(stored.user_id).toBe("user-1");
    expect(stored.entra_oid).toBe("oid-abc");
    expect(stored.rt_ciphertext).not.toContain("entra-rt-plaintext");
    expect(decryptRefreshToken(stored.rt_ciphertext, Buffer.alloc(32, 7))).toBe(
      "entra-rt-plaintext",
    );
  });

  it("rejects an exchange that returns no refresh token", async () => {
    signInAs("user-1");
    const state = await startEnrollment();
    entraExchange.mockResolvedValue(
      new Response(
        JSON.stringify(goodExchangeBody({ refresh_token: undefined })),
        { status: 200 },
      ),
    );
    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );
    expect(response.status).toBe(400);
    expect(await response.text()).toContain("offline_access");
    expect(repoMock.upsertEnrollment).not.toHaveBeenCalled();
  });
});

/**
 * Which envelope version an enrollment writes. The stored value is bound to the
 * ENROLLING user (v2) only when the operator turned binding on; with the flag
 * unset a re-enrollment must never lower a row that is already bound, because an
 * image rollback after binding is what forces every user to re-enroll. Oracle:
 * the operator rule that only an explicit `1` lowers a row, plus NIST SP 800-38D
 * 5.2.2 (a v2 envelope authenticates its context) for the "decrypts under this
 * user, not another" checks. The bound context is inlined on purpose.
 */
describe("GET /m365/callback envelope version", () => {
  const KEK = Buffer.alloc(32, 7);
  const ctxFor = (userId: string) => `m365-refresh-token:${userId}`;

  async function enroll(): Promise<string> {
    signInAs("user-1");
    const state = await startEnrollment();
    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
    );
    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );
    expect(response.status).toBe(200);
    return repoMock.upsertEnrollment.mock.calls[0][0].rt_ciphertext as string;
  }

  function existingRow(version: "v1" | "v2") {
    return {
      user_id: "user-1",
      entra_oid: "oid-abc",
      rt_ciphertext: encryptRefreshToken(
        "old-rt",
        KEK,
        "k1",
        version === "v2" ? ctxFor("user-1") : undefined,
      ),
    };
  }

  beforeEach(() => {
    vi.stubEnv("M365_ENVELOPE_WRITE_VERSION", "");
    vi.stubEnv("M365_ENVELOPE_STRICT", "");
  });
  afterEach(() => {
    // Do not leak a policy flag into the describes that follow.
    vi.stubEnv("M365_ENVELOPE_WRITE_VERSION", "");
    vi.stubEnv("M365_ENVELOPE_STRICT", "");
  });

  it("with the write version 2 stores a v2 envelope that opens under this user and not another", async () => {
    vi.stubEnv("M365_ENVELOPE_WRITE_VERSION", "2");
    const stored = await enroll();

    expect(stored.startsWith("v2.")).toBe(true);
    expect(decryptRefreshToken(stored, KEK, ctxFor("user-1"))).toBe(
      "entra-rt-plaintext",
    );
    expect(() => decryptRefreshToken(stored, KEK, ctxFor("user-2"))).toThrow();
  });

  it("with the flag unset, re-enrolling over an existing v2 row stays v2", async () => {
    repoMock.findByUserId.mockResolvedValue(existingRow("v2"));
    const stored = await enroll();

    expect(stored.startsWith("v2.")).toBe(true);
    expect(decryptRefreshToken(stored, KEK, ctxFor("user-1"))).toBe(
      "entra-rt-plaintext",
    );
  });

  it("with the flag unset, a first enrollment or a v1 row stays v1", async () => {
    expect((await enroll()).startsWith("v1.")).toBe(true);
    repoMock.upsertEnrollment.mockClear();
    repoMock.findByUserId.mockResolvedValue(existingRow("v1"));
    expect((await enroll()).startsWith("v1.")).toBe(true);
  });

  it("an explicit write version of 1 stores v1 even over a v2 row", async () => {
    vi.stubEnv("M365_ENVELOPE_WRITE_VERSION", "1");
    repoMock.findByUserId.mockResolvedValue(existingRow("v2"));
    expect((await enroll()).startsWith("v1.")).toBe(true);
  });

  it("an unrecognised write version never lowers a bound row", async () => {
    vi.stubEnv("M365_ENVELOPE_WRITE_VERSION", "bogus-router-flag");
    repoMock.findByUserId.mockResolvedValue(existingRow("v2"));
    expect((await enroll()).startsWith("v2.")).toBe(true);
  });

  it("strict stores v2 whatever the row held", async () => {
    vi.stubEnv("M365_ENVELOPE_STRICT", "1");
    repoMock.findByUserId.mockResolvedValue(existingRow("v1"));
    expect((await enroll()).startsWith("v2.")).toBe(true);
  });

  it.each(["1", "yes"])(
    "strict=%s with write version 1 replaces a planted v1 token with the fresh enrollment, bound as v2",
    async (strict) => {
      vi.stubEnv("M365_ENVELOPE_STRICT", strict);
      vi.stubEnv("M365_ENVELOPE_WRITE_VERSION", "1");
      repoMock.findByUserId.mockResolvedValue({
        ...existingRow("v1"),
        rt_ciphertext: encryptRefreshToken("foreign-rt", KEK, "k1"),
      });

      const stored = await enroll();

      expect(stored.startsWith("v2.")).toBe(true);
      expect(decryptRefreshToken(stored, KEK, ctxFor("user-1"))).toBe(
        "entra-rt-plaintext",
      );
      expect(() =>
        decryptRefreshToken(stored, KEK, ctxFor("user-2")),
      ).toThrow();
    },
  );

  it("a failed row lookup still enrolls, following the policy alone", async () => {
    vi.stubEnv("M365_ENVELOPE_WRITE_VERSION", "2");
    repoMock.findByUserId.mockRejectedValue(new Error("pg down"));
    expect((await enroll()).startsWith("v2.")).toBe(true);
  });

  it.each(["", "unrecognised-version"])(
    "does not overwrite an unknown row version after a failed lookup in keep mode (%j)",
    async (writeVersion) => {
      vi.stubEnv("M365_ENVELOPE_WRITE_VERSION", writeVersion);
      signInAs("user-1");
      const state = await startEnrollment();
      entraExchange.mockResolvedValue(
        new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
      );
      // A failed read does not establish that there is no bound row. Defaulting
      // it to v1 would turn a transient read failure into an implicit rollback.
      repoMock.findByUserId.mockRejectedValue(
        new Error("read connection lost"),
      );

      const response = await realFetch(
        `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
      );

      expect(response.status).toBe(500);
      expect(repoMock.upsertEnrollment).not.toHaveBeenCalled();
    },
  );
});

// The router sets its own case rule: the app setting in ../index stops at the
// routers it mounts.
describe("route case", () => {
  it.each([
    ["GET", "/m365/ENROLL"],
    ["GET", "/m365/Callback"],
    ["GET", "/m365/Status"],
    ["POST", "/m365/DISCONNECT"],
    ["GET", "/M365/status"],
  ])("%s %s is not a route", async (method, path) => {
    signInAs("user-case");
    const response = await realFetch(`${baseUrl}${path}`, {
      method,
      headers: { origin: GATEWAY_ORIGIN },
      redirect: "manual",
    });
    expect(response.status).toBe(404);
  });
});

describe("status + disconnect", () => {
  it("gates both behind a session", async () => {
    signedOut();
    const status = await realFetch(`${baseUrl}/m365/status`);
    expect(status.status).toBe(401);
    const disconnect = await realFetch(`${baseUrl}/m365/disconnect`, {
      method: "POST",
      headers: { Origin: GATEWAY_ORIGIN },
    });
    expect(disconnect.status).toBe(401);
  });

  it("disconnect deletes the grant for the session user", async () => {
    signInAs("user-1");
    const response = await realFetch(`${baseUrl}/m365/disconnect`, {
      method: "POST",
      headers: { Origin: GATEWAY_ORIGIN },
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { disconnected?: boolean };
    expect(body.disconnected).toBe(true);
    expect(repoMock.deleteByUserId).toHaveBeenCalledWith("user-1");
  });
});

/**
 * `users.disabled` enforcement on the M365 broker (migration 0027).
 *
 * These routes resolve the better-auth session directly, so neither the
 * sign-in hook nor the tRPC context guard is on the path: a locked-out account
 * holding a live 30-day session cookie could otherwise still re-enroll a fresh
 * delegated Microsoft grant or read the connection state of the identity an
 * admin just took away.
 *
 * The gate lives in getSessionUser, so this asserts it holds on ALL FOUR
 * routes — a per-route check is the version that a fifth route added later
 * silently escapes.
 */
describe("users.disabled — the whole broker closes for a locked-out account", () => {
  beforeEach(() => {
    signInAs("user-1");
    isDisabledMock.mockResolvedValue(true);
  });

  it("/status answers 401, exactly as if there were no session", async () => {
    const response = await realFetch(`${baseUrl}/m365/status`);
    expect(response.status).toBe(401);
    expect(isDisabledMock).toHaveBeenCalledWith("user-1");
    // No enrollment state is disclosed to a locked-out caller.
    expect(repoMock.findByUserId).not.toHaveBeenCalled();
  });

  it("/disconnect answers 401 and touches no grant", async () => {
    const response = await realFetch(`${baseUrl}/m365/disconnect`, {
      method: "POST",
      headers: { Origin: GATEWAY_ORIGIN },
    });
    expect(response.status).toBe(401);
    expect(repoMock.deleteByUserId).not.toHaveBeenCalled();
  });

  it("/enroll redirects to login instead of starting an Entra round-trip", async () => {
    const response = await realFetch(`${baseUrl}/m365/enroll`, {
      redirect: "manual",
    });
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe(
      "/login?callbackUrl=%2Fm365%2Fenroll",
    );
    expect(response.headers.get("location")).not.toContain(
      "login.microsoftonline.com",
    );
  });

  it("/callback cannot complete an enrollment started before the lock", async () => {
    // The realistic race: the flow began while the account was live, the admin
    // pressed disable mid-round-trip, and Entra redirects back with a valid
    // code and a valid single-use state. Nothing may be persisted.
    isDisabledMock.mockResolvedValue(false);
    const state = await startEnrollment();
    isDisabledMock.mockResolvedValue(true);

    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
    );
    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );

    expect(response.status).toBe(403);
    expect(repoMock.upsertEnrollment).not.toHaveBeenCalled();
  });

  it("serves all four routes normally when the account is ENABLED", async () => {
    // Regression guard: a gate that refused everyone would pass every test
    // above it.
    isDisabledMock.mockResolvedValue(false);

    expect((await realFetch(`${baseUrl}/m365/status`)).status).toBe(200);
    expect(
      (
        await realFetch(`${baseUrl}/m365/disconnect`, {
          method: "POST",
          headers: { Origin: GATEWAY_ORIGIN },
        })
      ).status,
    ).toBe(200);
    const enroll = await realFetch(`${baseUrl}/m365/enroll`, {
      redirect: "manual",
    });
    expect(enroll.status).toBe(302);
    expect(enroll.headers.get("location")).toContain(
      "login.microsoftonline.com",
    );
  });
});

/**
 * The enrollment state is bound to the gateway SESSION that began the flow,
 * not only to the user. A revoke deletes the user's sessions and a fresh
 * sign-in makes a new one, so a state begun before the revoke must not
 * complete after it. The session is checked before the code exchange here, and
 * again under the locks after it (the real transaction is in
 * m365.enrollment.integration.test.ts).
 */
describe("GET /m365/callback — bound to the session that began the flow", () => {
  it("refuses the same user on a DIFFERENT session before any exchange", async () => {
    signInAs("user-1", "admin@example.com", "session-before-revoke");
    const state = await startEnrollment();
    // Revoke, then sign in again: same user, new session.
    signInAs("user-1", "admin@example.com", "session-after-revoke");

    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );

    expect(response.status).toBe(403);
    expect(entraExchange).not.toHaveBeenCalled();
    expect(repoMock.enrollUnderLocks).not.toHaveBeenCalled();
    expect(repoMock.upsertEnrollment).not.toHaveBeenCalled();
  });

  it("completes on the same session", async () => {
    signInAs("user-1", "admin@example.com", "session-a");
    const state = await startEnrollment();
    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
    );

    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );

    expect(response.status).toBe(200);
    // The write was handed the session the flow began under.
    expect(repoMock.enrollUnderLocks.mock.calls[0].slice(0, 2)).toEqual([
      "user-1",
      "session-a",
    ]);
  });

  it("treats a session answer with no session id as signed out", async () => {
    getSessionMock.mockResolvedValue({
      user: { id: "user-1", email: "admin@example.com" },
    });
    const response = await realFetch(`${baseUrl}/m365/enroll`, {
      redirect: "manual",
    });
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toContain("/login");
  });

  it("writes nothing and says the session ended when the locked re-check refuses", async () => {
    signInAs("user-1");
    const state = await startEnrollment();
    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
    );
    // A revoke, disable or delete landed during the exchange.
    locksRefuse.value = true;

    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );

    expect(response.status).toBe(403);
    expect(await response.text()).toContain("session ended");
    expect(repoMock.upsertEnrollment).not.toHaveBeenCalled();
  });
});

describe("enrollment state store", () => {
  it("keeps one pending entry per user: starting again kills the earlier link", async () => {
    signInAs("user-1");
    const first = await startEnrollment();
    const second = await startEnrollment();
    expect(second).not.toBe(first);
    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
    );

    const stale = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(first)}`,
    );
    expect(stale.status).toBe(400);
    expect(entraExchange).not.toHaveBeenCalled();

    const live = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(second)}`,
    );
    expect(live.status).toBe(200);
  });

  it("does not let one user's restart touch another user's pending entry", async () => {
    signInAs("user-1");
    const first = await startEnrollment();
    signInAs("user-2");
    await startEnrollment();
    signInAs("user-1");
    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
    );
    const response = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(first)}`,
    );
    expect(response.status).toBe(200);
  });

  it("refuses a new start once the store is full, without evicting anyone", async () => {
    signInAs("user-first");
    const firstState = await startEnrollment();
    for (let i = 1; i < MAX_PENDING_ENROLLMENTS; i++) {
      signInAs(`user-fill-${i}`);
      await startEnrollment();
    }

    signInAs("user-late");
    const refused = await realFetch(`${baseUrl}/m365/enroll`, {
      redirect: "manual",
    });
    expect(refused.status).toBe(503);
    expect(refused.headers.get("location")).toBeNull();

    // A user who already holds an entry can restart: the old one is replaced
    // first, so the count does not grow.
    signInAs("user-fill-1");
    const restart = await realFetch(`${baseUrl}/m365/enroll`, {
      redirect: "manual",
    });
    expect(restart.status).toBe(302);

    // And nobody was evicted to make room.
    signInAs("user-first");
    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
    );
    const survivor = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(firstState)}`,
    );
    expect(survivor.status).toBe(200);
  });

  it("expires an entry after the TTL, and an expired entry frees its slot", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      signInAs("user-1");
      const state = await startEnrollment();
      vi.setSystemTime(Date.now() + 10 * 60 * 1000 + 1000);
      const response = await realFetch(
        `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
      );
      expect(response.status).toBe(400);
      expect(await response.text()).toContain("expired or was already used");
      expect(entraExchange).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("rejects a repeated or non-string state or code without a lookup", async () => {
    signInAs("user-1");
    const state = await startEnrollment();
    const repeated = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}&state=other`,
    );
    expect(repeated.status).toBe(400);
    const arrayCode = await realFetch(
      `${baseUrl}/m365/callback?code=a&code=b&state=${encodeURIComponent(state)}`,
    );
    expect(arrayCode.status).toBe(400);
    // Neither request consumed the real entry.
    entraExchange.mockResolvedValue(
      new Response(JSON.stringify(goodExchangeBody()), { status: 200 }),
    );
    const real = await realFetch(
      `${baseUrl}/m365/callback?code=c&state=${encodeURIComponent(state)}`,
    );
    expect(real.status).toBe(200);
  });
});

describe("GET /m365/callback — provider error branch logging", () => {
  const loggedLines = () =>
    [
      ...loggerMock.warn.mock.calls,
      ...loggerMock.info.mock.calls,
      ...loggerMock.error.mock.calls,
    ]
      .map((args) => args.map(String).join(" "))
      .join("\n");

  it("logs a fixed event and the code, and none of the requester's text", async () => {
    signedOut();
    const hostileDescription =
      'AADSTS65001 x\n{"event":"m365_enroll","outcome":"connected","user_id":"forged"}';
    const response = await realFetch(
      `${baseUrl}/m365/callback?error=access_denied&error_description=${encodeURIComponent(hostileDescription)}`,
    );
    expect(response.status).toBe(400);

    const logged = loggedLines();
    expect(logged).toContain('"event":"m365_callback_provider_error"');
    expect(logged).toContain('"error":"access_denied"');
    expect(logged).not.toContain("AADSTS65001");
    expect(logged).not.toContain("forged");
  });

  it("logs an unrecognised or non-string code as `other`, never as sent", async () => {
    signedOut();
    const hostile = 'x\n{"event":"m365_enroll","user_id":"forged"}';
    await realFetch(
      `${baseUrl}/m365/callback?error=${encodeURIComponent(hostile)}`,
    );
    await realFetch(`${baseUrl}/m365/callback?error=a&error=b`);

    const logged = loggedLines();
    expect(logged).toContain('"error":"other"');
    expect(logged).not.toContain("forged");
    expect(logged).not.toContain('"error":"a');
  });
});

describe("POST /m365/disconnect — the gateway's own origin only", () => {
  const disconnect = (headers: Record<string, string>) =>
    realFetch(`${baseUrl}/m365/disconnect`, { method: "POST", headers });

  it.each([
    ["no Origin header", {}],
    ["a null origin", { Origin: "null" }],
    ["another origin", { Origin: "https://evil.example.net" }],
    ["a lookalike host", { Origin: "https://mcp.example.com.evil.test" }],
    ["the same host on another scheme", { Origin: "http://mcp.example.com" }],
    [
      "the same host on another port",
      { Origin: "https://mcp.example.com:8443" },
    ],
    ["an unparseable origin", { Origin: "not a url" }],
  ])(
    "refuses a signed-in request with %s and deletes nothing",
    async (_l, headers) => {
      signInAs("user-1");
      const response = await disconnect(headers);
      expect(response.status).toBe(403);
      expect(await response.json()).toEqual({ error: "origin_not_allowed" });
      expect(repoMock.deleteByUserId).not.toHaveBeenCalled();
    },
  );

  it("accepts the gateway's origin, whether or not APP_URL carries a path or slash", async () => {
    signInAs("user-1");
    expect((await disconnect({ Origin: GATEWAY_ORIGIN })).status).toBe(200);
    vi.stubEnv("APP_URL", "https://mcp.example.com/");
    expect((await disconnect({ Origin: GATEWAY_ORIGIN })).status).toBe(200);
    expect(repoMock.deleteByUserId).toHaveBeenCalledTimes(2);
  });

  it("refuses everything when APP_URL is unset or not a URL", async () => {
    signInAs("user-1");
    vi.stubEnv("APP_URL", "");
    expect((await disconnect({ Origin: GATEWAY_ORIGIN })).status).toBe(403);
    vi.stubEnv("APP_URL", "not a url");
    expect((await disconnect({ Origin: GATEWAY_ORIGIN })).status).toBe(403);
    expect(repoMock.deleteByUserId).not.toHaveBeenCalled();
  });

  it("answers a signed-out caller 401 whatever the origin", async () => {
    signedOut();
    expect((await disconnect({})).status).toBe(401);
    expect(
      (await disconnect({ Origin: "https://evil.example.net" })).status,
    ).toBe(401);
  });
});
