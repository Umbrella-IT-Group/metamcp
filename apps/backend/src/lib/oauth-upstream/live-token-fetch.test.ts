import { beforeEach, describe, expect, it, vi } from "vitest";

// A pooled connection keeps its transport for hours, longer than the
// upstream access token lives. The live-token fetch must send the current
// token, refresh it before expiry (some upstreams never answer 401 and report
// the expiry inside a 200 tool result), and refresh once on a 401.

const mocks = vi.hoisted(() => ({
  findByMcpServerUuid: vi.fn(),
  tryRefreshUpstreamTokens: vi.fn(),
  log: vi.fn(),
}));

vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {
    findByMcpServerUuid: mocks.findByMcpServerUuid,
  },
}));

vi.mock("@/utils/logger", () => ({
  default: {
    info: mocks.log,
    warn: mocks.log,
    error: mocks.log,
    debug: mocks.log,
  },
}));

import {
  createLiveTokenFetch,
  isReplaySafeRequest,
  MAX_REFRESH_SKEW_MS,
  minRefreshIntervalMs,
  refreshSkewMs,
  RETRY_COOLDOWN_MS,
  tokenExpiresAt,
} from "./live-token-fetch";

const SERVER = {
  uuid: "00000000-0000-0000-0000-0000000000aa",
  name: "oauth-backend",
  url: "https://mcp.example.com/mcp",
};
const T0 = Date.parse("2026-11-04T02:00:00Z");
const HOUR = 3600;

const session = (accessToken: string, updatedAt: number, refresh = true) => ({
  mcp_server_uuid: SERVER.uuid,
  tokens: {
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: HOUR,
    ...(refresh && { refresh_token: "RT" }),
  },
  updated_at: new Date(updatedAt),
});

// Fake clock shared by `setup` and `refreshed`, like the real refresh that
// stamps `obtained_at` when the token response arrives.
let clock = T0;

const refreshed = (accessToken: string) => ({
  status: "refreshed",
  tokens: {
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: HOUR,
    obtained_at: clock / 1000,
  },
});

// A refresh that, like the real one, also writes the row the next session
// read returns.
const refreshedAndStored = (accessToken: string, expiresIn: number = HOUR) => {
  const tokens = {
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: expiresIn,
    refresh_token: "RT",
    obtained_at: clock / 1000,
  };
  mocks.findByMcpServerUuid.mockResolvedValue({
    mcp_server_uuid: SERVER.uuid,
    tokens,
    updated_at: new Date(clock),
  });
  return { status: "refreshed", tokens };
};

const setup = (status = 200) => {
  clock = T0;
  const sent: string[] = [];
  const base = vi.fn(async (_url: string | URL, init?: RequestInit) => {
    sent.push(new Headers(init?.headers).get("Authorization") ?? "");
    return new Response("{}", { status });
  });
  const liveFetch = createLiveTokenFetch(
    SERVER,
    "OLD",
    base,
    () => clock,
    mocks.tryRefreshUpstreamTokens,
  );
  return {
    liveFetch,
    base,
    sent,
    advance: (ms: number) => {
      clock += ms;
    },
    at: (ms: number) => {
      clock = ms;
    },
  };
};

const LIST = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';

const post = (body = '{"jsonrpc":"2.0","id":1,"method":"tools/call"}') => ({
  method: "POST",
  headers: { Authorization: "Bearer STALE-STATIC", "mcp-session-id": "s1" },
  body,
});

beforeEach(() => {
  mocks.findByMcpServerUuid.mockReset();
  mocks.tryRefreshUpstreamTokens.mockReset();
  mocks.log.mockReset();
  clock = T0;
});

describe("createLiveTokenFetch", () => {
  it("sends the stored token while it is fresh, without refreshing", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session("OLD", T0));
    const { liveFetch, sent, base } = setup();

    await liveFetch(SERVER.url, post());
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer OLD", "Bearer OLD"]);
    expect(mocks.tryRefreshUpstreamTokens).not.toHaveBeenCalled();
    // Expiry is read once; later fresh requests do not touch the DB.
    expect(mocks.findByMcpServerUuid).toHaveBeenCalledTimes(1);
    // Other headers pass through untouched.
    const init = base.mock.calls[0][1] as RequestInit;
    expect(new Headers(init.headers).get("mcp-session-id")).toBe("s1");
  });

  it("refreshes before expiry and keeps the new token", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session("OLD", T0));
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () =>
      refreshedAndStored("NEW"),
    );
    const { liveFetch, sent, at, advance } = setup();

    await liveFetch(SERVER.url, post());
    at(T0 + HOUR * 1000 - MAX_REFRESH_SKEW_MS + 1);
    await liveFetch(SERVER.url, post());
    advance(10 * 60 * 1000);
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer OLD", "Bearer NEW", "Bearer NEW"]);
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);
  });

  it("refreshes a token that had already expired when the connection was made", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(
      session("OLD", T0 - 2 * HOUR * 1000),
    );
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () =>
      refreshed("NEW"),
    );
    const { liveFetch, sent } = setup();

    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer NEW"]);
  });

  it("uses a token another path already refreshed instead of refreshing again", async () => {
    mocks.findByMcpServerUuid
      .mockResolvedValueOnce(session("OLD", T0))
      .mockResolvedValueOnce(session("OTHER", T0 + HOUR * 1000));
    const { liveFetch, sent, at } = setup();

    await liveFetch(SERVER.url, post());
    at(T0 + HOUR * 1000);
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer OLD", "Bearer OTHER"]);
    expect(mocks.tryRefreshUpstreamTokens).not.toHaveBeenCalled();
  });

  it("shares one refresh between concurrent requests", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(
      session("OLD", T0 - 2 * HOUR * 1000),
    );
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () =>
      refreshed("NEW"),
    );
    const { liveFetch, sent } = setup();

    await Promise.all([
      liveFetch(SERVER.url, post()),
      liveFetch(SERVER.url, post()),
      liveFetch(SERVER.url, post()),
    ]);

    expect(sent).toEqual(["Bearer NEW", "Bearer NEW", "Bearer NEW"]);
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);
  });

  it("keeps the current token and backs off when the refresh fails", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(
      session("OLD", T0 - 2 * HOUR * 1000),
    );
    mocks.tryRefreshUpstreamTokens.mockResolvedValue({
      status: "failed",
      error: "invalid_grant",
    });
    const { liveFetch, sent, advance } = setup();

    await liveFetch(SERVER.url, post());
    await liveFetch(SERVER.url, post());
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);

    advance(RETRY_COOLDOWN_MS);
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer OLD", "Bearer OLD", "Bearer OLD"]);
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(2);
  });

  it("re-reads an expired session without refresh_token at most once per cooldown", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(
      session("OLD", T0 - 2 * HOUR * 1000, false),
    );
    const { liveFetch, advance } = setup();

    await liveFetch(SERVER.url, post());
    await liveFetch(SERVER.url, post());
    await liveFetch(SERVER.url, post());
    expect(mocks.findByMcpServerUuid).toHaveBeenCalledTimes(1);

    advance(RETRY_COOLDOWN_MS);
    await liveFetch(SERVER.url, post());
    expect(mocks.findByMcpServerUuid).toHaveBeenCalledTimes(2);
  });

  it("dates a reused stored token from the session, not from now", async () => {
    mocks.findByMcpServerUuid
      .mockResolvedValueOnce(session("OLD", T0 - 2 * HOUR * 1000))
      .mockResolvedValue(session("OTHER", T0 - 50 * 60 * 1000));
    mocks.tryRefreshUpstreamTokens.mockResolvedValue({
      status: "refreshed",
      tokens: { access_token: "OTHER", token_type: "Bearer", expires_in: HOUR },
    });
    const { liveFetch, sent, at } = setup();

    await liveFetch(SERVER.url, post());
    // OTHER was stored 50 min before T0, so it is due for refresh at T0+5.
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () =>
      refreshed("NEW"),
    );
    at(T0 + 6 * 60 * 1000);
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer OTHER", "Bearer NEW"]);
  });

  it("never refreshes proactively without a refresh_token", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(
      session("OLD", T0 - 2 * HOUR * 1000, false),
    );
    const { liveFetch, sent } = setup();

    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer OLD"]);
    expect(mocks.tryRefreshUpstreamTokens).not.toHaveBeenCalled();
  });

  it("refreshes once on 401 and retries the request with the new token", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session("OLD", T0));
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () =>
      refreshed("NEW"),
    );
    const sent: string[] = [];
    const bodies: unknown[] = [];
    const base = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      const auth = new Headers(init?.headers).get("Authorization") ?? "";
      sent.push(auth);
      bodies.push(init?.body);
      return new Response("{}", { status: auth === "Bearer OLD" ? 401 : 200 });
    });
    const liveFetch = createLiveTokenFetch(
      SERVER,
      "OLD",
      base,
      () => T0,
      mocks.tryRefreshUpstreamTokens,
    );

    const res = await liveFetch(SERVER.url, post(LIST));

    expect(res.status).toBe(200);
    expect(sent).toEqual(["Bearer OLD", "Bearer NEW"]);
    expect(bodies).toEqual([LIST, LIST]);
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);
  });

  it("returns the 401 when the refresh does not produce a new token", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session("OLD", T0));
    mocks.tryRefreshUpstreamTokens.mockResolvedValue({ status: "failed" });
    const { liveFetch, sent } = setup(401);

    const res = await liveFetch(SERVER.url, post());
    const again = await liveFetch(SERVER.url, post());

    expect(res.status).toBe(401);
    expect(again.status).toBe(401);
    expect(sent).toEqual(["Bearer OLD", "Bearer OLD"]);
    // The cooldown stops a refresh per request.
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);
  });

  it("still sends the request when the session lookup throws", async () => {
    mocks.findByMcpServerUuid.mockRejectedValue(new Error("db down"));
    const { liveFetch, sent } = setup();

    const res = await liveFetch(SERVER.url, post());

    expect(res.status).toBe(200);
    expect(sent).toEqual(["Bearer OLD"]);
  });

  it("dates the token by obtained_at, not by a later updated_at", async () => {
    // Token obtained at T0; an abandoned re-authorization bumped updated_at
    // 50 minutes later.
    mocks.findByMcpServerUuid.mockResolvedValue({
      ...session("OLD", T0 + 50 * 60 * 1000),
      tokens: {
        ...session("OLD", T0).tokens,
        obtained_at: T0 / 1000,
      },
    });
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () =>
      refreshed("NEW"),
    );
    const { liveFetch, sent, at } = setup();

    at(T0 + 56 * 60 * 1000);
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer NEW"]);
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledWith(SERVER, "OLD");
  });

  it("reads expiry once and never refreshes proactively without expires_in", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue({
      ...session("OLD", T0 - 10 * HOUR * 1000),
      tokens: {
        access_token: "OLD",
        token_type: "Bearer",
        refresh_token: "RT",
      },
    });
    const { liveFetch, sent } = setup();

    await liveFetch(SERVER.url, post());
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer OLD", "Bearer OLD"]);
    expect(mocks.findByMcpServerUuid).toHaveBeenCalledTimes(1);
    expect(mocks.tryRefreshUpstreamTokens).not.toHaveBeenCalled();
  });

  it("on 401 uses a token another connection already stored", async () => {
    mocks.findByMcpServerUuid
      .mockResolvedValueOnce(session("OLD", T0))
      .mockResolvedValueOnce(session("OTHER", T0 + 1000));
    const sent: string[] = [];
    const base = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      const auth = new Headers(init?.headers).get("Authorization") ?? "";
      sent.push(auth);
      return new Response("{}", { status: auth === "Bearer OLD" ? 401 : 200 });
    });
    const liveFetch = createLiveTokenFetch(
      SERVER,
      "OLD",
      base,
      () => T0,
      mocks.tryRefreshUpstreamTokens,
    );

    const res = await liveFetch(SERVER.url, post(LIST));

    expect(res.status).toBe(200);
    expect(sent).toEqual(["Bearer OLD", "Bearer OTHER"]);
    expect(mocks.tryRefreshUpstreamTokens).not.toHaveBeenCalled();
  });

  it("shares one 401 refresh between concurrent requests", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session("OLD", T0));
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () =>
      refreshed("NEW"),
    );
    const sent: string[] = [];
    const base = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      const auth = new Headers(init?.headers).get("Authorization") ?? "";
      sent.push(auth);
      return new Response("{}", { status: auth === "Bearer OLD" ? 401 : 200 });
    });
    const liveFetch = createLiveTokenFetch(
      SERVER,
      "OLD",
      base,
      () => T0,
      mocks.tryRefreshUpstreamTokens,
    );

    const statuses = await Promise.all(
      [1, 2, 3].map(
        async () => (await liveFetch(SERVER.url, post(LIST))).status,
      ),
    );

    expect(statuses).toEqual([200, 200, 200]);
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);
    expect(sent.filter((h) => h === "Bearer NEW")).toHaveLength(3);
  });

  it("checks the session again once the database is back", async () => {
    mocks.findByMcpServerUuid.mockRejectedValueOnce(new Error("db down"));
    mocks.findByMcpServerUuid.mockResolvedValue(session("STORED", T0));
    const { liveFetch, sent, advance } = setup();

    await liveFetch(SERVER.url, post());
    await liveFetch(SERVER.url, post());
    advance(RETRY_COOLDOWN_MS);
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer OLD", "Bearer OLD", "Bearer STORED"]);
    expect(mocks.findByMcpServerUuid).toHaveBeenCalledTimes(2);
  });

  it("never writes token values to the log", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(
      session("OLD", T0 - 2 * HOUR * 1000),
    );
    mocks.tryRefreshUpstreamTokens.mockRejectedValue(
      new Error('Failed query\nparams: {"access_token":"SECRET"}'),
    );
    const { liveFetch } = setup(401);

    await liveFetch(SERVER.url, post());

    expect(mocks.log).toHaveBeenCalled();
    expect(JSON.stringify(mocks.log.mock.calls)).not.toContain("SECRET");
  });
});

describe("replay after a 401", () => {
  const rejectOld = () => {
    const sent: { auth: string; body: unknown; method: string }[] = [];
    const base = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      const auth = new Headers(init?.headers).get("Authorization") ?? "";
      sent.push({ auth, body: init?.body, method: init?.method ?? "GET" });
      return new Response("{}", { status: auth === "Bearer OLD" ? 401 : 200 });
    });
    const liveFetch = createLiveTokenFetch(
      SERVER,
      "OLD",
      base,
      () => T0,
      mocks.tryRefreshUpstreamTokens,
    );
    return { sent, liveFetch };
  };

  beforeEach(() => {
    mocks.findByMcpServerUuid.mockResolvedValue(session("OLD", T0));
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () =>
      refreshed("NEW"),
    );
  });

  it("runs a tools/call once, renews the token and hands the 401 back", async () => {
    const { sent, liveFetch } = rejectOld();
    const toolCall = JSON.stringify({
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: { name: "send_email", arguments: {} },
    });

    const first = await liveFetch(SERVER.url, post(toolCall));

    expect(first.status).toBe(401);
    expect(sent.filter((s) => s.body === toolCall)).toHaveLength(1);
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);

    const next = await liveFetch(SERVER.url, post(toolCall));
    expect(next.status).toBe(200);
    expect(sent.map((s) => s.auth)).toEqual(["Bearer OLD", "Bearer NEW"]);
  });

  it("does not replay a DELETE", async () => {
    const { sent, liveFetch } = rejectOld();

    const res = await liveFetch(SERVER.url, { method: "DELETE" });

    expect(res.status).toBe(401);
    expect(sent).toHaveLength(1);
  });

  it("replays a listing, ping, the initialized notification and the stream GET", async () => {
    for (const init of [
      post('{"jsonrpc":"2.0","id":1,"method":"tools/list"}'),
      post('{"jsonrpc":"2.0","id":1,"method":"prompts/list"}'),
      post('{"jsonrpc":"2.0","id":1,"method":"resources/list"}'),
      post('{"jsonrpc":"2.0","id":1,"method":"resources/templates/list"}'),
      post('{"jsonrpc":"2.0","id":1,"method":"ping"}'),
      post('{"jsonrpc":"2.0","method":"notifications/initialized"}'),
      { method: "GET" },
    ]) {
      mocks.tryRefreshUpstreamTokens.mockClear();
      const { sent, liveFetch } = rejectOld();

      const res = await liveFetch(SERVER.url, init);

      expect(res.status).toBe(200);
      expect(sent.map((s) => s.auth)).toEqual(["Bearer OLD", "Bearer NEW"]);
    }
  });

  it("does not replay a custom listing, resources/read, initialize or a mixed batch", async () => {
    for (const body of [
      '{"jsonrpc":"2.0","id":1,"method":"payments/list"}',
      '{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"x"}}',
      '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}',
      '[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call"}]',
    ]) {
      mocks.tryRefreshUpstreamTokens.mockClear();
      const { sent, liveFetch } = rejectOld();

      const res = await liveFetch(SERVER.url, post(body));

      expect(res.status).toBe(401);
      expect(sent).toHaveLength(1);
      // The token is still renewed for the next request.
      expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);
    }
  });

  it("classifies requests for replay", () => {
    const body = (b: unknown) => ({ method: "POST", body: JSON.stringify(b) });
    expect(isReplaySafeRequest(undefined)).toBe(true);
    expect(isReplaySafeRequest(body({ method: "ping" }))).toBe(true);
    expect(isReplaySafeRequest(body({ method: "tools/list" }))).toBe(true);
    expect(
      isReplaySafeRequest(
        body([{ method: "tools/list" }, { method: "resources/list" }]),
      ),
    ).toBe(true);
    expect(isReplaySafeRequest(body({ method: "tools/call" }))).toBe(false);
    expect(isReplaySafeRequest(body({ method: "payments/list" }))).toBe(false);
    expect(isReplaySafeRequest(body({ method: "resources/read" }))).toBe(false);
    expect(isReplaySafeRequest(body({ method: "initialize" }))).toBe(false);
    expect(
      isReplaySafeRequest(body([{ method: "ping" }, { method: "tools/call" }])),
    ).toBe(false);
    expect(isReplaySafeRequest(body({ id: 1, result: {} }))).toBe(false);
    expect(isReplaySafeRequest(body([]))).toBe(false);
    expect(isReplaySafeRequest({ method: "POST", body: "not json" })).toBe(
      false,
    );
    expect(isReplaySafeRequest({ method: "DELETE" })).toBe(false);
  });
});

describe("short-lived tokens", () => {
  it("renews a 60 s token once per window, not on every request", async () => {
    const LIFE = 60;
    let tick = 0;
    const issue = (n: number) => refreshedAndStored(`T${n}`, LIFE);
    mocks.findByMcpServerUuid.mockResolvedValue({
      ...session("OLD", T0),
      tokens: {
        access_token: "OLD",
        token_type: "Bearer",
        expires_in: LIFE,
        refresh_token: "RT",
      },
    });
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () =>
      issue(++tick),
    );
    const { liveFetch, sent, advance } = setup();

    // Two minutes of traffic, one request a second.
    for (let i = 0; i < 120; i++) {
      await liveFetch(SERVER.url, post());
      advance(1000);
    }

    // skew = 6 s, minimum interval = 30 s: a renewal at ~54 s into each
    // token's life, i.e. two or three in two minutes, never one per request.
    expect(mocks.tryRefreshUpstreamTokens.mock.calls.length).toBeGreaterThan(0);
    expect(
      mocks.tryRefreshUpstreamTokens.mock.calls.length,
    ).toBeLessThanOrEqual(3);
    expect(new Set(sent).size).toBe(
      mocks.tryRefreshUpstreamTokens.mock.calls.length + 1,
    );
  });

  it("never sends an expired token when tokens live shorter than the 30 s floor", async () => {
    // A provider that hands out 20 s tokens and a backend that answers 200
    // regardless: only the proactive renewal keeps the bearer valid.
    const LIFE = 20;
    const expiry = new Map<string, number>([["OLD", T0 + LIFE * 1000]]);
    mocks.findByMcpServerUuid.mockResolvedValue({
      ...session("OLD", T0),
      tokens: {
        access_token: "OLD",
        token_type: "Bearer",
        expires_in: LIFE,
        refresh_token: "RT",
      },
    });
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () => {
      const token = `T${clock}`;
      expiry.set(token, clock + LIFE * 1000);
      return refreshedAndStored(token, LIFE);
    });
    const { liveFetch, sent, advance } = setup();
    const sentAt: number[] = [];

    for (let i = 0; i < 120; i++) {
      await liveFetch(SERVER.url, post());
      sentAt.push(clock);
      advance(1000);
    }

    const expired = sent.filter((auth, i) => {
      const token = auth.replace("Bearer ", "");
      return sentAt[i] >= (expiry.get(token) ?? 0);
    });
    expect(expired).toEqual([]);
    // Renewed about once per token, not on every request.
    expect(
      mocks.tryRefreshUpstreamTokens.mock.calls.length,
    ).toBeLessThanOrEqual(Math.ceil(120 / (LIFE - 2)) + 1);
  });

  it("scales the skew and the interval with the token's lifetime", () => {
    expect(refreshSkewMs(3600_000)).toBe(MAX_REFRESH_SKEW_MS);
    expect(refreshSkewMs(60_000)).toBe(6_000);
    expect(refreshSkewMs(undefined)).toBe(MAX_REFRESH_SKEW_MS);
    expect(minRefreshIntervalMs(3600_000)).toBe(1800_000);
    // 20 s token: the 30 s floor would outlast it; capped at lifetime − skew.
    expect(minRefreshIntervalMs(20_000)).toBe(18_000);
    expect(minRefreshIntervalMs(120_000)).toBe(60_000);
    expect(minRefreshIntervalMs(undefined)).toBe(30_000);
  });
});

describe("a session that disappears", () => {
  it("stops sending the old bearer within a minute of deletion while the backend answers 200", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session("OLD", T0));
    const { liveFetch, sent, advance } = setup(200);

    await liveFetch(SERVER.url, post());
    mocks.findByMcpServerUuid.mockResolvedValue(undefined);
    advance(30_000);
    await liveFetch(SERVER.url, post());
    advance(30_000);
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer OLD", "Bearer OLD", ""]);
  });

  it("switches to a re-authorized token within a minute while the backend answers 200", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session("OLD", T0));
    const { liveFetch, sent, advance } = setup(200);

    await liveFetch(SERVER.url, post());
    mocks.findByMcpServerUuid.mockResolvedValue(session("REAUTH", T0 + 1000));
    advance(59_000);
    await liveFetch(SERVER.url, post());
    advance(1_000);
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["Bearer OLD", "Bearer OLD", "Bearer REAUTH"]);
    expect(mocks.tryRefreshUpstreamTokens).not.toHaveBeenCalled();
  });

  it("stops sending the old bearer once the session is gone", async () => {
    mocks.findByMcpServerUuid.mockResolvedValueOnce(session("OLD", T0));
    const { liveFetch, sent, advance } = setup(401);

    await liveFetch(SERVER.url, post(LIST));
    // The session is deleted; the 401 makes the fetch re-read it.
    mocks.findByMcpServerUuid.mockResolvedValue(undefined);
    advance(RETRY_COOLDOWN_MS);
    await liveFetch(SERVER.url, post(LIST));
    await liveFetch(SERVER.url, post(LIST));

    expect(sent[0]).toBe("Bearer OLD");
    expect(sent.slice(1).every((h) => h === "")).toBe(true);
    expect(sent.slice(1).length).toBeGreaterThan(0);
  });

  it("sends no bearer when the session is already gone on the first request", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(undefined);
    const { liveFetch, sent } = setup();

    await liveFetch(SERVER.url, post());

    expect(sent).toEqual([""]);
  });

  it("stops sending the bearer when a refresh finds the session removed", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(
      session("OLD", T0 - 2 * HOUR * 1000),
    );
    mocks.tryRefreshUpstreamTokens.mockResolvedValue({ status: "no_session" });
    const { liveFetch, sent } = setup();

    await liveFetch(SERVER.url, post());

    expect(sent).toEqual([""]);
  });

  it("picks the session up again when someone authorizes from the Inspector", async () => {
    mocks.findByMcpServerUuid.mockResolvedValueOnce(undefined);
    const { liveFetch, sent, advance } = setup();

    await liveFetch(SERVER.url, post());
    mocks.findByMcpServerUuid.mockResolvedValue(session("REAUTH", T0));
    advance(RETRY_COOLDOWN_MS);
    await liveFetch(SERVER.url, post());

    expect(sent).toEqual(["", "Bearer REAUTH"]);
  });
});

describe("tokenExpiresAt", () => {
  it("accepts a numeric string expires_in", () => {
    expect(tokenExpiresAt({ expires_in: "3600" }, T0)).toBe(T0 + HOUR * 1000);
  });

  it("prefers obtained_at over the fallback timestamp", () => {
    expect(
      tokenExpiresAt({ expires_in: HOUR, obtained_at: T0 / 1000 }, T0 + 99999),
    ).toBe(T0 + HOUR * 1000);
  });

  it("is undefined without a usable expires_in", () => {
    expect(tokenExpiresAt({}, T0)).toBeUndefined();
    expect(tokenExpiresAt({ expires_in: 0 }, T0)).toBeUndefined();
    expect(tokenExpiresAt({ expires_in: "soon" }, T0)).toBeUndefined();
  });
});
