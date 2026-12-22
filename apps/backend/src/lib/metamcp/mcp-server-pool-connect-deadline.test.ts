/**
 * Pool-level regression for how long a connect may hold its reservation,
 * driven through the real connect path: pool admission,
 * `connectMetaMcpClient`, `createMetaMcpClient`, and the installed SDK's
 * `Client` and `StreamableHTTPClientTransport`. Only the guarded fetch is
 * replaced, by a fake backend that allocates a session in its `initialize`
 * answer (the `mcp-session-id` header) and answers `initialize` and the
 * initialized notification after delays the test sets, or never. It counts
 * the sessions it hands out and the session DELETEs it receives, which is how
 * a session leaked by a closed transport shows up.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const backends = vi.hoisted(() => {
  const state = {
    // Null means the message is never answered.
    initializeDelayMs: 0 as number | null,
    initializedDelayMs: 0 as number | null,
  };
  const http = {
    sessionsCreated: [] as string[],
    sessionsDeleted: [] as string[],
    initializePosts: [] as AbortSignal[],
    initializedPosts: [] as { session: string | null; signal: AbortSignal }[],
  };

  /** Answer after `delayMs` (never when null) unless the request aborts. */
  const answerAfter = (
    signal: AbortSignal | undefined,
    delayMs: number | null,
    answer: () => Response,
  ): Promise<Response> =>
    new Promise((resolve, reject) => {
      const timer =
        delayMs === null
          ? undefined
          : setTimeout(() => resolve(answer()), delayMs);
      signal?.addEventListener(
        "abort",
        () => {
          clearTimeout(timer);
          reject(signal.reason);
        },
        { once: true },
      );
    });

  const fetch = async (
    _input: string | URL,
    init: RequestInit = {},
  ): Promise<Response> => {
    const method = init.method ?? "GET";
    const signal = init.signal ?? undefined;
    const session = new Headers(init.headers).get("mcp-session-id");
    if (method === "GET") {
      // No standalone server-to-client stream; the SDK treats 405 as that.
      return new Response(null, { status: 405 });
    }
    if (method === "DELETE") {
      http.sessionsDeleted.push(session ?? "");
      return new Response(null, { status: 200 });
    }
    const message = JSON.parse(String(init.body)) as {
      id?: number;
      method: string;
      params?: { protocolVersion?: string };
    };
    if (message.method === "initialize") {
      if (signal) http.initializePosts.push(signal);
      return answerAfter(signal, state.initializeDelayMs, () => {
        // The session exists from the moment the backend answers.
        const id = `http-session-${http.sessionsCreated.length + 1}`;
        http.sessionsCreated.push(id);
        const reply = {
          jsonrpc: "2.0",
          id: message.id,
          result: {
            protocolVersion: message.params?.protocolVersion,
            capabilities: { tools: {} },
            serverInfo: { name: "stream", version: "1.0.0" },
          },
        };
        return new Response(JSON.stringify(reply), {
          status: 200,
          headers: {
            "content-type": "application/json",
            "mcp-session-id": id,
          },
        });
      });
    }
    if (message.method === "notifications/initialized") {
      if (signal) http.initializedPosts.push({ session, signal });
      return answerAfter(
        signal,
        state.initializedDelayMs,
        () => new Response(null, { status: 202 }),
      );
    }
    return new Response(null, { status: 202 });
  };

  return { fetch, state, http };
});

vi.mock("./url-guard", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./url-guard")>()),
  createGuardedFetch: () => backends.fetch,
}));
vi.mock("../config.service", () => ({
  configService: {
    getSessionLifetime: vi.fn().mockResolvedValue(null),
    // The production default (MCP_MAX_ATTEMPTS), so the retry loop is real.
    getMcpMaxAttempts: vi.fn().mockResolvedValue(3),
  },
}));
vi.mock("../../db/repositories/index", () => ({
  mcpServersRepository: {},
}));
vi.mock("../../db/repositories/mcp-servers.repo", () => ({
  mcpServersRepository: {},
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
import { DEFAULT_REQUEST_TIMEOUT_MSEC } from "@modelcontextprotocol/sdk/shared/protocol.js";
import type { ServerParameters } from "@repo/zod-types";

import logger from "@/utils/logger";

import { metamcpLogStore } from "./log-store";
import {
  McpServerPool,
  SHUTDOWN_PENDING_CONNECT_WAIT_MS,
} from "./mcp-server-pool";

const PoolConstructor = McpServerPool as unknown as new (
  defaultIdleCount?: number,
  maxTotalConnections?: number,
  maxConnectionsPerServer?: number,
) => McpServerPool;

type Internals = {
  cleanupTimer: NodeJS.Timeout | null;
  healthCheckTimer: NodeJS.Timeout | null;
  toolsSweepTimer: NodeJS.Timeout | null;
  getTotalConnectionCount: () => number;
  countConnectionsForServer: (serverUuid: string) => number;
};

const stream = {
  uuid: "stream",
  name: "stream-http",
  description: "Synthetic backend",
  type: "STREAMABLE_HTTP",
  url: "http://stream-backend:3000/stream/mcp",
  created_at: "2026-10-07T00:00:00.000Z",
  status: "ACTIVE",
} satisfies ServerParameters;

// Production caps (MAX_TOTAL_CONNECTIONS / MAX_CONNECTIONS_PER_SERVER).
const MAX_TOTAL = 200;
const MAX_PER_SERVER = 50;

// Three timed-out `initialize` requests (the mocked default) plus the 1 s and 2
// s backoff sleeps between them; Math.random is pinned so there is no jitter.
const WHOLE_CONNECT_MS = 3 * DEFAULT_REQUEST_TIMEOUT_MSEC + 1000 + 2000;

describe("McpServerPool connect duration (real SDK connect path)", () => {
  let pool: McpServerPool;
  let internals: Internals;

  // The pool's maintenance sweeps open their own idle connects (and ping
  // idle clients) every 60 s. Stop them where a test isolates one connect.
  const stopMaintenance = () => {
    for (const timer of [
      internals.cleanupTimer,
      internals.healthCheckTimer,
      internals.toolsSweepTimer,
    ]) {
      if (timer) clearInterval(timer);
    }
  };

  beforeEach(() => {
    vi.useFakeTimers();
    backends.state.initializeDelayMs = 0;
    backends.state.initializedDelayMs = 0;
    backends.http.sessionsCreated.length = 0;
    backends.http.sessionsDeleted.length = 0;
    backends.http.initializePosts.length = 0;
    backends.http.initializedPosts.length = 0;
    vi.spyOn(Math, "random").mockReturnValue(0);
    vi.spyOn(metamcpLogStore, "record").mockImplementation(() => {});
    vi.spyOn(logger, "info").mockImplementation(() => {});
    vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(logger, "warn").mockImplementation(() => {});
    pool = new PoolConstructor(1, MAX_TOTAL, MAX_PER_SERVER);
    internals = pool as unknown as Internals;
  });

  afterEach(async () => {
    const shutdown = pool.cleanupAll();
    await vi.advanceTimersByTimeAsync(SHUTDOWN_PENDING_CONNECT_WAIT_MS);
    await shutdown;
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("releases a hung connect's per-server and global reservation when its attempts run out", async () => {
    stopMaintenance();
    backends.state.initializeDelayMs = null;
    const startedAt = Date.now();
    let settled = false;
    const session = pool
      .getSession("session", stream.uuid, stream, "namespace")
      .finally(() => {
        settled = true;
      });
    await vi.advanceTimersByTimeAsync(0);

    // Reserved against both caps while `initialize` waits for its answer.
    expect(pool.getPoolStatus().pending).toBe(1);
    expect(internals.countConnectionsForServer(stream.uuid)).toBe(1);
    expect(internals.getTotalConnectionCount()).toBe(1);
    expect(backends.http.initializePosts).toHaveLength(1);

    // The SDK's own request timeout ends each attempt, on the wire too.
    await vi.advanceTimersByTimeAsync(DEFAULT_REQUEST_TIMEOUT_MSEC - 1);
    expect(backends.http.initializePosts[0].aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(backends.http.initializePosts[0].aborted).toBe(true);

    // Retries keep the reservation.
    await vi.advanceTimersByTimeAsync(
      WHOLE_CONNECT_MS - DEFAULT_REQUEST_TIMEOUT_MSEC - 1,
    );
    expect(settled).toBe(false);
    expect(pool.getPoolStatus().pending).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(settled).toBe(true);
    await expect(session).resolves.toBeUndefined();

    // Both reservations are back to baseline.
    expect(pool.getPoolStatus().pending).toBe(0);
    expect(internals.countConnectionsForServer(stream.uuid)).toBe(0);
    expect(internals.getTotalConnectionCount()).toBe(0);
    expect(pool.getPoolStatus().lastConnectFailureAt?.[stream.uuid]).toBe(
      startedAt + WHOLE_CONNECT_MS,
    );
    expect(backends.http.initializePosts).toHaveLength(3);
    expect(backends.http.initializePosts.every((s) => s.aborted)).toBe(true);

    // Nothing reconnects behind the pool's back afterwards.
    await vi.advanceTimersByTimeAsync(10 * DEFAULT_REQUEST_TIMEOUT_MSEC);
    expect(backends.http.initializePosts).toHaveLength(3);
    expect(internals.getTotalConnectionCount()).toBe(0);
  });

  it("never closes a Streamable HTTP transport after initialize allocated its session: a hung initialized notification costs one session, not one per retry", async () => {
    stopMaintenance();
    // `initialize` answers at once and allocates a backend session; the
    // initialized-notification POST that follows never answers. In
    // production the guarded fetch's idle timeout ends that POST; this fake
    // never does, so anything that closes the transport here is ours.
    backends.state.initializedDelayMs = null;
    let settled = false;
    void pool
      .getSession("session", stream.uuid, stream, "namespace")
      .finally(() => {
        settled = true;
      });

    await vi.advanceTimersByTimeAsync(0);
    expect(backends.http.sessionsCreated).toEqual(["http-session-1"]);
    expect(backends.http.initializedPosts).toHaveLength(1);
    expect(backends.http.initializedPosts[0].session).toBe("http-session-1");

    // Well past any whole-connect budget: three 60 s attempts plus backoff.
    await vi.advanceTimersByTimeAsync(10 * 60_000);

    // One session handed out, none abandoned: the transport holding it was
    // never closed (its in-flight POST was never aborted) and no retry
    // opened another.
    expect(backends.http.sessionsCreated).toEqual(["http-session-1"]);
    expect(backends.http.sessionsDeleted).toEqual([]);
    expect(backends.http.initializedPosts).toHaveLength(1);
    expect(backends.http.initializedPosts[0].signal.aborted).toBe(false);
    expect(settled).toBe(false);
    // The slot stays reserved while its transport, and the backend session
    // behind it, are open: releasing it now would let the caps overshoot.
    expect(pool.getPoolStatus().pending).toBe(1);
    expect(internals.countConnectionsForServer(stream.uuid)).toBe(1);
  });

  it("lets a Streamable HTTP handshake finish past 60 s: initialize at 55 s, initialized notification 10 s later", async () => {
    stopMaintenance();
    // The SDK's 60 s timeout covers `initialize` alone, so this handshake
    // succeeds without any deadline of ours; a 60 s budget over the whole
    // connect would cut it at 60 s, inside the notification's round trip.
    backends.state.initializeDelayMs = 55_000;
    backends.state.initializedDelayMs = 10_000;
    const handshakeMs = 55_000 + 10_000;
    let settled = false;
    const session = pool
      .getSession("session", stream.uuid, stream, "namespace")
      .finally(() => {
        settled = true;
      });

    await vi.advanceTimersByTimeAsync(handshakeMs - 1);
    expect(settled).toBe(false);
    expect(backends.http.sessionsCreated).toEqual(["http-session-1"]);
    await vi.advanceTimersByTimeAsync(1);
    expect(settled).toBe(true);
    const client = await session;
    expect(client).toBeDefined();
    expect(pool.getPoolStatus().active).toBe(1);
    expect(backends.http.initializedPosts).toHaveLength(1);
    expect(backends.http.initializedPosts[0].signal.aborted).toBe(false);

    // The idle replacement started after publication takes the same path
    // and lands too: two live sessions, none abandoned or deleted.
    await vi.advanceTimersByTimeAsync(2 * handshakeMs);
    expect(backends.http.sessionsCreated).toEqual([
      "http-session-1",
      "http-session-2",
    ]);
    expect(backends.http.sessionsDeleted).toEqual([]);
    expect(
      backends.http.initializedPosts.some((post) => post.signal.aborted),
    ).toBe(false);
    expect(pool.getPoolStatus()).toMatchObject({
      active: 1,
      idle: 1,
      pending: 0,
    });
  });

  it("keeps a hung backend's pinned slots bounded under sustained session demand", async () => {
    // Production shape: maintenance sweeps running, a new public session
    // for the hung backend every 10 s for 20 minutes. Each connect
    // holds its slot for at most WHOLE_CONNECT_MS, so at most that window's
    // arrivals, plus the single guarded idle connect the health sweep keeps
    // retrying, are ever pinned.
    backends.state.initializeDelayMs = null;
    const arrivalMs = 10_000;
    const bound = Math.ceil(WHOLE_CONNECT_MS / arrivalMs) + 1;
    expect(bound).toBeLessThan(MAX_PER_SERVER);

    let peak = 0;
    const sample = () => {
      const pinned = internals.countConnectionsForServer(stream.uuid);
      peak = Math.max(peak, pinned);
      // Nothing else is connected: every pinned slot is a hung connect.
      expect(internals.getTotalConnectionCount()).toBe(pinned);
    };
    for (let i = 0; i < 120; i++) {
      void pool.getSession(`session-${i}`, stream.uuid, stream, "namespace");
      await vi.advanceTimersByTimeAsync(0);
      sample();
      await vi.advanceTimersByTimeAsync(arrivalMs);
      sample();
    }
    expect(peak).toBeLessThanOrEqual(bound);

    // Demand stops: every session connect drains within that window. Only the
    // health sweep's single idle retry can still be in flight.
    await vi.advanceTimersByTimeAsync(WHOLE_CONNECT_MS);
    expect(
      internals.countConnectionsForServer(stream.uuid),
    ).toBeLessThanOrEqual(1);
    expect(internals.getTotalConnectionCount()).toBeLessThanOrEqual(1);
  });
});
