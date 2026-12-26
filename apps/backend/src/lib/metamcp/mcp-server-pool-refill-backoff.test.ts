/**
 * How often the pool dials a tool server on its own while that server keeps
 * failing (issue #334, point 3).
 *
 * The health sweep runs every 60 s and dials every known server that has no
 * idle connection. Without a backoff, a server that answers 401 got 1,440
 * failed dials a day, each one a row in `gateway_events`. The claims here:
 * those dials are spaced out per server, a client request is never held back
 * by that, and no state outlives the server or the settings it is about.
 *
 * Driven through the real timers (faked clock), pool, connect loop and SDK
 * client. Only the network is replaced, so a dial is counted where the tool
 * server would see it, as an `initialize` request, and a row where the
 * connect loop hands it to the log store.
 */
import type { ServerParameters } from "@repo/zod-types";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const net = vi.hoisted(() => {
  type Backend = {
    answer: "up" | "401" | "refused";
    /** How long the answer to `initialize` takes. */
    delayMs: number;
    /** When each `initialize` arrived. */
    dials: number[];
  };
  const backends = new Map<string, Backend>();

  const fetch = async (
    input: string | URL,
    init: RequestInit = {},
  ): Promise<Response> => {
    const backend = backends.get(new URL(String(input)).hostname);
    if (!backend) throw new Error(`no such backend: ${String(input)}`);
    const method = init.method ?? "GET";
    if (method === "GET") return new Response(null, { status: 405 });
    if (method === "DELETE") return new Response(null, { status: 200 });
    const message = JSON.parse(String(init.body)) as {
      id?: number;
      method: string;
      params?: { protocolVersion?: string };
    };
    if (message.method === "initialize") {
      backend.dials.push(Date.now());
      if (backend.delayMs) {
        await new Promise((done) => setTimeout(done, backend.delayMs));
      }
    }
    if (backend.answer === "refused") {
      throw new TypeError("fetch failed", {
        cause: Object.assign(new Error("connect ECONNREFUSED"), {
          code: "ECONNREFUSED",
        }),
      });
    }
    if (backend.answer === "401") return new Response("no", { status: 401 });
    if (message.id === undefined) return new Response(null, { status: 202 });
    return Response.json({
      jsonrpc: "2.0",
      id: message.id,
      result:
        message.method === "initialize"
          ? {
              protocolVersion: message.params?.protocolVersion,
              capabilities: { tools: {} },
              serverInfo: { name: "fake", version: "1" },
            }
          : message.method === "tools/list"
            ? { tools: [] }
            : {},
    });
  };
  return { backends, fetch, findAll: vi.fn() };
});

vi.mock("./url-guard", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./url-guard")>()),
  createGuardedFetch: () => net.fetch,
}));
vi.mock("../config.service", () => ({
  configService: {
    getSessionLifetime: vi.fn().mockResolvedValue(null),
    // The production default, so a server that is down is tried three times.
    getMcpMaxAttempts: vi.fn().mockResolvedValue(3),
  },
}));
vi.mock("../../db/repositories/index", () => ({ mcpServersRepository: {} }));
vi.mock("../../db/repositories/mcp-servers.repo", () => ({
  mcpServersRepository: { findAll: net.findAll },
}));

import logger from "@/utils/logger";

import { metamcpLogStore } from "./log-store";
import { McpServerPool } from "./mcp-server-pool";
import { toolsListRenotifyWatch } from "./tools-list-renotify";

const PoolConstructor = McpServerPool as unknown as new (
  defaultIdleCount?: number,
  maxTotalConnections?: number,
) => McpServerPool;

type Internals = {
  refillBackoff: Map<string, unknown>;
  maxTotalConnections: number;
};

const MINUTE = 60_000;

let pool: McpServerPool;
let internals: Internals;
let startedAt: number;
let record: ReturnType<typeof vi.spyOn>;

const server = (name: string): ServerParameters => ({
  uuid: `uuid-${name}`,
  name,
  description: "",
  type: "STREAMABLE_HTTP",
  url: `http://${name}/mcp`,
  created_at: "2026-12-25T00:00:00.000Z",
  status: "ACTIVE",
});

const backend = (name: string) => {
  const found = net.backends.get(name);
  if (!found) throw new Error(`no such backend: ${name}`);
  return found;
};

/** Add a server the way the admin page does: that dials it once, at once. */
const add = async (
  name: string,
  answer: "up" | "401" | "refused",
): Promise<ServerParameters> => {
  net.backends.set(name, { answer, delayMs: 0, dials: [] });
  const params = server(name);
  net.findAll.mockResolvedValue(
    Array.from(net.backends.keys(), (known) => ({ uuid: `uuid-${known}` })),
  );
  void pool.ensureIdleSessionForNewServer(params.uuid, params);
  await vi.advanceTimersByTimeAsync(0);
  return params;
};

/** Let the clock run to half a minute past `minute`. */
const runPast = (minute: number) =>
  vi.advanceTimersByTimeAsync(
    startedAt + minute * MINUTE + MINUTE / 2 - Date.now(),
  );

/** The minute of each dial. */
const dials = (name: string) =>
  backend(name).dials.map((at) => (at - startedAt) / MINUTE);

/** The connect-failure rows of a server. */
const failureRows = (name: string) =>
  (
    record.mock.calls as unknown as [{ serverName: string; message: string }][]
  ).filter(
    ([row]) =>
      row.serverName === name && /^Connect attempt .* failed/.test(row.message),
  );

const startPool = (maxTotalConnections = 100) => {
  pool = new PoolConstructor(1, maxTotalConnections);
  internals = pool as unknown as Internals;
  startedAt = Date.now();
};

beforeEach(() => {
  vi.useFakeTimers();
  net.backends.clear();
  net.findAll.mockReset();
  // No jitter in the connect loop's own retry sleeps (1 s, then 2 s).
  vi.spyOn(Math, "random").mockReturnValue(0);
  record = vi.spyOn(metamcpLogStore, "record").mockImplementation(() => {});
  for (const level of ["info", "warn", "error"] as const) {
    vi.spyOn(logger, level).mockImplementation(() => {});
  }
  vi.spyOn(console, "log").mockImplementation(() => {});
  startPool();
});

afterEach(async () => {
  const stopped = pool.cleanupAll();
  await vi.advanceTimersByTimeAsync(MINUTE);
  await stopped;
  vi.clearAllTimers();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("refill of a server that keeps failing", () => {
  it("waits 1, 2, 4 and then 5 minutes between its dials", async () => {
    await add("refusing", "401");

    await runPast(24);

    // 0 is the dial for adding it; the sweep's own first dial is at 1.
    expect(dials("refusing")).toEqual([0, 1, 2, 4, 8, 13, 18, 23]);
  });

  it("keeps that rhythm when a dial takes seconds to fail", async () => {
    await add("down", "refused");

    await runPast(14);

    // Three attempts per dial, 1 s and 2 s apart, so the failure is known
    // three seconds after the sweep. That must not cost a whole sweep.
    const firstAttempts = dials("down").filter((_, i) => i % 3 === 0);
    expect(firstAttempts).toEqual([0, 1, 2, 4, 8, 13]);
    expect(dials("down")).toHaveLength(18);
  });

  it("waits after a dial that hangs, and never runs two at once", async () => {
    await add("hanging", "401");
    backend("hanging").delayMs = 50_000;

    await runPast(15);

    // Each dial fails 50 s after it began. The wait counts from there, to the
    // nearest sweep.
    expect(dials("hanging")).toEqual([0, 1, 3, 6, 11]);
  });

  it("still writes a row for every failed attempt, about 290 a day instead of 1,440", async () => {
    await add("refusing", "401");
    await add("down", "refused");

    await runPast(24 * 60);

    // Minutes 1, 2, 4 and 8, then every fifth one, and the dial at 0.
    expect(dials("refusing")).toHaveLength(291);
    expect(failureRows("refusing")).toHaveLength(291);
    expect(failureRows("down")).toHaveLength(3 * 291);
  });

  it("spaces out each server on its own", async () => {
    await add("refusing", "401");
    await add("healthy", "up");
    await runPast(4);
    await add("late", "401");

    await runPast(13);

    expect(dials("refusing")).toEqual([0, 1, 2, 4, 8, 13]);
    expect(dials("late")).toEqual([4.5, 5, 6, 8, 12]);
    expect(dials("healthy")).toEqual([0]);
  });

  it("starts over after the refill reached the server", async () => {
    await add("flapping", "401");
    await runPast(4);
    backend("flapping").answer = "up";
    await runPast(8);
    expect(pool.getPoolStatus().idle).toBe(1);
    expect(internals.refillBackoff.size).toBe(0);

    backend("flapping").answer = "401";
    await runPast(16);

    // Reached at 8. At 9 the idle connection stops answering its ping.
    expect(dials("flapping")).toEqual([0, 1, 2, 4, 8, 9, 10, 12, 16]);
  });

  it("does not count a dial that a connection cap refused", async () => {
    startPool(0);
    await add("fine", "up");
    await runPast(10);
    expect(dials("fine")).toEqual([]);

    internals.maxTotalConnections = 100;
    await runPast(11);

    expect(dials("fine")).toEqual([11]);
  });
});

describe("a client request while the refill waits", () => {
  it("dials at once, and its failures only start the current wait again", async () => {
    const params = await add("refusing", "401");
    await runPast(6);
    await vi.advanceTimersByTimeAsync(MINUTE / 4);

    for (let request = 0; request < 10; request++) {
      expect(
        await pool.getSession(`session-${request}`, params.uuid, params),
      ).toBeUndefined();
    }
    await runPast(16);

    // The refill was in its 4 minute wait, due at 8. It waits 4 minutes from
    // the requests, not 1 (started over) and not 5 (counted), and then goes on.
    expect(dials("refusing")).toEqual([
      ...[0, 1, 2, 4],
      ...Array<number>(10).fill(6.75),
      ...[11, 16],
    ]);
  });

  it("ends the backoff when it reaches the server", async () => {
    const params = await add("flapping", "401");
    await runPast(4);
    backend("flapping").answer = "up";

    expect(await pool.getSession("session", params.uuid, params)).toBeDefined();
    await vi.advanceTimersByTimeAsync(0);
    expect(internals.refillBackoff.size).toBe(0);
    backend("flapping").answer = "401";
    await runPast(13);

    // At 4.5 the request's connection and the spare that follows it. From 5 on
    // both are dead, and the refill starts over. At 6 the sweep also gives up
    // the session's connection, which must not dial a second time.
    expect(dials("flapping")).toEqual([0, 1, 2, 4, 4.5, 4.5, 5, 6, 8, 12]);
  });
});

describe("the re-notify probe beside the refill", () => {
  // An open session that is missing the server's tools has it probed after 2,
  // 4, 8, 15, 30 and then every 60 seconds (tools-list-renotify.ts).
  it("keeps its own schedule, and the refill stays out of its way until it stops", async () => {
    const params = await add("refusing", "401");
    await vi.advanceTimersByTimeAsync(20_000);
    const sessionEnds = toolsListRenotifyWatch.watch(
      params.uuid,
      () => pool.probeServerTools(params),
      () => {},
    );
    // A sweep dials on the full minute. The probe, armed at 20 s, never does.
    const refills = () => dials("refusing").filter(Number.isInteger);
    const probes = () => dials("refusing").length - refills().length;

    await runPast(60);
    expect(refills()).toEqual([0, 1, 2]);
    expect(probes()).toBe(4 + 60);

    sessionEnds();
    await runPast(72);
    expect(probes()).toBe(4 + 60);
    expect(refills()).toEqual([0, 1, 2, 62, 66, 71]);
  });

  it("retries a saved URL while an open session still probes the old one", async () => {
    const original = await add("old", "401");
    await vi.advanceTimersByTimeAsync(20_000);
    // The proxy's watch keeps the parameters from the failed tools/list.
    const recovered = vi.fn();
    const cancel = toolsListRenotifyWatch.watch(
      original.uuid,
      () => pool.probeServerTools(original),
      recovered,
    );
    try {
      await runPast(0);
      net.backends.set("replacement", { answer: "401", delayMs: 0, dials: [] });
      await pool.invalidateServerConnection("<update-trigger>", original.uuid);
      await pool.invalidateIdleSession(original.uuid, {
        ...original,
        url: "http://replacement/mcp",
      });
      await runPast(2);
      backend("replacement").answer = "up";
      await runPast(8);

      // The old URL still refuses every probe. The refill reaches the new
      // one at minute four and the session learns that its tools are back.
      expect(dials("replacement")).toEqual([0.5, 1, 2, 4]);
      expect(recovered).toHaveBeenCalledOnce();
      expect(pool.getPoolStatus().idle).toBe(1);
    } finally {
      cancel();
    }
  });
});

describe("a backoff ends with what it is about", () => {
  it("when the server is deleted", async () => {
    const params = await add("refusing", "401");
    await runPast(4);
    expect(internals.refillBackoff.size).toBe(1);

    await pool.cleanupIdleSession(params.uuid);

    expect(internals.refillBackoff.size).toBe(0);
    await runPast(9);
    expect(dials("refusing")).toEqual([0, 1, 2, 4]);
  });

  it("when the server is deleted while a refill dial to it is running", async () => {
    const params = await add("refusing", "401");
    backend("refusing").delayMs = 40_000;
    await runPast(1);

    await pool.cleanupIdleSession(params.uuid);
    await runPast(5);

    expect(dials("refusing")).toEqual([0, 1]);
    expect(internals.refillBackoff.size).toBe(0);
  });

  it("when the server's row disappears without a delete here", async () => {
    await add("refusing", "401");
    await runPast(4);
    net.findAll.mockResolvedValue([]);

    await runPast(5);

    expect(internals.refillBackoff.size).toBe(0);
  });

  it("when the server's settings are saved", async () => {
    const params = await add("refusing", "401");
    await runPast(4);

    await pool.invalidateIdleSession(params.uuid, {
      ...params,
      bearerToken: "another",
    });
    await runPast(12);

    // The save dials at once, and the refill starts over behind it.
    expect(dials("refusing")).toEqual([0, 1, 2, 4, 4.5, 5, 6, 8, 12]);
  });

  it("when an administrator presses Reconnect", async () => {
    const params = await add("refusing", "401");
    await runPast(4);

    await pool.invalidateServerConnection("<reconnect-trigger>", params.uuid);
    await runPast(8);

    expect(dials("refusing")).toEqual([0, 1, 2, 4, 5, 6, 8]);
  });
});
