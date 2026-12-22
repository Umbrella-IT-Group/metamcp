/**
 * Behavior tests for `connectMetaMcpClient`'s retry loop, the `closing`
 * guard and the M365 broker short-circuit (Track A5). The real connect
 * path builds a live SDK transport and dials the network, so these use
 * the `deps.createClient` injection seam to hand `connectMetaMcpClient`
 * a fake client/transport whose `connect()` outcome the test controls.
 *
 * The db-backed `config.service` is mocked so importing `client.ts` doesn't
 * require a live DATABASE_URL and so maxAttempts is deterministic.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPError,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { ServerParameters } from "@repo/zod-types";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import logger from "@/utils/logger";

vi.mock("../../db/repositories/index", () => ({
  mcpServersRepository: {},
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
vi.mock("../config.service", () => ({
  configService: {
    getMcpMaxAttempts: vi.fn().mockResolvedValue(3),
  },
}));

import { M365BrokerError } from "../m365/errors";
import {
  runWithM365UserContext,
  takeConnectBrokerFailure,
} from "../m365/request-context";
import { ConnectedClient, connectMetaMcpClient } from "./client";
import { metamcpLogStore } from "./log-store";

const ENROLL = "https://mcp.example.com/m365/enroll";

const params = {
  uuid: "srv-m365",
  name: "m365",
  description: "",
  type: "STREAMABLE_HTTP",
  url: "http://backend:3000/mcp",
  created_at: new Date().toISOString(),
  status: "active",
} as unknown as ServerParameters;

function makeFakeClient(
  connectImpl: (transport: Transport) => Promise<void>,
): Client {
  return {
    connect: vi.fn(connectImpl),
    close: vi.fn().mockResolvedValue(undefined),
    setNotificationHandler: vi.fn(),
    getServerVersion: vi.fn(() => ({ name: "fake", version: "0" })),
    getServerCapabilities: vi.fn(() => ({ tools: {} })),
  } as unknown as Client;
}

function makeFakeTransport(): StreamableHTTPClientTransport {
  return {
    onclose: undefined,
    onerror: undefined,
    start: vi.fn().mockResolvedValue(undefined),
    send: vi.fn().mockResolvedValue(undefined),
    close: vi.fn().mockResolvedValue(undefined),
    terminateSession: vi.fn().mockResolvedValue(undefined),
  } as unknown as StreamableHTTPClientTransport;
}

/**
 * A real StreamableHTTPClientTransport instance with `close` overridden to
 * deterministically fire the production-wired `onclose` the way the SDK does
 * on teardown, and to do no network I/O.
 */
function makeRealHttpTransport(): StreamableHTTPClientTransport {
  const t = new StreamableHTTPClientTransport(
    new URL("http://backend:3000/mcp"),
  );
  t.close = vi.fn(async () => {
    t.onclose?.();
  }) as unknown as typeof t.close;
  return t;
}

function recordedMessages(spy: ReturnType<typeof vi.spyOn>): string[] {
  return spy.mock.calls.map(
    (call: unknown[]) => (call[0] as { message: string }).message,
  );
}

describe("connectMetaMcpClient — M365 broker short-circuit", () => {
  let recordSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    recordSpy = vi
      .spyOn(metamcpLogStore, "record")
      .mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("makes exactly one attempt, latches the enrollment prompt, logs no backend drop", async () => {
    // credential_missing is a DETERMINISTIC identity code, unlike
    // mint_failed (see the sibling describe block below) — it must stay
    // one-attempt even after mint_failed was carved out to retry.
    const brokerError = new M365BrokerError(
      "credential_missing",
      "No stored M365 grant for this user.",
      ENROLL,
    );
    const client = makeFakeClient(async () => {
      throw brokerError;
    });
    const transport = makeFakeTransport();
    const createClient = vi.fn(() => ({ client, transport }));
    const onTransportDrop = vi.fn();

    let latched: ReturnType<typeof takeConnectBrokerFailure> | undefined;
    const result = await runWithM365UserContext({ userId: "ray" }, async () => {
      const r = await connectMetaMcpClient(params, onTransportDrop, {
        createClient,
      });
      latched = takeConnectBrokerFailure();
      return r;
    });

    // Non-retryable: exactly one attempt.
    expect(result).toBeUndefined();
    expect(createClient).toHaveBeenCalledTimes(1);
    expect(client.connect).toHaveBeenCalledTimes(1);

    // Enrollment payload reaches the consumer surface (latched for the
    // outer tools/call handler to drain).
    expect(latched?.serverName).toBe("m365");
    expect(latched?.error).toBe(brokerError);
    expect(latched?.error.enrollUrl).toBe(ENROLL);

    // No retry storm, no fake backend-drop.
    const messages = recordedMessages(recordSpy);
    expect(messages.some((m) => m.includes("Connect attempt"))).toBe(false);
    expect(messages.some((m) => m.includes("backend drop"))).toBe(false);
    expect(onTransportDrop).not.toHaveBeenCalled();
  });
});

describe("connectMetaMcpClient — every deterministic M365 broker code is one attempt", () => {
  // The retry class is a Record over the whole code union (client.ts), so a
  // new code cannot be added without deciding it. This pins the decision for
  // the codes that exist: each identity rejection is one attempt.
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each([
    "credential_missing",
    "credential_expired",
    "credential_revoked",
    "mfa_required",
    "not_configured",
  ] as const)("%s is not retried", async (code) => {
    vi.spyOn(metamcpLogStore, "record").mockImplementation(() => {});
    const client = makeFakeClient(async () => {
      throw new M365BrokerError(code, `broker refused: ${code}`, ENROLL);
    });
    const createClient = vi.fn(() => ({
      client,
      transport: makeFakeTransport(),
    }));

    await runWithM365UserContext({ userId: "ray" }, async () => {
      await connectMetaMcpClient(params, undefined, {
        createClient,
      });
      takeConnectBrokerFailure();
    });

    expect(client.connect).toHaveBeenCalledTimes(1);
  });
});

describe("connectMetaMcpClient — M365 mint_failed is retried like a transient failure", () => {
  let recordSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    recordSpy = vi
      .spyOn(metamcpLogStore, "record")
      .mockImplementation(() => {});
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("retries up to maxAttempts (not a one-attempt short-circuit) then latches on exhaustion", async () => {
    // mint_failed is thrown by mint-service for TRANSIENT operational
    // failures (token-endpoint unreachable, 5xx) — unlike the deterministic
    // identity codes, this must keep the pre-PR retry-with-backoff
    // resilience, not collapse into the one-attempt short-circuit.
    const brokerError = new M365BrokerError(
      "mint_failed",
      "Microsoft identity platform returned 503 — try again shortly.",
    );
    const client = makeFakeClient(async () => {
      throw brokerError;
    });
    const transport = makeFakeTransport();
    const createClient = vi.fn(() => ({ client, transport }));
    const onTransportDrop = vi.fn();

    let latched: ReturnType<typeof takeConnectBrokerFailure> | undefined;
    vi.useFakeTimers();
    const pending = runWithM365UserContext({ userId: "ray" }, async () => {
      const r = await connectMetaMcpClient(params, onTransportDrop, {
        createClient,
      });
      latched = takeConnectBrokerFailure();
      return r;
    });
    await vi.runAllTimersAsync();
    const result = await pending;

    expect(result).toBeUndefined();
    // maxAttempts (mocked) = 3 — full retry loop, not one attempt.
    expect(createClient).toHaveBeenCalledTimes(3);
    expect(client.connect).toHaveBeenCalledTimes(3);
    expect(onTransportDrop).not.toHaveBeenCalled();

    // Latched only once retries are exhausted, carrying the actionable
    // "try again shortly" broker message rather than a generic connect
    // failure / "Unknown tool".
    expect(latched?.serverName).toBe("m365");
    expect(latched?.error).toBe(brokerError);
    expect(latched?.error.code).toBe("mint_failed");

    // Every attempt logged with the typed mint_failed message, not the
    // generic cause-unwrap path (there's no undici cause to unwrap here).
    const messages = recordedMessages(recordSpy);
    const attemptLogs = messages.filter((m) => m.includes("Connect attempt"));
    expect(attemptLogs.length).toBe(3);
    expect(attemptLogs[0]).toContain("mint_failed");
    expect(messages.some((m) => m.includes("backend drop"))).toBe(false);
  });
});

describe("connectMetaMcpClient — ordinary transient failure", () => {
  let recordSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    recordSpy = vi
      .spyOn(metamcpLogStore, "record")
      .mockImplementation(() => {});
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("retries up to maxAttempts and reports the unwrapped cause, not 'fetch failed'", async () => {
    // undici-style wrapper: TypeError('fetch failed') whose cause is the
    // ECONNREFUSED system error.
    const leaf = Object.assign(new Error("connect ECONNREFUSED"), {
      code: "ECONNREFUSED",
      syscall: "connect",
      address: "172.18.0.13",
      port: 3000,
    });
    const wrapper = new TypeError("fetch failed");
    (wrapper as Error & { cause?: unknown }).cause = leaf;

    const client = makeFakeClient(async () => {
      throw wrapper;
    });
    const transport = makeFakeTransport();
    const createClient = vi.fn(() => ({ client, transport }));

    vi.useFakeTimers();
    const pending = connectMetaMcpClient(params, undefined, {
      createClient,
    });
    await vi.runAllTimersAsync();
    const result = await pending;

    expect(result).toBeUndefined();
    // maxAttempts (mocked) = 3.
    expect(createClient).toHaveBeenCalledTimes(3);
    expect(client.connect).toHaveBeenCalledTimes(3);

    const messages = recordedMessages(recordSpy);
    const attemptLogs = messages.filter((m) => m.includes("Connect attempt"));
    expect(attemptLogs.length).toBe(3);
    // Actionable leaf surfaced instead of the generic wrapper text.
    expect(attemptLogs[0]).toContain("connect ECONNREFUSED 172.18.0.13:3000");
    expect(attemptLogs[0]).not.toContain("fetch failed");
  });
});

describe("connectMetaMcpClient — closing guard on established connections", () => {
  let recordSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    recordSpy = vi
      .spyOn(metamcpLogStore, "record")
      .mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("does not log an unexpected drop for an intentional cleanup close", async () => {
    const client = makeFakeClient(async () => {});
    const transport = makeRealHttpTransport();
    const createClient = vi.fn(() => ({ client, transport }));
    const onTransportDrop = vi.fn();

    const result = (await connectMetaMcpClient(params, onTransportDrop, {
      createClient,
    })) as ConnectedClient;
    expect(result).toBeDefined();

    recordSpy.mockClear(); // drop the "Connected" record from the assertion window
    await result.cleanup();

    const messages = recordedMessages(recordSpy);
    expect(
      messages.some(
        (m) => m.includes("unexpectedly") || m.includes("backend drop"),
      ),
    ).toBe(false);
    expect(onTransportDrop).not.toHaveBeenCalled();
  });

  it("still logs a backend drop when an established connection drops remotely", async () => {
    const client = makeFakeClient(async () => {});
    const transport = makeRealHttpTransport();
    const createClient = vi.fn(() => ({ client, transport }));
    const onTransportDrop = vi.fn();

    const result = (await connectMetaMcpClient(params, onTransportDrop, {
      createClient,
    })) as ConnectedClient;
    expect(result).toBeDefined();

    recordSpy.mockClear();
    // The SDK surfaces an async error on the live socket (watchtower
    // bounce / backend container replace).
    transport.onerror?.(new Error("terminated"));

    const messages = recordedMessages(recordSpy);
    expect(messages.some((m) => m.includes("backend drop"))).toBe(true);
    expect(messages.some((m) => m.includes("established"))).toBe(true);
    expect(onTransportDrop).toHaveBeenCalledWith("error", expect.any(Error));
  });
});

describe("connectMetaMcpClient: a broker refusal on an established connection is not a backend drop", () => {
  // The SDK transport calls `onerror` for any request it fails to send and
  // then rethrows, so the typed refusal the injected fetch throws for a
  // tools/call whose user has no usable grant also arrives here. It says
  // nothing about the backend: running the drop cascade for it invalidated
  // every session's pooled connection for the server (and fanned out
  // list_changed) each time one user without a grant made a call.
  let recordSpy: ReturnType<typeof vi.spyOn>;
  let warnSpy: ReturnType<typeof vi.spyOn>;
  let debugSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    recordSpy = vi
      .spyOn(metamcpLogStore, "record")
      .mockImplementation(() => {});
    warnSpy = vi.spyOn(logger, "warn").mockImplementation(() => {});
    debugSpy = vi.spyOn(logger, "debug").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function connectEstablished(onTransportDrop: () => void) {
    const client = makeFakeClient(async () => {});
    const transport = makeRealHttpTransport();
    const createClient = vi.fn(() => ({ client, transport }));
    const result = (await connectMetaMcpClient(params, onTransportDrop, {
      createClient,
    })) as ConnectedClient;
    expect(result).toBeDefined();
    recordSpy.mockClear();
    warnSpy.mockClear();
    return transport;
  }

  it.each([
    "credential_missing",
    "credential_expired",
    "credential_revoked",
    "mfa_required",
  ] as const)(
    "%s: no drop callback, no backend-drop record, no WARN",
    async (code) => {
      const onTransportDrop = vi.fn();
      const transport = await connectEstablished(onTransportDrop);

      transport.onerror?.(new M365BrokerError(code, "refused", ENROLL));

      expect(onTransportDrop).not.toHaveBeenCalled();
      expect(recordedMessages(recordSpy)).toEqual([]);
      expect(warnSpy).not.toHaveBeenCalled();
      // The per-user state stays visible at DEBUG; the one INFO signal
      // for it is the proxy's refusal line.
      expect(debugSpy).toHaveBeenCalled();
    },
  );

  it.each(["not_configured", "mint_failed"] as const)(
    "%s: no drop callback, one operator-actionable WARN that says it is not a backend drop",
    async (code) => {
      const onTransportDrop = vi.fn();
      const transport = await connectEstablished(onTransportDrop);

      transport.onerror?.(new M365BrokerError(code, "broker fault"));

      expect(onTransportDrop).not.toHaveBeenCalled();
      expect(recordedMessages(recordSpy)).toEqual([]);
      expect(warnSpy).toHaveBeenCalledTimes(1);
      const [message] = warnSpy.mock.calls[0] as [string];
      expect(message).toContain(
        `M365 broker refused a request (${code}); not a backend drop`,
      );
    },
  );

  it("a real drop still runs the whole drop path (plain error)", async () => {
    const onTransportDrop = vi.fn();
    const transport = await connectEstablished(onTransportDrop);

    transport.onerror?.(new Error("terminated"));

    expect(onTransportDrop).toHaveBeenCalledTimes(1);
    expect(onTransportDrop).toHaveBeenCalledWith("error", expect.any(Error));
    expect(
      recordedMessages(recordSpy).some((m) => m.includes("backend drop")),
    ).toBe(true);
    expect(
      warnSpy.mock.calls.some(([m]: unknown[]) =>
        String(m).includes("Transport error"),
      ),
    ).toBe(true);
  });

  it.each([
    new Error("connect ECONNREFUSED 172.18.0.3:3000"),
    new Error("Connection closed"),
    new StreamableHTTPError(502, "Failed to open SSE stream: Bad Gateway"),
  ])("a genuine transport failure (%s) still drops", async (failure) => {
    const onTransportDrop = vi.fn();
    const transport = await connectEstablished(onTransportDrop);

    transport.onerror?.(failure);

    expect(onTransportDrop).toHaveBeenCalledTimes(1);
  });

  it("a broker error that surfaces while the connect is still in flight keeps its own path (no drop callback)", async () => {
    const onTransportDrop = vi.fn();
    const client = makeFakeClient(async (transport) => {
      // The connect-time guard (`connectedAt === undefined`) swallows this
      // before the broker check, and the connect failure reports it.
      transport.onerror?.(
        new M365BrokerError("credential_missing", "x", ENROLL),
      );
    });
    const transport = makeRealHttpTransport();
    const createClient = vi.fn(() => ({ client, transport }));

    const result = await connectMetaMcpClient(params, onTransportDrop, {
      createClient,
    });

    expect(result).toBeDefined();
    expect(onTransportDrop).not.toHaveBeenCalled();
  });
});

describe("connectMetaMcpClient — how long the handshake may take", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("never times the handshake: a started connect stays with the SDK's own bounds and is not closed", async () => {
    vi.useFakeTimers();
    vi.spyOn(metamcpLogStore, "record").mockImplementation(() => {});
    // The handshake never settles here. In production the SDK's request
    // timeout bounds `initialize` and the guarded fetch's idle timeout the
    // initialized notification; our code must arm nothing of its own, or it
    // would close a transport that may already hold a backend session
    // (Streamable HTTP allocates one in the `initialize` response). The
    // real-SDK cases live in `mcp-server-pool-connect-deadline.test.ts`.
    const client = makeFakeClient(async (transport) => {
      await transport.start();
      await new Promise<void>(() => {});
    });
    const transport = makeFakeTransport();
    const createClient = vi.fn(() => ({ client, transport }));

    let settled = false;
    void connectMetaMcpClient(params, undefined, { createClient }).finally(
      () => {
        settled = true;
      },
    );

    await vi.advanceTimersByTimeAsync(20 * 60_000);
    expect(transport.start).toHaveBeenCalledTimes(1);
    expect(settled).toBe(false);
    expect(transport.close).not.toHaveBeenCalled();
    expect(client.close).not.toHaveBeenCalled();
    expect(createClient).toHaveBeenCalledTimes(1);
  });
});

// -------------------------------------------------------------------
// Spec session termination on teardown
//
// `Protocol.close()` only closes the local transport; without an
// explicit `terminateSession()` the backend never sees the spec DELETE
// and keeps the session object forever (prod 2026-08-13: 1027 sessions
// created / 0 terminated against one backend). These pin the two
// properties of the fix in `client.ts`'s `cleanup()` choke point:
// DELETE-then-close ordering, and fail-open on a broken/hung backend.
// -------------------------------------------------------------------

/**
 * A real `StreamableHTTPClientTransport` with `terminateSession` and `close`
 * stubbed to record ordering and do no network I/O.
 * `terminateImpl` lets a test decide whether the DELETE resolves,
 * rejects, or never settles.
 */
function makeTerminableHttpTransport(
  terminateImpl: () => Promise<void> = async () => {},
) {
  const calls: string[] = [];
  const t = new StreamableHTTPClientTransport(
    new URL("http://backend:3000/mcp"),
  );
  const terminateSession = vi.fn(async () => {
    calls.push("terminate");
    await terminateImpl();
  });
  const close = vi.fn(async () => {
    calls.push("close");
    t.onclose?.();
  });
  t.terminateSession = terminateSession as unknown as typeof t.terminateSession;
  t.close = close as unknown as typeof t.close;
  return {
    transport: t,
    calls,
    terminateSession,
    close,
  };
}

async function connectForTeardown(
  transport: StreamableHTTPClientTransport,
  client: Client,
) {
  const createClient = vi.fn(() => ({ client, transport }));
  const result = (await connectMetaMcpClient(params, undefined, {
    createClient,
  })) as ConnectedClient;
  expect(result).toBeDefined();
  return result;
}

describe("ConnectedClient.cleanup — spec session termination", () => {
  let warnSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    vi.spyOn(metamcpLogStore, "record").mockImplementation(() => {});
    warnSpy = vi.spyOn(logger, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("sends the session DELETE before closing a streamable-HTTP transport", async () => {
    const client = makeFakeClient(async () => {});
    const { transport, calls, terminateSession } =
      makeTerminableHttpTransport();

    const result = await connectForTeardown(transport, client);
    await result.cleanup();

    // Ordering is load-bearing: `close()` aborts the transport's abort
    // controller, so a DELETE issued after it could never reach the wire.
    expect(calls).toEqual(["terminate", "close"]);
    expect(terminateSession).toHaveBeenCalledTimes(1);
    expect(client.close).toHaveBeenCalledTimes(1);
    expect(warnSpy).not.toHaveBeenCalled();
  });

  it("closes anyway and warns once when the DELETE rejects", async () => {
    const client = makeFakeClient(async () => {});
    const { transport, calls, close } = makeTerminableHttpTransport(
      async () => {
        throw new Error("connect ECONNREFUSED 172.18.0.13:3000");
      },
    );

    const result = await connectForTeardown(transport, client);
    // Must NOT reject — a dead backend cannot be allowed to abort the
    // pool's eviction path.
    await expect(result.cleanup()).resolves.toBeUndefined();

    expect(calls).toEqual(["terminate", "close"]);
    expect(close).toHaveBeenCalledTimes(1);
    expect(client.close).toHaveBeenCalledTimes(1);
    expect(warnSpy).toHaveBeenCalledTimes(1);
    const [message, error] = warnSpy.mock.calls[0] as [string, Error];
    expect(message).toContain("Failed to terminate backend session");
    expect(message).toContain("m365");
    expect(message).toContain("srv-m365");
    expect(error.message).toContain("ECONNREFUSED");
  });

  it("closes anyway and warns once when the DELETE hangs past the timeout", async () => {
    const client = makeFakeClient(async () => {});
    // Never settles — the hung-backend case the 2s bound exists for.
    const { transport, calls, close } = makeTerminableHttpTransport(
      () => new Promise<void>(() => {}),
    );

    const result = await connectForTeardown(transport, client);

    vi.useFakeTimers();
    const pending = result.cleanup();
    // SESSION_TERMINATE_TIMEOUT_MS in client.ts.
    await vi.advanceTimersByTimeAsync(2000);
    await expect(pending).resolves.toBeUndefined();

    expect(calls).toEqual(["terminate", "close"]);
    expect(close).toHaveBeenCalledTimes(1);
    expect(client.close).toHaveBeenCalledTimes(1);
    expect(warnSpy).toHaveBeenCalledTimes(1);
    const [message, error] = warnSpy.mock.calls[0] as [string, Error];
    expect(message).toContain("Failed to terminate backend session");
    expect(error.message).toContain("exceeded 2000ms");
  });

  it("sends one DELETE, not two, when cleanup runs twice", async () => {
    // The invalidation cascade can reach the same ConnectedClient as both
    // an idle and an active slot. The SDK clears its session id after a
    // successful DELETE and `terminateSession()` no-ops without one, so
    // the second teardown must not re-issue it. Modelled here with the
    // SDK's own guard shape.
    const client = makeFakeClient(async () => {});
    const calls: string[] = [];
    const t = new StreamableHTTPClientTransport(
      new URL("http://backend:3000/mcp"),
    );
    const internals = t as unknown as { _sessionId?: string };
    internals._sessionId = "session-abc";
    const terminateSession = vi.fn(async () => {
      if (!internals._sessionId) return; // mirrors the SDK's early return
      calls.push("terminate");
      internals._sessionId = undefined;
    });
    t.terminateSession =
      terminateSession as unknown as typeof t.terminateSession;
    t.close = vi.fn(async () => {
      calls.push("close");
      t.onclose?.();
    }) as unknown as typeof t.close;

    const result = await connectForTeardown(t, client);
    await result.cleanup();
    await result.cleanup();

    expect(terminateSession).toHaveBeenCalledTimes(2);
    // Only the first call reached the wire.
    expect(calls).toEqual(["terminate", "close", "close"]);
    expect(warnSpy).not.toHaveBeenCalled();
  });
});
