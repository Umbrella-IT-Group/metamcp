import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  EmptyResultSchema,
  ErrorCode,
  LoggingMessageNotificationSchema,
  McpError,
} from "@modelcontextprotocol/sdk/types.js";
import * as React from "react";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// React's DOM renderer is the only one in this repo's dependencies, and this
// suite runs in Node with no DOM. The hook renders nothing, so the renderer
// needs only a window to read `event` from and a container to hold nothing;
// both are stubs. This runs before the imports below because react-dom reads
// the environment when it is first loaded.
vi.hoisted(() => {
  const target = globalThis as unknown as Record<string, unknown>;
  target.IS_REACT_ACT_ENVIRONMENT = true;
  target.window = {
    event: undefined,
    HTMLIFrameElement: class {},
    addEventListener() {},
    removeEventListener() {},
  };
});

vi.mock("@/lib/trpc", () => {
  const setting = { useQuery: () => ({ data: undefined }) };
  return {
    trpc: {
      frontend: {
        config: {
          getMcpTimeout: setting,
          getMcpMaxTotalTimeout: setting,
          getMcpResetTimeoutOnProgress: setting,
        },
      },
    },
  };
});

const { clearAuth, redirectAuth, saveVerifier } = vi.hoisted(() => ({
  clearAuth: vi.fn(),
  redirectAuth: vi.fn(),
  saveVerifier: vi.fn(),
}));

vi.mock("@/lib/oauth-provider", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/oauth-provider")>()),
  createAuthProvider: () => ({
    redirectUrl: "https://gateway.example.test/fe-oauth/callback",
    clientMetadata: {
      redirect_uris: ["https://gateway.example.test/fe-oauth/callback"],
    },
    clientInformation: async () => ({
      client_id: "inspector",
      issuer: "https://login.example.test",
    }),
    tokens: async () => undefined,
    codeVerifier: async () => "saved-verifier",
    saveTokens: vi.fn(),
    redirectToAuthorization: redirectAuth,
    saveCodeVerifier: saveVerifier,
    clear: clearAuth,
  }),
}));

vi.mock("@/lib/env", () => ({
  getAppUrl: () => "https://gateway.example.test",
}));

// Only the hook's own import is replaced; the SDK's transports keep the real
// module.
vi.mock("@modelcontextprotocol/sdk/client/auth.js", async (importOriginal) => ({
  ...(await importOriginal<
    typeof import("@modelcontextprotocol/sdk/client/auth.js")
  >()),
  auth: vi.fn(),
}));

import { auth } from "@modelcontextprotocol/sdk/client/auth.js";

import { useConnection } from "@/hooks/useConnection";
import { StdErrNotificationSchema } from "@/lib/notificationTypes";

import { RpcTrafficStore } from "./rpc-traffic/store";

type Props = Parameters<typeof useConnection>[0];

interface Gate {
  promise: Promise<void>;
  open: () => void;
  fail: (reason: unknown) => void;
}

function gate(): Gate {
  let open!: () => void;
  let fail!: (reason: unknown) => void;
  const promise = new Promise<void>((resolve, reject) => {
    open = resolve;
    fail = reject;
  });
  return { promise, open, fail };
}

// A started call, held in an object: an async function that returned the
// promise itself would make `await` wait for the call to finish.
interface Started {
  finished: Promise<void>;
}

const settle = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

const SERVER = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const TARGET_A: Props = {
  mcpServerUuid: SERVER,
  transportType: "SSE",
  command: "",
  args: "",
  url: "/mcp-proxy/metamcp/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/sse",
  isMetaMCP: true,
  captureTraffic: true,
};
const TARGET_B: Props = {
  ...TARGET_A,
  url: "/mcp-proxy/metamcp/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb/sse",
};

// The network, as the hook meets it: the proxy health request (fetch) and the
// handshake (Client.connect). Each call takes the next gate from its queue and
// waits for it; with no gate left it answers at once. So a test decides, per
// attempt, which of the two finishes when.
function network() {
  const healthGates: Gate[] = [];
  const connectGates: Gate[] = [];
  const closeGates: Gate[] = [];
  const attempts: { client: Client; transport: Transport }[] = [];
  const closed: Client[] = [];
  const order: string[] = [];

  vi.stubGlobal(
    "fetch",
    vi.fn(async () => {
      const next = healthGates.shift();
      if (next) await next.promise;
      return new Response(JSON.stringify({ status: "ok" }));
    }),
  );
  vi.spyOn(Client.prototype, "connect").mockImplementation(async function (
    this: Client,
    transport: Transport,
  ) {
    attempts.push({ client: this, transport });
    const next = connectGates.shift();
    if (next) await next.promise;
    // The server's answer to initialize, as the traffic tap would see it.
    transport.onmessage?.({ jsonrpc: "2.0", id: 0, result: {} });
  } as unknown as Client["connect"]);
  vi.spyOn(Client.prototype, "close").mockImplementation(async function (
    this: Client,
  ) {
    closed.push(this);
    order.push("close");
    const next = closeGates.shift();
    if (next) await next.promise;
    // A real close ends the transport, which the tap records as a close.
    attempts.find((attempt) => attempt.client === this)?.transport.onclose?.();
  } as unknown as Client["close"]);
  vi.spyOn(
    StreamableHTTPClientTransport.prototype,
    "terminateSession",
  ).mockImplementation(async () => {
    order.push("terminateSession");
  });
  const sent = vi.spyOn(SSEClientTransport.prototype, "send");
  const notified = vi.spyOn(Client.prototype, "notification");

  return {
    healthGates,
    connectGates,
    closeGates,
    attempts,
    closed,
    order,
    sent,
    notified,
  };
}

// Mounts the real hook under a real React root and keeps the latest value it
// returned. Every call that can change state goes through act.
function mountConnection() {
  const container = {
    nodeType: 1,
    nodeName: "DIV",
    tagName: "DIV",
    namespaceURI: "http://www.w3.org/1999/xhtml",
    textContent: "",
    childNodes: [],
    ownerDocument: null,
    addEventListener() {},
    removeEventListener() {},
  };
  const root = createRoot(container as unknown as Element);
  let latest: ReturnType<typeof useConnection> | undefined;
  function Consumer(props: Props) {
    latest = useConnection(props);
    return null;
  }
  return {
    get current() {
      if (!latest) throw new Error("the hook has not rendered");
      return latest;
    },
    render: (props: Props) =>
      act(async () => {
        root.render(React.createElement(Consumer, props));
      }),
    unmount: () =>
      act(async () => {
        root.unmount();
      }),
    // Runs `work` (which starts a connect or a disconnect), lets it run until
    // it waits on a gate, and hands back what to wait for later.
    start: async (work: () => Promise<void>): Promise<Started> => {
      let finished!: Promise<void>;
      await act(async () => {
        finished = work();
        await settle();
      });
      return { finished };
    },
    // Lets a started call complete (or fail) and waits for it.
    complete: (started: Started, how?: () => void) =>
      act(async () => {
        how?.();
        await started.finished;
        await settle();
      }),
    // Runs a whole call to its end.
    run: (work: () => Promise<void>) =>
      act(async () => {
        await work();
      }),
  };
}

async function mounted(props: Props) {
  const hook = mountConnection();
  await hook.render(props);
  return hook;
}

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.mocked(auth).mockReset();
  clearAuth.mockClear();
  redirectAuth.mockReset().mockImplementation((authorizationUrl: URL) => {
    window.location.href = authorizationUrl.href;
  });
  saveVerifier.mockReset().mockImplementation((verifier: string) => {
    sessionStorage.setItem("test-code-verifier", verifier);
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("the connection hook's attempts", () => {
  it("reports connecting while the handshake is pending, then connected", async () => {
    const net = network();
    const handshake = gate();
    net.connectGates.push(handshake);
    const hook = await mounted(TARGET_A);
    expect(hook.current.connectionStatus).toBe("disconnected");

    const started = await hook.start(() => hook.current.connect());
    expect(hook.current.connectionStatus).toBe("connecting");

    await hook.complete(started, handshake.open);
    expect(hook.current.connectionStatus).toBe("connected");
    expect(hook.current.mcpClient).toBe(net.attempts[0]?.client);
    // The current attempt's handshake is in the log the page shows.
    expect(hook.current.rpcTraffic?.exportEntries()).toHaveLength(1);
  });

  // Both ways a second attempt can supersede the first: the page connects to
  // another target, and a second connect() on the same target (a double click,
  // or an effect that runs twice).
  describe.each([
    ["after a target change", true],
    ["on the same target", false],
  ])("when a second connect starts %s", (_name, switchTarget) => {
    const supersede = async (hook: Awaited<ReturnType<typeof mounted>>) => {
      if (switchTarget) await hook.render(TARGET_B);
      await hook.run(() => hook.current.connect());
    };

    it("keeps the later attempt active when the earlier one completes last", async () => {
      const net = network();
      const first = gate();
      net.connectGates.push(first);
      const hook = await mounted(TARGET_A);

      const slow = await hook.start(() => hook.current.connect());
      const logOfA = hook.current.rpcTraffic;
      await supersede(hook);
      const [attemptA, attemptB] = net.attempts;
      expect(net.attempts).toHaveLength(2);
      expect(hook.current.mcpClient).toBe(attemptB?.client);
      expect(hook.current.connectionStatus).toBe("connected");
      const logOfB = hook.current.rpcTraffic;
      expect(logOfB).toBeInstanceOf(RpcTrafficStore);
      expect(logOfB).not.toBe(logOfA);
      expect(logOfB?.exportEntries()).toHaveLength(1);

      await hook.complete(slow, first.open);

      // The earlier attempt finished last and must change nothing the page
      // sees, must close what it opened, and must write nothing to either log
      // (its handshake answer and its close).
      expect(hook.current.mcpClient).toBe(attemptB?.client);
      expect(hook.current.connectionStatus).toBe("connected");
      expect(hook.current.rpcTraffic).toBe(logOfB);
      expect(net.closed).toEqual([attemptA?.client]);
      expect(logOfB?.exportEntries()).toHaveLength(1);
      expect(logOfA?.exportEntries()).toEqual([]);
    });

    it("does not let a superseded failure overwrite a newer success", async () => {
      const net = network();
      const first = gate();
      net.connectGates.push(first);
      const published = vi.spyOn(
        RpcTrafficStore.prototype,
        "publishTransportError",
      );
      const hook = await mounted(TARGET_A);

      const slow = await hook.start(() => hook.current.connect());
      await supersede(hook);
      const [attemptA, attemptB] = net.attempts;

      await hook.complete(slow, () =>
        first.fail(new Error("handshake refused")),
      );

      expect(hook.current.connectionStatus).toBe("connected");
      expect(hook.current.mcpClient).toBe(attemptB?.client);
      expect(published).not.toHaveBeenCalled();
      expect(console.error).not.toHaveBeenCalled();
      expect(net.closed).toEqual([attemptA?.client]);
    });

    it("does not let a superseded proxy health check connect", async () => {
      const net = network();
      const health = gate();
      net.healthGates.push(health);
      const hook = await mounted(TARGET_A);

      const slow = await hook.start(() => hook.current.connect());
      expect(hook.current.connectionStatus).toBe("connecting");
      await supersede(hook);
      expect(net.attempts).toHaveLength(1);

      // It answers healthy, late: it must not go on to open a connection.
      await hook.complete(slow, health.open);
      expect(net.attempts).toHaveLength(1);
      expect(hook.current.mcpClient).toBe(net.attempts[0]?.client);
      expect(hook.current.connectionStatus).toBe("connected");
    });

    it("does not let a superseded proxy health failure report or overwrite", async () => {
      const net = network();
      const health = gate();
      net.healthGates.push(health);
      const published = vi.spyOn(
        RpcTrafficStore.prototype,
        "publishTransportError",
      );
      const hook = await mounted(TARGET_A);

      const slow = await hook.start(() => hook.current.connect());
      await supersede(hook);

      await hook.complete(slow, () =>
        health.fail(new TypeError("unreachable")),
      );

      expect(published).not.toHaveBeenCalled();
      expect(hook.current.connectionStatus).toBe("connected");
      expect(hook.current.mcpClient).toBe(net.attempts[0]?.client);
    });

    it("does not start the sign-in flow or retry for a superseded attempt", async () => {
      const net = network();
      const first = gate();
      net.connectGates.push(first);
      vi.stubGlobal("sessionStorage", {
        setItem: vi.fn(),
        getItem: vi.fn(),
        removeItem: vi.fn(),
      });
      vi.mocked(auth).mockResolvedValue("AUTHORIZED");
      const hook = await mounted(TARGET_A);

      const slow = await hook.start(() => hook.current.connect());
      await supersede(hook);
      expect(net.attempts).toHaveLength(2);

      await hook.complete(slow, () =>
        first.fail(new Error("401 Unauthorized")),
      );

      expect(auth).not.toHaveBeenCalled();
      expect(net.attempts).toHaveLength(2);
      expect(hook.current.connectionStatus).toBe("connected");
      expect(hook.current.mcpClient).toBe(net.attempts[1]?.client);
    });
  });

  it.each(["STDIO", "STREAMABLE_HTTP"] as const)(
    "blocks SDK-managed sign-in after a late %s handshake 401",
    async (transportType) => {
      const realConnect = Client.prototype.connect;
      const net = network();
      // The first attempt uses the real SDK handshake and OAuth path. The
      // replacement connects immediately through network()'s normal stub.
      vi.mocked(Client.prototype.connect).mockImplementationOnce(
        async function (this: Client, transport: Transport) {
          net.attempts.push({ client: this, transport });
          await realConnect.call(this, transport);
        },
      );
      const unauthorized = gate();
      const requested = gate();
      const target: Props = {
        ...TARGET_A,
        transportType,
        isMetaMCP: false,
        url: "https://backend-a.example.test/mcp",
      };
      const resourcePath =
        transportType === "STDIO"
          ? "/mcp-proxy/server/stdio"
          : "/mcp-proxy/server/mcp";
      const location = { href: "https://gateway.example.test/inspector" };
      vi.stubGlobal("window", { ...window, location });
      const stored = new Map<string, string>();
      vi.stubGlobal("sessionStorage", {
        setItem: (key: string, value: string) => stored.set(key, value),
        getItem: (key: string) => stored.get(key) ?? null,
        removeItem: (key: string) => stored.delete(key),
      });
      const discovery = vi.fn();
      vi.stubGlobal(
        "fetch",
        vi.fn(async (input: string | URL | Request) => {
          const url = new URL(
            input instanceof Request ? input.url : String(input),
          );
          if (url.pathname === "/mcp-proxy/server/health") {
            return new Response(JSON.stringify({ status: "ok" }));
          }
          if (url.pathname === resourcePath) {
            requested.open();
            await unauthorized.promise;
            return new Response("Unauthorized", { status: 401 });
          }
          if (
            url.pathname.startsWith("/.well-known/oauth-protected-resource")
          ) {
            discovery();
            return Response.json({
              resource: `https://gateway.example.test${resourcePath}`,
              authorization_servers: ["https://login.example.test"],
            });
          }
          if (
            url.href ===
            "https://login.example.test/.well-known/oauth-authorization-server"
          ) {
            return Response.json({
              issuer: "https://login.example.test",
              authorization_endpoint: "https://login.example.test/authorize",
              token_endpoint: "https://login.example.test/token",
              response_types_supported: ["code"],
              code_challenge_methods_supported: ["S256"],
            });
          }
          throw new Error(`Unexpected request: ${url.href}`);
        }),
      );
      const hook = await mounted(target);
      const pending = await hook.start(() => hook.current.connect());
      await requested.promise;
      expect(hook.current.connectionStatus).toBe("connecting");

      await hook.render({
        ...target,
        url: "https://backend-b.example.test/mcp",
      });
      await hook.run(() => hook.current.connect());
      await hook.complete(pending, unauthorized.open);

      expect(discovery).toHaveBeenCalled();
      expect(auth).not.toHaveBeenCalled();
      expect(redirectAuth).not.toHaveBeenCalled();
      expect(saveVerifier).not.toHaveBeenCalled();
      expect(location.href).toBe("https://gateway.example.test/inspector");
      expect(stored.has("test-code-verifier")).toBe(false);
      expect(hook.current.mcpClient).toBe(net.attempts[1]?.client);
      expect(hook.current.connectionStatus).toBe("connected");
      await hook.unmount();
    },
  );

  it("blocks hook-managed sign-in that becomes stale during authorization", async () => {
    const net = network();
    const handshake = gate();
    net.connectGates.push(handshake);
    const signingIn = gate();
    vi.mocked(auth).mockImplementation(async (provider) => {
      await signingIn.promise;
      await provider.saveCodeVerifier("stale-verifier");
      await provider.redirectToAuthorization(
        new URL("https://login.example.test/authorize"),
      );
      return "REDIRECT";
    });
    vi.stubGlobal("sessionStorage", {
      setItem: vi.fn(),
      getItem: vi.fn(),
      removeItem: vi.fn(),
    });
    vi.stubGlobal("window", {
      ...window,
      location: { href: "https://gateway.example.test/inspector" },
    });
    const hook = await mounted(TARGET_A);
    const pending = await hook.start(() => hook.current.connect());
    await hook.run(async () => {
      handshake.fail(new Error("401 Unauthorized"));
      await settle();
    });
    expect(auth).toHaveBeenCalledOnce();
    await hook.render(TARGET_B);
    await hook.run(() => hook.current.connect());
    await hook.complete(pending, signingIn.open);

    expect(saveVerifier).not.toHaveBeenCalled();
    expect(redirectAuth).not.toHaveBeenCalled();
    expect(hook.current.mcpClient).toBe(net.attempts[1]?.client);
    expect(hook.current.connectionStatus).toBe("connected");
    await hook.unmount();
  });

  it("still retries once after a sign-in and keeps the failed attempt's log", async () => {
    const net = network();
    const first = gate();
    net.connectGates.push(first);
    vi.stubGlobal("sessionStorage", {
      setItem: vi.fn(),
      getItem: vi.fn(),
      removeItem: vi.fn(),
    });
    vi.mocked(auth).mockResolvedValue("AUTHORIZED");
    const hook = await mounted(TARGET_A);

    const started = await hook.start(() => hook.current.connect());
    const logOfFirst = hook.current.rpcTraffic;
    await hook.complete(started, () =>
      first.fail(new Error("401 Unauthorized")),
    );

    expect(auth).toHaveBeenCalledTimes(1);
    expect(net.attempts).toHaveLength(2);
    expect(hook.current.connectionStatus).toBe("connected");
    expect(hook.current.mcpClient).toBe(net.attempts[1]?.client);
    expect(hook.current.rpcTraffic).toBe(logOfFirst);
  });

  // The proxy relays a Streamable HTTP backend's 401 with its status in the
  // error's data (`isRelayedUpstream401`); an empty 401 body leaves no "401"
  // in the message the text checks look for.
  describe("a backend HTTP status relayed by the proxy", () => {
    const relayed = (httpStatus: number) =>
      new McpError(
        -32001,
        "Streamable HTTP error: Error POSTing to endpoint: ",
        {
          code: httpStatus,
          httpStatus,
          message: "Streamable HTTP error: Error POSTing to endpoint: ",
        },
      );

    async function failFirstAttemptWith(error: Error, retryError?: Error) {
      const net = network();
      const first = gate();
      net.connectGates.push(first);
      const retry = gate();
      if (retryError) net.connectGates.push(retry);
      vi.stubGlobal("sessionStorage", {
        setItem: vi.fn(),
        getItem: vi.fn(),
        removeItem: vi.fn(),
      });
      vi.mocked(auth).mockResolvedValue("AUTHORIZED");
      const hook = await mounted({
        ...TARGET_A,
        isMetaMCP: false,
        transportType: "STREAMABLE_HTTP",
      });
      const started = await hook.start(() => hook.current.connect());
      if (retryError) {
        await hook.run(async () => {
          first.fail(error);
          await settle();
        });
        await hook.complete(started, () => retry.fail(retryError));
      } else {
        await hook.complete(started, () => first.fail(error));
      }
      return { net, hook };
    }

    it("starts the sign-in flow on a relayed 401 whose message has no status", async () => {
      const { net, hook } = await failFirstAttemptWith(relayed(401));

      expect(auth).toHaveBeenCalledTimes(1);
      expect(net.attempts).toHaveLength(2);
      expect(hook.current.connectionStatus).toBe("connected");
    });

    it("does not start the sign-in flow on another relayed status", async () => {
      const { net, hook } = await failFirstAttemptWith(relayed(503));

      expect(auth).not.toHaveBeenCalled();
      expect(net.attempts).toHaveLength(1);
      expect(hook.current.connectionStatus).toBe("error");
    });

    it("stops if the backend still returns 401 after a successful refresh", async () => {
      const { net, hook } = await failFirstAttemptWith(
        relayed(401),
        relayed(401),
      );

      expect(auth).toHaveBeenCalledTimes(1);
      expect(net.attempts).toHaveLength(2);
      expect(hook.current.connectionStatus).toBe("error");
    });
  });

  it("does not let an attempt finish after disconnect", async () => {
    const net = network();
    const handshake = gate();
    net.connectGates.push(handshake);
    const hook = await mounted(TARGET_A);

    const started = await hook.start(() => hook.current.connect());
    expect(hook.current.connectionStatus).toBe("connecting");
    await hook.run(() => hook.current.disconnect());
    expect(hook.current.connectionStatus).toBe("disconnected");

    await hook.complete(started, handshake.open);
    expect(hook.current.connectionStatus).toBe("disconnected");
    expect(hook.current.mcpClient).toBeNull();
    expect(net.closed).toEqual([net.attempts[0]?.client]);
    // A disconnect leaves the log in place, so it is still the one on screen:
    // the abandoned attempt's late answer and its close are not added to it.
    expect(hook.current.rpcTraffic?.exportEntries()).toEqual([]);
  });

  it("does not let an attempt for the old target finish after a target change", async () => {
    const net = network();
    const handshake = gate();
    net.connectGates.push(handshake);
    const hook = await mounted(TARGET_A);

    const started = await hook.start(() => hook.current.connect());
    expect(hook.current.connectionStatus).toBe("connecting");
    // The page moved to another target and has not connected to it (yet).
    await hook.render(TARGET_B);
    expect(hook.current.connectionStatus).toBe("disconnected");

    await hook.complete(started, handshake.open);
    expect(hook.current.connectionStatus).toBe("disconnected");
    expect(hook.current.mcpClient).toBeNull();
    expect(net.closed).toEqual([net.attempts[0]?.client]);
  });

  it("closes an attempt still in flight when the page unmounts, and sends no cancellation", async () => {
    const net = network();
    const handshake = gate();
    net.connectGates.push(handshake);
    const hook = await mounted(TARGET_A);

    const started = await hook.start(() => hook.current.connect());
    await hook.unmount();
    await hook.complete(started, handshake.open);

    expect(net.closed).toEqual([net.attempts[0]?.client]);
    expect(net.sent).not.toHaveBeenCalled();
    expect(net.notified).not.toHaveBeenCalled();
  });

  it("ends the session of an abandoned streamable HTTP attempt before closing it", async () => {
    const net = network();
    const first = gate();
    net.connectGates.push(first);
    const streamable: Props = {
      mcpServerUuid: SERVER,
      transportType: "STREAMABLE_HTTP",
      command: "",
      args: "",
      url: "https://backend.example.test/mcp",
      captureTraffic: true,
    };
    const hook = await mounted(streamable);

    const slow = await hook.start(() => hook.current.connect());
    await hook.run(() => hook.current.connect());
    net.order.length = 0;

    await hook.complete(slow, first.open);

    // close() aborts the transport's controller, so a DELETE issued after it
    // could never reach the wire: terminate first, then close.
    expect(net.order).toEqual(["terminateSession", "close"]);
  });

  it("reconnects the way the page does, disconnect and then connect, and ends connected", async () => {
    const net = network();
    const hook = await mounted(TARGET_A);
    await hook.run(() => hook.current.connect());
    expect(hook.current.connectionStatus).toBe("connected");

    // The second handshake is still pending when React renders the
    // "connecting" status; the status leaving "connected" must not make the
    // hook disconnect the attempt that has just started.
    const handshake = gate();
    net.connectGates.push(handshake);
    await hook.render(TARGET_B);
    const started = await hook.start(async () => {
      await hook.current.disconnect();
      await hook.current.connect();
    });
    expect(hook.current.connectionStatus).toBe("connecting");

    await hook.complete(started, handshake.open);
    expect(hook.current.connectionStatus).toBe("connected");
    expect(hook.current.mcpClient).toBe(net.attempts[1]?.client);
    expect(net.closed).toEqual([net.attempts[0]?.client]);
  });

  it("keeps a newer connection when an earlier disconnect finishes last", async () => {
    const net = network();
    const hook = await mounted(TARGET_A);
    await hook.run(() => hook.current.connect());
    const close = gate();
    net.closeGates.push(close);
    const disconnecting = await hook.start(() => hook.current.disconnect());

    await hook.render(TARGET_B);
    await hook.run(() => hook.current.connect());
    const newer = net.attempts[1]?.client;
    expect(hook.current.mcpClient).toBe(newer);

    await hook.complete(disconnecting, close.open);
    expect(clearAuth).not.toHaveBeenCalled();
    expect(hook.current.mcpClient).toBe(newer);
    expect(hook.current.connectionStatus).toBe("connected");
    expect(net.closed).toEqual([net.attempts[0]?.client]);
    await hook.unmount();
  });

  it.each(["SSE", "STREAMABLE_HTTP"] as const)(
    "closes the previous transport when the target changes to %s",
    async (nextType) => {
      const net = network();
      const previousType = nextType === "SSE" ? "STREAMABLE_HTTP" : "SSE";
      const hook = await mounted({
        ...TARGET_A,
        isMetaMCP: false,
        transportType: previousType,
      });
      await hook.run(() => hook.current.connect());
      await hook.render({
        ...TARGET_B,
        isMetaMCP: false,
        transportType: nextType,
      });
      net.order.length = 0;

      await hook.run(() => hook.current.disconnect());
      expect(net.order).toEqual(
        previousType === "STREAMABLE_HTTP"
          ? ["terminateSession", "close"]
          : ["close"],
      );
      expect(net.closed).toEqual([net.attempts[0]?.client]);
      await hook.unmount();
    },
  );

  it("closes a published connection before replacing it with another connect", async () => {
    const net = network();
    const hook = await mounted(TARGET_A);
    await hook.run(() => hook.current.connect());
    const handshake = gate();
    net.connectGates.push(handshake);

    const replacement = await hook.start(() => hook.current.connect());
    expect(hook.current.connectionStatus).toBe("connecting");
    expect(hook.current.mcpClient).toBeNull();
    expect(net.closed).toEqual([net.attempts[0]?.client]);

    await hook.complete(replacement, handshake.open);
    expect(hook.current.mcpClient).toBe(net.attempts[1]?.client);
    await hook.unmount();
    expect(net.closed).toEqual(net.attempts.map(({ client }) => client));
  });

  it("does not run a queued reconnect after unmount", async () => {
    const net = network();
    const hook = await mounted(TARGET_A);
    await hook.run(() => hook.current.connect());
    const close = gate();
    net.closeGates.push(close);
    const reconnect = await hook.start(async () => {
      await hook.current.disconnect();
      await hook.current.connect();
    });

    await hook.unmount();
    await hook.complete(reconnect, close.open);
    expect(net.attempts).toHaveLength(1);
    expect(net.closed).toEqual([net.attempts[0]?.client]);
  });

  it("invalidates a pending attempt as soon as the hook is disabled", async () => {
    const net = network();
    const handshake = gate();
    net.connectGates.push(handshake);
    const hook = await mounted(TARGET_A);
    const pending = await hook.start(() => hook.current.connect());

    await hook.render({ ...TARGET_A, enabled: false });
    expect(hook.current.connectionStatus).toBe("disconnected");
    await hook.complete(pending, handshake.open);
    expect(hook.current.mcpClient).toBeNull();
    expect(hook.current.rpcTraffic?.exportEntries()).toEqual([]);
    expect(net.closed).toEqual([net.attempts[0]?.client]);
    await hook.unmount();
  });

  it("ignores late notifications from a superseded handshake", async () => {
    const net = network();
    const handshake = gate();
    net.connectGates.push(handshake);
    const onNotification = vi.fn();
    const onStdErrNotification = vi.fn();
    const registered = vi.spyOn(Client.prototype, "setNotificationHandler");
    const hook = await mounted({
      ...TARGET_A,
      onNotification,
      onStdErrNotification,
    });
    const pending = await hook.start(() => hook.current.connect());
    const first = net.attempts[0]?.client;
    const handlers = registered.mock.calls
      .filter(
        ([schema], index) =>
          registered.mock.contexts[index] === first &&
          (schema === LoggingMessageNotificationSchema ||
            schema === StdErrNotificationSchema),
      )
      .map(([, handler]) => handler);
    expect(handlers).toHaveLength(2);
    await hook.run(async () => {
      for (const handler of handlers) {
        await handler({ method: "notifications/test" });
      }
      await first?.fallbackNotificationHandler?.({
        method: "notifications/test",
      });
    });
    expect(onNotification).toHaveBeenCalledTimes(2);
    expect(onStdErrNotification).toHaveBeenCalledOnce();
    onNotification.mockClear();
    onStdErrNotification.mockClear();

    await hook.render({ ...TARGET_B, onNotification, onStdErrNotification });
    await hook.run(() => hook.current.connect());
    await hook.run(async () => {
      for (const handler of handlers) {
        await handler({ method: "notifications/test" });
      }
      await first?.fallbackNotificationHandler?.({
        method: "notifications/test",
      });
    });

    expect(onNotification).not.toHaveBeenCalled();
    expect(onStdErrNotification).not.toHaveBeenCalled();
    await hook.complete(pending, handshake.open);
    await hook.unmount();
  });

  it.each(["request", "notification"] as const)(
    "refuses a %s through a connection that is still closing",
    async (kind) => {
      const net = network();
      const requested = vi
        .spyOn(Client.prototype, "request")
        .mockResolvedValue({});
      net.notified.mockResolvedValue(undefined);
      const hook = await mounted(TARGET_A);
      await hook.run(() => hook.current.connect());
      const close = gate();
      net.closeGates.push(close);
      const disconnecting = await hook.start(() => hook.current.disconnect());

      await expect(
        kind === "request"
          ? hook.current.makeRequest({ method: "ping" }, EmptyResultSchema)
          : hook.current.sendNotification({
              method: "notifications/roots/list_changed",
            }),
      ).rejects.toThrow("MCP client not connected");
      expect(requested).not.toHaveBeenCalled();
      expect(net.notified).not.toHaveBeenCalled();
      await hook.complete(disconnecting, close.open);
      await hook.unmount();
    },
  );

  it("ignores progress from a request on a connection that has been replaced", async () => {
    const net = network();
    const requested = vi
      .spyOn(Client.prototype, "request")
      .mockResolvedValue({});
    const onNotification = vi.fn();
    const hook = await mounted({ ...TARGET_A, onNotification });
    await hook.run(() => hook.current.connect());
    await hook.current.makeRequest({ method: "ping" }, EmptyResultSchema, {
      resetTimeoutOnProgress: true,
    });
    const onprogress = requested.mock.calls[0]?.[2]?.onprogress;
    expect(onprogress).toBeTypeOf("function");
    onprogress?.({ progress: 1 });
    expect(onNotification).toHaveBeenCalledOnce();
    onNotification.mockClear();

    const close = gate();
    net.closeGates.push(close);
    const disconnecting = await hook.start(() => hook.current.disconnect());
    await hook.render({ ...TARGET_B, onNotification });
    await hook.run(() => hook.current.connect());
    onprogress?.({ progress: 2 });
    expect(onNotification).not.toHaveBeenCalled();
    await hook.complete(disconnecting, close.open);
    await hook.unmount();
  });

  it("keeps completions enabled when the previous connection reports MethodNotFound", async () => {
    network();
    const completion = gate();
    const requested = vi
      .spyOn(Client.prototype, "request")
      .mockImplementationOnce(async () => {
        await completion.promise;
        return { completion: { values: [] } };
      })
      .mockResolvedValue({ completion: { values: ["current"] } });
    const hook = await mounted(TARGET_A);
    await hook.run(() => hook.current.connect());
    const ref = { type: "ref/prompt" as const, name: "prompt" };
    let oldResult: string[] | undefined;
    const pending = await hook.start(async () => {
      oldResult = await hook.current.handleCompletion(ref, "argument", "old");
    });
    await hook.render(TARGET_B);
    await hook.run(() => hook.current.connect());
    await hook.complete(pending, () =>
      completion.fail(new McpError(ErrorCode.MethodNotFound, "unsupported")),
    );

    expect(oldResult).toEqual([]);
    expect(hook.current.completionsSupported).toBe(true);
    await expect(
      hook.current.handleCompletion(ref, "argument", "new"),
    ).resolves.toEqual(["current"]);
    expect(requested).toHaveBeenCalledTimes(2);
    await hook.unmount();
  });

  it("still closes a client when ending its streamable session fails", async () => {
    const net = network();
    const hook = await mounted({
      ...TARGET_A,
      isMetaMCP: false,
      transportType: "STREAMABLE_HTTP",
    });
    await hook.run(() => hook.current.connect());
    const failure = new Error("session DELETE refused");
    vi.mocked(
      StreamableHTTPClientTransport.prototype.terminateSession,
    ).mockRejectedValueOnce(failure);

    await hook.run(() => hook.current.disconnect());
    expect(net.closed).toEqual([net.attempts[0]?.client]);
    expect(console.error).toHaveBeenCalledWith(
      "Error ending MCP session:",
      failure,
    );
    expect(hook.current.connectionStatus).toBe("disconnected");
    await hook.unmount();
  });

  it("keeps the sign-in verifier on unmount and ignores a late authorization result", async () => {
    const net = network();
    const handshake = gate();
    net.connectGates.push(handshake);
    const signingIn = gate();
    vi.mocked(auth).mockImplementation(async () => {
      await signingIn.promise;
      return "AUTHORIZED";
    });
    vi.stubGlobal("sessionStorage", {
      setItem: vi.fn(),
      getItem: vi.fn(),
      removeItem: vi.fn(),
    });
    const hook = await mounted(TARGET_A);
    const pending = await hook.start(() => hook.current.connect());
    await hook.run(async () => {
      handshake.fail(new Error("401 Unauthorized"));
      await settle();
    });
    expect(auth).toHaveBeenCalledOnce();

    // OAuth can navigate away while connect() is still awaiting auth().
    // Clearing credentials here would delete the callback's code verifier.
    await hook.unmount();
    expect(clearAuth).not.toHaveBeenCalled();
    await hook.complete(pending, signingIn.open);
    expect(net.attempts).toHaveLength(1);
    expect(net.closed).toEqual([net.attempts[0]?.client]);
  });

  it("leaves connecting after an unload cancels a pending handshake", async () => {
    const net = network();
    const handshake = gate();
    net.connectGates.push(handshake);
    const registered = vi.spyOn(window, "addEventListener");
    const hook = await mounted(TARGET_A);
    const pending = await hook.start(() => hook.current.connect());
    const beforeUnload = registered.mock.calls.find(
      ([event]) => event === "beforeunload",
    )?.[1];
    expect(beforeUnload).toBeTypeOf("function");

    // Navigation can be cancelled by another beforeunload listener. The page
    // must then show disconnected instead of an attempt it has invalidated.
    await hook.run(async () => {
      if (typeof beforeUnload === "function") {
        beforeUnload(new Event("beforeunload"));
      }
    });
    expect(hook.current.connectionStatus).toBe("disconnected");
    expect(clearAuth).not.toHaveBeenCalled();
    await hook.complete(pending, handshake.open);
    expect(hook.current.mcpClient).toBeNull();
    expect(hook.current.connectionStatus).toBe("disconnected");
    expect(net.closed).toEqual([net.attempts[0]?.client]);
    await hook.unmount();
  });
});

// The fake here is the network itself (fetch): the real transports build the
// proxy request, and the proxy answers the way it refuses a server.
describe("which server the hook asks the proxy to open", () => {
  const REGISTERED = "dddddddd-4444-4444-8444-dddddddddddd";
  const TRANSPORTS = [
    ["STREAMABLE_HTTP", "/mcp-proxy/server/mcp"],
    ["SSE", "/mcp-proxy/server/sse"],
  ] as const;

  /** Every URL the hook fetches; the proxy refuses the server. */
  const refusingProxy = (): URL[] => {
    const requested: URL[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request) => {
        const url = new URL(
          input instanceof Request ? input.url : String(input),
        );
        requested.push(url);
        if (url.pathname === "/mcp-proxy/server/health") {
          return new Response(JSON.stringify({ status: "ok" }));
        }
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            error: { code: -32000, message: "refused" },
            id: null,
          }),
          { status: 400, headers: { "content-type": "application/json" } },
        );
      }),
    );
    return requested;
  };

  it.each(TRANSPORTS)(
    "names a registered %s server by uuid alone, and a refusal ends in error",
    async (transportType, path) => {
      const requested = refusingProxy();
      const hook = await mounted({
        mcpServerUuid: REGISTERED,
        transportType,
        command: "",
        args: "",
        url: "http://mcp-backend.example.com:3000/mcp?api_key=ROW-SECRET",
      });

      await hook.run(() => hook.current.connect());

      const proxy = requested.find((url) => url.pathname === path);
      expect(proxy?.searchParams.get("mcpServerUuid")).toBe(REGISTERED);
      expect(proxy?.searchParams.get("transportType")).toBe(transportType);
      expect(proxy?.searchParams.has("url")).toBe(false);
      expect(proxy?.href).not.toContain("ROW-SECRET");
      expect(hook.current.connectionStatus).toBe("error");
      await hook.unmount();
    },
  );

  describe("a STDIO server", () => {
    const COMMAND = "npx";
    const ARGS = "-y some-server --token ARG-SECRET";

    it("is opened by uuid alone: no command or arguments in the URL", async () => {
      const requested = refusingProxy();
      const hook = await mounted({
        mcpServerUuid: REGISTERED,
        transportType: "STDIO",
        command: COMMAND,
        args: ARGS,
        url: "",
      });

      await hook.run(() => hook.current.connect());

      const proxy = requested.find(
        (url) => url.pathname === "/mcp-proxy/server/stdio",
      );
      expect(proxy?.searchParams.get("mcpServerUuid")).toBe(REGISTERED);
      expect(proxy?.searchParams.has("command")).toBe(false);
      expect(proxy?.searchParams.has("args")).toBe(false);
      expect(proxy?.href).not.toContain("ARG-SECRET");
      await hook.unmount();
    });

    it("still sends the command line when there is no uuid to send", async () => {
      const requested = refusingProxy();
      const hook = await mounted({
        mcpServerUuid: "",
        transportType: "STDIO",
        command: COMMAND,
        args: ARGS,
        url: "",
      });

      await hook.run(() => hook.current.connect());

      const proxy = requested.find(
        (url) => url.pathname === "/mcp-proxy/server/stdio",
      );
      expect(proxy?.searchParams.has("mcpServerUuid")).toBe(false);
      expect(proxy?.searchParams.get("command")).toBe(COMMAND);
      expect(proxy?.searchParams.get("args")).toBe(ARGS);
      await hook.unmount();
    });

    it.each([
      ["STDIO", ARGS, ""],
      ["SSE", "", "http://mcp-backend.example.com:3000/sse?api_key=ROW-SECRET"],
    ] as const)(
      "logs a failed %s connect by route and server, never by the full URL",
      async (transportType, args, url) => {
        refusingProxy();
        const hook = await mounted({
          mcpServerUuid: REGISTERED,
          transportType,
          command: COMMAND,
          args,
          url,
        });

        await hook.run(() => hook.current.connect());

        const logged = vi
          .mocked(console.error)
          .mock.calls.map((call) => String(call[0]))
          .find((line) => line.startsWith("Failed to connect to MCP Server"));
        expect(logged).toBeDefined();
        expect(logged).toContain(
          `/mcp-proxy/server/${transportType.toLowerCase()}`,
        );
        expect(logged).toContain(REGISTERED);
        expect(logged).not.toContain("?");
        expect(logged).not.toContain("ARG-SECRET");
        expect(logged).not.toContain("ROW-SECRET");
        expect(logged).not.toContain("gateway.example.test");
        await hook.unmount();
      },
    );
  });

  // The compatibility path: a target with no uuid (no current page has one)
  // is still named by its url, and the proxy holds that to public addresses.
  it.each(TRANSPORTS)(
    "names a %s target with no uuid by its url",
    async (transportType, path) => {
      const requested = refusingProxy();
      const target = "https://mcp.example.com/mcp";
      const hook = await mounted({
        mcpServerUuid: "",
        transportType,
        command: "",
        args: "",
        url: target,
      });

      await hook.run(() => hook.current.connect());

      const proxy = requested.find((url) => url.pathname === path);
      expect(proxy?.searchParams.get("url")).toBe(target);
      expect(proxy?.searchParams.has("mcpServerUuid")).toBe(false);
      await hook.unmount();
    },
  );
});
