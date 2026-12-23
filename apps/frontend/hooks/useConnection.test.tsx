import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  EmptyResultSchema,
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

vi.mock("@/lib/env", () => ({
  getAppUrl: () => "https://gateway.example.test",
}));

import { useConnection } from "@/hooks/useConnection";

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
  url: "/mcp-proxy/metamcp/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/mcp",
  isMetaMCP: true,
};
const TARGET_B: Props = {
  ...TARGET_A,
  url: "/mcp-proxy/metamcp/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb/mcp",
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
  } as unknown as Client["connect"]);
  vi.spyOn(Client.prototype, "close").mockImplementation(async function (
    this: Client,
  ) {
    closed.push(this);
    order.push("close");
    const next = closeGates.shift();
    if (next) await next.promise;
  } as unknown as Client["close"]);
  vi.spyOn(
    StreamableHTTPClientTransport.prototype,
    "terminateSession",
  ).mockImplementation(async () => {
    order.push("terminateSession");
  });
  const sent = vi.spyOn(StreamableHTTPClientTransport.prototype, "send");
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
  });

  it("says the proxy is unreachable when its health check fails", async () => {
    const net = network();
    const health = gate();
    net.healthGates.push(health);
    const hook = await mounted(TARGET_A);

    const started = await hook.start(() => hook.current.connect());
    await hook.complete(started, () =>
      health.fail(new TypeError("unreachable")),
    );

    expect(hook.current.connectionStatus).toBe("error-connecting-to-proxy");
    expect(net.attempts).toHaveLength(0);
  });

  // The hook's effects and the pages depend on these functions. A new identity
  // per render would supersede a connect in flight and start another, without
  // end.
  it("keeps the same functions across renders, and they act on the latest target", async () => {
    const net = network();
    const handshake = gate();
    net.connectGates.push(handshake);
    const hook = await mounted(TARGET_A);
    const { connect, disconnect, makeRequest } = hook.current;

    const started = await hook.start(() => connect());
    await hook.render({ ...TARGET_A });
    await hook.complete(started, handshake.open);

    expect(hook.current.connectionStatus).toBe("connected");
    expect(net.closed).toEqual([]);

    await hook.render(TARGET_B);
    expect(hook.current.connect).toBe(connect);
    expect(hook.current.disconnect).toBe(disconnect);
    expect(hook.current.makeRequest).toBe(makeRequest);

    await hook.run(() => connect());
    const latest = net.attempts.at(-1)?.transport as unknown as { _url: URL };
    expect(latest._url.href).toContain("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb");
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
      await supersede(hook);
      const [attemptA, attemptB] = net.attempts;
      expect(net.attempts).toHaveLength(2);
      expect(hook.current.mcpClient).toBe(attemptB?.client);
      expect(hook.current.connectionStatus).toBe("connected");

      await hook.complete(slow, first.open);

      // The earlier attempt finished last and must change nothing the page
      // sees, and must close what it opened.
      expect(hook.current.mcpClient).toBe(attemptB?.client);
      expect(hook.current.connectionStatus).toBe("connected");
      expect(net.closed).toEqual([attemptA?.client]);
    });

    it("does not let a superseded failure overwrite a newer success", async () => {
      const net = network();
      const first = gate();
      net.connectGates.push(first);
      const hook = await mounted(TARGET_A);

      const slow = await hook.start(() => hook.current.connect());
      await supersede(hook);
      const [attemptA, attemptB] = net.attempts;

      await hook.complete(slow, () =>
        first.fail(new Error("handshake refused")),
      );

      expect(hook.current.connectionStatus).toBe("connected");
      expect(hook.current.mcpClient).toBe(attemptB?.client);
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

    it("does not let a superseded proxy health failure overwrite", async () => {
      const net = network();
      const health = gate();
      net.healthGates.push(health);
      const hook = await mounted(TARGET_A);

      const slow = await hook.start(() => hook.current.connect());
      await supersede(hook);

      await hook.complete(slow, () =>
        health.fail(new TypeError("unreachable")),
      );

      expect(hook.current.connectionStatus).toBe("connected");
      expect(hook.current.mcpClient).toBe(net.attempts[0]?.client);
    });
  });

  // The pages connect again whenever the status is "disconnected", so a
  // refusal has to end in "error", after one attempt, or they would knock for
  // ever. The proxy relays a backend's HTTP status in the error's data.
  it.each([
    ["the gateway's own 401", new Error("401 Unauthorized")],
    [
      "a backend's 401 relayed by the proxy",
      new McpError(-32001, "Streamable HTTP error", { httpStatus: 401 }),
    ],
  ])("ends in error, without a retry, on %s", async (_label, refusal) => {
    const net = network();
    const first = gate();
    net.connectGates.push(first);
    const hook = await mounted({ ...TARGET_A, isMetaMCP: false });

    const started = await hook.start(() => hook.current.connect());
    await hook.complete(started, () => first.fail(refusal));

    expect(net.attempts).toHaveLength(1);
    expect(hook.current.connectionStatus).toBe("error");
    await hook.unmount();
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
      url: "https://backend.example.test/mcp",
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
    expect(hook.current.mcpClient).toBe(newer);
    expect(hook.current.connectionStatus).toBe("connected");
    expect(net.closed).toEqual([net.attempts[0]?.client]);
    await hook.unmount();
  });

  // Both are reached over Streamable HTTP, so both have a session to end.
  it.each([
    ["a namespace", false],
    ["a server", true],
  ] as const)(
    "closes the previous transport when the target changes to %s",
    async (_next, previousIsNamespace) => {
      const net = network();
      const hook = await mounted({
        ...TARGET_A,
        isMetaMCP: previousIsNamespace,
      });
      await hook.run(() => hook.current.connect());
      await hook.render({ ...TARGET_B, isMetaMCP: !previousIsNamespace });
      net.order.length = 0;

      await hook.run(() => hook.current.disconnect());
      expect(net.order).toEqual(["terminateSession", "close"]);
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
    expect(net.closed).toEqual([net.attempts[0]?.client]);
    await hook.unmount();
  });

  it("refuses a request through a connection that is still closing", async () => {
    const net = network();
    const requested = vi
      .spyOn(Client.prototype, "request")
      .mockResolvedValue({});
    const hook = await mounted(TARGET_A);
    await hook.run(() => hook.current.connect());
    const close = gate();
    net.closeGates.push(close);
    const disconnecting = await hook.start(() => hook.current.disconnect());

    await expect(
      hook.current.makeRequest({ method: "ping" }, EmptyResultSchema),
    ).rejects.toThrow("MCP client not connected");
    expect(requested).not.toHaveBeenCalled();
    await hook.complete(disconnecting, close.open);
    await hook.unmount();
  });

  // The SDK sends a progress token, and resets a request's timeout on progress,
  // only when the request carries a handler. Without one a tool listing that
  // keeps reporting progress would be cut off at the per-request timeout.
  it("asks the server for progress unless the caller turns the reset off", async () => {
    network();
    const requested = vi
      .spyOn(Client.prototype, "request")
      .mockResolvedValue({});
    const hook = await mounted(TARGET_A);
    await hook.run(() => hook.current.connect());

    await hook.current.makeRequest({ method: "ping" }, EmptyResultSchema);
    await hook.current.makeRequest({ method: "ping" }, EmptyResultSchema, {
      resetTimeoutOnProgress: false,
    });

    expect(requested.mock.calls[0]?.[2]?.onprogress).toBeTypeOf("function");
    expect(requested.mock.calls[1]?.[2]?.onprogress).toBeUndefined();
    await hook.unmount();
  });

  it("still closes a client when ending its streamable session fails", async () => {
    const net = network();
    const hook = await mounted({
      ...TARGET_A,
      isMetaMCP: false,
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
    await hook.complete(pending, handshake.open);
    expect(hook.current.mcpClient).toBeNull();
    expect(hook.current.connectionStatus).toBe("disconnected");
    expect(net.closed).toEqual([net.attempts[0]?.client]);
    await hook.unmount();
  });

  it("listens for the page going away without the `unload` event", async () => {
    const registered = vi.spyOn(window, "addEventListener");
    const hook = await mounted(TARGET_A);
    const events = registered.mock.calls.map(([event]) => event);
    expect(events).toContain("pagehide");
    expect(events).not.toContain("unload");
    await hook.unmount();
  });
});

// The fake here is the network itself (fetch): the real transports build the
// proxy request, and the proxy answers the way it refuses a server.
describe("which server the hook asks the proxy to open", () => {
  const REGISTERED = "dddddddd-4444-4444-8444-dddddddddddd";
  const PROXY_PATH = "/mcp-proxy/server/mcp";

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

  it("names a registered server by uuid alone, and a refusal ends in error", async () => {
    const requested = refusingProxy();
    const hook = await mounted({
      mcpServerUuid: REGISTERED,
      url: "http://mcp-backend.example.com:3000/mcp?api_key=ROW-SECRET",
    });

    await hook.run(() => hook.current.connect());

    const proxy = requested.find((url) => url.pathname === PROXY_PATH);
    expect(proxy?.searchParams.get("mcpServerUuid")).toBe(REGISTERED);
    expect(proxy?.searchParams.has("url")).toBe(false);
    expect(proxy?.href).not.toContain("ROW-SECRET");
    expect(hook.current.connectionStatus).toBe("error");
    await hook.unmount();
  });

  it("logs a failed connect by route and server, never by the full URL", async () => {
    refusingProxy();
    const hook = await mounted({
      mcpServerUuid: REGISTERED,
      url: "http://mcp-backend.example.com:3000/mcp?api_key=ROW-SECRET",
    });

    await hook.run(() => hook.current.connect());

    const logged = vi
      .mocked(console.error)
      .mock.calls.map((call) => String(call[0]))
      .find((line) => line.startsWith("Failed to connect to MCP Server"));
    expect(logged).toBeDefined();
    expect(logged).toContain(PROXY_PATH);
    expect(logged).toContain(REGISTERED);
    expect(logged).not.toContain("?");
    expect(logged).not.toContain("ROW-SECRET");
    expect(logged).not.toContain("gateway.example.test");
    await hook.unmount();
  });

  // The compatibility path: a target with no uuid (no current page has one)
  // is still named by its url, and the proxy holds that to public addresses.
  it("names a target with no uuid by its url", async () => {
    const requested = refusingProxy();
    const target = "https://mcp.example.com/mcp";
    const hook = await mounted({ mcpServerUuid: "", url: target });

    await hook.run(() => hook.current.connect());

    const proxy = requested.find((url) => url.pathname === PROXY_PATH);
    expect(proxy?.searchParams.get("url")).toBe(target);
    expect(proxy?.searchParams.has("mcpServerUuid")).toBe(false);
    await hook.unmount();
  });
});
