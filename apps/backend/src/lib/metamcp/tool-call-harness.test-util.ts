/**
 * Shared harness for the proxy-level tools/call tests (progress, cancel,
 * audit, pagination): a real SDK consumer `Client` talks to the gateway's own
 * `Server` over `InMemoryTransport`, and each backend is a real SDK `Server`
 * behind a real SDK `Client`. Only the gateway's pool is faked, at its
 * `getSession` seam, so the SDK's own progress, cancel and timeout logic
 * runs for real on both hops. The caller's test file owns the `vi.mock`
 * calls (they are hoisted per file) and passes `createServer` in.
 */
import { createServer as createHttpServer } from "node:http";
import type { AddressInfo } from "node:net";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import type { RequestHandlerExtra } from "@modelcontextprotocol/sdk/shared/protocol.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  CallToolRequestSchema,
  type CallToolResult,
  type JSONRPCMessage,
  ListToolsRequestSchema,
  type ServerNotification,
  type ServerRequest,
} from "@modelcontextprotocol/sdk/types.js";
import type { ServerParameters } from "@repo/zod-types";

import type { ConnectedClient } from "./client";

export type BackendExtra = RequestHandlerExtra<
  ServerRequest,
  ServerNotification
>;

export interface BackendCall {
  name: string;
  args: Record<string, unknown>;
  /** The progress token the backend was given (the SDK's own, never ours). */
  token: string | number | undefined;
  signal: AbortSignal;
}

export interface TestBackend {
  session: ConnectedClient;
  server: Server;
  calls: BackendCall[];
  close: () => Promise<void>;
}

export const OK: CallToolResult = { content: [{ type: "text", text: "done" }] };

/** Yields enough microtask turns for in-memory request chains to settle. */
export async function flush(turns = 100): Promise<void> {
  for (let i = 0; i < turns; i += 1) await Promise.resolve();
}

/** A timer that also ends when `signal` aborts, so a test never dangles. */
export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve();
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener(
      "abort",
      () => {
        clearTimeout(timer);
        resolve();
      },
      { once: true },
    );
  });
}

/** Sends one progress notification under the token the backend was given. */
export function sendProgress(
  extra: BackendExtra,
  progress: number,
  total?: number,
): Promise<void> {
  const token = extra._meta?.progressToken;
  if (token === undefined) return Promise.resolve();
  return extra.sendNotification({
    method: "notifications/progress",
    params: { progressToken: token, progress, ...(total ? { total } : {}) },
  });
}

/**
 * A real backend `Server` with one tool, `tool` (default "long_job"),
 * connected to a real `Client` that is wrapped as the gateway's pooled
 * session. `onCall` runs once per tools/call.
 */
export async function makeBackend(
  onCall: (extra: BackendExtra, call: BackendCall) => Promise<CallToolResult>,
  options: { toolName?: string; serverName?: string } = {},
): Promise<TestBackend> {
  const toolName = options.toolName ?? "long_job";
  const server = new Server(
    { name: options.serverName ?? "ninja", version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  const calls: BackendCall[] = [];
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [{ name: toolName, inputSchema: { type: "object" } }],
  }));
  server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
    const token = extra._meta?.progressToken;
    const call: BackendCall = {
      name: request.params.name,
      args: (request.params.arguments ?? {}) as Record<string, unknown>,
      token: typeof token === "object" ? undefined : token,
      signal: extra.signal,
    };
    calls.push(call);
    return onCall(extra, call);
  });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: "metamcp", version: "1.0.0" });
  await client.connect(clientSide);
  return {
    session: {
      client,
      cleanup: () => client.close(),
      listChangedSubscribers: new Set(),
    },
    server,
    calls,
    close: () => client.close(),
  };
}

export interface Gateway {
  consumer: Client;
  server: Server;
  /** The gateway side of the consumer link; wrap `send` to gate messages. */
  gatewayTransport: InMemoryTransport;
  close: () => Promise<void>;
}

/** The method of an outbound JSON-RPC message, when it has one. */
export const methodOf = (message: JSONRPCMessage): string | undefined =>
  "method" in message ? message.method : undefined;

/** A real consumer `Client` connected to a fresh `createServer` instance. */
export async function connectGateway(
  createServer: (
    namespaceUuid: string,
    sessionId: string,
  ) => Promise<{ server: Server }>,
  options: {
    sessionId?: string;
    /** Runs before the gateway connects, to wrap the gateway-side transport. */
    wrapTransport?: (transport: InMemoryTransport) => void;
  } = {},
): Promise<Gateway> {
  const { server } = await createServer("ns-1", options.sessionId ?? "sess-1");
  const [consumerSide, gatewaySide] = InMemoryTransport.createLinkedPair();
  options.wrapTransport?.(gatewaySide);
  await server.connect(gatewaySide);
  const consumer = new Client({ name: "consumer", version: "1.0.0" });
  await consumer.connect(consumerSide);
  return {
    consumer,
    server,
    gatewayTransport: gatewaySide,
    close: () => consumer.close(),
  };
}

/** Gate an outbound message class on a promise the test controls. */
export function gateSends(
  transport: InMemoryTransport,
  shouldGate: (message: JSONRPCMessage) => boolean,
  gate: () => Promise<void>,
): void {
  const original = transport.send.bind(transport);
  transport.send = async (message, options) => {
    if (shouldGate(message)) await gate();
    return original(message, options);
  };
}

/** A transport whose stream can "drop" without close() ever being called. */
export class DroppableTransport implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: (message: JSONRPCMessage) => void;
  sent: JSONRPCMessage[] = [];
  async start(): Promise<void> {}
  async send(message: JSONRPCMessage): Promise<void> {
    this.sent.push(message);
  }
  async close(): Promise<void> {
    throw new Error("this transport is never closed by the SDK");
  }
  /** A dropped stream reported through onclose alone. */
  drop(): void {
    this.onclose?.();
  }
}

/** Real HTTP transport refusal shapes, without opening a network connection. */
export async function makeHttpRefusingBackend(
  statuses: number[],
  options: {
    serverName?: string;
    body?: string;
    /** Thrown by the fetch for every request after the handshake. */
    failWith?: Error;
    /**
     * Refuse (or throw for) only this method; `tools/list` is then answered
     * with one tool, so a call can be routed before it fails.
     */
    refuseOnly?: string;
  } = {},
): Promise<{
  session: ConnectedClient;
  requests: string[];
  close: () => Promise<void>;
}> {
  const requests: string[] = [];
  const transport = new StreamableHTTPClientTransport(
    new URL("https://backend.test/mcp"),
    {
      fetch: (async (_url: unknown, init?: RequestInit) => {
        if ((init?.method ?? "GET") === "GET") {
          return new Response(null, { status: 405 });
        }
        const request = JSON.parse(String(init?.body)) as {
          id?: number;
          method: string;
        };
        if (request.method === "initialize") {
          return Response.json({
            jsonrpc: "2.0",
            id: request.id,
            result: {
              protocolVersion: "2025-06-18",
              capabilities: { tools: {} },
              serverInfo: { name: options.serverName ?? "ninja", version: "1" },
            },
          });
        }
        if (request.id === undefined) {
          return new Response(null, { status: 202 });
        }
        if (options.refuseOnly && request.method !== options.refuseOnly) {
          return Response.json({
            jsonrpc: "2.0",
            id: request.id,
            result:
              request.method === "tools/list"
                ? {
                    tools: [
                      { name: "long_job", inputSchema: { type: "object" } },
                    ],
                  }
                : {},
          });
        }
        requests.push(request.method);
        if (options.failWith) throw options.failWith;
        const status =
          statuses[Math.min(requests.length - 1, statuses.length - 1)];
        return new Response(
          status === 404 ? "Session not found" : (options.body ?? "denied"),
          { status },
        );
      }) as typeof fetch,
    },
  );
  const client = new Client({ name: "metamcp", version: "1" });
  await client.connect(transport);
  return {
    session: {
      client,
      cleanup: () => client.close(),
      listChangedSubscribers: new Set(),
    },
    requests,
    close: () => client.close(),
  };
}

/** What the HTTP backend below does with a tools/call once it has read it. */
export type HttpCallFate =
  /** Closes the socket without an answer. */
  | "no_answer"
  /** Starts the answer stream, then closes the socket. */
  | "cut_stream"
  /** Answers HTTP 502. */
  | "bad_gateway";

/**
 * A tool server on a real loopback socket, so the failures a caller hears
 * about are the ones the real SDK transport and network stack raise. Every
 * answer closes its connection, so after `stop` the next request is refused
 * rather than written to a dead socket.
 */
export async function makeHttpBackend(fate: HttpCallFate): Promise<{
  url: string;
  /** The tool names of every tools/call that reached the server. */
  calls: string[];
  stop: () => Promise<void>;
}> {
  const calls: string[] = [];
  const server = createHttpServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      res.setHeader("connection", "close");
      if (req.method !== "POST") {
        res.writeHead(405).end();
        return;
      }
      const message = JSON.parse(body) as {
        id?: number;
        method: string;
        params?: { name?: string };
      };
      if (message.id === undefined) {
        res.writeHead(202).end();
        return;
      }
      if (message.method === "initialize") {
        res.writeHead(200, { "content-type": "application/json" }).end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: message.id,
            result: {
              protocolVersion: "2025-06-18",
              capabilities: { tools: {} },
              serverInfo: { name: "ninja", version: "1" },
            },
          }),
        );
        return;
      }
      if (message.method === "tools/list") {
        res.writeHead(200, { "content-type": "application/json" }).end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: message.id,
            result: {
              tools: [{ name: "long_job", inputSchema: { type: "object" } }],
            },
          }),
        );
        return;
      }
      calls.push(message.params?.name ?? "");
      if (fate === "no_answer") {
        req.socket.destroy();
      } else if (fate === "cut_stream") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(": working\n\n", () => setImmediate(() => res.destroy()));
      } else {
        res.writeHead(502).end("upstream-body-text");
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  let stopped: Promise<void> | undefined;
  return {
    url: `http://127.0.0.1:${port}/mcp`,
    calls,
    stop: () =>
      (stopped ??= new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      })),
  };
}

/**
 * The gateway's own connection to `url`: the test passes
 * `connectMetaMcpClient` in. A transport drop closes the connection, which is
 * what the pool does with one (and what fails a call whose stream was cut).
 */
export async function connectHttpBackend(
  connect: (
    params: ServerParameters,
    onTransportDrop: () => void,
  ) => Promise<ConnectedClient | undefined>,
  url: string,
): Promise<ConnectedClient> {
  const session: ConnectedClient | undefined = await connect(
    {
      uuid: "server-http",
      name: "ninja",
      description: "",
      type: "STREAMABLE_HTTP",
      url,
      created_at: new Date().toISOString(),
      status: "active",
      headers: {},
    },
    () => void session?.cleanup().catch(() => undefined),
  );
  if (!session) throw new Error(`could not connect to ${url}`);
  return session;
}
