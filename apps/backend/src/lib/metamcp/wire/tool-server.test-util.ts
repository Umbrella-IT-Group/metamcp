/**
 * A scripted tool server for the wire tests: plain node:http on a loopback
 * port, JSON-RPC written and read by hand.
 *
 * It never imports the MCP SDK, so the same tests can judge the gateway on
 * another SDK version.
 */
import {
  createServer,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";

/** JSON off the wire: tests read into it without describing it first. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

/** A JSON-RPC message as it crossed the wire. */
export interface RpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Json;
  result?: Json;
  error?: { code: number; message: string; data?: Json };
}

/** One request that reached the tool server. */
export interface ReceivedRequest {
  http: string;
  /** The JSON-RPC method of a POST. */
  method?: string;
  /** The `mcp-session-id` it carried. */
  session?: string;
  headers: IncomingHttpHeaders;
  body?: RpcMessage;
}

const event = (message: RpcMessage) =>
  `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", ...message })}\n\n`;

/** One request being answered. Every way to answer it is a method here. */
export class Turn {
  constructor(
    readonly received: ReceivedRequest,
    readonly res: ServerResponse,
  ) {}

  /** A plain HTTP answer. */
  http(status: number, body = "", headers: Record<string, string> = {}): void {
    this.res.writeHead(status, headers).end(body);
  }

  /** Sends the head and `text`, and leaves the body open. */
  open(status: number, headers: Record<string, string>, text = ""): void {
    this.res.writeHead(status, headers);
    this.res.flushHeaders();
    if (text) this.res.write(text);
  }

  /** One message on the answer stream, which the first one opens. */
  send(message: RpcMessage): void {
    if (!this.res.headersSent) this.openStream();
    this.res.write(event(message));
  }

  /** One progress message under the token this call came with. */
  progress(progress: number): void {
    const progressToken = this.received.body?.params?._meta?.progressToken;
    this.send({
      method: "notifications/progress",
      params: { progressToken, progress },
    });
  }

  /** The final result: the last message of an open stream, or plain JSON. */
  result(result: unknown, headers: Record<string, string> = {}): void {
    this.finish({ result }, headers);
  }

  /** The final JSON-RPC error, sent like a result. */
  error(code: number, message: string, data?: unknown): void {
    this.finish({
      error: { code, message, ...(data === undefined ? {} : { data }) },
    });
  }

  /** Cuts the socket: before any answer, or in the middle of an open one. */
  cut(): void {
    if (!this.res.headersSent) return void this.res.destroy();
    this.res.write(": cut\n\n", () => setImmediate(() => this.res.destroy()));
  }

  openStream(): void {
    this.open(200, { "content-type": "text/event-stream" });
  }

  private finish(answer: RpcMessage, headers: Record<string, string> = {}) {
    const message = { jsonrpc: "2.0", id: this.received.body?.id, ...answer };
    if (this.res.headersSent) return void this.res.end(event(message));
    this.http(200, JSON.stringify(message), {
      "content-type": "application/json",
      ...headers,
    });
  }
}

export type Answer = (turn: Turn) => void | Promise<void>;

export class ToolServer {
  /** Every request, in the order it arrived. */
  readonly requests: ReceivedRequest[] = [];
  /** What `tools/list` answers. */
  tools: unknown[] = [{ name: "work", inputSchema: { type: "object" } }];
  private readonly answers = new Map<string, Answer>();
  private readonly sessions = new Set<string>();
  private readonly streams = new Set<ServerResponse>();
  private opened = 0;

  private constructor(
    readonly name: string,
    private readonly server: Server,
  ) {}

  static async start(name = "alpha"): Promise<ToolServer> {
    const server = createServer();
    const made = new ToolServer(name, server);
    server.on("request", (req, res) => void made.handle(req, res));
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    return made;
  }

  get url(): string {
    const { port } = this.server.address() as AddressInfo;
    return `http://127.0.0.1:${port}/mcp`;
  }

  /** The requests of one JSON-RPC method, or of `"GET"` or `"DELETE"`. */
  received(kind: string): ReceivedRequest[] {
    return this.requests.filter((r) => (r.method ?? r.http) === kind);
  }

  /**
   * Replaces the answer to one JSON-RPC method, or to `"GET"` or `"DELETE"`.
   * Without `answer` the normal one is back. A request for a session this
   * server does not know is answered 404 before either.
   */
  on(kind: string, answer?: Answer): void {
    if (answer) this.answers.set(kind, answer);
    else this.answers.delete(kind);
  }

  /** How many listening (GET) streams are open. */
  get openStreams(): number {
    return this.streams.size;
  }

  /** Sends a notification on every open listening stream. */
  notify(method: string, params?: unknown): void {
    for (const stream of this.streams) stream.write(event({ method, params }));
  }

  /**
   * Forgets every session, as a restart does: a request for one is answered
   * 404 "Session not found". Listening streams stay open, so the gateway can
   * learn of it only from its next request.
   */
  forgetSessions(): void {
    this.sessions.clear();
  }

  async stop(): Promise<void> {
    if (!this.server.listening) return;
    const closed = new Promise((resolve) => this.server.close(resolve));
    this.server.closeAllConnections();
    await closed;
  }

  private async handle(req: IncomingMessage, res: ServerResponse) {
    let text = "";
    for await (const chunk of req.setEncoding("utf8")) text += chunk;
    const body = text ? (JSON.parse(text) as RpcMessage) : undefined;
    const received: ReceivedRequest = {
      http: req.method ?? "",
      method: body?.method,
      session: req.headers["mcp-session-id"] as string | undefined,
      headers: req.headers,
      body,
    };
    this.requests.push(received);

    const turn = new Turn(received, res);
    const kind = received.method ?? received.http;
    if (kind !== "initialize" && !this.sessions.has(received.session ?? "")) {
      const error = { code: -32001, message: "Session not found" };
      return turn.http(
        404,
        JSON.stringify({ jsonrpc: "2.0", error, id: null }),
        { "content-type": "application/json" },
      );
    }
    await (this.answers.get(kind) ?? ((t) => this.answer(t)))(turn);
  }

  /** What an ordinary tool server says. */
  private answer(turn: Turn): void {
    const { http, method, body, session } = turn.received;
    if (http === "GET") {
      this.streams.add(turn.res);
      turn.res.on("close", () => this.streams.delete(turn.res));
      return turn.openStream();
    }
    if (http === "DELETE") {
      this.sessions.delete(session ?? "");
      return turn.http(200);
    }
    if (method === undefined || body?.id === undefined) return turn.http(202);
    switch (method) {
      case "initialize": {
        const id = `${this.name}-session-${++this.opened}`;
        this.sessions.add(id);
        return turn.result(
          {
            protocolVersion: body.params.protocolVersion,
            capabilities: { tools: { listChanged: true } },
            serverInfo: { name: this.name, version: "1.0.0" },
          },
          { "mcp-session-id": id },
        );
      }
      case "tools/list":
        return turn.result({ tools: this.tools });
      case "tools/call":
        return turn.result({ content: [{ type: "text", text: "ok" }] });
      case "ping":
        return turn.result({});
      default:
        return turn.error(-32601, "Method not found");
    }
  }
}
