/**
 * The Inspector's direct-to-one-server routes (`/mcp-proxy/server/*`):
 *  - every relay is built with the tool-call audit on, naming the server and
 *    the signed-in admin who opened the session;
 *  - the STDIO launch-failure and cooldown log lines name the server (name and
 *    uuid) and the cooldown, never the command or its arguments.
 *
 * The route is driven for real (the SSE server transport, the relay and the
 * pool are stand-ins; the spawn-parameter build is real), as
 * `server.spawn-call-site.test.ts` does. What the relay then records for a
 * call is covered by `lib/mcp-proxy.audit.test.ts`.
 *
 * Oracle: the relay-audit contract in `lib/mcp-proxy.ts`, and the rule that a
 * launch log line must not carry command arguments (a path, a flag value or a
 * token often rides there).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import express from "express";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { loggerMock, instances, findAllAccessibleToUserMock, stdio } =
  vi.hoisted(() => ({
    loggerMock: {
      info: vi.fn(),
      warn: vi.fn(),
      error: vi.fn(),
      debug: vi.fn(),
    },
    instances: [] as Array<{ onclose?: () => void }>,
    findAllAccessibleToUserMock: vi.fn(),
    stdio: {
      startError: undefined as Error | undefined,
      stderr: undefined as import("node:events").EventEmitter | undefined,
    },
  }));

vi.mock("@/utils/logger", () => ({ default: loggerMock }));

vi.mock("../../lib/stdio-transport/process-managed-transport", () => ({
  ProcessManagedStdioTransport: class {
    stderr = stdio.stderr;
    onclose?: () => void;
    onprocesscrash?: () => void;
    constructor() {
      instances.push(this);
    }
    async start() {
      if (stdio.startError) throw stdio.startError;
    }
    async close() {}
    async send() {}
  },
}));

vi.mock("@modelcontextprotocol/sdk/server/sse.js", () => ({
  SSEServerTransport: class {
    sessionId = "relay-audit-session";
    constructor(
      public endpoint: string,
      public res: unknown,
    ) {}
    async start() {}
    async close() {}
    async send() {}
    async handlePostMessage() {}
  },
}));

vi.mock("../../lib/mcp-proxy", () => ({ default: vi.fn() }));
vi.mock("../../lib/metamcp/mcp-server-pool", () => ({
  mcpServerPool: { handleServerCrashWithoutNamespace: vi.fn() },
}));
vi.mock("../../lib/metamcp/client", () => ({
  transformDockerUrl: (url: string) => url,
}));
vi.mock("../../db/repositories", () => ({
  mcpServersRepository: {
    findAllAccessibleToUser: findAllAccessibleToUserMock,
    findByUuid: vi.fn(),
  },
}));
vi.mock("../../db/index", () => ({ db: {}, pool: {} }));

const { default: serverRouter } = await import("./server");
const { default: mcpProxy } = await import("../../lib/mcp-proxy");
const { forgetInspectorSession } = await import(
  "../../lib/metamcp/inspector-sessions"
);
const { EventEmitter } = await import("node:events");

const SERVER_UUID = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa";
const ADMIN_ID = "admin-1";
const ARG_SECRET = "--api-key=arg-secret-value-1234";
const ARG_PATH = "/srv/private/workspace";

// The cooldown map is process-wide and keyed by command, arguments and env, so
// each case gets its own env to start with no cooldown from an earlier one.
let caseNumber = 0;

const registeredServer = () => ({
  uuid: SERVER_UUID,
  name: "filesystem",
  type: "STDIO",
  command: "npx",
  args: ["@modelcontextprotocol/server-filesystem", ARG_PATH, ARG_SECRET],
  env: { CASE: String(caseNumber) },
  url: null,
  user_id: null,
  error_status: null,
});

async function getStdio(): Promise<void> {
  const query = { transportType: "STDIO", mcpServerUuid: SERVER_UUID };
  const req = {
    method: "GET",
    url: "/stdio",
    originalUrl: "/mcp-proxy/server/stdio",
    baseUrl: "",
    query,
    headers: {},
    user: { id: ADMIN_ID, role: "admin", email: "admin@example.test" },
  } as unknown as express.Request;
  const res = {
    statusCode: 200,
    headersSent: false,
    status() {
      return res;
    },
    json() {
      return res;
    },
    end() {
      return res;
    },
    on() {
      return res;
    },
    setHeader() {
      return res;
    },
    writeHead() {
      return res;
    },
    write() {
      return true;
    },
    flushHeaders() {},
  };
  await new Promise<void>((resolve, reject) => {
    (serverRouter as unknown as express.RequestHandler)(
      req,
      res as unknown as express.Response,
      (err?: unknown) => (err ? reject(err) : resolve()),
    );
    setTimeout(resolve, 50);
  });
}

/** Every line any logger level received, as one searchable string. */
const loggedText = () =>
  Object.values(loggerMock)
    .flatMap((fn) => fn.mock.calls)
    .map((args) => args.map((arg) => String(arg)).join(" "))
    .join("\n");

beforeEach(() => {
  vi.clearAllMocks();
  caseNumber += 1;
  instances.length = 0;
  stdio.startError = undefined;
  stdio.stderr = undefined;
  findAllAccessibleToUserMock.mockResolvedValue([registeredServer()]);
  vi.stubEnv("ALLOW_STDIO_SERVERS", "true");
  forgetInspectorSession("relay-audit-session");
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("GET /mcp-proxy/server/stdio: the relay it builds", () => {
  it("turns the tool-call audit on, naming the server and the signed-in admin", async () => {
    await getStdio();

    expect(mcpProxy).toHaveBeenCalledTimes(1);
    const options = vi.mocked(mcpProxy).mock.calls[0][0];
    expect(options.audit).toMatchObject({
      serverName: "filesystem",
      fallbackCaller: { authMethod: "session", userId: ADMIN_ID },
    });
  });
});

describe("STDIO launch-failure and cooldown lines", () => {
  it("names the server and the cooldown when a launch fails, never the arguments", async () => {
    stdio.startError = new Error("spawn npx ENOENT");

    await getStdio();

    const text = loggedText();
    expect(text).toContain(`"filesystem" (${SERVER_UUID})`);
    expect(text).toMatch(/10s cooldown/);
    expect(text).not.toContain(ARG_PATH);
    expect(text).not.toContain(ARG_SECRET);
    expect(text).not.toContain("server-filesystem");
  });

  it("names the server and the time left when a launch is refused for cooldown", async () => {
    stdio.startError = new Error("spawn npx ENOENT");
    await getStdio();
    loggerMock.info.mockClear();
    loggerMock.error.mockClear();
    stdio.startError = undefined;
    forgetInspectorSession("relay-audit-session");

    await getStdio();

    const text = loggedText();
    expect(text).toMatch(/in cooldown: server="filesystem"/);
    expect(text).toContain(SERVER_UUID);
    expect(text).toMatch(/\ds left/);
    expect(text).not.toContain(ARG_PATH);
    expect(text).not.toContain(ARG_SECRET);
    expect(text).not.toContain("server-filesystem");
    // The launch was refused: nothing was started a second time.
    expect(instances).toHaveLength(1);
  });

  it("names the server, not the command, when the process ends quickly", async () => {
    await getStdio();
    expect(instances).toHaveLength(1);

    instances[0].onclose?.();

    const text = loggedText();
    expect(text).toMatch(/terminated quickly/);
    expect(text).toContain(`"filesystem" (${SERVER_UUID})`);
    expect(text).not.toContain(ARG_PATH);
    expect(text).not.toContain(ARG_SECRET);
  });

  it("names the server, not the command, when stderr reports a startup error", async () => {
    stdio.stderr = new EventEmitter();

    await getStdio();
    stdio.stderr.emit("data", Buffer.from("spawn npx ENOENT"));

    const text = loggedText();
    expect(text).toMatch(/reported startup error/);
    expect(text).toContain(`"filesystem" (${SERVER_UUID})`);
    expect(text).not.toContain(ARG_PATH);
    expect(text).not.toContain(ARG_SECRET);
  });
});

/**
 * The WIRING, pinned at source level, as `metamcp.caller-binding.test.ts` pins
 * the namespace Inspector. A relay built without `audit`, or a dispatch that
 * runs outside a caller scope, writes no row or an un-attributed one and
 * nothing fails.
 */
describe("direct-server Inspector wiring", () => {
  const source = readFileSync(join(__dirname, "server.ts"), "utf8");
  const count = (pattern: RegExp) => source.match(pattern)?.length ?? 0;

  it("builds every relay with the audit on", () => {
    expect(count(/mcpProxy\(\{/g)).toBe(3);
    expect(count(/audit: relayAudit\(req\)/g)).toBe(3);
  });

  it.each([
    [
      "POST /mcp, new session",
      /runWithCallerContext\(inspectorCaller\(req\),\s*\(\)\s*=>\s*transportToClient\.handleRequest\(req, res\)/,
    ],
    [
      "POST /mcp, existing session",
      /runWithCallerContext\(inspectorCaller\(req\),\s*\(\)\s*=>\s*\(transport as StreamableHTTPServerTransport\)\.handleRequest\(req, res\)/,
    ],
    [
      "POST /message",
      /runWithCallerContext\(inspectorCaller\(req\),\s*\(\)\s*=>\s*transport\.handlePostMessage\(req, res\)/,
    ],
  ])("keeps the caller scope on the %s dispatch", (_label, pattern) => {
    expect(source).toMatch(pattern);
  });

  it("accounts for every dispatch in the file", () => {
    // GET /mcp opens the server-to-client stream and carries no tools/call,
    // so it is the one deliberate exclusion; pinning the total makes a new
    // dispatch decide instead of inheriting an unattributed path.
    expect(count(/\.handleRequest\(|\.handlePostMessage\(/g)).toBe(4);
  });
});
