/**
 * CVE-2026-79538: a `command` and `args` sent in the query string of the MCP
 * proxy are run by the gateway. The published request, driven through the real
 * gate chain and the real server router, must never start what it names.
 *
 * Only the session lookup, the user and server rows, and the ways a process
 * could be started are replaced; each of those records and refuses. Nothing
 * here imports the stdio code itself.
 */
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import express from "express";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const h = vi.hoisted(() => {
  const started: string[] = [];
  return {
    started,
    start(command: string): never {
      started.push(command);
      throw new Error("test: nothing may be started");
    },
  };
});

vi.mock("../lib/stdio-transport/process-managed-transport", () => ({
  ProcessManagedStdioTransport: class {
    constructor(params: { command: string }) {
      h.start(params.command);
    }
  },
}));
vi.mock("cross-spawn", () => ({ default: h.start }));
vi.mock("node:child_process", async (importOriginal) => ({
  ...(await importOriginal<typeof import("node:child_process")>()),
  spawn: h.start,
  exec: h.start,
  execFile: h.start,
}));

// The session cookie's value is the caller's role.
vi.mock("../auth", () => ({
  auth: {
    handler: async (request: Request) => {
      const role = request.headers.get("cookie")?.split("=")[1];
      return Response.json({ user: { id: `${role}-id`, role }, session: {} });
    },
  },
}));
vi.mock("../db/repositories/users.repo", () => ({
  usersRepository: { isDisabled: async () => false },
}));
// No registered server, so the request is the only source of a command.
vi.mock("../db/repositories", () => ({
  mcpServersRepository: { findAllAccessibleToUser: async () => [] },
}));
vi.mock("../db/index", () => ({ db: {}, pool: {} }));
vi.mock("../lib/metamcp/mcp-server-pool", () => ({ mcpServerPool: {} }));
vi.mock("../lib/metamcp/client", () => ({
  transformDockerUrl: (url: string) => url,
}));
vi.mock("./mcp-proxy/metamcp", async () => ({
  default: (await import("express")).Router(),
}));

const { default: mcpProxyRouter } = await import("./mcp-proxy");

let server: Server;
let baseUrl = "";

beforeAll(async () => {
  const app = express();
  app.use("/mcp-proxy", mcpProxyRouter);
  await new Promise<void>((resolve) => {
    server = app.listen(0, "127.0.0.1", resolve);
  });
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  vi.unstubAllEnvs();
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
});

describe("CVE-2026-79538: a command named in the request", () => {
  it("never runs, whoever sends it", async () => {
    // The opt-in that lets registered stdio servers run, so that the policy
    // refusal is not what keeps the named command from running.
    vi.stubEnv("ALLOW_STDIO_SERVERS", "true");
    const query = new URLSearchParams({
      transportType: "STDIO",
      command: "/bin/touch",
      args: "/tmp/named-in-the-request",
    });
    const send = (role?: string) =>
      fetch(`${baseUrl}/mcp-proxy/server/stdio?${query}`, {
        headers: role ? { cookie: `session=${role}` } : {},
      });

    expect((await send()).status).toBe(401);
    expect((await send("member")).status).toBe(403);
    // Refused, with whatever status.
    expect((await send("admin")).status).toBeGreaterThanOrEqual(400);

    expect(h.started).toEqual([]);
  });
});
