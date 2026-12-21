/**
 * The OpenAPI bridge's tool-execution routes (GET and POST
 * `/:endpoint_name/api/:tool_name`): the endpoint lookup and authentication run
 * first, and only a request they let through reaches tool execution, with the
 * JSON body for POST and no arguments for GET.
 *
 * Drives the real `openApiRouter` over HTTP. Mocked: the endpoint lookup and
 * API-key authentication (each stamps what the real one stamps) and tool
 * execution (standing in for the backend call).
 */
import type { AddressInfo } from "node:net";

import express from "express";
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

const { executed } = vi.hoisted(() => ({
  executed: [] as Array<{ endpointName: string; args: unknown }>,
}));

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

vi.mock("../../../middleware/lookup-endpoint-middleware", () => ({
  lookupEndpoint: (
    req: express.Request,
    _res: express.Response,
    next: express.NextFunction,
  ) => {
    Object.assign(req, {
      endpointName: req.params.endpoint_name,
      namespaceUuid: "ns-bridge",
    });
    next();
  },
}));

vi.mock("@/middleware/api-key-oauth.middleware", () => ({
  authenticateApiKey: (
    req: express.Request,
    res: express.Response,
    next: express.NextFunction,
  ) => {
    if (req.headers["x-test-refuse"]) {
      res.status(401).json({ error: "refused" });
      return;
    }
    next();
  },
}));

vi.mock("./tool-execution", () => ({
  executeToolWithMiddleware: async (
    req: express.Request & { endpointName: string },
    res: express.Response,
    args: unknown,
  ) => {
    executed.push({ endpointName: req.endpointName, args });
    res.json({ ok: true });
  },
}));

vi.mock("./handlers", () => ({ createMiddlewareEnabledHandlers: vi.fn() }));
vi.mock("./schema-generator", () => ({ generateOpenApiSchema: vi.fn() }));
vi.mock("../../../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: {},
}));

import openApiRouter from "./routes";

let toolUrl: string;
let server: ReturnType<express.Express["listen"]>;

const post = (headers: Record<string, string> = {}) =>
  fetch(toolUrl, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify({ path: "a.txt" }),
  });

const get = (headers: Record<string, string> = {}) =>
  fetch(toolUrl, { headers });

beforeAll(async () => {
  const app = express();
  app.use(openApiRouter);
  await new Promise<void>((resolve) => {
    server = app.listen(0, "127.0.0.1", resolve);
  });
  toolUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/bridge/api/writer__write`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

beforeEach(() => {
  executed.length = 0;
});

describe("OpenAPI bridge tool execution routes", () => {
  it("POST hands the JSON body to tool execution", async () => {
    expect((await post()).status).toBe(200);
    expect(executed).toEqual([
      { endpointName: "bridge", args: { path: "a.txt" } },
    ]);
  });

  it("GET reaches tool execution with no arguments", async () => {
    expect((await get()).status).toBe(200);
    expect(executed).toEqual([{ endpointName: "bridge", args: {} }]);
  });

  it("a request authentication refuses never reaches tool execution", async () => {
    expect((await post({ "x-test-refuse": "1" })).status).toBe(401);
    expect((await get({ "x-test-refuse": "1" })).status).toBe(401);
    expect(executed).toEqual([]);
  });
});
