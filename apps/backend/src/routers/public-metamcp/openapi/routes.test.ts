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

const { executed, listTools } = vi.hoisted(() => ({
  executed: [] as Array<{ endpointName: string; args: unknown }>,
  listTools: vi.fn(
    async (): Promise<{ tools: unknown[]; _meta?: object }> => ({ tools: [] }),
  ),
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

vi.mock("./handlers", () => ({
  createMiddlewareEnabledHandlers: () => ({
    handlerContext: {},
    listToolsWithMiddleware: listTools,
  }),
}));
vi.mock("./schema-generator", () => ({
  generateOpenApiSchema: async () => ({ openapi: "3.1.0" }),
}));
vi.mock("../../../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: { getOpenApiServer: async () => ({}) },
}));

import openApiRouter from "./routes";
import { ListingUnavailableError } from "./types";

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

const head = (url: string, headers: Record<string, string> = {}) =>
  fetch(url, { method: "HEAD", headers });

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

  it("HEAD is refused with the methods allowed and runs nothing", async () => {
    const response = await head(toolUrl);
    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe("GET, POST");
    expect(executed).toEqual([]);
  });

  it("HEAD without credentials gets the authentication answer", async () => {
    expect((await head(toolUrl, { "x-test-refuse": "1" })).status).toBe(401);
    expect(executed).toEqual([]);
  });

  it("HEAD on the schema answers as its GET does", async () => {
    const url = toolUrl.replace("writer__write", "openapi.json");
    expect((await fetch(url)).status).toBe(200);
    expect((await head(url)).status).toBe(200);
  });

  it("a request authentication refuses never reaches tool execution", async () => {
    expect((await post({ "x-test-refuse": "1" })).status).toBe(401);
    expect((await get({ "x-test-refuse": "1" })).status).toBe(401);
    expect(executed).toEqual([]);
  });
});

describe("OpenAPI bridge: openapi.json when servers could not be listed", () => {
  const schema = () => fetch(toolUrl.replace("writer__write", "openapi.json"));

  it("answers as the bridge does for an unavailable backend", async () => {
    listTools.mockImplementationOnce(async () => {
      throw new ListingUnavailableError('Could not list "writer".', ["writer"]);
    });
    const response = await schema();
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({
      error: "Backend unavailable",
      message: 'Could not list "writer".',
      retryable: true,
      timestamp: expect.any(String),
    });
  });

  it("names the servers a short list lacks in a header, and only then", async () => {
    listTools.mockImplementationOnce(async () => ({
      tools: [],
      _meta: { "gateway/unavailable": ["reader", "writer"] },
    }));
    const short = await schema();
    expect(short.status).toBe(200);
    expect(short.headers.get("gateway-unavailable")).toBe("reader, writer");

    expect((await schema()).headers.has("gateway-unavailable")).toBe(false);
  });

  it("still answers 500 for any other failure", async () => {
    listTools.mockImplementationOnce(async () => {
      throw new Error("schema generation broke");
    });
    const response = await schema();
    expect(response.status).toBe(500);
    expect(await response.json()).toMatchObject({
      error: "Internal server error",
      message: "Failed to generate OpenAPI schema",
    });
  });
});
