/**
 * `/metamcp/<endpoint>/sse` and `/message`: the answer a client still
 * configured with an SSE address gets.
 *
 * It is a constant, given to every name without looking the endpoint up, so it
 * cannot be used to find out which endpoints exist. Drives the real router
 * composition over a real socket, with the sub-routers stubbed.
 */
import type { Server } from "node:http";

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

const h = vi.hoisted(() => ({
  findByName: vi.fn(),
  findAllWithNamespaces: vi.fn(),
}));

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));
vi.mock("../lib/health-upstream", () => ({
  isAdminHealthRequest: async () => false,
}));
vi.mock("../db/repositories/endpoints.repo", () => ({
  endpointsRepository: {
    findByName: h.findByName,
    findAllWithNamespaces: h.findAllWithNamespaces,
  },
}));
vi.mock("./public-metamcp/openapi", async () => ({
  openApiRouter: (await import("express")).Router(),
}));
// The real admin router carries a router-level JSON parser, which sees every
// path that reaches it. The stub keeps that, so the ordering is pinned.
vi.mock("./public-metamcp/admin", async () => {
  const express = (await import("express")).default;
  const router = express.Router();
  router.use(express.json());
  return { default: router };
});
vi.mock("./public-metamcp/streamable-http", async () => ({
  default: (await import("express")).Router(),
}));

import publicEndpointsRouter from "./public-metamcp";

let server: Server;
let baseUrl: string;

beforeAll(async () => {
  const app = express();
  app.use("/metamcp", publicEndpointsRouter);
  await new Promise<void>((resolve) => {
    server = app.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  if (typeof address === "object" && address) {
    baseUrl = `http://127.0.0.1:${address.port}`;
  }
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
});

beforeEach(() => {
  vi.clearAllMocks();
});

const GONE = {
  error: "gone",
  message:
    "The SSE transport has been removed. Connect with Streamable HTTP, using the /mcp address of this endpoint.",
};

describe("the SSE addresses", () => {
  it.each<[string, string, RequestInit]>([
    ["the stream", "/metamcp/autotask/sse", { method: "GET" }],
    ["a name no endpoint has", "/metamcp/no-such-name/sse", { method: "GET" }],
    [
      "a stream with a credential",
      "/metamcp/autotask/sse?api_key=sk_mt_example",
      { method: "GET", headers: { Authorization: "Bearer sk_mt_example" } },
    ],
    [
      "the message leg",
      "/metamcp/autotask/message?sessionId=s-1",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      },
    ],
    [
      "a message body that is not JSON",
      "/metamcp/autotask/message",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{not json",
      },
    ],
  ])(
    "answers 410 and points at /mcp without a lookup: %s",
    async (_label, path, init) => {
      const response = await fetch(`${baseUrl}${path}`, init);

      expect(response.status).toBe(410);
      expect(await response.json()).toEqual(GONE);
      expect(h.findByName).not.toHaveBeenCalled();
      expect(h.findAllWithNamespaces).not.toHaveBeenCalled();
    },
  );
});
