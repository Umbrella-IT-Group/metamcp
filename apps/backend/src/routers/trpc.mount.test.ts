/**
 * The tRPC handler is mounted at the root of the router, so `/trpc/<procedure>`
 * reaches it: that is the path the web server forwards. Mounted anywhere below,
 * the path a browser uses would be a 404 from Express.
 *
 * The real router over a real socket. Nothing here touches a database: an
 * anonymous call to a signed-in procedure is refused before any query, and the
 * connection string below only lets the pool be constructed.
 */
import type { Server } from "node:http";

import express from "express";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));
vi.mock("../lib/audit/trpc-denial-sink", () => ({
  trpcDenialSink: () => {},
}));

vi.stubEnv("DATABASE_URL", "postgresql://unused@127.0.0.1:1/unused");
vi.stubEnv("APP_URL", "https://gateway.example.test");
vi.stubEnv("BETTER_AUTH_SECRET", "test-secret-for-the-trpc-mount-suite");

let server: Server;
let baseUrl: string;

beforeAll(async () => {
  const { default: trpcRouter } = await import("./trpc");
  const app = express();
  app.use("/trpc", trpcRouter);
  await new Promise<void>((resolve) => {
    server = app.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  baseUrl = `http://127.0.0.1:${port}`;
}, 60_000);

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
  vi.unstubAllEnvs();
});

describe("the /trpc mount", () => {
  it("answers a procedure at /trpc/<procedure>", async () => {
    const response = await fetch(`${baseUrl}/trpc/frontend.mcpServers.list`);

    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({
      error: { data: { code: "UNAUTHORIZED" } },
    });
  });
});
