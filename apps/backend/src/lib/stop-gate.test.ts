import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import express from "express";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { StopGate } from "./stop-gate";

let gate: StopGate;
let server: Server;
let url: string;
let ran: number;
let held: express.Response | undefined;

beforeEach(async () => {
  gate = new StopGate();
  ran = 0;
  held = undefined;
  const app = express();
  app.use(gate.middleware);
  // Like a tool call or a listening stream: the status goes out at once, the
  // rest when there is something to say.
  app.all("/open", (_req, res) => {
    ran += 1;
    res.type("text/event-stream").flushHeaders();
    held = res;
  });
  server = await new Promise<Server>((resolve) => {
    const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
  });
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/open`;
});

afterEach(async () => {
  const closed = new Promise((resolve) => server.close(resolve));
  server.closeAllConnections();
  await closed;
});

const settled = async (promise: Promise<unknown>) => {
  const result = vi.fn();
  void promise.then(result);
  await new Promise((resolve) => setTimeout(resolve, 50));
  return result.mock.calls.length === 1;
};

it.each(["GET", "POST"])(
  "refuses a %s that comes after the stop began, without running it",
  async (method) => {
    gate.close();

    const refused = await fetch(url, { method });

    expect(refused.status).toBe(503);
    expect(refused.headers.get("connection")).toBe("close");
    expect(await refused.json()).toMatchObject({ error: "restarting" });
    expect(ran).toBe(0);
  },
);

it("waits for the answer of a request taken before the stop", async () => {
  const running = await fetch(url, { method: "POST" });
  gate.close();
  const done = gate.answered(10_000);
  expect(await settled(done)).toBe(false);

  held?.end("data: last\n\n");

  await done;
  expect(await running.text()).toBe("data: last\n\n");
});

it("does not wait for a caller that went away", async () => {
  const caller = new AbortController();
  await fetch(url, { method: "POST", signal: caller.signal });
  gate.close();
  const done = gate.answered(10_000);

  caller.abort();

  await done;
});

it("does not wait for a listening stream", async () => {
  await fetch(url);
  gate.close();

  await gate.answered(10_000);
});

it("gives up on an answer that does not come", async () => {
  await fetch(url, { method: "POST" });
  gate.close();

  await gate.answered(20);
});
