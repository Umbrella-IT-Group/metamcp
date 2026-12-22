/**
 * A failed gateway has to reach the container as a non-zero exit, and a stop
 * as a clean one.
 *
 * `src/index.ts` must exit non-zero on a fatal startup error rather than return
 * from the catch with the database pools still holding the event loop open,
 * and `docker-entrypoint.sh` must end by becoming that process, so its exit is
 * the container's. A stop is handled by the shell before the hand-over, by
 * scripts/stop-during-start.mjs while the gateway's modules load, and by the
 * gateway's own handler after that.
 *
 * index.ts is read from source because it calls `app.listen()` at module scope
 * and cannot be imported by a test. The whole entrypoint cannot run outside
 * the image (it waits for Postgres and `cd`s into /app), so its trap is run
 * from the real file, and the preload with a real Node.
 */
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { type AddressInfo, connect } from "node:net";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { holdIdleConnections } from "./lib/idle-connections";

const BACKEND_ROOT = path.resolve(import.meta.dirname, "..");
const REPO_ROOT = path.resolve(BACKEND_ROOT, "../..");

describe("fatal startup error in the backend", () => {
  const source = readFileSync(
    path.join(import.meta.dirname, "index.ts"),
    "utf8",
  );

  it("exits non-zero instead of leaving the process alive", () => {
    const at = source.indexOf("start().catch(");
    expect(at, "index.ts no longer calls start().catch(").toBeGreaterThan(-1);
    // The handler is the block that follows, up to the next top-level statement.
    const handler = source.slice(at, source.indexOf("\n});", at));
    expect(handler).toContain("Fatal startup error");
    expect(handler).toMatch(/process\.exit\(1\)/);
  });
});

/** Run a command to its end, sending `signal` once it says it is up. */
function run(
  command: string,
  args: string[],
  signal?: NodeJS.Signals,
): Promise<{
  code: number | null;
  signal: NodeJS.Signals | null;
  output: string;
}> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    let sent = false;
    child.stdout.on("data", (d) => {
      output += String(d);
      if (signal && !sent && output.includes("up")) {
        sent = child.kill(signal);
      }
    });
    child.stderr.on("data", (d) => (output += String(d)));
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`still running. Output:\n${output}`));
    }, 15_000);
    child.on("error", reject);
    child.on("close", (code, ended) => {
      clearTimeout(timer);
      resolve({ code, signal: ended, output });
    });
  });
}

describe("docker-entrypoint.sh", () => {
  const entrypoint = readFileSync(
    path.join(REPO_ROOT, "docker-entrypoint.sh"),
    "utf8",
  );
  /** The entrypoint without its comment lines, which may name anything. */
  const commands = entrypoint
    .split("\n")
    .filter((l) => l.trim() && !l.trimStart().startsWith("#"));

  it("calls no package manager, which the image does not have", () => {
    for (const line of commands) {
      expect(line).not.toMatch(/\b(?:npm|npx|pnpm|pnpx|corepack|yarn)\b/);
    }
  });

  it("migrates with the script the backend build produces", () => {
    expect(commands.join("\n")).toContain("if node dist/migrate.js; then");
    expect(
      readFileSync(path.join(REPO_ROOT, "apps/backend/tsup.config.ts"), "utf8"),
    ).toContain('migrate: "src/db/migrate.ts"');
  });

  it("ends by becoming the gateway", () => {
    // `exec`: the gateway receives the stop signal itself, and when it exits
    // the container does, with its status.
    expect(commands.at(-1)).toBe(
      "exec node --import /app/scripts/stop-during-start.mjs dist/index.js",
    );
    expect(commands.filter((l) => /\bnode\b.*&$/.test(l))).toEqual([]);
    expect(
      existsSync(path.join(REPO_ROOT, "scripts/stop-during-start.mjs")),
    ).toBe(true);
  });

  it("exits zero on a stop before the gateway starts", async () => {
    const trap = commands.findIndex((l) => l.startsWith("trap "));
    expect(trap).toBeGreaterThan(-1);
    expect(trap).toBeLessThan(commands.indexOf("wait_for_postgres() {"));

    const ended = await run("sh", [
      "-c",
      `${commands[trap]}\nkill -TERM $$\necho survived`,
    ]);

    expect(ended).toEqual({ code: 0, signal: null, output: "" });
  });
});

describe("a stop while the gateway's modules load", () => {
  const preload = path.join(REPO_ROOT, "scripts/stop-during-start.mjs");
  /** A process that says it is up, then stays until something ends it. */
  const UP = 'setInterval(() => {}, 1000); console.log("up");';

  it.each(["SIGTERM", "SIGINT"] as const)(
    "exits zero on %s with no handler of the gateway's yet",
    async (signal) => {
      const ended = await run(
        process.execPath,
        ["--import", preload, "-e", UP],
        signal,
      );

      expect(ended).toMatchObject({ code: 0, signal: null });
    },
  );

  // Without the preload the same process is ended by the signal, which as
  // process 1 it would not be at all.
  it("is what makes it a clean exit", async () => {
    const ended = await run(process.execPath, ["-e", UP], "SIGTERM");

    expect(ended).toMatchObject({ code: null, signal: "SIGTERM" });
  });

  it("leaves the signal to the gateway's handler once there is one", async () => {
    const own = `process.on("SIGTERM", () => setTimeout(() => process.exit(7), 100));`;

    const ended = await run(
      process.execPath,
      ["--import", preload, "-e", `${own} ${UP}`],
      "SIGTERM",
    );

    expect(ended).toMatchObject({ code: 7, signal: null });
  });
});

describe("idle connections", () => {
  // A proxy in front reuses idle connections (cloudflared keeps them 90
  // seconds). If the gateway closes first, a request can be sent on a closing
  // connection and the caller cannot tell whether it ran.
  const TWO_MINUTES_MS = 120_000;

  it("gives the gateway that idle time, under its header limit", () => {
    const server = createServer();
    holdIdleConnections(server);
    expect(server.keepAliveTimeout).toBe(TWO_MINUTES_MS);
    expect(server.headersTimeout).toBeGreaterThan(server.keepAliveTimeout);
    expect(server.headersTimeout).toBeLessThan(server.requestTimeout);
  });

  it("applies it to the server the gateway listens with", () => {
    const source = readFileSync(
      path.join(import.meta.dirname, "index.ts"),
      "utf8",
    );
    expect(source).toMatch(/const server = app\.listen\(port,/);
    expect(source).toMatch(/^ {2}holdIdleConnections\(server\);$/m);
  });

  it("answers a connection reused after Node's default limit", async () => {
    // Left alone, Node closes an idle connection after about 6 seconds. A raw
    // socket, because Node's own client would read the server's hint and open
    // a new connection, which a proxy does not.
    const server = createServer((_req, res) => res.end("answered"));
    holdIdleConnections(server);
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const socket = connect((server.address() as AddressInfo).port);
    const ask = () =>
      new Promise<string>((resolve) => {
        const done = (text: string) => {
          socket.off("data", onData).off("close", onClose);
          resolve(text);
        };
        const onData = (data: Buffer) => done(String(data));
        const onClose = () => done("connection closed");
        socket.on("data", onData).on("close", onClose);
        socket.write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
      });
    try {
      expect(await ask()).toContain("answered");
      await new Promise((resolve) => setTimeout(resolve, 6_500));
      expect(socket.readableEnded).toBe(false);
      expect(await ask()).toContain("answered");
    } finally {
      socket.destroy();
      server.closeAllConnections();
      server.close();
    }
  }, 20_000);
});
