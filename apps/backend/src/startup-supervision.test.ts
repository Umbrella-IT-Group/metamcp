/**
 * A failed backend has to reach the container as a non-zero exit.
 *
 * Two halves, one chain. `src/index.ts` must exit non-zero on a fatal startup
 * error rather than return from the catch with the database pools still
 * holding the event loop open, and `docker-entrypoint.sh` must notice either
 * of its two child processes ending and leave with a failure, so the
 * container never reports ready around a dead backend (or a dead frontend).
 *
 * The first half is read from source because index.ts calls `app.listen()` at
 * module scope and cannot be imported by a test (the constraint stated in
 * x-powered-by.test.ts). The second half runs the entrypoint's own supervision
 * text, extracted from the real file rather than restated here, against real
 * child processes: the whole entrypoint cannot run outside the image (it
 * waits for Postgres and `cd`s into /app), but its trap and supervision loop
 * depend only on the child PIDs.
 */
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { type AddressInfo, connect } from "node:net";
import { tmpdir } from "node:os";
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

describe("docker-entrypoint.sh supervision", () => {
  const entrypoint = readFileSync(
    path.join(REPO_ROOT, "docker-entrypoint.sh"),
    "utf8",
  );
  const cleanupAt = entrypoint.indexOf("# Install the trap");
  const postgresAt = entrypoint.indexOf("# Function to wait for postgres");
  const tailAt = entrypoint.indexOf("# Supervise both processes");

  /**
   * Run the entrypoint's cleanup + supervision text with two real children
   * standing in for the backend and the frontend, and `action` (shell text,
   * run in the background after a short delay) playing the part of whatever
   * happens to them.
   */
  function run(
    action: string,
    [backend, frontend] = ["sleep 60", "sleep 60"],
  ): Promise<{
    code: number | null;
    signal: NodeJS.Signals | null;
    output: string;
  }> {
    const script = [
      "set -e",
      entrypoint.slice(cleanupAt, postgresAt),
      `${backend} &`,
      "BACKEND_PID=$!",
      `${frontend} &`,
      "FRONTEND_PID=$!",
      `( sleep 0.4; ${action} ) &`,
      entrypoint.slice(tailAt),
    ].join("\n");
    return new Promise((resolve, reject) => {
      const child = spawn("sh", ["-c", script], {
        stdio: ["ignore", "pipe", "pipe"],
      });
      let output = "";
      child.stdout.on("data", (d) => (output += String(d)));
      child.stderr.on("data", (d) => (output += String(d)));
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error(`supervision never returned. Output:\n${output}`));
      }, 15_000);
      child.on("error", reject);
      child.on("close", (code, signal) => {
        clearTimeout(timer);
        resolve({ code, signal, output });
      });
    });
  }

  it("finds the supervision text it is meant to be running", () => {
    expect(cleanupAt).toBeGreaterThan(-1);
    expect(postgresAt).toBeGreaterThan(cleanupAt);
    expect(tailAt).toBeGreaterThan(-1);
    expect(entrypoint.slice(tailAt)).toContain("kill -0");
  });

  it("exits non-zero when the backend dies first, and stops the frontend", async () => {
    const { code, output } = await run("kill $BACKEND_PID");
    expect(code).toBe(1);
    expect(output).toContain("Backend server exited");
    expect(output).toContain("Services stopped");
  }, 20_000);

  it("exits non-zero when the frontend dies first, and stops the backend", async () => {
    const { code, output } = await run("kill $FRONTEND_PID");
    expect(code).toBe(1);
    expect(output).toContain("Frontend server exited");
    expect(output).toContain("Services stopped");
  }, 20_000);

  it("exits zero on a requested shutdown, without calling it a failure", async () => {
    const { code, output } = await run("kill -TERM $$");
    expect(code).toBe(0);
    expect(output).toContain("Services stopped");
    expect(output).not.toContain("exited!");
  }, 20_000);

  it("signals the web server only once the backend has gone", async () => {
    // The web server passes clients through to the backend, so it has to
    // outlast it. The stand-in backend takes a moment to stop.
    const dir = mkdtempSync(path.join(tmpdir(), "entrypoint-stop-"));
    const child = (name: string, onTerm: string) =>
      `sh -c 'trap "${onTerm}; exit 0" TERM; : > ${dir}/${name}; ` +
      `while :; do sleep 0.05; done'`;
    try {
      const { code, output } = await run(
        `while [ ! -e ${dir}/api ] || [ ! -e ${dir}/web ]; do sleep 0.05; done; kill -TERM $$`,
        [
          child("api", "sleep 0.5; echo backend-gone"),
          child("web", "echo web-signalled"),
        ],
      );
      expect(code).toBe(0);
      expect(output).toMatch(/backend-gone[\s\S]*web-signalled/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 20_000);
});

describe("docker-entrypoint.sh server start", () => {
  const entrypoint = readFileSync(
    path.join(REPO_ROOT, "docker-entrypoint.sh"),
    "utf8",
  );
  const frontend = path.join(REPO_ROOT, "apps/frontend");

  it("leaves no package manager resident, and lets the stop signal end the web server", () => {
    // Without NEXT_MANUAL_SIG_HANDLE, `next start` waits for every open
    // request before it exits, and a client's open stream does not end.
    const starts = entrypoint.split("\n").filter((l) => /^PORT=.* &$/.test(l));
    expect(starts).toEqual([
      "PORT=12009 node dist/index.js &",
      'PORT=12008 NEXT_MANUAL_SIG_HANDLE=true node_modules/.bin/next start --keepAliveTimeout "$KEEP_ALIVE_TIMEOUT" &',
    ]);
  });

  it("still matches the frontend's start script and the installed Next", () => {
    const { scripts } = JSON.parse(
      readFileSync(path.join(frontend, "package.json"), "utf8"),
    ) as { scripts: { start: string } };
    // The entrypoint repeats this script, so a change here has to reach it.
    expect(scripts.start).toBe("next start");
    expect(existsSync(path.join(frontend, "node_modules/.bin/next"))).toBe(
      true,
    );
    expect(
      readFileSync(
        path.join(
          frontend,
          "node_modules/next/dist/server/lib/start-server.js",
        ),
        "utf8",
      ),
    ).toContain("process.env.NEXT_MANUAL_SIG_HANDLE");
  });
});

describe("idle connections", () => {
  // A proxy in front reuses idle connections (cloudflared keeps them 90
  // seconds). If the gateway closes first, a request can be sent on a closing
  // connection and the caller cannot tell whether it ran.
  const TWO_MINUTES_MS = 120_000;

  it("starts the web server with a two minute idle time", () => {
    const entrypoint = readFileSync(
      path.join(REPO_ROOT, "docker-entrypoint.sh"),
      "utf8",
    );
    // The variable is what a standalone Next server reads, the flag is what
    // `next start` reads; it ignores the variable.
    // Set above the start line: below it, the flag gets an empty value and
    // the web server does not start.
    expect(entrypoint).toMatch(
      new RegExp(
        `^export KEEP_ALIVE_TIMEOUT=${TWO_MINUTES_MS}\nPORT=12008 .*next start --keepAliveTimeout "\\$KEEP_ALIVE_TIMEOUT" &$`,
        "m",
      ),
    );
    // Both are Next internals, so a Next upgrade could drop either one.
    const next = (file: string) =>
      readFileSync(
        path.join(REPO_ROOT, "apps/frontend/node_modules/next/dist", file),
        "utf8",
      );
    expect(next("server/lib/start-server.js")).toContain(
      "server.keepAliveTimeout = keepAliveTimeout",
    );
    expect(next("build/utils.js")).toContain("process.env.KEEP_ALIVE_TIMEOUT");
  });

  it("gives the backend the same idle time, under its header limit", () => {
    const server = createServer();
    holdIdleConnections(server);
    expect(server.keepAliveTimeout).toBe(TWO_MINUTES_MS);
    expect(server.headersTimeout).toBeGreaterThan(server.keepAliveTimeout);
    expect(server.headersTimeout).toBeLessThan(server.requestTimeout);
  });

  it("applies it to the server the backend listens with", () => {
    const source = readFileSync(
      path.join(import.meta.dirname, "index.ts"),
      "utf8",
    );
    expect(source).toMatch(/const server = app\.listen\(12009,/);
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
