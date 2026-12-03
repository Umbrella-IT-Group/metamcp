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
import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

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
  function run(action: string): Promise<{
    code: number | null;
    signal: NodeJS.Signals | null;
    output: string;
  }> {
    const script = [
      "set -e",
      entrypoint.slice(cleanupAt, postgresAt),
      "sleep 60 &",
      "BACKEND_PID=$!",
      "sleep 60 &",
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
});
