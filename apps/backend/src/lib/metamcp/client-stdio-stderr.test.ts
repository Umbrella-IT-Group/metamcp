/**
 * A STDIO server's stderr, as it reaches the three places a log line goes:
 * the Live Logs ring, the console logger and the durable `gateway_events`
 * sink. A child routinely prints its own configuration or a failing request
 * there, so credential-shaped text is redacted (`redactDiagnosticText`) before
 * `addLog` fans the line out, and ordinary diagnostic text is left readable.
 *
 * Oracle: the redaction contract in `lib/diagnostic-redaction.ts` (a URL's
 * query, an Authorization value and a `key=value` secret are replaced) and the
 * fan-out in `log-store.record`.
 */
import { PassThrough } from "node:stream";
import { format } from "node:util";

import { ServerParameters } from "@repo/zod-types";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { stderrStream, recordEventMock, loggerMock } = vi.hoisted(() => ({
  stderrStream: { current: undefined as PassThrough | undefined },
  recordEventMock: vi.fn(),
  loggerMock: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

vi.mock(
  "../stdio-transport/process-managed-transport",
  async (importOriginal) => {
    const actual =
      await importOriginal<
        typeof import("../stdio-transport/process-managed-transport")
      >();
    return {
      ProcessManagedStdioTransport: class extends actual.ProcessManagedStdioTransport {
        override get stderr() {
          return stderrStream.current ?? super.stderr;
        }
      },
    };
  },
);
vi.mock("./utils", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./utils")>()),
  resolveEnvVariables: (env: Record<string, string>) => ({ ...env }),
}));
vi.mock("../../db/repositories/index", () => ({ mcpServersRepository: {} }));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
vi.mock("../config.service", () => ({
  configService: { getMcpMaxAttempts: vi.fn().mockResolvedValue(1) },
}));
vi.mock("./server-error-tracker", () => ({
  serverErrorTracker: {
    getServerMaxAttempts: vi.fn().mockResolvedValue(1),
    isServerInErrorState: vi.fn().mockResolvedValue(false),
  },
}));
vi.mock("@/lib/gateway-events/sink", () => ({
  recordGatewayEvent: recordEventMock,
}));
vi.mock("@/utils/logger", () => ({ default: loggerMock }));

import { connectMetaMcpClient, createMetaMcpClient } from "./client";
import { metamcpLogStore } from "./log-store";

const API_KEY = "sk_mt_abcdefghijklmnopqrstuvwxyz012345";
const BEARER = "Bearer abc.def-ghi_jkl-mno-pqr-stu";
const QUERY_TOKEN = "tok_9f8e7d6c5b4a";

const params = () =>
  ({
    uuid: "aaaaaaaa-0000-4000-8000-000000000001",
    name: "local-tool",
    description: "",
    status: "active",
    created_at: new Date().toISOString(),
    type: "STDIO",
    command: "node",
    args: [],
    env: {},
    url: null,
    headers: {},
  }) as unknown as ServerParameters;

/** Everything one stderr line reached, as searchable text per sink. */
function sinks() {
  const dump = (calls: unknown[][]) =>
    calls.map((args) => format(...args)).join("\n");
  return {
    ring: JSON.stringify(metamcpLogStore.getLogs(5)),
    logger: dump(Object.values(loggerMock).flatMap((fn) => fn.mock.calls)),
    events: JSON.stringify(recordEventMock.mock.calls),
  };
}

let stderr: PassThrough;

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubEnv("ALLOW_STDIO_SERVERS", "true");
  stderr = new PassThrough();
  stderrStream.current = stderr;
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("STDIO stderr reaches the logs redacted", () => {
  it("replaces credential-shaped text in the ring, the logger and gateway_events", () => {
    createMetaMcpClient(params());

    stderr.emit(
      "data",
      Buffer.from(
        `request failed: GET https://api.example.com/v1/x?access=${QUERY_TOKEN} ` +
          `Authorization: ${BEARER} key ${API_KEY} password=hunter2hunter2\n`,
      ),
    );

    const seen = sinks();
    for (const [name, text] of Object.entries(seen)) {
      // The line was really written to this sink (the checks below are not
      // vacuous) and kept its diagnostic text.
      expect(text, name).toContain("request failed");
      for (const secret of [
        QUERY_TOKEN,
        "abc.def-ghi_jkl-mno-pqr-stu",
        API_KEY,
        "hunter2hunter2",
      ]) {
        expect(text, `${name} holds ${secret}`).not.toContain(secret);
      }
    }
    expect(seen.ring).toContain("https://api.example.com/v1/x");
  });

  it("leaves ordinary diagnostic text readable", () => {
    createMetaMcpClient(params());

    stderr.emit("data", Buffer.from("Error: listen EADDRINUSE: port 3000\n"));

    const seen = sinks();
    expect(seen.ring).toContain("Error: listen EADDRINUSE: port 3000");
    expect(seen.events).toContain("Error: listen EADDRINUSE: port 3000");
  });

  it("redacts the text of a stderr stream error too", () => {
    createMetaMcpClient(params());

    stderr.emit(
      "error",
      new Error(`read failed with password=hunter2hunter2 at ${API_KEY}`),
    );

    const seen = sinks();
    for (const [name, text] of Object.entries(seen)) {
      expect(text, name).toContain("stderr error");
      expect(text, name).not.toContain("hunter2hunter2");
      expect(text, name).not.toContain(API_KEY);
    }
  });
});

it("logs a pooled STDIO launch failure without logging the command or arguments", async () => {
  const command = "definitely-not-an-installed-metamcp-test-command";
  const argument = "example-stdio-launch-argument";
  await expect(
    connectMetaMcpClient({ ...params(), command, args: [argument] }),
  ).resolves.toBeUndefined();

  for (const [name, text] of Object.entries(sinks())) {
    expect(text, name).toContain("Connect attempt 1/1 failed");
    expect(text, name).toContain("ENOENT");
    expect(text, name).not.toContain(command);
    expect(text, name).not.toContain(argument);
  }
});
