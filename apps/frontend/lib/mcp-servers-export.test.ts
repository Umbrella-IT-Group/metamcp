/**
 * The servers page's export. Oracle: the import's own schema, so what is
 * exported can be imported, and the rule that a server of a connection type
 * that is not supported any more is named instead of dropped silently (the
 * import refuses a file that holds one).
 */
import {
  BulkImportMcpServersRequestSchema,
  type McpServer,
} from "@repo/zod-types";
import { describe, expect, it } from "vitest";

import { buildServersExport } from "./mcp-servers-export";

const server = (overrides: Partial<McpServer>): McpServer => ({
  uuid: "11111111-1111-4111-8111-111111111111",
  name: "alpha",
  description: null,
  type: "STREAMABLE_HTTP",
  url: "https://alpha.example.test/mcp",
  created_at: "2026-10-01T00:00:00.000Z",
  bearerToken: null,
  headers: {},
  user_id: null,
  ...overrides,
});

describe("buildServersExport", () => {
  it("exports a server in the shape the import reads", () => {
    const { exported, leftOut } = buildServersExport([
      server({ description: "first", headers: { "X-Org": "one" } }),
    ]);

    expect(leftOut).toEqual([]);
    expect(exported).toEqual({
      mcpServers: {
        alpha: {
          type: "STREAMABLE_HTTP",
          description: "first",
          url: "https://alpha.example.test/mcp",
          headers: { "X-Org": "one" },
        },
      },
    });
    expect(BulkImportMcpServersRequestSchema.safeParse(exported).success).toBe(
      true,
    );
  });

  it("leaves out and names every server of an unsupported type", () => {
    const { exported, leftOut } = buildServersExport([
      server({ name: "old-local", type: "STDIO", url: null }),
      server({}),
      server({ name: "old-stream", type: "SSE" }),
    ]);

    expect(Object.keys(exported.mcpServers)).toEqual(["alpha"]);
    expect(leftOut).toEqual(["old-local", "old-stream"]);
  });
});
