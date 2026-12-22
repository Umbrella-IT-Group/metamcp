/**
 * MCP_REQUEST_BODY_LIMIT_BYTES is what callers have been able to send. A lower
 * number refuses calls that work today, and a higher one lets one caller make
 * the gateway hold several times as much memory, so either is a deliberate
 * edit here.
 */
import { describe, expect, it } from "vitest";

import { MCP_REQUEST_BODY_LIMIT_BYTES } from "./mcp-request-body-limit";

describe("MCP_REQUEST_BODY_LIMIT_BYTES", () => {
  it("is 10 MiB", () => {
    expect(MCP_REQUEST_BODY_LIMIT_BYTES).toBe(10_485_760);
  });
});
