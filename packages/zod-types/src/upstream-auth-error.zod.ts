import { z } from "zod";

// Contract between the backend Inspector relay (apps/backend lib/mcp-proxy)
// and the Inspector UI: a backend's HTTP failure is relayed as a JSON-RPC
// error whose `data` carries the status. `code` keeps the shape the previous
// serialisation of the whole error object produced.
export const RelayedUpstreamHttpErrorDataSchema = z.object({
  code: z.number(),
  httpStatus: z.number(),
  message: z.string(),
});

export type RelayedUpstreamHttpErrorData = z.infer<
  typeof RelayedUpstreamHttpErrorDataSchema
>;

// True for the McpError the SDK client raises from that relayed error when
// the backend answered 401, i.e. it wants OAuth even if its body was empty.
// Matched by name so this package does not depend on the MCP SDK.
export function isRelayedUpstream401(error: unknown): boolean {
  if (!(error instanceof Error) || error.name !== "McpError") return false;
  const parsed = RelayedUpstreamHttpErrorDataSchema.safeParse(
    (error as Error & { data?: unknown }).data,
  );
  return parsed.success && parsed.data.httpStatus === 401;
}
