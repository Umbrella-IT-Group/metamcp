import { ErrorCode } from "@modelcontextprotocol/sdk/types.js";

import type { ApiKeyAuthenticatedRequest } from "@/middleware/api-key-oauth.middleware";

export interface ToolExecutionRequest extends ApiKeyAuthenticatedRequest {
  params: { tool_name: string };
}

export interface OpenApiSchema {
  openapi: string;
  info: {
    title: string;
    description: string;
    version: string;
  };
  paths: Record<string, unknown>;
  components: {
    schemas: Record<string, unknown>;
  };
}

/**
 * Where a listing names the servers whose tools it lacks: sorted, each spelled
 * as it is in the names of its tools. openapi.json sends them as a header
 * (routes.ts), because a short document looks like a complete one.
 */
export const UNAVAILABLE_SERVERS_META = "gateway/unavailable";

/**
 * A listing with nothing in it because servers could not be used, which is not
 * an empty namespace: a reader replaces its operations with what it is sent.
 * `data` is what the MCP listing answers in the same case (metamcp-proxy.ts),
 * and openapi.json answers it as an unavailable backend (routes.ts).
 */
export class ListingUnavailableError extends Error {
  readonly code = ErrorCode.InternalError;
  readonly data: {
    code: "backend_unavailable";
    reason?: "namespace_lookup_failed";
    servers: string[];
    retryable: true;
  };

  constructor(
    message: string,
    servers: string[],
    reason?: "namespace_lookup_failed",
  ) {
    super(message);
    this.name = "ListingUnavailableError";
    this.data = {
      code: "backend_unavailable",
      ...(reason ? { reason } : {}),
      servers,
      retryable: true,
    };
  }
}
