import { CallToolRequest, McpError } from "@modelcontextprotocol/sdk/types.js";
import express from "express";

import logger from "@/utils/logger";

import { backendErrorForLogging } from "../../../lib/metamcp/backend-auth-rejection";
import { isBackendUnavailableError } from "../../../lib/metamcp/backend-unavailable";
import { resolveCallerContext } from "../../../lib/metamcp/caller-context";
import { callerFacingBackendMessage } from "../../../lib/metamcp/caller-facing-error";
import { resolveClientIdentity } from "../../../lib/metamcp/consumer-identity-resolver";
import { metaMcpServerPool } from "../../../lib/metamcp/metamcp-server-pool";
import { createMiddlewareEnabledHandlers } from "./handlers";
import { ToolExecutionRequest } from "./types";

// Refactored tool execution logic to use middleware
export const executeToolWithMiddleware = async (
  req: ToolExecutionRequest,
  res: express.Response,
  toolArguments: Record<string, unknown>,
) => {
  const { namespaceUuid } = req;
  const toolName = req.params.tool_name;

  try {
    // Get or create persistent OpenAPI session for this namespace
    const mcpServerInstance =
      await metaMcpServerPool.getOpenApiServer(namespaceUuid);
    if (!mcpServerInstance) {
      throw new Error("Failed to get MetaMCP server instance from pool");
    }

    // Use deterministic session ID for OpenAPI endpoints
    const sessionId = `openapi_${namespaceUuid}`;

    // Resolve the calling consumer (api-key name / OAuth user) so the
    // tool_call log shows WHO called it. Carried on the per-call context.
    const clientIdentity = await resolveClientIdentity(req);

    // Caller binding for the audit row (migration 0030): which credential,
    // account, address and request. Resolved per call, from this request,
    // because the OpenAPI session id is shared across every consumer of the
    // namespace and therefore identifies nobody.
    const caller = resolveCallerContext(req);

    // Create middleware-enabled handlers
    const { handlerContext, callToolWithMiddleware } =
      createMiddlewareEnabledHandlers(
        sessionId,
        namespaceUuid,
        clientIdentity?.name,
        caller,
      );

    // Use middleware-enabled call tool handler
    const callToolRequest: CallToolRequest = {
      method: "tools/call",
      params: {
        name: toolName,
        arguments: toolArguments,
      },
    };

    const result = await callToolWithMiddleware(
      callToolRequest,
      handlerContext,
    );

    // Check if the result indicates an error (from middleware)
    if (result.isError) {
      // SDK 1.29 types content as a discriminated ContentBlock union; .text
      // only exists on the text variant, so narrow before reading it.
      const firstBlock = result.content?.[0];
      const errorMessage =
        firstBlock?.type === "text" && firstBlock.text
          ? firstBlock.text
          : "Tool is inactive";
      return res.status(403).json({
        error: "Tool access denied",
        message: errorMessage,
        timestamp: new Date().toISOString(),
      });
    }

    // Return the result directly (simplified format)
    res.json(result);
  } catch (error) {
    // JSON.stringify the caller-controlled tool name before it enters a log
    // line: `tool_name` is a URL-decoded path segment, so an embedded CR/LF
    // would forge whole log lines. Same discipline as the mcp-proxy
    // connection log.
    //
    // The error is logged through backendErrorForLogging: this catch sees the
    // rethrown backend error as the handlers left it, so a backend's HTTP
    // 401/403 would otherwise put its response body in this line even though
    // the handler and audit lines keep it out. A refusal logs its status only;
    // any other failure keeps its diagnostic. Configuration failures are
    // replaced with a fixed error at their DB boundary in handlers.ts.
    logger.error(
      `Error executing tool ${JSON.stringify(toolName)}:`,
      backendErrorForLogging(error),
    );

    // Handle different types of errors
    if (isBackendUnavailableError(error)) {
      // A mounted server could not be used and the tool did not run. The
      // status stays 404, the code a routing miss has always answered here,
      // because live pipelines retry around this endpoint and key on its
      // status; moving the transient case to 503 is a separate decision. The
      // body says what happened, so a caller can tell it from a typo.
      return res.status(404).json({
        error: "Backend unavailable",
        message: error.message,
        retryable: true,
        timestamp: new Date().toISOString(),
      });
    }

    if (error instanceof Error) {
      // An upstream failure body may mention an unknown tool. Its transport
      // classification takes precedence over the legacy message check.
      const backendMessage = callerFacingBackendMessage(error);
      if (
        backendMessage === undefined &&
        error.message.includes("Unknown tool")
      ) {
        return res.status(404).json({
          error: "Tool not found",
          message: `Tool '${toolName}' not found`,
          timestamp: new Date().toISOString(),
        });
      }

      // A transport failure or an upstream 401, 403 or 5xx answer is replaced
      // by fixed text and its status class; the raw text is in the log above.
      // A backend's own JSON-RPC answer (a validation refusal, a not-found)
      // and the gateway's own errors keep their text: agents read it to
      // correct the next call. The status stays 500 either way.
      return res.status(500).json({
        error: "Tool execution failed",
        message: backendMessage ?? error.message,
        ...(error instanceof McpError &&
        typeof error.data === "object" &&
        error.data !== null &&
        "retryable" in error.data &&
        error.data.retryable === true
          ? { retryable: true }
          : {}),
        timestamp: new Date().toISOString(),
      });
    }

    res.status(500).json({
      error: "Internal server error",
      message: "Failed to execute tool",
      timestamp: new Date().toISOString(),
    });
  }
};
