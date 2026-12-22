import { ListToolsRequest } from "@modelcontextprotocol/sdk/types.js";
import express from "express";

import {
  ApiKeyAuthenticatedRequest,
  authenticateApiKey,
} from "@/middleware/api-key-oauth.middleware";
import logger from "@/utils/logger";

import { metaMcpServerPool } from "../../../lib/metamcp/metamcp-server-pool";
import { lookupEndpoint } from "../../../middleware/lookup-endpoint-middleware";
import { createMiddlewareEnabledHandlers } from "./handlers";
import { generateOpenApiSchema } from "./schema-generator";
import { executeToolWithMiddleware } from "./tool-execution";
import {
  ListingUnavailableError,
  ToolExecutionRequest,
  UNAVAILABLE_SERVERS_META,
} from "./types";

const openApiRouter = express.Router();

// OpenAPI JSON schema endpoint (must come before tool execution routes)
openApiRouter.get(
  "/:endpoint_name/api/openapi.json",
  lookupEndpoint,
  authenticateApiKey,
  async (req, res) => {
    const { namespaceUuid, endpointName } = req as ApiKeyAuthenticatedRequest;

    try {
      // Get or create persistent OpenAPI session for this namespace
      const mcpServerInstance =
        await metaMcpServerPool.getOpenApiServer(namespaceUuid);
      if (!mcpServerInstance) {
        throw new Error("Failed to get MetaMCP server instance from pool");
      }

      // Use deterministic session ID for OpenAPI endpoints
      const sessionId = `openapi_${namespaceUuid}`;

      // Create middleware-enabled handlers
      const { handlerContext, listToolsWithMiddleware } =
        createMiddlewareEnabledHandlers(sessionId, namespaceUuid);

      // Use middleware-enabled list tools handler
      const listToolsRequest: ListToolsRequest = {
        method: "tools/list",
        params: {},
      };

      const result = await listToolsWithMiddleware(
        listToolsRequest,
        handlerContext,
      );

      const openApiSchema = await generateOpenApiSchema(
        result.tools || [],
        endpointName,
      );

      const missing = result._meta?.[UNAVAILABLE_SERVERS_META];
      if (Array.isArray(missing)) {
        res.set("Gateway-Unavailable", missing.join(", "));
      }
      res.json(openApiSchema);
    } catch (error) {
      logger.error("Error generating OpenAPI schema:", error);
      // Nothing could be listed: the answer a tool call gets for an
      // unavailable backend (tool-execution.ts), so a reader keeps what it had.
      if (error instanceof ListingUnavailableError) {
        res.status(404).json({
          error: "Backend unavailable",
          message: error.message,
          retryable: true,
          timestamp: new Date().toISOString(),
        });
        return;
      }
      res.status(500).json({
        error: "Internal server error",
        message: "Failed to generate OpenAPI schema",
        timestamp: new Date().toISOString(),
      });
    }
  },
);

// Tool execution endpoint for POST requests
openApiRouter.post(
  "/:endpoint_name/api/:tool_name",
  express.json(),
  lookupEndpoint,
  authenticateApiKey,
  async (req, res) => {
    await executeToolWithMiddleware(
      req as ToolExecutionRequest,
      res,
      req.body || {},
    );
  },
);

// Express answers HEAD with the GET handler, which would run the tool: a link
// checker or an uptime probe must not be able to change data. Declared before
// the GET route, and after openapi.json so HEAD there still answers.
openApiRouter.head(
  "/:endpoint_name/api/:tool_name",
  lookupEndpoint,
  authenticateApiKey,
  (_req, res) => {
    res.status(405).set("Allow", "GET, POST").end();
  },
);

// Tool execution endpoint for GET requests (for tools with no parameters)
openApiRouter.get(
  "/:endpoint_name/api/:tool_name",
  lookupEndpoint,
  authenticateApiKey,
  async (req, res) => {
    await executeToolWithMiddleware(req as ToolExecutionRequest, res, {});
  },
);

export default openApiRouter;
