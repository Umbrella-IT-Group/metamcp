import {
  GetOAuthSessionRequestSchema,
  GetOAuthSessionResponseSchema,
  UpsertOAuthSessionRequestSchema,
  UpsertOAuthSessionResponseSchema,
} from "@repo/zod-types";
import { z } from "zod";

import { clientSafeMessage } from "@/lib/client-safe-error";
import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import {
  mcpServersRepository,
  oauthSessionsRepository,
} from "../db/repositories";
import { OAuthSessionsSerializer } from "../db/serializers";

/**
 * The server rule `mcpServers.get` applies, for the procedures that act on a
 * server's stored upstream OAuth session: the server must exist and be public
 * or the caller's own. The session holds that server's upstream credentials,
 * so another person's private server is as closed here as it is there.
 * Returns the refusal sentence, or undefined when the caller may proceed.
 */
async function refusalForServer(
  serverUuid: string,
  userId: string,
): Promise<string | undefined> {
  const server = await mcpServersRepository.findByUuid(serverUuid);
  if (!server) return "MCP server not found";
  if (server.user_id && server.user_id !== userId) {
    return "Access denied: You can only use servers you own or public servers";
  }
  return undefined;
}

export const oauthImplementations = {
  get: async (
    input: z.infer<typeof GetOAuthSessionRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof GetOAuthSessionResponseSchema>> => {
    try {
      const refusal = await refusalForServer(input.mcp_server_uuid, userId);
      if (refusal) return { success: false as const, message: refusal };

      const session = await oauthSessionsRepository.findByMcpServerUuid(
        input.mcp_server_uuid,
      );

      if (!session) {
        return {
          success: false as const,
          message: "OAuth session not found",
        };
      }

      return {
        success: true as const,
        data: OAuthSessionsSerializer.serializeOAuthSession(session),
        message: "OAuth session retrieved successfully",
      };
    } catch (error) {
      logger.error("Error fetching OAuth session:", describeDbError(error));
      return {
        success: false as const,
        message: "Failed to fetch OAuth session",
      };
    }
  },

  upsert: async (
    input: z.infer<typeof UpsertOAuthSessionRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof UpsertOAuthSessionResponseSchema>> => {
    try {
      const refusal = await refusalForServer(input.mcp_server_uuid, userId);
      if (refusal) return { success: false as const, error: refusal };

      const session = await oauthSessionsRepository.upsert({
        mcp_server_uuid: input.mcp_server_uuid,
        ...(input.client_information && {
          client_information: input.client_information,
        }),
        ...(input.tokens && { tokens: input.tokens }),
        ...(input.code_verifier && { code_verifier: input.code_verifier }),
      });

      if (!session) {
        return {
          success: false as const,
          error: "Failed to upsert OAuth session",
        };
      }

      return {
        success: true as const,
        data: OAuthSessionsSerializer.serializeOAuthSession(session),
        message: "OAuth session upserted successfully",
      };
    } catch (error) {
      logger.error("Error upserting OAuth session:", describeDbError(error));
      return {
        success: false as const,
        error: clientSafeMessage(error),
      };
    }
  },
};
