import type { AuditActor, ServerDetailLevel } from "@repo/trpc";
import {
  CreateNamespaceRequestSchema,
  CreateNamespaceResponseSchema,
  DeleteNamespaceResponseSchema,
  GetNamespaceResponseSchema,
  GetNamespaceToolsRequestSchema,
  GetNamespaceToolsResponseSchema,
  ListNamespacesResponseSchema,
  RefreshNamespaceToolsRequestSchema,
  RefreshNamespaceToolsResponseSchema,
  SetNamespaceToolPolicyRequestSchema,
  SetNamespaceToolPolicyResponseSchema,
  UpdateNamespaceRequestSchema,
  UpdateNamespaceResponseSchema,
  UpdateNamespaceServerStatusRequestSchema,
  UpdateNamespaceServerStatusResponseSchema,
  UpdateNamespaceToolOverridesRequestSchema,
  UpdateNamespaceToolOverridesResponseSchema,
  UpdateNamespaceToolStatusRequestSchema,
  UpdateNamespaceToolStatusResponseSchema,
} from "@repo/zod-types";
import { TRPCError } from "@trpc/server";
import { z } from "zod";

import { clientSafeMessage } from "@/lib/client-safe-error";
import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import {
  mcpServersRepository,
  namespaceMappingsRepository,
  namespacesRepository,
  toolsRepository,
} from "../db/repositories";
import { OwnershipRefusal } from "../db/repositories/ownership-invariant";
import { writeCallerOf } from "../db/repositories/write-caller";
import { NamespacesSerializer } from "../db/serializers";
import { emitAdminEvent } from "../lib/audit/admin-event";
import { withAdminAudit } from "../lib/audit/admin-write";
import {
  describeUpdate,
  NAMESPACE_UPDATE_FIELDS,
  TOOL_STATUS_UPDATE_FIELDS,
} from "../lib/audit/before-state";
import { clearFilterCache } from "../lib/metamcp/metamcp-middleware/filter-tools.functional";
import {
  clearOverrideCache,
  mapOverrideNameToOriginal,
} from "../lib/metamcp/metamcp-middleware/tool-overrides.functional";
import { metaMcpServerPool } from "../lib/metamcp/metamcp-server-pool";
import { notifyNamespaceMountChange } from "../lib/metamcp/namespace-mount-events";
import { logRefusal } from "./refusal-log";
import { topologyRemovalImplementations } from "./topology-removal.impl";

/**
 * How many servers a namespace update mounts that the namespace did not have,
 * from the server list locked in the write and the list the request carried.
 * A request without a list changes no mount.
 */
function mountsAdded(
  previousServerUuids: readonly string[],
  requested: readonly string[] | undefined,
): number {
  if (!requested) return 0;
  const had = new Set(previousServerUuids.map((uuid) => uuid.toLowerCase()));
  return new Set(
    requested
      .map((uuid) => uuid.toLowerCase())
      .filter((uuid) => !had.has(uuid)),
  ).size;
}

export const namespacesImplementations = {
  // removalImpact and remove: the leaf-only removal (topology-removal.impl).
  ...topologyRemovalImplementations("namespace"),
  create: async (
    input: z.infer<typeof CreateNamespaceRequestSchema>,
    userId: string,
    actor?: AuditActor,
  ): Promise<z.infer<typeof CreateNamespaceResponseSchema>> => {
    try {
      // Determine user ownership based on input.user_id or default to current user
      const effectiveUserId =
        input.user_id !== undefined ? input.user_id : null;
      const isPublicNamespace = effectiveUserId === null;

      // Validate server accessibility and relationship rules. This read is
      // the early, unlocked answer; the same rules are judged again on the
      // locked rows inside the write (ownership-invariant), which is the
      // judgement that holds when a server changes owner meanwhile.
      if (input.mcpServerUuids && input.mcpServerUuids.length > 0) {
        // Get detailed server information to validate access and ownership
        const serverPromises = input.mcpServerUuids.map((uuid) =>
          mcpServersRepository.findByUuid(uuid),
        );
        const servers = await Promise.all(serverPromises);

        // Check if any servers don't exist
        const missingServers = servers.some((server) => !server);
        if (missingServers) {
          return {
            success: false as const,
            message: "One or more selected MCP servers could not be found",
          };
        }

        // Validate access and relationship rules
        for (const server of servers) {
          if (!server) continue;

          // Check if user has access to this server (own server or public server)
          if (server.user_id && server.user_id !== userId) {
            return {
              success: false as const,
              message: `Access denied: You don't have permission to use server "${server.name}"`,
            };
          }

          // Enforce relationship rules: public namespaces can only contain public servers
          if (isPublicNamespace && server.user_id !== null) {
            return {
              success: false as const,
              message: `Access denied: Public namespaces can only contain public MCP servers. Server "${server.name}" is private`,
            };
          }
        }
      }

      // For an admin-plane key the namespace rows and their audit row are one
      // transaction (an audit failure fails the create); for everyone else the
      // event is emitted best-effort right after the write.
      const result = await withAdminAudit(
        actor,
        (...tx) =>
          namespacesRepository.create(
            {
              name: input.name,
              description: input.description,
              mcpServerUuids: input.mcpServerUuids,
              user_id: effectiveUserId,
              // The servers are judged again under their locks in the write.
              callerUserId: userId,
            },
            ...tx,
          ),
        (created) => ({
          action: "namespace.create",
          target_type: "namespace",
          target_id: created.uuid,
          detail: {
            name: created.name,
            owner_user_id: effectiveUserId,
            mcp_server_count: input.mcpServerUuids?.length ?? 0,
          },
        }),
      );

      // Ensure idle MetaMCP server exists for the new namespace to improve performance
      // Run this asynchronously to avoid blocking the response
      metaMcpServerPool
        .ensureIdleServerForNewNamespace(result.uuid)
        .then(() => {
          logger.info(
            `Ensured idle MetaMCP server exists for new namespace ${result.uuid}`,
          );
        })
        .catch((error) => {
          logger.error(
            `Error ensuring idle MetaMCP server for new namespace ${result.uuid}:`,
            error,
          );
          // Don't fail the entire create operation if idle server creation fails
        });

      return {
        success: true as const,
        data: NamespacesSerializer.serializeNamespace(result),
        message: "Namespace created successfully",
      };
    } catch (error) {
      // A coded refusal (the change budget, a rule) reaches the caller as
      // itself, never as `success: false` inside an HTTP 200.
      if (error instanceof TRPCError) throw error;
      if (error instanceof OwnershipRefusal) {
        logRefusal(error, "a namespace create");
        return {
          success: false as const,
          message: clientSafeMessage(error),
        };
      }
      logger.error("Error creating namespace:", describeDbError(error));
      return {
        success: false as const,
        message: clientSafeMessage(error),
      };
    }
  },

  list: async (
    userId: string,
  ): Promise<z.infer<typeof ListNamespacesResponseSchema>> => {
    try {
      // Find namespaces accessible to user (public + user's own)
      const namespaces =
        await namespacesRepository.findAllAccessibleToUser(userId);

      return {
        success: true as const,
        data: NamespacesSerializer.serializeNamespaceList(namespaces),
        message: "Namespaces retrieved successfully",
      };
    } catch (error) {
      logger.error("Error fetching namespaces:", describeDbError(error));
      return {
        success: false as const,
        data: [],
        message: "Failed to fetch namespaces",
      };
    }
  },

  // Every namespace, whoever owns it. Only reachable through the admin-gated
  // `listAll` procedure; `list` above keeps its public-plus-own filter.
  listAll: async (): Promise<z.infer<typeof ListNamespacesResponseSchema>> => {
    try {
      const namespaces = await namespacesRepository.findAll();

      return {
        success: true as const,
        data: NamespacesSerializer.serializeNamespaceList(namespaces),
        message: "Namespaces retrieved successfully",
      };
    } catch (error) {
      logger.error("Error fetching all namespaces:", describeDbError(error));
      return {
        success: false as const,
        data: [],
        message: "Failed to fetch namespaces",
      };
    }
  },

  get: async (
    input: {
      uuid: string;
    },
    userId: string,
    detail: ServerDetailLevel,
  ): Promise<z.infer<typeof GetNamespaceResponseSchema>> => {
    try {
      const namespaceWithServers =
        await namespacesRepository.findByUuidWithServers(input.uuid);

      if (!namespaceWithServers) {
        return {
          success: false as const,
          message: "Namespace not found",
        };
      }

      // Check if user has access to this namespace (own namespace or public namespace)
      if (
        namespaceWithServers.user_id &&
        namespaceWithServers.user_id !== userId
      ) {
        return {
          success: false as const,
          message:
            "Access denied: You can only view namespaces you own or public namespaces",
        };
      }

      return {
        success: true as const,
        // protectedProcedure: the embedded server objects carry the same
        // credential + internal-URL fields the mcpServers router redacts,
        // so they follow the same rule here, at the level the router decided
        // from the verified caller.
        data: NamespacesSerializer.serializeNamespaceWithServers(
          namespaceWithServers,
          detail,
        ),
        message: "Namespace retrieved successfully",
      };
    } catch (error) {
      logger.error("Error fetching namespace:", describeDbError(error));
      return {
        success: false as const,
        message: "Failed to fetch namespace",
      };
    }
  },

  getTools: async (
    input: z.infer<typeof GetNamespaceToolsRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof GetNamespaceToolsResponseSchema>> => {
    try {
      // First, check if user has access to this namespace
      const namespace = await namespacesRepository.findByUuid(
        input.namespaceUuid,
      );

      if (!namespace) {
        return {
          success: false as const,
          data: [],
          message: "Namespace not found",
        };
      }

      // Check if user has access to this namespace (own namespace or public namespace)
      if (namespace.user_id && namespace.user_id !== userId) {
        return {
          success: false as const,
          data: [],
          message:
            "Access denied: You can only view tools for namespaces you own or public namespaces",
        };
      }

      const toolsData = await namespacesRepository.findToolsByNamespaceUuid(
        input.namespaceUuid,
      );

      return {
        success: true as const,
        data: NamespacesSerializer.serializeNamespaceTools(toolsData),
        message: "Namespace tools retrieved successfully",
      };
    } catch (error) {
      logger.error("Error fetching namespace tools:", describeDbError(error));
      return {
        success: false as const,
        data: [],
        message: "Failed to fetch namespace tools",
      };
    }
  },

  delete: async (
    input: {
      uuid: string;
    },
    userId: string,
    actor?: AuditActor,
  ): Promise<z.infer<typeof DeleteNamespaceResponseSchema>> => {
    try {
      // First, check if the namespace exists and user has permission to delete it
      const existingNamespace = await namespacesRepository.findByUuid(
        input.uuid,
      );

      if (!existingNamespace) {
        return {
          success: false as const,
          message: "Namespace not found",
        };
      }

      // Check if user owns this namespace (only owners can delete, protect public namespaces)
      if (existingNamespace.user_id && existingNamespace.user_id !== userId) {
        return {
          success: false as const,
          message: "Access denied: You can only delete namespaces you own",
        };
      }

      const deletedNamespace = await namespacesRepository.deleteByUuid(
        input.uuid,
      );

      if (!deletedNamespace) {
        return {
          success: false as const,
          message: "Namespace not found",
        };
      }

      // Clean up idle MetaMCP server for the deleted namespace
      try {
        await metaMcpServerPool.cleanupIdleServer(input.uuid);
        logger.info(
          `Cleaned up idle MetaMCP server for deleted namespace ${input.uuid}`,
        );
      } catch (error) {
        logger.error(
          `Error cleaning up idle MetaMCP server for deleted namespace ${input.uuid}:`,
          error,
        );
        // Don't fail the entire delete operation if idle server cleanup fails
      }

      // Clear the tool overrides cache for the deleted namespace
      clearOverrideCache(input.uuid);
      logger.info(
        `Cleared tool overrides cache for deleted namespace ${input.uuid}`,
      );

      emitAdminEvent(actor, {
        action: "namespace.delete",
        target_type: "namespace",
        target_id: input.uuid,
        detail: { name: existingNamespace.name },
      });

      return {
        success: true as const,
        message: "Namespace deleted successfully",
      };
    } catch (error) {
      logger.error("Error deleting namespace:", describeDbError(error));
      return {
        success: false as const,
        message: clientSafeMessage(error),
      };
    }
  },

  update: async (
    input: z.infer<typeof UpdateNamespaceRequestSchema>,
    userId: string,
    actor?: AuditActor,
  ): Promise<z.infer<typeof UpdateNamespaceResponseSchema>> => {
    try {
      // First, check if the namespace exists and user has permission to update it
      const existingNamespace = await namespacesRepository.findByUuid(
        input.uuid,
      );

      if (!existingNamespace) {
        return {
          success: false as const,
          message: "Namespace not found",
        };
      }

      // Check if user owns this namespace (only owners can update)
      if (existingNamespace.user_id && existingNamespace.user_id !== userId) {
        return {
          success: false as const,
          message: "Access denied: You can only update namespaces you own",
        };
      }

      // Determine the effective ownership for validation (use input.user_id if provided, otherwise existing)
      const effectiveUserId =
        input.user_id !== undefined ? input.user_id : existingNamespace.user_id;
      const isPublicNamespace = effectiveUserId === null;

      // Validate server accessibility and relationship rules if servers are being updated
      if (input.mcpServerUuids && input.mcpServerUuids.length > 0) {
        // Get detailed server information to validate access and ownership
        const serverPromises = input.mcpServerUuids.map((uuid) =>
          mcpServersRepository.findByUuid(uuid),
        );
        const servers = await Promise.all(serverPromises);

        // Check if any servers don't exist
        const missingServers = servers.some((server) => !server);
        if (missingServers) {
          return {
            success: false as const,
            message: "One or more selected MCP servers could not be found",
          };
        }

        // Validate access and relationship rules
        for (const server of servers) {
          if (!server) continue;

          // Check if user has access to this server (own server or public server)
          if (server.user_id && server.user_id !== userId) {
            return {
              success: false as const,
              message: `Access denied: You don't have permission to use server "${server.name}"`,
            };
          }

          // Enforce relationship rules: public namespaces can only contain public servers
          if (isPublicNamespace && server.user_id !== null) {
            return {
              success: false as const,
              message: `Access denied: Public namespaces can only contain public MCP servers. Server "${server.name}" is private`,
            };
          }
        }
      }

      // For an admin-plane key the namespace rows and their audit row are one
      // transaction; for everyone else the event is emitted best-effort right
      // after the write.
      const written = await withAdminAudit(
        actor,
        (...tx) =>
          namespacesRepository.updateReportingPrevious(
            {
              uuid: input.uuid,
              name: input.name,
              description: input.description,
              user_id: input.user_id,
              mcpServerUuids: input.mcpServerUuids,
              // Judged again on the locked rows inside the write: the
              // caller's ownership, the servers' owners and the endpoints
              // that serve the namespace (ownership-invariant).
              callerUserId: userId,
            },
            // An admin-plane key's unmount keeps the server's tool rows.
            writeCallerOf(actor),
            ...tx,
          ),
        ({ namespace: updated, previous, previousServerUuids }) => ({
          action: "namespace.update",
          target_type: "namespace",
          target_id: updated.uuid,
          detail: {
            name: updated.name,
            mcp_server_count: input.mcpServerUuids?.length ?? 0,
            // Servers this write mounted that the namespace did not have,
            // read against the list locked in the write. It is what the
            // change budget classes the write by (loosen when above zero).
            mounts_added: mountsAdded(
              previousServerUuids,
              input.mcpServerUuids,
            ),
            // The previous and new value of each field this write changed,
            // read under the namespace's row lock; the server list is
            // compared as a set, and only when the request carried one.
            ...describeUpdate(
              { ...previous, server_uuids: previousServerUuids },
              {
                ...updated,
                server_uuids: input.mcpServerUuids
                  ? [...new Set(input.mcpServerUuids)].sort()
                  : previousServerUuids,
              },
              NAMESPACE_UPDATE_FIELDS,
            ),
          },
        }),
      );
      const result = written.namespace;

      // Invalidate idle MetaMCP server for this namespace since the MCP servers list may have changed
      // Run this asynchronously to avoid blocking the response
      metaMcpServerPool
        .invalidateIdleServer(input.uuid)
        .then(() => {
          logger.info(
            `Invalidated idle MetaMCP server for updated namespace ${input.uuid}`,
          );
        })
        .catch((error) => {
          logger.error(
            `Error invalidating idle MetaMCP server for namespace ${input.uuid}:`,
            error,
          );
          // Don't fail the entire update operation if idle server invalidation fails
        });

      // Also invalidate OpenAPI sessions for this namespace
      metaMcpServerPool
        .invalidateOpenApiSessions([input.uuid])
        .then(() => {
          logger.info(
            `Invalidated OpenAPI session for updated namespace ${input.uuid}`,
          );
        })
        .catch((error) => {
          logger.error(
            `Error invalidating OpenAPI session for namespace ${input.uuid}:`,
            error,
          );
          // Don't fail the entire update operation if OpenAPI session invalidation fails
        });

      // Clear tool overrides cache for this namespace since MCP servers list may have changed
      clearOverrideCache(input.uuid);
      logger.info(
        `Cleared tool overrides cache for updated namespace ${input.uuid}`,
      );

      return {
        success: true as const,
        data: NamespacesSerializer.serializeNamespace(result),
        message: "Namespace updated successfully",
      };
    } catch (error) {
      // A coded refusal (the change budget, a rule) reaches the caller as
      // itself, never as `success: false` inside an HTTP 200.
      if (error instanceof TRPCError) throw error;
      if (error instanceof OwnershipRefusal) {
        logRefusal(error, "a namespace update");
        return {
          success: false as const,
          message: clientSafeMessage(error),
        };
      }
      logger.error("Error updating namespace:", describeDbError(error));
      return {
        success: false as const,
        message: clientSafeMessage(error),
      };
    }
  },

  updateServerStatus: async (
    input: z.infer<typeof UpdateNamespaceServerStatusRequestSchema>,
    userId: string,
    actor?: AuditActor,
  ): Promise<z.infer<typeof UpdateNamespaceServerStatusResponseSchema>> => {
    try {
      // First, check if user has permission to update this namespace
      const namespace = await namespacesRepository.findByUuid(
        input.namespaceUuid,
      );

      if (!namespace) {
        return {
          success: false as const,
          message: "Namespace not found",
        };
      }

      // Check if user owns this namespace (only owners can update server status)
      if (namespace.user_id && namespace.user_id !== userId) {
        return {
          success: false as const,
          message:
            "Access denied: You can only update server status for namespaces you own",
        };
      }

      const updatedMapping =
        await namespaceMappingsRepository.updateServerStatus({
          namespaceUuid: input.namespaceUuid,
          serverUuid: input.serverUuid,
          status: input.status,
        });

      if (!updatedMapping) {
        return {
          success: false as const,
          message: "Server not found in namespace",
        };
      }

      // Live sessions of this namespace drop their routes to the server and
      // are told to re-list, before this returns success. Enforcement does
      // not wait on it: the tool filter reads the mount status on every call
      // (namespace-server-lookup.ts). The idle and OpenAPI rebuilds below
      // stay asynchronous; neither is what refuses a call.
      notifyNamespaceMountChange(input.namespaceUuid, input.serverUuid);

      // Invalidate idle MetaMCP server for this namespace since server status changed
      // Run this asynchronously to avoid blocking the response
      metaMcpServerPool
        .invalidateIdleServer(input.namespaceUuid)
        .then(() => {
          logger.info(
            `Invalidated idle MetaMCP server for namespace ${input.namespaceUuid} after server status update`,
          );
        })
        .catch((error) => {
          logger.error(
            `Error invalidating idle MetaMCP server for namespace ${input.namespaceUuid}:`,
            error,
          );
          // Don't fail the entire operation if idle server invalidation fails
        });

      // Also invalidate OpenAPI sessions for this namespace
      metaMcpServerPool
        .invalidateOpenApiSessions([input.namespaceUuid])
        .then(() => {
          logger.info(
            `Invalidated OpenAPI session for namespace ${input.namespaceUuid} after server status update`,
          );
        })
        .catch((error) => {
          logger.error(
            `Error invalidating OpenAPI session for namespace ${input.namespaceUuid}:`,
            error,
          );
          // Don't fail the entire operation if OpenAPI session invalidation fails
        });

      // ACTIVE/INACTIVE decides whether a backend MCP server is reachable
      // through this namespace at all, so it is an availability change to the
      // data plane, not a cosmetic one.
      emitAdminEvent(actor, {
        action: "namespace.server_status",
        target_type: "namespace",
        target_id: input.namespaceUuid,
        detail: { server_uuid: input.serverUuid, status: input.status },
      });

      return {
        success: true as const,
        message: "Server status updated successfully",
      };
    } catch (error) {
      logger.error("Error updating server status:", describeDbError(error));
      return {
        success: false as const,
        message: clientSafeMessage(error),
      };
    }
  },

  updateToolStatus: async (
    input: z.infer<typeof UpdateNamespaceToolStatusRequestSchema>,
    userId: string,
    actor?: AuditActor,
  ): Promise<z.infer<typeof UpdateNamespaceToolStatusResponseSchema>> => {
    try {
      // First, check if user has permission to update this namespace
      const namespace = await namespacesRepository.findByUuid(
        input.namespaceUuid,
      );

      if (!namespace) {
        return {
          success: false as const,
          message: "Namespace not found",
        };
      }

      // Check if user owns this namespace (only owners can update tool status)
      if (namespace.user_id && namespace.user_id !== userId) {
        return {
          success: false as const,
          message:
            "Access denied: You can only update tool status for namespaces you own",
        };
      }

      // For an admin-plane key the mapping write and its audit row are one
      // transaction; for everyone else the event is emitted best-effort right
      // after the write. No row is recorded when no mapping matched.
      const updatedMapping = await withAdminAudit(
        actor,
        (...tx) =>
          namespaceMappingsRepository.updateToolStatusReportingPrevious(
            {
              namespaceUuid: input.namespaceUuid,
              toolUuid: input.toolUuid,
              serverUuid: input.serverUuid,
              status: input.status,
            },
            ...tx,
          ),
        (written) =>
          written
            ? {
                action: "namespace.tool_status",
                target_type: "namespace",
                target_id: input.namespaceUuid,
                detail: {
                  tool_uuid: input.toolUuid,
                  server_uuid: input.serverUuid,
                  status: input.status,
                  // The status the tool had, read under the mapping's row lock.
                  ...describeUpdate(
                    { status: written.previousStatus },
                    { status: written.mapping.status },
                    TOOL_STATUS_UPDATE_FIELDS,
                  ),
                },
              }
            : null,
      );

      if (!updatedMapping) {
        return {
          success: false as const,
          message: "Tool not found in namespace",
        };
      }

      return {
        success: true as const,
        message: "Tool status updated successfully",
      };
    } catch (error) {
      // A coded refusal (the change budget, a rule) reaches the caller as
      // itself, never as `success: false` inside an HTTP 200.
      if (error instanceof TRPCError) throw error;
      logger.error("Error updating tool status:", describeDbError(error));
      return {
        success: false as const,
        message: clientSafeMessage(error),
      };
    }
  },

  updateToolOverrides: async (
    input: z.infer<typeof UpdateNamespaceToolOverridesRequestSchema>,
    userId: string,
    actor?: AuditActor,
  ): Promise<z.infer<typeof UpdateNamespaceToolOverridesResponseSchema>> => {
    try {
      // First, check if user has permission to update this namespace
      const namespace = await namespacesRepository.findByUuid(
        input.namespaceUuid,
      );

      if (!namespace) {
        return {
          success: false as const,
          message: "Namespace not found",
        };
      }

      // Check if user owns this namespace (only owners can update tool overrides)
      if (namespace.user_id && namespace.user_id !== userId) {
        return {
          success: false as const,
          message:
            "Access denied: You can only update tool overrides for namespaces you own",
        };
      }

      const updatedMapping =
        await namespaceMappingsRepository.updateToolOverrides({
          namespaceUuid: input.namespaceUuid,
          toolUuid: input.toolUuid,
          serverUuid: input.serverUuid,
          overrideName: input.overrideName,
          overrideTitle: input.overrideTitle,
          overrideDescription: input.overrideDescription,
          overrideAnnotations: input.overrideAnnotations,
        });

      if (!updatedMapping) {
        return {
          success: false as const,
          message: "Tool not found in namespace",
        };
      }

      // Clear the tool overrides cache for this namespace to ensure fresh data is loaded
      clearOverrideCache(input.namespaceUuid);
      logger.info(
        `Cleared tool overrides cache for namespace ${input.namespaceUuid} after updating tool overrides`,
      );

      // An override RENAMES a tool as the client sees it, so it can make one
      // tool answer to another one's name. The overridden name is recorded;
      // the description/annotation bodies are not, to keep the row small.
      emitAdminEvent(actor, {
        action: "namespace.tool_overrides",
        target_type: "namespace",
        target_id: input.namespaceUuid,
        detail: {
          tool_uuid: input.toolUuid,
          server_uuid: input.serverUuid,
          override_name: input.overrideName ?? null,
        },
      });

      return {
        success: true as const,
        message: "Tool overrides updated successfully",
      };
    } catch (error) {
      logger.error("Error updating tool overrides:", describeDbError(error));
      return {
        success: false as const,
        message: clientSafeMessage(error),
      };
    }
  },

  setToolPolicy: async (
    input: z.infer<typeof SetNamespaceToolPolicyRequestSchema>,
    userId: string,
    actor?: AuditActor,
  ): Promise<z.infer<typeof SetNamespaceToolPolicyResponseSchema>> => {
    try {
      const namespace = await namespacesRepository.findByUuid(
        input.namespaceUuid,
      );

      if (!namespace) {
        return {
          success: false as const,
          message: "Namespace not found",
        };
      }

      // Same ownership rule as the other curation mutations: the procedure is
      // adminProcedure, and a PRIVATE namespace is still changed only by its
      // owner.
      if (namespace.user_id && namespace.user_id !== userId) {
        return {
          success: false as const,
          message:
            "Access denied: You can only set the tool policy for namespaces you own",
        };
      }

      // The policy write and its audit row are one transaction for an
      // admin-plane key (an audit failure leaves the policy as it was); for
      // everyone else the event is emitted best-effort right after the write.
      // A no-op set (same value) is recorded too: it is still an administrator
      // asserting the namespace's policy. Recorded with the value it replaced
      // so the audit trail alone says whether a namespace was opened up or
      // locked down, and when.
      const result = await withAdminAudit(
        actor,
        (...tx) =>
          namespacesRepository.setToolPolicy(
            input.namespaceUuid,
            input.toolPolicy,
            ...tx,
          ),
        (written) =>
          written
            ? {
                action: "namespace.tool_policy",
                target_type: "namespace",
                target_id: input.namespaceUuid,
                detail: {
                  name: written.namespace.name,
                  previous: written.previous,
                  tool_policy: written.namespace.tool_policy,
                },
              }
            : null,
      );

      if (!result) {
        return {
          success: false as const,
          message: "Namespace not found",
        };
      }

      // The filter caches the policy (and statuses) for up to a second; clear
      // this namespace's entries so the flip applies to the very next
      // tools/list or tools/call rather than within the TTL. After the commit,
      // so a request that refills the cache in between cannot cache the old
      // policy.
      clearFilterCache(input.namespaceUuid);

      return {
        success: true as const,
        message:
          result.namespace.tool_policy === "allowlist"
            ? "Tool policy set to allowlist: only tools with an ACTIVE row are served"
            : "Tool policy set to allow_all: tools with no row are served",
        data: NamespacesSerializer.serializeNamespace(result.namespace),
      };
    } catch (error) {
      // A coded refusal (the change budget, a rule) reaches the caller as
      // itself, never as `success: false` inside an HTTP 200.
      if (error instanceof TRPCError) throw error;
      logger.error(
        "Error setting namespace tool policy:",
        describeDbError(error),
      );
      return {
        success: false as const,
        message: clientSafeMessage(error),
      };
    }
  },

  refreshTools: async (
    input: z.infer<typeof RefreshNamespaceToolsRequestSchema>,
    userId: string,
    isAdmin: boolean,
    actor?: AuditActor,
  ): Promise<z.infer<typeof RefreshNamespaceToolsResponseSchema>> => {
    try {
      // First, check if user has permission to refresh tools for this namespace
      const namespace = await namespacesRepository.findByUuid(
        input.namespaceUuid,
      );

      if (!namespace) {
        return {
          success: false as const,
          message: "Namespace not found",
        };
      }

      // A PUBLIC namespace has no `user_id`, so the ownership test below is
      // vacuously true for every caller and each of them reached the writes
      // underneath. Those writes are not a refresh of what the upstream
      // server reported: the tool list arrives IN THE REQUEST, and it is
      // upserted straight into the shared `tools` catalog (description and
      // tool_schema overwritten per mcp_server_uuid + name, on a server
      // resolved by NAME across the whole estate) and then written as ACTIVE
      // namespace tool mappings. So a caller reaching this on a public
      // namespace can rewrite what every downstream MCP client is told a
      // tool does, and switch back on the mappings `updateToolStatus`
      // (adminProcedure) exists to switch off. The role is threaded from the
      // router rather than re-derived here, matching `mcpServers.reconnect`.
      //
      // This costs no member workflow: the only producer of this payload is
      // the namespace page's MetaMCP connection, which rides
      // `/mcp-proxy/metamcp/:uuid/sse` and has been admin-only since that
      // router's gate (routers/mcp-proxy.ts).
      if (!namespace.user_id && !isAdmin) {
        return {
          success: false as const,
          message:
            "Access denied: Only an administrator can refresh tools for a public namespace",
        };
      }

      // Check if user owns this namespace (only owners can refresh tools)
      if (namespace.user_id && namespace.user_id !== userId) {
        return {
          success: false as const,
          message:
            "Access denied: You can only refresh tools for namespaces you own",
        };
      }

      if (!input.tools || input.tools.length === 0) {
        return {
          success: true as const,
          message: "No tools to refresh",
          toolsCreated: 0,
          mappingsCreated: 0,
        };
      }

      // Parse tool names to extract server names and actual tool names
      // Important: The input tools may have overridden names applied by MetaMCP middleware
      // We need to map them back to original names to avoid overwriting original names in the database
      const parsedTools: Array<{
        serverName: string;
        toolName: string;
        description: string;
        inputSchema: Record<string, unknown>;
      }> = [];

      for (const tool of input.tools) {
        // Split by "__" - use last occurrence if there are multiple
        const lastDoubleUnderscoreIndex = tool.name.lastIndexOf("__");

        if (lastDoubleUnderscoreIndex === -1) {
          logger.warn(
            `Tool name "${tool.name}" does not contain "__" separator, skipping`,
          );
          continue;
        }

        const serverName = tool.name.substring(0, lastDoubleUnderscoreIndex);
        const toolName = tool.name.substring(lastDoubleUnderscoreIndex + 2);

        // Check if this tool name might be an override name by looking up the original name
        // If it is an override name, skip this tool entirely to avoid duplicates
        try {
          const fullToolName = `${serverName}__${toolName}`;
          const originalToolName = await mapOverrideNameToOriginal(
            fullToolName,
            input.namespaceUuid,
          );

          // If we found an original name mapping, this means the current toolName is an override
          // Skip this tool to avoid creating duplicates
          if (originalToolName !== fullToolName) {
            logger.info(
              `Skipping override tool "${fullToolName}" as it maps to original "${originalToolName}"`,
            );
            continue;
          }
        } catch (error) {
          // If mapping fails, continue with the parsed name (it's likely an original tool)
          logger.warn(
            `Failed to map override name for tool "${toolName}":`,
            describeDbError(error),
          );
        }

        if (!serverName || !toolName) {
          logger.warn(`Invalid tool name format "${tool.name}", skipping`);
          continue;
        }

        parsedTools.push({
          serverName,
          toolName,
          description: tool.description || "",
          inputSchema: tool.inputSchema,
        });
      }

      if (parsedTools.length === 0) {
        return {
          success: true as const,
          message: "No valid tools to refresh after parsing",
          toolsCreated: 0,
          mappingsCreated: 0,
        };
      }

      // Group tools by server name and resolve server UUIDs
      const toolsByServerName: Record<
        string,
        {
          serverUuid: string;
          tools: Array<{
            toolName: string;
            description: string;
            inputSchema: Record<string, unknown>;
          }>;
        }
      > = {};

      // A tool names its server by name, and the name is looked up among the
      // servers THIS namespace mounts, never across every server the gateway
      // holds: a server the namespace does not mount, whatever its owner, is
      // not one this refresh may write tools for. A name two mounted servers
      // share is ambiguous and resolves to none.
      const mountedByName = new Map<string, { uuid: string } | null>();
      for (const mounted of await namespacesRepository.findMountedServerRefs(
        input.namespaceUuid,
      )) {
        mountedByName.set(
          mounted.name,
          mountedByName.has(mounted.name) ? null : { uuid: mounted.uuid },
        );
      }
      const mountedServer = (name: string): { uuid: string } | undefined =>
        mountedByName.get(name) ?? undefined;

      for (const parsedTool of parsedTools) {
        // Find the mounted server by name - first try exact match
        let server = mountedServer(parsedTool.serverName);

        // If exact match fails, try to handle nested MetaMCP scenarios
        // For nested MetaMCP, tool names may be in format "ParentServer__ChildServer__tool"
        // but we need to find the actual "ParentServer" in the database
        if (!server && parsedTool.serverName.includes("__")) {
          // Try the first part before the first "__" (this would be the actual server)
          const firstDoubleUnderscoreIndex =
            parsedTool.serverName.indexOf("__");
          const actualServerName = parsedTool.serverName.substring(
            0,
            firstDoubleUnderscoreIndex,
          );

          server = mountedServer(actualServerName);

          if (server) {
            logger.info(
              `Found nested MetaMCP server mapping: "${parsedTool.serverName}" -> "${actualServerName}"`,
            );
            // Update the parsed tool to use the correct server name and adjust tool name
            const remainingPart = parsedTool.serverName.substring(
              firstDoubleUnderscoreIndex + 2,
            );
            parsedTool.toolName = `${remainingPart}__${parsedTool.toolName}`;
            parsedTool.serverName = actualServerName;
          }
        }

        if (!server) {
          logger.warn(
            `Server "${parsedTool.serverName}" is not mounted in this namespace, skipping tool "${parsedTool.toolName}"`,
          );
          continue;
        }

        if (!toolsByServerName[parsedTool.serverName]) {
          toolsByServerName[parsedTool.serverName] = {
            serverUuid: server.uuid,
            tools: [],
          };
        }

        toolsByServerName[parsedTool.serverName].tools.push({
          toolName: parsedTool.toolName,
          description: parsedTool.description,
          inputSchema: parsedTool.inputSchema,
        });
      }

      if (Object.keys(toolsByServerName).length === 0) {
        return {
          success: false as const,
          message: "No servers found for the provided tools",
        };
      }

      // Every server's tools and mappings are written together. For an admin-
      // plane key they share ONE transaction with the audit row (an audit
      // failure rolls the whole refresh back, so a refresh is never half
      // applied or unrecorded); for everyone else each repository call is its
      // own transaction, as it always was, and nothing is recorded, as before.
      // The row names counts and ids, no tool schema or description.
      const refreshed = await withAdminAudit(
        actor,
        async (...tx) => {
          let toolsCreated = 0;
          let mappingsCreated = 0;
          let activeRowsWritten = 0;
          // The policy the mapping writes followed, as each write read it under
          // its own lock (see bulkUpsertNamespaceToolMappings).
          let allowlist = false;

          // Process tools for each server
          for (const [serverName, serverData] of Object.entries(
            toolsByServerName,
          )) {
            const { serverUuid, tools } = serverData;

            // Bulk upsert tools to the tools table with the actual tool names
            const upsertedTools = await toolsRepository.bulkUpsert(
              {
                mcpServerUuid: serverUuid,
                tools: tools.map((tool) => ({
                  name: tool.toolName, // Use the actual tool name, not the prefixed name
                  description: tool.description,
                  inputSchema: tool.inputSchema,
                })),
              },
              ...tx,
            );

            toolsCreated += upsertedTools.length;

            // Create namespace tool mappings. ACTIVE is what a refresh asks
            // for; in an `allowlist` namespace the repository creates new rows
            // INACTIVE instead and leaves existing rows' status alone, so a
            // refresh never allowlists a tool (the platform's admin CLI runs
            // one during provisioning).
            const toolMappings = upsertedTools.map((tool) => ({
              toolUuid: tool.uuid,
              serverUuid: serverUuid,
              status: "ACTIVE" as const,
            }));

            // An admin-plane key's refresh never changes a row that exists:
            // it inserts the rows that do not, with the status the namespace
            // policy gives a new row, and reports exactly those.
            const { mappings: createdMappings, toolPolicy } =
              await namespaceMappingsRepository.bulkUpsertNamespaceToolMappings(
                {
                  namespaceUuid: input.namespaceUuid,
                  toolMappings,
                },
                writeCallerOf(actor),
                ...tx,
              );

            mappingsCreated += createdMappings.length;
            activeRowsWritten += createdMappings.filter(
              (mapping) => mapping.status === "ACTIVE",
            ).length;
            if (toolPolicy !== undefined && toolPolicy !== "allow_all") {
              allowlist = true;
            }

            logger.info(
              `Processed ${tools.length} tools for server "${serverName}" (${serverUuid})`,
            );
          }
          return {
            toolsCreated,
            mappingsCreated,
            activeRowsWritten,
            allowlist,
          };
        },
        // Only for an admin-plane key. A refresh has never been audited for a
        // human session, and the namespace page's own connection can send one
        // every time it is opened, so recording those would add a row per page
        // view to an append-only table.
        (written) =>
          actor?.admin_plane
            ? {
                action: "namespace.refresh_tools",
                target_type: "namespace",
                target_id: input.namespaceUuid,
                detail: {
                  server_count: Object.keys(toolsByServerName).length,
                  tools_written: written.toolsCreated,
                  mappings_written: written.mappingsCreated,
                  // Rows this refresh wrote that serve a tool (status
                  // ACTIVE): what the change budget classes it by.
                  active_rows_written: written.activeRowsWritten,
                },
              }
            : null,
      );
      const totalToolsCreated = refreshed.toolsCreated;
      const totalMappingsCreated = refreshed.mappingsCreated;
      const allowlistWrite = refreshed.allowlist;

      // Invalidate idle MetaMCP server for this namespace since tools were refreshed
      // Run this asynchronously to avoid blocking the response
      metaMcpServerPool
        .invalidateIdleServer(input.namespaceUuid)
        .then(() => {
          logger.info(
            `Invalidated idle MetaMCP server for namespace ${input.namespaceUuid} after tools refresh`,
          );
        })
        .catch((error) => {
          logger.error(
            `Error invalidating idle MetaMCP server for namespace ${input.namespaceUuid}:`,
            error,
          );
          // Don't fail the entire operation if idle server invalidation fails
        });

      // Also invalidate OpenAPI sessions for this namespace
      metaMcpServerPool
        .invalidateOpenApiSessions([input.namespaceUuid])
        .then(() => {
          logger.info(
            `Invalidated OpenAPI session for namespace ${input.namespaceUuid} after tools refresh`,
          );
        })
        .catch((error) => {
          logger.error(
            `Error invalidating OpenAPI session for namespace ${input.namespaceUuid}:`,
            error,
          );
          // Don't fail the entire operation if OpenAPI session invalidation fails
        });

      return {
        success: true as const,
        message:
          `Successfully refreshed ${totalToolsCreated} tools with ${totalMappingsCreated} mappings` +
          (allowlistWrite
            ? " (allowlist namespace: new mappings were created INACTIVE and existing statuses were kept)"
            : ""),
        toolsCreated: totalToolsCreated,
        mappingsCreated: totalMappingsCreated,
      };
    } catch (error) {
      // A coded refusal (the change budget, a rule) reaches the caller as
      // itself, never as `success: false` inside an HTTP 200.
      if (error instanceof TRPCError) throw error;
      logger.error("Error refreshing namespace tools:", describeDbError(error));
      // A member can reach the reads and writes above. Normal response data
      // bypasses tRPC's error masking, so never echo a caught DB message.
      // The exception is an error written for the caller (the admin-plane
      // audit failure, whose fixed sentence tells the operator the refresh was
      // rolled back): it keeps its own message.
      return {
        success: false as const,
        message: clientSafeMessage(error, "Failed to refresh namespace tools"),
      };
    }
  },
};
