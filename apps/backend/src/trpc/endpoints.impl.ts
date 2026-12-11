import type { AuditActor } from "@repo/trpc";
import {
  CreateEndpointRequestSchema,
  CreateEndpointResponseSchema,
  DeleteEndpointResponseSchema,
  GetEndpointResponseSchema,
  ListEndpointsResponseSchema,
  UpdateEndpointRequestSchema,
  UpdateEndpointResponseSchema,
} from "@repo/zod-types";
import { TRPCError } from "@trpc/server";
import { z } from "zod";

import { clientSafeMessage } from "@/lib/client-safe-error";
import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import {
  ApiKeysRepository,
  endpointsRepository,
  mcpServersRepository,
  namespacesRepository,
} from "../db/repositories";
import { endpointGateRepository } from "../db/repositories/endpoint-gate.repo";
import { OwnershipRefusal } from "../db/repositories/ownership-invariant";
import { EndpointsSerializer } from "../db/serializers";
import { emitAdminEvent } from "../lib/audit/admin-event";
import { AdminRuleRefusal, withAdminAuditTx } from "../lib/audit/admin-write";
import {
  describeUpdate,
  ENDPOINT_UPDATE_FIELDS,
} from "../lib/audit/before-state";
import {
  ENDPOINT_GATE_REFUSALS,
  type EndpointGateRule,
  endpointUpdateLoosensAccess,
  isOwnRecentRestriction,
  judgeEndpointAuthPosture,
  judgeEndpointCreate,
  judgeEndpointMove,
} from "../lib/endpoint-namespace-gate";
import { logRefusal } from "./refusal-log";
import { topologyRemovalImplementations } from "./topology-removal.impl";

const apiKeysRepository = new ApiKeysRepository();

// Conservative default per-credential tool-call budget applied when a new
// endpoint enables rate limiting without specifying numbers. In the token-bucket
// limiter (lib/rate-limit.ts) `max_rate` is the bucket CAPACITY (burst) and
// `max_rate_seconds` is the REFILL rate in tokens per second, one token per
// data-plane request, so this is a 600-request burst refilling at ~60/sec
// (~3600/min) PER CREDENTIAL PER NAMESPACE. That is far above real
// interactive/agent usage (single-digit requests/sec); it exists to bound a
// runaway loop, not to shape normal traffic, and operators tune it per endpoint.
const DEFAULT_ENDPOINT_MAX_RATE = 600;
const DEFAULT_ENDPOINT_MAX_RATE_SECONDS = 60;

/**
 * A refusal of the endpoint namespace gate (lib/endpoint-namespace-gate) as
 * the coded error the change helpers answer with, after rolling back and
 * recording one denied row naming the rule. Fixed sentences only.
 */
function gateRefusal(
  rule: EndpointGateRule,
  action: "endpoint.create" | "endpoint.update",
  targetId: string | null,
): AdminRuleRefusal {
  const { code, message } = ENDPOINT_GATE_REFUSALS[rule];
  return new AdminRuleRefusal(code, message, {
    action,
    target_type: "endpoint",
    target_id: targetId,
    detail: { rule },
  });
}

export const endpointsImplementations = {
  // removalImpact and remove: the leaf-only removal (topology-removal.impl).
  ...topologyRemovalImplementations("endpoint"),
  create: async (
    input: z.infer<typeof CreateEndpointRequestSchema>,
    userId: string,
    actor?: AuditActor,
  ): Promise<z.infer<typeof CreateEndpointResponseSchema>> => {
    // The companion-server option mints an endpoint-scoped API key directly in
    // the repository, below, which bypasses apiKeys.create and every rule that
    // procedure enforces on a key an admin-plane key asks for. So a request
    // that authenticated with an admin-plane key, of either scope, may not ask
    // for it: refused before any write, outside the try below because its
    // catch would turn this into `success: false` inside an HTTP 200. A human
    // administrator keeps the option, and an admin-plane caller that does not
    // ask for it (the operator CLI passes createMcpServer false) is unaffected.
    if (actor?.admin_plane && input.createMcpServer) {
      throw new TRPCError({
        code: "FORBIDDEN",
        message:
          "An admin-plane API key cannot create a companion MCP server, because that also creates an API key. Create the endpoint without createMcpServer.",
      });
    }
    try {
      // Check if endpoint name already exists (must be globally unique)
      const existingEndpoint = await endpointsRepository.findByName(input.name);
      if (existingEndpoint) {
        return {
          success: false as const,
          message: "Endpoint name already exists",
        };
      }

      // Ownership defaults to PRIVATE (the creating admin) unless the caller
      // opts in to public. `undefined` (the caller said nothing) resolves to
      // the creator's id; an explicit `null` is the deliberate
      // publish-to-everyone flag. A new endpoint reachable by every
      // authenticated user the instant it is created is the open-by-default
      // exposure this closes; making public an explicit choice means an
      // operator has to ASK for it rather than get it by omission.
      const effectiveUserId =
        input.user_id !== undefined ? input.user_id : userId;
      const isPublicEndpoint = effectiveUserId === null;

      // Validate namespace accessibility and relationship rules
      const namespace = await namespacesRepository.findByUuid(
        input.namespaceUuid,
      );
      if (!namespace) {
        return {
          success: false as const,
          message: "Selected namespace could not be found",
        };
      }

      // Check if user has access to this namespace (own namespace or public namespace)
      if (namespace.user_id && namespace.user_id !== userId) {
        return {
          success: false as const,
          message: `Access denied: You don't have permission to use namespace "${namespace.name}"`,
        };
      }

      // Enforce relationship rules: public endpoints can only use public namespaces
      if (isPublicEndpoint && namespace.user_id !== null) {
        return {
          success: false as const,
          message: `Access denied: Public endpoints can only use public namespaces. Namespace "${namespace.name}" is private`,
        };
      }

      // `restricted` and `require_scoped_api_key` are independent. Restricting
      // an endpoint applies its access groups to OAuth sign-ins and to API keys
      // by their owner (lib/endpoint-access-control), so it no longer needs to
      // refuse gateway-wide keys to keep a key from outrunning its owner, and
      // forcing the scoped-key requirement on would lock out every person's
      // single gateway-wide key on exactly the endpoints groups exist for.
      // Each is stored as the caller asked.
      const restricted = input.restricted ?? false;
      const requireScopedApiKey = input.requireScopedApiKey ?? false;

      // A new endpoint gets a per-credential tool-call ceiling by default. When
      // the flag is on but no budget was supplied, fall back to a conservative
      // default so "enabled" always means an actually-enforcing limiter: the
      // token bucket is inert at max_rate 0.
      const enableMaxRate = input.enableMaxRate ?? true;
      const maxRate = enableMaxRate
        ? (input.maxRate ?? DEFAULT_ENDPOINT_MAX_RATE)
        : input.maxRate;
      const maxRateSeconds = enableMaxRate
        ? (input.maxRateSeconds ?? DEFAULT_ENDPOINT_MAX_RATE_SECONDS)
        : input.maxRateSeconds;

      logger.info(input);

      // One transaction for every actor (an admin-plane key's also carries its
      // audit row; a human's event is emitted after commit). Inside it, under
      // the namespace lock, the endpoint namespace gate judges the create
      // against the namespace's endpoints as they are now, so two writers
      // cannot each see the other's endpoint missing. An endpoint is a
      // publicly reachable MCP surface, so its creation and its auth posture
      // (API-key gate, scoped-key requirement, OAuth) are the breadcrumbs that
      // answer "when did this URL start existing, and did it ever require a
      // credential". Never the bearer token the block below may embed in the
      // companion MCP server.
      const enableApiKeyAuth = input.enableApiKeyAuth ?? true;
      const enableOauth = input.enableOauth ?? true;
      const result = await withAdminAuditTx(
        actor,
        async (tx) => {
          await endpointGateRepository.lockNamespaces(tx, [
            input.namespaceUuid,
          ]);
          // The namespace as it is now, locked FOR SHARE: a public endpoint
          // over a namespace that is private (or became private since the
          // read above) is refused, and a namespace being made private waits
          // for this endpoint to commit (ownership-invariant).
          await endpointGateRepository.lockNamespaceForEndpoint(tx, {
            namespaceUuid: input.namespaceUuid,
            endpointIsPublic: isPublicEndpoint,
            callerUserId: userId,
          });
          // The admin-plane auth rule, on the posture this create stores.
          const authRule = judgeEndpointAuthPosture({
            adminPlane: Boolean(actor?.admin_plane),
            enableApiKeyAuth,
            enableOauth,
          });
          if (authRule) throw gateRefusal(authRule, "endpoint.create", null);
          const restrictedSibling =
            await endpointGateRepository.restrictedSiblingExists(
              tx,
              input.namespaceUuid,
            );
          // Asked only when the admin-plane publish rule could apply.
          const gatedSibling =
            Boolean(actor?.admin_plane) && isPublicEndpoint && !restricted
              ? await endpointGateRepository.gatedSiblingExists(
                  tx,
                  input.namespaceUuid,
                )
              : false;
          const rule = judgeEndpointCreate({
            restricted,
            isPublic: isPublicEndpoint,
            adminPlane: Boolean(actor?.admin_plane),
            restrictedSibling,
            gatedSibling,
          });
          if (rule) throw gateRefusal(rule, "endpoint.create", null);
          return endpointsRepository.create(
            {
              name: input.name,
              description: input.description,
              namespace_uuid: input.namespaceUuid,
              enable_api_key_auth: enableApiKeyAuth,
              require_scoped_api_key: requireScopedApiKey,
              restricted,
              enable_max_rate: enableMaxRate,
              enable_client_max_rate: input.enableClientMaxRate ?? false,
              max_rate: maxRate,
              max_rate_seconds: maxRateSeconds,
              client_max_rate: input.clientMaxRate,
              client_max_rate_seconds: input.clientMaxRateSeconds,
              client_max_rate_strategy: input.clientMaxRateStrategy,
              client_max_rate_strategy_key: input.clientMaxRateStrategyKey,
              enable_oauth: enableOauth,
              use_query_param_auth: input.useQueryParamAuth ?? false,
              user_id: effectiveUserId,
            },
            tx,
          );
        },
        (created) => ({
          action: "endpoint.create",
          target_type: "endpoint",
          target_id: created.uuid,
          detail: {
            name: created.name,
            namespace_uuid: input.namespaceUuid,
            owner_user_id: effectiveUserId,
            enable_api_key_auth: input.enableApiKeyAuth,
            // The stored values, so a later "was this ever open" query is
            // answered by the truth: whether the endpoint was restricted and
            // whether it refused gateway-wide keys are two separate facts.
            require_scoped_api_key: requireScopedApiKey,
            restricted,
            enable_oauth: input.enableOauth,
          },
        }),
      );

      // Partial-success detail for the companion MCP server. The endpoint
      // itself is already committed by the time this block runs, so a failure
      // here must NOT be reported as a failed endpoint creation (the caller
      // would retry into "Endpoint name already exists") — it is returned
      // alongside the created endpoint instead, and the UI raises it as a
      // warning rather than swallowing it under a success toast.
      let mcpServerWarning: string | undefined;

      // Create MCP server if requested
      if (input.createMcpServer) {
        // The key minted below, if any, so the catch can remove it when the
        // server that was to carry it is not saved (fork issue #295).
        let mintedKey: { uuid: string; name: string } | undefined;
        try {
          const mcpServerName = `${input.name}-endpoint`;
          const mcpServerDescription = `Auto-generated MCP server for endpoint "${input.name}"`;

          const baseUrl = process.env.APP_URL;
          const endpointUrl = `${baseUrl}/metamcp/${input.name}/mcp`;

          // Get an API key for the bearer token only if API key auth is
          // enabled. This ALWAYS mints a fresh key rather than reusing one of
          // the user's existing keys, and that is forced rather than chosen:
          // since migration 0034 the gateway stores only a hash, so no
          // existing key's value can be read back to embed here. The mint is
          // SCOPED to the endpoint being created — an internal convenience
          // mint must not produce an unscoped (gateway-wide) key silently.
          //
          // The key's name carries the endpoint name because api_keys is
          // UNIQUE on (user_id, name): a fixed literal would collide on the
          // second endpoint the same user creates this way, and the collision
          // would surface as an MCP server silently configured with an empty
          // bearer token rather than as an error. Endpoint names are globally
          // unique (checked at the top of this handler), so this is unique per
          // user too, and the key is cascade-deleted with its endpoint, so
          // recreating an endpoint under the same name does not collide with
          // its own predecessor.
          let bearerToken = "";
          if (input.enableApiKeyAuth) {
            try {
              const newApiKey = await apiKeysRepository.create({
                name: `Auto-generated for MCP Server (${input.name})`,
                user_id: userId,
                endpoint_uuid: result.uuid,
                is_active: true,
              });
              bearerToken = newApiKey.key;
              mintedKey = { uuid: newApiKey.uuid, name: newApiKey.name };
            } catch (apiKeyError) {
              logger.error(
                "Error getting API key for MCP server:",
                describeDbError(apiKeyError),
              );
              // Do NOT fall through and create the server anyway. The endpoint
              // gates on an API key, so a server row carrying an empty bearer
              // token is a connection that 401s on its first call — a broken
              // artifact the caller never asked for and was never told about.
              // Since migration 0034 this is also the ONLY mint path here (the
              // branch that reused an existing key is gone, because no stored
              // key can be read back), so nothing else can supply the token.
              mcpServerWarning = `The endpoint was created, but its companion MCP server was not: minting its API key failed (${clientSafeMessage(apiKeyError, "unknown error")}). Create the MCP server manually, or retry with an API key you mint yourself.`;
            }
          }

          if (!mcpServerWarning) {
            await mcpServersRepository.create({
              name: mcpServerName,
              description: mcpServerDescription,
              type: "STREAMABLE_HTTP",
              url: endpointUrl,
              bearerToken: bearerToken,
              command: "",
              args: [],
              env: {},
              user_id: effectiveUserId,
            });
          }
        } catch (mcpError) {
          logger.error("Error creating MCP server:", describeDbError(mcpError));
          // The endpoint stands — the companion server is a convenience, and
          // rolling back the primary resource because a convenience failed
          // would be the worse trade. But the caller is told, because a
          // silently absent MCP server is indistinguishable from one they
          // simply cannot find.
          mcpServerWarning = `The endpoint was created, but its companion MCP server was not: ${clientSafeMessage(mcpError, "unknown error")}.`;
          // The minted key's value went only into the server row that was not
          // saved, and the gateway keeps only its hash, so left active it
          // would be a live credential for this endpoint that nobody holds.
          // Removed outright rather than deactivated: nothing can ever use it,
          // and an inactive row would only be one an administrator could turn
          // back on. If the removal fails too, the warning names the key so
          // the caller can delete it by hand.
          if (mintedKey) {
            try {
              await apiKeysRepository.delete(mintedKey.uuid, userId);
              mcpServerWarning += " The API key minted for it was removed.";
            } catch (removeError) {
              logger.error(
                "Error removing the API key minted for the MCP server:",
                describeDbError(removeError),
              );
              mcpServerWarning += ` The API key minted for it, "${mintedKey.name}", could not be removed: delete it on the API Keys page.`;
            }
          }
        }
      }

      return {
        success: true as const,
        data: EndpointsSerializer.serializeEndpoint(result),
        message: "Endpoint created successfully",
        ...(mcpServerWarning ? { warning: mcpServerWarning } : {}),
      };
    } catch (error) {
      // A coded refusal (the namespace gate, the change budget) reaches the
      // caller as itself, never as `success: false` inside an HTTP 200, which
      // a caller's tooling cannot tell from an unknown outcome.
      if (error instanceof TRPCError) throw error;
      if (error instanceof OwnershipRefusal) {
        logRefusal(error, "an endpoint create");
        return {
          success: false as const,
          message: clientSafeMessage(error),
        };
      }
      logger.error("Error creating endpoint:", describeDbError(error));
      return {
        success: false as const,
        message: clientSafeMessage(error),
      };
    }
  },

  list: async (
    userId: string,
  ): Promise<z.infer<typeof ListEndpointsResponseSchema>> => {
    try {
      // Get endpoints accessible to user (public + user's own) with namespace data
      const endpoints =
        await endpointsRepository.findAllAccessibleToUserWithNamespaces(userId);

      return {
        success: true as const,
        data: EndpointsSerializer.serializeEndpointWithNamespaceList(endpoints),
        message: "Endpoints retrieved successfully",
      };
    } catch (error) {
      logger.error("Error fetching endpoints:", describeDbError(error));
      return {
        success: false as const,
        data: [],
        message: "Failed to fetch endpoints",
      };
    }
  },

  // Every endpoint, whoever owns it. Only reachable through the admin-gated
  // `listAll` procedure; `list` above keeps its public-plus-own filter.
  listAll: async (): Promise<z.infer<typeof ListEndpointsResponseSchema>> => {
    try {
      const endpoints = await endpointsRepository.findAllWithNamespaces();

      return {
        success: true as const,
        data: EndpointsSerializer.serializeEndpointWithNamespaceList(endpoints),
        message: "Endpoints retrieved successfully",
      };
    } catch (error) {
      logger.error("Error fetching all endpoints:", describeDbError(error));
      return {
        success: false as const,
        data: [],
        message: "Failed to fetch endpoints",
      };
    }
  },

  get: async (
    input: {
      uuid: string;
    },
    userId: string,
  ): Promise<z.infer<typeof GetEndpointResponseSchema>> => {
    try {
      const endpoint = await endpointsRepository.findByUuidWithNamespace(
        input.uuid,
      );

      if (!endpoint) {
        return {
          success: false as const,
          message: "Endpoint not found",
        };
      }

      // Check if user has access to this endpoint (own endpoint or public endpoint)
      if (endpoint.user_id && endpoint.user_id !== userId) {
        return {
          success: false as const,
          message:
            "Access denied: You can only view endpoints you own or public endpoints",
        };
      }

      return {
        success: true as const,
        data: EndpointsSerializer.serializeEndpointWithNamespace(endpoint),
        message: "Endpoint retrieved successfully",
      };
    } catch (error) {
      logger.error("Error fetching endpoint:", describeDbError(error));
      return {
        success: false as const,
        message: "Failed to fetch endpoint",
      };
    }
  },

  delete: async (
    input: {
      uuid: string;
    },
    userId: string,
    actor?: AuditActor,
  ): Promise<z.infer<typeof DeleteEndpointResponseSchema>> => {
    try {
      // First, check if the endpoint exists and user has permission to delete it
      const existingEndpoint =
        await endpointsRepository.findByUuidWithNamespace(input.uuid);

      if (!existingEndpoint) {
        return {
          success: false as const,
          message: "Endpoint not found",
        };
      }

      // Check if user owns this endpoint (only owners can delete, protect public endpoints)
      if (existingEndpoint.user_id && existingEndpoint.user_id !== userId) {
        return {
          success: false as const,
          message: "Access denied: You can only delete endpoints you own",
        };
      }

      const deletedEndpoint = await endpointsRepository.deleteByUuid(
        input.uuid,
      );

      if (!deletedEndpoint) {
        return {
          success: false as const,
          message: "Endpoint not found",
        };
      }

      emitAdminEvent(actor, {
        action: "endpoint.delete",
        target_type: "endpoint",
        target_id: input.uuid,
        detail: { name: deletedEndpoint.name },
      });

      return {
        success: true as const,
        message: "Endpoint deleted successfully",
      };
    } catch (error) {
      logger.error("Error deleting endpoint:", describeDbError(error));
      return {
        success: false as const,
        message: clientSafeMessage(error),
      };
    }
  },

  update: async (
    input: z.infer<typeof UpdateEndpointRequestSchema>,
    userId: string,
    actor?: AuditActor,
  ): Promise<z.infer<typeof UpdateEndpointResponseSchema>> => {
    try {
      // First, check if the endpoint exists and user has permission to update it
      const existingEndpoint =
        await endpointsRepository.findByUuidWithNamespace(input.uuid);

      if (!existingEndpoint) {
        return {
          success: false as const,
          message: "Endpoint not found",
        };
      }

      // Check if user owns this endpoint (only owners can update)
      if (existingEndpoint.user_id && existingEndpoint.user_id !== userId) {
        return {
          success: false as const,
          message: "Access denied: You can only update endpoints you own",
        };
      }

      const isPublicEndpoint = existingEndpoint.user_id === null;

      // Validate namespace accessibility and relationship rules if namespace is being updated
      if (input.namespaceUuid !== existingEndpoint.namespace_uuid) {
        const namespace = await namespacesRepository.findByUuid(
          input.namespaceUuid,
        );
        if (!namespace) {
          return {
            success: false as const,
            message: "Selected namespace could not be found",
          };
        }

        // Check if user has access to this namespace (own namespace or public namespace)
        if (namespace.user_id && namespace.user_id !== userId) {
          return {
            success: false as const,
            message: `Access denied: You don't have permission to use namespace "${namespace.name}"`,
          };
        }

        // Enforce relationship rules: public endpoints can only use public namespaces
        if (isPublicEndpoint && namespace.user_id !== null) {
          return {
            success: false as const,
            message: `Access denied: Public endpoints can only use public namespaces. Namespace "${namespace.name}" is private`,
          };
        }
      }

      // Check if another endpoint with the same name exists (excluding current one)
      const duplicateEndpoint = await endpointsRepository.findByName(
        input.name,
      );
      if (duplicateEndpoint && duplicateEndpoint.uuid !== input.uuid) {
        return {
          success: false as const,
          message: "Endpoint name already exists",
        };
      }

      // `restricted` is not editable through this form (it has its own tRPC
      // procedure and audit event), and `require_scoped_api_key` is stored as
      // submitted whether or not the endpoint is restricted: the two are
      // independent, because groups govern API keys by their owner and a
      // restricted endpoint has to keep accepting each member's gateway-wide
      // key (lib/endpoint-access-control).
      const requireScopedApiKey = input.requireScopedApiKey;

      // The auth-posture fields are carried for the same reason as on create:
      // turning `enable_api_key_auth` off on a live endpoint opens it to the
      // internet, and that has to be attributable to a person and a moment.
      // One transaction for every actor; for an admin-plane key it also holds
      // the audit row.
      //
      // The namespace gate: the update always writes namespace_uuid, so it is
      // judged as a move whenever the endpoint's namespace as locked differs
      // from the one requested. Both namespaces are locked (sorted) before the
      // endpoint row is re-read FOR UPDATE; an endpoint that moved since the
      // read above is refused as changed, to be retried, rather than moved
      // back by a write built on a stale read.
      const fromNamespace = existingEndpoint.namespace_uuid;
      const { updated: result } = await withAdminAuditTx(
        actor,
        async (tx) => {
          await endpointGateRepository.lockNamespaces(tx, [
            fromNamespace,
            input.namespaceUuid,
          ]);
          const locked = await endpointGateRepository.lockEndpoint(
            tx,
            input.uuid,
          );
          if (
            !locked ||
            locked.namespace_uuid.toLowerCase() !== fromNamespace.toLowerCase()
          ) {
            throw gateRefusal(
              "endpoint_changed",
              "endpoint.update",
              input.uuid,
            );
          }
          // The admin-plane auth rule, on the posture the write leaves: a flag
          // the request does not carry keeps the value stored on the locked
          // row, so an update that leaves both off is refused too.
          const authRule = judgeEndpointAuthPosture({
            adminPlane: Boolean(actor?.admin_plane),
            enableApiKeyAuth:
              input.enableApiKeyAuth ?? locked.row.enable_api_key_auth,
            enableOauth: input.enableOauth ?? locked.row.enable_oauth,
          });
          if (authRule) {
            throw gateRefusal(authRule, "endpoint.update", input.uuid);
          }
          const isMove =
            locked.namespace_uuid.toLowerCase() !==
            input.namespaceUuid.toLowerCase();
          if (isMove) {
            const isPublic = locked.user_id === null;
            // The namespace the endpoint moves to, as it is now, locked FOR
            // SHARE after the endpoint row; the owner is the locked row's.
            await endpointGateRepository.lockNamespaceForEndpoint(tx, {
              namespaceUuid: input.namespaceUuid,
              endpointIsPublic: isPublic,
              callerUserId: userId,
            });
            const restrictedSibling =
              await endpointGateRepository.restrictedSiblingExists(
                tx,
                input.namespaceUuid,
                input.uuid,
              );
            const gatedSibling =
              Boolean(actor?.admin_plane) && isPublic && !locked.restricted
                ? await endpointGateRepository.gatedSiblingExists(
                    tx,
                    input.namespaceUuid,
                    input.uuid,
                  )
                : false;
            // The source side, asked only when an admin-plane key moves a
            // restricted endpoint: does the namespace it leaves stay guarded?
            const sourceRestrictedSibling =
              Boolean(actor?.admin_plane) && locked.restricted
                ? await endpointGateRepository.restrictedSiblingExists(
                    tx,
                    locked.namespace_uuid,
                    input.uuid,
                  )
                : false;
            const rule = judgeEndpointMove({
              restricted: locked.restricted,
              isPublic,
              adminPlane: Boolean(actor?.admin_plane),
              restrictedSibling,
              gatedSibling,
              sourceRestrictedSibling,
              rollbackEligible: isOwnRecentRestriction(
                locked,
                actor?.admin_plane?.key_uuid ?? null,
              ),
            });
            if (rule) throw gateRefusal(rule, "endpoint.update", input.uuid);
          }
          const updated = await endpointsRepository.update(
            {
              uuid: input.uuid,
              name: input.name,
              description: input.description,
              namespace_uuid: input.namespaceUuid,
              enable_api_key_auth: input.enableApiKeyAuth,
              require_scoped_api_key: requireScopedApiKey,
              enable_max_rate: input.enableMaxRate ?? false,
              enable_client_max_rate: input.enableClientMaxRate ?? false,
              max_rate: input.maxRate,
              max_rate_seconds: input.maxRateSeconds,
              client_max_rate: input.clientMaxRate,
              client_max_rate_seconds: input.clientMaxRateSeconds,
              client_max_rate_strategy: input.clientMaxRateStrategy,
              client_max_rate_strategy_key: input.clientMaxRateStrategyKey,
              enable_oauth: input.enableOauth,
              use_query_param_auth: input.useQueryParamAuth,
            },
            tx,
          );
          // A restriction a key made over the old namespace is not one it may
          // roll back over the new one (migration 0047).
          if (isMove) {
            await endpointGateRepository.clearRestrictionKey(tx, input.uuid);
          }
          return { updated, previous: locked.row };
        },
        ({ updated, previous }) => ({
          action: "endpoint.update",
          target_type: "endpoint",
          target_id: updated.uuid,
          detail: {
            name: updated.name,
            namespace_uuid: input.namespaceUuid,
            enable_api_key_auth: input.enableApiKeyAuth,
            require_scoped_api_key: requireScopedApiKey,
            enable_oauth: input.enableOauth,
            // Whether the write opened the endpoint, from the locked row and
            // the row written: what the change budget classes the update by.
            access_loosened: endpointUpdateLoosensAccess(previous, updated),
            // The previous and new value of every field this write changed
            // (a move included, as `namespace_uuid`), read under the
            // endpoint's row lock.
            ...describeUpdate(previous, updated, ENDPOINT_UPDATE_FIELDS),
          },
        }),
      );
      return {
        success: true as const,
        data: EndpointsSerializer.serializeEndpoint(result),
        message: "Endpoint updated successfully",
      };
    } catch (error) {
      // See create: a coded refusal reaches the caller as itself.
      if (error instanceof TRPCError) throw error;
      if (error instanceof OwnershipRefusal) {
        logRefusal(error, "an endpoint update");
        return {
          success: false as const,
          message: clientSafeMessage(error),
        };
      }
      logger.error("Error updating endpoint:", describeDbError(error));
      return {
        success: false as const,
        message: clientSafeMessage(error),
      };
    }
  },
};
