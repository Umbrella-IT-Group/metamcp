import { z } from "zod";

// zod 4 types z.enum(...).options as a plain string[] rather than the
// readonly literal tuple zod 3 produced. Drizzle's pgEnum needs a non-empty
// literal tuple ([string, ...string[]]) to infer its column as the literal
// union, so we keep the values as `as const` tuples and build both the zod
// enum and the drizzle pgEnum from the same single source of truth.
export const MCP_SERVER_TYPES = ["STDIO", "SSE", "STREAMABLE_HTTP"] as const;
export const MCP_SERVER_STATUSES = ["ACTIVE", "INACTIVE"] as const;
export const MCP_SERVER_ERROR_STATUSES = ["NONE", "ERROR"] as const;

export const McpServerTypeEnum = z.enum(MCP_SERVER_TYPES);
export const McpServerStatusEnum = z.enum(MCP_SERVER_STATUSES);

export const McpServerErrorStatusEnum = z.enum(MCP_SERVER_ERROR_STATUSES);

// Define the form schema (includes UI-specific fields)
export const createServerFormSchema = z
  .object({
    name: z
      .string()
      .min(1, "validation:serverName.required")
      .regex(/^[a-zA-Z0-9_-]+$/, "validation:serverName.invalidCharacters")
      .refine(
        (value) => !/_{2,}/.test(value),
        "validation:serverName.consecutiveUnderscores",
      ),
    description: z.string().optional(),
    type: McpServerTypeEnum,
    command: z.string().optional(),
    args: z.string().optional(),
    url: z.string().optional(),
    bearerToken: z.string().optional(),
    headers: z.string().optional(),
    env: z.string().optional(),
    user_id: z.string().nullable().optional(),
  })
  .refine(
    (data) => {
      // Command is required for stdio type
      if (data.type === McpServerTypeEnum.enum.STDIO) {
        return data.command && data.command.trim() !== "";
      }
      return true;
    },
    {
      message: "validation:command.required",
      path: ["command"],
    },
  )
  .refine(
    (data) => {
      // URL is required for SSE and Streamable HTTP types
      if (
        data.type === McpServerTypeEnum.enum.SSE ||
        data.type === McpServerTypeEnum.enum.STREAMABLE_HTTP
      ) {
        if (!data.url || data.url.trim() === "") {
          return false;
        }
        // Validate URL format
        try {
          new URL(data.url);
          return true;
        } catch {
          return false;
        }
      }
      return true;
    },
    {
      message: "validation:url.required",
      path: ["url"],
    },
  );

export type CreateServerFormData = z.infer<typeof createServerFormSchema>;

// Form schema for editing servers
export const EditServerFormSchema = z
  .object({
    name: z
      .string()
      .min(1, "validation:serverName.required")
      .regex(/^[a-zA-Z0-9_-]+$/, "validation:serverName.invalidCharacters")
      .refine(
        (value) => !/_{2,}/.test(value),
        "validation:serverName.consecutiveUnderscores",
      ),
    description: z.string().optional(),
    type: McpServerTypeEnum,
    command: z.string().optional(),
    args: z.string().optional(),
    url: z.string().optional(),
    bearerToken: z.string().optional(),
    // Remove the stored bearer token on save. Needed when the URL changes
    // and the server should have no token at the new address.
    clearBearerToken: z.boolean().optional(),
    headers: z.string().optional(),
    env: z.string().optional(),
    user_id: z.string().nullable().optional(),
  })
  .refine(
    (data) => {
      // Command is required for stdio type
      if (data.type === McpServerTypeEnum.enum.STDIO) {
        return data.command && data.command.trim() !== "";
      }
      return true;
    },
    {
      message: "validation:command.required",
      path: ["command"],
    },
  )
  .refine(
    (data) => {
      // URL is required for SSE and Streamable HTTP types
      if (
        data.type === McpServerTypeEnum.enum.SSE ||
        data.type === McpServerTypeEnum.enum.STREAMABLE_HTTP
      ) {
        if (!data.url || data.url.trim() === "") {
          return false;
        }
        // Validate URL format
        try {
          new URL(data.url);
          return true;
        } catch {
          return false;
        }
      }
      return true;
    },
    {
      message: "validation:url.required",
      path: ["url"],
    },
  );

export type EditServerFormData = z.infer<typeof EditServerFormSchema>;

export const CreateMcpServerRequestSchema = z
  .object({
    name: z
      .string()
      .min(1, "Name is required")
      .regex(
        /^[a-zA-Z0-9_-]+$/,
        "Server name must only contain letters, numbers, underscores, and hyphens",
      )
      .refine(
        (value) => !/_{2,}/.test(value),
        "Server name cannot contain consecutive underscores",
      ),
    description: z.string().optional(),
    type: McpServerTypeEnum,
    command: z.string().optional(),
    args: z.array(z.string()).optional(),
    env: z.record(z.string(), z.string()).optional(),
    url: z.string().optional(),
    bearerToken: z.string().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    user_id: z.string().nullable().optional(),
  })
  .refine(
    (data) => {
      // For stdio type, command is required and URL should be empty
      if (data.type === "STDIO") {
        return data.command && data.command.trim() !== "";
      }

      // For other types, URL should be provided and valid
      if (!data.url || data.url.trim() === "") {
        return false;
      }

      try {
        new URL(data.url);
        return true;
      } catch {
        return false;
      }
    },
    {
      message:
        "Command is required for stdio servers. URL is required and must be valid for sse and streamable_http server types",
    },
  );

export const McpServerSchema = z.object({
  uuid: z.string(),
  name: z.string(),
  description: z.string().nullable(),
  type: McpServerTypeEnum,
  command: z.string().nullable(),
  args: z.array(z.string()),
  env: z.record(z.string(), z.string()),
  url: z.string().nullable(),
  created_at: z.string(),
  bearerToken: z.string().nullable(),
  headers: z.record(z.string(), z.string()),
  user_id: z.string().nullable(),
  error_status: McpServerErrorStatusEnum.optional(),
  // The servers list only: when this server's most recent connect failed. An
  // indicator that gates nothing and is separate from error_status (which
  // does gate a server). Held in the gateway's memory, so a restart clears
  // it. `reason` is a short scrubbed text, null for a caller who is not shown
  // connection detail (see McpServersSerializer).
  last_connect_failure: z
    .object({ at: z.string(), reason: z.string().nullable() })
    .optional(),
});

export const CreateMcpServerResponseSchema = z.object({
  success: z.boolean(),
  data: McpServerSchema.optional(),
  message: z.string().optional(),
});

export const ListMcpServersResponseSchema = z.object({
  success: z.boolean(),
  data: z.array(McpServerSchema),
  message: z.string().optional(),
});

export const GetMcpServerResponseSchema = z.object({
  success: z.boolean(),
  data: McpServerSchema.optional(),
  message: z.string().optional(),
});

// Bulk import schemas
export const BulkImportMcpServerSchema = z
  .object({
    command: z.string().optional(),
    args: z.array(z.string()).optional(),
    env: z.record(z.string(), z.string()).optional(),
    url: z.string().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    description: z.string().optional(),
    type: z
      .string()
      .optional()
      .transform((val) => {
        if (!val) return undefined;
        // Convert to uppercase for case-insensitive matching
        const upperVal = val.toUpperCase();
        // Map common variations to the correct enum values
        if (upperVal === "STDIO" || upperVal === "STD") return "STDIO";
        if (upperVal === "SSE") return "SSE";
        if (
          upperVal === "STREAMABLE_HTTP" ||
          upperVal === "STREAMABLEHTTP" ||
          upperVal === "HTTP"
        )
          return "STREAMABLE_HTTP";
        return upperVal; // Return as-is if it doesn't match known patterns
      })
      .pipe(McpServerTypeEnum.optional()),
  })
  .refine(
    (data) => {
      const serverType = data.type || McpServerTypeEnum.enum.STDIO;

      // For STDIO type, URL can be empty
      if (serverType === McpServerTypeEnum.enum.STDIO) {
        return true;
      }

      // For other types, URL should be provided and valid
      if (!data.url || data.url.trim() === "") {
        return false;
      }

      try {
        new URL(data.url);
        return true;
      } catch {
        return false;
      }
    },
    {
      message:
        "URL is required and must be valid for sse and streamable_http server types",
      path: ["url"],
    },
  );

export const BulkImportMcpServersRequestSchema = z.object({
  mcpServers: z.record(z.string(), BulkImportMcpServerSchema),
});

export const BulkImportMcpServersResponseSchema = z.object({
  success: z.boolean(),
  imported: z.number(),
  errors: z.array(z.string()).optional(),
  message: z.string().optional(),
});

// MCP Server types
export type McpServerType = z.infer<typeof McpServerTypeEnum>;
export type CreateMcpServerRequest = z.infer<
  typeof CreateMcpServerRequestSchema
>;
export type McpServer = z.infer<typeof McpServerSchema>;
export type CreateMcpServerResponse = z.infer<
  typeof CreateMcpServerResponseSchema
>;
export type ListMcpServersResponse = z.infer<
  typeof ListMcpServersResponseSchema
>;
export type GetMcpServerResponse = z.infer<typeof GetMcpServerResponseSchema>;
export type BulkImportMcpServer = z.infer<typeof BulkImportMcpServerSchema>;
export type BulkImportMcpServersRequest = z.infer<
  typeof BulkImportMcpServersRequestSchema
>;
export type BulkImportMcpServersResponse = z.infer<
  typeof BulkImportMcpServersResponseSchema
>;

export const DeleteMcpServerRequestSchema = z.object({
  uuid: z.string().uuid(),
});

export const DeleteMcpServerResponseSchema = z.object({
  success: z.boolean(),
  message: z.string().optional(),
  error: z.string().optional(),
});

export const UpdateMcpServerRequestSchema = z
  .object({
    uuid: z.string().uuid(),
    name: z
      .string()
      .min(1, "Name is required")
      .regex(
        /^[a-zA-Z0-9_-]+$/,
        "Server name must only contain letters, numbers, underscores, and hyphens",
      )
      .refine(
        (value) => !/_{2,}/.test(value),
        "Server name cannot contain consecutive underscores",
      ),
    description: z.string().optional(),
    type: McpServerTypeEnum,
    command: z.string().optional(),
    args: z.array(z.string()).optional(),
    env: z.record(z.string(), z.string()).optional(),
    url: z.string().optional(),
    // A non-empty value replaces the stored bearer token; blank or omitted
    // keeps it, unless the update changes the URL (then the update must
    // replace or clear it, see mcp-servers.repo.ts planServerUpdate).
    bearerToken: z.string().optional(),
    // Remove the stored bearer token. Not together with a new bearerToken.
    clearBearerToken: z.boolean().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    user_id: z.string().nullable().optional(),
    // The marker of the metadata-only variant below. Declared here as a key
    // that may never be present, so a request carrying it is judged by the
    // strict variant alone: this schema drops unknown keys, and without the
    // declaration a metadata-only request that also names a connection field
    // would parse as a full update with the marker silently stripped.
    metadata_only: z.never().optional(),
  })
  .refine((data) => !(data.clearBearerToken === true && data.bearerToken), {
    message:
      "clearBearerToken and a new bearerToken cannot be sent in the same update",
    path: ["clearBearerToken"],
  })
  .refine(
    (data) => {
      // For stdio type, command is required and URL should be empty
      if (data.type === "STDIO") {
        return data.command && data.command.trim() !== "";
      }

      // For other types, URL should be provided and valid
      if (!data.url || data.url.trim() === "") {
        return false;
      }

      try {
        new URL(data.url);
        return true;
      } catch {
        return false;
      }
    },
    {
      message:
        "Command is required for stdio servers. URL is required and must be valid for sse and streamable_http server types",
    },
  );

export const UpdateMcpServerResponseSchema = z.object({
  success: z.boolean(),
  data: McpServerSchema.optional(),
  message: z.string().optional(),
  error: z.string().optional(),
});

/**
 * The metadata-only variant of `mcpServers.update`: a rename and/or a new
 * description, and nothing else. It exists so a caller that is not allowed to
 * set a server's connection (and is never shown the stored one) can still
 * rename a server without resending a type, URL or command: the full variant
 * above requires them.
 *
 * Strict on purpose: any other key (a connection field, an owner, an unknown
 * name) rejects the whole request, it is never dropped. `reason` and `run_id`
 * are the change-context fields the procedure base reads from the raw input
 * (see @repo/trpc `changeContextOf`); they are listed so a strict parse
 * accepts them, and are validated there.
 */
export const UpdateMcpServerMetadataRequestSchema = z
  .strictObject({
    uuid: z.string().uuid(),
    metadata_only: z.literal(true),
    name: z
      .string()
      .min(1, "Name is required")
      .regex(
        /^[a-zA-Z0-9_-]+$/,
        "Server name must only contain letters, numbers, underscores, and hyphens",
      )
      .refine(
        (value) => !/_{2,}/.test(value),
        "Server name cannot contain consecutive underscores",
      )
      .optional(),
    description: z.string().optional(),
    reason: z.string().nullish(),
    run_id: z.string().nullish(),
  })
  .refine((data) => data.name !== undefined || data.description !== undefined, {
    message: "A metadata-only update must carry a name or a description",
    path: ["name"],
  });

/**
 * What `mcpServers.update` accepts: the metadata-only variant, or the full
 * variant it has always taken. The two cannot be confused (the full variant
 * refuses the `metadata_only` key, the other requires it).
 */
export const UpdateMcpServerAnyRequestSchema = z.union([
  UpdateMcpServerMetadataRequestSchema,
  UpdateMcpServerRequestSchema,
]);

export type DeleteMcpServerRequest = z.infer<
  typeof DeleteMcpServerRequestSchema
>;

export type DeleteMcpServerResponse = z.infer<
  typeof DeleteMcpServerResponseSchema
>;

export type UpdateMcpServerRequest = z.infer<
  typeof UpdateMcpServerRequestSchema
>;
export type UpdateMcpServerMetadataRequest = z.infer<
  typeof UpdateMcpServerMetadataRequestSchema
>;
export type UpdateMcpServerAnyRequest = z.infer<
  typeof UpdateMcpServerAnyRequestSchema
>;

export type UpdateMcpServerResponse = z.infer<
  typeof UpdateMcpServerResponseSchema
>;

// Reconnect: force-drop the gateway's pooled upstream connection(s) for a
// server so every downstream consumer re-lists its tools on the next request.
// The full cascade (active + idle slots) is what busts a warm pooled
// connection still serving its connect-time tool list after an upstream
// rename/add — the update path's idle-only refresh cannot.
export const ReconnectMcpServerRequestSchema = z.object({
  uuid: z.string().uuid(),
});

export const ReconnectMcpServerResponseSchema = z.object({
  success: z.boolean(),
  message: z.string().optional(),
  error: z.string().optional(),
});

// `mcpServers.resetErrors`, the tRPC twin of the cookie-only REST route
// `POST /metamcp/:endpoint_name/admin/reset-errors` (same body field, same
// shared implementation). With `serverUuid`, that server's ERROR status is
// cleared if it has one (an unknown uuid is NOT_FOUND); without it, every
// server in ERROR is. The change `reason` is read from the raw input by the
// procedure base, not by this schema.
export const ResetMcpServerErrorsRequestSchema = z.object({
  serverUuid: z.string().uuid().optional(),
});

/**
 * Two separate answers. `reset` is what was committed: the servers whose
 * ERROR status was cleared, in the same transaction as the change's audit
 * row. `recovery` is what happened afterwards, when the gateway tried to
 * reconnect those servers: it never undoes `reset`, and a recovery that is
 * still running when the call answers is `pending` (read the server's status
 * back with `mcpServers.list`). A server with nothing to connect (its row is
 * gone, or a stdio server is disabled) is `skipped`, and a call whose servers
 * were all skipped answers `skipped`, not `succeeded`. Names and uuids only,
 * never error text.
 */
export const ResetMcpServerErrorsResponseSchema = z.object({
  reset: z.array(z.object({ uuid: z.string(), name: z.string() })),
  recovery: z.object({
    status: z.enum(["not_needed", "succeeded", "failed", "pending", "skipped"]),
    servers: z.array(
      z.object({
        uuid: z.string(),
        name: z.string(),
        status: z.enum(["connected", "failed", "pending", "skipped"]),
      }),
    ),
  }),
});

export type ResetMcpServerErrorsRequest = z.infer<
  typeof ResetMcpServerErrorsRequestSchema
>;

export type ResetMcpServerErrorsResponse = z.infer<
  typeof ResetMcpServerErrorsResponseSchema
>;

export type ReconnectMcpServerRequest = z.infer<
  typeof ReconnectMcpServerRequestSchema
>;

export type ReconnectMcpServerResponse = z.infer<
  typeof ReconnectMcpServerResponseSchema
>;

// Repository-specific schemas
export const McpServerCreateInputSchema = z.object({
  name: z
    .string()
    .regex(
      /^[a-zA-Z0-9_-]+$/,
      "Server name must only contain letters, numbers, underscores, and hyphens",
    )
    .refine(
      (value) => !/_{2,}/.test(value),
      "Server name cannot contain consecutive underscores",
    ),
  description: z.string().nullable().optional(),
  type: McpServerTypeEnum,
  command: z.string().nullable().optional(),
  args: z.array(z.string()).optional(),
  env: z.record(z.string(), z.string()).optional(),
  url: z.string().nullable().optional(),
  bearerToken: z.string().nullable().optional(),
  headers: z.record(z.string(), z.string()).optional(),
  user_id: z.string().nullable().optional(),
});

export const McpServerUpdateInputSchema = z.object({
  uuid: z.string(),
  name: z
    .string()
    .regex(
      /^[a-zA-Z0-9_-]+$/,
      "Server name must only contain letters, numbers, underscores, and hyphens",
    )
    .refine(
      (value) => !/_{2,}/.test(value),
      "Server name cannot contain consecutive underscores",
    )
    .optional(),
  description: z.string().nullable().optional(),
  type: McpServerTypeEnum.optional(),
  command: z.string().nullable().optional(),
  args: z.array(z.string()).optional(),
  env: z.record(z.string(), z.string()).optional(),
  url: z.string().nullable().optional(),
  bearerToken: z.string().nullable().optional(),
  clearBearerToken: z.boolean().optional(),
  headers: z.record(z.string(), z.string()).optional(),
  user_id: z.string().nullable().optional(),
});

export type McpServerCreateInput = z.infer<typeof McpServerCreateInputSchema>;
export type McpServerUpdateInput = z.infer<typeof McpServerUpdateInputSchema>;

// Database-specific schemas (raw database results with Date objects)
export const DatabaseMcpServerSchema = z.object({
  uuid: z.string(),
  name: z.string(),
  description: z.string().nullable(),
  type: McpServerTypeEnum,
  command: z.string().nullable(),
  args: z.array(z.string()),
  env: z.record(z.string(), z.string()),
  url: z.string().nullable(),
  error_status: McpServerErrorStatusEnum,
  created_at: z.date(),
  bearerToken: z.string().nullable(),
  headers: z.record(z.string(), z.string()),
  user_id: z.string().nullable(),
});

export type DatabaseMcpServer = z.infer<typeof DatabaseMcpServerSchema>;
