import { z } from "zod";

import { SUPPORTED_MCP_SERVER_TYPE } from "./mcp-servers.zod";

export const ServerParametersSchema = z.object({
  uuid: z.string(),
  name: z.string(),
  description: z.string(),
  // A stored server of any other type is never turned into parameters, so
  // nothing can be asked to connect it.
  type: z.literal(SUPPORTED_MCP_SERVER_TYPE),
  url: z.string().nullable().optional(),
  created_at: z.string(),
  status: z.string(),
  bearerToken: z.string().nullable().optional(),
  headers: z.record(z.string(), z.string()).nullable().optional(),
});

export type ServerParameters = z.infer<typeof ServerParametersSchema>;
