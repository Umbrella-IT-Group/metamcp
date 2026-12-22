/**
 * Which titles a tools/list leaves out.
 *
 * WHY: clients have always been sent tools this way, so sending a title now
 * would change what every one of them is told. It began as a side effect of the
 * per-namespace tool overrides, since removed: an unset title override read as
 * "no title".
 *
 * For a tool whose prefix names exactly one server mounted in the namespace,
 * whatever that mount's status:
 *   - `annotations.title` is dropped, and `annotations` with it when nothing is
 *     left;
 *   - `title` is dropped too when the tool has a mapping row there.
 * A prefix two mounted servers share is left as it is. So is the whole listing
 * when the tables cannot be read: the filter has already judged every tool, and
 * a title is not worth failing a listing for.
 */
import { Tool } from "@modelcontextprotocol/sdk/types.js";
import { eq } from "drizzle-orm";

import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import { db } from "../../../db/index";
import {
  mcpServersTable,
  namespaceServerMappingsTable,
  namespaceToolMappingsTable,
  toolsTable,
} from "../../../db/schema";
import { parseToolName } from "../tool-name-parser";
import { ListToolsMiddleware } from "./functional-middleware";

/** Two reads per listing, however many tools it has. */
async function stripTitles(
  tools: Tool[],
  namespaceUuid: string,
): Promise<Tool[]> {
  const [mounted, mapped] = await Promise.all([
    db
      .select({ uuid: mcpServersTable.uuid, name: mcpServersTable.name })
      .from(mcpServersTable)
      .innerJoin(
        namespaceServerMappingsTable,
        eq(mcpServersTable.uuid, namespaceServerMappingsTable.mcp_server_uuid),
      )
      .where(eq(namespaceServerMappingsTable.namespace_uuid, namespaceUuid)),
    db
      .select({
        serverUuid: namespaceToolMappingsTable.mcp_server_uuid,
        toolName: toolsTable.name,
      })
      .from(namespaceToolMappingsTable)
      .innerJoin(
        toolsTable,
        eq(toolsTable.uuid, namespaceToolMappingsTable.tool_uuid),
      )
      .where(eq(namespaceToolMappingsTable.namespace_uuid, namespaceUuid)),
  ]);

  // Server name to uuid; null marks a name two mounted servers share.
  const servers = new Map<string, string | null>();
  for (const { name, uuid } of mounted) {
    servers.set(name, servers.has(name) ? null : uuid);
  }
  const rows = new Set(
    mapped.map((row) => JSON.stringify([row.serverUuid, row.toolName])),
  );

  return tools.map((tool) => {
    const parsed = parseToolName(tool.name);
    const serverUuid = parsed && servers.get(parsed.serverName);
    if (!parsed || !serverUuid) return tool;

    const stripped: Tool = { ...tool };
    if (stripped.annotations) {
      const { title: _title, ...hints } = stripped.annotations;
      stripped.annotations = Object.keys(hints).length > 0 ? hints : undefined;
    }
    if (rows.has(JSON.stringify([serverUuid, parsed.originalToolName]))) {
      delete stripped.title;
    }
    return stripped;
  });
}

export function createStripTitlesListToolsMiddleware(): ListToolsMiddleware {
  return (handler) => async (request, context) => {
    const response = await handler(request, context);
    if (!response.tools?.length) return response;

    try {
      return {
        ...response,
        tools: await stripTitles(response.tools, context.namespaceUuid),
      };
    } catch (error) {
      logger.error(
        `Could not read which titles namespace ${context.namespaceUuid} leaves out; listing the tools as they are:`,
        describeDbError(error),
      );
      return response;
    }
  };
}
