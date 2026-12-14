import type { McpServer } from "@repo/zod-types";

import { Badge } from "@/components/ui/badge";

type Translate = (
  key: string,
  params?: Record<string, string | number>,
) => string;

/**
 * The servers page's "last connect failed" indicator. It shows next to the
 * Error Status badge and is NOT a status: it gates nothing and never changes
 * Error Status. The gateway keeps it in memory (cleared by the next successful
 * connect and by a restart), and the hint in the tooltip says so, so a blank
 * after a restart is not read as "healthy for sure". The reason is already
 * scrubbed by the gateway and is absent for a caller who is not shown
 * connection detail.
 *
 * Strings are literals so the i18n check finds them; the keys are a new
 * top-level object of the English file, which the other locales fall back to
 * whole (lib/i18n.ts merges one level deep).
 */
export function LastConnectFailedBadge({
  failure,
  t,
}: {
  failure: NonNullable<McpServer["last_connect_failure"]>;
  t: Translate;
}) {
  const time = new Date(failure.at);
  const lines = [
    t("mcp-servers:lastConnectFailed.hint"),
    Number.isNaN(time.getTime())
      ? undefined
      : t("mcp-servers:lastConnectFailed.failedAt", {
          time: time.toLocaleString(),
        }),
    failure.reason
      ? t("mcp-servers:lastConnectFailed.reason", { reason: failure.reason })
      : undefined,
  ].filter((line): line is string => line !== undefined);

  return (
    <Badge variant="warning" title={lines.join("\n")}>
      {t("mcp-servers:lastConnectFailed.badge")}
    </Badge>
  );
}
