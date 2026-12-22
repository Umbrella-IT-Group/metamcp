import { Badge } from "@/components/ui/badge";

type Translate = (key: string) => string;

/**
 * Marks a server stored with a connection type the gateway does not open any
 * more (anything but Streamable HTTP). It is never connected, so it must not
 * read as healthy; the tooltip says what to do with it.
 */
export function UnsupportedServerTypeBadge({ t }: { t: Translate }) {
  return (
    <Badge
      variant="destructive"
      title={t("mcp-servers:unsupportedType.detail")}
    >
      {t("mcp-servers:unsupportedType.badge")}
    </Badge>
  );
}
