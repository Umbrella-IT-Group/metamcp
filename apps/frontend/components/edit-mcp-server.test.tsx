import type { McpServer } from "@repo/zod-types";
import * as React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/trpc", () => ({
  trpc: {
    useUtils: () => ({}),
    frontend: {
      mcpServers: {
        update: { useMutation: () => ({ mutate: vi.fn() }) },
      },
    },
  },
}));

// The form reads the session through the auth client when it renders.
vi.mock("@/lib/auth-client", () => ({
  authClient: { useSession: () => ({ data: null, isPending: false }) },
}));

vi.mock("@/hooks/useTranslations", () => ({
  useTranslations: () => ({ t: (key: string) => key }),
}));

// Radix's dialog portal does not render on the server. Render its children
// inline so this test checks the form's real controls without a DOM.
vi.mock("@/components/ui/dialog", () => {
  const container = ({ children }: React.PropsWithChildren) =>
    React.createElement("div", null, children);
  return {
    Dialog: container,
    DialogContent: container,
    DialogDescription: container,
    DialogHeader: container,
    DialogTitle: container,
  };
});

import { EditMcpServer } from "./edit-mcp-server";

beforeEach(() => {
  // Next supplies the automatic JSX runtime; Vitest emits classic JSX.
  vi.stubGlobal("React", React);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the server editor", () => {
  const render = (server: McpServer | null) =>
    renderToStaticMarkup(
      React.createElement(EditMcpServer, {
        server,
        isOpen: true,
        onClose: vi.fn(),
        onSuccess: vi.fn(),
      }),
    );

  it("offers an explicit bearer clear beside the URL", () => {
    const html = render(null);

    // Changing the URL is a destination change: a stored token needs this
    // decision, and the save is refused without it.
    expect(html).toContain('id="edit-url"');
    expect(html).toContain('id="edit-clearBearerToken"');
    expect(html).toContain('for="edit-clearBearerToken"');
  });

  const stored = (type: McpServer["type"]): McpServer => ({
    uuid: "11111111-1111-4111-8111-111111111111",
    name: "alpha",
    description: null,
    type,
    url: null,
    created_at: "2026-10-01T00:00:00.000Z",
    bearerToken: null,
    headers: {},
    user_id: null,
  });

  it("says how to switch a server stored with an unsupported type, and only that one", () => {
    const notice = "mcp-servers:unsupportedType.editNotice";

    for (const type of ["STDIO", "SSE"] as const) {
      const html = render(stored(type));
      expect(html).toContain(notice);
      expect(html).toContain('id="edit-url"');
    }
    expect(render(stored("STREAMABLE_HTTP"))).not.toContain(notice);
  });
});
