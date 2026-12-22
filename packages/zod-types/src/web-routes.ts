/**
 * The web app's pages. The server reads this to choose the document it sends
 * and whether that needs a session, and the app reads it to choose the page it
 * draws, so the two cannot disagree.
 */

/** The one language segment pages live under. */
export const LOCALE = "en";

/** Pages anyone may load, without the language segment. */
export const PUBLIC_PAGES = ["/login", "/register", "/cors-error"] as const;

/** Pages that send a visitor without a session to sign in. `:x` is one segment. */
export const SIGNED_IN_PAGES = [
  "/",
  "/mcp-servers",
  "/mcp-servers/:uuid",
  "/namespaces",
  "/namespaces/:uuid",
  "/endpoints",
  "/api-keys",
  "/oauth-clients",
  "/settings",
  "/access",
  "/access-groups",
  "/live-logs",
  "/consent",
] as const;

/**
 * Where a tool server's OAuth flow returns. No language segment, because the
 * authorization server holds this exact address, and no sign-in gate.
 */
export const CALLBACK_PAGE = "/fe-oauth/callback";

export type PageRoute =
  | (typeof PUBLIC_PAGES)[number]
  | (typeof SIGNED_IN_PAGES)[number];

export type Page =
  | { kind: "callback" }
  /** A page asked for without its language segment. */
  | { kind: "add-locale"; to: string }
  | {
      kind: "public" | "protected";
      /** The path without the language segment. */
      bare: string;
      route: PageRoute;
      params: Record<string, string>;
    }
  /** Under the language segment, but no page has this path. */
  | { kind: "unknown" };

// A client that does not resolve `.` and `..` must not get a page for them.
const DOT_SEGMENT = /^(\.|%2e){1,2}$/i;

function matchRoute(
  route: PageRoute,
  path: string,
): Record<string, string> | null {
  const wanted = route.split("/");
  const given = path.split("/");
  if (wanted.length !== given.length) return null;

  const params: Record<string, string> = {};
  for (const [index, part] of wanted.entries()) {
    const value = given[index]!;
    if (part.startsWith(":")) {
      if (value === "" || DOT_SEGMENT.test(value)) return null;
      params[part.slice(1)] = value;
    } else if (part !== value) {
      return null;
    }
  }
  return params;
}

function matchPage(bare: string) {
  for (const [kind, routes] of [
    ["public", PUBLIC_PAGES],
    ["protected", SIGNED_IN_PAGES],
  ] as const) {
    for (const route of routes) {
      const params = matchRoute(route, bare);
      if (params) return { kind, bare, route, params };
    }
  }
  return null;
}

/** What a path is to the web app, or null when it is none of the app's. */
export function classifyPage(path: string): Page | null {
  if (path === CALLBACK_PAGE) return { kind: "callback" };

  const prefix = `/${LOCALE}`;
  const localised = path === prefix || path.startsWith(`${prefix}/`);
  const bare = localised ? path.slice(prefix.length) || "/" : path;
  const page = matchPage(bare);

  if (localised) return page ?? { kind: "unknown" };
  if (!page) return null;
  return { kind: "add-locale", to: bare === "/" ? prefix : `${prefix}${bare}` };
}

/**
 * The only settings the browser is given. The server writes them into the
 * document; in development the Vite server does.
 */
export const BROWSER_SETTINGS = [
  "NEXT_PUBLIC_APP_URL",
  "NEXT_PUBLIC_BRANDING_PRODUCT_NAME",
  "NEXT_PUBLIC_BRANDING_ORG_NAME",
  "NEXT_PUBLIC_BRANDING_LOGO_PATH",
  "NEXT_PUBLIC_BRANDING_DESCRIPTION",
] as const;
