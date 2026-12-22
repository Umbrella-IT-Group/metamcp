/**
 * The set of URL prefixes the Next middleware does not run on, and the single
 * source of truth for both the middleware body and its config.matcher.
 *
 * WHY SEGMENT-BOUNDARY MATCHING AND NOT A BARE `startsWith`. Each entry names a
 * ROUTE SEGMENT that belongs to something other than a localized page: a
 * framework internal (`/_next`), a backend route that next.config.js rewrites
 * to the API server (`/oauth`, `/trpc`, `/metamcp`, ...), or the M365 broker.
 * A bare prefix check (`pathname.startsWith("/oauth")`) also swallows any page
 * whose route merely BEGINS with one of those words. That is not hypothetical:
 * the fork's OAuth Clients admin page lives at `/[locale]/oauth-clients`, and
 * for the default locale the sidebar links to the locale-less `/oauth-clients`.
 * Under bare-prefix matching that path starts with `/oauth`, so the middleware
 * never ran, the locale redirect that would rewrite it to `/en/oauth-clients`
 * never fired, and Next has no locale-less route for it, so it 404'd on a hard
 * load. Matching on a segment boundary (the path IS the prefix, or continues
 * with `/`) keeps the backend `/oauth/authorize` and `/oauth/token` routes
 * bypassed while letting `/oauth-clients` route like any other page.
 */
export const MIDDLEWARE_BYPASS_PREFIXES = [
  "/_next",
  "/trpc",
  "/mcp-proxy",
  "/metamcp",
  "/oauth",
  "/.well-known",
  "/health",
  // Umbrella fork: M365 broker routes live on the backend behind a
  // next.config.js rewrite; without this skip the i18n branch 307s
  // /m365/* to /en/m365/* before the rewrite runs (Entra redirects
  // to the EXACT registered callback URI, so that redirect breaks
  // enrollment).
  "/m365",
] as const;

/**
 * Routes that are pages but have no locale and no sign-in gate: the middleware
 * runs on them only to mint the per-request CSP nonce and attach the policy.
 *
 * `/fe-oauth/callback` is where the browser's OAuth flow to a tool server returns. It
 * used to sit in the bypass list above, which meant it was served with no
 * Content-Security-Policy at all, on the one page that holds an authorization
 * code and the stored client registration. It still must not be redirected to a
 * locale prefix (the authorization server was given this exact URL as the
 * redirect target) and must not demand a session before the page can run, so
 * it gets its own branch in middleware.ts rather than the page path.
 */
export const CSP_ONLY_PREFIXES = ["/fe-oauth"] as const;

/**
 * Files the app serves as-is, which the middleware must not locale-redirect or
 * sign-in gate. An allowlist of names, deliberately NOT "any path with a dot":
 * that rule also skipped the middleware for a PAGE whose last segment contains
 * a dot (a server or namespace uuid route with a dotted value, `/en/x/a.b`),
 * so such a page rendered with no Content-Security-Policy and the tab kept
 * running without one across client-side navigation. Real assets are a short,
 * known set: the two app-directory metadata files, the top-level files in
 * `public/`, and `public/locales`. `middleware-bypass.test.ts` lists
 * `public/` and fails when a file is added there without being named here, so
 * the list cannot silently fall behind. Next's own `/_next` paths are covered
 * by MIDDLEWARE_BYPASS_PREFIXES.
 */
export const STATIC_ASSET_FILES = [
  "/favicon.ico",
  "/icon.png",
  "/file-text.svg",
  "/globe.svg",
  "/next.svg",
  "/turborepo-dark.svg",
  "/turborepo-light.svg",
  "/umbrella-bug.png",
  "/umbrella-logo-full.png",
  "/umbrella-wordmark.png",
  "/vercel.svg",
  "/window.svg",
] as const;

/**
 * Directory prefixes of `public/` that hold only static files. `/branding` is
 * where a deployment mounts its own logo (see resolveLogoPath in
 * ./branding): the image optimizer fetches that file back through the app, and
 * a middleware redirect or sign-in gate on that internal request would break
 * the logo, on the login page too.
 */
export const STATIC_ASSET_PREFIXES = ["/locales", "/branding"] as const;

const matchesPrefix = (pathname: string, prefix: string): boolean =>
  pathname === prefix || pathname.startsWith(prefix + "/");

/** True for `/fe-oauth` and anything under it; see CSP_ONLY_PREFIXES. */
export function isCspOnlyRoute(pathname: string): boolean {
  return CSP_ONLY_PREFIXES.some((prefix) => matchesPrefix(pathname, prefix));
}

/** True for a path the app serves as a static file; see STATIC_ASSET_FILES. */
export function isStaticAssetPath(pathname: string): boolean {
  return (
    (STATIC_ASSET_FILES as readonly string[]).includes(pathname) ||
    STATIC_ASSET_PREFIXES.some((prefix) => matchesPrefix(pathname, prefix))
  );
}

/**
 * True when the middleware should skip this pathname entirely (static assets
 * and the backend/framework routes above). Keep this in lockstep with the
 * matcher in middleware.ts: the matcher decides whether Next invokes the
 * middleware at all, and this function is the in-body early return;
 * middleware-bypass.test.ts asserts the two never drift apart.
 */
export function shouldBypassMiddleware(pathname: string): boolean {
  // /api/ is already slash-terminated: it names the API namespace, never a bare
  // /api page, so it keeps its trailing-slash form rather than a === /api match.
  if (pathname.startsWith("/api/")) {
    return true;
  }

  if (isStaticAssetPath(pathname)) {
    return true;
  }

  return MIDDLEWARE_BYPASS_PREFIXES.some((prefix) =>
    matchesPrefix(pathname, prefix),
  );
}
