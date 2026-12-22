/**
 * The white-label defaults and the rules for the settings that replace them,
 * shared by the web pages and the server that writes their title.
 *
 * The defaults ARE the current Umbrella branding. A deployment that sets none
 * of the branding vars must render exactly what it rendered before this
 * feature existed. That zero-config parity is the whole contract, and it is
 * what lets the Umbrella prod instance take this change with no config edit.
 * Editing a default here rebrands every existing deployment; set the env var
 * instead.
 */
export const DEFAULT_PRODUCT_NAME = "Umbrella MCP Gateway";
export const DEFAULT_ORG_NAME = "Umbrella IT";
export const DEFAULT_LOGO_PATH = "/umbrella-bug.png";
export const DEFAULT_DESCRIPTION =
  "Umbrella IT Group's MCP gateway — aggregates Autotask, IT Glue, CIPP, registry and more into curated namespaces for AI tooling.";

/**
 * An env var set to an empty (or whitespace-only) string is the easy accident
 * (`BRANDING_ORG_NAME=` in a .env file, or a compose interpolation of an
 * unset variable). Nobody wants a blank brand, so treat empty as unset.
 */
export function resolveBrandText(
  raw: string | undefined | null,
  fallback: string,
): string {
  const trimmed = (raw ?? "").trim();
  return trimmed === "" ? fallback : trimmed;
}

/**
 * The accepted contract is narrow: an app-served absolute path only (leading
 * "/", and not the protocol-relative "//host/..." form). Anything else falls
 * back to the bundled default and says so on stderr rather than degrading
 * silently.
 *
 * Why reject a remote URL rather than pass it through: every page's
 * Content-Security-Policy loads images from this app alone (`img-src 'self'`),
 * so the browser would refuse it and the operator would get a silently broken
 * logo. A working default plus a loud warning beats that.
 *
 * This validates the SHAPE, it does not sanitize: `/a/../b` and backslash
 * forms pass. That is fine: the value is operator-supplied container config,
 * and it only ever becomes an image address the browser asks this app for (a
 * plain <img>), so a malformed one is a 404.
 *
 * Serving a custom image: mount it into the container under
 * `apps/frontend/public/branding/` and point this var at the resulting path
 * (`/branding/<file>`). It has to be under `/branding`: that prefix is served
 * before anyone has signed in, and a logo served from anywhere else would be
 * redirected to a locale page and fail to load. Next enumerates `public/` once
 * at server start, so the file must be present before the container starts (a
 * restart, never a rebuild).
 */
export function resolveLogoPath(raw: string | undefined | null): string {
  const trimmed = (raw ?? "").trim();
  if (trimmed === "") return DEFAULT_LOGO_PATH;

  if (!trimmed.startsWith("/") || trimmed.startsWith("//")) {
    console.warn(
      `[branding] NEXT_PUBLIC_BRANDING_LOGO_PATH must be an app-served absolute path ` +
        `beginning with "/" (got ${JSON.stringify(trimmed)}); falling back to ${DEFAULT_LOGO_PATH}.`,
    );
    return DEFAULT_LOGO_PATH;
  }

  return trimmed;
}
