import {
  DEFAULT_DESCRIPTION,
  DEFAULT_LOGO_PATH,
  DEFAULT_ORG_NAME,
  DEFAULT_PRODUCT_NAME,
  resolveBrandText,
  resolveLogoPath,
} from "@repo/zod-types/branding";

import { env } from "@/lib/runtime-config";

/**
 * White-label branding config (Umbrella IT Group fork — see UMBRELLA_FORK.md).
 *
 * Three surfaces are deployment-configurable: the browser-tab title, the org
 * name rendered next to the sidebar logo, and the logo image itself.
 *
 * Read through ./runtime-config, today `next-runtime-env`, which the fork
 * mounts in the root layout (`<PublicEnvScript />`). That matters: every route
 * in this app is dynamically rendered, and next-runtime-env re-reads
 * `process.env` per request on the server and republishes it to `window.__ENV`
 * on the client. So changing a branding var is a container restart, NOT an
 * image rebuild.
 *
 * Only `NEXT_PUBLIC_`-prefixed vars can cross to the browser (next-runtime-env
 * filters on that prefix), and the sidebar brand is a client component, so the
 * canonical names carry the prefix. `docker-entrypoint.sh` promotes the
 * friendlier unprefixed `BRANDING_*` aliases into the canonical names at
 * container start — before either server process boots, so the server render
 * and the client hydration can never disagree about the brand.
 */

// The defaults and the rules for the settings are shared with the server.
export {
  DEFAULT_DESCRIPTION,
  DEFAULT_LOGO_PATH,
  DEFAULT_ORG_NAME,
  DEFAULT_PRODUCT_NAME,
  resolveBrandText,
  resolveLogoPath,
};

export interface Branding {
  /** Browser-tab title. */
  productName: string;
  /** Brand name rendered next to the sidebar logo, and the logo's alt text. */
  orgName: string;
  /** App-served path to the logo image. */
  logoPath: string;
  /** `<meta name="description">` for the app shell. */
  description: string;
}

/**
 * Resolve the active branding. Safe to call from a server component (reads
 * `process.env`) or a client component (reads the runtime-published
 * `window.__ENV`) — `env()` handles both, so both renders see one value.
 */
export function getBranding(): Branding {
  return {
    productName: resolveBrandText(
      env("NEXT_PUBLIC_BRANDING_PRODUCT_NAME"),
      DEFAULT_PRODUCT_NAME,
    ),
    orgName: resolveBrandText(
      env("NEXT_PUBLIC_BRANDING_ORG_NAME"),
      DEFAULT_ORG_NAME,
    ),
    logoPath: resolveLogoPath(env("NEXT_PUBLIC_BRANDING_LOGO_PATH")),
    description: resolveBrandText(
      env("NEXT_PUBLIC_BRANDING_DESCRIPTION"),
      DEFAULT_DESCRIPTION,
    ),
  };
}
