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
 * Read through ./runtime-config, which takes what the server wrote into the
 * document at start. So changing a branding var is a container restart, NOT
 * an image rebuild.
 *
 * The canonical names keep the `NEXT_PUBLIC_` prefix from the framework that
 * used to serve these pages, so that no install has to change a setting.
 * `docker-entrypoint.sh` promotes the friendlier unprefixed `BRANDING_*`
 * aliases into them before the gateway starts.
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
 * Resolve the active branding from the published settings (the process
 * environment outside a browser).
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
