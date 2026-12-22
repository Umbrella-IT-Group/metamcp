/**
 * The HTML document of the web app. It is one file for every page: the server
 * decides here whether a path is a page, where to send the visitor, and which
 * headers that page gets.
 */
import {
  classifyPage,
  DEFAULT_DESCRIPTION,
  DEFAULT_PRODUCT_NAME,
  LOCALE,
  resolveBrandText,
} from "@repo/zod-types";
import type { RequestHandler } from "express";

import { consentFormActionSources } from "./consent-form-action";
import { buildCsp, setBaseHeaders } from "./csp";

/** Where the built index.html takes the title and the settings. */
const HEAD_MARKER = "<!--app-head-->";

/** The only settings the browser is given. */
const PUBLISHED = [
  "NEXT_PUBLIC_APP_URL",
  "NEXT_PUBLIC_BRANDING_PRODUCT_NAME",
  "NEXT_PUBLIC_BRANDING_ORG_NAME",
  "NEXT_PUBLIC_BRANDING_LOGO_PATH",
  "NEXT_PUBLIC_BRANDING_DESCRIPTION",
];

const escapeHtml = (value: string) =>
  value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

/**
 * Fill the built index.html with this install's title and settings. Done once
 * at start: the settings cannot change while the process runs.
 */
export function renderDocument(
  template: string,
  env: NodeJS.ProcessEnv,
): Buffer {
  if (!template.includes(HEAD_MARKER)) {
    throw new Error(`The web app's index.html has no ${HEAD_MARKER} marker`);
  }
  const title = resolveBrandText(
    env.NEXT_PUBLIC_BRANDING_PRODUCT_NAME,
    DEFAULT_PRODUCT_NAME,
  );
  const description = resolveBrandText(
    env.NEXT_PUBLIC_BRANDING_DESCRIPTION,
    DEFAULT_DESCRIPTION,
  );
  const settings = Object.fromEntries(
    PUBLISHED.flatMap((key) => (env[key] ? [[key, env[key]]] : [])),
  );
  // A data block, which the browser never runs. `<` is escaped so that no
  // value can end the element.
  const data = JSON.stringify(settings).replace(/</g, "\\u003c");
  const head = [
    `<title>${escapeHtml(title)}</title>`,
    `<meta name="description" content="${escapeHtml(description)}">`,
    `<script type="application/json" id="app-config">${data}</script>`,
  ].join("\n    ");
  // A function, so that `$` in a value stays as written.
  return Buffer.from(template.replace(HEAD_MARKER, () => head));
}

export function documentHandler({
  html,
  hasSession,
  production,
}: {
  html: Buffer;
  hasSession: (cookie: string | undefined) => Promise<boolean>;
  production: boolean;
}): RequestHandler {
  return async (req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") return next();
    const page = classifyPage(req.path);
    if (!page) return next();

    // Headers only from here on: a request passing through keeps none of them.
    setBaseHeaders(res, production);
    const q = req.url.indexOf("?");
    // Re-serialised, so `%20` in a redirect becomes `+` as it always has.
    const params = new URLSearchParams(q === -1 ? "" : req.url.slice(q + 1));
    const query = params.size ? `?${params}` : "";

    if (page.kind === "add-locale") {
      res.redirect(307, page.to + query);
      return;
    }
    if (page.kind === "protected" && !(await hasSession(req.headers.cookie))) {
      const login = new URLSearchParams({ callbackUrl: page.bare + query });
      res.redirect(307, `/${LOCALE}/login?${login}`);
      return;
    }

    res.status(page.kind === "unknown" ? 404 : 200);
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader(
      "Cache-Control",
      "private, no-cache, no-store, max-age=0, must-revalidate",
    );
    res.setHeader(
      "Content-Security-Policy",
      buildCsp({
        formActionSources: consentFormActionSources(
          req.path,
          params.get("areq"),
        ),
        // The callback exchanges its code with the tool server's own
        // authorization server, from the browser.
        connectSources: page.kind === "callback" ? ["https:"] : undefined,
      }),
    );
    res.setHeader("Content-Length", html.length);
    // res.end, not res.send: no ETag, so no 304 for a page that is per visitor.
    res.end(html);
  };
}
