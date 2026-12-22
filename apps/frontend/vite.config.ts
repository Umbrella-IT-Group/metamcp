import {
  BROWSER_SETTINGS,
  DEFAULT_PRODUCT_NAME,
  resolveBrandText,
} from "@repo/zod-types";
import { defineConfig, type Plugin } from "vite";

const root = import.meta.dirname;

// The gateway in development (apps/backend `dev`). The object form, because
// the string form rewrites the Host header.
const backend = { target: "http://127.0.0.1:12009", changeOrigin: false };

/**
 * The host names the development server answers to, besides localhost and IP
 * addresses, which it always does.
 */
export function allowedHosts(env: NodeJS.ProcessEnv): string[] {
  return env.APP_URL ? [new URL(env.APP_URL).hostname] : [];
}

/**
 * What the gateway writes into the document in production
 * (apps/backend/src/web/document.ts), for the development server.
 */
export function devDocument(env: NodeJS.ProcessEnv): Plugin {
  return {
    name: "dev-document",
    apply: "serve",
    transformIndexHtml(html) {
      const title = resolveBrandText(
        env.NEXT_PUBLIC_BRANDING_PRODUCT_NAME,
        DEFAULT_PRODUCT_NAME,
      ).replace(/</g, "&lt;");
      const settings = Object.fromEntries(
        BROWSER_SETTINGS.flatMap((key) => (env[key] ? [[key, env[key]]] : [])),
      );
      const data = JSON.stringify(settings).replace(/</g, "\\u003c");
      return html.replace(
        "<!--app-head-->",
        () =>
          `<title>${title}</title>\n` +
          `<script type="application/json" id="app-config">${data}</script>`,
      );
    },
  };
}

export default defineConfig({
  plugins: [devDocument(process.env)],
  resolve: { alias: { "@": root } },
  esbuild: { jsx: "automatic" },
  server: {
    // The port of the gateway in production, so one APP_URL serves both.
    host: "0.0.0.0",
    port: 12008,
    strictPort: true,
    allowedHosts: allowedHosts(process.env),
    // Matched against the whole URL, query included. Ending each name matters:
    // a bare "/oauth" would also take the /oauth-clients page.
    proxy: {
      "^/(trpc|mcp-proxy|metamcp|oauth|\\.well-known|health|m365)(/|\\?|$)":
        backend,
      "^/api/auth(/|\\?|$)": backend,
    },
  },
  build: {
    // The gateway serves public/ itself, so a mounted logo keeps working.
    copyPublicDir: false,
    sourcemap: false,
    // One file, so a tab left open over a deploy never asks for a chunk that
    // is gone. Its size is the reason for the higher warning limit.
    chunkSizeWarningLimit: 2000,
    rollupOptions: {
      output: { inlineDynamicImports: true },
      onwarn(warning, warn) {
        // "use client" marks mean nothing to this build, and each one costs a
        // second warning about the line it could not be traced to.
        const ignored = ["MODULE_LEVEL_DIRECTIVE", "SOURCEMAP_ERROR"];
        if (!ignored.includes(warning.code ?? "")) warn(warning);
      },
    },
  },
});
