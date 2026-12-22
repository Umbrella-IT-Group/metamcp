import path from "node:path";

import { defineConfig } from "vite";

const root = import.meta.dirname;

// The object form, because the string form rewrites the Host header.
const backend = { target: "http://127.0.0.1:12009", changeOrigin: false };

export default defineConfig({
  resolve: {
    // The first match wins, so the two swapped modules come before "@/".
    alias: [
      {
        find: /^@\/lib\/navigation$/,
        replacement: path.join(root, "lib/navigation.vite.tsx"),
      },
      {
        find: /^@\/lib\/runtime-config$/,
        replacement: path.join(root, "lib/runtime-config.vite.ts"),
      },
      { find: /^@\//, replacement: `${root}/` },
    ],
  },
  esbuild: { jsx: "automatic" },
  server: {
    // Matched against the whole URL, query included. Ending each name matters:
    // a bare "/oauth" would also take the /oauth-clients page.
    proxy: {
      "^/(trpc|mcp-proxy|metamcp|oauth|\\.well-known|health|m365)(/|\\?|$)":
        backend,
      "^/api/auth(/|\\?|$)": backend,
    },
  },
  build: {
    // The server serves public/ itself, so a mounted logo keeps working.
    copyPublicDir: false,
    sourcemap: false,
    // One file, so a tab left open over a deploy never asks for a chunk that
    // is gone. Its size is the reason for the higher warning limit.
    chunkSizeWarningLimit: 2000,
    rollupOptions: {
      output: { inlineDynamicImports: true },
      onwarn(warning, warn) {
        // "use client" means something to Next only, and each one costs a
        // second warning about the line it could not be traced to.
        const ignored = ["MODULE_LEVEL_DIRECTIVE", "SOURCEMAP_ERROR"];
        if (!ignored.includes(warning.code ?? "")) warn(warning);
      },
    },
  },
});
