import { defineConfig } from "tsup";

export default defineConfig({
  // dist/index.js is the gateway, dist/migrate.js what the entrypoint runs first.
  entry: { index: "src/index.ts", migrate: "src/db/migrate.ts" },
  format: ["esm"],
  target: "node18",
  outDir: "dist",
  sourcemap: true,
  clean: true,
  splitting: false,
  bundle: true,
  keepNames: true,
  minify: false,
  external: [
    "@modelcontextprotocol/sdk",
    "@repo/trpc",
    "@repo/zod-types",
    "@trpc/server",
    "better-auth",
    "cors",
    "drizzle-orm",
    "express",
    "helmet",
    "nanoid",
    "pg",
    // Externalised like every other runtime dependency: undici ships a WASM
    // HTTP parser, which must load from the real package rather than a bundle.
    "undici",
    "zod",
  ],
});
