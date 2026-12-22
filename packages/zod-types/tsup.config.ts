import { defineConfig } from "tsup";

export default defineConfig({
  // branding has an entry of its own, so a page can read it without loading
  // every schema.
  entry: ["src/index.ts", "src/branding.ts"],
  format: ["esm"],
  target: "node18",
  outDir: "dist",
  sourcemap: true,
  clean: true,
  splitting: false,
  bundle: true, // Bundle to resolve imports properly
  keepNames: true,
  minify: false,
  dts: true, // Generate TypeScript declaration files
  external: ["zod"],
});
