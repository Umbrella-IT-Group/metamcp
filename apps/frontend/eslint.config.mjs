import { nextJsConfig } from "@repo/eslint-config/next-js";

/** @type {import("eslint").Linter.Config[]} */
export default [
  ...nextJsConfig,
  // Images are served as they are (next.config.js, images.unoptimized), so a
  // plain <img> costs nothing and keeps pages off the framework's image module.
  { rules: { "@next/next/no-img-element": "off" } },
];
