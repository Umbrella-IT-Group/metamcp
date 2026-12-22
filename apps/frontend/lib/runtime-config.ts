// Settings read when the app runs, not when it is built, so changing one needs
// a restart and no new image. Import it as `@/lib/runtime-config`: a build
// swaps it by that exact specifier.
export { env } from "next-runtime-env";
