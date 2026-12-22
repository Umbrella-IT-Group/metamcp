/**
 * Settings read when the app runs, not when it is built, so changing one needs
 * a restart and no new image. The server writes them into the document as a
 * JSON data block (apps/backend/src/web/document.ts).
 */
let published: Record<string, string> | undefined;

export function env(key: string): string | undefined {
  // Outside a browser (tests) the process environment is the only source.
  if (typeof document === "undefined") return process.env[key];
  published ??= JSON.parse(
    document.getElementById("app-config")?.textContent || "{}",
  ) as Record<string, string>;
  return published[key];
}
