import access from "../public/locales/en/access.json";
import apiKeys from "../public/locales/en/api-keys.json";
import auth from "../public/locales/en/auth.json";
import common from "../public/locales/en/common.json";
import endpoints from "../public/locales/en/endpoints.json";
import inspector from "../public/locales/en/inspector.json";
import logs from "../public/locales/en/logs.json";
import mcpServers from "../public/locales/en/mcp-servers.json";
import namespaces from "../public/locales/en/namespaces.json";
import navigation from "../public/locales/en/navigation.json";
import oauthClients from "../public/locales/en/oauth-clients.json";
import settings from "../public/locales/en/settings.json";
import validation from "../public/locales/en/validation.json";

// Client-side i18n utilities
// English is the only language shipped. The `/en` path segment stays, so
// existing links and the sign-in and consent redirects keep their addresses.
export const SUPPORTED_LOCALES = ["en"] as const;
export type SupportedLocale = (typeof SUPPORTED_LOCALES)[number];

// Part of the page, not loaded after it: a message shown before the texts were
// there showed its key.
export const translations = {
  common,
  auth,
  navigation,
  "mcp-servers": mcpServers,
  namespaces,
  endpoints,
  "api-keys": apiKeys,
  "oauth-clients": oauthClients,
  access,
  settings,
  inspector,
  logs,
  validation,
};
export type Translations = typeof translations;

// Utility functions for working with localized paths
function getPathnameWithoutLocale(pathname: string): string {
  const segments = pathname.split("/").filter(Boolean);
  const firstSegment = segments[0];

  if (SUPPORTED_LOCALES.includes(firstSegment as SupportedLocale)) {
    return "/" + segments.slice(1).join("/");
  }

  return pathname;
}

export function getLocalizedPath(
  pathname: string,
  locale: SupportedLocale,
): string {
  const pathnameWithoutLocale = getPathnameWithoutLocale(pathname);

  if (locale === "en") {
    return pathnameWithoutLocale;
  }

  return `/${locale}${pathnameWithoutLocale === "/" ? "" : pathnameWithoutLocale}`;
}

// Helper function to get nested translation value
export function getTranslation(
  dictionary: Translations,
  key: string,
  params?: Record<string, string | number>,
): string {
  const parts = key.split(":");
  let value: any = dictionary;

  // First, navigate to the correct namespace (before the colon)
  if (parts.length > 1) {
    const namespace = parts[0]!;
    if (value && typeof value === "object" && namespace in value) {
      value = value[namespace];
    } else {
      return key; // Return the key if namespace not found
    }

    // Then navigate through the nested structure using dots
    const nestedKeys = parts[1]!.split(".");
    for (const k of nestedKeys) {
      if (value && typeof value === "object" && k in value) {
        value = value[k];
      } else {
        return key; // Return the key if translation not found
      }
    }
  } else {
    // Handle keys without namespace (legacy support)
    const keys = key.split(".");
    for (const k of keys) {
      if (value && typeof value === "object" && k in value) {
        value = value[k];
      } else {
        return key; // Return the key if translation not found
      }
    }
  }

  if (typeof value !== "string") {
    return key; // Return the key if the final value is not a string
  }

  // Simple parameter interpolation
  if (params) {
    return value.replace(/\{\{(\w+)\}\}/g, (match, paramKey) => {
      return params[paramKey]?.toString() || match;
    });
  }

  return value;
}

// Supported key formats:
// - "namespace:key" - simple namespace with key
// - "namespace:nested.key" - namespace with nested key using dots
// - "namespace:deeply.nested.key.path" - namespace with deeply nested key path
// - "key" - legacy format without namespace (uses dots for nesting)
// Example: "access:groups.gate.off" will access dictionary.access.groups.gate.off
