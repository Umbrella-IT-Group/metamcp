// Client-side i18n utilities
// English is the only language shipped. The `/en` path segment stays, so
// existing links and the sign-in and consent redirects keep their addresses.
export const SUPPORTED_LOCALES = ["en"] as const;
export type SupportedLocale = (typeof SUPPORTED_LOCALES)[number];

// Type for translations
export type Translations = {
  common: Record<string, any>;
  auth: Record<string, any>;
  navigation: Record<string, any>;
  "mcp-servers": Record<string, any>;
  namespaces: Record<string, any>;
  endpoints: Record<string, any>;
  "api-keys": Record<string, any>;
  "oauth-clients": Record<string, any>;
  access: Record<string, any>;
  settings: Record<string, any>;
  search: Record<string, any>;
  inspector: Record<string, any>;
  logs: Record<string, any>;
  validation: Record<string, any>;
};

// Utility functions for working with localized paths
export function getPathnameWithoutLocale(pathname: string): string {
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

// Client-side translation loader (for dynamic imports)
export async function loadTranslations(): Promise<Translations> {
  return {
    common: (await import("../public/locales/en/common.json")).default,
    auth: (await import("../public/locales/en/auth.json")).default,
    navigation: (await import("../public/locales/en/navigation.json")).default,
    "mcp-servers": (await import("../public/locales/en/mcp-servers.json"))
      .default,
    namespaces: (await import("../public/locales/en/namespaces.json")).default,
    endpoints: (await import("../public/locales/en/endpoints.json")).default,
    "api-keys": (await import("../public/locales/en/api-keys.json")).default,
    "oauth-clients": (await import("../public/locales/en/oauth-clients.json"))
      .default,
    access: (await import("../public/locales/en/access.json")).default,
    settings: (await import("../public/locales/en/settings.json")).default,
    search: (await import("../public/locales/en/search.json")).default,
    inspector: (await import("../public/locales/en/inspector.json")).default,
    logs: (await import("../public/locales/en/logs.json")).default,
    validation: (await import("../public/locales/en/validation.json")).default,
  };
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
// Example: "search:dialog.form.ownership.private" will access dictionary.search.dialog.form.ownership.private
