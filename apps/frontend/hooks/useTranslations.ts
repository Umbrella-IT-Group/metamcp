import { getTranslation, translations } from "@/lib/i18n";

import { useLocale } from "./useLocale";

const t = (key: string, params?: Record<string, string | number>) =>
  getTranslation(translations, key, params);

export function useTranslations() {
  return { t, locale: useLocale() };
}
