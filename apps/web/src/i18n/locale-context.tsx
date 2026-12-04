import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type PropsWithChildren,
} from "react";

import { en, type TranslationKey } from "./en";
import { tr } from "./tr";

export type SupportedLocale = "en" | "tr";

const STORAGE_KEY = "smsforge.locale";
const dictionaries: Record<SupportedLocale, Record<TranslationKey, string>> = { en, tr };

let currentLocale: SupportedLocale = "en";

export function getActiveLocale(): SupportedLocale {
  return currentLocale;
}

export function setActiveLocale(locale: SupportedLocale): void {
  currentLocale = locale === "tr" ? "tr" : "en";
}

export function translate(key: TranslationKey, locale?: SupportedLocale): string {
  const effective = locale ?? currentLocale;
  return dictionaries[effective][key];
}

export function pickLocale(
  enText: string,
  trText: string,
  locale?: SupportedLocale,
): string {
  return (locale ?? currentLocale) === "tr" ? trText : enText;
}

interface LocaleContextValue {
  readonly locale: SupportedLocale;
  readonly setLocale: (next: SupportedLocale) => void;
  readonly t: (key: TranslationKey) => string;
  readonly l: (enText: string, trText: string) => string;
}

const LocaleContext = createContext<LocaleContextValue>({
  locale: "en",
  setLocale: () => undefined,
  t: (key) => en[key],
  l: (enText) => enText,
});

function readStoredLocale(): SupportedLocale {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "en" || saved === "tr") {
        return saved;
      }
    }
  } catch {
    // Ignore storage restriction; stay in-memory English default.
  }
  return "en";
}

export interface LocaleProviderProps extends PropsWithChildren {
  readonly initialLocale?: SupportedLocale;
}

export function LocaleProvider({ children, initialLocale }: LocaleProviderProps) {
  const [locale, setLocaleState] = useState<SupportedLocale>(() => {
    const resolved = initialLocale ?? readStoredLocale();
    currentLocale = resolved;
    return resolved;
  });

  useEffect(() => {
    currentLocale = locale;
    if (typeof document !== "undefined") {
      document.documentElement.lang = locale;
    }
  }, [locale]);

  const setLocale = useCallback((next: SupportedLocale) => {
    const normalized: SupportedLocale = next === "tr" ? "tr" : "en";
    currentLocale = normalized;
    setLocaleState(normalized);
    try {
      if (typeof window !== "undefined" && window.localStorage) {
        window.localStorage.setItem(STORAGE_KEY, normalized);
      }
    } catch {
      // Non-fatal if storage is disabled.
    }
  }, []);

  const t = useCallback((key: TranslationKey) => dictionaries[locale][key], [locale]);
  const l = useCallback(
    (enText: string, trText: string) => (locale === "tr" ? trText : enText),
    [locale],
  );

  const value = useMemo<LocaleContextValue>(
    () => ({ locale, setLocale, t, l }),
    [locale, setLocale, t, l],
  );

  return <LocaleContext.Provider value={value}>{children}</LocaleContext.Provider>;
}

export function useLocale(): LocaleContextValue {
  return useContext(LocaleContext);
}
