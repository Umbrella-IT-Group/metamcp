/**
 * Light, dark or the system's: a class and a colour scheme on <html>, and the
 * choice kept in localStorage. public/theme-init.js applies the same rule
 * before the app loads, so a reload does not flash the other theme.
 */
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";

export type Theme = "light" | "dark" | "system";

/** Kept as it was, so a choice already made is still honoured. */
const STORAGE_KEY = "theme";
const DARK = "(prefers-color-scheme: dark)";

export function storedTheme(): Theme {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === "light" || stored === "dark") return stored;
  } catch {
    // Storage is switched off: follow the system.
  }
  return "system";
}

export function applyTheme(theme: Theme): void {
  const dark =
    theme === "dark" || (theme === "system" && matchMedia(DARK).matches);
  const root = document.documentElement;
  root.classList.remove("light", "dark");
  root.classList.add(dark ? "dark" : "light");
  root.style.colorScheme = dark ? "dark" : "light";
}

/** So that no colour fades from one theme into the other. */
function withoutTransitions(change: () => void): void {
  const style = document.createElement("style");
  style.append("*,*::before,*::after{transition:none!important}");
  document.head.append(style);
  change();
  // Styles are computed with transitions off before they come back.
  void window.getComputedStyle(document.body).color;
  setTimeout(() => style.remove(), 1);
}

const ThemeContext = createContext<{ setTheme: (theme: Theme) => void }>({
  setTheme: () => {},
});

export const useTheme = () => useContext(ThemeContext);

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState(storedTheme);

  useEffect(() => {
    const system = matchMedia(DARK);
    const apply = () => withoutTransitions(() => applyTheme(theme));
    apply();
    system.addEventListener("change", apply);
    return () => system.removeEventListener("change", apply);
  }, [theme]);

  // A choice made in another tab. A null key is the storage being cleared.
  useEffect(() => {
    const onStorage = ({ key }: StorageEvent) => {
      if (key === STORAGE_KEY || key === null) setThemeState(storedTheme());
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const setTheme = useCallback((next: Theme) => {
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Storage is switched off: the choice lasts as long as the page.
    }
    setThemeState(next);
  }, []);

  return (
    <ThemeContext.Provider value={{ setTheme }}>
      {children}
    </ThemeContext.Provider>
  );
}
