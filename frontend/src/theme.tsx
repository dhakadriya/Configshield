/**
 * ConfigShield theme system
 * ─────────────────────────
 * Two themes: "dark" (default) and "light" (Warm Light).
 * Theme is stored in localStorage and applied as data-theme="dark|light"
 * on <html>. All Tailwind class names remain identical across both themes
 * because the CSS custom properties they reference are swapped at the root.
 *
 * Chart colors (recharts uses inline hex values) are exposed through
 * useThemeTokens() so components can read them reactively.
 */

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

export type Theme = "dark" | "light";
const LS_KEY = "configshield.theme";

/* ---------------------------------------------------------------- tokens */

export interface ThemeTokens {
  /** recharts: CartesianGrid stroke */
  chartGrid: string;
  /** recharts: axis tick fill */
  chartAxis: string;
  /** recharts: Tooltip background */
  tooltipBg: string;
  /** recharts: Tooltip border */
  tooltipBorder: string;
  /** recharts: Tooltip text */
  tooltipText: string;
  /** recharts: Tooltip label text */
  tooltipLabel: string;
  /** recharts: bar/area hover cursor fill */
  chartCursor: string;
  /** recharts: posture line stroke */
  linePosture: string;
  /** recharts: risk line stroke */
  lineRisk: string;
}

const DARK_TOKENS: ThemeTokens = {
  chartGrid: "#3A322B",
  chartAxis: "#B9AA96",
  tooltipBg: "#2B2520",
  tooltipBorder: "#42372E",
  tooltipText: "#E9DDC9",
  tooltipLabel: "#B9AA96",
  chartCursor: "#332C25",
  linePosture: "#C3A078",
  lineRisk: "#C46A38",
};

const LIGHT_TOKENS: ThemeTokens = {
  chartGrid: "#DCD0C0",
  chartAxis: "#887661",
  tooltipBg: "#FFFCF6",
  tooltipBorder: "#DCD0C0",
  tooltipText: "#44372D",
  tooltipLabel: "#887661",
  chartCursor: "#EDE4D7",
  linePosture: "#96704B",
  lineRisk: "#B85C38",
};

export const TOKENS: Record<Theme, ThemeTokens> = { dark: DARK_TOKENS, light: LIGHT_TOKENS };

/* ---------------------------------------------------------------- context */

interface ThemeCtx { theme: Theme; toggle: () => void; tokens: ThemeTokens }
const ThemeContext = createContext<ThemeCtx>({ theme: "dark", toggle: () => {}, tokens: DARK_TOKENS });

/* ---------------------------------------------------------------- provider */

function applyTheme(t: Theme) {
  document.documentElement.setAttribute("data-theme", t);
  document.documentElement.style.colorScheme = t === "dark" ? "dark" : "light";
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(() => {
    // On first render, read the value that the inline script already applied
    // so we never flash the wrong theme for even one frame.
    const saved = typeof localStorage !== "undefined" ? (localStorage.getItem(LS_KEY) as Theme | null) : null;
    return saved === "light" ? "light" : "dark";
  });

  // Keep data-theme and color-scheme in sync whenever state changes
  useEffect(() => { applyTheme(theme); }, [theme]);

  function toggle() {
    setTheme((prev) => {
      const next: Theme = prev === "dark" ? "light" : "dark";
      try { localStorage.setItem(LS_KEY, next); } catch { /* storage unavailable */ }
      return next;
    });
  }

  return (
    <ThemeContext.Provider value={{ theme, toggle, tokens: TOKENS[theme] }}>
      {children}
    </ThemeContext.Provider>
  );
}

/* ---------------------------------------------------------------- hooks */

export function useTheme() { return useContext(ThemeContext); }
export function useThemeTokens() { return useContext(ThemeContext).tokens; }
