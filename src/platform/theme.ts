export type ThemeMode = "light" | "dark";

const THEME_STORAGE_KEY = "och.theme";
const COMPACT_STORAGE_KEY = "och.compact";

export function loadInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") {
      return saved;
    }
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      return "dark";
    }
  } catch {
    return "light";
  }
  return "light";
}

export function applyTheme(theme: ThemeMode): void {
  document.documentElement.setAttribute("data-theme", theme);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // Ignore storage quota errors in restricted WebViews.
  }
}

export function loadInitialCompact(): boolean {
  try {
    return localStorage.getItem(COMPACT_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

export function applyCompact(compact: boolean): void {
  if (compact) {
    document.documentElement.setAttribute("data-compact", "true");
  } else {
    document.documentElement.removeAttribute("data-compact");
  }
  try {
    localStorage.setItem(COMPACT_STORAGE_KEY, compact ? "1" : "0");
  } catch {
    // Ignore storage quota errors.
  }
}
