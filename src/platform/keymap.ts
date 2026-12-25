import { executeAction } from "./actions";
import { evaluateWhen, syncDomContextKeys } from "./context";
import { CHARLES_KEYMAP, type KeyBindingEntry } from "./keymaps/charles";
import { PROXYMAN_KEYMAP } from "./keymaps/proxyman";

export type KeymapPresetId = "charles" | "proxyman";

const KEYMAP_STORAGE_KEY = "och.keymap";
let currentPreset: KeymapPresetId = loadInitialKeymapPreset();
const listeners = new Set<() => void>();

export function isMacPlatform(): boolean {
  if (typeof navigator === "undefined") {
    return true;
  }
  return /mac/i.test(navigator.platform || navigator.userAgent);
}

export function loadInitialKeymapPreset(): KeymapPresetId {
  try {
    const saved = localStorage.getItem(KEYMAP_STORAGE_KEY);
    if (saved === "charles" || saved === "proxyman") {
      return saved;
    }
  } catch {
    return "charles";
  }
  return "charles";
}

export function getKeymapPreset(): KeymapPresetId {
  return currentPreset;
}

export function setKeymapPreset(preset: KeymapPresetId): void {
  currentPreset = preset;
  try {
    localStorage.setItem(KEYMAP_STORAGE_KEY, preset);
  } catch {
    // Ignore storage errors.
  }
  for (const fn of listeners) {
    fn();
  }
}

export function subscribeKeymap(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getActiveKeymapEntries(
  preset: KeymapPresetId = currentPreset,
): ReadonlyArray<KeyBindingEntry> {
  return preset === "proxyman" ? PROXYMAN_KEYMAP : CHARLES_KEYMAP;
}

export function formatShortcutForDisplay(
  actionId: string,
  preset: KeymapPresetId = currentPreset,
): string | null {
  const entry = getActiveKeymapEntries(preset).find((e) => e.actionId === actionId);
  const first = entry?.chords[0];
  if (!first) {
    return null;
  }
  return hostBinding(first);
}

export function hostBinding(chord: string): string {
  const mac = isMacPlatform();
  const parts = chord.split("+");
  const mapped = parts.map((p) => {
    if (p === "Meta") {
      return mac ? "⌘" : "Ctrl";
    }
    if (p === "Shift") {
      return mac ? "⇧" : "Shift";
    }
    if (p === "Alt") {
      return mac ? "⌥" : "Alt";
    }
    if (p === "Control") {
      return mac ? "⌃" : "Ctrl";
    }
    if (p.startsWith("Key")) {
      return p.slice(3);
    }
    if (p.startsWith("Digit")) {
      return p.slice(5);
    }
    switch (p) {
      case "Backspace":
        return mac ? "⌫" : "Backspace";
      case "Enter":
        return mac ? "↵" : "Enter";
      case "Backslash":
        return "\\";
      case "Slash":
        return "/";
      case "Backquote":
        return "`";
      case "Space":
        return "Space";
      default:
        return p;
    }
  });
  return mac ? mapped.join("") : mapped.join("+");
}

function eventToChord(event: KeyboardEvent): string | null {
  if (
    event.key === "Meta" ||
    event.key === "Shift" ||
    event.key === "Alt" ||
    event.key === "Control"
  ) {
    return null;
  }
  const mac = isMacPlatform();
  const parts: string[] = [];
  if (mac ? event.metaKey : event.ctrlKey) {
    parts.push("Meta");
  }
  if (mac && event.ctrlKey) {
    parts.push("Control");
  }
  if (event.altKey) {
    parts.push("Alt");
  }
  if (event.shiftKey) {
    parts.push("Shift");
  }
  parts.push(event.code);
  return parts.join("+");
}

export function installKeymapListener(): () => void {
  let lastShiftUpAt = 0;
  let shiftCleanTap = false;

  const onKeyDown = (event: KeyboardEvent): void => {
    if (event.isComposing || event.keyCode === 229) {
      shiftCleanTap = false;
      return;
    }

    if (event.key === "Shift" && !event.metaKey && !event.ctrlKey && !event.altKey) {
      shiftCleanTap = !event.repeat;
      return;
    }
    shiftCleanTap = false;

    const chord = eventToChord(event);
    if (!chord) {
      return;
    }
    const ctx = syncDomContextKeys();
    const entries = getActiveKeymapEntries();
    for (const entry of entries) {
      if (entry.chords.includes(chord) && evaluateWhen(entry.keyWhen, ctx)) {
        event.preventDefault();
        executeAction(entry.actionId);
        return;
      }
    }
  };

  const onKeyUp = (event: KeyboardEvent): void => {
    if (event.isComposing || event.keyCode === 229) {
      shiftCleanTap = false;
      return;
    }
    if (event.key === "Shift" && shiftCleanTap) {
      const now = performance.now();
      const delta = now - lastShiftUpAt;
      if (delta >= 80 && delta <= 320) {
        lastShiftUpAt = 0;
        shiftCleanTap = false;
        executeAction("workbench.commandPalette");
      } else {
        lastShiftUpAt = now;
      }
    }
  };

  window.addEventListener("keydown", onKeyDown);
  window.addEventListener("keyup", onKeyUp);
  return () => {
    window.removeEventListener("keydown", onKeyDown);
    window.removeEventListener("keyup", onKeyUp);
  };
}
