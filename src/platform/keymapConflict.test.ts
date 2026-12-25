import { describe, expect, it } from "vitest";
import { evaluateWhen, type ContextKeyName, type ContextKeys } from "./context";
import { CHARLES_KEYMAP } from "./keymaps/charles";
import { PROXYMAN_KEYMAP } from "./keymaps/proxyman";

const KEYS: ReadonlyArray<ContextKeyName> = [
  "inputFocus",
  "editorFocus",
  "hasTextSelection",
  "navigatorFocus",
  "hasSelectedFlow",
  "selectedFlowIsAi",
  "modalOpen",
  "composeOpen",
];

function checkPresetConflicts(name: string, entries: typeof CHARLES_KEYMAP): string[] {
  const conflicts: string[] = [];
  const totalStates = 1 << KEYS.length;
  for (let mask = 0; mask < totalStates; mask += 1) {
    const ctx = {} as ContextKeys;
    KEYS.forEach((k, idx) => {
      ctx[k] = ((mask >> idx) & 1) === 1;
    });
    const chordOwner = new Map<string, string>();
    for (const entry of entries) {
      if (!evaluateWhen(entry.keyWhen, ctx)) {
        continue;
      }
      for (const chord of entry.chords) {
        const existing = chordOwner.get(chord);
        if (existing && existing !== entry.actionId) {
          conflicts.push(
            `${name}: chord ${chord} collides between ${existing} and ${entry.actionId} (mask=${mask})`,
          );
        } else {
          chordOwner.set(chord, entry.actionId);
        }
      }
    }
  }
  return conflicts;
}

describe("Keymap preset zero-conflict invariant", () => {
  it("has zero overlapping bindings across all 256 context-key combinations in Charles and Proxyman presets", () => {
    expect(checkPresetConflicts("charles", CHARLES_KEYMAP)).toEqual([]);
    expect(checkPresetConflicts("proxyman", PROXYMAN_KEYMAP)).toEqual([]);
  });
});
