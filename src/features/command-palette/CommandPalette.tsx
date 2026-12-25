import clsx from "clsx";
import React, { useEffect, useMemo, useRef, useState } from "react";
import { executeAction, listActions } from "../../platform/actions";
import { formatShortcutForDisplay } from "../../platform/keymap";
import { useSessionStore } from "../../platform/sessionStore";
import { Dialog } from "../../ui/Dialog";
import { Kbd } from "../../ui/Kbd";
import styles from "./commandPalette.module.css";

interface PaletteItem {
  id: string;
  group: "Actions" | "Hosts";
  title: string;
  shortcut: string | null;
  isToggle?: boolean;
  checked?: boolean;
  run: () => void;
}

export const CommandPalette: React.FC = () => {
  const activeModal = useSessionStore((s) => s.activeModal);
  const keymapPreset = useSessionStore((s) => s.keymapPreset);
  const hostTree = useSessionStore((s) => s.snapshot.hostTree);
  const closeModal = useSessionStore((s) => s.closeModal);
  const toggleFocusHost = useSessionStore((s) => s.toggleFocusHost);

  const open = activeModal === "command-palette";
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const handleClose = (): void => {
    setQuery("");
    setActiveIdx(0);
    closeModal();
  };

  useEffect(() => {
    if (!open) {
      return;
    }
    const id = window.setTimeout(() => inputRef.current?.focus(), 0);
    return () => window.clearTimeout(id);
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    const q = query.trim().toLowerCase();
    const actionItems: PaletteItem[] = listActions()
      .filter((a) => !q || a.title.toLowerCase().includes(q) || a.id.toLowerCase().includes(q))
      .map((a) => ({
        id: `a:${a.id}`,
        group: "Actions",
        title: a.title,
        shortcut: formatShortcutForDisplay(a.id, keymapPreset),
        isToggle: a.isToggle,
        checked: a.getChecked?.(),
        run: () => {
          executeAction(a.id);
          if (!a.isToggle) {
            closeModal();
          }
        },
      }));
    const hostItems: PaletteItem[] = hostTree
      .filter((h) => !q || h.host.toLowerCase().includes(q))
      .slice(0, 20)
      .map((h) => ({
        id: `h:${h.host}:${h.port}`,
        group: "Hosts",
        title: `Focus Host: ${h.host} (${h.flowCount})`,
        shortcut: null,
        isToggle: true,
        checked: h.focused,
        run: () => {
          void toggleFocusHost(h.host);
          closeModal();
        },
      }));
    return [...actionItems, ...hostItems];
  }, [query, keymapPreset, hostTree, closeModal, toggleFocusHost]);

  const clampedIdx = Math.min(activeIdx, Math.max(0, items.length - 1));

  return (
    <Dialog open={open} title="Command Palette" width={580} onClose={handleClose}>
      <div style={{ margin: "-14px" }} data-testid="command-palette">
        <div className={styles.searchRow}>
          <input
            ref={inputRef}
            className={styles.searchInput}
            placeholder="Search actions, tools, keymaps, or hosts…"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIdx(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIdx((i) => Math.min(items.length - 1, i + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIdx((i) => Math.max(0, i - 1));
              } else if (e.key === "Enter") {
                e.preventDefault();
                items[clampedIdx]?.run();
              }
            }}
            data-testid="command-palette-input"
          />
        </div>
        <div className={styles.list}>
          {items.map((item, idx) => (
            <React.Fragment key={item.id}>
              {idx === 0 || items[idx - 1]?.group !== item.group ? (
                <div className={styles.groupLabel}>{item.group}</div>
              ) : null}
              <button
                type="button"
                className={clsx(styles.item, idx === clampedIdx && styles.itemActive)}
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={() => item.run()}
              >
                <span>{item.title}</span>
                <span className={styles.meta}>
                  {item.isToggle ? (
                    <span className={clsx(styles.toggleState, item.checked && styles.toggleOn)}>
                      {item.checked ? "ON" : "OFF"}
                    </span>
                  ) : null}
                  {item.shortcut ? <Kbd>{item.shortcut}</Kbd> : null}
                </span>
              </button>
            </React.Fragment>
          ))}
        </div>
      </div>
    </Dialog>
  );
};
