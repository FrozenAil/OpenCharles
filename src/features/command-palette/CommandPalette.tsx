import clsx from "clsx";
import React, { useEffect, useMemo, useRef, useState } from "react";
import { executeAction, listActions } from "../../platform/actions";
import { translateActionCategory, translateActionTitle } from "../../platform/i18n";
import { formatShortcutForDisplay } from "../../platform/keymap";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Dialog } from "../../ui/Dialog";
import { Kbd } from "../../ui/Kbd";
import styles from "./commandPalette.module.css";

interface PaletteItem {
  id: string;
  groupKey: "actions" | "hosts";
  groupLabel: string;
  title: string;
  shortcut: string | null;
  isToggle?: boolean;
  checked?: boolean;
  run: () => void;
}

export const CommandPalette: React.FC = () => {
  const { locale, t } = useI18n();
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
      .map((a) => ({
        action: a,
        displayTitle: translateActionTitle(a.id, a.title, locale),
        zhTitle: translateActionTitle(a.id, a.title, "zh-CN"),
        displayCategory: translateActionCategory(a.category, locale),
      }))
      .filter(
        ({ action, displayTitle, zhTitle, displayCategory }) =>
          !q ||
          displayTitle.toLowerCase().includes(q) ||
          zhTitle.toLowerCase().includes(q) ||
          action.title.toLowerCase().includes(q) ||
          displayCategory.toLowerCase().includes(q) ||
          action.id.toLowerCase().includes(q),
      )
      .map(({ action, displayTitle }) => ({
        id: `a:${action.id}`,
        groupKey: "actions",
        groupLabel: t.palette.groupActions,
        title: displayTitle,
        shortcut: formatShortcutForDisplay(action.id, keymapPreset),
        isToggle: action.isToggle,
        checked: action.getChecked?.(),
        run: () => {
          executeAction(action.id);
          if (!action.isToggle) {
            closeModal();
          }
        },
      }));
    const hostItems: PaletteItem[] = hostTree
      .filter((h) => !q || h.host.toLowerCase().includes(q))
      .slice(0, 20)
      .map((h) => ({
        id: `h:${h.host}:${h.port}`,
        groupKey: "hosts",
        groupLabel: t.palette.groupHosts,
        title: t.palette.focusHost(h.host, h.flowCount),
        shortcut: null,
        isToggle: true,
        checked: h.focused,
        run: () => {
          void toggleFocusHost(h.host);
          closeModal();
        },
      }));
    return [...actionItems, ...hostItems];
  }, [query, keymapPreset, hostTree, closeModal, toggleFocusHost, locale, t.palette]);

  const clampedIdx = Math.min(activeIdx, Math.max(0, items.length - 1));

  return (
    <Dialog open={open} title={t.palette.title} width={580} onClose={handleClose}>
      <div style={{ margin: "-14px" }} data-testid="command-palette">
        <div className={styles.searchRow}>
          <input
            ref={inputRef}
            className={styles.searchInput}
            placeholder={t.palette.placeholder}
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
              {idx === 0 || items[idx - 1]?.groupKey !== item.groupKey ? (
                <div className={styles.groupLabel}>{item.groupLabel}</div>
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
                      {item.checked ? t.common.on : t.common.off}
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
