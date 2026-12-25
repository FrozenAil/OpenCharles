import React, { useEffect, useRef } from "react";
import styles from "./primitives.module.css";

export interface MenuEntry {
  id: string;
  label?: string;
  shortcut?: string;
  disabled?: boolean;
  separator?: boolean;
  onSelect?: () => void;
}

export interface MenuProps {
  open: boolean;
  x: number;
  y: number;
  items: ReadonlyArray<MenuEntry>;
  onClose: () => void;
}

export const Menu: React.FC<MenuProps> = ({ open, x, y, items, onClose }) => {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) {
      return;
    }
    const onMouseDown = (event: MouseEvent): void => {
      if (ref.current && !ref.current.contains(event.target as Node)) {
        onClose();
      }
    };
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("mousedown", onMouseDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open, onClose]);

  if (!open) {
    return null;
  }

  const clampedLeft = Math.min(x, Math.max(8, window.innerWidth - 220));
  const clampedTop = Math.min(y, Math.max(8, window.innerHeight - items.length * 30 - 16));

  return (
    <div
      ref={ref}
      className={styles.menuSurface}
      style={{ left: clampedLeft, top: clampedTop }}
      role="menu"
    >
      {items.map((item) =>
        item.separator ? (
          <div key={item.id} className={styles.menuSep} role="separator" />
        ) : (
          <button
            key={item.id}
            type="button"
            role="menuitem"
            disabled={item.disabled}
            className={styles.menuItem}
            onClick={() => {
              item.onSelect?.();
              onClose();
            }}
          >
            <span>{item.label}</span>
            {item.shortcut ? <span className="mono">{item.shortcut}</span> : null}
          </button>
        ),
      )}
    </div>
  );
};
