import React, { useEffect } from "react";
import { IconClose } from "./icons";
import { IconButton } from "./IconButton";
import styles from "./primitives.module.css";

export interface DrawerProps {
  open: boolean;
  title: string;
  width?: number;
  onClose: () => void;
  footer?: React.ReactNode;
  children: React.ReactNode;
}

export const Drawer: React.FC<DrawerProps> = ({
  open,
  title,
  width = 680,
  onClose,
  footer,
  children,
}) => {
  useEffect(() => {
    if (!open) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [open, onClose]);

  if (!open) {
    return null;
  }

  return (
    <aside
      className={styles.drawerLayer}
      style={{ width: `min(${width}px, calc(100vw - 24px))` }}
      aria-label={title}
    >
      <div className={styles.dialogHeader}>
        <h2 className={styles.dialogTitle}>{title}</h2>
        <IconButton aria-label="Close drawer" onClick={onClose}>
          <IconClose size={14} />
        </IconButton>
      </div>
      <div className={styles.dialogBody}>{children}</div>
      {footer ? <div className={styles.dialogFooter}>{footer}</div> : null}
    </aside>
  );
};
