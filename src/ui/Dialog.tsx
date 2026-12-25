import React, { useEffect, useRef } from "react";
import { IconClose } from "./icons";
import { IconButton } from "./IconButton";
import styles from "./primitives.module.css";

export interface DialogProps {
  open: boolean;
  title: string;
  width?: number;
  height?: number | string;
  onClose: () => void;
  footer?: React.ReactNode;
  children: React.ReactNode;
}

export const Dialog: React.FC<DialogProps> = ({
  open,
  title,
  width = 720,
  height,
  onClose,
  footer,
  children,
}) => {
  const prevFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) {
      return;
    }
    prevFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
      prevFocusRef.current?.focus();
    };
  }, [open, onClose]);

  if (!open) {
    return null;
  }

  return (
    <div className={styles.dialogLayer} role="dialog" aria-modal="false" aria-label={title}>
      <div className={styles.dialogSurface} style={{ width, height }}>
        <div className={styles.dialogHeader}>
          <h2 className={styles.dialogTitle}>{title}</h2>
          <IconButton aria-label="Close dialog" onClick={onClose}>
            <IconClose size={14} />
          </IconButton>
        </div>
        <div className={styles.dialogBody}>{children}</div>
        {footer ? <div className={styles.dialogFooter}>{footer}</div> : null}
      </div>
    </div>
  );
};
