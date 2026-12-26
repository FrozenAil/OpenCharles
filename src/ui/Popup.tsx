import React, { useEffect, useRef } from "react";
import styles from "./primitives.module.css";

export interface PopupProps {
  open: boolean;
  top: number;
  right?: number;
  left?: number;
  width?: number;
  onClose: () => void;
  children: React.ReactNode;
}

export const Popup: React.FC<PopupProps> = ({
  open,
  top,
  right,
  left,
  width = 300,
  onClose,
  children,
}) => {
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

  return (
    <div
      ref={ref}
      className={styles.popupSurface}
      style={{ top, right, left, width }}
      data-tauri-drag-region="false"
    >
      {children}
    </div>
  );
};
