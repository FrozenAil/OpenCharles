import clsx from "clsx";
import React from "react";
import styles from "./primitives.module.css";

export interface KbdProps {
  children: React.ReactNode;
  className?: string;
}

export const Kbd: React.FC<KbdProps> = ({ children, className }) => (
  <kbd className={clsx(styles.kbd, className)}>{children}</kbd>
);
