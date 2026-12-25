import clsx from "clsx";
import React from "react";
import styles from "./primitives.module.css";

export type ChipTone = "neutral" | "accent" | "ai" | "warn" | "ok" | "error" | "mitm";

export interface ChipProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  tone?: ChipTone;
  active?: boolean;
}

export const Chip: React.FC<ChipProps> = ({
  tone = "neutral",
  active = false,
  className,
  type = "button",
  ...props
}) => (
  <button
    type={type}
    className={clsx(
      styles.chip,
      tone === "accent" && styles.chipAccent,
      tone === "ai" && styles.chipAi,
      tone === "warn" && styles.chipWarn,
      tone === "ok" && styles.chipOk,
      tone === "error" && styles.chipError,
      tone === "mitm" && styles.chipMitm,
      active && styles.chipActiveOutline,
      className,
    )}
    {...props}
  />
);
