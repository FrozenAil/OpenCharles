import clsx from "clsx";
import React from "react";
import styles from "./primitives.module.css";

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  compact?: boolean;
}

export const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ compact = false, className, ...props }, ref) => (
    <input
      ref={ref}
      className={clsx(styles.input, compact && styles.inputCompact, className)}
      {...props}
    />
  ),
);
Input.displayName = "Input";
