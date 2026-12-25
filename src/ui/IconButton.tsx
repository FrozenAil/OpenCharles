import clsx from "clsx";
import React from "react";
import styles from "./primitives.module.css";

export interface IconButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  "aria-label": string;
  active?: boolean;
}

export const IconButton = React.forwardRef<HTMLButtonElement, IconButtonProps>(
  ({ active = false, className, title, type = "button", ...props }, ref) => (
    <button
      ref={ref}
      type={type}
      title={title ?? props["aria-label"]}
      className={clsx(styles.iconBtn, active && styles.iconBtnActive, className)}
      {...props}
    />
  ),
);
IconButton.displayName = "IconButton";
