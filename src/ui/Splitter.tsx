import React from "react";
import { Group, Panel, Separator } from "react-resizable-panels";
import styles from "./primitives.module.css";

export { Group as SplitterGroup, Panel as SplitterPanel };

export interface SplitterHandleProps {
  orientation: "horizontal" | "vertical";
}

export const SplitterHandle: React.FC<SplitterHandleProps> = ({ orientation }) => (
  <Separator
    className={orientation === "horizontal" ? styles.splitterHandleH : styles.splitterHandleV}
  />
);
