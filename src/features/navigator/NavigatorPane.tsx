import React from "react";
import { useSessionStore } from "../../platform/sessionStore";
import { FilterBar } from "./FilterBar";
import styles from "./navigator.module.css";
import { SequenceTable } from "./SequenceTable";
import { StructureTree } from "./StructureTree";

export interface NavigatorPaneProps {
  forceMode?: "structure" | "sequence";
  hideFilterBar?: boolean;
}

export const NavigatorPane: React.FC<NavigatorPaneProps> = ({
  forceMode,
  hideFilterBar = false,
}) => {
  const viewMode = useSessionStore((s) => s.viewMode);
  const mode = forceMode ?? viewMode;

  return (
    <section
      className={styles.pane}
      aria-label={mode === "structure" ? "Structure view" : "Sequence view"}
    >
      <div className={styles.body}>
        {mode === "structure" ? <StructureTree /> : <SequenceTable />}
      </div>
      {!hideFilterBar ? <FilterBar /> : null}
    </section>
  );
};
