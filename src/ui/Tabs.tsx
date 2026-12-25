import clsx from "clsx";
import React from "react";
import styles from "./primitives.module.css";

export interface TabItem<T extends string> {
  id: T;
  label: string;
  badge?: string;
  isAi?: boolean;
}

export interface TabsProps<T extends string> {
  items: ReadonlyArray<TabItem<T>>;
  activeId: T;
  onSelect: (id: T) => void;
  className?: string;
}

export function Tabs<T extends string>({
  items,
  activeId,
  onSelect,
  className,
}: TabsProps<T>): React.ReactElement {
  return (
    <div className={clsx(styles.tabsBar, className)} role="tablist">
      {items.map((item) => {
        const active = item.id === activeId;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={active}
            className={clsx(
              styles.tabBtn,
              active && styles.tabBtnActive,
              item.isAi && styles.tabBtnAi,
              active && item.isAi && styles.tabBtnAiActive,
            )}
            onClick={() => onSelect(item.id)}
          >
            <span>{item.label}</span>
            {item.badge ? <span className={styles.tabBadge}>{item.badge}</span> : null}
          </button>
        );
      })}
    </div>
  );
}
