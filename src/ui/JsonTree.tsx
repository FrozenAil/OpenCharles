import { useVirtualizer } from "@tanstack/react-virtual";
import React, { useEffect, useRef, useState } from "react";
import { buildJsonTreeAsync, type JsonTreeFlatNode } from "../platform/payloadClient";
import { copyText } from "../platform/ipc";
import { Button } from "./Button";
import { IconChevronDown, IconChevronRight } from "./icons";
import { Input } from "./Input";
import styles from "./viewers.module.css";

export interface JsonTreeProps {
  jsonText: string;
  onCopied?: (msg: string) => void;
  searchPlaceholder?: string;
  collapseAllLabel?: string;
  formatNodesCount?: (count: number) => string;
  formatInvalidError?: (err: string) => string;
}

export const JsonTree: React.FC<JsonTreeProps> = ({
  jsonText,
  onCopied,
  searchPlaceholder,
  collapseAllLabel,
  formatNodesCount,
  formatInvalidError,
}) => {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [expanded, setExpanded] = useState<string[]>(["$"]);
  const [search, setSearch] = useState("");
  const [nodes, setNodes] = useState<JsonTreeFlatNode[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    buildJsonTreeAsync(jsonText, expanded, search)
      .then((built) => {
        if (active) {
          setNodes(built);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err instanceof Error ? err.message : String(err));
          setNodes([]);
        }
      });
    return () => {
      active = false;
    };
  }, [jsonText, expanded, search]);

  const virtualizer = useVirtualizer({
    count: nodes.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 22,
    overscan: 20,
  });

  const toggleNode = (path: string): void => {
    setExpanded((prev) => (prev.includes(path) ? prev.filter((p) => p !== path) : [...prev, path]));
  };

  if (error) {
    return (
      <div className={styles.jsonTreeRoot} style={{ padding: 12 }}>
        <span className={styles.jsonMeta}>
          {formatInvalidError ? formatInvalidError(error) : `Invalid JSON for tree view: ${error}`}
        </span>
      </div>
    );
  }

  return (
    <div className={styles.jsonTreeRoot}>
      <div className={styles.jsonTreeToolbar}>
        <Input
          compact
          placeholder={searchPlaceholder ?? "Search keys or values…"}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ flex: 1 }}
        />
        <Button size="small" onClick={() => setExpanded(["$"])}>
          {collapseAllLabel ?? "Collapse All"}
        </Button>
        <span
          className="tabular"
          style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}
        >
          {formatNodesCount ? formatNodesCount(nodes.length) : `${nodes.length} nodes`}
        </span>
      </div>
      <div ref={scrollRef} className={styles.jsonTreeScroll}>
        <div
          style={{
            height: `${virtualizer.getTotalSize()}px`,
            width: "100%",
            position: "relative",
          }}
        >
          {virtualizer.getVirtualItems().map((item) => {
            const node = nodes[item.index];
            if (!node) {
              return null;
            }
            const valueClass =
              node.kind === "string"
                ? styles.jsonStr
                : node.kind === "number"
                  ? styles.jsonNum
                  : node.kind === "boolean"
                    ? styles.jsonBool
                    : node.kind === "null"
                      ? styles.jsonNull
                      : styles.jsonMeta;
            return (
              <div
                key={node.path}
                className={styles.jsonRow}
                style={{
                  transform: `translateY(${item.start}px)`,
                  paddingLeft: `${8 + node.depth * 14}px`,
                }}
                onClick={() => {
                  if (node.expandable) {
                    toggleNode(node.path);
                  }
                }}
                onContextMenu={(e) => {
                  e.preventDefault();
                  void copyText(node.rawValueJson).then(() => {
                    onCopied?.(`Copied value at ${node.path}`);
                  });
                }}
                title={`${node.path} (right-click to copy value)`}
              >
                <span style={{ width: 14, display: "inline-flex", justifyContent: "center" }}>
                  {node.expandable ? (
                    node.expanded ? (
                      <IconChevronDown size={11} />
                    ) : (
                      <IconChevronRight size={11} />
                    )
                  ) : null}
                </span>
                <span className={styles.jsonKey}>{node.keyLabel}:</span>
                <span className={valueClass}>{node.valuePreview}</span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
