import { useVirtualizer } from "@tanstack/react-virtual";
import clsx from "clsx";
import React, { useMemo, useRef, useState } from "react";
import { executeAction } from "../../platform/actions";
import { setContextKey } from "../../platform/context";
import { copyText, ipc } from "../../platform/ipc";
import { formatBytes } from "../../platform/formatters";
import type { FlowRow, HostTreeNodeView } from "../../platform/ochvDecoder";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import {
  IconChevronDown,
  IconChevronRight,
  IconFolder,
  IconLock,
  IconSparkle,
  IconStar,
  IconUnlock,
} from "../../ui/icons";
import { Menu, type MenuEntry } from "../../ui/Menu";
import { EmptyCaptureGuide } from "./EmptyCaptureGuide";
import styles from "./navigator.module.css";

type TreeItem =
  | { kind: "section"; id: string; label: string; count?: number }
  | { kind: "host"; id: string; node: HostTreeNodeView; depth: number }
  | { kind: "other-toggle"; id: string; count: number; expanded: boolean }
  | { kind: "flow"; id: string; row: FlowRow; depth: number };

export const StructureTree: React.FC = () => {
  const { t } = useI18n();
  const snapshot = useSessionStore((s) => s.snapshot);
  const compact = useSessionStore((s) => s.compact);
  const selectedFlowId = useSessionStore((s) => s.selectedFlowId);
  const structureHostFilter = useSessionStore((s) => s.structureHostFilter);
  const layoutMode = useSessionStore((s) => s.layoutMode);
  const selectFlow = useSessionStore((s) => s.selectFlow);
  const setStructureHostFilter = useSessionStore((s) => s.setStructureHostFilter);
  const toggleFocusHost = useSessionStore((s) => s.toggleFocusHost);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);
  const showToast = useSessionStore((s) => s.showToast);

  const [expandedHosts, setExpandedHosts] = useState<string[]>([]);
  const [otherExpanded, setOtherExpanded] = useState(false);
  const [menuState, setMenuState] = useState<{
    open: boolean;
    x: number;
    y: number;
    host: string;
    focused: boolean;
  }>({
    open: false,
    x: 0,
    y: 0,
    host: "",
    focused: false,
  });

  const scrollRef = useRef<HTMLDivElement>(null);

  const items = useMemo<TreeItem[]>(() => {
    const out: TreeItem[] = [];
    const focused = snapshot.hostTree.filter((n) => n.focused);
    const others = snapshot.hostTree.filter((n) => !n.focused);

    if (focused.length > 0) {
      out.push({
        kind: "section",
        id: "sec-focused",
        label: t.navigator.focusedHosts,
        count: focused.length,
      });
      for (const node of focused) {
        const key = `${node.scheme}://${node.host}:${node.port}`;
        out.push({ kind: "host", id: `h:${key}`, node, depth: 0 });
        if (expandedHosts.includes(key) && layoutMode !== "three-pane") {
          for (const row of snapshot.rows) {
            if (row.host.toLowerCase() === node.host.toLowerCase() && row.port === node.port) {
              out.push({ kind: "flow", id: `f:${row.id}`, row, depth: 1 });
            }
          }
        }
      }
      if (snapshot.otherHostsCount > 0 || others.length > 0) {
        out.push({
          kind: "other-toggle",
          id: "other-hosts-bucket",
          count: snapshot.otherHostsCount,
          expanded: otherExpanded,
        });
        if (otherExpanded) {
          for (const node of others) {
            const key = `${node.scheme}://${node.host}:${node.port}`;
            out.push({ kind: "host", id: `oh:${key}`, node, depth: 1 });
          }
        }
      }
    } else {
      out.push({
        kind: "section",
        id: "sec-all",
        label: t.navigator.allHosts,
        count: snapshot.hostTree.length,
      });
      for (const node of snapshot.hostTree) {
        const key = `${node.scheme}://${node.host}:${node.port}`;
        out.push({ kind: "host", id: `h:${key}`, node, depth: 0 });
        if (expandedHosts.includes(key) && layoutMode !== "three-pane") {
          for (const row of snapshot.rows) {
            if (row.host.toLowerCase() === node.host.toLowerCase() && row.port === node.port) {
              out.push({ kind: "flow", id: `f:${row.id}`, row, depth: 1 });
            }
          }
        }
      }
    }
    return out;
  }, [
    snapshot.hostTree,
    snapshot.otherHostsCount,
    snapshot.rows,
    expandedHosts,
    otherExpanded,
    layoutMode,
    t.navigator.allHosts,
    t.navigator.focusedHosts,
  ]);

  const rowHeight = compact ? 22 : 24;
  const virtualizer = useVirtualizer({
    count: items.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan: 20,
  });

  const toggleHostExpand = (key: string): void => {
    setExpandedHosts((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key],
    );
  };

  const menuItems: MenuEntry[] = [
    {
      id: "focus",
      label: menuState.focused ? t.navigator.ctxUnfocusHost : t.navigator.ctxFocusHost,
      onSelect: () => {
        void toggleFocusHost(menuState.host);
      },
    },
    {
      id: "ssl-on",
      label: t.navigator.ctxEnableSsl,
      onSelect: () => {
        void ipc.sslProxyingQuickToggleHost(menuState.host, null, true).then(async () => {
          await refreshHostMetadata();
          showToast(t.toasts.sslEnabledHost(menuState.host));
        });
      },
    },
    {
      id: "ssl-off",
      label: t.navigator.ctxDisableSsl,
      onSelect: () => {
        void ipc.sslProxyingQuickToggleHost(menuState.host, null, false).then(async () => {
          await refreshHostMetadata();
          showToast(t.toasts.sslDisabledHost(menuState.host));
        });
      },
    },
    { id: "sep-1", separator: true },
    {
      id: "map-local",
      label: t.navigator.ctxMapLocal,
      onSelect: () => executeAction("tools.mapLocal"),
    },
    {
      id: "map-remote",
      label: t.navigator.ctxMapRemote,
      onSelect: () => executeAction("tools.mapRemote"),
    },
    {
      id: "copy-host",
      label: t.navigator.ctxCopyHost,
      onSelect: () => {
        void copyText(menuState.host).then(() => showToast(t.toasts.copied(menuState.host)));
      },
    },
  ];

  if (snapshot.totalFlows === 0) {
    return (
      <div className={styles.scrollArea} data-testid="structure-tree">
        <EmptyCaptureGuide />
      </div>
    );
  }

  return (
    <div
      ref={scrollRef}
      className={styles.scrollArea}
      tabIndex={0}
      onFocus={() => setContextKey("navigatorFocus", true)}
      onBlur={() => setContextKey("navigatorFocus", false)}
      data-testid="structure-tree"
    >
      <div
        style={{
          height: `${virtualizer.getTotalSize()}px`,
          width: "100%",
          position: "relative",
        }}
      >
        {virtualizer.getVirtualItems().map((vItem) => {
          const item = items[vItem.index];
          if (!item) {
            return null;
          }
          if (item.kind === "section") {
            return (
              <div
                key={item.id}
                className={clsx(styles.treeRow, styles.treeSection)}
                style={{ transform: `translateY(${vItem.start}px)` }}
              >
                <span>{item.label}</span>
                {item.count !== undefined ? (
                  <span className={styles.treeCount}>{item.count}</span>
                ) : null}
              </div>
            );
          }
          if (item.kind === "other-toggle") {
            return (
              <div
                key={item.id}
                className={styles.treeRow}
                style={{ transform: `translateY(${vItem.start}px)` }}
                onClick={() => setOtherExpanded((p) => !p)}
                data-testid="other-hosts-bucket"
              >
                {item.expanded ? <IconChevronDown size={12} /> : <IconChevronRight size={12} />}
                <IconFolder size={12} />
                <span>{t.navigator.otherHosts}</span>
                <span className={styles.treeCount}>
                  {t.navigator.flowsSuffix(item.count.toLocaleString())}
                </span>
              </div>
            );
          }
          if (item.kind === "host") {
            const key = `${item.node.scheme}://${item.node.host}:${item.node.port}`;
            const expanded = expandedHosts.includes(key);
            const selected = structureHostFilter === item.node.host;
            return (
              <div
                key={item.id}
                className={clsx(styles.treeRow, selected && styles.treeRowSelected)}
                style={{
                  transform: `translateY(${vItem.start}px)`,
                  paddingLeft: `${10 + item.depth * 14}px`,
                }}
                onClick={() => {
                  if (layoutMode === "three-pane") {
                    setStructureHostFilter(selected ? null : item.node.host);
                  } else {
                    toggleHostExpand(key);
                  }
                }}
                onContextMenu={(e) => {
                  e.preventDefault();
                  setMenuState({
                    open: true,
                    x: e.clientX,
                    y: e.clientY,
                    host: item.node.host,
                    focused: item.node.focused,
                  });
                }}
              >
                {layoutMode !== "three-pane" ? (
                  expanded ? (
                    <IconChevronDown size={11} />
                  ) : (
                    <IconChevronRight size={11} />
                  )
                ) : null}
                {item.node.focused ? (
                  <span className={styles.starActive} style={{ display: "inline-flex" }}>
                    <IconStar size={11} />
                  </span>
                ) : item.node.scheme === "https" ? (
                  <IconLock size={11} />
                ) : (
                  <IconUnlock size={11} />
                )}
                <span className="mono">{item.node.host}</span>
                {item.node.port !== 443 && item.node.port !== 80 ? (
                  <span style={{ color: "var(--och-text-faint)" }}>:{item.node.port}</span>
                ) : null}
                {item.node.errorCount > 0 ? (
                  <span className={styles.treeErr}>
                    {t.navigator.errSuffix(item.node.errorCount)}
                  </span>
                ) : null}
                <span className={styles.treeCount}>
                  {item.node.flowCount.toLocaleString()} · {formatBytes(item.node.totalBytes)}
                </span>
              </div>
            );
          }
          const r = item.row;
          return (
            <div
              key={item.id}
              className={clsx(styles.treeRow, selectedFlowId === r.id && styles.treeRowSelected)}
              style={{
                transform: `translateY(${vItem.start}px)`,
                paddingLeft: `${10 + item.depth * 18}px`,
              }}
              onClick={() => selectFlow(r)}
            >
              <span className={styles.methodPost}>{r.method}</span>
              <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                {r.path}
              </span>
              {r.isAi ? (
                <span className={styles.badgeAi}>
                  <IconSparkle size={9} /> AI
                </span>
              ) : null}
              <span className={clsx(styles.treeCount, "tabular")}>{r.status ?? "—"}</span>
            </div>
          );
        })}
      </div>
      <Menu
        open={menuState.open}
        x={menuState.x}
        y={menuState.y}
        items={menuItems}
        onClose={() => setMenuState((s) => ({ ...s, open: false }))}
      />
    </div>
  );
};
