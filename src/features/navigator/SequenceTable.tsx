import { useVirtualizer } from "@tanstack/react-virtual";
import clsx from "clsx";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { SortFieldDto } from "../../bindings";
import { executeAction } from "../../platform/actions";
import { setContextKey } from "../../platform/context";
import { classifyStatus, formatBytes, formatDurationMs } from "../../platform/formatters";
import type { FlowRow } from "../../platform/ochvDecoder";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { IconArrowDown, IconLock, IconSparkle, IconUnlock } from "../../ui/icons";
import { Menu, type MenuEntry } from "../../ui/Menu";
import { EmptyCaptureGuide } from "./EmptyCaptureGuide";
import styles from "./navigator.module.css";

interface ColumnDef {
  id: string;
  label: string;
  width: number;
  sortField?: SortFieldDto;
}

const DEFAULT_COLUMNS: ColumnDef[] = [
  { id: "id", label: "#", width: 44, sortField: "id" },
  { id: "method", label: "Method", width: 58 },
  { id: "status", label: "Status", width: 52, sortField: "status" },
  { id: "host", label: "Host", width: 145, sortField: "host" },
  { id: "path", label: "Path", width: 170 },
  { id: "process", label: "Process", width: 104 },
  { id: "proto", label: "Proto / AI", width: 96 },
  { id: "size", label: "Size", width: 66, sortField: "size" },
  { id: "time", label: "Time", width: 66, sortField: "duration" },
];

const COL_WIDTH_STORAGE_KEY = "och.seqColWidths.v3";

function formatShortRuleBadge(badge: string): string {
  const lower = badge.toLowerCase();
  if (lower.includes("breakpoint")) return "BP";
  if (lower.includes("script")) return "SC";
  if (lower.includes("rewrite")) return "RW";
  if (lower.includes("remote")) return "MR";
  if (lower.includes("local") || lower.includes("mock")) return "ML";
  return badge.slice(0, 4);
}

function loadColumnWidths(): Record<string, number> {
  try {
    const raw = localStorage.getItem(COL_WIDTH_STORAGE_KEY);
    if (raw) {
      return JSON.parse(raw) as Record<string, number>;
    }
  } catch {
    // ignore
  }
  const defaults: Record<string, number> = {};
  for (const col of DEFAULT_COLUMNS) {
    defaults[col.id] = col.width;
  }
  return defaults;
}

interface SequenceRowViewProps {
  row: FlowRow;
  top: number;
  selected: boolean;
  isBaseline: boolean;
  widths: Record<string, number>;
  totalWidth: number;
  mitmTitle: string;
  tunnelTitle: string;
  throttledTitle: string;
  onSelect: (row: FlowRow) => void;
  onContextMenu: (e: React.MouseEvent, row: FlowRow) => void;
}

const SequenceRowView = React.memo<SequenceRowViewProps>(
  ({
    row,
    top,
    selected,
    isBaseline,
    widths,
    totalWidth,
    mitmTitle,
    tunnelTitle,
    throttledTitle,
    onSelect,
    onContextMenu,
  }) => {
    const statusBucket = classifyStatus(row.status);
    const methodClass =
      row.method === "GET" || row.method === "HEAD"
        ? styles.methodGet
        : row.method === "DELETE"
          ? styles.methodDelete
          : row.method === "POST" || row.method === "PUT" || row.method === "PATCH"
            ? styles.methodPost
            : styles.methodOther;
    const statusClass =
      statusBucket === "2xx"
        ? styles.status2xx
        : statusBucket === "3xx"
          ? styles.status3xx
          : statusBucket === "4xx"
            ? styles.status4xx
            : statusBucket === "5xx" || row.state === "failed"
              ? styles.status5xx
              : undefined;

    return (
      <div
        className={clsx(styles.row, selected && styles.rowSelected)}
        style={{ transform: `translateY(${top}px)`, width: totalWidth }}
        onClick={() => onSelect(row)}
        onContextMenu={(e) => onContextMenu(e, row)}
        data-testid="sequence-row"
        data-flow-id={row.id}
      >
        <div className={clsx(styles.cell, "tabular mono")} style={{ width: widths.id }}>
          {row.id}
          {isBaseline ? (
            <span className={styles.badgeBaseline} data-testid="diff-baseline-badge">
              BASE
            </span>
          ) : null}
        </div>
        <div className={clsx(styles.cell, methodClass)} style={{ width: widths.method }}>
          {row.method}
        </div>
        <div
          className={clsx(styles.cell, "tabular mono", statusClass)}
          style={{ width: widths.status }}
        >
          {row.state === "paused"
            ? "PAUSE"
            : (row.status ??
              (row.state === "tunneled"
                ? "TUN"
                : row.state === "blocked"
                  ? "BLK"
                  : row.state === "failed"
                    ? "ERR"
                    : "…"))}
        </div>
        <div className={clsx(styles.cell, "mono")} style={{ width: widths.host }} title={row.host}>
          {row.host}
        </div>
        <div className={clsx(styles.cell, "mono")} style={{ width: widths.path }} title={row.path}>
          {row.path}
        </div>
        <div
          className={clsx(styles.cell, "mono")}
          style={{ width: widths.process ?? 112 }}
          title={row.processName ?? undefined}
        >
          {row.processName ? (
            <span className={styles.badgeProcess} data-testid="process-badge">
              {row.processName}
            </span>
          ) : (
            <span style={{ color: "var(--och-text-faint)" }}>—</span>
          )}
        </div>
        <div className={styles.cell} style={{ width: widths.proto }}>
          {row.state === "paused" ? (
            <span className={styles.badgePaused} data-testid="paused-badge">
              PAUSED
            </span>
          ) : row.isGrpc ? (
            <span className={styles.badgeGrpc} data-testid="grpc-badge">
              gRPC
            </span>
          ) : row.isWebSocket ? (
            <span className={styles.badgeWs} data-testid="ws-badge">
              WS
            </span>
          ) : row.isAi ? (
            <span className={styles.badgeAi}>
              <IconSparkle size={9} />
              AI
            </span>
          ) : row.ruleBadge ? (
            <span className={styles.badgeRule} title={row.ruleBadge}>
              {formatShortRuleBadge(row.ruleBadge)}
            </span>
          ) : row.mitm ? (
            <span className={styles.badgeMitm} title={mitmTitle}>
              <IconLock size={11} />
            </span>
          ) : (
            <span className={styles.badgeTunnel} title={tunnelTitle}>
              <IconUnlock size={11} />
            </span>
          )}
          {row.isThrottled ? (
            <span
              className={styles.badgeThrottled}
              title={throttledTitle}
              data-testid="throttled-badge"
            >
              THR
            </span>
          ) : null}
        </div>
        <div className={clsx(styles.cell, "tabular mono")} style={{ width: widths.size }}>
          {formatBytes(row.reqBytes + row.resBytes)}
        </div>
        <div className={clsx(styles.cell, "tabular mono")} style={{ width: widths.time }}>
          {formatDurationMs(row.durationMs)}
        </div>
      </div>
    );
  },
);
SequenceRowView.displayName = "SequenceRowView";

export const SequenceTable: React.FC = () => {
  const { t } = useI18n();
  const snapshot = useSessionStore((s) => s.snapshot);
  const compact = useSessionStore((s) => s.compact);
  const viewportQuery = useSessionStore((s) => s.viewportQuery);
  const selectedFlowId = useSessionStore((s) => s.selectedFlowId);
  const diffBaselineFlowId = useSessionStore((s) => s.diffBaselineFlowId);
  const setDiffBaseline = useSessionStore((s) => s.setDiffBaseline);
  const openFlowDiff = useSessionStore((s) => s.openFlowDiff);
  const ftsActive = useSessionStore((s) => s.ftsActive);
  const ftsMatchIds = useSessionStore((s) => s.ftsMatchIds);
  const liveTailEnabled = useSessionStore((s) => s.liveTailEnabled);
  const missedLiveCount = useSessionStore((s) => s.missedLiveCount);

  const selectFlow = useSessionStore((s) => s.selectFlow);
  const updateViewportQuery = useSessionStore((s) => s.updateViewportQuery);
  const setLiveTailEnabled = useSessionStore((s) => s.setLiveTailEnabled);
  const toggleFocusHost = useSessionStore((s) => s.toggleFocusHost);

  const [colWidths, setColWidths] = useState<Record<string, number>>(loadColumnWidths);
  const [menuState, setMenuState] = useState<{
    open: boolean;
    x: number;
    y: number;
    row: FlowRow | null;
  }>({
    open: false,
    x: 0,
    y: 0,
    row: null,
  });

  const scrollRef = useRef<HTMLDivElement>(null);
  const rafRef = useRef<number | null>(null);
  const rowHeight = compact ? 22 : 24;

  const totalWidth = useMemo(
    () => DEFAULT_COLUMNS.reduce((acc, c) => acc + (colWidths[c.id] ?? c.width), 0),
    [colWidths],
  );

  const ftsFilterSet = useMemo(
    () => (ftsActive && ftsMatchIds ? new Set(ftsMatchIds) : null),
    [ftsActive, ftsMatchIds],
  );

  const virtualCount = snapshot.matchedFlows;
  const virtualizer = useVirtualizer({
    count: virtualCount,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan: 24,
  });

  const virtualItems = virtualizer.getVirtualItems();

  // rAF-throttled sliding window sync with Rust L1 ring buffer
  useEffect(() => {
    if (virtualItems.length === 0 || virtualCount <= snapshot.rows.length) {
      return;
    }
    const first = virtualItems[0]?.index ?? 0;
    const last = virtualItems[virtualItems.length - 1]?.index ?? 0;
    const winStart = snapshot.offset;
    const winEnd = snapshot.offset + snapshot.rows.length;

    if (first < winStart + 25 || last > winEnd - 25) {
      const targetOffset = Math.max(0, Math.floor((first + last) / 2) - 80);
      if (targetOffset !== snapshot.offset) {
        if (rafRef.current !== null) {
          cancelAnimationFrame(rafRef.current);
        }
        rafRef.current = requestAnimationFrame(() => {
          void updateViewportQuery({ offset: targetOffset });
          rafRef.current = null;
        });
      }
    }
  }, [virtualItems, virtualCount, snapshot.offset, snapshot.rows.length, updateViewportQuery]);

  // Live tail auto-scroll
  useEffect(() => {
    const el = scrollRef.current;
    if (liveTailEnabled && el && virtualCount > 0) {
      el.scrollTop = el.scrollHeight;
    }
  }, [liveTailEnabled, virtualCount]);

  const onScroll = (): void => {
    const el = scrollRef.current;
    if (!el) {
      return;
    }
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 36;
    if (!nearBottom && liveTailEnabled) {
      setLiveTailEnabled(false);
    } else if (nearBottom && !liveTailEnabled && missedLiveCount > 0) {
      setLiveTailEnabled(true);
    }
  };

  const handleSort = (field: SortFieldDto | undefined): void => {
    if (!field) {
      return;
    }
    const nextOrder =
      viewportQuery.sortBy === field && viewportQuery.sortOrder === "asc" ? "desc" : "asc";
    void updateViewportQuery({ sortBy: field, sortOrder: nextOrder, offset: 0 });
  };

  const startResize = (colId: string, startX: number): void => {
    const initial = colWidths[colId] ?? 80;
    const onMove = (e: MouseEvent): void => {
      const next = Math.max(44, initial + (e.clientX - startX));
      setColWidths((prev) => {
        const updated = { ...prev, [colId]: next };
        try {
          localStorage.setItem(COL_WIDTH_STORAGE_KEY, JSON.stringify(updated));
        } catch {
          // ignore
        }
        return updated;
      });
    };
    const onUp = (): void => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const handleKeyDown = (e: React.KeyboardEvent): void => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") {
      return;
    }
    e.preventDefault();
    const curIdx = snapshot.rows.findIndex((r) => r.id === selectedFlowId);
    const nextIdx =
      e.key === "ArrowDown"
        ? Math.min(snapshot.rows.length - 1, curIdx + 1)
        : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
    const target = snapshot.rows[nextIdx];
    if (target) {
      selectFlow(target);
    }
  };

  const openContextMenu = useCallback(
    (e: React.MouseEvent, row: FlowRow) => {
      e.preventDefault();
      selectFlow(row);
      setMenuState({ open: true, x: e.clientX, y: e.clientY, row });
    },
    [selectFlow],
  );

  const menuItems: MenuEntry[] = menuState.row
    ? [
        {
          id: "repeat",
          label: t.navigator.ctxRepeat,
          onSelect: () => executeAction("flow.repeat"),
        },
        {
          id: "compose",
          label: t.navigator.ctxCompose,
          onSelect: () => executeAction("flow.compose"),
        },
        {
          id: "curl",
          label: t.navigator.ctxCopyCurl,
          onSelect: () => executeAction("flow.copyCurl"),
        },
        {
          id: "rcurl",
          label: t.navigator.ctxCopyRedactedCurl,
          onSelect: () => executeAction("flow.copyRedactedCurl"),
        },
        { id: "sep-diff", separator: true },
        {
          id: "diff-base",
          label: t.navigator.ctxSetDiffBaseline,
          onSelect: () => {
            if (menuState.row) {
              setDiffBaseline(menuState.row.id);
            }
          },
        },
        {
          id: "diff-compare",
          label:
            diffBaselineFlowId !== null && diffBaselineFlowId !== menuState.row.id
              ? t.navigator.ctxCompareWithBaseline(diffBaselineFlowId)
              : t.navigator.ctxCompareRequests,
          onSelect: () => {
            if (menuState.row) {
              openFlowDiff(menuState.row.id, diffBaselineFlowId);
            }
          },
        },
        { id: "sep", separator: true },
        {
          id: "focus",
          label: t.navigator.ctxToggleFocus(menuState.row.host),
          onSelect: () => {
            if (menuState.row) {
              void toggleFocusHost(menuState.row.host);
            }
          },
        },
      ]
    : [];

  const columnLabels: Record<string, string> = {
    id: t.navigator.colId,
    method: t.navigator.colMethod,
    status: t.navigator.colStatus,
    host: t.navigator.colHost,
    path: t.navigator.colPath,
    process: t.navigator.colProcess,
    proto: t.navigator.colProto,
    size: t.navigator.colSize,
    time: t.navigator.colTime,
  };

  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        width: "100%",
        minHeight: 0,
      }}
      tabIndex={0}
      onFocus={() => setContextKey("navigatorFocus", true)}
      onBlur={() => setContextKey("navigatorFocus", false)}
      onKeyDown={handleKeyDown}
    >
      <div className={styles.tableHeader}>
        {DEFAULT_COLUMNS.map((col) => {
          const isSorted = viewportQuery.sortBy === col.sortField;
          const arrow = isSorted ? (viewportQuery.sortOrder === "asc" ? " ▲" : " ▼") : "";
          return (
            <div
              key={col.id}
              className={styles.headerCell}
              style={{ width: colWidths[col.id] ?? col.width }}
              onClick={() => handleSort(col.sortField)}
            >
              <span>
                {columnLabels[col.id] ?? col.label}
                {arrow}
              </span>
              <span
                className={styles.colResizer}
                onMouseDown={(e) => {
                  e.stopPropagation();
                  startResize(col.id, e.clientX);
                }}
                onDoubleClick={(e) => {
                  e.stopPropagation();
                  setColWidths((prev) => ({ ...prev, [col.id]: col.width }));
                }}
              />
            </div>
          );
        })}
      </div>

      <div
        ref={scrollRef}
        className={styles.scrollArea}
        onScroll={onScroll}
        data-testid="sequence-scroll-viewport"
      >
        {snapshot.totalFlows === 0 ? (
          <EmptyCaptureGuide />
        ) : virtualCount === 0 ? (
          <div className={styles.emptyState}>
            <span>{t.navigator.noMatchingTraffic}</span>
            <span style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-faint)" }}>
              {t.navigator.noMatchingHint}
            </span>
          </div>
        ) : (
          <div
            style={{
              height: `${virtualizer.getTotalSize()}px`,
              width: totalWidth,
              position: "relative",
            }}
          >
            {virtualItems.map((item) => {
              const localIdx = item.index - snapshot.offset;
              const row = snapshot.rows[localIdx];
              if (!row) {
                return (
                  <div
                    key={`ph-${item.index}`}
                    className={styles.row}
                    style={{
                      transform: `translateY(${item.start}px)`,
                      width: totalWidth,
                      color: "var(--och-text-faint)",
                      paddingLeft: 10,
                    }}
                  >
                    {t.navigator.loadingWindow(item.index)}
                  </div>
                );
              }
              if (ftsFilterSet && !ftsFilterSet.has(row.id)) {
                return null;
              }
              return (
                <SequenceRowView
                  key={row.id}
                  row={row}
                  top={item.start}
                  selected={selectedFlowId === row.id}
                  isBaseline={diffBaselineFlowId === row.id}
                  widths={colWidths}
                  totalWidth={totalWidth}
                  mitmTitle={t.navigator.mitmTitle}
                  tunnelTitle={t.navigator.tunnelTitle}
                  throttledTitle={t.navigator.throttledTitle}
                  onSelect={selectFlow}
                  onContextMenu={openContextMenu}
                />
              );
            })}
          </div>
        )}
      </div>

      {!liveTailEnabled && missedLiveCount > 0 ? (
        <button type="button" className={styles.livePill} onClick={() => setLiveTailEnabled(true)}>
          <IconArrowDown size={11} />
          <span>{t.navigator.livePill(missedLiveCount)}</span>
        </button>
      ) : null}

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
