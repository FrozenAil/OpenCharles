import { useVirtualizer } from "@tanstack/react-virtual";
import React, { useEffect, useMemo, useRef, useState } from "react";
import type { StreamFrameDto } from "../../bindings";
import { ipc } from "../../platform/ipc";
import { useI18n } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { CodeViewer } from "../../ui/CodeViewer";
import { Input } from "../../ui/Input";
import styles from "./inspector.module.css";

const PAGE_SIZE = 200;

export interface WsFramesViewProps {
  flowId: number;
  redacted: boolean;
}

function prettyMaybeJson(raw: string): { text: string; isJson: boolean } {
  const trimmed = raw.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return { text: JSON.stringify(JSON.parse(trimmed), null, 2), isJson: true };
    } catch {
      return { text: raw, isJson: false };
    }
  }
  return { text: raw, isJson: false };
}

export const WsFramesView: React.FC<WsFramesViewProps> = ({ flowId, redacted }) => {
  const { t } = useI18n();
  const [offset, setOffset] = useState(0);
  const [total, setTotal] = useState(0);
  const [frames, setFrames] = useState<StreamFrameDto[]>([]);
  const [dirFilter, setDirFilter] = useState<"all" | "send" | "recv">("all");
  const [search, setSearch] = useState("");
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setOffset(0);
    setSelectedIndex(null);
  }, [flowId]);

  useEffect(() => {
    let active = true;
    void ipc.framesRead(flowId, offset, PAGE_SIZE, redacted).then((page) => {
      if (!active) {
        return;
      }
      setTotal(page.total);
      setFrames(page.frames);
      if (page.frames.length > 0 && selectedIndex === null) {
        setSelectedIndex(page.frames[0]?.index ?? null);
      }
    });
    return () => {
      active = false;
    };
  }, [flowId, offset, redacted, selectedIndex]);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return frames.filter((f) => {
      if (dirFilter !== "all" && f.direction !== dirFilter) {
        return false;
      }
      if (
        needle &&
        !f.preview.toLowerCase().includes(needle) &&
        !f.kind.toLowerCase().includes(needle)
      ) {
        return false;
      }
      return true;
    });
  }, [frames, dirFilter, search]);

  const selected = useMemo(
    () => filtered.find((f) => f.index === selectedIndex) ?? filtered[0] ?? null,
    [filtered, selectedIndex],
  );

  const virtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 26,
    overscan: 16,
  });

  const payload = useMemo(
    () => (selected ? prettyMaybeJson(selected.preview) : { text: "", isJson: false }),
    [selected],
  );

  return (
    <div className={styles.content} data-testid="ws-frames-view">
      <div className={styles.subBar}>
        <Chip active={dirFilter === "all"} onClick={() => setDirFilter("all")}>
          {t.common.all} ({total})
        </Chip>
        <Chip
          tone={dirFilter === "send" ? "accent" : "neutral"}
          active={dirFilter === "send"}
          onClick={() => setDirFilter("send")}
          data-testid="ws-filter-send"
        >
          {t.ws.send}
        </Chip>
        <Chip
          tone={dirFilter === "recv" ? "ok" : "neutral"}
          active={dirFilter === "recv"}
          onClick={() => setDirFilter("recv")}
          data-testid="ws-filter-recv"
        >
          {t.ws.recv}
        </Chip>
        <Input
          compact
          placeholder={t.ws.searchPlaceholder}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: 160 }}
        />
        <div style={{ marginLeft: "auto", display: "flex", gap: 4, alignItems: "center" }}>
          <Button
            size="small"
            disabled={offset <= 0}
            onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
          >
            {t.common.prev}
          </Button>
          <span className="tabular mono" style={{ fontSize: "var(--och-fs-xs)" }}>
            {offset}–{Math.min(offset + PAGE_SIZE, total)} / {total}
          </span>
          <Button
            size="small"
            disabled={offset + PAGE_SIZE >= total}
            onClick={() => setOffset(offset + PAGE_SIZE)}
          >
            {t.common.next}
          </Button>
        </div>
      </div>

      <div
        style={{
          flex: 1,
          display: "grid",
          gridTemplateRows: "1fr 180px",
          minHeight: 0,
        }}
      >
        <div
          ref={scrollRef}
          style={{ overflow: "auto", borderBottom: "1px solid var(--och-border-hairline)" }}
        >
          {filtered.length === 0 ? (
            <div className={styles.emptyPane}>
              <span>{t.ws.noFrames}</span>
            </div>
          ) : (
            <div style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
              {virtualizer.getVirtualItems().map((item) => {
                const f = filtered[item.index];
                if (!f) {
                  return null;
                }
                const isSel = selected?.index === f.index;
                return (
                  <div
                    key={f.index}
                    onClick={() => setSelectedIndex(f.index)}
                    data-testid="ws-frame-row"
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      right: 0,
                      height: 26,
                      transform: `translateY(${item.start}px)`,
                      display: "grid",
                      gridTemplateColumns: "48px 54px 66px 70px 64px 1fr",
                      alignItems: "center",
                      padding: "0 8px",
                      gap: 6,
                      fontSize: "var(--och-fs-xs)",
                      cursor: "pointer",
                      background: isSel ? "var(--och-bg-selected)" : undefined,
                      borderBottom: "1px solid var(--och-border-hairline)",
                    }}
                  >
                    <span className="tabular mono">#{f.index}</span>
                    <span
                      style={{
                        color:
                          f.direction === "send"
                            ? "var(--och-accent-primary)"
                            : "var(--och-status-2xx)",
                        fontWeight: 600,
                      }}
                    >
                      {f.direction === "send" ? "↑" : "↓"} {f.direction}
                    </span>
                    <span className="mono">{f.kind}</span>
                    <span className="tabular mono" style={{ color: "var(--och-text-secondary)" }}>
                      +{f.deltaMs}ms
                    </span>
                    <span className="tabular mono" style={{ color: "var(--och-text-secondary)" }}>
                      {f.rawLen} B
                    </span>
                    <span
                      className="mono"
                      style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                    >
                      {f.preview}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div style={{ minHeight: 0, overflow: "hidden" }}>
          <CodeViewer
            value={selected ? payload.text : ""}
            language={payload.isJson ? "json" : "text"}
            readOnly
            minHeight={140}
          />
        </div>
      </div>
    </div>
  );
};
