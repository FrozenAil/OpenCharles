import React, { useEffect, useRef, useState } from "react";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Chip } from "../../ui/Chip";
import { IconClose, IconSearch, IconSparkle, IconStar } from "../../ui/icons";
import { Input } from "../../ui/Input";
import styles from "./navigator.module.css";

export const FilterBar: React.FC = () => {
  const { t } = useI18n();
  const viewportQuery = useSessionStore((s) => s.viewportQuery);
  const snapshot = useSessionStore((s) => s.snapshot);
  const ftsActive = useSessionStore((s) => s.ftsActive);
  const updateViewportQuery = useSessionStore((s) => s.updateViewportQuery);
  const runFtsSearch = useSessionStore((s) => s.runFtsSearch);
  const clearFtsSearch = useSessionStore((s) => s.clearFtsSearch);

  const [text, setText] = useState(viewportQuery.filterText ?? "");
  const [ftsMode, setFtsMode] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const debounceRef = useRef<number | null>(null);

  useEffect(() => {
    const onFocusFilter = (): void => {
      inputRef.current?.focus();
      inputRef.current?.select();
    };
    const onFocusFts = (): void => {
      setFtsMode(true);
      inputRef.current?.focus();
      inputRef.current?.select();
    };
    window.addEventListener("och:focus-filter", onFocusFilter);
    window.addEventListener("och:focus-fts", onFocusFts);
    return () => {
      window.removeEventListener("och:focus-filter", onFocusFilter);
      window.removeEventListener("och:focus-fts", onFocusFts);
    };
  }, []);

  const handleChange = (next: string): void => {
    setText(next);
    if (ftsMode) {
      return;
    }
    if (debounceRef.current !== null) {
      window.clearTimeout(debounceRef.current);
    }
    debounceRef.current = window.setTimeout(() => {
      void updateViewportQuery({ filterText: next.trim() || null, offset: 0 });
    }, 100);
  };

  const status2xxActive = viewportQuery.statusMin === 200 && viewportQuery.statusMax === 299;
  const statusErrActive = viewportQuery.statusMin === 400 && viewportQuery.statusMax === 599;

  return (
    <div className={styles.filterBar}>
      <div className={styles.filterInputWrap}>
        <span className={styles.filterIcon}>
          <IconSearch size={12} />
        </span>
        <Input
          ref={inputRef}
          compact
          className={styles.filterInput}
          placeholder={ftsMode ? t.navigator.ftsPlaceholder : t.navigator.filterPlaceholder}
          value={text}
          onChange={(e) => handleChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && ftsMode) {
              void runFtsSearch(text);
            } else if (e.key === "Escape") {
              setText("");
              clearFtsSearch();
              void updateViewportQuery({ filterText: null, offset: 0 });
            }
          }}
          data-testid="filter-input"
        />
        {text || ftsActive ? (
          <button
            type="button"
            className={styles.filterClear}
            aria-label={t.navigator.clearFilterAria}
            onClick={() => {
              setText("");
              clearFtsSearch();
              void updateViewportQuery({ filterText: null, offset: 0 });
            }}
          >
            <IconClose size={11} />
          </button>
        ) : null}
      </div>

      <Chip
        tone={ftsMode ? "accent" : "neutral"}
        active={ftsMode}
        onClick={() => {
          const next = !ftsMode;
          setFtsMode(next);
          if (!next) {
            clearFtsSearch();
          }
        }}
      >
        {t.navigator.ftsChip}
      </Chip>

      <Chip
        tone={viewportQuery.onlyAi ? "ai" : "neutral"}
        active={viewportQuery.onlyAi}
        onClick={() => void updateViewportQuery({ onlyAi: !viewportQuery.onlyAi, offset: 0 })}
        data-testid="filter-ai-chip"
      >
        <IconSparkle size={10} />
        {t.navigator.aiChip}
      </Chip>

      <Chip
        tone={viewportQuery.focusHosts.length > 0 ? "warn" : "neutral"}
        active={viewportQuery.focusHosts.length > 0}
        onClick={() => {
          if (viewportQuery.focusHosts.length > 0) {
            void updateViewportQuery({ focusHosts: [], offset: 0 });
          }
        }}
        title={t.navigator.focusClearTitle}
        data-testid="filter-focus-chip"
      >
        <IconStar size={10} />
        {viewportQuery.focusHosts.length > 0
          ? t.navigator.focusedCount(viewportQuery.focusHosts.length)
          : t.common.all}
      </Chip>

      <Chip
        tone={status2xxActive ? "ok" : "neutral"}
        active={status2xxActive}
        onClick={() =>
          void updateViewportQuery({
            statusMin: status2xxActive ? null : 200,
            statusMax: status2xxActive ? null : 299,
            offset: 0,
          })
        }
      >
        2xx
      </Chip>

      <Chip
        tone={statusErrActive ? "error" : "neutral"}
        active={statusErrActive}
        onClick={() =>
          void updateViewportQuery({
            statusMin: statusErrActive ? null : 400,
            statusMax: statusErrActive ? null : 599,
            offset: 0,
          })
        }
      >
        4xx/5xx
      </Chip>

      <Chip
        tone={viewportQuery.onlyMitm ? "mitm" : "neutral"}
        active={viewportQuery.onlyMitm}
        onClick={() => void updateViewportQuery({ onlyMitm: !viewportQuery.onlyMitm, offset: 0 })}
      >
        MITM
      </Chip>

      <Chip
        tone={viewportQuery.filterText === "grpc" ? "ok" : "neutral"}
        active={viewportQuery.filterText === "grpc"}
        onClick={() => {
          const next = viewportQuery.filterText === "grpc" ? "" : "grpc";
          setText(next);
          void updateViewportQuery({ filterText: next || null, offset: 0 });
        }}
      >
        gRPC
      </Chip>

      <Chip
        tone={viewportQuery.filterText === "/ws" ? "accent" : "neutral"}
        active={viewportQuery.filterText === "/ws"}
        onClick={() => {
          const next = viewportQuery.filterText === "/ws" ? "" : "/ws";
          setText(next);
          void updateViewportQuery({ filterText: next || null, offset: 0 });
        }}
      >
        WS
      </Chip>

      <Chip
        tone={viewportQuery.state === "paused" ? "warn" : "neutral"}
        active={viewportQuery.state === "paused"}
        onClick={() =>
          void updateViewportQuery({
            state: viewportQuery.state === "paused" ? null : "paused",
            offset: 0,
          })
        }
      >
        {t.navigator.pausedChip}
      </Chip>

      <span
        className="tabular"
        style={{
          fontSize: "var(--och-fs-xs)",
          color: "var(--och-text-secondary)",
          marginLeft: "auto",
          whiteSpace: "nowrap",
        }}
      >
        {snapshot.matchedFlows.toLocaleString()}
      </span>
    </div>
  );
};
