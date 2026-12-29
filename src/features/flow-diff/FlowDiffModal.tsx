import clsx from "clsx";
import React, { useEffect, useMemo, useState } from "react";
import type { FlowDetailDto, HeaderPairDto } from "../../bindings";
import { formatBytes, formatDurationMs } from "../../platform/formatters";
import { ipc, readBlobSlice } from "../../platform/ipc";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { CodeDiffViewer } from "../../ui/CodeDiffViewer";
import { Dialog } from "../../ui/Dialog";
import { Tabs, type TabItem } from "../../ui/Tabs";
import styles from "./flowDiff.module.css";

type DiffTabId = "headers" | "req-body" | "res-body";

const BODY_DIFF_CAP_BYTES = 256 * 1024;

interface HeaderDiffRow {
  name: string;
  before: string | null;
  after: string | null;
  status: "added" | "removed" | "modified" | "same";
}

function diffHeaders(a: HeaderPairDto[], b: HeaderPairDto[]): HeaderDiffRow[] {
  const mapA = new Map<string, { name: string; values: string[] }>();
  const mapB = new Map<string, { name: string; values: string[] }>();
  for (const h of a) {
    const key = h.name.toLowerCase();
    const entry = mapA.get(key);
    if (entry) {
      entry.values.push(h.value);
    } else {
      mapA.set(key, { name: h.name, values: [h.value] });
    }
  }
  for (const h of b) {
    const key = h.name.toLowerCase();
    const entry = mapB.get(key);
    if (entry) {
      entry.values.push(h.value);
    } else {
      mapB.set(key, { name: h.name, values: [h.value] });
    }
  }
  const keys = Array.from(new Set([...mapA.keys(), ...mapB.keys()])).sort();
  return keys.map((key) => {
    const ea = mapA.get(key);
    const eb = mapB.get(key);
    const before = ea ? ea.values.join(", ") : null;
    const after = eb ? eb.values.join(", ") : null;
    const name = eb?.name ?? ea?.name ?? key;
    const status: HeaderDiffRow["status"] =
      before === null
        ? "added"
        : after === null
          ? "removed"
          : before === after
            ? "same"
            : "modified";
    return { name, before, after, status };
  });
}

function formatBodyForDiff(text: string, contentType: string | null, pretty: boolean): string {
  if (!pretty || !text.trim()) {
    return text;
  }
  const lower = (contentType ?? "").toLowerCase();
  const looksJson =
    lower.includes("json") || text.trimStart().startsWith("{") || text.trimStart().startsWith("[");
  if (!looksJson) {
    return text;
  }
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

function formatSignedBytes(delta: number): string {
  if (delta === 0) return "0 B";
  return `${delta > 0 ? "+" : "-"}${formatBytes(Math.abs(delta))}`;
}

function formatSignedMs(delta: number): string {
  if (Math.abs(delta) < 0.01) return "0 ms";
  return `${delta > 0 ? "+" : "-"}${formatDurationMs(Math.abs(delta))}`;
}

interface LoadedFlowBundle {
  key: string;
  detailA: FlowDetailDto | null;
  detailB: FlowDetailDto | null;
  reqA: string;
  reqB: string;
  resA: string;
  resB: string;
  truncated: boolean;
}

export const FlowDiffModal: React.FC = () => {
  const { t } = useI18n();
  const activeModal = useSessionStore((s) => s.activeModal);
  const rows = useSessionStore((s) => s.snapshot.rows);
  const initialBaseId = useSessionStore((s) => s.diffBaselineFlowId);
  const initialTargetId = useSessionStore((s) => s.diffTargetFlowId);
  const closeModal = useSessionStore((s) => s.closeModal);

  const open = activeModal === "flow-diff";
  const seedKey = `${initialBaseId ?? ""}:${initialTargetId ?? ""}`;
  const [overrideIds, setOverrideIds] = useState<{
    seedKey: string;
    baseId: number | null;
    targetId: number | null;
  } | null>(null);
  const baseId =
    overrideIds && overrideIds.seedKey === seedKey ? overrideIds.baseId : initialBaseId;
  const targetId =
    overrideIds && overrideIds.seedKey === seedKey ? overrideIds.targetId : initialTargetId;
  const setBaseId = (next: number | null): void => {
    setOverrideIds({ seedKey, baseId: next, targetId });
  };
  const setTargetId = (next: number | null): void => {
    setOverrideIds({ seedKey, baseId, targetId: next });
  };
  const [redacted, setRedacted] = useState(true);
  const [pretty, setPretty] = useState(true);
  const [tab, setTab] = useState<DiffTabId>("headers");

  const loadKey =
    open && baseId !== null && targetId !== null ? `${baseId}:${targetId}:${redacted ? 1 : 0}` : "";
  const [loaded, setLoaded] = useState<LoadedFlowBundle>({
    key: "",
    detailA: null,
    detailB: null,
    reqA: "",
    reqB: "",
    resA: "",
    resB: "",
    truncated: false,
  });

  useEffect(() => {
    if (!loadKey || baseId === null || targetId === null) {
      return;
    }
    let active = true;
    void Promise.all([
      ipc.flowGetDetail(baseId, redacted),
      ipc.flowGetDetail(targetId, redacted),
      readBlobSlice(baseId, "request", { offset: 0, limit: BODY_DIFF_CAP_BYTES, redact: redacted }),
      readBlobSlice(targetId, "request", {
        offset: 0,
        limit: BODY_DIFF_CAP_BYTES,
        redact: redacted,
      }),
      readBlobSlice(baseId, "response", {
        offset: 0,
        limit: BODY_DIFF_CAP_BYTES,
        redact: redacted,
      }),
      readBlobSlice(targetId, "response", {
        offset: 0,
        limit: BODY_DIFF_CAP_BYTES,
        redact: redacted,
      }),
    ]).then(([detailA, detailB, reqASlice, reqBSlice, resASlice, resBSlice]) => {
      if (!active) {
        return;
      }
      const truncated =
        reqASlice.truncated ||
        reqBSlice.truncated ||
        resASlice.truncated ||
        resBSlice.truncated ||
        reqASlice.rawSize > BODY_DIFF_CAP_BYTES ||
        reqBSlice.rawSize > BODY_DIFF_CAP_BYTES ||
        resASlice.rawSize > BODY_DIFF_CAP_BYTES ||
        resBSlice.rawSize > BODY_DIFF_CAP_BYTES;
      setLoaded({
        key: loadKey,
        detailA,
        detailB,
        reqA: reqASlice.text,
        reqB: reqBSlice.text,
        resA: resASlice.text,
        resB: resBSlice.text,
        truncated,
      });
    });
    return () => {
      active = false;
    };
  }, [loadKey, baseId, targetId, redacted]);

  const current = loaded.key === loadKey ? loaded : null;
  const reqHeaderDiff = useMemo(
    () =>
      current
        ? diffHeaders(current.detailA?.requestHeaders ?? [], current.detailB?.requestHeaders ?? [])
        : [],
    [current],
  );
  const resHeaderDiff = useMemo(
    () =>
      current
        ? diffHeaders(
            current.detailA?.responseHeaders ?? [],
            current.detailB?.responseHeaders ?? [],
          )
        : [],
    [current],
  );

  const reqCtA =
    current?.detailA?.requestHeaders.find((h) => h.name.toLowerCase() === "content-type")?.value ??
    null;
  const reqCtB =
    current?.detailB?.requestHeaders.find((h) => h.name.toLowerCase() === "content-type")?.value ??
    null;
  const resCtA = current?.detailA?.summary.contentType ?? null;
  const resCtB = current?.detailB?.summary.contentType ?? null;

  const tabs: TabItem<DiffTabId>[] = [
    { id: "headers", label: t.flowDiff.tabHeaders },
    { id: "req-body", label: t.flowDiff.tabRequestBody },
    { id: "res-body", label: t.flowDiff.tabResponseBody },
  ];

  const durDelta =
    (current?.detailB?.timing.totalMs ?? current?.detailB?.summary.durationMs ?? 0) -
    (current?.detailA?.timing.totalMs ?? current?.detailA?.summary.durationMs ?? 0);
  const reqDelta =
    (current?.detailB?.summary.reqBytes ?? 0) - (current?.detailA?.summary.reqBytes ?? 0);
  const resDelta =
    (current?.detailB?.summary.resBytes ?? 0) - (current?.detailA?.summary.resBytes ?? 0);

  const statusBadgeLabel = (st: HeaderDiffRow["status"]): string => {
    switch (st) {
      case "added":
        return t.flowDiff.diffAdded;
      case "removed":
        return t.flowDiff.diffRemoved;
      case "modified":
        return t.flowDiff.diffModified;
      default:
        return t.flowDiff.diffSame;
    }
  };

  const renderHeaderSection = (title: string, items: HeaderDiffRow[]) => (
    <div>
      <h4 className={styles.sectionTitle}>{title}</h4>
      {items.length === 0 ? (
        <div style={{ color: "var(--och-text-faint)", fontSize: "var(--och-fs-xs)" }}>
          {t.flowDiff.noHeadersDiff}
        </div>
      ) : (
        <table className={styles.diffTable}>
          <thead>
            <tr>
              <th style={{ width: 80 }}>Δ</th>
              <th style={{ width: 180 }}>Header</th>
              <th>A (#{baseId})</th>
              <th>B (#{targetId})</th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr
                key={item.name}
                className={clsx(
                  item.status === "added" && styles.rowAdded,
                  item.status === "removed" && styles.rowRemoved,
                  item.status === "modified" && styles.rowModified,
                )}
              >
                <td>{statusBadgeLabel(item.status)}</td>
                <td>{item.name}</td>
                <td>{item.before ?? "—"}</td>
                <td>{item.after ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );

  return (
    <Dialog
      open={open}
      title={t.flowDiff.title}
      width={1080}
      height="82vh"
      onClose={closeModal}
      footer={<Button onClick={closeModal}>{t.common.close}</Button>}
    >
      <div className={styles.root} data-testid="flow-diff-modal">
        <div className={styles.controls}>
          <label htmlFor="flow-diff-base">{t.flowDiff.baselineLabel}</label>
          <select
            id="flow-diff-base"
            className={styles.select}
            value={baseId ?? ""}
            onChange={(e) => setBaseId(e.target.value ? Number(e.target.value) : null)}
            data-testid="flow-diff-base-select"
          >
            {rows.map((r) => (
              <option key={r.id} value={r.id}>
                #{r.id} {r.method} {r.host}
                {r.path}
              </option>
            ))}
          </select>
          <Button
            size="small"
            onClick={() => {
              setOverrideIds({ seedKey, baseId: targetId, targetId: baseId });
            }}
            data-testid="flow-diff-swap-btn"
          >
            {t.flowDiff.swapBtn}
          </Button>
          <label htmlFor="flow-diff-target">{t.flowDiff.targetLabel}</label>
          <select
            id="flow-diff-target"
            className={styles.select}
            value={targetId ?? ""}
            onChange={(e) => setTargetId(e.target.value ? Number(e.target.value) : null)}
            data-testid="flow-diff-target-select"
          >
            {rows.map((r) => (
              <option key={r.id} value={r.id}>
                #{r.id} {r.method} {r.host}
                {r.path}
              </option>
            ))}
          </select>
          <Chip
            tone={redacted ? "ok" : "neutral"}
            active={redacted}
            onClick={() => setRedacted((v) => !v)}
            data-testid="flow-diff-redact-toggle"
          >
            {t.flowDiff.redactedToggle}: {redacted ? t.common.on : t.common.off}
          </Chip>
          {tab !== "headers" ? (
            <Chip active={pretty} onClick={() => setPretty((v) => !v)}>
              {pretty ? t.flowDiff.prettyToggle : t.flowDiff.rawToggle}
            </Chip>
          ) : null}
        </div>

        {!current ? (
          <div className={styles.empty}>
            <span>{loadKey ? t.common.loading : t.flowDiff.emptySelectHint}</span>
          </div>
        ) : (
          <>
            <div className={styles.urlGrid}>
              <div className={styles.urlBox} title={current.detailA?.url}>
                <strong>A #{baseId}</strong> {current.detailA?.summary.method}{" "}
                {current.detailA?.url ?? "—"}
              </div>
              <div className={styles.urlBox} title={current.detailB?.url}>
                <strong>B #{targetId}</strong> {current.detailB?.summary.method}{" "}
                {current.detailB?.url ?? "—"}
              </div>
            </div>

            <div className={styles.summaryStrip} data-testid="flow-diff-summary">
              <div className={styles.metricBox}>
                <span className={styles.metricLabel}>{t.flowDiff.statusLabel}</span>
                <span className={styles.metricValue}>
                  {current.detailA?.summary.status ?? "—"} →{" "}
                  {current.detailB?.summary.status ?? "—"}
                </span>
              </div>
              <div className={styles.metricBox}>
                <span className={styles.metricLabel}>{t.flowDiff.durationLabel}</span>
                <span className={styles.metricValue}>{formatSignedMs(durDelta)}</span>
              </div>
              <div className={styles.metricBox}>
                <span className={styles.metricLabel}>{t.flowDiff.reqSizeLabel}</span>
                <span className={styles.metricValue}>{formatSignedBytes(reqDelta)}</span>
              </div>
              <div className={styles.metricBox}>
                <span className={styles.metricLabel}>{t.flowDiff.resSizeLabel}</span>
                <span className={styles.metricValue}>{formatSignedBytes(resDelta)}</span>
              </div>
            </div>

            <Tabs items={tabs} activeId={tab} onSelect={(next) => setTab(next)} />

            <div className={styles.bodyArea}>
              {current.truncated && tab !== "headers" ? (
                <div className={styles.truncatedNote}>
                  {t.flowDiff.truncatedNotice(Math.round(BODY_DIFF_CAP_BYTES / 1024))}
                </div>
              ) : null}

              {tab === "headers" ? (
                <div className={styles.scrollArea} data-testid="flow-diff-tab-headers">
                  {renderHeaderSection(t.flowDiff.sectionReqHeaders, reqHeaderDiff)}
                  {renderHeaderSection(t.flowDiff.sectionResHeaders, resHeaderDiff)}
                </div>
              ) : tab === "req-body" ? (
                <div
                  style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}
                  data-testid="flow-diff-tab-req-body"
                >
                  <CodeDiffViewer
                    original={formatBodyForDiff(current.reqA, reqCtA, pretty)}
                    modified={formatBodyForDiff(current.reqB, reqCtB, pretty)}
                  />
                </div>
              ) : (
                <div
                  style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}
                  data-testid="flow-diff-tab-res-body"
                >
                  <CodeDiffViewer
                    original={formatBodyForDiff(current.resA, resCtA, pretty)}
                    modified={formatBodyForDiff(current.resB, resCtB, pretty)}
                  />
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </Dialog>
  );
};
