import clsx from "clsx";
import React, { useEffect, useMemo, useState } from "react";
import type { HeaderPairDto, PendingBreakpointDto } from "../../bindings";
import { ipc } from "../../platform/ipc";
import { useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { CodeViewer } from "../../ui/CodeViewer";
import { Drawer } from "../../ui/Drawer";
import { Input } from "../../ui/Input";
import styles from "./breakpoints.module.css";

interface DraftState {
  hitId: number;
  method: string;
  scheme: string;
  host: string;
  port: string;
  path: string;
  query: string;
  status: string;
  headers: HeaderPairDto[];
  bodyText: string;
}

function buildDraft(hit: PendingBreakpointDto): DraftState {
  return {
    hitId: hit.hitId,
    method: hit.method,
    scheme: hit.scheme,
    host: hit.host,
    port: String(hit.port),
    path: hit.path,
    query: hit.query,
    status: hit.status !== null ? String(hit.status) : "",
    headers: hit.headers.map((h) => ({ ...h })),
    bodyText: hit.bodyText ?? "",
  };
}

export const BreakpointsDrawer: React.FC = () => {
  const activeModal = useSessionStore((s) => s.activeModal);
  const pending = useSessionStore((s) => s.pendingBreakpoints);
  const ruleSet = useSessionStore((s) => s.ruleSet);
  const overflowBypassed = useSessionStore((s) => s.bpOverflowBypassed);
  const timedOutCount = useSessionStore((s) => s.bpTimedOutCount);
  const closeModal = useSessionStore((s) => s.closeModal);
  const openRulesDrawer = useSessionStore((s) => s.openRulesDrawer);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);
  const refreshPendingBreakpoints = useSessionStore((s) => s.refreshPendingBreakpoints);
  const showToast = useSessionStore((s) => s.showToast);

  const open = activeModal === "breakpoints";
  const [selectedHitId, setSelectedHitId] = useState<number | null>(null);
  const [draftState, setDraftState] = useState<DraftState | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (!open) {
      return;
    }
    const timer = window.setInterval(() => setNowMs(Date.now()), 500);
    return () => window.clearInterval(timer);
  }, [open]);

  const activeHit = useMemo(() => {
    if (pending.length === 0) {
      return null;
    }
    return pending.find((p) => p.hitId === selectedHitId) ?? pending[0] ?? null;
  }, [pending, selectedHitId]);

  const draft = useMemo(() => {
    if (!activeHit) {
      return null;
    }
    return draftState && draftState.hitId === activeHit.hitId ? draftState : buildDraft(activeHit);
  }, [activeHit, draftState]);

  const setDraft = (next: DraftState): void => {
    setDraftState(next);
  };

  const hasRedactedPlaceholder = useMemo(
    () => (draft ? draft.headers.some((h) => h.value.includes("[REDACTED:")) : false),
    [draft],
  );

  const defaultTimeoutAction = ruleSet?.breakpointDefaultTimeoutAction ?? "autoContinue";

  const remainingLabel = (hit: PendingBreakpointDto): { secs: number; pct: number } => {
    const total = Math.max(1000, hit.expiresAtMs - hit.createdAtMs);
    const rem = Math.max(0, hit.expiresAtMs - nowMs);
    return { secs: Math.ceil(rem / 1000), pct: Math.min(100, (rem / total) * 100) };
  };

  const handleExecute = async (): Promise<void> => {
    if (!activeHit || !draft) {
      return;
    }
    const bodyEditable = activeHit.bodyMode.mode === "fullEditable" && activeHit.bodyIsUtf8;
    await ipc.breakpointsExecute(activeHit.hitId, {
      method: activeHit.phase === "request" ? draft.method.trim() || null : null,
      scheme: activeHit.phase === "request" ? draft.scheme.trim() || null : null,
      host: activeHit.phase === "request" ? draft.host.trim() || null : null,
      port: activeHit.phase === "request" && draft.port ? Number(draft.port) : null,
      path: activeHit.phase === "request" ? draft.path : null,
      query: activeHit.phase === "request" ? draft.query : null,
      status: activeHit.phase === "response" && draft.status ? Number(draft.status) : null,
      replaceHeaders: draft.headers.filter((h) => h.name.trim().length > 0),
      patchHeaders: null,
      removeHeaders: [],
      bodyText: bodyEditable ? draft.bodyText : null,
      bodyB64: null,
    });
    await refreshPendingBreakpoints();
    await refreshHostMetadata();
    showToast(`Executed breakpoint #${activeHit.hitId}`);
  };

  const handleAbort = async (): Promise<void> => {
    if (!activeHit) {
      return;
    }
    await ipc.breakpointsAbort(activeHit.hitId);
    await refreshPendingBreakpoints();
    await refreshHostMetadata();
    showToast(`Aborted breakpoint #${activeHit.hitId}`);
  };

  const handleAbortAll = async (): Promise<void> => {
    const count = await ipc.breakpointsAbortAll();
    await refreshPendingBreakpoints();
    await refreshHostMetadata();
    showToast(`Aborted ${count} pending breakpoint(s)`);
  };

  const handleExecuteAll = async (): Promise<void> => {
    const count = await ipc.breakpointsExecuteAll();
    await refreshPendingBreakpoints();
    await refreshHostMetadata();
    showToast(`Executed ${count} pending breakpoint(s)`);
  };

  const bodyModeNotice = (hit: PendingBreakpointDto): string | null => {
    if (hit.bodyMode.mode === "streamingHeadersOnly") {
      return "StreamingHeadersOnly — SSE/gRPC/WebSocket stream detected. Body is read-only to prevent deadlocks; edit headers/status or Abort.";
    }
    if (hit.bodyMode.mode === "oversizeHeadersOnly") {
      return `OversizeHeadersOnly — declared body (${hit.bodyMode.declared_bytes.toLocaleString()} B) exceeds 2 MiB editable cap. Headers remain editable.`;
    }
    if (hit.bodyMode.mode === "prefixReadOnlyHeadersEditable") {
      return `PrefixReadOnlyHeadersEditable — showing ${hit.bodyMode.prefix_bytes.toLocaleString()} B prefix (read-only). Headers remain editable.`;
    }
    return null;
  };

  return (
    <Drawer
      open={open}
      title={`Breakpoints Queue (${pending.length} pending)`}
      width={860}
      onClose={closeModal}
      footer={
        <>
          <div className={styles.footerGroup} style={{ marginRight: "auto" }}>
            <Button size="small" onClick={() => openRulesDrawer("breakpoints")}>
              Configure Rules…
            </Button>
            {overflowBypassed > 0 || timedOutCount > 0 ? (
              <span style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
                Overflow: {overflowBypassed} · Timed out: {timedOutCount}
              </span>
            ) : null}
          </div>
          <Button
            size="small"
            disabled={pending.length === 0}
            onClick={() => void handleAbortAll()}
            data-testid="bp-abort-all-btn"
          >
            Abort All
          </Button>
          <Button
            size="small"
            disabled={pending.length === 0}
            onClick={() => void handleExecuteAll()}
          >
            Execute All
          </Button>
          <Button
            size="small"
            variant="danger"
            disabled={!activeHit}
            onClick={() => void handleAbort()}
            data-testid="bp-abort-btn"
          >
            Abort
          </Button>
          <Button
            size="small"
            variant="primary"
            disabled={!activeHit}
            onClick={() => void handleExecute()}
            data-testid="bp-execute-btn"
          >
            Execute
          </Button>
        </>
      }
    >
      {pending.length === 0 || !activeHit || !draft ? (
        <div className={styles.emptyState} data-testid="bp-empty-state">
          <span>No paused flows waiting in the breakpoint queue.</span>
          <span style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-faint)" }}>
            Timeout policy: 30 s {defaultTimeoutAction === "abort" ? "Abort" : "AutoContinue"}
          </span>
          <Button size="small" onClick={() => openRulesDrawer("breakpoints")}>
            Manage Breakpoint Rules
          </Button>
        </div>
      ) : (
        <div className={styles.shell} data-testid="breakpoints-drawer">
          <div className={styles.queueRail}>
            {pending.map((hit) => {
              const rem = remainingLabel(hit);
              const isActive = hit.hitId === activeHit.hitId;
              return (
                <button
                  key={hit.hitId}
                  type="button"
                  className={clsx(styles.hitItem, isActive && styles.hitItemActive)}
                  onClick={() => setSelectedHitId(hit.hitId)}
                >
                  <div className={styles.hitTop}>
                    <span>
                      #{hit.flowId} · {hit.phase === "request" ? "REQ" : "RES"}
                    </span>
                    <span className="tabular mono" data-testid="bp-countdown">
                      {rem.secs}s
                    </span>
                  </div>
                  <div className={clsx(styles.hitPath, "mono")}>
                    {hit.method} {hit.host}
                    {hit.path}
                  </div>
                  <div className={styles.countdownTrack}>
                    <div className={styles.countdownFill} style={{ width: `${rem.pct}%` }} />
                  </div>
                </button>
              );
            })}
          </div>

          <div className={styles.editorPane}>
            <div className={styles.bannerRow}>
              <Chip tone="warn">
                {activeHit.phase === "request" ? "Request Paused" : "Response Paused"}
              </Chip>
              <span style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
                Rule: <strong>{activeHit.ruleName}</strong> · Auto-
                {defaultTimeoutAction === "abort" ? "Abort" : "Continue"} in{" "}
                <strong className="tabular mono">{remainingLabel(activeHit).secs}s</strong>
              </span>
              {activeHit.bodyMode.mode !== "fullEditable" ? (
                <Chip tone="neutral" data-testid="bp-streaming-badge">
                  {activeHit.bodyMode.mode}
                </Chip>
              ) : null}
            </div>

            {bodyModeNotice(activeHit) ? (
              <div className={styles.infoNotice} data-testid="bp-mode-notice">
                {bodyModeNotice(activeHit)}
              </div>
            ) : null}

            {hasRedactedPlaceholder ? (
              <div className={styles.notice} data-testid="bp-redacted-notice">
                Headers containing <code className="mono">[REDACTED:</code> placeholders are
                protected — original unredacted values are kept automatically unless replaced with a
                real value.
              </div>
            ) : null}

            {activeHit.phase === "request" ? (
              <div className={styles.fieldGrid}>
                <label className={styles.field}>
                  <span>Method</span>
                  <Input
                    compact
                    value={draft.method}
                    onChange={(e) => setDraft({ ...draft, method: e.target.value })}
                  />
                </label>
                <label className={styles.field}>
                  <span>Host</span>
                  <Input
                    compact
                    value={draft.host}
                    onChange={(e) => setDraft({ ...draft, host: e.target.value })}
                  />
                </label>
                <label className={styles.field}>
                  <span>Port</span>
                  <Input
                    compact
                    value={draft.port}
                    onChange={(e) => setDraft({ ...draft, port: e.target.value })}
                  />
                </label>
                <label className={styles.field} style={{ gridColumn: "span 2" }}>
                  <span>Path</span>
                  <Input
                    compact
                    value={draft.path}
                    onChange={(e) => setDraft({ ...draft, path: e.target.value })}
                  />
                </label>
                <label className={styles.field}>
                  <span>Query</span>
                  <Input
                    compact
                    value={draft.query}
                    onChange={(e) => setDraft({ ...draft, query: e.target.value })}
                  />
                </label>
              </div>
            ) : (
              <div className={styles.fieldGrid}>
                <label className={styles.field}>
                  <span>HTTP Status</span>
                  <Input
                    compact
                    value={draft.status}
                    onChange={(e) => setDraft({ ...draft, status: e.target.value })}
                  />
                </label>
              </div>
            )}

            <div className={styles.headersBox}>
              <div className={styles.hitTop}>
                <span>Headers ({draft.headers.length})</span>
                <Button
                  size="small"
                  onClick={() =>
                    setDraft({
                      ...draft,
                      headers: [...draft.headers, { name: "", value: "" }],
                    })
                  }
                >
                  + Add Header
                </Button>
              </div>
              {draft.headers.map((h, idx) => (
                <div key={`${activeHit.hitId}-h-${idx}`} className={styles.headerRow}>
                  <Input
                    compact
                    value={h.name}
                    placeholder="Header-Name"
                    onChange={(e) => {
                      const next = [...draft.headers];
                      next[idx] = { name: e.target.value, value: h.value };
                      setDraft({ ...draft, headers: next });
                    }}
                  />
                  <Input
                    compact
                    value={h.value}
                    placeholder="value"
                    onChange={(e) => {
                      const next = [...draft.headers];
                      next[idx] = { name: h.name, value: e.target.value };
                      setDraft({ ...draft, headers: next });
                    }}
                  />
                  <Button
                    size="small"
                    variant="ghost"
                    onClick={() =>
                      setDraft({
                        ...draft,
                        headers: draft.headers.filter((_, i) => i !== idx),
                      })
                    }
                  >
                    Remove
                  </Button>
                </div>
              ))}
            </div>

            <div className={styles.bodyEditor}>
              <CodeViewer
                value={draft.bodyText}
                language="json"
                readOnly={activeHit.bodyMode.mode !== "fullEditable" || !activeHit.bodyIsUtf8}
                onChange={(next) => setDraft({ ...draft, bodyText: next })}
                minHeight={180}
              />
            </div>
          </div>
        </div>
      )}
    </Drawer>
  );
};
