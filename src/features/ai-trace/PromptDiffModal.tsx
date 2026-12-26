import clsx from "clsx";
import React, { useEffect, useState } from "react";
import type { AiPromptDiffDto, AiTraceDetailDto } from "../../bindings";
import { ipc } from "../../platform/ipc";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { CodeDiffViewer } from "../../ui/CodeDiffViewer";
import { Dialog } from "../../ui/Dialog";
import styles from "./aiTrace.module.css";

export const PromptDiffModal: React.FC = () => {
  const { t } = useI18n();
  const activeModal = useSessionStore((s) => s.activeModal);
  const targetFlowId = useSessionStore((s) => s.promptDiffTargetFlowId);
  const initialBaseId = useSessionStore((s) => s.promptDiffBaseFlowId);
  const closeModal = useSessionStore((s) => s.closeModal);

  const [allTraces, setAllTraces] = useState<AiTraceDetailDto[]>([]);
  const [baseId, setBaseId] = useState<number | null>(initialBaseId);
  const [diffResult, setDiffResult] = useState<{
    key: string;
    diff: AiPromptDiffDto | null;
    error: string | null;
  }>({ key: "", diff: null, error: null });

  const open = activeModal === "prompt-diff" && targetFlowId !== null;
  const diffKey =
    open && targetFlowId !== null && baseId !== null ? `${baseId}:${targetFlowId}` : "";
  const diff = diffKey && diffResult.key === diffKey ? diffResult.diff : null;
  const error = diffKey && diffResult.key === diffKey ? diffResult.error : null;

  useEffect(() => {
    if (!open || targetFlowId === null) {
      return;
    }
    let active = true;
    void ipc.aiListTraces(100).then((traces) => {
      if (!active) {
        return;
      }
      setAllTraces(traces);
      if (initialBaseId !== null) {
        setBaseId(initialBaseId);
        return;
      }
      const others = traces.filter((t) => t.flowId !== targetFlowId);
      const prev = others.find((t) => t.flowId < targetFlowId) ?? others[0];
      setBaseId(prev ? prev.flowId : null);
    });
    return () => {
      active = false;
    };
  }, [open, targetFlowId, initialBaseId]);

  useEffect(() => {
    if (!diffKey || targetFlowId === null || baseId === null) {
      return;
    }
    let active = true;
    void ipc
      .aiDiffPrompts(baseId, targetFlowId)
      .then((res) => {
        if (active) {
          setDiffResult({ key: diffKey, diff: res, error: null });
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setDiffResult({
            key: diffKey,
            diff: null,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      });
    return () => {
      active = false;
    };
  }, [diffKey, targetFlowId, baseId]);

  return (
    <Dialog
      open={open}
      title={t.ai.diffTitle(targetFlowId ?? "")}
      width={1020}
      height="78vh"
      onClose={closeModal}
      footer={<Button onClick={closeModal}>{t.common.close}</Button>}
    >
      <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
        <div className={styles.diffControls}>
          <label htmlFor="diff-base-select">{t.ai.diffBaseLabel}</label>
          <select
            id="diff-base-select"
            value={baseId ?? ""}
            onChange={(e) => setBaseId(e.target.value ? Number(e.target.value) : null)}
          >
            {allTraces
              .filter((tr) => tr.flowId !== targetFlowId)
              .map((tr) => (
                <option key={tr.flowId} value={tr.flowId}>
                  #{tr.flowId} — {tr.provider} ({tr.model ?? t.common.unknown})
                </option>
              ))}
          </select>
          <span style={{ color: "var(--och-text-secondary)" }}>
            {t.ai.diffVsTarget(targetFlowId ?? "")}
          </span>
        </div>

        {error ? (
          <div className={clsx(styles.diffBanner, styles.diffBannerBroken)}>{error}</div>
        ) : null}

        {diff ? (
          <>
            <div
              className={clsx(
                styles.diffBanner,
                diff.cacheInvalidated ? styles.diffBannerBroken : styles.diffBannerOk,
              )}
              data-testid="prompt-diff-diagnosis"
            >
              {diff.diagnosis}
            </div>
            <div style={{ flex: 1, minHeight: 0 }}>
              <CodeDiffViewer original={diff.baseText} modified={diff.targetText} />
            </div>
          </>
        ) : (
          <div className={styles.emptyPane}>
            <span>{t.ai.diffEmpty}</span>
          </div>
        )}
      </div>
    </Dialog>
  );
};
