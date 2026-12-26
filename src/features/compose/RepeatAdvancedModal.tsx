import React, { useRef, useState } from "react";
import type { RepeatSummaryDto } from "../../bindings";
import { formatDurationMs } from "../../platform/formatters";
import { ipc } from "../../platform/ipc";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Dialog } from "../../ui/Dialog";
import { Input } from "../../ui/Input";
import styles from "./compose.module.css";

let reqSeq = 1;

export const RepeatAdvancedModal: React.FC = () => {
  const { t } = useI18n();
  const activeModal = useSessionStore((s) => s.activeModal);
  const selectedFlowId = useSessionStore((s) => s.selectedFlowId);
  const closeModal = useSessionStore((s) => s.closeModal);

  const open = activeModal === "repeat-advanced" && selectedFlowId !== null;
  const [iterations, setIterations] = useState("10");
  const [concurrency, setConcurrency] = useState("2");
  const [delayMs, setDelayMs] = useState("0");
  const [running, setRunning] = useState(false);
  const [summary, setSummary] = useState<RepeatSummaryDto | null>(null);
  const activeReqIdRef = useRef<number | null>(null);

  const run = async (): Promise<void> => {
    if (selectedFlowId === null || running) {
      return;
    }
    const id = reqSeq++;
    activeReqIdRef.current = id;
    setRunning(true);
    setSummary(null);
    try {
      const res = await ipc.flowRepeatAdvanced(id, {
        flowId: selectedFlowId,
        iterations: Math.max(1, Number(iterations) || 1),
        concurrency: Math.max(1, Number(concurrency) || 1),
        delayMs: Math.max(0, Number(delayMs) || 0),
      });
      setSummary(res);
    } finally {
      activeReqIdRef.current = null;
      setRunning(false);
    }
  };

  const cancel = async (): Promise<void> => {
    if (activeReqIdRef.current !== null) {
      await ipc.cancelRequest(activeReqIdRef.current);
    }
  };

  return (
    <Dialog
      open={open}
      title={t.compose.repeatTitle(selectedFlowId ?? "")}
      width={460}
      onClose={closeModal}
      footer={
        <>
          {running ? (
            <Button size="small" variant="danger" onClick={() => void cancel()}>
              {t.common.cancel}
            </Button>
          ) : null}
          <Button size="small" onClick={closeModal}>
            {t.common.close}
          </Button>
          <Button size="small" variant="primary" disabled={running} onClick={() => void run()}>
            {running ? t.compose.running : t.compose.startBtn}
          </Button>
        </>
      }
    >
      <div className={styles.stack}>
        <div className={styles.formGrid}>
          <label className={styles.field}>
            <span>{t.compose.iterations}</span>
            <Input compact value={iterations} onChange={(e) => setIterations(e.target.value)} />
          </label>
          <label className={styles.field}>
            <span>{t.compose.concurrency}</span>
            <Input compact value={concurrency} onChange={(e) => setConcurrency(e.target.value)} />
          </label>
          <label className={styles.field}>
            <span>{t.compose.delayMs}</span>
            <Input compact value={delayMs} onChange={(e) => setDelayMs(e.target.value)} />
          </label>
        </div>
        {summary ? (
          <div className={styles.summaryBox}>
            Total: {summary.total} | OK: {summary.succeeded} | Err: {summary.failed}
            {summary.cancelled ? t.compose.cancelled : ""}
            {"\n"}
            {t.compose.avgLatency} {formatDurationMs(summary.avgDurationMs ?? 0)}
          </div>
        ) : null}
      </div>
    </Dialog>
  );
};
