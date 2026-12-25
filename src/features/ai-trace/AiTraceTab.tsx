import clsx from "clsx";
import React, { useEffect, useState } from "react";
import type { AiTraceDetailDto } from "../../bindings";
import { formatCostUsd, formatDurationMs, formatTokens } from "../../platform/formatters";
import { ipc, subscribeActiveStreamRaw } from "../../platform/ipc";
import { useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { CodeViewer } from "../../ui/CodeViewer";
import { IconChevronDown, IconChevronRight, IconDiff, IconSparkle } from "../../ui/icons";
import styles from "./aiTrace.module.css";

const TpsSparkline: React.FC<{ tps: number }> = ({ tps }) => {
  const baseline = Math.max(10, tps);
  const pts = [0.42, 0.78, 0.96, 1.05, 0.92, 1.0, 0.88, 0.95].map((f, idx) => {
    const x = idx * 6.5;
    const y = 16 - Math.min(14, (f * tps * 12) / baseline);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  return (
    <svg width="48" height="16" viewBox="0 0 48 16" aria-hidden="true">
      <polyline fill="none" stroke="var(--och-badge-ai)" strokeWidth="1.5" points={pts.join(" ")} />
    </svg>
  );
};

export const AiTraceTab: React.FC = () => {
  const selectedFlowId = useSessionStore((s) => s.selectedFlowId);
  const selectedFlowRow = useSessionStore((s) => s.selectedFlowRow);
  const openPromptDiff = useSessionStore((s) => s.openPromptDiff);

  const [traceState, setTraceState] = useState<{ flowId: number; data: AiTraceDetailDto | null }>({
    flowId: -1,
    data: null,
  });
  const trace =
    selectedFlowId !== null && traceState.flowId === selectedFlowId ? traceState.data : null;
  const [sysOpen, setSysOpen] = useState(false);
  const [toolsOpen, setToolsOpen] = useState(false);
  const [thinkingOpen, setThinkingOpen] = useState(true);
  const [showAllTurns, setShowAllTurns] = useState(false);

  useEffect(() => {
    if (selectedFlowId === null) {
      return;
    }
    let active = true;
    void ipc.aiGetTrace(selectedFlowId).then((t) => {
      if (active) {
        setTraceState({ flowId: selectedFlowId, data: t });
      }
    });

    let unsub: (() => void) | null = null;
    if (selectedFlowRow?.state === "streaming") {
      void subscribeActiveStreamRaw(selectedFlowId, (buf) => {
        try {
          const decoded = JSON.parse(new TextDecoder().decode(buf)) as AiTraceDetailDto;
          if (active) {
            setTraceState({ flowId: selectedFlowId, data: decoded });
          }
        } catch {
          // ignore partial chunks
        }
      }).then((fn) => {
        unsub = fn;
      });
    }

    return () => {
      active = false;
      unsub?.();
    };
  }, [selectedFlowId, selectedFlowRow?.state]);

  if (!trace || selectedFlowId === null) {
    return (
      <div className={styles.emptyPane}>
        <IconSparkle size={18} />
        <span>No structured LLM trace captured for this flow.</span>
      </div>
    );
  }

  const cacheHitPct =
    trace.inputTokens > 0 ? Math.round((trace.cachedTokens / trace.inputTokens) * 100) : 0;
  const sysText = trace.systemPrompts.join("\n\n");
  const estSysTokens = Math.ceil(sysText.length / 4);
  const sysSharePct =
    trace.inputTokens > 0 ? Math.min(100, Math.round((estSysTokens / trace.inputTokens) * 100)) : 0;
  const estToolsTokens = Math.ceil(
    trace.tools.reduce((acc, t) => acc + t.name.length + t.schemaJson.length, 0) / 4,
  );
  const collapseMiddle = !showAllTurns && trace.messages.length > 6;
  const visibleMessages = collapseMiddle
    ? [...trace.messages.slice(0, 1), ...trace.messages.slice(-3)]
    : trace.messages;

  return (
    <div className={styles.root} data-testid="ai-trace-view">
      <div className={styles.telemetry}>
        <Chip tone="ai">
          <IconSparkle size={10} />
          <span>
            {trace.provider} · {trace.model ?? "unknown"}
          </span>
        </Chip>

        <span className={clsx(styles.metricPill, (trace.ttftMs ?? 0) > 3000 && styles.metricWarn)}>
          TTFT: {trace.ttftMs !== null ? formatDurationMs(trace.ttftMs) : "—"}
        </span>

        {trace.tps !== null ? (
          <span className={styles.metricPill}>
            <span>{trace.tps.toFixed(1)} tok/s</span>
            <TpsSparkline tps={trace.tps} />
          </span>
        ) : null}

        <span className={styles.metricPill}>
          In: {formatTokens(trace.inputTokens)} · Out: {formatTokens(trace.outputTokens)}
          {trace.usageEstimated ? " (est)" : ""}
        </span>

        {trace.cachedTokens > 0 ? (
          <span className={clsx(styles.metricPill, styles.metricCache)}>
            Cache Hit {cacheHitPct}% ({formatTokens(trace.cachedTokens)} tok)
          </span>
        ) : null}

        <span className={styles.metricPill}>Cost: {formatCostUsd(trace.estimatedCostUsd)}</span>

        <Button
          size="small"
          variant="primary"
          onClick={() => openPromptDiff(trace.flowId)}
          style={{ marginLeft: "auto" }}
          data-testid="prompt-diff-btn"
        >
          <IconDiff size={12} />
          <span>Prompt Diff</span>
        </Button>
      </div>

      <div className={styles.streamScroll}>
        {trace.tools.length > 0 ? (
          <div className={styles.card}>
            <button
              type="button"
              className={styles.cardHeader}
              onClick={() => setToolsOpen((o) => !o)}
            >
              <span>
                {trace.tools.length} Tools Registered (~{formatTokens(estToolsTokens)} prompt
                tokens)
              </span>
              {toolsOpen ? <IconChevronDown size={12} /> : <IconChevronRight size={12} />}
            </button>
            {toolsOpen ? (
              <div className={styles.cardBody}>
                {trace.tools.map((tool) => (
                  <div key={tool.name} className={styles.toolCallCard}>
                    <div className={styles.toolCallHead}>
                      <strong>{tool.name}</strong>
                      <span style={{ color: "var(--och-text-secondary)" }}>
                        {tool.description ?? ""}
                      </span>
                    </div>
                    <CodeViewer value={tool.schemaJson} language="json" readOnly minHeight={60} />
                  </div>
                ))}
              </div>
            ) : null}
          </div>
        ) : null}

        {sysText ? (
          <div className={styles.card}>
            <button
              type="button"
              className={styles.cardHeader}
              onClick={() => setSysOpen((o) => !o)}
            >
              <span>
                System Prompt ({formatTokens(estSysTokens)} tok · {sysSharePct}% of input)
              </span>
              {sysOpen ? <IconChevronDown size={12} /> : <IconChevronRight size={12} />}
            </button>
            <div className={styles.cardBody}>
              {sysOpen ? sysText : sysText.split("\n").slice(0, 3).join("\n")}
            </div>
          </div>
        ) : null}

        {trace.messages.length > 0 ? (
          <div className={styles.card}>
            <div className={styles.cardHeader}>
              <span>Conversation History ({trace.messages.length} turns)</span>
            </div>
            <div>
              {visibleMessages.map((msg, idx) => (
                <React.Fragment key={idx}>
                  {collapseMiddle && idx === 1 ? (
                    <div
                      style={{
                        padding: "6px 10px",
                        borderBottom: "1px solid var(--och-border-hairline)",
                      }}
                    >
                      <Button size="small" onClick={() => setShowAllTurns(true)}>
                        Expand {trace.messages.length - 4} earlier turns…
                      </Button>
                    </div>
                  ) : null}
                  <div className={styles.msgItem}>
                    <div className={styles.msgRole}>
                      {msg.role}
                      {msg.toolCallId ? ` · ${msg.toolCallId}` : ""}
                    </div>
                    <div style={{ whiteSpace: "pre-wrap", fontSize: "var(--och-fs-xs)" }}>
                      {msg.content}
                    </div>
                  </div>
                </React.Fragment>
              ))}
            </div>
          </div>
        ) : null}

        {trace.thinkingText ? (
          <div className={clsx(styles.card, styles.thinkingCard)}>
            <button
              type="button"
              className={styles.cardHeader}
              onClick={() => setThinkingOpen((o) => !o)}
            >
              <span>Thinking / Reasoning Trace</span>
              {thinkingOpen ? <IconChevronDown size={12} /> : <IconChevronRight size={12} />}
            </button>
            {thinkingOpen ? <div className={styles.thinkingBody}>{trace.thinkingText}</div> : null}
          </div>
        ) : null}

        <div className={styles.card}>
          <div className={styles.cardHeader}>
            <span>Assistant Output</span>
            {trace.stopReason ? (
              <span className="mono" style={{ color: "var(--och-text-secondary)" }}>
                stop_reason: {trace.stopReason}
              </span>
            ) : null}
          </div>
          <div className={styles.cardBody}>
            {trace.assistantText || "(no text content emitted)"}
            {trace.toolCalls.map((tc, idx) => (
              <div key={`${tc.id}-${idx}`} className={styles.toolCallCard}>
                <div className={styles.toolCallHead}>
                  <span>
                    tool_call: <strong>{tc.name}</strong> ({tc.id || `#${idx}`})
                  </span>
                  <span className={tc.validJson ? styles.validBadge : styles.invalidBadge}>
                    {tc.validJson ? "Valid JSON" : "Malformed JSON"}
                  </span>
                </div>
                <CodeViewer value={tc.argumentsJson} language="json" readOnly minHeight={56} />
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
