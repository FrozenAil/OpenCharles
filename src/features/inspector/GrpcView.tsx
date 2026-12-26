import React, { useEffect, useState } from "react";
import type { GrpcFlowInspectionDto, ProtoStatusDto } from "../../bindings";
import { ipc } from "../../platform/ipc";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { CodeViewer } from "../../ui/CodeViewer";
import { Input } from "../../ui/Input";
import styles from "./inspector.module.css";

function tierLabel(
  tier: string,
  labels: { proto: string; reflection: string; wire: string },
): { label: string; tone: "ok" | "accent" | "warn" } {
  if (tier === "protox") {
    return { label: labels.proto, tone: "ok" };
  }
  if (tier === "reflection") {
    return { label: labels.reflection, tone: "accent" };
  }
  return { label: labels.wire, tone: "warn" };
}

export interface GrpcViewProps {
  flowId: number;
  redacted: boolean;
}

export const GrpcView: React.FC<GrpcViewProps> = ({ flowId, redacted }) => {
  const { t } = useI18n();
  const showToast = useSessionStore((s) => s.showToast);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);

  const loadKey = `${flowId}:${redacted ? 1 : 0}`;
  const [dataState, setDataState] = useState<{
    key: string;
    inspection: GrpcFlowInspectionDto | null;
    protoStatus: ProtoStatusDto | null;
  }>({ key: "", inspection: null, protoStatus: null });
  const [rootsOpen, setRootsOpen] = useState(false);
  const [rootInput, setRootInput] = useState("");

  const isCurrent = dataState.key === loadKey;
  const inspection = isCurrent ? dataState.inspection : null;
  const protoStatus = isCurrent ? dataState.protoStatus : null;
  const loading = !isCurrent;

  useEffect(() => {
    let active = true;
    void Promise.all([ipc.grpcInspectFlow(flowId, redacted), ipc.protoStatus()]).then(
      ([ins, ps]) => {
        if (!active) {
          return;
        }
        setDataState({ key: loadKey, inspection: ins, protoStatus: ps });
      },
    );
    return () => {
      active = false;
    };
  }, [loadKey, flowId, redacted]);

  const handleReload = async (): Promise<void> => {
    const ps = await ipc.protoReload();
    const ins = await ipc.grpcInspectFlow(flowId, redacted);
    setDataState({ key: loadKey, inspection: ins, protoStatus: ps });
    await refreshHostMetadata();
    showToast(`Reloaded .proto workspace (${ps.loadedFiles} file(s))`);
  };

  const handleAddRoot = async (): Promise<void> => {
    const trimmed = rootInput.trim();
    if (!trimmed || !protoStatus) {
      return;
    }
    const nextRoots = [...protoStatus.config.roots, trimmed];
    const ps = await ipc.protoSetWorkspace({
      roots: nextRoots,
      files: protoStatus.config.files,
    });
    setRootInput("");
    const ins = await ipc.grpcInspectFlow(flowId, redacted);
    setDataState({ key: loadKey, inspection: ins, protoStatus: ps });
    await refreshHostMetadata();
    showToast(`Compiled .proto roots (${ps.loadedFiles} file(s))`);
  };

  const handleRemoveRoot = async (idx: number): Promise<void> => {
    if (!protoStatus) {
      return;
    }
    const nextRoots = protoStatus.config.roots.filter((_, i) => i !== idx);
    const ps = await ipc.protoSetWorkspace({
      roots: nextRoots,
      files: protoStatus.config.files,
    });
    setDataState((cur) => ({ ...cur, key: loadKey, protoStatus: ps }));
    await refreshHostMetadata();
  };

  if (loading || !inspection) {
    return (
      <div className={styles.emptyPane}>
        <span>{t.grpc.loading}</span>
      </div>
    );
  }

  const tier = tierLabel(inspection.decodeTier, {
    proto: t.grpc.tierProto,
    reflection: t.grpc.tierReflection,
    wire: t.grpc.tierWire,
  });

  return (
    <div className={styles.content} data-testid="grpc-view">
      <div className={styles.subBar}>
        <Chip tone="ok">{inspection.protocol}</Chip>
        <Chip tone={tier.tone} data-testid="grpc-decode-tier">
          {tier.label}
        </Chip>
        <span className="mono" style={{ fontSize: "var(--och-fs-xs)" }}>
          {inspection.serviceMethod}
        </span>
        <div style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
          <Button
            size="small"
            onClick={() => setRootsOpen((v) => !v)}
            data-testid="proto-roots-btn"
          >
            {t.grpc.manageProto(protoStatus?.loadedFiles ?? 0)}
          </Button>
          <Button size="small" onClick={() => void handleReload()} data-testid="proto-reload-btn">
            {t.common.reload}
          </Button>
        </div>
      </div>

      {rootsOpen && protoStatus ? (
        <div
          style={{
            padding: 10,
            borderBottom: "1px solid var(--och-border-hairline)",
            background: "var(--och-bg-elevated)",
            display: "flex",
            flexDirection: "column",
            gap: 6,
          }}
        >
          <div style={{ display: "flex", gap: 6 }}>
            <Input
              compact
              value={rootInput}
              onChange={(e) => setRootInput(e.target.value)}
              placeholder={t.grpc.protoPlaceholder}
              style={{ flex: 1 }}
            />
            <Button size="small" variant="primary" onClick={() => void handleAddRoot()}>
              {t.grpc.addRoot}
            </Button>
          </div>
          {protoStatus.config.roots.map((r, i) => (
            <div
              key={`${r}-${i}`}
              style={{
                display: "flex",
                justifyContent: "space-between",
                fontSize: "var(--och-fs-xs)",
              }}
            >
              <span className="mono">{r}</span>
              <Button size="small" variant="ghost" onClick={() => void handleRemoveRoot(i)}>
                {t.common.remove}
              </Button>
            </div>
          ))}
          {protoStatus.lastError ? (
            <div style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-status-5xx)" }}>
              {protoStatus.lastError}
            </div>
          ) : null}
        </div>
      ) : null}

      <div className={styles.scrollPad}>
        {inspection.statusSummary ? (
          <div
            style={{
              padding: 10,
              marginBottom: 12,
              borderRadius: 7,
              border: `1px solid ${inspection.statusSummary.code === 0 ? "var(--och-status-2xx)" : "var(--och-status-5xx)"}`,
              background:
                inspection.statusSummary.code === 0
                  ? "var(--och-status-2xx-bg)"
                  : "var(--och-status-5xx-bg)",
            }}
            data-testid="grpc-status-card"
          >
            <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 4 }}>
              <strong>
                google.rpc.Status: {inspection.statusSummary.codeName} (
                {inspection.statusSummary.code})
              </strong>
              {inspection.statusSummary.trailersOnly ? (
                <Chip tone="neutral">{t.grpc.trailersOnly}</Chip>
              ) : null}
            </div>
            {inspection.statusSummary.message ? (
              <div style={{ fontSize: "var(--och-fs-xs)", marginBottom: 6 }}>
                {inspection.statusSummary.message}
              </div>
            ) : null}
            {inspection.statusSummary.details.map((d, i) => (
              <div key={`${d.typeUrl}-${i}`} style={{ marginTop: 6 }}>
                <div style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
                  Any: <span className="mono">{d.typeUrl}</span> ({d.decodeTier})
                </div>
                <pre className="mono" style={{ margin: "4px 0 0", fontSize: "var(--och-fs-xs)" }}>
                  {d.jsonText}
                </pre>
              </div>
            ))}
          </div>
        ) : null}

        {inspection.connectEndStream ? (
          <div style={{ marginBottom: 12 }}>
            <h3 className={styles.sectionTitle}>{t.grpc.connectEndStream}</h3>
            <pre className="mono" style={{ fontSize: "var(--och-fs-xs)", margin: 0 }}>
              {JSON.stringify(inspection.connectEndStream, null, 2)}
            </pre>
          </div>
        ) : null}

        <h3 className={styles.sectionTitle}>
          {t.grpc.reqMessages(inspection.requestFrames.length)}
        </h3>
        {inspection.requestFrames.map((f) => (
          <div
            key={`req-${f.index}`}
            style={{
              marginBottom: 10,
              border: "1px solid var(--och-border-hairline)",
              borderRadius: 7,
              overflow: "hidden",
            }}
          >
            <div className={styles.subBar}>
              <strong>#{f.index + 1}</strong>
              <span className="mono">{f.messageType ?? t.common.unknown}</span>
              <span className="tabular" style={{ marginLeft: "auto" }}>
                {f.rawLen} B{f.compressed ? t.grpc.compressed : ""}
              </span>
            </div>
            <CodeViewer value={f.jsonText} language="json" readOnly minHeight={100} />
          </div>
        ))}

        <h3 className={styles.sectionTitle}>
          {t.grpc.resMessages(inspection.responseFrames.length)}
        </h3>
        {inspection.responseFrames.map((f) => (
          <div
            key={`res-${f.index}`}
            style={{
              marginBottom: 10,
              border: "1px solid var(--och-border-hairline)",
              borderRadius: 7,
              overflow: "hidden",
            }}
          >
            <div className={styles.subBar}>
              <strong>#{f.index + 1}</strong>
              <span className="mono">{f.messageType ?? t.common.unknown}</span>
              <span className="tabular" style={{ marginLeft: "auto" }}>
                {f.rawLen} B{f.compressed ? t.grpc.compressed : ""}
              </span>
            </div>
            <CodeViewer value={f.jsonText} language="json" readOnly minHeight={100} />
          </div>
        ))}

        <h3 className={styles.sectionTitle}>
          {t.grpc.trailers(inspection.responseTrailers.length)}
        </h3>
        {inspection.responseTrailers.length > 0 ? (
          <table className={styles.kvTable} data-testid="grpc-trailers-table">
            <tbody>
              {inspection.responseTrailers.map((tRow, i) => (
                <tr key={`${tRow.name}-${i}`}>
                  <th>{tRow.name}</th>
                  <td>{tRow.value}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
            {t.grpc.noTrailers}
          </div>
        )}
      </div>
    </div>
  );
};
