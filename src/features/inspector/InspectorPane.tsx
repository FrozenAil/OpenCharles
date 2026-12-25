import clsx from "clsx";
import React, { Suspense, useEffect, useMemo, useState } from "react";
import type { FlowDetailDto, HeaderPairDto } from "../../bindings";
import { executeAction } from "../../platform/actions";
import {
  classifyStatus,
  formatBytes,
  formatDurationMs,
  isFormMime,
  isJsonMime,
  isMediaMime,
  isSseMime,
} from "../../platform/formatters";
import { buildCasBlobUrl, buildFlowBlobUrl, isTauriRuntime } from "../../platform/blobUrl";
import { getMediaPreviewUrl, ipc, readBlobSlice } from "../../platform/ipc";
import { formatJsonAsync, parseSseAsync, type SseFrameItem } from "../../platform/payloadClient";
import { useSessionStore, type InspectorTabId } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { IconBolt, IconCompose, IconCopy, IconRepeat } from "../../ui/icons";
import { Input } from "../../ui/Input";
import { JsonTree } from "../../ui/JsonTree";
import { Tabs, type TabItem } from "../../ui/Tabs";
import styles from "./inspector.module.css";

type LocalCodeLanguage = "json" | "html" | "xml" | "markdown" | "javascript" | "css" | "text";

function detectCodeLanguage(contentType: string | null): LocalCodeLanguage {
  if (!contentType) {
    return "text";
  }
  const lower = contentType.toLowerCase();
  if (lower.includes("json")) return "json";
  if (lower.includes("html")) return "html";
  if (lower.includes("xml") || lower.includes("svg")) return "xml";
  if (lower.includes("markdown")) return "markdown";
  if (lower.includes("javascript") || lower.includes("ecmascript")) return "javascript";
  if (lower.includes("css")) return "css";
  return "text";
}

const LazyCodeViewer = React.lazy(() =>
  import("../../ui/CodeViewer").then((m) => ({ default: m.CodeViewer })),
);
const LazyHexViewer = React.lazy(() =>
  import("../../ui/HexViewer").then((m) => ({ default: m.HexViewer })),
);
const LazyGrpcView = React.lazy(() => import("./GrpcView").then((m) => ({ default: m.GrpcView })));
const LazyWsFramesView = React.lazy(() =>
  import("./WsFramesView").then((m) => ({ default: m.WsFramesView })),
);

const CHUNK_LIMIT = 65_536;
const LARGE_BODY_THRESHOLD = 2 * 1024 * 1024;

type PayloadViewMode = "pretty" | "tree" | "form" | "raw" | "hex" | "sse";

interface BodyInspectorProps {
  flowId: number;
  part: "request" | "response";
  contentType: string | null;
  rawSize: number;
  blobHashHex: string | null;
  redacted: boolean;
  onCopied: (msg: string) => void;
}

const BodyInspector: React.FC<BodyInspectorProps> = ({
  flowId,
  part,
  contentType,
  rawSize,
  blobHashHex,
  redacted,
  onCopied,
}) => {
  const isLarge = rawSize > LARGE_BODY_THRESHOLD;
  const mediaKind = part === "response" ? isMediaMime(contentType) : null;
  const mediaUrl = mediaKind
    ? isTauriRuntime()
      ? blobHashHex
        ? buildCasBlobUrl(blobHashHex, contentType ?? "application/octet-stream")
        : buildFlowBlobUrl(flowId, "response", {
            offset: 0,
            limit: Math.max(rawSize, CHUNK_LIMIT),
          })
      : getMediaPreviewUrl(flowId)
    : null;
  const isJson = isJsonMime(contentType);
  const isSse = isSseMime(contentType);
  const isForm = isFormMime(contentType);

  const targetKey = `${flowId}:${part}`;
  const [modeState, setModeState] = useState<{ key: string; value: PayloadViewMode }>({
    key: "",
    value: isSse ? "sse" : "pretty",
  });
  const mode: PayloadViewMode =
    modeState.key === targetKey ? modeState.value : isSse ? "sse" : "pretty";
  const setMode = (next: PayloadViewMode): void => {
    setModeState({ key: targetKey, value: next });
  };

  const [offsetState, setOffsetState] = useState<{ key: string; value: number }>({
    key: "",
    value: 0,
  });
  const offset = offsetState.key === targetKey ? offsetState.value : 0;
  const setOffset = (next: number): void => {
    setOffsetState({ key: targetKey, value: next });
  };

  const fetchKey = `${targetKey}:${offset}:${redacted ? 1 : 0}`;
  const [payloadState, setPayloadState] = useState<{
    key: string;
    text: string;
    bytes: Uint8Array;
    capturedSize: number;
    truncated: boolean;
    prettyText: string;
    sseFrames: SseFrameItem[];
  }>({
    key: "",
    text: "",
    bytes: new Uint8Array(),
    capturedSize: rawSize,
    truncated: false,
    prettyText: "",
    sseFrames: [],
  });

  const isCurrent = payloadState.key === fetchKey;
  const text = isCurrent ? payloadState.text : "";
  const bytes = isCurrent ? payloadState.bytes : new Uint8Array();
  const capturedSize = isCurrent ? payloadState.capturedSize : rawSize;
  const truncated = isCurrent ? payloadState.truncated : false;
  const prettyText = isCurrent ? payloadState.prettyText : "";
  const sseFrames = isCurrent ? payloadState.sseFrames : [];
  const loading = !(mediaKind && mediaUrl) && !isCurrent;

  const formPairs = useMemo(() => {
    if (!isForm || !text) {
      return [];
    }
    const params = new URLSearchParams(text);
    const out: Array<[string, string]> = [];
    params.forEach((v, k) => out.push([k, v]));
    return out;
  }, [isForm, text]);

  useEffect(() => {
    if (mediaKind && mediaUrl) {
      return;
    }
    let active = true;
    const limit = isLarge ? CHUNK_LIMIT : 2 * 1024 * 1024;
    void readBlobSlice(flowId, part, { offset, limit, redact: redacted }).then(async (res) => {
      if (!active) {
        return;
      }
      let nextPretty = res.text;
      if (!isLarge && isJson && res.text.trim()) {
        try {
          nextPretty = await formatJsonAsync(res.text);
        } catch {
          nextPretty = res.text;
        }
      }
      let nextSse: SseFrameItem[] = [];
      if (isSse && res.text.trim()) {
        try {
          nextSse = await parseSseAsync(res.text);
        } catch {
          nextSse = [];
        }
      }
      if (active) {
        setPayloadState({
          key: fetchKey,
          text: res.text,
          bytes: res.bytes,
          capturedSize: res.capturedSize,
          truncated: res.truncated,
          prettyText: nextPretty,
          sseFrames: nextSse,
        });
      }
    });
    return () => {
      active = false;
    };
  }, [fetchKey, flowId, part, offset, redacted, isLarge, isJson, isSse, mediaKind, mediaUrl]);

  if (mediaKind && mediaUrl) {
    return (
      <div className={styles.bodyFill}>
        <div className={styles.mediaStage}>
          {mediaKind === "image" ? (
            <img src={mediaUrl} alt={`Flow ${flowId} response`} className={styles.mediaImg} />
          ) : mediaKind === "audio" ? (
            <audio controls preload="metadata" src={mediaUrl} />
          ) : (
            <video controls preload="metadata" src={mediaUrl} className={styles.mediaImg} />
          )}
          <span
            className="tabular mono"
            style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}
          >
            {contentType} · {formatBytes(rawSize)}
          </span>
        </div>
      </div>
    );
  }

  if (rawSize === 0 && !loading && text.length === 0) {
    return (
      <div className={styles.emptyPane}>
        <span>Empty {part} body</span>
      </div>
    );
  }

  return (
    <div className={styles.content}>
      <div className={styles.subBar}>
        <Chip active={mode === "pretty"} onClick={() => setMode("pretty")}>
          Pretty
        </Chip>
        {isJson && !isLarge ? (
          <Chip active={mode === "tree"} onClick={() => setMode("tree")}>
            Tree
          </Chip>
        ) : null}
        {isSse ? (
          <Chip active={mode === "sse"} onClick={() => setMode("sse")}>
            SSE Events ({sseFrames.length})
          </Chip>
        ) : null}
        {isForm ? (
          <Chip active={mode === "form"} onClick={() => setMode("form")}>
            Form
          </Chip>
        ) : null}
        <Chip active={mode === "raw"} onClick={() => setMode("raw")}>
          Raw
        </Chip>
        <Chip active={mode === "hex"} onClick={() => setMode("hex")}>
          Hex
        </Chip>
        <span
          className="tabular"
          style={{
            marginLeft: "auto",
            fontSize: "var(--och-fs-xs)",
            color: "var(--och-text-secondary)",
          }}
        >
          {loading ? "Loading…" : formatBytes(rawSize)}
        </span>
      </div>

      <div className={styles.bodyFill}>
        {truncated ? (
          <div className={styles.truncatedBanner}>
            Stream exceeded 32 MB storage cap (total transferred: {formatBytes(rawSize)}).
            Inspecting captured prefix.
          </div>
        ) : null}

        {mode === "tree" && isJson && !isLarge ? (
          <JsonTree jsonText={text} onCopied={onCopied} />
        ) : mode === "hex" ? (
          <Suspense fallback={<div className={styles.emptyPane}>Loading Hex viewer…</div>}>
            <LazyHexViewer bytes={bytes} baseOffset={offset} />
          </Suspense>
        ) : mode === "form" && isForm ? (
          <div className={styles.scrollPad}>
            <table className={styles.kvTable}>
              <tbody>
                {formPairs.map(([k, v], i) => (
                  <tr key={`${k}-${i}`}>
                    <th>{k}</th>
                    <td>{v}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : mode === "sse" && isSse ? (
          <div className={styles.sseList}>
            {sseFrames.map((f) => (
              <div key={f.index} className={styles.sseItem}>
                <span className="tabular" style={{ color: "var(--och-text-faint)" }}>
                  #{f.index + 1}
                </span>
                <span style={{ color: "var(--och-badge-ai)" }}>{f.event}</span>
                <span>{f.preview}</span>
              </div>
            ))}
          </div>
        ) : (
          <Suspense fallback={<div className={styles.emptyPane}>Loading Code editor…</div>}>
            <LazyCodeViewer
              value={mode === "pretty" && !isLarge ? prettyText : text}
              language={detectCodeLanguage(contentType)}
              readOnly
              chunked={
                isLarge || truncated
                  ? {
                      bannerText: `Large payload (${formatBytes(rawSize)}) — Chunked 64 KB window active (AST parsing disabled)`,
                      offset,
                      limit: CHUNK_LIMIT,
                      capturedSize,
                      onOffsetChange: setOffset,
                    }
                  : undefined
              }
            />
          </Suspense>
        )}
      </div>
    </div>
  );
};

const HeadersTable: React.FC<{ headers: HeaderPairDto[] }> = ({ headers }) => {
  const [filter, setFilter] = useState("");
  const shown = headers.filter(
    (h) =>
      !filter ||
      h.name.toLowerCase().includes(filter.toLowerCase()) ||
      h.value.toLowerCase().includes(filter.toLowerCase()),
  );
  return (
    <div className={styles.content}>
      <div className={styles.subBar}>
        <Input
          compact
          placeholder="Filter headers…"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          style={{ width: 220 }}
        />
        <span
          className="tabular"
          style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}
        >
          {shown.length} / {headers.length} headers (original casing preserved)
        </span>
      </div>
      <div className={styles.scrollPad}>
        <table className={styles.kvTable}>
          <tbody>
            {shown.map((h, idx) => (
              <tr key={`${h.name}-${idx}`}>
                <th>{h.name}</th>
                <td>{h.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export interface InspectorPaneProps {
  aiTraceSlot?: React.ReactNode;
}

export const InspectorPane: React.FC<InspectorPaneProps> = ({ aiTraceSlot }) => {
  const selectedFlowId = useSessionStore((s) => s.selectedFlowId);
  const selectedFlowRow = useSessionStore((s) => s.selectedFlowRow);
  const activeTab = useSessionStore((s) => s.activeInspectorTab);
  const redactedPreview = useSessionStore((s) => s.redactedPreview);
  const setActiveTab = useSessionStore((s) => s.setActiveInspectorTab);
  const setRedactedPreview = useSessionStore((s) => s.setRedactedPreview);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);
  const showToast = useSessionStore((s) => s.showToast);

  const detailKey = selectedFlowId !== null ? `${selectedFlowId}:${redactedPreview ? 1 : 0}` : "";
  const [detailState, setDetailState] = useState<{ key: string; data: FlowDetailDto | null }>({
    key: "",
    data: null,
  });
  const detail = detailKey && detailState.key === detailKey ? detailState.data : null;
  const [reqSubTab, setReqSubTab] = useState<"headers" | "query" | "body">("headers");
  const [resSubTab, setResSubTab] = useState<"body" | "headers" | "trailers">("body");

  useEffect(() => {
    if (selectedFlowId === null || !detailKey) {
      return;
    }
    let active = true;
    void ipc.flowGetDetail(selectedFlowId, redactedPreview).then((d) => {
      if (active) {
        setDetailState({ key: detailKey, data: d });
      }
    });
    return () => {
      active = false;
    };
  }, [selectedFlowId, redactedPreview, detailKey]);

  const queryParams = useMemo(() => {
    if (!detail) {
      return [];
    }
    try {
      const u = new URL(detail.url);
      const out: Array<[string, string]> = [];
      u.searchParams.forEach((v, k) => out.push([k, v]));
      return out;
    } catch {
      return [];
    }
  }, [detail]);

  if (selectedFlowId === null || !selectedFlowRow) {
    return (
      <section className={styles.pane} aria-label="Flow inspector">
        <div className={styles.emptyPane}>
          <span style={{ fontWeight: 600, color: "var(--och-text-primary)" }}>
            Select a flow to inspect
          </span>
          <span style={{ fontSize: "var(--och-fs-xs)" }}>
            Click any row in Structure or Sequence to view Headers, Body, Timing, TLS/JA3, or AI
            Trace.
          </span>
        </div>
      </section>
    );
  }

  const isAi = Boolean(selectedFlowRow.isAi || detail?.aiProvider);
  const tabs: TabItem<InspectorTabId>[] = [
    { id: "overview", label: "Overview" },
    { id: "request", label: "Request" },
    { id: "response", label: "Response" },
    ...(selectedFlowRow.isGrpc
      ? [{ id: "grpc" as InspectorTabId, label: "gRPC", badge: "Proto" }]
      : []),
    ...(selectedFlowRow.isWebSocket
      ? [{ id: "ws-frames" as InspectorTabId, label: "WS Frames" }]
      : []),
    { id: "timing", label: "Timing" },
    { id: "tls", label: "TLS" },
    {
      id: "ai-trace",
      label: "✦ AI Trace",
      badge: isAi ? (selectedFlowRow.aiModel ?? "AI") : undefined,
      isAi,
    },
  ];

  const statusBucket = classifyStatus(selectedFlowRow.status);
  const totalMs = Math.max(detail?.timing.totalMs ?? selectedFlowRow.durationMs, 0.01);
  const dnsMs = detail?.timing.dnsMs ?? 0;
  const tcpMs = detail?.timing.tcpConnectMs ?? 0;
  const tlsMs = detail?.timing.tlsHandshakeMs ?? 0;
  const ttfbMs = Math.max(0, (detail?.timing.ttfbMs ?? 0) - dnsMs - tcpMs - tlsMs);
  const dlMs = Math.max(0, totalMs - dnsMs - tcpMs - tlsMs - ttfbMs);
  const pct = (v: number): string =>
    `${Math.max(0, Math.min(100, (v / totalMs) * 100)).toFixed(2)}%`;

  const reqCt =
    detail?.requestHeaders.find((h) => h.name.toLowerCase() === "content-type")?.value ?? null;
  const resCt =
    detail?.summary.contentType ??
    detail?.responseHeaders.find((h) => h.name.toLowerCase() === "content-type")?.value ??
    null;

  return (
    <section className={styles.pane} aria-label="Flow inspector" data-testid="inspector-pane">
      <div className={styles.summaryBar}>
        <Chip tone={statusBucket === "2xx" ? "ok" : statusBucket === "5xx" ? "error" : "neutral"}>
          {selectedFlowRow.method}
        </Chip>
        <span
          className={styles.summaryUrl}
          title={
            detail?.url ??
            `${selectedFlowRow.scheme}://${selectedFlowRow.host}${selectedFlowRow.path}`
          }
        >
          {detail?.url ??
            `${selectedFlowRow.scheme}://${selectedFlowRow.host}${selectedFlowRow.path}`}
        </span>
        {selectedFlowRow.status !== null ? (
          <Chip
            tone={
              statusBucket === "2xx"
                ? "ok"
                : statusBucket === "4xx"
                  ? "warn"
                  : statusBucket === "5xx"
                    ? "error"
                    : "neutral"
            }
          >
            {selectedFlowRow.status}
          </Chip>
        ) : null}
        <div className={styles.summaryActions}>
          <Button size="small" onClick={() => executeAction("flow.repeat")} title="Repeat request">
            <IconRepeat size={11} />
            <span>Repeat</span>
          </Button>
          <Button size="small" onClick={() => executeAction("flow.compose")} title="Compose / Edit">
            <IconCompose size={11} />
            <span>Compose</span>
          </Button>
          <Button size="small" onClick={() => executeAction("flow.copyCurl")} title="Copy as cURL">
            <IconCopy size={11} />
            <span>cURL</span>
          </Button>
        </div>
      </div>

      <Tabs items={tabs} activeId={activeTab} onSelect={setActiveTab} />

      <div className={styles.content}>
        {activeTab === "overview" ? (
          <div className={styles.scrollPad}>
            {selectedFlowRow.state === "tunneled" && !selectedFlowRow.mitm ? (
              <div className={styles.tunnelCard}>
                <strong>Passthrough TLS Tunnel (Not Decrypted)</strong>
                <span style={{ fontSize: "var(--och-fs-xs)" }}>
                  Enable SSL Proxying for <code className="mono">{selectedFlowRow.host}</code> to
                  inspect HTTP headers, payloads, and AI traces.
                </span>
                <div>
                  <Button
                    size="small"
                    variant="primary"
                    onClick={() => {
                      void ipc
                        .sslProxyingQuickToggleHost(
                          selectedFlowRow.host,
                          selectedFlowRow.port,
                          true,
                        )
                        .then(async () => {
                          await refreshHostMetadata();
                          showToast(`Enabled SSL Proxying for ${selectedFlowRow.host}`);
                        });
                    }}
                  >
                    <IconBolt size={11} />
                    <span>Enable SSL Proxying for {selectedFlowRow.host}</span>
                  </Button>
                </div>
              </div>
            ) : null}

            <h3 className={styles.sectionTitle}>General</h3>
            <table className={styles.kvTable}>
              <tbody>
                <tr>
                  <th>Flow ID</th>
                  <td className="tabular">{selectedFlowRow.id}</td>
                </tr>
                <tr>
                  <th>URL</th>
                  <td>
                    {detail?.url ??
                      `${selectedFlowRow.scheme}://${selectedFlowRow.host}${selectedFlowRow.path}`}
                  </td>
                </tr>
                <tr>
                  <th>HTTP Version</th>
                  <td>{detail?.httpVersion ?? "HTTP/1.1"}</td>
                </tr>
                <tr>
                  <th>Status</th>
                  <td className="tabular">{selectedFlowRow.status ?? selectedFlowRow.state}</td>
                </tr>
                <tr>
                  <th>Duration</th>
                  <td className="tabular">{formatDurationMs(totalMs)}</td>
                </tr>
                <tr>
                  <th>Process</th>
                  <td>
                    {detail?.process
                      ? `${detail.process.name} (PID ${detail.process.pid})`
                      : "Unknown"}
                  </td>
                </tr>
                {detail?.ruleBadge ? (
                  <tr>
                    <th>Rule Hit</th>
                    <td>{detail.ruleBadge}</td>
                  </tr>
                ) : null}
                {detail?.aiProvider ? (
                  <tr>
                    <th>AI Protocol</th>
                    <td>{detail.aiProvider}</td>
                  </tr>
                ) : null}
                <tr>
                  <th>Sizes (Req / Res)</th>
                  <td className="tabular">
                    {formatBytes(selectedFlowRow.reqBytes)} /{" "}
                    {formatBytes(selectedFlowRow.resBytes)}
                  </td>
                </tr>
                {detail?.responseBody ? (
                  <tr>
                    <th>L3 CAS Storage</th>
                    <td className="tabular">
                      {detail.responseBody.hashHex} ({formatBytes(detail.responseBody.storedSize)}{" "}
                      stored
                      {detail.responseBody.compressed ? ", zstd" : ""}
                      {detail.responseBody.isInline ? ", inline L2" : ""})
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        ) : null}

        {activeTab === "request" ? (
          <div className={styles.content}>
            <div className={styles.subBar}>
              <Chip active={reqSubTab === "headers"} onClick={() => setReqSubTab("headers")}>
                Headers ({detail?.requestHeaders.length ?? 0})
              </Chip>
              <Chip active={reqSubTab === "query"} onClick={() => setReqSubTab("query")}>
                Query ({queryParams.length})
              </Chip>
              <Chip active={reqSubTab === "body"} onClick={() => setReqSubTab("body")}>
                Body ({formatBytes(selectedFlowRow.reqBytes)})
              </Chip>
              <Chip
                tone={redactedPreview ? "ok" : "neutral"}
                active={redactedPreview}
                onClick={() => setRedactedPreview(!redactedPreview)}
                style={{ marginLeft: "auto" }}
              >
                {redactedPreview ? "Redacted Preview: ON" : "Redacted Preview: OFF"}
              </Chip>
            </div>
            {reqSubTab === "headers" ? (
              <HeadersTable headers={detail?.requestHeaders ?? []} />
            ) : reqSubTab === "query" ? (
              <div className={styles.scrollPad}>
                <table className={styles.kvTable}>
                  <tbody>
                    {queryParams.map(([k, v], i) => (
                      <tr key={`${k}-${i}`}>
                        <th>{k}</th>
                        <td>{v}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <BodyInspector
                flowId={selectedFlowId}
                part="request"
                contentType={reqCt}
                rawSize={detail?.requestBody?.rawSize ?? selectedFlowRow.reqBytes}
                blobHashHex={detail?.requestBody?.hashHex ?? null}
                redacted={redactedPreview}
                onCopied={showToast}
              />
            )}
          </div>
        ) : null}

        {activeTab === "response" ? (
          <div className={styles.content}>
            <div className={styles.subBar}>
              <Chip active={resSubTab === "body"} onClick={() => setResSubTab("body")}>
                Body ({formatBytes(detail?.responseBody?.rawSize ?? selectedFlowRow.resBytes)})
              </Chip>
              <Chip active={resSubTab === "headers"} onClick={() => setResSubTab("headers")}>
                Headers ({detail?.responseHeaders.length ?? 0})
              </Chip>
              {(detail?.responseTrailers.length ?? 0) > 0 ? (
                <Chip active={resSubTab === "trailers"} onClick={() => setResSubTab("trailers")}>
                  Trailers ({detail?.responseTrailers.length ?? 0})
                </Chip>
              ) : null}
              <Chip
                tone={redactedPreview ? "ok" : "neutral"}
                active={redactedPreview}
                onClick={() => setRedactedPreview(!redactedPreview)}
                style={{ marginLeft: "auto" }}
                data-testid="redacted-preview-toggle"
              >
                {redactedPreview ? "Redacted Preview: ON" : "Redacted Preview: OFF"}
              </Chip>
            </div>
            {resSubTab === "body" ? (
              <BodyInspector
                flowId={selectedFlowId}
                part="response"
                contentType={resCt}
                rawSize={detail?.responseBody?.rawSize ?? selectedFlowRow.resBytes}
                blobHashHex={detail?.responseBody?.hashHex ?? null}
                redacted={redactedPreview}
                onCopied={showToast}
              />
            ) : resSubTab === "trailers" ? (
              <HeadersTable headers={detail?.responseTrailers ?? []} />
            ) : (
              <HeadersTable headers={detail?.responseHeaders ?? []} />
            )}
          </div>
        ) : null}

        {activeTab === "grpc" ? (
          <Suspense fallback={<div className={styles.emptyPane}>Loading gRPC inspector…</div>}>
            <LazyGrpcView flowId={selectedFlowId} redacted={redactedPreview} />
          </Suspense>
        ) : null}

        {activeTab === "ws-frames" ? (
          <Suspense fallback={<div className={styles.emptyPane}>Loading WebSocket frames…</div>}>
            <LazyWsFramesView flowId={selectedFlowId} redacted={redactedPreview} />
          </Suspense>
        ) : null}

        {activeTab === "timing" ? (
          <div className={styles.scrollPad}>
            <h3 className={styles.sectionTitle}>Waterfall Breakdown</h3>
            {[
              { label: "DNS Lookup", ms: dnsMs, start: 0, cls: styles.wfDns },
              { label: "TCP Connect", ms: tcpMs, start: dnsMs, cls: styles.wfTcp },
              { label: "TLS Handshake", ms: tlsMs, start: dnsMs + tcpMs, cls: styles.wfTls },
              {
                label: isAi ? "TTFT / Wait" : "TTFB (Wait)",
                ms: ttfbMs,
                start: dnsMs + tcpMs + tlsMs,
                cls: styles.wfTtfb,
              },
              {
                label: isAi ? "Streaming Gen" : "Content Download",
                ms: dlMs,
                start: dnsMs + tcpMs + tlsMs + ttfbMs,
                cls: styles.wfDownload,
              },
            ].map((seg) => (
              <div key={seg.label} className={styles.waterfallRow}>
                <span>{seg.label}</span>
                <div className={styles.waterfallTrack}>
                  <div
                    className={clsx(styles.waterfallBar, seg.cls)}
                    style={{ left: pct(seg.start), width: pct(seg.ms) }}
                  />
                </div>
                <span className="tabular mono" style={{ textAlign: "right" }}>
                  {formatDurationMs(seg.ms)}
                </span>
              </div>
            ))}
          </div>
        ) : null}

        {activeTab === "tls" ? (
          <div className={styles.scrollPad}>
            <h3 className={styles.sectionTitle}>TLS Handshake & Fingerprint</h3>
            {detail?.tls ? (
              <table className={styles.kvTable}>
                <tbody>
                  <tr>
                    <th>MITM Decision</th>
                    <td>
                      {detail.tls.pinnedBypass
                        ? "Auto-Bypassed (Pinning)"
                        : detail.tls.mitmApplied
                          ? "Decrypted (MITM)"
                          : "Passthrough Tunnel"}
                    </td>
                  </tr>
                  <tr>
                    <th>SNI</th>
                    <td>{detail.tls.sni ?? "—"}</td>
                  </tr>
                  <tr>
                    <th>ALPN</th>
                    <td>{detail.tls.alpn.join(", ") || "—"}</td>
                  </tr>
                  <tr>
                    <th>TLS Version</th>
                    <td className="tabular">
                      {detail.tls.tlsVersion === 0x0304
                        ? "TLS 1.3"
                        : detail.tls.tlsVersion === 0x0303
                          ? "TLS 1.2"
                          : detail.tls.tlsVersion
                            ? `0x${detail.tls.tlsVersion.toString(16)}`
                            : "—"}
                    </td>
                  </tr>
                  <tr>
                    <th>JA3 Hash</th>
                    <td className="mono">{detail.tls.ja3Hash ?? "—"}</td>
                  </tr>
                  <tr>
                    <th>JA3 Raw</th>
                    <td className="mono">{detail.tls.ja3Raw ?? "—"}</td>
                  </tr>
                  <tr>
                    <th>Cipher Suites</th>
                    <td className="mono">
                      {detail.tls.cipherSuites.map((c) => `0x${c.toString(16)}`).join(", ")}
                    </td>
                  </tr>
                </tbody>
              </table>
            ) : (
              <div className={styles.emptyPane}>
                <span>No TLS metadata recorded for this plain HTTP flow.</span>
              </div>
            )}
          </div>
        ) : null}

        {activeTab === "ai-trace" ? aiTraceSlot : null}
      </div>
    </section>
  );
};
