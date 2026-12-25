export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(bytes < 10 * 1024 ? 1 : 0)} KB`;
  }
  if (bytes < 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) {
    return "0 ms";
  }
  if (ms < 1) {
    return `${ms.toFixed(2)} ms`;
  }
  if (ms < 1000) {
    return `${ms.toFixed(ms < 100 ? 1 : 0)} ms`;
  }
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatClockTime(epochMs: number): string {
  const d = new Date(epochMs);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function formatCostUsd(cost: number | null | undefined): string {
  if (cost === null || cost === undefined || !Number.isFinite(cost)) {
    return "—";
  }
  if (cost === 0) {
    return "$0.00";
  }
  if (cost < 0.01) {
    return `$${cost.toFixed(4)}`;
  }
  return `$${cost.toFixed(3)}`;
}

export function formatTokens(n: number): string {
  return n.toLocaleString("en-US");
}

export type StatusBucket = "2xx" | "3xx" | "4xx" | "5xx" | "none";

export function classifyStatus(status: number | null): StatusBucket {
  if (status === null || status <= 0) {
    return "none";
  }
  if (status >= 200 && status < 300) {
    return "2xx";
  }
  if (status >= 300 && status < 400) {
    return "3xx";
  }
  if (status >= 400 && status < 500) {
    return "4xx";
  }
  return "5xx";
}

export function isAiEndpointHint(host: string, path: string, contentType: string | null): boolean {
  const hostL = host.toLowerCase();
  const qIdx = path.indexOf("?");
  const pathBase = (qIdx >= 0 ? path.slice(0, qIdx) : path).toLowerCase();

  if (
    hostL.includes("api.openai.com") ||
    hostL.includes("api.anthropic.com") ||
    hostL.includes("generativelanguage.googleapis.com") ||
    hostL.includes("openrouter.ai") ||
    hostL.includes("api.deepseek.com") ||
    hostL.includes("api.groq.com") ||
    hostL.includes("api.mistral.ai") ||
    hostL.includes("api.cohere.ai")
  ) {
    return true;
  }

  if (
    pathBase.includes("/v1/chat/completions") ||
    pathBase.includes("/v1/responses") ||
    pathBase.includes("/v1/messages") ||
    pathBase.includes(":streamgeneratecontent") ||
    pathBase.includes(":generatecontent") ||
    pathBase === "/mcp" ||
    pathBase.endsWith("/mcp") ||
    pathBase.startsWith("/mcp/")
  ) {
    return true;
  }

  if (
    contentType !== null &&
    contentType.toLowerCase().includes("text/event-stream") &&
    pathBase.includes("/v1/")
  ) {
    return true;
  }

  return false;
}

export function isMediaMime(contentType: string | null): "image" | "audio" | "video" | null {
  if (!contentType) {
    return null;
  }
  const lower = contentType.toLowerCase();
  if (lower.startsWith("image/")) {
    return "image";
  }
  if (lower.startsWith("audio/")) {
    return "audio";
  }
  if (lower.startsWith("video/")) {
    return "video";
  }
  return null;
}

export function isJsonMime(contentType: string | null): boolean {
  if (!contentType) {
    return false;
  }
  const lower = contentType.toLowerCase();
  return lower.includes("application/json") || lower.includes("+json");
}

export function isSseMime(contentType: string | null): boolean {
  return contentType !== null && contentType.toLowerCase().includes("text/event-stream");
}

export function isFormMime(contentType: string | null): boolean {
  return (
    contentType !== null && contentType.toLowerCase().includes("application/x-www-form-urlencoded")
  );
}
