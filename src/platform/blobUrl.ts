import { isMacPlatform } from "./keymap";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export interface FlowBlobUrlOptions {
  offset?: number;
  limit?: number;
  redact?: boolean;
}

export function buildFlowBlobUrl(
  flowId: number,
  part: "request" | "response",
  options: FlowBlobUrlOptions = {},
): string {
  const offset = options.offset ?? 0;
  const limit = options.limit ?? 65_536;
  const redact = options.redact ? "1" : "0";
  const isWin =
    !isMacPlatform() &&
    typeof navigator !== "undefined" &&
    /win/i.test(navigator.platform || navigator.userAgent);
  const origin = isWin ? "http://och-blob.localhost" : "och-blob://localhost";
  return `${origin}/flow/${flowId}/${part}?offset=${offset}&limit=${limit}&redact=${redact}`;
}

export function buildCasBlobUrl(hashHex: string, mime: string): string {
  const isWin =
    !isMacPlatform() &&
    typeof navigator !== "undefined" &&
    /win/i.test(navigator.platform || navigator.userAgent);
  const origin = isWin ? "http://och-blob.localhost" : "och-blob://localhost";
  return `${origin}/cas/${encodeURIComponent(hashHex)}?mime=${encodeURIComponent(mime)}`;
}

export interface BlobSliceResult {
  bytes: Uint8Array;
  text: string;
  contentType: string;
  rawSize: number;
  capturedSize: number;
  truncated: boolean;
}

const utf8Decoder = new TextDecoder("utf-8");

export async function fetchFlowBlobSliceFromProtocol(
  flowId: number,
  part: "request" | "response",
  options: FlowBlobUrlOptions = {},
): Promise<BlobSliceResult> {
  const url = buildFlowBlobUrl(flowId, part, options);
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Blob fetch failed (${res.status}): ${await res.text()}`);
  }
  const ab = await res.arrayBuffer();
  const bytes = new Uint8Array(ab);
  return {
    bytes,
    text: utf8Decoder.decode(bytes),
    contentType: res.headers.get("content-type") ?? "application/octet-stream",
    rawSize: Number(res.headers.get("x-och-raw-size") ?? bytes.byteLength),
    capturedSize: Number(res.headers.get("x-och-captured-size") ?? bytes.byteLength),
    truncated: res.headers.get("x-och-truncated") === "true",
  };
}
