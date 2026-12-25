import { isAiEndpointHint } from "./formatters";

export const OCHV_HEADER_BYTES = 52;
export const OCHV_VERSION = 1;
export const OCHV_HEADER_FLAG_EXT_V1_1 = 0x01;

export type FlowStateName =
  | "pending"
  | "streaming"
  | "completed"
  | "tunneled"
  | "blocked"
  | "failed"
  | "paused";

export interface HostTreeNodeView {
  host: string;
  scheme: string;
  port: number;
  flowCount: number;
  totalBytes: number;
  errorCount: number;
  focused: boolean;
}

export interface FlowRow {
  id: number;
  state: FlowStateName;
  stateTag: number;
  rowFlags: number;
  mitm: boolean;
  isAi: boolean;
  hasRuleHit: boolean;
  pinnedBypass: boolean;
  isWebSocket: boolean;
  isGrpc: boolean;
  isThrottled: boolean;
  port: number;
  rawStatus: number;
  status: number | null;
  scheme: string;
  method: string;
  host: string;
  path: string;
  contentType: string | null;
  reqBytes: number;
  resBytes: number;
  startedAtMs: number;
  durationMs: number;
  error: string | null;
  aiModel: string | null;
  ruleBadge: string | null;
  processName: string | null;
}

export interface DecodedViewportFrame {
  revision: number;
  totalFlows: number;
  matchedFlows: number;
  otherHostsCount: number;
  offset: number;
  hostTree: HostTreeNodeView[];
  rows: FlowRow[];
  reusedRowCount: number;
  skippedSameRevision: boolean;
}

const utf8Decoder = new TextDecoder("utf-8");
const utf8Encoder = new TextEncoder();

const STATE_NAMES: ReadonlyArray<FlowStateName> = [
  "pending",
  "streaming",
  "completed",
  "tunneled",
  "blocked",
  "failed",
  "paused",
];

function stateTagToName(tag: number): FlowStateName {
  return STATE_NAMES[tag] ?? "pending";
}

function stateNameToTag(name: FlowStateName): number {
  const idx = STATE_NAMES.indexOf(name);
  return idx >= 0 ? idx : 0;
}

function readU64AsNumber(view: DataView, offset: number): number {
  const low = view.getUint32(offset, true);
  const high = view.getUint32(offset + 4, true);
  return high * 0x1_0000_0000 + low;
}

function writeU64FromNumber(view: DataView, offset: number, value: number): void {
  const safe = Math.max(0, Math.floor(value));
  const low = safe >>> 0;
  const high = Math.floor(safe / 0x1_0000_0000) >>> 0;
  view.setUint32(offset, low, true);
  view.setUint32(offset + 4, high, true);
}

export class OchvDecoderSession {
  private lastRevision = -1;
  private lastByteLength = -1;
  private lastSnapshot: DecodedViewportFrame | null = null;
  private rowCache = new Map<number, FlowRow>();

  reset(): void {
    this.lastRevision = -1;
    this.lastByteLength = -1;
    this.lastSnapshot = null;
    this.rowCache.clear();
  }

  invalidateQuery(): void {
    this.lastRevision = -1;
  }

  decode(buffer: ArrayBuffer | Uint8Array, force = false): DecodedViewportFrame {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    if (bytes.byteLength < OCHV_HEADER_BYTES) {
      throw new Error(`OCHV frame too short: ${bytes.byteLength} < ${OCHV_HEADER_BYTES}`);
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

    if (bytes[0] !== 0x4f || bytes[1] !== 0x43 || bytes[2] !== 0x48 || bytes[3] !== 0x56) {
      throw new Error("Invalid OCHV frame magic");
    }

    const version = view.getUint8(4);
    if (version !== OCHV_VERSION) {
      throw new Error(`Unsupported OCHV version: ${version}`);
    }

    const headerFlags = view.getUint8(5);
    const hasExtV11 = (headerFlags & OCHV_HEADER_FLAG_EXT_V1_1) !== 0;
    const revision = readU64AsNumber(view, 8);
    const totalFlows = readU64AsNumber(view, 16);
    const matchedFlows = readU64AsNumber(view, 24);
    const otherHostsCount = readU64AsNumber(view, 32);
    const offset = view.getUint32(40, true);
    const treeLen = view.getUint32(44, true);
    const rowsLen = view.getUint32(48, true);

    if (
      !force &&
      revision === this.lastRevision &&
      this.lastSnapshot !== null &&
      bytes.byteLength === this.lastByteLength &&
      offset === this.lastSnapshot.offset &&
      matchedFlows === this.lastSnapshot.matchedFlows &&
      otherHostsCount === this.lastSnapshot.otherHostsCount &&
      rowsLen === this.lastSnapshot.rows.length
    ) {
      return {
        ...this.lastSnapshot,
        reusedRowCount: this.lastSnapshot.rows.length,
        skippedSameRevision: true,
      };
    }

    let pos = OCHV_HEADER_BYTES;

    const readStr = (): string => {
      if (pos + 4 > bytes.byteLength) {
        throw new Error("Truncated OCHV string length");
      }
      const len = view.getUint32(pos, true);
      pos += 4;
      if (pos + len > bytes.byteLength) {
        throw new Error("Truncated OCHV string payload");
      }
      const str = utf8Decoder.decode(bytes.subarray(pos, pos + len));
      pos += len;
      return str;
    };

    const readOptStr = (): string | null => {
      if (pos + 1 > bytes.byteLength) {
        throw new Error("Truncated OCHV optional string flag");
      }
      const present = view.getUint8(pos);
      pos += 1;
      return present === 0 ? null : readStr();
    };

    const hostTree: HostTreeNodeView[] = new Array<HostTreeNodeView>(treeLen);
    for (let i = 0; i < treeLen; i += 1) {
      const host = readStr();
      const scheme = readStr();
      if (pos + 27 > bytes.byteLength) {
        throw new Error("Truncated OCHV host tree node");
      }
      const port = view.getUint16(pos, true);
      pos += 2;
      const flowCount = readU64AsNumber(view, pos);
      pos += 8;
      const totalBytes = readU64AsNumber(view, pos);
      pos += 8;
      const errorCount = readU64AsNumber(view, pos);
      pos += 8;
      const focused = view.getUint8(pos) !== 0;
      pos += 1;
      hostTree[i] = {
        host,
        scheme,
        port,
        flowCount,
        totalBytes,
        errorCount,
        focused,
      };
    }

    const nextCache = new Map<number, FlowRow>();
    const rows: FlowRow[] = new Array<FlowRow>(rowsLen);
    let reusedRowCount = 0;

    for (let i = 0; i < rowsLen; i += 1) {
      if (pos + 14 > bytes.byteLength) {
        throw new Error("Truncated OCHV row header");
      }
      const id = readU64AsNumber(view, pos);
      pos += 8;
      const stateTag = view.getUint8(pos);
      pos += 1;
      const rowFlags = view.getUint8(pos);
      pos += 1;
      const port = view.getUint16(pos, true);
      pos += 2;
      const rawStatus = view.getUint16(pos, true);
      pos += 2;
      const scheme = readStr();
      const method = readStr();
      const host = readStr();
      const path = readStr();
      const contentType = readOptStr();
      if (pos + 32 > bytes.byteLength) {
        throw new Error("Truncated OCHV row metrics");
      }
      const reqBytes = readU64AsNumber(view, pos);
      pos += 8;
      const resBytes = readU64AsNumber(view, pos);
      pos += 8;
      const startedAtMs = readU64AsNumber(view, pos);
      pos += 8;
      const durationMs = view.getFloat64(pos, true);
      pos += 8;
      const error = readOptStr();

      let aiModel: string | null = null;
      let ruleBadge: string | null = null;
      let processName: string | null = null;
      if (hasExtV11) {
        aiModel = readOptStr();
        ruleBadge = readOptStr();
        processName = readOptStr();
      }

      const prev = this.rowCache.get(id);
      if (
        prev !== undefined &&
        prev.stateTag === stateTag &&
        prev.rawStatus === rawStatus &&
        prev.reqBytes === reqBytes &&
        prev.resBytes === resBytes &&
        prev.durationMs === durationMs &&
        prev.rowFlags === rowFlags &&
        prev.error === error &&
        prev.aiModel === aiModel &&
        prev.ruleBadge === ruleBadge &&
        prev.processName === processName &&
        prev.method === method &&
        prev.scheme === scheme &&
        prev.host === host &&
        prev.port === port &&
        prev.path === path
      ) {
        rows[i] = prev;
        nextCache.set(id, prev);
        reusedRowCount += 1;
        continue;
      }

      const mitm = (rowFlags & 0x01) !== 0;
      const isAiFlag = (rowFlags & 0x02) !== 0;
      const hasRuleHit = (rowFlags & 0x04) !== 0;
      const pinnedBypass = (rowFlags & 0x08) !== 0;
      const isWebSocket = (rowFlags & 0x10) !== 0;
      const isGrpc = (rowFlags & 0x20) !== 0;
      const isThrottled = (rowFlags & 0x40) !== 0;
      const isAi = isAiFlag || isAiEndpointHint(host, path, contentType);

      const row: FlowRow = {
        id,
        state: stateTagToName(stateTag),
        stateTag,
        rowFlags,
        mitm,
        isAi,
        hasRuleHit,
        pinnedBypass,
        isWebSocket,
        isGrpc,
        isThrottled,
        port,
        rawStatus,
        status: rawStatus === 0 ? null : rawStatus,
        scheme,
        method,
        host,
        path,
        contentType,
        reqBytes,
        resBytes,
        startedAtMs,
        durationMs,
        error,
        aiModel,
        ruleBadge,
        processName,
      };
      rows[i] = row;
      nextCache.set(id, row);
    }

    this.rowCache = nextCache;
    this.lastRevision = revision;
    this.lastByteLength = bytes.byteLength;
    const decoded: DecodedViewportFrame = {
      revision,
      totalFlows,
      matchedFlows,
      otherHostsCount,
      offset,
      hostTree,
      rows,
      reusedRowCount,
      skippedSameRevision: false,
    };
    this.lastSnapshot = decoded;
    return decoded;
  }
}

export interface EncodeViewportInput {
  revision: number;
  totalFlows: number;
  matchedFlows: number;
  otherHostsCount: number;
  offset: number;
  hostTree: HostTreeNodeView[];
  rows: ReadonlyArray<{
    id: number;
    state: FlowStateName;
    rowFlags?: number;
    mitm: boolean;
    port: number;
    status: number | null;
    scheme: string;
    method: string;
    host: string;
    path: string;
    contentType: string | null;
    reqBytes: number;
    resBytes: number;
    startedAtMs: number;
    durationMs: number;
    error: string | null;
    aiModel?: string | null;
    ruleBadge?: string | null;
    processName?: string | null;
  }>;
  includeExtV11?: boolean;
}

export function encodeOchvFrame(input: EncodeViewportInput): ArrayBuffer {
  const chunks: Uint8Array[] = [];
  let totalLen = OCHV_HEADER_BYTES;

  const pushBytes = (arr: Uint8Array): void => {
    chunks.push(arr);
    totalLen += arr.byteLength;
  };
  const pushStr = (s: string): void => {
    const encoded = utf8Encoder.encode(s);
    const lenBuf = new Uint8Array(4);
    new DataView(lenBuf.buffer).setUint32(0, encoded.byteLength, true);
    pushBytes(lenBuf);
    pushBytes(encoded);
  };
  const pushOptStr = (s: string | null | undefined): void => {
    if (s === null || s === undefined) {
      pushBytes(new Uint8Array([0]));
      return;
    }
    pushBytes(new Uint8Array([1]));
    pushStr(s);
  };

  const header = new Uint8Array(OCHV_HEADER_BYTES);
  const hv = new DataView(header.buffer);
  header[0] = 0x4f;
  header[1] = 0x43;
  header[2] = 0x48;
  header[3] = 0x56;
  hv.setUint8(4, OCHV_VERSION);
  hv.setUint8(5, input.includeExtV11 ? OCHV_HEADER_FLAG_EXT_V1_1 : 0);
  hv.setUint16(6, 0, true);
  writeU64FromNumber(hv, 8, input.revision);
  writeU64FromNumber(hv, 16, input.totalFlows);
  writeU64FromNumber(hv, 24, input.matchedFlows);
  writeU64FromNumber(hv, 32, input.otherHostsCount);
  hv.setUint32(40, input.offset, true);
  hv.setUint32(44, input.hostTree.length, true);
  hv.setUint32(48, input.rows.length, true);
  chunks.push(header);

  for (const node of input.hostTree) {
    pushStr(node.host);
    pushStr(node.scheme);
    const tail = new Uint8Array(27);
    const tv = new DataView(tail.buffer);
    tv.setUint16(0, node.port, true);
    writeU64FromNumber(tv, 2, node.flowCount);
    writeU64FromNumber(tv, 10, node.totalBytes);
    writeU64FromNumber(tv, 18, node.errorCount);
    tv.setUint8(26, node.focused ? 1 : 0);
    pushBytes(tail);
  }

  for (const row of input.rows) {
    const head = new Uint8Array(14);
    const rv = new DataView(head.buffer);
    writeU64FromNumber(rv, 0, row.id);
    rv.setUint8(8, stateNameToTag(row.state));
    rv.setUint8(9, row.rowFlags ?? (row.mitm ? 1 : 0));
    rv.setUint16(10, row.port, true);
    rv.setUint16(12, row.status ?? 0, true);
    pushBytes(head);

    pushStr(row.scheme);
    pushStr(row.method);
    pushStr(row.host);
    pushStr(row.path);
    pushOptStr(row.contentType);

    const metrics = new Uint8Array(32);
    const mv = new DataView(metrics.buffer);
    writeU64FromNumber(mv, 0, row.reqBytes);
    writeU64FromNumber(mv, 8, row.resBytes);
    writeU64FromNumber(mv, 16, row.startedAtMs);
    mv.setFloat64(24, row.durationMs, true);
    pushBytes(metrics);

    pushOptStr(row.error);

    if (input.includeExtV11) {
      pushOptStr(row.aiModel ?? null);
      pushOptStr(row.ruleBadge ?? null);
      pushOptStr(row.processName ?? null);
    }
  }

  const out = new Uint8Array(totalLen);
  let cursor = 0;
  for (const c of chunks) {
    out.set(c, cursor);
    cursor += c.byteLength;
  }
  return out.buffer;
}
