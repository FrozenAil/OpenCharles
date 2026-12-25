import {
  processPayloadRequest,
  type HexLine,
  type JsonTreeFlatNode,
  type PayloadWorkerRequest,
  type PayloadWorkerResponse,
  type SseFrameItem,
} from "./payloadWorker";

export type { HexLine, JsonTreeFlatNode, SseFrameItem };

const WORKER_THRESHOLD_BYTES = 32 * 1024;
let nextRequestId = 1;
let workerInstance: Worker | null = null;
const pending = new Map<
  number,
  {
    resolve: (res: PayloadWorkerResponse) => void;
    reject: (err: Error) => void;
  }
>();

function getWorker(): Worker | null {
  if (typeof Worker === "undefined") {
    return null;
  }
  if (workerInstance !== null) {
    return workerInstance;
  }
  try {
    const w = new Worker(new URL("./payloadWorker.ts", import.meta.url), {
      type: "module",
    });
    w.onmessage = (event: MessageEvent<PayloadWorkerResponse>): void => {
      const msg = event.data;
      const entry = pending.get(msg.id);
      if (!entry) {
        return;
      }
      pending.delete(msg.id);
      entry.resolve(msg);
    };
    w.onerror = (event: ErrorEvent): void => {
      const err = new Error(event.message || "payloadWorker crashed");
      for (const entry of pending.values()) {
        entry.reject(err);
      }
      pending.clear();
      workerInstance = null;
    };
    workerInstance = w;
    return w;
  } catch {
    return null;
  }
}

function dispatch(
  req: PayloadWorkerRequest,
  forceWorker: boolean,
  transfer?: Transferable[],
): Promise<PayloadWorkerResponse> {
  if (!forceWorker) {
    return Promise.resolve(processPayloadRequest(req));
  }
  const worker = getWorker();
  if (!worker) {
    return Promise.resolve(processPayloadRequest(req));
  }
  return new Promise<PayloadWorkerResponse>((resolve, reject) => {
    pending.set(req.id, { resolve, reject });
    worker.postMessage(req, transfer ?? []);
  });
}

export async function formatJsonAsync(text: string): Promise<string> {
  const res = await dispatch(
    { id: nextRequestId++, kind: "format-json", text },
    text.length > WORKER_THRESHOLD_BYTES,
  );
  if (!res.ok) {
    throw new Error(res.error);
  }
  return res.kind === "format-json" ? res.formatted : text;
}

export async function buildJsonTreeAsync(
  text: string,
  expandedPaths: string[],
  searchQuery: string,
): Promise<JsonTreeFlatNode[]> {
  const res = await dispatch(
    { id: nextRequestId++, kind: "build-json-tree", text, expandedPaths, searchQuery },
    text.length > WORKER_THRESHOLD_BYTES,
  );
  if (!res.ok) {
    throw new Error(res.error);
  }
  return res.kind === "build-json-tree" ? res.nodes : [];
}

export async function buildHexAsync(bytes: Uint8Array, baseOffset = 0): Promise<HexLine[]> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const res = await dispatch(
    { id: nextRequestId++, kind: "build-hex", bytes: copy.buffer, baseOffset },
    bytes.byteLength > WORKER_THRESHOLD_BYTES,
    bytes.byteLength > WORKER_THRESHOLD_BYTES ? [copy.buffer] : undefined,
  );
  if (!res.ok) {
    throw new Error(res.error);
  }
  return res.kind === "build-hex" ? res.lines : [];
}

export async function parseSseAsync(text: string): Promise<SseFrameItem[]> {
  const res = await dispatch(
    { id: nextRequestId++, kind: "parse-sse", text },
    text.length > WORKER_THRESHOLD_BYTES,
  );
  if (!res.ok) {
    throw new Error(res.error);
  }
  return res.kind === "parse-sse" ? res.frames : [];
}
