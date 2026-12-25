export type PayloadWorkerRequest =
  | {
      id: number;
      kind: "format-json";
      text: string;
    }
  | {
      id: number;
      kind: "build-json-tree";
      text: string;
      expandedPaths: string[];
      searchQuery: string;
    }
  | {
      id: number;
      kind: "build-hex";
      bytes: ArrayBuffer;
      baseOffset: number;
    }
  | {
      id: number;
      kind: "parse-sse";
      text: string;
    };

export interface JsonTreeFlatNode {
  path: string;
  depth: number;
  keyLabel: string;
  valuePreview: string;
  kind: "object" | "array" | "string" | "number" | "boolean" | "null";
  expandable: boolean;
  expanded: boolean;
  childCount: number;
  rawValueJson: string;
}

export interface HexLine {
  offsetHex: string;
  hexBytes: string;
  ascii: string;
}

export interface SseFrameItem {
  index: number;
  event: string;
  data: string;
  preview: string;
}

export type PayloadWorkerResponse =
  | { id: number; kind: "format-json"; ok: true; formatted: string }
  | { id: number; kind: "build-json-tree"; ok: true; nodes: JsonTreeFlatNode[] }
  | { id: number; kind: "build-hex"; ok: true; lines: HexLine[] }
  | { id: number; kind: "parse-sse"; ok: true; frames: SseFrameItem[] }
  | { id: number; kind: PayloadWorkerRequest["kind"]; ok: false; error: string };

function buildFlatJsonTree(
  root: unknown,
  expandedSet: Set<string>,
  searchLower: string,
): JsonTreeFlatNode[] {
  const out: JsonTreeFlatNode[] = [];

  const matchesDeep = (key: string, val: unknown): boolean => {
    if (!searchLower) {
      return true;
    }
    if (key.toLowerCase().includes(searchLower)) {
      return true;
    }
    if (val === null || val === undefined) {
      return "null".includes(searchLower);
    }
    if (typeof val !== "object") {
      return String(val).toLowerCase().includes(searchLower);
    }
    if (Array.isArray(val)) {
      return val.slice(0, 200).some((item, idx) => matchesDeep(String(idx), item));
    }
    return Object.entries(val as Record<string, unknown>)
      .slice(0, 200)
      .some(([k, v]) => matchesDeep(k, v));
  };

  const visit = (path: string, keyLabel: string, val: unknown, depth: number): void => {
    if (out.length > 50_000) {
      return;
    }
    if (searchLower && depth > 0 && !matchesDeep(keyLabel, val)) {
      return;
    }
    if (val === null) {
      out.push({
        path,
        depth,
        keyLabel,
        valuePreview: "null",
        kind: "null",
        expandable: false,
        expanded: false,
        childCount: 0,
        rawValueJson: "null",
      });
      return;
    }
    if (Array.isArray(val)) {
      const expanded = expandedSet.has(path) || (Boolean(searchLower) && depth < 3);
      out.push({
        path,
        depth,
        keyLabel,
        valuePreview: `Array(${val.length})`,
        kind: "array",
        expandable: val.length > 0,
        expanded,
        childCount: val.length,
        rawValueJson: JSON.stringify(val),
      });
      if (expanded) {
        for (let i = 0; i < val.length; i += 1) {
          visit(`${path}[${i}]`, `[${i}]`, val[i], depth + 1);
        }
      }
      return;
    }
    if (typeof val === "object") {
      const entries = Object.entries(val as Record<string, unknown>);
      const expanded = expandedSet.has(path) || (Boolean(searchLower) && depth < 3);
      out.push({
        path,
        depth,
        keyLabel,
        valuePreview: `{${entries.length}}`,
        kind: "object",
        expandable: entries.length > 0,
        expanded,
        childCount: entries.length,
        rawValueJson: JSON.stringify(val),
      });
      if (expanded) {
        for (const [k, v] of entries) {
          const childPath = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k)
            ? `${path}.${k}`
            : `${path}[${JSON.stringify(k)}]`;
          visit(childPath, k, v, depth + 1);
        }
      }
      return;
    }
    if (typeof val === "string") {
      const preview = val.length > 160 ? `"${val.slice(0, 160)}…"` : JSON.stringify(val);
      out.push({
        path,
        depth,
        keyLabel,
        valuePreview: preview,
        kind: "string",
        expandable: false,
        expanded: false,
        childCount: 0,
        rawValueJson: JSON.stringify(val),
      });
      return;
    }
    if (typeof val === "number") {
      out.push({
        path,
        depth,
        keyLabel,
        valuePreview: String(val),
        kind: "number",
        expandable: false,
        expanded: false,
        childCount: 0,
        rawValueJson: String(val),
      });
      return;
    }
    if (typeof val === "boolean") {
      out.push({
        path,
        depth,
        keyLabel,
        valuePreview: val ? "true" : "false",
        kind: "boolean",
        expandable: false,
        expanded: false,
        childCount: 0,
        rawValueJson: val ? "true" : "false",
      });
    }
  };

  visit("$", "$", root, 0);
  return out;
}

function buildHexLines(buffer: ArrayBuffer, baseOffset: number): HexLine[] {
  const bytes = new Uint8Array(buffer);
  const lines: HexLine[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const offsetHex = (baseOffset + i).toString(16).padStart(8, "0");
    let hexLeft = "";
    let hexRight = "";
    let ascii = "";
    for (let j = 0; j < 16; j += 1) {
      const b = bytes[i + j];
      if (b === undefined) {
        if (j < 8) {
          hexLeft += "   ";
        } else {
          hexRight += "   ";
        }
        ascii += " ";
      } else {
        const pair = b.toString(16).padStart(2, "0") + " ";
        if (j < 8) {
          hexLeft += pair;
        } else {
          hexRight += pair;
        }
        ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : ".";
      }
    }
    lines.push({
      offsetHex,
      hexBytes: `${hexLeft} ${hexRight.trimEnd()}`,
      ascii,
    });
  }
  return lines;
}

function parseSseFrames(text: string): SseFrameItem[] {
  const frames: SseFrameItem[] = [];
  const rawLines = text.split(/\r?\n/);
  let currentEvent = "message";
  let dataLines: string[] = [];

  const flush = (): void => {
    if (dataLines.length === 0) {
      currentEvent = "message";
      return;
    }
    const data = dataLines.join("\n");
    const preview = data.length > 120 ? `${data.slice(0, 120)}…` : data;
    frames.push({
      index: frames.length,
      event: currentEvent,
      data,
      preview,
    });
    currentEvent = "message";
    dataLines = [];
  };

  for (const line of rawLines) {
    if (line === "") {
      flush();
      continue;
    }
    if (line.startsWith(":")) {
      continue;
    }
    if (line.startsWith("event:")) {
      currentEvent = line.slice(6).trim() || "message";
    } else if (line.startsWith("data:")) {
      const rest = line.slice(5);
      dataLines.push(rest.startsWith(" ") ? rest.slice(1) : rest);
    }
  }
  flush();
  return frames;
}

export function processPayloadRequest(req: PayloadWorkerRequest): PayloadWorkerResponse {
  try {
    switch (req.kind) {
      case "format-json": {
        const parsed: unknown = JSON.parse(req.text);
        return {
          id: req.id,
          kind: "format-json",
          ok: true,
          formatted: JSON.stringify(parsed, null, 2),
        };
      }
      case "build-json-tree": {
        const parsed: unknown = JSON.parse(req.text);
        const expanded = new Set<string>(req.expandedPaths);
        const nodes = buildFlatJsonTree(parsed, expanded, req.searchQuery.trim().toLowerCase());
        return {
          id: req.id,
          kind: "build-json-tree",
          ok: true,
          nodes,
        };
      }
      case "build-hex": {
        return {
          id: req.id,
          kind: "build-hex",
          ok: true,
          lines: buildHexLines(req.bytes, req.baseOffset),
        };
      }
      case "parse-sse": {
        return {
          id: req.id,
          kind: "parse-sse",
          ok: true,
          frames: parseSseFrames(req.text),
        };
      }
    }
  } catch (err: unknown) {
    return {
      id: req.id,
      kind: req.kind,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

const isWorkerScope =
  typeof self !== "undefined" &&
  typeof (self as unknown as { document?: unknown }).document === "undefined" &&
  typeof self.postMessage === "function";

if (isWorkerScope) {
  self.onmessage = (event: MessageEvent<PayloadWorkerRequest>): void => {
    const res = processPayloadRequest(event.data);
    self.postMessage(res);
  };
}
