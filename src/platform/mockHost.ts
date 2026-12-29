import type {
  AiPromptDiffDto,
  AiTraceDetailDto,
  BodyPartDto,
  BreakpointEditDto,
  BreakpointPendingListDto,
  BreakpointRuleDto,
  CaTrustStatusDto,
  ComposeDraftDto,
  FlowDetailDto,
  GrpcFlowInspectionDto,
  HeaderPairDto,
  HostStatusDto,
  LanPairingStatusDto,
  MapLocalRuleDto,
  MapRemoteRuleDto,
  McpClientSnippetsDto,
  McpStatusDto,
  PendingBreakpointDto,
  ProtoStatusDto,
  ProtoWorkspaceDto,
  RepeatAdvancedReqDto,
  RepeatSummaryDto,
  ReverseProxyStatusDto,
  RewriteRuleDto,
  RuleEntryDto,
  RuleImportReportDto,
  RuleSetDto,
  RuleTestResultDto,
  RuleToolKindDto,
  ScriptLogEntryDto,
  ScriptRuleDto,
  SessionExportReportDto,
  SessionExportReqDto,
  SessionImportReportDto,
  SslProxyingConfigDto,
  StreamFrameDto,
  StreamFramePageDto,
  StructuredBodyInspectionDto,
  SystemProxyStatusDto,
  ThrottleConfigDto,
  ViewportQueryDto,
} from "../bindings";
import type { BlobSliceResult } from "./blobUrl";
import { isAiEndpointHint } from "./formatters";
import { encodeOchvFrame, type FlowStateName, type HostTreeNodeView } from "./ochvDecoder";

interface MockFlowEntry {
  detail: FlowDetailDto;
  reqBodyText: string;
  resBodyText: string;
  resMediaDataUrl?: string;
  largeGenerator?: (offset: number, limit: number) => string;
  aiTrace?: AiTraceDetailDto;
  grpcInspection?: GrpcFlowInspectionDto;
  wsFrames?: StreamFrameDto[];
  structuredReq?: StructuredBodyInspectionDto;
  structuredRes?: StructuredBodyInspectionDto;
}

const TINY_BADGE_PNG_DATA_URL =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAACXBIWXMAAAsTAAALEwEAmpwYAAAAZklEQVR4nO3QsQ3AIBAEwc9f9G+BQiQ6YGRr4U6yBwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAODgA08vAQtP8sA7AAAAAElFTkSuQmCC";

const LARGE_PAYLOAD_SIZE = 3_355_443; // ~3.2 MB (> 2 MiB circuit breaker)

const MOCK_OCH_SCRIPT_DTS = `interface ScriptRequestCtx {
  readonly flowId: number;
  method: string;
  scheme: string;
  host: string;
  port: number;
  path: string;
  query: string;
  headers: Record<string, string>;
  rawHeaders: Array<[string, string]>;
  bodyText?: string;
  json(): unknown;
}
declare const console: {
  log(...args: unknown[]): void;
  info(...args: unknown[]): void;
  warn(...args: unknown[]): void;
  error(...args: unknown[]): void;
};
declare const och: {
  nowMs(): number;
  crypto: {
    sha256Hex(input: string): string;
    hmacSha256Hex(key: string, input: string): string;
    md5Hex(input: string): string;
    randomUUID(): string;
  };
};
function onRequest(ctx: ScriptRequestCtx): { action: "continue" | "abort" | "respond"; status?: number; body?: string } | void;
function onResponse(ctx: ScriptRequestCtx): void;`;

const utf8Encoder = new TextEncoder();

function buildLargeChunk(offset: number, limit: number): string {
  const safeOffset = Math.max(0, Math.min(offset, LARGE_PAYLOAD_SIZE));
  const safeEnd = Math.min(safeOffset + limit, LARGE_PAYLOAD_SIZE);
  if (safeOffset >= safeEnd) {
    return "";
  }
  const line =
    '{"ts":"2026-12-25T17:30:00Z","svc":"telemetry-ingest","latency_ms":12.4,"status":"ok","region":"us-east-1"},\n';
  const startMod = safeOffset % line.length;
  let out = "";
  if (safeOffset === 0) {
    out += '{\n  "stream": "events",\n  "items": [\n';
  }
  let pos = safeOffset + out.length;
  if (pos < safeEnd && startMod > 0 && safeOffset > 0) {
    out += line.slice(startMod);
    pos = safeOffset + out.length;
  }
  while (pos < safeEnd) {
    out += line;
    pos += line.length;
  }
  return out.slice(0, safeEnd - safeOffset);
}

function redactUpstreamUrl(raw: string): string {
  return raw.replace(
    /^([a-z0-9+.-]+:\/\/[^:/?#@]+:)([^@]+)(@)/i,
    (_m, p1: string, _p2: string, p3: string) => `${p1}***${p3}`,
  );
}

function redactMockText(input: string): string {
  return input
    .replace(
      /sk-(?:proj-|ant-)?[A-Za-z0-9_-]{8,}/g,
      (m) => `[REDACTED:sk#${m.slice(-6).toLowerCase()}]`,
    )
    .replace(/(Bearer\s+)[A-Za-z0-9_.-]{8,}/gi, (_m, p1: string) => `${p1}[REDACTED:bearer#9f4a21]`)
    .replace(/([?&]api_key=)[^&\s"]+/gi, (_m, p1: string) => `${p1}[REDACTED:secret#3c1e77]`);
}

function createInitialFlows(): MockFlowEntry[] {
  const now = Date.now() - 18_000;
  const sysPromptBase =
    "You are OpenCharles Debug Agent.\nSnapshot timestamp: 2026-12-25T17:20:00Z\nAlways verify TLS JA3 fingerprints and redact secrets before replying.";
  const sysPromptMutated =
    "You are OpenCharles Debug Agent.\nSnapshot timestamp: 2026-12-25T17:20:14Z\nAlways verify TLS JA3 fingerprints and redact secrets before replying.";

  const aiReq1 = JSON.stringify(
    {
      model: "claude-3-7-sonnet-20250219",
      stream: true,
      system: sysPromptBase,
      messages: [
        { role: "user", content: "Investigate why /v1/checkout returned 502." },
        { role: "assistant", content: "I will inspect the order service status first." },
        { role: "user", content: "Check order ord-42 and summarize latency." },
      ],
      tools: [
        {
          name: "query_order",
          description: "Fetches order state and upstream trace from order-svc",
          input_schema: {
            type: "object",
            properties: { order_id: { type: "string" } },
            required: ["order_id"],
          },
        },
        {
          name: "list_flows",
          description: "Lists recent captured HTTP flows in OpenCharles L1 ring buffer",
          input_schema: { type: "object", properties: { limit: { type: "number" } } },
        },
      ],
    },
    null,
    2,
  );

  const aiRes1Sse = [
    'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-3-7-sonnet-20250219","usage":{"input_tokens":4210,"cache_read_input_tokens":3800}}}\n',
    'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Order service returned 502 on checkout. Let me query ord-42 first to confirm whether upstream inventory timed out."}}\n',
    'event: content_block_start\ndata: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_019x","name":"query_order","input":{}}}\n',
    'event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"order_id\\":\\"ord-42\\"}"}}\n',
    'event: content_block_delta\ndata: {"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"I checked **ord-42**: upstream timeout occurred after 840ms while awaiting payment authorization."}}\n',
    'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":612}}\n',
  ].join("\n");

  const aiRes2Sse = [
    'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-3-7-sonnet-20250219","usage":{"input_tokens":4490,"cache_read_input_tokens":0}}}\n',
    'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Notice the system prompt timestamp changed from :00Z to :14Z, busting the Anthropic prompt cache prefix."}}\n',
    'event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Cache miss confirmed: line 2 of the system prompt changed."}}\n',
    'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":188}}\n',
  ].join("\n");

  const orderJson = JSON.stringify(
    {
      order_id: "ord-42",
      state: "payment_pending",
      amount_cents: 12900,
      currency: "USD",
      items: [
        { sku: "OCH-PRO-1", qty: 1, price_cents: 9900 },
        { sku: "MCP-ADDON", qty: 1, price_cents: 3000 },
      ],
      debug_api_key: "sk-proj-demo9876543210secret",
      upstream_trace: { region: "us-west-2", ja3_verified: true },
    },
    null,
    2,
  );

  const wsFrames: StreamFrameDto[] = [
    {
      index: 0,
      direction: "send",
      kind: "text",
      timestampMs: now + 8000,
      deltaMs: 0,
      rawLen: 48,
      truncated: false,
      preview: '{"type":"subscribe","channel":"orders.ord-42"}',
      closeCode: null,
      closeReason: null,
    },
    {
      index: 1,
      direction: "recv",
      kind: "text",
      timestampMs: now + 8045,
      deltaMs: 45,
      rawLen: 64,
      truncated: false,
      preview: '{"type":"ack","channel":"orders.ord-42","seq":1024}',
      closeCode: null,
      closeReason: null,
    },
    {
      index: 2,
      direction: "recv",
      kind: "text",
      timestampMs: now + 8210,
      deltaMs: 165,
      rawLen: 88,
      truncated: false,
      preview: '{"type":"order.state","order_id":"ord-42","state":"authorized","latency_ms":14.2}',
      closeCode: null,
      closeReason: null,
    },
    {
      index: 3,
      direction: "send",
      kind: "ping",
      timestampMs: now + 9210,
      deltaMs: 1000,
      rawLen: 4,
      truncated: false,
      preview: "ping",
      closeCode: null,
      closeReason: null,
    },
    {
      index: 4,
      direction: "recv",
      kind: "pong",
      timestampMs: now + 9228,
      deltaMs: 18,
      rawLen: 4,
      truncated: false,
      preview: "pong",
      closeCode: null,
      closeReason: null,
    },
  ];

  return [
    {
      detail: {
        summary: {
          id: 101,
          state: "completed",
          scheme: "https",
          method: "POST",
          host: "api.anthropic.com",
          port: 443,
          path: "/v1/messages",
          status: 200,
          contentType: "text/event-stream",
          reqBytes: aiReq1.length,
          resBytes: aiRes1Sse.length,
          startedAtMs: now + 100,
          durationMs: 840.2,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: "claude-3-7-sonnet-20250219",
          ruleBadge: null,
          processName: "claude (51022)",
          error: null,
        },
        url: "https://api.anthropic.com/v1/messages",
        httpVersion: "HTTP/2",
        requestHeaders: [
          { name: "Host", value: "api.anthropic.com" },
          { name: "Content-Type", value: "application/json" },
          { name: "X-Api-Key", value: "sk-ant-demo1234567890abcdef" },
          { name: "Anthropic-Version", value: "2023-06-01" },
        ],
        responseHeaders: [
          { name: "Content-Type", value: "text/event-stream; charset=utf-8" },
          { name: "X-Request-Id", value: "req_019xAnthropicA" },
          { name: "Cache-Control", value: "no-cache" },
        ],
        responseTrailers: [],
        requestBody: {
          hashHex: "a11b22c33d44",
          rawSize: aiReq1.length,
          storedSize: Math.round(aiReq1.length * 0.45),
          compressed: true,
          truncated: false,
          isInline: false,
        },
        responseBody: {
          hashHex: "b22c33d44e55",
          rawSize: aiRes1Sse.length,
          storedSize: Math.round(aiRes1Sse.length * 0.5),
          compressed: true,
          truncated: false,
          isInline: false,
        },
        requestPreview: aiReq1.slice(0, 240),
        responsePreview: aiRes1Sse.slice(0, 240),
        timing: {
          startedAtMs: now + 100,
          dnsMs: 4.2,
          tcpConnectMs: 11.4,
          tlsHandshakeMs: 22.8,
          ttfbMs: 284.0,
          totalMs: 840.2,
        },
        tls: {
          sni: "api.anthropic.com",
          alpn: ["h2", "http/1.1"],
          tlsVersion: 0x0304,
          cipherSuites: [0x1301, 0x1302, 0x1303, 0xc02f],
          ja3Raw: "771,4865-4866-4867-49195,0-23-65281-10-11-16-5-13-18-51-45-43-27,29-23-24,0",
          ja3Hash: "cd08e31494f9531f560d64c695473da9",
          mitmApplied: true,
          pinnedBypass: false,
        },
        process: { pid: 51022, name: "claude", executable: "/usr/local/bin/claude" },
        aiProvider: "Anthropic Messages",
        ruleBadge: null,
      },
      reqBodyText: aiReq1,
      resBodyText: aiRes1Sse,
      aiTrace: {
        flowId: 101,
        provider: "Anthropic Messages",
        model: "claude-3-7-sonnet-20250219",
        status: 200,
        stream: true,
        systemPrompts: [sysPromptBase],
        messages: [
          {
            role: "user",
            content: "Investigate why /v1/checkout returned 502.",
            toolCalls: [],
            toolCallId: null,
          },
          {
            role: "assistant",
            content: "I will inspect the order service status first.",
            toolCalls: [],
            toolCallId: null,
          },
          {
            role: "user",
            content: "Check order ord-42 and summarize latency.",
            toolCalls: [],
            toolCallId: null,
          },
        ],
        tools: [
          {
            name: "query_order",
            description: "Fetches order state and upstream trace from order-svc",
            schemaJson:
              '{"type":"object","properties":{"order_id":{"type":"string"}},"required":["order_id"]}',
          },
          {
            name: "list_flows",
            description: "Lists recent captured HTTP flows in OpenCharles L1 ring buffer",
            schemaJson: '{"type":"object","properties":{"limit":{"type":"number"}}}',
          },
        ],
        assistantText:
          "I checked **ord-42**: upstream timeout occurred after 840ms while awaiting payment authorization.",
        thinkingText:
          "Order service returned 502 on checkout. Let me query ord-42 first to confirm whether upstream inventory timed out.",
        toolCalls: [
          {
            id: "toolu_019x",
            name: "query_order",
            argumentsJson: '{"order_id":"ord-42"}',
            validJson: true,
          },
        ],
        stopReason: "tool_use",
        sseEventCount: 6,
        ttftMs: 284,
        totalDurationMs: 840.2,
        generationDurationMs: 556.2,
        tps: 71.2,
        inputTokens: 4210,
        outputTokens: 612,
        cachedTokens: 3800,
        usageEstimated: false,
        estimatedCostUsd: 0.0082,
      },
    },
    {
      detail: {
        summary: {
          id: 102,
          state: "completed",
          scheme: "https",
          method: "POST",
          host: "api.anthropic.com",
          port: 443,
          path: "/v1/messages",
          status: 200,
          contentType: "text/event-stream",
          reqBytes: 1210,
          resBytes: aiRes2Sse.length,
          startedAtMs: now + 1500,
          durationMs: 1120.5,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: "claude-3-7-sonnet-20250219",
          ruleBadge: null,
          processName: "claude (51022)",
          error: null,
        },
        url: "https://api.anthropic.com/v1/messages",
        httpVersion: "HTTP/2",
        requestHeaders: [
          { name: "Host", value: "api.anthropic.com" },
          { name: "Content-Type", value: "application/json" },
          { name: "X-Api-Key", value: "sk-ant-demo1234567890abcdef" },
        ],
        responseHeaders: [
          { name: "Content-Type", value: "text/event-stream; charset=utf-8" },
          { name: "X-Request-Id", value: "req_019xAnthropicB" },
        ],
        responseTrailers: [],
        requestBody: {
          hashHex: "c33d44e55f66",
          rawSize: 1210,
          storedSize: 540,
          compressed: true,
          truncated: false,
          isInline: false,
        },
        responseBody: {
          hashHex: "d44e55f66a77",
          rawSize: aiRes2Sse.length,
          storedSize: 320,
          compressed: true,
          truncated: false,
          isInline: false,
        },
        requestPreview: aiReq1.slice(0, 120),
        responsePreview: aiRes2Sse.slice(0, 120),
        timing: {
          startedAtMs: now + 1500,
          dnsMs: 0,
          tcpConnectMs: 0,
          tlsHandshakeMs: 0,
          ttfbMs: 392,
          totalMs: 1120.5,
        },
        tls: {
          sni: "api.anthropic.com",
          alpn: ["h2"],
          tlsVersion: 0x0304,
          cipherSuites: [0x1301, 0x1302],
          ja3Raw: "771,4865-4866,0-23,29,0",
          ja3Hash: "cd08e31494f9531f560d64c695473da9",
          mitmApplied: true,
          pinnedBypass: false,
        },
        process: { pid: 51022, name: "claude", executable: "/usr/local/bin/claude" },
        aiProvider: "Anthropic Messages",
        ruleBadge: null,
      },
      reqBodyText: aiReq1.replace(sysPromptBase, sysPromptMutated),
      resBodyText: aiRes2Sse,
      aiTrace: {
        flowId: 102,
        provider: "Anthropic Messages",
        model: "claude-3-7-sonnet-20250219",
        status: 200,
        stream: true,
        systemPrompts: [sysPromptMutated],
        messages: [
          {
            role: "user",
            content: "Investigate why /v1/checkout returned 502.",
            toolCalls: [],
            toolCallId: null,
          },
          {
            role: "assistant",
            content: "I will inspect the order service status first.",
            toolCalls: [],
            toolCallId: null,
          },
          {
            role: "user",
            content: "Check order ord-42 and summarize latency.",
            toolCalls: [],
            toolCallId: null,
          },
          {
            role: "tool",
            content: '{"order_id":"ord-42","status":"payment_pending"}',
            toolCalls: [],
            toolCallId: "toolu_019x",
          },
        ],
        tools: [
          {
            name: "query_order",
            description: "Fetches order state and upstream trace from order-svc",
            schemaJson:
              '{"type":"object","properties":{"order_id":{"type":"string"}},"required":["order_id"]}',
          },
          {
            name: "list_flows",
            description: "Lists recent captured HTTP flows in OpenCharles L1 ring buffer",
            schemaJson: '{"type":"object","properties":{"limit":{"type":"number"}}}',
          },
        ],
        assistantText: "Cache miss confirmed: line 2 of the system prompt changed.",
        thinkingText:
          "Notice the system prompt timestamp changed from :00Z to :14Z, busting the Anthropic prompt cache prefix.",
        toolCalls: [],
        stopReason: "end_turn",
        sseEventCount: 4,
        ttftMs: 392,
        totalDurationMs: 1120.5,
        generationDurationMs: 728.5,
        tps: 52.8,
        inputTokens: 4490,
        outputTokens: 188,
        cachedTokens: 0,
        usageEstimated: false,
        estimatedCostUsd: 0.0163,
      },
    },
    {
      detail: {
        summary: {
          id: 103,
          state: "completed",
          scheme: "https",
          method: "POST",
          host: "api.openai.com",
          port: 443,
          path: "/v1/chat/completions",
          status: 200,
          contentType: "text/event-stream",
          reqBytes: 480,
          resBytes: 790,
          startedAtMs: now + 2600,
          durationMs: 3240.0,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: "gpt-4.1",
          ruleBadge: null,
          processName: "node (51108)",
          error: null,
        },
        url: "https://api.openai.com/v1/chat/completions",
        httpVersion: "HTTP/1.1",
        requestHeaders: [
          { name: "Host", value: "api.openai.com" },
          { name: "Authorization", value: "Bearer sk-proj-openai9876543210" },
          { name: "Content-Type", value: "application/json" },
        ],
        responseHeaders: [{ name: "Content-Type", value: "text/event-stream" }],
        responseTrailers: [],
        requestBody: {
          hashHex: "e55f66a77b88",
          rawSize: 480,
          storedSize: 480,
          compressed: false,
          truncated: false,
          isInline: true,
        },
        responseBody: {
          hashHex: "f66a77b88c99",
          rawSize: 790,
          storedSize: 790,
          compressed: false,
          truncated: false,
          isInline: true,
        },
        requestPreview: '{"model":"gpt-4.1","stream":true}',
        responsePreview: "data: [DONE]",
        timing: {
          startedAtMs: now + 2600,
          dnsMs: 8.1,
          tcpConnectMs: 14.3,
          tlsHandshakeMs: 28.0,
          ttfbMs: 3120,
          totalMs: 3240,
        },
        tls: {
          sni: "api.openai.com",
          alpn: ["http/1.1"],
          tlsVersion: 0x0304,
          cipherSuites: [0x1301, 0x1302],
          ja3Raw: "771,4865-4866,0-23,29,0",
          ja3Hash: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
          mitmApplied: true,
          pinnedBypass: false,
        },
        process: { pid: 51108, name: "node", executable: "/opt/homebrew/bin/node" },
        aiProvider: "OpenAI Chat",
        ruleBadge: null,
      },
      reqBodyText:
        '{"model":"gpt-4.1","stream":true,"messages":[{"role":"user","content":"Generate JSON patch"}]}',
      resBodyText:
        'data: {"choices":[{"delta":{"content":"Truncated tool call demo"}}]}\n\ndata: [DONE]\n',
      aiTrace: {
        flowId: 103,
        provider: "OpenAI Chat",
        model: "gpt-4.1",
        status: 200,
        stream: true,
        systemPrompts: ["Return strict JSON arguments."],
        messages: [
          {
            role: "user",
            content: "Generate JSON patch for order retry policy.",
            toolCalls: [],
            toolCallId: null,
          },
        ],
        tools: [],
        assistantText: "Proposed retry patch emitted via tool call.",
        thinkingText: "Need to increase backoff window from 200ms to 800ms.",
        toolCalls: [
          {
            id: "call_malformed_01",
            name: "apply_patch",
            argumentsJson: '{"backoff_ms": 800, "retries":',
            validJson: false,
          },
        ],
        stopReason: "length",
        sseEventCount: 12,
        ttftMs: 3120,
        totalDurationMs: 3240,
        generationDurationMs: 120,
        tps: 44.5,
        inputTokens: 980,
        outputTokens: 120,
        cachedTokens: 0,
        usageEstimated: true,
        estimatedCostUsd: 0.0029,
      },
    },
    {
      detail: {
        summary: {
          id: 104,
          state: "completed",
          scheme: "https",
          method: "GET",
          host: "order-svc.local",
          port: 8080,
          path: "/v1/orders?page=1&api_key=sk-proj-querysecret1234",
          status: 200,
          contentType: "application/json; charset=utf-8",
          reqBytes: 0,
          resBytes: orderJson.length,
          startedAtMs: now + 3800,
          durationMs: 14.2,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: "Map Local",
          processName: "curl (48201)",
          error: null,
        },
        url: "https://order-svc.local:8080/v1/orders?page=1&api_key=sk-proj-querysecret1234",
        httpVersion: "HTTP/1.1",
        requestHeaders: [
          { name: "Host", value: "order-svc.local:8080" },
          { name: "Authorization", value: "Bearer sk-proj-secret1234567890" },
          { name: "X-Custom-Case", value: "preserved" },
          { name: "Cookie", value: "session_id=abc123def456; theme=light" },
        ],
        responseHeaders: [
          { name: "Content-Type", value: "application/json; charset=utf-8" },
          { name: "X-OpenCharles-Mock", value: "map-local" },
          { name: "Set-Cookie", value: "och_dbg=1; HttpOnly; SameSite=Lax" },
        ],
        responseTrailers: [],
        requestBody: null,
        responseBody: {
          hashHex: "112233445566",
          rawSize: orderJson.length,
          storedSize: orderJson.length,
          compressed: false,
          truncated: false,
          isInline: true,
        },
        requestPreview: "",
        responsePreview: orderJson.slice(0, 200),
        timing: {
          startedAtMs: now + 3800,
          dnsMs: 0.4,
          tcpConnectMs: 1.2,
          tlsHandshakeMs: 3.1,
          ttfbMs: 8.8,
          totalMs: 14.2,
        },
        tls: {
          sni: "order-svc.local",
          alpn: ["http/1.1"],
          tlsVersion: 0x0304,
          cipherSuites: [0x1301],
          ja3Raw: "771,4865,0-23,29,0",
          ja3Hash: "9f8e7d6c5b4a32109f8e7d6c5b4a3210",
          mitmApplied: true,
          pinnedBypass: false,
        },
        process: { pid: 48201, name: "curl", executable: "/usr/bin/curl" },
        aiProvider: null,
        ruleBadge: "Mock: map-local",
      },
      reqBodyText: "",
      resBodyText: orderJson,
    },
    {
      detail: {
        summary: {
          id: 105,
          state: "completed",
          scheme: "https",
          method: "GET",
          host: "cdn.opencharles.dev",
          port: 443,
          path: "/assets/logo-badge.png",
          status: 200,
          contentType: "image/png",
          reqBytes: 0,
          resBytes: 1842,
          startedAtMs: now + 4500,
          durationMs: 28.4,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: null,
          processName: null,
          error: null,
        },
        url: "https://cdn.opencharles.dev/assets/logo-badge.png",
        httpVersion: "HTTP/2",
        requestHeaders: [{ name: "Host", value: "cdn.opencharles.dev" }],
        responseHeaders: [{ name: "Content-Type", value: "image/png" }],
        responseTrailers: [],
        requestBody: null,
        responseBody: {
          hashHex: "8899aabbccdd",
          rawSize: 1842,
          storedSize: 1842,
          compressed: false,
          truncated: false,
          isInline: false,
        },
        requestPreview: "",
        responsePreview: "",
        timing: {
          startedAtMs: now + 4500,
          dnsMs: 2.0,
          tcpConnectMs: 5.5,
          tlsHandshakeMs: 9.0,
          ttfbMs: 11.0,
          totalMs: 28.4,
        },
        tls: null,
        process: null,
        aiProvider: null,
        ruleBadge: null,
      },
      reqBodyText: "",
      resBodyText: "",
      resMediaDataUrl: TINY_BADGE_PNG_DATA_URL,
    },
    {
      detail: {
        summary: {
          id: 106,
          state: "completed",
          scheme: "https",
          method: "GET",
          host: "telemetry.internal",
          port: 443,
          path: "/v1/export/events.json",
          status: 200,
          contentType: "application/json; charset=utf-8",
          reqBytes: 0,
          resBytes: LARGE_PAYLOAD_SIZE,
          startedAtMs: now + 5200,
          durationMs: 192.4,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: null,
          processName: null,
          error: null,
        },
        url: "https://telemetry.internal/v1/export/events.json",
        httpVersion: "HTTP/1.1",
        requestHeaders: [{ name: "Host", value: "telemetry.internal" }],
        responseHeaders: [{ name: "Content-Type", value: "application/json; charset=utf-8" }],
        responseTrailers: [],
        requestBody: null,
        responseBody: {
          hashHex: "cafe00112233",
          rawSize: LARGE_PAYLOAD_SIZE,
          storedSize: 184_200,
          compressed: true,
          truncated: false,
          isInline: false,
        },
        requestPreview: "",
        responsePreview: buildLargeChunk(0, 200),
        timing: {
          startedAtMs: now + 5200,
          dnsMs: 1.1,
          tcpConnectMs: 2.8,
          tlsHandshakeMs: 5.4,
          ttfbMs: 24.0,
          totalMs: 192.4,
        },
        tls: null,
        process: null,
        aiProvider: null,
        ruleBadge: null,
      },
      reqBodyText: "",
      resBodyText: "",
      largeGenerator: buildLargeChunk,
    },
    {
      detail: {
        summary: {
          id: 107,
          state: "tunneled",
          scheme: "https",
          method: "CONNECT",
          host: "payments.example.com",
          port: 443,
          path: "payments.example.com:443",
          status: null,
          contentType: null,
          reqBytes: 2400,
          resBytes: 6120,
          startedAtMs: now + 5900,
          durationMs: 410.0,
          mitm: false,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: null,
          processName: null,
          error: null,
        },
        url: "https://payments.example.com:443",
        httpVersion: "HTTP/1.1",
        requestHeaders: [{ name: "Host", value: "payments.example.com:443" }],
        responseHeaders: [],
        responseTrailers: [],
        requestBody: null,
        responseBody: null,
        requestPreview: "",
        responsePreview: "",
        timing: {
          startedAtMs: now + 5900,
          dnsMs: 5.1,
          tcpConnectMs: 19.2,
          tlsHandshakeMs: null,
          ttfbMs: null,
          totalMs: 410.0,
        },
        tls: {
          sni: "payments.example.com",
          alpn: ["h2"],
          tlsVersion: 0x0304,
          cipherSuites: [0x1301, 0x1302],
          ja3Raw: "771,4865-4866,0-10-11,29,0",
          ja3Hash: "44556677889900aabbccddeeff112233",
          mitmApplied: false,
          pinnedBypass: false,
        },
        process: null,
        aiProvider: null,
        ruleBadge: null,
      },
      reqBodyText: "",
      resBodyText: "",
    },
    {
      detail: {
        summary: {
          id: 108,
          state: "failed",
          scheme: "https",
          method: "POST",
          host: "order-svc.local",
          port: 8080,
          path: "/v1/checkout",
          status: 502,
          contentType: "application/json",
          reqBytes: 84,
          resBytes: 64,
          startedAtMs: now + 6400,
          durationMs: 841.3,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: "Script",
          processName: "claude (51022)",
          error: "upstream gateway timeout",
        },
        url: "https://order-svc.local:8080/v1/checkout",
        httpVersion: "HTTP/1.1",
        requestHeaders: [
          { name: "Host", value: "order-svc.local:8080" },
          { name: "Content-Type", value: "application/json" },
        ],
        responseHeaders: [{ name: "Content-Type", value: "application/json" }],
        responseTrailers: [],
        requestBody: {
          hashHex: "deadbeef0001",
          rawSize: 84,
          storedSize: 84,
          compressed: false,
          truncated: false,
          isInline: true,
        },
        responseBody: {
          hashHex: "deadbeef0002",
          rawSize: 64,
          storedSize: 64,
          compressed: false,
          truncated: false,
          isInline: true,
        },
        requestPreview: '{"order_id":"ord-42","confirm":true}',
        responsePreview: '{"error":"bad_gateway","detail":"upstream timeout"}',
        timing: {
          startedAtMs: now + 6400,
          dnsMs: 0.3,
          tcpConnectMs: 1.0,
          tlsHandshakeMs: 2.8,
          ttfbMs: 837.0,
          totalMs: 841.3,
        },
        tls: null,
        process: { pid: 51022, name: "claude", executable: "/usr/local/bin/claude" },
        aiProvider: null,
        ruleBadge: "Script",
      },
      reqBodyText: '{"order_id":"ord-42","confirm":true}',
      resBodyText: '{"error":"bad_gateway","detail":"upstream timeout"}',
    },
    {
      detail: {
        summary: {
          id: 109,
          state: "paused",
          scheme: "https",
          method: "POST",
          host: "checkout.internal",
          port: 443,
          path: "/v2/charge",
          status: null,
          contentType: "application/json",
          reqBytes: 62,
          resBytes: 0,
          startedAtMs: now + 7100,
          durationMs: 0,
          mitm: true,
          paused: true,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: "Breakpoint",
          processName: "curl (4120)",
          error: null,
        },
        url: "https://checkout.internal/v2/charge",
        httpVersion: "HTTP/1.1",
        requestHeaders: [
          { name: "Host", value: "checkout.internal" },
          { name: "Authorization", value: "Bearer [REDACTED:bearer#9f4a21]" },
          { name: "Content-Type", value: "application/json" },
        ],
        responseHeaders: [],
        responseTrailers: [],
        requestBody: null,
        responseBody: null,
        requestPreview: '{"order_id":"ord-42","amount_cents":12900,"currency":"USD"}',
        responsePreview: "",
        timing: {
          startedAtMs: now + 7100,
          dnsMs: 0.4,
          tcpConnectMs: 1.1,
          tlsHandshakeMs: 2.3,
          ttfbMs: null,
          totalMs: 0,
        },
        tls: null,
        process: { pid: 4120, name: "curl", executable: "/usr/bin/curl" },
        aiProvider: null,
        ruleBadge: "Breakpoint",
      },
      reqBodyText: '{"order_id":"ord-42","amount_cents":12900,"currency":"USD"}',
      resBodyText: '{"charged":true}',
    },
    {
      detail: {
        summary: {
          id: 110,
          state: "completed",
          scheme: "https",
          method: "POST",
          host: "inventory.internal",
          port: 443,
          path: "/demo.v1.Inventory/Reserve",
          status: 200,
          contentType: "application/grpc+proto",
          reqBytes: 42,
          resBytes: 56,
          startedAtMs: now + 7500,
          durationMs: 164.5,
          mitm: true,
          paused: false,
          isThrottled: true,
          isWebsocket: false,
          isGrpc: true,
          aiModel: null,
          ruleBadge: null,
          processName: "node (51108)",
          error: null,
        },
        url: "https://inventory.internal/demo.v1.Inventory/Reserve",
        httpVersion: "HTTP/2",
        requestHeaders: [
          { name: "content-type", value: "application/grpc+proto" },
          { name: "te", value: "trailers" },
          { name: "grpc-encoding", value: "identity" },
        ],
        responseHeaders: [
          { name: "content-type", value: "application/grpc+proto" },
          { name: "x-envoy-upstream-service-time", value: "112" },
        ],
        responseTrailers: [
          { name: "grpc-status", value: "3" },
          { name: "grpc-message", value: "insufficient%20stock%20for%20OCH-PRO-1" },
          { name: "x-trace-id", value: "tr-grpc-991a" },
        ],
        requestBody: null,
        responseBody: null,
        requestPreview: '{"sku":"OCH-PRO-1","quantity":2}',
        responsePreview: '{"reserved":false}',
        timing: {
          startedAtMs: now + 7500,
          dnsMs: 1.0,
          tcpConnectMs: 52.0,
          tlsHandshakeMs: 14.2,
          ttfbMs: 88.0,
          totalMs: 164.5,
        },
        tls: null,
        process: { pid: 51108, name: "node", executable: "/opt/homebrew/bin/node" },
        aiProvider: null,
        ruleBadge: null,
      },
      reqBodyText: '{"sku":"OCH-PRO-1","quantity":2}',
      resBodyText: '{"reserved":false}',
      grpcInspection: {
        flowId: 110,
        protocol: "gRPC",
        serviceMethod: "/demo.v1.Inventory/Reserve",
        decodeTier: "protox",
        requestFrames: [
          {
            index: 0,
            direction: "request",
            decodeTier: "protox",
            messageType: "demo.v1.ReserveRequest",
            compressed: false,
            rawLen: 19,
            jsonText: '{\n  "sku": "OCH-PRO-1",\n  "quantity": 2,\n  "warehouse": "us-west-2"\n}',
          },
        ],
        responseFrames: [
          {
            index: 0,
            direction: "response",
            decodeTier: "protox",
            messageType: "demo.v1.ReserveReply",
            compressed: false,
            rawLen: 14,
            jsonText: '{\n  "reserved": false,\n  "available": 1\n}',
          },
        ],
        responseTrailers: [
          { name: "grpc-status", value: "3" },
          { name: "grpc-message", value: "insufficient stock for OCH-PRO-1" },
          { name: "x-trace-id", value: "tr-grpc-991a" },
        ],
        statusSummary: {
          code: 3,
          codeName: "INVALID_ARGUMENT",
          message: "insufficient stock for OCH-PRO-1",
          trailersOnly: false,
          details: [
            {
              typeUrl: "type.googleapis.com/google.rpc.BadRequest",
              decodeTier: "protox",
              jsonText:
                '{\n  "field_violations": [\n    {\n      "field": "quantity",\n      "description": "Requested 2, only 1 available"\n    }\n  ]\n}',
            },
          ],
        },
        connectEndStream: null,
        protoLoadedFiles: 2,
      },
    },
    {
      detail: {
        summary: {
          id: 111,
          state: "streaming",
          scheme: "wss",
          method: "GET",
          host: "stream.internal",
          port: 443,
          path: "/ws/orders",
          status: 101,
          contentType: "websocket",
          reqBytes: 52,
          resBytes: 160,
          startedAtMs: now + 8000,
          durationMs: 1228.0,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: true,
          isGrpc: false,
          aiModel: null,
          ruleBadge: null,
          processName: "node (51108)",
          error: null,
        },
        url: "wss://stream.internal/ws/orders",
        httpVersion: "HTTP/1.1",
        requestHeaders: [
          { name: "Upgrade", value: "websocket" },
          { name: "Connection", value: "Upgrade" },
        ],
        responseHeaders: [
          { name: "Upgrade", value: "websocket" },
          { name: "Connection", value: "Upgrade" },
          { name: "Sec-WebSocket-Accept", value: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" },
        ],
        responseTrailers: [],
        requestBody: null,
        responseBody: null,
        requestPreview: "",
        responsePreview: "",
        timing: {
          startedAtMs: now + 8000,
          dnsMs: 0.9,
          tcpConnectMs: 2.1,
          tlsHandshakeMs: 4.5,
          ttfbMs: 8.2,
          totalMs: 1228.0,
        },
        tls: null,
        process: { pid: 51108, name: "node", executable: "/opt/homebrew/bin/node" },
        aiProvider: null,
        ruleBadge: null,
      },
      reqBodyText: "",
      resBodyText: "",
      wsFrames,
    },
    {
      detail: {
        summary: {
          id: 112,
          state: "completed",
          scheme: "https",
          method: "POST",
          host: "forms.internal",
          port: 443,
          path: "/api/profile",
          status: 200,
          contentType: "application/json",
          reqBytes: 58,
          resBytes: 15,
          startedAtMs: now + 9400,
          durationMs: 22.1,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: null,
          processName: "curl (48201)",
          error: null,
        },
        url: "https://forms.internal/api/profile",
        httpVersion: "HTTP/1.1",
        requestHeaders: [
          { name: "Host", value: "forms.internal" },
          { name: "Content-Type", value: "application/x-www-form-urlencoded" },
        ],
        responseHeaders: [{ name: "Content-Type", value: "application/json" }],
        responseTrailers: [],
        requestBody: null,
        responseBody: null,
        requestPreview: "tag=rust&tag=proxy&name=OpenCharles+User",
        responsePreview: '{"saved":true}',
        timing: {
          startedAtMs: now + 9400,
          dnsMs: 0.4,
          tcpConnectMs: 1.0,
          tlsHandshakeMs: 2.1,
          ttfbMs: 16.0,
          totalMs: 22.1,
        },
        tls: null,
        process: { pid: 48201, name: "curl", executable: "/usr/bin/curl" },
        aiProvider: null,
        ruleBadge: null,
      },
      reqBodyText: "tag=rust&tag=proxy&name=OpenCharles+User&role=admin",
      resBodyText: '{"saved":true}',
      structuredReq: {
        contentType: "application/x-www-form-urlencoded",
        rawSize: 51,
        capturedSize: 51,
        truncated: false,
        body: {
          kind: "form_url_encoded",
          fields: [
            { name: "tag", value: "rust" },
            { name: "tag", value: "proxy" },
            { name: "name", value: "OpenCharles User" },
            { name: "role", value: "admin" },
          ],
        },
      },
    },
    {
      detail: {
        summary: {
          id: 113,
          state: "completed",
          scheme: "https",
          method: "POST",
          host: "upload.internal",
          port: 443,
          path: "/api/upload",
          status: 201,
          contentType: "application/json",
          reqBytes: 312,
          resBytes: 24,
          startedAtMs: now + 9800,
          durationMs: 41.3,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: null,
          processName: "curl (48201)",
          error: null,
        },
        url: "https://upload.internal/api/upload",
        httpVersion: "HTTP/1.1",
        requestHeaders: [
          { name: "Host", value: "upload.internal" },
          { name: "Content-Type", value: "multipart/form-data; boundary=----OchBoundary" },
        ],
        responseHeaders: [{ name: "Content-Type", value: "application/json" }],
        responseTrailers: [],
        requestBody: null,
        responseBody: null,
        requestPreview: "------OchBoundary",
        responsePreview: '{"uploaded":true}',
        timing: {
          startedAtMs: now + 9800,
          dnsMs: 0.5,
          tcpConnectMs: 1.4,
          tlsHandshakeMs: 3.1,
          ttfbMs: 31.0,
          totalMs: 41.3,
        },
        tls: null,
        process: { pid: 48201, name: "curl", executable: "/usr/bin/curl" },
        aiProvider: null,
        ruleBadge: null,
      },
      reqBodyText:
        '------OchBoundary\r\nContent-Disposition: form-data; name="title"\r\n\r\ndiagnostics',
      resBodyText: '{"uploaded":true}',
      structuredReq: {
        contentType: "multipart/form-data; boundary=----OchBoundary",
        rawSize: 312,
        capturedSize: 312,
        truncated: false,
        body: {
          kind: "multipart_form",
          boundary: "----OchBoundary",
          truncatedParts: false,
          parts: [
            {
              name: "title",
              filename: null,
              contentType: null,
              headers: [{ name: "Content-Disposition", value: 'form-data; name="title"' }],
              byteSize: 11,
              isBinary: false,
              preview: "diagnostics",
              previewTruncated: false,
            },
            {
              name: "avatar",
              filename: "badge.png",
              contentType: "image/png",
              headers: [
                {
                  name: "Content-Disposition",
                  value: 'form-data; name="avatar"; filename="badge.png"',
                },
                { name: "Content-Type", value: "image/png" },
              ],
              byteSize: 128,
              isBinary: true,
              preview: "89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52",
              previewTruncated: false,
            },
          ],
        },
      },
    },
    {
      detail: {
        summary: {
          id: 114,
          state: "completed",
          scheme: "https",
          method: "POST",
          host: "graphql.internal",
          port: 443,
          path: "/graphql",
          status: 200,
          contentType: "application/json",
          reqBytes: 182,
          resBytes: 68,
          startedAtMs: now + 10_200,
          durationMs: 36.4,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: null,
          processName: "node (51108)",
          error: null,
        },
        url: "https://graphql.internal/graphql",
        httpVersion: "HTTP/2",
        requestHeaders: [
          { name: "Host", value: "graphql.internal" },
          { name: "Content-Type", value: "application/json" },
        ],
        responseHeaders: [{ name: "Content-Type", value: "application/json" }],
        responseTrailers: [],
        requestBody: null,
        responseBody: null,
        requestPreview: "mutation UpdateOrder",
        responsePreview: '{"data":{"updateOrder":{"id":"ord-42"}}}',
        timing: {
          startedAtMs: now + 10_200,
          dnsMs: 0.4,
          tcpConnectMs: 1.2,
          tlsHandshakeMs: 2.5,
          ttfbMs: 28.0,
          totalMs: 36.4,
        },
        tls: null,
        process: { pid: 51108, name: "node", executable: "/opt/homebrew/bin/node" },
        aiProvider: null,
        ruleBadge: null,
      },
      reqBodyText: JSON.stringify(
        {
          operationName: "UpdateOrder",
          query:
            "mutation UpdateOrder($id: ID!) {\n  updateOrder(id: $id) {\n    id\n    status\n  }\n}",
          variables: { id: "ord-42", notify: true },
        },
        null,
        2,
      ),
      resBodyText: '{"data":{"updateOrder":{"id":"ord-42","status":"shipped"}}}',
      structuredReq: {
        contentType: "application/json",
        rawSize: 182,
        capturedSize: 182,
        truncated: false,
        body: {
          kind: "graph_ql",
          isBatch: false,
          operationType: "mutation",
          operationName: "UpdateOrder",
          query:
            "# Update order status\nmutation UpdateOrder($id: ID!) {\n  updateOrder(id: $id) {\n    id\n    status\n  }\n}",
          variablesJson: JSON.stringify({ id: "ord-42", notify: true }, null, 2),
          batchItems: [],
        },
      },
    },
    {
      detail: {
        summary: {
          id: 115,
          state: "completed",
          scheme: "https",
          method: "GET",
          host: "rpc.internal",
          port: 443,
          path: "/v2/metrics.msgpack",
          status: 200,
          contentType: "application/msgpack",
          reqBytes: 0,
          resBytes: 38,
          startedAtMs: now + 10_600,
          durationMs: 12.8,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: null,
          processName: "node (51108)",
          error: null,
        },
        url: "https://rpc.internal/v2/metrics.msgpack",
        httpVersion: "HTTP/2",
        requestHeaders: [{ name: "Host", value: "rpc.internal" }],
        responseHeaders: [{ name: "Content-Type", value: "application/msgpack" }],
        responseTrailers: [],
        requestBody: null,
        responseBody: null,
        requestPreview: "",
        responsePreview: "[msgpack 38 bytes]",
        timing: {
          startedAtMs: now + 10_600,
          dnsMs: 0.2,
          tcpConnectMs: 0.8,
          tlsHandshakeMs: 1.9,
          ttfbMs: 8.5,
          totalMs: 12.8,
        },
        tls: null,
        process: { pid: 51108, name: "node", executable: "/opt/homebrew/bin/node" },
        aiProvider: null,
        ruleBadge: null,
      },
      reqBodyText: "",
      resBodyText: "[binary msgpack payload]",
      structuredRes: {
        contentType: "application/msgpack",
        rawSize: 38,
        capturedSize: 38,
        truncated: false,
        body: {
          kind: "message_pack",
          decodedJson: JSON.stringify(
            { svc: "och-proxy", rps: 76778, p99_ms: 0.484, ok: true },
            null,
            2,
          ),
          inputBytes: 38,
          elementCount: 9,
        },
      },
    },
  ];
}

export class InBrowserMockHost {
  private flows: MockFlowEntry[] = createInitialFlows();
  private revision = 1;
  private recording = true;
  private allowLan = false;
  private upstreamProxyUrl: string | null = null;
  private detectedSystemProxy: string | null = null;
  private systemProxyEnabled = false;
  private mcpEnabled = true;
  private currentQuery: ViewportQueryDto = {
    filterText: null,
    method: null,
    statusMin: null,
    statusMax: null,
    state: null,
    focusHosts: [],
    onlyAi: false,
    onlyMitm: false,
    sortBy: "id",
    sortOrder: "asc",
    offset: 0,
    limit: 160,
  };
  private sslConfig: SslProxyingConfigDto = {
    enabled: true,
    stripAltSvc: true,
    includeRules: [
      { host: "api.anthropic.com", port: 443 },
      { host: "api.openai.com", port: 443 },
      { host: "order-svc.local", port: 8080 },
      { host: "telemetry.internal", port: 443 },
      { host: "inventory.internal", port: 443 },
      { host: "stream.internal", port: 443 },
    ],
    excludeRules: [{ host: "localhost", port: null }],
    autoBypassedPinnedHosts: [
      {
        host: "push.apple.com",
        consecutiveFailures: 2,
        pinned: true,
        pinnedAtMs: Date.now() - 60_000,
        lastError: "received fatal alert: UnknownCA",
      },
    ],
  };
  private ruleSet: RuleSetDto = {
    mapLocalEnabled: true,
    mapRemoteEnabled: false,
    rewriteEnabled: true,
    mapLocal: [
      {
        id: "ml-orders",
        name: "Mock Orders Response",
        enabled: true,
        matcher: {
          scheme: "https",
          host: "order-svc.local",
          port: 8080,
          method: "GET",
          path: "/v1/orders",
          pathIsRegex: false,
          query: null,
          header: null,
          bodyContains: null,
          bodyRegex: null,
        },
        localPath: "/mocks/orders.json",
        inlineBody: '{"order_id":"ord-42","state":"payment_pending"}',
        status: 200,
        contentType: "application/json",
        headers: [{ name: "X-OpenCharles-Mock", value: "map-local" }],
      },
    ],
    mapRemote: [],
    rewrite: [
      {
        id: "rw-trace",
        name: "Inject Debug Header",
        enabled: true,
        matcher: {
          scheme: null,
          host: "*.local",
          port: null,
          method: null,
          path: null,
          pathIsRegex: false,
          query: null,
          header: null,
          bodyContains: null,
          bodyRegex: null,
        },
        actions: [
          {
            phase: "request",
            enabled: true,
            action: { kind: "addHeader", name: "X-OCH-Debug", value: "1" },
          },
        ],
      },
    ],
    breakpointsEnabled: true,
    breakpointDefaultTimeoutSecs: 30,
    breakpointDefaultTimeoutAction: "autoContinue",
    breakpoints: [
      {
        id: "bp-charge",
        name: "Pause Checkout Charge",
        enabled: true,
        matcher: {
          scheme: "https",
          host: "checkout.internal",
          port: null,
          method: "POST",
          path: "/v2/charge",
          pathIsRegex: false,
          query: null,
          header: null,
          bodyContains: null,
          bodyRegex: null,
        },
        interceptRequest: true,
        interceptResponse: false,
        timeoutSecs: 30,
        onTimeout: "autoContinue",
      },
    ],
    throttle: {
      enabled: false,
      defaultProfile: {
        preset: "slowFourG",
        downlinkKbps: 4000,
        uplinkKbps: 1500,
        latencyMs: 60,
        jitterMs: 15,
      },
      onlySelectedHosts: false,
      selectedHosts: [{ host: "inventory.internal", port: null }],
      rules: [],
    },
    scriptsEnabled: true,
    scripts: [
      {
        id: "sc-sign",
        name: "HMAC Signer",
        enabled: true,
        matcher: {
          scheme: "https",
          host: "order-svc.local",
          port: null,
          method: null,
          path: "/v1/*",
          pathIsRegex: false,
          query: null,
          header: null,
          bodyContains: null,
          bodyRegex: null,
        },
        phase: "request",
        includeBody: true,
        timeoutMs: 250,
        failOpen: true,
        code: `function onRequest(ctx) {\n  const sig = och.crypto.hmacSha256Hex("dev-key", ctx.bodyText || "");\n  ctx.headers["x-och-sig"] = sig;\n  console.log("signed flow", ctx.flowId, sig.slice(0, 8));\n}\n`,
      },
    ],
    blockListEnabled: true,
    blockList: [
      {
        id: "bl-ads",
        name: "Block Telemetry Tracker",
        enabled: true,
        matcher: {
          scheme: null,
          host: "ads.example.com",
          port: null,
          method: null,
          path: "/*",
          pathIsRegex: false,
          query: null,
          header: null,
          bodyContains: null,
          bodyRegex: null,
        },
        action: { kind: "rejectStatus", statusCode: 403, message: "Blocked by OpenCharles" },
      },
    ],
    allowListEnabled: false,
    allowListAction: { kind: "rejectStatus", statusCode: 403, message: "Blocked by OpenCharles" },
    allowList: [],
    noCaching: {
      enabled: false,
      onlySelectedHosts: false,
      selectedHosts: [],
    },
    dnsSpoofing: {
      enabled: true,
      rules: [
        {
          id: "dns-local",
          enabled: true,
          host: "*.staging.local",
          address: "127.0.0.1",
        },
      ],
    },
    mirror: {
      enabled: false,
      outputDir: "/tmp/opencharles-mirror",
      onlySelectedLocations: false,
      rules: [],
      maxFileBytes: 32 * 1024 * 1024,
    },
    reverseProxiesEnabled: true,
    reverseProxies: [
      {
        id: "rp-local-api",
        name: "Local API Gateway",
        enabled: true,
        localPort: 18080,
        remoteScheme: "http",
        remoteHost: "127.0.0.1",
        remotePort: 8080,
        preserveHost: true,
      },
    ],
    clientCertificatesEnabled: true,
    clientCertificates: [
      {
        id: "cc-mtls-demo",
        name: "Demo mTLS Cert",
        enabled: true,
        host: "mtls.internal",
        port: 8443,
        certPath: "/certs/client-cert.pem",
        keyPath: "/certs/client-key.pem",
        certPem: null,
        keyPem: null,
        hasKeyPem: true,
      },
    ],
  };

  private pendingBreakpoints: PendingBreakpointDto[] = [
    {
      hitId: 1,
      flowId: 109,
      ruleId: "bp-charge",
      ruleName: "Pause Checkout Charge",
      phase: "request",
      bodyMode: { mode: "fullEditable" },
      createdAtMs: Date.now() - 2_000,
      expiresAtMs: Date.now() + 28_000,
      method: "POST",
      scheme: "https",
      host: "checkout.internal",
      port: 443,
      path: "/v2/charge",
      query: "",
      status: null,
      headers: [
        { name: "Host", value: "checkout.internal" },
        { name: "Authorization", value: "Bearer [REDACTED:bearer#9f4a21]" },
        { name: "Content-Type", value: "application/json" },
      ],
      bodyText: '{"order_id":"ord-42","amount_cents":12900,"currency":"USD"}',
      bodyB64: null,
      bodyIsUtf8: true,
    },
  ];
  private bpOverflowBypassed = 0;
  private bpTimedOut = 0;

  private protoStatus: ProtoStatusDto = {
    config: { roots: ["./proto"], files: [] },
    loadedFiles: 2,
    lastError: null,
  };

  private scriptLogs: ScriptLogEntryDto[] = [
    {
      ruleId: "sc-sign",
      flowId: 108,
      level: "log",
      message: "signed flow 108 9e8a4f2c",
      timestampMs: Date.now() - 6_000,
    },
    {
      ruleId: "sc-sign",
      flowId: 108,
      level: "warn",
      message: "body empty on retry — using fallback digest",
      timestampMs: Date.now() - 5_000,
    },
  ];

  private listeners = new Set<(frame: ArrayBuffer) => void>();
  private floodTimer: number | null = null;
  private emittedFrames = 0;

  constructor() {
    this.installTestHarness();
  }

  private installTestHarness(): void {
    if (typeof window === "undefined") {
      return;
    }
    const win = window as unknown as Record<string, unknown>;
    win.__OCH_TEST_HARNESS__ = {
      injectBulkFlows: (count: number): void => {
        const startId =
          this.flows.length > 0
            ? (this.flows[this.flows.length - 1]?.detail.summary.id ?? 1000) + 1
            : 1000;
        const now = Date.now();
        const hosts = [
          "api.anthropic.com",
          "order-svc.local",
          "auth.internal",
          "cdn.opencharles.dev",
          "metrics.internal",
        ];
        const added: MockFlowEntry[] = new Array<MockFlowEntry>(count);
        for (let i = 0; i < count; i += 1) {
          const id = startId + i;
          const host = hosts[i % hosts.length] ?? "order-svc.local";
          const isAi = host === "api.anthropic.com";
          added[i] = {
            detail: {
              summary: {
                id,
                state: "completed",
                scheme: "https",
                method: isAi ? "POST" : "GET",
                host,
                port: host === "order-svc.local" ? 8080 : 443,
                path: isAi ? "/v1/messages" : `/v1/items/${i}`,
                status: i % 17 === 0 ? 502 : 200,
                contentType: isAi ? "text/event-stream" : "application/json",
                reqBytes: isAi ? 420 : 0,
                resBytes: 256 + (i % 1024),
                startedAtMs: now + i,
                durationMs: 4 + (i % 80),
                mitm: true,
                paused: false,
                isThrottled: false,
                isWebsocket: false,
                isGrpc: false,
                aiModel: isAi ? "claude-3-7-sonnet" : null,
                ruleBadge: null,
                processName: isAi ? "claude (51022)" : null,
                error: null,
              },
              url: `https://${host}${isAi ? "/v1/messages" : `/v1/items/${i}`}`,
              httpVersion: "HTTP/1.1",
              requestHeaders: [{ name: "Host", value: host }],
              responseHeaders: [{ name: "Content-Type", value: "application/json" }],
              responseTrailers: [],
              requestBody: null,
              responseBody: null,
              requestPreview: "",
              responsePreview: `{"item":${i}}`,
              timing: {
                startedAtMs: now + i,
                dnsMs: 0.5,
                tcpConnectMs: 1.0,
                tlsHandshakeMs: 2.0,
                ttfbMs: 3.0,
                totalMs: 6.5,
              },
              tls: null,
              process: null,
              aiProvider: isAi ? "Anthropic Messages" : null,
              ruleBadge: null,
            },
            reqBodyText: "",
            resBodyText: `{"item":${i}}`,
          };
        }
        this.flows.push(...added);
        this.bumpAndEmit();
      },
      start30HzFlood: (durationMs: number): void => {
        if (this.floodTimer !== null) {
          window.clearInterval(this.floodTimer);
        }
        const stopAt = performance.now() + durationMs;
        this.floodTimer = window.setInterval(() => {
          if (performance.now() >= stopAt) {
            if (this.floodTimer !== null) {
              window.clearInterval(this.floodTimer);
              this.floodTimer = null;
            }
            return;
          }
          const last = this.flows[this.flows.length - 1];
          if (last) {
            last.detail.summary.resBytes += 128;
            last.detail.summary.durationMs = (last.detail.summary.durationMs ?? 0) + 1.2;
          }
          this.bumpAndEmit();
        }, 33);
      },
      getFrameStats: () => ({
        emittedFrames: this.emittedFrames,
        revision: this.revision,
        totalFlows: this.flows.length,
      }),
      clearFlows: (): void => {
        this.flows = [];
        this.pendingBreakpoints = [];
        this.bumpAndEmit();
      },
      setDetectedSystemProxy: (url: string | null): void => {
        this.detectedSystemProxy = url;
      },
    };
  }

  subscribe(listener: (frame: ArrayBuffer) => void, initialQuery: ViewportQueryDto): () => void {
    this.currentQuery = { ...initialQuery };
    this.listeners.add(listener);
    listener(this.encodeCurrentFrame());
    this.emittedFrames += 1;
    return () => {
      this.listeners.delete(listener);
    };
  }

  private bumpAndEmit(): void {
    this.revision += 1;
    const frame = this.encodeCurrentFrame();
    this.emittedFrames += 1;
    for (const listener of this.listeners) {
      listener(frame);
    }
  }

  encodeCurrentFrame(): ArrayBuffer {
    const q = this.currentQuery;
    const focusLower = new Set(q.focusHosts.map((h) => h.trim().toLowerCase()).filter(Boolean));
    const filterLower = q.filterText?.trim().toLowerCase() ?? "";
    const methodUpper = q.method?.trim().toUpperCase() ?? "";

    const treeMap = new Map<string, HostTreeNodeView>();
    const matched: MockFlowEntry[] = [];
    let otherHostsCount = 0;

    for (const entry of this.flows) {
      const s = entry.detail.summary;
      const hl = s.host.toLowerCase();
      const focused = focusLower.size > 0 && focusLower.has(hl);
      const isError = s.state === "failed" || (s.status !== null && s.status >= 400);

      const key = `${hl}|${s.scheme}|${s.port}`;
      const existing = treeMap.get(key);
      if (existing) {
        existing.flowCount += 1;
        existing.totalBytes += s.reqBytes + s.resBytes;
        if (isError) {
          existing.errorCount += 1;
        }
      } else {
        treeMap.set(key, {
          host: s.host,
          scheme: s.scheme,
          port: s.port,
          flowCount: 1,
          totalBytes: s.reqBytes + s.resBytes,
          errorCount: isError ? 1 : 0,
          focused,
        });
      }

      if (focusLower.size > 0 && !focused) {
        otherHostsCount += 1;
        continue;
      }
      if (methodUpper && s.method.toUpperCase() !== methodUpper) {
        continue;
      }
      if (q.state && s.state !== q.state) {
        continue;
      }
      if (q.statusMin !== null && (s.status === null || s.status < q.statusMin)) {
        continue;
      }
      if (q.statusMax !== null && (s.status === null || s.status > q.statusMax)) {
        continue;
      }
      if (q.onlyMitm && !s.mitm) {
        continue;
      }
      if (q.onlyAi && !isAiEndpointHint(s.host, s.path, s.contentType)) {
        continue;
      }
      if (filterLower) {
        const hit =
          hl.includes(filterLower) ||
          s.path.toLowerCase().includes(filterLower) ||
          s.method.toLowerCase().includes(filterLower) ||
          (s.processName?.toLowerCase().includes(filterLower) ?? false) ||
          (s.contentType?.toLowerCase().includes(filterLower) ?? false);
        if (!hit) {
          continue;
        }
      }
      matched.push(entry);
    }

    const hostTree = Array.from(treeMap.values()).sort((a, b) => {
      if (a.focused !== b.focused) {
        return a.focused ? -1 : 1;
      }
      if (a.flowCount !== b.flowCount) {
        return b.flowCount - a.flowCount;
      }
      return a.host.localeCompare(b.host);
    });

    matched.sort((a, b) => {
      const sa = a.detail.summary;
      const sb = b.detail.summary;
      let cmp = 0;
      switch (q.sortBy) {
        case "host":
          cmp = sa.host.localeCompare(sb.host) || sa.id - sb.id;
          break;
        case "status":
          cmp = (sa.status ?? 0) - (sb.status ?? 0) || sa.id - sb.id;
          break;
        case "duration":
          cmp = (sa.durationMs ?? 0) - (sb.durationMs ?? 0) || sa.id - sb.id;
          break;
        case "size":
          cmp = sa.reqBytes + sa.resBytes - (sb.reqBytes + sb.resBytes) || sa.id - sb.id;
          break;
        default:
          cmp = sa.id - sb.id;
      }
      return q.sortOrder === "desc" ? -cmp : cmp;
    });

    const start = Math.max(0, Math.min(q.offset, matched.length));
    const end = Math.min(start + q.limit, matched.length);
    const slice = matched.slice(start, end);

    return encodeOchvFrame({
      revision: this.revision,
      totalFlows: this.flows.length,
      matchedFlows: matched.length,
      otherHostsCount,
      offset: start,
      hostTree,
      includeExtV11: true,
      rows: slice.map((entry) => {
        const s = entry.detail.summary;
        const isAi = entry.aiTrace !== undefined || isAiEndpointHint(s.host, s.path, s.contentType);
        let rowFlags = s.mitm ? 0x01 : 0;
        if (isAi) {
          rowFlags |= 0x02;
        }
        if (s.ruleBadge || entry.detail.ruleBadge) {
          rowFlags |= 0x04;
        }
        if (s.isWebsocket) {
          rowFlags |= 0x10;
        }
        if (s.isGrpc) {
          rowFlags |= 0x20;
        }
        if (s.isThrottled) {
          rowFlags |= 0x40;
        }
        return {
          id: s.id,
          state: (s.paused ? "paused" : s.state) as FlowStateName,
          rowFlags,
          mitm: s.mitm,
          port: s.port,
          status: s.status,
          scheme: s.scheme,
          method: s.method,
          host: s.host,
          path: s.path,
          contentType: s.contentType,
          reqBytes: s.reqBytes,
          resBytes: s.resBytes,
          startedAtMs: s.startedAtMs,
          durationMs: s.durationMs ?? 0,
          error: s.error,
          aiModel: entry.aiTrace?.model ?? s.aiModel ?? null,
          ruleBadge: s.ruleBadge ?? entry.detail.ruleBadge,
          processName: s.processName ?? entry.detail.process?.name ?? null,
        };
      }),
    });
  }

  private throttleLabel(): string {
    if (!this.ruleSet.throttle.enabled) {
      return "Off";
    }
    switch (this.ruleSet.throttle.defaultProfile.preset) {
      case "threeG":
        return "3G";
      case "slowFourG":
        return "Slow 4G";
      case "fastFourG":
        return "Fast 4G";
      case "highLatency":
        return "High Latency";
      default:
        return "Custom";
    }
  }

  getHostStatus(): HostStatusDto {
    const ml = this.ruleSet.mapLocalEnabled
      ? this.ruleSet.mapLocal.filter((r) => r.enabled).length
      : 0;
    const mr = this.ruleSet.mapRemoteEnabled
      ? this.ruleSet.mapRemote.filter((r) => r.enabled).length
      : 0;
    const rw = this.ruleSet.rewriteEnabled
      ? this.ruleSet.rewrite.filter((r) => r.enabled).length
      : 0;
    const bp = this.ruleSet.breakpointsEnabled
      ? this.ruleSet.breakpoints.filter((r) => r.enabled).length
      : 0;
    const sc = this.ruleSet.scriptsEnabled
      ? this.ruleSet.scripts.filter((r) => r.enabled).length
      : 0;
    const bl = this.ruleSet.blockListEnabled
      ? this.ruleSet.blockList.filter((r) => r.enabled).length
      : 0;
    const al = this.ruleSet.allowListEnabled
      ? this.ruleSet.allowList.filter((r) => r.enabled).length
      : 0;
    const nc = this.ruleSet.noCaching.enabled ? 1 : 0;
    const dns = this.ruleSet.dnsSpoofing.enabled
      ? this.ruleSet.dnsSpoofing.rules.filter((r) => r.enabled).length
      : 0;
    const mirror = this.ruleSet.mirror.enabled ? 1 : 0;
    const rp = this.ruleSet.reverseProxiesEnabled
      ? this.ruleSet.reverseProxies.filter((r) => r.enabled).length
      : 0;
    const cc = this.ruleSet.clientCertificatesEnabled
      ? this.ruleSet.clientCertificates.filter((r) => r.enabled).length
      : 0;
    const redactedUpstream = this.upstreamProxyUrl
      ? redactUpstreamUrl(this.upstreamProxyUrl)
      : null;
    return {
      listenAddr: this.allowLan ? "0.0.0.0:8888" : "127.0.0.1:8888",
      recording: this.recording,
      allowLan: this.allowLan,
      upstreamProxyUrl: redactedUpstream,
      upstreamProxyRedacted: redactedUpstream,
      detectedSystemProxy: this.detectedSystemProxy,
      systemProxyEnabled: this.systemProxyEnabled,
      systemProxyMode: "dry_run",
      watchdogActive: this.systemProxyEnabled,
      sslProxyingEnabled: this.sslConfig.enabled,
      mitmHostCount: this.sslConfig.includeRules.length,
      activeRulesCount: ml + mr + rw + bp + sc + bl + al + nc + dns + mirror + rp + cc,
      mapLocalActiveCount: ml,
      mapRemoteActiveCount: mr,
      rewriteActiveCount: rw,
      breakpointsEnabled: this.ruleSet.breakpointsEnabled,
      breakpointsActiveCount: bp,
      pendingBreakpointsCount: this.pendingBreakpoints.length,
      throttleEnabled: this.ruleSet.throttle.enabled,
      throttlePreset: this.ruleSet.throttle.defaultProfile.preset,
      throttleLabel: this.throttleLabel(),
      scriptsEnabled: this.ruleSet.scriptsEnabled,
      scriptsActiveCount: sc,
      protoLoadedFiles: this.protoStatus.loadedFiles,
      caTrusted: false,
      mcpEnabled: this.mcpEnabled,
      mcpAddr: this.mcpEnabled ? "127.0.0.1:18889" : null,
      l1Count: this.flows.length,
      rssBytes: 68 * 1024 * 1024,
      daemonMode: "embedded",
      attachedPid: null,
      dataDir: "~/.opencharles",
    };
  }

  setRecording(enabled: boolean): boolean {
    this.recording = enabled;
    return enabled;
  }

  clearSession(): void {
    this.flows = [];
    this.pendingBreakpoints = [];
    this.bumpAndEmit();
  }

  setViewportQuery(query: ViewportQueryDto): void {
    this.currentQuery = { ...query };
    this.bumpAndEmit();
  }

  getFlowDetail(flowId: number, redacted: boolean): FlowDetailDto | null {
    const entry = this.flows.find((f) => f.detail.summary.id === flowId);
    if (!entry) {
      return null;
    }
    const clone: FlowDetailDto = JSON.parse(JSON.stringify(entry.detail)) as FlowDetailDto;
    if (redacted) {
      clone.url = redactMockText(clone.url);
      clone.summary.path = redactMockText(clone.summary.path);
      clone.requestHeaders = clone.requestHeaders.map((h) => ({
        name: h.name,
        value: /auth|key|cookie/i.test(h.name)
          ? `[REDACTED:${h.name.toLowerCase()}#a9f3c1]`
          : redactMockText(h.value),
      }));
      clone.responseHeaders = clone.responseHeaders.map((h) => ({
        name: h.name,
        value: /set-cookie/i.test(h.name) ? "[REDACTED:cookie#b2e4d0]" : redactMockText(h.value),
      }));
      clone.responseTrailers = clone.responseTrailers.map((h) => ({
        name: h.name,
        value: redactMockText(h.value),
      }));
      clone.requestPreview = redactMockText(clone.requestPreview);
      clone.responsePreview = redactMockText(clone.responsePreview);
    }
    return clone;
  }

  searchFts(query: string): number[] {
    const q = query.trim().toLowerCase();
    if (!q) {
      return [];
    }
    return this.flows
      .filter(
        (f) =>
          f.detail.url.toLowerCase().includes(q) ||
          f.reqBodyText.toLowerCase().includes(q) ||
          f.resBodyText.toLowerCase().includes(q) ||
          f.detail.responseHeaders.some((h) => h.value.toLowerCase().includes(q)) ||
          f.detail.responseTrailers.some((h) => h.value.toLowerCase().includes(q)),
      )
      .map((f) => f.detail.summary.id);
  }

  readBlobSlice(
    flowId: number,
    part: "request" | "response",
    offset: number,
    limit: number,
    redact: boolean,
  ): BlobSliceResult {
    const entry = this.flows.find((f) => f.detail.summary.id === flowId);
    if (!entry) {
      return {
        bytes: new Uint8Array(),
        text: "",
        contentType: "text/plain",
        rawSize: 0,
        capturedSize: 0,
        truncated: false,
      };
    }
    const contentType =
      part === "response" ? (entry.detail.summary.contentType ?? "text/plain") : "application/json";
    if (part === "response" && entry.largeGenerator) {
      const text = entry.largeGenerator(offset, limit);
      const outText = redact ? redactMockText(text) : text;
      const bytes = utf8Encoder.encode(outText);
      return {
        bytes,
        text: outText,
        contentType,
        rawSize: LARGE_PAYLOAD_SIZE,
        capturedSize: LARGE_PAYLOAD_SIZE,
        truncated: false,
      };
    }
    const full = part === "request" ? entry.reqBodyText : entry.resBodyText;
    const rawSize = full.length;
    const sliced = full.slice(offset, offset + limit);
    const outText = redact ? redactMockText(sliced) : sliced;
    const bytes = utf8Encoder.encode(outText);
    return { bytes, text: outText, contentType, rawSize, capturedSize: rawSize, truncated: false };
  }

  getMediaDataUrl(flowId: number): string | null {
    return this.flows.find((f) => f.detail.summary.id === flowId)?.resMediaDataUrl ?? null;
  }

  setSystemProxy(enabled: boolean): SystemProxyStatusDto {
    this.systemProxyEnabled = enabled;
    return {
      enabled,
      mode: "dry_run",
      watchdogActive: enabled,
      watchdogPid: enabled ? 99012 : null,
      proxyAddr: "127.0.0.1:8888",
      lastNote: enabled
        ? "DryRun: simulated OS proxy enablement with watchdog guard."
        : "DryRun: restored simulated OS proxy state.",
    };
  }

  setUpstreamProxy(url: string | null): HostStatusDto {
    const trimmed = url ? url.trim() : "";
    this.upstreamProxyUrl = trimmed
      ? trimmed.includes("://")
        ? trimmed
        : `http://${trimmed}`
      : null;
    return this.getHostStatus();
  }

  getCaTrustStatus(): CaTrustStatusDto {
    return {
      certPath: "~/.opencharles/opencharles-ca-cert.pem",
      sha256Fingerprint: "4A:8F:2C:91:E3:0B:77:12:5D:64:AA:9C:11:FE:32:80",
      trusted: false,
      lanIpv4s: ["192.168.1.25", "10.0.0.14"],
      installCommand:
        "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/.opencharles/opencharles-ca-cert.pem",
      note: "Browser preview mode — open the desktop app to export your generated Root CA PEM.",
    };
  }

  getLanPairingStatus(): LanPairingStatusDto {
    const selectedIp = "192.168.1.25";
    const host = this.allowLan ? selectedIp : "127.0.0.1";
    return {
      allowLan: this.allowLan,
      listenAddr: this.allowLan ? "0.0.0.0:8888" : "127.0.0.1:8888",
      proxyPort: 8888,
      lanIpv4s: ["192.168.1.25", "10.0.0.14"],
      selectedLanIp: selectedIp,
      pairUrl: `http://${host}:8888/pair`,
      sslPemUrl: `http://${host}:8888/ssl`,
      iosMobileconfigUrl: `http://${host}:8888/ios.mobileconfig`,
      sha256Fingerprint: "4A:8F:2C:91:E3:0B:77:12:5D:64:AA:9C:11:FE:32:80",
    };
  }

  setLanAccess(allowLan: boolean): LanPairingStatusDto {
    this.allowLan = allowLan;
    return this.getLanPairingStatus();
  }

  getSslConfig(): SslProxyingConfigDto {
    return JSON.parse(JSON.stringify(this.sslConfig)) as SslProxyingConfigDto;
  }

  updateSslConfig(cfg: SslProxyingConfigDto): SslProxyingConfigDto {
    this.sslConfig = JSON.parse(JSON.stringify(cfg)) as SslProxyingConfigDto;
    return this.getSslConfig();
  }

  quickToggleSslHost(host: string, port: number | null, enable: boolean): SslProxyingConfigDto {
    const hl = host.toLowerCase();
    if (enable) {
      this.sslConfig.enabled = true;
      if (!this.sslConfig.includeRules.some((r) => r.host.toLowerCase() === hl)) {
        this.sslConfig.includeRules.push({ host, port });
      }
      this.sslConfig.autoBypassedPinnedHosts = this.sslConfig.autoBypassedPinnedHosts.filter(
        (p) => p.host.toLowerCase() !== hl,
      );
    } else {
      this.sslConfig.includeRules = this.sslConfig.includeRules.filter(
        (r) => r.host.toLowerCase() !== hl,
      );
    }
    return this.getSslConfig();
  }

  unpinHost(host: string): SslProxyingConfigDto {
    this.sslConfig.autoBypassedPinnedHosts = this.sslConfig.autoBypassedPinnedHosts.filter(
      (p) => p.host.toLowerCase() !== host.toLowerCase(),
    );
    return this.getSslConfig();
  }

  getRules(): RuleSetDto {
    return JSON.parse(JSON.stringify(this.ruleSet)) as RuleSetDto;
  }

  setToolEnabled(tool: RuleToolKindDto, enabled: boolean): void {
    switch (tool) {
      case "mapLocal":
        this.ruleSet.mapLocalEnabled = enabled;
        break;
      case "mapRemote":
        this.ruleSet.mapRemoteEnabled = enabled;
        break;
      case "rewrite":
        this.ruleSet.rewriteEnabled = enabled;
        break;
      case "breakpoints":
        this.ruleSet.breakpointsEnabled = enabled;
        break;
      case "throttle":
        this.ruleSet.throttle.enabled = enabled;
        break;
      case "scripts":
        this.ruleSet.scriptsEnabled = enabled;
        break;
      case "blockList":
        this.ruleSet.blockListEnabled = enabled;
        break;
      case "allowList":
        this.ruleSet.allowListEnabled = enabled;
        break;
      case "noCaching":
        this.ruleSet.noCaching.enabled = enabled;
        break;
      case "dnsSpoofing":
        this.ruleSet.dnsSpoofing.enabled = enabled;
        break;
      case "mirror":
        this.ruleSet.mirror.enabled = enabled;
        break;
      case "reverseProxies":
        this.ruleSet.reverseProxiesEnabled = enabled;
        break;
      case "clientCertificates":
        this.ruleSet.clientCertificatesEnabled = enabled;
        break;
    }
  }

  upsertMapLocal(rule: MapLocalRuleDto): MapLocalRuleDto {
    const idx = this.ruleSet.mapLocal.findIndex((r) => r.id === rule.id);
    if (idx >= 0) {
      this.ruleSet.mapLocal[idx] = rule;
    } else {
      this.ruleSet.mapLocal.push(rule);
    }
    return rule;
  }

  upsertMapRemote(rule: MapRemoteRuleDto): MapRemoteRuleDto {
    const idx = this.ruleSet.mapRemote.findIndex((r) => r.id === rule.id);
    if (idx >= 0) {
      this.ruleSet.mapRemote[idx] = rule;
    } else {
      this.ruleSet.mapRemote.push(rule);
    }
    return rule;
  }

  upsertRewrite(rule: RewriteRuleDto): RewriteRuleDto {
    const idx = this.ruleSet.rewrite.findIndex((r) => r.id === rule.id);
    if (idx >= 0) {
      this.ruleSet.rewrite[idx] = rule;
    } else {
      this.ruleSet.rewrite.push(rule);
    }
    return rule;
  }

  upsertBreakpoint(rule: BreakpointRuleDto): BreakpointRuleDto {
    const idx = this.ruleSet.breakpoints.findIndex((r) => r.id === rule.id);
    if (idx >= 0) {
      this.ruleSet.breakpoints[idx] = rule;
    } else {
      this.ruleSet.breakpoints.push(rule);
    }
    return rule;
  }

  upsertScript(rule: ScriptRuleDto): ScriptRuleDto {
    const idx = this.ruleSet.scripts.findIndex((r) => r.id === rule.id);
    if (idx >= 0) {
      this.ruleSet.scripts[idx] = rule;
    } else {
      this.ruleSet.scripts.push(rule);
    }
    return rule;
  }

  upsertRuleEntry(entry: RuleEntryDto): RuleSetDto {
    const upsertById = <T extends { id: string }>(list: T[], item: T): void => {
      const idx = list.findIndex((x) => x.id === item.id);
      if (idx >= 0) {
        list[idx] = item;
      } else {
        list.push(item);
      }
    };
    switch (entry.ruleKind) {
      case "blockList": {
        const { ruleKind: _, ...rule } = entry;
        upsertById(this.ruleSet.blockList, rule);
        break;
      }
      case "allowList": {
        const { ruleKind: _, ...rule } = entry;
        upsertById(this.ruleSet.allowList, rule);
        break;
      }
      case "allowListSettings":
        this.ruleSet.allowListEnabled = entry.enabled;
        this.ruleSet.allowListAction = entry.action;
        break;
      case "noCachingSettings": {
        const { ruleKind: _, ...cfg } = entry;
        this.ruleSet.noCaching = cfg;
        break;
      }
      case "dnsSpoof": {
        const { ruleKind: _, ...rule } = entry;
        upsertById(this.ruleSet.dnsSpoofing.rules, rule);
        break;
      }
      case "dnsSpoofingSettings": {
        const { ruleKind: _, ...cfg } = entry;
        this.ruleSet.dnsSpoofing = cfg;
        break;
      }
      case "mirror": {
        const { ruleKind: _, ...rule } = entry;
        upsertById(this.ruleSet.mirror.rules, rule);
        break;
      }
      case "mirrorSettings": {
        const { ruleKind: _, ...cfg } = entry;
        this.ruleSet.mirror = cfg;
        break;
      }
      case "reverseProxy": {
        const { ruleKind: _, ...rule } = entry;
        upsertById(this.ruleSet.reverseProxies, rule);
        break;
      }
      case "clientCert": {
        const { ruleKind: _, ...rule } = entry;
        const hasNewKey = Boolean(rule.keyPem && rule.keyPem.trim().length > 0);
        const existing = this.ruleSet.clientCertificates.find((c) => c.id === rule.id);
        const safeRule = {
          ...rule,
          keyPem: null,
          hasKeyPem: hasNewKey || Boolean(existing?.hasKeyPem) || Boolean(rule.keyPath),
        };
        upsertById(this.ruleSet.clientCertificates, safeRule);
        break;
      }
      default:
        break;
    }
    return this.getRules();
  }

  getReverseProxyStatuses(): ReverseProxyStatusDto[] {
    return this.ruleSet.reverseProxies.map((r) => ({
      id: r.id,
      name: r.name,
      enabled: this.ruleSet.reverseProxiesEnabled && r.enabled,
      localPort: r.localPort,
      boundAddr:
        this.ruleSet.reverseProxiesEnabled && r.enabled ? `127.0.0.1:${r.localPort}` : null,
      remoteScheme: r.remoteScheme,
      remoteHost: r.remoteHost,
      remotePort: r.remotePort,
      preserveHost: r.preserveHost,
      error: null,
    }));
  }

  inspectStructuredBody(
    flowId: number,
    part: BodyPartDto,
    redacted: boolean,
  ): StructuredBodyInspectionDto {
    const entry = this.flows.find((f) => f.detail.summary.id === flowId);
    const preset = part === "request" ? entry?.structuredReq : entry?.structuredRes;
    if (preset) {
      const cloned = JSON.parse(JSON.stringify(preset)) as StructuredBodyInspectionDto;
      if (redacted && cloned.body.kind === "form_url_encoded") {
        cloned.body.fields = cloned.body.fields.map((f) => ({
          name: f.name,
          value: redactMockText(f.value),
        }));
      }
      return cloned;
    }
    const text = part === "request" ? (entry?.reqBodyText ?? "") : (entry?.resBodyText ?? "");
    const out = redacted ? redactMockText(text) : text;
    return {
      contentType: part === "response" ? (entry?.detail.summary.contentType ?? null) : "text/plain",
      rawSize: text.length,
      capturedSize: out.length,
      truncated: false,
      body: { kind: "plain_text", text: out },
    };
  }

  getThrottle(): ThrottleConfigDto {
    return JSON.parse(JSON.stringify(this.ruleSet.throttle)) as ThrottleConfigDto;
  }

  updateThrottle(cfg: ThrottleConfigDto): ThrottleConfigDto {
    this.ruleSet.throttle = JSON.parse(JSON.stringify(cfg)) as ThrottleConfigDto;
    return this.getThrottle();
  }

  deleteRule(tool: RuleToolKindDto, ruleId: string): void {
    switch (tool) {
      case "mapLocal":
        this.ruleSet.mapLocal = this.ruleSet.mapLocal.filter((r) => r.id !== ruleId);
        break;
      case "mapRemote":
        this.ruleSet.mapRemote = this.ruleSet.mapRemote.filter((r) => r.id !== ruleId);
        break;
      case "rewrite":
        this.ruleSet.rewrite = this.ruleSet.rewrite.filter((r) => r.id !== ruleId);
        break;
      case "breakpoints":
        this.ruleSet.breakpoints = this.ruleSet.breakpoints.filter((r) => r.id !== ruleId);
        break;
      case "throttle":
        this.ruleSet.throttle.rules = this.ruleSet.throttle.rules.filter((r) => r.id !== ruleId);
        break;
      case "scripts":
        this.ruleSet.scripts = this.ruleSet.scripts.filter((r) => r.id !== ruleId);
        break;
      case "blockList":
        this.ruleSet.blockList = this.ruleSet.blockList.filter((r) => r.id !== ruleId);
        break;
      case "allowList":
        this.ruleSet.allowList = this.ruleSet.allowList.filter((r) => r.id !== ruleId);
        break;
      case "dnsSpoofing":
        this.ruleSet.dnsSpoofing.rules = this.ruleSet.dnsSpoofing.rules.filter(
          (r) => r.id !== ruleId,
        );
        break;
      case "mirror":
        this.ruleSet.mirror.rules = this.ruleSet.mirror.rules.filter((r) => r.id !== ruleId);
        break;
      case "reverseProxies":
        this.ruleSet.reverseProxies = this.ruleSet.reverseProxies.filter((r) => r.id !== ruleId);
        break;
      case "clientCertificates":
        this.ruleSet.clientCertificates = this.ruleSet.clientCertificates.filter(
          (r) => r.id !== ruleId,
        );
        break;
      case "noCaching":
        break;
    }
  }

  reorderRules(tool: RuleToolKindDto, orderedIds: string[]): void {
    const reorder = <T extends { id: string }>(arr: T[]): T[] => {
      const next: T[] = [];
      const rest = [...arr];
      for (const id of orderedIds) {
        const idx = rest.findIndex((r) => r.id === id);
        if (idx >= 0) {
          const item = rest.splice(idx, 1)[0];
          if (item) {
            next.push(item);
          }
        }
      }
      return [...next, ...rest];
    };
    if (tool === "mapLocal") {
      this.ruleSet.mapLocal = reorder(this.ruleSet.mapLocal);
    } else if (tool === "mapRemote") {
      this.ruleSet.mapRemote = reorder(this.ruleSet.mapRemote);
    } else if (tool === "rewrite") {
      this.ruleSet.rewrite = reorder(this.ruleSet.rewrite);
    } else if (tool === "breakpoints") {
      this.ruleSet.breakpoints = reorder(this.ruleSet.breakpoints);
    } else if (tool === "scripts") {
      this.ruleSet.scripts = reorder(this.ruleSet.scripts);
    }
  }

  testRuleMatch(method: string, url: string, headers: HeaderPairDto[]): RuleTestResultDto {
    void method;
    const hitLocal =
      this.ruleSet.mapLocalEnabled &&
      this.ruleSet.mapLocal.find(
        (r) => r.enabled && r.matcher.host && url.includes(r.matcher.host),
      );
    const hitRemote =
      this.ruleSet.mapRemoteEnabled &&
      this.ruleSet.mapRemote.find(
        (r) => r.enabled && r.matcher.host && url.includes(r.matcher.host),
      );
    const outHeaders = [...headers];
    let rewriteApplied = false;
    if (this.ruleSet.rewriteEnabled && this.ruleSet.rewrite.some((r) => r.enabled)) {
      rewriteApplied = true;
      outHeaders.push({ name: "X-OCH-Debug", value: "1" });
    }
    return {
      sslDecision: this.sslConfig.enabled ? "mitm" : "bypass",
      mapLocalRuleId: hitLocal ? hitLocal.id : null,
      mapLocalStatus: hitLocal ? hitLocal.status : null,
      mapRemoteRuleId: hitRemote ? hitRemote.id : null,
      mapRemoteTarget: hitRemote
        ? `http://${hitRemote.destHost ?? "127.0.0.1"}:${hitRemote.destPort ?? 8080}${hitRemote.destPath ?? "/"}`
        : null,
      rewriteApplied,
      resultingUrl: url,
      resultingHeaders: outHeaders,
      blockedByRuleId: null,
      allowListBlocked: false,
      noCachingApplied: this.ruleSet.noCaching.enabled,
      dnsSpoofedTarget: null,
      mirrorMatched: this.ruleSet.mirror.enabled,
      clientCertRuleId: null,
    };
  }

  importCharlesXml(): RuleImportReportDto {
    return {
      sslIncludesImported: 1,
      sslExcludesImported: 0,
      mapLocalImported: 1,
      mapRemoteImported: 0,
      rewriteSetsImported: 1,
      rewriteActionsImported: 1,
      breakpointsImported: 1,
      throttleHostsImported: 1,
      blockListImported: 2,
      allowListImported: 1,
      dnsSpoofingImported: 1,
      noCachingImported: 1,
      mirrorImported: 1,
      reverseProxiesImported: 1,
      clientCertsImported: 1,
      warnings: [
        "PKCS#12 (.p12) skipped: run openssl pkcs12 -in client.p12 -clcerts -nokeys -out client-cert.pem",
      ],
    };
  }

  listPendingBreakpoints(): BreakpointPendingListDto {
    return {
      pending: JSON.parse(JSON.stringify(this.pendingBreakpoints)) as PendingBreakpointDto[],
      overflowBypassed: this.bpOverflowBypassed,
      timedOut: this.bpTimedOut,
    };
  }

  executeBreakpoint(hitId: number, edit: BreakpointEditDto): boolean {
    const idx = this.pendingBreakpoints.findIndex((p) => p.hitId === hitId);
    if (idx < 0) {
      return false;
    }
    const hit = this.pendingBreakpoints.splice(idx, 1)[0];
    if (hit) {
      const flow = this.flows.find((f) => f.detail.summary.id === hit.flowId);
      if (flow) {
        flow.detail.summary.paused = false;
        flow.detail.summary.state = "completed";
        flow.detail.summary.status = edit.status ?? 200;
        flow.detail.summary.durationMs = 48.2;
        if (edit.path) {
          flow.detail.summary.path = edit.path;
        }
        if (edit.bodyText !== null && edit.bodyText !== undefined) {
          flow.reqBodyText = edit.bodyText;
          flow.detail.summary.reqBytes = edit.bodyText.length;
        }
        this.bumpAndEmit();
      }
    }
    return true;
  }

  abortBreakpoint(hitId: number): boolean {
    const idx = this.pendingBreakpoints.findIndex((p) => p.hitId === hitId);
    if (idx < 0) {
      return false;
    }
    const hit = this.pendingBreakpoints.splice(idx, 1)[0];
    if (hit) {
      const flow = this.flows.find((f) => f.detail.summary.id === hit.flowId);
      if (flow) {
        flow.detail.summary.paused = false;
        flow.detail.summary.state = "blocked";
        flow.detail.summary.error = "aborted by breakpoint";
        this.bumpAndEmit();
      }
    }
    return true;
  }

  executeAllBreakpoints(): number {
    const items = [...this.pendingBreakpoints];
    items.forEach((p) => {
      this.executeBreakpoint(p.hitId, {
        method: null,
        scheme: null,
        host: null,
        port: null,
        path: null,
        query: null,
        status: null,
        replaceHeaders: null,
        patchHeaders: null,
        removeHeaders: [],
        bodyText: null,
        bodyB64: null,
      });
    });
    return items.length;
  }

  abortAllBreakpoints(): number {
    const items = [...this.pendingBreakpoints];
    items.forEach((p) => this.abortBreakpoint(p.hitId));
    return items.length;
  }

  getProtoStatus(): ProtoStatusDto {
    return JSON.parse(JSON.stringify(this.protoStatus)) as ProtoStatusDto;
  }

  setProtoWorkspace(ws: ProtoWorkspaceDto): ProtoStatusDto {
    this.protoStatus = {
      config: { roots: [...ws.roots], files: [...ws.files] },
      loadedFiles: ws.roots.length * 2 + ws.files.length,
      lastError: null,
    };
    return this.getProtoStatus();
  }

  reloadProto(): ProtoStatusDto {
    return this.getProtoStatus();
  }

  inspectGrpcFlow(flowId: number, redacted: boolean): GrpcFlowInspectionDto {
    const entry = this.flows.find((f) => f.detail.summary.id === flowId);
    if (entry?.grpcInspection) {
      const clone: GrpcFlowInspectionDto = JSON.parse(
        JSON.stringify(entry.grpcInspection),
      ) as GrpcFlowInspectionDto;
      if (redacted) {
        clone.responseTrailers = clone.responseTrailers.map((h) => ({
          name: h.name,
          value: redactMockText(h.value),
        }));
      }
      return clone;
    }
    return {
      flowId,
      protocol: "HTTP",
      serviceMethod: entry?.detail.summary.path ?? "/",
      decodeTier: "wire_heuristic",
      requestFrames: [],
      responseFrames: [],
      responseTrailers: entry?.detail.responseTrailers ?? [],
      statusSummary: null,
      connectEndStream: null,
      protoLoadedFiles: this.protoStatus.loadedFiles,
    };
  }

  readStreamFrames(
    flowId: number,
    offset: number,
    limit: number,
    redacted: boolean,
  ): StreamFramePageDto {
    const entry = this.flows.find((f) => f.detail.summary.id === flowId);
    const all = entry?.wsFrames ?? [];
    const sliced = all.slice(offset, offset + limit).map((f) => ({
      ...f,
      preview: redacted ? redactMockText(f.preview) : f.preview,
    }));
    return { total: all.length, offset, frames: sliced };
  }

  getScriptDts(): string {
    return MOCK_OCH_SCRIPT_DTS;
  }

  listScriptLogs(ruleId: string | null): ScriptLogEntryDto[] {
    return ruleId ? this.scriptLogs.filter((l) => l.ruleId === ruleId) : [...this.scriptLogs];
  }

  clearScriptLogs(ruleId: string | null): void {
    this.scriptLogs = ruleId ? this.scriptLogs.filter((l) => l.ruleId !== ruleId) : [];
  }

  getAiTrace(flowId: number): AiTraceDetailDto | null {
    return this.flows.find((f) => f.detail.summary.id === flowId)?.aiTrace ?? null;
  }

  listAiTraces(): AiTraceDetailDto[] {
    return this.flows.map((f) => f.aiTrace).filter((t): t is AiTraceDetailDto => t !== undefined);
  }

  diffPrompts(baseFlowId: number, targetFlowId: number): AiPromptDiffDto {
    const base = this.getAiTrace(baseFlowId);
    const target = this.getAiTrace(targetFlowId);
    const format = (t: AiTraceDetailDto | null): string => {
      if (!t) {
        return "";
      }
      const lines: string[] = [];
      t.tools.forEach((tool, idx) => lines.push(`[tool:${idx}] ${tool.name} ${tool.schemaJson}`));
      t.systemPrompts.forEach((s, idx) => {
        lines.push(`=== system[${idx}] ===`);
        lines.push(s);
      });
      t.messages.forEach((m, idx) => {
        lines.push(`=== message[${idx}] role=${m.role} ===`);
        lines.push(m.content);
      });
      return lines.join("\n");
    };
    const baseText = format(base);
    const targetText = format(target);
    const sysChanged = (base?.systemPrompts[0] ?? "") !== (target?.systemPrompts[0] ?? "");
    return {
      baseFlowId,
      targetFlowId,
      cacheInvalidated: sysChanged,
      sharedSystemBlocks: sysChanged ? 0 : 1,
      sharedMessages: Math.min(base?.messages.length ?? 0, target?.messages.length ?? 0),
      cachePrefixBrokenAtMsg: null,
      brokenLine: sysChanged ? 2 : null,
      invalidatedTokens: sysChanged ? (target?.inputTokens ?? 3800) : 0,
      diagnosis: sysChanged
        ? "Prompt Cache broken in System Prompt block #0 (line 2, col 47): ~3,800 trailing tokens missed cache."
        : "Cache prefix intact across shared system prompt and history messages.",
      baseText,
      targetText,
    };
  }

  getMcpStatus(): McpStatusDto {
    return {
      enabled: this.mcpEnabled,
      httpListenAddr: this.mcpEnabled ? "127.0.0.1:18889" : null,
      discoveryFilePath: "~/.opencharles/mcp-discovery.json",
      redactionEnforced: true,
    };
  }

  setMcpEnabled(enabled: boolean): McpStatusDto {
    this.mcpEnabled = enabled;
    return this.getMcpStatus();
  }

  getMcpSnippets(): McpClientSnippetsDto {
    return {
      claudeCodeCli: 'claude mcp add opencharles -- "/usr/local/bin/och" mcp',
      cursorMcpJson: JSON.stringify(
        { mcpServers: { opencharles: { command: "och", args: ["mcp"] } } },
        null,
        2,
      ),
      codexToml: '[mcp_servers.opencharles]\ncommand = "och"\nargs = ["mcp"]\n',
      streamableHttpUrl: "http://127.0.0.1:18889/mcp",
    };
  }

  repeatFlow(flowId: number): number {
    const src = this.flows.find((f) => f.detail.summary.id === flowId);
    const nextId = (this.flows[this.flows.length - 1]?.detail.summary.id ?? 100) + 1;
    if (src) {
      const clone: MockFlowEntry = JSON.parse(JSON.stringify(src)) as MockFlowEntry;
      clone.detail.summary.id = nextId;
      clone.detail.summary.startedAtMs = Date.now();
      if (clone.aiTrace) {
        clone.aiTrace.flowId = nextId;
      }
      this.flows.push(clone);
      this.bumpAndEmit();
    }
    return nextId;
  }

  repeatAdvanced(req: RepeatAdvancedReqDto): RepeatSummaryDto {
    let lastId = req.flowId;
    for (let i = 0; i < Math.min(req.iterations, 5); i += 1) {
      lastId = this.repeatFlow(req.flowId);
    }
    return {
      total: req.iterations,
      succeeded: req.iterations,
      failed: 0,
      cancelled: false,
      lastFlowId: lastId,
      avgDurationMs: 14.6,
    };
  }

  composeInit(sourceFlowId: number | null, curlText: string | null): ComposeDraftDto {
    if (curlText && curlText.trim().length > 0) {
      const urlMatch = /https?:\/\/[^\s'"]+/.exec(curlText);
      const methodMatch = /-X\s+([A-Z]+)/i.exec(curlText);
      const dataMatch = /(?:-d|--data-raw|--data)\s+'([^']+)'/.exec(curlText);
      return {
        method: methodMatch?.[1]?.toUpperCase() ?? (dataMatch ? "POST" : "GET"),
        url: urlMatch?.[0] ?? "https://order-svc.local:8080/v1/orders",
        headers: [{ name: "Content-Type", value: "application/json", enabled: true }],
        bodyText: dataMatch?.[1] ?? "",
      };
    }
    const src = sourceFlowId
      ? this.flows.find((f) => f.detail.summary.id === sourceFlowId)
      : undefined;
    if (src) {
      return {
        method: src.detail.summary.method,
        url: src.detail.url,
        headers: src.detail.requestHeaders.map((h) => ({ ...h, enabled: true })),
        bodyText: src.reqBodyText,
      };
    }
    return {
      method: "GET",
      url: "https://order-svc.local:8080/v1/orders",
      headers: [{ name: "Accept", value: "application/json", enabled: true }],
      bodyText: "",
    };
  }

  composeExecute(draft: ComposeDraftDto): number {
    const nextId = (this.flows[this.flows.length - 1]?.detail.summary.id ?? 100) + 1;
    let host = "composed.local";
    let port = 443;
    let scheme = "https";
    let path = "/";
    try {
      const parsed = new URL(draft.url);
      scheme = parsed.protocol.replace(":", "");
      host = parsed.hostname;
      port = parsed.port ? Number(parsed.port) : scheme === "https" ? 443 : 80;
      path = `${parsed.pathname}${parsed.search}`;
    } catch {
      // keep defaults
    }
    this.flows.push({
      detail: {
        summary: {
          id: nextId,
          state: "completed",
          scheme,
          method: draft.method,
          host,
          port,
          path,
          status: 200,
          contentType: "application/json",
          reqBytes: draft.bodyText.length,
          resBytes: 38,
          startedAtMs: Date.now(),
          durationMs: 18.4,
          mitm: true,
          paused: false,
          isThrottled: false,
          isWebsocket: false,
          isGrpc: false,
          aiModel: null,
          ruleBadge: null,
          processName: null,
          error: null,
        },
        url: draft.url,
        httpVersion: "HTTP/1.1",
        requestHeaders: draft.headers
          .filter((h) => h.enabled)
          .map(({ name, value }) => ({ name, value })),
        responseHeaders: [{ name: "Content-Type", value: "application/json" }],
        responseTrailers: [],
        requestBody: null,
        responseBody: null,
        requestPreview: draft.bodyText.slice(0, 200),
        responsePreview: '{"ok":true,"source":"compose-preview"}',
        timing: {
          startedAtMs: Date.now(),
          dnsMs: 1.0,
          tcpConnectMs: 2.0,
          tlsHandshakeMs: 4.0,
          ttfbMs: 10.0,
          totalMs: 18.4,
        },
        tls: null,
        process: null,
        aiProvider: null,
        ruleBadge: null,
      },
      reqBodyText: draft.bodyText,
      resBodyText: '{"ok":true,"source":"compose-preview"}',
    });
    this.bumpAndEmit();
    return nextId;
  }

  exportCurl(flowId: number, redacted: boolean): string {
    const src = this.flows.find((f) => f.detail.summary.id === flowId);
    if (!src) {
      return "";
    }
    const url = redacted ? redactMockText(src.detail.url) : src.detail.url;
    const headers = src.detail.requestHeaders
      .filter((h) => h.name.toLowerCase() !== "host")
      .map((h) => {
        const val =
          redacted && /auth|key|cookie/i.test(h.name)
            ? `[REDACTED:${h.name.toLowerCase()}#a9f3c1]`
            : h.value;
        return `-H '${h.name}: ${val}'`;
      })
      .join(" \\\n  ");
    return `curl -i -X '${src.detail.summary.method}' \\\n  '${url}'${headers ? ` \\\n  ${headers}` : ""}`;
  }

  exportSession(req: SessionExportReqDto): SessionExportReportDto {
    return {
      destPath: req.destPath,
      format: req.format,
      exportedCount: this.flows.length,
      bytesWritten: 4096,
    };
  }

  importSession(): SessionImportReportDto {
    return {
      importedCount: 0,
      warnings: ["Browser preview mode — open desktop app to import files from disk."],
    };
  }
}

export const sharedMockHost = new InBrowserMockHost();
