import { Channel, invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import {
  commands,
  events,
  type AiPromptDiffDto,
  type AiTraceDetailDto,
  type BodyPartDto,
  type BreakpointEditDto,
  type BreakpointPendingListDto,
  type BreakpointRuleDto,
  type CaTrustStatusDto,
  type ComposeDraftDto,
  type FlowDetailDto,
  type GrpcFlowInspectionDto,
  type HeaderPairDto,
  type HostStatusDto,
  type IpcError,
  type LanPairingStatusDto,
  type MapLocalRuleDto,
  type MapRemoteRuleDto,
  type McpClientSnippetsDto,
  type McpStatusDto,
  type OchEvent,
  type ProtoStatusDto,
  type ProtoWorkspaceDto,
  type RepeatAdvancedReqDto,
  type RepeatSummaryDto,
  type ReverseProxyStatusDto,
  type RewriteRuleDto,
  type RuleEntryDto,
  type RuleImportReportDto,
  type RuleSetDto,
  type RuleTestResultDto,
  type RuleToolKindDto,
  type ScriptLogEntryDto,
  type ScriptRuleDto,
  type SessionExportReportDto,
  type SessionExportReqDto,
  type SessionImportReportDto,
  type SslProxyingConfigDto,
  type StreamFramePageDto,
  type StructuredBodyInspectionDto,
  type SystemProxyStatusDto,
  type ThrottleConfigDto,
  type ViewportQueryDto,
} from "../bindings";
import {
  fetchFlowBlobSliceFromProtocol,
  isTauriRuntime,
  type BlobSliceResult,
  type FlowBlobUrlOptions,
} from "./blobUrl";
import { sharedMockHost } from "./mockHost";

export class IpcCallError extends Error {
  readonly kind: string;

  constructor(err: IpcError) {
    super(err.message);
    this.name = "IpcCallError";
    this.kind = err.kind;
  }
}

async function unwrap<T>(
  promise: Promise<{ status: "ok"; data: T } | { status: "error"; error: IpcError }>,
): Promise<T> {
  const res = await promise;
  if (res.status === "ok") {
    return res.data;
  }
  throw new IpcCallError(res.error);
}

export async function copyText(text: string): Promise<boolean> {
  if (isTauriRuntime()) {
    try {
      await writeText(text);
      return true;
    } catch {
      // fall through
    }
  }
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // ignore permission errors in headless WebKit
  }
  return false;
}

export async function subscribeViewportRaw(
  subscriptionId: number,
  initialQuery: ViewportQueryDto,
  onFrame: (buffer: ArrayBuffer | Uint8Array) => void,
): Promise<() => void> {
  if (!isTauriRuntime()) {
    return sharedMockHost.subscribe(onFrame, initialQuery);
  }
  const channel = new Channel<ArrayBuffer | Uint8Array>();
  channel.onmessage = (message) => {
    if (message instanceof ArrayBuffer || message instanceof Uint8Array) {
      onFrame(message);
    }
  };
  await invoke("viewport_subscribe", {
    subscriptionId,
    initialQuery,
    onFrame: channel,
  });
  return () => {
    channel.onmessage = () => {};
  };
}

export async function subscribeActiveStreamRaw(
  flowId: number,
  onChunk: (buffer: ArrayBuffer | Uint8Array) => void,
): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  const channel = new Channel<ArrayBuffer | Uint8Array>();
  channel.onmessage = (message) => {
    if (message instanceof ArrayBuffer || message instanceof Uint8Array) {
      onChunk(message);
    }
  };
  await invoke("active_stream_subscribe", { flowId, onChunk: channel });
  return () => {
    channel.onmessage = () => {};
  };
}

export async function listenOchEvents(cb: (ev: OchEvent) => void): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  const unlisten = await events.ochEvent.listen((event) => {
    cb(event.payload);
  });
  return unlisten;
}

export async function readBlobSlice(
  flowId: number,
  part: "request" | "response",
  options: FlowBlobUrlOptions = {},
): Promise<BlobSliceResult> {
  if (!isTauriRuntime()) {
    return sharedMockHost.readBlobSlice(
      flowId,
      part,
      options.offset ?? 0,
      options.limit ?? 65_536,
      options.redact ?? false,
    );
  }
  return fetchFlowBlobSliceFromProtocol(flowId, part, options);
}

export function getMediaPreviewUrl(flowId: number): string | null {
  if (!isTauriRuntime()) {
    return sharedMockHost.getMediaDataUrl(flowId);
  }
  return null;
}

export const ipc = {
  hostStatus: async (): Promise<HostStatusDto> =>
    isTauriRuntime() ? unwrap(commands.hostStatus()) : sharedMockHost.getHostStatus(),
  recordingSet: async (enabled: boolean): Promise<boolean> =>
    isTauriRuntime()
      ? unwrap(commands.recordingSet(enabled))
      : sharedMockHost.setRecording(enabled),
  sessionClear: async (): Promise<void> => {
    if (isTauriRuntime()) {
      await unwrap(commands.sessionClear());
    } else {
      sharedMockHost.clearSession();
    }
  },
  viewportSetQuery: async (query: ViewportQueryDto): Promise<void> => {
    if (isTauriRuntime()) {
      await unwrap(commands.viewportSetQuery(query));
    } else {
      sharedMockHost.setViewportQuery(query);
    }
  },
  flowGetDetail: async (flowId: number, redactedPreview: boolean): Promise<FlowDetailDto | null> =>
    isTauriRuntime()
      ? (unwrap(commands.flowGetDetail(flowId, redactedPreview)) as Promise<FlowDetailDto | null>)
      : sharedMockHost.getFlowDetail(flowId, redactedPreview),
  flowSearchFts: async (query: string, limit: number): Promise<number[]> =>
    isTauriRuntime()
      ? unwrap(commands.flowSearchFts(query, limit))
      : sharedMockHost.searchFts(query),
  cancelRequest: async (requestId: number): Promise<void> => {
    if (isTauriRuntime()) {
      await unwrap(commands.cancelRequest(requestId));
    }
  },
  systemProxySet: async (enabled: boolean): Promise<SystemProxyStatusDto> =>
    isTauriRuntime()
      ? unwrap(commands.systemProxySet(enabled))
      : sharedMockHost.setSystemProxy(enabled),
  upstreamProxySet: async (url: string | null): Promise<HostStatusDto> =>
    isTauriRuntime()
      ? unwrap(commands.upstreamProxySet(url))
      : sharedMockHost.setUpstreamProxy(url),
  caTrustStatus: async (): Promise<CaTrustStatusDto> =>
    isTauriRuntime() ? unwrap(commands.caTrustStatus()) : sharedMockHost.getCaTrustStatus(),
  caInstallSystemTrust: async (): Promise<CaTrustStatusDto> =>
    isTauriRuntime() ? unwrap(commands.caInstallSystemTrust()) : sharedMockHost.getCaTrustStatus(),
  caExportPem: async (destPath: string): Promise<void> => {
    if (isTauriRuntime()) {
      await unwrap(commands.caExportPem(destPath));
    }
  },
  lanPairingStatus: async (): Promise<LanPairingStatusDto> =>
    isTauriRuntime() ? unwrap(commands.lanPairingStatus()) : sharedMockHost.getLanPairingStatus(),
  setLanAccess: async (allowLan: boolean): Promise<LanPairingStatusDto> =>
    isTauriRuntime()
      ? unwrap(commands.setLanAccess(allowLan))
      : sharedMockHost.setLanAccess(allowLan),
  sslProxyingGet: async (): Promise<SslProxyingConfigDto> =>
    isTauriRuntime() ? unwrap(commands.sslProxyingGet()) : sharedMockHost.getSslConfig(),
  sslProxyingUpdate: async (config: SslProxyingConfigDto): Promise<SslProxyingConfigDto> =>
    isTauriRuntime()
      ? unwrap(commands.sslProxyingUpdate(config))
      : sharedMockHost.updateSslConfig(config),
  sslProxyingQuickToggleHost: async (
    host: string,
    port: number | null,
    enable: boolean,
  ): Promise<SslProxyingConfigDto> =>
    isTauriRuntime()
      ? unwrap(commands.sslProxyingQuickToggleHost(host, port, enable))
      : sharedMockHost.quickToggleSslHost(host, port, enable),
  sslProxyingUnpinHost: async (host: string): Promise<SslProxyingConfigDto> =>
    isTauriRuntime() ? unwrap(commands.sslProxyingUnpinHost(host)) : sharedMockHost.unpinHost(host),
  rulesList: async (): Promise<RuleSetDto> =>
    isTauriRuntime() ? unwrap(commands.rulesList()) : sharedMockHost.getRules(),
  rulesSetToolEnabled: async (tool: RuleToolKindDto, enabled: boolean): Promise<void> => {
    if (isTauriRuntime()) {
      await unwrap(commands.rulesSetToolEnabled(tool, enabled));
    } else {
      sharedMockHost.setToolEnabled(tool, enabled);
    }
  },
  rulesUpsertMapLocal: async (rule: MapLocalRuleDto): Promise<MapLocalRuleDto> =>
    isTauriRuntime()
      ? unwrap(commands.rulesUpsertMapLocal(rule))
      : sharedMockHost.upsertMapLocal(rule),
  rulesUpsertMapRemote: async (rule: MapRemoteRuleDto): Promise<MapRemoteRuleDto> =>
    isTauriRuntime()
      ? unwrap(commands.rulesUpsertMapRemote(rule))
      : sharedMockHost.upsertMapRemote(rule),
  rulesUpsertRewrite: async (rule: RewriteRuleDto): Promise<RewriteRuleDto> =>
    isTauriRuntime()
      ? unwrap(commands.rulesUpsertRewrite(rule))
      : sharedMockHost.upsertRewrite(rule),
  rulesUpsertBreakpoint: async (rule: BreakpointRuleDto): Promise<BreakpointRuleDto> =>
    isTauriRuntime()
      ? unwrap(commands.rulesUpsertBreakpoint(rule))
      : sharedMockHost.upsertBreakpoint(rule),
  rulesUpsertScript: async (rule: ScriptRuleDto): Promise<ScriptRuleDto> =>
    isTauriRuntime() ? unwrap(commands.rulesUpsertScript(rule)) : sharedMockHost.upsertScript(rule),
  rulesUpsertEntry: async (entry: RuleEntryDto): Promise<RuleSetDto> =>
    isTauriRuntime()
      ? unwrap(commands.rulesUpsertEntry(entry))
      : sharedMockHost.upsertRuleEntry(entry),
  reverseProxyStatuses: async (): Promise<ReverseProxyStatusDto[]> =>
    isTauriRuntime()
      ? unwrap(commands.reverseProxyStatuses())
      : sharedMockHost.getReverseProxyStatuses(),
  inspectStructuredBody: async (
    flowId: number,
    part: BodyPartDto,
    redactedPreview: boolean,
  ): Promise<StructuredBodyInspectionDto> =>
    isTauriRuntime()
      ? unwrap(commands.inspectStructuredBody(flowId, part, redactedPreview))
      : sharedMockHost.inspectStructuredBody(flowId, part, redactedPreview),
  throttleGet: async (): Promise<ThrottleConfigDto> =>
    isTauriRuntime() ? unwrap(commands.throttleGet()) : sharedMockHost.getThrottle(),
  throttleUpdate: async (config: ThrottleConfigDto): Promise<ThrottleConfigDto> =>
    isTauriRuntime()
      ? unwrap(commands.throttleUpdate(config))
      : sharedMockHost.updateThrottle(config),
  rulesDelete: async (tool: RuleToolKindDto, ruleId: string): Promise<void> => {
    if (isTauriRuntime()) {
      await unwrap(commands.rulesDelete(tool, ruleId));
    } else {
      sharedMockHost.deleteRule(tool, ruleId);
    }
  },
  rulesReorder: async (tool: RuleToolKindDto, orderedIds: string[]): Promise<void> => {
    if (isTauriRuntime()) {
      await unwrap(commands.rulesReorder(tool, orderedIds));
    } else {
      sharedMockHost.reorderRules(tool, orderedIds);
    }
  },
  rulesTestMatch: async (
    method: string,
    url: string,
    sampleHeaders: HeaderPairDto[],
  ): Promise<RuleTestResultDto> =>
    isTauriRuntime()
      ? unwrap(commands.rulesTestMatch(method, url, sampleHeaders))
      : sharedMockHost.testRuleMatch(method, url, sampleHeaders),
  rulesImportCharlesXml: async (xmlPath: string): Promise<RuleImportReportDto> =>
    isTauriRuntime()
      ? unwrap(commands.rulesImportCharlesXml(xmlPath))
      : sharedMockHost.importCharlesXml(),
  rulesExportJson: async (destPath: string): Promise<void> => {
    if (isTauriRuntime()) {
      await unwrap(commands.rulesExportJson(destPath));
    }
  },
  breakpointsListPending: async (): Promise<BreakpointPendingListDto> =>
    isTauriRuntime()
      ? unwrap(commands.breakpointsListPending())
      : sharedMockHost.listPendingBreakpoints(),
  breakpointsExecute: async (hitId: number, edit: BreakpointEditDto): Promise<boolean> =>
    isTauriRuntime()
      ? unwrap(commands.breakpointsExecute(hitId, edit))
      : sharedMockHost.executeBreakpoint(hitId, edit),
  breakpointsAbort: async (hitId: number): Promise<boolean> =>
    isTauriRuntime()
      ? unwrap(commands.breakpointsAbort(hitId))
      : sharedMockHost.abortBreakpoint(hitId),
  breakpointsExecuteAll: async (): Promise<number> =>
    isTauriRuntime()
      ? unwrap(commands.breakpointsExecuteAll())
      : sharedMockHost.executeAllBreakpoints(),
  breakpointsAbortAll: async (): Promise<number> =>
    isTauriRuntime()
      ? unwrap(commands.breakpointsAbortAll())
      : sharedMockHost.abortAllBreakpoints(),
  protoStatus: async (): Promise<ProtoStatusDto> =>
    isTauriRuntime() ? unwrap(commands.protoStatus()) : sharedMockHost.getProtoStatus(),
  protoSetWorkspace: async (workspace: ProtoWorkspaceDto): Promise<ProtoStatusDto> =>
    isTauriRuntime()
      ? unwrap(commands.protoSetWorkspace(workspace))
      : sharedMockHost.setProtoWorkspace(workspace),
  protoReload: async (): Promise<ProtoStatusDto> =>
    isTauriRuntime() ? unwrap(commands.protoReload()) : sharedMockHost.reloadProto(),
  grpcInspectFlow: async (
    flowId: number,
    redactedPreview: boolean,
  ): Promise<GrpcFlowInspectionDto> =>
    isTauriRuntime()
      ? unwrap(commands.grpcInspectFlow(flowId, redactedPreview))
      : sharedMockHost.inspectGrpcFlow(flowId, redactedPreview),
  framesRead: async (
    flowId: number,
    offset: number,
    limit: number,
    redactedPreview: boolean,
  ): Promise<StreamFramePageDto> =>
    isTauriRuntime()
      ? unwrap(commands.framesRead(flowId, offset, limit, redactedPreview))
      : sharedMockHost.readStreamFrames(flowId, offset, limit, redactedPreview),
  scriptGetDts: async (): Promise<string> =>
    isTauriRuntime() ? unwrap(commands.scriptGetDts()) : sharedMockHost.getScriptDts(),
  scriptLogsList: async (ruleId: string | null): Promise<ScriptLogEntryDto[]> =>
    isTauriRuntime()
      ? unwrap(commands.scriptLogsList(ruleId))
      : sharedMockHost.listScriptLogs(ruleId),
  scriptLogsClear: async (ruleId: string | null): Promise<void> => {
    if (isTauriRuntime()) {
      await unwrap(commands.scriptLogsClear(ruleId));
    } else {
      sharedMockHost.clearScriptLogs(ruleId);
    }
  },
  aiGetTrace: async (flowId: number): Promise<AiTraceDetailDto | null> =>
    isTauriRuntime()
      ? (unwrap(commands.aiGetTrace(flowId)) as Promise<AiTraceDetailDto | null>)
      : sharedMockHost.getAiTrace(flowId),
  aiListTraces: async (limit: number): Promise<AiTraceDetailDto[]> =>
    isTauriRuntime() ? unwrap(commands.aiListTraces(limit)) : sharedMockHost.listAiTraces(),
  aiDiffPrompts: async (baseFlowId: number, targetFlowId: number): Promise<AiPromptDiffDto> =>
    isTauriRuntime()
      ? unwrap(commands.aiDiffPrompts(baseFlowId, targetFlowId))
      : sharedMockHost.diffPrompts(baseFlowId, targetFlowId),
  mcpStatus: async (): Promise<McpStatusDto> =>
    isTauriRuntime() ? unwrap(commands.mcpStatus()) : sharedMockHost.getMcpStatus(),
  mcpSetEnabled: async (enabled: boolean): Promise<McpStatusDto> =>
    isTauriRuntime()
      ? unwrap(commands.mcpSetEnabled(enabled))
      : sharedMockHost.setMcpEnabled(enabled),
  mcpGetClientSnippets: async (): Promise<McpClientSnippetsDto> =>
    isTauriRuntime() ? unwrap(commands.mcpGetClientSnippets()) : sharedMockHost.getMcpSnippets(),
  flowRepeat: async (flowId: number): Promise<number> =>
    isTauriRuntime() ? unwrap(commands.flowRepeat(flowId)) : sharedMockHost.repeatFlow(flowId),
  flowRepeatAdvanced: async (
    requestId: number,
    req: RepeatAdvancedReqDto,
  ): Promise<RepeatSummaryDto> =>
    isTauriRuntime()
      ? unwrap(commands.flowRepeatAdvanced(requestId, req))
      : sharedMockHost.repeatAdvanced(req),
  flowComposeInit: async (
    sourceFlowId: number | null,
    curlText: string | null,
  ): Promise<ComposeDraftDto> =>
    isTauriRuntime()
      ? unwrap(commands.flowComposeInit(sourceFlowId, curlText))
      : sharedMockHost.composeInit(sourceFlowId, curlText),
  flowComposeExecute: async (draft: ComposeDraftDto): Promise<number> =>
    isTauriRuntime()
      ? unwrap(commands.flowComposeExecute(draft))
      : sharedMockHost.composeExecute(draft),
  flowExportCurl: async (flowId: number, redacted: boolean): Promise<string> =>
    isTauriRuntime()
      ? unwrap(commands.flowExportCurl(flowId, redacted))
      : sharedMockHost.exportCurl(flowId, redacted),
  sessionExport: async (
    requestId: number,
    req: SessionExportReqDto,
  ): Promise<SessionExportReportDto> =>
    isTauriRuntime()
      ? unwrap(commands.sessionExport(requestId, req))
      : sharedMockHost.exportSession(req),
  sessionImport: async (filePath: string): Promise<SessionImportReportDto> =>
    isTauriRuntime() ? unwrap(commands.sessionImport(filePath)) : sharedMockHost.importSession(),
};
