import { create } from "zustand";
import { immer } from "zustand/middleware/immer";
import type {
  HostStatusDto,
  McpClientSnippetsDto,
  McpStatusDto,
  PendingBreakpointDto,
  RuleSetDto,
  RuleToolKindDto,
  SslProxyingConfigDto,
  ViewportQueryDto,
} from "../bindings";
import { setContextKey } from "./context";
import { ipc, isTauriRuntimeSafe, subscribeViewportRaw, listenOchEvents } from "./sessionBootstrap";
import { getKeymapPreset, setKeymapPreset, type KeymapPresetId } from "./keymap";
import { OchvDecoderSession, type DecodedViewportFrame, type FlowRow } from "./ochvDecoder";
import {
  applyCompact,
  applyTheme,
  loadInitialCompact,
  loadInitialTheme,
  type ThemeMode,
} from "./theme";

export type ViewMode = "structure" | "sequence";
export type LayoutMode = "horizontal" | "vertical" | "three-pane";
export type InspectorTabId =
  | "overview"
  | "request"
  | "response"
  | "grpc"
  | "ws-frames"
  | "timing"
  | "tls"
  | "ai-trace";
export type ModalId =
  | null
  | "ssl-proxying"
  | "rules"
  | "breakpoints"
  | "throttle"
  | "compose"
  | "repeat-advanced"
  | "cert-guide"
  | "command-palette"
  | "prompt-diff";

export interface SessionStoreState {
  initialized: boolean;
  theme: ThemeMode;
  compact: boolean;
  keymapPreset: KeymapPresetId;
  viewMode: ViewMode;
  layoutMode: LayoutMode;
  activeModal: ModalId;
  rulesInitialTab: RuleToolKindDto;
  selectedFlowId: number | null;
  selectedFlowRow: FlowRow | null;
  activeInspectorTab: InspectorTabId;
  redactedPreview: boolean;
  ftsActive: boolean;
  ftsMatchIds: number[] | null;
  liveTailEnabled: boolean;
  missedLiveCount: number;
  structureHostFilter: string | null;
  promptDiffTargetFlowId: number | null;
  promptDiffBaseFlowId: number | null;
  composeSourceFlowId: number | null;
  composeInitialCurl: string | null;
  toastMessage: string | null;
  watchdogBannerVisible: boolean;

  hostStatus: HostStatusDto | null;
  sslConfig: SslProxyingConfigDto | null;
  ruleSet: RuleSetDto | null;
  mcpStatus: McpStatusDto | null;
  mcpSnippets: McpClientSnippetsDto | null;
  pendingBreakpoints: PendingBreakpointDto[];
  bpOverflowBypassed: number;
  bpTimedOutCount: number;

  viewportQuery: ViewportQueryDto;
  snapshot: DecodedViewportFrame;

  bootstrap: () => Promise<void>;
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
  setCompact: (compact: boolean) => void;
  toggleCompact: () => void;
  switchKeymap: (preset: KeymapPresetId) => void;
  setViewMode: (mode: ViewMode) => void;
  setLayoutMode: (mode: LayoutMode) => void;
  toggleSplitOrientation: () => void;
  openModal: (modal: ModalId) => void;
  openRulesDrawer: (tab?: RuleToolKindDto) => void;
  openComposeDrawer: (sourceFlowId?: number | null, curlText?: string | null) => void;
  openPromptDiff: (targetFlowId: number, baseFlowId?: number | null) => void;
  closeModal: () => void;
  selectFlow: (row: FlowRow | null) => void;
  setActiveInspectorTab: (tab: InspectorTabId) => void;
  setRedactedPreview: (redacted: boolean) => void;
  setStructureHostFilter: (host: string | null) => void;
  setLiveTailEnabled: (enabled: boolean) => void;
  showToast: (msg: string) => void;
  dismissWatchdogBanner: () => void;

  updateViewportQuery: (patch: Partial<ViewportQueryDto>) => Promise<void>;
  toggleFocusHost: (host: string) => Promise<void>;
  runFtsSearch: (query: string) => Promise<void>;
  clearFtsSearch: () => void;
  refreshHostMetadata: () => Promise<void>;
  refreshPendingBreakpoints: () => Promise<void>;
  toggleRecording: () => Promise<void>;
  clearSession: () => Promise<void>;
  toggleSystemProxy: () => Promise<void>;
  toggleMcp: (enabled: boolean) => Promise<void>;
}

const DEFAULT_QUERY: ViewportQueryDto = {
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

const EMPTY_SNAPSHOT: DecodedViewportFrame = {
  revision: 0,
  totalFlows: 0,
  matchedFlows: 0,
  otherHostsCount: 0,
  offset: 0,
  hostTree: [],
  rows: [],
  reusedRowCount: 0,
  skippedSameRevision: false,
};

const decoder = new OchvDecoderSession();
let viewportUnsub: (() => void) | null = null;
let eventsUnsub: (() => void) | null = null;
let toastTimer: number | null = null;
let bpPollTimer: number | null = null;

export const useSessionStore = create<SessionStoreState>()(
  immer((set, get) => ({
    initialized: false,
    theme: loadInitialTheme(),
    compact: loadInitialCompact(),
    keymapPreset: getKeymapPreset(),
    viewMode: "sequence",
    layoutMode: "horizontal",
    activeModal: null,
    rulesInitialTab: "mapLocal",
    selectedFlowId: null,
    selectedFlowRow: null,
    activeInspectorTab: "overview",
    redactedPreview: false,
    ftsActive: false,
    ftsMatchIds: null,
    liveTailEnabled: true,
    missedLiveCount: 0,
    structureHostFilter: null,
    promptDiffTargetFlowId: null,
    promptDiffBaseFlowId: null,
    composeSourceFlowId: null,
    composeInitialCurl: null,
    toastMessage: null,
    watchdogBannerVisible: false,

    hostStatus: null,
    sslConfig: null,
    ruleSet: null,
    mcpStatus: null,
    mcpSnippets: null,
    pendingBreakpoints: [],
    bpOverflowBypassed: 0,
    bpTimedOutCount: 0,

    viewportQuery: isTauriRuntimeSafe()
      ? { ...DEFAULT_QUERY }
      : { ...DEFAULT_QUERY, focusHosts: [] },
    snapshot: EMPTY_SNAPSHOT,

    bootstrap: async () => {
      if (get().initialized) {
        return;
      }
      set((s) => {
        s.initialized = true;
      });

      const query = get().viewportQuery;
      decoder.reset();
      if (viewportUnsub) {
        viewportUnsub();
      }
      viewportUnsub = await subscribeViewportRaw(1, query, (buffer) => {
        const prevTotal = get().snapshot.totalFlows;
        const decoded = decoder.decode(buffer);
        if (decoded.skippedSameRevision) {
          return;
        }
        const hadPaused = get().snapshot.rows.some((r) => r.state === "paused");
        const hasPaused = decoded.rows.some((r) => r.state === "paused");
        set((s) => {
          s.snapshot = decoded;
          if (!s.liveTailEnabled && decoded.totalFlows > prevTotal) {
            s.missedLiveCount += decoded.totalFlows - prevTotal;
          }
          if (s.selectedFlowId !== null) {
            const updated = decoded.rows.find((r) => r.id === s.selectedFlowId);
            if (updated) {
              s.selectedFlowRow = updated;
            }
          }
        });
        if (hadPaused !== hasPaused) {
          void get().refreshPendingBreakpoints();
        }
      });

      if (eventsUnsub) {
        eventsUnsub();
      }
      eventsUnsub = await listenOchEvents((ev) => {
        if (ev.type === "hostStatusChanged") {
          set((s) => {
            s.hostStatus = ev.status;
          });
        } else if (ev.type === "watchdogRecoveredProxy") {
          set((s) => {
            s.watchdogBannerVisible = true;
          });
        } else if (ev.type === "sslPinningBypassed") {
          get().showToast(`SSL Pinning auto-bypassed for ${ev.host}`);
          void get().refreshHostMetadata();
        } else if (ev.type === "rulesChanged") {
          void get().refreshHostMetadata();
        }
      });

      if (bpPollTimer !== null) {
        window.clearInterval(bpPollTimer);
      }
      bpPollTimer = window.setInterval(() => {
        const st = get();
        if (
          st.activeModal === "breakpoints" ||
          st.pendingBreakpoints.length > 0 ||
          st.hostStatus?.breakpointsEnabled
        ) {
          void st.refreshPendingBreakpoints();
        }
      }, 1500);

      await get().refreshHostMetadata();
    },

    setTheme: (theme) => {
      applyTheme(theme);
      set((s) => {
        s.theme = theme;
      });
    },

    toggleTheme: () => {
      const next: ThemeMode = get().theme === "dark" ? "light" : "dark";
      get().setTheme(next);
    },

    setCompact: (compact) => {
      applyCompact(compact);
      set((s) => {
        s.compact = compact;
      });
    },

    toggleCompact: () => {
      get().setCompact(!get().compact);
    },

    switchKeymap: (preset) => {
      setKeymapPreset(preset);
      set((s) => {
        s.keymapPreset = preset;
      });
      get().showToast(`Keymap switched to ${preset === "charles" ? "Charles" : "Proxyman"}`);
    },

    setViewMode: (mode) => {
      set((s) => {
        s.viewMode = mode;
      });
    },

    setLayoutMode: (mode) => {
      set((s) => {
        s.layoutMode = mode;
      });
    },

    toggleSplitOrientation: () => {
      const cur = get().layoutMode;
      const next: LayoutMode =
        cur === "horizontal" ? "vertical" : cur === "vertical" ? "three-pane" : "horizontal";
      get().setLayoutMode(next);
    },

    openModal: (modal) => {
      setContextKey("modalOpen", modal !== null);
      setContextKey("composeOpen", modal === "compose");
      set((s) => {
        s.activeModal = modal;
      });
      if (modal === "breakpoints") {
        void get().refreshPendingBreakpoints();
      }
    },

    openRulesDrawer: (tab = "mapLocal") => {
      setContextKey("modalOpen", true);
      setContextKey("composeOpen", false);
      set((s) => {
        s.rulesInitialTab = tab;
        s.activeModal = "rules";
      });
    },

    openComposeDrawer: (sourceFlowId = null, curlText = null) => {
      setContextKey("modalOpen", true);
      setContextKey("composeOpen", true);
      set((s) => {
        s.composeSourceFlowId = sourceFlowId;
        s.composeInitialCurl = curlText;
        s.activeModal = "compose";
      });
    },

    openPromptDiff: (targetFlowId, baseFlowId = null) => {
      setContextKey("modalOpen", true);
      setContextKey("composeOpen", false);
      set((s) => {
        s.promptDiffTargetFlowId = targetFlowId;
        s.promptDiffBaseFlowId = baseFlowId;
        s.activeModal = "prompt-diff";
      });
    },

    closeModal: () => {
      setContextKey("modalOpen", false);
      setContextKey("composeOpen", false);
      set((s) => {
        s.activeModal = null;
      });
    },

    selectFlow: (row) => {
      setContextKey("hasSelectedFlow", row !== null);
      setContextKey("selectedFlowIsAi", row?.isAi ?? false);
      set((s) => {
        s.selectedFlowId = row?.id ?? null;
        s.selectedFlowRow = row;
        if (row !== null) {
          s.liveTailEnabled = false;
          if (row.isGrpc) {
            s.activeInspectorTab = "grpc";
          } else if (row.isWebSocket) {
            s.activeInspectorTab = "ws-frames";
          } else if (row.isAi) {
            s.activeInspectorTab = "ai-trace";
          } else if (
            s.activeInspectorTab === "ai-trace" ||
            s.activeInspectorTab === "grpc" ||
            s.activeInspectorTab === "ws-frames"
          ) {
            s.activeInspectorTab = "overview";
          }
        }
      });
    },

    setActiveInspectorTab: (tab) => {
      set((s) => {
        s.activeInspectorTab = tab;
      });
    },

    setRedactedPreview: (redacted) => {
      set((s) => {
        s.redactedPreview = redacted;
      });
    },

    setStructureHostFilter: (host) => {
      set((s) => {
        s.structureHostFilter = host;
      });
      void get().updateViewportQuery({
        filterText: host,
        offset: 0,
      });
    },

    setLiveTailEnabled: (enabled) => {
      set((s) => {
        s.liveTailEnabled = enabled;
        if (enabled) {
          s.missedLiveCount = 0;
        }
      });
    },

    showToast: (msg) => {
      set((s) => {
        s.toastMessage = msg;
      });
      if (toastTimer !== null) {
        window.clearTimeout(toastTimer);
      }
      toastTimer = window.setTimeout(() => {
        set((s) => {
          if (s.toastMessage === msg) {
            s.toastMessage = null;
          }
        });
      }, 2800);
    },

    dismissWatchdogBanner: () => {
      set((s) => {
        s.watchdogBannerVisible = false;
      });
    },

    updateViewportQuery: async (patch) => {
      const next: ViewportQueryDto = {
        ...get().viewportQuery,
        ...patch,
      };
      set((s) => {
        s.viewportQuery = next;
      });
      decoder.invalidateQuery();
      await ipc.viewportSetQuery(next);
    },

    toggleFocusHost: async (host) => {
      const target = host.trim().toLowerCase();
      if (!target) {
        return;
      }
      const existing = get().viewportQuery.focusHosts;
      const has = existing.some((h) => h.toLowerCase() === target);
      const nextFocus = has
        ? existing.filter((h) => h.toLowerCase() !== target)
        : [...existing, host.trim()];
      await get().updateViewportQuery({ focusHosts: nextFocus, offset: 0 });
      get().showToast(has ? `Removed Focus: ${host}` : `Focused Host: ${host}`);
    },

    runFtsSearch: async (query) => {
      const trimmed = query.trim();
      if (!trimmed) {
        get().clearFtsSearch();
        return;
      }
      const ids = await ipc.flowSearchFts(trimmed, 500);
      set((s) => {
        s.ftsActive = true;
        s.ftsMatchIds = ids;
      });
      get().showToast(`FTS5 matched ${ids.length} flow(s)`);
    },

    clearFtsSearch: () => {
      set((s) => {
        s.ftsActive = false;
        s.ftsMatchIds = null;
      });
    },

    refreshHostMetadata: async () => {
      const [hostStatus, sslConfig, ruleSet, mcpStatus, mcpSnippets, bpList] = await Promise.all([
        ipc.hostStatus(),
        ipc.sslProxyingGet(),
        ipc.rulesList(),
        ipc.mcpStatus(),
        ipc.mcpGetClientSnippets(),
        ipc.breakpointsListPending(),
      ]);
      set((s) => {
        s.hostStatus = hostStatus;
        s.sslConfig = sslConfig;
        s.ruleSet = ruleSet;
        s.mcpStatus = mcpStatus;
        s.mcpSnippets = mcpSnippets;
        s.pendingBreakpoints = bpList.pending;
        s.bpOverflowBypassed = bpList.overflowBypassed;
        s.bpTimedOutCount = bpList.timedOut;
      });
    },

    refreshPendingBreakpoints: async () => {
      const bpList = await ipc.breakpointsListPending();
      set((s) => {
        s.pendingBreakpoints = bpList.pending;
        s.bpOverflowBypassed = bpList.overflowBypassed;
        s.bpTimedOutCount = bpList.timedOut;
        if (s.hostStatus) {
          s.hostStatus.pendingBreakpointsCount = bpList.pending.length;
        }
      });
    },

    toggleRecording: async () => {
      const next = !(get().hostStatus?.recording ?? true);
      await ipc.recordingSet(next);
      await get().refreshHostMetadata();
      get().showToast(next ? "Recording resumed" : "Recording paused (traffic still forwarded)");
    },

    clearSession: async () => {
      await ipc.sessionClear();
      setContextKey("hasSelectedFlow", false);
      setContextKey("selectedFlowIsAi", false);
      set((s) => {
        s.selectedFlowId = null;
        s.selectedFlowRow = null;
        s.ftsMatchIds = null;
        s.ftsActive = false;
        s.missedLiveCount = 0;
      });
      await get().refreshHostMetadata();
      get().showToast("Session cleared");
    },

    toggleSystemProxy: async () => {
      const next = !(get().hostStatus?.systemProxyEnabled ?? false);
      const st = await ipc.systemProxySet(next);
      await get().refreshHostMetadata();
      const modeTag = st.mode === "live" ? "Live" : "DryRun";
      get().showToast(
        next ? `System Proxy ON [${modeTag}] (${st.proxyAddr})` : `System Proxy OFF [${modeTag}]`,
      );
    },

    toggleMcp: async (enabled) => {
      await ipc.mcpSetEnabled(enabled);
      await get().refreshHostMetadata();
      get().showToast(enabled ? "MCP HTTP server enabled" : "MCP HTTP server stopped");
    },
  })),
);
