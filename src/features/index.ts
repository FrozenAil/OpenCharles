import { registerAction } from "../platform/actions";
import { getMessages } from "../platform/i18n";
import { copyText, ipc } from "../platform/ipc";
import { useSessionStore } from "../platform/sessionStore";

let registered = false;

export function registerAllActions(): void {
  if (registered) {
    return;
  }
  registered = true;

  registerAction({
    id: "workbench.commandPalette",
    title: "Search Actions & Hosts",
    category: "Workbench",
    run: () => useSessionStore.getState().openModal("command-palette"),
  });

  registerAction({
    id: "session.toggleRecording",
    title: "Start / Pause Recording",
    category: "Session",
    isToggle: true,
    getChecked: () => useSessionStore.getState().hostStatus?.recording ?? true,
    run: () => useSessionStore.getState().toggleRecording(),
  });

  registerAction({
    id: "session.clear",
    title: "Clear Session",
    category: "Session",
    run: () => useSessionStore.getState().clearSession(),
  });

  registerAction({
    id: "flow.repeat",
    title: "Repeat Request",
    category: "Flow",
    when: "hasSelectedFlow",
    run: async () => {
      const id = useSessionStore.getState().selectedFlowId;
      if (id === null) {
        return;
      }
      const nextId = await ipc.flowRepeat(id);
      const st = useSessionStore.getState();
      st.showToast(getMessages(st.locale).toasts.replayedFlow(id, nextId));
    },
  });

  registerAction({
    id: "flow.repeatAdvanced",
    title: "Repeat Advanced…",
    category: "Flow",
    when: "hasSelectedFlow",
    run: () => useSessionStore.getState().openModal("repeat-advanced"),
  });

  registerAction({
    id: "flow.compose",
    title: "Compose (Edit & Resend)",
    category: "Flow",
    run: () => {
      const id = useSessionStore.getState().selectedFlowId;
      useSessionStore.getState().openComposeDrawer(id, null);
    },
  });

  registerAction({
    id: "compose.send",
    title: "Send Composed Request",
    category: "Compose",
    when: "composeOpen",
    run: () => {
      window.dispatchEvent(new CustomEvent("och:compose-send"));
    },
  });

  registerAction({
    id: "flow.copyUrl",
    title: "Copy URL",
    category: "Flow",
    when: "hasSelectedFlow",
    run: async () => {
      const row = useSessionStore.getState().selectedFlowRow;
      if (!row) {
        return;
      }
      const url = `${row.scheme}://${row.host}${row.port === 443 || row.port === 80 ? "" : `:${row.port}`}${row.path}`;
      await copyText(url);
      const st = useSessionStore.getState();
      st.showToast(getMessages(st.locale).toasts.copied("URL"));
    },
  });

  registerAction({
    id: "flow.copyCurl",
    title: "Copy as cURL",
    category: "Flow",
    when: "hasSelectedFlow",
    run: async () => {
      const id = useSessionStore.getState().selectedFlowId;
      if (id === null) {
        return;
      }
      const cmd = await ipc.flowExportCurl(id, false);
      await copyText(cmd);
      const st = useSessionStore.getState();
      st.showToast(getMessages(st.locale).toasts.copied("cURL"));
    },
  });

  registerAction({
    id: "flow.copyRedactedCurl",
    title: "Copy Redacted cURL (Safe for AI)",
    category: "Flow",
    when: "hasSelectedFlow",
    run: async () => {
      const id = useSessionStore.getState().selectedFlowId;
      if (id === null) {
        return;
      }
      const cmd = await ipc.flowExportCurl(id, true);
      await copyText(cmd);
      const st = useSessionStore.getState();
      st.showToast(getMessages(st.locale).toasts.copied("redacted cURL"));
    },
  });

  registerAction({
    id: "host.toggleFocus",
    title: "Toggle Focus Host",
    category: "View",
    when: "hasSelectedFlow",
    run: () => {
      const row = useSessionStore.getState().selectedFlowRow;
      if (row) {
        void useSessionStore.getState().toggleFocusHost(row.host);
      }
    },
  });

  registerAction({
    id: "navigator.focusFilter",
    title: "Filter Flows",
    category: "Navigator",
    run: () => {
      window.dispatchEvent(new CustomEvent("och:focus-filter"));
    },
  });

  registerAction({
    id: "navigator.deepSearchFts",
    title: "Deep Search Bodies & Headers (FTS5)",
    category: "Navigator",
    run: () => {
      window.dispatchEvent(new CustomEvent("och:focus-fts"));
    },
  });

  registerAction({
    id: "view.structure",
    title: "Switch to Structure View",
    category: "View",
    run: () => useSessionStore.getState().setViewMode("structure"),
  });

  registerAction({
    id: "view.sequence",
    title: "Switch to Sequence View",
    category: "View",
    run: () => useSessionStore.getState().setViewMode("sequence"),
  });

  registerAction({
    id: "view.toggleSplitOrientation",
    title: "Cycle Split Layout (Horizontal / Vertical / 3-Pane)",
    category: "View",
    run: () => useSessionStore.getState().toggleSplitOrientation(),
  });

  registerAction({
    id: "inspector.tab.1",
    title: "Inspector: Overview",
    category: "Inspector",
    run: () => useSessionStore.getState().setActiveInspectorTab("overview"),
  });
  registerAction({
    id: "inspector.tab.2",
    title: "Inspector: Request",
    category: "Inspector",
    run: () => useSessionStore.getState().setActiveInspectorTab("request"),
  });
  registerAction({
    id: "inspector.tab.3",
    title: "Inspector: Response",
    category: "Inspector",
    run: () => useSessionStore.getState().setActiveInspectorTab("response"),
  });
  registerAction({
    id: "inspector.tab.4",
    title: "Inspector: Timing",
    category: "Inspector",
    run: () => useSessionStore.getState().setActiveInspectorTab("timing"),
  });
  registerAction({
    id: "inspector.tab.5",
    title: "Inspector: TLS (JA3)",
    category: "Inspector",
    run: () => useSessionStore.getState().setActiveInspectorTab("tls"),
  });
  registerAction({
    id: "inspector.tab.6",
    title: "Inspector: AI Trace",
    category: "Inspector",
    run: () => useSessionStore.getState().setActiveInspectorTab("ai-trace"),
  });
  registerAction({
    id: "inspector.tab.grpc",
    title: "Inspector: gRPC / Protobuf",
    category: "Inspector",
    run: () => useSessionStore.getState().setActiveInspectorTab("grpc"),
  });
  registerAction({
    id: "inspector.tab.ws",
    title: "Inspector: WebSocket Frames",
    category: "Inspector",
    run: () => useSessionStore.getState().setActiveInspectorTab("ws-frames"),
  });

  registerAction({
    id: "inspector.aiPromptDiff",
    title: "Diff AI Prompt with Previous",
    category: "AI",
    when: "selectedFlowIsAi",
    run: () => {
      const id = useSessionStore.getState().selectedFlowId;
      if (id !== null) {
        useSessionStore.getState().openPromptDiff(id);
      }
    },
  });

  registerAction({
    id: "capture.toggleSystemProxy",
    title: "Toggle System Proxy",
    category: "Capture",
    isToggle: true,
    getChecked: () => useSessionStore.getState().hostStatus?.systemProxyEnabled ?? false,
    run: () => useSessionStore.getState().toggleSystemProxy(),
  });

  registerAction({
    id: "capture.upstreamProxy",
    title: "Configure Upstream Proxy Chain (Clash / SOCKS5)…",
    category: "Capture",
    run: () => {
      window.dispatchEvent(new CustomEvent("och:open-proxy-popover"));
    },
  });

  registerAction({
    id: "tools.sslProxying",
    title: "SSL Proxying Settings…",
    category: "Tools",
    run: () => useSessionStore.getState().openModal("ssl-proxying"),
  });
  registerAction({
    id: "tools.mapLocal",
    title: "Map Local Settings…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("mapLocal"),
  });
  registerAction({
    id: "tools.mapRemote",
    title: "Map Remote Settings…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("mapRemote"),
  });
  registerAction({
    id: "tools.rewrite",
    title: "Rewrite Settings…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("rewrite"),
  });
  registerAction({
    id: "tools.breakpointsQueue",
    title: "Breakpoints Pending Queue…",
    category: "Tools",
    run: () => useSessionStore.getState().openModal("breakpoints"),
  });
  registerAction({
    id: "tools.breakpointsRules",
    title: "Breakpoints Rules…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("breakpoints"),
  });
  registerAction({
    id: "tools.throttle",
    title: "Throttle Network Presets…",
    category: "Tools",
    run: () => useSessionStore.getState().openModal("throttle"),
  });
  registerAction({
    id: "tools.scripts",
    title: "JS Script Editor (QuickJS)…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("scripts"),
  });
  registerAction({
    id: "tools.blockList",
    title: "Block List Rules…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("blockList"),
  });
  registerAction({
    id: "tools.allowList",
    title: "Allow List Rules…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("allowList"),
  });
  registerAction({
    id: "tools.noCaching",
    title: "No Caching Settings…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("noCaching"),
  });
  registerAction({
    id: "tools.dnsSpoofing",
    title: "DNS Spoofing Rules…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("dnsSpoofing"),
  });
  registerAction({
    id: "tools.mirror",
    title: "Mirror Settings…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("mirror"),
  });
  registerAction({
    id: "tools.reverseProxies",
    title: "Reverse Proxies…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("reverseProxies"),
  });
  registerAction({
    id: "tools.clientCertificates",
    title: "Client Certificates (mTLS)…",
    category: "Tools",
    run: () => useSessionStore.getState().openRulesDrawer("clientCertificates"),
  });
  registerAction({
    id: "flow.setDiffBaseline",
    title: "Set Diff Baseline",
    category: "Flow",
    when: "hasSelectedFlow",
    run: () => {
      const id = useSessionStore.getState().selectedFlowId;
      if (id !== null) {
        useSessionStore.getState().setDiffBaseline(id);
      }
    },
  });
  registerAction({
    id: "flow.compareWithBaseline",
    title: "Compare with Diff Baseline…",
    category: "Flow",
    when: "hasSelectedFlow",
    run: () => {
      const st = useSessionStore.getState();
      if (st.selectedFlowId !== null) {
        st.openFlowDiff(st.selectedFlowId, st.diffBaselineFlowId);
      }
    },
  });
  registerAction({
    id: "tools.certGuide",
    title: "Root CA & LAN Pairing QR…",
    category: "Tools",
    run: () => useSessionStore.getState().openModal("cert-guide"),
  });

  registerAction({
    id: "io.importSession",
    title: "Import Session / Charles XML…",
    category: "File",
    run: () => useSessionStore.getState().openRulesDrawer("mapLocal"),
  });
  registerAction({
    id: "io.exportSession",
    title: "Export Session…",
    category: "File",
    run: () => {
      const st = useSessionStore.getState();
      st.showToast(getMessages(st.locale).toasts.exportDesktopHint);
    },
  });

  registerAction({
    id: "appearance.toggleLanguage",
    title: "Switch Language (简体中文 / English)",
    category: "Appearance",
    run: () => useSessionStore.getState().toggleLocale(),
  });

  registerAction({
    id: "appearance.toggleTheme",
    title: "Toggle Dark Theme",
    category: "Appearance",
    isToggle: true,
    getChecked: () => useSessionStore.getState().theme === "dark",
    run: () => useSessionStore.getState().toggleTheme(),
  });
  registerAction({
    id: "appearance.toggleCompact",
    title: "Toggle Compact Density",
    category: "Appearance",
    isToggle: true,
    getChecked: () => useSessionStore.getState().compact,
    run: () => useSessionStore.getState().toggleCompact(),
  });
  registerAction({
    id: "keymap.switchCharles",
    title: "Switch Keymap: Charles (⌘R Record)",
    category: "Keymap",
    isToggle: true,
    getChecked: () => useSessionStore.getState().keymapPreset === "charles",
    run: () => useSessionStore.getState().switchKeymap("charles"),
  });
  registerAction({
    id: "keymap.switchProxyman",
    title: "Switch Keymap: Proxyman (⌘R Repeat)",
    category: "Keymap",
    isToggle: true,
    getChecked: () => useSessionStore.getState().keymapPreset === "proxyman",
    run: () => useSessionStore.getState().switchKeymap("proxyman"),
  });
}
