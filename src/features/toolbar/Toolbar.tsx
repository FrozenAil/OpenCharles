import clsx from "clsx";
import React, { useState } from "react";
import { copyText } from "../../platform/ipc";
import { isTauriRuntimeSafe } from "../../platform/sessionBootstrap";
import { formatShortcutForDisplay, isMacPlatform } from "../../platform/keymap";
import { useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { IconButton } from "../../ui/IconButton";
import {
  IconBolt,
  IconCheck,
  IconClear,
  IconCopy,
  IconLock,
  IconMcp,
  IconMobile,
  IconMoon,
  IconPause,
  IconRecord,
  IconSearch,
  IconSequence,
  IconSplitHorizontal,
  IconSplitVertical,
  IconStructure,
  IconSun,
  IconThreePane,
  IconUnlock,
} from "../../ui/icons";
import { Kbd } from "../../ui/Kbd";
import { Popup } from "../../ui/Popup";
import styles from "./Toolbar.module.css";

export const Toolbar: React.FC = () => {
  const hostStatus = useSessionStore((s) => s.hostStatus);
  const viewMode = useSessionStore((s) => s.viewMode);
  const layoutMode = useSessionStore((s) => s.layoutMode);
  const theme = useSessionStore((s) => s.theme);
  const keymapPreset = useSessionStore((s) => s.keymapPreset);
  const mcpStatus = useSessionStore((s) => s.mcpStatus);
  const mcpSnippets = useSessionStore((s) => s.mcpSnippets);

  const toggleRecording = useSessionStore((s) => s.toggleRecording);
  const clearSession = useSessionStore((s) => s.clearSession);
  const setViewMode = useSessionStore((s) => s.setViewMode);
  const setLayoutMode = useSessionStore((s) => s.setLayoutMode);
  const toggleSystemProxy = useSessionStore((s) => s.toggleSystemProxy);
  const toggleMcp = useSessionStore((s) => s.toggleMcp);
  const openModal = useSessionStore((s) => s.openModal);
  const openRulesDrawer = useSessionStore((s) => s.openRulesDrawer);
  const toggleTheme = useSessionStore((s) => s.toggleTheme);
  const showToast = useSessionStore((s) => s.showToast);

  const [mcpOpen, setMcpOpen] = useState(false);
  const [proxyMenuOpen, setProxyMenuOpen] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const recording = hostStatus?.recording ?? true;
  const sysProxyOn = hostStatus?.systemProxyEnabled ?? false;
  const sysProxyMode = hostStatus?.systemProxyMode === "live" ? "Live" : "DryRun";
  const listenAddr = hostStatus?.listenAddr ?? "127.0.0.1:8888";
  const sslOn = hostStatus?.sslProxyingEnabled ?? true;
  const mitmCount = hostStatus?.mitmHostCount ?? 0;
  const caTrusted = hostStatus?.caTrusted ?? false;
  const activeRulesCount = hostStatus?.activeRulesCount ?? 0;
  const pendingBpCount = useSessionStore((s) => s.pendingBreakpoints.length);
  const throttleEnabled = hostStatus?.throttleEnabled ?? false;
  const throttleLabel = hostStatus?.throttleLabel ?? "Off";
  const mcpOn = mcpStatus?.enabled ?? false;
  const mcpPort = mcpStatus?.httpListenAddr?.split(":")[1] ?? "18889";

  const copySnippet = async (id: string, label: string, text: string): Promise<void> => {
    await copyText(text);
    setCopiedId(id);
    showToast(`Copied ${label}`);
    window.setTimeout(() => {
      setCopiedId((cur) => (cur === id ? null : cur));
    }, 1500);
  };

  const ruleBadgeParts: string[] = [];
  if ((hostStatus?.mapLocalActiveCount ?? 0) > 0) {
    ruleBadgeParts.push(`ML(${hostStatus?.mapLocalActiveCount})`);
  }
  if ((hostStatus?.mapRemoteActiveCount ?? 0) > 0) {
    ruleBadgeParts.push(`MR(${hostStatus?.mapRemoteActiveCount})`);
  }
  if ((hostStatus?.rewriteActiveCount ?? 0) > 0) {
    ruleBadgeParts.push(`RW(${hostStatus?.rewriteActiveCount})`);
  }
  if ((hostStatus?.scriptsActiveCount ?? 0) > 0) {
    ruleBadgeParts.push(`SC(${hostStatus?.scriptsActiveCount})`);
  }
  const rulesText = ruleBadgeParts.length > 0 ? `Rules: ${ruleBadgeParts.join(" ")}` : "Rules: Off";

  const macOverlayInset = isTauriRuntimeSafe() && isMacPlatform();

  return (
    <header className={clsx(styles.toolbar, macOverlayInset && styles.toolbarMacInset)}>
      <div className={styles.group}>
        <Button
          size="small"
          onClick={() => void toggleRecording()}
          title={`Toggle Recording (${formatShortcutForDisplay("session.toggleRecording", keymapPreset) ?? ""})`}
          aria-pressed={recording}
        >
          {recording ? (
            <span className={styles.recordDotActive} style={{ display: "inline-flex" }}>
              <IconRecord size={12} />
            </span>
          ) : (
            <IconPause size={12} />
          )}
          <span>{recording ? "Rec" : "Paused"}</span>
        </Button>

        <IconButton
          aria-label="Clear session"
          title={`Clear Session (${formatShortcutForDisplay("session.clear", keymapPreset) ?? ""})`}
          onClick={() => void clearSession()}
        >
          <IconClear size={14} />
        </IconButton>
      </div>

      <span className={styles.divider} />

      <div className={styles.segmented} role="group" aria-label="View mode">
        <button
          type="button"
          className={clsx(styles.segBtn, viewMode === "structure" && styles.segBtnActive)}
          onClick={() => setViewMode("structure")}
          data-testid="view-structure-btn"
        >
          <IconStructure size={12} />
          <span>Structure</span>
        </button>
        <button
          type="button"
          className={clsx(styles.segBtn, viewMode === "sequence" && styles.segBtnActive)}
          onClick={() => setViewMode("sequence")}
          data-testid="view-sequence-btn"
        >
          <IconSequence size={12} />
          <span>Sequence</span>
        </button>
      </div>

      <div className={styles.group}>
        <IconButton
          aria-label="Horizontal split"
          active={layoutMode === "horizontal"}
          onClick={() => setLayoutMode("horizontal")}
        >
          <IconSplitHorizontal size={14} />
        </IconButton>
        <IconButton
          aria-label="Vertical split"
          active={layoutMode === "vertical"}
          onClick={() => setLayoutMode("vertical")}
        >
          <IconSplitVertical size={14} />
        </IconButton>
        <IconButton
          aria-label="Three-pane layout"
          active={layoutMode === "three-pane"}
          onClick={() => setLayoutMode("three-pane")}
          data-testid="layout-three-pane-btn"
        >
          <IconThreePane size={14} />
        </IconButton>
      </div>

      <span className={styles.divider} />

      <div className={styles.chipsGroup}>
        <Chip
          tone={sysProxyOn ? "accent" : "neutral"}
          onClick={() => void toggleSystemProxy()}
          onContextMenu={(e) => {
            e.preventDefault();
            setProxyMenuOpen(true);
          }}
          title={`SysProxy :${listenAddr.split(":")[1] ?? "8888"} [${sysProxyMode}] — click to toggle; right-click for env export`}
          data-testid="sysproxy-chip"
        >
          <span>
            Proxy: {sysProxyOn ? "ON" : "Off"} [{sysProxyMode}]
          </span>
        </Chip>

        <Chip
          tone={!caTrusted ? "warn" : sslOn ? "mitm" : "neutral"}
          onClick={() => openModal("ssl-proxying")}
          data-testid="ssl-chip"
        >
          {sslOn ? <IconLock size={11} /> : <IconUnlock size={11} />}
          <span>{sslOn ? `SSL: ${mitmCount}` : "SSL: OFF"}</span>
          {!caTrusted ? <span>· Trust CA</span> : null}
        </Chip>

        <Chip
          tone={activeRulesCount > 0 ? "accent" : "neutral"}
          onClick={() => openRulesDrawer("mapLocal")}
          title={rulesText}
          data-testid="rules-chip"
        >
          <IconBolt size={11} />
          <span>Rules: {activeRulesCount}</span>
        </Chip>

        <Chip
          tone={pendingBpCount > 0 ? "warn" : hostStatus?.breakpointsEnabled ? "accent" : "neutral"}
          onClick={() => openModal("breakpoints")}
          data-testid="breakpoints-chip"
        >
          <IconPause size={11} />
          <span>{pendingBpCount > 0 ? `BP: ${pendingBpCount}` : "BP"}</span>
        </Chip>

        <Chip
          tone={throttleEnabled ? "warn" : "neutral"}
          onClick={() => openModal("throttle")}
          data-testid="throttle-chip"
        >
          <span>{throttleEnabled ? `Thr: ${throttleLabel}` : "Throttle"}</span>
        </Chip>

        <Chip
          tone={mcpOn ? "ai" : "neutral"}
          onClick={() => setMcpOpen((prev) => !prev)}
          data-testid="mcp-chip"
        >
          <IconMcp size={11} />
          <span>{mcpOn ? `MCP :${mcpPort}` : "MCP Off"}</span>
        </Chip>

        <IconButton
          aria-label="CA certificate and mobile setup"
          onClick={() => openModal("cert-guide")}
          data-testid="cert-guide-btn"
        >
          <IconMobile size={14} />
        </IconButton>
      </div>

      <div className={styles.group} style={{ marginLeft: "auto" }}>
        <button
          type="button"
          className={styles.searchTrigger}
          onClick={() => openModal("command-palette")}
          data-testid="command-palette-trigger"
        >
          <IconSearch size={12} />
          <span>Actions…</span>
          <Kbd>{formatShortcutForDisplay("workbench.commandPalette", keymapPreset) ?? "⌘K"}</Kbd>
        </button>

        <IconButton aria-label="Toggle theme" onClick={toggleTheme} data-testid="theme-toggle-btn">
          {theme === "dark" ? <IconSun size={14} /> : <IconMoon size={14} />}
        </IconButton>
      </div>

      <Popup open={mcpOpen} top={44} right={120} width={340} onClose={() => setMcpOpen(false)}>
        <div className={styles.mcpCard} data-testid="mcp-popover">
          <div className={styles.mcpHeader}>
            <span className={styles.mcpTitle}>
              MCP Server{" "}
              {mcpOn ? `(${mcpStatus?.httpListenAddr ?? "127.0.0.1:18889"})` : "(Stopped)"}
            </span>
            <Button
              size="small"
              variant={mcpOn ? "default" : "primary"}
              onClick={() => void toggleMcp(!mcpOn)}
            >
              {mcpOn ? "Stop" : "Start"}
            </Button>
          </div>
          <div className={styles.mcpGate}>och-redact SHA-256 Gate: Enforced</div>
          {mcpSnippets ? (
            <div className={styles.snippetList}>
              <div className={styles.snippetRow}>
                <span>Claude Code CLI</span>
                <Button
                  size="small"
                  onClick={() =>
                    void copySnippet("claude", "Claude Code CLI", mcpSnippets.claudeCodeCli)
                  }
                >
                  {copiedId === "claude" ? <IconCheck size={11} /> : <IconCopy size={11} />}
                  <span>{copiedId === "claude" ? "Copied" : "Copy"}</span>
                </Button>
              </div>
              <div className={styles.snippetRow}>
                <span>Cursor mcp.json</span>
                <Button
                  size="small"
                  onClick={() =>
                    void copySnippet("cursor", "Cursor mcp.json", mcpSnippets.cursorMcpJson)
                  }
                >
                  {copiedId === "cursor" ? <IconCheck size={11} /> : <IconCopy size={11} />}
                  <span>{copiedId === "cursor" ? "Copied" : "Copy"}</span>
                </Button>
              </div>
              <div className={styles.snippetRow}>
                <span>Codex config.toml</span>
                <Button
                  size="small"
                  onClick={() =>
                    void copySnippet("codex", "Codex config.toml", mcpSnippets.codexToml)
                  }
                >
                  {copiedId === "codex" ? <IconCheck size={11} /> : <IconCopy size={11} />}
                  <span>{copiedId === "codex" ? "Copied" : "Copy"}</span>
                </Button>
              </div>
              <div className={styles.snippetRow}>
                <span>Streamable HTTP URL</span>
                <Button
                  size="small"
                  onClick={() =>
                    void copySnippet("http", "MCP HTTP URL", mcpSnippets.streamableHttpUrl)
                  }
                >
                  {copiedId === "http" ? <IconCheck size={11} /> : <IconCopy size={11} />}
                  <span>{copiedId === "http" ? "Copied" : "Copy"}</span>
                </Button>
              </div>
            </div>
          ) : null}
        </div>
      </Popup>

      <Popup
        open={proxyMenuOpen}
        top={44}
        left={260}
        width={300}
        onClose={() => setProxyMenuOpen(false)}
      >
        <div className={styles.mcpCard}>
          <span className={styles.mcpTitle}>Terminal Capture Commands</span>
          <div className={styles.snippetRow}>
            <span className="mono">export HTTPS_PROXY=…</span>
            <Button
              size="small"
              onClick={() =>
                void copySnippet(
                  "env",
                  "shell proxy env",
                  `export HTTP_PROXY=http://${listenAddr} HTTPS_PROXY=http://${listenAddr}`,
                )
              }
            >
              Copy
            </Button>
          </div>
          <div className={styles.snippetRow}>
            <span className="mono">och run -- &lt;cmd&gt;</span>
            <Button
              size="small"
              onClick={() =>
                void copySnippet("ochrun", "och run command", "och run -- curl https://example.com")
              }
            >
              Copy
            </Button>
          </div>
        </div>
      </Popup>
    </header>
  );
};
