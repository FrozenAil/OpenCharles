import clsx from "clsx";
import React, { useEffect, useState } from "react";
import { copyText } from "../../platform/ipc";
import { isTauriRuntimeSafe } from "../../platform/sessionBootstrap";
import { formatShortcutForDisplay, isMacPlatform } from "../../platform/keymap";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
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
  const { locale, t } = useI18n();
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
  const setUpstreamProxy = useSessionStore((s) => s.setUpstreamProxy);
  const toggleMcp = useSessionStore((s) => s.toggleMcp);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);
  const openModal = useSessionStore((s) => s.openModal);
  const openRulesDrawer = useSessionStore((s) => s.openRulesDrawer);
  const toggleTheme = useSessionStore((s) => s.toggleTheme);
  const toggleLocale = useSessionStore((s) => s.toggleLocale);
  const showToast = useSessionStore((s) => s.showToast);

  const [mcpOpen, setMcpOpen] = useState(false);
  const [proxyMenuOpen, setProxyMenuOpen] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [upstreamDraft, setUpstreamDraft] = useState("");
  const [savingUpstream, setSavingUpstream] = useState(false);

  const recording = hostStatus?.recording ?? true;
  const sysProxyOn = hostStatus?.systemProxyEnabled ?? false;
  const isLiveMode = hostStatus?.systemProxyMode === "live";
  const sysProxyMode = isLiveMode ? "Live" : "DryRun";
  const listenAddr = hostStatus?.listenAddr ?? "127.0.0.1:8888";
  const upstreamProxyUrl =
    hostStatus?.upstreamProxyRedacted ?? hostStatus?.upstreamProxyUrl ?? null;
  const detectedSystemProxy = hostStatus?.detectedSystemProxy ?? null;
  const hasProxyConflict = Boolean(detectedSystemProxy && !upstreamProxyUrl);
  const sslOn = hostStatus?.sslProxyingEnabled ?? true;
  const mitmCount = hostStatus?.mitmHostCount ?? 0;
  const caTrusted = hostStatus?.caTrusted ?? false;
  const activeRulesCount = hostStatus?.activeRulesCount ?? 0;
  const pendingBpCount = useSessionStore((s) => s.pendingBreakpoints.length);
  const throttleEnabled = hostStatus?.throttleEnabled ?? false;
  const throttleLabel = hostStatus?.throttleLabel ?? t.common.off;
  const mcpOn = mcpStatus?.enabled ?? false;
  const mcpPort = mcpStatus?.httpListenAddr?.split(":")[1] ?? "18889";

  useEffect(() => {
    const onOpenProxy = (): void => {
      void refreshHostMetadata();
      const cur =
        useSessionStore.getState().hostStatus?.upstreamProxyRedacted ??
        useSessionStore.getState().hostStatus?.upstreamProxyUrl ??
        "";
      setUpstreamDraft(cur.includes("***") ? "" : cur);
      setProxyMenuOpen(true);
      setMcpOpen(false);
    };
    window.addEventListener("och:open-proxy-popover", onOpenProxy);
    return () => window.removeEventListener("och:open-proxy-popover", onOpenProxy);
  }, [refreshHostMetadata]);

  const toggleProxyPopover = (): void => {
    setProxyMenuOpen((prev) => {
      const next = !prev;
      if (next) {
        void refreshHostMetadata();
        const rawDraft = upstreamProxyUrl ?? detectedSystemProxy ?? "";
        setUpstreamDraft(rawDraft.includes("***") ? "" : rawDraft);
        setMcpOpen(false);
      }
      return next;
    });
  };

  const handleSaveUpstream = async (target: string | null): Promise<void> => {
    setSavingUpstream(true);
    try {
      const ok = await setUpstreamProxy(target);
      if (ok) {
        setUpstreamDraft(target ?? "");
      }
    } finally {
      setSavingUpstream(false);
    }
  };

  const copySnippet = async (id: string, label: string, text: string): Promise<void> => {
    await copyText(text);
    setCopiedId(id);
    showToast(t.toasts.copied(label));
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
  const rulesText =
    ruleBadgeParts.length > 0
      ? `${t.toolbar.rulesTitlePrefix}: ${ruleBadgeParts.join(" ")}`
      : t.toolbar.rulesOff;

  const macOverlayInset = isTauriRuntimeSafe() && isMacPlatform();
  const proxyChipTone = hasProxyConflict ? "warn" : sysProxyOn ? "accent" : "neutral";
  const proxyChipTitle = hasProxyConflict
    ? t.toolbar.proxyTitleConflict
    : isLiveMode
      ? t.toolbar.proxyTitleLive
      : t.toolbar.proxyTitleDryRun;

  return (
    <header
      className={clsx(styles.toolbar, macOverlayInset && styles.toolbarMacInset)}
      data-tauri-drag-region
      data-testid="workbench-toolbar"
    >
      <div className={styles.brand} data-tauri-drag-region="deep" data-testid="toolbar-brand">
        <span>OpenCharles</span>
      </div>

      <div className={styles.group} data-tauri-drag-region="false">
        <Button
          size="small"
          onClick={() => void toggleRecording()}
          title={`${t.toolbar.toggleRecordingTitle} (${formatShortcutForDisplay("session.toggleRecording", keymapPreset) ?? ""})`}
          aria-pressed={recording}
        >
          {recording ? (
            <span className={styles.recordDotActive} style={{ display: "inline-flex" }}>
              <IconRecord size={12} />
            </span>
          ) : (
            <IconPause size={12} />
          )}
          <span>{recording ? t.toolbar.rec : t.toolbar.paused}</span>
        </Button>

        <IconButton
          aria-label={t.toolbar.clearSessionLabel}
          title={`${t.toolbar.clearSessionTitle} (${formatShortcutForDisplay("session.clear", keymapPreset) ?? ""})`}
          onClick={() => void clearSession()}
        >
          <IconClear size={14} />
        </IconButton>
      </div>

      <span className={styles.divider} data-tauri-drag-region />

      <div
        className={styles.segmented}
        role="group"
        aria-label={t.toolbar.viewModeAria}
        data-tauri-drag-region="false"
      >
        <button
          type="button"
          className={clsx(styles.segBtn, viewMode === "structure" && styles.segBtnActive)}
          onClick={() => setViewMode("structure")}
          data-testid="view-structure-btn"
        >
          <IconStructure size={12} />
          <span>{t.toolbar.structure}</span>
        </button>
        <button
          type="button"
          className={clsx(styles.segBtn, viewMode === "sequence" && styles.segBtnActive)}
          onClick={() => setViewMode("sequence")}
          data-testid="view-sequence-btn"
        >
          <IconSequence size={12} />
          <span>{t.toolbar.sequence}</span>
        </button>
      </div>

      <div className={styles.group} data-tauri-drag-region="false">
        <IconButton
          aria-label={t.toolbar.splitHorizontal}
          active={layoutMode === "horizontal"}
          onClick={() => setLayoutMode("horizontal")}
          data-testid="layout-horizontal-btn"
        >
          <IconSplitHorizontal size={14} />
        </IconButton>
        <IconButton
          aria-label={t.toolbar.splitVertical}
          active={layoutMode === "vertical"}
          onClick={() => setLayoutMode("vertical")}
          data-testid="layout-vertical-btn"
        >
          <IconSplitVertical size={14} />
        </IconButton>
        <IconButton
          aria-label={t.toolbar.splitThreePane}
          active={layoutMode === "three-pane"}
          onClick={() => setLayoutMode("three-pane")}
          data-testid="layout-three-pane-btn"
        >
          <IconThreePane size={14} />
        </IconButton>
      </div>

      <span className={styles.divider} data-tauri-drag-region />

      <div className={styles.chipsGroup} data-tauri-drag-region>
        <Chip
          tone={proxyChipTone}
          onClick={toggleProxyPopover}
          onContextMenu={(e) => {
            e.preventDefault();
            setUpstreamDraft(upstreamProxyUrl ?? detectedSystemProxy ?? "");
            setProxyMenuOpen(true);
            setMcpOpen(false);
          }}
          title={proxyChipTitle}
          data-testid="sysproxy-chip"
        >
          <span>
            {t.toolbar.proxyLabel}: {sysProxyOn ? t.common.on : t.common.off} [{sysProxyMode}]
            {upstreamProxyUrl ? ` · ${t.toolbar.proxyChainedTag}` : ""}
            {hasProxyConflict ? " · !" : ""}
          </span>
        </Chip>

        <Chip
          tone={!caTrusted ? "warn" : sslOn ? "mitm" : "neutral"}
          onClick={() => openModal("ssl-proxying")}
          data-testid="ssl-chip"
        >
          {sslOn ? <IconLock size={11} /> : <IconUnlock size={11} />}
          <span>{sslOn ? t.toolbar.sslOn(mitmCount) : t.toolbar.sslOff}</span>
          {!caTrusted ? <span>{t.toolbar.trustCaSuffix}</span> : null}
        </Chip>

        <Chip
          tone={activeRulesCount > 0 ? "accent" : "neutral"}
          onClick={() => openRulesDrawer("mapLocal")}
          title={rulesText}
          data-testid="rules-chip"
        >
          <IconBolt size={11} />
          <span>{t.toolbar.rulesCount(activeRulesCount)}</span>
        </Chip>

        <Chip
          tone={pendingBpCount > 0 ? "warn" : hostStatus?.breakpointsEnabled ? "accent" : "neutral"}
          onClick={() => openModal("breakpoints")}
          data-testid="breakpoints-chip"
        >
          <IconPause size={11} />
          <span>
            {pendingBpCount > 0 ? t.toolbar.bpPending(pendingBpCount) : t.toolbar.bpShort}
          </span>
        </Chip>

        <Chip
          tone={throttleEnabled ? "warn" : "neutral"}
          onClick={() => openModal("throttle")}
          data-testid="throttle-chip"
        >
          <span>
            {throttleEnabled ? t.toolbar.throttleActive(throttleLabel) : t.toolbar.throttleShort}
          </span>
        </Chip>

        <Chip
          tone={mcpOn ? "ai" : "neutral"}
          onClick={() => {
            setMcpOpen((prev) => !prev);
            setProxyMenuOpen(false);
          }}
          data-testid="mcp-chip"
        >
          <IconMcp size={11} />
          <span>{mcpOn ? t.toolbar.mcpPort(mcpPort) : t.toolbar.mcpOff}</span>
        </Chip>

        <IconButton
          aria-label={t.toolbar.certGuideAria}
          onClick={() => openModal("cert-guide")}
          data-testid="cert-guide-btn"
        >
          <IconMobile size={14} />
        </IconButton>
      </div>

      <div className={styles.dragSpacer} data-tauri-drag-region data-testid="toolbar-drag-spacer" />

      <div className={styles.group} data-tauri-drag-region="false">
        <button
          type="button"
          className={styles.searchTrigger}
          onClick={() => openModal("command-palette")}
          data-testid="command-palette-trigger"
        >
          <IconSearch size={12} />
          <span>{t.toolbar.actionsTrigger}</span>
          <Kbd>{formatShortcutForDisplay("workbench.commandPalette", keymapPreset) ?? "⌘K"}</Kbd>
        </button>

        <button
          type="button"
          className={styles.langToggle}
          onClick={toggleLocale}
          title={t.toolbar.toggleLocaleAria}
          aria-label={t.toolbar.toggleLocaleAria}
          data-testid="locale-toggle-btn"
        >
          {locale === "zh-CN" ? "EN" : "中"}
        </button>

        <IconButton
          aria-label={t.toolbar.toggleThemeAria}
          onClick={toggleTheme}
          data-testid="theme-toggle-btn"
        >
          {theme === "dark" ? <IconSun size={14} /> : <IconMoon size={14} />}
        </IconButton>
      </div>

      <Popup open={mcpOpen} top={44} right={120} width={340} onClose={() => setMcpOpen(false)}>
        <div className={styles.mcpCard} data-testid="mcp-popover">
          <div className={styles.mcpHeader}>
            <span className={styles.mcpTitle}>
              {t.toolbar.mcpServerTitle}{" "}
              {mcpOn
                ? t.toolbar.mcpRunning(mcpStatus?.httpListenAddr ?? "127.0.0.1:18889")
                : t.toolbar.mcpStopped}
            </span>
            <Button
              size="small"
              variant={mcpOn ? "default" : "primary"}
              onClick={() => void toggleMcp(!mcpOn)}
            >
              {mcpOn ? t.common.stop : t.common.start}
            </Button>
          </div>
          <div className={styles.mcpGate}>{t.toolbar.mcpGateBadge}</div>
          {mcpSnippets ? (
            <div className={styles.snippetList}>
              <div className={styles.snippetRow}>
                <span>{t.toolbar.claudeCodeCli}</span>
                <Button
                  size="small"
                  onClick={() =>
                    void copySnippet("claude", t.toolbar.claudeCodeCli, mcpSnippets.claudeCodeCli)
                  }
                >
                  {copiedId === "claude" ? <IconCheck size={11} /> : <IconCopy size={11} />}
                  <span>{copiedId === "claude" ? t.common.copied : t.common.copy}</span>
                </Button>
              </div>
              <div className={styles.snippetRow}>
                <span>{t.toolbar.cursorMcpJson}</span>
                <Button
                  size="small"
                  onClick={() =>
                    void copySnippet("cursor", t.toolbar.cursorMcpJson, mcpSnippets.cursorMcpJson)
                  }
                >
                  {copiedId === "cursor" ? <IconCheck size={11} /> : <IconCopy size={11} />}
                  <span>{copiedId === "cursor" ? t.common.copied : t.common.copy}</span>
                </Button>
              </div>
              <div className={styles.snippetRow}>
                <span>{t.toolbar.codexToml}</span>
                <Button
                  size="small"
                  onClick={() =>
                    void copySnippet("codex", t.toolbar.codexToml, mcpSnippets.codexToml)
                  }
                >
                  {copiedId === "codex" ? <IconCheck size={11} /> : <IconCopy size={11} />}
                  <span>{copiedId === "codex" ? t.common.copied : t.common.copy}</span>
                </Button>
              </div>
              <div className={styles.snippetRow}>
                <span>{t.toolbar.streamableHttpUrl}</span>
                <Button
                  size="small"
                  onClick={() =>
                    void copySnippet(
                      "http",
                      t.toolbar.streamableHttpUrl,
                      mcpSnippets.streamableHttpUrl,
                    )
                  }
                >
                  {copiedId === "http" ? <IconCheck size={11} /> : <IconCopy size={11} />}
                  <span>{copiedId === "http" ? t.common.copied : t.common.copy}</span>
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
        width={388}
        onClose={() => setProxyMenuOpen(false)}
      >
        <div className={styles.mcpCard} data-testid="proxy-popover">
          <div className={styles.mcpHeader}>
            <span className={styles.mcpTitle}>{t.toolbar.proxyPopoverTitle}</span>
            <Chip tone={isLiveMode ? "accent" : "warn"}>
              {isLiveMode ? t.toolbar.proxyModeLiveBadge : t.toolbar.proxyModeDryRunBadge}
            </Chip>
          </div>
          <p className={styles.proxyDesc}>
            {isLiveMode ? t.toolbar.proxyModeLiveDesc : t.toolbar.proxyModeDryRunDesc}
          </p>

          <div className={styles.snippetRow}>
            <span
              style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}
            >
              <span>
                {t.toolbar.proxyListenerLabel}: <strong className="mono">{listenAddr}</strong>
              </span>
              <Chip tone="ok" data-testid="inbound-protocols-badge">
                {t.toolbar.inboundProtocolsBadge}
              </Chip>
            </span>
            <Button
              size="small"
              variant={sysProxyOn ? "default" : "primary"}
              onClick={() => void toggleSystemProxy()}
              title={isLiveMode ? t.toolbar.proxyToggleLiveWarning : undefined}
              data-testid="proxy-toggle-btn"
            >
              {sysProxyOn ? t.toolbar.proxyToggleOn : t.toolbar.proxyToggleOff}
            </Button>
          </div>
          <span className={styles.upstreamHint}>{t.toolbar.inboundProtocolsHint}</span>

          {hasProxyConflict && detectedSystemProxy ? (
            <div className={styles.proxyWarning} data-testid="proxy-conflict-banner">
              <strong>{t.toolbar.proxyConflictTitle}</strong>
              <span>{t.toolbar.proxyConflictBody(detectedSystemProxy)}</span>
              <div>
                <Button
                  size="small"
                  variant="primary"
                  disabled={savingUpstream}
                  onClick={() => void handleSaveUpstream(detectedSystemProxy)}
                  data-testid="apply-detected-upstream-btn"
                >
                  {t.toolbar.proxyUseDetectedBtn(detectedSystemProxy)}
                </Button>
              </div>
            </div>
          ) : null}

          <div className={styles.upstreamSection}>
            <label htmlFor="och-upstream-proxy-input" className={styles.upstreamLabel}>
              {t.toolbar.upstreamLabel}
            </label>
            <div className={styles.upstreamRow}>
              <input
                id="och-upstream-proxy-input"
                type="text"
                className={styles.upstreamInput}
                value={upstreamDraft}
                onChange={(e) => setUpstreamDraft(e.target.value)}
                placeholder={t.toolbar.upstreamPlaceholder}
                data-testid="upstream-proxy-input"
              />
              <Button
                size="small"
                variant="primary"
                disabled={savingUpstream}
                onClick={() => void handleSaveUpstream(upstreamDraft.trim() || null)}
                data-testid="upstream-proxy-save-btn"
              >
                {t.toolbar.upstreamSave}
              </Button>
              {upstreamProxyUrl ? (
                <Button
                  size="small"
                  disabled={savingUpstream}
                  onClick={() => void handleSaveUpstream(null)}
                  data-testid="upstream-proxy-clear-btn"
                >
                  {t.toolbar.upstreamClear}
                </Button>
              ) : null}
            </div>
            {upstreamProxyUrl ? (
              <span className={styles.upstreamOk} data-testid="upstream-proxy-redacted-status">
                {t.toolbar.upstreamChainedOk(upstreamProxyUrl)}
              </span>
            ) : (
              <span className={styles.upstreamHint}>{t.toolbar.upstreamHint}</span>
            )}
            <span className={styles.upstreamHint}>{t.toolbar.upstreamAuthNote}</span>
          </div>

          <span className={styles.upstreamLabel}>{t.toolbar.terminalCommandsTitle}</span>
          <div className={styles.snippetList}>
            <div className={styles.snippetRow}>
              <span className="mono">curl -x http://{listenAddr}</span>
              <Button
                size="small"
                onClick={() =>
                  void copySnippet(
                    "curltest",
                    "curl -x",
                    `curl -x http://${listenAddr} http://example.com`,
                  )
                }
              >
                {copiedId === "curltest" ? t.common.copied : t.common.copy}
              </Button>
            </div>
            <div className={styles.snippetRow}>
              <span className="mono">curl --socks5-hostname {listenAddr}</span>
              <Button
                size="small"
                onClick={() =>
                  void copySnippet(
                    "sockstest",
                    "SOCKS5",
                    `curl --socks5-hostname ${listenAddr} http://example.com`,
                  )
                }
              >
                {copiedId === "sockstest" ? t.common.copied : t.common.copy}
              </Button>
            </div>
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
                {copiedId === "env" ? t.common.copied : t.common.copy}
              </Button>
            </div>
            <div className={styles.snippetRow}>
              <span className="mono">och run -- curl …</span>
              <Button
                size="small"
                onClick={() =>
                  void copySnippet("ochrun", "och run", "och run -- curl https://example.com")
                }
              >
                {copiedId === "ochrun" ? t.common.copied : t.common.copy}
              </Button>
            </div>
          </div>
        </div>
      </Popup>
    </header>
  );
};
