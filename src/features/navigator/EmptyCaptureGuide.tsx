import React from "react";
import { copyText } from "../../platform/ipc";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { IconBolt, IconCopy, IconMobile, IconUnlock } from "../../ui/icons";
import styles from "./navigator.module.css";

export const EmptyCaptureGuide: React.FC = () => {
  const { t } = useI18n();
  const hostStatus = useSessionStore((s) => s.hostStatus);
  const setUpstreamProxy = useSessionStore((s) => s.setUpstreamProxy);
  const openModal = useSessionStore((s) => s.openModal);
  const showToast = useSessionStore((s) => s.showToast);

  const isLive = hostStatus?.systemProxyMode === "live";
  const listenAddr = hostStatus?.listenAddr ?? "127.0.0.1:8888";
  const detectedProxy = hostStatus?.detectedSystemProxy ?? null;
  const upstreamUrl = hostStatus?.upstreamProxyRedacted ?? hostStatus?.upstreamProxyUrl ?? null;
  const hasConflict = Boolean(detectedProxy && !upstreamUrl);

  const curlCmd = `curl -x http://${listenAddr} http://example.com`;
  const socksCmd = `curl --socks5-hostname ${listenAddr} http://example.com`;
  const ochRunCmd = "och run -- curl https://example.com";

  const copyCmd = async (label: string, cmd: string): Promise<void> => {
    await copyText(cmd);
    showToast(t.toasts.copied(label));
  };

  return (
    <div className={styles.emptyGuide} data-testid="empty-capture-guide">
      <div className={styles.emptyGuideHeader}>
        <strong className={styles.emptyGuideTitle}>{t.emptyGuide.title}</strong>
        <Chip tone={isLive ? "accent" : "warn"}>
          {isLive ? t.toolbar.proxyModeLiveBadge : t.toolbar.proxyModeDryRunBadge}
        </Chip>
      </div>

      <p className={styles.emptyGuideText}>
        {isLive ? t.emptyGuide.liveSummary : t.emptyGuide.dryRunSummary}
      </p>

      <div className={styles.emptyGuideMeta}>
        <span>{t.emptyGuide.listenerLabel}:</span>
        <code className="mono">{listenAddr}</code>
        <Chip tone="ok" data-testid="empty-inbound-protocols-badge">
          {t.toolbar.inboundProtocolsBadge}
        </Chip>
        {upstreamUrl ? (
          <Chip tone="ok" data-testid="empty-upstream-active">
            {t.emptyGuide.upstreamActive(upstreamUrl)}
          </Chip>
        ) : null}
      </div>

      {hasConflict && detectedProxy ? (
        <div className={styles.emptyConflictCard} data-testid="empty-clash-warning">
          <div className={styles.emptyConflictText}>
            <strong>{t.emptyGuide.conflictTitle}</strong>
            <span>{t.emptyGuide.conflictDesc(detectedProxy)}</span>
          </div>
          <Button
            size="small"
            variant="primary"
            onClick={() => void setUpstreamProxy(detectedProxy)}
            data-testid="empty-chain-upstream-btn"
          >
            <IconBolt size={11} />
            <span>{t.emptyGuide.chainNowBtn(detectedProxy)}</span>
          </Button>
        </div>
      ) : null}

      <div className={styles.emptyGuideCmds}>
        <span className={styles.emptyGuideCmdLabel}>{t.emptyGuide.testCommandsLabel}</span>
        <div className={styles.emptyCmdRow}>
          <code className="mono">{curlCmd}</code>
          <Button
            size="small"
            onClick={() => void copyCmd("curl -x", curlCmd)}
            data-testid="empty-copy-curl-btn"
          >
            <IconCopy size={11} />
            <span>{t.emptyGuide.copyCurlTest}</span>
          </Button>
        </div>
        <div className={styles.emptyCmdRow}>
          <code className="mono">{socksCmd}</code>
          <Button
            size="small"
            onClick={() => void copyCmd("SOCKS5", socksCmd)}
            data-testid="empty-copy-socks-btn"
          >
            <IconCopy size={11} />
            <span>{t.emptyGuide.copySocksTest}</span>
          </Button>
        </div>
        <span style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-faint)" }}>
          {t.emptyGuide.inboundSocksNote}
        </span>
        <div className={styles.emptyCmdRow}>
          <code className="mono">{ochRunCmd}</code>
          <Button
            size="small"
            onClick={() => void copyCmd("och run", ochRunCmd)}
            data-testid="empty-copy-och-run-btn"
          >
            <IconCopy size={11} />
            <span>{t.emptyGuide.copyOchRun}</span>
          </Button>
        </div>
      </div>

      <div className={styles.emptyGuideActions}>
        <Button
          size="small"
          onClick={() => window.dispatchEvent(new CustomEvent("och:open-proxy-popover"))}
        >
          <IconUnlock size={11} />
          <span>{t.emptyGuide.openProxySettings}</span>
        </Button>
        <Button size="small" onClick={() => openModal("cert-guide")}>
          <IconMobile size={11} />
          <span>{t.emptyGuide.openCertGuide}</span>
        </Button>
      </div>
    </div>
  );
};
