import React from "react";
import { formatBytes } from "../platform/formatters";
import { useI18n, useSessionStore } from "../platform/sessionStore";
import styles from "./workbench.module.css";

export const StatusBar: React.FC = () => {
  const { t } = useI18n();
  const hostStatus = useSessionStore((s) => s.hostStatus);
  const snapshot = useSessionStore((s) => s.snapshot);
  const keymapPreset = useSessionStore((s) => s.keymapPreset);
  const compact = useSessionStore((s) => s.compact);
  const theme = useSessionStore((s) => s.theme);

  const switchKeymap = useSessionStore((s) => s.switchKeymap);
  const toggleCompact = useSessionStore((s) => s.toggleCompact);
  const toggleTheme = useSessionStore((s) => s.toggleTheme);

  const listenAddr = hostStatus?.listenAddr ?? "127.0.0.1:8888";
  const rssBytes = hostStatus?.rssBytes ?? 0;
  const hostModeLabel =
    hostStatus?.daemonMode === "attached" && hostStatus.attachedPid
      ? t.statusBar.attachedPid(hostStatus.attachedPid)
      : t.statusBar.embedded;
  const throttleActive = hostStatus?.throttleEnabled ?? false;
  const throttleLabel = hostStatus?.throttleLabel ?? t.common.off;

  return (
    <footer className={styles.statusBar}>
      <span className={styles.statusItem} data-testid="host-mode-badge">
        {hostModeLabel}
      </span>
      <span className={styles.statusItem}>
        {t.statusBar.listening} <span className="mono">{listenAddr}</span>
      </span>
      <span className={styles.statusItem}>
        {t.statusBar.l1}: {snapshot.totalFlows.toLocaleString()} / 20,000
      </span>
      <span className={styles.statusItem}>
        {t.statusBar.matched}: {snapshot.matchedFlows.toLocaleString()}
      </span>
      <span className={styles.statusItem}>
        {t.statusBar.mem}: {rssBytes > 0 ? formatBytes(rssBytes) : "—"}
      </span>
      {throttleActive ? (
        <span
          className={styles.statusItem}
          style={{ color: "var(--och-badge-throttled)", fontWeight: 600 }}
          data-testid="statusbar-throttle"
        >
          {t.statusBar.throttle(throttleLabel)}
        </span>
      ) : null}
      <span className={styles.statusSpacer} />
      <button
        type="button"
        className={styles.statusBtn}
        onClick={() => switchKeymap(keymapPreset === "charles" ? "proxyman" : "charles")}
        data-testid="keymap-toggle-btn"
      >
        {t.statusBar.keymap(keymapPreset === "charles" ? "Charles" : "Proxyman")}
      </button>
      <button
        type="button"
        className={styles.statusBtn}
        onClick={toggleCompact}
        data-testid="compact-toggle-btn"
      >
        {compact ? t.statusBar.densityCompact : t.statusBar.densityDefault}
      </button>
      <button type="button" className={styles.statusBtn} onClick={toggleTheme}>
        {theme === "dark" ? t.statusBar.themeDark : t.statusBar.themeLight}
      </button>
    </footer>
  );
};
