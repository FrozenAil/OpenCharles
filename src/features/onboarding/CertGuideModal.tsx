import { save as saveFileDialog } from "@tauri-apps/plugin-dialog";
import React, { useEffect, useState } from "react";
import type { CaTrustStatusDto, LanPairingStatusDto } from "../../bindings";
import { isTauriRuntime } from "../../platform/blobUrl";
import { copyText, ipc } from "../../platform/ipc";
import { useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { Dialog } from "../../ui/Dialog";
import { QrCodeSvg } from "../../ui/QrCodeSvg";
import { Tabs } from "../../ui/Tabs";
import styles from "./onboarding.module.css";

const ANDROID_NSC_XML = `<network-security-config>
  <debug-overrides>
    <trust-anchors>
      <certificates src="user" />
    </trust-anchors>
  </debug-overrides>
</network-security-config>`;

export const CertGuideModal: React.FC = () => {
  const activeModal = useSessionStore((s) => s.activeModal);
  const hostStatus = useSessionStore((s) => s.hostStatus);
  const closeModal = useSessionStore((s) => s.closeModal);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);
  const showToast = useSessionStore((s) => s.showToast);

  const open = activeModal === "cert-guide";
  const [tab, setTab] = useState<"local" | "mobile">("local");
  const [info, setInfo] = useState<CaTrustStatusDto | null>(null);
  const [pairing, setPairing] = useState<LanPairingStatusDto | null>(null);
  const [selectedIp, setSelectedIp] = useState<string>("");

  useEffect(() => {
    if (!open) {
      return;
    }
    let active = true;
    void Promise.all([ipc.caTrustStatus(), ipc.lanPairingStatus()]).then(([caRes, pairRes]) => {
      if (!active) {
        return;
      }
      setInfo(caRes);
      setPairing(pairRes);
      setSelectedIp(pairRes.selectedLanIp);
    });
    return () => {
      active = false;
    };
  }, [open]);

  const toggleLan = async (next: boolean): Promise<void> => {
    try {
      const updated = await ipc.setLanAccess(next);
      setPairing(updated);
      setSelectedIp(updated.selectedLanIp);
      await refreshHostMetadata();
      showToast(next ? `LAN Access ON (${updated.listenAddr})` : "LAN Access OFF (127.0.0.1)");
    } catch (err: unknown) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  };

  const exportPem = async (): Promise<void> => {
    if (!isTauriRuntime()) {
      showToast("Export .pem requires the desktop runtime");
      return;
    }
    const dest = await saveFileDialog({
      defaultPath: "opencharles-ca-cert.pem",
      filters: [{ name: "PEM Certificate", extensions: ["pem", "crt"] }],
    });
    if (typeof dest === "string") {
      await ipc.caExportPem(dest);
      showToast(`Exported Root CA to ${dest}`);
    }
  };

  const proxyPort = pairing?.proxyPort ?? Number(hostStatus?.listenAddr.split(":")[1] ?? "8888");
  const lanIp = selectedIp || pairing?.selectedLanIp || info?.lanIpv4s[0] || "192.168.1.25";
  const qrPairUrl = `http://${lanIp}:${proxyPort}/pair`;

  return (
    <Dialog
      open={open}
      title="Root CA Certificate & Mobile Pairing"
      width={680}
      onClose={closeModal}
      footer={
        <>
          <Button size="small" onClick={() => void exportPem()}>
            Export .pem…
          </Button>
          <Button size="small" variant="primary" onClick={closeModal}>
            Done
          </Button>
        </>
      }
    >
      <div className={styles.stack} data-testid="cert-guide-modal">
        <Tabs
          items={[
            { id: "local", label: "Local Machine" },
            { id: "mobile", label: "Mobile (iOS / Android)" },
          ]}
          activeId={tab}
          onSelect={setTab}
        />

        {tab === "local" && info ? (
          <div className={styles.stack}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Chip tone={info.trusted ? "ok" : "warn"}>
                {info.trusted ? "Trusted in Keychain" : "Manual Trust Required"}
              </Chip>
              <span style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
                {info.note}
              </span>
            </div>

            <div className={styles.snippetBox}>
              <span>Path: {info.certPath}</span>
              <Button
                size="small"
                onClick={() => void copyText(info.certPath).then(() => showToast("Copied CA path"))}
              >
                Copy
              </Button>
            </div>

            <div className={styles.snippetBox}>
              <span>SHA-256: {info.sha256Fingerprint}</span>
            </div>

            <strong style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
              macOS System Keychain Trust Command (run manually)
            </strong>
            <div className={styles.snippetBox}>
              <span>{info.installCommand}</span>
              <Button
                size="small"
                onClick={() =>
                  void copyText(info.installCommand).then(() => showToast("Copied trust command"))
                }
              >
                Copy
              </Button>
            </div>

            <strong style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
              Zero-Side-Effect Child Process Capture
            </strong>
            <div className={styles.snippetBox}>
              <span>och run -- npm run dev</span>
              <Button
                size="small"
                onClick={() =>
                  void copyText("och run -- npm run dev").then(() =>
                    showToast("Copied och run command"),
                  )
                }
              >
                Copy
              </Button>
            </div>
          </div>
        ) : null}

        {tab === "mobile" ? (
          <div className={styles.stack}>
            <div
              className={styles.snippetBox}
              style={{ justifyContent: "space-between", alignItems: "center" }}
            >
              <label
                style={{ display: "inline-flex", alignItems: "center", gap: 8, cursor: "pointer" }}
              >
                <input
                  type="checkbox"
                  checked={pairing?.allowLan ?? false}
                  onChange={(e) => void toggleLan(e.target.checked)}
                  data-testid="lan-access-toggle"
                />
                <span>
                  <strong>Allow LAN Connections</strong> ({pairing?.listenAddr ?? "127.0.0.1:8888"})
                </span>
              </label>
              {(pairing?.lanIpv4s.length ?? 0) > 1 ? (
                <select
                  value={lanIp}
                  onChange={(e) => setSelectedIp(e.target.value)}
                  style={{ fontSize: "var(--och-fs-xs)" }}
                >
                  {pairing?.lanIpv4s.map((ip) => (
                    <option key={ip} value={ip}>
                      {ip}
                    </option>
                  ))}
                </select>
              ) : null}
            </div>

            <div className={styles.mobileGrid}>
              <div data-testid="pair-qr-code">
                <QrCodeSvg value={qrPairUrl} size={148} />
              </div>
              <div className={styles.stack}>
                <div className={styles.snippetBox}>
                  <span data-testid="pair-url-text">
                    Pair URL: <strong className="mono">{qrPairUrl}</strong>
                  </span>
                  <Button
                    size="small"
                    onClick={() =>
                      void copyText(qrPairUrl).then(() => showToast("Copied /pair URL"))
                    }
                  >
                    Copy
                  </Button>
                </div>
                <ol className={styles.stepList}>
                  <li>
                    Connect your phone to the same Wi-Fi network and set manual HTTP proxy to{" "}
                    <code className="mono">
                      {lanIp}:{proxyPort}
                    </code>
                    .
                  </li>
                  <li>
                    Scan the QR code to open <code className="mono">{qrPairUrl}</code> — download{" "}
                    <code className="mono">/ios.mobileconfig</code> (iOS profile) or{" "}
                    <code className="mono">/ssl</code> (PEM certificate).
                  </li>
                  <li>
                    <strong>iOS:</strong> Install the profile, then enable full trust under{" "}
                    <em>Settings → General → About → Certificate Trust Settings</em>.
                  </li>
                </ol>
                {pairing ? (
                  <div style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
                    CA SHA-256: <span className="mono">{pairing.sha256Fingerprint}</span>
                  </div>
                ) : null}
              </div>
            </div>

            <strong style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
              Android 7+ network_security_config.xml
            </strong>
            <div className={styles.snippetBox}>
              <pre style={{ margin: 0, whiteSpace: "pre-wrap" }}>{ANDROID_NSC_XML}</pre>
              <Button
                size="small"
                onClick={() =>
                  void copyText(ANDROID_NSC_XML).then(() => showToast("Copied Android XML"))
                }
                data-testid="copy-android-nsc-btn"
              >
                Copy
              </Button>
            </div>
          </div>
        ) : null}
      </div>
    </Dialog>
  );
};
