import { save as saveFileDialog } from "@tauri-apps/plugin-dialog";
import React, { useEffect, useState } from "react";
import type { CaTrustStatusDto } from "../../bindings";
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
  const showToast = useSessionStore((s) => s.showToast);

  const open = activeModal === "cert-guide";
  const [tab, setTab] = useState<"local" | "mobile">("local");
  const [info, setInfo] = useState<CaTrustStatusDto | null>(null);

  useEffect(() => {
    if (!open) {
      return;
    }
    let active = true;
    void ipc.caTrustStatus().then((res) => {
      if (active) {
        setInfo(res);
      }
    });
    return () => {
      active = false;
    };
  }, [open]);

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

  const proxyPort = hostStatus?.listenAddr.split(":")[1] ?? "8888";
  const lanIp = info?.lanIpv4s[0] ?? "192.168.1.25";

  return (
    <Dialog
      open={open}
      title="Root CA Certificate & Mobile Pairing"
      width={660}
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
      <div className={styles.stack}>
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
            <div className={styles.mobileGrid}>
              <QrCodeSvg value="http://chls.pro/ssl" size={140} />
              <div className={styles.stack}>
                <div className={styles.snippetBox}>
                  <span>
                    HTTP Proxy: {lanIp} : {proxyPort}
                  </span>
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
                    Open <code className="mono">http://chls.pro/ssl</code> (or{" "}
                    <code className="mono">http://och.local/ssl</code>) in Safari / Chrome to
                    download the Root CA profile.
                  </li>
                  <li>
                    <strong>iOS:</strong> Install the downloaded profile, then enable full trust
                    under <em>Settings → General → About → Certificate Trust Settings</em>.
                  </li>
                </ol>
              </div>
            </div>

            <strong style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
              Android network_security_config.xml
            </strong>
            <div className={styles.snippetBox}>
              <pre style={{ margin: 0, whiteSpace: "pre-wrap" }}>{ANDROID_NSC_XML}</pre>
              <Button
                size="small"
                onClick={() =>
                  void copyText(ANDROID_NSC_XML).then(() => showToast("Copied Android XML"))
                }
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
