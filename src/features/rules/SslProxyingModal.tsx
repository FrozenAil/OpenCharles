import React, { useState } from "react";
import type { SslProxyingConfigDto } from "../../bindings";
import { ipc } from "../../platform/ipc";
import { useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Dialog } from "../../ui/Dialog";
import { Input } from "../../ui/Input";
import { Tabs } from "../../ui/Tabs";
import styles from "./rules.module.css";

type SslTab = "include" | "exclude";

export const SslProxyingModal: React.FC = () => {
  const activeModal = useSessionStore((s) => s.activeModal);
  const sslConfig = useSessionStore((s) => s.sslConfig);
  const closeModal = useSessionStore((s) => s.closeModal);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);
  const showToast = useSessionStore((s) => s.showToast);

  const open = activeModal === "ssl-proxying";
  const [draftOverride, setDraftOverride] = useState<SslProxyingConfigDto | null>(null);
  const draft = draftOverride ?? sslConfig;
  const setDraft = setDraftOverride;
  const [tab, setTab] = useState<SslTab>("include");
  const [newHost, setNewHost] = useState("");
  const [newPort, setNewPort] = useState("443");

  const handleClose = (): void => {
    setDraftOverride(null);
    closeModal();
  };

  const saveConfig = async (next: SslProxyingConfigDto): Promise<void> => {
    setDraft(next);
    await ipc.sslProxyingUpdate(next);
    await refreshHostMetadata();
    showToast("SSL Proxying settings saved");
  };

  const addLocation = async (): Promise<void> => {
    if (!draft || !newHost.trim()) {
      return;
    }
    const parsedPort = newPort.trim() && newPort.trim() !== "*" ? Number(newPort.trim()) : null;
    const entry = { host: newHost.trim(), port: Number.isFinite(parsedPort) ? parsedPort : null };
    const next: SslProxyingConfigDto =
      tab === "include"
        ? { ...draft, includeRules: [...draft.includeRules, entry] }
        : { ...draft, excludeRules: [...draft.excludeRules, entry] };
    setNewHost("");
    await saveConfig(next);
  };

  const removeLocation = async (target: SslTab, idx: number): Promise<void> => {
    if (!draft) {
      return;
    }
    const next: SslProxyingConfigDto =
      target === "include"
        ? { ...draft, includeRules: draft.includeRules.filter((_, i) => i !== idx) }
        : { ...draft, excludeRules: draft.excludeRules.filter((_, i) => i !== idx) };
    await saveConfig(next);
  };

  const unpinHost = async (host: string): Promise<void> => {
    const updated = await ipc.sslProxyingUnpinHost(host);
    setDraft(updated);
    await refreshHostMetadata();
    showToast(`Unpinned ${host} — MITM re-enabled`);
  };

  const rules = tab === "include" ? (draft?.includeRules ?? []) : (draft?.excludeRules ?? []);

  return (
    <Dialog
      open={open}
      title="SSL Proxying Settings"
      width={660}
      onClose={handleClose}
      footer={<Button onClick={handleClose}>Done</Button>}
    >
      {draft ? (
        <div className={styles.section}>
          <div className={styles.rowBetween}>
            <label className={styles.toggleLabel}>
              <input
                type="checkbox"
                checked={draft.enabled}
                onChange={(e) => void saveConfig({ ...draft, enabled: e.target.checked })}
              />
              <span>Enable SSL Proxying (Dynamic MITM)</span>
            </label>

            <label className={styles.toggleLabel}>
              <input
                type="checkbox"
                checked={draft.stripAltSvc}
                onChange={(e) => void saveConfig({ ...draft, stripAltSvc: e.target.checked })}
              />
              <span>Strip Alt-Svc (Force HTTP/2)</span>
            </label>
          </div>

          <Tabs
            items={[
              { id: "include", label: `Include Locations (${draft.includeRules.length})` },
              {
                id: "exclude",
                label: `Exclude & Pinned (${draft.excludeRules.length + draft.autoBypassedPinnedHosts.length})`,
              },
            ]}
            activeId={tab}
            onSelect={setTab}
          />

          <div className={styles.rowBetween}>
            <Input
              compact
              placeholder="Host glob, e.g. *.api.internal"
              value={newHost}
              onChange={(e) => setNewHost(e.target.value)}
              style={{ flex: 1 }}
            />
            <Input
              compact
              placeholder="Port or *"
              value={newPort}
              onChange={(e) => setNewPort(e.target.value)}
              style={{ width: 92 }}
            />
            <Button size="small" variant="primary" onClick={() => void addLocation()}>
              Add
            </Button>
          </div>

          <div className={styles.listBox}>
            {rules.length === 0 ? (
              <div className={styles.listItem}>
                <span style={{ color: "var(--och-text-faint)" }}>
                  No {tab} locations configured.
                </span>
              </div>
            ) : (
              rules.map((item, idx) => (
                <div key={`${item.host}-${item.port ?? "any"}-${idx}`} className={styles.listItem}>
                  <span className="mono">
                    {item.host}:{item.port ?? "*"}
                  </span>
                  <Button
                    size="small"
                    variant="ghost"
                    onClick={() => void removeLocation(tab, idx)}
                  >
                    Remove
                  </Button>
                </div>
              ))
            )}
          </div>

          {tab === "exclude" ? (
            <div className={styles.section}>
              <strong style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
                Auto-Bypassed Pinned Hosts (Adaptive Circuit Breaker)
              </strong>
              <div className={styles.listBox}>
                {draft.autoBypassedPinnedHosts.length === 0 ? (
                  <div className={styles.listItem}>
                    <span style={{ color: "var(--och-text-faint)" }}>
                      No hosts currently pinned.
                    </span>
                  </div>
                ) : (
                  draft.autoBypassedPinnedHosts.map((pin) => (
                    <div key={pin.host} className={styles.listItem}>
                      <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <span className="mono">{pin.host}</span>
                          <span className={styles.pinnedTag}>
                            Pinned ({pin.consecutiveFailures} failures)
                          </span>
                        </div>
                        <span style={{ color: "var(--och-text-secondary)" }}>{pin.lastError}</span>
                      </div>
                      <Button size="small" onClick={() => void unpinHost(pin.host)}>
                        Unpin
                      </Button>
                    </div>
                  ))
                )}
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
    </Dialog>
  );
};
