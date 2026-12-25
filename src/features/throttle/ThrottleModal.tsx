import React, { useEffect, useState } from "react";
import type { ThrottleConfigDto, ThrottlePresetDto } from "../../bindings";
import { ipc } from "../../platform/ipc";
import { useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { Dialog } from "../../ui/Dialog";
import { Input } from "../../ui/Input";
import styles from "./throttle.module.css";

interface PresetSpec {
  id: ThrottlePresetDto;
  label: string;
  downlinkKbps: number | null;
  uplinkKbps: number | null;
  latencyMs: number;
  jitterMs: number;
}

const PRESETS: PresetSpec[] = [
  {
    id: "threeG",
    label: "3G",
    downlinkKbps: 750,
    uplinkKbps: 250,
    latencyMs: 100,
    jitterMs: 20,
  },
  {
    id: "slowFourG",
    label: "Slow 4G",
    downlinkKbps: 4000,
    uplinkKbps: 1500,
    latencyMs: 60,
    jitterMs: 15,
  },
  {
    id: "fastFourG",
    label: "Fast 4G",
    downlinkKbps: 18000,
    uplinkKbps: 6000,
    latencyMs: 25,
    jitterMs: 5,
  },
  {
    id: "highLatency",
    label: "High Latency",
    downlinkKbps: 10000,
    uplinkKbps: 5000,
    latencyMs: 400,
    jitterMs: 60,
  },
  {
    id: "custom",
    label: "Custom",
    downlinkKbps: null,
    uplinkKbps: null,
    latencyMs: 0,
    jitterMs: 0,
  },
];

export const ThrottleModal: React.FC = () => {
  const activeModal = useSessionStore((s) => s.activeModal);
  const closeModal = useSessionStore((s) => s.closeModal);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);
  const showToast = useSessionStore((s) => s.showToast);

  const open = activeModal === "throttle";
  const [cfg, setCfg] = useState<ThrottleConfigDto | null>(null);
  const [hostInput, setHostInput] = useState("");

  useEffect(() => {
    if (!open) {
      return;
    }
    let active = true;
    void ipc.throttleGet().then((res) => {
      if (active) {
        setCfg(res);
      }
    });
    return () => {
      active = false;
    };
  }, [open]);

  const selectPreset = (preset: PresetSpec): void => {
    if (!cfg) {
      return;
    }
    setCfg({
      ...cfg,
      enabled: true,
      defaultProfile: {
        preset: preset.id,
        downlinkKbps: preset.downlinkKbps,
        uplinkKbps: preset.uplinkKbps,
        latencyMs: preset.latencyMs,
        jitterMs: preset.jitterMs,
      },
    });
  };

  const handleSave = async (): Promise<void> => {
    if (!cfg) {
      return;
    }
    await ipc.throttleUpdate(cfg);
    await refreshHostMetadata();
    showToast(cfg.enabled ? `Throttle active (${cfg.defaultProfile.preset})` : "Throttle disabled");
    closeModal();
  };

  const addHost = (): void => {
    if (!cfg) {
      return;
    }
    const trimmed = hostInput.trim();
    if (!trimmed) {
      return;
    }
    setCfg({
      ...cfg,
      selectedHosts: [...cfg.selectedHosts, { host: trimmed, port: null }],
    });
    setHostInput("");
  };

  return (
    <Dialog
      open={open}
      title="Network Throttle Simulation"
      width={560}
      onClose={closeModal}
      footer={
        <>
          <Button size="small" onClick={closeModal}>
            Cancel
          </Button>
          <Button
            size="small"
            variant="primary"
            onClick={() => void handleSave()}
            data-testid="throttle-apply-btn"
          >
            Apply Throttle
          </Button>
        </>
      }
    >
      {cfg ? (
        <div className={styles.stack} data-testid="throttle-modal">
          <div className={styles.toggleRow}>
            <label className={styles.toggleLabel}>
              <input
                type="checkbox"
                checked={cfg.enabled}
                onChange={(e) => setCfg({ ...cfg, enabled: e.target.checked })}
                data-testid="throttle-enable-checkbox"
              />
              <strong>Enable Bandwidth & Latency Throttling</strong>
            </label>
            <Chip
              tone={cfg.enabled ? "warn" : "neutral"}
              onClick={() => setCfg({ ...cfg, enabled: false })}
            >
              {cfg.enabled ? "Active" : "Off"}
            </Chip>
          </div>

          <div className={styles.presetRow}>
            <Chip
              tone={!cfg.enabled ? "accent" : "neutral"}
              active={!cfg.enabled}
              onClick={() => setCfg({ ...cfg, enabled: false })}
            >
              Off
            </Chip>
            {PRESETS.map((p) => (
              <Chip
                key={p.id}
                tone={cfg.enabled && cfg.defaultProfile.preset === p.id ? "warn" : "neutral"}
                active={cfg.enabled && cfg.defaultProfile.preset === p.id}
                onClick={() => selectPreset(p)}
                data-testid={`throttle-preset-${p.id}`}
              >
                {p.label}
              </Chip>
            ))}
          </div>

          <div className={styles.grid}>
            <label className={styles.field}>
              <span>Downlink (kbps, blank = unlimited)</span>
              <Input
                compact
                value={
                  cfg.defaultProfile.downlinkKbps !== null
                    ? String(cfg.defaultProfile.downlinkKbps)
                    : ""
                }
                onChange={(e) => {
                  const v = e.target.value.trim();
                  setCfg({
                    ...cfg,
                    defaultProfile: {
                      ...cfg.defaultProfile,
                      preset: "custom",
                      downlinkKbps: v ? Number(v) : null,
                    },
                  });
                }}
              />
            </label>
            <label className={styles.field}>
              <span>Uplink (kbps, blank = unlimited)</span>
              <Input
                compact
                value={
                  cfg.defaultProfile.uplinkKbps !== null
                    ? String(cfg.defaultProfile.uplinkKbps)
                    : ""
                }
                onChange={(e) => {
                  const v = e.target.value.trim();
                  setCfg({
                    ...cfg,
                    defaultProfile: {
                      ...cfg.defaultProfile,
                      preset: "custom",
                      uplinkKbps: v ? Number(v) : null,
                    },
                  });
                }}
              />
            </label>
            <label className={styles.field}>
              <span>Base RTT Latency (ms)</span>
              <Input
                compact
                value={String(cfg.defaultProfile.latencyMs)}
                onChange={(e) =>
                  setCfg({
                    ...cfg,
                    defaultProfile: {
                      ...cfg.defaultProfile,
                      preset: "custom",
                      latencyMs: Math.max(0, Number(e.target.value) || 0),
                    },
                  })
                }
              />
            </label>
            <label className={styles.field}>
              <span>Jitter (±ms)</span>
              <Input
                compact
                value={String(cfg.defaultProfile.jitterMs)}
                onChange={(e) =>
                  setCfg({
                    ...cfg,
                    defaultProfile: {
                      ...cfg.defaultProfile,
                      preset: "custom",
                      jitterMs: Math.max(0, Number(e.target.value) || 0),
                    },
                  })
                }
              />
            </label>
          </div>

          <div className={styles.hostList}>
            <label className={styles.toggleLabel} style={{ fontSize: "var(--och-fs-xs)" }}>
              <input
                type="checkbox"
                checked={cfg.onlySelectedHosts}
                onChange={(e) => setCfg({ ...cfg, onlySelectedHosts: e.target.checked })}
              />
              <span>
                Only throttle selected hosts (unmatched hosts stay on zero-copy fast path)
              </span>
            </label>
            <div className={styles.inlineAdd}>
              <Input
                compact
                value={hostInput}
                placeholder="*.internal or api.example.com"
                onChange={(e) => setHostInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    addHost();
                  }
                }}
                style={{ flex: 1 }}
              />
              <Button size="small" onClick={addHost}>
                Add Host
              </Button>
            </div>
            {cfg.selectedHosts.map((h, i) => (
              <div key={`${h.host}-${i}`} className={styles.hostItem}>
                <span className="mono">
                  {h.host}
                  {h.port ? `:${h.port}` : ""}
                </span>
                <Button
                  size="small"
                  variant="ghost"
                  onClick={() =>
                    setCfg({
                      ...cfg,
                      selectedHosts: cfg.selectedHosts.filter((_, idx) => idx !== i),
                    })
                  }
                >
                  Remove
                </Button>
              </div>
            ))}
          </div>

          <p className={styles.note}>
            User-space TCP throttling simulates shared GCRA TokenBucket bandwidth, RTT latency, and
            jitter without corrupting TLS MACs via artificial byte drops.
          </p>
        </div>
      ) : null}
    </Dialog>
  );
};
