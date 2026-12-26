import React, { useEffect, useState } from "react";
import type { ThrottleConfigDto, ThrottlePresetDto } from "../../bindings";
import { ipc } from "../../platform/ipc";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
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
  const { t } = useI18n();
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

  const presetLabels: Record<ThrottlePresetDto, string> = {
    threeG: t.throttle.presetThreeG,
    slowFourG: t.throttle.presetSlowFourG,
    fastFourG: t.throttle.presetFastFourG,
    highLatency: t.throttle.presetHighLatency,
    custom: t.throttle.presetCustom,
  };

  return (
    <Dialog
      open={open}
      title={t.throttle.title}
      width={560}
      onClose={closeModal}
      footer={
        <>
          <Button size="small" onClick={closeModal}>
            {t.common.cancel}
          </Button>
          <Button
            size="small"
            variant="primary"
            onClick={() => void handleSave()}
            data-testid="throttle-apply-btn"
          >
            {t.throttle.applyBtn}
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
              <strong>{t.throttle.enableLabel}</strong>
            </label>
            <Chip
              tone={cfg.enabled ? "warn" : "neutral"}
              onClick={() => setCfg({ ...cfg, enabled: false })}
            >
              {cfg.enabled ? t.throttle.active : t.throttle.off}
            </Chip>
          </div>

          <div className={styles.presetRow}>
            <Chip
              tone={!cfg.enabled ? "accent" : "neutral"}
              active={!cfg.enabled}
              onClick={() => setCfg({ ...cfg, enabled: false })}
            >
              {t.throttle.off}
            </Chip>
            {PRESETS.map((p) => (
              <Chip
                key={p.id}
                tone={cfg.enabled && cfg.defaultProfile.preset === p.id ? "warn" : "neutral"}
                active={cfg.enabled && cfg.defaultProfile.preset === p.id}
                onClick={() => selectPreset(p)}
                data-testid={`throttle-preset-${p.id}`}
              >
                {presetLabels[p.id]}
              </Chip>
            ))}
          </div>

          <div className={styles.grid}>
            <label className={styles.field}>
              <span>{t.throttle.downlinkLabel}</span>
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
              <span>{t.throttle.uplinkLabel}</span>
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
              <span>{t.throttle.latencyLabel}</span>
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
              <span>{t.throttle.jitterLabel}</span>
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
              <span>{t.throttle.onlySelectedHosts}</span>
            </label>
            <div className={styles.inlineAdd}>
              <Input
                compact
                value={hostInput}
                placeholder={t.throttle.hostPlaceholder}
                onChange={(e) => setHostInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    addHost();
                  }
                }}
                style={{ flex: 1 }}
              />
              <Button size="small" onClick={addHost}>
                {t.throttle.addHost}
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
                  {t.common.remove}
                </Button>
              </div>
            ))}
          </div>

          <p className={styles.note}>{t.throttle.note}</p>
        </div>
      ) : null}
    </Dialog>
  );
};
