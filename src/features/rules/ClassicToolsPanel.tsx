import { open as openFileDialog } from "@tauri-apps/plugin-dialog";
import React, { useCallback, useEffect, useState } from "react";
import type {
  AllowListRuleDto,
  BlockActionDto,
  BlockListRuleDto,
  ClientCertRuleDto,
  DnsSpoofRuleDto,
  MirrorRuleDto,
  ReverseProxyRuleDto,
  ReverseProxyStatusDto,
  RuleToolKindDto,
} from "../../bindings";
import { isTauriRuntime } from "../../platform/blobUrl";
import { copyText, ipc } from "../../platform/ipc";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { Input } from "../../ui/Input";
import styles from "./rules.module.css";

const DEFAULT_MIRROR_MAX_MIB = 32;
const HARD_MAX_MIRROR_MIB = 256;

function emptyMatcher(host: string, path: string) {
  return {
    scheme: null,
    host: host.trim() || null,
    port: null,
    method: null,
    path: path.trim() || null,
    pathIsRegex: false,
    query: null,
    header: null,
    bodyContains: null,
    bodyRegex: null,
  };
}

function buildPkcs12Commands(inputPath?: string): string {
  const src = inputPath && inputPath.trim() ? inputPath.trim() : "client.p12";
  return [
    `openssl pkcs12 -in '${src}' -clcerts -nokeys -out client-cert.pem`,
    `openssl pkcs12 -in '${src}' -nocerts -nodes -out client-key.pem`,
  ].join("\n");
}

function isPkcs12Path(p: string): boolean {
  const lower = p.trim().toLowerCase();
  return lower.endsWith(".p12") || lower.endsWith(".pfx");
}

export interface ClassicToolsPanelProps {
  tool: RuleToolKindDto;
}

export const ClassicToolsPanel: React.FC<ClassicToolsPanelProps> = ({ tool }) => {
  const { t } = useI18n();
  const ruleSet = useSessionStore((s) => s.ruleSet);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);
  const showToast = useSessionStore((s) => s.showToast);

  const [errorState, setErrorState] = useState<{ tool: RuleToolKindDto; message: string } | null>(
    null,
  );
  const errorMsg = errorState && errorState.tool === tool ? errorState.message : null;
  const setErrorMsg = (message: string | null): void => {
    setErrorState(message ? { tool, message } : null);
  };

  // Shared matcher draft fields
  const [name, setName] = useState("");
  const [host, setHost] = useState("api.example.com");
  const [pathGlob, setPathGlob] = useState("/*");

  // Block / Allow action draft
  const [actionKind, setActionKind] = useState<"rejectStatus" | "closeConnection">("rejectStatus");
  const [statusCode, setStatusCode] = useState("403");
  const [blockMessage, setBlockMessage] = useState("Blocked by OpenCharles");
  const [allowUnmatchedKind, setAllowUnmatchedKind] = useState<"rejectStatus" | "closeConnection">(
    ruleSet?.allowListAction.kind ?? "rejectStatus",
  );
  const [allowUnmatchedCode, setAllowUnmatchedCode] = useState(
    ruleSet?.allowListAction.kind === "rejectStatus"
      ? String(ruleSet.allowListAction.statusCode)
      : "403",
  );
  const [allowUnmatchedMsg, setAllowUnmatchedMsg] = useState(
    ruleSet?.allowListAction.kind === "rejectStatus"
      ? ruleSet.allowListAction.message
      : "Blocked by OpenCharles",
  );

  // No Caching draft
  const [ncOnlySelected, setNcOnlySelected] = useState(
    ruleSet?.noCaching.onlySelectedHosts ?? false,
  );
  const [ncHostInput, setNcHostInput] = useState("");
  const [ncHosts, setNcHosts] = useState(ruleSet?.noCaching.selectedHosts ?? []);

  // DNS Spoofing draft
  const [dnsHost, setDnsHost] = useState("api.example.com");
  const [dnsAddr, setDnsAddr] = useState("127.0.0.1");

  // Mirror draft
  const [mirrorDir, setMirrorDir] = useState(ruleSet?.mirror.outputDir ?? "");
  const [mirrorOnlySelected, setMirrorOnlySelected] = useState(
    ruleSet?.mirror.onlySelectedLocations ?? false,
  );
  const [mirrorMaxMib, setMirrorMaxMib] = useState(
    String(
      Math.max(
        1,
        Math.round(
          (ruleSet?.mirror.maxFileBytes ?? DEFAULT_MIRROR_MAX_MIB * 1024 * 1024) / (1024 * 1024),
        ),
      ),
    ),
  );

  // Reverse Proxy draft & live statuses
  const [rpLocalPort, setRpLocalPort] = useState("18080");
  const [rpScheme, setRpScheme] = useState("http");
  const [rpRemoteHost, setRpRemoteHost] = useState("127.0.0.1");
  const [rpRemotePort, setRpRemotePort] = useState("8080");
  const [rpPreserveHost, setRpPreserveHost] = useState(false);
  const [rpStatuses, setRpStatuses] = useState<ReverseProxyStatusDto[]>([]);

  // Client Certs draft
  const [certEditId, setCertEditId] = useState<string | null>(null);
  const [certHost, setCertHost] = useState("mtls.example.com");
  const [certPort, setCertPort] = useState("");
  const [certPath, setCertPath] = useState("");
  const [keyPath, setKeyPath] = useState("");
  const [certPem, setCertPem] = useState("");
  const [keyPem, setKeyPem] = useState("");
  const [showP12Guide, setShowP12Guide] = useState(false);

  const refreshRpStatuses = useCallback(async (): Promise<void> => {
    try {
      const list = await ipc.reverseProxyStatuses();
      setRpStatuses(list);
    } catch {
      // ignore transient errors
    }
  }, []);

  useEffect(() => {
    if (tool !== "reverseProxies") {
      return;
    }
    let active = true;
    void ipc
      .reverseProxyStatuses()
      .then((list) => {
        if (active) {
          setRpStatuses(list);
        }
      })
      .catch(() => {
        // ignore transient errors
      });
    return () => {
      active = false;
    };
  }, [tool, ruleSet?.reverseProxies.length, ruleSet?.reverseProxiesEnabled]);

  const buildAction = (
    kind: "rejectStatus" | "closeConnection",
    code: string,
    msg: string,
  ): BlockActionDto =>
    kind === "closeConnection"
      ? { kind: "closeConnection" }
      : {
          kind: "rejectStatus",
          statusCode: Math.max(100, Math.min(599, Number(code) || 403)),
          message: msg.trim() || "Blocked by OpenCharles",
        };

  const runUpsert = async (fn: () => Promise<void>, okMsg?: string): Promise<void> => {
    setErrorMsg(null);
    try {
      await fn();
      await refreshHostMetadata();
      if (okMsg) {
        showToast(okMsg);
      }
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDelete = async (id: string): Promise<void> => {
    setErrorMsg(null);
    try {
      await ipc.rulesDelete(tool, id);
      await refreshHostMetadata();
      if (tool === "reverseProxies") {
        await refreshRpStatuses();
      }
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  if (tool === "blockList") {
    const list = ruleSet?.blockList ?? [];
    return (
      <div data-testid="panel-block-list">
        <div className={styles.precedenceBanner} data-testid="access-control-precedence">
          <strong>{t.classicTools.precedenceTitle}</strong>
          <span>{t.classicTools.precedenceDesc}</span>
        </div>
        {errorMsg ? <div className={styles.errorBanner}>{errorMsg}</div> : null}

        <div className={styles.formGrid} style={{ marginBottom: 10 }}>
          <label className={styles.field}>
            <span>{t.rules.ruleName}</span>
            <Input
              compact
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t.rules.ruleNamePlaceholder}
            />
          </label>
          <label className={styles.field}>
            <span>{t.rules.hostPattern}</span>
            <Input compact value={host} onChange={(e) => setHost(e.target.value)} />
          </label>
          <label className={styles.field}>
            <span>{t.rules.pathGlob}</span>
            <Input compact value={pathGlob} onChange={(e) => setPathGlob(e.target.value)} />
          </label>
          <label className={styles.field}>
            <span>{t.classicTools.actionLabel}</span>
            <select
              className={styles.selectInput}
              value={actionKind}
              onChange={(e) =>
                setActionKind(
                  e.target.value === "closeConnection" ? "closeConnection" : "rejectStatus",
                )
              }
            >
              <option value="rejectStatus">{t.classicTools.actionRejectStatus}</option>
              <option value="closeConnection">{t.classicTools.actionCloseConn}</option>
            </select>
          </label>
          {actionKind === "rejectStatus" ? (
            <>
              <label className={styles.field}>
                <span>{t.classicTools.statusCodeLabel}</span>
                <Input compact value={statusCode} onChange={(e) => setStatusCode(e.target.value)} />
              </label>
              <label className={styles.field}>
                <span>{t.classicTools.blockMessageLabel}</span>
                <Input
                  compact
                  value={blockMessage}
                  onChange={(e) => setBlockMessage(e.target.value)}
                />
              </label>
            </>
          ) : null}
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <Button
              size="small"
              variant="primary"
              onClick={() =>
                void runUpsert(async () => {
                  const rule: BlockListRuleDto = {
                    id: `bl-${Date.now()}`,
                    name: name.trim() || `Block ${host || "*"}`,
                    enabled: true,
                    matcher: emptyMatcher(host, pathGlob),
                    action: buildAction(actionKind, statusCode, blockMessage),
                  };
                  await ipc.rulesUpsertEntry({ ruleKind: "blockList", ...rule });
                  setName("");
                })
              }
            >
              {t.rules.addRule}
            </Button>
          </div>
        </div>

        <div className={styles.listBox}>
          {list.length === 0 ? (
            <div className={styles.emptyRow}>{t.classicTools.emptyList}</div>
          ) : (
            list.map((r) => (
              <div key={r.id} className={styles.listItem}>
                <label className={styles.toggleLabel}>
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) =>
                      void runUpsert(async () => {
                        await ipc.rulesUpsertEntry({
                          ruleKind: "blockList",
                          ...r,
                          enabled: e.target.checked,
                        });
                      })
                    }
                  />
                  <span>
                    <strong>{r.name}</strong>{" "}
                    <span className="mono" style={{ color: "var(--och-text-secondary)" }}>
                      {r.matcher.host ?? "*"}
                      {r.matcher.path ?? "*"} →{" "}
                      {r.action.kind === "closeConnection"
                        ? "CLOSE"
                        : `${r.action.statusCode} ${r.action.message}`}
                    </span>
                  </span>
                </label>
                <Button size="small" variant="ghost" onClick={() => void handleDelete(r.id)}>
                  {t.common.delete}
                </Button>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (tool === "allowList") {
    const list = ruleSet?.allowList ?? [];
    const activeFiltering = Boolean(ruleSet?.allowListEnabled && list.some((r) => r.enabled));
    return (
      <div data-testid="panel-allow-list">
        <div className={styles.precedenceBanner} data-testid="access-control-precedence">
          <strong>{t.classicTools.precedenceTitle}</strong>
          <span>{t.classicTools.precedenceDesc}</span>
          <span>
            {activeFiltering
              ? t.classicTools.allowListActiveHint(list.filter((r) => r.enabled).length)
              : t.classicTools.allowListInactiveHint}
          </span>
        </div>
        {errorMsg ? <div className={styles.errorBanner}>{errorMsg}</div> : null}

        <div className={styles.infoCard}>
          <strong>{t.classicTools.allowUnmatchedActionLabel}</strong>
          <div className={styles.inlineFieldRow}>
            <select
              className={styles.selectInput}
              value={allowUnmatchedKind}
              onChange={(e) =>
                setAllowUnmatchedKind(
                  e.target.value === "closeConnection" ? "closeConnection" : "rejectStatus",
                )
              }
            >
              <option value="rejectStatus">{t.classicTools.actionRejectStatus}</option>
              <option value="closeConnection">{t.classicTools.actionCloseConn}</option>
            </select>
            {allowUnmatchedKind === "rejectStatus" ? (
              <>
                <Input
                  compact
                  value={allowUnmatchedCode}
                  onChange={(e) => setAllowUnmatchedCode(e.target.value)}
                  style={{ width: 64 }}
                />
                <Input
                  compact
                  value={allowUnmatchedMsg}
                  onChange={(e) => setAllowUnmatchedMsg(e.target.value)}
                  style={{ flex: 1, minWidth: 160 }}
                />
              </>
            ) : null}
            <Button
              size="small"
              onClick={() =>
                void runUpsert(async () => {
                  await ipc.rulesUpsertEntry({
                    ruleKind: "allowListSettings",
                    enabled: ruleSet?.allowListEnabled ?? false,
                    action: buildAction(allowUnmatchedKind, allowUnmatchedCode, allowUnmatchedMsg),
                  });
                }, t.common.save)
              }
            >
              {t.classicTools.saveAllowSettings}
            </Button>
          </div>
        </div>

        <div className={styles.formGrid} style={{ marginBottom: 10 }}>
          <label className={styles.field}>
            <span>{t.rules.ruleName}</span>
            <Input
              compact
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t.rules.ruleNamePlaceholder}
            />
          </label>
          <label className={styles.field}>
            <span>{t.rules.hostPattern}</span>
            <Input compact value={host} onChange={(e) => setHost(e.target.value)} />
          </label>
          <label className={styles.field}>
            <span>{t.rules.pathGlob}</span>
            <Input compact value={pathGlob} onChange={(e) => setPathGlob(e.target.value)} />
          </label>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <Button
              size="small"
              variant="primary"
              onClick={() =>
                void runUpsert(async () => {
                  const rule: AllowListRuleDto = {
                    id: `al-${Date.now()}`,
                    name: name.trim() || `Allow ${host || "*"}`,
                    enabled: true,
                    matcher: emptyMatcher(host, pathGlob),
                  };
                  await ipc.rulesUpsertEntry({ ruleKind: "allowList", ...rule });
                  setName("");
                })
              }
            >
              {t.rules.addRule}
            </Button>
          </div>
        </div>

        <div className={styles.listBox}>
          {list.length === 0 ? (
            <div className={styles.emptyRow}>{t.classicTools.emptyList}</div>
          ) : (
            list.map((r) => (
              <div key={r.id} className={styles.listItem}>
                <label className={styles.toggleLabel}>
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) =>
                      void runUpsert(async () => {
                        await ipc.rulesUpsertEntry({
                          ruleKind: "allowList",
                          ...r,
                          enabled: e.target.checked,
                        });
                      })
                    }
                  />
                  <span>
                    <strong>{r.name}</strong>{" "}
                    <span className="mono" style={{ color: "var(--och-text-secondary)" }}>
                      {r.matcher.host ?? "*"}
                      {r.matcher.path ?? "*"}
                    </span>
                  </span>
                </label>
                <Button size="small" variant="ghost" onClick={() => void handleDelete(r.id)}>
                  {t.common.delete}
                </Button>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (tool === "noCaching") {
    const enabled = ruleSet?.noCaching.enabled ?? false;
    return (
      <div data-testid="panel-no-caching">
        <div className={styles.infoCard}>
          <span>{t.classicTools.noCachingGlobalDesc}</span>
          <label className={styles.toggleLabel}>
            <input
              type="checkbox"
              checked={ncOnlySelected}
              onChange={(e) => setNcOnlySelected(e.target.checked)}
            />
            <span>{t.classicTools.noCachingOnlySelected}</span>
          </label>
        </div>
        {errorMsg ? <div className={styles.errorBanner}>{errorMsg}</div> : null}

        <div className={styles.inlineFieldRow} style={{ marginBottom: 10 }}>
          <Input
            compact
            value={ncHostInput}
            onChange={(e) => setNcHostInput(e.target.value)}
            placeholder={t.classicTools.noCachingHostPlaceholder}
            style={{ flex: 1, minWidth: 180 }}
          />
          <Button
            size="small"
            onClick={() => {
              const trimmed = ncHostInput.trim();
              if (!trimmed) return;
              setNcHosts((prev) => [...prev, { host: trimmed, port: null }]);
              setNcHostInput("");
            }}
          >
            {t.common.add}
          </Button>
          <Button
            size="small"
            variant="primary"
            onClick={() =>
              void runUpsert(async () => {
                await ipc.rulesUpsertEntry({
                  ruleKind: "noCachingSettings",
                  enabled,
                  onlySelectedHosts: ncOnlySelected,
                  selectedHosts: ncHosts,
                });
              }, t.common.save)
            }
          >
            {t.classicTools.saveNoCaching}
          </Button>
        </div>

        <div className={styles.listBox}>
          {ncHosts.length === 0 ? (
            <div className={styles.emptyRow}>{t.classicTools.emptyList}</div>
          ) : (
            ncHosts.map((h, i) => (
              <div key={`${h.host}-${i}`} className={styles.listItem}>
                <span className="mono">
                  {h.host}
                  {h.port ? `:${h.port}` : ""}
                </span>
                <Button
                  size="small"
                  variant="ghost"
                  onClick={() => setNcHosts((prev) => prev.filter((_, idx) => idx !== i))}
                >
                  {t.common.remove}
                </Button>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (tool === "dnsSpoofing") {
    const list = ruleSet?.dnsSpoofing.rules ?? [];
    return (
      <div data-testid="panel-dns-spoofing">
        <div className={styles.infoCard}>
          <span>{t.classicTools.dnsHint}</span>
        </div>
        {errorMsg ? <div className={styles.errorBanner}>{errorMsg}</div> : null}

        <div className={styles.formGrid} style={{ marginBottom: 10 }}>
          <label className={styles.field}>
            <span>{t.classicTools.dnsHostLabel}</span>
            <Input
              compact
              value={dnsHost}
              onChange={(e) => setDnsHost(e.target.value)}
              placeholder="*.api.internal"
            />
          </label>
          <label className={styles.field}>
            <span>{t.classicTools.dnsAddrLabel}</span>
            <Input
              compact
              value={dnsAddr}
              onChange={(e) => setDnsAddr(e.target.value)}
              placeholder="127.0.0.1"
            />
          </label>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <Button
              size="small"
              variant="primary"
              onClick={() =>
                void runUpsert(async () => {
                  const rule: DnsSpoofRuleDto = {
                    id: `dns-${Date.now()}`,
                    enabled: true,
                    host: dnsHost.trim(),
                    address: dnsAddr.trim(),
                  };
                  await ipc.rulesUpsertEntry({ ruleKind: "dnsSpoof", ...rule });
                })
              }
            >
              {t.rules.addRule}
            </Button>
          </div>
        </div>

        <div className={styles.listBox}>
          {list.length === 0 ? (
            <div className={styles.emptyRow}>{t.classicTools.emptyList}</div>
          ) : (
            list.map((r) => (
              <div key={r.id} className={styles.listItem}>
                <label className={styles.toggleLabel}>
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) =>
                      void runUpsert(async () => {
                        await ipc.rulesUpsertEntry({
                          ruleKind: "dnsSpoof",
                          ...r,
                          enabled: e.target.checked,
                        });
                      })
                    }
                  />
                  <span className="mono">
                    {r.host} → <strong>{r.address}</strong>
                  </span>
                </label>
                <Button size="small" variant="ghost" onClick={() => void handleDelete(r.id)}>
                  {t.common.delete}
                </Button>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (tool === "mirror") {
    const rules = ruleSet?.mirror.rules ?? [];
    const pickMirrorDir = async (): Promise<void> => {
      if (!isTauriRuntime()) {
        return;
      }
      const picked = await openFileDialog({ directory: true, multiple: false });
      if (typeof picked === "string") {
        setMirrorDir(picked);
      }
    };
    return (
      <div data-testid="panel-mirror">
        <div className={styles.infoCard}>
          <div className={styles.formGrid}>
            <label className={styles.field}>
              <span>{t.classicTools.mirrorDirLabel}</span>
              <div className={styles.inlineFieldRow}>
                <Input
                  compact
                  value={mirrorDir}
                  onChange={(e) => setMirrorDir(e.target.value)}
                  placeholder="/tmp/opencharles-mirror"
                  style={{ flex: 1 }}
                />
                {isTauriRuntime() ? (
                  <Button size="small" onClick={() => void pickMirrorDir()}>
                    {t.classicTools.mirrorPickDir}
                  </Button>
                ) : null}
              </div>
            </label>
            <label className={styles.field}>
              <span>{t.classicTools.mirrorMaxMbLabel}</span>
              <Input
                compact
                value={mirrorMaxMib}
                onChange={(e) => setMirrorMaxMib(e.target.value)}
                placeholder="32"
              />
            </label>
          </div>
          <span>{t.classicTools.mirrorMaxMbHint}</span>
          <div className={styles.rowBetween}>
            <label className={styles.toggleLabel}>
              <input
                type="checkbox"
                checked={mirrorOnlySelected}
                onChange={(e) => setMirrorOnlySelected(e.target.checked)}
              />
              <span>{t.classicTools.mirrorOnlySelected}</span>
            </label>
            <Button
              size="small"
              variant="primary"
              onClick={() =>
                void runUpsert(async () => {
                  const mib = Math.max(
                    1,
                    Math.min(HARD_MAX_MIRROR_MIB, Number(mirrorMaxMib) || DEFAULT_MIRROR_MAX_MIB),
                  );
                  await ipc.rulesUpsertEntry({
                    ruleKind: "mirrorSettings",
                    enabled: ruleSet?.mirror.enabled ?? false,
                    outputDir: mirrorDir.trim() || null,
                    onlySelectedLocations: mirrorOnlySelected,
                    rules,
                    maxFileBytes: mib * 1024 * 1024,
                  });
                }, t.common.save)
              }
            >
              {t.classicTools.mirrorSaveSettings}
            </Button>
          </div>
        </div>
        {errorMsg ? <div className={styles.errorBanner}>{errorMsg}</div> : null}

        <div className={styles.formGrid} style={{ marginBottom: 10 }}>
          <label className={styles.field}>
            <span>{t.rules.ruleName}</span>
            <Input
              compact
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t.classicTools.mirrorAddRuleTitle}
            />
          </label>
          <label className={styles.field}>
            <span>{t.rules.hostPattern}</span>
            <Input compact value={host} onChange={(e) => setHost(e.target.value)} />
          </label>
          <label className={styles.field}>
            <span>{t.rules.pathGlob}</span>
            <Input compact value={pathGlob} onChange={(e) => setPathGlob(e.target.value)} />
          </label>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <Button
              size="small"
              onClick={() =>
                void runUpsert(async () => {
                  const rule: MirrorRuleDto = {
                    id: `mr-dir-${Date.now()}`,
                    name: name.trim() || `Mirror ${host || "*"}`,
                    enabled: true,
                    matcher: emptyMatcher(host, pathGlob),
                  };
                  await ipc.rulesUpsertEntry({ ruleKind: "mirror", ...rule });
                  setName("");
                })
              }
            >
              {t.rules.addRule}
            </Button>
          </div>
        </div>

        <div className={styles.listBox}>
          {rules.length === 0 ? (
            <div className={styles.emptyRow}>{t.classicTools.emptyList}</div>
          ) : (
            rules.map((r) => (
              <div key={r.id} className={styles.listItem}>
                <label className={styles.toggleLabel}>
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) =>
                      void runUpsert(async () => {
                        await ipc.rulesUpsertEntry({
                          ruleKind: "mirror",
                          ...r,
                          enabled: e.target.checked,
                        });
                      })
                    }
                  />
                  <span>
                    <strong>{r.name}</strong>{" "}
                    <span className="mono" style={{ color: "var(--och-text-secondary)" }}>
                      {r.matcher.host ?? "*"}
                      {r.matcher.path ?? "*"}
                    </span>
                  </span>
                </label>
                <Button size="small" variant="ghost" onClick={() => void handleDelete(r.id)}>
                  {t.common.delete}
                </Button>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (tool === "reverseProxies") {
    const list = ruleSet?.reverseProxies ?? [];
    const statusMap = new Map(rpStatuses.map((s) => [s.id, s]));
    return (
      <div data-testid="panel-reverse-proxies">
        <div className={styles.rowBetween} style={{ marginBottom: 8 }}>
          <span style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
            {t.classicTools.rpRemoteHost} → {t.classicTools.rpLocalPort}
          </span>
          <Button size="small" onClick={() => void refreshRpStatuses()}>
            {t.classicTools.rpRefreshStatus}
          </Button>
        </div>
        {errorMsg ? <div className={styles.errorBanner}>{errorMsg}</div> : null}

        <div className={styles.formGrid} style={{ marginBottom: 10 }}>
          <label className={styles.field}>
            <span>{t.rules.ruleName}</span>
            <Input
              compact
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Local API Gateway"
            />
          </label>
          <label className={styles.field}>
            <span>{t.classicTools.rpLocalPort}</span>
            <Input
              compact
              value={rpLocalPort}
              onChange={(e) => setRpLocalPort(e.target.value)}
              placeholder="18080"
            />
          </label>
          <label className={styles.field}>
            <span>{t.classicTools.rpRemoteScheme}</span>
            <select
              className={styles.selectInput}
              value={rpScheme}
              onChange={(e) => setRpScheme(e.target.value)}
            >
              <option value="http">http</option>
              <option value="https">https</option>
            </select>
          </label>
          <label className={styles.field}>
            <span>{t.classicTools.rpRemoteHost}</span>
            <Input
              compact
              value={rpRemoteHost}
              onChange={(e) => setRpRemoteHost(e.target.value)}
              placeholder="127.0.0.1"
            />
          </label>
          <label className={styles.field}>
            <span>{t.classicTools.rpRemotePort}</span>
            <Input
              compact
              value={rpRemotePort}
              onChange={(e) => setRpRemotePort(e.target.value)}
              placeholder="8080"
            />
          </label>
          <div
            style={{
              display: "flex",
              alignItems: "flex-end",
              justifyContent: "space-between",
              gap: 8,
            }}
          >
            <label className={styles.toggleLabel}>
              <input
                type="checkbox"
                checked={rpPreserveHost}
                onChange={(e) => setRpPreserveHost(e.target.checked)}
              />
              <span>{t.classicTools.rpPreserveHost}</span>
            </label>
            <Button
              size="small"
              variant="primary"
              onClick={() =>
                void runUpsert(async () => {
                  const rule: ReverseProxyRuleDto = {
                    id: `rp-${Date.now()}`,
                    name: name.trim() || `RP :${rpLocalPort}`,
                    enabled: true,
                    localPort: Math.max(0, Math.min(65535, Number(rpLocalPort) || 0)),
                    remoteScheme: rpScheme,
                    remoteHost: rpRemoteHost.trim(),
                    remotePort: Math.max(1, Math.min(65535, Number(rpRemotePort) || 80)),
                    preserveHost: rpPreserveHost,
                  };
                  await ipc.rulesUpsertEntry({ ruleKind: "reverseProxy", ...rule });
                  setName("");
                  await refreshRpStatuses();
                })
              }
            >
              {t.rules.addRule}
            </Button>
          </div>
        </div>

        <div className={styles.listBox}>
          {list.length === 0 ? (
            <div className={styles.emptyRow}>{t.classicTools.emptyList}</div>
          ) : (
            list.map((r) => {
              const st = statusMap.get(r.id);
              return (
                <div key={r.id} className={styles.listItem}>
                  <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                    <label className={styles.toggleLabel}>
                      <input
                        type="checkbox"
                        checked={r.enabled}
                        onChange={(e) =>
                          void runUpsert(async () => {
                            await ipc.rulesUpsertEntry({
                              ruleKind: "reverseProxy",
                              ...r,
                              enabled: e.target.checked,
                            });
                            await refreshRpStatuses();
                          })
                        }
                      />
                      <span>
                        <strong>{r.name}</strong>{" "}
                        <span className="mono" style={{ color: "var(--och-text-secondary)" }}>
                          :{r.localPort} → {r.remoteScheme}://{r.remoteHost}:{r.remotePort}
                        </span>
                      </span>
                    </label>
                    <div style={{ paddingLeft: 22 }}>
                      {st?.error ? (
                        <span className={styles.statusErr} data-testid="rp-bind-error">
                          {t.classicTools.rpBindError(st.error)}
                        </span>
                      ) : st?.boundAddr ? (
                        <span className={styles.statusBound} data-testid="rp-bound-addr">
                          {t.classicTools.rpLiveBound(st.boundAddr)}
                        </span>
                      ) : (
                        <span className={styles.statusOff}>{t.classicTools.rpStopped}</span>
                      )}
                    </div>
                  </div>
                  <Button size="small" variant="ghost" onClick={() => void handleDelete(r.id)}>
                    {t.common.delete}
                  </Button>
                </div>
              );
            })
          )}
        </div>
      </div>
    );
  }

  // Client Certificates (mTLS)
  const certs = ruleSet?.clientCertificates ?? [];
  const p12Detected = isPkcs12Path(certPath) || isPkcs12Path(keyPath);
  const pkcs12Cmds = buildPkcs12Commands(isPkcs12Path(certPath) ? certPath : keyPath);

  const pickPemFile = async (setter: (p: string) => void): Promise<void> => {
    if (!isTauriRuntime()) {
      return;
    }
    const picked = await openFileDialog({
      multiple: false,
      filters: [{ name: "Certificates", extensions: ["pem", "crt", "key", "p12", "pfx"] }],
    });
    if (typeof picked === "string") {
      setter(picked);
      if (isPkcs12Path(picked)) {
        setShowP12Guide(true);
      }
    }
  };

  return (
    <div data-testid="panel-client-certs">
      <div className={styles.infoCard}>
        <span>{t.classicTools.certKeyWriteOnlyHint}</span>
        <div className={styles.inlineFieldRow}>
          <Button
            size="small"
            onClick={() => setShowP12Guide((prev) => !prev)}
            data-testid="toggle-pkcs12-guide-btn"
          >
            {t.classicTools.certP12GuideToggle}
          </Button>
        </div>
      </div>

      {p12Detected || showP12Guide ? (
        <div className={styles.warnBanner} data-testid="pkcs12-conversion-guide">
          <strong>{t.classicTools.certP12WarningTitle}</strong>
          <span>{t.classicTools.certP12GuideDesc}</span>
          <pre className={styles.codeBlock}>{pkcs12Cmds}</pre>
          <div>
            <Button
              size="small"
              onClick={() => {
                void copyText(pkcs12Cmds).then(() => showToast(t.toasts.copied("openssl pkcs12")));
              }}
              data-testid="copy-pkcs12-cmd-btn"
            >
              {t.classicTools.certP12CopyCmds}
            </Button>
          </div>
        </div>
      ) : null}

      {errorMsg ? <div className={styles.errorBanner}>{errorMsg}</div> : null}

      <div className={styles.formGrid} style={{ marginBottom: 10 }}>
        <label className={styles.field}>
          <span>{t.rules.ruleName}</span>
          <Input
            compact
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Internal mTLS Service"
          />
        </label>
        <label className={styles.field}>
          <span>{t.classicTools.certHostLabel}</span>
          <Input
            compact
            value={certHost}
            onChange={(e) => setCertHost(e.target.value)}
            placeholder="mtls.internal"
          />
        </label>
        <label className={styles.field}>
          <span>{t.classicTools.certPortLabel}</span>
          <Input
            compact
            value={certPort}
            onChange={(e) => setCertPort(e.target.value)}
            placeholder="443"
          />
        </label>
        <label className={styles.field}>
          <span>{t.classicTools.certPathLabel}</span>
          <div className={styles.inlineFieldRow}>
            <Input
              compact
              value={certPath}
              onChange={(e) => {
                setCertPath(e.target.value);
                if (isPkcs12Path(e.target.value)) setShowP12Guide(true);
              }}
              placeholder="/path/to/client-cert.pem"
              style={{ flex: 1 }}
              data-testid="mtls-cert-path-input"
            />
            {isTauriRuntime() ? (
              <Button size="small" onClick={() => void pickPemFile(setCertPath)}>
                {t.classicTools.certPickFile}
              </Button>
            ) : null}
          </div>
        </label>
        <label className={styles.field}>
          <span>{t.classicTools.certKeyPathLabel}</span>
          <div className={styles.inlineFieldRow}>
            <Input
              compact
              value={keyPath}
              onChange={(e) => {
                setKeyPath(e.target.value);
                if (isPkcs12Path(e.target.value)) setShowP12Guide(true);
              }}
              placeholder="/path/to/client-key.pem"
              style={{ flex: 1 }}
            />
            {isTauriRuntime() ? (
              <Button size="small" onClick={() => void pickPemFile(setKeyPath)}>
                {t.classicTools.certPickFile}
              </Button>
            ) : null}
          </div>
        </label>
        <label className={clsxFieldFull()}>
          <span>{t.classicTools.certInlinePemLabel}</span>
          <textarea
            className={styles.textareaInput}
            value={certPem}
            onChange={(e) => setCertPem(e.target.value)}
            placeholder="-----BEGIN CERTIFICATE-----"
          />
        </label>
        <label className={clsxFieldFull()}>
          <span>
            {t.classicTools.certKeyPemLabel}{" "}
            {certEditId ? `(${t.classicTools.certEditPreserveKeyNote})` : ""}
          </span>
          <textarea
            className={styles.textareaInput}
            value={keyPem}
            onChange={(e) => setKeyPem(e.target.value)}
            placeholder="-----BEGIN PRIVATE KEY-----"
            data-testid="mtls-key-pem-input"
          />
        </label>
        <div className={styles.inlineFieldRow}>
          <Button
            size="small"
            variant="primary"
            onClick={() =>
              void runUpsert(async () => {
                const rule: ClientCertRuleDto = {
                  id: certEditId ?? `cc-${Date.now()}`,
                  name: name.trim() || `mTLS ${certHost}`,
                  enabled: true,
                  host: certHost.trim(),
                  port: certPort.trim() ? Number(certPort) || null : null,
                  certPath: certPath.trim() || null,
                  keyPath: keyPath.trim() || null,
                  certPem: certPem.trim() || null,
                  keyPem: keyPem.trim() || null,
                  hasKeyPem: false,
                };
                await ipc.rulesUpsertEntry({ ruleKind: "clientCert", ...rule });
                setCertEditId(null);
                setName("");
                setCertPem("");
                setKeyPem("");
              }, t.common.save)
            }
          >
            {t.classicTools.certAddBtn}
          </Button>
          {certEditId ? (
            <Button
              size="small"
              onClick={() => {
                setCertEditId(null);
                setName("");
                setCertPath("");
                setKeyPath("");
                setCertPem("");
                setKeyPem("");
              }}
            >
              {t.common.cancel}
            </Button>
          ) : null}
        </div>
      </div>

      <div className={styles.listBox}>
        {certs.length === 0 ? (
          <div className={styles.emptyRow}>{t.classicTools.emptyList}</div>
        ) : (
          certs.map((c) => (
            <div key={c.id} className={styles.listItem}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <label className={styles.toggleLabel}>
                  <input
                    type="checkbox"
                    checked={c.enabled}
                    onChange={(e) =>
                      void runUpsert(async () => {
                        await ipc.rulesUpsertEntry({
                          ruleKind: "clientCert",
                          ...c,
                          keyPem: null,
                          enabled: e.target.checked,
                        });
                      })
                    }
                  />
                  <span>
                    <strong>{c.name}</strong>{" "}
                    <span className="mono" style={{ color: "var(--och-text-secondary)" }}>
                      {c.host}
                      {c.port ? `:${c.port}` : ""}
                    </span>
                  </span>
                </label>
                {c.hasKeyPem || c.keyPath ? (
                  <Chip tone="ok" data-testid="mtls-key-masked-badge">
                    {t.classicTools.certKeyStoredBadge}
                  </Chip>
                ) : null}
              </div>
              <div className={styles.actionsInline}>
                <Button
                  size="small"
                  variant="ghost"
                  onClick={() => {
                    setCertEditId(c.id);
                    setName(c.name);
                    setCertHost(c.host);
                    setCertPort(c.port ? String(c.port) : "");
                    setCertPath(c.certPath ?? "");
                    setKeyPath(c.keyPath ?? "");
                    setCertPem(c.certPem ?? "");
                    setKeyPem("");
                  }}
                >
                  Edit
                </Button>
                <Button size="small" variant="ghost" onClick={() => void handleDelete(c.id)}>
                  {t.common.delete}
                </Button>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};

function clsxFieldFull(): string {
  return `${styles.field} ${styles.fullSpan}`;
}
