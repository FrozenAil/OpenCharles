import { open as openFileDialog, save as saveFileDialog } from "@tauri-apps/plugin-dialog";
import clsx from "clsx";
import React, { Suspense, useState } from "react";
import type {
  BreakpointRuleDto,
  MapLocalRuleDto,
  MapRemoteRuleDto,
  RewriteRuleDto,
  RuleImportReportDto,
  RuleTestResultDto,
  RuleToolKindDto,
} from "../../bindings";
import { isTauriRuntime } from "../../platform/blobUrl";
import { ipc } from "../../platform/ipc";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Drawer } from "../../ui/Drawer";
import { Input } from "../../ui/Input";
import styles from "./rules.module.css";

const LazyScriptEditorPanel = React.lazy(() =>
  import("./ScriptEditorPanel").then((m) => ({ default: m.ScriptEditorPanel })),
);
const LazyClassicToolsPanel = React.lazy(() =>
  import("./ClassicToolsPanel").then((m) => ({ default: m.ClassicToolsPanel })),
);

const CLASSIC_TOOL_KINDS = new Set<RuleToolKindDto>([
  "blockList",
  "allowList",
  "noCaching",
  "dnsSpoofing",
  "mirror",
  "reverseProxies",
  "clientCertificates",
]);

function emptyMatcher() {
  return {
    scheme: null,
    host: "",
    port: null,
    method: null,
    path: "*",
    pathIsRegex: false,
    query: null,
    header: null,
    bodyContains: null,
    bodyRegex: null,
  };
}

export const RulesDrawer: React.FC = () => {
  const { t } = useI18n();
  const activeModal = useSessionStore((s) => s.activeModal);
  const rulesInitialTab = useSessionStore((s) => s.rulesInitialTab);
  const ruleSet = useSessionStore((s) => s.ruleSet);
  const closeModal = useSessionStore((s) => s.closeModal);
  const openModal = useSessionStore((s) => s.openModal);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);
  const showToast = useSessionStore((s) => s.showToast);

  const open = activeModal === "rules";
  const [overrideTab, setOverrideTab] = useState<{
    base: RuleToolKindDto;
    value: RuleToolKindDto;
  } | null>(null);
  const tool: RuleToolKindDto =
    overrideTab && overrideTab.base === rulesInitialTab ? overrideTab.value : rulesInitialTab;
  const setTool = (next: RuleToolKindDto): void => {
    setOverrideTab({ base: rulesInitialTab, value: next });
  };
  const [importReport, setImportReport] = useState<RuleImportReportDto | null>(null);

  const [newName, setNewName] = useState("");
  const [newHost, setNewHost] = useState("api.example.com");
  const [newPath, setNewPath] = useState("/v1/*");
  const [newTarget, setNewTarget] = useState("");
  const [newStatus, setNewStatus] = useState("200");
  const [newHeaderName, setNewHeaderName] = useState("X-OpenCharles-Rewrite");
  const [newHeaderVal, setNewHeaderVal] = useState("1");
  const [bpReq, setBpReq] = useState(true);
  const [bpRes, setBpRes] = useState(false);

  const [testMethod, setTestMethod] = useState("GET");
  const [testUrl, setTestUrl] = useState("https://order-svc.local:8080/v1/orders");
  const [testResult, setTestResult] = useState<RuleTestResultDto | null>(null);

  const toggleTool = async (kind: RuleToolKindDto, enabled: boolean): Promise<void> => {
    await ipc.rulesSetToolEnabled(kind, enabled);
    await refreshHostMetadata();
  };

  const addRule = async (): Promise<void> => {
    const id = `${tool}-${Date.now()}`;
    const name = newName.trim() || `${tool} rule`;
    if (tool === "mapLocal") {
      const rule: MapLocalRuleDto = {
        id,
        name,
        enabled: true,
        matcher: { ...emptyMatcher(), host: newHost.trim() || null, path: newPath.trim() || null },
        localPath: newTarget.trim() || null,
        inlineBody: newTarget.trim() ? null : '{"mock":true}',
        status: Number(newStatus) || 200,
        contentType: "application/json",
        headers: [],
      };
      await ipc.rulesUpsertMapLocal(rule);
    } else if (tool === "mapRemote") {
      const rule: MapRemoteRuleDto = {
        id,
        name,
        enabled: true,
        matcher: { ...emptyMatcher(), host: newHost.trim() || null, path: newPath.trim() || null },
        destScheme: "http",
        destHost: newTarget.trim() || "127.0.0.1",
        destPort: Number(newStatus) || 8080,
        destPath: newPath.trim() || null,
        destQuery: null,
        preserveHost: false,
        preserveHeaderCase: true,
      };
      await ipc.rulesUpsertMapRemote(rule);
    } else if (tool === "breakpoints") {
      const rule: BreakpointRuleDto = {
        id,
        name,
        enabled: true,
        matcher: { ...emptyMatcher(), host: newHost.trim() || null, path: newPath.trim() || null },
        interceptRequest: bpReq,
        interceptResponse: bpRes,
        timeoutSecs: 30,
        onTimeout: "autoContinue",
      };
      await ipc.rulesUpsertBreakpoint(rule);
    } else {
      const rule: RewriteRuleDto = {
        id,
        name,
        enabled: true,
        matcher: { ...emptyMatcher(), host: newHost.trim() || null, path: newPath.trim() || null },
        actions: [
          {
            phase: "request",
            enabled: true,
            action: {
              kind: "addHeader",
              name: newHeaderName.trim() || "X-OCH-Rule",
              value: newHeaderVal,
            },
          },
        ],
      };
      await ipc.rulesUpsertRewrite(rule);
    }
    setNewName("");
    await refreshHostMetadata();
    showToast(`Added rule "${name}"`);
  };

  const deleteRule = async (kind: RuleToolKindDto, ruleId: string): Promise<void> => {
    await ipc.rulesDelete(kind, ruleId);
    await refreshHostMetadata();
  };

  const moveRule = async (
    kind: RuleToolKindDto,
    ids: string[],
    from: number,
    delta: number,
  ): Promise<void> => {
    const to = from + delta;
    if (to < 0 || to >= ids.length) {
      return;
    }
    const copy = [...ids];
    const [item] = copy.splice(from, 1);
    if (!item) {
      return;
    }
    copy.splice(to, 0, item);
    await ipc.rulesReorder(kind, copy);
    await refreshHostMetadata();
  };

  const handleImportCharles = async (): Promise<void> => {
    if (isTauriRuntime()) {
      const picked = await openFileDialog({
        multiple: false,
        filters: [{ name: "Charles XML", extensions: ["xml"] }],
      });
      if (typeof picked !== "string") {
        return;
      }
      const report = await ipc.rulesImportCharlesXml(picked);
      setImportReport(report);
    } else {
      const report = await ipc.rulesImportCharlesXml("");
      setImportReport(report);
    }
    await refreshHostMetadata();
    showToast("Charles XML import completed");
  };

  const handleExportJson = async (): Promise<void> => {
    if (isTauriRuntime()) {
      const dest = await saveFileDialog({
        defaultPath: "opencharles-rules.json",
        filters: [{ name: "JSON", extensions: ["json"] }],
      });
      if (typeof dest !== "string") {
        return;
      }
      await ipc.rulesExportJson(dest);
      showToast("Rules exported to JSON");
    } else {
      showToast("Export JSON requires the desktop runtime");
    }
  };

  const runTest = async (): Promise<void> => {
    const result = await ipc.rulesTestMatch(testMethod, testUrl, []);
    setTestResult(result);
  };

  const mlRules = ruleSet?.mapLocal ?? [];
  const mrRules = ruleSet?.mapRemote ?? [];
  const rwRules = ruleSet?.rewrite ?? [];
  const bpRules = ruleSet?.breakpoints ?? [];
  const scRules = ruleSet?.scripts ?? [];
  const blRules = ruleSet?.blockList ?? [];
  const alRules = ruleSet?.allowList ?? [];
  const dnsRules = ruleSet?.dnsSpoofing.rules ?? [];
  const mirrorRules = ruleSet?.mirror.rules ?? [];
  const rpRules = ruleSet?.reverseProxies ?? [];
  const ccRules = ruleSet?.clientCertificates ?? [];
  const isClassicTool = CLASSIC_TOOL_KINDS.has(tool);
  const activeToolEnabled =
    tool === "mapLocal"
      ? (ruleSet?.mapLocalEnabled ?? true)
      : tool === "mapRemote"
        ? (ruleSet?.mapRemoteEnabled ?? true)
        : tool === "breakpoints"
          ? (ruleSet?.breakpointsEnabled ?? false)
          : tool === "scripts"
            ? (ruleSet?.scriptsEnabled ?? true)
            : tool === "blockList"
              ? (ruleSet?.blockListEnabled ?? true)
              : tool === "allowList"
                ? (ruleSet?.allowListEnabled ?? false)
                : tool === "noCaching"
                  ? (ruleSet?.noCaching.enabled ?? false)
                  : tool === "dnsSpoofing"
                    ? (ruleSet?.dnsSpoofing.enabled ?? true)
                    : tool === "mirror"
                      ? (ruleSet?.mirror.enabled ?? false)
                      : tool === "reverseProxies"
                        ? (ruleSet?.reverseProxiesEnabled ?? true)
                        : tool === "clientCertificates"
                          ? (ruleSet?.clientCertificatesEnabled ?? true)
                          : (ruleSet?.rewriteEnabled ?? true);

  const activeToolLabel =
    tool === "mapLocal"
      ? t.rules.toolMapLocal
      : tool === "mapRemote"
        ? t.rules.toolMapRemote
        : tool === "breakpoints"
          ? t.rules.toolBreakpoints
          : tool === "scripts"
            ? t.rules.toolScripts
            : tool === "blockList"
              ? t.rules.toolBlockList
              : tool === "allowList"
                ? t.rules.toolAllowList
                : tool === "noCaching"
                  ? t.rules.toolNoCaching
                  : tool === "dnsSpoofing"
                    ? t.rules.toolDnsSpoofing
                    : tool === "mirror"
                      ? t.rules.toolMirror
                      : tool === "reverseProxies"
                        ? t.rules.toolReverseProxies
                        : tool === "clientCertificates"
                          ? t.rules.toolClientCerts
                          : t.rules.toolRewrite;

  return (
    <Drawer
      open={open}
      title={t.rules.title}
      width={940}
      onClose={closeModal}
      footer={
        <>
          <Button
            size="small"
            onClick={() => void handleImportCharles()}
            data-testid="import-charles-xml-btn"
          >
            {t.rules.importCharlesXml}
          </Button>
          <Button size="small" onClick={() => void handleExportJson()}>
            {t.rules.exportRules}
          </Button>
          <Button size="small" variant="primary" onClick={closeModal}>
            {t.common.close}
          </Button>
        </>
      }
    >
      {importReport ? (
        <div
          className={styles.reportBanner}
          style={{ marginBottom: 10 }}
          data-testid="charles-import-report"
        >
          <div className={styles.rowBetween}>
            <strong>{t.rules.importReportTitle}</strong>
            <Button size="small" variant="ghost" onClick={() => setImportReport(null)}>
              {t.common.dismiss}
            </Button>
          </div>
          <div className={styles.reportGrid}>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountSsl}</span>
              <span className="tabular">+{importReport.sslIncludesImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountMapLocal}</span>
              <span className="tabular">+{importReport.mapLocalImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountMapRemote}</span>
              <span className="tabular">+{importReport.mapRemoteImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountRewrite}</span>
              <span className="tabular">+{importReport.rewriteSetsImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountBreakpoints}</span>
              <span className="tabular">+{importReport.breakpointsImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountThrottle}</span>
              <span className="tabular">+{importReport.throttleHostsImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountBlockList}</span>
              <span className="tabular">+{importReport.blockListImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountAllowList}</span>
              <span className="tabular">+{importReport.allowListImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountDnsSpoofing}</span>
              <span className="tabular">+{importReport.dnsSpoofingImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountNoCaching}</span>
              <span className="tabular">+{importReport.noCachingImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountMirror}</span>
              <span className="tabular">+{importReport.mirrorImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountReverseProxies}</span>
              <span className="tabular">+{importReport.reverseProxiesImported}</span>
            </div>
            <div className={styles.reportStat}>
              <span>{t.rules.importCountClientCerts}</span>
              <span className="tabular">+{importReport.clientCertsImported}</span>
            </div>
          </div>
          {importReport.warnings.length > 0 ? (
            <div style={{ marginTop: 6 }}>
              <strong>{t.rules.importWarningsTitle(importReport.warnings.length)}</strong>
              <ul className={styles.reportWarnings}>
                {importReport.warnings.map((w, idx) => (
                  <li key={idx}>{w}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : null}

      <div className={styles.splitShell}>
        <div className={styles.rail}>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "mapLocal" && styles.railBtnActive)}
            onClick={() => setTool("mapLocal")}
          >
            <span>{t.rules.tabMapLocal}</span>
            <span className="tabular">{mlRules.length}</span>
          </button>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "mapRemote" && styles.railBtnActive)}
            onClick={() => setTool("mapRemote")}
          >
            <span>{t.rules.tabMapRemote}</span>
            <span className="tabular">{mrRules.length}</span>
          </button>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "rewrite" && styles.railBtnActive)}
            onClick={() => setTool("rewrite")}
          >
            <span>{t.rules.tabRewrite}</span>
            <span className="tabular">{rwRules.length}</span>
          </button>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "breakpoints" && styles.railBtnActive)}
            onClick={() => setTool("breakpoints")}
            data-testid="rules-tab-breakpoints"
          >
            <span>{t.rules.tabBreakpoints}</span>
            <span className="tabular">{bpRules.length}</span>
          </button>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "scripts" && styles.railBtnActive)}
            onClick={() => setTool("scripts")}
            data-testid="rules-tab-scripts"
          >
            <span>{t.rules.tabScripts}</span>
            <span className="tabular">{scRules.length}</span>
          </button>
          <div className={styles.railSectionLabel}>Charles Tools</div>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "blockList" && styles.railBtnActive)}
            onClick={() => setTool("blockList")}
            data-testid="rules-tab-blockList"
          >
            <span>{t.rules.tabBlockList}</span>
            <span className="tabular">{blRules.length}</span>
          </button>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "allowList" && styles.railBtnActive)}
            onClick={() => setTool("allowList")}
            data-testid="rules-tab-allowList"
          >
            <span>{t.rules.tabAllowList}</span>
            <span className="tabular">{alRules.length}</span>
          </button>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "noCaching" && styles.railBtnActive)}
            onClick={() => setTool("noCaching")}
            data-testid="rules-tab-noCaching"
          >
            <span>{t.rules.tabNoCaching}</span>
            <span className="tabular">
              {ruleSet?.noCaching.enabled ? t.common.on : t.common.off}
            </span>
          </button>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "dnsSpoofing" && styles.railBtnActive)}
            onClick={() => setTool("dnsSpoofing")}
            data-testid="rules-tab-dnsSpoofing"
          >
            <span>{t.rules.tabDnsSpoofing}</span>
            <span className="tabular">{dnsRules.length}</span>
          </button>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "mirror" && styles.railBtnActive)}
            onClick={() => setTool("mirror")}
            data-testid="rules-tab-mirror"
          >
            <span>{t.rules.tabMirror}</span>
            <span className="tabular">{mirrorRules.length}</span>
          </button>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "reverseProxies" && styles.railBtnActive)}
            onClick={() => setTool("reverseProxies")}
            data-testid="rules-tab-reverseProxies"
          >
            <span>{t.rules.tabReverseProxies}</span>
            <span className="tabular">{rpRules.length}</span>
          </button>
          <button
            type="button"
            className={clsx(styles.railBtn, tool === "clientCertificates" && styles.railBtnActive)}
            onClick={() => setTool("clientCertificates")}
            data-testid="rules-tab-clientCertificates"
          >
            <span>{t.rules.tabClientCerts}</span>
            <span className="tabular">{ccRules.length}</span>
          </button>
          <button type="button" className={styles.railBtn} onClick={() => openModal("throttle")}>
            <span>{t.rules.tabThrottle}</span>
            <span className="tabular">
              {ruleSet?.throttle.enabled ? t.common.on : t.common.off}
            </span>
          </button>
        </div>

        <div>
          <div className={styles.rowBetween} style={{ marginBottom: 10 }}>
            <label className={styles.toggleLabel}>
              <input
                type="checkbox"
                checked={activeToolEnabled}
                onChange={(e) => void toggleTool(tool, e.target.checked)}
              />
              <span>{t.rules.enablePrefix(activeToolLabel)}</span>
            </label>
          </div>

          {tool === "scripts" ? (
            <Suspense fallback={<div className={styles.testerBox}>{t.rules.loadingEditor}</div>}>
              <LazyScriptEditorPanel />
            </Suspense>
          ) : isClassicTool ? (
            <Suspense fallback={<div className={styles.testerBox}>{t.common.loading}</div>}>
              <LazyClassicToolsPanel tool={tool} />
            </Suspense>
          ) : (
            <>
              <div className={styles.formGrid} style={{ marginBottom: 10 }}>
                <label className={styles.field}>
                  <span>{t.rules.ruleName}</span>
                  <Input
                    compact
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    placeholder={t.rules.ruleNamePlaceholder}
                  />
                </label>
                <label className={styles.field}>
                  <span>{t.rules.hostPattern}</span>
                  <Input
                    compact
                    value={newHost}
                    onChange={(e) => setNewHost(e.target.value)}
                    placeholder="*.example.com"
                  />
                </label>
                <label className={styles.field}>
                  <span>{t.rules.pathGlob}</span>
                  <Input
                    compact
                    value={newPath}
                    onChange={(e) => setNewPath(e.target.value)}
                    placeholder="/v1/*"
                  />
                </label>
                {tool === "mapLocal" ? (
                  <label className={styles.field}>
                    <span>{t.rules.localFilePath}</span>
                    <Input
                      compact
                      value={newTarget}
                      onChange={(e) => setNewTarget(e.target.value)}
                      placeholder="/mocks/data.json"
                    />
                  </label>
                ) : tool === "mapRemote" ? (
                  <label className={styles.field}>
                    <span>{t.rules.destHost}</span>
                    <Input
                      compact
                      value={newTarget}
                      onChange={(e) => setNewTarget(e.target.value)}
                      placeholder="127.0.0.1"
                    />
                  </label>
                ) : tool === "breakpoints" ? (
                  <div
                    style={{
                      display: "flex",
                      gap: 10,
                      alignItems: "flex-end",
                      fontSize: "var(--och-fs-xs)",
                    }}
                  >
                    <label className={styles.toggleLabel}>
                      <input
                        type="checkbox"
                        checked={bpReq}
                        onChange={(e) => setBpReq(e.target.checked)}
                      />
                      <span>{t.rules.phaseRequest}</span>
                    </label>
                    <label className={styles.toggleLabel}>
                      <input
                        type="checkbox"
                        checked={bpRes}
                        onChange={(e) => setBpRes(e.target.checked)}
                      />
                      <span>{t.rules.phaseResponse}</span>
                    </label>
                  </div>
                ) : (
                  <label className={styles.field}>
                    <span>{t.rules.headerName}</span>
                    <Input
                      compact
                      value={newHeaderName}
                      onChange={(e) => setNewHeaderName(e.target.value)}
                    />
                  </label>
                )}
                {tool === "rewrite" ? (
                  <label className={styles.field}>
                    <span>{t.rules.headerValue}</span>
                    <Input
                      compact
                      value={newHeaderVal}
                      onChange={(e) => setNewHeaderVal(e.target.value)}
                    />
                  </label>
                ) : tool === "breakpoints" ? (
                  <div
                    style={{
                      fontSize: "var(--och-fs-xs)",
                      color: "var(--och-text-secondary)",
                      alignSelf: "flex-end",
                    }}
                  >
                    {t.rules.bpTimeoutHint}
                  </div>
                ) : (
                  <label className={styles.field}>
                    <span>{tool === "mapLocal" ? t.rules.httpStatus : t.rules.destPort}</span>
                    <Input
                      compact
                      value={newStatus}
                      onChange={(e) => setNewStatus(e.target.value)}
                    />
                  </label>
                )}
                <div style={{ display: "flex", alignItems: "flex-end" }}>
                  <Button size="small" variant="primary" onClick={() => void addRule()}>
                    {t.rules.addRule}
                  </Button>
                </div>
              </div>

              <div className={styles.listBox}>
                {tool === "mapLocal"
                  ? mlRules.map((r, i) => (
                      <div key={r.id} className={styles.listItem}>
                        <div>
                          <strong>{r.name}</strong>{" "}
                          <span className="mono" style={{ color: "var(--och-text-secondary)" }}>
                            {r.matcher.host ?? "*"}
                            {r.matcher.path ?? "*"} → {r.localPath ?? "inline"} ({r.status})
                          </span>
                        </div>
                        <div className={styles.actionsInline}>
                          <Button
                            size="small"
                            variant="ghost"
                            onClick={() =>
                              void moveRule(
                                "mapLocal",
                                mlRules.map((x) => x.id),
                                i,
                                -1,
                              )
                            }
                          >
                            ↑
                          </Button>
                          <Button
                            size="small"
                            variant="ghost"
                            onClick={() =>
                              void moveRule(
                                "mapLocal",
                                mlRules.map((x) => x.id),
                                i,
                                1,
                              )
                            }
                          >
                            ↓
                          </Button>
                          <Button
                            size="small"
                            variant="ghost"
                            onClick={() => void deleteRule("mapLocal", r.id)}
                          >
                            {t.common.delete}
                          </Button>
                        </div>
                      </div>
                    ))
                  : tool === "mapRemote"
                    ? mrRules.map((r, i) => (
                        <div key={r.id} className={styles.listItem}>
                          <div>
                            <strong>{r.name}</strong>{" "}
                            <span className="mono" style={{ color: "var(--och-text-secondary)" }}>
                              {r.matcher.host ?? "*"} → {r.destHost}:{r.destPort}
                            </span>
                          </div>
                          <div className={styles.actionsInline}>
                            <Button
                              size="small"
                              variant="ghost"
                              onClick={() =>
                                void moveRule(
                                  "mapRemote",
                                  mrRules.map((x) => x.id),
                                  i,
                                  -1,
                                )
                              }
                            >
                              ↑
                            </Button>
                            <Button
                              size="small"
                              variant="ghost"
                              onClick={() =>
                                void moveRule(
                                  "mapRemote",
                                  mrRules.map((x) => x.id),
                                  i,
                                  1,
                                )
                              }
                            >
                              ↓
                            </Button>
                            <Button
                              size="small"
                              variant="ghost"
                              onClick={() => void deleteRule("mapRemote", r.id)}
                            >
                              {t.common.delete}
                            </Button>
                          </div>
                        </div>
                      ))
                    : tool === "breakpoints"
                      ? bpRules.map((r) => (
                          <div key={r.id} className={styles.listItem}>
                            <div>
                              <strong>{r.name}</strong>{" "}
                              <span className="mono" style={{ color: "var(--och-text-secondary)" }}>
                                {r.matcher.host ?? "*"}
                                {r.matcher.path ?? "*"} [{r.interceptRequest ? "REQ" : ""}
                                {r.interceptRequest && r.interceptResponse ? "/" : ""}
                                {r.interceptResponse ? "RES" : ""}]
                              </span>
                            </div>
                            <div className={styles.actionsInline}>
                              <Button
                                size="small"
                                variant="ghost"
                                onClick={() => void deleteRule("breakpoints", r.id)}
                              >
                                {t.common.delete}
                              </Button>
                            </div>
                          </div>
                        ))
                      : rwRules.map((r, i) => (
                          <div key={r.id} className={styles.listItem}>
                            <div>
                              <strong>{r.name}</strong>{" "}
                              <span className="mono" style={{ color: "var(--och-text-secondary)" }}>
                                {r.matcher.host ?? "*"} ({r.actions.length} action)
                              </span>
                            </div>
                            <div className={styles.actionsInline}>
                              <Button
                                size="small"
                                variant="ghost"
                                onClick={() =>
                                  void moveRule(
                                    "rewrite",
                                    rwRules.map((x) => x.id),
                                    i,
                                    -1,
                                  )
                                }
                              >
                                ↑
                              </Button>
                              <Button
                                size="small"
                                variant="ghost"
                                onClick={() =>
                                  void moveRule(
                                    "rewrite",
                                    rwRules.map((x) => x.id),
                                    i,
                                    1,
                                  )
                                }
                              >
                                ↓
                              </Button>
                              <Button
                                size="small"
                                variant="ghost"
                                onClick={() => void deleteRule("rewrite", r.id)}
                              >
                                {t.common.delete}
                              </Button>
                            </div>
                          </div>
                        ))}
              </div>

              <div className={styles.testerBox}>
                <strong style={{ fontSize: "var(--och-fs-xs)" }}>{t.rules.testerTitle}</strong>
                <div className={styles.rowBetween}>
                  <select
                    className={styles.selectInput}
                    value={testMethod}
                    onChange={(e) => setTestMethod(e.target.value)}
                  >
                    <option value="GET">GET</option>
                    <option value="POST">POST</option>
                    <option value="PUT">PUT</option>
                    <option value="DELETE">DELETE</option>
                  </select>
                  <Input
                    compact
                    value={testUrl}
                    onChange={(e) => setTestUrl(e.target.value)}
                    style={{ flex: 1 }}
                  />
                  <Button size="small" onClick={() => void runTest()}>
                    {t.rules.testUrl}
                  </Button>
                </div>
                {testResult ? (
                  <div className={styles.testerResult}>
                    SSL: {testResult.sslDecision} | MapLocal: {testResult.mapLocalRuleId ?? "none"}{" "}
                    | MapRemote: {testResult.mapRemoteTarget ?? "none"} | Rewrite:{" "}
                    {testResult.rewriteApplied ? "applied" : "none"}
                    {testResult.blockedByRuleId
                      ? ` | ${t.rules.testerBlockedBy(testResult.blockedByRuleId)}`
                      : ""}
                    {testResult.allowListBlocked ? ` | ${t.rules.testerAllowBlocked}` : ""}
                    {testResult.noCachingApplied ? ` | ${t.rules.testerNoCaching}` : ""}
                    {testResult.dnsSpoofedTarget
                      ? ` | ${t.rules.testerDnsSpoof(testResult.dnsSpoofedTarget)}`
                      : ""}
                    {testResult.mirrorMatched ? ` | ${t.rules.testerMirrorMatched}` : ""}
                    {testResult.clientCertRuleId
                      ? ` | ${t.rules.testerClientCert(testResult.clientCertRuleId)}`
                      : ""}
                    {"\n"}Result URL: {testResult.resultingUrl}
                  </div>
                ) : null}
              </div>
            </>
          )}
        </div>
      </div>
    </Drawer>
  );
};
