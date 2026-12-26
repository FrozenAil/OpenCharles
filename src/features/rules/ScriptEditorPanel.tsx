import { autocompletion, type Completion, type CompletionContext } from "@codemirror/autocomplete";
import React, { useEffect, useMemo, useState } from "react";
import type { ScriptLogEntryDto, ScriptRuleDto } from "../../bindings";
import { ipc } from "../../platform/ipc";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { CodeViewer } from "../../ui/CodeViewer";
import { Input } from "../../ui/Input";
import styles from "./rules.module.css";

function extractCompletionsFromDts(dts: string): Completion[] {
  const base: Completion[] = [
    {
      label: "onRequest",
      type: "function",
      detail: "(ctx: ScriptRequestCtx) => ScriptActionResult | void",
    },
    {
      label: "onResponse",
      type: "function",
      detail: "(ctx: ScriptResponseCtx) => ScriptActionResult | void",
    },
    { label: "och.nowMs()", type: "method", detail: "Current epoch ms" },
    { label: "och.crypto.sha256Hex", type: "method", detail: "(input: string) => string" },
    {
      label: "och.crypto.hmacSha256Hex",
      type: "method",
      detail: "(key: string, input: string) => string",
    },
    { label: "och.crypto.md5Hex", type: "method", detail: "(input: string) => string" },
    { label: "och.crypto.randomUUID", type: "method", detail: "() => string" },
    { label: "console.log", type: "method", detail: "Write to 200-line rule console ring" },
    { label: "console.warn", type: "method", detail: "Write warning to console ring" },
    { label: "console.error", type: "method", detail: "Write error to console ring" },
    { label: "req.headers", type: "property", detail: "Request headers map (alias)" },
    { label: "res.headers", type: "property", detail: "Response headers map (alias)" },
    { label: "ctx.flowId", type: "property", detail: "Read-only flow ID" },
    { label: "ctx.method", type: "property", detail: "HTTP method" },
    { label: "ctx.host", type: "property", detail: "Target host" },
    { label: "ctx.path", type: "property", detail: "Request path" },
    { label: "ctx.headers", type: "property", detail: "Editable headers object" },
    {
      label: "ctx.bodyText",
      type: "property",
      detail: "Optional UTF-8 body when includeBody=true",
    },
    { label: "ctx.json()", type: "method", detail: "Parse bodyText as JSON" },
  ];
  const seen = new Set(base.map((c) => c.label));
  const identRe = /\b(?:interface|function|const)\s+([A-Za-z_][A-Za-z0-9_]*)/g;
  let match: RegExpExecArray | null = identRe.exec(dts);
  while (match !== null) {
    const name = match[1];
    if (name && !seen.has(name)) {
      seen.add(name);
      base.push({ label: name, type: "keyword", detail: "och-script.d.ts" });
    }
    match = identRe.exec(dts);
  }
  return base;
}

const DEFAULT_SCRIPT_TEMPLATE = `function onRequest(ctx) {\n  ctx.headers["x-och-script"] = "active";\n  console.log("intercepted", ctx.flowId, ctx.path);\n}\n`;

export const ScriptEditorPanel: React.FC = () => {
  const { t } = useI18n();
  const ruleSet = useSessionStore((s) => s.ruleSet);
  const refreshHostMetadata = useSessionStore((s) => s.refreshHostMetadata);
  const showToast = useSessionStore((s) => s.showToast);

  const scripts = useMemo(() => ruleSet?.scripts ?? [], [ruleSet?.scripts]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [draft, setDraft] = useState<{
    key: string;
    name: string;
    host: string;
    path: string;
    code: string;
    includeBody: boolean;
    failOpen: boolean;
  } | null>(null);
  const [dts, setDts] = useState("");
  const [logs, setLogs] = useState<ScriptLogEntryDto[]>([]);

  const selected = useMemo(
    () => scripts.find((s) => s.id === selectedId) ?? scripts[0] ?? null,
    [scripts, selectedId],
  );

  const activeKey = selected?.id ?? selectedId ?? "__new__";
  const currentDraft =
    draft && draft.key === activeKey
      ? draft
      : selected
        ? {
            key: activeKey,
            name: selected.name,
            host: selected.matcher.host ?? "*",
            path: selected.matcher.path ?? "/*",
            code: selected.code,
            includeBody: selected.includeBody,
            failOpen: selected.failOpen,
          }
        : {
            key: activeKey,
            name: "New QuickJS Rule",
            host: "*.local",
            path: "/v1/*",
            code: DEFAULT_SCRIPT_TEMPLATE,
            includeBody: true,
            failOpen: true,
          };

  const name = currentDraft.name;
  const host = currentDraft.host;
  const path = currentDraft.path;
  const code = currentDraft.code;
  const includeBody = currentDraft.includeBody;
  const failOpen = currentDraft.failOpen;

  const patchDraft = (
    patch: Partial<{
      name: string;
      host: string;
      path: string;
      code: string;
      includeBody: boolean;
      failOpen: boolean;
    }>,
  ): void => {
    setDraft({ ...currentDraft, ...patch });
  };

  useEffect(() => {
    let active = true;
    void ipc.scriptGetDts().then((text) => {
      if (active) {
        setDts(text);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    void ipc.scriptLogsList(selected?.id ?? null).then((entries) => {
      if (active) {
        setLogs(entries);
      }
    });
    return () => {
      active = false;
    };
  }, [selected]);

  const completionExtensions = useMemo(() => {
    const options = extractCompletionsFromDts(dts);
    const source = (context: CompletionContext) => {
      const word = context.matchBefore(/[\w.]+/);
      if (!word || (word.from === word.to && !context.explicit)) {
        return null;
      }
      return { from: word.from, options };
    };
    return [autocompletion({ override: [source] })];
  }, [dts]);

  const handleSave = async (): Promise<void> => {
    const rule: ScriptRuleDto = {
      id: selected?.id ?? `sc-${Date.now()}`,
      name: name.trim() || "Untitled Script",
      enabled: selected?.enabled ?? true,
      matcher: {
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
      },
      phase: selected?.phase ?? "request",
      includeBody,
      timeoutMs: selected?.timeoutMs ?? 250,
      failOpen,
      code,
    };
    await ipc.rulesUpsertScript(rule);
    setSelectedId(rule.id);
    setDraft({
      key: rule.id,
      name: rule.name,
      host: rule.matcher.host ?? "*",
      path: rule.matcher.path ?? "/*",
      code: rule.code,
      includeBody: rule.includeBody,
      failOpen: rule.failOpen,
    });
    await refreshHostMetadata();
    showToast(`Saved script "${rule.name}"`);
  };

  const handleNew = (): void => {
    const id = `sc-${Date.now()}`;
    setSelectedId(id);
    setDraft({
      key: id,
      name: "New QuickJS Rule",
      host: "*.local",
      path: "/v1/*",
      code: DEFAULT_SCRIPT_TEMPLATE,
      includeBody: true,
      failOpen: true,
    });
  };

  const refreshLogs = async (): Promise<void> => {
    const entries = await ipc.scriptLogsList(selected?.id ?? null);
    setLogs(entries);
  };

  const clearLogs = async (): Promise<void> => {
    await ipc.scriptLogsClear(selected?.id ?? null);
    setLogs([]);
  };

  return (
    <div
      style={{ display: "flex", flexDirection: "column", gap: 10 }}
      data-testid="script-editor-panel"
    >
      <div className={styles.rowBetween}>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
          {scripts.map((s) => (
            <Chip
              key={s.id}
              active={selected?.id === s.id}
              tone={s.enabled ? "accent" : "neutral"}
              onClick={() => setSelectedId(s.id)}
            >
              {s.name}
            </Chip>
          ))}
          <Button size="small" onClick={handleNew}>
            {t.scripts.newScript}
          </Button>
        </div>
        <Button size="small" variant="primary" onClick={() => void handleSave()}>
          {t.scripts.saveScript}
        </Button>
      </div>

      <div className={styles.formGrid}>
        <label className={styles.field}>
          <span>{t.scripts.name}</span>
          <Input compact value={name} onChange={(e) => patchDraft({ name: e.target.value })} />
        </label>
        <label className={styles.field}>
          <span>{t.scripts.hostPattern}</span>
          <Input compact value={host} onChange={(e) => patchDraft({ host: e.target.value })} />
        </label>
        <label className={styles.field}>
          <span>{t.scripts.pathGlob}</span>
          <Input compact value={path} onChange={(e) => patchDraft({ path: e.target.value })} />
        </label>
      </div>

      <div style={{ display: "flex", gap: 14, fontSize: "var(--och-fs-xs)" }}>
        <label className={styles.toggleLabel}>
          <input
            type="checkbox"
            checked={includeBody}
            onChange={(e) => patchDraft({ includeBody: e.target.checked })}
          />
          <span>{t.scripts.includeBody}</span>
        </label>
        <label className={styles.toggleLabel}>
          <input
            type="checkbox"
            checked={failOpen}
            onChange={(e) => patchDraft({ failOpen: e.target.checked })}
          />
          <span>{t.scripts.failOpen}</span>
        </label>
      </div>

      <div
        style={{
          height: 220,
          border: "1px solid var(--och-border-hairline)",
          borderRadius: 7,
          overflow: "hidden",
        }}
        data-testid="script-cm6-editor"
      >
        <CodeViewer
          value={code}
          language="javascript"
          readOnly={false}
          onChange={(next) => patchDraft({ code: next })}
          extraExtensions={completionExtensions}
          minHeight={220}
        />
      </div>

      <div className={styles.testerBox} data-testid="script-console-panel">
        <div className={styles.rowBetween}>
          <strong style={{ fontSize: "var(--och-fs-xs)" }}>
            {t.scripts.consoleTitle(logs.length)}
          </strong>
          <div className={styles.actionsInline}>
            <Button size="small" variant="ghost" onClick={() => void refreshLogs()}>
              {t.common.refresh}
            </Button>
            <Button size="small" variant="ghost" onClick={() => void clearLogs()}>
              {t.common.clear}
            </Button>
          </div>
        </div>
        {logs.length === 0 ? (
          <div style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-faint)" }}>
            {t.scripts.consoleEmpty}
          </div>
        ) : (
          <div
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 3,
              maxHeight: 140,
              overflowY: "auto",
            }}
          >
            {logs.map((entry, idx) => (
              <div
                key={`${entry.timestampMs}-${idx}`}
                className="mono"
                style={{
                  fontSize: "var(--och-fs-xs)",
                  color:
                    entry.level === "error"
                      ? "var(--och-status-5xx)"
                      : entry.level === "warn"
                        ? "var(--och-status-4xx)"
                        : "var(--och-text-primary)",
                }}
              >
                [{entry.level}] flow#{entry.flowId}: {entry.message}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
