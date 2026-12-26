import React, { useCallback, useEffect, useState } from "react";
import type { ComposeDraftDto } from "../../bindings";
import { ipc } from "../../platform/ipc";
import { formatJsonAsync } from "../../platform/payloadClient";
import { useI18n, useSessionStore } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { CodeViewer } from "../../ui/CodeViewer";
import { Drawer } from "../../ui/Drawer";
import { Input } from "../../ui/Input";
import styles from "./compose.module.css";

const EMPTY_DRAFT: ComposeDraftDto = {
  method: "GET",
  url: "https://order-svc.local:8080/v1/orders",
  headers: [{ name: "Accept", value: "application/json", enabled: true }],
  bodyText: "",
};

export const ComposeDrawer: React.FC = () => {
  const { t } = useI18n();
  const activeModal = useSessionStore((s) => s.activeModal);
  const sourceFlowId = useSessionStore((s) => s.composeSourceFlowId);
  const initialCurl = useSessionStore((s) => s.composeInitialCurl);
  const closeModal = useSessionStore((s) => s.closeModal);
  const showToast = useSessionStore((s) => s.showToast);

  const open = activeModal === "compose";
  const [draft, setDraft] = useState<ComposeDraftDto>(EMPTY_DRAFT);
  const [sending, setSending] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    let active = true;
    void ipc.flowComposeInit(sourceFlowId, initialCurl).then((d) => {
      if (active) {
        setDraft(d);
      }
    });
    return () => {
      active = false;
    };
  }, [open, sourceFlowId, initialCurl]);

  const sendRequest = useCallback(async (): Promise<void> => {
    if (sending) {
      return;
    }
    setSending(true);
    try {
      const newId = await ipc.flowComposeExecute(draft);
      showToast(`Sent composed request -> Flow #${newId}`);
      closeModal();
    } catch (err: unknown) {
      showToast(`Compose error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSending(false);
    }
  }, [sending, draft, showToast, closeModal]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const onSend = (): void => {
      void sendRequest();
    };
    window.addEventListener("och:compose-send", onSend);
    return () => {
      window.removeEventListener("och:compose-send", onSend);
    };
  }, [open, sendRequest]);

  const importCurl = async (raw: string): Promise<void> => {
    const parsed = await ipc.flowComposeInit(null, raw);
    setDraft(parsed);
    showToast("Parsed cURL into Compose draft");
  };

  const handlePasteCurlClick = async (): Promise<void> => {
    try {
      const text = await navigator.clipboard.readText();
      if (text.trim().toLowerCase().startsWith("curl ")) {
        await importCurl(text);
      } else {
        showToast("Clipboard does not start with 'curl '");
      }
    } catch {
      showToast("Paste a 'curl ...' command directly into the URL field");
    }
  };

  const formatBodyJson = async (): Promise<void> => {
    try {
      const formatted = await formatJsonAsync(draft.bodyText);
      setDraft((d) => ({ ...d, bodyText: formatted }));
    } catch {
      showToast("Body is not valid JSON");
    }
  };

  return (
    <Drawer
      open={open}
      title={t.compose.title}
      width={680}
      onClose={closeModal}
      footer={
        <>
          <Button size="small" onClick={() => void handlePasteCurlClick()}>
            {t.compose.pasteCurl}
          </Button>
          <Button size="small" onClick={closeModal}>
            {t.common.cancel}
          </Button>
          <Button
            size="small"
            variant="primary"
            disabled={sending}
            onClick={() => void sendRequest()}
          >
            {sending ? t.compose.sending : t.compose.sendBtn}
          </Button>
        </>
      }
    >
      <div className={styles.stack}>
        <div className={styles.urlRow}>
          <select
            className={styles.methodSelect}
            value={draft.method}
            onChange={(e) => setDraft((d) => ({ ...d, method: e.target.value }))}
          >
            {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
          <Input
            value={draft.url}
            onChange={(e) => setDraft((d) => ({ ...d, url: e.target.value }))}
            onPaste={(e) => {
              const pasted = e.clipboardData.getData("text");
              if (pasted.trim().toLowerCase().startsWith("curl ")) {
                e.preventDefault();
                void importCurl(pasted);
              }
            }}
            placeholder={t.compose.urlPlaceholder}
            style={{ flex: 1 }}
            data-testid="compose-url-input"
          />
        </div>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <strong style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
            {t.compose.headersTitle}
          </strong>
          <Button
            size="small"
            onClick={() =>
              setDraft((d) => ({
                ...d,
                headers: [...d.headers, { name: "", value: "", enabled: true }],
              }))
            }
          >
            {t.compose.addHeader}
          </Button>
        </div>

        <div className={styles.headersBox}>
          {draft.headers.map((h, idx) => (
            <div key={idx} className={styles.headerRow}>
              <input
                type="checkbox"
                checked={h.enabled}
                onChange={(e) =>
                  setDraft((d) => ({
                    ...d,
                    headers: d.headers.map((row, i) =>
                      i === idx ? { ...row, enabled: e.target.checked } : row,
                    ),
                  }))
                }
              />
              <Input
                compact
                placeholder={t.compose.headerNamePlaceholder}
                value={h.name}
                onChange={(e) =>
                  setDraft((d) => ({
                    ...d,
                    headers: d.headers.map((row, i) =>
                      i === idx ? { ...row, name: e.target.value } : row,
                    ),
                  }))
                }
              />
              <Input
                compact
                placeholder={t.compose.valuePlaceholder}
                value={h.value}
                onChange={(e) =>
                  setDraft((d) => ({
                    ...d,
                    headers: d.headers.map((row, i) =>
                      i === idx ? { ...row, value: e.target.value } : row,
                    ),
                  }))
                }
              />
              <Button
                size="small"
                variant="ghost"
                onClick={() =>
                  setDraft((d) => ({ ...d, headers: d.headers.filter((_, i) => i !== idx) }))
                }
              >
                ×
              </Button>
            </div>
          ))}
        </div>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <strong style={{ fontSize: "var(--och-fs-xs)", color: "var(--och-text-secondary)" }}>
            {t.compose.bodyTitle}
          </strong>
          <Button size="small" onClick={() => void formatBodyJson()}>
            {t.compose.formatJson}
          </Button>
        </div>

        <div className={styles.bodyPane}>
          <CodeViewer
            value={draft.bodyText}
            language="json"
            readOnly={false}
            onChange={(next) => setDraft((d) => ({ ...d, bodyText: next }))}
          />
        </div>
      </div>
    </Drawer>
  );
};
