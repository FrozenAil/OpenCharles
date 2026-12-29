import React, { useMemo, useState } from "react";
import type {
  FormUrlEncodedPayloadDto,
  GraphQlPayloadDto,
  MessagePackPayloadDto,
  MultipartFormPayloadDto,
} from "../../bindings";
import { formatBytes } from "../../platform/formatters";
import { copyText } from "../../platform/ipc";
import { useI18n } from "../../platform/sessionStore";
import { Button } from "../../ui/Button";
import { Chip } from "../../ui/Chip";
import { Input } from "../../ui/Input";
import { JsonTree } from "../../ui/JsonTree";
import styles from "./structuredBody.module.css";

export const FormBodyView: React.FC<{
  payload: FormUrlEncodedPayloadDto;
  onCopied: (msg: string) => void;
}> = ({ payload, onCopied }) => {
  const { t } = useI18n();
  const [filter, setFilter] = useState("");

  const annotated = useMemo(() => {
    const counts = new Map<string, number>();
    for (const f of payload.fields) {
      counts.set(f.name, (counts.get(f.name) ?? 0) + 1);
    }
    const seen = new Map<string, number>();
    return payload.fields.map((f, index) => {
      const nextSeen = (seen.get(f.name) ?? 0) + 1;
      seen.set(f.name, nextSeen);
      return {
        index,
        name: f.name,
        value: f.value,
        dupIdx: (counts.get(f.name) ?? 0) > 1 ? nextSeen : null,
      };
    });
  }, [payload.fields]);

  const lower = filter.trim().toLowerCase();
  const shown = lower
    ? annotated.filter(
        (r) => r.name.toLowerCase().includes(lower) || r.value.toLowerCase().includes(lower),
      )
    : annotated;

  return (
    <div className={styles.root} data-testid="structured-form-view">
      <div className={styles.metaBar}>
        <span>{t.inspector.formTitle(payload.fields.length)}</span>
        <Input
          compact
          placeholder={t.inspector.formFilterPlaceholder}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          style={{ width: 200, marginLeft: "auto" }}
        />
        <Button
          size="small"
          onClick={() => {
            void copyText(JSON.stringify(payload.fields, null, 2)).then(() =>
              onCopied(t.toasts.copied("JSON")),
            );
          }}
        >
          {t.common.copy} JSON
        </Button>
      </div>
      <table className={styles.kvTable}>
        <tbody>
          {shown.map((row) => (
            <tr key={`${row.index}-${row.name}`}>
              <th>
                <span>{row.name}</span>
                {row.dupIdx !== null ? (
                  <span className={styles.dupBadge}>
                    {t.inspector.formDuplicateTag(row.dupIdx)}
                  </span>
                ) : null}
              </th>
              <td>{row.value}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};

export const MultipartBodyView: React.FC<{
  payload: MultipartFormPayloadDto;
}> = ({ payload }) => {
  const { t } = useI18n();
  return (
    <div className={styles.root} data-testid="structured-multipart-view">
      <div className={styles.metaBar}>
        <span className="mono">
          {t.inspector.multipartBoundary(payload.boundary, payload.parts.length)}
        </span>
      </div>
      {payload.truncatedParts ? (
        <div className={styles.warnBanner}>{t.inspector.multipartTruncated}</div>
      ) : null}
      {payload.parts.map((part, idx) => (
        <div key={idx} className={styles.partCard} data-testid="multipart-part-card">
          <div className={styles.partHeader}>
            <span className="tabular" style={{ color: "var(--och-text-faint)" }}>
              #{idx + 1}
            </span>
            <strong>{part.name ?? "(unnamed)"}</strong>
            {part.filename ? <Chip tone="accent">{part.filename}</Chip> : null}
            {part.contentType ? <Chip>{part.contentType}</Chip> : null}
            <Chip tone={part.isBinary ? "warn" : "ok"}>
              {part.isBinary ? t.inspector.multipartBinary : t.inspector.multipartText}
            </Chip>
            <span className="tabular mono" style={{ marginLeft: "auto" }}>
              {formatBytes(part.byteSize)}
            </span>
          </div>
          {part.headers.length > 0 ? (
            <div className={styles.partHeadersList}>
              {part.headers.map((h) => `${h.name}: ${h.value}`).join("\n")}
            </div>
          ) : null}
          <pre className={styles.codeBox}>
            {part.preview}
            {part.previewTruncated ? `\n${t.inspector.multipartPreviewTruncated}` : ""}
          </pre>
        </div>
      ))}
    </div>
  );
};

const GQL_KEYWORDS = new Set([
  "query",
  "mutation",
  "subscription",
  "fragment",
  "on",
  "type",
  "input",
  "enum",
  "true",
  "false",
  "null",
]);

function renderHighlightedGraphQl(query: string): React.ReactNode[] {
  const tokens: React.ReactNode[] = [];
  let i = 0;
  let key = 0;
  while (i < query.length) {
    const ch = query[i] ?? "";
    if (ch === "#") {
      const nl = query.indexOf("\n", i);
      const end = nl === -1 ? query.length : nl;
      tokens.push(
        <span key={key++} className={styles.gqlComment}>
          {query.slice(i, end)}
        </span>,
      );
      i = end;
    } else if (ch === '"') {
      let end = i + 1;
      while (end < query.length) {
        if (query[end] === "\\") {
          end += 2;
          continue;
        }
        if (query[end] === '"') {
          end += 1;
          break;
        }
        end += 1;
      }
      tokens.push(
        <span key={key++} className={styles.gqlStr}>
          {query.slice(i, end)}
        </span>,
      );
      i = end;
    } else if (ch === "$") {
      let end = i + 1;
      while (end < query.length && /[A-Za-z0-9_]/.test(query[end] ?? "")) {
        end += 1;
      }
      tokens.push(
        <span key={key++} className={styles.gqlVar}>
          {query.slice(i, end)}
        </span>,
      );
      i = end;
    } else if (/[0-9]/.test(ch)) {
      let end = i + 1;
      while (end < query.length && /[0-9.eE+-]/.test(query[end] ?? "")) {
        end += 1;
      }
      tokens.push(
        <span key={key++} className={styles.gqlNum}>
          {query.slice(i, end)}
        </span>,
      );
      i = end;
    } else if (/[A-Za-z_]/.test(ch)) {
      let end = i + 1;
      while (end < query.length && /[A-Za-z0-9_]/.test(query[end] ?? "")) {
        end += 1;
      }
      const word = query.slice(i, end);
      if (GQL_KEYWORDS.has(word)) {
        tokens.push(
          <span key={key++} className={styles.gqlKw}>
            {word}
          </span>,
        );
      } else {
        tokens.push(word);
      }
      i = end;
    } else {
      tokens.push(ch);
      i += 1;
    }
  }
  return tokens;
}

export const GraphQlBodyView: React.FC<{
  payload: GraphQlPayloadDto;
  onCopied: (msg: string) => void;
}> = ({ payload, onCopied }) => {
  const { t } = useI18n();
  const [batchIdx, setBatchIdx] = useState(0);
  const activeOp = payload.isBatch
    ? payload.batchItems[Math.min(batchIdx, Math.max(0, payload.batchItems.length - 1))]
    : null;

  const opType = activeOp ? activeOp.operationType : payload.operationType;
  const opName = activeOp ? activeOp.operationName : payload.operationName;
  const query = activeOp ? activeOp.query : payload.query;
  const variablesJson = activeOp ? activeOp.variablesJson : payload.variablesJson;

  return (
    <div className={styles.root} data-testid="structured-graphql-view">
      <div className={styles.metaBar}>
        {opType ? <Chip tone="ai">{opType}</Chip> : null}
        {opName ? <Chip tone="accent">{opName}</Chip> : null}
        {payload.isBatch ? (
          <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
            {payload.batchItems.map((item, idx) => (
              <Chip key={idx} active={idx === batchIdx} onClick={() => setBatchIdx(idx)}>
                {item.operationName ?? t.inspector.graphqlBatchItem(idx)}
              </Chip>
            ))}
          </div>
        ) : null}
        <Button
          size="small"
          onClick={() => {
            void copyText(query).then(() => onCopied(t.toasts.copied("GraphQL")));
          }}
          style={{ marginLeft: "auto" }}
        >
          {t.common.copy}
        </Button>
      </div>

      <div className={styles.gqlSection} data-testid="graphql-query-viewer">
        <div className={styles.gqlSectionTitle}>{t.inspector.graphqlQueryLabel}</div>
        <pre className={styles.codeBox}>{renderHighlightedGraphQl(query)}</pre>
      </div>

      <div className={styles.gqlSection} data-testid="graphql-variables-tree">
        <div className={styles.gqlSectionTitle}>{t.inspector.graphqlVariablesLabel}</div>
        {variablesJson ? (
          <div className={styles.treeWrap}>
            <JsonTree
              jsonText={variablesJson}
              onCopied={onCopied}
              searchPlaceholder={t.inspector.jsonSearchPlaceholder}
              collapseAllLabel={t.inspector.jsonCollapseAll}
              formatNodesCount={t.inspector.jsonNodes}
              formatInvalidError={t.inspector.jsonInvalid}
            />
          </div>
        ) : (
          <div
            style={{ padding: 10, color: "var(--och-text-faint)", fontSize: "var(--och-fs-xs)" }}
          >
            {t.inspector.graphqlNoVariables}
          </div>
        )}
      </div>
    </div>
  );
};

export const MessagePackBodyView: React.FC<{
  payload: MessagePackPayloadDto;
  onCopied: (msg: string) => void;
}> = ({ payload, onCopied }) => {
  const { t } = useI18n();
  const [viewMode, setViewMode] = useState<"tree" | "json">("tree");
  return (
    <div className={styles.root} data-testid="structured-msgpack-view">
      <div className={styles.metaBar}>
        <span>
          {t.inspector.msgpackStats(formatBytes(payload.inputBytes), payload.elementCount)}
        </span>
        <Chip active={viewMode === "tree"} onClick={() => setViewMode("tree")}>
          {t.inspector.msgpackViewTree}
        </Chip>
        <Chip active={viewMode === "json"} onClick={() => setViewMode("json")}>
          {t.inspector.msgpackViewJson}
        </Chip>
        <Button
          size="small"
          onClick={() => {
            void copyText(payload.decodedJson).then(() => onCopied(t.toasts.copied("JSON")));
          }}
          style={{ marginLeft: "auto" }}
        >
          {t.common.copy} JSON
        </Button>
      </div>
      {viewMode === "tree" ? (
        <div className={styles.treeWrap}>
          <JsonTree
            jsonText={payload.decodedJson}
            onCopied={onCopied}
            searchPlaceholder={t.inspector.jsonSearchPlaceholder}
            collapseAllLabel={t.inspector.jsonCollapseAll}
            formatNodesCount={t.inspector.jsonNodes}
            formatInvalidError={t.inspector.jsonInvalid}
          />
        </div>
      ) : (
        <pre className={styles.codeBox}>{payload.decodedJson}</pre>
      )}
    </div>
  );
};
