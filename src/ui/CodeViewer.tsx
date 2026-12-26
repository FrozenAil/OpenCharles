import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import { HighlightStyle, foldGutter, foldKeymap, syntaxHighlighting } from "@codemirror/language";
import { highlightSelectionMatches, search, searchKeymap } from "@codemirror/search";
import { Compartment, EditorState, type Extension } from "@codemirror/state";
import { EditorView, keymap, lineNumbers } from "@codemirror/view";
import { tags } from "@lezer/highlight";
import React, { useEffect, useRef } from "react";
import { Button } from "./Button";
import styles from "./viewers.module.css";

export type CodeLanguage = "json" | "html" | "xml" | "markdown" | "javascript" | "css" | "text";

export function detectCodeLanguage(contentType: string | null): CodeLanguage {
  if (!contentType) {
    return "text";
  }
  const lower = contentType.toLowerCase();
  if (lower.includes("json")) {
    return "json";
  }
  if (lower.includes("html")) {
    return "html";
  }
  if (lower.includes("xml") || lower.includes("svg")) {
    return "xml";
  }
  if (lower.includes("markdown")) {
    return "markdown";
  }
  if (lower.includes("javascript") || lower.includes("ecmascript")) {
    return "javascript";
  }
  if (lower.includes("css")) {
    return "css";
  }
  return "text";
}

async function loadLanguageExtension(lang: CodeLanguage): Promise<Extension> {
  switch (lang) {
    case "json": {
      const mod = await import("@codemirror/lang-json");
      return mod.json();
    }
    case "html": {
      const mod = await import("@codemirror/lang-html");
      return mod.html();
    }
    case "xml": {
      const mod = await import("@codemirror/lang-xml");
      return mod.xml();
    }
    case "markdown": {
      const mod = await import("@codemirror/lang-markdown");
      return mod.markdown();
    }
    case "javascript": {
      const mod = await import("@codemirror/lang-javascript");
      return mod.javascript();
    }
    case "css": {
      const mod = await import("@codemirror/lang-css");
      return mod.css();
    }
    default:
      return [];
  }
}

const ochSyntaxStyle = HighlightStyle.define([
  { tag: tags.keyword, color: "var(--och-syn-keyword)" },
  { tag: tags.string, color: "var(--och-syn-string)" },
  { tag: [tags.number, tags.float, tags.integer], color: "var(--och-syn-number)" },
  { tag: [tags.propertyName, tags.attributeName], color: "var(--och-syn-key)" },
  { tag: [tags.bool, tags.null], color: "var(--och-syn-keyword)" },
  { tag: tags.comment, color: "var(--och-syn-comment)" },
]);

const ochEditorTheme = EditorView.theme({
  "&": {
    height: "100%",
    backgroundColor: "var(--och-bg-island)",
    color: "var(--och-text-primary)",
    fontFamily: "var(--och-font-mono)",
    fontSize: "12px",
  },
  ".cm-scroller": {
    overflow: "auto",
    lineHeight: "1.48",
    fontFamily: "var(--och-font-mono)",
  },
  ".cm-content": {
    padding: "6px 0",
  },
  ".cm-gutters": {
    backgroundColor: "var(--och-bg-elevated)",
    color: "var(--och-text-faint)",
    borderRight: "1px solid var(--och-border-hairline)",
  },
  ".cm-activeLine": {
    backgroundColor: "var(--och-bg-hover)",
  },
  ".cm-selectionBackground, ::selection": {
    backgroundColor: "var(--och-bg-selected)",
  },
  ".cm-cursor": {
    borderLeftColor: "var(--och-accent-primary)",
  },
  ".cm-panels": {
    backgroundColor: "var(--och-bg-elevated)",
    color: "var(--och-text-primary)",
    borderBottom: "1px solid var(--och-border-hairline)",
  },
});

export interface ChunkPaginationProps {
  bannerText: string;
  offset: number;
  limit: number;
  capturedSize: number;
  onOffsetChange: (nextOffset: number) => void;
  prevLabel?: string;
  nextLabel?: string;
}

export interface CodeViewerProps {
  value: string;
  language?: CodeLanguage;
  readOnly?: boolean;
  onChange?: (next: string) => void;
  extraExtensions?: Extension[];
  chunked?: ChunkPaginationProps;
  minHeight?: number;
}

export const CodeViewer: React.FC<CodeViewerProps> = ({
  value,
  language = "text",
  readOnly = true,
  onChange,
  extraExtensions,
  chunked,
  minHeight,
}) => {
  const hostRef = useRef<HTMLDivElement>(null);
  const viewRef = useRef<EditorView | null>(null);
  const langCompartmentRef = useRef(new Compartment());
  const readOnlyCompartmentRef = useRef(new Compartment());
  const extraCompartmentRef = useRef(new Compartment());
  const onChangeRef = useRef(onChange);
  useEffect(() => {
    onChangeRef.current = onChange;
  }, [onChange]);

  useEffect(() => {
    const parent = hostRef.current;
    if (!parent) {
      return;
    }
    const state = EditorState.create({
      doc: value,
      extensions: [
        lineNumbers(),
        foldGutter(),
        history(),
        search({ top: true }),
        highlightSelectionMatches(),
        syntaxHighlighting(ochSyntaxStyle),
        ochEditorTheme,
        langCompartmentRef.current.of([]),
        extraCompartmentRef.current.of(extraExtensions ?? []),
        readOnlyCompartmentRef.current.of([
          EditorState.readOnly.of(readOnly),
          EditorView.editable.of(!readOnly),
        ]),
        keymap.of([...defaultKeymap, ...historyKeymap, ...searchKeymap, ...foldKeymap]),
        EditorView.updateListener.of((update) => {
          if (update.docChanged && onChangeRef.current) {
            onChangeRef.current(update.state.doc.toString());
          }
        }),
      ],
    });
    const view = new EditorView({ state, parent });
    viewRef.current = view;
    return () => {
      view.destroy();
      viewRef.current = null;
    };
    // Mount once; updates are applied via transactions & compartments below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) {
      return;
    }
    const current = view.state.doc.toString();
    if (current !== value) {
      view.dispatch({
        changes: { from: 0, to: current.length, insert: value },
      });
    }
  }, [value]);

  useEffect(() => {
    let active = true;
    void loadLanguageExtension(language).then((ext) => {
      const view = viewRef.current;
      if (active && view) {
        view.dispatch({
          effects: langCompartmentRef.current.reconfigure(ext),
        });
      }
    });
    return () => {
      active = false;
    };
  }, [language]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) {
      return;
    }
    view.dispatch({
      effects: extraCompartmentRef.current.reconfigure(extraExtensions ?? []),
    });
  }, [extraExtensions]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) {
      return;
    }
    view.dispatch({
      effects: readOnlyCompartmentRef.current.reconfigure([
        EditorState.readOnly.of(readOnly),
        EditorView.editable.of(!readOnly),
      ]),
    });
  }, [readOnly]);

  return (
    <div className={styles.codeViewerRoot} style={minHeight ? { minHeight } : undefined}>
      {chunked ? (
        <div className={styles.chunkBanner} data-testid="chunked-banner">
          <span>{chunked.bannerText}</span>
          <div className={styles.chunkControls}>
            <span className="tabular mono">
              {chunked.offset.toLocaleString()}–
              {Math.min(chunked.offset + chunked.limit, chunked.capturedSize).toLocaleString()} /{" "}
              {chunked.capturedSize.toLocaleString()} B
            </span>
            <Button
              size="small"
              disabled={chunked.offset <= 0}
              onClick={() => chunked.onOffsetChange(Math.max(0, chunked.offset - chunked.limit))}
            >
              {chunked.prevLabel ?? "Prev 64 KB"}
            </Button>
            <Button
              size="small"
              disabled={chunked.offset + chunked.limit >= chunked.capturedSize}
              onClick={() => chunked.onOffsetChange(chunked.offset + chunked.limit)}
            >
              {chunked.nextLabel ?? "Next 64 KB"}
            </Button>
          </div>
        </div>
      ) : null}
      <div ref={hostRef} className={styles.codeViewerMount} />
    </div>
  );
};
