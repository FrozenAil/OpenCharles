import { MergeView } from "@codemirror/merge";
import { EditorState } from "@codemirror/state";
import { EditorView, lineNumbers } from "@codemirror/view";
import React, { useEffect, useRef } from "react";
import styles from "./viewers.module.css";

const diffTheme = EditorView.theme({
  "&": {
    backgroundColor: "var(--och-bg-island)",
    color: "var(--och-text-primary)",
    fontFamily: "var(--och-font-mono)",
    fontSize: "12px",
  },
  ".cm-scroller": {
    overflow: "auto",
    lineHeight: "1.45",
    fontFamily: "var(--och-font-mono)",
  },
  ".cm-gutters": {
    backgroundColor: "var(--och-bg-elevated)",
    color: "var(--och-text-faint)",
    borderRight: "1px solid var(--och-border-hairline)",
  },
  ".cm-mergeView": {
    display: "grid",
    gridTemplateColumns: "1fr 1fr",
    gap: "1px",
    backgroundColor: "var(--och-border-hairline)",
  },
  ".cm-mergeViewEditor": {
    minWidth: "0",
    overflow: "auto",
    backgroundColor: "var(--och-bg-island)",
  },
  ".cm-changedLine": {
    backgroundColor: "var(--och-diff-added-bg)",
  },
  ".cm-deletedLine": {
    backgroundColor: "var(--och-diff-removed-bg)",
  },
  ".cm-changedText": {
    backgroundColor: "var(--och-diff-added-bg)",
    textDecoration: "underline",
  },
});

export interface CodeDiffViewerProps {
  original: string;
  modified: string;
}

export const CodeDiffViewer: React.FC<CodeDiffViewerProps> = ({ original, modified }) => {
  const hostRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const parent = hostRef.current;
    if (!parent) {
      return;
    }
    parent.innerHTML = "";
    const shared = [
      lineNumbers(),
      diffTheme,
      EditorState.readOnly.of(true),
      EditorView.editable.of(false),
    ];
    const mergeView = new MergeView({
      parent,
      a: {
        doc: original,
        extensions: shared,
      },
      b: {
        doc: modified,
        extensions: shared,
      },
      highlightChanges: true,
      gutter: true,
    });
    return () => {
      mergeView.destroy();
    };
  }, [original, modified]);

  return <div ref={hostRef} className={styles.diffRoot} data-testid="codemirror-merge-diff" />;
};
