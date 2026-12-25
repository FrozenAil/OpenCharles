export type ContextKeyName =
  | "inputFocus"
  | "editorFocus"
  | "hasTextSelection"
  | "navigatorFocus"
  | "hasSelectedFlow"
  | "selectedFlowIsAi"
  | "modalOpen"
  | "composeOpen";

export interface ContextKeys {
  inputFocus: boolean;
  editorFocus: boolean;
  hasTextSelection: boolean;
  navigatorFocus: boolean;
  hasSelectedFlow: boolean;
  selectedFlowIsAi: boolean;
  modalOpen: boolean;
  composeOpen: boolean;
}

const DEFAULT_CONTEXT: ContextKeys = {
  inputFocus: false,
  editorFocus: false,
  hasTextSelection: false,
  navigatorFocus: false,
  hasSelectedFlow: false,
  selectedFlowIsAi: false,
  modalOpen: false,
  composeOpen: false,
};

let currentContext: ContextKeys = { ...DEFAULT_CONTEXT };

export function getContextKeys(): ContextKeys {
  return currentContext;
}

export function setContextKey<K extends ContextKeyName>(key: K, value: ContextKeys[K]): void {
  currentContext = {
    ...currentContext,
    [key]: value,
  };
}

export function syncDomContextKeys(): ContextKeys {
  if (typeof document === "undefined") {
    return currentContext;
  }
  const active = document.activeElement;
  const tag = active?.tagName?.toLowerCase() ?? "";
  const isEditable =
    tag === "input" ||
    tag === "textarea" ||
    tag === "select" ||
    (active instanceof HTMLElement && active.isContentEditable && !active.closest(".cm-editor"));
  const editorFocus = active instanceof HTMLElement && active.closest(".cm-editor") !== null;
  const sel = typeof window !== "undefined" ? window.getSelection() : null;
  const hasTextSelection = sel !== null && !sel.isCollapsed && sel.toString().trim().length > 0;

  currentContext = {
    ...currentContext,
    inputFocus: isEditable,
    editorFocus,
    hasTextSelection,
  };
  return currentContext;
}

export function evaluateWhen(expr: string | undefined, ctx: ContextKeys): boolean {
  if (!expr || expr.trim() === "") {
    return true;
  }
  const orBranches = expr.split("||");
  for (const branch of orBranches) {
    const andTerms = branch.split("&&");
    let branchOk = true;
    for (const rawTerm of andTerms) {
      const term = rawTerm.trim();
      if (!term) {
        continue;
      }
      if (term.startsWith("!")) {
        const key = term.slice(1).trim() as ContextKeyName;
        if (ctx[key]) {
          branchOk = false;
          break;
        }
      } else {
        const key = term as ContextKeyName;
        if (!ctx[key]) {
          branchOk = false;
          break;
        }
      }
    }
    if (branchOk) {
      return true;
    }
  }
  return false;
}
