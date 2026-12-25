import { evaluateWhen, getContextKeys } from "./context";

export interface ActionDefinition {
  id: string;
  title: string;
  category: string;
  when?: string;
  keyWhen?: string;
  isToggle?: boolean;
  getChecked?: () => boolean;
  run: (payload?: unknown) => void | Promise<void>;
}

const registry = new Map<string, ActionDefinition>();
const listeners = new Set<() => void>();

function notify(): void {
  for (const fn of listeners) {
    fn();
  }
}

export function registerAction(action: ActionDefinition): void {
  registry.set(action.id, action);
  notify();
}

export function unregisterAction(id: string): void {
  registry.delete(id);
  notify();
}

export function listActions(): ActionDefinition[] {
  return Array.from(registry.values());
}

export function getAction(id: string): ActionDefinition | undefined {
  return registry.get(id);
}

export function subscribeActions(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function executeAction(id: string, payload?: unknown): boolean {
  const action = registry.get(id);
  if (!action) {
    return false;
  }
  const ctx = getContextKeys();
  if (!evaluateWhen(action.when, ctx)) {
    return false;
  }
  void action.run(payload);
  return true;
}
