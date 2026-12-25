export interface KeyBindingEntry {
  actionId: string;
  chords: string[];
  keyWhen?: string;
}

export const CHARLES_KEYMAP: ReadonlyArray<KeyBindingEntry> = [
  { actionId: "workbench.commandPalette", chords: ["Meta+KeyK", "Meta+Shift+KeyP"] },
  { actionId: "session.toggleRecording", chords: ["Meta+KeyR"] },
  {
    actionId: "session.clear",
    chords: ["Meta+Backspace", "Meta+Alt+KeyK"],
    keyWhen: "!inputFocus && !editorFocus",
  },
  {
    actionId: "flow.repeat",
    chords: ["Meta+KeyE", "Meta+Shift+KeyR"],
    keyWhen: "hasSelectedFlow && !inputFocus",
  },
  {
    actionId: "flow.repeatAdvanced",
    chords: ["Meta+Alt+KeyE"],
    keyWhen: "hasSelectedFlow",
  },
  {
    actionId: "flow.compose",
    chords: ["Meta+KeyM"],
    keyWhen: "!modalOpen",
  },
  {
    actionId: "compose.send",
    chords: ["Meta+Enter"],
    keyWhen: "composeOpen",
  },
  {
    actionId: "flow.copyUrl",
    chords: ["Meta+KeyC"],
    keyWhen: "hasSelectedFlow && !hasTextSelection && !inputFocus && !editorFocus",
  },
  {
    actionId: "flow.copyCurl",
    chords: ["Meta+Shift+KeyC"],
    keyWhen: "hasSelectedFlow",
  },
  {
    actionId: "flow.copyRedactedCurl",
    chords: ["Meta+Alt+KeyC"],
    keyWhen: "hasSelectedFlow",
  },
  {
    actionId: "host.toggleFocus",
    chords: ["KeyF"],
    keyWhen: "hasSelectedFlow && navigatorFocus && !inputFocus && !editorFocus && !modalOpen",
  },
  {
    actionId: "navigator.focusFilter",
    chords: ["Meta+KeyF", "Slash"],
    keyWhen: "!editorFocus && !modalOpen && !inputFocus",
  },
  { actionId: "navigator.deepSearchFts", chords: ["Meta+Shift+KeyF"] },
  { actionId: "view.structure", chords: ["Meta+Digit1"] },
  { actionId: "view.sequence", chords: ["Meta+Digit2"] },
  { actionId: "view.toggleSplitOrientation", chords: ["Meta+Backslash"] },
  { actionId: "inspector.tab.1", chords: ["Control+Digit1"], keyWhen: "hasSelectedFlow" },
  { actionId: "inspector.tab.2", chords: ["Control+Digit2"], keyWhen: "hasSelectedFlow" },
  { actionId: "inspector.tab.3", chords: ["Control+Digit3"], keyWhen: "hasSelectedFlow" },
  { actionId: "inspector.tab.4", chords: ["Control+Digit4"], keyWhen: "hasSelectedFlow" },
  { actionId: "inspector.tab.5", chords: ["Control+Digit5"], keyWhen: "hasSelectedFlow" },
  { actionId: "inspector.tab.6", chords: ["Control+Digit6"], keyWhen: "hasSelectedFlow" },
  { actionId: "inspector.aiPromptDiff", chords: ["Meta+KeyD"], keyWhen: "selectedFlowIsAi" },
  { actionId: "capture.toggleSystemProxy", chords: ["Meta+Shift+KeyS"] },
  { actionId: "tools.sslProxying", chords: ["Meta+Shift+KeyL"] },
  { actionId: "tools.mapLocal", chords: ["Meta+Alt+KeyL"] },
  { actionId: "tools.mapRemote", chords: ["Meta+Alt+KeyM"] },
  { actionId: "tools.rewrite", chords: ["Meta+Alt+KeyW"] },
  { actionId: "io.importSession", chords: ["Meta+KeyO"] },
  { actionId: "io.exportSession", chords: ["Meta+KeyS"] },
  { actionId: "appearance.toggleTheme", chords: ["Control+Backquote"] },
];
