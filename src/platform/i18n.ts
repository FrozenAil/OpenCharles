export type LocaleId = "zh-CN" | "en-US";

export const LOCALE_STORAGE_KEY = "och.locale";

export function detectInitialLocale(): LocaleId {
  try {
    const saved = localStorage.getItem(LOCALE_STORAGE_KEY);
    if (saved === "zh-CN" || saved === "en-US") {
      return saved;
    }
  } catch {
    // Ignore storage access errors in restricted WebViews.
  }
  try {
    const navLang =
      typeof navigator !== "undefined"
        ? navigator.language || (navigator.languages && navigator.languages[0]) || ""
        : "";
    if (navLang.toLowerCase().includes("zh")) {
      return "zh-CN";
    }
  } catch {
    // Ignore navigator errors.
  }
  return "en-US";
}

export function applyLocaleToDom(locale: LocaleId): void {
  if (typeof document !== "undefined") {
    document.documentElement.lang = locale;
  }
  try {
    localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  } catch {
    // Ignore storage quota errors in restricted WebViews.
  }
}

export interface Messages {
  common: {
    copy: string;
    copied: string;
    close: string;
    cancel: string;
    done: string;
    save: string;
    clear: string;
    refresh: string;
    remove: string;
    delete: string;
    add: string;
    start: string;
    stop: string;
    on: string;
    off: string;
    loading: string;
    unknown: string;
    dismiss: string;
    prev: string;
    next: string;
    all: string;
    none: string;
    apply: string;
    reload: string;
  };
  toolbar: {
    rec: string;
    paused: string;
    toggleRecordingTitle: string;
    clearSessionLabel: string;
    clearSessionTitle: string;
    viewModeAria: string;
    structure: string;
    sequence: string;
    splitHorizontal: string;
    splitVertical: string;
    splitThreePane: string;
    proxyLabel: string;
    proxyChainedTag: string;
    proxyTitleDryRun: string;
    proxyTitleLive: string;
    proxyTitleConflict: string;
    proxyPopoverTitle: string;
    proxyModeDryRunBadge: string;
    proxyModeDryRunDesc: string;
    proxyModeLiveBadge: string;
    proxyModeLiveDesc: string;
    proxyToggleOn: string;
    proxyToggleOff: string;
    proxyToggleLiveWarning: string;
    proxyListenerLabel: string;
    inboundProtocolsBadge: string;
    inboundProtocolsHint: string;
    proxyConflictTitle: string;
    proxyConflictBody: (detected: string) => string;
    proxyUseDetectedBtn: (detected: string) => string;
    upstreamLabel: string;
    upstreamPlaceholder: string;
    upstreamHint: string;
    upstreamAuthNote: string;
    upstreamChainedOk: (url: string) => string;
    upstreamSave: string;
    upstreamClear: string;
    terminalCommandsTitle: string;
    sslOn: (count: number) => string;
    sslOff: string;
    trustCaSuffix: string;
    rulesCount: (count: number) => string;
    rulesOff: string;
    rulesTitlePrefix: string;
    bpShort: string;
    bpPending: (count: number) => string;
    throttleShort: string;
    throttleActive: (label: string) => string;
    mcpOff: string;
    mcpPort: (port: string) => string;
    mcpServerTitle: string;
    mcpRunning: (addr: string) => string;
    mcpStopped: string;
    mcpGateBadge: string;
    claudeCodeCli: string;
    cursorMcpJson: string;
    codexToml: string;
    streamableHttpUrl: string;
    certGuideAria: string;
    actionsTrigger: string;
    toggleThemeAria: string;
    toggleLocaleAria: string;
    localeSwitchLabel: string;
  };
  navigator: {
    structureAria: string;
    sequenceAria: string;
    colId: string;
    colMethod: string;
    colStatus: string;
    colHost: string;
    colPath: string;
    colProcess: string;
    colProto: string;
    colSize: string;
    colTime: string;
    loadingWindow: (index: number) => string;
    noMatchingTraffic: string;
    noMatchingHint: string;
    livePill: (count: number) => string;
    mitmTitle: string;
    tunnelTitle: string;
    throttledTitle: string;
    focusedHosts: string;
    allHosts: string;
    otherHosts: string;
    flowsSuffix: (count: string) => string;
    errSuffix: (count: number) => string;
    ctxRepeat: string;
    ctxCompose: string;
    ctxCopyCurl: string;
    ctxCopyRedactedCurl: string;
    ctxSetDiffBaseline: string;
    ctxCompareWithBaseline: (id: number) => string;
    ctxCompareRequests: string;
    ctxToggleFocus: (host: string) => string;
    ctxFocusHost: string;
    ctxUnfocusHost: string;
    ctxEnableSsl: string;
    ctxDisableSsl: string;
    ctxMapLocal: string;
    ctxMapRemote: string;
    ctxCopyHost: string;
    filterPlaceholder: string;
    ftsPlaceholder: string;
    clearFilterAria: string;
    ftsChip: string;
    aiChip: string;
    focusedCount: (count: number) => string;
    focusClearTitle: string;
    pausedChip: string;
  };
  emptyGuide: {
    title: string;
    dryRunSummary: string;
    liveSummary: string;
    listenerLabel: string;
    testCommandsLabel: string;
    copyCurlTest: string;
    copySocksTest: string;
    copyOchRun: string;
    inboundSocksNote: string;
    conflictTitle: string;
    conflictDesc: (detected: string) => string;
    chainNowBtn: (detected: string) => string;
    upstreamActive: (url: string) => string;
    openProxySettings: string;
    openCertGuide: string;
  };
  inspector: {
    paneAria: string;
    emptyTitle: string;
    emptyDesc: string;
    tabOverview: string;
    tabRequest: string;
    tabResponse: string;
    tabGrpc: string;
    tabWsFrames: string;
    tabTiming: string;
    tabTls: string;
    tabAiTrace: string;
    repeat: string;
    repeatTitle: string;
    compose: string;
    composeTitle: string;
    curl: string;
    curlTitle: string;
    setBaseline: string;
    baselineActive: (id: number) => string;
    compare: string;
    compareTitle: string;
    tunnelCardTitle: string;
    tunnelCardDesc: (host: string) => string;
    enableSslForHost: (host: string) => string;
    generalTitle: string;
    flowId: string;
    url: string;
    httpVersion: string;
    status: string;
    duration: string;
    process: string;
    ruleHit: string;
    aiProtocol: string;
    sizesReqRes: string;
    casStorage: string;
    inlineL2: string;
    storedSuffix: string;
    headersCount: (count: number) => string;
    queryCount: (count: number) => string;
    bodySize: (size: string) => string;
    trailersCount: (count: number) => string;
    redactedOn: string;
    redactedOff: string;
    filterHeadersPlaceholder: string;
    headersCasingNote: (shown: number, total: number) => string;
    emptyBody: (part: "request" | "response") => string;
    modePretty: string;
    modeTree: string;
    modeSse: (count: number) => string;
    modeForm: string;
    modeMultipart: string;
    modeGraphql: string;
    modeMsgpack: string;
    modeRaw: string;
    modeHex: string;
    formTitle: (count: number) => string;
    formFilterPlaceholder: string;
    formDuplicateTag: (idx: number) => string;
    multipartBoundary: (boundary: string, count: number) => string;
    multipartTruncated: string;
    multipartBinary: string;
    multipartText: string;
    multipartPreviewTruncated: string;
    graphqlBatchItem: (idx: number) => string;
    graphqlQueryLabel: string;
    graphqlVariablesLabel: string;
    graphqlNoVariables: string;
    msgpackStats: (bytes: string, elements: number) => string;
    msgpackViewTree: string;
    msgpackViewJson: string;
    truncatedBanner: (size: string) => string;
    chunkedBanner: (size: string) => string;
    prevChunk: string;
    nextChunk: string;
    jsonSearchPlaceholder: string;
    jsonCollapseAll: string;
    jsonNodes: (count: number) => string;
    jsonInvalid: (err: string) => string;
    loadingCodeEditor: string;
    loadingHexViewer: string;
    loadingGrpc: string;
    loadingWs: string;
    loadingAi: string;
    waterfallTitle: string;
    wfDns: string;
    wfTcp: string;
    wfTls: string;
    wfTtft: string;
    wfTtfb: string;
    wfStreamGen: string;
    wfDownload: string;
    tlsTitle: string;
    tlsDecision: string;
    tlsDecisionPinned: string;
    tlsDecisionMitm: string;
    tlsDecisionTunnel: string;
    tlsVersion: string;
    ja3Hash: string;
    ja3Raw: string;
    cipherSuites: string;
    tlsEmpty: string;
  };
  grpc: {
    loading: string;
    tierProto: string;
    tierReflection: string;
    tierWire: string;
    manageProto: (count: number) => string;
    addRoot: string;
    protoPlaceholder: string;
    trailersOnly: string;
    connectEndStream: string;
    reqMessages: (count: number) => string;
    resMessages: (count: number) => string;
    trailers: (count: number) => string;
    noTrailers: string;
    compressed: string;
  };
  ws: {
    send: string;
    recv: string;
    searchPlaceholder: string;
    noFrames: string;
  };
  ai: {
    empty: string;
    promptDiff: string;
    toolsRegistered: (count: number, tokens: string) => string;
    systemPrompt: (tokens: string, sharePct: number) => string;
    conversationHistory: (turns: number) => string;
    expandEarlier: (count: number) => string;
    thinkingTrace: string;
    assistantOutput: string;
    noTextEmitted: string;
    validJson: string;
    malformedJson: string;
    cacheHit: (pct: number, tokens: string) => string;
    estimatedTag: string;
    costLabel: string;
    diffTitle: (id: number | string) => string;
    diffBaseLabel: string;
    diffVsTarget: (id: number | string) => string;
    diffEmpty: string;
  };
  rules: {
    title: string;
    importCharlesXml: string;
    exportRules: string;
    tabMapLocal: string;
    tabMapRemote: string;
    tabRewrite: string;
    tabBreakpoints: string;
    tabScripts: string;
    tabBlockList: string;
    tabAllowList: string;
    tabNoCaching: string;
    tabDnsSpoofing: string;
    tabMirror: string;
    tabReverseProxies: string;
    tabClientCerts: string;
    tabThrottle: string;
    enablePrefix: (name: string) => string;
    toolMapLocal: string;
    toolMapRemote: string;
    toolRewrite: string;
    toolBreakpoints: string;
    toolScripts: string;
    toolBlockList: string;
    toolAllowList: string;
    toolNoCaching: string;
    toolDnsSpoofing: string;
    toolMirror: string;
    toolReverseProxies: string;
    toolClientCerts: string;
    ruleName: string;
    ruleNamePlaceholder: string;
    hostPattern: string;
    pathGlob: string;
    localFilePath: string;
    destHost: string;
    headerName: string;
    headerValue: string;
    httpStatus: string;
    destPort: string;
    phaseRequest: string;
    phaseResponse: string;
    bpTimeoutHint: string;
    addRule: string;
    testerTitle: string;
    testUrl: string;
    loadingEditor: string;
    importSummary: (
      ssl: number,
      ml: number,
      mr: number,
      rw: number,
      bp: number,
      th: number,
      warnCount: number,
    ) => string;
    importReportTitle: string;
    importCountSsl: string;
    importCountMapLocal: string;
    importCountMapRemote: string;
    importCountRewrite: string;
    importCountBreakpoints: string;
    importCountThrottle: string;
    importCountBlockList: string;
    importCountAllowList: string;
    importCountDnsSpoofing: string;
    importCountNoCaching: string;
    importCountMirror: string;
    importCountReverseProxies: string;
    importCountClientCerts: string;
    importWarningsTitle: (count: number) => string;
    testerBlockedBy: (id: string) => string;
    testerAllowBlocked: string;
    testerNoCaching: string;
    testerDnsSpoof: (target: string) => string;
    testerMirrorMatched: string;
    testerClientCert: (id: string) => string;
  };
  classicTools: {
    precedenceTitle: string;
    precedenceDesc: string;
    allowListInactiveHint: string;
    allowListActiveHint: (count: number) => string;
    actionLabel: string;
    actionRejectStatus: string;
    actionCloseConn: string;
    statusCodeLabel: string;
    blockMessageLabel: string;
    allowUnmatchedActionLabel: string;
    saveAllowSettings: string;
    emptyList: string;
    noCachingGlobalDesc: string;
    noCachingOnlySelected: string;
    noCachingHostPlaceholder: string;
    saveNoCaching: string;
    dnsHostLabel: string;
    dnsAddrLabel: string;
    dnsHint: string;
    mirrorDirLabel: string;
    mirrorPickDir: string;
    mirrorMaxMbLabel: string;
    mirrorMaxMbHint: string;
    mirrorOnlySelected: string;
    mirrorSaveSettings: string;
    mirrorAddRuleTitle: string;
    rpLocalPort: string;
    rpRemoteScheme: string;
    rpRemoteHost: string;
    rpRemotePort: string;
    rpPreserveHost: string;
    rpLiveBound: (addr: string) => string;
    rpBindError: (err: string) => string;
    rpStopped: string;
    rpRefreshStatus: string;
    certHostLabel: string;
    certPortLabel: string;
    certPathLabel: string;
    certKeyPathLabel: string;
    certInlinePemLabel: string;
    certKeyPemLabel: string;
    certKeyWriteOnlyHint: string;
    certKeyStoredBadge: string;
    certPickFile: string;
    certP12WarningTitle: string;
    certP12GuideToggle: string;
    certP12GuideDesc: string;
    certP12CopyCmds: string;
    certAddBtn: string;
    certEditPreserveKeyNote: string;
  };
  flowDiff: {
    title: string;
    baselineLabel: string;
    targetLabel: string;
    swapBtn: string;
    redactedToggle: string;
    rawToggle: string;
    prettyToggle: string;
    tabHeaders: string;
    tabRequestBody: string;
    tabResponseBody: string;
    sectionReqHeaders: string;
    sectionResHeaders: string;
    statusLabel: string;
    durationLabel: string;
    reqSizeLabel: string;
    resSizeLabel: string;
    diffAdded: string;
    diffRemoved: string;
    diffModified: string;
    diffSame: string;
    noHeadersDiff: string;
    emptySelectHint: string;
    truncatedNotice: (kb: number) => string;
  };
  scripts: {
    newScript: string;
    saveScript: string;
    name: string;
    hostPattern: string;
    pathGlob: string;
    includeBody: string;
    failOpen: string;
    consoleTitle: (count: number) => string;
    consoleEmpty: string;
  };
  ssl: {
    title: string;
    enableMitm: string;
    stripAltSvc: string;
    tabInclude: (count: number) => string;
    tabExclude: (count: number) => string;
    hostPlaceholder: string;
    portPlaceholder: string;
    noRules: (tab: string) => string;
    pinnedTitle: string;
    noPinned: string;
    pinnedTag: (count: number) => string;
    unpin: string;
  };
  breakpoints: {
    title: (count: number) => string;
    configureRules: string;
    stats: (overflow: number, timedOut: number) => string;
    abortAll: string;
    executeAll: string;
    abort: string;
    execute: string;
    emptyTitle: string;
    timeoutPolicy: (action: string) => string;
    manageRules: string;
    reqPaused: string;
    resPaused: string;
    ruleLabel: (name: string) => string;
    autoActionIn: (action: string, secs: number) => string;
    redactedNotice: string;
    streamingNotice: string;
    oversizeNotice: (bytes: string) => string;
    prefixNotice: (bytes: string) => string;
    method: string;
    host: string;
    port: string;
    path: string;
    query: string;
    httpStatus: string;
    headers: (count: number) => string;
    addHeader: string;
  };
  throttle: {
    title: string;
    applyBtn: string;
    enableLabel: string;
    active: string;
    off: string;
    presetThreeG: string;
    presetSlowFourG: string;
    presetFastFourG: string;
    presetHighLatency: string;
    presetCustom: string;
    downlinkLabel: string;
    uplinkLabel: string;
    latencyLabel: string;
    jitterLabel: string;
    onlySelectedHosts: string;
    hostPlaceholder: string;
    addHost: string;
    note: string;
  };
  compose: {
    title: string;
    pasteCurl: string;
    sendBtn: string;
    sending: string;
    urlPlaceholder: string;
    headersTitle: string;
    addHeader: string;
    headerNamePlaceholder: string;
    valuePlaceholder: string;
    bodyTitle: string;
    formatJson: string;
    repeatTitle: (id: number | string) => string;
    iterations: string;
    concurrency: string;
    delayMs: string;
    running: string;
    startBtn: string;
    cancelled: string;
    avgLatency: string;
  };
  cert: {
    title: string;
    exportPem: string;
    tabLocal: string;
    tabMobile: string;
    trustedBadge: string;
    manualTrustBadge: string;
    pathLabel: string;
    fingerprintLabel: string;
    trustCmdTitle: string;
    cliCaptureTitle: string;
    allowLanLabel: string;
    pairUrlLabel: string;
    step1Prefix: string;
    step2Prefix: string;
    step2Mid: string;
    step2Or: string;
    step3Prefix: string;
    step3Body: string;
    androidTitle: string;
  };
  statusBar: {
    embedded: string;
    attachedPid: (pid: number) => string;
    listening: string;
    l1: string;
    matched: string;
    mem: string;
    throttle: (label: string) => string;
    keymap: (name: string) => string;
    densityCompact: string;
    densityDefault: string;
    themeDark: string;
    themeLight: string;
  };
  palette: {
    title: string;
    placeholder: string;
    groupActions: string;
    groupHosts: string;
    focusHost: (host: string, count: number) => string;
  };
  watchdogBanner: string;
  toasts: {
    copied: (label: string) => string;
    keymapSwitched: (name: string) => string;
    localeSwitched: (name: string) => string;
    recordingOn: string;
    recordingOff: string;
    sessionCleared: string;
    sysProxyOn: (mode: string, addr: string) => string;
    sysProxyOff: (mode: string) => string;
    upstreamSaved: (url: string) => string;
    upstreamCleared: string;
    upstreamError: (msg: string) => string;
    mcpOn: string;
    mcpOff: string;
    focusAdded: (host: string) => string;
    focusRemoved: (host: string) => string;
    ftsMatched: (count: number) => string;
    sslPinningBypassed: (host: string) => string;
    sslEnabledHost: (host: string) => string;
    sslDisabledHost: (host: string) => string;
    sslSaved: string;
    sslUnpinned: (host: string) => string;
    replayedFlow: (fromId: number, toId: number) => string;
    diffBaselineSet: (id: number) => string;
    diffBaselineCleared: string;
    exportDesktopHint: string;
  };
}

const EN_US: Messages = {
  common: {
    copy: "Copy",
    copied: "Copied",
    close: "Close",
    cancel: "Cancel",
    done: "Done",
    save: "Save",
    clear: "Clear",
    refresh: "Refresh",
    remove: "Remove",
    delete: "Delete",
    add: "Add",
    start: "Start",
    stop: "Stop",
    on: "ON",
    off: "OFF",
    loading: "Loading…",
    unknown: "Unknown",
    dismiss: "Dismiss",
    prev: "Prev",
    next: "Next",
    all: "All",
    none: "none",
    apply: "Apply",
    reload: "Reload",
  },
  toolbar: {
    rec: "Rec",
    paused: "Paused",
    toggleRecordingTitle: "Toggle Recording",
    clearSessionLabel: "Clear session",
    clearSessionTitle: "Clear Session",
    viewModeAria: "View mode",
    structure: "Structure",
    sequence: "Sequence",
    splitHorizontal: "Horizontal split",
    splitVertical: "Vertical split",
    splitThreePane: "Three-pane layout",
    proxyLabel: "Proxy",
    proxyChainedTag: "Up",
    proxyTitleDryRun: "DryRun safe preview — click for setup & upstream proxy",
    proxyTitleLive: "Live system proxy — click for status & upstream proxy",
    proxyTitleConflict: "Existing OS proxy detected — configure upstream proxy to stay online",
    proxyPopoverTitle: "Capture & Upstream Proxy",
    proxyModeDryRunBadge: "DryRun Safe Preview",
    proxyModeDryRunDesc:
      "Does not modify macOS global system proxy automatically. Browsers will not appear here until pointed at the listener below or launched with Live mode.",
    proxyModeLiveBadge: "Live System Proxy",
    proxyModeLiveDesc: "Controls macOS system proxy with och-watchdog crash rollback protection.",
    proxyToggleOn: "Disable Proxy",
    proxyToggleOff: "Enable Proxy",
    proxyToggleLiveWarning: "Live mode updates OS network proxy settings",
    proxyListenerLabel: "Listener",
    inboundProtocolsBadge: "HTTP / HTTPS / SOCKS5",
    inboundProtocolsHint:
      "Single listener port auto-sniffs HTTP, HTTPS CONNECT, and SOCKS5 (0x05).",
    proxyConflictTitle: "External OS Proxy Detected",
    proxyConflictBody: (detected) =>
      `Another proxy (${detected}) is currently active on macOS. Pointing browsers here without chaining an upstream proxy can disconnect external traffic.`,
    proxyUseDetectedBtn: (detected) => `Use ${detected} as Upstream`,
    upstreamLabel: "Upstream Proxy URL (HTTP / SOCKS5)",
    upstreamPlaceholder: "http://user:pass@127.0.0.1:7897 or socks5://user:pass@127.0.0.1:7897",
    upstreamHint: "Loopback targets (localhost, 127.0.0.1) bypass upstream automatically.",
    upstreamAuthNote: "Passwords are stored securely and only displayed redacted (***).",
    upstreamChainedOk: (url) => `Chaining outbound traffic via ${url}`,
    upstreamSave: "Save",
    upstreamClear: "Clear",
    terminalCommandsTitle: "Quick Capture Commands",
    sslOn: (count) => `SSL: ${count}`,
    sslOff: "SSL: OFF",
    trustCaSuffix: "· Trust CA",
    rulesCount: (count) => `Rules: ${count}`,
    rulesOff: "Rules: Off",
    rulesTitlePrefix: "Rules",
    bpShort: "BP",
    bpPending: (count) => `BP: ${count}`,
    throttleShort: "Throttle",
    throttleActive: (label) => `Thr: ${label}`,
    mcpOff: "MCP Off",
    mcpPort: (port) => `MCP :${port}`,
    mcpServerTitle: "MCP Server",
    mcpRunning: (addr) => `(${addr})`,
    mcpStopped: "(Stopped)",
    mcpGateBadge: "och-redact SHA-256 Gate: Enforced",
    claudeCodeCli: "Claude Code CLI",
    cursorMcpJson: "Cursor mcp.json",
    codexToml: "Codex config.toml",
    streamableHttpUrl: "Streamable HTTP URL",
    certGuideAria: "CA certificate and mobile setup",
    actionsTrigger: "Actions…",
    toggleThemeAria: "Toggle theme",
    toggleLocaleAria: "Switch language",
    localeSwitchLabel: "中 / EN",
  },
  navigator: {
    structureAria: "Structure view",
    sequenceAria: "Sequence view",
    colId: "#",
    colMethod: "Method",
    colStatus: "Status",
    colHost: "Host",
    colPath: "Path",
    colProcess: "Process",
    colProto: "Proto / AI",
    colSize: "Size",
    colTime: "Time",
    loadingWindow: (index) => `Loading window #${index}…`,
    noMatchingTraffic: "No matching traffic",
    noMatchingHint: "Send requests via proxy listener or relax active filters.",
    livePill: (count) => `Live (+${count})`,
    mitmTitle: "Decrypted HTTPS MITM",
    tunnelTitle: "Passthrough TLS / HTTP",
    throttledTitle: "Throttled connection",
    focusedHosts: "Focused Hosts",
    allHosts: "All Hosts",
    otherHosts: "Other Hosts",
    flowsSuffix: (count) => `${count} flows`,
    errSuffix: (count) => `(${count} err)`,
    ctxRepeat: "Repeat Request",
    ctxCompose: "Compose…",
    ctxCopyCurl: "Copy as cURL",
    ctxCopyRedactedCurl: "Copy Redacted cURL",
    ctxSetDiffBaseline: "Set Diff Baseline",
    ctxCompareWithBaseline: (id) => `Compare with Baseline (#${id})`,
    ctxCompareRequests: "Compare Requests…",
    ctxToggleFocus: (host) => `Toggle Focus: ${host}`,
    ctxFocusHost: "Focus Host",
    ctxUnfocusHost: "Unfocus Host",
    ctxEnableSsl: "Enable SSL Proxying",
    ctxDisableSsl: "Disable SSL Proxying",
    ctxMapLocal: "Map Local…",
    ctxMapRemote: "Map Remote…",
    ctxCopyHost: "Copy Host",
    filterPlaceholder: "Filter URL / Host / Method…",
    ftsPlaceholder: "FTS5 search bodies/headers (Enter)…",
    clearFilterAria: "Clear filter",
    ftsChip: "FTS",
    aiChip: "AI",
    focusedCount: (count) => `Focused (${count})`,
    focusClearTitle: "Click to clear active Focus Hosts",
    pausedChip: "Paused",
  },
  emptyGuide: {
    title: "No flows captured yet",
    dryRunSummary:
      "Running in DryRun safe preview mode — macOS global system proxy is NOT changed automatically, so regular browser requests will bypass OpenCharles.",
    liveSummary:
      "Running in Live system proxy mode — enable Proxy in the toolbar to route OS traffic through OpenCharles.",
    listenerLabel: "Proxy Listener",
    testCommandsLabel: "Verify capture in one second:",
    copyCurlTest: "Copy curl -x test",
    copySocksTest: "Copy SOCKS5 test",
    copyOchRun: "Copy och run",
    inboundSocksNote: "Single port accepts HTTP, HTTPS CONNECT, and SOCKS5 inbound traffic.",
    conflictTitle: "Existing OS proxy detected",
    conflictDesc: (detected) =>
      `macOS currently routes traffic through ${detected} (e.g. Clash). Chain it as an upstream proxy so external sites stay reachable.`,
    chainNowBtn: (detected) => `Chain ${detected}`,
    upstreamActive: (url) => `Upstream chained: ${url}`,
    openProxySettings: "Proxy & Upstream Settings",
    openCertGuide: "Root CA & Mobile QR",
  },
  inspector: {
    paneAria: "Flow inspector",
    emptyTitle: "Select a flow to inspect",
    emptyDesc:
      "Click any row in Structure or Sequence to view Headers, Body, Timing, TLS/JA3, or AI Trace.",
    tabOverview: "Overview",
    tabRequest: "Request",
    tabResponse: "Response",
    tabGrpc: "gRPC",
    tabWsFrames: "WS Frames",
    tabTiming: "Timing",
    tabTls: "TLS",
    tabAiTrace: "✦ AI Trace",
    repeat: "Repeat",
    repeatTitle: "Repeat request",
    compose: "Compose",
    composeTitle: "Compose / Edit",
    curl: "cURL",
    curlTitle: "Copy as cURL",
    setBaseline: "Baseline",
    baselineActive: (id) => `Base #${id}`,
    compare: "Compare",
    compareTitle: "Compare two HTTP requests side by side",
    tunnelCardTitle: "Passthrough TLS Tunnel (Not Decrypted)",
    tunnelCardDesc: (host) =>
      `Enable SSL Proxying for ${host} to inspect HTTP headers, payloads, and AI traces.`,
    enableSslForHost: (host) => `Enable SSL Proxying for ${host}`,
    generalTitle: "General",
    flowId: "Flow ID",
    url: "URL",
    httpVersion: "HTTP Version",
    status: "Status",
    duration: "Duration",
    process: "Process",
    ruleHit: "Rule Hit",
    aiProtocol: "AI Protocol",
    sizesReqRes: "Sizes (Req / Res)",
    casStorage: "L3 CAS Storage",
    inlineL2: ", inline L2",
    storedSuffix: " stored",
    headersCount: (count) => `Headers (${count})`,
    queryCount: (count) => `Query (${count})`,
    bodySize: (size) => `Body (${size})`,
    trailersCount: (count) => `Trailers (${count})`,
    redactedOn: "Redacted Preview: ON",
    redactedOff: "Redacted Preview: OFF",
    filterHeadersPlaceholder: "Filter headers…",
    headersCasingNote: (shown, total) => `${shown} / ${total} headers (original casing preserved)`,
    emptyBody: (part) => `Empty ${part} body`,
    modePretty: "Pretty",
    modeTree: "Tree",
    modeSse: (count) => `SSE Events (${count})`,
    modeForm: "Form",
    modeMultipart: "Multipart",
    modeGraphql: "GraphQL",
    modeMsgpack: "MessagePack",
    modeRaw: "Raw",
    modeHex: "Hex",
    formTitle: (count) => `${count} field(s) — duplicate keys & wire order preserved`,
    formFilterPlaceholder: "Filter form fields…",
    formDuplicateTag: (idx) => `dup #${idx}`,
    multipartBoundary: (boundary, count) => `Boundary: --${boundary} · ${count} part(s)`,
    multipartTruncated: "Part list truncated at 256 parts.",
    multipartBinary: "Binary",
    multipartText: "Text",
    multipartPreviewTruncated: "(preview truncated to 4 KB)",
    graphqlBatchItem: (idx) => `Op #${idx + 1}`,
    graphqlQueryLabel: "Query / Operation",
    graphqlVariablesLabel: "Variables (JSON)",
    graphqlNoVariables: "No variables",
    msgpackStats: (bytes, elements) => `${bytes} input · ${elements} decoded element(s)`,
    msgpackViewTree: "Tree",
    msgpackViewJson: "Pretty JSON",
    truncatedBanner: (size) =>
      `Stream exceeded 32 MB storage cap (total transferred: ${size}). Inspecting captured prefix.`,
    chunkedBanner: (size) =>
      `Large payload (${size}) — Chunked 64 KB window active (AST parsing disabled)`,
    prevChunk: "Prev 64 KB",
    nextChunk: "Next 64 KB",
    jsonSearchPlaceholder: "Search keys or values…",
    jsonCollapseAll: "Collapse All",
    jsonNodes: (count) => `${count} nodes`,
    jsonInvalid: (err) => `Invalid JSON for tree view: ${err}`,
    loadingCodeEditor: "Loading Code editor…",
    loadingHexViewer: "Loading Hex viewer…",
    loadingGrpc: "Loading gRPC inspector…",
    loadingWs: "Loading WebSocket frames…",
    loadingAi: "Loading AI Trace…",
    waterfallTitle: "Waterfall Breakdown",
    wfDns: "DNS Lookup",
    wfTcp: "TCP Connect",
    wfTls: "TLS Handshake",
    wfTtft: "TTFT / Wait",
    wfTtfb: "TTFB (Wait)",
    wfStreamGen: "Streaming Gen",
    wfDownload: "Content Download",
    tlsTitle: "TLS Handshake & Fingerprint",
    tlsDecision: "MITM Decision",
    tlsDecisionPinned: "Auto-Bypassed (Pinning)",
    tlsDecisionMitm: "Decrypted (MITM)",
    tlsDecisionTunnel: "Passthrough Tunnel",
    tlsVersion: "TLS Version",
    ja3Hash: "JA3 Hash",
    ja3Raw: "JA3 Raw",
    cipherSuites: "Cipher Suites",
    tlsEmpty: "No TLS metadata recorded for this plain HTTP flow.",
  },
  grpc: {
    loading: "Decoding gRPC / ConnectRPC frames…",
    tierProto: "Proto",
    tierReflection: "Reflection",
    tierWire: "Wire Heuristic",
    manageProto: (count) => `Manage .proto (${count})`,
    addRoot: "Add Root",
    protoPlaceholder: "/path/to/proto",
    trailersOnly: "Trailers-Only",
    connectEndStream: "ConnectRPC EndStreamResponse",
    reqMessages: (count) => `Request Messages (${count})`,
    resMessages: (count) => `Response Messages (${count})`,
    trailers: (count) => `HTTP/2 Trailers (${count})`,
    noTrailers: "No trailers recorded.",
    compressed: " (compressed)",
  },
  ws: {
    send: "↑ Send",
    recv: "↓ Recv",
    searchPlaceholder: "Search frames…",
    noFrames: "No frames match the active filter.",
  },
  ai: {
    empty: "No structured LLM trace captured for this flow.",
    promptDiff: "Prompt Diff",
    toolsRegistered: (count, tokens) => `${count} Tools Registered (~${tokens} prompt tokens)`,
    systemPrompt: (tokens, sharePct) => `System Prompt (${tokens} tok · ${sharePct}% of input)`,
    conversationHistory: (turns) => `Conversation History (${turns} turns)`,
    expandEarlier: (count) => `Expand ${count} earlier turns…`,
    thinkingTrace: "Thinking / Reasoning Trace",
    assistantOutput: "Assistant Output",
    noTextEmitted: "(no text content emitted)",
    validJson: "Valid JSON",
    malformedJson: "Malformed JSON",
    cacheHit: (pct, tokens) => `Cache Hit ${pct}% (${tokens} tok)`,
    estimatedTag: " (est)",
    costLabel: "Cost:",
    diffTitle: (id) => `Prompt Cache Diff — Flow #${id}`,
    diffBaseLabel: "Base Request:",
    diffVsTarget: (id) => `vs Target Flow #${id}`,
    diffEmpty: "Capture at least two AI requests to compare prompt prefixes.",
  },
  rules: {
    title: "Rules & Scripts Manager",
    importCharlesXml: "Import Charles XML…",
    exportRules: "Export Rules…",
    tabMapLocal: "Map Local",
    tabMapRemote: "Map Remote",
    tabRewrite: "Rewrite",
    tabBreakpoints: "Breakpoints",
    tabScripts: "Scripts (JS)",
    tabBlockList: "Block List",
    tabAllowList: "Allow List",
    tabNoCaching: "No Caching",
    tabDnsSpoofing: "DNS Spoofing",
    tabMirror: "Mirror",
    tabReverseProxies: "Reverse Proxies",
    tabClientCerts: "Client Certs",
    tabThrottle: "Throttle…",
    enablePrefix: (name) => `Enable ${name}`,
    toolMapLocal: "Map Local",
    toolMapRemote: "Map Remote",
    toolRewrite: "Rewrite",
    toolBreakpoints: "Breakpoints",
    toolScripts: "QuickJS Scripts",
    toolBlockList: "Block List",
    toolAllowList: "Allow List",
    toolNoCaching: "No Caching",
    toolDnsSpoofing: "DNS Spoofing",
    toolMirror: "Mirror",
    toolReverseProxies: "Reverse Proxies",
    toolClientCerts: "Client Certificates (mTLS)",
    ruleName: "Rule Name",
    ruleNamePlaceholder: "Descriptive name",
    hostPattern: "Host Pattern",
    pathGlob: "Path Glob",
    localFilePath: "Local File Path (blank = inline JSON)",
    destHost: "Dest Host",
    headerName: "Header Name",
    headerValue: "Header Value",
    httpStatus: "HTTP Status",
    destPort: "Dest Port",
    phaseRequest: "Request",
    phaseResponse: "Response",
    bpTimeoutHint: "30 s default AutoContinue",
    addRule: "+ Add Rule",
    testerTitle: "Live Rule Tester (evaluated in Rust via regex + fancy-regex)",
    testUrl: "Test URL",
    loadingEditor: "Loading CodeMirror 6…",
    importSummary: (ssl, ml, mr, rw, bp, th, warnCount) =>
      `Imported: SSL +${ssl}, MapLocal +${ml}, MapRemote +${mr}, Rewrite +${rw} sets, Breakpoints +${bp}, Throttle +${th}${warnCount > 0 ? ` (${warnCount} note(s))` : ""}`,
    importReportTitle: "Charles XML Import Report",
    importCountSsl: "SSL Locations",
    importCountMapLocal: "Map Local",
    importCountMapRemote: "Map Remote",
    importCountRewrite: "Rewrite Sets",
    importCountBreakpoints: "Breakpoints",
    importCountThrottle: "Throttle Hosts",
    importCountBlockList: "Block List",
    importCountAllowList: "Allow List",
    importCountDnsSpoofing: "DNS Spoofing",
    importCountNoCaching: "No Caching",
    importCountMirror: "Mirror",
    importCountReverseProxies: "Reverse Proxies",
    importCountClientCerts: "Client Certs",
    importWarningsTitle: (count) => `Warnings & Conversion Notes (${count})`,
    testerBlockedBy: (id) => `Blocked(${id})`,
    testerAllowBlocked: "Blocked(AllowList)",
    testerNoCaching: "NoCaching",
    testerDnsSpoof: (target) => `DNS→${target}`,
    testerMirrorMatched: "Mirror",
    testerClientCert: (id) => `mTLS(${id})`,
  },
  classicTools: {
    precedenceTitle: "Priority: Block List > Allow List > Normal Pipeline",
    precedenceDesc:
      "Allow List only filters traffic when enabled AND non-empty. Block List rules always take precedence.",
    allowListInactiveHint: "Allow List is currently pass-through (disabled or empty).",
    allowListActiveHint: (count) => `Allow List filtering active (${count} rule(s) permitted).`,
    actionLabel: "Action",
    actionRejectStatus: "Reject with HTTP Status",
    actionCloseConn: "Close Connection",
    statusCodeLabel: "Status Code",
    blockMessageLabel: "Response Message",
    allowUnmatchedActionLabel: "Action for unmatched requests",
    saveAllowSettings: "Save Policy",
    emptyList: "No rules configured yet.",
    noCachingGlobalDesc:
      "Strips conditional request headers (If-Modified-Since / If-None-Match) and injects Cache-Control: no-cache, no-store, must-revalidate.",
    noCachingOnlySelected: "Only apply No Caching to selected hosts",
    noCachingHostPlaceholder: "*.api.example.com",
    saveNoCaching: "Save No Caching",
    dnsHostLabel: "Host / Wildcard",
    dnsAddrLabel: "Target IPv4 / IPv6 / Hostname",
    dnsHint: "Overrides TCP dial address only; preserves original HTTP Host header and TLS SNI.",
    mirrorDirLabel: "Output Directory",
    mirrorPickDir: "Browse…",
    mirrorMaxMbLabel: "Max File Size (MiB)",
    mirrorMaxMbHint: "Default 32 MiB · Hard cap 256 MiB (async non-blocking writes).",
    mirrorOnlySelected: "Only mirror selected locations",
    mirrorSaveSettings: "Save Mirror Settings",
    mirrorAddRuleTitle: "Add Mirror Location Matcher",
    rpLocalPort: "Local Port",
    rpRemoteScheme: "Scheme",
    rpRemoteHost: "Remote Host",
    rpRemotePort: "Remote Port",
    rpPreserveHost: "Preserve Host header",
    rpLiveBound: (addr) => `Listening: ${addr}`,
    rpBindError: (err) => `Bind error: ${err}`,
    rpStopped: "Stopped",
    rpRefreshStatus: "Refresh Status",
    certHostLabel: "Host Glob",
    certPortLabel: "Port (optional)",
    certPathLabel: "Client Cert PEM Path",
    certKeyPathLabel: "Private Key PEM Path (optional if combined)",
    certInlinePemLabel: "Or Inline Cert PEM",
    certKeyPemLabel: "Private Key PEM (write-only, never echoed)",
    certKeyWriteOnlyHint:
      "Private keys are write-only and never returned in plaintext from backend APIs.",
    certKeyStoredBadge: "Key stored (masked)",
    certPickFile: "Browse…",
    certP12WarningTitle: "PKCS#12 (.p12 / .pfx) requires conversion to PEM first",
    certP12GuideToggle: "How to convert .p12 / .pfx to PEM",
    certP12GuideDesc:
      "OpenCharles uses pure-Rust rustls/aws-lc-rs without OpenSSL. Convert your PKCS#12 bundle to PEM files before loading:",
    certP12CopyCmds: "Copy openssl commands",
    certAddBtn: "+ Save Client Cert",
    certEditPreserveKeyNote: "Leave private key blank when editing to preserve the stored key.",
  },
  flowDiff: {
    title: "Compare HTTP Requests",
    baselineLabel: "Baseline (A):",
    targetLabel: "Target (B):",
    swapBtn: "Swap A ↔ B",
    redactedToggle: "Redacted Diff",
    rawToggle: "Raw",
    prettyToggle: "Pretty JSON",
    tabHeaders: "Headers",
    tabRequestBody: "Request Body",
    tabResponseBody: "Response Body",
    sectionReqHeaders: "Request Headers Diff",
    sectionResHeaders: "Response Headers Diff",
    statusLabel: "Status",
    durationLabel: "Duration Δ",
    reqSizeLabel: "Req Size Δ",
    resSizeLabel: "Res Size Δ",
    diffAdded: "Added",
    diffRemoved: "Removed",
    diffModified: "Modified",
    diffSame: "Same",
    noHeadersDiff: "No headers recorded for either flow.",
    emptySelectHint: "Select two captured flows to compare headers and payloads.",
    truncatedNotice: (kb) => `Body diff capped at ${kb} KB per side for smooth rendering.`,
  },
  scripts: {
    newScript: "+ New Script",
    saveScript: "Save Script",
    name: "Name",
    hostPattern: "Host Pattern",
    pathGlob: "Path Glob",
    includeBody: "Include Body (max 2 MiB)",
    failOpen: "Fail-Open on Error/Timeout (250 ms QuickJS cap)",
    consoleTitle: (count) => `Console Ring Buffer (max 200 lines · ${count} shown)`,
    consoleEmpty: "No console output or errors recorded for this rule yet.",
  },
  ssl: {
    title: "SSL Proxying Settings",
    enableMitm: "Enable SSL Proxying (Dynamic MITM)",
    stripAltSvc: "Strip Alt-Svc (Force HTTP/2)",
    tabInclude: (count) => `Include Locations (${count})`,
    tabExclude: (count) => `Exclude & Pinned (${count})`,
    hostPlaceholder: "Host glob, e.g. *.api.internal",
    portPlaceholder: "Port or *",
    noRules: (tab) => `No ${tab} locations configured.`,
    pinnedTitle: "Auto-Bypassed Pinned Hosts (Adaptive Circuit Breaker)",
    noPinned: "No hosts currently pinned.",
    pinnedTag: (count) => `Pinned (${count} failures)`,
    unpin: "Unpin",
  },
  breakpoints: {
    title: (count) => `Breakpoints Queue (${count} pending)`,
    configureRules: "Configure Rules…",
    stats: (overflow, timedOut) => `Overflow: ${overflow} · Timed out: ${timedOut}`,
    abortAll: "Abort All",
    executeAll: "Execute All",
    abort: "Abort",
    execute: "Execute",
    emptyTitle: "No paused flows waiting in the breakpoint queue.",
    timeoutPolicy: (action) => `Timeout policy: 30 s ${action}`,
    manageRules: "Manage Breakpoint Rules",
    reqPaused: "Request Paused",
    resPaused: "Response Paused",
    ruleLabel: (name) => `Rule: ${name}`,
    autoActionIn: (action, secs) => `Auto-${action} in ${secs}s`,
    redactedNotice:
      "Headers containing [REDACTED: placeholders are protected — original unredacted values are kept automatically unless replaced with a real value.",
    streamingNotice:
      "StreamingHeadersOnly — SSE/gRPC/WebSocket stream detected. Body is read-only to prevent deadlocks; edit headers/status or Abort.",
    oversizeNotice: (bytes) =>
      `OversizeHeadersOnly — declared body (${bytes} B) exceeds 2 MiB editable cap. Headers remain editable.`,
    prefixNotice: (bytes) =>
      `PrefixReadOnlyHeadersEditable — showing ${bytes} B prefix (read-only). Headers remain editable.`,
    method: "Method",
    host: "Host",
    port: "Port",
    path: "Path",
    query: "Query",
    httpStatus: "HTTP Status",
    headers: (count) => `Headers (${count})`,
    addHeader: "+ Add Header",
  },
  throttle: {
    title: "Network Throttle Simulation",
    applyBtn: "Apply Throttle",
    enableLabel: "Enable Bandwidth & Latency Throttling",
    active: "Active",
    off: "Off",
    presetThreeG: "3G",
    presetSlowFourG: "Slow 4G",
    presetFastFourG: "Fast 4G",
    presetHighLatency: "High Latency",
    presetCustom: "Custom",
    downlinkLabel: "Downlink (kbps, blank = unlimited)",
    uplinkLabel: "Uplink (kbps, blank = unlimited)",
    latencyLabel: "Base RTT Latency (ms)",
    jitterLabel: "Jitter (±ms)",
    onlySelectedHosts: "Only throttle selected hosts (unmatched hosts stay on zero-copy fast path)",
    hostPlaceholder: "*.internal or api.example.com",
    addHost: "Add Host",
    note: "User-space TCP throttling simulates shared GCRA TokenBucket bandwidth, RTT latency, and jitter without corrupting TLS MACs via artificial byte drops.",
  },
  compose: {
    title: "Compose Request",
    pasteCurl: "Paste cURL",
    sendBtn: "Send (⌘↵)",
    sending: "Sending…",
    urlPlaceholder: "https://... or paste curl command",
    headersTitle: "Headers",
    addHeader: "+ Header",
    headerNamePlaceholder: "Header Name",
    valuePlaceholder: "Value",
    bodyTitle: "Request Body",
    formatJson: "Format JSON",
    repeatTitle: (id) => `Repeat Advanced — Flow #${id}`,
    iterations: "Iterations",
    concurrency: "Concurrency",
    delayMs: "Delay (ms)",
    running: "Running…",
    startBtn: "Start",
    cancelled: " (Cancelled)",
    avgLatency: "Avg Latency:",
  },
  cert: {
    title: "Root CA Certificate & Mobile Pairing",
    exportPem: "Export .pem…",
    tabLocal: "Local Machine",
    tabMobile: "Mobile (iOS / Android)",
    trustedBadge: "Trusted in Keychain",
    manualTrustBadge: "Manual Trust Required",
    pathLabel: "Path",
    fingerprintLabel: "SHA-256",
    trustCmdTitle: "macOS System Keychain Trust Command (run manually)",
    cliCaptureTitle: "Zero-Side-Effect Child Process Capture",
    allowLanLabel: "Allow LAN Connections",
    pairUrlLabel: "Pair URL",
    step1Prefix: "Connect your phone to the same Wi-Fi network and set manual HTTP proxy to",
    step2Prefix: "Scan the QR code to open",
    step2Mid: "— download",
    step2Or: "or",
    step3Prefix: "iOS:",
    step3Body:
      "Install the profile, then enable full trust under Settings → General → About → Certificate Trust Settings.",
    androidTitle: "Android 7+ network_security_config.xml",
  },
  statusBar: {
    embedded: "Embedded",
    attachedPid: (pid) => `Attached PID ${pid}`,
    listening: "Listening",
    l1: "L1",
    matched: "Matched",
    mem: "Mem",
    throttle: (label) => `Throttle: ${label}`,
    keymap: (name) => `Keymap: ${name}`,
    densityCompact: "Density: Compact",
    densityDefault: "Density: Default",
    themeDark: "Theme: Dark",
    themeLight: "Theme: Light",
  },
  palette: {
    title: "Command Palette",
    placeholder: "Search actions, tools, keymaps, or hosts…",
    groupActions: "Actions",
    groupHosts: "Hosts",
    focusHost: (host, count) => `Focus Host: ${host} (${count})`,
  },
  watchdogBanner:
    "och-watchdog recovered your previous OS network proxy configuration after an unexpected exit.",
  toasts: {
    copied: (label) => `Copied ${label}`,
    keymapSwitched: (name) => `Keymap switched to ${name}`,
    localeSwitched: (name) => `Language switched to ${name}`,
    recordingOn: "Recording resumed",
    recordingOff: "Recording paused (traffic still forwarded)",
    sessionCleared: "Session cleared",
    sysProxyOn: (mode, addr) => `System Proxy ON [${mode}] (${addr})`,
    sysProxyOff: (mode) => `System Proxy OFF [${mode}]`,
    upstreamSaved: (url) => `Upstream proxy chained: ${url}`,
    upstreamCleared: "Upstream proxy cleared",
    upstreamError: (msg) => `Upstream proxy error: ${msg}`,
    mcpOn: "MCP HTTP server enabled",
    mcpOff: "MCP HTTP server stopped",
    focusAdded: (host) => `Focused Host: ${host}`,
    focusRemoved: (host) => `Removed Focus: ${host}`,
    ftsMatched: (count) => `FTS5 matched ${count} flow(s)`,
    sslPinningBypassed: (host) => `SSL Pinning auto-bypassed for ${host}`,
    sslEnabledHost: (host) => `SSL Proxying enabled for ${host}`,
    sslDisabledHost: (host) => `SSL Proxying disabled for ${host}`,
    sslSaved: "SSL Proxying settings saved",
    sslUnpinned: (host) => `Unpinned ${host} — MITM re-enabled`,
    replayedFlow: (fromId, toId) => `Replayed Flow #${fromId} -> #${toId}`,
    diffBaselineSet: (id) => `Diff baseline set to Flow #${id}`,
    diffBaselineCleared: "Diff baseline cleared",
    exportDesktopHint: "Session export available via opencharles desktop file dialog",
  },
};

const ZH_CN: Messages = {
  common: {
    copy: "复制",
    copied: "已复制",
    close: "关闭",
    cancel: "取消",
    done: "完成",
    save: "保存",
    clear: "清空",
    refresh: "刷新",
    remove: "移除",
    delete: "删除",
    add: "添加",
    start: "启动",
    stop: "停止",
    on: "开",
    off: "关",
    loading: "加载中…",
    unknown: "未知",
    dismiss: "忽略",
    prev: "上一页",
    next: "下一页",
    all: "全部",
    none: "无",
    apply: "应用",
    reload: "重载",
  },
  toolbar: {
    rec: "录制中",
    paused: "已暂停",
    toggleRecordingTitle: "切换录制",
    clearSessionLabel: "清空会话",
    clearSessionTitle: "清空会话",
    viewModeAria: "视图模式",
    structure: "结构",
    sequence: "时序",
    splitHorizontal: "左右分栏",
    splitVertical: "上下分栏",
    splitThreePane: "三栏布局",
    proxyLabel: "代理",
    proxyChainedTag: "上游",
    proxyTitleDryRun: "DryRun 安全预览模式 — 点击查看说明与上游代理配置",
    proxyTitleLive: "Live 系统代理模式 — 点击查看状态与上游代理配置",
    proxyTitleConflict: "检测到系统已有其它代理 — 建议配置上游代理避免外网断连",
    proxyPopoverTitle: "抓包代理与上游代理链",
    proxyModeDryRunBadge: "DryRun 安全预览模式",
    proxyModeDryRunDesc:
      "默认不会自动修改 macOS 系统全局代理，直接访问浏览器不会被捕获；可按下方命令测试，或配置上游代理后再切换 Live 模式。",
    proxyModeLiveBadge: "Live 系统代理模式",
    proxyModeLiveDesc: "接管 macOS 系统代理，并由 och-watchdog 提供崩溃自动回滚保护。",
    proxyToggleOn: "关闭代理",
    proxyToggleOff: "启用代理",
    proxyToggleLiveWarning: "Live 模式将修改系统网络代理设置",
    proxyListenerLabel: "监听地址",
    inboundProtocolsBadge: "HTTP / HTTPS / SOCKS5",
    inboundProtocolsHint: "单端口自动嗅探 HTTP、HTTPS CONNECT 与 SOCKS5 (0x05) 入站协议。",
    proxyConflictTitle: "检测到系统已有其它代理",
    proxyConflictBody: (detected) =>
      `当前 macOS 系统代理指向 ${detected}（例如 Clash）。若未配置上游代理转发就直接接管，外网可能断连。`,
    proxyUseDetectedBtn: (detected) => `一键将 ${detected} 设为上游代理`,
    upstreamLabel: "上游代理地址 (HTTP / SOCKS5)",
    upstreamPlaceholder: "http://user:pass@127.0.0.1:7897 或 socks5://user:pass@127.0.0.1:7897",
    upstreamHint: "本地地址（localhost / 127.0.0.1）会自动直连绕过上游代理。",
    upstreamAuthNote: "凭证密码安全持久化，界面仅回显脱敏结果（***）。",
    upstreamChainedOk: (url) => `已串联上游代理转发：${url}`,
    upstreamSave: "保存",
    upstreamClear: "清除",
    terminalCommandsTitle: "快速抓包命令",
    sslOn: (count) => `SSL: ${count}`,
    sslOff: "SSL: 关",
    trustCaSuffix: "· 信任 CA",
    rulesCount: (count) => `规则: ${count}`,
    rulesOff: "规则: 关",
    rulesTitlePrefix: "规则",
    bpShort: "断点",
    bpPending: (count) => `断点: ${count}`,
    throttleShort: "限速",
    throttleActive: (label) => `限速: ${label}`,
    mcpOff: "MCP 关",
    mcpPort: (port) => `MCP :${port}`,
    mcpServerTitle: "MCP 服务",
    mcpRunning: (addr) => `(${addr})`,
    mcpStopped: "(已停止)",
    mcpGateBadge: "och-redact SHA-256 脱敏门禁：已强制开启",
    claudeCodeCli: "Claude Code CLI",
    cursorMcpJson: "Cursor mcp.json",
    codexToml: "Codex config.toml",
    streamableHttpUrl: "Streamable HTTP 地址",
    certGuideAria: "根证书与手机配对",
    actionsTrigger: "操作…",
    toggleThemeAria: "切换主题",
    toggleLocaleAria: "切换界面语言",
    localeSwitchLabel: "中 / EN",
  },
  navigator: {
    structureAria: "结构视图",
    sequenceAria: "时序视图",
    colId: "#",
    colMethod: "方法",
    colStatus: "状态",
    colHost: "主机",
    colPath: "路径",
    colProcess: "进程",
    colProto: "协议 / AI",
    colSize: "大小",
    colTime: "耗时",
    loadingWindow: (index) => `正在加载窗口 #${index}…`,
    noMatchingTraffic: "暂无匹配请求",
    noMatchingHint: "请通过代理地址发送请求，或放宽当前筛选条件。",
    livePill: (count) => `最新 (+${count})`,
    mitmTitle: "已解密 HTTPS MITM",
    tunnelTitle: "直通 TLS / HTTP",
    throttledTitle: "已限速连接",
    focusedHosts: "已关注主机",
    allHosts: "全部主机",
    otherHosts: "其它主机",
    flowsSuffix: (count) => `${count} 条`,
    errSuffix: (count) => `(${count} 错误)`,
    ctxRepeat: "重放请求",
    ctxCompose: "编辑重发…",
    ctxCopyCurl: "复制 cURL",
    ctxCopyRedactedCurl: "复制脱敏 cURL",
    ctxSetDiffBaseline: "设为对比基准",
    ctxCompareWithBaseline: (id) => `与基准对比 (#${id})`,
    ctxCompareRequests: "对比请求…",
    ctxToggleFocus: (host) => `切换关注：${host}`,
    ctxFocusHost: "关注主机",
    ctxUnfocusHost: "取消关注",
    ctxEnableSsl: "启用 SSL 解密",
    ctxDisableSsl: "禁用 SSL 解密",
    ctxMapLocal: "本地映射…",
    ctxMapRemote: "远程映射…",
    ctxCopyHost: "复制主机名",
    filterPlaceholder: "筛选 URL / 主机 / 方法…",
    ftsPlaceholder: "FTS5 全文搜索请求体/请求头 (回车)…",
    clearFilterAria: "清除筛选",
    ftsChip: "全文",
    aiChip: "AI",
    focusedCount: (count) => `关注 (${count})`,
    focusClearTitle: "点击清除已关注主机",
    pausedChip: "断点中",
  },
  emptyGuide: {
    title: "暂未捕获到请求",
    dryRunSummary:
      "当前处于 DryRun 安全预览模式：不会自动接管 macOS 系统全局代理，直接访问浏览器不会出现在列表中。",
    liveSummary: "当前处于 Live 系统代理模式：请在顶栏开启代理以接管系统流量。",
    listenerLabel: "代理监听地址",
    testCommandsLabel: "一键测试抓包链路：",
    copyCurlTest: "复制 curl -x 测试命令",
    copySocksTest: "复制 SOCKS5 测试命令",
    copyOchRun: "复制 och run 命令",
    inboundSocksNote: "单端口同时接受 HTTP、HTTPS CONNECT 与 SOCKS5 入站流量。",
    conflictTitle: "检测到系统已有其它代理",
    conflictDesc: (detected) =>
      `系统当前已启用外部代理 ${detected}（如 Clash）。需配置上游代理转发，避免外网断连。`,
    chainNowBtn: (detected) => `一键串联 ${detected}`,
    upstreamActive: (url) => `已串联上游代理：${url}`,
    openProxySettings: "代理与上游设置",
    openCertGuide: "根证书与扫码配对",
  },
  inspector: {
    paneAria: "请求详情",
    emptyTitle: "选择一条请求以查看详情",
    emptyDesc: "在结构或时序视图中点击任意行，查看请求头、正文、耗时瀑布图、TLS/JA3 或 AI 轨迹。",
    tabOverview: "概览",
    tabRequest: "请求",
    tabResponse: "响应",
    tabGrpc: "gRPC",
    tabWsFrames: "WS 帧",
    tabTiming: "耗时",
    tabTls: "TLS",
    tabAiTrace: "✦ AI 轨迹",
    repeat: "重放",
    repeatTitle: "重放请求",
    compose: "编辑",
    composeTitle: "编辑并重发",
    curl: "cURL",
    curlTitle: "复制 cURL",
    setBaseline: "设为基准",
    baselineActive: (id) => `基准 #${id}`,
    compare: "对比",
    compareTitle: "并排对比两条 HTTP 请求",
    tunnelCardTitle: "直通 TLS 隧道（未解密）",
    tunnelCardDesc: (host) => `为 ${host} 启用 SSL 解密以查看 HTTP 请求头、正文与 AI 轨迹。`,
    enableSslForHost: (host) => `为 ${host} 启用 SSL 解密`,
    generalTitle: "基本信息",
    flowId: "请求 ID",
    url: "URL",
    httpVersion: "HTTP 版本",
    status: "状态码",
    duration: "总耗时",
    process: "来源进程",
    ruleHit: "命中规则",
    aiProtocol: "AI 协议",
    sizesReqRes: "大小（请求 / 响应）",
    casStorage: "L3 CAS 存储",
    inlineL2: "，内联 L2",
    storedSuffix: " 已落盘",
    headersCount: (count) => `请求头 (${count})`,
    queryCount: (count) => `查询参数 (${count})`,
    bodySize: (size) => `正文 (${size})`,
    trailersCount: (count) => `Trailers (${count})`,
    redactedOn: "脱敏预览：开",
    redactedOff: "脱敏预览：关",
    filterHeadersPlaceholder: "筛选字段…",
    headersCasingNote: (shown, total) => `${shown} / ${total} 项（已保留原始大小写）`,
    emptyBody: (part) => `${part === "request" ? "请求" : "响应"}正文为空`,
    modePretty: "格式化",
    modeTree: "树形",
    modeSse: (count) => `SSE 事件 (${count})`,
    modeForm: "表单",
    modeMultipart: "Multipart",
    modeGraphql: "GraphQL",
    modeMsgpack: "MessagePack",
    modeRaw: "原始",
    modeHex: "十六进制",
    formTitle: (count) => `${count} 个字段 — 已保留重复键与原始顺序`,
    formFilterPlaceholder: "筛选表单字段…",
    formDuplicateTag: (idx) => `重复 #${idx}`,
    multipartBoundary: (boundary, count) => `Boundary: --${boundary} · ${count} 个分片`,
    multipartTruncated: "分片列表已在 256 个处截断。",
    multipartBinary: "二进制",
    multipartText: "文本",
    multipartPreviewTruncated: "（预览已截断至 4 KB）",
    graphqlBatchItem: (idx) => `操作 #${idx + 1}`,
    graphqlQueryLabel: "Query / Operation",
    graphqlVariablesLabel: "Variables (JSON)",
    graphqlNoVariables: "无变量",
    msgpackStats: (bytes, elements) => `输入 ${bytes} · 解码 ${elements} 个元素`,
    msgpackViewTree: "树形",
    msgpackViewJson: "格式化 JSON",
    truncatedBanner: (size) => `流超出 32 MB 存储上限（总传输：${size}），当前显示已捕获前缀。`,
    chunkedBanner: (size) => `大载荷（${size}）— 已启用 64 KB 分片窗口（禁用 AST 解析）`,
    prevChunk: "上 64 KB",
    nextChunk: "下 64 KB",
    jsonSearchPlaceholder: "搜索键或值…",
    jsonCollapseAll: "全部折叠",
    jsonNodes: (count) => `${count} 个节点`,
    jsonInvalid: (err) => `JSON 解析失败，无法显示树形视图：${err}`,
    loadingCodeEditor: "正在加载代码编辑器…",
    loadingHexViewer: "正在加载十六进制视图…",
    loadingGrpc: "正在加载 gRPC 检视器…",
    loadingWs: "正在加载 WebSocket 帧视图…",
    loadingAi: "正在加载 AI 轨迹…",
    waterfallTitle: "耗时瀑布图",
    wfDns: "DNS 解析",
    wfTcp: "TCP 连接",
    wfTls: "TLS 握手",
    wfTtft: "TTFT 首字等待",
    wfTtfb: "TTFB 等待响应",
    wfStreamGen: "流式生成",
    wfDownload: "内容下载",
    tlsTitle: "TLS 握手与指纹",
    tlsDecision: "MITM 策略",
    tlsDecisionPinned: "自动绕过（证书锁定）",
    tlsDecisionMitm: "已解密（MITM）",
    tlsDecisionTunnel: "直通隧道",
    tlsVersion: "TLS 版本",
    ja3Hash: "JA3 哈希",
    ja3Raw: "JA3 原始串",
    cipherSuites: "加密套件",
    tlsEmpty: "该明文 HTTP 请求无 TLS 元数据。",
  },
  grpc: {
    loading: "正在解码 gRPC / ConnectRPC 帧…",
    tierProto: "Proto",
    tierReflection: "反射",
    tierWire: "线格式启发式",
    manageProto: (count) => `管理 .proto (${count})`,
    addRoot: "添加目录",
    protoPlaceholder: "/path/to/proto",
    trailersOnly: "仅 Trailers",
    connectEndStream: "ConnectRPC 结束帧",
    reqMessages: (count) => `请求消息 (${count})`,
    resMessages: (count) => `响应消息 (${count})`,
    trailers: (count) => `HTTP/2 Trailers (${count})`,
    noTrailers: "未记录 Trailers。",
    compressed: "（已压缩）",
  },
  ws: {
    send: "↑ 发送",
    recv: "↓ 接收",
    searchPlaceholder: "搜索帧内容…",
    noFrames: "暂无符合条件的帧。",
  },
  ai: {
    empty: "该请求未捕获到结构化 LLM 轨迹。",
    promptDiff: "Prompt 对比",
    toolsRegistered: (count, tokens) => `已注册 ${count} 个工具（约 ${tokens} tokens）`,
    systemPrompt: (tokens, sharePct) => `系统提示词（${tokens} tok · 占输入 ${sharePct}%）`,
    conversationHistory: (turns) => `对话历史（${turns} 轮）`,
    expandEarlier: (count) => `展开更早的 ${count} 轮…`,
    thinkingTrace: "思考 / 推理过程",
    assistantOutput: "助手输出",
    noTextEmitted: "（未输出文本内容）",
    validJson: "JSON 有效",
    malformedJson: "JSON 残缺",
    cacheHit: (pct, tokens) => `缓存命中 ${pct}%（${tokens} tok）`,
    estimatedTag: "（估算）",
    costLabel: "费用：",
    diffTitle: (id) => `Prompt 缓存前缀对比 — 请求 #${id}`,
    diffBaseLabel: "基准请求：",
    diffVsTarget: (id) => `对比目标请求 #${id}`,
    diffEmpty: "请至少捕获两条 AI 请求以对比提示词前缀。",
  },
  rules: {
    title: "规则与脚本管理",
    importCharlesXml: "导入 Charles XML…",
    exportRules: "导出规则…",
    tabMapLocal: "本地映射",
    tabMapRemote: "远程映射",
    tabRewrite: "重写规则",
    tabBreakpoints: "断点规则",
    tabScripts: "JS 脚本",
    tabBlockList: "黑名单",
    tabAllowList: "白名单",
    tabNoCaching: "禁用缓存",
    tabDnsSpoofing: "DNS 欺骗",
    tabMirror: "镜像落盘",
    tabReverseProxies: "反向代理",
    tabClientCerts: "客户端证书",
    tabThrottle: "网络限速…",
    enablePrefix: (name) => `启用 ${name}`,
    toolMapLocal: "本地映射",
    toolMapRemote: "远程映射",
    toolRewrite: "重写规则",
    toolBreakpoints: "断点规则",
    toolScripts: "QuickJS 脚本",
    toolBlockList: "黑名单 (Block List)",
    toolAllowList: "白名单 (Allow List)",
    toolNoCaching: "禁用缓存 (No Caching)",
    toolDnsSpoofing: "DNS 欺骗 (DNS Spoofing)",
    toolMirror: "镜像落盘 (Mirror)",
    toolReverseProxies: "反向代理 (Reverse Proxies)",
    toolClientCerts: "客户端证书 (mTLS)",
    ruleName: "规则名称",
    ruleNamePlaceholder: "输入规则名称",
    hostPattern: "主机匹配",
    pathGlob: "路径 Glob",
    localFilePath: "本地文件路径（留空则内联 JSON）",
    destHost: "目标主机",
    headerName: "Header 名称",
    headerValue: "Header 值",
    httpStatus: "HTTP 状态码",
    destPort: "目标端口",
    phaseRequest: "请求",
    phaseResponse: "响应",
    bpTimeoutHint: "默认 30 秒自动放行",
    addRule: "+ 添加规则",
    testerTitle: "实时规则测试器（由 Rust regex + fancy-regex 求值）",
    testUrl: "测试 URL",
    loadingEditor: "正在加载 CodeMirror 6…",
    importSummary: (ssl, ml, mr, rw, bp, th, warnCount) =>
      `已导入：SSL +${ssl}，本地映射 +${ml}，远程映射 +${mr}，重写 +${rw} 组，断点 +${bp}，限速 +${th}${warnCount > 0 ? `（${warnCount} 条提示）` : ""}`,
    importReportTitle: "Charles XML 导入报告",
    importCountSsl: "SSL 规则",
    importCountMapLocal: "本地映射",
    importCountMapRemote: "远程映射",
    importCountRewrite: "重写组",
    importCountBreakpoints: "断点",
    importCountThrottle: "限速主机",
    importCountBlockList: "黑名单",
    importCountAllowList: "白名单",
    importCountDnsSpoofing: "DNS 欺骗",
    importCountNoCaching: "禁用缓存",
    importCountMirror: "镜像落盘",
    importCountReverseProxies: "反向代理",
    importCountClientCerts: "客户端证书",
    importWarningsTitle: (count) => `警告与转换提示 (${count})`,
    testerBlockedBy: (id) => `拦截(${id})`,
    testerAllowBlocked: "白名单拦截",
    testerNoCaching: "禁用缓存",
    testerDnsSpoof: (target) => `DNS→${target}`,
    testerMirrorMatched: "镜像命中",
    testerClientCert: (id) => `mTLS(${id})`,
  },
  classicTools: {
    precedenceTitle: "优先级：Block > Allow > Normal",
    precedenceDesc: "白名单仅在启用且非空时过滤流量；黑名单规则始终优先生效。",
    allowListInactiveHint: "当前白名单为透传状态（未启用或规则为空）。",
    allowListActiveHint: (count) => `白名单过滤生效中（放行 ${count} 条规则）。`,
    actionLabel: "动作",
    actionRejectStatus: "返回指定 HTTP 状态码",
    actionCloseConn: "直接关闭连接",
    statusCodeLabel: "状态码",
    blockMessageLabel: "响应消息",
    allowUnmatchedActionLabel: "未匹配请求的拦截动作",
    saveAllowSettings: "保存策略",
    emptyList: "暂未配置规则。",
    noCachingGlobalDesc:
      "自动剥离条件请求头（If-Modified-Since / If-None-Match）并注入 Cache-Control: no-cache, no-store, must-revalidate。",
    noCachingOnlySelected: "仅对指定主机禁用缓存",
    noCachingHostPlaceholder: "*.api.example.com",
    saveNoCaching: "保存禁用缓存设置",
    dnsHostLabel: "主机 / 通配符",
    dnsAddrLabel: "目标 IPv4 / IPv6 / 域名",
    dnsHint: "仅覆盖上游 TCP 拨号地址，保持原始 HTTP Host 头与 TLS SNI 不变。",
    mirrorDirLabel: "输出目录",
    mirrorPickDir: "浏览…",
    mirrorMaxMbLabel: "单文件上限 (MiB)",
    mirrorMaxMbHint: "默认 32 MiB · 硬上限 256 MiB（后台异步无阻塞写入）。",
    mirrorOnlySelected: "仅镜像指定位置",
    mirrorSaveSettings: "保存镜像设置",
    mirrorAddRuleTitle: "添加镜像匹配规则",
    rpLocalPort: "本地端口",
    rpRemoteScheme: "协议",
    rpRemoteHost: "远程主机",
    rpRemotePort: "远程端口",
    rpPreserveHost: "保留原始 Host 头",
    rpLiveBound: (addr) => `监听中：${addr}`,
    rpBindError: (err) => `绑定失败：${err}`,
    rpStopped: "未启动",
    rpRefreshStatus: "刷新状态",
    certHostLabel: "主机匹配",
    certPortLabel: "端口（可选）",
    certPathLabel: "客户端证书 PEM 路径",
    certKeyPathLabel: "私钥 PEM 路径（合一 PEM 可留空）",
    certInlinePemLabel: "或内联证书 PEM",
    certKeyPemLabel: "私钥 PEM（只写，绝不明文回显）",
    certKeyWriteOnlyHint: "私钥仅支持写入，后台接口绝不明文回显。",
    certKeyStoredBadge: "已存储私钥（掩码）",
    certPickFile: "浏览…",
    certP12WarningTitle: "PKCS#12 (.p12 / .pfx) 需先转换为 PEM 格式",
    certP12GuideToggle: "查看 .p12 / .pfx 转 PEM 命令",
    certP12GuideDesc:
      "OpenCharles 基于纯 Rust rustls/aws-lc-rs，不依赖 OpenSSL。请先用以下命令导出 PEM 证书与私钥：",
    certP12CopyCmds: "复制 openssl 命令",
    certAddBtn: "+ 保存客户端证书",
    certEditPreserveKeyNote: "编辑已有规则时留空私钥即可保留原已存储私钥。",
  },
  flowDiff: {
    title: "HTTP 请求对比 (Diff)",
    baselineLabel: "基准请求 (A)：",
    targetLabel: "目标请求 (B)：",
    swapBtn: "交换 A ↔ B",
    redactedToggle: "脱敏对比",
    rawToggle: "原始",
    prettyToggle: "格式化 JSON",
    tabHeaders: "Headers 差异",
    tabRequestBody: "请求体 Diff",
    tabResponseBody: "响应体 Diff",
    sectionReqHeaders: "请求头差异",
    sectionResHeaders: "响应头差异",
    statusLabel: "状态码",
    durationLabel: "耗时差 Δ",
    reqSizeLabel: "请求体 Δ",
    resSizeLabel: "响应体 Δ",
    diffAdded: "新增",
    diffRemoved: "删除",
    diffModified: "变更",
    diffSame: "一致",
    noHeadersDiff: "两条请求均无 Headers。",
    emptySelectHint: "请选择两条已捕获请求以并排对比 Headers 与 Body。",
    truncatedNotice: (kb) => `为保证流畅渲染，单侧 Body Diff 上限为 ${kb} KB。`,
  },
  scripts: {
    newScript: "+ 新建脚本",
    saveScript: "保存脚本",
    name: "名称",
    hostPattern: "主机匹配",
    pathGlob: "路径 Glob",
    includeBody: "包含正文（上限 2 MiB）",
    failOpen: "异常/超时自动放行（250 ms QuickJS 限制）",
    consoleTitle: (count) => `控制台环形日志（最多 200 行 · 当前 ${count} 行）`,
    consoleEmpty: "该脚本暂无控制台输出或报错记录。",
  },
  ssl: {
    title: "SSL 解密设置",
    enableMitm: "启用 SSL 解密（动态 MITM）",
    stripAltSvc: "剥离 Alt-Svc（强制走 HTTP/2）",
    tabInclude: (count) => `包含列表 (${count})`,
    tabExclude: (count) => `排除与锁定 (${count})`,
    hostPlaceholder: "主机 Glob，如 *.api.internal",
    portPlaceholder: "端口或 *",
    noRules: (tab) => `暂未配置${tab === "include" ? "包含" : "排除"}规则。`,
    pinnedTitle: "自动绕过的高危锁定主机（自适应熔断）",
    noPinned: "当前无被自动绕过的主机。",
    pinnedTag: (count) => `已绕过（失败 ${count} 次）`,
    unpin: "解除绕过",
  },
  breakpoints: {
    title: (count) => `断点等待队列（${count} 条挂起）`,
    configureRules: "配置规则…",
    stats: (overflow, timedOut) => `溢出放行：${overflow} · 超时：${timedOut}`,
    abortAll: "全部中止",
    executeAll: "全部放行",
    abort: "中止",
    execute: "放行执行",
    emptyTitle: "当前没有挂起等待的断点请求。",
    timeoutPolicy: (action) => `超时策略：30 秒${action === "abort" ? "中止" : "自动放行"}`,
    manageRules: "管理断点规则",
    reqPaused: "请求已暂停",
    resPaused: "响应已暂停",
    ruleLabel: (name) => `命中规则：${name}`,
    autoActionIn: (action, secs) => `${secs} 秒后自动${action === "abort" ? "中止" : "放行"}`,
    redactedNotice:
      "包含 [REDACTED: 占位符的请求头受脱敏保护；除非手动替换为真实值，否则放行时自动保留原始值。",
    streamingNotice:
      "StreamingHeadersOnly — 检测到 SSE/gRPC/WebSocket 流式请求，正文只读以防死锁；可编辑请求头/状态码或中止。",
    oversizeNotice: (bytes) =>
      `OversizeHeadersOnly — 声明正文（${bytes} B）超过 2 MiB 可编辑上限，请求头仍可修改。`,
    prefixNotice: (bytes) =>
      `PrefixReadOnlyHeadersEditable — 当前显示前 ${bytes} B 只读前缀，请求头仍可修改。`,
    method: "方法",
    host: "主机",
    port: "端口",
    path: "路径",
    query: "查询串",
    httpStatus: "HTTP 状态码",
    headers: (count) => `请求头 (${count})`,
    addHeader: "+ 添加字段",
  },
  throttle: {
    title: "网络限速模拟",
    applyBtn: "应用限速",
    enableLabel: "启用带宽与延迟限速",
    active: "生效中",
    off: "已关闭",
    presetThreeG: "3G",
    presetSlowFourG: "慢速 4G",
    presetFastFourG: "高速 4G",
    presetHighLatency: "高延迟",
    presetCustom: "自定义",
    downlinkLabel: "下行带宽（kbps，留空不限）",
    uplinkLabel: "上行带宽（kbps，留空不限）",
    latencyLabel: "基础 RTT 延迟（ms）",
    jitterLabel: "抖动（±ms）",
    onlySelectedHosts: "仅限速指定主机（其余保持零拷贝快路径）",
    hostPlaceholder: "*.internal 或 api.example.com",
    addHost: "添加主机",
    note: "用户态 TCP 限速基于共享 GCRA 令牌桶模拟带宽、RTT 延迟和抖动，避免人工丢字节破坏 TLS MAC。",
  },
  compose: {
    title: "编辑并重发请求",
    pasteCurl: "粘贴 cURL",
    sendBtn: "发送 (⌘↵)",
    sending: "发送中…",
    urlPlaceholder: "https://... 或直接粘贴 curl 命令",
    headersTitle: "请求头",
    addHeader: "+ 请求头",
    headerNamePlaceholder: "字段名",
    valuePlaceholder: "字段值",
    bodyTitle: "请求正文",
    formatJson: "格式化 JSON",
    repeatTitle: (id) => `高级并发重放 — 请求 #${id}`,
    iterations: "重复次数",
    concurrency: "并发数",
    delayMs: "间隔延迟 (ms)",
    running: "执行中…",
    startBtn: "开始",
    cancelled: "（已取消）",
    avgLatency: "平均耗时：",
  },
  cert: {
    title: "根 CA 证书与手机配对",
    exportPem: "导出 .pem…",
    tabLocal: "本机安装",
    tabMobile: "手机配对 (iOS / Android)",
    trustedBadge: "钥匙串已信任",
    manualTrustBadge: "需手动信任",
    pathLabel: "路径",
    fingerprintLabel: "SHA-256 指纹",
    trustCmdTitle: "macOS 系统钥匙串信任命令（请手动执行）",
    cliCaptureTitle: "零副作用子进程抓包命令",
    allowLanLabel: "允许局域网设备连接",
    pairUrlLabel: "配对地址",
    step1Prefix: "将手机与电脑连至同一 Wi-Fi，并将手动 HTTP 代理设为",
    step2Prefix: "扫码访问",
    step2Mid: "— 下载",
    step2Or: "或",
    step3Prefix: "iOS：",
    step3Body: "安装描述文件后，前往「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任。",
    androidTitle: "Android 7+ network_security_config.xml",
  },
  statusBar: {
    embedded: "内嵌模式",
    attachedPid: (pid) => `已附着 PID ${pid}`,
    listening: "监听",
    l1: "L1",
    matched: "匹配",
    mem: "内存",
    throttle: (label) => `限速：${label}`,
    keymap: (name) => `键位：${name}`,
    densityCompact: "密度：紧凑",
    densityDefault: "密度：标准",
    themeDark: "主题：深色",
    themeLight: "主题：浅色",
  },
  palette: {
    title: "快捷命令面板",
    placeholder: "搜索操作、工具、键位、语言或主机…",
    groupActions: "操作",
    groupHosts: "主机",
    focusHost: (host, count) => `关注主机：${host} (${count})`,
  },
  watchdogBanner: "och-watchdog 已在异常退出后自动恢复您之前的系统网络代理配置。",
  toasts: {
    copied: (label) => `已复制 ${label}`,
    keymapSwitched: (name) => `键位已切换为 ${name}`,
    localeSwitched: (name) => `界面语言已切换为 ${name}`,
    recordingOn: "已恢复录制",
    recordingOff: "已暂停录制（仍继续转发流量）",
    sessionCleared: "会话已清空",
    sysProxyOn: (mode, addr) => `系统代理已开启 [${mode}] (${addr})`,
    sysProxyOff: (mode) => `系统代理已关闭 [${mode}]`,
    upstreamSaved: (url) => `已串联上游代理：${url}`,
    upstreamCleared: "已清除上游代理",
    upstreamError: (msg) => `上游代理设置失败：${msg}`,
    mcpOn: "MCP HTTP 服务已启动",
    mcpOff: "MCP HTTP 服务已停止",
    focusAdded: (host) => `已关注主机：${host}`,
    focusRemoved: (host) => `已取消关注：${host}`,
    ftsMatched: (count) => `FTS5 命中 ${count} 条请求`,
    sslPinningBypassed: (host) => `已为 ${host} 自动绕过 SSL 锁定`,
    sslEnabledHost: (host) => `已为 ${host} 启用 SSL 解密`,
    sslDisabledHost: (host) => `已为 ${host} 禁用 SSL 解密`,
    sslSaved: "SSL 解密设置已保存",
    sslUnpinned: (host) => `已解除 ${host} 绕过并重新启用 MITM`,
    replayedFlow: (fromId, toId) => `已重放请求 #${fromId} -> #${toId}`,
    diffBaselineSet: (id) => `已将请求 #${id} 设为对比基准`,
    diffBaselineCleared: "已清除对比基准",
    exportDesktopHint: "会话导出请使用桌面端文件对话框",
  },
};

const ACTION_TITLES_ZH: Record<string, string> = {
  "workbench.commandPalette": "搜索操作与主机",
  "session.toggleRecording": "开始 / 暂停录制",
  "session.clear": "清空会话",
  "flow.repeat": "重放请求",
  "flow.repeatAdvanced": "高级并发重放…",
  "flow.compose": "编辑并重发 (Compose)",
  "compose.send": "发送编辑中的请求",
  "flow.copyUrl": "复制 URL",
  "flow.copyCurl": "复制为 cURL",
  "flow.copyRedactedCurl": "复制脱敏 cURL（AI 安全）",
  "host.toggleFocus": "切换关注主机",
  "navigator.focusFilter": "筛选请求",
  "navigator.deepSearchFts": "全文搜索正文与请求头 (FTS5)",
  "view.structure": "切换至结构视图",
  "view.sequence": "切换至时序视图",
  "view.toggleSplitOrientation": "循环切换分栏布局（左右 / 上下 / 三栏）",
  "inspector.tab.1": "详情：概览",
  "inspector.tab.2": "详情：请求",
  "inspector.tab.3": "详情：响应",
  "inspector.tab.4": "详情：耗时",
  "inspector.tab.5": "详情：TLS (JA3)",
  "inspector.tab.6": "详情：AI 轨迹",
  "inspector.tab.grpc": "详情：gRPC / Protobuf",
  "inspector.tab.ws": "详情：WebSocket 帧",
  "inspector.aiPromptDiff": "与上一条 AI 请求对比 Prompt",
  "capture.toggleSystemProxy": "切换系统代理",
  "capture.upstreamProxy": "配置上游代理链 (Clash / SOCKS5)…",
  "tools.sslProxying": "SSL 解密设置…",
  "tools.mapLocal": "本地映射规则…",
  "tools.mapRemote": "远程映射规则…",
  "tools.rewrite": "重写规则…",
  "tools.breakpointsQueue": "断点挂起队列…",
  "tools.breakpointsRules": "断点规则…",
  "tools.throttle": "网络限速预设…",
  "tools.scripts": "JS 脚本编辑器 (QuickJS)…",
  "tools.blockList": "黑名单规则 (Block List)…",
  "tools.allowList": "白名单规则 (Allow List)…",
  "tools.noCaching": "禁用缓存设置 (No Caching)…",
  "tools.dnsSpoofing": "DNS 欺骗 (DNS Spoofing)…",
  "tools.mirror": "镜像落盘 (Mirror)…",
  "tools.reverseProxies": "反向代理 (Reverse Proxies)…",
  "tools.clientCertificates": "客户端证书 (mTLS)…",
  "flow.setDiffBaseline": "设为对比基准",
  "flow.compareWithBaseline": "与对比基准比对…",
  "tools.certGuide": "根 CA 证书与手机配对二维码…",
  "io.importSession": "导入会话 / Charles XML…",
  "io.exportSession": "导出会话…",
  "appearance.toggleTheme": "切换深色 / 浅色主题",
  "appearance.toggleCompact": "切换紧凑密度",
  "appearance.toggleLanguage": "切换语言（简体中文 / English）",
  "keymap.switchCharles": "切换键位：Charles（⌘R 录制）",
  "keymap.switchProxyman": "切换键位：Proxyman（⌘R 重放）",
};

const CATEGORY_ZH: Record<string, string> = {
  Workbench: "工作台",
  Session: "会话",
  Flow: "请求",
  Compose: "编辑重发",
  View: "视图",
  Navigator: "导航",
  Inspector: "详情",
  AI: "AI",
  Capture: "抓包",
  Tools: "工具",
  File: "文件",
  Appearance: "外观",
  Keymap: "键位",
};

export function getMessages(locale: LocaleId): Messages {
  return locale === "zh-CN" ? ZH_CN : EN_US;
}

export function translateActionTitle(
  actionId: string,
  fallbackTitle: string,
  locale: LocaleId,
): string {
  if (locale === "zh-CN") {
    return ACTION_TITLES_ZH[actionId] ?? fallbackTitle;
  }
  return fallbackTitle;
}

export function translateActionCategory(category: string, locale: LocaleId): string {
  if (locale === "zh-CN") {
    return CATEGORY_ZH[category] ?? category;
  }
  return category;
}
