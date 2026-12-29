import React, { Suspense, useEffect } from "react";
import { registerAllActions } from "../features";
import { InspectorPane } from "../features/inspector/InspectorPane";
import { NavigatorPane } from "../features/navigator/NavigatorPane";
import { Toolbar } from "../features/toolbar/Toolbar";
import { installKeymapListener } from "../platform/keymap";
import { useI18n, useSessionStore } from "../platform/sessionStore";
import { Button } from "../ui/Button";
import { SplitterGroup, SplitterHandle, SplitterPanel } from "../ui/Splitter";
import { StatusBar } from "./StatusBar";
import styles from "./workbench.module.css";

const LazyAiTraceTab = React.lazy(() =>
  import("../features/ai-trace/AiTraceTab").then((m) => ({ default: m.AiTraceTab })),
);
const LazyPromptDiffModal = React.lazy(() =>
  import("../features/ai-trace/PromptDiffModal").then((m) => ({ default: m.PromptDiffModal })),
);
const LazyFlowDiffModal = React.lazy(() =>
  import("../features/flow-diff/FlowDiffModal").then((m) => ({ default: m.FlowDiffModal })),
);
const LazyCommandPalette = React.lazy(() =>
  import("../features/command-palette/CommandPalette").then((m) => ({
    default: m.CommandPalette,
  })),
);
const LazyComposeDrawer = React.lazy(() =>
  import("../features/compose/ComposeDrawer").then((m) => ({ default: m.ComposeDrawer })),
);
const LazyRepeatAdvancedModal = React.lazy(() =>
  import("../features/compose/RepeatAdvancedModal").then((m) => ({
    default: m.RepeatAdvancedModal,
  })),
);
const LazyCertGuideModal = React.lazy(() =>
  import("../features/onboarding/CertGuideModal").then((m) => ({ default: m.CertGuideModal })),
);
const LazyRulesDrawer = React.lazy(() =>
  import("../features/rules/RulesDrawer").then((m) => ({ default: m.RulesDrawer })),
);
const LazySslProxyingModal = React.lazy(() =>
  import("../features/rules/SslProxyingModal").then((m) => ({ default: m.SslProxyingModal })),
);
const LazyBreakpointsDrawer = React.lazy(() =>
  import("../features/breakpoints/BreakpointsDrawer").then((m) => ({
    default: m.BreakpointsDrawer,
  })),
);
const LazyThrottleModal = React.lazy(() =>
  import("../features/throttle/ThrottleModal").then((m) => ({ default: m.ThrottleModal })),
);

export const Workbench: React.FC = () => {
  const { t } = useI18n();
  const layoutMode = useSessionStore((s) => s.layoutMode);
  const activeModal = useSessionStore((s) => s.activeModal);
  const bootstrap = useSessionStore((s) => s.bootstrap);
  const toastMessage = useSessionStore((s) => s.toastMessage);
  const watchdogBannerVisible = useSessionStore((s) => s.watchdogBannerVisible);
  const dismissWatchdogBanner = useSessionStore((s) => s.dismissWatchdogBanner);

  useEffect(() => {
    registerAllActions();
    const uninstallKeymap = installKeymapListener();
    void bootstrap();
    return () => {
      uninstallKeymap();
    };
  }, [bootstrap]);

  const aiSlot = (
    <Suspense fallback={<div style={{ padding: 16 }}>{t.inspector.loadingAi}</div>}>
      <LazyAiTraceTab />
    </Suspense>
  );

  return (
    <div className={styles.shell}>
      <Toolbar />

      {watchdogBannerVisible ? (
        <div className={styles.watchdogBanner}>
          <span>{t.watchdogBanner}</span>
          <Button size="small" variant="ghost" onClick={dismissWatchdogBanner}>
            {t.common.dismiss}
          </Button>
        </div>
      ) : null}

      <main className={styles.workspace}>
        {layoutMode === "three-pane" ? (
          <SplitterGroup orientation="horizontal" id="och-three-pane">
            <SplitterPanel id="och-struct" defaultSize="20%" minSize="14%">
              <NavigatorPane forceMode="structure" hideFilterBar />
            </SplitterPanel>
            <SplitterHandle orientation="horizontal" />
            <SplitterPanel id="och-seq" defaultSize="36%" minSize="22%">
              <NavigatorPane forceMode="sequence" />
            </SplitterPanel>
            <SplitterHandle orientation="horizontal" />
            <SplitterPanel id="och-insp" defaultSize="44%" minSize="24%">
              <InspectorPane aiTraceSlot={aiSlot} />
            </SplitterPanel>
          </SplitterGroup>
        ) : (
          <SplitterGroup
            orientation={layoutMode === "vertical" ? "vertical" : "horizontal"}
            id={`och-split-${layoutMode}`}
          >
            <SplitterPanel
              id="och-nav"
              defaultSize={layoutMode === "vertical" ? "44%" : "46%"}
              minSize="22%"
            >
              <NavigatorPane />
            </SplitterPanel>
            <SplitterHandle orientation={layoutMode === "vertical" ? "vertical" : "horizontal"} />
            <SplitterPanel
              id="och-insp"
              defaultSize={layoutMode === "vertical" ? "56%" : "54%"}
              minSize="24%"
            >
              <InspectorPane aiTraceSlot={aiSlot} />
            </SplitterPanel>
          </SplitterGroup>
        )}
      </main>

      <StatusBar />

      <Suspense fallback={null}>
        {activeModal === "ssl-proxying" ? <LazySslProxyingModal /> : null}
        {activeModal === "rules" ? <LazyRulesDrawer /> : null}
        {activeModal === "breakpoints" ? <LazyBreakpointsDrawer /> : null}
        {activeModal === "throttle" ? <LazyThrottleModal /> : null}
        {activeModal === "compose" ? <LazyComposeDrawer /> : null}
        {activeModal === "repeat-advanced" ? <LazyRepeatAdvancedModal /> : null}
        {activeModal === "cert-guide" ? <LazyCertGuideModal /> : null}
        {activeModal === "prompt-diff" ? <LazyPromptDiffModal /> : null}
        {activeModal === "flow-diff" ? <LazyFlowDiffModal /> : null}
        {activeModal === "command-palette" ? <LazyCommandPalette /> : null}
      </Suspense>

      {toastMessage ? (
        <div className={styles.toast} role="status" data-testid="toast">
          {toastMessage}
        </div>
      ) : null}
    </div>
  );
};
