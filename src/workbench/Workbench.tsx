import React, { useEffect } from "react";
import { AiTraceTab } from "../features/ai-trace/AiTraceTab";
import { PromptDiffModal } from "../features/ai-trace/PromptDiffModal";
import { CommandPalette } from "../features/command-palette/CommandPalette";
import { ComposeDrawer } from "../features/compose/ComposeDrawer";
import { RepeatAdvancedModal } from "../features/compose/RepeatAdvancedModal";
import { registerAllActions } from "../features";
import { InspectorPane } from "../features/inspector/InspectorPane";
import { NavigatorPane } from "../features/navigator/NavigatorPane";
import { CertGuideModal } from "../features/onboarding/CertGuideModal";
import { RulesDrawer } from "../features/rules/RulesDrawer";
import { SslProxyingModal } from "../features/rules/SslProxyingModal";
import { Toolbar } from "../features/toolbar/Toolbar";
import { installKeymapListener } from "../platform/keymap";
import { useSessionStore } from "../platform/sessionStore";
import { Button } from "../ui/Button";
import { SplitterGroup, SplitterHandle, SplitterPanel } from "../ui/Splitter";
import { StatusBar } from "./StatusBar";
import styles from "./workbench.module.css";

export const Workbench: React.FC = () => {
  const layoutMode = useSessionStore((s) => s.layoutMode);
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

  return (
    <div className={styles.shell}>
      <Toolbar />

      {watchdogBannerVisible ? (
        <div className={styles.watchdogBanner}>
          <span>
            och-watchdog recovered your previous OS network proxy configuration after an unexpected
            exit.
          </span>
          <Button size="small" variant="ghost" onClick={dismissWatchdogBanner}>
            Dismiss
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
              <InspectorPane aiTraceSlot={<AiTraceTab />} />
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
              <InspectorPane aiTraceSlot={<AiTraceTab />} />
            </SplitterPanel>
          </SplitterGroup>
        )}
      </main>

      <StatusBar />

      <SslProxyingModal />
      <RulesDrawer />
      <ComposeDrawer />
      <RepeatAdvancedModal />
      <CertGuideModal />
      <PromptDiffModal />
      <CommandPalette />

      {toastMessage ? (
        <div className={styles.toast} role="status" data-testid="toast">
          {toastMessage}
        </div>
      ) : null}
    </div>
  );
};
