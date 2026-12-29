import fs from "node:fs";
import path from "node:path";
import { expect, test, type Locator, type Page } from "@playwright/test";

type ClickOptions = Parameters<Locator["click"]>[0];
type CalibratedClick = (locator: Locator, options?: ClickOptions) => Promise<void>;

async function createCalibratedClick(page: Page): Promise<CalibratedClick> {
  await page.goto("about:blank");
  const probe = async (px: number, py: number): Promise<{ x: number; y: number } | null> => {
    await page.evaluate(() => {
      const target = window as unknown as { __ochPwProbe?: { x: number; y: number } | null };
      target.__ochPwProbe = null;
      window.addEventListener(
        "pointerdown",
        (e) => {
          target.__ochPwProbe = { x: e.clientX, y: e.clientY };
        },
        { once: true, capture: true },
      );
    });
    await page.mouse.click(px, py);
    return await page.evaluate(() => {
      const target = window as unknown as { __ochPwProbe?: { x: number; y: number } | null };
      return target.__ochPwProbe ?? null;
    });
  };

  const p1 = await probe(100, 100);
  if (!p1 || (Math.abs(p1.x - 100) < 2 && Math.abs(p1.y - 100) < 2)) {
    return async (locator, options) => {
      await locator.click(options);
    };
  }

  const p2 = await probe(900, 600);
  if (!p2) {
    return async (locator, options) => {
      await locator.click(options);
    };
  }

  const sx = (p2.x - p1.x) / 800;
  const sy = (p2.y - p1.y) / 500;
  if (Math.abs(sx) < 0.1 || Math.abs(sy) < 0.1) {
    return async (locator, options) => {
      await locator.click(options);
    };
  }

  const ox = p1.x - sx * 100;
  const oy = p1.y - sy * 100;

  return async (locator, options) => {
    await expect(locator).toBeVisible();
    await locator.scrollIntoViewIfNeeded();
    await expect
      .poll(() =>
        locator.evaluate((el) => {
          const r = el.getBoundingClientRect();
          const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
          return Boolean(hit && (el === hit || el.contains(hit) || hit.contains(el)));
        }),
      )
      .toBe(true);
    const box = await locator.boundingBox();
    if (!box) {
      throw new Error("Element has no bounding box");
    }
    const cx = box.x + box.width / 2;
    const cy = box.y + box.height / 2;
    await page.mouse.click(Math.round((cx - ox) / sx), Math.round((cy - oy) / sy), options);
  };
}

test.describe("OpenCharles Phase 2B WebKit workbench smoke", () => {
  test("supports themes, Structure Focus, OCHV v1.1 PID/Paused/gRPC/WS/Throttle, Breakpoints, Scripts CM6 console, LAN /pair QR, AI Trace + Prompt Diff, >2MB guard, and 20k flood", async ({
    page,
  }) => {
    // Verify Vite startup JS chunk stays < 500 kB and heavy panels stay lazy
    const distDir = path.resolve(process.cwd(), "dist");
    const distIndex = path.join(distDir, "index.html");
    expect(fs.existsSync(distIndex)).toBe(true);
    const indexHtml = fs.readFileSync(distIndex, "utf8");
    const entryMatch = /<script[^>]*type=["']module["'][^>]*src=["']([^"']+)["']/.exec(indexHtml);
    expect(entryMatch).not.toBeNull();
    const entryRef = (entryMatch?.[1] ?? "").replace(/^\.\//, "").replace(/^\//, "");
    const entryJsPath = path.join(distDir, entryRef);
    expect(fs.existsSync(entryJsPath)).toBe(true);
    const entrySizeBytes = fs.statSync(entryJsPath).size;
    expect(entrySizeBytes).toBeLessThan(500 * 1024);
    expect(entrySizeBytes).toBeLessThan(500_000);
    for (const lazyChunk of [
      "PromptDiffModal",
      "FlowDiffModal",
      "ClassicToolsPanel",
      "ScriptEditorPanel",
      "BreakpointsDrawer",
      "ThrottleModal",
    ]) {
      expect(indexHtml).not.toContain(lazyChunk);
    }

    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    const click = await createCalibratedClick(page);

    await page.goto("/");
    await expect(page.getByTestId("sequence-row").first()).toBeVisible();

    // 0. Embedded host badge & PID attribution pill on sequence rows
    await expect(page.getByTestId("host-mode-badge")).toContainText("Embedded");
    await expect(page.getByTestId("process-badge").first()).toBeVisible();
    await expect(page.locator('[data-flow-id="109"]')).toContainText("PAUSED");
    await expect(page.locator('[data-flow-id="110"]')).toContainText("gRPC");
    await expect(page.locator('[data-flow-id="110"]')).toContainText("THR");
    await expect(page.locator('[data-flow-id="111"]')).toContainText("WS");

    // 1. Islands Light -> Dark -> Compact density with zero horizontal overflow
    await click(page.getByTestId("theme-toggle-btn"));
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await click(page.getByTestId("compact-toggle-btn"));
    await expect(page.locator("html")).toHaveAttribute("data-compact", "true");
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
    );
    expect(overflow).toBe(false);

    // 2. Breakpoints queue drawer (countdown + [REDACTED: notice + Execute releases #109)
    await expect(page.getByTestId("breakpoints-chip")).toContainText("BP: 1");
    await click(page.getByTestId("breakpoints-chip"));
    await expect(page.getByTestId("breakpoints-drawer")).toBeVisible();
    await expect(page.getByTestId("bp-countdown")).toBeVisible();
    await expect(page.getByTestId("bp-redacted-notice")).toBeVisible();
    await click(page.getByTestId("bp-execute-btn"));
    await expect(page.getByTestId("bp-empty-state")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.locator('[data-flow-id="109"]')).toContainText("200");

    // 3. Throttle modal preset switch + StatusBar indicator
    await click(page.getByTestId("throttle-chip"));
    await expect(page.getByTestId("throttle-modal")).toBeVisible();
    await click(page.getByTestId("throttle-preset-threeG"));
    await click(page.getByTestId("throttle-apply-btn"));
    await expect(page.getByTestId("statusbar-throttle")).toContainText("3G");

    // 4. gRPC decoded JSON + Proto tier badge + google.rpc.Status + Trailers + .proto reload
    await click(page.locator('[data-flow-id="110"]'));
    await expect(page.getByTestId("grpc-view")).toBeVisible();
    await expect(page.getByTestId("grpc-decode-tier")).toContainText("Proto");
    await expect(page.getByTestId("grpc-status-card")).toContainText("INVALID_ARGUMENT");
    await expect(page.getByTestId("grpc-trailers-table")).toContainText("tr-grpc-991a");
    await click(page.getByTestId("proto-reload-btn"));

    // 5. WebSocket frames view: direction filtering & +deltaMs
    await click(page.locator('[data-flow-id="111"]'));
    await expect(page.getByTestId("ws-frames-view")).toBeVisible();
    await expect(page.getByTestId("ws-frame-row")).toHaveCount(5);
    await expect(page.getByTestId("ws-frames-view")).toContainText("+45ms");
    await click(page.getByTestId("ws-filter-send"));
    await expect(page.getByTestId("ws-frame-row")).toHaveCount(2);

    // 6. JS Script Editor (CodeMirror 6) inside Rules Drawer + 200-line Console ring logs
    await click(page.getByTestId("rules-chip"));
    await click(page.getByTestId("rules-tab-scripts"));
    await expect(page.getByTestId("script-editor-panel")).toBeVisible();
    await expect(page.getByTestId("script-cm6-editor")).toBeVisible();
    await expect(page.getByTestId("script-console-panel")).toContainText("signed flow 108");
    await page.keyboard.press("Escape");

    // 7. Mobile Pairing modal: LAN Access toggle + offline SVG QR pointing to /pair
    await click(page.getByTestId("cert-guide-btn"));
    await expect(page.getByTestId("cert-guide-modal")).toBeVisible();
    await click(page.getByRole("tab", { name: "Mobile (iOS / Android)" }));
    await expect(page.getByTestId("pair-qr-code")).toBeVisible();
    await expect(page.getByTestId("pair-url-text")).toContainText("/pair");
    await click(page.getByTestId("lan-access-toggle"));
    await expect(page.getByTestId("cert-guide-modal")).toContainText("0.0.0.0:8888");
    await expect(page.getByTestId("pair-url-text")).toContainText("192.168.1.25:8888/pair");
    await expect(page.getByTestId("copy-android-nsc-btn")).toBeVisible();
    await page.keyboard.press("Escape");

    // 8. Structure view + Focus Host pinning + Other Hosts bucket + 3-Pane toggle
    await click(page.getByTestId("view-structure-btn"));
    await expect(page.getByTestId("structure-tree")).toBeVisible();
    await click(page.getByTestId("structure-tree").getByText("api.anthropic.com"), {
      button: "right",
    });
    await click(page.getByRole("menuitem", { name: "Focus Host" }));
    await expect(page.getByTestId("other-hosts-bucket")).toBeVisible();
    await click(page.getByTestId("layout-three-pane-btn"));
    await expect(page.getByTestId("structure-tree")).toBeVisible();
    await expect(page.getByTestId("sequence-scroll-viewport")).toBeVisible();
    await click(page.getByTestId("view-sequence-btn"));
    await click(page.locator('[aria-label="Horizontal split"]'));

    // 9. AI Trace auto-activation on Anthropic SSE flow #102 + lazy @codemirror/merge Prompt Diff
    await click(page.locator('[data-flow-id="102"]'));
    await expect(page.getByTestId("ai-trace-view")).toBeVisible();
    await expect(page.getByTestId("ai-trace-view")).toContainText("TTFT:");
    await expect(page.getByTestId("ai-trace-view")).toContainText("tok/s");
    await expect(page.getByTestId("ai-trace-view")).toContainText("Cost:");

    await click(page.getByTestId("prompt-diff-btn"));
    await expect(page.getByTestId("prompt-diff-diagnosis")).toContainText("Prompt Cache broken");
    await expect(page.getByTestId("codemirror-merge-diff")).toBeVisible();
    await expect(page.locator(".cm-mergeView")).toBeVisible();
    await page.keyboard.press("Escape");

    // 10. Large payload (> 2 MB) triggers 64 KB chunked guard without freezing
    await click(page.getByRole("button", { name: /Focused/ }));
    await click(page.locator('[data-flow-id="106"]'));
    await click(page.getByRole("tab", { name: "Response" }));
    await expect(page.getByTestId("chunked-banner")).toBeVisible();
    await click(page.getByRole("button", { name: "Next 64 KB" }));
    await expect(page.getByTestId("chunked-banner")).toContainText("65,536");

    // 11. MCP snippets popover
    await click(page.getByTestId("mcp-chip"));
    await expect(page.getByTestId("mcp-popover")).toBeVisible();
    await expect(page.getByTestId("mcp-popover")).toContainText("Claude Code CLI");
    await expect(page.getByTestId("mcp-popover")).toContainText("Cursor mcp.json");
    await expect(page.getByTestId("mcp-popover")).toContainText("Codex config.toml");
    await page.keyboard.press("Escape");

    // 12. Keymap preset switch updates Command Palette shortcut live
    const triggerBefore = await page.getByTestId("command-palette-trigger").innerText();
    await click(page.getByTestId("keymap-toggle-btn"));
    const triggerAfter = await page.getByTestId("command-palette-trigger").innerText();
    expect(triggerAfter).not.toEqual(triggerBefore);

    // 13. v0.2B Charles Classic Tools (Block > Allow precedence, Reverse Proxy bound_addr, mTLS .p12 guide, XML report)
    await click(page.getByTestId("rules-chip"));
    await click(page.getByTestId("rules-tab-blockList"));
    await expect(page.getByTestId("access-control-precedence")).toContainText(
      "Block List > Allow List > Normal",
    );
    await click(page.getByTestId("rules-tab-reverseProxies"));
    await expect(page.getByTestId("rp-bound-addr")).toContainText("127.0.0.1:18080");
    await click(page.getByTestId("rules-tab-clientCertificates"));
    await expect(page.getByTestId("mtls-key-masked-badge")).toBeVisible();
    await page.getByTestId("mtls-cert-path-input").fill("/certs/legacy.p12");
    await expect(page.getByTestId("pkcs12-conversion-guide")).toContainText("openssl pkcs12");
    await expect(page.getByTestId("copy-pkcs12-cmd-btn")).toBeVisible();
    await click(page.getByTestId("import-charles-xml-btn"));
    await expect(page.getByTestId("charles-import-report")).toContainText("Block List");
    await expect(page.getByTestId("charles-import-report")).toContainText("Client Certs");
    await expect(page.getByTestId("charles-import-report")).toContainText("openssl pkcs12");
    await page.keyboard.press("Escape");

    // 14. v0.2B Arbitrary HTTP Flow Diff (Baseline -> Compare -> Headers & @codemirror/merge Body Diff)
    await click(page.locator('[data-flow-id="104"]'));
    await click(page.getByTestId("inspector-diff-baseline-btn"));
    await expect(
      page.locator('[data-flow-id="104"] [data-testid="diff-baseline-badge"]'),
    ).toBeVisible();
    await click(page.locator('[data-flow-id="108"]'));
    await click(page.getByTestId("inspector-compare-btn"));
    await expect(page.getByTestId("flow-diff-modal")).toBeVisible();
    await expect(page.getByTestId("flow-diff-summary")).toContainText("200 → 502");
    await expect(page.getByTestId("flow-diff-tab-headers")).toBeVisible();
    await click(page.getByRole("tab", { name: "Response Body" }));
    await expect(page.getByTestId("flow-diff-tab-res-body")).toBeVisible();
    await expect(page.getByTestId("codemirror-merge-diff")).toBeVisible();
    await page.keyboard.press("Escape");

    // 15. v0.2B Structured Body Inspector tabs (Form / Multipart / GraphQL / MessagePack)
    await click(page.locator('[data-flow-id="112"]'));
    await click(page.getByRole("tab", { name: "Request" }));
    await click(page.getByRole("button", { name: /Body/ }));
    await expect(page.getByTestId("structured-form-view")).toContainText("dup #1");
    await expect(page.getByTestId("structured-form-view")).toContainText("OpenCharles User");

    await click(page.locator('[data-flow-id="113"]'));
    await expect(page.getByTestId("structured-multipart-view")).toContainText("----OchBoundary");
    await expect(page.getByTestId("multipart-part-card")).toHaveCount(2);

    await click(page.locator('[data-flow-id="114"]'));
    await expect(page.getByTestId("structured-graphql-view")).toContainText("UpdateOrder");
    await expect(page.getByTestId("graphql-query-viewer")).toContainText("mutation");
    await expect(page.getByTestId("graphql-variables-tree")).toContainText("ord-42");

    await click(page.locator('[data-flow-id="115"]'));
    await click(page.getByRole("tab", { name: "Response" }));
    await expect(page.getByTestId("structured-msgpack-view")).toContainText("76778");

    // 16. 30 Hz binary OCHV v1.1 flood with 20,000 injected flows keeps DOM rows < 150
    await page.evaluate(() => {
      const harness = (
        window as unknown as {
          __OCH_TEST_HARNESS__: {
            injectBulkFlows: (n: number) => void;
            start30HzFlood: (ms: number) => void;
          };
        }
      ).__OCH_TEST_HARNESS__;
      harness.injectBulkFlows(20_000);
      harness.start30HzFlood(600);
    });
    await page.waitForTimeout(750);
    const viewport = page.getByTestId("sequence-scroll-viewport");
    await viewport.evaluate((el) => {
      el.scrollTop = 120_000;
    });
    await page.waitForTimeout(200);
    const renderedRows = await page.getByTestId("sequence-row").count();
    expect(renderedRows).toBeGreaterThan(0);
    expect(renderedRows).toBeLessThan(150);

    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test("exposes unobstructed toolbar drag regions, auto-detects zh-CN with live bilingual switching, and displays DryRun + Clash upstream proxy guide", async ({
    browser,
  }) => {
    const context = await browser.newContext({
      viewport: { width: 1400, height: 880 },
      locale: "zh-CN",
    });
    const page = await context.newPage();
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    const click = await createCalibratedClick(page);

    await page.goto("http://127.0.0.1:1420/");
    await expect(page.getByTestId("sequence-row").first()).toBeVisible();

    // 1. Auto-detected Simplified Chinese locale from browser locale
    await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
    await expect(page.getByTestId("view-structure-btn")).toContainText("结构");
    await expect(page.getByTestId("view-sequence-btn")).toContainText("时序");

    // 2. Unobstructed toolbar drag regions & non-drag interactive controls
    const dragCheck = await page.evaluate(() => {
      const toolbar = document.querySelector('[data-testid="workbench-toolbar"]');
      const brand = document.querySelector('[data-testid="toolbar-brand"]');
      const spacer = document.querySelector('[data-testid="toolbar-drag-spacer"]');
      const localeBtn = document.querySelector('[data-testid="locale-toggle-btn"]');
      if (!toolbar || !brand || !spacer || !localeBtn) {
        return { ok: false, reason: "missing toolbar elements" };
      }
      const brandRect = brand.getBoundingClientRect();
      const spacerRect = spacer.getBoundingClientRect();
      const brandHit = document.elementFromPoint(
        brandRect.left + brandRect.width / 2,
        brandRect.top + brandRect.height / 2,
      );
      const spacerHit = document.elementFromPoint(
        spacerRect.left + spacerRect.width / 2,
        spacerRect.top + spacerRect.height / 2,
      );
      const btnNoDragParent = localeBtn.closest('[data-tauri-drag-region="false"]');
      return {
        ok:
          toolbar.hasAttribute("data-tauri-drag-region") &&
          brand.getAttribute("data-tauri-drag-region") === "deep" &&
          spacer.hasAttribute("data-tauri-drag-region") &&
          brandRect.width > 20 &&
          spacerRect.width >= 24 &&
          spacerRect.height >= 24 &&
          Boolean(brandHit && (brand === brandHit || brand.contains(brandHit))) &&
          Boolean(spacerHit && (spacer === spacerHit || spacer.contains(spacerHit))) &&
          Boolean(btnNoDragParent),
        brandWidth: brandRect.width,
        spacerWidth: spacerRect.width,
        spacerHeight: spacerRect.height,
        spacerHitTag: spacerHit?.tagName ?? null,
      };
    });
    expect(dragCheck.ok, JSON.stringify(dragCheck)).toBe(true);

    // 3. Live empty-state guide with DryRun explanation + Clash 127.0.0.1:7897 warning + one-click chaining
    await page.evaluate(() => {
      const harness = (
        window as unknown as {
          __OCH_TEST_HARNESS__: {
            setDetectedSystemProxy: (url: string | null) => void;
            clearFlows: () => void;
          };
        }
      ).__OCH_TEST_HARNESS__;
      harness.setDetectedSystemProxy("http://127.0.0.1:7897");
      harness.clearFlows();
    });
    await click(page.getByTestId("sysproxy-chip"));
    await expect(page.getByTestId("proxy-popover")).toBeVisible();
    await expect(page.getByTestId("inbound-protocols-badge")).toContainText("SOCKS5");
    await expect(page.getByTestId("proxy-popover")).toContainText("DryRun 安全预览模式");
    await expect(page.getByTestId("empty-capture-guide")).toBeVisible();
    await expect(page.getByTestId("empty-capture-guide")).toContainText("127.0.0.1:8888");
    await expect(page.getByTestId("empty-clash-warning")).toContainText("127.0.0.1:7897");
    await expect(page.getByTestId("proxy-conflict-banner")).toContainText("127.0.0.1:7897");
    await expect(page.getByTestId("empty-copy-curl-btn")).toBeVisible();
    await expect(page.getByTestId("empty-copy-och-run-btn")).toBeVisible();

    // One-click chain detected Clash proxy as upstream
    await click(page.getByTestId("apply-detected-upstream-btn"));
    await expect(page.getByTestId("empty-upstream-active")).toContainText("http://127.0.0.1:7897");
    await expect(page.getByTestId("proxy-conflict-banner")).toHaveCount(0);
    await page.keyboard.press("Escape");

    // Verify authenticated upstream proxy redacts password in UI (never echoes plaintext)
    await click(page.getByTestId("sysproxy-chip"));
    await page.getByTestId("upstream-proxy-input").fill("socks5://bob:s3cr3tpass@127.0.0.1:7897");
    await click(page.getByTestId("upstream-proxy-save-btn"));
    await expect(page.getByTestId("upstream-proxy-redacted-status")).toContainText(
      "socks5://bob:***@127.0.0.1:7897",
    );
    await expect(page.getByTestId("proxy-popover")).not.toContainText("s3cr3tpass");
    await page.keyboard.press("Escape");

    // 4. Instant live toggle zh-CN -> en-US with localStorage persistence (zero reload)
    await click(page.getByTestId("locale-toggle-btn"));
    await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
    await expect(page.getByTestId("view-structure-btn")).toContainText("Structure");
    await expect(page.getByTestId("empty-capture-guide")).toContainText("No flows captured yet");
    const savedLocale = await page.evaluate(() => localStorage.getItem("och.locale"));
    expect(savedLocale).toBe("en-US");

    // Reload honors persisted en-US even though browser context locale is zh-CN
    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
    await expect(page.getByTestId("view-structure-btn")).toContainText("Structure");

    await context.close();
    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
  });
});
