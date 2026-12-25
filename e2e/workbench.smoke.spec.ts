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

    // 13. 30 Hz binary OCHV v1.1 flood with 20,000 injected flows keeps DOM rows < 150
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
});
