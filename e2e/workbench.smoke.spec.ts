import { expect, test } from "@playwright/test";

test.describe("OpenCharles Phase 1B WebKit workbench smoke", () => {
  test("supports Light/Dark/Compact themes, Structure Focus, 30 Hz 20k OCHV flood, AI Trace + Prompt Diff, >2MB chunked guard, MCP snippets, and Keymap switch", async ({
    page,
  }) => {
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

    await page.goto("/");
    await expect(page.getByTestId("sequence-row").first()).toBeVisible();

    // 1. Islands Light -> Dark -> Compact density with zero horizontal overflow
    await page.getByTestId("theme-toggle-btn").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.getByTestId("compact-toggle-btn").click();
    await expect(page.locator("html")).toHaveAttribute("data-compact", "true");
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
    );
    expect(overflow).toBe(false);

    // 2. Structure view + Focus Host pinning + Other Hosts bucket + 3-Pane toggle
    await page.getByTestId("view-structure-btn").click();
    await expect(page.getByTestId("structure-tree")).toBeVisible();
    await page
      .getByTestId("structure-tree")
      .getByText("api.anthropic.com")
      .click({ button: "right" });
    await page.getByRole("menuitem", { name: "Focus Host" }).click();
    await expect(page.getByTestId("other-hosts-bucket")).toBeVisible();
    await page.getByTestId("layout-three-pane-btn").click();
    await expect(page.getByTestId("structure-tree")).toBeVisible();
    await expect(page.getByTestId("sequence-scroll-viewport")).toBeVisible();
    await page.getByTestId("view-sequence-btn").click();
    await page.locator('[aria-label="Horizontal split"]').click();

    // 3. AI Trace auto-activation on Anthropic SSE flow #102 + @codemirror/merge Prompt Diff
    await page.locator('[data-flow-id="102"]').click();
    await expect(page.getByTestId("ai-trace-view")).toBeVisible();
    await expect(page.getByTestId("ai-trace-view")).toContainText("TTFT:");
    await expect(page.getByTestId("ai-trace-view")).toContainText("tok/s");
    await expect(page.getByTestId("ai-trace-view")).toContainText("Cost:");

    await page.getByTestId("prompt-diff-btn").click();
    await expect(page.getByTestId("prompt-diff-diagnosis")).toContainText("Prompt Cache broken");
    await expect(page.getByTestId("codemirror-merge-diff")).toBeVisible();
    await expect(page.locator(".cm-mergeView")).toBeVisible();
    await page.keyboard.press("Escape");

    // 4. Large payload (> 2 MB) triggers 64 KB chunked guard without freezing
    await page.getByTestId("filter-ai-chip").click();
    await page.getByTestId("filter-ai-chip").click();
    // Clear focus host so flow #106 (telemetry.internal) is visible
    await page.getByRole("button", { name: /Focused/ }).click();
    await page.locator('[data-flow-id="106"]').click();
    await page.getByRole("tab", { name: "Response" }).click();
    await expect(page.getByTestId("chunked-banner")).toBeVisible();
    await page.getByRole("button", { name: "Next 64 KB" }).click();
    await expect(page.getByTestId("chunked-banner")).toContainText("65,536");

    // 5. MCP snippets popover
    await page.getByTestId("mcp-chip").click();
    await expect(page.getByTestId("mcp-popover")).toBeVisible();
    await expect(page.getByTestId("mcp-popover")).toContainText("Claude Code CLI");
    await expect(page.getByTestId("mcp-popover")).toContainText("Cursor mcp.json");
    await expect(page.getByTestId("mcp-popover")).toContainText("Codex config.toml");
    await page.keyboard.press("Escape");

    // 6. Keymap preset switch updates Command Palette shortcut live
    const triggerBefore = await page.getByTestId("command-palette-trigger").innerText();
    await page.getByTestId("keymap-toggle-btn").click();
    const triggerAfter = await page.getByTestId("command-palette-trigger").innerText();
    expect(triggerAfter).not.toEqual(triggerBefore);

    // 7. 30 Hz binary OCHV flood with 20,000 injected flows keeps DOM rows < 150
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
