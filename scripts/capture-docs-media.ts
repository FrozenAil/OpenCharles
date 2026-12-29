import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import path from "node:path";
import { expect, webkit, type Locator, type Page } from "@playwright/test";

const require = createRequire(import.meta.url);

type ClickOptions = Parameters<Locator["click"]>[0];
type CalibratedClick = (locator: Locator, options?: ClickOptions) => Promise<void>;

interface CaptureSpec {
  filename: string;
  label: string;
}

const PNG_SIGNATURE = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const EXPECTED_WIDTH = 2880;
const EXPECTED_HEIGHT = 1800;

async function findFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close(() => reject(new Error("Failed to allocate ephemeral TCP port")));
        return;
      }
      const { port } = addr;
      server.close((err) => {
        if (err) {
          reject(err);
        } else {
          resolve(port);
        }
      });
    });
  });
}

async function waitForHttpReady(url: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) {
        return;
      }
    } catch {
      // Server still starting
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for preview server at ${url}`);
}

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

async function settleAndWaitFonts(page: Page, extraMs = 200): Promise<void> {
  await page.evaluate(async () => {
    await document.fonts.ready;
    await new Promise<void>((resolve) => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
    });
  });
  await page.waitForTimeout(extraMs);
}

async function hideActiveToast(page: Page): Promise<void> {
  const toast = page.getByTestId("toast");
  if ((await toast.count()) > 0) {
    await toast.waitFor({ state: "hidden", timeout: 5_000 }).catch(() => undefined);
  }
}

async function ensureTheme(
  page: Page,
  click: CalibratedClick,
  targetTheme: "light" | "dark",
): Promise<void> {
  const current = await page.locator("html").getAttribute("data-theme");
  if (current !== targetTheme) {
    await click(page.getByTestId("theme-toggle-btn"));
    await expect(page.locator("html")).toHaveAttribute("data-theme", targetTheme);
  }
}

function validatePngFile(filePath: string): { width: number; height: number; bytes: number } {
  const buf = fs.readFileSync(filePath);
  if (buf.length < 30_000) {
    throw new Error(`Screenshot ${filePath} is unexpectedly small (${buf.length} bytes)`);
  }
  if (!buf.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error(`Invalid PNG header in ${filePath}`);
  }
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  if (width !== EXPECTED_WIDTH || height !== EXPECTED_HEIGHT) {
    throw new Error(
      `Unexpected PNG dimensions for ${filePath}: got ${width}x${height}, expected ${EXPECTED_WIDTH}x${EXPECTED_HEIGHT}`,
    );
  }
  return { width, height, bytes: buf.length };
}

function ensureDistBuilt(): void {
  const distIndex = path.resolve(process.cwd(), "dist", "index.html");
  if (fs.existsSync(distIndex) || process.argv.includes("--no-build")) {
    if (!fs.existsSync(distIndex)) {
      throw new Error("dist/index.html missing while --no-build was passed");
    }
    return;
  }
  throw new Error(
    "dist/index.html not found; run COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm build first",
  );
}

function startPreviewServer(port: number): ChildProcess {
  const viteCliEntry = path.join(
    path.dirname(require.resolve("vite/package.json")),
    "bin",
    "vite.js",
  );
  return spawn(
    process.execPath,
    [viteCliEntry, "preview", "--host", "127.0.0.1", "--port", String(port), "--strictPort"],
    {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, COREPACK_ENABLE_DOWNLOAD_PROMPT: "0" },
      shell: false,
    },
  );
}

async function stopPreviewServer(server: ChildProcess): Promise<void> {
  if (server.killed || server.exitCode !== null) {
    return;
  }
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      server.kill("SIGKILL");
      resolve();
    }, 3_000);
    server.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    server.kill("SIGTERM");
  });
}

async function captureAll(): Promise<void> {
  ensureDistBuilt();

  const outDir = path.resolve(process.cwd(), "docs", "media");
  fs.mkdirSync(outDir, { recursive: true });

  const port = await findFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const server = startPreviewServer(port);
  let serverStderr = "";
  server.stderr?.on("data", (chunk: Buffer) => {
    serverStderr += chunk.toString("utf8");
  });

  const captured: Array<CaptureSpec & { width: number; height: number; bytes: number }> = [];
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];

  try {
    await waitForHttpReady(baseUrl, 15_000);
    const browser = await webkit.launch({ headless: true });

    try {
      const context = await browser.newContext({
        viewport: { width: 1440, height: 900 },
        deviceScaleFactor: 2,
        locale: "en-US",
      });
      const page = await context.newPage();
      page.on("console", (msg) => {
        if (msg.type() === "error") {
          consoleErrors.push(msg.text());
        }
      });
      page.on("pageerror", (err) => {
        pageErrors.push(err.message);
      });

      const click = await createCalibratedClick(page);

      const saveShot = async (filename: string, label: string): Promise<void> => {
        const dest = path.join(outDir, filename);
        await settleAndWaitFonts(page, 250);
        await page.screenshot({ path: dest, fullPage: false, animations: "allow" });
        const stats = validatePngFile(dest);
        captured.push({ filename, label, ...stats });
      };

      // 1. hero-light.png — Islands Light three-pane workbench (Structure + Sequence + AI Trace)
      await page.goto(baseUrl, { waitUntil: "networkidle" });
      await expect(page.getByTestId("sequence-row").first()).toBeVisible();
      await ensureTheme(page, click, "light");
      await click(page.getByTestId("layout-three-pane-btn"));
      await expect(page.getByTestId("structure-tree")).toBeVisible();
      await click(page.locator('[data-flow-id="101"]'));
      await expect(page.getByTestId("ai-trace-view")).toBeVisible();
      await saveShot("hero-light.png", "Islands Light 3-pane workbench with AI Trace");

      // 2. hero-dark.png — Islands Dark three-pane workbench (Structure + Sequence + AI Trace)
      await ensureTheme(page, click, "dark");
      await expect(page.getByTestId("structure-tree")).toBeVisible();
      await expect(page.getByTestId("ai-trace-view")).toBeVisible();
      await saveShot("hero-dark.png", "Islands Dark 3-pane workbench with AI Trace");

      // 3. ai-prompt-diff.png — AI Trace + @codemirror/merge Prompt Cache Diff
      await click(page.locator('[data-flow-id="102"]'));
      await expect(page.getByTestId("ai-trace-view")).toBeVisible();
      await click(page.getByTestId("prompt-diff-btn"));
      await expect(page.getByTestId("prompt-diff-diagnosis")).toContainText("Prompt Cache broken");
      await expect(page.getByTestId("codemirror-merge-diff")).toBeVisible();
      await expect(page.locator(".cm-mergeView")).toBeVisible();
      await saveShot("ai-prompt-diff.png", "AI Trace @codemirror/merge Prompt Cache Diff");

      // 4. grpc-ws-inspector.png — gRPC Proto decoding + google.rpc.Status + HTTP/2 Trailers
      await page.goto(baseUrl, { waitUntil: "networkidle" });
      await expect(page.getByTestId("sequence-row").first()).toBeVisible();
      await ensureTheme(page, click, "dark");
      await click(page.getByTestId("layout-three-pane-btn"));
      await expect(page.getByTestId("structure-tree")).toBeVisible();
      await click(page.locator('[data-flow-id="110"]'));
      await expect(page.getByTestId("grpc-view")).toBeVisible();
      await expect(page.getByTestId("grpc-decode-tier")).toContainText("Proto");
      await expect(page.getByTestId("grpc-status-card")).toContainText("INVALID_ARGUMENT");
      await expect(page.getByTestId("grpc-trailers-table")).toContainText("tr-grpc-991a");
      await saveShot("grpc-ws-inspector.png", "gRPC Proto decoding, Status, and Trailers");

      // 5. breakpoints-queue.png — Suspended Breakpoints queue drawer with countdown & redacted notice
      await page.goto(baseUrl, { waitUntil: "networkidle" });
      await expect(page.getByTestId("sequence-row").first()).toBeVisible();
      await ensureTheme(page, click, "dark");
      await click(page.getByTestId("breakpoints-chip"));
      await expect(page.getByTestId("breakpoints-drawer")).toBeVisible();
      await expect(page.getByTestId("bp-countdown")).toBeVisible();
      await expect(page.getByTestId("bp-redacted-notice")).toBeVisible();
      await saveShot("breakpoints-queue.png", "Breakpoints queue drawer with countdown & editing");

      // 6. mobile-pairing-qr.png — LAN /pair offline SVG QR code pairing modal (Islands Light)
      await page.goto(baseUrl, { waitUntil: "networkidle" });
      await expect(page.getByTestId("sequence-row").first()).toBeVisible();
      await ensureTheme(page, click, "light");
      await click(page.getByTestId("cert-guide-btn"));
      await expect(page.getByTestId("cert-guide-modal")).toBeVisible();
      await click(page.getByRole("tab", { name: "Mobile (iOS / Android)" }));
      await click(page.getByTestId("lan-access-toggle"));
      await expect(page.getByTestId("pair-qr-code")).toBeVisible();
      await expect(page.getByTestId("pair-url-text")).toContainText("192.168.1.25:8888/pair");
      await expect(page.getByTestId("copy-android-nsc-btn")).toBeVisible();
      await hideActiveToast(page);
      await saveShot("mobile-pairing-qr.png", "LAN /pair offline SVG QR onboarding modal");

      await context.close();
    } finally {
      await browser.close();
    }
  } catch (err) {
    if (serverStderr.trim()) {
      process.stderr.write(`vite preview stderr:\n${serverStderr}\n`);
    }
    throw err;
  } finally {
    await stopPreviewServer(server);
  }

  if (consoleErrors.length > 0 || pageErrors.length > 0) {
    throw new Error(
      `Browser errors during screenshot capture: console=${JSON.stringify(consoleErrors)} page=${JSON.stringify(pageErrors)}`,
    );
  }

  process.stdout.write("Captured 2x Retina WebKit screenshots:\n");
  for (const item of captured) {
    const kb = (item.bytes / 1024).toFixed(1);
    process.stdout.write(
      `  docs/media/${item.filename}  ${item.width}x${item.height}  ${kb} KiB  — ${item.label}\n`,
    );
  }
}

captureAll().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`capture-docs-media failed: ${msg}\n`);
  process.exit(1);
});
