import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  measureMaxChannelDelta,
  parseDogfoodArgs,
  prepareDogfoodArtifacts,
  validateIsolation,
} from "./dogfood.ts";
import { renderOpenCharlesRgba } from "./gen-icons.ts";

describe("dogfood:local grayscale icon and isolation", () => {
  it("renders a neutral grayscale icon distinct from the indigo production icon", () => {
    const grayDelta = measureMaxChannelDelta(renderOpenCharlesRgba(64, { grayscale: true }));
    const colorDelta = measureMaxChannelDelta(renderOpenCharlesRgba(64, { grayscale: false }));
    expect(grayDelta).toBeLessThanOrEqual(20);
    expect(colorDelta).toBeGreaterThanOrEqual(80);
  });

  it("rejects production data dir and default port 8888", () => {
    const prodDir = path.join(os.homedir(), ".opencharles");
    expect(() =>
      validateIsolation({
        dryRun: true,
        buildOnly: false,
        allowDefaultPort: false,
        dataDir: prodDir,
        listenAddr: "127.0.0.1:8899",
        outDir: path.join(os.tmpdir(), "och-df-test"),
        installDir: path.join(os.tmpdir(), "och-apps-test"),
      }),
    ).toThrow(/production data directory/i);

    expect(() =>
      validateIsolation({
        dryRun: true,
        buildOnly: false,
        allowDefaultPort: false,
        dataDir: path.join(os.tmpdir(), "och-df-data"),
        listenAddr: "127.0.0.1:8888",
        outDir: path.join(os.tmpdir(), "och-df-test"),
        installDir: path.join(os.tmpdir(), "och-apps-test"),
      }),
    ).toThrow(/8888/);
  });

  it("prepares isolated dry-run icons and tauri config without touching src-tauri/icons", () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "och-dogfood-"));
    try {
      const opts = parseDogfoodArgs([
        "--dry-run",
        "--data-dir",
        path.join(tmpRoot, "data"),
        "--listen",
        "127.0.0.1:18999",
        "--out-dir",
        path.join(tmpRoot, "out"),
        "--install-dir",
        path.join(tmpRoot, "apps"),
      ]);
      const report = prepareDogfoodArtifacts(opts);
      expect(report.mode).toBe("dry-run");
      expect(report.identifier).toBe("dev.opencharles.desktop.local");
      expect(report.productName).toBe("OpenCharles Local");
      expect(report.mcpDiscoveryPath).toBe(path.join(tmpRoot, "data", "mcp-discovery.json"));
      expect(report.env.OPENCHARLES_LIVE_SYSTEM_PROXY).toBe("0");
      expect(report.listenAddr).toBe("127.0.0.1:18999");
      expect(fs.existsSync(report.configPath)).toBe(true);

      const conf = JSON.parse(fs.readFileSync(report.configPath, "utf8")) as {
        identifier: string;
        bundle: { icon: string[] };
      };
      expect(conf.identifier).toBe("dev.opencharles.desktop.local");
      expect(conf.bundle.icon.length).toBeGreaterThanOrEqual(4);
      for (const rel of conf.bundle.icon) {
        const resolved = path.resolve(process.cwd(), "src-tauri", rel);
        expect(fs.existsSync(resolved)).toBe(true);
      }
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
