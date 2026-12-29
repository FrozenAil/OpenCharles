import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { generateIcons, renderOpenCharlesRgba } from "./gen-icons.ts";
import { prepareSidecars } from "./prepare-sidecars.ts";

const require = createRequire(import.meta.url);

export interface DogfoodOptions {
  dryRun: boolean;
  buildOnly: boolean;
  allowDefaultPort: boolean;
  dataDir: string;
  listenAddr: string;
  outDir: string;
  installDir: string;
}

export interface DogfoodReport {
  mode: "dry-run" | "build-only" | "launch";
  productName: string;
  identifier: string;
  iconsDir: string;
  iconFiles: string[];
  configPath: string;
  installedAppPath: string;
  dataDir: string;
  mcpDiscoveryPath: string;
  daemonStatePath: string;
  listenAddr: string;
  env: Record<string, string>;
  launchArgs: string[];
  grayscaleDeltaMax: number;
}

const DOGFOOD_PRODUCT_NAME = "OpenCharles Local";
const DOGFOOD_IDENTIFIER = "dev.opencharles.desktop.local";
const PNG_SIGNATURE = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const ICNS_SIGNATURE = Buffer.from("icns", "ascii");
const STANDALONE_OCH_MIN_BYTES = 1024 * 1024;

export function parseDogfoodArgs(argv: string[]): DogfoodOptions {
  const opts: DogfoodOptions = {
    dryRun: false,
    buildOnly: false,
    allowDefaultPort: false,
    dataDir: path.join(os.homedir(), ".opencharles-local"),
    listenAddr: "127.0.0.1:8899",
    outDir: path.resolve(process.cwd(), "target", "dogfood"),
    installDir: path.join(os.homedir(), "Applications"),
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--dry-run") {
      opts.dryRun = true;
    } else if (arg === "--build-only") {
      opts.buildOnly = true;
    } else if (arg === "--allow-default-port") {
      opts.allowDefaultPort = true;
    } else if (arg === "--data-dir") {
      const next = argv[i + 1];
      if (!next) {
        throw new Error("--data-dir requires a path");
      }
      opts.dataDir = next;
      i += 1;
    } else if (arg?.startsWith("--data-dir=")) {
      opts.dataDir = arg.slice("--data-dir=".length);
    } else if (arg === "--listen") {
      const next = argv[i + 1];
      if (!next) {
        throw new Error("--listen requires an ip:port value");
      }
      opts.listenAddr = next;
      i += 1;
    } else if (arg?.startsWith("--listen=")) {
      opts.listenAddr = arg.slice("--listen=".length);
    } else if (arg === "--out-dir") {
      const next = argv[i + 1];
      if (!next) {
        throw new Error("--out-dir requires a directory path");
      }
      opts.outDir = next;
      i += 1;
    } else if (arg?.startsWith("--out-dir=")) {
      opts.outDir = arg.slice("--out-dir=".length);
    } else if (arg === "--install-dir") {
      const next = argv[i + 1];
      if (!next) {
        throw new Error("--install-dir requires a directory path");
      }
      opts.installDir = next;
      i += 1;
    } else if (arg?.startsWith("--install-dir=")) {
      opts.installDir = arg.slice("--install-dir=".length);
    } else if (arg) {
      throw new Error(`Unknown dogfood option: ${arg}`);
    }
  }

  opts.dataDir = path.resolve(opts.dataDir);
  opts.outDir = path.resolve(opts.outDir);
  opts.installDir = path.resolve(opts.installDir);
  return opts;
}

export function validateIsolation(opts: DogfoodOptions): void {
  const prodDataDir = path.resolve(os.homedir(), ".opencharles");
  if (opts.dataDir === prodDataDir) {
    throw new Error(
      `Refusing to use production data directory ${prodDataDir} for dogfood:local; specify an isolated --data-dir`,
    );
  }

  const trimmed = opts.listenAddr.trim();
  const match = /^(\[[0-9a-fA-F:]+\]|[0-9.]+|[A-Za-z0-9.-]+):(\d+)$/.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid --listen address "${opts.listenAddr}" (expected host:port)`);
  }
  const host = match[1] ?? "";
  const portStr = match[2] ?? "";
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid --listen port "${portStr}" (expected 1..65535)`);
  }
  if (!opts.allowDefaultPort && port === 8888 && (host === "127.0.0.1" || host === "0.0.0.0")) {
    throw new Error(
      `Refusing default production listen address ${trimmed} for dogfood:local; choose an isolated port such as 127.0.0.1:8899`,
    );
  }
}

export function measureMaxChannelDelta(rgba: Buffer): number {
  let maxDelta = 0;
  for (let i = 0; i + 3 < rgba.length; i += 4) {
    const a = rgba[i + 3] ?? 0;
    if (a < 200) {
      continue;
    }
    const r = rgba[i] ?? 0;
    const b = rgba[i + 2] ?? 0;
    const delta = Math.abs(r - b);
    if (delta > maxDelta) {
      maxDelta = delta;
    }
  }
  return maxDelta;
}

function verifyIconOutputs(iconsDir: string, files: string[]): void {
  const required = ["32x32.png", "128x128.png", "128x128@2x.png", "icon.png", "tray-icon.png"];
  if (process.platform === "darwin") {
    required.push("icon.icns");
  }
  for (const name of required) {
    if (!files.includes(name)) {
      throw new Error(`Expected icon file missing from generator output: ${name}`);
    }
    const full = path.join(iconsDir, name);
    if (!fs.existsSync(full)) {
      throw new Error(`Expected icon file not found on disk: ${full}`);
    }
    const buf = fs.readFileSync(full);
    if (buf.length < 32) {
      throw new Error(`Icon file appears empty or truncated: ${full} (${buf.length} bytes)`);
    }
    if (name.endsWith(".png")) {
      if (!buf.subarray(0, 8).equals(PNG_SIGNATURE)) {
        throw new Error(`Invalid PNG signature in ${full}`);
      }
    } else if (name.endsWith(".icns")) {
      if (!buf.subarray(0, 4).equals(ICNS_SIGNATURE)) {
        throw new Error(`Invalid ICNS signature in ${full}`);
      }
    }
  }
}

export function prepareDogfoodArtifacts(opts: DogfoodOptions): DogfoodReport {
  validateIsolation(opts);

  const iconsDir = path.join(opts.outDir, "icons");
  const iconResult = generateIcons({ outDir: iconsDir, grayscale: true });
  verifyIconOutputs(iconsDir, iconResult.files);

  const grayscaleDeltaMax = measureMaxChannelDelta(renderOpenCharlesRgba(64, { grayscale: true }));
  if (grayscaleDeltaMax > 20) {
    throw new Error(
      `Grayscale icon neutrality check failed: max |R - B| = ${grayscaleDeltaMax} (expected <= 20)`,
    );
  }

  const tauriDir = path.resolve(process.cwd(), "src-tauri");
  const desiredIconNames = ["32x32.png", "128x128.png", "128x128@2x.png", "icon.icns", "icon.png"];
  const iconEntries: string[] = [];
  for (const name of desiredIconNames) {
    if (!iconResult.files.includes(name)) {
      continue;
    }
    const full = path.join(iconsDir, name);
    if (!fs.existsSync(full)) {
      throw new Error(`Missing icon referenced by dogfood Tauri config: ${full}`);
    }
    const rel = path.relative(tauriDir, full).split(path.sep).join("/");
    iconEntries.push(rel);
  }

  const configObj = {
    productName: DOGFOOD_PRODUCT_NAME,
    identifier: DOGFOOD_IDENTIFIER,
    app: {
      windows: [
        {
          label: "main",
          title: "OpenCharles [LOCAL]",
          width: 1440,
          height: 900,
          minWidth: 1024,
          minHeight: 640,
          titleBarStyle: "Overlay",
          hiddenTitle: true,
          resizable: true,
          fullscreen: false,
        },
      ],
    },
    bundle: {
      icon: iconEntries,
    },
  };

  fs.mkdirSync(opts.outDir, { recursive: true });
  const configPath = path.join(opts.outDir, "tauri.dogfood.conf.json");
  fs.writeFileSync(configPath, `${JSON.stringify(configObj, null, 2)}\n`, "utf8");

  const mode: DogfoodReport["mode"] = opts.dryRun
    ? "dry-run"
    : opts.buildOnly
      ? "build-only"
      : "launch";

  return {
    mode,
    productName: DOGFOOD_PRODUCT_NAME,
    identifier: DOGFOOD_IDENTIFIER,
    iconsDir,
    iconFiles: iconResult.files,
    configPath,
    installedAppPath: path.join(opts.installDir, `${DOGFOOD_PRODUCT_NAME}.app`),
    dataDir: opts.dataDir,
    mcpDiscoveryPath: path.join(opts.dataDir, "mcp-discovery.json"),
    daemonStatePath: path.join(opts.dataDir, "run", "daemon.json"),
    listenAddr: opts.listenAddr,
    env: {
      OPENCHARLES_LIVE_SYSTEM_PROXY: "0",
      OPENCHARLES_DATA_DIR: opts.dataDir,
      OPENCHARLES_LISTEN_ADDR: opts.listenAddr,
    },
    launchArgs: ["--data-dir", opts.dataDir, "--listen", opts.listenAddr],
    grayscaleDeltaMax,
  };
}

function runInherit(
  command: string,
  args: string[],
  extraEnv: NodeJS.ProcessEnv = {},
): Promise<number> {
  const cargoBin = path.join(os.homedir(), ".cargo", "bin");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    COREPACK_ENABLE_DOWNLOAD_PROMPT: "0",
    OPENCHARLES_LIVE_SYSTEM_PROXY: "0",
    PATH: process.env.PATH ? `${cargoBin}${path.delimiter}${process.env.PATH}` : cargoBin,
    ...extraEnv,
  };
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: "inherit", env, shell: false });
    child.on("error", reject);
    child.on("exit", (code) => resolve(code ?? 1));
  });
}

async function buildAndInstallDogfood(report: DogfoodReport, opts: DogfoodOptions): Promise<void> {
  await prepareSidecars();

  const releaseDir = path.resolve(process.cwd(), "target", "release");
  const standaloneOchPath = path.join(releaseDir, "och");
  const backupOchPath = path.join(releaseDir, ".och-standalone.dogfood.bak");
  const guardUnixStandaloneOch = process.platform !== "win32";
  let backedUpStandalone = false;

  if (guardUnixStandaloneOch && fs.existsSync(standaloneOchPath)) {
    const size = fs.statSync(standaloneOchPath).size;
    if (size > STANDALONE_OCH_MIN_BYTES) {
      fs.copyFileSync(standaloneOchPath, backupOchPath);
      backedUpStandalone = true;
    }
  }

  let code = 1;
  try {
    const tauriCliEntry = require.resolve("@tauri-apps/cli/tauri.js");
    code = await runInherit(process.execPath, [
      tauriCliEntry,
      "build",
      "--bundles",
      "app",
      "--no-sign",
      "--config",
      report.configPath,
    ]);
  } finally {
    if (guardUnixStandaloneOch) {
      if (backedUpStandalone && fs.existsSync(backupOchPath)) {
        fs.renameSync(backupOchPath, standaloneOchPath);
      } else if (fs.existsSync(standaloneOchPath)) {
        const size = fs.statSync(standaloneOchPath).size;
        if (size <= STANDALONE_OCH_MIN_BYTES) {
          fs.unlinkSync(standaloneOchPath);
        }
      }
    }
  }

  if (code !== 0) {
    throw new Error(`tauri build for dogfood:local exited with code ${code}`);
  }

  if (process.platform === "darwin") {
    const builtApp = path.join(releaseDir, "bundle", "macos", `${DOGFOOD_PRODUCT_NAME}.app`);
    if (!fs.existsSync(builtApp)) {
      throw new Error(`Built dogfood app not found at ${builtApp}`);
    }
    fs.mkdirSync(opts.installDir, { recursive: true });
    fs.rmSync(report.installedAppPath, { recursive: true, force: true });
    execFileSync("/usr/bin/ditto", [builtApp, report.installedAppPath]);

    const plistPath = path.join(report.installedAppPath, "Contents", "Info.plist");
    const actualId = execFileSync("/usr/libexec/PlistBuddy", [
      "-c",
      "Print :CFBundleIdentifier",
      plistPath,
    ])
      .toString("utf8")
      .trim();
    if (actualId !== DOGFOOD_IDENTIFIER) {
      throw new Error(
        `Unexpected CFBundleIdentifier in ${plistPath}: got "${actualId}", expected "${DOGFOOD_IDENTIFIER}"`,
      );
    }
  }
}

async function main(): Promise<void> {
  const opts = parseDogfoodArgs(process.argv.slice(2));
  const report = prepareDogfoodArtifacts(opts);

  if (opts.dryRun) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return;
  }

  await buildAndInstallDogfood(report, opts);
  if (opts.buildOnly) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return;
  }

  if (process.platform !== "darwin") {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return;
  }

  fs.mkdirSync(report.dataDir, { recursive: true });
  const openArgs = [
    "-n",
    report.installedAppPath,
    "--env",
    `OPENCHARLES_LIVE_SYSTEM_PROXY=0`,
    "--env",
    `OPENCHARLES_DATA_DIR=${report.dataDir}`,
    "--env",
    `OPENCHARLES_LISTEN_ADDR=${report.listenAddr}`,
    "--args",
    ...report.launchArgs,
  ];
  execFileSync("/usr/bin/open", openArgs);
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]).endsWith(path.join("scripts", "dogfood.ts"));

if (isMain) {
  main().catch((err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`dogfood:local failed: ${msg}\n`);
    process.exit(1);
  });
}
