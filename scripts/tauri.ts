import { spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { prepareSidecars } from "./prepare-sidecars.ts";

const require = createRequire(import.meta.url);

const cargoBin = path.join(os.homedir(), ".cargo", "bin");
const env: NodeJS.ProcessEnv = {
  ...process.env,
  COREPACK_ENABLE_DOWNLOAD_PROMPT: "0",
  PATH: process.env.PATH ? `${cargoBin}${path.delimiter}${process.env.PATH}` : cargoBin,
};

const args = process.argv.slice(2);
const STANDALONE_OCH_MIN_BYTES = 1024 * 1024;

function run(command: string, commandArgs: string[]): Promise<number> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, commandArgs, {
      stdio: "inherit",
      env,
      shell: false,
    });
    child.on("error", reject);
    child.on("exit", (code) => resolve(code ?? 1));
  });
}

function extractTargetArg(argv: string[]): string | null {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--target" && argv[i + 1]) {
      return argv[i + 1] ?? null;
    }
    if (arg && arg.startsWith("--target=")) {
      return arg.slice("--target=".length);
    }
  }
  return null;
}

async function main(): Promise<void> {
  if (args[0] === "gen-bindings") {
    const code = await run("cargo", [
      "test",
      "-p",
      "opencharles-desktop",
      "--test",
      "export_bindings",
      "--",
      "--nocapture",
    ]);
    process.exit(code);
  }

  const explicitTarget = extractTargetArg(args);
  const releaseDir = explicitTarget
    ? path.join(process.cwd(), "target", explicitTarget, "release")
    : path.join(process.cwd(), "target", "release");
  const standaloneOchPath = path.join(releaseDir, "och");
  const backupOchPath = path.join(releaseDir, ".och-standalone.bak");
  const guardUnixStandaloneOch = args[0] === "build" && process.platform !== "win32";
  let backedUpStandalone = false;

  if (args[0] === "build") {
    await prepareSidecars(explicitTarget);
    if (guardUnixStandaloneOch && fs.existsSync(standaloneOchPath)) {
      const size = fs.statSync(standaloneOchPath).size;
      if (size > STANDALONE_OCH_MIN_BYTES) {
        fs.copyFileSync(standaloneOchPath, backupOchPath);
        backedUpStandalone = true;
      }
    }
  }

  let code = 1;
  try {
    const tauriCliEntry = require.resolve("@tauri-apps/cli/tauri.js");
    code = await run(process.execPath, [tauriCliEntry, ...args]);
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
  process.exit(code);
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`scripts/tauri.ts failed: ${message}\n`);
  process.exit(1);
});
