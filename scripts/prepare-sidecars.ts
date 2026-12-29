import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const cargoBin = path.join(os.homedir(), ".cargo", "bin");
const env: NodeJS.ProcessEnv = {
  ...process.env,
  PATH: process.env.PATH ? `${cargoBin}${path.delimiter}${process.env.PATH}` : cargoBin,
};

function runCapture(command: string, args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { env, stdio: ["ignore", "pipe", "pipe"], shell: false });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", reject);
    child.on("exit", (code) => {
      if (code === 0) {
        resolve(stdout);
      } else {
        reject(new Error(`${command} ${args.join(" ")} exited ${code}: ${stderr.trim()}`));
      }
    });
  });
}

function runInherit(command: string, args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { env, stdio: "inherit", shell: false });
    child.on("error", reject);
    child.on("exit", (code) => {
      if (code === 0) {
        resolve();
      } else {
        reject(new Error(`${command} ${args.join(" ")} exited ${code}`));
      }
    });
  });
}

function parseTargetArg(argv: string[]): string | null {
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

async function detectHostTriple(): Promise<string> {
  const out = await runCapture("rustc", ["-vV"]);
  const line = out.split(/\r?\n/).find((l) => l.startsWith("host:"));
  if (!line) {
    throw new Error("Could not determine rustc host triple");
  }
  return line.slice("host:".length).trim();
}

export async function prepareSidecars(targetOverride?: string | null): Promise<void> {
  const explicitTarget = targetOverride?.trim() || null;
  const target = explicitTarget || (await detectHostTriple());
  const skipBuild = process.argv.includes("--no-build");
  const isWin = target.includes("windows");
  const ext = isWin ? ".exe" : "";

  if (!skipBuild) {
    const targetArgs = explicitTarget ? ["--target", explicitTarget] : [];
    if (isWin) {
      process.stdout.write(`Building release sidecars (och, och-watchdog) for ${target}...\n`);
      await runInherit("cargo", [
        "build",
        "--release",
        ...targetArgs,
        "--bin",
        "och",
        "--bin",
        "och-watchdog",
      ]);
    } else {
      process.stdout.write(
        `Building release sidecars (och-sidecar, och-watchdog) for ${target}...\n`,
      );
      await runInherit("cargo", [
        "build",
        "--release",
        ...targetArgs,
        "--bin",
        "och-sidecar",
        "--bin",
        "och-watchdog",
      ]);
    }
  }

  const repoRoot = process.cwd();
  const srcDir = explicitTarget
    ? path.join(repoRoot, "target", explicitTarget, "release")
    : path.join(repoRoot, "target", "release");
  const destDir = path.join(repoRoot, "src-tauri", "binaries");
  fs.mkdirSync(destDir, { recursive: true });

  const mappings: ReadonlyArray<{ srcBin: string; destBin: string }> = isWin
    ? [
        { srcBin: "och", destBin: "och" },
        { srcBin: "och-watchdog", destBin: "och-watchdog" },
      ]
    : [
        { srcBin: "och-sidecar", destBin: "och" },
        { srcBin: "och-watchdog", destBin: "och-watchdog" },
      ];

  for (const { srcBin, destBin } of mappings) {
    const src = path.join(srcDir, `${srcBin}${ext}`);
    const dest = path.join(destDir, `${destBin}-${target}${ext}`);
    if (!fs.existsSync(src)) {
      throw new Error(`Expected release binary not found: ${src}`);
    }
    fs.copyFileSync(src, dest);
    if (!isWin) {
      fs.chmodSync(dest, 0o755);
    }
    const stat = fs.statSync(dest);
    const mib = (stat.size / (1024 * 1024)).toFixed(2);
    process.stdout.write(`Prepared sidecar ${path.relative(repoRoot, dest)} (${mib} MiB)\n`);
  }
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]).endsWith(path.join("scripts", "prepare-sidecars.ts"));

if (isMain) {
  prepareSidecars(parseTargetArg(process.argv.slice(2))).catch((err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`prepare-sidecars failed: ${msg}\n`);
    process.exit(1);
  });
}
