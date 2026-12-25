import { spawn } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { prepareSidecars } from "./prepare-sidecars.ts";

const cargoBin = path.join(os.homedir(), ".cargo", "bin");
const env: NodeJS.ProcessEnv = {
  ...process.env,
  COREPACK_ENABLE_DOWNLOAD_PROMPT: "0",
  PATH: process.env.PATH ? `${cargoBin}${path.delimiter}${process.env.PATH}` : cargoBin,
};

const args = process.argv.slice(2);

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

  if (args[0] === "build") {
    await prepareSidecars();
  }

  const code = await run("corepack", ["pnpm", "exec", "tauri", ...args]);
  process.exit(code);
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`scripts/tauri.ts failed: ${message}\n`);
  process.exit(1);
});
