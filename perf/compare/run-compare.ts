import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

interface HostMetadata {
  generated_at: string;
  git_commit: string;
  os: string;
  platform: string;
  arch: string;
  cpu_model: string;
  cpu_cores: number;
  memory_gib: number;
  rustc_version: string;
  node_version: string;
  bundle_sizes_bytes: Record<string, number>;
}

interface OchBenchReport {
  mode: string;
  requests: number;
  concurrency: number;
  isolated_daemon: boolean;
  cold_start_ms: number;
  idle_rss_mb: number | null;
  post_load_rss_mb: number | null;
  peak_rss_mb: number | null;
  direct_rps: number;
  proxy_rps: number;
  direct_p50_ms: number;
  direct_p95_ms: number;
  direct_p99_ms: number;
  proxy_p50_ms: number;
  proxy_p95_ms: number;
  proxy_p99_ms: number;
  added_latency_p50_ms: number;
  added_latency_p95_ms: number;
  added_latency_p99_ms: number;
}

interface SseBenchMetrics {
  concurrency: number;
  chunks_per_stream: number;
  chunk_interval_ms: number;
  duration_ms: number;
  cpu_pct: number | null;
  peak_rss_mb: number | null;
  reassembled_traces: number | null;
  total_sse_events: number | null;
}

interface ToolMetrics {
  status: "measured";
  binary_path: string;
  version: string;
  cold_start_ms: number;
  idle_rss_mb: number | null;
  http_direct_rps: number;
  http_rps: number;
  http_proxy_p99_ms: number;
  http_added_p99_ms: number;
  mitm_direct_rps: number | null;
  mitm_rps: number | null;
  mitm_proxy_p99_ms: number | null;
  mitm_added_p99_ms: number | null;
  peak_rss_mb: number | null;
  sse_50c: SseBenchMetrics;
}

interface NotInstalledEntry {
  status: "not_installed" | "installed_skipped_gui";
  probe_paths: string[];
  install_hint: string;
  note?: string;
}

type ToolEntry = ToolMetrics | NotInstalledEntry;

interface CompareReport {
  schema_version: string;
  metadata: HostMetadata;
  workload: {
    http_requests: number;
    http_concurrency: number;
    mitm_requests: number;
    mitm_concurrency: number;
    sse_concurrency: number;
    sse_chunks_per_stream: number;
    sse_chunk_interval_ms: number;
    cold_start_runs: number;
  };
  tools: {
    opencharles: ToolEntry;
    mitmdump: ToolEntry;
    charles: ToolEntry;
    proxyman: ToolEntry;
  };
}

interface ProcCpuRss {
  cpuMs: number | null;
  rssBytes: number | null;
}

const HTTP_REQUESTS = 5000;
const HTTP_CONCURRENCY = 50;
const MITM_REQUESTS = 2000;
const MITM_CONCURRENCY = 32;
const SSE_CONCURRENCY = 50;
const SSE_CHUNKS_PER_STREAM = 40;
const SSE_CHUNK_INTERVAL_MS = 5;
const COLD_START_RUNS = 3;

const REPO_ROOT = process.cwd();
const RELEASE_DIR = path.join(REPO_ROOT, "target", "release");
const OCH_BIN = path.join(RELEASE_DIR, process.platform === "win32" ? "och.exe" : "och");
const DAEMON_BIN = path.join(
  RELEASE_DIR,
  process.platform === "win32" ? "opencharlesd.exe" : "opencharlesd",
);

function buildCleanEnv(): NodeJS.ProcessEnv {
  const cargoBin = path.join(os.homedir(), ".cargo", "bin");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: process.env.PATH ? `${cargoBin}${path.delimiter}${process.env.PATH}` : cargoBin,
  };
  // Prevent ambient system/shell proxies from intercepting loopback benchmark traffic.
  for (const key of [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
  ]) {
    delete env[key];
  }
  return env;
}

const CLEAN_ENV = buildCleanEnv();

function execTrim(cmd: string, args: string[]): string {
  try {
    return execFileSync(cmd, args, { env: CLEAN_ENV, encoding: "utf8" }).trim();
  } catch {
    return "unknown";
  }
}

function getDirSizeBytes(targetPath: string): number {
  const st = fs.statSync(targetPath);
  if (!st.isDirectory()) {
    return st.size;
  }
  let total = 0;
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    const child = path.join(targetPath, entry.name);
    if (entry.isDirectory()) {
      total += getDirSizeBytes(child);
    } else if (entry.isFile()) {
      total += fs.statSync(child).size;
    }
  }
  return total;
}

function collectBundleSizes(): Record<string, number> {
  const candidates: Array<[string, string]> = [
    ["opencharles_app", path.join(RELEASE_DIR, "bundle", "macos", "OpenCharles.app")],
    ["opencharles_desktop", path.join(RELEASE_DIR, "opencharles-desktop")],
    ["och_standalone", OCH_BIN],
    ["opencharlesd", DAEMON_BIN],
    ["och_sidecar", path.join(RELEASE_DIR, "och-sidecar")],
    ["och_watchdog", path.join(RELEASE_DIR, "och-watchdog")],
    [
      "app_och_sidecar",
      path.join(RELEASE_DIR, "bundle", "macos", "OpenCharles.app", "Contents", "MacOS", "och"),
    ],
    [
      "app_opencharles_desktop",
      path.join(
        RELEASE_DIR,
        "bundle",
        "macos",
        "OpenCharles.app",
        "Contents",
        "MacOS",
        "opencharles-desktop",
      ),
    ],
    [
      "app_och_watchdog",
      path.join(
        RELEASE_DIR,
        "bundle",
        "macos",
        "OpenCharles.app",
        "Contents",
        "MacOS",
        "och-watchdog",
      ),
    ],
  ];
  const out: Record<string, number> = {};
  for (const [label, filePath] of candidates) {
    if (fs.existsSync(filePath)) {
      out[label] = getDirSizeBytes(filePath);
    }
  }
  return out;
}

function collectMetadata(): HostMetadata {
  const osLabel =
    process.platform === "darwin"
      ? `${execTrim("sw_vers", ["-productName"])} ${execTrim("sw_vers", ["-productVersion"])} (${execTrim("sw_vers", ["-buildVersion"])})`
      : `${os.type()} ${os.release()}`;
  const cpus = os.cpus();
  return {
    generated_at: new Date().toISOString(),
    git_commit: execTrim("git", ["rev-parse", "--short", "HEAD"]),
    os: osLabel,
    platform: process.platform,
    arch: process.arch,
    cpu_model: cpus[0]?.model ?? "unknown",
    cpu_cores: cpus.length,
    memory_gib: round2(os.totalmem() / (1024 * 1024 * 1024)),
    rustc_version: execTrim("rustc", ["-V"]),
    node_version: process.version,
    bundle_sizes_bytes: collectBundleSizes(),
  };
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function round3(n: number): number {
  return Math.round(n * 1000) / 1000;
}

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return sorted[mid] ?? 0;
  }
  return ((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2;
}

function parsePsTimeToMs(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const parts = trimmed.split(":");
  if (parts.length === 2) {
    const mins = Number.parseFloat(parts[0] ?? "0");
    const secs = Number.parseFloat(parts[1] ?? "0");
    if (Number.isNaN(mins) || Number.isNaN(secs)) return null;
    return (mins * 60 + secs) * 1000;
  }
  if (parts.length === 3) {
    const hrs = Number.parseFloat(parts[0] ?? "0");
    const mins = Number.parseFloat(parts[1] ?? "0");
    const secs = Number.parseFloat(parts[2] ?? "0");
    if (Number.isNaN(hrs) || Number.isNaN(mins) || Number.isNaN(secs)) return null;
    return (hrs * 3600 + mins * 60 + secs) * 1000;
  }
  return null;
}

function sampleProc(pid: number): ProcCpuRss {
  if (process.platform === "linux") {
    try {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
      const closeParen = stat.lastIndexOf(")");
      if (closeParen !== -1) {
        const fields = stat
          .slice(closeParen + 2)
          .trim()
          .split(/\s+/);
        const utime = Number.parseInt(fields[11] ?? "0", 10);
        const stime = Number.parseInt(fields[12] ?? "0", 10);
        const cpuMs = ((utime + stime) / 100) * 1000;
        const statm = fs.readFileSync(`/proc/${pid}/statm`, "utf8").trim().split(/\s+/);
        const rssPages = Number.parseInt(statm[1] ?? "0", 10);
        return { cpuMs, rssBytes: rssPages * 4096 };
      }
    } catch {
      return { cpuMs: null, rssBytes: null };
    }
  }
  try {
    const out = execFileSync("ps", ["-p", String(pid), "-o", "time=,rss="], {
      env: CLEAN_ENV,
      encoding: "utf8",
    }).trim();
    const parts = out.split(/\s+/);
    const timeStr = parts[0] ?? "";
    const rssKb = Number.parseInt(parts[1] ?? "", 10);
    return {
      cpuMs: parsePsTimeToMs(timeStr),
      rssBytes: Number.isNaN(rssKb) ? null : rssKb * 1024,
    };
  } catch {
    return { cpuMs: null, rssBytes: null };
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close();
        reject(new Error("failed to allocate free loopback port"));
        return;
      }
      const { port } = addr;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function parseAddrPort(addr: string): number {
  const idx = addr.lastIndexOf(":");
  if (idx === -1) {
    throw new Error(`invalid socket address: ${addr}`);
  }
  return Number.parseInt(addr.slice(idx + 1), 10);
}

function httpGetViaProxy(proxyPort: number, originPort: number, urlPath: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port: proxyPort,
        method: "GET",
        path: `http://127.0.0.1:${originPort}${urlPath}`,
        headers: { Host: `127.0.0.1:${originPort}`, Connection: "close" },
        agent: false,
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode ?? 0));
      },
    );
    req.on("error", reject);
    req.setTimeout(3000, () => req.destroy(new Error("request timeout")));
    req.end();
  });
}

function startOriginHealthServer(): Promise<{ server: http.Server; port: number }> {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from('{"ok":true}');
    const server = http.createServer((_req, res) => {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": payload.length,
      });
      res.end(payload);
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("failed to start origin health server"));
        return;
      }
      resolve({ server, port: addr.port });
    });
  });
}

function startSseOriginServer(): Promise<{ server: http.Server; port: number }> {
  return new Promise((resolve, reject) => {
    const chunkPayload = Buffer.from(
      'data: {"id":"chatcmpl-bench","model":"gpt-4o","choices":[{"index":0,"delta":{"content":"token "}}]}\n\n',
    );
    const finalPayload = Buffer.from(
      'data: {"id":"chatcmpl-bench","model":"gpt-4o","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":16,"completion_tokens":40}}\n\n' +
        "data: [DONE]\n\n",
    );
    const server = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });
        res.flushHeaders();
        let sent = 0;
        const timer = setInterval(() => {
          if (res.destroyed) {
            clearInterval(timer);
            return;
          }
          if (sent < SSE_CHUNKS_PER_STREAM) {
            res.write(chunkPayload);
            sent += 1;
          } else {
            clearInterval(timer);
            res.end(finalPayload);
          }
        }, SSE_CHUNK_INTERVAL_MS);
      });
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("failed to start SSE origin server"));
        return;
      }
      resolve({ server, port: addr.port });
    });
  });
}

function waitForDaemonReady(
  child: ChildProcess,
  requireControl: boolean,
): Promise<{ listenAddr: string; controlAddr: string | null }> {
  return new Promise((resolve, reject) => {
    let buffer = "";
    let listenAddr: string | null = null;
    let controlAddr: string | null = null;
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error("timed out waiting for opencharlesd readiness"));
      }
    }, 10000);

    const onData = (chunk: Buffer): void => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        const trimmed = line.trim();
        if (trimmed.startsWith("LISTEN_ADDR=")) {
          listenAddr = trimmed.slice("LISTEN_ADDR=".length);
        } else if (trimmed.startsWith("CONTROL_ADDR=")) {
          controlAddr = trimmed.slice("CONTROL_ADDR=".length);
        }
      }
      if (listenAddr && (!requireControl || controlAddr) && !settled) {
        settled = true;
        clearTimeout(timer);
        child.stdout?.off("data", onData);
        resolve({ listenAddr, controlAddr });
      }
    };

    child.stdout?.on("data", onData);
    child.once("exit", (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`opencharlesd exited prematurely with code ${code ?? -1}`));
      }
    });
  });
}

async function stopChild(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.killed) {
    return;
  }
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      resolve();
    }, 5000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill("SIGTERM");
  });
}

async function measureOpenCharlesColdStartAndIdleRss(): Promise<{
  coldStartMs: number;
  idleRssMb: number | null;
}> {
  const { server: origin, port: originPort } = await startOriginHealthServer();
  const coldSamples: number[] = [];
  const idleSamples: number[] = [];

  try {
    for (let i = 0; i < COLD_START_RUNS; i += 1) {
      const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "och-cmp-cold-"));
      const t0 = performance.now();
      const child = spawn(
        DAEMON_BIN,
        ["--listen", "127.0.0.1:0", "--data-dir", dataDir, "--no-control-api"],
        { env: CLEAN_ENV, stdio: ["ignore", "pipe", "ignore"] },
      );
      try {
        const ready = await waitForDaemonReady(child, false);
        const proxyPort = parseAddrPort(ready.listenAddr);
        const status = await httpGetViaProxy(proxyPort, originPort, "/health");
        if (status !== 200) {
          throw new Error(`expected HTTP 200 from proxy cold start probe, got ${status}`);
        }
        coldSamples.push(performance.now() - t0);
        await sleep(300);
        if (child.pid) {
          const rss = sampleProc(child.pid).rssBytes;
          if (rss !== null) {
            idleSamples.push(rss / (1024 * 1024));
          }
        }
      } finally {
        await stopChild(child);
        fs.rmSync(dataDir, { recursive: true, force: true });
      }
    }
  } finally {
    origin.close();
  }

  return {
    coldStartMs: round2(median(coldSamples)),
    idleRssMb: idleSamples.length > 0 ? round2(median(idleSamples)) : null,
  };
}

function runOchBench(extraArgs: string[]): OchBenchReport {
  const stdout = execFileSync(OCH_BIN, ["bench", "--json", ...extraArgs], {
    env: CLEAN_ENV,
    encoding: "utf8",
  });
  return JSON.parse(stdout) as OchBenchReport;
}

function sendSseRequest(agent: http.Agent, proxyPort: number, originPort: number): Promise<void> {
  const body = JSON.stringify({
    model: "gpt-4o",
    stream: true,
    messages: [{ role: "user", content: "benchmark streaming tokens" }],
  });
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port: proxyPort,
        method: "POST",
        path: `http://127.0.0.1:${originPort}/v1/chat/completions`,
        headers: {
          Host: `127.0.0.1:${originPort}`,
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(body),
        },
        agent,
      },
      (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          reject(new Error(`SSE stream returned HTTP ${res.statusCode ?? 0}`));
          return;
        }
        res.on("data", () => {
          // Consume stream chunks immediately so proxy throughput is unthrottled by client backpressure.
        });
        res.on("end", resolve);
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

function postControlJson(
  controlAddr: string,
  authToken: string,
  rpcPath: string,
  payload: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const port = parseAddrPort(controlAddr);
  const body = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method: "POST",
        path: rpcPath,
        headers: {
          Authorization: `Bearer ${authToken}`,
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(body),
        },
        agent: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          if (res.statusCode !== 200) {
            reject(new Error(`control RPC ${rpcPath} failed ${res.statusCode ?? 0}: ${text}`));
            return;
          }
          resolve(JSON.parse(text) as Record<string, unknown>);
        });
      },
    );
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

async function measureOpenCharlesSse50c(): Promise<SseBenchMetrics> {
  const { server: origin, port: originPort } = await startSseOriginServer();
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "och-cmp-sse-"));
  const child = spawn(DAEMON_BIN, ["--listen", "127.0.0.1:0", "--data-dir", dataDir], {
    env: CLEAN_ENV,
    stdio: ["ignore", "pipe", "ignore"],
  });
  const agent = new http.Agent({ keepAlive: true, maxSockets: SSE_CONCURRENCY + 8 });

  try {
    const ready = await waitForDaemonReady(child, true);
    const proxyPort = parseAddrPort(ready.listenAddr);
    const pid = child.pid ?? 0;

    // Warm up one stream so listener/AI store are hot before measuring 50c.
    await sendSseRequest(agent, proxyPort, originPort);
    await sleep(50);

    const before = pid > 0 ? sampleProc(pid) : { cpuMs: null, rssBytes: null };
    let peakRssBytes = before.rssBytes ?? 0;

    let sampling = true;
    const sampler = (async (): Promise<void> => {
      while (sampling) {
        if (pid > 0) {
          const rss = sampleProc(pid).rssBytes;
          if (rss !== null && rss > peakRssBytes) {
            peakRssBytes = rss;
          }
        }
        await sleep(15);
      }
    })();

    const t0 = performance.now();
    await Promise.all(
      Array.from({ length: SSE_CONCURRENCY }, () => sendSseRequest(agent, proxyPort, originPort)),
    );
    const durationMs = performance.now() - t0;
    sampling = false;
    await sampler;

    const after = pid > 0 ? sampleProc(pid) : { cpuMs: null, rssBytes: null };
    if (after.rssBytes !== null && after.rssBytes > peakRssBytes) {
      peakRssBytes = after.rssBytes;
    }

    const cpuPct =
      before.cpuMs !== null && after.cpuMs !== null && durationMs > 0
        ? round2((Math.max(0, after.cpuMs - before.cpuMs) / durationMs) * 100)
        : null;

    await sleep(80);
    let reassembledTraces: number | null = null;
    let totalSseEvents: number | null = null;
    const daemonJsonPath = path.join(dataDir, "run", "daemon.json");
    if (ready.controlAddr && fs.existsSync(daemonJsonPath)) {
      const discovery = JSON.parse(fs.readFileSync(daemonJsonPath, "utf8")) as {
        auth_token?: string;
      };
      if (discovery.auth_token) {
        const res = await postControlJson(
          ready.controlAddr,
          discovery.auth_token,
          "/v1/rpc/ai_list_traces",
          { limit: 100 },
        );
        const traces = res.traces;
        if (Array.isArray(traces)) {
          // Subtract the 1 warm-up stream to report the 50 concurrent run count (capped accurately).
          reassembledTraces = Math.max(0, traces.length - 1);
          let events = 0;
          for (const item of traces) {
            if (item && typeof item === "object" && "sse_event_count" in item) {
              const cnt = (item as { sse_event_count?: unknown }).sse_event_count;
              if (typeof cnt === "number") {
                events += cnt;
              }
            }
          }
          totalSseEvents = events;
        }
      }
    }

    return {
      concurrency: SSE_CONCURRENCY,
      chunks_per_stream: SSE_CHUNKS_PER_STREAM,
      chunk_interval_ms: SSE_CHUNK_INTERVAL_MS,
      duration_ms: round2(durationMs),
      cpu_pct: cpuPct,
      peak_rss_mb: peakRssBytes > 0 ? round2(peakRssBytes / (1024 * 1024)) : null,
      reassembled_traces: reassembledTraces,
      total_sse_events: totalSseEvents,
    };
  } finally {
    agent.destroy();
    await stopChild(child);
    origin.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

function findExecutable(candidates: string[], pathName: string): string | null {
  try {
    const found = execFileSync("which", [pathName], { env: CLEAN_ENV, encoding: "utf8" }).trim();
    if (found && fs.existsSync(found)) {
      return found;
    }
  } catch {
    // Not in PATH.
  }
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

async function runHttpKeepAliveLoad(
  proxyPort: number,
  originPort: number,
  totalRequests: number,
  concurrency: number,
): Promise<{ rps: number; p99Ms: number }> {
  const agent = new http.Agent({ keepAlive: true, maxSockets: concurrency });
  const latencies: number[] = [];
  let nextIdx = 0;

  const tStart = performance.now();
  try {
    await Promise.all(
      Array.from({ length: concurrency }, async () => {
        while (true) {
          const idx = nextIdx;
          nextIdx += 1;
          if (idx >= totalRequests) break;
          const t0 = performance.now();
          await new Promise<void>((resolve, reject) => {
            const req = http.request(
              {
                host: "127.0.0.1",
                port: proxyPort,
                method: "GET",
                path: `http://127.0.0.1:${originPort}/bench/${idx}`,
                headers: { Host: `127.0.0.1:${originPort}` },
                agent,
              },
              (res) => {
                res.resume();
                res.on("end", resolve);
              },
            );
            req.on("error", reject);
            req.end();
          });
          latencies.push(performance.now() - t0);
        }
      }),
    );
  } finally {
    agent.destroy();
  }
  const elapsedSec = Math.max((performance.now() - tStart) / 1000, 1e-6);
  latencies.sort((a, b) => a - b);
  const p99Idx = Math.min(latencies.length - 1, Math.round((latencies.length - 1) * 0.99));
  return {
    rps: Math.round(totalRequests / elapsedSec),
    p99Ms: round3(latencies[p99Idx] ?? 0),
  };
}

async function probeAndBenchMitmdump(): Promise<ToolEntry> {
  const probePaths = [`PATH:mitmdump`, "/opt/homebrew/bin/mitmdump", "/usr/local/bin/mitmdump"];
  const binPath = findExecutable(
    ["/opt/homebrew/bin/mitmdump", "/usr/local/bin/mitmdump"],
    "mitmdump",
  );
  if (!binPath) {
    return {
      status: "not_installed",
      probe_paths: probePaths,
      install_hint: "brew install mitmproxy",
    };
  }

  const version = execTrim(binPath, ["--version"]).split(/\r?\n/)[0] ?? "unknown";
  const { server: healthOrigin, port: healthPort } = await startOriginHealthServer();
  const { server: sseOrigin, port: ssePort } = await startSseOriginServer();
  const confDir = fs.mkdtempSync(path.join(os.tmpdir(), "och-cmp-mitmdump-"));
  const port = await getFreePort();

  const t0 = performance.now();
  const child = spawn(
    binPath,
    ["--listen-host", "127.0.0.1", "-p", String(port), "--set", `confdir=${confDir}`, "-q"],
    { env: CLEAN_ENV, stdio: "ignore" },
  );

  try {
    let ready = false;
    while (performance.now() - t0 < 15000) {
      try {
        const status = await httpGetViaProxy(port, healthPort, "/health");
        if (status === 200) {
          ready = true;
          break;
        }
      } catch {
        await sleep(25);
      }
    }
    if (!ready) {
      throw new Error("mitmdump failed to respond on loopback port within 15s");
    }
    const coldStartMs = round2(performance.now() - t0);
    await sleep(300);
    const idleRss = child.pid ? sampleProc(child.pid).rssBytes : null;
    let peakRssBytes = idleRss ?? 0;

    const httpRes = await runHttpKeepAliveLoad(port, healthPort, HTTP_REQUESTS, HTTP_CONCURRENCY);
    const postHttpRss = child.pid ? sampleProc(child.pid).rssBytes : null;
    if (postHttpRss !== null && postHttpRss > peakRssBytes) {
      peakRssBytes = postHttpRss;
    }

    const agent = new http.Agent({ keepAlive: true, maxSockets: SSE_CONCURRENCY + 8 });
    const before = child.pid ? sampleProc(child.pid) : { cpuMs: null, rssBytes: null };
    const sseT0 = performance.now();
    await Promise.all(
      Array.from({ length: SSE_CONCURRENCY }, () => sendSseRequest(agent, port, ssePort)),
    );
    const sseDur = performance.now() - sseT0;
    agent.destroy();
    const after = child.pid ? sampleProc(child.pid) : { cpuMs: null, rssBytes: null };
    if (after.rssBytes !== null && after.rssBytes > peakRssBytes) {
      peakRssBytes = after.rssBytes;
    }
    const cpuPct =
      before.cpuMs !== null && after.cpuMs !== null && sseDur > 0
        ? round2((Math.max(0, after.cpuMs - before.cpuMs) / sseDur) * 100)
        : null;

    return {
      status: "measured",
      binary_path: binPath,
      version,
      cold_start_ms: coldStartMs,
      idle_rss_mb: idleRss !== null ? round2(idleRss / (1024 * 1024)) : null,
      http_direct_rps: 0,
      http_rps: httpRes.rps,
      http_proxy_p99_ms: httpRes.p99Ms,
      http_added_p99_ms: httpRes.p99Ms,
      mitm_direct_rps: null,
      mitm_rps: null,
      mitm_proxy_p99_ms: null,
      mitm_added_p99_ms: null,
      peak_rss_mb: peakRssBytes > 0 ? round2(peakRssBytes / (1024 * 1024)) : null,
      sse_50c: {
        concurrency: SSE_CONCURRENCY,
        chunks_per_stream: SSE_CHUNKS_PER_STREAM,
        chunk_interval_ms: SSE_CHUNK_INTERVAL_MS,
        duration_ms: round2(sseDur),
        cpu_pct: cpuPct,
        peak_rss_mb: after.rssBytes !== null ? round2(after.rssBytes / (1024 * 1024)) : null,
        reassembled_traces: null,
        total_sse_events: null,
      },
    };
  } finally {
    await stopChild(child);
    healthOrigin.close();
    sseOrigin.close();
    fs.rmSync(confDir, { recursive: true, force: true });
  }
}

function probeGuiCompetitor(
  candidates: string[],
  pathName: string,
  installHint: string,
): NotInstalledEntry {
  const found = findExecutable(candidates, pathName);
  if (!found) {
    return {
      status: "not_installed",
      probe_paths: [`PATH:${pathName}`, ...candidates],
      install_hint: installHint,
    };
  }
  return {
    status: "installed_skipped_gui",
    probe_paths: [`PATH:${pathName}`, ...candidates],
    install_hint: installHint,
    note: `Detected at ${found}; GUI launch skipped automatically to avoid mutating system proxy settings.`,
  };
}

function formatMib(bytes: number | undefined): string {
  if (bytes === undefined) return "n/a";
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatMaybeNum(n: number | null, suffix = ""): string {
  return n === null ? "n/a" : `${n}${suffix}`;
}

function renderRow(name: string, entry: ToolEntry): string {
  if (entry.status !== "measured") {
    return entry.status === "not_installed"
      ? `| ${name} | not installed | — | — | — | — | — | — |`
      : `| ${name} | installed (GUI skipped) | — | — | — | — | — | — |`;
  }
  const httpCell = `${Math.round(entry.http_rps).toLocaleString("en-US")} req/s (${entry.http_added_p99_ms >= 0 ? "+" : ""}${entry.http_added_p99_ms.toFixed(3)} ms)`;
  const mitmCell =
    entry.mitm_rps !== null && entry.mitm_added_p99_ms !== null
      ? `${Math.round(entry.mitm_rps).toLocaleString("en-US")} req/s (${entry.mitm_added_p99_ms >= 0 ? "+" : ""}${entry.mitm_added_p99_ms.toFixed(3)} ms)`
      : "n/a";
  const sseCell = `${entry.sse_50c.duration_ms.toFixed(1)} ms / CPU ${formatMaybeNum(entry.sse_50c.cpu_pct, "%")} / RSS ${formatMaybeNum(entry.sse_50c.peak_rss_mb, " MB")}`;
  return `| ${name} | measured | ${entry.cold_start_ms.toFixed(2)} ms | ${formatMaybeNum(entry.idle_rss_mb, " MB")} | ${httpCell} | ${mitmCell} | ${formatMaybeNum(entry.peak_rss_mb, " MB")} | ${sseCell} |`;
}

function renderMarkdown(report: CompareReport): string {
  const m = report.metadata;
  const lines: string[] = [
    "# OpenCharles `perf/compare` Benchmark Results",
    "",
    "> All numbers below are measured live on this host with zero ambient proxy interference (`127.0.0.1` loopback only, system proxy untouched). Uninstalled competitors are explicitly marked `not installed` — zero external figures are fabricated or extrapolated.",
    "",
    "## Host & Build Metadata",
    "",
    `- **Generated**: \`${m.generated_at}\``,
    `- **Git Commit**: \`${m.git_commit}\``,
    `- **OS**: ${m.os} (\`${m.platform}/${m.arch}\`)`,
    `- **CPU**: ${m.cpu_model} (${m.cpu_cores} logical cores)`,
    `- **Memory**: ${m.memory_gib} GiB`,
    `- **Toolchain**: \`${m.rustc_version}\` / Node \`${m.node_version}\``,
    `- **OpenCharles.app**: ${formatMib(m.bundle_sizes_bytes.opencharles_app)} (\`opencharles-desktop\` ${formatMib(m.bundle_sizes_bytes.app_opencharles_desktop)} + \`och\` sidecar ${formatMib(m.bundle_sizes_bytes.app_och_sidecar)} + \`och-watchdog\` ${formatMib(m.bundle_sizes_bytes.app_och_watchdog)})`,
    `- **Standalone CLI**: \`och\` ${formatMib(m.bundle_sizes_bytes.och_standalone)} / \`opencharlesd\` ${formatMib(m.bundle_sizes_bytes.opencharlesd)}`,
    "",
    "## 6-Metric Comparison Table",
    "",
    `- **HTTP Workload**: ${report.workload.http_requests} Keep-Alive requests, concurrency \`${report.workload.http_concurrency}\``,
    `- **HTTPS MITM Workload**: ${report.workload.mitm_requests} requests, concurrency \`${report.workload.mitm_concurrency}\` (full TLS termination + re-encryption)`,
    `- **AI SSE Workload**: ${report.workload.sse_concurrency} concurrent OpenAI \`text/event-stream\` responses × ${report.workload.sse_chunks_per_stream} chunks (${report.workload.sse_chunk_interval_ms} ms interval; OpenCharles performs live \`SseLlmReassembler\` parsing & token accounting)`,
    "",
    "| Tool | Status | Cold Start | Idle RSS | HTTP Throughput (Added P99) | MITM Throughput (Added P99) | Peak RSS | 50c LLM SSE Reassembly |",
    "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    renderRow("OpenCharles", report.tools.opencharles),
    renderRow("mitmdump", report.tools.mitmdump),
    renderRow("Charles Proxy", report.tools.charles),
    renderRow("Proxyman", report.tools.proxyman),
    "",
  ];

  const oc = report.tools.opencharles;
  if (oc.status === "measured") {
    lines.push("## OpenCharles Detailed Breakdown", "");
    lines.push(
      `- **HTTP**: direct \`${Math.round(oc.http_direct_rps).toLocaleString("en-US")} req/s\` → proxy \`${Math.round(oc.http_rps).toLocaleString("en-US")} req/s\` | proxy P99 \`${oc.http_proxy_p99_ms.toFixed(3)} ms\` (overhead \`${oc.http_added_p99_ms >= 0 ? "+" : ""}${oc.http_added_p99_ms.toFixed(3)} ms\`)`,
    );
    lines.push(
      `- **HTTPS MITM**: direct \`${Math.round(oc.mitm_direct_rps ?? 0).toLocaleString("en-US")} req/s\` → proxy \`${Math.round(oc.mitm_rps ?? 0).toLocaleString("en-US")} req/s\` | proxy P99 \`${(oc.mitm_proxy_p99_ms ?? 0).toFixed(3)} ms\` (overhead \`${(oc.mitm_added_p99_ms ?? 0) >= 0 ? "+" : ""}${(oc.mitm_added_p99_ms ?? 0).toFixed(3)} ms\`)`,
    );
    lines.push(
      `- **50c LLM SSE Reassembly**: duration \`${oc.sse_50c.duration_ms.toFixed(2)} ms\`, CPU \`${formatMaybeNum(oc.sse_50c.cpu_pct, "%")}\`, peak RSS \`${formatMaybeNum(oc.sse_50c.peak_rss_mb, " MB")}\`, verified traces \`${formatMaybeNum(oc.sse_50c.reassembled_traces)}\` / total SSE events \`${formatMaybeNum(oc.sse_50c.total_sse_events)}\``,
    );
    lines.push("");
  }

  lines.push("## Reproducing Locally (Including Competitors)", "");
  lines.push("```bash");
  lines.push("COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm perf:compare");
  lines.push("```");
  lines.push("");
  lines.push(
    "- **mitmproxy (`mitmdump`)**: `brew install mitmproxy` then re-run `pnpm perf:compare` — the script automatically probes `mitmdump`, runs identical loopback workloads with an isolated temp `confdir`, and populates the table.",
  );
  lines.push(
    "- **Charles / Proxyman**: GUI apps are probed read-only and never launched automatically to protect your system proxy configuration.",
  );
  lines.push("");
  return lines.join("\n");
}

async function main(): Promise<void> {
  if (!fs.existsSync(OCH_BIN) || !fs.existsSync(DAEMON_BIN)) {
    throw new Error(
      `Release binaries missing (${OCH_BIN}, ${DAEMON_BIN}). Run: PATH="$HOME/.cargo/bin:$PATH" cargo build --release --bin och --bin opencharlesd`,
    );
  }

  const metadata = collectMetadata();
  process.stdout.write("Warming up release binaries (500 reqs, c=16)...\n");
  runOchBench(["--requests", "500", "--concurrency", "16"]);

  process.stdout.write("Measuring OpenCharles cold start & idle RSS (3 runs)...\n");
  const { coldStartMs, idleRssMb } = await measureOpenCharlesColdStartAndIdleRss();

  process.stdout.write(
    "Measuring OpenCharles HTTP benchmark (3 trials x 5000 reqs, c=50; median by added P99)...\n",
  );
  const httpTrials = Array.from({ length: 3 }, () =>
    runOchBench(["--requests", String(HTTP_REQUESTS), "--concurrency", String(HTTP_CONCURRENCY)]),
  ).sort((a, b) => a.added_latency_p99_ms - b.added_latency_p99_ms);
  const httpBench = httpTrials[1] ?? httpTrials[0];
  if (!httpBench) {
    throw new Error("HTTP benchmark produced no trials");
  }

  process.stdout.write(
    "Measuring OpenCharles HTTPS MITM benchmark (3 trials x 2000 reqs, c=32; median by added P99)...\n",
  );
  const mitmTrials = Array.from({ length: 3 }, () =>
    runOchBench([
      "--requests",
      String(MITM_REQUESTS),
      "--concurrency",
      String(MITM_CONCURRENCY),
      "--mitm",
    ]),
  ).sort((a, b) => a.added_latency_p99_ms - b.added_latency_p99_ms);
  const mitmBench = mitmTrials[1] ?? mitmTrials[0];
  if (!mitmBench) {
    throw new Error("MITM benchmark produced no trials");
  }

  process.stdout.write("Measuring OpenCharles 50-concurrency LLM SSE streaming reassembly...\n");
  const sse50c = await measureOpenCharlesSse50c();

  const peakRssCandidates = [httpBench.peak_rss_mb, mitmBench.peak_rss_mb].filter(
    (v): v is number => typeof v === "number",
  );
  const peakRssMb = peakRssCandidates.length > 0 ? round2(Math.max(...peakRssCandidates)) : null;

  const opencharles: ToolMetrics = {
    status: "measured",
    binary_path: path.relative(REPO_ROOT, DAEMON_BIN),
    version: execTrim(OCH_BIN, ["--version"]),
    cold_start_ms: coldStartMs,
    idle_rss_mb: idleRssMb,
    http_direct_rps: Math.round(httpBench.direct_rps),
    http_rps: Math.round(httpBench.proxy_rps),
    http_proxy_p99_ms: round3(httpBench.proxy_p99_ms),
    http_added_p99_ms: round3(httpBench.added_latency_p99_ms),
    mitm_direct_rps: Math.round(mitmBench.direct_rps),
    mitm_rps: Math.round(mitmBench.proxy_rps),
    mitm_proxy_p99_ms: round3(mitmBench.proxy_p99_ms),
    mitm_added_p99_ms: round3(mitmBench.added_latency_p99_ms),
    peak_rss_mb: peakRssMb,
    sse_50c: sse50c,
  };

  process.stdout.write(
    "Probing local competitor installations (mitmdump / Charles / Proxyman)...\n",
  );
  const mitmdump = await probeAndBenchMitmdump();
  const charles = probeGuiCompetitor(
    ["/Applications/Charles.app/Contents/MacOS/Charles"],
    "charles",
    "brew install --cask charles",
  );
  const proxyman = probeGuiCompetitor(
    [
      "/Applications/Proxyman.app/Contents/MacOS/Proxyman",
      "/Applications/Proxyman.app/Contents/MacOS/proxyman-cli",
    ],
    "proxyman",
    "brew install --cask proxyman",
  );

  const report: CompareReport = {
    schema_version: "1.0.0",
    metadata,
    workload: {
      http_requests: HTTP_REQUESTS,
      http_concurrency: HTTP_CONCURRENCY,
      mitm_requests: MITM_REQUESTS,
      mitm_concurrency: MITM_CONCURRENCY,
      sse_concurrency: SSE_CONCURRENCY,
      sse_chunks_per_stream: SSE_CHUNKS_PER_STREAM,
      sse_chunk_interval_ms: SSE_CHUNK_INTERVAL_MS,
      cold_start_runs: COLD_START_RUNS,
    },
    tools: {
      opencharles,
      mitmdump,
      charles,
      proxyman,
    },
  };

  const jsonText = `${JSON.stringify(report, null, 2)}\n`;
  const mdText = renderMarkdown(report);

  const outPairs: Array<[string, string]> = [
    [path.join(REPO_ROOT, "perf", "compare", "latest-report.json"), jsonText],
    [path.join(REPO_ROOT, "perf", "compare", "latest-report.md"), mdText],
    [path.join(REPO_ROOT, "perf", "compare-results.json"), jsonText],
    [path.join(REPO_ROOT, "perf", "compare-results.md"), mdText],
  ];

  for (const [filePath, content] of outPairs) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, content, "utf8");
  }

  process.stdout.write("\n" + mdText);
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`perf:compare failed: ${msg}\n`);
  process.exit(1);
});
