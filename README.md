# OpenCharles

> **The proxy you know, rebuilt in Rust — for microservices and AI agents.**

OpenCharles is an Apache-2.0, Rust-first HTTP/HTTPS, gRPC/ConnectRPC, and WebSocket debugging proxy engineered for zero-migration Charles familiarity, bounded memory under sustained load, programmable QuickJS hooks, and redacted AI agent workflows.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/rust-2024%20edition-orange.svg)](Cargo.toml)
[![OpenCharles.app 33.28 MiB](https://img.shields.io/badge/macOS%20.app-33.28%20MiB-2ea44f.svg)](#benchmarks-apple-m4-pro-loopback)
[![MCP 14 Tools](https://img.shields.io/badge/MCP-14%20redacted%20tools-7c3aed.svg)](#14-tool-redacted-mcp-server)
[![WASI-P2 Optional](https://img.shields.io/badge/plugins-WASI--P2%20optional-4f46e5.svg)](#optional-wasi-p2-plugins---features-plugins)

[Quick Start](#quick-start) · [Features](#features) · [Benchmarks](#benchmarks-apple-m4-pro-loopback) · [MCP Setup](#14-tool-redacted-mcp-server) · [WASI-P2 Plugins](#optional-wasi-p2-plugins---features-plugins) · [Architecture](#architecture-16-rust-crates) · [License](#license)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/hero-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/media/hero-light.png" />
  <img alt="OpenCharles Islands Workbench — Structure, Sequence, and AI Trace" src="docs/media/hero-light.png" width="100%" />
</picture>

<p align="center">
  <a href="docs/media/hero-light.png">Islands Light</a> · <a href="docs/media/hero-dark.png">Islands Dark</a> · Captured natively on WebKit at 2× Retina (<code>2880×1800</code>)
</p>

```bash
# Zero-pollution child process capture (no global proxy or Keychain mutation)
och run -- curl -i https://api.example.com/v1/health

# Attach OpenCharles to Claude Code via stdio MCP (14 secret-redacted tools)
claude mcp add opencharles -- och mcp
```

---

## Features

### 1. AI & Agent Native — Live SSE Reassembly & Prompt Cache Diffing

Inspect OpenAI, Anthropic, Gemini, and MCP traffic as structured conversations instead of raw event-stream chunks. OpenCharles reassembles **System Prompts**, **Thinking / Reasoning traces**, **Tool Calls** (with JSON validity checks), and real-time **TTFT / TPS / token cache hit / cost** telemetry directly in Rust.

Click **Prompt Diff** on any LLM flow to open the side-by-side `@codemirror/merge` diff view and immediately pinpoint the exact prefix mutation that invalidated your prompt cache.

![OpenCharles AI Trace and Prompt Cache Diff](docs/media/ai-prompt-diff.png)

### 2. Microservices Native — `protoc`-Free gRPC, Trailers & WebSocket Frames

OpenCharles decodes **gRPC** and **ConnectRPC** traffic across three tiers without shelling out to `protoc`: in-process `.proto` compilation (`protox`) → Server Reflection (`v1`/`v1alpha` cache) → wire heuristic fallback. Full HTTP/2 trailers, `google.rpc.Status` + `google.protobuf.Any` error payloads, virtualized RFC 6455 WebSocket `.ochf` frame logs, and non-root macOS PID attribution ship out of the box.

![OpenCharles gRPC Proto decoding, google.rpc.Status, and HTTP/2 Trailers](docs/media/grpc-ws-inspector.png)

### 3. Zero-Migration Charles Familiarity — Breakpoints, Rules & Mobile `/pair`

Keep the mental model you already know: dual **Structure** (host tree with Focus pinning & `Other Hosts` folding) and **Sequence** views, **SSL Proxying** with adaptive certificate-pinning auto-bypass, **Map Local/Remote**, **Rewrite**, **30 s timeout-guarded Breakpoints** (with `[REDACTED:` write-back protection so masked credentials never overwrite real upstream headers), per-host **GCRA Throttle** presets (`3G` / `Slow 4G` / `Fast 4G`), sandboxed **QuickJS** (`rquickjs 0.15`) scripting with a 200-line console ring, and Charles XML / `.chlsj` / HAR 1.2 / cURL interoperability.

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/media/breakpoints-queue.png" alt="OpenCharles Breakpoints queue drawer with live countdown and credential protection" width="100%" />
      <p align="center"><strong>Timeout-Guarded Breakpoints</strong><br />Live countdown bar, <code>[REDACTED:</code> placeholder protection, and CodeMirror 6 body editing.</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/media/mobile-pairing-qr.png" alt="OpenCharles LAN /pair offline SVG QR code pairing modal" width="100%" />
      <p align="center"><strong>Offline Mobile QR Pairing (<code>/pair</code>)</strong><br />Toggle LAN access for iOS <code>/ios.mobileconfig</code>, PEM <code>/ssl</code>, and Android NSC onboarding.</p>
    </td>
  </tr>
</table>

### 4. Slim, Safe & Extensible by Construction

- **Compact native bundle**: `OpenCharles.app` ships at **`33.28 MiB`** (`-54.64%` vs unstripped `73.38 MiB`) using `[profile.release]` (`strip = "symbols"`, `lto = "thin"`, `codegen-units = 1`, keeping `panic = "unwind"`) plus a `349 KiB` std-only `och-sidecar` Unix `exec` trampoline forwarding into `opencharles-desktop --och-cli`.
- **Crash-safe OS proxy handling**: Desktop OS proxy control defaults strictly to **`DryRun`** unless `OPENCHARLES_LIVE_SYSTEM_PROXY=1` is explicitly set. Live mode spawns an isolated `och-watchdog` process that restores previous network settings within `50 ms` on crash or `SIGKILL`.
- **Dual-mode host**: Run `Embedded` inside the desktop app or attach to a persistent headless `opencharlesd` daemon via loopback Bearer Control API (`daemon.json` `0600`).
- **Deterministic secret redaction**: Every credential leaving `och-mcp` passes through `och-redact`, replacing raw secrets with stable correlation hashes (`[REDACTED:<prefix>#<6hex>]`).

---

## Benchmarks (Apple M4 Pro, Loopback)

Measured live with zero ambient proxy interference (`127.0.0.1` loopback only, macOS system proxy untouched) and recorded in [`perf/compare-results.json`](perf/compare-results.json) / [`perf/compare/latest-report.json`](perf/compare/latest-report.json).

- **Host**: Apple M4 Pro (12 cores), 48 GiB RAM, `macOS 26.7.3 (25G342)` (`darwin/arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, Node `v26.13.1`
- **Workloads**: HTTP `5,000` Keep-Alive req (`c=50`), HTTPS MITM `2,000` req (`c=32`), AI SSE `50` concurrent OpenAI `text/event-stream` responses × `40` chunks (`5 ms` cadence, live `SseLlmReassembler` parsing & token accounting)

| Tool | Status | Cold Start | Idle RSS | HTTP Throughput (Added P99) | MITM Throughput (Added P99) | Peak RSS | 50c LLM SSE Reassembly |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **OpenCharles** | measured | **51.39 ms** | **11.86 MB** | **78,828 req/s** (`+0.634 ms`) | **68,814 req/s** (`+0.422 ms`) | **29.47 MB** | **313.2 ms** / `28.74%` CPU / `20.8 MB` RSS (`50` traces, `2,142` events) |
| mitmdump | not installed | — | — | — | — | — | — |
| Charles Proxy | not installed | — | — | — | — | — | — |
| Proxyman | not installed | — | — | — | — | — | — |

> **Honesty policy**: `mitmdump`, `Charles Proxy`, and `Proxyman` were **not installed** on the benchmark host, so no competitor numbers are fabricated or extrapolated. Install `mitmproxy` (`brew install mitmproxy`) and re-run `perf:compare` on your own machine to populate same-host numbers automatically; see [`perf/compare/README.md`](perf/compare/README.md) for methodology and fairness notes.

### Bundle & Binary Footprint (`aarch64-apple-darwin`, unsigned `.app`)

| Artifact | Size | Notes |
| :--- | ---: | :--- |
| `OpenCharles.app` (total bundle) | **33.28 MiB** | `-54.64%` reduction from unstripped `73.38 MiB` |
| `Contents/MacOS/opencharles-desktop` | `32.16 MiB` | Thin-LTO stripped desktop shell + embedded `--och-cli` |
| `Contents/MacOS/och` (`och-sidecar`) | `0.34 MiB` | Zero-dependency Unix `exec` trampoline (357,760 B) |
| `Contents/MacOS/och-watchdog` | `0.49 MiB` | Pipe-bound crash rollback watchdog (512,656 B) |
| Standalone `target/release/och` | `19.19 MiB` | Pure headless CLI (zero WebKit/GUI libs) |
| Standalone `target/release/opencharlesd` | `18.24 MiB` | Persistent headless daemon |
| Startup entry JS (`dist/assets/index-*.js`) | **256.35 kB** (`75.26 kB` gzip) | Enforced `< 500 kB` budget; heavy views lazy-loaded |

Reproduce benchmarks locally:

```bash
PATH="$HOME/.cargo/bin:$PATH" cargo build --release --bin och --bin opencharlesd
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm perf:compare
```

---

## Quick Start

### Toolchain Notes

- Prefix Rust/Cargo commands with `PATH="$HOME/.cargo/bin:$PATH"` (`rustc 1.100.1` / `cargo 1.100.1`).
- Prefix Corepack `pnpm` commands with `COREPACK_ENABLE_DOWNLOAD_PROMPT=0` (`pnpm@10.12.1`).

### 1. Headless CLI & Zero-Pollution Child Process Capture (`och run`)

```bash
# Capture a single command with an ephemeral loopback proxy and temp Root CA
och run -- curl -i https://api.example.com/v1/health

# Also start an ephemeral loopback MCP HTTP server alongside the capture
och run --mcp -- npm test

# Run the standalone proxy daemon
och start --listen 127.0.0.1:8888 --data-dir ~/.opencharles
```

### 2. Build `OpenCharles.app` (33.28 MiB, unsigned)

```bash
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm install
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm tauri build --bundles app --no-sign
```

The bundled `Contents/MacOS/och` trampoline supports direct CLI & MCP execution (`"/Applications/OpenCharles.app/Contents/MacOS/och" mcp`) without launching the GUI window or touching `tauri-plugin-single-instance`.

### 3. Grayscale Isolated Dogfooding (`dogfood:local`)

Build and run a side-by-side local dogfood copy (`OpenCharles Local.app`) with a **graphite grayscale icon**, independent bundle ID (`dev.opencharles.desktop.local`), isolated data directory (`~/.opencharles-local`, including `mcp-discovery.json` and `run/daemon.json`), isolated port (`127.0.0.1:8899`), and strict `OPENCHARLES_LIVE_SYSTEM_PROXY=0` (`DryRun`):

```bash
# Fast validation (generates grayscale icons + config without building GUI)
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm dogfood:local --dry-run

# Build & install to ~/Applications/OpenCharles Local.app without launching
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm dogfood:local --build-only

# Build, install, and launch side-by-side with the production color icon app
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm dogfood:local
```

---

## 14-Tool Redacted MCP Server

Start over **stdio** (`och mcp`) or loopback **Streamable HTTP** (`och mcp --http 127.0.0.1:18889`). All outputs pass through `och-redact` before leaving the host boundary.

**Claude Code CLI**

```bash
claude mcp add opencharles -- och mcp
```

**Cursor (`mcp.json`)**

```json
{
  "mcpServers": {
    "opencharles": {
      "command": "och",
      "args": ["mcp"]
    }
  }
}
```

**Codex (`config.toml`)**

```toml
[mcp_servers.opencharles]
command = "och"
args = ["mcp"]
```

**Streamable HTTP**

```bash
och mcp --http 127.0.0.1:18889
# Endpoint: http://127.0.0.1:18889/mcp
```

All 14 tools exposed by `och-mcp` (`rmcp 3.17`):

| Category | Tools |
| :--- | :--- |
| Inspection & Search | `proxy_status`, `list_flows`, `get_flow_detail`, `read_flow_body` (`json_path` / `regex`), `search_flows` (SQLite FTS5) |
| AI & LLM Traces | `list_ai_traces`, `diff_ai_prompts` |
| Rules & Interception | `list_rules`, `upsert_rule`, `delete_rule`, `manage_breakpoints` (`[REDACTED:` patch guard) |
| Protocol & Session | `configure_proto` (in-process `protox` roots/reload), `replay_flow`, `clear_session` |

---

## Optional WASI-P2 Plugins (`--features plugins`)

OpenCharles layers extensibility into three tiers: lock-free declarative rules (`och-rules`), built-in QuickJS scripts (`och-script`), and optional **WASI Preview 2** component plugins (`och-plugin`, `wit/plugin.wit`) gated behind `--features plugins` so default builds stay slim and fast.

- **WIT contract** ([`wit/plugin.wit`](wit/plugin.wit)): `decoder` (private binary protocol side-channel decoding), `redactor` (enterprise custom masking chained strictly **after** built-in `och-redact` so plugins can never restore redacted plaintext), and `exporter` (custom audit/ticket export).
- **Zero-capability sandbox**: `WasiCtxBuilder::new().build()` with no network, filesystem, env, or stdio inheritance; `500,000` default CPU fuel cap; `16 MiB` linear memory limit; `4 MiB` decode payload cap.

```bash
# Build CLI with Wasmtime WASI-P2 runtime enabled
PATH="$HOME/.cargo/bin:$PATH" cargo build --release --bin och --features plugins

# Discover, inspect, and test plugins under <data-dir>/plugins
./target/release/och plugin --data-dir ~/.opencharles list
./target/release/och plugin --data-dir ~/.opencharles inspect my-decoder
./target/release/och plugin --data-dir ~/.opencharles test my-decoder --hook decode --payload-hex 820100

# Run the WAT-assembled WASI-P2 sandbox integration test suite
PATH="$HOME/.cargo/bin:$PATH" cargo test -p och-plugin --features plugins
```

---

## Architecture (16 Rust Crates)

Strict unidirectional dependency DAG (see [`AGENTS.md`](AGENTS.md) for invariants and module rules):

| Crate / Path | Layer | Responsibility |
| :--- | :--- | :--- |
| [`crates/och-core`](crates/och-core) | L0 | Pure contract types (`FlowId`, `FlowSummary`, `FlowDetail`, `OCHV v1.1` wire protocol, `OchError`) |
| [`crates/och-cert`](crates/och-cert) | L1 | `rcgen` ECDSA P-256 Root CA, leaf issuance, `moka` single-flight cache |
| [`crates/och-redact`](crates/och-redact) | L1 | Deterministic `[REDACTED:<prefix>#<6hex>]` secret redactor |
| [`crates/och-storage`](crates/och-storage) | L1 | L1 Ring Buffer (20,000), L2 `rusqlite` bundled WAL + FTS5, L3 `blake3` CAS + `zstd` |
| [`crates/och-rules`](crates/och-rules) | L1 | Lock-free `ArcSwap` rule engine, SSL Proxying & Pinning bypass, Charles XML import |
| [`crates/och-ai`](crates/och-ai) | L1 | OpenAI/Anthropic/Gemini/MCP detector, `SseLlmReassembler`, `PricingTable`, `diff_prompts` |
| [`crates/och-capture`](crates/och-capture) | L1 | `ProxyEnvInjector`, `DryRun`/`MacOs` system proxy control, `och-watchdog`, PID attribution |
| [`crates/och-proto`](crates/och-proto) | L1 | 3-tier gRPC/ConnectRPC decoder (`protox` → Reflection → wire), `WsWireTap`, `.ochf` frames |
| [`crates/och-tls`](crates/och-tls) | L1b | Non-destructive `ClientHelloSniffer` (SNI/ALPN/JA3) & dynamic `rustls` (`aws-lc-rs`) |
| [`crates/och-script`](crates/och-script) | L1b | Sandboxed `rquickjs 0.15` worker pool (16 MiB heap, 250 ms interrupt, console ring) |
| [`crates/och-plugin`](crates/och-plugin) | L1b | WASI-P2 plugin manifest/registry contract + optional `--features plugins` `wasmtime 51` host |
| [`crates/och-proxy`](crates/och-proxy) | L2 | Single-port `tokio` + `hyper` v1 (`preserve_header_case`) proxy, Breakpoints, GCRA Throttle, `/pair` |
| [`crates/och-mcp`](crates/och-mcp) | L2 | Official `rmcp 3.17` server exposing 14 orthogonal redacted tools |
| [`crates/och-host`](crates/och-host) | L3 | Unified `OpenCharlesHost`, 30 Hz `OCHV v1.1`, loopback Bearer Control API, `opencharlesd` |
| [`crates/och-cli`](crates/och-cli) | L4 | `och_cli` library, headless `och` binary, and std-only `och-sidecar` Unix `exec` trampoline |
| [`src-tauri`](src-tauri) | L4 | Thin Tauri v2 shell (`Embedded`/`Attached` dual mode, `--och-cli` dispatch, `tauri-specta`) |
| [`src`](src) | UI | React 19 + TypeScript + Vite 8 Islands Light/Dark workbench (`< 500 kB` startup JS) |

---

## Development & Verification

```bash
# Rust tests & clippy (default + optional WASI-P2 plugins feature)
PATH="$HOME/.cargo/bin:$PATH" cargo test --workspace
PATH="$HOME/.cargo/bin:$PATH" cargo test -p och-plugin --features plugins
PATH="$HOME/.cargo/bin:$PATH" cargo test -p och-cli --features plugins
PATH="$HOME/.cargo/bin:$PATH" cargo clippy --workspace --all-targets -- -D warnings
PATH="$HOME/.cargo/bin:$PATH" cargo clippy --workspace --all-targets --all-features -- -D warnings

# Frontend bindings, checks, build (Safari 15.4 AST gate), E2E & license audit
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm gen:bindings
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm format:check
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm typecheck
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm lint
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm test
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm build
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm e2e
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm gen:licenses --check
```

Regenerate the 2× Retina documentation screenshots in [`docs/media/`](docs/media):

```bash
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm build
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm docs:media
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

- Attribution notices: [`NOTICE`](NOTICE)
- Complete locked Cargo & npm dependency inventory (901 packages, zero copyleft violations): [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md)
