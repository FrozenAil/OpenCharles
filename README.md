<h1 align="center">OpenCharles</h1>

<p align="center">
  <strong>The proxy you know, rebuilt in Rust — for microservices and AI agents.</strong>
</p>

<p align="center">
  English · <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://github.com/FrozenAil/OpenCharles/releases/latest">Download</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#features">Features</a> ·
  <a href="#mcp-server">MCP</a> ·
  <a href="#plugins">Plugins</a> ·
  <a href="#community">Community</a> ·
  <a href="#license">License</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/hero-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/media/hero-light.png" />
    <img alt="OpenCharles Islands Workbench — Structure, Sequence, and AI Trace" src="docs/media/hero-light.png" width="100%" />
  </picture>
</p>

<p align="center">
  <sub><a href="docs/media/hero-light.png">Islands Light</a> · <a href="docs/media/hero-dark.png">Islands Dark</a> · Captured natively on WebKit at 2× Retina (2880×1800)</sub>
</p>

<br />

OpenCharles keeps the Charles mental model you already know — Structure and Sequence views, SSL Proxying, Breakpoints, Rewrite, Throttle, and Map Local/Remote — while replacing JVM overhead with a native Rust engine built for high throughput, bounded memory, and crash-safe OS proxy handling.

Under the hood, it speaks microservices (`protoc`-free gRPC/ConnectRPC, HTTP/2 trailers, RFC 6455 WebSockets) and AI workflows (live OpenAI/Anthropic/Gemini/MCP SSE reassembly, prompt cache diffing, and a 14-tool secret-redacted MCP server).

```bash
# Zero-pollution capture (ephemeral loopback proxy + temp Root CA, no global proxy mutation)
och run -- curl -i https://api.example.com/v1/health

# Attach OpenCharles to Claude Code via stdio MCP (14 secret-redacted tools)
claude mcp add opencharles -- och mcp
```

<sub>Download macOS Apple Silicon builds from <a href="https://github.com/FrozenAil/OpenCharles/releases/latest">GitHub Releases</a> or build from source (see <a href="#quick-start">Quick Start</a>). Homebrew packaging is planned.</sub>

---

## Quick Start

### Download (Prebuilt Releases)

Download the latest `v0.2.0` artifacts from [GitHub Releases](https://github.com/FrozenAil/OpenCharles/releases/latest) — automated CI builds cover 4 targets (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`), including desktop installers (`.dmg` / `.app.tar.gz`, `.deb` / `.rpm` / `.AppImage`, `.exe` / `.msi`), standalone headless CLI archives, and `SHA256SUMS.txt`.

Because releases are currently unsigned (`--no-sign`), remove the macOS Gatekeeper quarantine attribute before first launch:

```bash
xattr -cr /Applications/OpenCharles.app
```

Verify downloads against `SHA256SUMS.txt`:

```bash
shasum -a 256 -c SHA256SUMS.txt   # macOS
sha256sum -c SHA256SUMS.txt        # Linux
```

### Build from Source

Requires Rust (`rustc 1.96+`, workspace pinned to `edition = 2024`; benchmarked on `1.100.1`), Node.js, and Corepack (`pnpm@10.12.1`).

```bash
git clone https://github.com/FrozenAil/OpenCharles.git
cd OpenCharles

# Headless CLI & daemon
cargo build --release --bin och --bin opencharlesd

# Optional: desktop app bundle (macOS unsigned .app, 35.21 MiB)
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm install
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm tauri build --bundles app --no-sign
```

The bundled `Contents/MacOS/och` trampoline forwards directly to CLI and MCP subcommands (`"/Applications/OpenCharles.app/Contents/MacOS/och" mcp`) without launching the GUI.

### Common Workflows

```bash
# Capture a single command without touching system proxy or Keychain
och run -- curl -i https://api.example.com/v1/health

# Capture with an ephemeral loopback MCP HTTP server alongside
och run --mcp -- npm test

# Start the standalone loopback proxy daemon
och start --listen 127.0.0.1:8888 --data-dir ~/.opencharles
```

Desktop OS proxy control defaults strictly to **`DryRun`** unless `OPENCHARLES_LIVE_SYSTEM_PROXY=1` is set; live mode spawns an isolated `och-watchdog` process that restores previous network settings within `50 ms` on crash or `SIGKILL`.

<details>
<summary>Isolated local dogfooding (<code>dogfood:local</code>)</summary>

Run a side-by-side `OpenCharles Local.app` with a graphite grayscale icon, separate bundle ID (`dev.opencharles.desktop.local`), isolated data directory (`~/.opencharles-local`), port `127.0.0.1:8899`, and `OPENCHARLES_LIVE_SYSTEM_PROXY=0`:

```bash
# Validate icon & config generation without building the GUI
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm dogfood:local --dry-run

# Build and install to ~/Applications/OpenCharles Local.app
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm dogfood:local --build-only

# Build, install, and launch
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm dogfood:local
```

</details>

---

## Benchmarks

Measured locally on loopback (`127.0.0.1`, system proxy untouched). Current **v0.2A** fast-path baseline is recorded in [`perf/v02a-baseline.json`](perf/v02a-baseline.json) (all new v0.2 tools disabled); Phase 3A comparison data with AI SSE reassembly is in [`perf/compare-results.json`](perf/compare-results.json).

- **Host**: Apple M4 Pro (12 cores), 48 GiB RAM, `macOS 26.7.3 (25G342)` (`darwin/arm64`)
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, Node `v26.13.1`
- **Workloads**: HTTP `5,000` Keep-Alive req (`c=50`), HTTPS MITM `2,000` req (`c=32`), AI SSE `50` concurrent OpenAI `text/event-stream` responses × `40` chunks (`5 ms` cadence, live `SseLlmReassembler` parsing & token accounting)

| Tool / Release | Status | Cold Start | Idle RSS | HTTP Throughput (Added P99) | MITM Throughput (Added P99) | Peak RSS | 50c LLM SSE Reassembly |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **OpenCharles v0.2A** | measured | **26.29 ms** | **10.55 MB** | **76,778 req/s** (`+0.484 ms`) | **65,121 req/s** (`+0.548 ms`) | **30.38 MB** | — |
| **OpenCharles v0.1 (`7cb99d7`)** | measured | **51.39 ms** | **11.86 MB** | **78,828 req/s** (`+0.634 ms`) | **68,814 req/s** (`+0.422 ms`) | **29.47 MB** | **313.16 ms** / `28.74%` CPU / `20.8 MB` RSS (`50` traces, `2,142` events) |
| mitmdump | not installed | — | — | — | — | — | — |
| Charles Proxy | not installed | — | — | — | — | — | — |
| Proxyman | not installed | — | — | — | — | — | — |

> **Honesty policy**: `mitmdump`, `Charles Proxy`, and `Proxyman` were **not installed** on the benchmark host, so no competitor numbers are fabricated or extrapolated. See [`perf/compare/README.md`](perf/compare/README.md) for methodology, fairness notes, and how to populate same-host numbers automatically.

### Bundle & Binary Footprint (`aarch64-apple-darwin`, unsigned `.app`)

| Artifact | Size | Notes |
| :--- | ---: | :--- |
| `OpenCharles.app` (total bundle) | **35.21 MiB** | Unsigned arm64 bundle (`36,924,908 B`) |
| `Contents/MacOS/opencharles-desktop` | `34.10 MiB` | Thin-LTO stripped shell + embedded `--och-cli` (`35,752,592 B`) |
| `Contents/MacOS/och` (`och-sidecar`) | `0.34 MiB` | Pure `std` Unix `exec` trampoline (`357,760 B`) |
| `Contents/MacOS/och-watchdog` | `0.49 MiB` | Pipe-bound crash rollback watchdog (`512,656 B`) |
| Standalone `target/release/och` | `20.05 MiB` | Pure headless CLI (`21,020,976 B`) |
| Standalone `target/release/opencharlesd` | `19.10 MiB` | Persistent headless daemon (`20,029,904 B`) |
| Startup entry JS (`dist/assets/index-*.js`) | **331.58 kB** (`97.96 kB` gzip) | Enforced `< 500 kB` budget; heavy views lazy-loaded |

Reproduce locally:

```bash
cargo build --release --bin och --bin opencharlesd
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm perf:compare
```

---

## Features

### AI Trace & Prompt Cache Diffing

Inspect OpenAI, Anthropic, Gemini, and MCP traffic as structured conversations — **System Prompts**, **Thinking / Reasoning traces**, **Tool Calls**, and live **TTFT / TPS / cache hit / cost** telemetry reassembled in Rust. Open **Prompt Diff** (`@codemirror/merge`) to pinpoint the exact prefix mutation that busted your prompt cache.

![OpenCharles AI Trace and Prompt Cache Diff](docs/media/ai-prompt-diff.png)

### `protoc`-Free gRPC, Trailers & WebSocket Frames

Three-tier gRPC and ConnectRPC decoding without shelling out to `protoc`: in-process `.proto` compilation (`protox`) → Server Reflection (`v1`/`v1alpha` cache) → wire heuristic fallback. Includes full HTTP/2 trailers, `google.rpc.Status` + `google.protobuf.Any` errors, virtualized RFC 6455 WebSocket `.ochf` frame logs, and non-root macOS PID attribution.

![OpenCharles gRPC Proto decoding, google.rpc.Status, and HTTP/2 Trailers](docs/media/grpc-ws-inspector.png)

### Breakpoints, Rules & Mobile `/pair`

Dual **Structure** and **Sequence** views, **SSL Proxying** with pinning auto-bypass, **Map Local/Remote**, **Rewrite**, **30 s timeout-guarded Breakpoints** (with `[REDACTED:` write-back protection), per-host **GCRA Throttle** presets (`3G` / `Slow 4G` / `Fast 4G`), sandboxed **QuickJS** (`rquickjs 0.15`) scripting, and Charles XML / `.chlsj` / HAR 1.2 / cURL interop.

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/media/breakpoints-queue.png" alt="OpenCharles Breakpoints queue drawer with live countdown and credential protection" width="100%" />
      <p align="center"><strong>Timeout-Guarded Breakpoints</strong><br />Live countdown bar, <code>[REDACTED:</code> placeholder protection, and CodeMirror 6 editing.</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/media/mobile-pairing-qr.png" alt="OpenCharles LAN /pair offline SVG QR code pairing modal" width="100%" />
      <p align="center"><strong>Offline Mobile QR Pairing (<code>/pair</code>)</strong><br />LAN onboarding for iOS <code>/ios.mobileconfig</code>, PEM <code>/ssl</code>, and Android NSC.</p>
    </td>
  </tr>
</table>

### Classic Charles Tools, Diff & Structured Body Parsers (`v0.2.0`)

- **Block List & Allow List**: Strict **`Block > Allow > Normal`** precedence (Allow List filters only when enabled and non-empty), supporting `RejectStatus` (default `403` + custom message) and `CloseConnection`.
- **No Caching, DNS Spoofing, Mirror & Reverse Proxies**: Per-host/global cache stripping (`If-Modified-Since` / `If-None-Match` / `ETag` / `Last-Modified`), dial-time DNS override preserving original `Host` & TLS SNI, non-blocking async disk mirroring (32 MiB default, 256 MiB cap, traversal-safe paths), and dynamic local Reverse Proxy listeners with live `bound_addr` / bind error reporting.
- **Pure-Rust mTLS Client Certificates (PEM)**: Per-host PEM cert + write-only private key binding via `rustls` / `aws-lc-rs` (zero OpenSSL C dependency); private keys are never echoed in list APIs or MCP outputs, and `.p12`/`.pfx` selections surface copyable `openssl pkcs12` conversion commands.
- **Single-Port SOCKS5 Inbound & Auth Upstream Proxy**: First-byte `0x05` sniffing accepts HTTP, HTTPS `CONNECT`, and SOCKS5 on the same port. Outbound chaining supports `http://user:pass@host:port` and `socks5://user:pass@host:port` with password redaction (`***`).
- **Arbitrary HTTP Request Diff (`FlowDiffModal`)**: Set any flow as Baseline and compare Status, Duration/Size deltas, Headers (Added/Removed/Modified), and side-by-side `@codemirror/merge` Request/Response Bodies (with optional Redacted Diff).
- **Structured Body Inspector Tabs**: Automatic decoders for **Form** (`application/x-www-form-urlencoded`, duplicates & wire order preserved), **Multipart** (boundary & part cards), **GraphQL** (single/batch operation highlighting + variables JSON tree), and **MessagePack** (bounded streaming decode to JSON tree).
- **Extended Charles XML Import**: Imports `<blacklist>`, `<whitelist>`, `<noCaching>`, `<dnsSpoofing>`, `<mirror>`, `<reverseProxies>`, and `<clientCertificates>` with full per-tool summary counts and conversion warnings.

### Desktop Polish & Upstream Proxy Chaining

- **Upstream Proxy chaining**: Chain outbound traffic through `http://`, `socks5://`, or `socks5h://` (optional Basic/RFC1929 auth) with hot-swap runtime updates, self-loop rejection, and automatic loopback bypass (`localhost`, `127.0.0.0/8`, `::1`). Read-only macOS `scutil --proxy` detection surfaces existing system proxies (such as Clash on `127.0.0.1:7897`) with a one-click chaining guide and zero OS mutation.
- **Native macOS window dragging**: Full WKWebView + Tauri v2 `data-tauri-drag-region` titlebar dragging with explicit interactive opt-outs and macOS traffic-light inset spacing.
- **Bilingual i18n (`中 / EN`)**: Zero-dependency `zh-CN` / `en-US` UI that auto-detects `navigator.language`, persists to `localStorage`, and switches live from the toolbar (including bilingual Command Palette search).
- **Dual-mode host**: Run `Embedded` inside the desktop shell or attach to a persistent `opencharlesd` daemon via the loopback Bearer Control API (`daemon.json` `0600`).

---

## MCP Server

Run over **stdio** (`och mcp`) or loopback **Streamable HTTP** (`och mcp --http 127.0.0.1:18889`). Every output passes through `och-redact`, replacing raw secrets with stable correlation hashes (`[REDACTED:<prefix>#<6hex>]`).

**Claude Code**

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

All 14 tools exposed by `och-mcp` (`rmcp 3.17`):

| Category | Tools |
| :--- | :--- |
| Inspection & Search | `proxy_status`, `list_flows`, `get_flow_detail`, `read_flow_body` (`json_path` / `regex`), `search_flows` (SQLite FTS5) |
| AI & LLM Traces | `list_ai_traces`, `diff_ai_prompts` |
| Rules & Interception | `list_rules`, `upsert_rule`, `delete_rule`, `manage_breakpoints` (`[REDACTED:` patch guard) |
| Protocol & Session | `configure_proto` (in-process `protox` roots/reload), `replay_flow`, `clear_session` |

---

## Plugins

Extensibility is layered into three tiers: lock-free declarative rules (`och-rules`), built-in QuickJS scripts (`och-script`), and optional **WASI Preview 2** component plugins (`och-plugin`, [`wit/plugin.wit`](wit/plugin.wit)) gated behind `--features plugins` so default builds stay slim.

- **Hooks**: `decoder` (private binary protocols), `redactor` (runs strictly **after** built-in `och-redact` and can never restore redacted plaintext), and `exporter` (custom audit/ticket export).
- **Zero-capability sandbox**: `WasiCtxBuilder::new().build()` with no network, filesystem, env, or stdio inheritance; `500,000` default CPU fuel cap; `16 MiB` linear memory limit; `4 MiB` decode payload cap.

```bash
cargo build --release --bin och --features plugins
./target/release/och plugin --data-dir ~/.opencharles list
cargo test -p och-plugin --features plugins
```

---

## Support

If OpenCharles helps your debugging workflow, consider starring the repository, opening an Issue, or submitting a PR.

<!-- Sponsor / QR code images can be embedded here once available. -->

---

## Community

- **Issues & Feature Requests**: [GitHub Issues](https://github.com/FrozenAil/OpenCharles/issues)
- **Discussions**: [GitHub Discussions](https://github.com/FrozenAil/OpenCharles/discussions)
- **Architecture & Guidelines**: [`AGENTS.md`](AGENTS.md)

<details>
<summary>Architecture (16 Rust crates) &amp; Verification</summary>

Strict unidirectional dependency DAG (`L0 -> L1a -> L1b -> L2 -> L3 -> L4`):

| Crate / Path | Layer | Responsibility |
| :--- | :--- | :--- |
| [`crates/och-core`](crates/och-core) | L0 | Pure contract types (`FlowId`, `FlowSummary`, `FlowDetail`, `OCHV v1.1`, `OchError`) |
| [`crates/och-cert`](crates/och-cert) | L1a | `rcgen` ECDSA P-256 Root CA, leaf issuance, `moka` single-flight cache |
| [`crates/och-redact`](crates/och-redact) | L1a | Deterministic `[REDACTED:<prefix>#<6hex>]` secret redactor |
| [`crates/och-storage`](crates/och-storage) | L1a | L1 Ring Buffer (20,000), L2 `rusqlite` bundled WAL + FTS5, L3 `blake3` CAS + `zstd` |
| [`crates/och-rules`](crates/och-rules) | L1a | Lock-free `ArcSwap` rule engine, SSL Proxying & Pinning bypass, Charles XML import |
| [`crates/och-ai`](crates/och-ai) | L1a | OpenAI/Anthropic/Gemini/MCP detector, `SseLlmReassembler`, `PricingTable`, `diff_prompts` |
| [`crates/och-capture`](crates/och-capture) | L1a | `ProxyEnvInjector`, `DryRun`/`MacOs` system proxy control, `och-watchdog`, PID attribution |
| [`crates/och-proto`](crates/och-proto) | L1a | 3-tier gRPC/ConnectRPC decoder (`protox` → Reflection → wire), `WsWireTap`, `.ochf` frames |
| [`crates/och-tls`](crates/och-tls) | L1b | Non-destructive `ClientHelloSniffer` (SNI/ALPN/JA3) & dynamic `rustls` (`aws-lc-rs`) |
| [`crates/och-script`](crates/och-script) | L1b | Sandboxed `rquickjs 0.15` worker pool (16 MiB heap, 250 ms interrupt, console ring) |
| [`crates/och-plugin`](crates/och-plugin) | L1b | WASI-P2 plugin manifest/registry contract + optional `--features plugins` `wasmtime 51` host |
| [`crates/och-proxy`](crates/och-proxy) | L2 | Single-port `tokio` + `hyper` v1 (`preserve_header_case`) proxy, upstream chaining, Breakpoints, Throttle, `/pair` |
| [`crates/och-mcp`](crates/och-mcp) | L2 | Official `rmcp 3.17` server exposing 14 orthogonal redacted tools |
| [`crates/och-host`](crates/och-host) | L3 | Unified `OpenCharlesHost`, 30 Hz `OCHV v1.1`, loopback Bearer Control API, `opencharlesd` |
| [`crates/och-cli`](crates/och-cli) | L4 | `och_cli` library, headless `och` binary, and std-only `och-sidecar` Unix `exec` trampoline |
| [`src-tauri`](src-tauri) | L4 | Thin Tauri v2 shell (`Embedded`/`Attached` dual mode, `--och-cli` dispatch, `tauri-specta`) |
| [`src`](src) | UI | React 19 + TypeScript + Vite 8 Islands Light/Dark workbench (`< 500 kB` startup JS) |

```bash
# Rust tests & clippy
cargo test --workspace
cargo test -p och-plugin --features plugins
cargo clippy --workspace --all-targets --all-features -- -D warnings

# Frontend checks, build & WebKit E2E
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm typecheck
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm lint
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm test
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm build
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm e2e
```

</details>

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

- Attribution notices: [`NOTICE`](NOTICE)
- Third-party dependency inventory (903 locked Cargo & npm packages, zero copyleft violations): [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md)

<p align="center">
  <sub>Not affiliated with XK72. Charles is a trademark of XK72 Ltd.</sub>
</p>
