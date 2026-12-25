# OpenCharles

> **The proxy you know, rebuilt in Rust — for microservices and AI agents.**

OpenCharles is an Apache-2.0, Rust-first HTTP/HTTPS, gRPC/ConnectRPC, and WebSocket debugging proxy engineered for zero-migration Charles familiarity, bounded memory under sustained high throughput, programmable QuickJS hooks, and native AI agent workflows.

## Status: Phase 2B Complete (Microservices, QuickJS Scripting, Dual-Mode Tauri v2 Workbench & Sidecar Bundle)

OpenCharles combines a memory-bounded 15-member Rust workspace (`och-core` .. `och-cli` + `src-tauri/`), declarative lock-free traffic rules, timeout-guarded interactive Breakpoints, per-host GCRA Throttle simulation, 3-tier gRPC/ConnectRPC decoding & RFC 6455 WebSocket `.ochf` frame storage, sandboxed QuickJS (`rquickjs 0.15`) scripting, macOS non-root PID attribution, cross-chunk SSE LLM reassembly & Prompt Cache diffing, a 14-tool deterministic secret-redacting MCP server (`rmcp 3.17.0`), loopback Bearer Control API with `Embedded`/`Attached` desktop dual mode, and bundled `och` + `och-watchdog` sidecars inside `OpenCharles.app`.

## Workspace Architecture (15 Members)

| Crate / Layer | Layer | Responsibility |
| :--- | :--- | :--- |
| [`crates/och-core`](crates/och-core) | L0 | Pure contract types (`FlowId`, `FlowSummary`, `FlowDetail.response_trailers`, `OCHV v1.1` constants/flags including `Paused` tag `6` & `ROW_FLAG_IS_THROTTLED`, `OchError`) |
| [`crates/och-cert`](crates/och-cert) | L1 | `rcgen` ECDSA P-256 Root CA, PEM persistence, 365-day SAN leaf issuance (-24 h skew), `moka` single-flight cache (4,096 cap) |
| [`crates/och-tls`](crates/och-tls) | L1 | Non-destructive `ClientHelloSniffer` (SNI, ALPN, TLS version, ciphers, JA3), `PrefixedStream`, dynamic SNI `rustls` server (`aws-lc-rs`) |
| [`crates/och-redact`](crates/och-redact) | L1 | Deterministic `[REDACTED:<prefix>#<6hex>]` redactor for auth headers, cookies, API keys, JWTs, query secrets, and `sk-...` tokens |
| [`crates/och-storage`](crates/och-storage) | L1 | L1 bounded Ring Buffer (20,000), L2 `rusqlite` bundled WAL + FTS5 micro-batch actor (with `response_trailers_json`), L3 `blake3` CAS + `zstd` level-1 blobs (32 MiB cap, `<= 4 KiB` inline) |
| [`crates/och-rules`](crates/och-rules) | L1 | Pure-sync `ArcSwap` rule engine (`SmartRegex` + `fancy-regex` fallback), SSL Proxying & Pinning breaker, Map Local/Remote, Rewrite, Breakpoint/Throttle/Script rules, Charles XML import |
| [`crates/och-ai`](crates/och-ai) | L1 | OpenAI/Anthropic/Gemini/MCP detector, cross-chunk `SseLlmReassembler`, `PricingTable`, `diff_prompts` cache prefix analyzer, bounded `AiTraceStore` |
| [`crates/och-capture`](crates/och-capture) | L1 | `ProxyEnvInjector`, macOS `networksetup` parser & `DryRunSystemProxy` / `MacOsSystemProxy`, standalone `och-watchdog`, non-root `libc::proc_pidfdinfo` PID attribution |
| [`crates/och-proto`](crates/och-proto) | L1 | 3-tier gRPC/ConnectRPC decoder (`protox` local `.proto` -> Reflection `v1`/`v1alpha` cache -> wire heuristic), 16 MiB bounded decompression, `google.rpc.Status` + `Any`, `WsWireTap`, `StreamFrameStore` (1,000 hot + `.ochf` L3) |
| [`crates/och-script`](crates/och-script) | L1 | Pure-`cc` `rquickjs 0.15` worker pool (`2..=4` OS threads, 16 MiB heap, 512 KiB stack, 250 ms atomic deadline interrupt, 200-line console ring, `OCH_SCRIPT_DTS`) |
| [`crates/och-proxy`](crates/och-proxy) | L2 | Single-port `tokio` + `hyper` v1 (`preserve_header_case`) HTTP/H2/WS `101` proxy, `BreakpointQueue` (64 cap, 2 MiB/msg, `StreamingHeadersOnly`), `ThrottledIo`/`ThrottledBody`, `/ssl`, `/pair`, `/ios.mobileconfig` |
| [`crates/och-mcp`](crates/och-mcp) | L2 | Official `rmcp 3.17.0` server exposing **14 orthogonal redacted tools** (including `manage_breakpoints` with `[REDACTED:` patch guard and `configure_proto`) |
| [`crates/och-host`](crates/och-host) | L3 | Unified `OpenCharlesHost`, 30 Hz `OCHV v1.1` encoder, gRPC/stream UI inspection helpers, loopback Bearer Control API + `daemon.json` (`0600`), `RemoteDaemonClient`, `opencharlesd` |
| [`crates/och-cli`](crates/och-cli) | L4 | `och` CLI (`start`, `run`, `bench`, `mcp`, `rules`, `proto`, `throttle`, `ai-summary`, `watchdog`) |
| [`src-tauri`](src-tauri) | L4 | Zero-business-logic Tauri v2 shell (`Embedded`/`Attached` dual mode, `tauri-specta` typed IPC, raw `OCHV v1.1` `Channel`, sandboxed `och-blob://`, `externalBin` sidecars `och` & `och-watchdog`) |
| [`src`](src) | UI | React 19 + TypeScript + Vite 8 Islands Light/Dark workbench with dynamic code splitting (`< 500 kB` startup JS chunk), Breakpoints drawer, Throttle modal, gRPC/WS frame workbench, CodeMirror 6 JS Script editor + console ring, LAN `/pair` QR onboarding |

## Benchmarks (Apple M4 Pro, Release Build, Loopback)

Recorded in [`perf/phase2a-baseline.json`](perf/phase2a-baseline.json) with live loopback PID attribution enabled:

| Metric | Phase 1A HTTP | Phase 2A HTTP | Phase 1A MITM | Phase 2A MITM | Gate |
| :--- | ---: | ---: | ---: | ---: | --- |
| Workload | 5,000 req / c=50 | 5,000 req / c=50 | 2,000 req / c=32 | 2,000 req / c=32 | — |
| `proxy_rps` | 74,998 req/s | **74,813 req/s** (-0.25%) | 67,823 req/s | **66,125 req/s** (-2.50%) | > 60,000 req/s |
| `proxy_p50_ms` | 0.630 ms | 0.629 ms | 0.403 ms | 0.418 ms | — |
| `added_latency_p99_ms` | +0.428 ms | **+0.715 ms** | +0.586 ms | **+0.440 ms** | < 0.8 ms |
| `idle_rss_mb` | 8.61 MB | 10.91 MB | 9.69 MB | 11.86 MB | — |
| `peak_rss_mb` | 23.89 MB | **27.17 MB** | 23.47 MB | **27.05 MB** | < 250 MB |

```bash
./target/release/och bench --requests 5000 --concurrency 50
./target/release/och bench --requests 2000 --concurrency 32 --mitm
```

### Phase 2B Bundle Footprint (`aarch64-apple-darwin`, unsigned `.app`)

| Artifact | Size | Notes |
| :--- | ---: | :--- |
| Startup entry JS (`dist/assets/index-*.js`) | **256.35 kB** (`75.26 kB` gzip) | `< 500 kB` budget enforced in E2E; heavy drawers/viewers lazy-loaded |
| `vendor-react-*.js` | 231.73 kB (`73.19 kB` gzip) | React 19 vendor split |
| Largest lazy JS chunk (`dist-u-*.js`) | 265.83 kB (`85.68 kB` gzip) | CodeMirror core loaded only on demand |
| `OpenCharles.app` (total bundle) | **73.38 MiB** | `Contents/MacOS/` contains `opencharles-desktop` (43.66 MiB), `och` (28.79 MiB), `och-watchdog` (0.64 MiB) |

## Desktop Development, Sidecars & Build

> **Local toolchain notes**:
> - Prefix all Cargo/Rust commands with `PATH="$HOME/.cargo/bin:$PATH"` (`rustc 1.100.1` / `cargo 1.100.1`).
> - Prefix Corepack `pnpm` commands with `COREPACK_ENABLE_DOWNLOAD_PROMPT=0` (`packageManager: pnpm@10.12.1`).
> - Desktop OS system proxy control defaults strictly to **`DryRun`** mode unless `OPENCHARLES_LIVE_SYSTEM_PROXY=1` is explicitly set.

```bash
# Install frontend dependencies
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm install

# Regenerate src/bindings.ts from src-tauri specta definitions
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm gen:bindings

# Prepare sidecar binaries (target/release -> src-tauri/binaries/*-<triple>, gitignored)
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm prepare-sidecars

# Run standalone UI dev server (browser mock mode with real binary OCHV v1.1 frames)
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm dev

# Build macOS .app bundle with bundled och & och-watchdog sidecars
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm tauri build --bundles app --no-sign
```

## Verification Gates

```bash
# Rust workspace tests & clippy (all 15 members including src-tauri)
PATH="$HOME/.cargo/bin:$PATH" cargo test --workspace
PATH="$HOME/.cargo/bin:$PATH" cargo clippy --workspace --all-targets -- -D warnings

# Frontend static checks, guard unit tests, Safari 15.4 AST gate, bundle budget & WebKit E2E
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm format:check
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm typecheck
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm lint
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm test
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm build
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm e2e
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
