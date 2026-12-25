# OpenCharles

> **The proxy you know, rebuilt in Rust — for microservices and AI agents.**

OpenCharles is an Apache-2.0, Rust-first HTTP/HTTPS debugging proxy engineered for zero-migration Charles familiarity, bounded memory under sustained high throughput, and native AI agent workflows.

## Status: Phase 1B (Tauri v2 Desktop Workbench + Phase 1A Core, Rules, AI Inspector, Watchdog & MCP)

OpenCharles combines a memory-bounded Rust proxy kernel (`och-core` .. `och-host`), declarative lock-free traffic rules, cross-chunk SSE LLM reassembly & Prompt Cache diffing, a deterministic secret-redacting MCP server (`rmcp 3.17.0`), a crash-safe OS proxy watchdog (`och-watchdog`), and a zero-business-logic Tauri v2 + React 19 Islands desktop workbench (`src-tauri/` + `src/`).

## Workspace Architecture

| Crate / Layer | Layer | Responsibility |
| :--- | :--- | :--- |
| [`crates/och-core`](crates/och-core) | L0 | Pure contract types (`FlowId`, `FlowSummary`, `FlowDetail`, `ViewportQuery`, `ViewportSnapshot`, `is_ai_endpoint_hint`, `OchError`) |
| [`crates/och-cert`](crates/och-cert) | L1 | `rcgen` ECDSA P-256 Root CA, PEM persistence, 365-day SAN leaf issuance (-24 h skew), `moka` single-flight cache (4,096 cap) |
| [`crates/och-tls`](crates/och-tls) | L1 | Non-destructive `ClientHelloSniffer` (SNI, ALPN, TLS version, ciphers, JA3), `PrefixedStream`, dynamic SNI `rustls` server |
| [`crates/och-redact`](crates/och-redact) | L1 | Deterministic `[REDACTED:<prefix>#<6hex>]` redactor for auth headers, cookies, API keys, JWTs, query secrets, and `sk-...` tokens |
| [`crates/och-storage`](crates/och-storage) | L1 | L1 bounded Ring Buffer (20,000), L2 `rusqlite` bundled WAL + FTS5 micro-batch actor, L3 `blake3` CAS + `zstd` level-1 blobs (32 MiB cap, `<= 4 KiB` inline fast path) |
| [`crates/och-rules`](crates/och-rules) | L1 | Wait-free `ArcSwap` rule engine (`SmartRegex` linear + `fancy-regex` fallback), SSL Proxying & adaptive Pinning breaker, Map Local/Remote, Rewrite, Charles XML import |
| [`crates/och-ai`](crates/och-ai) | L1 | OpenAI/Anthropic/Gemini/MCP detector, cross-chunk `SseLlmReassembler`, `PricingTable`, `diff_prompts` cache prefix analyzer, bounded `AiTraceStore` |
| [`crates/och-capture`](crates/och-capture) | L1 | `ProxyEnvInjector`, macOS `networksetup` parser & `DryRunSystemProxy` / `MacOsSystemProxy`, standalone pure-std `och-watchdog` |
| [`crates/och-proxy`](crates/och-proxy) | L2 | Single-port `tokio` + `hyper` v1 (`preserve_header_case`) HTTP & HTTPS `CONNECT` MITM/Passthrough proxy, `Alt-Svc` stripping, `http://chls.pro/ssl` & `http://och.local/ssl` CA download |
| [`crates/och-mcp`](crates/och-mcp) | L2 | Official `rmcp 3.17.0` server exposing 12 redacted tools over stdio and loopback Streamable HTTP |
| [`crates/och-host`](crates/och-host) | L3 | Unified `OpenCharlesHost`, 30 Hz dirty-flag `OCHV` binary viewport encoder, compose/cURL/repeat/export facade, `opencharlesd` daemon |
| [`crates/och-cli`](crates/och-cli) | L4 | `och` CLI (`start`, `run`, `bench`, `mcp`, `rules`, `ai-summary`, `watchdog`) |
| [`src-tauri`](src-tauri) | L4 | Zero-business-logic Tauri v2 desktop shell (`tauri-specta` typed commands, raw binary `OCHV` `Channel`, sandboxed `och-blob://` range protocol, tray & close-to-hide) |
| [`src`](src) | UI | React 19 + TypeScript + Vite Islands Light/Dark workbench (`Structure`/`Sequence`, `@tanstack/react-virtual`, CodeMirror 6 + `@codemirror/merge`, `payloadWorker`, `AI Trace` + Prompt Cache Diff, Charles/Proxyman keymaps) |

## Desktop Development & Build

> **Local toolchain notes**:
> - Prefix all Cargo/Rust commands with `PATH="$HOME/.cargo/bin:$PATH"` (`rustc 1.100.1` / `cargo 1.100.1`).
> - Prefix Corepack `pnpm` commands with `COREPACK_ENABLE_DOWNLOAD_PROMPT=0` (`packageManager: pnpm@10.12.1`).
> - Desktop OS system proxy control defaults strictly to **`DryRun`** mode unless `OPENCHARLES_LIVE_SYSTEM_PROXY=1` is explicitly set.

```bash
# Install frontend dependencies
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm install

# Regenerate src/bindings.ts from src-tauri specta definitions
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm gen:bindings

# Run standalone UI dev server (browser mock mode with real binary OCHV frames)
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm dev

# Launch native Tauri v2 desktop app in dev mode
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm tauri dev

# Build release binaries & macOS .app bundle
PATH="$HOME/.cargo/bin:$PATH" cargo build --release --bin och --bin opencharlesd --bin opencharles-desktop
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm tauri build --bundles app
```

## CLI & Benchmarks

```bash
./target/release/och start --listen 127.0.0.1:8888 --data-dir ./och-data
./target/release/och run -- curl -sS http://example.com
./target/release/och mcp
./target/release/och bench --requests 5000 --concurrency 50
./target/release/och bench --requests 2000 --concurrency 32 --mitm
```

Phase 1A loopback benchmarks (Apple M4 Pro, `perf/phase1a-baseline.json`): **74,998 req/s** HTTP (`+0.428 ms` P99 overhead) and **67,823 req/s** HTTPS MITM (`+0.586 ms` P99 overhead) with `~8.6–9.7 MB` idle RSS.

## Verification Gates

```bash
# Rust workspace tests & clippy (including src-tauri)
PATH="$HOME/.cargo/bin:$PATH" cargo test --workspace
PATH="$HOME/.cargo/bin:$PATH" cargo clippy --workspace --all-targets -- -D warnings

# Frontend static checks, guard unit tests, Safari 15.4 AST gate & WebKit E2E
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm format:check
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm typecheck
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm lint
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm test
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm build
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm e2e
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
