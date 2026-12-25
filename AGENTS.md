# OpenCharles Agent & Engineering Guidelines

This document defines the architectural invariants, toolchain requirements, and verification gates for contributors and AI coding agents working on OpenCharles.

## Unidirectional Crate Dependency DAG (16 Workspace Crates)

Strict layered dependency direction — cyclic dependencies and cross-layer shortcuts are forbidden:

```text
L0 (pure contract types, no async I/O, TLS, or SQLite)
└── och-core

L1a (independent core subsystems -> och-core)
├── och-cert      -> och-core
├── och-redact    -> och-core
├── och-storage   -> och-core
├── och-rules     -> och-core
├── och-ai        -> och-core
├── och-capture   -> och-core                     (+ bin: och-watchdog)
└── och-proto     -> och-core

L1b (composed subsystems -> L0 + L1a)
├── och-tls       -> och-core, och-cert
├── och-script    -> och-core, och-rules
└── och-plugin    -> och-core, och-redact         (optional feature `plugins` -> wasmtime WASI-P2)

L2 (protocol & agent servers -> L0 + L1)
├── och-proxy     -> och-core, och-cert, och-tls, och-storage, och-rules,
│                    och-ai, och-capture, och-proto, och-script
└── och-mcp       -> och-core, och-redact, och-storage, och-rules,
                     och-ai, och-proto

L3 (unified host & daemon -> L0..L2)
└── och-host      -> och-core, och-cert, och-tls, och-redact, och-storage,
                     och-rules, och-ai, och-capture, och-proto, och-script,
                     och-plugin, och-proxy, och-mcp   (+ bin: opencharlesd)

L4 (thin CLI, trampoline & desktop shell -> L3)
├── och-cli       -> och-host (+ workspace libs)  (lib: och_cli; bins: och, och-sidecar)
└── src-tauri     -> och-host, och-cli (+ contract crates)
                     (bin: opencharles-desktop with early `--och-cli` multicall dispatch)
```

### Module Rules
- **`och-core`** must remain free of async I/O, TLS, SQLite, or heavy runtime crates.
- **`src-tauri/`** must contain **zero business logic**: only windowing, system tray, native dialogs, early `--och-cli` multicall CLI dispatch, and IPC bridging into `och-host` (low-frequency control commands via `tauri-specta`, high-frequency viewport pushes at 30 Hz via raw binary `tauri::ipc::Channel`, and large body reads via `och-blob://` range requests).
- **MCP / AI agent outputs** must always pass through `och-redact` before leaving the host boundary.
- **Plugin redaction monotonicity (`och-plugin`)**: Custom WASI-P2 `redactor` hooks run strictly **after** built-in `och-redact` and may only mask further — they must never restore `[REDACTED:...]` placeholders back to plaintext.
- **Optional heavy runtime (`plugins` feature)**: Keep `wasmtime` / `wasmtime-wasi` behind `--features plugins` (`default = []`) across `och-plugin`, `och-host`, `och-cli`, and `src-tauri` so default `.app` builds stay slim (`33.28 MiB`) and fast to link. Keep `och-plugin`'s manifest/contract layer compiled by default and verify both feature modes in CI.
- **Release profile panic strategy**: `[profile.release]` uses `strip = "symbols"`, `lto = "thin"`, `codegen-units = 1`, and **keeps default `panic = "unwind"`** so Tokio worker threads isolate per-connection panics.

## Local Toolchain & Safety Rules

- On this machine, `/opt/homebrew/bin/cargo` is missing `libllhttp.9.3.dylib`. **Prefix all Rust commands with `PATH="$HOME/.cargo/bin:$PATH"`** (`rustc 1.100.1` / `cargo 1.100.1`).
- Prefix Corepack `pnpm` commands with **`COREPACK_ENABLE_DOWNLOAD_PROMPT=0`** (`pnpm@10.12.1`).
- **Never mutate macOS global system proxy settings or the system Keychain** in automated tests, `och run`, `och bench`, `perf:compare`, or `dogfood:local`. Always use temporary `--data-dir` directories, `127.0.0.1` loopback listeners, and `OPENCHARLES_LIVE_SYSTEM_PROXY=0` (`DryRun`).
- **`rusqlite 0.44` feature rule**: Keep `default-features = false` and enable `["cache", "bundled"]` so native bundled C SQLite with WAL and FTS5 is compiled instead of `ffi-sqlite-wasm-rs`.
- **Single crypto backend**: Use `aws-lc-rs` consistently across `rustls`, `tokio-rustls`, `rcgen`, and `rustls-webpki`, and always pass `aws_lc_rs::default_provider()` explicitly when building TLS configs.
- **Header-case fidelity**: Preserve original HTTP/1.1 header casing end-to-end by keeping `preserve_header_case(true)` enabled on both Hyper server and client paths and carrying `parts.extensions` through proxy forwarding.
- **Unix sidecar trampoline**: Keep `crates/och-cli/src/bin/och-sidecar.rs` pure `std` with zero third-party dependencies. On Unix `.app` bundles it is packaged as `Contents/MacOS/och` and `exec`s sibling `opencharles-desktop --och-cli`; standalone `target/release/och` remains a pure headless CLI binary.

## Verification Gates

Run these gates before committing:

```bash
# Rust tests (default + optional WASI-P2 plugins feature)
PATH="$HOME/.cargo/bin:$PATH" cargo test --workspace
PATH="$HOME/.cargo/bin:$PATH" cargo test -p och-plugin --features plugins
PATH="$HOME/.cargo/bin:$PATH" cargo test -p och-cli --features plugins

# Rust clippy (default + all features)
PATH="$HOME/.cargo/bin:$PATH" cargo clippy --workspace --all-targets -- -D warnings
PATH="$HOME/.cargo/bin:$PATH" cargo clippy --workspace --all-targets --all-features -- -D warnings

# Frontend bindings, formatting, types, lint, unit tests, build + Safari 15.4 gate, WebKit E2E
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm gen:bindings
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm format:check
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm typecheck
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm lint
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm test
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm build
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm e2e

# Compliance & isolated dogfood dry-run
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 PATH="$HOME/.cargo/bin:$PATH" corepack pnpm gen:licenses --check
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm dogfood:local --dry-run
```

Reproducible benchmarks:

```bash
PATH="$HOME/.cargo/bin:$PATH" cargo build --release --bin och --bin opencharlesd
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm perf:compare
```
