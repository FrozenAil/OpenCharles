# OpenCharles Agent & Engineering Guidelines

This document defines the architectural invariants, toolchain requirements, and verification gates for contributors and AI coding agents working on OpenCharles.

## Unidirectional Crate Dependency DAG

Strict layered dependency direction — cyclic dependencies and cross-layer shortcuts are forbidden:

```text
och-core (L0: pure contract types, no async I/O)
  ├── och-cert      -> och-core
  ├── och-redact    -> och-core
  ├── och-storage   -> och-core
  └── och-tls       -> och-cert, och-core
        └── och-proxy -> och-core, och-cert, och-tls, och-redact, och-storage
              └── och-host -> och-core, och-cert, och-tls, och-redact, och-storage, och-proxy
                    ├── och-cli   -> och-host (+ workspace libs)
                    └── src-tauri -> och-host (Phase 1 desktop shell)
```

### Module Rules
- **`och-core`** must remain free of async I/O, TLS, SQLite, or heavy runtime crates.
- **`src-tauri/` (Phase 1+)** must contain **zero business logic**: only windowing, system tray, native dialogs, and IPC bridging into `och-host` (low-frequency control commands via `tauri-specta`, high-frequency viewport pushes at 30 Hz via raw binary `tauri::ipc::Channel`, and large body reads via `och-blob://` range requests).
- **MCP / AI agent outputs (Phase 1+)** must always pass through `och-redact` before leaving the host boundary.
- **No premature heavy dependencies in Phase 0**: `tauri`, `boring`, `wasmtime`, and `rquickjs` are intentionally deferred to later phases.

## Local Toolchain & Safety Rules

- On this machine, `/opt/homebrew/bin/cargo` is missing `libllhttp.9.3.dylib`. **Prefix all Rust commands with `PATH="$HOME/.cargo/bin:$PATH"`** (`rustc 1.100.1` / `cargo 1.100.1`).
- **Never mutate macOS global system proxy settings or the system Keychain** in automated tests, `och run`, or `och bench`. Always use temporary `--data-dir` directories and `127.0.0.1` loopback listeners.
- **`rusqlite 0.44` feature rule**: Keep `default-features = false` and enable `["cache", "bundled"]` so native bundled C SQLite with WAL and FTS5 is compiled instead of `ffi-sqlite-wasm-rs`.
- **Single crypto backend**: Use `aws-lc-rs` consistently across `rustls`, `tokio-rustls`, `rcgen`, and `rustls-webpki`, and always pass `aws_lc_rs::default_provider()` explicitly when building TLS configs.
- **Header-case fidelity**: Preserve original HTTP/1.1 header casing end-to-end by keeping `preserve_header_case(true)` enabled on both Hyper server and client paths and carrying `parts.extensions` through proxy forwarding.

## Verification Gates

Run all three gates before committing:

```bash
PATH="$HOME/.cargo/bin:$PATH" cargo test --workspace
PATH="$HOME/.cargo/bin:$PATH" cargo clippy --workspace --all-targets -- -D warnings
PATH="$HOME/.cargo/bin:$PATH" cargo build --release --bin och --bin opencharlesd
```

Reproducible Phase 0 benchmarks:

```bash
./target/release/och bench --requests 5000 --concurrency 50
./target/release/och bench --requests 2000 --concurrency 32 --mitm
```
