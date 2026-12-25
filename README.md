# OpenCharles

> **The proxy you know, rebuilt in Rust — for microservices and AI agents.**

OpenCharles is an Apache-2.0, Rust-first HTTP/HTTPS debugging proxy engineered for zero-migration Charles familiarity, bounded memory under sustained high throughput, and native AI agent workflows.

## Status: Phase 0 (Headless Core, Storage & CLI Benchmarks)

Phase 0 delivers the pure Rust headless proxy kernel, dynamic ECDSA Root/leaf CA engine, non-destructive TLS `ClientHello` / JA3 sniffer, deterministic secret redactor, cold/hot three-tier storage engine, unified host daemon (`opencharlesd`), and CLI (`och`) with reproducible loopback benchmarks. No `tauri`, `boring`, `wasmtime`, or `rquickjs` dependencies are pulled in yet.

## Workspace Architecture

| Crate | Layer | Responsibility |
| :--- | :--- | :--- |
| [`crates/och-core`](crates/och-core) | L0 | Pure contract types (`FlowId`, `FlowSummary`, `FlowDetail`, `FlowLifecycleEvent`, `ViewportQuery`, `ViewportSnapshot`, `OchError`) |
| [`crates/och-cert`](crates/och-cert) | L1 | `rcgen` ECDSA P-256 Root CA, PEM persistence, 365-day SAN leaf issuance (-24 h skew), `moka` single-flight cache (4,096 cap) |
| [`crates/och-tls`](crates/och-tls) | L1 | Non-destructive `ClientHelloSniffer` (SNI, ALPN, TLS version, ciphers, JA3), `PrefixedStream`, dynamic SNI `rustls` server, `UpstreamTlsProvider` trait |
| [`crates/och-redact`](crates/och-redact) | L1 | Deterministic `[REDACTED:<prefix>#<6hex>]` redactor for auth headers, cookies, API keys, JWTs, and `sk-...` tokens |
| [`crates/och-storage`](crates/och-storage) | L1 | L1 bounded Ring Buffer (20,000), L2 `rusqlite` bundled WAL + FTS5 micro-batch actor (~30 ms), L3 `blake3` CAS + `zstd` level-1 blobs (32 MiB cap), HAR 1.2 export |
| [`crates/och-proxy`](crates/och-proxy) | L2 | Single-port `tokio` + `hyper` v1 (`preserve_header_case`) HTTP & HTTPS `CONNECT` MITM / Passthrough proxy with default `Alt-Svc` stripping |
| [`crates/och-host`](crates/och-host) | L3 | `OpenCharlesHost`, 30 Hz dirty-flag binary viewport encoder (`OCHV`), and `opencharlesd` daemon binary |
| [`crates/och-cli`](crates/och-cli) | L4 | `och` CLI (`start`, `run`, `bench`) |

## Quick Start

> **Local toolchain note**: On machines where `/opt/homebrew/bin/cargo` lacks `libllhttp.9.3.dylib`, prefix Cargo commands with `PATH="$HOME/.cargo/bin:$PATH"`.

```bash
# Build release binaries
PATH="$HOME/.cargo/bin:$PATH" cargo build --release --bin och --bin opencharlesd

# Run headless proxy daemon
./target/release/och start --listen 127.0.0.1:8888 --data-dir ./och-data

# Capture a single child command without touching global OS proxy or Keychain
./target/release/och run -- curl -sS http://example.com

# Run reproducible loopback benchmarks (direct vs OpenCharles)
./target/release/och bench --requests 5000 --concurrency 50
./target/release/och bench --requests 2000 --concurrency 32 --mitm
```

## Phase 0 Benchmark Results

Measured in `release` mode on Apple M4 Pro (12 cores, 48 GB RAM, macOS 26.7.3 `arm64`, `rustc 1.100.1`) against an isolated `opencharlesd` daemon (`14 MB` binary) on loopback `127.0.0.1`. Full machine-readable output is stored in [`perf/phase0-baseline.json`](perf/phase0-baseline.json).

| Scenario | Cold Start | Idle RSS | Post-load / Peak RSS | Direct req/s | Proxy req/s | Overhead P50 | Overhead P95 | Overhead P99 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP (`5000 req`, `c=50`) | `24.27 ms` *(first exec `610.59 ms`)* | `6.91 MB` | `21.50 MB` | `112,181` | `5,651` | `+8.224 ms` | `+12.339 ms` | `+14.394 ms` |
| HTTPS MITM (`2000 req`, `c=32`) | `24.48 ms` | `7.17 MB` | `22.36 MB` | `90,994` | `5,246` | `+5.605 ms` | `+8.642 ms` | `+11.426 ms` |

**Phase 0 takeaway**: Steady-state daemon startup (`~24 ms`), idle RSS (`~7 MB`), peak RSS (`~22 MB`), and sustained throughput (`>5,200 req/s` even under full TLS MITM) already clear Phase 0 targets with huge headroom. The `+5.6–8.2 ms` P50 / `+11.4–14.4 ms` P99 latency overhead comes from synchronous L3 `zstd` temp-file creation, `finish()`, and rename/unlink happening on Tokio worker threads even for 0-byte requests and tiny JSON responses — deferring L3 file I/O to a background writer and keeping `<= 4 KiB` bodies out of per-request CAS files is the top Phase 1 latency optimization to drive P99 under `< 0.8 ms`.

## Verification

```bash
PATH="$HOME/.cargo/bin:$PATH" cargo test --workspace
PATH="$HOME/.cargo/bin:$PATH" cargo clippy --workspace --all-targets -- -D warnings
PATH="$HOME/.cargo/bin:$PATH" cargo build --release --bin och --bin opencharlesd
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
