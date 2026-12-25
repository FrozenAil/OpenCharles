# OpenCharles Product Specification

## Mission

**"The proxy you know, rebuilt in Rust — for microservices and AI agents."**

OpenCharles replaces legacy Java/Swing HTTP debugging proxies with a native, memory-bounded Rust core, desktop shell (Tauri v2 in Phase 1), headless daemon (`opencharlesd`), and agent-friendly CLI (`och`).

## Target Users

1. **Microservice & backend engineers** debugging HTTP/1.1, HTTP/2, gRPC/ConnectRPC, WebSocket, mTLS, and TLS fingerprint issues across local services and remote Linux hosts.
2. **Full-stack & mobile developers** migrating from Charles Proxy or Proxyman who expect zero retraining for Structure/Sequence views, Focus, SSL Proxying, Map Local/Remote, Rewrite, Breakpoints, and Throttle.
3. **AI coding agents & LLM engineers** inspecting streaming SSE responses (Prompt, Reasoning/Thinking, Tool Calls, TTFT/TPS, token cost) and debugging failing requests safely through a redacted native MCP server and zero-side-effect `och run` wrapper.

## Performance Redlines

| Metric | Target | Notes |
| :--- | :--- | :--- |
| Cold start to proxy ready / window interactive | `< 0.8 s` | Benchmarked against Charles (4–7 s) |
| Idle resident memory (RSS/USS) | `< 95 MB` | Desktop target; headless `opencharlesd` far lower |
| Bounded high-load memory | `< 250 MB` | Enforced via L1 ring buffer + L3 streaming cap |
| High-throughput UI responsiveness | `5,000+ req/s` @ `60 fps` | Rust-side filtering + 30 Hz binary IPC frames |
| Proxy added latency overhead (P99) | `< 0.8 ms` | Measured loopback direct vs proxied in release mode |

## Compatibility Baselines

- **WebKit baseline (Phase 1+ UI)**: Safari 15.4 (macOS 12 and Linux `webkit2gtk`). Enforce via static syntax checks in CI.
- **Charles 1:1 zero-migration-cost**:
  - Dual **Structure** (host tree) and **Sequence** (chronological) views with **Focus** pinning and `Other Hosts` folding.
  - Classic tool semantics: SSL Proxying include/exclude lists (with adaptive Pinning auto-bypass), Map Local/Remote, Rewrite, Breakpoints (timeout-guarded), and per-host Throttle.
  - Session & rule interoperability: HAR 1.2, `.chlsj`, cURL import/export, and Charles XML tool config import.
- **OS safety guarantee**: System proxy mode (Phase 1+) must run alongside an isolated `och-watchdog` process that restores original proxy settings within 50 ms on abrupt termination or `SIGKILL`.

## Three-Tier Cold/Hot Storage Limits

| Tier | Store | Default Limit & Behavior |
| :--- | :--- | :--- |
| **L1 Hot** | Bounded in-memory Ring Buffer (`FlowSummary`) | `20,000` entries; Rust-side Filter, Focus Host, Sort, and Structure aggregation returning `ViewportSnapshot` |
| **L2 Index** | SQLite (`bundled`, WAL + FTS5) | Dedicated background writer thread committing micro-batches every ~30 ms or 256 ops |
| **L3 Blob** | `blake3` Content-Addressed Store (`zstd` level-1) | `32 MiB` max captured size per body; larger streams switch to count-only passthrough to prevent OOM |

## Security & Redaction

All sensitive credentials (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `x-api-key`, `api-key`, JWTs, `sk-...` tokens) exposed to AI agents or MCP clients pass through `och-redact`, replacing raw secrets with deterministic 6-character SHA-256 short hashes (`[REDACTED:<prefix>#<6hex>]`). Secrets never leak in plaintext while preserving correlation equality across requests.
