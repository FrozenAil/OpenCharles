# OpenCharles Product Specification

## Mission

**"The proxy you know, rebuilt in Rust — for microservices and AI agents."**

OpenCharles replaces legacy Java/Swing HTTP debugging proxies with a native, memory-bounded **16-crate Rust workspace**, thin Tauri v2 desktop shell (`OpenCharles.app`, `33.28 MiB`), headless daemon (`opencharlesd`), agent-friendly CLI (`och`), and zero-capability optional WASI-P2 plugin host (`och-plugin`).

## Target Users

1. **Microservice & backend engineers** debugging HTTP/1.1, HTTP/2, gRPC/ConnectRPC (`protox` / Reflection / wire heuristic decoding + HTTP/2 Trailers), WebSocket (`.ochf` frames), mTLS, TLS JA3 fingerprints, and non-root local process PID attribution across local services and remote Linux hosts.
2. **Full-stack & mobile developers** migrating from Charles Proxy or Proxyman who expect zero retraining for Structure/Sequence views, Focus, SSL Proxying (with adaptive Pinning auto-bypass), Map Local/Remote, Rewrite, timeout-guarded Breakpoints, per-host GCRA Throttle, QuickJS scripting, and offline LAN `/pair` QR mobile onboarding.
3. **AI coding agents & LLM engineers** inspecting streaming SSE responses (System Prompt, Reasoning/Thinking, Tool Calls, TTFT/TPS, token/cache cost, `@codemirror/merge` Prompt Cache Diff) and debugging failing requests safely through a **14-tool deterministic secret-redacting MCP server** (`och-mcp`) and zero-side-effect `och run` wrapper.

## Performance Targets vs. Phase 3 Measured Results (Apple M4 Pro, Loopback)

Recorded in [`perf/compare-results.json`](perf/compare-results.json) (uninstalled competitors are reported honestly as `not installed`):

| Metric | Product Target | Phase 3 Measured | Notes |
| :--- | :--- | :--- | :--- |
| Cold start to proxy ready | `< 0.8 s` | **`51.39 ms`** | Median of 3 clean spawns |
| Idle resident memory (RSS) | `< 95 MB` | **`11.86 MB`** | Headless daemon zero-traffic baseline |
| Bounded high-load memory | `< 250 MB` | **`29.47 MB`** | Peak RSS across HTTP + MITM runs |
| HTTP/1.1 throughput (`5,000` req, `c=50`) | `5,000+ req/s` (`> 60k` gate) | **`78,828 req/s`** | Added P99 `+0.634 ms` (gate `< 0.8 ms`) |
| HTTPS MITM throughput (`2,000` req, `c=32`) | `> 60,000 req/s` | **`68,814 req/s`** | Added P99 `+0.422 ms` (gate `< 0.8 ms`) |
| 50c LLM SSE streaming reassembly | Low CPU, bounded RSS | **`313.2 ms` / `28.74%` CPU / `20.8 MB` RSS** | `50` traces, `2,142` SSE events |
| macOS `.app` bundle footprint | `< 36 MiB` | **`33.28 MiB`** | `-54.64%` via `strip` + Thin LTO + `och-sidecar` trampoline |
| Startup entry JS chunk | `< 500 kB` | **`256.35 kB`** (`75.26 kB` gzip) | Heavy viewers/drawers lazy-loaded |

## Three-Tier Extensibility Model

| Tier | Crate | Mechanism | Default Build |
| :--- | :--- | :--- | :--- |
| **Tier 1** | `och-rules` | Lock-free `ArcSwap` declarative rules (`SSL Proxying`, `Map Local/Remote`, `Rewrite`, `Breakpoint`, `Throttle`, `Script`, Charles XML import) | Enabled |
| **Tier 2** | `och-script` | Sandboxed `rquickjs 0.15` worker pool (`2..=4` threads, `16 MiB` heap, `250 ms` deadline interrupt, 200-line console ring) | Enabled |
| **Tier 3** | `och-plugin` | `wasmtime 51` WASI Preview 2 (`wit/plugin.wit`: `decoder`, `redactor`, `exporter`), zero OS capabilities, `500,000` fuel, `16 MiB` memory cap | Opt-in (`--features plugins`) |

## Compatibility, Dogfooding & OS Safety Guarantees

- **WebKit baseline**: Safari 15.4 (macOS 12 `WKWebView` and Linux `webkit2gtk`), enforced statically by `scripts/check-webkit.ts` and dynamically via Playwright WebKit E2E.
- **Charles 1:1 zero-migration-cost**: Structure/Sequence views with Focus and `Other Hosts` folding, classic interception tools, HAR 1.2 / `.chlsj` / cURL / Charles XML interoperability, and offline LAN `/pair` QR onboarding (`/ios.mobileconfig`, `/ssl`, Android NSC).
- **Isolated `dogfood:local`**: Grayscale icon build (`OpenCharles Local.app`, identifier `dev.opencharles.desktop.local`, `~/.opencharles-local`, `127.0.0.1:8899`) runs side-by-side with the production color app with zero `mcp-discovery.json` or single-instance collisions.
- **OS safety guarantee**: Desktop system proxy defaults strictly to **`DryRun`** unless `OPENCHARLES_LIVE_SYSTEM_PROXY=1` is set; live mode pairs with pipe-bound `och-watchdog` (`< 50 ms` rollback on crash or `SIGKILL`).
- **Dual-mode backend & sidecar deduplication**: Desktop shell supports `Embedded` or `Attached` (`opencharlesd` Bearer Control API). Unix `.app` bundles package a `349 KiB` pure-`std` `och-sidecar` trampoline that `exec`s `opencharles-desktop --och-cli`, while `target/release/och` stays a pure headless CLI binary.

## Three-Tier Cold/Hot Storage Limits

| Tier | Store | Default Limit & Behavior |
| :--- | :--- | :--- |
| **L1 Hot** | Bounded in-memory Ring Buffer (`FlowSummary`) | `20,000` entries; Rust-side Filter, Focus Host, Sort, and Structure aggregation pushing 30 Hz `OCHV v1.1` binary frames |
| **L2 Index** | SQLite (`bundled`, WAL + FTS5) | Dedicated background writer actor committing micro-batches every ~30 ms or 256 ops (including HTTP/2 trailers JSON) |
| **L3 Blob** | `blake3` Content-Addressed Store (`zstd` level-1) | `32 MiB` max captured size per body (`<= 4 KiB` inline); WebSocket frames stored in bounded hot ring + `.ochf` L3 |

## Security & Redaction

- All sensitive credentials (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `x-api-key`, `api-key`, JWTs, `sk-...` tokens) exposed via `och-mcp` (14 tools) pass through `och-redact`, replacing raw secrets with deterministic 6-character SHA-256 short hashes (`[REDACTED:<prefix>#<6hex>]`).
- Breakpoint edits and MCP `manage_breakpoints` patches preserve original unredacted headers when `[REDACTED:...]` placeholders are sent back.
- Plugin `redactor` hooks (`och-plugin`) run strictly after `och-redact` and cannot downgrade redacted values back to plaintext.
