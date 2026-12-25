# OpenCharles `perf/compare` Reproducible Benchmark Suite

This suite measures OpenCharles and any locally installed HTTP/HTTPS debugging proxy using zero third-party load generator dependencies (`och bench` + Node built-in `http`).

## Quick Start

```bash
# 1. Build release binaries
PATH="$HOME/.cargo/bin:$PATH" cargo build --release --bin och --bin opencharlesd

# 2. Run the comparison suite
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm perf:compare
```

Outputs are written to:

- `perf/compare/latest-report.json` & `perf/compare/latest-report.md`
- `perf/compare-results.json` & `perf/compare-results.md`

## Unified 6 Metrics

1. **`cold_start_ms`**: Median wall-clock time across 3 fresh spawns from `spawn()` until the proxy listener serves its first `HTTP 200` loopback response.
2. **`idle_rss_mb`**: Process resident memory after settling for `300 ms` with zero active traffic.
3. **`http_rps` / `http_added_p99_ms`**: `5,000` Keep-Alive HTTP/1.1 requests at concurrency `50` (`41 B` JSON payload) vs direct loopback origin.
4. **`mitm_rps` / `mitm_added_p99_ms`**: `2,000` HTTPS `CONNECT` MITM requests at concurrency `32` with dynamic leaf certificate issuance and full bidirectional TLS termination/re-encryption.
5. **`peak_rss_mb`**: Highest RSS sampled at `10 ms` intervals during the HTTP and HTTPS MITM workloads.
6. **`sse_50c` (`duration_ms`, `cpu_pct`, `peak_rss_mb`)**: `50` concurrent OpenAI-format `text/event-stream` LLM responses × `40` chunks (`5 ms` cadence, `2,000` SSE events total). OpenCharles runs live `SseLlmReassembler` parsing, token counting, and trace storage throughout the run, verified against `/v1/rpc/ai_list_traces`.

## Safety & Honesty Guarantees

- **Zero System Proxy Mutation**: All listeners bind to `127.0.0.1` ephemeral ports with isolated temporary `--data-dir` directories. Ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` environment variables are stripped from spawned processes.
- **No Fabricated Competitor Numbers**:
  - `mitmdump` is auto-probed (`PATH`, `/opt/homebrew/bin/mitmdump`, `/usr/local/bin/mitmdump`). If installed, it is benchmarked live with an isolated temp `confdir`; otherwise it is recorded honestly as `not_installed`.
  - `Charles Proxy` (`/Applications/Charles.app/Contents/MacOS/Charles`) and `Proxyman` (`/Applications/Proxyman.app/Contents/MacOS/Proxyman`) are probed read-only and never auto-launched as GUI apps to protect your system proxy settings.

## Fairness Notes

- Loopback benchmarks isolate proxy-layer CPU/memory overhead from external WAN RTT, DNS jitter, and server think time.
- OpenCharles's `och bench` uses Hyper HTTP/1.1 workers with `preserve_header_case(true)` and full storage/recording enabled. External `mitmdump` runs (when installed) use Node's Keep-Alive `http.Agent` against the same loopback payload and concurrency.
- For AI SSE streaming, OpenCharles performs full incremental JSON delta parsing and prompt/usage reassembly in addition to byte forwarding.
