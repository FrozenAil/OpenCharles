# OpenCharles `perf/compare` Benchmark Results

> All numbers below are measured live on this host with zero ambient proxy interference (`127.0.0.1` loopback only, system proxy untouched). Uninstalled competitors are explicitly marked `not installed` — zero external figures are fabricated or extrapolated.

## Host & Build Metadata

- **Generated**: `2026-12-25T12:50:54.570Z`
- **Git Commit**: `7cb99d7`
- **OS**: macOS 26.7.3 (25G342) (`darwin/arm64`)
- **CPU**: Apple M4 Pro (12 logical cores)
- **Memory**: 48 GiB
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)` / Node `v26.13.1`
- **OpenCharles.app**: 33.28 MiB (`opencharles-desktop` 32.16 MiB + `och` sidecar 0.34 MiB + `och-watchdog` 0.49 MiB)
- **Standalone CLI**: `och` 19.19 MiB / `opencharlesd` 18.24 MiB

## 6-Metric Comparison Table

- **HTTP Workload**: 5000 Keep-Alive requests, concurrency `50`
- **HTTPS MITM Workload**: 2000 requests, concurrency `32` (full TLS termination + re-encryption)
- **AI SSE Workload**: 50 concurrent OpenAI `text/event-stream` responses × 40 chunks (5 ms interval; OpenCharles performs live `SseLlmReassembler` parsing & token accounting)

| Tool          | Status        | Cold Start | Idle RSS | HTTP Throughput (Added P99) | MITM Throughput (Added P99) | Peak RSS |              50c LLM SSE Reassembly |
| :------------ | :------------ | ---------: | -------: | --------------------------: | --------------------------: | -------: | ----------------------------------: |
| OpenCharles   | measured      |   51.39 ms | 11.86 MB |    78,828 req/s (+0.634 ms) |    68,814 req/s (+0.422 ms) | 29.47 MB | 313.2 ms / CPU 28.74% / RSS 20.8 MB |
| mitmdump      | not installed |          — |        — |                           — |                           — |        — |                                   — |
| Charles Proxy | not installed |          — |        — |                           — |                           — |        — |                                   — |
| Proxyman      | not installed |          — |        — |                           — |                           — |        — |                                   — |

## OpenCharles Detailed Breakdown

- **HTTP**: direct `151,304 req/s` → proxy `78,828 req/s` | proxy P99 `1.179 ms` (overhead `+0.634 ms`)
- **HTTPS MITM**: direct `137,572 req/s` → proxy `68,814 req/s` | proxy P99 `0.780 ms` (overhead `+0.422 ms`)
- **50c LLM SSE Reassembly**: duration `313.16 ms`, CPU `28.74%`, peak RSS `20.8 MB`, verified traces `50` / total SSE events `2142`

## Reproducing Locally (Including Competitors)

```bash
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm perf:compare
```

- **mitmproxy (`mitmdump`)**: `brew install mitmproxy` then re-run `pnpm perf:compare` — the script automatically probes `mitmdump`, runs identical loopback workloads with an isolated temp `confdir`, and populates the table.
- **Charles / Proxyman**: GUI apps are probed read-only and never launched automatically to protect your system proxy configuration.
