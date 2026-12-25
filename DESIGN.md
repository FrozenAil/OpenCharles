# OpenCharles Design System & Visual Tokens

OpenCharles follows an **Islands** high-density desktop layout inspired by OpenIDEA, pairing crisp native readability with calm contrast across both **Islands Light** and **Islands Dark** themes.

## Core Layout Grammar (Phase 1+ Tauri v2 Desktop)

- **Main canvas & floating islands**: Low-contrast outer shell canvas separating elevated rounded tool panes (Structure/Sequence list, Inspector detail, Toolbar/Filter bar, AI Trace drawer) with subtle 1 px hairline borders instead of heavy drop shadows.
- **Virtualized flow table**: Fixed compact row density of **24–26 px** rendered through `@tanstack/react-virtual`, driven by 30 Hz raw binary viewport frames (`OCHV` wire format) from `och-host`.
- **Tabular numerals everywhere**: Flow ID, HTTP status code, latency (`ms`), TTFT, TPS, and payload size columns use `font-variant-numeric: tabular-nums` for jitter-free scrolling under load.
- **Split-pane docking**: Resizable horizontal/vertical panes with instant toggle between **Structure** (domain tree with Focus pinned above `Other Hosts`) and **Sequence** (chronological flat list).
- **Large payload preview**: Inspector requests body slices via `och-blob://session/<flow_id>/<part>?offset=0&limit=65536`; payloads over 2 MB disable full AST parsing and use chunked CodeMirror 6 viewing.

## Planned CSS Design Tokens (`tokens.css`)

| Token | Islands Light | Islands Dark | Purpose |
| :--- | :--- | :--- | :--- |
| `--och-bg-canvas` | `#eef0f4` | `#121418` | Outer shell backdrop between islands |
| `--och-bg-island` | `#ffffff` | `#1a1d23` | Elevated primary pane surfaces |
| `--och-bg-hover` | `#f3f5f9` | `#232730` | Table row & tree item hover |
| `--och-bg-selected` | `#e6f0ff` | `#1f3352` | Active flow row selection |
| `--och-border-hairline` | `#dcdfe6` | `#2a2f3a` | 1 px structural dividers & island borders |
| `--och-text-primary` | `#1b1f27` | `#e6e9ef` | Primary labels, URLs, headers |
| `--och-text-secondary` | `#5c6573` | `#929baa` | Hosts, timing metadata, dimmed rows |
| `--och-accent-primary` | `#2563eb` | `#5b9bff` | Focus indicators, active tabs, primary actions |
| `--och-method-get` | `#0f766e` | `#2dd4bf` | `GET` / `HEAD` badge |
| `--och-method-post` | `#1d4ed8` | `#60a5fa` | `POST` / `PUT` / `PATCH` badge |
| `--och-method-delete` | `#b91c1c` | `#f87171` | `DELETE` badge |
| `--och-status-2xx` | `#15803d` | `#4ade80` | 2xx success |
| `--och-status-3xx` | `#0369a1` | `#38bdf8` | 3xx redirect |
| `--och-status-4xx` | `#b45309` | `#fbbf24` | 4xx client error |
| `--och-status-5xx` | `#dc2626` | `#f87171` | 5xx server error |
| `--och-badge-mitm` | `#4338ca` | `#818cf8` | Decrypted HTTPS MITM indicator |
| `--och-badge-tunnel` | `#64748b` | `#94a3b8` | Passthrough TLS tunnel indicator |
| `--och-badge-ai` | `#7c3aed` | `#a78bfa` | LLM / SSE `AI Trace` indicator |

## Typography

- **UI sans**: System native font stack (`-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`) at `12–13 px` for dense controls.
- **Monospace**: `"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace` at `12 px` with `tabular-nums` for URLs, headers, hex, JSON, cURL, JA3 hashes, and redacted credential tokens.

## Browser / WebKit Guardrail

All frontend code and CSS must remain compatible with **Safari 15.4** (macOS 12 `WKWebView` and Linux `webkit2gtk`). Avoid unsupported regex lookbehinds or bleeding-edge CSS features without fallbacks.
