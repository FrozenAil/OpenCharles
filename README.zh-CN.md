<h1 align="center">OpenCharles</h1>

<p align="center">
  <strong>你熟悉的代理工具，用 Rust 重构——面向微服务与 AI Agent。</strong>
</p>

<p align="center">
  <a href="README.md">English</a> · 简体中文
</p>

<p align="center">
  <a href="https://github.com/FrozenAil/OpenCharles/releases/latest">下载</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#基准测试">基准测试</a> ·
  <a href="#核心特性">核心特性</a> ·
  <a href="#mcp-server">MCP</a> ·
  <a href="#插件">插件</a> ·
  <a href="#社区">社区</a> ·
  <a href="#许可证">许可证</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/hero-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/media/hero-light.png" />
    <img alt="OpenCharles Islands 工作台——Structure、Sequence 与 AI Trace" src="docs/media/hero-light.png" width="100%" />
  </picture>
</p>

<p align="center">
  <sub><a href="docs/media/hero-light.png">Islands 浅色</a> · <a href="docs/media/hero-dark.png">Islands 深色</a> · WebKit 原生 2× Retina 实拍（2880×1800）</sub>
</p>

<br />

OpenCharles 完整保留 Charles 的核心心智与操作习惯——Structure 与 Sequence 视图、SSL Proxying、Breakpoints、Rewrite、Throttle 以及 Map Local/Remote——用原生 Rust 引擎替代 JVM 开销，实现高吞吐、有界内存与崩溃安全的系统代理管理。

面向微服务，内置免 `protoc` 的 gRPC / ConnectRPC 解码、HTTP/2 trailers 与 RFC 6455 WebSocket 帧日志；面向 AI Agent，支持 OpenAI / Anthropic / Gemini / MCP 流式 SSE 实时重组、Prompt 缓存差异对比，以及包含 14 个脱敏工具的 MCP Server。

```bash
# 零污染子进程抓包（临时回环代理 + 临时 Root CA，不修改系统代理或钥匙串）
och run -- curl -i https://api.example.com/v1/health

# 通过 stdio MCP 接入 Claude Code（14 个自动脱敏工具）
claude mcp add opencharles -- och mcp
```

<sub>可从 <a href="https://github.com/FrozenAil/OpenCharles/releases/latest">GitHub Releases</a> 下载 macOS Apple Silicon 预编译包，或从源码构建（见下方<a href="#快速开始">快速开始</a>）。Homebrew 安装方式将在后续提供。</sub>

---

## 快速开始

### 预编译下载（跨平台自动化 Release）

从 [GitHub Releases](https://github.com/FrozenAil/OpenCharles/releases/latest) 下载 `v0.2.0` 产物——自动化 CI 覆盖 4 大目标平台（`aarch64-apple-darwin`、`x86_64-apple-darwin`、`x86_64-unknown-linux-gnu`、`x86_64-pc-windows-msvc`），提供桌面安装包（`.dmg` / `.app.tar.gz`、`.deb` / `.rpm` / `.AppImage`、`.exe` / `.msi`）、独立无头 CLI 归档与 `SHA256SUMS.txt`。

当前版本采用无签名构建（`--no-sign`），macOS 首次启动前请先移除 Gatekeeper 隔离属性：

```bash
xattr -cr /Applications/OpenCharles.app
```

校验下载完整性：

```bash
shasum -a 256 -c SHA256SUMS.txt   # macOS
sha256sum -c SHA256SUMS.txt        # Linux
```

### 从源码构建

需要 Rust（`rustc 1.96+`，workspace 使用 `edition = 2024`，基准测试环境为 `1.100.1`）、Node.js 与 Corepack（`pnpm@10.12.1`）。

```bash
git clone https://github.com/FrozenAil/OpenCharles.git
cd OpenCharles

# 无头 CLI 与守护进程
cargo build --release --bin och --bin opencharlesd

# 可选：macOS 桌面应用包（未签名 .app，35.21 MiB）
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm install
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm tauri build --bundles app --no-sign
```

应用包内自带 `Contents/MacOS/och` 轻量跳板，可直接执行 CLI 与 MCP 子命令（`"/Applications/OpenCharles.app/Contents/MacOS/och" mcp`），无需拉起 GUI 窗口。

### 常用工作流

```bash
# 单命令抓包，不触碰系统代理与钥匙串
och run -- curl -i https://api.example.com/v1/health

# 抓包的同时拉起临时回环 MCP HTTP 服务
och run --mcp -- npm test

# 启动独立代理守护进程
och start --listen 127.0.0.1:8888 --data-dir ~/.opencharles
```

桌面端系统代理控制默认处于 **`DryRun`** 模式，仅在显式设置 `OPENCHARLES_LIVE_SYSTEM_PROXY=1` 时接管系统代理；Live 模式会拉起独立 `och-watchdog` 进程，在崩溃或收到 `SIGKILL` 时于 `50 ms` 内恢复原始网络配置。

<details>
<summary>隔离本地 Dogfood 运行（<code>dogfood:local</code>）</summary>

构建并运行与正式版并存的 `OpenCharles Local.app`：使用石墨灰图标、独立 Bundle ID（`dev.opencharles.desktop.local`）、隔离数据目录（`~/.opencharles-local`）、独立端口（`127.0.0.1:8899`），并强制 `OPENCHARLES_LIVE_SYSTEM_PROXY=0`：

```bash
# 快速校验（仅生成灰度图标与配置，不编译 GUI）
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm dogfood:local --dry-run

# 构建并安装到 ~/Applications/OpenCharles Local.app
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm dogfood:local --build-only

# 构建、安装并启动
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm dogfood:local
```

</details>

---

## 基准测试

在本机回环环境（`127.0.0.1`，不修改系统代理）实测。当前 **v0.2A** 快路径基准记录于 [`perf/v02a-baseline.json`](perf/v02a-baseline.json)（新工具均关闭默认快路径）；Phase 3A 含 AI SSE 重组数据见 [`perf/compare-results.json`](perf/compare-results.json)。

- **测试机**：Apple M4 Pro（12 核），48 GiB RAM，`macOS 26.7.3 (25G342)`（`darwin/arm64`）
- **工具链**：`rustc 1.100.1 (20ddd0171 2026-11-25)`，Node `v26.13.1`
- **负载**：HTTP `5,000` 个 Keep-Alive 请求（`c=50`）、HTTPS MITM `2,000` 个请求（`c=32`）、AI SSE `50` 并发 OpenAI `text/event-stream` 响应 × `40` 分片（`5 ms` 间隔，实时执行 `SseLlmReassembler` 解析与 Token 统计）

| 工具 / 版本 | 状态 | 冷启动 | 空闲 RSS | HTTP 吞吐量（增加 P99） | MITM 吞吐量（增加 P99） | 峰值 RSS | 50 并发 LLM SSE 重组 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **OpenCharles v0.2A** | measured | **26.29 ms** | **10.55 MB** | **76,778 req/s**（`+0.484 ms`） | **65,121 req/s**（`+0.548 ms`） | **30.38 MB** | — |
| **OpenCharles v0.1 (`7cb99d7`)** | measured | **51.39 ms** | **11.86 MB** | **78,828 req/s**（`+0.634 ms`） | **68,814 req/s**（`+0.422 ms`） | **29.47 MB** | **313.16 ms** / `28.74%` CPU / `20.8 MB` RSS（`50` traces，`2,142` events） |
| mitmdump | not installed | — | — | — | — | — | — |
| Charles Proxy | not installed | — | — | — | — | — | — |
| Proxyman | not installed | — | — | — | — | — | — |

> **诚实声明**：测试机上未安装 `mitmdump`、`Charles Proxy` 与 `Proxyman`，因此不编造或推演任何竞品数据。测试方法、公平性说明及本机复现方式见 [`perf/compare/README.md`](perf/compare/README.md)。

### 体积与二进制占用（`aarch64-apple-darwin`，未签名 `.app`）

| 产物 | 大小 | 说明 |
| :--- | ---: | :--- |
| `OpenCharles.app`（整包） | **35.21 MiB** | 未签名 arm64 整包（`36,924,908 B`） |
| `Contents/MacOS/opencharles-desktop` | `34.10 MiB` | Thin-LTO 裁剪桌面壳 + 内嵌 `--och-cli`（`35,752,592 B`） |
| `Contents/MacOS/och`（`och-sidecar`） | `0.34 MiB` | 纯 `std` 零依赖 Unix `exec` 跳板（`357,760 B`） |
| `Contents/MacOS/och-watchdog` | `0.49 MiB` | 管道绑定崩溃回滚看门狗（`512,656 B`） |
| 独立 `target/release/och` | `20.05 MiB` | 纯无头 CLI（`21,020,976 B`） |
| 独立 `target/release/opencharlesd` | `19.10 MiB` | 常驻无头守护进程（`20,029,904 B`） |
| 启动入口 JS（`dist/assets/index-*.js`） | **331.58 kB**（gzip `97.96 kB`） | 严格控制在 `< 500 kB` 预算内，重型视图懒加载 |

本机复现基准测试：

```bash
cargo build --release --bin och --bin opencharlesd
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm perf:compare
```

---

## 核心特性

### AI Trace 与 Prompt 缓存差异对比

将 OpenAI、Anthropic、Gemini 与 MCP 流量实时重组为结构化对话：**System Prompt**、**Thinking / Reasoning 推理过程**、**Tool Calls** 以及 **TTFT / TPS / 缓存命中率 / 成本**遥测均在 Rust 层完成解析。点击 **Prompt Diff**（`@codemirror/merge`）即可定位导致 Prompt 缓存失效的前缀变更。

![OpenCharles AI Trace 与 Prompt 缓存差异对比](docs/media/ai-prompt-diff.png)

### 免 `protoc` 的 gRPC 解码、Trailers 与 WebSocket 帧日志

无需调用外部 `protoc`，通过三层机制解码 gRPC 与 ConnectRPC：进程内 `.proto` 编译（`protox`）→ Server Reflection（`v1`/`v1alpha` 缓存）→ 线协议启发式回退。同时支持完整 HTTP/2 trailers、`google.rpc.Status` + `google.protobuf.Any` 错误解析、虚拟化 RFC 6455 WebSocket `.ochf` 帧日志与免 root macOS 进程 PID 归属。

![OpenCharles gRPC Proto 解码、google.rpc.Status 与 HTTP/2 Trailers](docs/media/grpc-ws-inspector.png)

### 断点、规则引擎与移动端 `/pair`

保留熟悉的 **Structure / Sequence** 双视图、支持 pinning 自动绕过的 **SSL Proxying**、**Map Local/Remote**、**Rewrite**、**30 s 超时保护断点**（含 `[REDACTED:` 写回保护）、按 Host 配置的 **GCRA 限速预设**（`3G` / `Slow 4G` / `Fast 4G`）、沙箱化 **QuickJS**（`rquickjs 0.15`）脚本，以及 Charles XML / `.chlsj` / HAR 1.2 / cURL 互操作。

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/media/breakpoints-queue.png" alt="OpenCharles 断点队列抽屉（含倒计时与凭证保护）" width="100%" />
      <p align="center"><strong>超时保护断点</strong><br />实时倒计时条、<code>[REDACTED:</code> 占位符保护与 CodeMirror 6 正文编辑。</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/media/mobile-pairing-qr.png" alt="OpenCharles 局域网 /pair 离线 SVG 二维码配对弹窗" width="100%" />
      <p align="center"><strong>离线扫码配对（<code>/pair</code>）</strong><br />局域网引导 iOS <code>/ios.mobileconfig</code>、PEM <code>/ssl</code> 与 Android NSC 配置。</p>
    </td>
  </tr>
</table>

### Charles 经典工具、任意 HTTP Diff 与细分载荷解析（`v0.2.0`）

- **Block List & Allow List（黑白名单）**：严格执行 **`Block > Allow > Normal`** 优先级（Allow List 仅在启用且非空时过滤），支持 `RejectStatus`（默认 `403` + 自定义消息）与 `CloseConnection`。
- **No Caching、DNS Spoofing、Mirror 与 Reverse Proxies**：支持全局/按 Host 禁用缓存头改写、仅覆盖 TCP 拨号地址的 DNS 欺骗（保留原始 `Host` 与 SNI）、异步非阻塞磁盘镜像（默认 32 MiB、上限 256 MiB、防路径穿越）以及动态启停本地反向代理（实时显示 `bound_addr` 或绑定报错）。
- **纯 Rust PEM 客户端证书 (mTLS)**：按 Host 绑定 PEM 证书与只写私钥（基于 `rustls` / `aws-lc-rs`，零 OpenSSL C 依赖）；列表与 MCP 接口绝不明文回显私钥，选择 `.p12`/`.pfx` 时提供一键复制 `openssl pkcs12` 转换命令引导。
- **单端口 SOCKS5 入站与带认证上游代理链**：首字节 `0x05` 嗅探让单端口同时支持 HTTP、HTTPS `CONNECT` 与 SOCKS5 入站；上游代理支持 `http://user:pass@host:port` 与 `socks5://user:pass@host:port`，界面仅回显脱敏 `***`。
- **任意两条 HTTP 请求 Compare / Diff（`FlowDiffModal`）**：支持「设为对比基准 / 与基准对比」，并排展示 Status、耗时与体积差值 Δ、Headers 增删改高亮及 `@codemirror/merge` 请求体/响应体 Diff（支持脱敏开关）。
- **细分 Body 解码 Tab**：自动识别并提供 **Form**（保留重复键与顺序）、**Multipart**（Boundary 与分片卡片）、**GraphQL**（单次/批处理高亮与 Variables JSON 树）与 **MessagePack**（有界流式解码为 JSON 树）。
- **Charles XML 扩展导入报告**：完整解析 `<blacklist>`、`<whitelist>`、`<noCaching>`、`<dnsSpoofing>`、`<mirror>`、`<reverseProxies>` 与 `<clientCertificates>`，并展示新增计数与警告提示。

### 桌面体验与上游代理链

- **Upstream Proxy 上游代理链**：支持 `http://`、`socks5://` 与 `socks5h://`（可选 Basic/RFC1929 认证），支持运行时热切换、防自环校验与回环地址自动绕过（`localhost`、`127.0.0.0/8`、`::1`）；通过只读 `scutil --proxy` 检测现有系统代理（如 Clash `127.0.0.1:7897`），提供一键串联引导且绝不修改系统设置。
- **macOS 原生窗口拖拽**：基于 WKWebView + Tauri v2 `data-tauri-drag-region` 实现顶部工具栏原生拖拽，交互控件显式排除拖拽区，并适配红绿灯安全边距。
- **中英文双语 i18n（`中 / EN`）**：零依赖 `zh-CN` / `en-US` 双语界面，默认跟随 `navigator.language`，状态持久化到 `localStorage`，支持工具栏免刷新实时切换及双语命令面板检索。
- **双模运行宿主**：既可在桌面应用内以 `Embedded` 模式运行，也可通过回环 Bearer Control API（`daemon.json` `0600`）挂载常驻 `opencharlesd` 守护进程。

---

## MCP Server

支持 **stdio**（`och mcp`）与回环 **Streamable HTTP**（`och mcp --http 127.0.0.1:18889`）。所有输出在离开宿主边界前均经过 `och-redact` 脱敏，将原始凭证替换为稳定的关联哈希（`[REDACTED:<prefix>#<6hex>]`）。

**Claude Code**

```bash
claude mcp add opencharles -- och mcp
```

**Cursor（`mcp.json`）**

```json
{
  "mcpServers": {
    "opencharles": {
      "command": "och",
      "args": ["mcp"]
    }
  }
}
```

**Codex（`config.toml`）**

```toml
[mcp_servers.opencharles]
command = "och"
args = ["mcp"]
```

`och-mcp`（`rmcp 3.17`）共暴露 14 个工具：

| 分类 | 工具列表 |
| :--- | :--- |
| 抓包检查与检索 | `proxy_status`、`list_flows`、`get_flow_detail`、`read_flow_body`（`json_path` / `regex`）、`search_flows`（SQLite FTS5） |
| AI 与 LLM Trace | `list_ai_traces`、`diff_ai_prompts` |
| 规则与拦截 | `list_rules`、`upsert_rule`、`delete_rule`、`manage_breakpoints`（`[REDACTED:` 补丁保护） |
| 协议与会话 | `configure_proto`（进程内 `protox` 目录与重载）、`replay_flow`、`clear_session` |

---

## 插件

扩展能力分为三层：无锁声明式规则（`och-rules`）、内置 QuickJS 脚本（`och-script`），以及可选的 **WASI Preview 2** 组件插件（`och-plugin`，[`wit/plugin.wit`](wit/plugin.wit)）。Wasmtime 运行时通过 `--features plugins` 按需启用，保证默认构建精简快速。

- **Hook 接口**：`decoder`（私有二进制协议解码）、`redactor`（严格在内置 `och-redact` **之后**运行，只能进一步脱敏，禁止还原明文）、`exporter`（自定义审计与工单导出）。
- **零权限沙箱**：使用 `WasiCtxBuilder::new().build()`，无网络、文件系统、环境变量及 stdio 继承；默认 `500,000` CPU fuel、`16 MiB` 线性内存、`4 MiB` 解码载荷上限。

```bash
cargo build --release --bin och --features plugins
./target/release/och plugin --data-dir ~/.opencharles list
cargo test -p och-plugin --features plugins
```

---

## 支持项目

如果 OpenCharles 对你的调试工作有帮助，欢迎点亮 Star、提交 Issue 或发起 PR。

<!-- 后续收到赞助/收款码图片后可在此处嵌入。 -->

---

## 社区

- **问题反馈与需求建议**：[GitHub Issues](https://github.com/FrozenAil/OpenCharles/issues)
- **交流讨论**：[GitHub Discussions](https://github.com/FrozenAil/OpenCharles/discussions)
- **架构与工程规范**：[`AGENTS.md`](AGENTS.md)

<details>
<summary>架构概览（16 个 Rust Crate）与本地验证</summary>

严格单向依赖 DAG（`L0 -> L1a -> L1b -> L2 -> L3 -> L4`）：

| Crate / 路径 | 层级 | 职责 |
| :--- | :--- | :--- |
| [`crates/och-core`](crates/och-core) | L0 | 纯契约类型（`FlowId`、`FlowSummary`、`FlowDetail`、`OCHV v1.1`、`OchError`） |
| [`crates/och-cert`](crates/och-cert) | L1a | `rcgen` ECDSA P-256 Root CA、叶证书签发、`moka` single-flight 缓存 |
| [`crates/och-redact`](crates/och-redact) | L1a | 确定性 `[REDACTED:<prefix>#<6hex>]` 凭证脱敏 |
| [`crates/och-storage`](crates/och-storage) | L1a | L1 环形缓冲（20,000）、L2 `rusqlite` 内嵌 WAL + FTS5、L3 `blake3` CAS + `zstd` |
| [`crates/och-rules`](crates/och-rules) | L1a | 无锁 `ArcSwap` 规则引擎、SSL Proxying 与 Pinning 绕过、Charles XML 导入 |
| [`crates/och-ai`](crates/och-ai) | L1a | OpenAI / Anthropic / Gemini / MCP 识别、`SseLlmReassembler`、`PricingTable`、`diff_prompts` |
| [`crates/och-capture`](crates/och-capture) | L1a | `ProxyEnvInjector`、`DryRun` / `MacOs` 系统代理控制、`och-watchdog`、PID 归属 |
| [`crates/och-proto`](crates/och-proto) | L1a | 三层 gRPC / ConnectRPC 解码（`protox` → Reflection → wire）、`WsWireTap`、`.ochf` 帧日志 |
| [`crates/och-tls`](crates/och-tls) | L1b | 非破坏性 `ClientHelloSniffer`（SNI/ALPN/JA3）与动态 `rustls`（`aws-lc-rs`） |
| [`crates/och-script`](crates/och-script) | L1b | 沙箱化 `rquickjs 0.15` 工作池（16 MiB 堆、250 ms 中断、控制台环形缓冲） |
| [`crates/och-plugin`](crates/och-plugin) | L1b | WASI-P2 插件清单/注册表契约 + 可选 `--features plugins` `wasmtime 51` 宿主 |
| [`crates/och-proxy`](crates/och-proxy) | L2 | 单端口 `tokio` + `hyper` v1（`preserve_header_case`）代理、上游代理链、断点、限速、`/pair` |
| [`crates/och-mcp`](crates/och-mcp) | L2 | 官方 `rmcp 3.17` 服务，暴露 14 个正交脱敏工具 |
| [`crates/och-host`](crates/och-host) | L3 | 统一 `OpenCharlesHost`、30 Hz `OCHV v1.1`、回环 Bearer Control API、`opencharlesd` |
| [`crates/och-cli`](crates/och-cli) | L4 | `och_cli` 库、无头 `och` 二进制及纯 `std` 的 `och-sidecar` Unix `exec` 跳板 |
| [`src-tauri`](src-tauri) | L4 | 薄壳 Tauri v2（`Embedded` / `Attached` 双模、`--och-cli` 分发、`tauri-specta`） |
| [`src`](src) | UI | React 19 + TypeScript + Vite 8 Islands 浅/深色工作台（启动 JS `< 500 kB`） |

```bash
# Rust 测试与 clippy
cargo test --workspace
cargo test -p och-plugin --features plugins
cargo clippy --workspace --all-targets --all-features -- -D warnings

# 前端检查、构建与 WebKit E2E
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm typecheck
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm lint
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm test
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm build
COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm e2e
```

</details>

---

## 许可证

采用 [Apache License, Version 2.0](LICENSE) 开源许可。

- 署名声明：[`NOTICE`](NOTICE)
- 第三方依赖清单（903 个锁定 Cargo 与 npm 包，零 Copyleft 冲突）：[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md)

<p align="center">
  <sub>与 XK72 无任何关联。Charles 是 XK72 Ltd. 的商标。</sub>
</p>
