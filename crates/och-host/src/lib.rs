pub mod desktop_ops;
pub mod frame;

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HOST, HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use och_ai::{
    AiSessionSummary, AiTraceFilter, AiTraceRecord, AiTraceStore, PromptDiffReport, diff_prompts,
};
use och_cert::CertificateAuthority;
use och_core::{BodyPart, FlowId, FlowState, FlowSummary, OchError, ViewportQuery, now_epoch_ms};
use och_mcp::{
    McpHostBridge, McpHttpHandle, OpenCharlesMcpServer, ReplayFlowParams, start_streamable_http,
};
use och_proxy::{
    ProxyConfig, ProxyHandle, ProxyServer, REPLAY_NONCE_HEADER, RuleBasedTrafficInterceptor,
};
use och_redact::Redactor;
use och_rules::{
    CharlesImportReport, LocationPattern, RuleEngine, RuleEntry, RuleSetConfig, RuleTestResult,
    RuleToolKind, SslProxyingConfig,
};
use och_storage::{StorageConfig, StorageEngine};
use och_tls::RustlsUpstreamProvider;
use parking_lot::RwLock;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

pub use desktop_ops::{
    BlobWindow, CaTrustInfo, CasBlobWindow, ComposeDraft, ComposeHeader,
    DesktopProxyCaptureManager, McpClientSnippets, ProxyCaptureMode, RepeatAdvancedParams,
    RepeatSummary, SessionExportFormat, SessionExportParams, SessionExportReport,
    SessionExportScope, SessionImportReport, SystemProxyStatus, parse_curl_to_draft,
    process_rss_bytes_current,
};
pub use frame::{decode_viewport_frame, encode_viewport_frame};

pub const VIEWPORT_TICK_INTERVAL: Duration = Duration::from_millis(33); // ~30 Hz

static REPLAY_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Startup configuration for [`OpenCharlesHost`].
#[derive(Debug, Clone)]
pub struct HostConfig {
    pub listen_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub mitm_hosts: Vec<String>,
    pub strip_alt_svc: bool,
    pub extra_root_ca_pem: Option<PathBuf>,
    pub rules_path: Option<PathBuf>,
    pub import_charles_xml_path: Option<PathBuf>,
    pub mcp_http_addr: Option<SocketAddr>,
    pub mcp_discovery_path: Option<PathBuf>,
    pub enable_ai_inspector: bool,
    pub storage: StorageConfig,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8888)),
            data_dir: PathBuf::from(".opencharles"),
            mitm_hosts: Vec::new(),
            strip_alt_svc: true,
            extra_root_ca_pem: None,
            rules_path: None,
            import_charles_xml_path: None,
            mcp_http_addr: None,
            mcp_discovery_path: None,
            enable_ai_inspector: true,
            storage: StorageConfig::default(),
        }
    }
}

struct HostBridgeImpl {
    listen_addr: SocketAddr,
    ca_cert_path: PathBuf,
    ca: Arc<CertificateAuthority>,
    storage: Arc<StorageEngine>,
    rules: Arc<RuleEngine>,
    ai_traces: Arc<AiTraceStore>,
    replay_map: Arc<parking_lot::Mutex<HashMap<String, FlowId>>>,
}

#[async_trait]
impl McpHostBridge for HostBridgeImpl {
    fn proxy_listen_addr(&self) -> Option<SocketAddr> {
        Some(self.listen_addr)
    }

    fn ca_cert_path(&self) -> Option<PathBuf> {
        Some(self.ca_cert_path.clone())
    }

    async fn replay_flow(&self, req: ReplayFlowParams) -> Result<FlowSummary, OchError> {
        execute_replay_flow(
            self.listen_addr,
            &self.ca,
            &self.storage,
            &self.replay_map,
            req,
        )
        .await
    }

    async fn clear_session(&self, clear_pinned: bool) -> Result<usize, OchError> {
        let cleared = self.storage.l1().clear();
        self.ai_traces.clear();
        if clear_pinned {
            self.rules.pinning().clear();
        }
        Ok(cleared)
    }
}

/// Unified headless business host composing CA, TLS, three-tier storage, lock-free rules,
/// AI Inspector, MITM proxy, deterministic redaction gate, MCP server, and 30 Hz viewport frames.
pub struct OpenCharlesHost {
    listen_addr: SocketAddr,
    ca_cert_path: PathBuf,
    ca: Arc<CertificateAuthority>,
    storage: Arc<StorageEngine>,
    rules: Arc<RuleEngine>,
    ai_traces: Arc<AiTraceStore>,
    replay_map: Arc<parking_lot::Mutex<HashMap<String, FlowId>>>,
    redactor: Redactor,
    strip_alt_svc: Arc<AtomicBool>,
    viewport_query: Arc<RwLock<ViewportQuery>>,
    query_seq: Arc<AtomicU64>,
    frame_tx: broadcast::Sender<Bytes>,
    ticker_shutdown_tx: watch::Sender<bool>,
    ticker_task: Option<JoinHandle<()>>,
    proxy: Option<ProxyHandle>,
    mcp_server: OpenCharlesMcpServer,
    mcp_http: Option<McpHttpHandle>,
}

impl OpenCharlesHost {
    pub async fn start(config: HostConfig) -> Result<Self, OchError> {
        fs::create_dir_all(&config.data_dir)?;
        let (ca, ca_cert_path) = CertificateAuthority::load_or_generate(&config.data_dir)?;
        let ca = Arc::new(ca);

        let mut upstream = RustlsUpstreamProvider::new();
        if let Some(ref pem_path) = config.extra_root_ca_pem {
            let pem_bytes = fs::read(pem_path)?;
            upstream = upstream.with_extra_root_pem(&pem_bytes)?;
        }
        let upstream = Arc::new(upstream);

        let rules = if let Some(ref rp) = config.rules_path {
            Arc::new(RuleEngine::load_json(rp)?)
        } else {
            Arc::new(RuleEngine::default())
        };
        if let Some(ref xml_path) = config.import_charles_xml_path {
            let xml = fs::read_to_string(xml_path)?;
            rules.import_charles_xml_merge(&xml)?;
        }
        for host in &config.mitm_hosts {
            let trimmed = host.trim();
            if !trimmed.is_empty() {
                rules.upsert_rule(RuleEntry::SslInclude {
                    location: LocationPattern::new(trimmed, None),
                })?;
            }
        }

        let ai_traces = Arc::new(AiTraceStore::default());
        let replay_map = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let storage = Arc::new(StorageEngine::open(&config.data_dir, config.storage)?);
        let strip_alt_svc = Arc::new(AtomicBool::new(config.strip_alt_svc));
        let interceptor = Arc::new(RuleBasedTrafficInterceptor::new_shared(
            Arc::clone(&rules),
            Arc::clone(&strip_alt_svc),
        ));

        let proxy = ProxyServer::bind_with_extensions(
            ProxyConfig {
                listen_addr: config.listen_addr,
                strip_alt_svc: config.strip_alt_svc,
                ..ProxyConfig::default()
            },
            Arc::clone(&ca),
            upstream,
            interceptor,
            storage.clone(),
            config.enable_ai_inspector.then(|| Arc::clone(&ai_traces)),
            Arc::clone(&replay_map),
        )
        .await?;
        let listen_addr = proxy.listen_addr();

        let bridge = Arc::new(HostBridgeImpl {
            listen_addr,
            ca_cert_path: ca_cert_path.clone(),
            ca: Arc::clone(&ca),
            storage: Arc::clone(&storage),
            rules: Arc::clone(&rules),
            ai_traces: Arc::clone(&ai_traces),
            replay_map: Arc::clone(&replay_map),
        });
        let mcp_server = OpenCharlesMcpServer::new(
            Arc::clone(&storage),
            Arc::clone(&rules),
            Arc::clone(&ai_traces),
            bridge,
        );

        let mcp_http = if let Some(mcp_addr) = config.mcp_http_addr {
            Some(
                start_streamable_http(mcp_server.clone(), mcp_addr, config.mcp_discovery_path)
                    .await?,
            )
        } else {
            None
        };

        let viewport_query = Arc::new(RwLock::new(ViewportQuery::default()));
        let query_seq = Arc::new(AtomicU64::new(0));
        let (frame_tx, _rx) = broadcast::channel::<Bytes>(16);
        let (ticker_shutdown_tx, mut ticker_shutdown_rx) = watch::channel(false);

        let ticker_storage = Arc::clone(&storage);
        let ticker_query = Arc::clone(&viewport_query);
        let ticker_qseq = Arc::clone(&query_seq);
        let ticker_tx = frame_tx.clone();
        let ticker_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(VIEWPORT_TICK_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_revision = u64::MAX;
            let mut last_qseq = u64::MAX;
            loop {
                tokio::select! {
                    biased;
                    _ = ticker_shutdown_rx.changed() => {
                        if *ticker_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let rev = ticker_storage.revision();
                        let qseq = ticker_qseq.load(Ordering::Acquire);
                        if (rev != last_revision || qseq != last_qseq) && ticker_tx.receiver_count() > 0 {
                            let query = ticker_query.read().clone();
                            let snap = ticker_storage.query_viewport_sync(&query);
                            last_revision = snap.revision;
                            last_qseq = qseq;
                            let frame = encode_viewport_frame(&snap);
                            let _ = ticker_tx.send(frame);
                        }
                    }
                }
            }
        });

        Ok(Self {
            listen_addr,
            ca_cert_path,
            ca,
            storage,
            rules,
            ai_traces,
            replay_map,
            redactor: Redactor::new(),
            strip_alt_svc,
            viewport_query,
            query_seq,
            frame_tx,
            ticker_shutdown_tx,
            ticker_task: Some(ticker_task),
            proxy: Some(proxy),
            mcp_server,
            mcp_http,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn ca_cert_path(&self) -> &PathBuf {
        &self.ca_cert_path
    }

    pub fn ca(&self) -> &Arc<CertificateAuthority> {
        &self.ca
    }

    pub fn storage(&self) -> &Arc<StorageEngine> {
        &self.storage
    }

    pub fn rules(&self) -> &Arc<RuleEngine> {
        &self.rules
    }

    pub fn list_rules(&self) -> RuleSetConfig {
        self.rules.get_config()
    }

    pub fn strip_alt_svc(&self) -> bool {
        self.strip_alt_svc.load(Ordering::Acquire)
    }

    pub fn set_strip_alt_svc(&self, enabled: bool) {
        self.strip_alt_svc.store(enabled, Ordering::Release);
    }

    pub fn set_rule_tool_enabled(&self, tool: RuleToolKind, enabled: bool) -> Result<(), OchError> {
        self.rules.set_tool_enabled(tool, enabled)
    }

    pub fn reorder_rules(
        &self,
        tool: RuleToolKind,
        ordered_ids: &[String],
    ) -> Result<(), OchError> {
        self.rules.reorder_rules(tool, ordered_ids)
    }

    pub fn update_ssl_proxying(
        &self,
        ssl: SslProxyingConfig,
    ) -> Result<SslProxyingConfig, OchError> {
        self.rules.update_ssl_proxying(ssl)
    }

    pub fn quick_toggle_ssl_host(
        &self,
        host: &str,
        port: Option<u16>,
        enable: bool,
    ) -> Result<SslProxyingConfig, OchError> {
        self.rules.quick_toggle_ssl_host(host, port, enable)
    }

    pub fn test_rule_url_match(
        &self,
        method: &str,
        url: &str,
        headers: &[och_core::HeaderPair],
    ) -> Result<RuleTestResult, OchError> {
        self.rules.test_url_match(method, url, headers)
    }

    pub fn is_recording(&self) -> bool {
        self.storage.is_recording()
    }

    pub fn set_recording(&self, enabled: bool) -> bool {
        self.storage.set_recording(enabled)
    }

    pub fn upsert_rule(&self, entry: RuleEntry) -> Result<String, OchError> {
        self.rules.upsert_rule(entry)
    }

    pub fn delete_rule(&self, rule_id: &str) -> Result<bool, OchError> {
        self.rules.delete_rule(rule_id)
    }

    pub fn import_charles_xml(&self, xml: &str) -> Result<CharlesImportReport, OchError> {
        self.rules.import_charles_xml_merge(xml)
    }

    pub fn ai_traces(&self) -> &Arc<AiTraceStore> {
        &self.ai_traces
    }

    pub fn list_ai_traces(&self, filter: &AiTraceFilter) -> Vec<AiTraceRecord> {
        self.ai_traces.list(filter)
    }

    pub fn get_ai_trace(&self, flow_id: FlowId) -> Option<AiTraceRecord> {
        self.ai_traces.get(flow_id)
    }

    pub fn ai_session_summary(&self) -> AiSessionSummary {
        self.ai_traces.summarize()
    }

    pub fn diff_ai_prompts(&self, a: FlowId, b: FlowId) -> Result<PromptDiffReport, OchError> {
        let pa = self
            .ai_traces
            .get(a)
            .and_then(|r| r.prompt)
            .ok_or_else(|| OchError::invalid_input(format!("AI prompt missing for flow {a}")))?;
        let pb = self
            .ai_traces
            .get(b)
            .and_then(|r| r.prompt)
            .ok_or_else(|| OchError::invalid_input(format!("AI prompt missing for flow {b}")))?;
        Ok(diff_prompts(&pa, &pb))
    }

    /// Unified range-read helper transparently serving inline L2 (`<= 4 KiB`) and L3 `.zst` blobs.
    pub async fn read_blob_slice(
        &self,
        flow_id: FlowId,
        part: BodyPart,
        offset: u64,
        limit: usize,
    ) -> Result<Bytes, OchError> {
        let mut detail = self.storage.get_flow_detail(flow_id).await?;
        if detail.is_none() {
            let _ = self.storage.flush().await;
            detail = self.storage.get_flow_detail(flow_id).await?;
        }
        let Some(detail) = detail else {
            return Err(OchError::storage(format!("flow {flow_id} not found")));
        };
        let handle = match part {
            BodyPart::Request => detail.request_body,
            BodyPart::Response => detail.response_body,
        };
        let Some(handle) = handle else {
            return Ok(Bytes::new());
        };
        self.storage.l3().read_slice(&handle, offset, limit)
    }

    /// Replays a captured flow through the live proxy listener with optional field overrides.
    pub async fn replay_flow(&self, params: ReplayFlowParams) -> Result<FlowSummary, OchError> {
        execute_replay_flow(
            self.listen_addr,
            &self.ca,
            &self.storage,
            &self.replay_map,
            params,
        )
        .await
    }

    /// Clears L1 hot ring buffer and AI trace cache (optionally clearing dynamic pinned hosts).
    pub fn clear_session(&self, clear_pinned: bool) -> usize {
        let cleared = self.storage.l1().clear();
        self.ai_traces.clear();
        if clear_pinned {
            self.rules.pinning().clear();
        }
        self.broadcast_current_frame();
        cleared
    }

    /// Clears L1, L2 SQLite index/FTS5, AI traces, and optionally pinned hosts, broadcasting an empty viewport frame.
    pub async fn clear_session_full(&self, clear_pinned: bool) -> Result<usize, OchError> {
        let cleared = self.clear_session(clear_pinned);
        self.storage.l2().clear_all().await?;
        self.broadcast_current_frame();
        Ok(cleared)
    }

    pub fn redactor(&self) -> Redactor {
        self.redactor
    }

    pub fn mcp_server(&self) -> OpenCharlesMcpServer {
        self.mcp_server.clone()
    }

    pub fn mcp_http_addr(&self) -> Option<SocketAddr> {
        self.mcp_http.as_ref().map(McpHttpHandle::listen_addr)
    }

    pub async fn start_mcp_http(
        &mut self,
        bind_addr: SocketAddr,
        discovery_path: Option<PathBuf>,
    ) -> Result<SocketAddr, OchError> {
        if let Some(old) = self.mcp_http.take() {
            old.shutdown().await;
        }
        let handle =
            start_streamable_http(self.mcp_server.clone(), bind_addr, discovery_path).await?;
        let addr = handle.listen_addr();
        self.mcp_http = Some(handle);
        Ok(addr)
    }

    pub async fn stop_mcp_http(&mut self) {
        if let Some(handle) = self.mcp_http.take() {
            handle.shutdown().await;
        }
    }

    pub fn current_viewport_frame(&self) -> Bytes {
        let query = self.viewport_query.read().clone();
        let snap = self.storage.query_viewport_sync(&query);
        encode_viewport_frame(&snap)
    }

    pub fn broadcast_current_frame(&self) {
        if self.frame_tx.receiver_count() > 0 {
            let _ = self.frame_tx.send(self.current_viewport_frame());
        }
    }

    pub fn set_viewport_query(&self, query: ViewportQuery) {
        *self.viewport_query.write() = query.clone();
        self.query_seq.fetch_add(1, Ordering::Release);
        if self.frame_tx.receiver_count() > 0 {
            let snap = self.storage.query_viewport_sync(&query);
            let _ = self.frame_tx.send(encode_viewport_frame(&snap));
        }
    }

    pub fn subscribe_viewport_frames(&self) -> broadcast::Receiver<Bytes> {
        self.frame_tx.subscribe()
    }

    /// Stops MCP HTTP, proxy listener, 30 Hz viewport ticker, and flushes/checkpoints SQLite WAL.
    pub async fn shutdown(mut self) -> Result<(), OchError> {
        if let Some(mcp) = self.mcp_http.take() {
            mcp.shutdown().await;
        }
        let _ = self.ticker_shutdown_tx.send(true);
        if let Some(proxy) = self.proxy.take() {
            proxy.shutdown().await;
        }
        if let Some(ticker) = self.ticker_task.take() {
            let _ = ticker.await;
        }
        self.storage.shutdown().await
    }
}

async fn execute_replay_flow(
    proxy_addr: SocketAddr,
    ca: &CertificateAuthority,
    storage: &StorageEngine,
    replay_map: &parking_lot::Mutex<HashMap<String, FlowId>>,
    params: ReplayFlowParams,
) -> Result<FlowSummary, OchError> {
    let orig_id = FlowId(params.flow_id);
    let mut detail = storage.get_flow_detail(orig_id).await?;
    if detail.is_none() {
        let _ = storage.flush().await;
        detail = storage.get_flow_detail(orig_id).await?;
    }
    let Some(detail) = detail else {
        return Err(OchError::invalid_input(format!(
            "cannot replay missing flow {orig_id}"
        )));
    };

    let method_str = params.method.unwrap_or_else(|| detail.summary.method.clone());
    let method = Method::from_bytes(method_str.as_bytes())
        .map_err(|e| OchError::invalid_input(format!("invalid replay method '{method_str}': {e}")))?;
    let path = params.path.unwrap_or_else(|| detail.summary.path.clone());
    let is_https = detail.summary.scheme.eq_ignore_ascii_case("https");
    let host = detail.summary.host.clone();
    let port = detail.summary.port;
    let default_port = if is_https { 443 } else { 80 };
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let body_bytes = if let Some(body_str) = params.body {
        Bytes::from(body_str)
    } else if let Some(ref req_handle) = detail.request_body {
        storage
            .l3()
            .read_slice(req_handle, 0, req_handle.raw_size.min(4 * 1024 * 1024) as usize)?
    } else {
        Bytes::new()
    };

    let nonce = format!(
        "och-rpl-{}-{}",
        now_epoch_ms(),
        REPLAY_NONCE_SEQ.fetch_add(1, Ordering::Relaxed)
    );

    let req_uri = if is_https {
        path.parse::<Uri>()
            .map_err(|e| OchError::invalid_input(format!("invalid replay path '{path}': {e}")))?
    } else {
        format!("http://{authority}{path}")
            .parse::<Uri>()
            .map_err(|e| OchError::invalid_input(format!("invalid replay URI: {e}")))?
    };

    let mut builder = Request::builder().method(method).uri(req_uri);
    let mut headers_out = detail.request_headers.clone();
    headers_out.retain(|h| {
        !matches!(
            h.name.to_ascii_lowercase().as_str(),
            "host" | "content-length" | "connection" | "transfer-encoding" | "proxy-connection"
        )
    });
    for ov in params.override_headers {
        headers_out.retain(|h| !h.name.eq_ignore_ascii_case(&ov.name));
        headers_out.push(ov.into());
    }
    if let Ok(hv) = HeaderValue::from_str(&authority) {
        builder = builder.header(HOST, hv);
    }
    for h in &headers_out {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&h.value),
        ) {
            builder = builder.header(name, val);
        }
    }
    if !body_bytes.is_empty() {
        builder = builder.header(CONTENT_LENGTH, body_bytes.len());
    }
    builder = builder.header(REPLAY_NONCE_HEADER, &nonce);

    let req = builder
        .body(Full::new(body_bytes))
        .map_err(|e| OchError::proxy(format!("failed to build replay request: {e}")))?;

    let mut tcp = TcpStream::connect(proxy_addr).await?;
    let _ = tcp.set_nodelay(true);

    if is_https {
        let connect_req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        tcp.write_all(connect_req.as_bytes()).await?;
        let mut resp_buf = [0u8; 64];
        let n = tcp.read(&mut resp_buf).await?;
        if !String::from_utf8_lossy(&resp_buf[..n]).starts_with("HTTP/1.1 200") {
            return Err(OchError::proxy("replay CONNECT tunnel rejected"));
        }
        let mut roots = RootCertStore::empty();
        roots
            .add(ca.ca_cert_der().clone())
            .map_err(|e| OchError::cert(format!("failed to trust local CA for replay: {e}")))?;
        let mut tls_cfg =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| OchError::tls(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| OchError::tls(format!("invalid replay SNI '{host}': {e}")))?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| OchError::tls(format!("replay TLS connect failed: {e}")))?;

        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| OchError::proxy(format!("replay H1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| OchError::proxy(format!("replay HTTPS request failed: {e}")))?;
        let _ = res.into_body().collect().await;
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| OchError::proxy(format!("replay HTTP handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| OchError::proxy(format!("replay HTTP request failed: {e}")))?;
        let _ = res.into_body().collect().await;
    }

    let new_flow_id = replay_map.lock().remove(&nonce).ok_or_else(|| {
        OchError::proxy("replay completed but correlation nonce was not recorded by proxy")
    })?;

    for _ in 0..100 {
        if let Some(summary) = storage.l1().get(new_flow_id)
            && matches!(
                summary.state,
                FlowState::Completed | FlowState::Failed | FlowState::Tunneled
            )
        {
            let _ = storage.flush().await;
            return Ok(summary);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = storage.flush().await;
    storage
        .l1()
        .get(new_flow_id)
        .ok_or_else(|| OchError::storage(format!("replayed flow {new_flow_id} missing from L1")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use och_core::{FlowId, FlowState, FlowSummary, HostTreeNode, ViewportSnapshot};

    #[test]
    fn viewport_binary_frame_roundtrip() {
        let snapshot = ViewportSnapshot {
            revision: 42,
            total_flows: 100,
            matched_flows: 2,
            other_hosts_count: 98,
            offset: 0,
            host_tree: vec![HostTreeNode {
                host: "api.openai.com".to_string(),
                scheme: "https".to_string(),
                port: 443,
                flow_count: 2,
                total_bytes: 4096,
                error_count: 1,
                focused: true,
            }],
            rows: vec![
                FlowSummary {
                    id: FlowId(10),
                    state: FlowState::Completed,
                    scheme: "https".to_string(),
                    method: "POST".to_string(),
                    host: "api.openai.com".to_string(),
                    port: 443,
                    path: "/v1/chat/completions".to_string(),
                    status: Some(200),
                    content_type: Some("text/event-stream".to_string()),
                    req_bytes: 512,
                    res_bytes: 2048,
                    started_at_ms: 1_700_000_000_010,
                    duration_ms: 123.45,
                    mitm: true,
                    error: None,
                },
                FlowSummary {
                    id: FlowId(11),
                    state: FlowState::Failed,
                    scheme: "https".to_string(),
                    method: "GET".to_string(),
                    host: "api.openai.com".to_string(),
                    port: 443,
                    path: "/v1/models".to_string(),
                    status: None,
                    content_type: None,
                    req_bytes: 0,
                    res_bytes: 0,
                    started_at_ms: 1_700_000_000_011,
                    duration_ms: 1.25,
                    mitm: false,
                    error: Some("reset by peer".to_string()),
                },
            ],
        };

        let encoded = encode_viewport_frame(&snapshot);
        assert!(encoded.starts_with(b"OCHV"));
        assert_eq!(encoded.len(), 52 + (4 + 14 + 4 + 5 + 2 + 8 + 8 + 8 + 1) + (8 + 1 + 1 + 2 + 2 + 4 + 5 + 4 + 4 + 4 + 14 + 4 + 20 + 1 + 4 + 17 + 8 + 8 + 8 + 8 + 1) + (8 + 1 + 1 + 2 + 2 + 4 + 5 + 4 + 3 + 4 + 14 + 4 + 10 + 1 + 8 + 8 + 8 + 8 + 1 + 4 + 13));
        let decoded = decode_viewport_frame(&encoded).expect("decode viewport frame");
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn parse_curl_handles_quotes_headers_data_and_basic_auth() {
        let cmd = "curl -X POST \\\n  -H 'Content-Type: application/json' \\\n  -u alice:secret \\\n  --data-raw '{\"hello\":\"world\"}' \\\n  'https://api.example.com/v1/messages'";
        let draft = parse_curl_to_draft(cmd).expect("parse curl");
        assert_eq!(draft.method, "POST");
        assert_eq!(draft.url, "https://api.example.com/v1/messages");
        assert_eq!(draft.body_text, r#"{"hello":"world"}"#);
        assert!(draft.headers.iter().any(|h| h.name == "Content-Type" && h.value == "application/json"));
        assert!(draft.headers.iter().any(|h| h.name == "Authorization" && h.value.starts_with("Basic ")));
    }

    #[tokio::test]
    async fn proxy_serves_ca_pem_on_chls_pro_ssl_and_dry_run_proxy_is_safe() {
        let dir = tempfile::tempdir().unwrap();
        let host = OpenCharlesHost::start(HostConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir.path().to_path_buf(),
            ..HostConfig::default()
        })
        .await
        .unwrap();

        let mut tcp = TcpStream::connect(host.listen_addr()).await.unwrap();
        tcp.write_all(b"GET http://chls.pro/ssl HTTP/1.1\r\nHost: chls.pro\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        tcp.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "unexpected response: {text}");
        assert!(text.contains("BEGIN CERTIFICATE"));

        let mut mgr = DesktopProxyCaptureManager::new(
            ProxyCaptureMode::DryRun,
            host.listen_addr(),
            dir.path().to_path_buf(),
        );
        let st_on = mgr.set_enabled(true).unwrap();
        assert!(st_on.enabled);
        assert_eq!(st_on.mode, ProxyCaptureMode::DryRun);
        mgr.shutdown();
        assert!(!mgr.status().enabled);

        host.shutdown().await.unwrap();
    }
}
