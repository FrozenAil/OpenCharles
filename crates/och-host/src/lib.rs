pub mod control_api;
pub mod desktop_ops;
pub mod frame;

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use och_ai::{
    AiSessionSummary, AiTraceFilter, AiTraceRecord, AiTraceStore, PromptDiffReport, diff_prompts,
};
use och_capture::ProcessResolver;
use och_cert::CertificateAuthority;
use och_core::{BodyPart, FlowId, FlowState, FlowSummary, OchError, ViewportQuery, now_epoch_ms};
use och_mcp::{
    ManageBreakpointsBridgeParams, McpHostBridge, McpHttpHandle, OpenCharlesMcpServer,
    ReplayFlowParams, start_streamable_http,
};
use och_proto::{
    GrpcFrameDecoder, ProtoService, ReflectionRpcReply, ReflectionTransport,
    ServerReflectionRequest, ServerReflectionResponse, StreamFrameStore, encode_grpc_frame,
};
use och_proxy::{
    BreakpointQueue, ProxyConfig, ProxyExtensions, ProxyHandle, ProxyServer, REPLAY_NONCE_HEADER,
    ReverseProxyManager, RuleBasedTrafficInterceptor, UpstreamProxyConfig,
};
use och_redact::Redactor;
use och_rules::{
    CharlesImportReport, LocationPattern, RuleEngine, RuleEntry, RuleSetConfig, RuleTestResult,
    RuleToolKind, SslProxyingConfig,
};
use och_script::ScriptPool;
use och_storage::{StorageConfig, StorageEngine};
use och_tls::{RustlsUpstreamProvider, UpstreamTlsProvider};
use parking_lot::RwLock;
use prost::Message as _;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

pub use control_api::{
    ControlApiHandle, ControlApiState, DaemonDiscovery, RemoteDaemonClient, generate_control_token,
    probe_existing_daemon, start_control_api,
};
pub use desktop_ops::{
    BlobWindow, CaTrustInfo, CasBlobWindow, ComposeDraft, ComposeHeader, ConnectEndStreamInfo,
    DesktopProxyCaptureManager, GrpcFlowInspection, GrpcMessageFrameInfo, LanPairingInfo,
    McpClientSnippets, ProxyCaptureMode, RepeatAdvancedParams, RepeatSummary,
    SessionExportFormat, SessionExportParams, SessionExportReport, SessionExportScope,
    SessionImportReport, SystemProxyStatus, parse_curl_to_draft, process_rss_bytes_current,
};
pub use frame::{OCHV_HEADER_FLAG_EXT_V1_1, decode_viewport_frame, encode_viewport_frame};
pub use och_proto::{
    DecodedStatusDetail, FormField, FormUrlEncodedPayload, GraphQlOperation, GraphQlPayload,
    GrpcStatusSummary, MessagePackPayload, MultipartFormPayload, MultipartPartInfo,
    ProtoWorkspaceConfig, StreamFrameRecord, StreamSummary, StructuredBodyInspection,
    StructuredBodyKind, inspect_body_bytes,
};
pub use och_proxy::{
    BreakpointBodyMode, BreakpointEdit, BreakpointPhase, BreakpointResolution,
    PendingBreakpointInfo, ReverseProxyStatus,
};
pub use och_script::{OCH_SCRIPT_DTS, ScriptLogEntry};
pub use och_plugin::{
    PluginCapabilities, PluginDecodeOutput, PluginFlowMeta, PluginInspectReport, PluginManifest,
    PluginService, wasm_runtime_compiled,
};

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
    pub enable_control_api: bool,
    pub control_api_addr: Option<SocketAddr>,
    pub write_daemon_json: bool,
    pub upstream_proxy: Option<String>,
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
            enable_control_api: false,
            control_api_addr: None,
            write_daemon_json: false,
            upstream_proxy: None,
            storage: StorageConfig::default(),
        }
    }
}

struct H2ReflectionTransport {
    upstream: Arc<RustlsUpstreamProvider>,
}

#[async_trait]
impl ReflectionTransport for H2ReflectionTransport {
    async fn call_reflection(
        &self,
        authority: &str,
        reflection_path: &str,
        requests: Vec<ServerReflectionRequest>,
        timeout: Duration,
    ) -> Result<ReflectionRpcReply, OchError> {
        let (host, port) = split_host_port(authority, 443);
        let fut = async {
            let tcp = TcpStream::connect((host.as_str(), port)).await?;
            let _ = tcp.set_nodelay(true);
            let conn = self.upstream.connect(tcp, &host, &[b"h2".to_vec()]).await?;
            if conn.negotiated_alpn.as_deref() != Some(b"h2") {
                return Err(OchError::protocol("upstream did not negotiate HTTP/2 for reflection"));
            }
            let (mut sender, h2_conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(conn.stream))
                    .await
                    .map_err(|e| OchError::protocol(format!("reflection H2 handshake failed: {e}")))?;
            tokio::spawn(async move {
                let _ = h2_conn.await;
            });

            let mut body_bytes = Vec::new();
            for r in requests {
                body_bytes.extend_from_slice(&encode_grpc_frame(&r.encode_to_vec(), 0));
            }
            let uri = format!("https://{authority}{reflection_path}")
                .parse::<Uri>()
                .map_err(|e| OchError::invalid_input(format!("invalid reflection URI: {e}")))?;
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(CONTENT_TYPE, "application/grpc")
                .header("te", "trailers")
                .body(Full::new(Bytes::from(body_bytes)))
                .map_err(|e| OchError::protocol(format!("reflection request build failed: {e}")))?;

            let res = sender
                .send_request(req)
                .await
                .map_err(|e| OchError::protocol(format!("reflection send failed: {e}")))?;
            let header_status = res
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<i32>().ok());
            let collected = res
                .into_body()
                .collect()
                .await
                .map_err(|e| OchError::protocol(format!("reflection body read failed: {e}")))?;
            let trailer_status = collected
                .trailers()
                .and_then(|t| t.get("grpc-status"))
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<i32>().ok());
            let grpc_status = trailer_status.or(header_status).unwrap_or(0);
            let mut splitter = GrpcFrameDecoder::new(None);
            let frames = splitter.push(&collected.to_bytes())?;
            let mut responses = Vec::new();
            for f in frames {
                if let Ok(decoded) = ServerReflectionResponse::decode(f.payload.as_ref()) {
                    responses.push(decoded);
                }
            }
            Ok(ReflectionRpcReply {
                grpc_status,
                responses,
            })
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| OchError::protocol("gRPC reflection timed out"))?
    }
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let p = after
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (ipv6.to_string(), p);
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_string(), port);
    }
    (trimmed.to_string(), default_port)
}

struct HostBridgeImpl {
    listen_addr: Arc<RwLock<SocketAddr>>,
    allow_lan: Arc<AtomicBool>,
    ca_cert_path: PathBuf,
    ca: Arc<CertificateAuthority>,
    storage: Arc<StorageEngine>,
    rules: Arc<RuleEngine>,
    ai_traces: Arc<AiTraceStore>,
    breakpoints: Arc<BreakpointQueue>,
    frame_store: Arc<StreamFrameStore>,
    replay_map: Arc<parking_lot::Mutex<HashMap<String, FlowId>>>,
}

#[async_trait]
impl McpHostBridge for HostBridgeImpl {
    fn proxy_listen_addr(&self) -> Option<SocketAddr> {
        Some(*self.listen_addr.read())
    }

    fn ca_cert_path(&self) -> Option<PathBuf> {
        Some(self.ca_cert_path.clone())
    }

    fn allow_lan(&self) -> bool {
        self.allow_lan.load(Ordering::Acquire)
    }

    fn pending_breakpoint_count(&self) -> usize {
        self.breakpoints.pending_count()
    }

    async fn replay_flow(&self, req: ReplayFlowParams) -> Result<FlowSummary, OchError> {
        let addr = *self.listen_addr.read();
        execute_replay_flow(
            addr,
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
        self.frame_store.clear();
        if clear_pinned {
            self.rules.pinning().clear();
        }
        Ok(cleared)
    }

    async fn manage_breakpoints(&self, req: ManageBreakpointsBridgeParams) -> Result<Value, OchError> {
        match req.action.trim().to_ascii_lowercase().as_str() {
            "list_pending" => Ok(json!({
                "pending": self.breakpoints.list_pending(),
                "overflow_bypassed": self.breakpoints.overflow_bypassed_count(),
                "timed_out": self.breakpoints.timed_out_count(),
            })),
            "abort_all" => {
                let count = self.breakpoints.abort_all();
                Ok(json!({ "ok": true, "aborted_count": count }))
            }
            "abort" => {
                let hit_id = req
                    .hit_id
                    .ok_or_else(|| OchError::invalid_input("missing hit_id for abort"))?;
                let ok = self.breakpoints.resolve(hit_id, BreakpointResolution::Abort);
                Ok(json!({ "ok": ok, "hit_id": hit_id }))
            }
            "execute" => {
                let hit_id = req
                    .hit_id
                    .ok_or_else(|| OchError::invalid_input("missing hit_id for execute"))?;
                let edit = BreakpointEdit {
                    method: req.method,
                    scheme: req.scheme,
                    host: req.host,
                    port: req.port,
                    path: req.path,
                    query: req.query,
                    status: req.status,
                    replace_headers: None,
                    patch_headers: req
                        .patch_headers
                        .map(|list| list.into_iter().map(Into::into).collect()),
                    remove_headers: req.remove_headers,
                    body_text: req.body,
                    body_b64: req.body_base64,
                };
                let ok = self
                    .breakpoints
                    .resolve(hit_id, BreakpointResolution::Execute(Box::new(edit)));
                Ok(json!({ "ok": ok, "hit_id": hit_id }))
            }
            other => Err(OchError::invalid_input(format!(
                "invalid manage_breakpoints action '{other}'"
            ))),
        }
    }
}

/// Unified headless business host composing CA, TLS, three-tier storage, lock-free rules,
/// Breakpoints, Throttle, gRPC/ConnectRPC/WS `och-proto`, QuickJS `och-script`,
/// PID attribution, AI Inspector, MITM proxy, deterministic redaction gate, 14-tool MCP server,
/// loopback Bearer Control API, and 30 Hz `OCHV v1.1` viewport frames.
pub struct OpenCharlesHost {
    data_dir: PathBuf,
    listen_addr_shared: Arc<RwLock<SocketAddr>>,
    mcp_addr_shared: Arc<RwLock<Option<SocketAddr>>>,
    allow_lan: Arc<AtomicBool>,
    upstream_proxy_shared: Arc<RwLock<Option<UpstreamProxyConfig>>>,
    ca_cert_path: PathBuf,
    ca: Arc<CertificateAuthority>,
    upstream: Arc<RustlsUpstreamProvider>,
    storage: Arc<StorageEngine>,
    rules: Arc<RuleEngine>,
    ai_traces: Arc<AiTraceStore>,
    breakpoints: Arc<BreakpointQueue>,
    proto: Arc<ProtoService>,
    frame_store: Arc<StreamFrameStore>,
    scripts: Arc<ScriptPool>,
    plugins: Arc<PluginService>,
    process_resolver: Arc<ProcessResolver>,
    interceptor: Arc<RuleBasedTrafficInterceptor>,
    replay_map: Arc<parking_lot::Mutex<HashMap<String, FlowId>>>,
    redactor: Redactor,
    strip_alt_svc: Arc<AtomicBool>,
    viewport_query: Arc<RwLock<ViewportQuery>>,
    query_seq: Arc<AtomicU64>,
    frame_tx: broadcast::Sender<Bytes>,
    ticker_shutdown_tx: watch::Sender<bool>,
    ticker_task: Option<JoinHandle<()>>,
    rule_sync_task: Option<JoinHandle<()>>,
    reverse_proxies: Arc<ReverseProxyManager>,
    proxy: Option<ProxyHandle>,
    mcp_server: OpenCharlesMcpServer,
    mcp_http: Option<McpHttpHandle>,
    control_api: Option<ControlApiHandle>,
    enable_ai_inspector: bool,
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

        let breakpoints = Arc::new(BreakpointQueue::new());
        breakpoints.set_storage(storage.clone());
        let scripts = Arc::new(ScriptPool::new());
        let plugins = Arc::new(PluginService::open(&config.data_dir)?);
        let proto = Arc::new(ProtoService::new(Some(&config.data_dir)));
        proto.set_reflection_transport(Arc::new(H2ReflectionTransport {
            upstream: Arc::clone(&upstream),
        }));
        let frame_store = Arc::new(StreamFrameStore::open(&config.data_dir)?);
        let process_resolver = Arc::new(ProcessResolver::new());

        let interceptor = Arc::new(
            RuleBasedTrafficInterceptor::new_shared(
                Arc::clone(&rules),
                Arc::clone(&strip_alt_svc),
            )
            .with_scripts(Arc::clone(&scripts))
            .with_breakpoints(Arc::clone(&breakpoints))
            .with_storage(storage.clone()),
        );

        let initial_upstream_proxy = if let Some(ref raw) = config.upstream_proxy {
            UpstreamProxyConfig::parse(raw)?
        } else {
            load_persisted_upstream_proxy(&config.data_dir)
        };
        let upstream_proxy_shared = Arc::new(RwLock::new(initial_upstream_proxy));

        let proxy = ProxyServer::bind_with_phase2_extensions(
            ProxyConfig {
                listen_addr: config.listen_addr,
                strip_alt_svc: config.strip_alt_svc,
                ..ProxyConfig::default()
            },
            Arc::clone(&ca),
            upstream.clone(),
            interceptor.clone(),
            storage.clone(),
            config.enable_ai_inspector.then(|| Arc::clone(&ai_traces)),
            Arc::clone(&replay_map),
            ProxyExtensions {
                process_resolver: Some(Arc::clone(&process_resolver)),
                proto_service: Some(Arc::clone(&proto)),
                frame_store: Some(Arc::clone(&frame_store)),
                upstream_proxy_handle: Some(Arc::clone(&upstream_proxy_shared)),
            },
        )
        .await?;
        let listen_addr = proxy.listen_addr();
        let allow_lan = Arc::new(AtomicBool::new(!listen_addr.ip().is_loopback()));
        let listen_addr_shared = Arc::new(RwLock::new(listen_addr));

        let reverse_proxies = Arc::new(ReverseProxyManager::new(proxy.shared_context().clone()));
        {
            let cfg_snap = rules.get_config();
            let _ = reverse_proxies
                .sync_rules(
                    cfg_snap.reverse_proxies_enabled,
                    &cfg_snap.reverse_proxies,
                    allow_lan.load(Ordering::Acquire),
                )
                .await;
        }

        let bridge = Arc::new(HostBridgeImpl {
            listen_addr: Arc::clone(&listen_addr_shared),
            allow_lan: Arc::clone(&allow_lan),
            ca_cert_path: ca_cert_path.clone(),
            ca: Arc::clone(&ca),
            storage: Arc::clone(&storage),
            rules: Arc::clone(&rules),
            ai_traces: Arc::clone(&ai_traces),
            breakpoints: Arc::clone(&breakpoints),
            frame_store: Arc::clone(&frame_store),
            replay_map: Arc::clone(&replay_map),
        });
        let mcp_server = OpenCharlesMcpServer::new(
            Arc::clone(&storage),
            Arc::clone(&rules),
            Arc::clone(&ai_traces),
            bridge,
        )
        .with_proto(Arc::clone(&proto), Some(Arc::clone(&frame_store)));

        let mcp_http = if let Some(mcp_addr) = config.mcp_http_addr {
            Some(
                start_streamable_http(mcp_server.clone(), mcp_addr, config.mcp_discovery_path)
                    .await?,
            )
        } else {
            None
        };
        let mcp_addr_shared = Arc::new(RwLock::new(mcp_http.as_ref().map(McpHttpHandle::listen_addr)));

        let viewport_query = Arc::new(RwLock::new(ViewportQuery::default()));
        let query_seq = Arc::new(AtomicU64::new(0));
        let (frame_tx, _rx) = broadcast::channel::<Bytes>(16);
        let (ticker_shutdown_tx, mut ticker_shutdown_rx) = watch::channel(false);

        let mut rule_rev_rx = rules.subscribe_revisions();
        let mut rule_sync_shutdown_rx = ticker_shutdown_tx.subscribe();
        let sync_rules_ref = Arc::clone(&rules);
        let sync_rp_ref = Arc::clone(&reverse_proxies);
        let sync_lan_ref = Arc::clone(&allow_lan);
        let rule_sync_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = rule_sync_shutdown_rx.changed() => {
                        if *rule_sync_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    changed = rule_rev_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let cfg_snap = sync_rules_ref.get_config();
                        let _ = sync_rp_ref
                            .sync_rules(
                                cfg_snap.reverse_proxies_enabled,
                                &cfg_snap.reverse_proxies,
                                sync_lan_ref.load(Ordering::Acquire),
                            )
                            .await;
                    }
                }
            }
        });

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

        let control_api = if config.enable_control_api {
            let bind_addr = config
                .control_api_addr
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
            let c_storage = Arc::clone(&storage);
            let c_query = Arc::clone(&viewport_query);
            let state = ControlApiState {
                auth_token: generate_control_token(),
                data_dir: config.data_dir.clone(),
                proxy_addr: Arc::clone(&listen_addr_shared),
                mcp_addr: Arc::clone(&mcp_addr_shared),
                allow_lan: Arc::clone(&allow_lan),
                upstream_proxy: Arc::clone(&upstream_proxy_shared),
                ca: Arc::clone(&ca),
                ca_cert_path: ca_cert_path.clone(),
                ai_traces: Arc::clone(&ai_traces),
                strip_alt_svc: Arc::clone(&strip_alt_svc),
                replay_map: Arc::clone(&replay_map),
                viewport_query: Arc::clone(&viewport_query),
                query_seq: Arc::clone(&query_seq),
                storage: Arc::clone(&storage),
                rules: Arc::clone(&rules),
                breakpoints: Arc::clone(&breakpoints),
                proto: Arc::clone(&proto),
                frame_store: Arc::clone(&frame_store),
                scripts: Arc::clone(&scripts),
                reverse_proxies: Arc::clone(&reverse_proxies),
                frame_tx: frame_tx.clone(),
                current_frame: Arc::new(move || {
                    let q = c_query.read().clone();
                    encode_viewport_frame(&c_storage.query_viewport_sync(&q))
                }),
            };
            let disc_dir = config.write_daemon_json.then_some(config.data_dir.as_path());
            Some(start_control_api(bind_addr, state, disc_dir).await?)
        } else {
            None
        };

        Ok(Self {
            data_dir: config.data_dir,
            listen_addr_shared,
            mcp_addr_shared,
            allow_lan,
            upstream_proxy_shared,
            ca_cert_path,
            ca,
            upstream,
            storage,
            rules,
            ai_traces,
            breakpoints,
            proto,
            frame_store,
            scripts,
            plugins,
            process_resolver,
            interceptor,
            replay_map,
            redactor: Redactor::new(),
            strip_alt_svc,
            viewport_query,
            query_seq,
            frame_tx,
            ticker_shutdown_tx,
            ticker_task: Some(ticker_task),
            rule_sync_task: Some(rule_sync_task),
            reverse_proxies,
            proxy: Some(proxy),
            mcp_server,
            mcp_http,
            control_api,
            enable_ai_inspector: config.enable_ai_inspector,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        *self.listen_addr_shared.read()
    }

    pub fn allow_lan(&self) -> bool {
        self.allow_lan.load(Ordering::Acquire)
    }

    pub fn upstream_proxy_url(&self) -> Option<String> {
        self.upstream_proxy_shared
            .read()
            .as_ref()
            .map(UpstreamProxyConfig::raw_url)
    }

    pub fn upstream_proxy_redacted(&self) -> Option<String> {
        self.upstream_proxy_shared
            .read()
            .as_ref()
            .map(UpstreamProxyConfig::display_redacted)
    }

    pub async fn sync_reverse_proxies(&self) -> Result<Vec<ReverseProxyStatus>, OchError> {
        let cfg = self.rules.get_config();
        self.reverse_proxies
            .sync_rules(cfg.reverse_proxies_enabled, &cfg.reverse_proxies, self.allow_lan())
            .await
    }

    pub fn reverse_proxy_statuses(&self) -> Vec<ReverseProxyStatus> {
        self.reverse_proxies.list_status()
    }

    pub fn set_upstream_proxy(&self, raw_url: Option<&str>) -> Result<Option<String>, OchError> {
        let parsed = match raw_url {
            Some(s) => UpstreamProxyConfig::parse(s)?,
            None => None,
        };
        if let Some(ref cfg) = parsed
            && cfg.matches_listener(self.listen_addr())
        {
            return Err(OchError::invalid_input(
                "upstream proxy cannot point to OpenCharles' own listen address",
            ));
        }
        let persisted = parsed.as_ref().map(UpstreamProxyConfig::raw_url);
        persist_upstream_proxy(&self.data_dir, persisted.as_deref())?;
        *self.upstream_proxy_shared.write() = parsed;
        Ok(persisted)
    }

    pub fn breakpoints(&self) -> &Arc<BreakpointQueue> {
        &self.breakpoints
    }

    pub fn proto(&self) -> &Arc<ProtoService> {
        &self.proto
    }

    pub fn frame_store(&self) -> &Arc<StreamFrameStore> {
        &self.frame_store
    }

    pub fn scripts(&self) -> &Arc<ScriptPool> {
        &self.scripts
    }

    pub fn plugins(&self) -> &Arc<PluginService> {
        &self.plugins
    }

    pub fn process_resolver(&self) -> &Arc<ProcessResolver> {
        &self.process_resolver
    }

    pub fn control_addr(&self) -> Option<SocketAddr> {
        self.control_api.as_ref().map(ControlApiHandle::listen_addr)
    }

    pub fn control_auth_token(&self) -> Option<&str> {
        self.control_api.as_ref().map(ControlApiHandle::auth_token)
    }

    pub fn daemon_json_path(&self) -> Option<&std::path::Path> {
        self.control_api
            .as_ref()
            .and_then(ControlApiHandle::daemon_json_path)
    }

    /// Smoothly rebinds the proxy listener between `127.0.0.1:<port>` and `0.0.0.0:<port>`
    /// without resetting session storage, rules, CA, or frames.
    pub async fn set_lan_access(&mut self, allow_lan: bool) -> Result<SocketAddr, OchError> {
        let current = self.listen_addr();
        let target_ip = if allow_lan {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let target_addr = SocketAddr::new(target_ip, current.port());
        if target_addr == current {
            self.allow_lan.store(allow_lan, Ordering::Release);
            return Ok(current);
        }

        if let Some(old_proxy) = self.proxy.take() {
            old_proxy.shutdown().await;
        }

        let new_proxy = ProxyServer::bind_with_phase2_extensions(
            ProxyConfig {
                listen_addr: target_addr,
                strip_alt_svc: self.strip_alt_svc(),
                ..ProxyConfig::default()
            },
            Arc::clone(&self.ca),
            self.upstream.clone(),
            self.interceptor.clone(),
            self.storage.clone(),
            self.enable_ai_inspector.then(|| Arc::clone(&self.ai_traces)),
            Arc::clone(&self.replay_map),
            ProxyExtensions {
                process_resolver: Some(Arc::clone(&self.process_resolver)),
                proto_service: Some(Arc::clone(&self.proto)),
                frame_store: Some(Arc::clone(&self.frame_store)),
                upstream_proxy_handle: Some(Arc::clone(&self.upstream_proxy_shared)),
            },
        )
        .await?;
        let bound = new_proxy.listen_addr();
        *self.listen_addr_shared.write() = bound;
        self.allow_lan.store(allow_lan, Ordering::Release);
        self.proxy = Some(new_proxy);
        let cfg_snap = self.rules.get_config();
        let _ = self
            .reverse_proxies
            .sync_rules(cfg_snap.reverse_proxies_enabled, &cfg_snap.reverse_proxies, allow_lan)
            .await;
        Ok(bound)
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
            self.listen_addr(),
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
        self.frame_store.clear();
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
        *self.mcp_addr_shared.write() = Some(addr);
        self.mcp_http = Some(handle);
        Ok(addr)
    }

    pub async fn stop_mcp_http(&mut self) {
        if let Some(handle) = self.mcp_http.take() {
            handle.shutdown().await;
        }
        *self.mcp_addr_shared.write() = None;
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

    /// Stops control API, MCP HTTP, proxy listener, 30 Hz viewport ticker, and flushes/checkpoints SQLite WAL.
    pub async fn shutdown(mut self) -> Result<(), OchError> {
        if let Some(ctrl) = self.control_api.take() {
            ctrl.shutdown().await;
        }
        if let Some(mcp) = self.mcp_http.take() {
            mcp.shutdown().await;
        }
        let _ = self.ticker_shutdown_tx.send(true);
        self.reverse_proxies.shutdown_all().await;
        if let Some(proxy) = self.proxy.take() {
            proxy.shutdown().await;
        }
        if let Some(task) = self.rule_sync_task.take() {
            let _ = task.await;
        }
        if let Some(ticker) = self.ticker_task.take() {
            let _ = ticker.await;
        }
        self.storage.shutdown().await
    }
}

const UPSTREAM_PROXY_FILE: &str = "upstream-proxy.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedUpstreamProxy {
    upstream_proxy_url: Option<String>,
}

pub(crate) fn load_persisted_upstream_proxy(data_dir: &std::path::Path) -> Option<UpstreamProxyConfig> {
    let raw = fs::read_to_string(data_dir.join(UPSTREAM_PROXY_FILE)).ok()?;
    let parsed: PersistedUpstreamProxy = serde_json::from_str(&raw).ok()?;
    let url = parsed.upstream_proxy_url?;
    UpstreamProxyConfig::parse(&url).ok().flatten()
}

pub(crate) fn persist_upstream_proxy(
    data_dir: &std::path::Path,
    url: Option<&str>,
) -> Result<(), OchError> {
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(UPSTREAM_PROXY_FILE);
    let payload = PersistedUpstreamProxy {
        upstream_proxy_url: url.map(ToOwned::to_owned),
    };
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| OchError::config(format!("serialize upstream-proxy.json: {e}")))?;
    fs::write(path, bytes)?;
    Ok(())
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
                    paused: false,
                    row_flags_ext: och_core::ROW_FLAG_IS_AI,
                    ai_model: Some("gpt-4o".to_string()),
                    rule_badge: None,
                    process_name: Some("node (48219)".to_string()),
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
                    paused: false,
                    row_flags_ext: och_core::ROW_FLAG_IS_AI,
                    ai_model: None,
                    rule_badge: None,
                    process_name: None,
                },
            ],
        };

        let encoded = encode_viewport_frame(&snapshot);
        assert!(encoded.starts_with(b"OCHV"));
        assert_eq!(encoded[5], crate::frame::OCHV_HEADER_FLAG_EXT_V1_1);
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

    #[tokio::test]
    async fn upstream_proxy_persists_and_rejects_self_loop() {
        let dir = tempfile::tempdir().unwrap();
        let host = OpenCharlesHost::start(HostConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir.path().to_path_buf(),
            ..HostConfig::default()
        })
        .await
        .unwrap();

        let self_url = format!("http://{}", host.listen_addr());
        assert!(host.set_upstream_proxy(Some(&self_url)).is_err());

        let saved = host
            .set_upstream_proxy(Some("http://127.0.0.1:7897"))
            .unwrap();
        assert_eq!(saved.as_deref(), Some("http://127.0.0.1:7897"));
        assert_eq!(
            host.upstream_proxy_url().as_deref(),
            Some("http://127.0.0.1:7897")
        );
        host.shutdown().await.unwrap();

        // Reloading from same data_dir restores persisted upstream proxy.
        let reloaded = OpenCharlesHost::start(HostConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir.path().to_path_buf(),
            ..HostConfig::default()
        })
        .await
        .unwrap();
        assert_eq!(
            reloaded.upstream_proxy_url().as_deref(),
            Some("http://127.0.0.1:7897")
        );
        assert_eq!(reloaded.set_upstream_proxy(None).unwrap(), None);
        reloaded.shutdown().await.unwrap();
    }
}
