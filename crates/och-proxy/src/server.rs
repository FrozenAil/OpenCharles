use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, HeaderValue, UPGRADE, USER_AGENT};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use och_ai::AiTraceStore;
use och_capture::ProcessResolver;
use och_cert::CertificateAuthority;
use och_core::{
    BodyPart, Direction, FlowId, FlowIdGenerator, FlowLifecycleEvent, FlowMeta, HeaderPair,
    InterceptDecision, OchError, ProcessInfo, ROW_FLAG_IS_THROTTLED, ROW_FLAG_IS_WEBSOCKET,
    TimingMetrics, TlsMetadata, now_epoch_ms,
};
use och_proto::{ProtoService, StreamFrameStore, WsWireTap};
use och_rules::CompiledThrottleHandle;
use och_storage::StorageSink;
use och_tls::{ClientHelloSniffer, DownstreamTlsAcceptor, PrefixedStream, UpstreamTlsProvider};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};

use crate::ai_tap::AiResponseTap;
use crate::body::RecordingBody;
use crate::interceptor::{
    ConnectContext, FlowContext, ProxyBody, ProxyRequest, ProxyResponse, RuleVerdict,
    TrafficInterceptor,
};
use crate::pairing::{build_ios_mobileconfig, build_pairing_html};
use crate::proto_tap::{ChainedSideTap, ProtoBodyTap};
use crate::socks5::{accept_socks5_connect, looks_like_plain_http};
use crate::throttle_io::{ThrottleDir, ThrottledBody, ThrottledIo, sleep_half_rtt};
use crate::upstream_proxy::{
    UpstreamProxyConfig, UpstreamProxyScheme, connect_proxy_tcp, connect_via_upstream_proxy,
};

pub(crate) type ProxySvcError = std::io::Error;

fn close_connection_error() -> ProxySvcError {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        "connection closed by rule",
    )
}

pub const REPLAY_NONCE_HEADER: &str = "x-och-replay-nonce";
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_AI_REQUEST_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

/// Runtime configuration for [`ProxyServer`].
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub strip_alt_svc: bool,
    pub idle_timeout: Duration,
    pub upstream_proxy: Option<UpstreamProxyConfig>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8888)),
            strip_alt_svc: true,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            upstream_proxy: None,
        }
    }
}

/// Optional Phase 2 backend extensions injected into [`ProxyServer`].
#[derive(Clone, Default)]
pub struct ProxyExtensions {
    pub process_resolver: Option<Arc<ProcessResolver>>,
    pub proto_service: Option<Arc<ProtoService>>,
    pub frame_store: Option<Arc<StreamFrameStore>>,
    pub upstream_proxy_handle: Option<Arc<parking_lot::RwLock<Option<UpstreamProxyConfig>>>>,
}

const HTTP_CLIENT_SHARDS: usize = 8;

/// Shared dependencies injected into every connection task.
#[derive(Clone)]
pub struct ProxyContext {
    pub ca: Arc<CertificateAuthority>,
    pub downstream_tls: DownstreamTlsAcceptor,
    pub upstream_tls: Arc<dyn UpstreamTlsProvider>,
    pub interceptor: Arc<dyn TrafficInterceptor>,
    pub storage: Arc<dyn StorageSink>,
    pub http_client: Client<HttpConnector, ProxyBody>,
    pub http_clients: Arc<[Client<HttpConnector, ProxyBody>; HTTP_CLIENT_SHARDS]>,
    pub id_gen: Arc<FlowIdGenerator>,
    pub ai_store: Option<Arc<AiTraceStore>>,
    pub replay_map: Arc<parking_lot::Mutex<HashMap<String, FlowId>>>,
    pub process_resolver: Option<Arc<ProcessResolver>>,
    pub proto_service: Option<Arc<ProtoService>>,
    pub frame_store: Option<Arc<StreamFrameStore>>,
    pub upstream_proxy: Arc<parking_lot::RwLock<Option<UpstreamProxyConfig>>>,
}

/// Running handle for an async loopback/LAN proxy server.
pub struct ProxyHandle {
    listen_addr: SocketAddr,
    context: ProxyContext,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ProxyHandle {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn shared_context(&self) -> &ProxyContext {
        &self.context
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Single-port HTTP + HTTPS (`CONNECT`) MITM & Passthrough proxy server.
pub struct ProxyServer;

impl ProxyServer {
    pub async fn bind(
        config: ProxyConfig,
        ca: Arc<CertificateAuthority>,
        upstream_tls: Arc<dyn UpstreamTlsProvider>,
        interceptor: Arc<dyn TrafficInterceptor>,
        storage: Arc<dyn StorageSink>,
    ) -> Result<ProxyHandle, OchError> {
        Self::bind_with_extensions(
            config,
            ca,
            upstream_tls,
            interceptor,
            storage,
            None,
            Arc::new(parking_lot::Mutex::new(HashMap::new())),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn bind_with_extensions(
        config: ProxyConfig,
        ca: Arc<CertificateAuthority>,
        upstream_tls: Arc<dyn UpstreamTlsProvider>,
        interceptor: Arc<dyn TrafficInterceptor>,
        storage: Arc<dyn StorageSink>,
        ai_store: Option<Arc<AiTraceStore>>,
        replay_map: Arc<parking_lot::Mutex<HashMap<String, FlowId>>>,
    ) -> Result<ProxyHandle, OchError> {
        Self::bind_with_phase2_extensions(
            config,
            ca,
            upstream_tls,
            interceptor,
            storage,
            ai_store,
            replay_map,
            ProxyExtensions::default(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn bind_with_phase2_extensions(
        config: ProxyConfig,
        ca: Arc<CertificateAuthority>,
        upstream_tls: Arc<dyn UpstreamTlsProvider>,
        interceptor: Arc<dyn TrafficInterceptor>,
        storage: Arc<dyn StorageSink>,
        ai_store: Option<Arc<AiTraceStore>>,
        replay_map: Arc<parking_lot::Mutex<HashMap<String, FlowId>>>,
        ext: ProxyExtensions,
    ) -> Result<ProxyHandle, OchError> {
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let http_clients = Arc::new(std::array::from_fn(|_| {
            let mut connector = HttpConnector::new();
            connector.set_nodelay(true);
            connector.enforce_http(false);
            Client::builder(TokioExecutor::new())
                .http1_preserve_header_case(true)
                .pool_idle_timeout(config.idle_timeout)
                .build(connector)
        }));
        let http_client = http_clients[0].clone();

        let upstream_proxy = ext
            .upstream_proxy_handle
            .unwrap_or_else(|| Arc::new(parking_lot::RwLock::new(config.upstream_proxy)));

        let ctx = ProxyContext {
            downstream_tls: DownstreamTlsAcceptor::new(Arc::clone(&ca)),
            ca,
            upstream_tls,
            interceptor,
            storage,
            http_client,
            http_clients,
            id_gen: Arc::new(FlowIdGenerator::new()),
            ai_store,
            replay_map,
            process_resolver: ext.process_resolver,
            proto_service: ext.proto_service,
            frame_store: ext.frame_store,
            upstream_proxy,
        };

        let handle_ctx = ctx.clone();
        let next_shard = AtomicUsize::new(0);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, client_addr)) => {
                                let _ = stream.set_nodelay(true);
                                let conn_shard =
                                    next_shard.fetch_add(1, Ordering::Relaxed) & (HTTP_CLIENT_SHARDS - 1);
                                let conn_ctx = ctx.clone();
                                tokio::spawn(async move {
                                    serve_client_tcp(stream, client_addr, conn_shard, conn_ctx).await;
                                });
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "proxy accept error");
                            }
                        }
                    }
                }
            }
        });

        Ok(ProxyHandle {
            listen_addr: local_addr,
            context: handle_ctx,
            shutdown_tx,
            task,
        })
    }
}

enum ConnProcessState {
    Pending(Vec<FlowId>),
    Resolved(Option<ProcessInfo>),
}

/// Non-blocking per-connection PID resolution handle that backfills `ProcessAttributed`
/// events for any plain-HTTP flows emitted before the background kernel scan finishes.
#[derive(Clone)]
pub(crate) struct ConnProcessHandle {
    state: Arc<parking_lot::Mutex<ConnProcessState>>,
    done_rx: watch::Receiver<bool>,
}

impl ConnProcessHandle {
    pub(crate) fn resolved(info: Option<ProcessInfo>) -> Self {
        let (_tx, done_rx) = watch::channel(true);
        Self {
            state: Arc::new(parking_lot::Mutex::new(ConnProcessState::Resolved(info))),
            done_rx,
        }
    }

    pub(crate) fn spawn_background(
        resolver: Arc<ProcessResolver>,
        client_addr: SocketAddr,
        local_addr: SocketAddr,
        storage: Arc<dyn StorageSink>,
    ) -> Self {
        if let Some(cached) = resolver.try_get_cached(client_addr, local_addr) {
            return Self::resolved(cached);
        }
        let state = Arc::new(parking_lot::Mutex::new(ConnProcessState::Pending(Vec::new())));
        let (done_tx, done_rx) = watch::channel(false);
        let state_bg = Arc::clone(&state);
        tokio::spawn(async move {
            let info = resolver.resolve(client_addr, local_addr).await;
            let pending_ids = {
                let mut guard = state_bg.lock();
                let prev = std::mem::replace(&mut *guard, ConnProcessState::Resolved(info.clone()));
                match prev {
                    ConnProcessState::Pending(ids) => ids,
                    ConnProcessState::Resolved(_) => Vec::new(),
                }
            };
            if let Some(ref process) = info {
                for id in pending_ids {
                    let _ = storage.record_flow_event_fast(FlowLifecycleEvent::ProcessAttributed {
                        id,
                        process: process.clone(),
                    });
                }
            }
            let _ = done_tx.send(true);
        });
        Self { state, done_rx }
    }

    pub(crate) fn peek(&self) -> Option<Option<ProcessInfo>> {
        match &*self.state.lock() {
            ConnProcessState::Resolved(info) => Some(info.clone()),
            ConnProcessState::Pending(_) => None,
        }
    }

    pub(crate) fn register_after_started(&self, flow_id: FlowId, storage: &Arc<dyn StorageSink>) {
        let resolved_proc = {
            let mut guard = self.state.lock();
            match &mut *guard {
                ConnProcessState::Pending(ids) => {
                    ids.push(flow_id);
                    None
                }
                ConnProcessState::Resolved(info) => info.clone(),
            }
        };
        if let Some(process) = resolved_proc {
            let _ = storage.record_flow_event_fast(FlowLifecycleEvent::ProcessAttributed {
                id: flow_id,
                process,
            });
        }
    }

    async fn wait_resolved(&self) -> Option<ProcessInfo> {
        if let Some(res) = self.peek() {
            return res;
        }
        let mut rx = self.done_rx.clone();
        let _ = rx.wait_for(|done| *done).await;
        self.peek().flatten()
    }
}

async fn serve_client_tcp(
    stream: TcpStream,
    client_addr: SocketAddr,
    conn_shard: usize,
    ctx: ProxyContext,
) {
    let server_local_addr = stream.local_addr().ok();
    let conn_process = match (ctx.process_resolver.as_ref(), server_local_addr) {
        (Some(resolver), Some(local)) => ConnProcessHandle::spawn_background(
            Arc::clone(resolver),
            client_addr,
            local,
            Arc::clone(&ctx.storage),
        ),
        _ => ConnProcessHandle::resolved(None),
    };

    // Single-byte first-packet sniff (once per accepted TCP connection):
    // 0x05 dispatches to RFC 1928 SOCKS5 CONNECT; all other traffic stays on the zero-wrapper HTTP fast path.
    let mut first_byte = [0u8; 1];
    if let Ok(1) = stream.peek(&mut first_byte).await
        && first_byte[0] == 0x05
    {
        if let Err(err) = serve_socks5_tcp(stream, client_addr, conn_process, conn_shard, ctx).await {
            tracing::debug!(client = %client_addr, error = %err, "SOCKS5 connection ended");
        }
        return;
    }

    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let ctx = ctx.clone();
        let conn_process = conn_process.clone();
        async move { handle_outer_request(req, client_addr, conn_process, conn_shard, ctx, None).await }
    });

    if let Err(err) = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .keep_alive(true)
        .serve_connection(io, svc)
        .with_upgrades()
        .await
    {
        let msg = err.to_string();
        if !msg.contains("incomplete message")
            && !msg.contains("connection closed")
            && !msg.contains("connection reset")
        {
            tracing::debug!(client = %client_addr, error = %msg, "outer proxy connection ended");
        }
    }
}

async fn serve_socks5_tcp(
    mut stream: TcpStream,
    client_addr: SocketAddr,
    conn_process: ConnProcessHandle,
    conn_shard: usize,
    ctx: ProxyContext,
) -> Result<(), OchError> {
    let socks_req = accept_socks5_connect(&mut stream).await?;
    let tunnel_flow_id = ctx.id_gen.next_id();
    let started_at_ms = now_epoch_ms();
    let start = Instant::now();

    let (client_hello, prefixed) =
        ClientHelloSniffer::sniff_client_hello(stream, CLIENT_HELLO_TIMEOUT).await?;
    if client_hello.is_some() {
        let resolved_proc = conn_process.wait_resolved().await;
        return handle_connect_stream(
            tunnel_flow_id,
            prefixed,
            client_hello,
            client_addr,
            resolved_proc,
            socks_req.target_host,
            socks_req.target_port,
            started_at_ms,
            start,
            ctx,
        )
        .await;
    }

    if looks_like_plain_http(prefixed.prefix()) {
        let default_target = Some((socks_req.target_host, socks_req.target_port));
        let io = TokioIo::new(prefixed);
        let svc = service_fn(move |req: Request<Incoming>| {
            let ctx = ctx.clone();
            let conn_process = conn_process.clone();
            let default_target = default_target.clone();
            async move {
                handle_outer_request(
                    req,
                    client_addr,
                    conn_process,
                    conn_shard,
                    ctx,
                    default_target,
                )
                .await
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .preserve_header_case(true)
            .keep_alive(true)
            .serve_connection(io, svc)
            .with_upgrades()
            .await;
        return Ok(());
    }

    let resolved_proc = conn_process.wait_resolved().await;
    let connect_ctx = ConnectContext {
        flow_id: tunnel_flow_id,
        target_host: socks_req.target_host.clone(),
        target_port: socks_req.target_port,
        client_addr,
        tls: None,
    };
    if matches!(ctx.interceptor.on_connect(&connect_ctx).await, InterceptDecision::Block { .. }) {
        let _ = ctx
            .storage
            .record_flow_event_fast(FlowLifecycleEvent::Failed {
                id: tunnel_flow_id,
                error: "SOCKS5 tunnel blocked by interceptor".to_string(),
                duration_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        return Ok(());
    }
    run_passthrough_tunnel(
        tunnel_flow_id,
        prefixed,
        client_addr,
        resolved_proc,
        socks_req.target_host,
        socks_req.target_port,
        None,
        started_at_ms,
        start,
        ctx,
    )
    .await
}

async fn handle_outer_request(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    conn_process: ConnProcessHandle,
    conn_shard: usize,
    ctx: ProxyContext,
    default_target: Option<(String, u16)>,
) -> Result<ProxyResponse, ProxySvcError> {
    if req.method() == Method::CONNECT {
        let authority = req.uri().authority().map(|a| a.to_string());
        let Some(authority) = authority else {
            return Ok(simple_response(
                StatusCode::BAD_REQUEST,
                "CONNECT request missing authority",
            ));
        };
        let (target_host, target_port) = parse_authority(&authority, 443);
        let upgrade_fut = hyper::upgrade::on(req);

        tokio::spawn(async move {
            match upgrade_fut.await {
                Ok(upgraded) => {
                    let resolved_proc = conn_process.wait_resolved().await;
                    if let Err(err) = handle_connect_tunnel(
                        upgraded,
                        client_addr,
                        resolved_proc,
                        target_host,
                        target_port,
                        ctx,
                    )
                    .await
                    {
                        tracing::debug!(error = %err, "CONNECT tunnel failed");
                    }
                }
                Err(err) => {
                    tracing::debug!(error = %err, "CONNECT upgrade failed");
                }
            }
        });

        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(empty_body())
            .expect("valid 200 CONNECT response"));
    }

    forward_plain_http(req, client_addr, conn_process, conn_shard, ctx, default_target).await
}

async fn forward_plain_http(
    mut req: Request<Incoming>,
    client_addr: SocketAddr,
    conn_process: ConnProcessHandle,
    conn_shard: usize,
    ctx: ProxyContext,
    default_target: Option<(String, u16)>,
) -> Result<ProxyResponse, ProxySvcError> {
    let start = Instant::now();
    let started_at_ms = now_epoch_ms();
    let flow_id = ctx.id_gen.next_id();

    let is_origin_form = req.uri().scheme().is_none();
    let is_ws_upgrade = is_websocket_upgrade_request(req.headers());
    let client_upgrade_fut = is_ws_upgrade.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, body) = req.into_parts();
    record_replay_nonce(&mut parts.headers, flow_id, &ctx.replay_map);

    let (host, port, path, target_uri) =
        match resolve_plain_target(&parts.uri, &parts.headers, default_target.as_ref()) {
            Ok(t) => t,
            Err(msg) => return Ok(simple_response(StatusCode::BAD_REQUEST, &msg)),
        };
    parts.uri = target_uri.clone();
    if is_ws_upgrade {
        strip_hop_by_hop_preserving_upgrade(&mut parts.headers);
    } else {
        strip_hop_by_hop_headers(&mut parts.headers);
    }
    parts.headers.remove("proxy-connection");

    let req_headers = extract_headers(&parts.headers);
    let http_version = format_version(parts.version);
    let initial_proc = conn_process.peek();
    let meta = FlowMeta {
        id: flow_id,
        scheme: "http".to_string(),
        method: parts.method.to_string(),
        host,
        port,
        path,
        url: target_uri.to_string(),
        http_version,
        client_addr: Some(client_addr.to_string()),
        process: initial_proc.clone().flatten(),
        tls: None,
        started_at_ms,
    };

    let _ = ctx
        .storage
        .record_flow_event_fast(FlowLifecycleEvent::Started {
            meta: Box::new(meta.clone()),
            request_headers: req_headers.clone(),
            is_tunnel: false,
        });
    if initial_proc.is_none() {
        conn_process.register_after_started(flow_id, &ctx.storage);
    }

    let req_bytes_acc = Arc::new(AtomicU64::new(0));
    let (req_body_sample, forward_body) = prepare_request_body(
        body,
        flow_id,
        &meta,
        &req_headers,
        start,
        &req_bytes_acc,
        &ctx,
    )
    .await;

    let mut proxy_req: ProxyRequest = Request::from_parts(parts, forward_body);
    let mut flow_ctx = FlowContext { meta };

    if let Some(local_resp) = maybe_serve_local_onboarding(
        flow_id,
        started_at_ms,
        start,
        req_bytes_acc.load(Ordering::Acquire),
        &flow_ctx.meta.host,
        &flow_ctx.meta.path,
        is_origin_form,
        proxy_req.headers().get(USER_AGENT).and_then(|v| v.to_str().ok()),
        &ctx,
    ) {
        return Ok(local_resp);
    }

    match ctx.interceptor.on_request(&mut flow_ctx, &mut proxy_req).await {
        Ok(RuleVerdict::Continue) => {}
        Ok(RuleVerdict::RespondImmediate { status, reason }) => {
            return Ok(emit_blocked_response(
                flow_id,
                started_at_ms,
                start,
                req_bytes_acc.load(Ordering::Acquire),
                status,
                &reason,
                &ctx,
            ));
        }
        Ok(RuleVerdict::CloseConnection) => {
            let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: "connection closed by access control rule".to_string(),
                    duration_ms,
                });
            return Err(close_connection_error());
        }
        Ok(RuleVerdict::SyntheticResponse {
            status,
            content_type,
            headers,
            body,
        }) => {
            return Ok(emit_synthetic_response_with_mirror(
                &flow_ctx,
                &req_headers,
                flow_id,
                started_at_ms,
                start,
                req_bytes_acc.load(Ordering::Acquire),
                status,
                content_type,
                headers,
                body,
                &ctx,
            ));
        }
        Ok(RuleVerdict::MapRemote {
            scheme,
            host,
            port,
            path_and_query,
            preserve_host,
            ..
        }) => {
            return Ok(forward_map_remote(
                proxy_req,
                flow_ctx,
                flow_id,
                started_at_ms,
                start,
                req_bytes_acc,
                req_headers,
                req_body_sample,
                scheme,
                host,
                port,
                path_and_query,
                preserve_host,
                conn_shard,
                &ctx,
            )
            .await);
        }
        Ok(RuleVerdict::Abort) => {
            return Ok(emit_blocked_response(
                flow_id,
                started_at_ms,
                start,
                req_bytes_acc.load(Ordering::Acquire),
                502,
                "request aborted by rule",
                &ctx,
            ));
        }
        Err(err) => {
            let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: err.to_string(),
                    duration_ms,
                });
            return Ok(simple_response(StatusCode::BAD_GATEWAY, &err.to_string()));
        }
    }

    let throttle = ctx
        .interceptor
        .resolve_throttle(&flow_ctx.meta.host, flow_ctx.meta.port);
    if let Some(ref handle) = throttle {
        let _ = ctx
            .storage
            .record_flow_event_fast(FlowLifecycleEvent::MetadataAnnotated {
                id: flow_id,
                add_flags: ROW_FLAG_IS_THROTTLED,
                ai_model: None,
                rule_badge: None,
                method: None,
                scheme: None,
                host: None,
                port: None,
                path: None,
                url: None,
                request_headers: None,
            });
        sleep_half_rtt(handle).await;
        let (p, b) = proxy_req.into_parts();
        proxy_req = Request::from_parts(
            p,
            ThrottledBody::new(b, Arc::clone(handle), ThrottleDir::Uplink).boxed(),
        );
    }

    if is_ws_upgrade {
        return Ok(forward_websocket_plain_http(
            proxy_req,
            client_upgrade_fut,
            flow_ctx,
            flow_id,
            started_at_ms,
            start,
            throttle,
            &ctx,
        )
        .await);
    }

    let target_host = flow_ctx.meta.host.clone();
    let target_port = flow_ctx.meta.port;
    let upstream_res =
        match send_plain_http_request(proxy_req, &target_host, target_port, conn_shard, &ctx).await
        {
            Ok(res) => res,
            Err(err) => {
                let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
                let _ = ctx
                    .storage
                    .record_flow_event_fast(FlowLifecycleEvent::Failed {
                        id: flow_id,
                        error: err.clone(),
                        duration_ms,
                    });
                return Ok(simple_response(StatusCode::BAD_GATEWAY, &format!("upstream error: {err}")));
            }
        };

    Ok(finalize_proxied_response(
        upstream_res,
        flow_ctx,
        flow_id,
        started_at_ms,
        start,
        req_bytes_acc,
        req_headers,
        req_body_sample,
        throttle,
        &ctx,
    )
    .await)
}

async fn handle_connect_tunnel(
    upgraded: Upgraded,
    client_addr: SocketAddr,
    conn_process: Option<ProcessInfo>,
    target_host: String,
    target_port: u16,
    ctx: ProxyContext,
) -> Result<(), OchError> {
    let tunnel_flow_id = ctx.id_gen.next_id();
    let started_at_ms = now_epoch_ms();
    let start = Instant::now();
    let io = TokioIo::new(upgraded);

    let (client_hello, prefixed) =
        ClientHelloSniffer::sniff_client_hello(io, CLIENT_HELLO_TIMEOUT).await?;
    handle_connect_stream(
        tunnel_flow_id,
        prefixed,
        client_hello,
        client_addr,
        conn_process,
        target_host,
        target_port,
        started_at_ms,
        start,
        ctx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect_stream<S>(
    tunnel_flow_id: FlowId,
    prefixed: PrefixedStream<S>,
    client_hello: Option<och_tls::ClientHelloInfo>,
    client_addr: SocketAddr,
    conn_process: Option<ProcessInfo>,
    target_host: String,
    target_port: u16,
    started_at_ms: u64,
    start: Instant,
    ctx: ProxyContext,
) -> Result<(), OchError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let tls_meta = client_hello.as_ref().map(|ch| ch.to_metadata(false));
    let connect_ctx = ConnectContext {
        flow_id: tunnel_flow_id,
        target_host: target_host.clone(),
        target_port,
        client_addr,
        tls: tls_meta.clone(),
    };

    let decision = ctx.interceptor.on_connect(&connect_ctx).await;
    match decision {
        InterceptDecision::Block { status, reason } => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Started {
                    meta: Box::new(FlowMeta {
                        id: tunnel_flow_id,
                        scheme: "https".to_string(),
                        method: "CONNECT".to_string(),
                        host: tls_meta
                            .as_ref()
                            .and_then(|t| t.sni.clone())
                            .unwrap_or(target_host),
                        port: target_port,
                        path: "/".to_string(),
                        url: format!("https://{}:{target_port}", connect_ctx.target_host),
                        http_version: "TLS-BLOCK".to_string(),
                        client_addr: Some(client_addr.to_string()),
                        process: conn_process,
                        tls: tls_meta,
                        started_at_ms,
                    }),
                    request_headers: Vec::new(),
                    is_tunnel: true,
                });
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: tunnel_flow_id,
                    error: if status > 0 {
                        format!("CONNECT blocked ({status}): {reason}")
                    } else {
                        format!("CONNECT closed: {reason}")
                    },
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            Ok(())
        }
        InterceptDecision::Tunnel | InterceptDecision::TunnelPinned => {
            let mut eff_tls = tls_meta;
            if matches!(decision, InterceptDecision::TunnelPinned) {
                let mut t = eff_tls.unwrap_or_default();
                t.pinned_bypass = true;
                eff_tls = Some(t);
            }
            run_passthrough_tunnel(
                tunnel_flow_id,
                prefixed,
                client_addr,
                conn_process,
                target_host,
                target_port,
                eff_tls,
                started_at_ms,
                start,
                ctx,
            )
            .await
        }
        InterceptDecision::MitmInspect => {
            run_mitm_tunnel(
                tunnel_flow_id,
                prefixed,
                client_addr,
                conn_process,
                target_host,
                target_port,
                tls_meta,
                client_hello.map(|c| c.alpn).unwrap_or_default(),
                started_at_ms,
                start,
                ctx,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_passthrough_tunnel<S>(
    flow_id: FlowId,
    mut client_stream: PrefixedStream<S>,
    client_addr: SocketAddr,
    conn_process: Option<ProcessInfo>,
    target_host: String,
    target_port: u16,
    tls_meta: Option<TlsMetadata>,
    started_at_ms: u64,
    start: Instant,
    ctx: ProxyContext,
) -> Result<(), OchError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let display_host = tls_meta
        .as_ref()
        .and_then(|t| t.sni.clone())
        .unwrap_or_else(|| target_host.clone());
    let meta = FlowMeta {
        id: flow_id,
        scheme: "https".to_string(),
        method: "CONNECT".to_string(),
        host: display_host.clone(),
        port: target_port,
        path: "/".to_string(),
        url: format!("https://{display_host}:{target_port}"),
        http_version: "TLS-TUNNEL".to_string(),
        client_addr: Some(client_addr.to_string()),
        process: conn_process,
        tls: tls_meta,
        started_at_ms,
    };

    let _ = ctx
        .storage
        .record_flow_event_fast(FlowLifecycleEvent::Started {
            meta: Box::new(meta),
            request_headers: Vec::new(),
            is_tunnel: true,
        });

    let upstream_tcp = match connect_target_tcp(&target_host, target_port, &ctx).await {
        Ok(s) => s,
        Err(err) => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: err.to_string(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            return Err(err);
        }
    };

    let throttle = ctx
        .interceptor
        .resolve_throttle(&display_host, target_port)
        .or_else(|| ctx.interceptor.resolve_throttle(&target_host, target_port));
    let (tx_bytes, rx_bytes) = if let Some(handle) = throttle {
        let _ = ctx
            .storage
            .record_flow_event_fast(FlowLifecycleEvent::MetadataAnnotated {
                id: flow_id,
                add_flags: ROW_FLAG_IS_THROTTLED,
                ai_model: None,
                rule_badge: None,
                method: None,
                scheme: None,
                host: None,
                port: None,
                path: None,
                url: None,
                request_headers: None,
            });
        let mut throttled_tcp = ThrottledIo::new(upstream_tcp, handle);
        tokio::io::copy_bidirectional(&mut client_stream, &mut throttled_tcp)
            .await
            .map_err(OchError::Io)?
    } else {
        let mut upstream_tcp = upstream_tcp;
        tokio::io::copy_bidirectional(&mut client_stream, &mut upstream_tcp)
            .await
            .map_err(OchError::Io)?
    };
    let _ = ctx
        .storage
        .record_flow_event_fast(FlowLifecycleEvent::TunnelClosed {
            id: flow_id,
            tx_bytes,
            rx_bytes,
            duration_ms: start.elapsed().as_secs_f64() * 1000.0,
        });
    Ok(())
}

pub(crate) enum UpstreamSender {
    Http1(hyper::client::conn::http1::SendRequest<ProxyBody>),
    Http2(hyper::client::conn::http2::SendRequest<ProxyBody>),
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_upstream_sender(
    upstream_tls: &Arc<dyn UpstreamTlsProvider>,
    interceptor: &Arc<dyn TrafficInterceptor>,
    connect_host: &str,
    tls_host: &str,
    port: u16,
    offered_alpn: &[Vec<u8>],
    throttle: Option<Arc<CompiledThrottleHandle>>,
    upstream_proxy: Option<UpstreamProxyConfig>,
) -> Result<(UpstreamSender, Option<Vec<u8>>), OchError> {
    let spoofed = interceptor.resolve_dns_spoof(connect_host);
    let dial_host = spoofed.as_deref().unwrap_or(connect_host);
    let tcp = if let Some(proxy) =
        upstream_proxy.filter(|_| !UpstreamProxyConfig::should_bypass_target(dial_host))
    {
        connect_via_upstream_proxy(&proxy, dial_host, port).await?
    } else {
        connect_tcp(dial_host, port).await?
    };
    let client_cert = interceptor.resolve_client_cert(tls_host, port);
    let conn = if let Some(handle) = throttle {
        upstream_tls
            .connect_io_with_client_cert(
                Box::new(ThrottledIo::new(tcp, handle)),
                tls_host,
                offered_alpn,
                client_cert.as_deref(),
            )
            .await?
    } else {
        upstream_tls
            .connect_with_client_cert(tcp, tls_host, offered_alpn, client_cert.as_deref())
            .await?
    };
    let negotiated = conn.negotiated_alpn.clone();
    let io = TokioIo::new(conn.stream);

    if negotiated.as_deref() == Some(b"h2") {
        let (sender, connection) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(|e| OchError::proxy(format!("upstream H2 handshake failed: {e}")))?;
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                tracing::debug!(error = %err, "upstream H2 connection closed");
            }
        });
        Ok((UpstreamSender::Http2(sender), negotiated))
    } else {
        let (sender, connection) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(io)
            .await
            .map_err(|e| OchError::proxy(format!("upstream H1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            if let Err(err) = connection.with_upgrades().await {
                tracing::debug!(error = %err, "upstream H1 connection closed");
            }
        });
        Ok((UpstreamSender::Http1(sender), negotiated))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mitm_tunnel<S>(
    tunnel_flow_id: FlowId,
    client_stream: PrefixedStream<S>,
    client_addr: SocketAddr,
    conn_process: Option<ProcessInfo>,
    target_host: String,
    target_port: u16,
    tls_meta: Option<TlsMetadata>,
    client_alpn: Vec<String>,
    started_at_ms: u64,
    start: Instant,
    ctx: ProxyContext,
) -> Result<(), OchError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let cert_host = tls_meta
        .as_ref()
        .and_then(|t| t.sni.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| target_host.clone());
    let mut offered_alpn: Vec<Vec<u8>> = client_alpn
        .iter()
        .filter(|p| *p == "h2" || *p == "http/1.1")
        .map(|p| p.as_bytes().to_vec())
        .collect();
    if offered_alpn.is_empty() {
        offered_alpn.push(b"http/1.1".to_vec());
    }

    let throttle = ctx
        .interceptor
        .resolve_throttle(&cert_host, target_port)
        .or_else(|| ctx.interceptor.resolve_throttle(&target_host, target_port));

    // Pre-warm leaf cert and connect upstream TLS concurrently.
    let upstream_proxy = ctx.upstream_proxy.read().clone();
    let (cert_res, upstream_res) = tokio::join!(
        ctx.downstream_tls.prepare_host(&cert_host),
        connect_upstream_sender(
            &ctx.upstream_tls,
            &ctx.interceptor,
            &target_host,
            &cert_host,
            target_port,
            &offered_alpn,
            throttle.clone(),
            upstream_proxy,
        )
    );
    cert_res?;
    let (sender, negotiated_alpn) = upstream_res?;

    let downstream_alpn = match negotiated_alpn.as_deref() {
        Some(b"h2") => vec![b"h2".to_vec()],
        Some(proto) => vec![proto.to_vec()],
        None => vec![b"http/1.1".to_vec()],
    };

    let downstream_tls = match ctx
        .downstream_tls
        .accept(client_stream, &cert_host, downstream_alpn)
        .await
    {
        Ok(tls) => {
            ctx.interceptor.on_tls_handshake_success(&cert_host);
            tls
        }
        Err(err) => {
            let err_msg = err.to_string();
            let now_pinned = ctx
                .interceptor
                .on_tls_handshake_failure(&cert_host, &err_msg);
            let mut fail_tls = tls_meta.unwrap_or_default();
            fail_tls.sni = Some(cert_host.clone());
            fail_tls.pinned_bypass = now_pinned;
            let meta = FlowMeta {
                id: tunnel_flow_id,
                scheme: "https".to_string(),
                method: "CONNECT".to_string(),
                host: cert_host.clone(),
                port: target_port,
                path: "/".to_string(),
                url: format!("https://{cert_host}:{target_port}"),
                http_version: "TLS-MITM".to_string(),
                client_addr: Some(client_addr.to_string()),
                process: conn_process,
                tls: Some(fail_tls),
                started_at_ms,
            };
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Started {
                    meta: Box::new(meta),
                    request_headers: Vec::new(),
                    is_tunnel: true,
                });
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: tunnel_flow_id,
                    error: if now_pinned {
                        format!("{err_msg} (auto-pinned bypass active)")
                    } else {
                        err_msg
                    },
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            return Err(err);
        }
    };

    let mut mitm_tls_meta = tls_meta.unwrap_or_default();
    mitm_tls_meta.mitm_applied = true;
    mitm_tls_meta.sni = Some(cert_host.clone());

    let shared_sender = Arc::new(Mutex::new(Some(sender)));
    let io = TokioIo::new(downstream_tls);
    let is_h2 = negotiated_alpn.as_deref() == Some(b"h2");

    let target_host_arc: Arc<str> = Arc::from(target_host);
    let cert_host_arc: Arc<str> = Arc::from(cert_host);
    let mitm_tls_arc = Arc::new(mitm_tls_meta);
    let alpn_arc = Arc::new(offered_alpn);
    let proc_arc = conn_process;
    let throttle_arc = throttle;

    let svc = service_fn(move |req: Request<Incoming>| {
        let ctx = ctx.clone();
        let shared_sender = Arc::clone(&shared_sender);
        let target_host = Arc::clone(&target_host_arc);
        let cert_host = Arc::clone(&cert_host_arc);
        let mitm_tls = Arc::clone(&mitm_tls_arc);
        let offered_alpn = Arc::clone(&alpn_arc);
        let conn_process = proc_arc.clone();
        let throttle = throttle_arc.clone();
        async move {
            forward_mitm_request(
                req,
                client_addr,
                conn_process,
                &target_host,
                &cert_host,
                target_port,
                (*mitm_tls).clone(),
                &offered_alpn,
                shared_sender,
                is_h2,
                throttle,
                ctx,
            )
            .await
        }
    });

    let serve_res = if is_h2 {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(io, svc)
            .await
    } else {
        hyper::server::conn::http1::Builder::new()
            .preserve_header_case(true)
            .keep_alive(true)
            .serve_connection(io, svc)
            .with_upgrades()
            .await
    };

    if let Err(err) = serve_res {
        let msg = err.to_string();
        if !msg.contains("incomplete message") && !msg.contains("connection closed") {
            tracing::debug!(error = %msg, "MITM inner HTTP connection ended");
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn forward_mitm_request(
    mut req: Request<Incoming>,
    client_addr: SocketAddr,
    conn_process: Option<ProcessInfo>,
    target_host: &str,
    cert_host: &str,
    target_port: u16,
    tls_meta: TlsMetadata,
    offered_alpn: &[Vec<u8>],
    shared_sender: Arc<Mutex<Option<UpstreamSender>>>,
    is_h2: bool,
    throttle: Option<Arc<CompiledThrottleHandle>>,
    ctx: ProxyContext,
) -> Result<ProxyResponse, ProxySvcError> {
    let start = Instant::now();
    let started_at_ms = now_epoch_ms();
    let flow_id = ctx.id_gen.next_id();

    let is_ws_upgrade = !is_h2 && is_websocket_upgrade_request(req.headers());
    let client_upgrade_fut = is_ws_upgrade.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, body) = req.into_parts();
    record_replay_nonce(&mut parts.headers, flow_id, &ctx.replay_map);

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();
    let host_authority = if (target_port == 443) || cert_host.contains(':') {
        cert_host.to_string()
    } else {
        format!("{cert_host}:{target_port}")
    };
    let full_url = format!("https://{host_authority}{path_and_query}");

    if is_h2 {
        parts.uri = format!("https://{host_authority}{path_and_query}")
            .parse::<Uri>()
            .unwrap_or(parts.uri);
    } else {
        parts.uri = path_and_query.parse::<Uri>().unwrap_or(parts.uri);
        if !parts.headers.contains_key(HOST)
            && let Ok(hv) = host_authority.parse()
        {
            parts.headers.insert(HOST, hv);
        }
    }
    if is_ws_upgrade {
        strip_hop_by_hop_preserving_upgrade(&mut parts.headers);
    } else {
        strip_hop_by_hop_headers(&mut parts.headers);
    }

    let req_headers = extract_headers(&parts.headers);
    let http_version = format_version(parts.version);
    let meta = FlowMeta {
        id: flow_id,
        scheme: "https".to_string(),
        method: parts.method.to_string(),
        host: cert_host.to_string(),
        port: target_port,
        path: path_and_query,
        url: full_url,
        http_version,
        client_addr: Some(client_addr.to_string()),
        process: conn_process,
        tls: Some(tls_meta),
        started_at_ms,
    };

    let _ = ctx
        .storage
        .record_flow_event_fast(FlowLifecycleEvent::Started {
            meta: Box::new(meta.clone()),
            request_headers: req_headers.clone(),
            is_tunnel: false,
        });
    if throttle.is_some() {
        let _ = ctx
            .storage
            .record_flow_event_fast(FlowLifecycleEvent::MetadataAnnotated {
                id: flow_id,
                add_flags: ROW_FLAG_IS_THROTTLED,
                ai_model: None,
                rule_badge: None,
                method: None,
                scheme: None,
                host: None,
                port: None,
                path: None,
                url: None,
                request_headers: None,
            });
    }

    let req_bytes_acc = Arc::new(AtomicU64::new(0));
    let (req_body_sample, forward_body) = prepare_request_body(
        body,
        flow_id,
        &meta,
        &req_headers,
        start,
        &req_bytes_acc,
        &ctx,
    )
    .await;

    let mut proxy_req: ProxyRequest = Request::from_parts(parts, forward_body);
    let mut flow_ctx = FlowContext { meta };

    if let Some(local_resp) = maybe_serve_local_onboarding(
        flow_id,
        started_at_ms,
        start,
        req_bytes_acc.load(Ordering::Acquire),
        &flow_ctx.meta.host,
        &flow_ctx.meta.path,
        false,
        proxy_req.headers().get(USER_AGENT).and_then(|v| v.to_str().ok()),
        &ctx,
    ) {
        return Ok(local_resp);
    }

    match ctx.interceptor.on_request(&mut flow_ctx, &mut proxy_req).await {
        Ok(RuleVerdict::Continue) => {}
        Ok(RuleVerdict::RespondImmediate { status, reason }) => {
            return Ok(emit_blocked_response(
                flow_id,
                started_at_ms,
                start,
                req_bytes_acc.load(Ordering::Acquire),
                status,
                &reason,
                &ctx,
            ));
        }
        Ok(RuleVerdict::CloseConnection) => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: "connection closed by access control rule".to_string(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            return Err(close_connection_error());
        }
        Ok(RuleVerdict::SyntheticResponse {
            status,
            content_type,
            headers,
            body,
        }) => {
            return Ok(emit_synthetic_response_with_mirror(
                &flow_ctx,
                &req_headers,
                flow_id,
                started_at_ms,
                start,
                req_bytes_acc.load(Ordering::Acquire),
                status,
                content_type,
                headers,
                body,
                &ctx,
            ));
        }
        Ok(RuleVerdict::MapRemote {
            scheme,
            host,
            port,
            path_and_query,
            preserve_host,
            ..
        }) => {
            return Ok(forward_map_remote(
                proxy_req,
                flow_ctx,
                flow_id,
                started_at_ms,
                start,
                req_bytes_acc,
                req_headers,
                req_body_sample,
                scheme,
                host,
                port,
                path_and_query,
                preserve_host,
                flow_id.as_u64() as usize & (HTTP_CLIENT_SHARDS - 1),
                &ctx,
            )
            .await);
        }
        Ok(RuleVerdict::Abort) => {
            return Ok(emit_blocked_response(
                flow_id,
                started_at_ms,
                start,
                req_bytes_acc.load(Ordering::Acquire),
                502,
                "request aborted by rule",
                &ctx,
            ));
        }
        Err(err) => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: err.to_string(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            return Ok(simple_response(StatusCode::BAD_GATEWAY, &err.to_string()));
        }
    }

    let upstream_res = {
        let mut h2_sender = None;
        let mut guard = shared_sender.lock().await;
        if let Some(sender) = guard.as_mut() {
            let closed = match sender {
                UpstreamSender::Http1(s) => s.is_closed(),
                UpstreamSender::Http2(s) => s.is_closed(),
            };
            if closed {
                *guard = None;
            }
        }
        if guard.is_none() {
            let upstream_proxy = ctx.upstream_proxy.read().clone();
            match connect_upstream_sender(
                &ctx.upstream_tls,
                &ctx.interceptor,
                target_host,
                cert_host,
                target_port,
                offered_alpn,
                throttle.clone(),
                upstream_proxy,
            )
            .await
            {
                Ok((new_sender, _)) => *guard = Some(new_sender),
                Err(err) => {
                    let _ = ctx
                        .storage
                        .record_flow_event_fast(FlowLifecycleEvent::Failed {
                            id: flow_id,
                            error: err.to_string(),
                            duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                        });
                    return Ok(simple_response(StatusCode::BAD_GATEWAY, &err.to_string()));
                }
            }
        }
        if let Some(UpstreamSender::Http2(s)) = guard.as_ref() {
            h2_sender = Some(s.clone());
        }
        if let Some(mut s) = h2_sender {
            drop(guard);
            s.send_request(proxy_req).await
        } else {
            let UpstreamSender::Http1(s) = guard.as_mut().expect("upstream sender populated")
            else {
                unreachable!("h2 handled above")
            };
            s.send_request(proxy_req).await
        }
    };

    let mut res = match upstream_res {
        Ok(res) => res,
        Err(err) => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: err.to_string(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            return Ok(simple_response(StatusCode::BAD_GATEWAY, &format!("upstream error: {err}")));
        }
    };

    if is_ws_upgrade && res.status() == StatusCode::SWITCHING_PROTOCOLS {
        let upstream_upgrade_fut = hyper::upgrade::on(&mut res);
        let ttfb_ms = start.elapsed().as_secs_f64() * 1000.0;
        return Ok(complete_websocket_upgrade(
            res,
            client_upgrade_fut,
            upstream_upgrade_fut,
            flow_id,
            ttfb_ms,
            start,
            &ctx,
        ));
    }

    Ok(finalize_proxied_response(
        res,
        flow_ctx,
        flow_id,
        started_at_ms,
        start,
        req_bytes_acc,
        req_headers,
        req_body_sample,
        None,
        &ctx,
    )
    .await)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_map_remote(
    mut proxy_req: ProxyRequest,
    flow_ctx: FlowContext,
    flow_id: FlowId,
    started_at_ms: u64,
    start: Instant,
    req_bytes_acc: Arc<AtomicU64>,
    req_headers: Vec<HeaderPair>,
    req_body_sample: Option<Bytes>,
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
    preserve_host: bool,
    conn_shard: usize,
    ctx: &ProxyContext,
) -> ProxyResponse {
    let is_https = scheme.eq_ignore_ascii_case("https");
    let default_port = if is_https { 443 } else { 80 };
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    if !preserve_host
        && let Ok(hv) = HeaderValue::from_str(&authority)
    {
        proxy_req.headers_mut().insert(HOST, hv);
    }

    let upstream_res = if is_https {
        let target_uri = format!("https://{authority}{path_and_query}")
            .parse::<Uri>()
            .unwrap_or_else(|_| proxy_req.uri().clone());
        if let Ok(pq) = path_and_query.parse::<Uri>() {
            *proxy_req.uri_mut() = pq;
        }
        let offered = vec![b"http/1.1".to_vec()];
        let upstream_proxy = ctx.upstream_proxy.read().clone();
        match connect_upstream_sender(
            &ctx.upstream_tls,
            &ctx.interceptor,
            &host,
            &host,
            port,
            &offered,
            None,
            upstream_proxy,
        )
        .await {
            Ok((mut sender, negotiated)) => {
                if negotiated.as_deref() == Some(b"h2") {
                    *proxy_req.uri_mut() = target_uri;
                }
                match &mut sender {
                    UpstreamSender::Http1(s) => s.send_request(proxy_req).await.map_err(|e| e.to_string()),
                    UpstreamSender::Http2(s) => s.send_request(proxy_req).await.map_err(|e| e.to_string()),
                }
            }
            Err(err) => {
                let _ = ctx
                    .storage
                    .record_flow_event_fast(FlowLifecycleEvent::Failed {
                        id: flow_id,
                        error: err.to_string(),
                        duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                    });
                return simple_response(StatusCode::BAD_GATEWAY, &err.to_string());
            }
        }
    } else {
        let target_uri = match format!("http://{authority}{path_and_query}").parse::<Uri>() {
            Ok(u) => u,
            Err(e) => return simple_response(StatusCode::BAD_GATEWAY, &format!("invalid Map Remote URI: {e}")),
        };
        *proxy_req.uri_mut() = target_uri;
        send_plain_http_request(proxy_req, &host, port, conn_shard, ctx).await
    };

    let res = match upstream_res {
        Ok(res) => res,
        Err(err) => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: err.to_string(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            return simple_response(StatusCode::BAD_GATEWAY, &format!("map remote error: {err}"));
        }
    };

    finalize_proxied_response(
        res,
        flow_ctx,
        flow_id,
        started_at_ms,
        start,
        req_bytes_acc,
        req_headers,
        req_body_sample,
        None,
        ctx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_proxied_response(
    upstream_res: Response<Incoming>,
    mut flow_ctx: FlowContext,
    flow_id: FlowId,
    started_at_ms: u64,
    start: Instant,
    req_bytes_acc: Arc<AtomicU64>,
    req_headers: Vec<HeaderPair>,
    req_body_sample: Option<Bytes>,
    plain_throttle: Option<Arc<CompiledThrottleHandle>>,
    ctx: &ProxyContext,
) -> ProxyResponse {
    let ttfb_ms = start.elapsed().as_secs_f64() * 1000.0;
    let (mut res_parts, res_body) = upstream_res.into_parts();
    strip_hop_by_hop_headers(&mut res_parts.headers);

    let mut proxy_res: ProxyResponse = Response::from_parts(res_parts, res_body.boxed());
    match ctx.interceptor.on_response(&mut flow_ctx, &mut proxy_res).await {
        Ok(RuleVerdict::Abort) => {
            let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: "response aborted by rule".to_string(),
                    duration_ms,
                });
            return simple_response(StatusCode::BAD_GATEWAY, "response aborted by rule");
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(flow_id = %flow_id, error = %err, "on_response hook failed");
        }
    }

    let (res_parts, res_inner_body) = proxy_res.into_parts();
    let status = res_parts.status.as_u16();
    let http_version = format_version(res_parts.version);
    let res_headers = extract_headers(&res_parts.headers);
    let content_type = res_parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let _ = ctx
        .storage
        .record_flow_event_fast(FlowLifecycleEvent::ResponseHead {
            id: flow_id,
            status,
            http_version,
            headers: res_headers.clone(),
            content_type: content_type.clone(),
            ttfb_ms,
        });

    let ai_tap = AiResponseTap::maybe_create(
        ctx.ai_store.as_ref(),
        Some(&ctx.storage),
        &flow_ctx.meta,
        &req_headers,
        req_body_sample.as_deref(),
        status,
        content_type.as_deref(),
        None,
    );
    let proto_tap = ProtoBodyTap::maybe_create(
        ctx.proto_service.as_ref(),
        ctx.frame_store.as_ref(),
        flow_id,
        Direction::ServerToClient,
        &flow_ctx.meta.host,
        flow_ctx.meta.port,
        &flow_ctx.meta.path,
        content_type.as_deref(),
        &res_headers,
        true,
    );
    let side_tap = ChainedSideTap::combine(ai_tap, proto_tap);
    let mirror_tap = ctx
        .interceptor
        .resolve_mirror_tap(&flow_ctx, &req_headers, &res_headers);
    let side_tap = ChainedSideTap::combine(side_tap, mirror_tap);

    let res_recorder = ctx
        .storage
        .create_async_blob_recorder(flow_id, BodyPart::Response);
    let storage_for_res = Arc::clone(&ctx.storage);
    let recorded_body = RecordingBody::new(
        res_inner_body,
        res_recorder,
        start,
        Box::new(move |res, total_ms| {
            let req_bytes = req_bytes_acc.load(Ordering::Acquire);
            let (res_bytes, response_body, response_preview, trailers) = match res {
                Ok(finished) => (
                    finished.handle.raw_size,
                    (finished.handle.raw_size > 0).then_some(finished.handle),
                    finished.preview,
                    finished.trailers,
                ),
                Err(_) => (0, None, String::new(), Vec::new()),
            };
            if !trailers.is_empty() {
                let _ = storage_for_res.record_flow_event_fast(
                    FlowLifecycleEvent::ResponseTrailersRecorded {
                        id: flow_id,
                        trailers,
                    },
                );
            }
            let timing = TimingMetrics {
                started_at_ms,
                dns_ms: None,
                tcp_connect_ms: None,
                tls_handshake_ms: None,
                ttfb_ms: Some(ttfb_ms),
                total_ms,
            };
            let _ = storage_for_res.record_flow_event_fast(FlowLifecycleEvent::Completed {
                id: flow_id,
                status: Some(status),
                req_bytes,
                res_bytes,
                response_body,
                response_preview,
                timing,
            });
        }),
    )
    .with_side_tap(side_tap);

    let wrapped_body = if let Some(handle) = plain_throttle {
        ThrottledBody::new(recorded_body, handle, ThrottleDir::Downlink).boxed()
    } else {
        recorded_body.boxed()
    };

    Response::from_parts(res_parts, wrapped_body)
}

pub(crate) async fn prepare_request_body(
    body: Incoming,
    flow_id: FlowId,
    meta: &FlowMeta,
    req_headers: &[HeaderPair],
    start: Instant,
    req_bytes_acc: &Arc<AtomicU64>,
    ctx: &ProxyContext,
) -> (Option<Bytes>, ProxyBody) {
    let should_buffer_for_ai = ctx.ai_store.is_some()
        && meta.method.eq_ignore_ascii_case("POST")
        && AiResponseTap::is_candidate(&meta.method, &meta.path, req_headers);

    if should_buffer_for_ai {
        match body.boxed().collect().await {
            Ok(collected) => {
                let bytes = collected.to_bytes();
                let len = bytes.len() as u64;
                req_bytes_acc.store(len, Ordering::Release);
                if let Some(mut recorder) = ctx
                    .storage
                    .create_async_blob_recorder(flow_id, BodyPart::Request)
                {
                    recorder.feed_chunk(&bytes);
                    let storage = Arc::clone(&ctx.storage);
                    recorder.finish(Box::new(move |res| {
                        if let Ok(finished) = res
                            && finished.handle.raw_size > 0
                        {
                            let _ = storage.record_flow_event_fast(
                                FlowLifecycleEvent::RequestBodyRecorded {
                                    id: flow_id,
                                    body: finished.handle,
                                    preview: finished.preview,
                                },
                            );
                        }
                    }));
                }
                let sample = (bytes.len() <= MAX_AI_REQUEST_CAPTURE_BYTES).then(|| bytes.clone());
                let forward = Full::new(bytes)
                    .map_err(|never| match never {})
                    .boxed();
                return (sample, forward);
            }
            Err(_) => {
                return (
                    None,
                    Empty::<Bytes>::new()
                        .map_err(|never| match never {})
                        .boxed(),
                );
            }
        }
    }

    // Fast path for non-AI traffic: zero buffering, pure streaming pass-through.
    let proto_tap = if ctx.proto_service.is_some() {
        let req_ct = req_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.as_str());
        ProtoBodyTap::maybe_create(
            ctx.proto_service.as_ref(),
            ctx.frame_store.as_ref(),
            flow_id,
            Direction::ClientToServer,
            &meta.host,
            meta.port,
            &meta.path,
            req_ct,
            req_headers,
            false,
        )
    } else {
        None
    };
    let req_recorder = ctx
        .storage
        .create_async_blob_recorder(flow_id, BodyPart::Request);
    let storage_for_req = Arc::clone(&ctx.storage);
    let req_bytes_for_cb = Arc::clone(req_bytes_acc);
    let req_body = RecordingBody::new(
        body.boxed(),
        req_recorder,
        start,
        Box::new(move |res, _elapsed_ms| {
            if let Ok(finished) = res
                && finished.handle.raw_size > 0
            {
                req_bytes_for_cb.store(finished.handle.raw_size, Ordering::Release);
                let _ = storage_for_req.record_flow_event_fast(
                    FlowLifecycleEvent::RequestBodyRecorded {
                        id: flow_id,
                        body: finished.handle,
                        preview: finished.preview,
                    },
                );
            }
        }),
    )
    .with_side_tap(proto_tap)
    .boxed();
    (None, req_body)
}

#[allow(clippy::too_many_arguments)]
fn maybe_serve_local_onboarding(
    flow_id: FlowId,
    started_at_ms: u64,
    start: Instant,
    req_bytes: u64,
    host: &str,
    path: &str,
    is_origin_form: bool,
    user_agent: Option<&str>,
    ctx: &ProxyContext,
) -> Option<ProxyResponse> {
    let host_t = host.trim();
    let is_virtual = host_t.eq_ignore_ascii_case("chls.pro")
        || host_t.eq_ignore_ascii_case("och.local")
        || host_t.eq_ignore_ascii_case("opencharles.local");
    let path_base = path.split('?').next().unwrap_or(path);
    if !is_virtual && !is_origin_form {
        return None;
    }

    match path_base {
        "/ssl" | "/ca.pem" | "/ca.crt" | "/ca.cer" => {
            let pem = Bytes::copy_from_slice(ctx.ca.ca_cert_pem().as_bytes());
            Some(emit_synthetic_response(
                flow_id,
                started_at_ms,
                start,
                req_bytes,
                200,
                "application/x-x509-ca-cert".to_string(),
                vec![HeaderPair::new(
                    "Content-Disposition",
                    "attachment; filename=\"opencharles-ca-cert.pem\"",
                )],
                pem,
                ctx,
            ))
        }
        "/pair" => {
            let html = build_pairing_html(&ctx.ca, user_agent);
            Some(emit_synthetic_response(
                flow_id,
                started_at_ms,
                start,
                req_bytes,
                200,
                "text/html; charset=utf-8".to_string(),
                Vec::new(),
                Bytes::from(html),
                ctx,
            ))
        }
        "/ios.mobileconfig" => {
            let profile = build_ios_mobileconfig(&ctx.ca);
            Some(emit_synthetic_response(
                flow_id,
                started_at_ms,
                start,
                req_bytes,
                200,
                "application/x-apple-aspen-config".to_string(),
                vec![HeaderPair::new(
                    "Content-Disposition",
                    "attachment; filename=\"opencharles-root-ca.mobileconfig\"",
                )],
                Bytes::from(profile),
                ctx,
            ))
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_websocket_plain_http(
    proxy_req: ProxyRequest,
    client_upgrade_fut: Option<hyper::upgrade::OnUpgrade>,
    flow_ctx: FlowContext,
    flow_id: FlowId,
    _started_at_ms: u64,
    start: Instant,
    throttle: Option<Arc<CompiledThrottleHandle>>,
    ctx: &ProxyContext,
) -> ProxyResponse {
    let tcp = match connect_target_tcp(&flow_ctx.meta.host, flow_ctx.meta.port, ctx).await {
        Ok(s) => s,
        Err(err) => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: err.to_string(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            return simple_response(StatusCode::BAD_GATEWAY, &err.to_string());
        }
    };

    let io: Box<dyn och_tls::AsyncIoStream> = if let Some(handle) = throttle {
        Box::new(ThrottledIo::new(tcp, handle))
    } else {
        Box::new(tcp)
    };
    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .handshake(TokioIo::new(io))
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: err.to_string(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            return simple_response(StatusCode::BAD_GATEWAY, &format!("ws upstream handshake failed: {err}"));
        }
    };
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let mut res = match sender.send_request(proxy_req).await {
        Ok(r) => r,
        Err(err) => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: err.to_string(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            return simple_response(StatusCode::BAD_GATEWAY, &format!("ws upstream error: {err}"));
        }
    };

    let ttfb_ms = start.elapsed().as_secs_f64() * 1000.0;
    if res.status() == StatusCode::SWITCHING_PROTOCOLS {
        let upstream_upgrade_fut = hyper::upgrade::on(&mut res);
        return complete_websocket_upgrade(
            res,
            client_upgrade_fut,
            upstream_upgrade_fut,
            flow_id,
            ttfb_ms,
            start,
            ctx,
        );
    }

    let (mut res_parts, res_body) = res.into_parts();
    strip_hop_by_hop_headers(&mut res_parts.headers);
    let headers = extract_headers(&res_parts.headers);
    let status = res_parts.status.as_u16();
    let _ = ctx
        .storage
        .record_flow_event_fast(FlowLifecycleEvent::ResponseHead {
            id: flow_id,
            status,
            http_version: format_version(res_parts.version),
            headers,
            content_type: None,
            ttfb_ms,
        });
    Response::from_parts(res_parts, res_body.boxed())
}

fn complete_websocket_upgrade(
    upstream_res: Response<Incoming>,
    client_upgrade_fut: Option<hyper::upgrade::OnUpgrade>,
    upstream_upgrade_fut: hyper::upgrade::OnUpgrade,
    flow_id: FlowId,
    ttfb_ms: f64,
    start: Instant,
    ctx: &ProxyContext,
) -> ProxyResponse {
    let (res_parts, _body) = upstream_res.into_parts();
    let res_headers = extract_headers(&res_parts.headers);
    let permessage_deflate = res_headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("sec-websocket-extensions")
            && h.value.to_ascii_lowercase().contains("permessage-deflate")
    });

    let _ = ctx
        .storage
        .record_flow_event_fast(FlowLifecycleEvent::ResponseHead {
            id: flow_id,
            status: 101,
            http_version: format_version(res_parts.version),
            headers: res_headers,
            content_type: None,
            ttfb_ms,
        });
    let _ = ctx
        .storage
        .record_flow_event_fast(FlowLifecycleEvent::MetadataAnnotated {
            id: flow_id,
            add_flags: ROW_FLAG_IS_WEBSOCKET,
            ai_model: None,
            rule_badge: None,
            method: None,
            scheme: None,
            host: None,
            port: None,
            path: None,
            url: None,
            request_headers: None,
        });

    if let Some(client_up) = client_upgrade_fut {
        let storage = Arc::clone(&ctx.storage);
        let frame_store = ctx.frame_store.clone();
        tokio::spawn(async move {
            let Ok(client_io) = client_up.await else {
                return;
            };
            let Ok(upstream_io) = upstream_upgrade_fut.await else {
                return;
            };
            let (tx_bytes, rx_bytes) = copy_with_ws_tap(
                TokioIo::new(client_io),
                TokioIo::new(upstream_io),
                flow_id,
                permessage_deflate,
                frame_store,
            )
            .await;
            let _ = storage.record_flow_event_fast(FlowLifecycleEvent::TunnelClosed {
                id: flow_id,
                tx_bytes,
                rx_bytes,
                duration_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        });
    }

    Response::from_parts(res_parts, empty_body())
}

async fn copy_with_ws_tap<C, U>(
    client: C,
    upstream: U,
    flow_id: FlowId,
    permessage_deflate: bool,
    frame_store: Option<Arc<StreamFrameStore>>,
) -> (u64, u64)
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut c_read, mut c_write) = tokio::io::split(client);
    let (mut u_read, mut u_write) = tokio::io::split(upstream);

    let store_c2s = frame_store.clone();
    let c2s = async move {
        let mut tap = WsWireTap::new(Direction::ClientToServer, permessage_deflate);
        let mut buf = [0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            match c_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total += n as u64;
                    if let Some(ref fs) = store_c2s {
                        for frame in tap.push(&buf[..n], now_epoch_ms()) {
                            fs.append_ws_frame(flow_id, frame);
                        }
                    }
                    if u_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = u_write.shutdown().await;
        total
    };

    let store_s2c = frame_store;
    let s2c = async move {
        let mut tap = WsWireTap::new(Direction::ServerToClient, permessage_deflate);
        let mut buf = [0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            match u_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total += n as u64;
                    if let Some(ref fs) = store_s2c {
                        for frame in tap.push(&buf[..n], now_epoch_ms()) {
                            fs.append_ws_frame(flow_id, frame);
                        }
                    }
                    if c_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = c_write.shutdown().await;
        total
    };

    tokio::join!(c2s, s2c)
}

pub(crate) fn is_websocket_upgrade_request(headers: &HeaderMap) -> bool {
    headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

pub(crate) fn strip_hop_by_hop_preserving_upgrade(headers: &mut HeaderMap) {
    headers.remove("keep-alive");
    headers.remove("proxy-authenticate");
    headers.remove("proxy-authorization");
    headers.remove("te");
    headers.remove("trailers");
    headers.remove("transfer-encoding");
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_blocked_response(
    flow_id: FlowId,
    started_at_ms: u64,
    start: Instant,
    req_bytes: u64,
    status: u16,
    reason: &str,
    ctx: &ProxyContext,
) -> ProxyResponse {
    emit_synthetic_response_inner(
        flow_id,
        started_at_ms,
        start,
        req_bytes,
        status,
        "text/plain; charset=utf-8".to_string(),
        Vec::new(),
        Bytes::copy_from_slice(reason.as_bytes()),
        false,
        ctx,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_synthetic_response_with_mirror(
    flow_ctx: &FlowContext,
    req_headers: &[HeaderPair],
    flow_id: FlowId,
    started_at_ms: u64,
    start: Instant,
    req_bytes: u64,
    status: u16,
    content_type: String,
    extra_headers: Vec<HeaderPair>,
    body: Bytes,
    ctx: &ProxyContext,
) -> ProxyResponse {
    ctx.interceptor
        .maybe_mirror_bytes(flow_ctx, req_headers, &extra_headers, &body);
    emit_synthetic_response_inner(
        flow_id,
        started_at_ms,
        start,
        req_bytes,
        status,
        content_type,
        extra_headers,
        body,
        true,
        ctx,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_synthetic_response(
    flow_id: FlowId,
    started_at_ms: u64,
    start: Instant,
    req_bytes: u64,
    status: u16,
    content_type: String,
    extra_headers: Vec<HeaderPair>,
    body: Bytes,
    ctx: &ProxyContext,
) -> ProxyResponse {
    emit_synthetic_response_inner(
        flow_id,
        started_at_ms,
        start,
        req_bytes,
        status,
        content_type,
        extra_headers,
        body,
        true,
        ctx,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_synthetic_response_inner(
    flow_id: FlowId,
    started_at_ms: u64,
    start: Instant,
    req_bytes: u64,
    status: u16,
    content_type: String,
    extra_headers: Vec<HeaderPair>,
    body: Bytes,
    include_mock_header: bool,
    ctx: &ProxyContext,
) -> ProxyResponse {
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);

    let mut builder = Response::builder()
        .status(status_code)
        .header(CONTENT_TYPE, content_type.as_str())
        .header(CONTENT_LENGTH, body.len());
    if include_mock_header {
        builder = builder.header("X-OpenCharles-Mock", "map-local");
    }
    for h in &extra_headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&h.value),
        ) {
            builder = builder.header(name, val);
        }
    }
    let res = builder
        .body(
            Full::new(body.clone())
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap_or_else(|_| simple_response(status_code, "synthetic response error"));

    let res_headers = extract_headers(res.headers());
    let _ = ctx
        .storage
        .record_flow_event_fast(FlowLifecycleEvent::ResponseHead {
            id: flow_id,
            status,
            http_version: "HTTP/1.1".to_string(),
            headers: res_headers,
            content_type: Some(content_type),
            ttfb_ms: elapsed_ms,
        });

    let storage = Arc::clone(&ctx.storage);
    let body_len = body.len() as u64;
    if let Some(mut recorder) = ctx
        .storage
        .create_async_blob_recorder(flow_id, BodyPart::Response)
    {
        recorder.feed_chunk(&body);
        recorder.finish(Box::new(move |finished| {
            let (res_bytes, response_body, response_preview) = match finished {
                Ok(fb) => (
                    fb.handle.raw_size,
                    (fb.handle.raw_size > 0).then_some(fb.handle),
                    fb.preview,
                ),
                Err(_) => (body_len, None, String::new()),
            };
            let _ = storage.record_flow_event_fast(FlowLifecycleEvent::Completed {
                id: flow_id,
                status: Some(status),
                req_bytes,
                res_bytes,
                response_body,
                response_preview,
                timing: TimingMetrics {
                    started_at_ms,
                    ttfb_ms: Some(elapsed_ms),
                    total_ms: elapsed_ms,
                    ..TimingMetrics::default()
                },
            });
        }));
    } else {
        let _ = ctx
            .storage
            .record_flow_event_fast(FlowLifecycleEvent::Completed {
                id: flow_id,
                status: Some(status),
                req_bytes,
                res_bytes: body_len,
                response_body: None,
                response_preview: String::from_utf8_lossy(&body[..body.len().min(4096)]).into_owned(),
                timing: TimingMetrics {
                    started_at_ms,
                    ttfb_ms: Some(elapsed_ms),
                    total_ms: elapsed_ms,
                    ..TimingMetrics::default()
                },
            });
    }

    res
}

pub(crate) fn record_replay_nonce(
    headers: &mut HeaderMap,
    flow_id: FlowId,
    replay_map: &parking_lot::Mutex<HashMap<String, FlowId>>,
) {
    if let Some(val) = headers.remove(REPLAY_NONCE_HEADER)
        && let Ok(nonce) = val.to_str()
    {
        replay_map.lock().insert(nonce.to_string(), flow_id);
    }
}

async fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, OchError> {
    connect_proxy_tcp(host, port).await
}

async fn connect_target_tcp(
    host: &str,
    port: u16,
    ctx: &ProxyContext,
) -> Result<TcpStream, OchError> {
    let spoofed = ctx.interceptor.resolve_dns_spoof(host);
    let dial_host = spoofed.as_deref().unwrap_or(host);
    let upstream_opt = ctx.upstream_proxy.read().clone();
    if let Some(proxy) = upstream_opt
        && !UpstreamProxyConfig::should_bypass_target(dial_host)
    {
        return connect_via_upstream_proxy(&proxy, dial_host, port).await;
    }
    connect_tcp(dial_host, port).await
}

pub(crate) async fn send_plain_http_request(
    mut proxy_req: ProxyRequest,
    host: &str,
    port: u16,
    conn_shard: usize,
    ctx: &ProxyContext,
) -> Result<Response<Incoming>, String> {
    let spoofed = ctx.interceptor.resolve_dns_spoof(host);
    let dial_host = spoofed.as_deref().unwrap_or(host);
    let upstream_opt = ctx.upstream_proxy.read().clone();
    let active_proxy = upstream_opt.filter(|_| !UpstreamProxyConfig::should_bypass_target(dial_host));

    if spoofed.is_none() && active_proxy.is_none() {
        return ctx.http_clients[conn_shard]
            .request(proxy_req)
            .await
            .map_err(|e| e.to_string());
    }

    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else if port == 80 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };

    let Some(proxy) = active_proxy else {
        // DNS Spoofing direct path: dial spoofed address while preserving original Host header.
        let tcp = connect_proxy_tcp(dial_host, port)
            .await
            .map_err(|e| e.to_string())?;
        if !proxy_req.headers().contains_key(HOST)
            && let Ok(hv) = HeaderValue::from_str(&authority)
        {
            proxy_req.headers_mut().insert(HOST, hv);
        }
        let pq = proxy_req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        if let Ok(origin_uri) = pq.parse::<Uri>() {
            *proxy_req.uri_mut() = origin_uri;
        }
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| format!("spoofed upstream HTTP handshake failed: {e}"))?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                tracing::debug!(error = %err, "spoofed upstream HTTP connection ended");
            }
        });
        return sender
            .send_request(proxy_req)
            .await
            .map_err(|e| e.to_string());
    };

    match proxy.scheme {
        UpstreamProxyScheme::Http => {
            let tcp = connect_proxy_tcp(&proxy.host, proxy.port)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(auth_val) = proxy.basic_proxy_auth_header()
                && let Ok(hv) = HeaderValue::from_str(&auth_val)
            {
                proxy_req
                    .headers_mut()
                    .insert(HeaderName::from_static("proxy-authorization"), hv);
            }
            if proxy_req.uri().scheme().is_none() || spoofed.is_some() {
                let target_auth = if dial_host.contains(':') && !dial_host.starts_with('[') {
                    format!("[{dial_host}]:{port}")
                } else if port == 80 {
                    dial_host.to_string()
                } else {
                    format!("{dial_host}:{port}")
                };
                let pq = proxy_req
                    .uri()
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/");
                if let Ok(abs_uri) = format!("http://{target_auth}{pq}").parse::<Uri>() {
                    *proxy_req.uri_mut() = abs_uri;
                }
            }
            let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                .preserve_header_case(true)
                .handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| {
                    format!(
                        "upstream HTTP proxy {} handshake failed: {e}",
                        proxy.display_redacted()
                    )
                })?;
            tokio::spawn(async move {
                if let Err(err) = conn.await {
                    tracing::debug!(error = %err, "upstream HTTP proxy connection ended");
                }
            });
            sender
                .send_request(proxy_req)
                .await
                .map_err(|e| e.to_string())
        }
        UpstreamProxyScheme::Socks5 => {
            let tcp = connect_via_upstream_proxy(&proxy, dial_host, port)
                .await
                .map_err(|e| e.to_string())?;
            if !proxy_req.headers().contains_key(HOST)
                && let Ok(hv) = HeaderValue::from_str(&authority)
            {
                proxy_req.headers_mut().insert(HOST, hv);
            }
            let pq = proxy_req
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/")
                .to_string();
            if let Ok(origin_uri) = pq.parse::<Uri>() {
                *proxy_req.uri_mut() = origin_uri;
            }
            let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                .preserve_header_case(true)
                .handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| {
                    format!(
                        "upstream SOCKS5 proxy {} HTTP handshake failed: {e}",
                        proxy.display_redacted()
                    )
                })?;
            tokio::spawn(async move {
                if let Err(err) = conn.await {
                    tracing::debug!(error = %err, "upstream SOCKS5 HTTP connection ended");
                }
            });
            sender
                .send_request(proxy_req)
                .await
                .map_err(|e| e.to_string())
        }
    }
}

fn resolve_plain_target(
    uri: &Uri,
    headers: &HeaderMap,
    default_target: Option<&(String, u16)>,
) -> Result<(String, u16, String, Uri), String> {
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();

    let (host, port) = if let Some(auth) = uri.authority() {
        parse_authority(auth.as_str(), 80)
    } else if let Some(host_val) = headers.get(HOST).and_then(|v| v.to_str().ok()) {
        let fallback_port = default_target.map_or(80, |(_, p)| *p);
        parse_authority(host_val, fallback_port)
    } else if let Some((h, p)) = default_target {
        (h.clone(), *p)
    } else {
        return Err("HTTP request missing target host".to_string());
    };

    let target_authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let target_uri = format!("http://{target_authority}{path_and_query}")
        .parse::<Uri>()
        .map_err(|e| format!("invalid target URI: {e}"))?;
    Ok((host, port, path_and_query, target_uri))
}

fn parse_authority(authority: &str, default_port: u16) -> (String, u16) {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (ipv6.to_string(), port);
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_string(), port);
    }
    (trimmed.to_string(), default_port)
}

pub(crate) fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let mut dynamic_names = Vec::new();
    for val in headers.get_all(CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let name = token.trim();
                if !name.is_empty() {
                    dynamic_names.push(name.to_ascii_lowercase());
                }
            }
        }
    }
    for name in dynamic_names {
        headers.remove(name.as_str());
    }
    headers.remove(CONNECTION);
    headers.remove("keep-alive");
    headers.remove("proxy-authenticate");
    headers.remove("proxy-authorization");
    headers.remove("te");
    headers.remove("trailers");
    headers.remove("transfer-encoding");
    headers.remove("upgrade");
}

pub(crate) fn extract_headers(headers: &HeaderMap) -> Vec<HeaderPair> {
    headers
        .iter()
        .map(|(k, v)| HeaderPair::new(k.as_str(), v.to_str().unwrap_or("<binary>")))
        .collect()
}

pub(crate) fn format_version(version: Version) -> String {
    match version {
        Version::HTTP_09 => "HTTP/0.9".to_string(),
        Version::HTTP_10 => "HTTP/1.0".to_string(),
        Version::HTTP_11 => "HTTP/1.1".to_string(),
        Version::HTTP_2 => "HTTP/2".to_string(),
        Version::HTTP_3 => "HTTP/3".to_string(),
        _ => "HTTP/?".to_string(),
    }
}

fn empty_body() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

pub(crate) fn simple_response(status: StatusCode, msg: &str) -> ProxyResponse {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::copy_from_slice(msg.as_bytes()))
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("valid simple response")
}
