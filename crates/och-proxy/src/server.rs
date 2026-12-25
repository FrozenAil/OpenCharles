use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use och_ai::AiTraceStore;
use och_cert::CertificateAuthority;
use och_core::{
    BodyPart, FlowId, FlowIdGenerator, FlowLifecycleEvent, FlowMeta, HeaderPair,
    InterceptDecision, OchError, TimingMetrics, TlsMetadata, now_epoch_ms,
};
use och_storage::StorageSink;
use och_tls::{ClientHelloSniffer, DownstreamTlsAcceptor, PrefixedStream, UpstreamTlsProvider};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};

use crate::ai_tap::AiResponseTap;
use crate::body::RecordingBody;
use crate::interceptor::{
    ConnectContext, FlowContext, ProxyBody, ProxyRequest, ProxyResponse, RuleVerdict,
    TrafficInterceptor,
};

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
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8888)),
            strip_alt_svc: true,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

/// Shared dependencies injected into every connection task.
#[derive(Clone)]
pub struct ProxyContext {
    pub ca: Arc<CertificateAuthority>,
    pub downstream_tls: DownstreamTlsAcceptor,
    pub upstream_tls: Arc<dyn UpstreamTlsProvider>,
    pub interceptor: Arc<dyn TrafficInterceptor>,
    pub storage: Arc<dyn StorageSink>,
    pub http_client: Client<HttpConnector, ProxyBody>,
    pub id_gen: Arc<FlowIdGenerator>,
    pub ai_store: Option<Arc<AiTraceStore>>,
    pub replay_map: Arc<parking_lot::Mutex<HashMap<String, FlowId>>>,
}

/// Running handle for an async loopback/LAN proxy server.
pub struct ProxyHandle {
    listen_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ProxyHandle {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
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
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.enforce_http(false);
        let http_client = Client::builder(TokioExecutor::new())
            .http1_preserve_header_case(true)
            .pool_idle_timeout(config.idle_timeout)
            .build(connector);

        let ctx = ProxyContext {
            downstream_tls: DownstreamTlsAcceptor::new(Arc::clone(&ca)),
            ca,
            upstream_tls,
            interceptor,
            storage,
            http_client,
            id_gen: Arc::new(FlowIdGenerator::new()),
            ai_store,
            replay_map,
        };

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
                                let conn_ctx = ctx.clone();
                                tokio::spawn(async move {
                                    serve_client_tcp(stream, client_addr, conn_ctx).await;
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
            shutdown_tx,
            task,
        })
    }
}

async fn serve_client_tcp(stream: TcpStream, client_addr: SocketAddr, ctx: ProxyContext) {
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let ctx = ctx.clone();
        async move { handle_outer_request(req, client_addr, ctx).await }
    });

    if let Err(err) = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .keep_alive(true)
        .serve_connection(io, svc)
        .with_upgrades()
        .await
    {
        let msg = err.to_string();
        if !msg.contains("incomplete message") && !msg.contains("connection closed") {
            tracing::debug!(client = %client_addr, error = %msg, "outer proxy connection ended");
        }
    }
}

async fn handle_outer_request(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    ctx: ProxyContext,
) -> Result<ProxyResponse, hyper::Error> {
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
                    if let Err(err) = handle_connect_tunnel(
                        upgraded,
                        client_addr,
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

    Ok(forward_plain_http(req, client_addr, ctx).await)
}

async fn forward_plain_http(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    ctx: ProxyContext,
) -> ProxyResponse {
    let start = Instant::now();
    let started_at_ms = now_epoch_ms();
    let flow_id = ctx.id_gen.next_id();

    let (mut parts, body) = req.into_parts();
    record_replay_nonce(&mut parts.headers, flow_id, &ctx.replay_map);

    let (host, port, path, target_uri) = match resolve_plain_target(&parts.uri, &parts.headers) {
        Ok(t) => t,
        Err(msg) => return simple_response(StatusCode::BAD_REQUEST, &msg),
    };
    parts.uri = target_uri.clone();
    strip_hop_by_hop_headers(&mut parts.headers);
    parts.headers.remove("proxy-connection");

    let req_headers = extract_headers(&parts.headers);
    let http_version = format_version(parts.version);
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
        process: None,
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

    if is_ca_download_request(&flow_ctx.meta.host, &flow_ctx.meta.path) {
        let pem = Bytes::copy_from_slice(ctx.ca.ca_cert_pem().as_bytes());
        return emit_synthetic_response(
            flow_id,
            started_at_ms,
            start,
            req_bytes_acc.load(Ordering::Acquire),
            200,
            "application/x-x509-ca-cert".to_string(),
            vec![HeaderPair::new(
                "Content-Disposition",
                "attachment; filename=\"opencharles-ca-cert.pem\"",
            )],
            pem,
            &ctx,
        );
    }

    match ctx.interceptor.on_request(&mut flow_ctx, &mut proxy_req).await {
        Ok(RuleVerdict::Continue) => {}
        Ok(RuleVerdict::RespondImmediate { status, reason }) => {
            let st = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
            return simple_response(st, &reason);
        }
        Ok(RuleVerdict::SyntheticResponse {
            status,
            content_type,
            headers,
            body,
        }) => {
            return emit_synthetic_response(
                flow_id,
                started_at_ms,
                start,
                req_bytes_acc.load(Ordering::Acquire),
                status,
                content_type,
                headers,
                body,
                &ctx,
            );
        }
        Ok(RuleVerdict::MapRemote {
            scheme,
            host,
            port,
            path_and_query,
            preserve_host,
            ..
        }) => {
            return forward_map_remote(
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
                &ctx,
            )
            .await;
        }
        Ok(RuleVerdict::Abort) => {
            return simple_response(StatusCode::BAD_GATEWAY, "request aborted by rule");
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
            return simple_response(StatusCode::BAD_GATEWAY, &err.to_string());
        }
    }

    let upstream_res = match ctx.http_client.request(proxy_req).await {
        Ok(res) => res,
        Err(err) => {
            let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: err.to_string(),
                    duration_ms,
                });
            return simple_response(StatusCode::BAD_GATEWAY, &format!("upstream error: {err}"));
        }
    };

    finalize_proxied_response(
        upstream_res,
        flow_ctx,
        flow_id,
        started_at_ms,
        start,
        req_bytes_acc,
        req_headers,
        req_body_sample,
        &ctx,
    )
    .await
}

async fn handle_connect_tunnel(
    upgraded: Upgraded,
    client_addr: SocketAddr,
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
        InterceptDecision::Block { .. } => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: tunnel_flow_id,
                    error: "CONNECT blocked by interceptor".to_string(),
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
async fn run_passthrough_tunnel(
    flow_id: FlowId,
    mut client_stream: PrefixedStream<TokioIo<Upgraded>>,
    client_addr: SocketAddr,
    target_host: String,
    target_port: u16,
    tls_meta: Option<TlsMetadata>,
    started_at_ms: u64,
    start: Instant,
    ctx: ProxyContext,
) -> Result<(), OchError> {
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
        process: None,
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

    let mut upstream_tcp = match connect_tcp(&target_host, target_port).await {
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

    let (tx_bytes, rx_bytes) = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream_tcp)
        .await
        .map_err(OchError::Io)?;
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

enum UpstreamSender {
    Http1(hyper::client::conn::http1::SendRequest<ProxyBody>),
    Http2(hyper::client::conn::http2::SendRequest<ProxyBody>),
}

async fn connect_upstream_sender(
    upstream_tls: &Arc<dyn UpstreamTlsProvider>,
    connect_host: &str,
    tls_host: &str,
    port: u16,
    offered_alpn: &[Vec<u8>],
) -> Result<(UpstreamSender, Option<Vec<u8>>), OchError> {
    let tcp = connect_tcp(connect_host, port).await?;
    let conn = upstream_tls.connect(tcp, tls_host, offered_alpn).await?;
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
            if let Err(err) = connection.await {
                tracing::debug!(error = %err, "upstream H1 connection closed");
            }
        });
        Ok((UpstreamSender::Http1(sender), negotiated))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mitm_tunnel(
    tunnel_flow_id: FlowId,
    client_stream: PrefixedStream<TokioIo<Upgraded>>,
    client_addr: SocketAddr,
    target_host: String,
    target_port: u16,
    tls_meta: Option<TlsMetadata>,
    client_alpn: Vec<String>,
    started_at_ms: u64,
    start: Instant,
    ctx: ProxyContext,
) -> Result<(), OchError> {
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

    // Pre-warm leaf cert and connect upstream TLS concurrently.
    let (cert_res, upstream_res) = tokio::join!(
        ctx.downstream_tls.prepare_host(&cert_host),
        connect_upstream_sender(
            &ctx.upstream_tls,
            &target_host,
            &cert_host,
            target_port,
            &offered_alpn,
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
                process: None,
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

    let svc = service_fn(move |req: Request<Incoming>| {
        let ctx = ctx.clone();
        let shared_sender = Arc::clone(&shared_sender);
        let target_host = Arc::clone(&target_host_arc);
        let cert_host = Arc::clone(&cert_host_arc);
        let mitm_tls = Arc::clone(&mitm_tls_arc);
        let offered_alpn = Arc::clone(&alpn_arc);
        async move {
            Ok::<_, hyper::Error>(
                forward_mitm_request(
                    req,
                    client_addr,
                    &target_host,
                    &cert_host,
                    target_port,
                    (*mitm_tls).clone(),
                    &offered_alpn,
                    shared_sender,
                    is_h2,
                    ctx,
                )
                .await,
            )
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
    req: Request<Incoming>,
    client_addr: SocketAddr,
    target_host: &str,
    cert_host: &str,
    target_port: u16,
    tls_meta: TlsMetadata,
    offered_alpn: &[Vec<u8>],
    shared_sender: Arc<Mutex<Option<UpstreamSender>>>,
    is_h2: bool,
    ctx: ProxyContext,
) -> ProxyResponse {
    let start = Instant::now();
    let started_at_ms = now_epoch_ms();
    let flow_id = ctx.id_gen.next_id();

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
    strip_hop_by_hop_headers(&mut parts.headers);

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
        process: None,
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

    if is_ca_download_request(&flow_ctx.meta.host, &flow_ctx.meta.path) {
        let pem = Bytes::copy_from_slice(ctx.ca.ca_cert_pem().as_bytes());
        return emit_synthetic_response(
            flow_id,
            started_at_ms,
            start,
            req_bytes_acc.load(Ordering::Acquire),
            200,
            "application/x-x509-ca-cert".to_string(),
            vec![HeaderPair::new(
                "Content-Disposition",
                "attachment; filename=\"opencharles-ca-cert.pem\"",
            )],
            pem,
            &ctx,
        );
    }

    match ctx.interceptor.on_request(&mut flow_ctx, &mut proxy_req).await {
        Ok(RuleVerdict::Continue) => {}
        Ok(RuleVerdict::RespondImmediate { status, reason }) => {
            let st = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
            return simple_response(st, &reason);
        }
        Ok(RuleVerdict::SyntheticResponse {
            status,
            content_type,
            headers,
            body,
        }) => {
            return emit_synthetic_response(
                flow_id,
                started_at_ms,
                start,
                req_bytes_acc.load(Ordering::Acquire),
                status,
                content_type,
                headers,
                body,
                &ctx,
            );
        }
        Ok(RuleVerdict::MapRemote {
            scheme,
            host,
            port,
            path_and_query,
            preserve_host,
            ..
        }) => {
            return forward_map_remote(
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
                &ctx,
            )
            .await;
        }
        Ok(RuleVerdict::Abort) => {
            return simple_response(StatusCode::BAD_GATEWAY, "request aborted by rule");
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
            match connect_upstream_sender(
                &ctx.upstream_tls,
                target_host,
                cert_host,
                target_port,
                offered_alpn,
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
                    return simple_response(StatusCode::BAD_GATEWAY, &err.to_string());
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
            return simple_response(StatusCode::BAD_GATEWAY, &format!("upstream error: {err}"));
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
        &ctx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn forward_map_remote(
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
        match connect_upstream_sender(&ctx.upstream_tls, &host, &host, port, &offered).await {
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
        ctx.http_client
            .request(proxy_req)
            .await
            .map_err(|e| e.to_string())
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
        ctx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finalize_proxied_response(
    upstream_res: Response<Incoming>,
    mut flow_ctx: FlowContext,
    flow_id: FlowId,
    started_at_ms: u64,
    start: Instant,
    req_bytes_acc: Arc<AtomicU64>,
    req_headers: Vec<HeaderPair>,
    req_body_sample: Option<Bytes>,
    ctx: &ProxyContext,
) -> ProxyResponse {
    let ttfb_ms = start.elapsed().as_secs_f64() * 1000.0;
    let (mut res_parts, res_body) = upstream_res.into_parts();
    strip_hop_by_hop_headers(&mut res_parts.headers);

    let mut proxy_res: ProxyResponse = Response::from_parts(res_parts, res_body.boxed());
    if let Err(err) = ctx.interceptor.on_response(&mut flow_ctx, &mut proxy_res).await {
        tracing::warn!(flow_id = %flow_id, error = %err, "on_response hook failed");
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
            headers: res_headers,
            content_type: content_type.clone(),
            ttfb_ms,
        });

    let ai_tap = AiResponseTap::maybe_create(
        ctx.ai_store.as_ref(),
        &flow_ctx.meta,
        &req_headers,
        req_body_sample.as_deref(),
        status,
        content_type.as_deref(),
        None,
    );

    let res_recorder = ctx
        .storage
        .create_async_blob_recorder(flow_id, BodyPart::Response);
    let storage_for_res = Arc::clone(&ctx.storage);
    let wrapped_body = RecordingBody::new(
        res_inner_body,
        res_recorder,
        start,
        Box::new(move |res, total_ms| {
            let req_bytes = req_bytes_acc.load(Ordering::Acquire);
            let (res_bytes, response_body, response_preview) = match res {
                Ok(finished) => (
                    finished.handle.raw_size,
                    (finished.handle.raw_size > 0).then_some(finished.handle),
                    finished.preview,
                ),
                Err(_) => (0, None, String::new()),
            };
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
    .with_side_tap(ai_tap)
    .boxed();

    Response::from_parts(res_parts, wrapped_body)
}

async fn prepare_request_body(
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
    .boxed();
    (None, req_body)
}

fn is_ca_download_request(host: &str, path: &str) -> bool {
    let host_l = host.trim().to_ascii_lowercase();
    let path_base = path.split('?').next().unwrap_or(path);
    matches!(host_l.as_str(), "chls.pro" | "och.local" | "opencharles.local")
        && matches!(path_base, "/ssl" | "/ca.pem" | "/ca.crt" | "/ca.cer")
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
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);

    let mut builder = Response::builder()
        .status(status_code)
        .header(CONTENT_TYPE, content_type.as_str())
        .header(CONTENT_LENGTH, body.len())
        .header("X-OpenCharles-Mock", "map-local");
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

fn record_replay_nonce(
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
    let trimmed = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());

    // Try IPv4 loopback first for "localhost" to avoid macOS IPv6 [::1] connect-refused latency.
    if trimmed.eq_ignore_ascii_case("localhost") {
        let v4 = SocketAddr::from(([127, 0, 0, 1], port));
        if let Ok(stream) = TcpStream::connect(v4).await {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
    }

    let addr = if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    };
    let stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| OchError::proxy(format!("TCP connect to {addr} failed: {e}")))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn resolve_plain_target(
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<(String, u16, String, Uri), String> {
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();

    let (host, port) = if let Some(auth) = uri.authority() {
        parse_authority(auth.as_str(), 80)
    } else if let Some(host_val) = headers.get(HOST).and_then(|v| v.to_str().ok()) {
        parse_authority(host_val, 80)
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

fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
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

fn extract_headers(headers: &HeaderMap) -> Vec<HeaderPair> {
    headers
        .iter()
        .map(|(k, v)| HeaderPair::new(k.as_str(), v.to_str().unwrap_or("<binary>")))
        .collect()
}

fn format_version(version: Version) -> String {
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

fn simple_response(status: StatusCode, msg: &str) -> ProxyResponse {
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
