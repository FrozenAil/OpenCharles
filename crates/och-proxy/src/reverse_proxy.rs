use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use http::header::{HOST, HeaderValue};
use http::{Request, StatusCode, Uri};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use och_core::{FlowLifecycleEvent, FlowMeta, OchError, ROW_FLAG_IS_THROTTLED, now_epoch_ms};
use och_rules::ReverseProxyRule;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::interceptor::{FlowContext, ProxyRequest, ProxyResponse, RuleVerdict};
use crate::server::{
    ConnProcessHandle, ProxyContext, ProxySvcError, UpstreamSender, connect_upstream_sender,
    emit_blocked_response, emit_synthetic_response_with_mirror, extract_headers,
    finalize_proxied_response, format_version, forward_map_remote, forward_websocket_plain_http,
    is_websocket_upgrade_request, prepare_request_body, record_replay_nonce,
    send_plain_http_request, simple_response, strip_hop_by_hop_headers,
    strip_hop_by_hop_preserving_upgrade,
};
use crate::throttle_io::{ThrottleDir, ThrottledBody, sleep_half_rtt};

/// Runtime status snapshot of one configured Reverse Proxy mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseProxyStatus {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub local_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_addr: Option<String>,
    pub remote_scheme: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub preserve_host: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct RunningReverseProxy {
    rule: ReverseProxyRule,
    allow_lan: bool,
    bound_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Manages dynamically started/stopped local reverse proxy listeners sharing the main [`ProxyContext`].
pub struct ReverseProxyManager {
    ctx: ProxyContext,
    running: Mutex<HashMap<String, RunningReverseProxy>>,
    last_errors: Mutex<HashMap<String, String>>,
    configured: Mutex<Vec<ReverseProxyRule>>,
    enabled: Mutex<bool>,
}

impl ReverseProxyManager {
    pub fn new(ctx: ProxyContext) -> Self {
        Self {
            ctx,
            running: Mutex::new(HashMap::new()),
            last_errors: Mutex::new(HashMap::new()),
            configured: Mutex::new(Vec::new()),
            enabled: Mutex::new(true),
        }
    }

    /// Reconciles active listeners against `rules`, starting added/changed mappings and stopping removed ones.
    pub async fn sync_rules(
        &self,
        enabled: bool,
        rules: &[ReverseProxyRule],
        allow_lan: bool,
    ) -> Result<Vec<ReverseProxyStatus>, OchError> {
        *self.configured.lock() = rules.to_vec();
        *self.enabled.lock() = enabled;

        let desired: HashMap<&str, &ReverseProxyRule> = if enabled {
            rules
                .iter()
                .filter(|r| r.enabled)
                .map(|r| (r.id.as_str(), r))
                .collect()
        } else {
            HashMap::new()
        };

        let mut to_stop = Vec::new();
        {
            let mut running = self.running.lock();
            let existing_ids: Vec<String> = running.keys().cloned().collect();
            for id in existing_ids {
                let needs_restart = match desired.get(id.as_str()) {
                    None => true,
                    Some(wanted) => {
                        let cur = &running[&id];
                        cur.rule != **wanted || cur.allow_lan != allow_lan
                    }
                };
                if needs_restart && let Some(entry) = running.remove(&id) {
                    to_stop.push(entry);
                }
            }
        }
        for entry in to_stop {
            let _ = entry.shutdown_tx.send(true);
            let _ = entry.task.await;
        }

        let mut seen_ids = HashSet::new();
        let mut errors = HashMap::new();
        for rule in rules {
            seen_ids.insert(rule.id.as_str());
            if !enabled || !rule.enabled {
                continue;
            }
            if self.running.lock().contains_key(&rule.id) {
                continue;
            }
            match spawn_reverse_proxy_listener(rule.clone(), allow_lan, self.ctx.clone()).await {
                Ok(handle) => {
                    self.running.lock().insert(rule.id.clone(), handle);
                }
                Err(err) => {
                    tracing::warn!(rule_id = %rule.id, port = rule.local_port, error = %err, "failed to bind reverse proxy listener");
                    errors.insert(rule.id.clone(), err.to_string());
                }
            }
        }
        *self.last_errors.lock() = errors;

        Ok(self.list_status())
    }

    pub fn list_status(&self) -> Vec<ReverseProxyStatus> {
        let configured = self.configured.lock().clone();
        let enabled = *self.enabled.lock();
        let running = self.running.lock();
        let errors = self.last_errors.lock();
        configured
            .into_iter()
            .map(|rule| {
                let bound_addr = running.get(&rule.id).map(|r| r.bound_addr.to_string());
                let error = errors.get(&rule.id).cloned();
                ReverseProxyStatus {
                    enabled: enabled && rule.enabled,
                    id: rule.id,
                    name: rule.name,
                    local_port: rule.local_port,
                    bound_addr,
                    remote_scheme: rule.remote_scheme,
                    remote_host: rule.remote_host,
                    remote_port: rule.remote_port,
                    preserve_host: rule.preserve_host,
                    error,
                }
            })
            .collect()
    }

    pub fn bound_addr_for(&self, id: &str) -> Option<SocketAddr> {
        self.running.lock().get(id).map(|r| r.bound_addr)
    }

    pub async fn shutdown_all(&self) {
        let entries: Vec<RunningReverseProxy> = self.running.lock().drain().map(|(_, v)| v).collect();
        for entry in entries {
            let _ = entry.shutdown_tx.send(true);
            let _ = entry.task.await;
        }
    }
}

async fn spawn_reverse_proxy_listener(
    rule: ReverseProxyRule,
    allow_lan: bool,
    ctx: ProxyContext,
) -> Result<RunningReverseProxy, OchError> {
    let bind_ip = if allow_lan {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    let bind_addr = SocketAddr::new(bind_ip, rule.local_port);
    let listener = TcpListener::bind(bind_addr).await?;
    let bound_addr = listener.local_addr()?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let rule_for_task = rule.clone();
    let task = tokio::spawn(async move {
        let rule_arc = Arc::new(rule_for_task);
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, client_addr)) = accepted else {
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let conn_ctx = ctx.clone();
                    let rule_conn = Arc::clone(&rule_arc);
                    let server_local_addr = stream.local_addr().ok();
                    let conn_process = match (conn_ctx.process_resolver.as_ref(), server_local_addr) {
                        (Some(resolver), Some(local)) => ConnProcessHandle::spawn_background(
                            Arc::clone(resolver),
                            client_addr,
                            local,
                            Arc::clone(&conn_ctx.storage),
                        ),
                        _ => ConnProcessHandle::resolved(None),
                    };
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let ctx = conn_ctx.clone();
                            let rule = Arc::clone(&rule_conn);
                            let cp = conn_process.clone();
                            async move { handle_reverse_proxy_request(req, client_addr, cp, rule, ctx).await }
                        });
                        if let Err(err) = hyper::server::conn::http1::Builder::new()
                            .preserve_header_case(true)
                            .keep_alive(true)
                            .serve_connection(TokioIo::new(stream), svc)
                            .with_upgrades()
                            .await
                        {
                            let msg = err.to_string();
                            if !msg.contains("incomplete message")
                                && !msg.contains("connection closed")
                                && !msg.contains("connection reset")
                            {
                                tracing::debug!(error = %msg, "reverse proxy connection ended");
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(RunningReverseProxy {
        rule,
        allow_lan,
        bound_addr,
        shutdown_tx,
        task,
    })
}

async fn handle_reverse_proxy_request(
    mut req: Request<Incoming>,
    client_addr: SocketAddr,
    conn_process: ConnProcessHandle,
    rule: Arc<ReverseProxyRule>,
    ctx: ProxyContext,
) -> Result<ProxyResponse, ProxySvcError> {
    let start = Instant::now();
    let started_at_ms = now_epoch_ms();
    let flow_id = ctx.id_gen.next_id();

    let is_ws_upgrade = is_websocket_upgrade_request(req.headers());
    let client_upgrade_fut = is_ws_upgrade.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, body) = req.into_parts();
    record_replay_nonce(&mut parts.headers, flow_id, &ctx.replay_map);

    let scheme = rule.remote_scheme.trim().to_ascii_lowercase();
    let is_https = scheme == "https";
    let default_port = if is_https { 443 } else { 80 };
    let host = rule.remote_host.trim().to_string();
    let port = rule.remote_port;
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();
    let full_url = format!("{scheme}://{authority}{path_and_query}");

    if !rule.preserve_host
        && let Ok(hv) = HeaderValue::from_str(&authority)
    {
        parts.headers.insert(HOST, hv);
    }
    if is_ws_upgrade {
        strip_hop_by_hop_preserving_upgrade(&mut parts.headers);
    } else {
        strip_hop_by_hop_headers(&mut parts.headers);
    }
    parts.headers.remove("proxy-connection");

    parts.uri = if is_https {
        path_and_query.parse::<Uri>().unwrap_or(parts.uri)
    } else {
        full_url.parse::<Uri>().unwrap_or(parts.uri)
    };

    let req_headers = extract_headers(&parts.headers);
    let http_version = format_version(parts.version);
    let initial_proc = conn_process.peek();
    let meta = FlowMeta {
        id: flow_id,
        scheme: scheme.clone(),
        method: parts.method.to_string(),
        host: host.clone(),
        port,
        path: path_and_query.clone(),
        url: full_url,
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
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "connection closed by rule",
            ));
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
                flow_id.as_u64() as usize & 7,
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

    if !is_https && is_ws_upgrade {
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

    let upstream_res = if is_https {
        let target_uri = flow_ctx
            .meta
            .url
            .parse::<Uri>()
            .unwrap_or_else(|_| proxy_req.uri().clone());
        let offered = vec![b"http/1.1".to_vec()];
        let upstream_proxy = ctx.upstream_proxy.read().clone();
        match connect_upstream_sender(
            &ctx.upstream_tls,
            &ctx.interceptor,
            &flow_ctx.meta.host,
            &flow_ctx.meta.host,
            flow_ctx.meta.port,
            &offered,
            throttle,
            upstream_proxy,
        )
        .await
        {
            Ok((mut sender, negotiated)) => {
                if negotiated.as_deref() == Some(b"h2") {
                    *proxy_req.uri_mut() = target_uri;
                }
                match &mut sender {
                    UpstreamSender::Http1(s) => s.send_request(proxy_req).await.map_err(|e| e.to_string()),
                    UpstreamSender::Http2(s) => s.send_request(proxy_req).await.map_err(|e| e.to_string()),
                }
            }
            Err(err) => Err(err.to_string()),
        }
    } else {
        send_plain_http_request(
            proxy_req,
            &flow_ctx.meta.host,
            flow_ctx.meta.port,
            flow_id.as_u64() as usize & 7,
            &ctx,
        )
        .await
    };

    let res = match upstream_res {
        Ok(res) => res,
        Err(err) => {
            let _ = ctx
                .storage
                .record_flow_event_fast(FlowLifecycleEvent::Failed {
                    id: flow_id,
                    error: err.clone(),
                    duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            return Ok(simple_response(
                StatusCode::BAD_GATEWAY,
                &format!("reverse proxy upstream error: {err}"),
            ));
        }
    };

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
