use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use och_ai::{AiTraceFilter, AiTraceStore, diff_prompts};
use och_cert::CertificateAuthority;
use och_core::{BodyPart, FlowId, OchError, ViewportQuery, now_epoch_ms};
use och_mcp::ReplayFlowParams;
use och_proto::{ProtoService, StreamFrameStore, StructuredBodyInspection};
use och_proxy::{
    BreakpointEdit, BreakpointQueue, BreakpointResolution, ReverseProxyManager, UpstreamProxyConfig,
};
use och_redact::Redactor;
use och_rules::{RuleEngine, RuleEntry, RuleToolKind, SslProxyingConfig};
use och_script::ScriptPool;
use och_storage::StorageEngine;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};

use crate::desktop_ops::{
    BlobWindow, CasBlobWindow, ComposeDraft, build_ca_trust_info, build_lan_pairing_info,
    compose_init_with_deps, execute_compose_draft_wrapper, export_curl_with_deps,
    inspect_grpc_flow_with_deps, inspect_structured_body_with_deps, read_stream_frames_with_deps,
};
use crate::execute_replay_flow;

/// Discovery record written to `<data_dir>/run/daemon.json` (`0600`) while `opencharlesd` runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonDiscovery {
    pub pid: u32,
    pub proxy_addr: String,
    pub control_addr: String,
    pub auth_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_addr: Option<String>,
    pub started_at_ms: u64,
    pub version: String,
}

/// Shared backend handles exposed through the loopback Bearer Control API.
#[derive(Clone)]
pub struct ControlApiState {
    pub auth_token: String,
    pub data_dir: PathBuf,
    pub proxy_addr: Arc<parking_lot::RwLock<SocketAddr>>,
    pub mcp_addr: Arc<parking_lot::RwLock<Option<SocketAddr>>>,
    pub allow_lan: Arc<AtomicBool>,
    pub upstream_proxy: Arc<parking_lot::RwLock<Option<UpstreamProxyConfig>>>,
    pub ca: Arc<CertificateAuthority>,
    pub ca_cert_path: PathBuf,
    pub ai_traces: Arc<AiTraceStore>,
    pub strip_alt_svc: Arc<AtomicBool>,
    pub replay_map: Arc<parking_lot::Mutex<HashMap<String, FlowId>>>,
    pub viewport_query: Arc<parking_lot::RwLock<ViewportQuery>>,
    pub query_seq: Arc<AtomicU64>,
    pub storage: Arc<StorageEngine>,
    pub rules: Arc<RuleEngine>,
    pub breakpoints: Arc<BreakpointQueue>,
    pub proto: Arc<ProtoService>,
    pub frame_store: Arc<StreamFrameStore>,
    pub scripts: Arc<ScriptPool>,
    pub reverse_proxies: Arc<ReverseProxyManager>,
    pub frame_tx: broadcast::Sender<Bytes>,
    pub current_frame: Arc<dyn Fn() -> Bytes + Send + Sync>,
}

/// Running handle for the loopback Bearer Control API server.
pub struct ControlApiHandle {
    listen_addr: SocketAddr,
    auth_token: String,
    daemon_json_path: Option<PathBuf>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ControlApiHandle {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }

    pub fn daemon_json_path(&self) -> Option<&Path> {
        self.daemon_json_path.as_deref()
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
        if let Some(ref p) = self.daemon_json_path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Loopback HTTP/1.1 Bearer client connecting a desktop shell to an already-running `opencharlesd`.
#[derive(Debug, Clone)]
pub struct RemoteDaemonClient {
    discovery: DaemonDiscovery,
    control_addr: SocketAddr,
    auth_header: String,
}

impl RemoteDaemonClient {
    pub fn new(discovery: DaemonDiscovery, control_addr: SocketAddr) -> Self {
        let auth_header = format!("Bearer {}", discovery.auth_token);
        Self {
            discovery,
            control_addr,
            auth_header,
        }
    }

    pub fn discovery(&self) -> &DaemonDiscovery {
        &self.discovery
    }

    pub fn pid(&self) -> u32 {
        self.discovery.pid
    }

    pub fn proxy_addr(&self) -> &str {
        &self.discovery.proxy_addr
    }

    pub fn control_addr(&self) -> SocketAddr {
        self.control_addr
    }

    pub fn mcp_addr(&self) -> Option<&str> {
        self.discovery.mcp_addr.as_deref()
    }

    async fn send_raw(
        &self,
        method: Method,
        path_and_query: &str,
        body: Bytes,
        timeout: Duration,
    ) -> Result<(StatusCode, HeaderMap, Bytes), OchError> {
        let auth = self.auth_header.clone();
        let addr = self.control_addr;
        let uri = path_and_query.to_string();
        let fut = async move {
            let stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| OchError::proxy(format!("daemon control handshake failed: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut builder = Request::builder()
                .method(method)
                .uri(uri)
                .header(http::header::HOST, addr.to_string())
                .header(AUTHORIZATION, auth);
            if !body.is_empty() {
                builder = builder.header(CONTENT_TYPE, "application/json");
            }
            let req = builder
                .body(Full::new(body))
                .map_err(|e| OchError::proxy(format!("daemon request build failed: {e}")))?;
            let res = sender
                .send_request(req)
                .await
                .map_err(|e| OchError::proxy(format!("daemon control request failed: {e}")))?;
            let status = res.status();
            let headers = res.headers().clone();
            let data = res
                .into_body()
                .collect()
                .await
                .map_err(|e| OchError::proxy(format!("daemon control response read failed: {e}")))?
                .to_bytes();
            Ok((status, headers, data))
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| OchError::proxy("daemon control API request timed out"))?
    }

    pub async fn health(&self, timeout: Duration) -> Result<Value, OchError> {
        let (status, _, data) = self
            .send_raw(Method::GET, "/v1/health", Bytes::new(), timeout)
            .await?;
        if !status.is_success() {
            return Err(OchError::proxy(format!("daemon health check failed: {status}")));
        }
        serde_json::from_slice(&data)
            .map_err(|e| OchError::protocol(format!("invalid daemon health JSON: {e}")))
    }

    pub async fn get_bytes(&self, path_and_query: &str) -> Result<(HeaderMap, Bytes), OchError> {
        let (status, headers, data) = self
            .send_raw(
                Method::GET,
                path_and_query,
                Bytes::new(),
                Duration::from_secs(5),
            )
            .await?;
        if !status.is_success() {
            let msg = String::from_utf8_lossy(&data);
            return Err(OchError::proxy(format!(
                "daemon GET {path_and_query} returned {status}: {msg}"
            )));
        }
        Ok((headers, data))
    }

    pub async fn post_rpc_value(&self, method: &str, params: &Value) -> Result<Value, OchError> {
        let body = serde_json::to_vec(params)
            .map_err(|e| OchError::invalid_input(format!("serialize RPC params: {e}")))?;
        let (status, _, data) = self
            .send_raw(
                Method::POST,
                &format!("/v1/rpc/{method}"),
                Bytes::from(body),
                Duration::from_secs(15),
            )
            .await?;
        if !status.is_success() {
            let err_val: Value = serde_json::from_slice(&data).unwrap_or_else(|_| json!({}));
            let msg = err_val
                .get("error")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| String::from_utf8_lossy(&data).into_owned());
            return Err(OchError::proxy(format!("daemon RPC {method} failed: {msg}")));
        }
        serde_json::from_slice(&data)
            .map_err(|e| OchError::protocol(format!("invalid RPC {method} response JSON: {e}")))
    }

    pub async fn post_rpc<T: DeserializeOwned>(
        &self,
        method: &str,
        params: &Value,
    ) -> Result<T, OchError> {
        let val = self.post_rpc_value(method, params).await?;
        serde_json::from_value(val)
            .map_err(|e| OchError::protocol(format!("decode RPC {method} payload failed: {e}")))
    }

    pub async fn set_viewport_query_and_fetch(
        &self,
        query: &ViewportQuery,
    ) -> Result<Bytes, OchError> {
        let body = serde_json::to_vec(query)
            .map_err(|e| OchError::invalid_input(format!("serialize viewport query: {e}")))?;
        let (status, _, data) = self
            .send_raw(
                Method::POST,
                "/v1/viewport/query",
                Bytes::from(body),
                Duration::from_secs(5),
            )
            .await?;
        if !status.is_success() {
            return Err(OchError::proxy(format!(
                "daemon viewport query failed: {status}"
            )));
        }
        Ok(data)
    }

    /// Fetches a single `OCHV v1.1` viewport frame snapshot from `/v1/viewport/stream`.
    pub async fn fetch_viewport_frame(&self) -> Result<Bytes, OchError> {
        let (_, data) = self.get_bytes("/v1/viewport/stream").await?;
        if data.len() >= 4 {
            let len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
            if data.len() >= 4 + len {
                return Ok(data.slice(4..4 + len));
            }
        }
        Ok(data)
    }

    pub async fn read_flow_blob_window(
        &self,
        flow_id: FlowId,
        part: BodyPart,
        offset: u64,
        limit: usize,
        redact: bool,
    ) -> Result<BlobWindow, OchError> {
        let part_str = match part {
            BodyPart::Request => "request",
            BodyPart::Response => "response",
        };
        let path = format!(
            "/v1/blob/flow/{}/{part_str}?offset={offset}&limit={limit}&redact={}",
            flow_id.as_u64(),
            if redact { "1" } else { "0" }
        );
        let (headers, bytes) = self.get_bytes(&path).await?;
        let raw_size = headers
            .get("x-och-raw-size")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(bytes.len() as u64);
        let captured_size = headers
            .get("x-och-captured-size")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(raw_size);
        let truncated = headers
            .get("x-och-truncated")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s == "true");
        let content_type = headers
            .get("x-och-content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        Ok(BlobWindow {
            bytes,
            content_type,
            raw_size,
            captured_size,
            truncated,
        })
    }

    pub async fn read_cas_blob_window(
        &self,
        hash_hex: &str,
        offset: u64,
        limit: usize,
    ) -> Result<CasBlobWindow, OchError> {
        let path = format!("/v1/blob/cas/{hash_hex}?offset={offset}&limit={limit}");
        let (headers, bytes) = self.get_bytes(&path).await?;
        let total_size = headers
            .get("x-och-raw-size")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(bytes.len() as u64);
        Ok(CasBlobWindow { bytes, total_size })
    }

    pub async fn inspect_structured_body(
        &self,
        flow_id: FlowId,
        part: BodyPart,
        redacted: bool,
    ) -> Result<StructuredBodyInspection, OchError> {
        let part_str = match part {
            BodyPart::Request => "request",
            BodyPart::Response => "response",
        };
        self.post_rpc(
            "body_inspect_structured",
            &json!({
                "flow_id": flow_id.as_u64(),
                "part": part_str,
                "redacted": redacted,
            }),
        )
        .await
    }
}

/// Probes `<data_dir>/run/daemon.json` and returns a live [`RemoteDaemonClient`] if healthy.
/// Removes stale `daemon.json` files when the recorded PID is dead or health check fails.
pub async fn probe_existing_daemon(data_dir: &Path) -> Option<RemoteDaemonClient> {
    let daemon_path = data_dir.join("run").join("daemon.json");
    let raw = fs::read_to_string(&daemon_path).ok()?;
    let Ok(disc) = serde_json::from_str::<DaemonDiscovery>(&raw) else {
        let _ = fs::remove_file(&daemon_path);
        return None;
    };
    let Ok(control_addr) = disc.control_addr.parse::<SocketAddr>() else {
        let _ = fs::remove_file(&daemon_path);
        return None;
    };
    if !control_addr.ip().is_loopback() || !is_pid_alive(disc.pid) {
        let _ = fs::remove_file(&daemon_path);
        return None;
    }
    let client = RemoteDaemonClient::new(disc, control_addr);
    if client.health(Duration::from_millis(150)).await.is_ok() {
        Some(client)
    } else {
        let _ = fs::remove_file(&daemon_path);
        None
    }
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        // Signal 0 checks existence without sending any signal.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        err.raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// Generates a strong hex bearer token without pulling in an external `rand` crate.
pub fn generate_control_token() -> String {
    let seed = format!(
        "{}:{}:{}",
        std::process::id(),
        now_epoch_ms(),
        std::time::Instant::now().elapsed().as_nanos()
    );
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    hasher.update(b"opencharles-control-api-v1");
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Starts the loopback-only Bearer-authenticated Control API and optionally writes `daemon.json` (`0600`).
pub async fn start_control_api(
    bind_addr: SocketAddr,
    state: ControlApiState,
    data_dir: Option<&Path>,
) -> Result<ControlApiHandle, OchError> {
    if !bind_addr.ip().is_loopback() {
        return Err(OchError::config("Control API must bind strictly to loopback"));
    }
    let listener = TcpListener::bind(bind_addr).await?;
    let listen_addr = listener.local_addr()?;
    let auth_token = state.auth_token.clone();

    let daemon_json_path = if let Some(dir) = data_dir {
        let run_dir = dir.join("run");
        fs::create_dir_all(&run_dir)?;
        let path = run_dir.join("daemon.json");
        let disc = DaemonDiscovery {
            pid: std::process::id(),
            proxy_addr: state.proxy_addr.read().to_string(),
            control_addr: listen_addr.to_string(),
            auth_token: auth_token.clone(),
            mcp_addr: state.mcp_addr.read().map(|a| a.to_string()),
            started_at_ms: now_epoch_ms(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        };
        let encoded = serde_json::to_vec_pretty(&disc)
            .map_err(|e| OchError::config(format!("serialize daemon.json: {e}")))?;
        fs::write(&path, encoded)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Some(path)
    } else {
        None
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
                    let Ok((stream, _peer)) = accepted else {
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let st = state.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let st = st.clone();
                            async move { Ok::<_, hyper::Error>(handle_control_request(req, st).await) }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    Ok(ControlApiHandle {
        listen_addr,
        auth_token,
        daemon_json_path,
        shutdown_tx,
        task,
    })
}

async fn handle_control_request(
    req: Request<Incoming>,
    state: ControlApiState,
) -> Response<Full<Bytes>> {
    let expected = format!("Bearer {}", state.auth_token);
    let authorized = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| constant_time_eq(v.as_bytes(), expected.as_bytes()));
    if !authorized {
        return json_response(StatusCode::UNAUTHORIZED, &json!({ "error": "unauthorized" }));
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query_str = req.uri().query().unwrap_or("").to_string();

    if method == Method::GET && path == "/v1/health" {
        return json_response(
            StatusCode::OK,
            &json!({
                "ok": true,
                "pid": std::process::id(),
                "proxy_addr": state.proxy_addr.read().to_string(),
                "allow_lan": state.allow_lan.load(Ordering::Acquire),
                "pending_breakpoints": state.breakpoints.pending_count(),
                "version": env!("CARGO_PKG_VERSION"),
            }),
        );
    }

    if method == Method::GET && path == "/v1/viewport/stream" {
        let frame = (state.current_frame)();
        let mut out = Vec::with_capacity(4 + frame.len());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&frame);
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(Full::new(Bytes::from(out)))
            .expect("valid viewport stream response");
    }

    if method == Method::POST && path == "/v1/viewport/query" {
        let body = req
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let query: ViewportQuery = serde_json::from_slice(&body).unwrap_or_default();
        *state.viewport_query.write() = query;
        state.query_seq.fetch_add(1, Ordering::Release);
        let frame = (state.current_frame)();
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(Full::new(frame))
            .expect("valid viewport query response");
    }

    if method == Method::GET && path.starts_with("/v1/blob/flow/") {
        let rest = path.trim_start_matches("/v1/blob/flow/");
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 2
            && let Ok(flow_id) = parts[0].parse::<u64>()
        {
            let (offset, limit, redact) = parse_blob_query(&query_str);
            let part = if parts[1] == "request" {
                BodyPart::Request
            } else {
                BodyPart::Response
            };
            let mut detail = state
                .storage
                .get_flow_detail(FlowId(flow_id))
                .await
                .ok()
                .flatten();
            if detail.is_none() {
                let _ = state.storage.flush().await;
                detail = state
                    .storage
                    .get_flow_detail(FlowId(flow_id))
                    .await
                    .ok()
                    .flatten();
            }
            if let Some(d) = detail {
                let (handle, headers) = match part {
                    BodyPart::Request => (d.request_body, d.request_headers),
                    BodyPart::Response => (d.response_body, d.response_headers),
                };
                let content_type = headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                    .map(|h| h.value.clone())
                    .unwrap_or_else(|| "application/octet-stream".to_string());
                let (raw_size, bytes) = match handle {
                    Some(h) => {
                        let raw_size = h.raw_size;
                        let slice = state
                            .storage
                            .l3()
                            .read_slice(&h, offset, limit)
                            .unwrap_or_default();
                        (raw_size, slice)
                    }
                    None => (0, Bytes::new()),
                };
                return build_blob_response(bytes, raw_size, offset, redact, Some(&content_type));
            }
        }
        return json_response(StatusCode::NOT_FOUND, &json!({ "error": "blob not found" }));
    }

    if method == Method::GET && path.starts_with("/v1/blob/cas/") {
        let hash = path.trim_start_matches("/v1/blob/cas/");
        let (offset, limit, redact) = parse_blob_query(&query_str);
        match state.storage.l3().read_cas_slice(hash, offset, limit) {
            Ok((bytes, total_size)) => {
                return build_blob_response(bytes, total_size, offset, redact, None);
            }
            Err(_) => {
                return json_response(StatusCode::NOT_FOUND, &json!({ "error": "cas blob not found" }));
            }
        }
    }

    if method == Method::POST && let Some(rpc_method) = path.strip_prefix("/v1/rpc/") {
        let body = req
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let params: Value = if body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&body).unwrap_or_else(|_| json!({}))
        };
        return dispatch_rpc(rpc_method, params, &state).await;
    }

    json_response(StatusCode::NOT_FOUND, &json!({ "error": "unknown route" }))
}

async fn dispatch_rpc(
    method: &str,
    params: Value,
    state: &ControlApiState,
) -> Response<Full<Bytes>> {
    let redactor = Redactor::new();
    match method {
        "status" => json_response(
            StatusCode::OK,
            &json!({
                "proxy_addr": state.proxy_addr.read().to_string(),
                "allow_lan": state.allow_lan.load(Ordering::Acquire),
                "l1_count": state.storage.l1().len(),
                "active_rules": state.rules.active_rule_count(),
                "pending_breakpoints": state.breakpoints.pending_count(),
                "proto_files_loaded": state.proto.registry().loaded_file_count(),
            }),
        ),
        "host_info" => {
            let mut rules = state.rules.get_config();
            redact_client_cert_keys(&mut rules);
            let upstream_proxy_redacted = state
                .upstream_proxy
                .read()
                .as_ref()
                .map(UpstreamProxyConfig::display_redacted);
            json_response(
                StatusCode::OK,
                &json!({
                    "proxy_addr": state.proxy_addr.read().to_string(),
                    "mcp_addr": state.mcp_addr.read().map(|a| a.to_string()),
                    "recording": state.storage.is_recording(),
                    "allow_lan": state.allow_lan.load(Ordering::Acquire),
                    "upstream_proxy_url": upstream_proxy_redacted,
                    "upstream_proxy_redacted": upstream_proxy_redacted,
                    "strip_alt_svc": state.strip_alt_svc.load(Ordering::Acquire),
                    "l1_count": state.storage.l1().len(),
                    "pending_breakpoints": state.breakpoints.pending_count(),
                    "proto_loaded_files": state.proto.registry().loaded_file_count(),
                    "rules": rules,
                }),
            )
        }
        "upstream_proxy_set" => {
            let raw_url = params.get("url").and_then(Value::as_str);
            let parsed = match raw_url {
                Some(s) => match UpstreamProxyConfig::parse(s) {
                    Ok(v) => v,
                    Err(e) => {
                        return json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() }));
                    }
                },
                None => None,
            };
            let listen_addr = *state.proxy_addr.read();
            if let Some(ref cfg) = parsed
                && cfg.matches_listener(listen_addr)
            {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "upstream proxy cannot point to OpenCharles' own listen address" }),
                );
            }
            let persisted = parsed.as_ref().map(UpstreamProxyConfig::raw_url);
            let redacted = parsed.as_ref().map(UpstreamProxyConfig::display_redacted);
            if let Err(e) = crate::persist_upstream_proxy(&state.data_dir, persisted.as_deref()) {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": e.to_string() }),
                );
            }
            *state.upstream_proxy.write() = parsed;
            json_response(
                StatusCode::OK,
                &json!({
                    "upstream_proxy_url": redacted,
                    "upstream_proxy_redacted": redacted,
                }),
            )
        }
        "recording_set" => {
            let enabled = params
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let res = state.storage.set_recording(enabled);
            json_response(StatusCode::OK, &json!({ "recording": res }))
        }
        "flow_detail" => {
            let flow_id = params.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
            let redacted = params
                .get("redacted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut detail = match state.storage.get_flow_detail(FlowId(flow_id)).await {
                Ok(d) => d,
                Err(e) => {
                    return json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({ "error": e.to_string() }),
                    );
                }
            };
            if detail.is_none() {
                let _ = state.storage.flush().await;
                detail = state
                    .storage
                    .get_flow_detail(FlowId(flow_id))
                    .await
                    .ok()
                    .flatten();
            }
            if let Some(ref mut d) = detail
                && redacted
            {
                d.url = redactor.redact_url(&d.url);
                d.summary.path = redactor.redact_url(&d.summary.path);
                d.request_headers = redactor.redact_headers(&d.request_headers);
                d.response_headers = redactor.redact_headers(&d.response_headers);
                d.response_trailers = redactor.redact_headers(&d.response_trailers);
                d.request_preview = redactor.redact_text(&d.request_preview);
                d.response_preview = redactor.redact_text(&d.response_preview);
            }
            let ai_provider = state
                .ai_traces
                .get(FlowId(flow_id))
                .map(|r| crate::desktop_ops::format_provider_name_pub(r.provider));
            json_response(
                StatusCode::OK,
                &json!({ "detail": detail, "ai_provider": ai_provider }),
            )
        }
        "flow_search_fts" => {
            let query = params.get("query").and_then(Value::as_str).unwrap_or("");
            let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(500) as usize;
            match state.storage.search_fts(query, limit).await {
                Ok(ids) => {
                    let nums: Vec<u64> = ids.into_iter().map(|i| i.as_u64()).collect();
                    json_response(StatusCode::OK, &json!({ "ids": nums }))
                }
                Err(e) => json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        "grpc_inspect" => {
            let flow_id = params.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
            let redacted = params
                .get("redacted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match inspect_grpc_flow_with_deps(
                &state.storage,
                &state.proto,
                &redactor,
                FlowId(flow_id),
                redacted,
            )
            .await
            {
                Ok(info) => json_response(StatusCode::OK, &info),
                Err(e) => json_response(StatusCode::NOT_FOUND, &json!({ "error": e.to_string() })),
            }
        }
        "body_inspect_structured" => {
            let flow_id = params.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
            let part = match params
                .get("part")
                .and_then(Value::as_str)
                .unwrap_or("response")
                .to_ascii_lowercase()
                .as_str()
            {
                "request" | "req" => BodyPart::Request,
                _ => BodyPart::Response,
            };
            let redacted = params
                .get("redacted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match inspect_structured_body_with_deps(
                &state.storage,
                &redactor,
                FlowId(flow_id),
                part,
                redacted,
            )
            .await
            {
                Ok(info) => json_response(StatusCode::OK, &info),
                Err(e) => json_response(StatusCode::NOT_FOUND, &json!({ "error": e.to_string() })),
            }
        }
        "reverse_proxies_status" => {
            let cfg = state.rules.get_config();
            let _ = state
                .reverse_proxies
                .sync_rules(
                    cfg.reverse_proxies_enabled,
                    &cfg.reverse_proxies,
                    state.allow_lan.load(Ordering::Acquire),
                )
                .await;
            json_response(
                StatusCode::OK,
                &json!({ "reverse_proxies": state.reverse_proxies.list_status() }),
            )
        }
        "ca_trust_info" => {
            json_response(StatusCode::OK, &build_ca_trust_info(&state.ca, &state.ca_cert_path))
        }
        "lan_pairing_info" => json_response(
            StatusCode::OK,
            &build_lan_pairing_info(
                &state.ca,
                *state.proxy_addr.read(),
                state.allow_lan.load(Ordering::Acquire),
            ),
        ),
        "ssl_get" => json_response(
            StatusCode::OK,
            &json!({
                "ssl_proxying": state.rules.get_config().ssl_proxying,
                "strip_alt_svc": state.strip_alt_svc.load(Ordering::Acquire),
                "pinned": state.rules.list_pinned_hosts(),
            }),
        ),
        "ssl_update" => {
            if let Some(strip) = params.get("strip_alt_svc").and_then(Value::as_bool) {
                state.strip_alt_svc.store(strip, Ordering::Release);
            }
            let cfg: Result<SslProxyingConfig, _> = serde_json::from_value(
                params.get("ssl_proxying").cloned().unwrap_or(Value::Null),
            );
            match cfg {
                Ok(ssl_cfg) => match state.rules.update_ssl_proxying(ssl_cfg) {
                    Ok(updated) => json_response(
                        StatusCode::OK,
                        &json!({
                            "ssl_proxying": updated,
                            "strip_alt_svc": state.strip_alt_svc.load(Ordering::Acquire),
                            "pinned": state.rules.list_pinned_hosts(),
                        }),
                    ),
                    Err(e) => {
                        json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() }))
                    }
                },
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "ssl_quick_toggle" => {
            let host = params.get("host").and_then(Value::as_str).unwrap_or("");
            let port = params.get("port").and_then(Value::as_u64).map(|p| p as u16);
            let enable = params.get("enable").and_then(Value::as_bool).unwrap_or(true);
            match state.rules.quick_toggle_ssl_host(host, port, enable) {
                Ok(updated) => json_response(
                    StatusCode::OK,
                    &json!({
                        "ssl_proxying": updated,
                        "strip_alt_svc": state.strip_alt_svc.load(Ordering::Acquire),
                        "pinned": state.rules.list_pinned_hosts(),
                    }),
                ),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "rules_list" => {
            let mut rules = state.rules.get_config();
            redact_client_cert_keys(&mut rules);
            json_response(StatusCode::OK, &rules)
        }
        "rules_upsert" => match serde_json::from_value::<RuleEntry>(params) {
            Ok(entry) => match state.rules.upsert_rule(entry) {
                Ok(id) => json_response(StatusCode::OK, &json!({ "ok": true, "id": id })),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            },
            Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
        },
        "rules_delete" => {
            let rule_id = params.get("rule_id").and_then(Value::as_str).unwrap_or("");
            match state.rules.delete_rule(rule_id) {
                Ok(deleted) => json_response(StatusCode::OK, &json!({ "ok": deleted })),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "rules_reorder" => {
            let tool: Result<RuleToolKind, _> =
                serde_json::from_value(params.get("tool").cloned().unwrap_or(Value::Null));
            let ordered_ids: Vec<String> = params
                .get("ordered_ids")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            match tool {
                Ok(t) => match state.rules.reorder_rules(t, &ordered_ids) {
                    Ok(()) => json_response(StatusCode::OK, &json!({ "ok": true })),
                    Err(e) => {
                        json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() }))
                    }
                },
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "rules_test" => {
            let m = params.get("method").and_then(Value::as_str).unwrap_or("GET");
            let url = params.get("url").and_then(Value::as_str).unwrap_or("");
            let headers: Vec<och_core::HeaderPair> = params
                .get("headers")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            match state.rules.test_url_match(m, url, &headers) {
                Ok(res) => json_response(StatusCode::OK, &res),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "rules_import_xml" => {
            let xml = params.get("xml").and_then(Value::as_str).unwrap_or("");
            match state.rules.import_charles_xml_merge(xml) {
                Ok(rep) => json_response(StatusCode::OK, &rep),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "rules_set_tool_enabled" => {
            let tool: Result<RuleToolKind, _> =
                serde_json::from_value(params.get("tool").cloned().unwrap_or(Value::Null));
            let enabled = params.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            match tool {
                Ok(t) => match state.rules.set_tool_enabled(t, enabled) {
                    Ok(()) => json_response(StatusCode::OK, &json!({ "ok": true })),
                    Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
                },
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "breakpoints_list" => json_response(
            StatusCode::OK,
            &json!({
                "pending": state.breakpoints.list_pending(),
                "overflow_bypassed": state.breakpoints.overflow_bypassed_count(),
                "timed_out": state.breakpoints.timed_out_count(),
            }),
        ),
        "breakpoints_resolve" => {
            let action = params.get("action").and_then(Value::as_str).unwrap_or("");
            match action {
                "execute_all" => {
                    let count = state.breakpoints.execute_all();
                    json_response(StatusCode::OK, &json!({ "ok": true, "count": count }))
                }
                "abort_all" => {
                    let count = state.breakpoints.abort_all();
                    json_response(StatusCode::OK, &json!({ "ok": true, "count": count }))
                }
                "abort" => {
                    let Some(hit_id) = params.get("hit_id").and_then(Value::as_u64) else {
                        return json_response(StatusCode::BAD_REQUEST, &json!({ "error": "missing hit_id" }));
                    };
                    let ok = state.breakpoints.resolve(hit_id, BreakpointResolution::Abort);
                    json_response(StatusCode::OK, &json!({ "ok": ok }))
                }
                "execute" => {
                    let Some(hit_id) = params.get("hit_id").and_then(Value::as_u64) else {
                        return json_response(StatusCode::BAD_REQUEST, &json!({ "error": "missing hit_id" }));
                    };
                    let edit: BreakpointEdit = params
                        .get("edit")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .unwrap_or_default();
                    let ok = state.breakpoints.resolve(hit_id, BreakpointResolution::Execute(Box::new(edit)));
                    json_response(StatusCode::OK, &json!({ "ok": ok }))
                }
                _ => json_response(StatusCode::BAD_REQUEST, &json!({ "error": "invalid action" })),
            }
        }
        "frames_read" => {
            let flow_id = params.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
            let offset = params.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let redacted = params
                .get("redacted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match read_stream_frames_with_deps(
                &state.frame_store,
                &redactor,
                FlowId(flow_id),
                offset,
                limit,
                redacted,
            ) {
                Ok((total, frames)) => json_response(
                    StatusCode::OK,
                    &json!({ "total": total, "frames": frames }),
                ),
                Err(e) => json_response(StatusCode::INTERNAL_SERVER_ERROR, &json!({ "error": e.to_string() })),
            }
        }
        "script_logs" => {
            if let Some(rule_id) = params.get("rule_id").and_then(Value::as_str) {
                json_response(StatusCode::OK, &json!({ "logs": state.scripts.get_logs(rule_id) }))
            } else {
                json_response(StatusCode::OK, &json!({ "logs": state.scripts.logs().list_all() }))
            }
        }
        "script_logs_clear" => {
            let rule_id = params.get("rule_id").and_then(Value::as_str);
            state.scripts.logs().clear(rule_id);
            json_response(StatusCode::OK, &json!({ "ok": true }))
        }
        "proto_status" => json_response(
            StatusCode::OK,
            &json!({
                "config": state.proto.registry().config(),
                "loaded_files": state.proto.registry().loaded_file_count(),
                "last_error": state.proto.registry().last_error(),
            }),
        ),
        "proto_set_workspace" => {
            let roots: Vec<PathBuf> = params
                .get("roots")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let files: Vec<PathBuf> = params
                .get("files")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            match state.proto.set_workspace(roots, files) {
                Ok(loaded) => json_response(
                    StatusCode::OK,
                    &json!({
                        "config": state.proto.registry().config(),
                        "loaded_files": loaded,
                        "last_error": state.proto.registry().last_error(),
                    }),
                ),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "proto_reload" => match state.proto.reload() {
            Ok(loaded) => json_response(
                StatusCode::OK,
                &json!({
                    "config": state.proto.registry().config(),
                    "loaded_files": loaded,
                    "last_error": state.proto.registry().last_error(),
                }),
            ),
            Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
        },
        "ai_get_trace" => {
            let flow_id = params.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
            json_response(
                StatusCode::OK,
                &json!({ "trace": state.ai_traces.get(FlowId(flow_id)) }),
            )
        }
        "ai_list_traces" => {
            let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let traces = state.ai_traces.list(&AiTraceFilter {
                limit: Some(limit),
                ..AiTraceFilter::default()
            });
            json_response(StatusCode::OK, &json!({ "traces": traces }))
        }
        "ai_diff_prompts" => {
            let base_id = params.get("base_flow_id").and_then(Value::as_u64).unwrap_or(0);
            let target_id = params
                .get("target_flow_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ba = state.ai_traces.get(FlowId(base_id)).and_then(|r| r.prompt);
            let tb = state
                .ai_traces
                .get(FlowId(target_id))
                .and_then(|r| r.prompt);
            if let (Some(pa), Some(pb)) = (ba, tb) {
                let report = diff_prompts(&pa, &pb);
                json_response(
                    StatusCode::OK,
                    &json!({
                        "report": report,
                        "base_prompt": pa,
                        "target_prompt": pb,
                    }),
                )
            } else {
                json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "AI prompt missing for one or both flows" }),
                )
            }
        }
        "flow_replay" => {
            let flow_id = params.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
            let addr = *state.proxy_addr.read();
            match execute_replay_flow(
                addr,
                &state.ca,
                &state.storage,
                &state.replay_map,
                ReplayFlowParams {
                    flow_id,
                    method: None,
                    path: None,
                    override_headers: Vec::new(),
                    body: None,
                },
            )
            .await
            {
                Ok(summary) => json_response(StatusCode::OK, &summary),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "compose_init" => {
            let source_flow_id = params
                .get("source_flow_id")
                .and_then(Value::as_u64)
                .map(FlowId);
            let curl_text = params.get("curl_text").and_then(Value::as_str);
            match compose_init_with_deps(&state.storage, source_flow_id, curl_text).await {
                Ok(draft) => json_response(StatusCode::OK, &draft),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "compose_execute" => {
            let draft: Result<ComposeDraft, _> = serde_json::from_value(params);
            match draft {
                Ok(d) => {
                    let addr = *state.proxy_addr.read();
                    match execute_compose_draft_wrapper(
                        addr,
                        &state.ca,
                        &state.storage,
                        &state.replay_map,
                        d,
                    )
                    .await
                    {
                        Ok(summary) => json_response(StatusCode::OK, &summary),
                        Err(e) => {
                            json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() }))
                        }
                    }
                }
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "export_curl" => {
            let flow_id = params.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
            let redacted = params
                .get("redacted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match export_curl_with_deps(&state.storage, &redactor, FlowId(flow_id), redacted).await {
                Ok(cmd) => json_response(StatusCode::OK, &json!({ "curl": cmd })),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            }
        }
        "session_clear" => {
            let cleared = state.storage.l1().clear();
            let _ = state.storage.l2().clear_all().await;
            state.frame_store.clear();
            json_response(StatusCode::OK, &json!({ "ok": true, "cleared": cleared }))
        }
        _ => json_response(StatusCode::NOT_FOUND, &json!({ "error": format!("unknown rpc method '{method}'") })),
    }
}

fn json_response(status: StatusCode, value: &impl Serialize) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("valid JSON response")
}

fn parse_blob_query(query: &str) -> (u64, usize, bool) {
    const DEFAULT_LIMIT: usize = 2 * 1024 * 1024;
    const MAX_LIMIT: usize = 4 * 1024 * 1024;
    let mut offset = 0u64;
    let mut limit = DEFAULT_LIMIT;
    let mut redact = false;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "offset" => {
                if let Ok(n) = v.parse::<u64>() {
                    offset = n;
                }
            }
            "limit" => {
                if let Ok(n) = v.parse::<usize>() {
                    limit = n.min(MAX_LIMIT);
                }
            }
            "redact" => {
                redact = matches!(v, "true" | "1" | "yes");
            }
            _ => {}
        }
    }
    (offset, limit, redact)
}

fn build_blob_response(
    bytes: Bytes,
    raw_size: u64,
    offset: u64,
    redact: bool,
    content_type_meta: Option<&str>,
) -> Response<Full<Bytes>> {
    let raw_slice_len = bytes.len();
    let truncated = offset.saturating_add(raw_slice_len as u64) < raw_size;
    let body = if redact && let Ok(text) = std::str::from_utf8(&bytes) {
        Bytes::from(Redactor::new().redact_text(text))
    } else {
        bytes
    };
    let captured_size = body.len();
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header("X-Och-Raw-Size", raw_size.to_string())
        .header("X-Och-Captured-Size", captured_size.to_string())
        .header("X-Och-Truncated", if truncated { "true" } else { "false" });
    if let Some(ct) = content_type_meta {
        builder = builder.header("X-Och-Content-Type", ct);
    }
    builder.body(Full::new(body)).expect("valid blob response")
}

fn redact_client_cert_keys(cfg: &mut och_rules::RuleSetConfig) {
    for cert in &mut cfg.client_certificates {
        if cert
            .key_pem
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            cert.key_pem = Some("[REDACTED:private-key]".to_string());
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
