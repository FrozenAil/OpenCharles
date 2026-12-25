use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use och_core::{BodyPart, FlowId, OchError, now_epoch_ms};
use och_proto::{ProtoService, StreamFrameStore};
use och_proxy::{BreakpointEdit, BreakpointQueue, BreakpointResolution};
use och_rules::{RuleEngine, RuleEntry, RuleToolKind};
use och_script::ScriptPool;
use och_storage::StorageEngine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};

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
    pub proxy_addr: Arc<parking_lot::RwLock<SocketAddr>>,
    pub mcp_addr: Arc<parking_lot::RwLock<Option<SocketAddr>>>,
    pub allow_lan: Arc<std::sync::atomic::AtomicBool>,
    pub storage: Arc<StorageEngine>,
    pub rules: Arc<RuleEngine>,
    pub breakpoints: Arc<BreakpointQueue>,
    pub proto: Arc<ProtoService>,
    pub frame_store: Arc<StreamFrameStore>,
    pub scripts: Arc<ScriptPool>,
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
        // Return a single length-prefixed OCHV v1.1 frame snapshot for simple HTTP polling/attach.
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
                let handle = match part {
                    BodyPart::Request => d.request_body,
                    BodyPart::Response => d.response_body,
                };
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
                return build_blob_response(bytes, raw_size, offset, redact);
            }
        }
        return json_response(StatusCode::NOT_FOUND, &json!({ "error": "blob not found" }));
    }

    if method == Method::GET && path.starts_with("/v1/blob/cas/") {
        let hash = path.trim_start_matches("/v1/blob/cas/");
        let (offset, limit, redact) = parse_blob_query(&query_str);
        match state.storage.l3().read_cas_slice(hash, offset, limit) {
            Ok((bytes, total_size)) => {
                return build_blob_response(bytes, total_size, offset, redact);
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
        "rules_list" => json_response(StatusCode::OK, &state.rules.get_config()),
        "rules_upsert" => match serde_json::from_value::<RuleEntry>(params) {
            Ok(entry) => match state.rules.upsert_rule(entry) {
                Ok(id) => json_response(StatusCode::OK, &json!({ "ok": true, "id": id })),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
            },
            Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
        },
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
            &json!({ "pending": state.breakpoints.list_pending() }),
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
            match state.frame_store.read_frames(FlowId(flow_id), offset, limit.min(500)) {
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
        "proto_status" => json_response(
            StatusCode::OK,
            &json!({
                "config": state.proto.registry().config(),
                "loaded_files": state.proto.registry().loaded_file_count(),
                "last_error": state.proto.registry().last_error(),
            }),
        ),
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
) -> Response<Full<Bytes>> {
    let raw_slice_len = bytes.len();
    let truncated = offset.saturating_add(raw_slice_len as u64) < raw_size;
    let body = if redact && let Ok(text) = std::str::from_utf8(&bytes) {
        Bytes::from(och_redact::Redactor::new().redact_text(text))
    } else {
        bytes
    };
    let captured_size = body.len();
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header("X-Och-Raw-Size", raw_size.to_string())
        .header("X-Och-Captured-Size", captured_size.to_string())
        .header("X-Och-Truncated", if truncated { "true" } else { "false" })
        .body(Full::new(body))
        .expect("valid blob response")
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
