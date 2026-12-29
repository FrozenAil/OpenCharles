use std::fs;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HOST, HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use och_capture::{
    DryRunSystemProxy, MacOsSystemProxy, StdCommandRunner, SystemProxyController,
    SystemProxySnapshot, WatchdogGuard, WatchdogMode, spawn_watchdog,
};
#[cfg(target_os = "macos")]
use och_capture::detect_macos_external_proxy;
use och_cert::CertificateAuthority;
use och_core::{
    BodyPart, FlowDetail, FlowId, FlowLifecycleEvent, FlowMeta, FlowState, FlowSummary, HeaderPair,
    OchError, TimingMetrics, is_grpc_or_connect_content_type, now_epoch_ms,
};
use och_mcp::{ReplayFlowParams, ReplayHeaderOverride};
use och_proto::{
    GrpcFrameDecoder, GrpcStatusSummary, ProtoService, StreamFrameRecord, StreamFrameStore,
    StructuredBodyInspection, StructuredBodyKind, decode_connect_stream,
    extract_grpc_status_summary, inspect_body_bytes,
};
use och_proxy::REPLAY_NONCE_HEADER;
use och_storage::StorageEngine;
use parking_lot::Mutex;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsConnector;

use crate::{OpenCharlesHost, REPLAY_NONCE_SEQ, execute_replay_flow};

/// Windowed body payload slice returned to the `och-blob://` URI handler.
#[derive(Debug, Clone)]
pub struct BlobWindow {
    pub bytes: Bytes,
    pub content_type: String,
    pub raw_size: u64,
    pub captured_size: u64,
    pub truncated: bool,
}

/// Content-addressed blob slice returned for `/cas/<blake3_hex>` range requests.
#[derive(Debug, Clone)]
pub struct CasBlobWindow {
    pub bytes: Bytes,
    pub total_size: u64,
}

/// Editable header line used in the Compose drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeHeader {
    pub name: String,
    pub value: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

/// Mutable HTTP request draft backing the Compose / Edit & Resend workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeDraft {
    pub method: String,
    pub url: String,
    pub headers: Vec<ComposeHeader>,
    pub body_text: String,
}

/// Parameters for concurrent Repeat Advanced replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepeatAdvancedParams {
    pub flow_id: u64,
    pub iterations: u32,
    pub concurrency: u32,
    pub delay_ms: u64,
}

/// Aggregated result of Repeat Advanced replay.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepeatSummary {
    pub total: u32,
    pub succeeded: u32,
    pub failed: u32,
    pub cancelled: bool,
    pub last_flow_id: Option<u64>,
    pub avg_duration_ms: f64,
}

/// Export format for captured session archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionExportFormat {
    Och,
    Har,
    Chlsj,
}

/// Scope of flows included in a session export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionExportScope {
    All,
    Focused,
    Selected,
}

/// Request descriptor for exporting sessions to `.och`, `.har`, or `.chlsj`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionExportParams {
    pub format: SessionExportFormat,
    pub scope: SessionExportScope,
    pub dest_path: PathBuf,
    #[serde(default)]
    pub selected_flow_ids: Vec<u64>,
    #[serde(default)]
    pub focus_hosts: Vec<String>,
    #[serde(default)]
    pub redacted: bool,
}

/// Summary report returned after exporting a session file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionExportReport {
    pub dest_path: String,
    pub format: SessionExportFormat,
    pub exported_count: usize,
    pub bytes_written: u64,
}

/// Summary report returned after importing a session file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionImportReport {
    pub imported_count: usize,
    pub warnings: Vec<String>,
}

/// Non-mutating snapshot of Root CA certificate metadata and LAN pairing addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaTrustInfo {
    pub cert_path: String,
    pub sha256_fingerprint: String,
    pub trusted: bool,
    pub lan_ipv4s: Vec<String>,
    pub install_command: String,
    pub note: String,
}

/// LAN pairing status and ready-to-render URLs for mobile onboarding QR codes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanPairingInfo {
    pub allow_lan: bool,
    pub listen_addr: String,
    pub proxy_port: u16,
    pub lan_ipv4s: Vec<String>,
    pub selected_lan_ip: String,
    pub pair_url: String,
    pub ssl_pem_url: String,
    pub ios_mobileconfig_url: String,
    pub sha256_fingerprint: String,
}

/// Decoded single gRPC or ConnectRPC message frame for desktop UI inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcMessageFrameInfo {
    pub index: u32,
    pub direction: String,
    pub decode_tier: String,
    pub message_type: Option<String>,
    pub compressed: bool,
    pub raw_len: u64,
    pub json_text: String,
}

/// Parsed ConnectRPC EndStreamResponse terminal envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectEndStreamInfo {
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub metadata_json: String,
}

/// Complete gRPC / ConnectRPC flow inspection bundle returned to desktop IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcFlowInspection {
    pub flow_id: u64,
    pub protocol: String,
    pub service_method: String,
    pub decode_tier: String,
    pub request_frames: Vec<GrpcMessageFrameInfo>,
    pub response_frames: Vec<GrpcMessageFrameInfo>,
    pub response_trailers: Vec<HeaderPair>,
    pub status_summary: Option<GrpcStatusSummary>,
    pub connect_end_stream: Option<ConnectEndStreamInfo>,
    pub proto_loaded_files: u32,
}

/// Ready-to-copy MCP integration snippets for AI coding agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpClientSnippets {
    pub claude_code_cli: String,
    pub cursor_mcp_json: String,
    pub codex_toml: String,
    pub streamable_http_url: String,
}

/// Operating mode of desktop OS system proxy control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyCaptureMode {
    DryRun,
    Live,
}

/// Live or dry-run status of OS system proxy & watchdog protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxyStatus {
    pub enabled: bool,
    pub mode: ProxyCaptureMode,
    pub watchdog_active: bool,
    pub watchdog_pid: Option<u32>,
    pub proxy_addr: String,
    pub last_note: String,
}

/// Returns resident set size (RSS) in bytes for the current process, or `0` if unavailable.
pub fn process_rss_bytes_current() -> u64 {
    #[cfg(target_os = "macos")]
    {
        use std::mem::{MaybeUninit, size_of};
        unsafe {
            let mut info = MaybeUninit::<libc::proc_taskinfo>::zeroed();
            let ret = libc::proc_pidinfo(
                std::process::id() as libc::c_int,
                libc::PROC_PIDTASKINFO,
                0,
                info.as_mut_ptr().cast::<libc::c_void>(),
                size_of::<libc::proc_taskinfo>() as libc::c_int,
            );
            if ret == size_of::<libc::proc_taskinfo>() as libc::c_int {
                info.assume_init().pti_resident_size
            } else {
                0
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let Ok(statm) = fs::read_to_string("/proc/self/statm") else {
            return 0;
        };
        let Some(rss_pages) = statm
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u64>().ok())
        else {
            return 0;
        };
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        rss_pages.saturating_mul(page_size)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        0
    }
}

impl OpenCharlesHost {
    /// Returns full flow detail from L2 (flushing micro-batches if needed), optionally redacted via `och-redact`.
    pub async fn get_flow_detail_for_ui(
        &self,
        flow_id: FlowId,
        redacted: bool,
    ) -> Result<Option<FlowDetail>, OchError> {
        let mut detail = self.storage.get_flow_detail(flow_id).await?;
        if detail.is_none() {
            let _ = self.storage.flush().await;
            detail = self.storage.get_flow_detail(flow_id).await?;
        }
        let Some(mut detail) = detail else {
            return Ok(None);
        };
        if redacted {
            detail = self.redact_flow_detail(detail);
        }
        Ok(Some(detail))
    }

    fn redact_flow_detail(&self, mut detail: FlowDetail) -> FlowDetail {
        detail.url = self.redactor.redact_url(&detail.url);
        detail.summary.path = self.redactor.redact_url(&detail.summary.path);
        detail.request_headers = self.redactor.redact_headers(&detail.request_headers);
        detail.response_headers = self.redactor.redact_headers(&detail.response_headers);
        detail.response_trailers = self.redactor.redact_headers(&detail.response_trailers);
        detail.request_preview = self.redactor.redact_text(&detail.request_preview);
        detail.response_preview = self.redactor.redact_text(&detail.response_preview);
        detail
    }

    /// Reads a bounded window of a flow's request or response body for the `och-blob://` protocol.
    pub async fn read_flow_blob_window(
        &self,
        flow_id: FlowId,
        part: BodyPart,
        offset: u64,
        limit: usize,
        redact: bool,
    ) -> Result<BlobWindow, OchError> {
        let clamped_limit = limit.min(2 * 1024 * 1024);
        let mut detail = self.storage.get_flow_detail(flow_id).await?;
        if detail.is_none() {
            let _ = self.storage.flush().await;
            detail = self.storage.get_flow_detail(flow_id).await?;
        }
        let Some(detail) = detail else {
            return Err(OchError::storage(format!("flow {flow_id} not found")));
        };
        let (handle, headers) = match part {
            BodyPart::Request => (detail.request_body, detail.request_headers),
            BodyPart::Response => (detail.response_body, detail.response_headers),
        };
        let content_type = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.clone())
            .unwrap_or_else(|| "application/octet-stream".to_string());

        let Some(handle) = handle else {
            return Ok(BlobWindow {
                bytes: Bytes::new(),
                content_type,
                raw_size: 0,
                captured_size: 0,
                truncated: false,
            });
        };

        let captured_size = handle
            .raw_size
            .min(self.storage.l3().max_body_bytes());
        let raw_bytes = self
            .storage
            .l3()
            .read_slice(&handle, offset, clamped_limit)?;
        let bytes = if redact && is_probably_text_mime(&content_type) {
            let text = String::from_utf8_lossy(&raw_bytes);
            Bytes::from(self.redactor.redact_text(&text))
        } else {
            raw_bytes
        };

        Ok(BlobWindow {
            bytes,
            content_type,
            raw_size: handle.raw_size,
            captured_size,
            truncated: handle.truncated,
        })
    }

    /// Reads a byte range directly from L3 CAS storage for media playback and immutable caching.
    pub fn read_cas_blob_window(
        &self,
        hash_hex: &str,
        offset: u64,
        limit: usize,
    ) -> Result<CasBlobWindow, OchError> {
        let clamped_limit = limit.min(4 * 1024 * 1024);
        let (bytes, total_size) = self
            .storage
            .l3()
            .read_cas_slice(hash_hex, offset, clamped_limit)?;
        Ok(CasBlobWindow { bytes, total_size })
    }

    /// Builds a Compose draft from an existing flow ID, a pasted `curl` command, or blank defaults.
    pub async fn compose_init(
        &self,
        source_flow_id: Option<FlowId>,
        curl_text: Option<&str>,
    ) -> Result<ComposeDraft, OchError> {
        if let Some(curl) = curl_text
            && !curl.trim().is_empty()
        {
            return parse_curl_to_draft(curl);
        }
        if let Some(fid) = source_flow_id {
            let Some(detail) = self.get_flow_detail_for_ui(fid, false).await? else {
                return Err(OchError::invalid_input(format!("flow {fid} not found")));
            };
            let body_bytes = if let Some(ref handle) = detail.request_body {
                self.storage
                    .l3()
                    .read_slice(handle, 0, handle.raw_size.min(512 * 1024) as usize)
                    .unwrap_or_default()
            } else {
                Bytes::new()
            };
            let headers = detail
                .request_headers
                .into_iter()
                .filter(|h| {
                    !matches!(
                        h.name.to_ascii_lowercase().as_str(),
                        "host" | "content-length" | "connection" | "proxy-connection"
                    )
                })
                .map(|h| ComposeHeader {
                    name: h.name,
                    value: h.value,
                    enabled: true,
                })
                .collect();
            return Ok(ComposeDraft {
                method: detail.summary.method,
                url: detail.url,
                headers,
                body_text: String::from_utf8_lossy(&body_bytes).into_owned(),
            });
        }
        Ok(ComposeDraft {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/health".to_string(),
            headers: vec![ComposeHeader {
                name: "Accept".to_string(),
                value: "application/json".to_string(),
                enabled: true,
            }],
            body_text: String::new(),
        })
    }

    /// Executes an edited HTTP/HTTPS request through the live OpenCharles proxy listener.
    pub async fn compose_execute(&self, draft: ComposeDraft) -> Result<FlowSummary, OchError> {
        let bound_addr = self.listen_addr();
        execute_compose_draft(
            bound_addr,
            &self.ca,
            &self.storage,
            &self.replay_map,
            draft,
        )
        .await
    }

    /// Executes bounded-concurrency repeat replay with optional delay and cancellation support.
    pub async fn repeat_advanced(
        &self,
        params: RepeatAdvancedParams,
        cancel_rx: watch::Receiver<bool>,
    ) -> Result<RepeatSummary, OchError> {
        let iterations = params.iterations.clamp(1, 500);
        let concurrency = params.concurrency.clamp(1, 32) as usize;
        let sem = Arc::new(Semaphore::new(concurrency));
        let mut handles = Vec::with_capacity(iterations as usize);

        for i in 0..iterations {
            if *cancel_rx.borrow() {
                return Ok(collect_repeat_handles(handles, true, iterations).await);
            }
            if i > 0 && params.delay_ms > 0 {
                let mut rx = cancel_rx.clone();
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(params.delay_ms)) => {}
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            return Ok(collect_repeat_handles(handles, true, iterations).await);
                        }
                    }
                }
            }
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            let listen_addr = self.listen_addr();
            let ca = Arc::clone(&self.ca);
            let storage = Arc::clone(&self.storage);
            let replay_map = Arc::clone(&self.replay_map);
            let flow_id = params.flow_id;
            let rx = cancel_rx.clone();
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                if *rx.borrow() {
                    return None;
                }
                let res = execute_replay_flow(
                    listen_addr,
                    &ca,
                    &storage,
                    &replay_map,
                    ReplayFlowParams {
                        flow_id,
                        method: None,
                        path: None,
                        override_headers: Vec::new(),
                        body: None,
                    },
                )
                .await;
                Some(res)
            }));
        }

        let is_cancelled = *cancel_rx.borrow();
        Ok(collect_repeat_handles(handles, is_cancelled, iterations).await)
    }

    /// Exports a flow as a POSIX-quoted `curl` command, optionally redacting secrets via `och-redact`.
    pub async fn export_curl(&self, flow_id: FlowId, redacted: bool) -> Result<String, OchError> {
        let Some(detail) = self.get_flow_detail_for_ui(flow_id, redacted).await? else {
            return Err(OchError::invalid_input(format!("flow {flow_id} not found")));
        };
        let mut parts = vec![format!("curl -i -X {}", shell_quote(&detail.summary.method))];
        parts.push(shell_quote(&detail.url));
        for h in &detail.request_headers {
            if matches!(
                h.name.to_ascii_lowercase().as_str(),
                "content-length" | "host" | "connection" | "proxy-connection"
            ) {
                continue;
            }
            parts.push(format!("-H {}", shell_quote(&format!("{}: {}", h.name, h.value))));
        }
        if let Some(ref handle) = detail.request_body
            && handle.raw_size > 0
        {
            let slice = self
                .storage
                .l3()
                .read_slice(handle, 0, handle.raw_size.min(64 * 1024) as usize)?;
            let mut body_text = String::from_utf8_lossy(&slice).into_owned();
            if redacted {
                body_text = self.redactor.redact_text(&body_text);
            }
            parts.push(format!("--data-raw {}", shell_quote(&body_text)));
        }
        Ok(parts.join(" \\\n  "))
    }

    /// Exports captured flows to `.och`, `.har` (1.2), or `.chlsj` JSON archives.
    pub async fn export_session(
        &self,
        params: SessionExportParams,
    ) -> Result<SessionExportReport, OchError> {
        let _ = self.storage.flush().await;
        let all_details = self.storage.l2().list_recent_details(50_000)?;
        let focus_lower: Vec<String> = params
            .focus_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();

        let filtered: Vec<FlowDetail> = all_details
            .into_iter()
            .filter(|d| match params.scope {
                SessionExportScope::All => true,
                SessionExportScope::Selected => {
                    params.selected_flow_ids.contains(&d.summary.id.as_u64())
                }
                SessionExportScope::Focused => {
                    if focus_lower.is_empty() {
                        true
                    } else {
                        focus_lower.contains(&d.summary.host.to_ascii_lowercase())
                    }
                }
            })
            .map(|d| {
                if params.redacted {
                    self.redact_flow_detail(d)
                } else {
                    d
                }
            })
            .collect();

        let exported_count = filtered.len();
        let json_val = match params.format {
            SessionExportFormat::Och => serde_json::json!({
                "format": "opencharles-session",
                "version": 1,
                "flows": filtered,
            }),
            SessionExportFormat::Har => och_storage::har::build_har_1_2(&filtered),
            SessionExportFormat::Chlsj => {
                let entries: Vec<serde_json::Value> = filtered
                    .iter()
                    .map(|d| {
                        serde_json::json!({
                            "status": "COMPLETE",
                            "method": d.summary.method,
                            "protocolVersion": d.http_version,
                            "scheme": d.summary.scheme,
                            "host": d.summary.host,
                            "actualPort": d.summary.port,
                            "path": d.summary.path,
                            "query": serde_json::Value::Null,
                            "times": { "start": d.summary.started_at_ms },
                            "durations": { "total": d.summary.duration_ms },
                            "request": {
                                "sizes": { "body": d.summary.req_bytes },
                                "header": {
                                    "headers": d.request_headers.iter().map(|h| serde_json::json!({ "name": h.name, "value": h.value })).collect::<Vec<_>>()
                                },
                                "body": { "text": d.request_preview }
                            },
                            "response": {
                                "status": d.summary.status.unwrap_or(0),
                                "sizes": { "body": d.summary.res_bytes },
                                "header": {
                                    "headers": d.response_headers.iter().map(|h| serde_json::json!({ "name": h.name, "value": h.value })).collect::<Vec<_>>()
                                },
                                "body": { "text": d.response_preview }
                            }
                        })
                    })
                    .collect();
                serde_json::Value::Array(entries)
            }
        };

        if let Some(parent) = params.dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let serialized = serde_json::to_vec_pretty(&json_val)
            .map_err(|e| OchError::storage(format!("failed to serialize session export: {e}")))?;
        let bytes_written = serialized.len() as u64;
        fs::write(&params.dest_path, &serialized)?;

        Ok(SessionExportReport {
            dest_path: params.dest_path.display().to_string(),
            format: params.format,
            exported_count,
            bytes_written,
        })
    }

    /// Imports `.och`, `.har` 1.2, or `.chlsj` session files into L1/L2 storage.
    pub async fn import_session(&self, file_path: &Path) -> Result<SessionImportReport, OchError> {
        let ext = file_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "chls" {
            return Ok(SessionImportReport {
                imported_count: 0,
                warnings: vec![
                    "Binary .chls archives require conversion to .chlsj (Charles: File -> Export Session -> JSON) before import.".to_string(),
                ],
            });
        }
        let text = fs::read_to_string(file_path)?;
        let val: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| OchError::invalid_input(format!("invalid session JSON: {e}")))?;

        let mut imported_count = 0usize;
        let mut warnings = Vec::new();
        let next_base_id = self
            .storage
            .l1()
            .snapshot_all()
            .into_iter()
            .map(|s| s.id.as_u64())
            .max()
            .unwrap_or(0)
            + 1000;

        if let Some(flows) = val.get("flows").and_then(|v| v.as_array()) {
            for (idx, item) in flows.iter().enumerate() {
                if let Ok(detail) = serde_json::from_value::<FlowDetail>(item.clone()) {
                    let fid = FlowId(next_base_id + idx as u64);
                    ingest_imported_detail(&self.storage, fid, detail);
                    imported_count += 1;
                }
            }
        } else if let Some(entries) = val
            .get("log")
            .and_then(|l| l.get("entries"))
            .and_then(|e| e.as_array())
        {
            for (idx, entry) in entries.iter().enumerate() {
                if let Some(detail) = parse_har_entry(entry, next_base_id + idx as u64) {
                    let fid = detail.summary.id;
                    ingest_imported_detail(&self.storage, fid, detail);
                    imported_count += 1;
                } else {
                    warnings.push(format!("skipped malformed HAR entry #{idx}"));
                }
            }
        } else if let Some(entries) = val.as_array() {
            for (idx, entry) in entries.iter().enumerate() {
                if let Some(detail) = parse_chlsj_entry(entry, next_base_id + idx as u64) {
                    let fid = detail.summary.id;
                    ingest_imported_detail(&self.storage, fid, detail);
                    imported_count += 1;
                } else {
                    warnings.push(format!("skipped malformed .chlsj entry #{idx}"));
                }
            }
        } else {
            return Err(OchError::invalid_input(
                "unrecognized session format (expected .och, HAR 1.2, or .chlsj)",
            ));
        }

        let _ = self.storage.flush().await;
        self.broadcast_current_frame();
        Ok(SessionImportReport {
            imported_count,
            warnings,
        })
    }

    /// Returns Root CA certificate metadata and detected LAN IPv4 addresses without mutating Keychain.
    pub fn ca_trust_info(&self) -> CaTrustInfo {
        build_ca_trust_info(&self.ca, &self.ca_cert_path)
    }

    /// Returns LAN pairing info and onboarding URLs derived from the active listener and Root CA.
    pub fn lan_pairing_info(&self) -> LanPairingInfo {
        build_lan_pairing_info(&self.ca, self.listen_addr(), self.allow_lan())
    }

    /// Decodes gRPC / ConnectRPC request & response frames, HTTP/2 trailers, and status details.
    pub async fn inspect_grpc_flow(
        &self,
        flow_id: FlowId,
        redacted: bool,
    ) -> Result<GrpcFlowInspection, OchError> {
        inspect_grpc_flow_with_deps(
            &self.storage,
            &self.proto,
            &self.redactor,
            flow_id,
            redacted,
        )
        .await
    }

    /// Parses Form-urlencoded, Multipart/form-data, GraphQL, MessagePack, JSON, text, or binary payloads.
    pub async fn inspect_structured_body(
        &self,
        flow_id: FlowId,
        part: BodyPart,
        redacted: bool,
    ) -> Result<StructuredBodyInspection, OchError> {
        inspect_structured_body_with_deps(&self.storage, &self.redactor, flow_id, part, redacted)
            .await
    }

    /// Reads paginated WebSocket/gRPC frames from hot RAM or L3 `.ochf`, optionally redacting previews.
    pub fn read_stream_frames(
        &self,
        flow_id: FlowId,
        offset: usize,
        limit: usize,
        redacted: bool,
    ) -> Result<(u64, Vec<StreamFrameRecord>), OchError> {
        read_stream_frames_with_deps(&self.frame_store, &self.redactor, flow_id, offset, limit, redacted)
    }

    /// Copies the Root CA PEM certificate to a user-selected path.
    pub fn export_ca_pem(&self, dest: &Path) -> Result<(), OchError> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dest, self.ca.ca_cert_pem())?;
        Ok(())
    }

    /// Generates agent configuration snippets pointing to the active MCP HTTP port and `och` binary.
    pub fn mcp_client_snippets(&self) -> McpClientSnippets {
        let och_bin = resolve_och_binary_hint();
        let port = self.mcp_http_addr().map(|a| a.port()).unwrap_or(18889);
        let http_url = format!("http://127.0.0.1:{port}/mcp");
        let claude_code_cli = format!("claude mcp add opencharles -- \"{och_bin}\" mcp");
        let cursor_mcp_json = serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "opencharles": {
                    "command": och_bin,
                    "args": ["mcp"]
                }
            }
        }))
        .unwrap_or_default();
        let codex_toml = format!(
            "[mcp_servers.opencharles]\ncommand = \"{och_bin}\"\nargs = [\"mcp\"]\n"
        );
        McpClientSnippets {
            claude_code_cli,
            cursor_mcp_json,
            codex_toml,
            streamable_http_url: http_url,
        }
    }
}

/// Manages OS system proxy enablement and `och-watchdog` crash rollback.
///
/// Defaults strictly to [`ProxyCaptureMode::DryRun`] unless `OPENCHARLES_LIVE_SYSTEM_PROXY=1`
/// is explicitly set in the environment.
pub struct DesktopProxyCaptureManager {
    mode: ProxyCaptureMode,
    proxy_addr: SocketAddr,
    data_dir: PathBuf,
    enabled: bool,
    snapshot: Option<SystemProxySnapshot>,
    dry_run: DryRunSystemProxy,
    watchdog: Option<WatchdogGuard>,
    last_note: String,
    recovered_on_startup: bool,
    probe_os_proxy: bool,
    cached_external_proxy: Option<(std::time::Instant, Option<String>)>,
}

impl DesktopProxyCaptureManager {
    pub fn from_env(proxy_addr: SocketAddr, data_dir: PathBuf) -> Self {
        let live = std::env::var("OPENCHARLES_LIVE_SYSTEM_PROXY").ok().as_deref() == Some("1");
        let mode = if live {
            ProxyCaptureMode::Live
        } else {
            ProxyCaptureMode::DryRun
        };
        Self::new(mode, proxy_addr, data_dir)
    }

    pub fn new(mode: ProxyCaptureMode, proxy_addr: SocketAddr, data_dir: PathBuf) -> Self {
        let marker_path = data_dir.join("watchdog-recovered.json");
        let recovered_on_startup = marker_path.exists();
        if recovered_on_startup {
            let _ = fs::remove_file(&marker_path);
        }
        let default_snap = SystemProxySnapshot {
            captured_at_ms: now_epoch_ms(),
            platform: "macos".to_string(),
            services: Vec::new(),
        };
        let last_note = match mode {
            ProxyCaptureMode::DryRun => {
                "DryRun mode active (set OPENCHARLES_LIVE_SYSTEM_PROXY=1 to mutate OS proxy settings)."
                    .to_string()
            }
            ProxyCaptureMode::Live => {
                "Live OS proxy control enabled with och-watchdog crash protection.".to_string()
            }
        };
        Self {
            mode,
            proxy_addr,
            data_dir,
            enabled: false,
            snapshot: None,
            dry_run: DryRunSystemProxy::new(default_snap),
            watchdog: None,
            last_note,
            recovered_on_startup,
            probe_os_proxy: cfg!(target_os = "macos"),
            cached_external_proxy: None,
        }
    }

    pub fn with_os_probe(mut self, enabled: bool) -> Self {
        self.probe_os_proxy = enabled;
        self.cached_external_proxy = None;
        self
    }

    /// Read-only cached check (3s TTL) for an external OS system proxy (e.g. Clash on 127.0.0.1:7897).
    pub fn detected_external_proxy(&mut self, listen_addr: SocketAddr) -> Option<String> {
        if !self.probe_os_proxy {
            return None;
        }
        if let Some((ts, ref cached)) = self.cached_external_proxy
            && ts.elapsed() < Duration::from_secs(3)
        {
            return cached.clone();
        }
        #[cfg(target_os = "macos")]
        let detected = detect_macos_external_proxy(&StdCommandRunner, Some(listen_addr));
        #[cfg(not(target_os = "macos"))]
        let detected = {
            let _ = listen_addr;
            None
        };
        self.cached_external_proxy = Some((std::time::Instant::now(), detected.clone()));
        detected
    }

    pub fn recovered_on_startup(&self) -> bool {
        self.recovered_on_startup
    }

    pub fn mode(&self) -> ProxyCaptureMode {
        self.mode
    }

    pub fn status(&self) -> SystemProxyStatus {
        SystemProxyStatus {
            enabled: self.enabled,
            mode: self.mode,
            watchdog_active: self.watchdog.is_some(),
            watchdog_pid: self.watchdog.as_ref().map(WatchdogGuard::pid),
            proxy_addr: self.proxy_addr.to_string(),
            last_note: self.last_note.clone(),
        }
    }

    pub fn set_enabled(&mut self, enable: bool) -> Result<SystemProxyStatus, OchError> {
        if enable == self.enabled {
            return Ok(self.status());
        }
        if enable {
            let snap_path = self.data_dir.join("proxy-snapshot.json");
            let marker_path = self.data_dir.join("watchdog-rollback-marker.json");
            match self.mode {
                ProxyCaptureMode::DryRun => {
                    let snap = self.dry_run.capture_snapshot()?;
                    self.dry_run.enable_proxy(self.proxy_addr, &snap)?;
                    self.watchdog = try_spawn_watchdog(
                        &snap,
                        &snap_path,
                        WatchdogMode::DryRunMarker(marker_path),
                    );
                    self.snapshot = Some(snap);
                    self.enabled = true;
                    self.last_note = if self.watchdog.is_some() {
                        "DryRun: recorded proxy commands and armed och-watchdog (dry-run marker)."
                            .to_string()
                    } else {
                        "DryRun: recorded proxy commands (no OS proxy mutated).".to_string()
                    };
                }
                ProxyCaptureMode::Live => {
                    let live = MacOsSystemProxy::new(StdCommandRunner);
                    let snap = live.capture_snapshot()?;
                    let guard =
                        try_spawn_watchdog(&snap, &snap_path, WatchdogMode::LiveMacOs);
                    live.enable_proxy(self.proxy_addr, &snap)?;
                    self.watchdog = guard;
                    self.snapshot = Some(snap);
                    self.enabled = true;
                    self.last_note = if self.watchdog.is_some() {
                        "Live: OS system proxy enabled and protected by och-watchdog.".to_string()
                    } else {
                        "Live: OS system proxy enabled (och-watchdog binary not found next to exe)."
                            .to_string()
                    };
                }
            }
        } else {
            self.disable_internal();
        }
        Ok(self.status())
    }

    /// Safely restores OS proxy settings (if Live) and waits for `och-watchdog` to exit cleanly.
    pub fn shutdown(&mut self) {
        if self.enabled || self.watchdog.is_some() {
            self.disable_internal();
        }
    }

    fn disable_internal(&mut self) {
        if let Some(snap) = self.snapshot.take() {
            match self.mode {
                ProxyCaptureMode::DryRun => {
                    let _ = self.dry_run.restore_snapshot(&snap);
                    self.last_note =
                        "DryRun: restored recorded proxy state (no OS proxy mutated).".to_string();
                }
                ProxyCaptureMode::Live => {
                    let live = MacOsSystemProxy::new(StdCommandRunner);
                    let _ = live.restore_snapshot(&snap);
                    self.last_note = "Live: OS system proxy restored.".to_string();
                }
            }
        }
        if let Some(guard) = self.watchdog.take() {
            let _ = guard.disarm_and_wait();
        }
        self.enabled = false;
    }
}

fn try_spawn_watchdog(
    snapshot: &SystemProxySnapshot,
    snapshot_path: &Path,
    mode: WatchdogMode,
) -> Option<WatchdogGuard> {
    let exe = std::env::current_exe().ok()?;
    let parent = exe.parent()?;
    let sibling_watchdog = parent.join("och-watchdog");
    if sibling_watchdog.exists() {
        return spawn_watchdog(&sibling_watchdog, None, snapshot, snapshot_path, mode).ok();
    }
    let sibling_och = parent.join("och");
    if sibling_och.exists() {
        return spawn_watchdog(&sibling_och, Some("watchdog"), snapshot, snapshot_path, mode).ok();
    }
    None
}

async fn collect_repeat_handles(
    handles: Vec<tokio::task::JoinHandle<Option<Result<FlowSummary, OchError>>>>,
    cancelled: bool,
    total: u32,
) -> RepeatSummary {
    let mut succeeded = 0u32;
    let mut failed = 0u32;
    let mut last_flow_id = None;
    let mut duration_sum = 0.0;
    for h in handles {
        match h.await {
            Ok(Some(Ok(summary))) => {
                succeeded += 1;
                duration_sum += summary.duration_ms;
                last_flow_id = Some(summary.id.as_u64());
            }
            Ok(Some(Err(_))) | Err(_) => {
                failed += 1;
            }
            Ok(None) => {}
        }
    }
    let avg_duration_ms = if succeeded > 0 {
        duration_sum / f64::from(succeeded)
    } else {
        0.0
    };
    RepeatSummary {
        total,
        succeeded,
        failed,
        cancelled,
        last_flow_id,
        avg_duration_ms,
    }
}

async fn execute_compose_draft(
    proxy_addr: SocketAddr,
    ca: &CertificateAuthority,
    storage: &StorageEngine,
    replay_map: &Mutex<std::collections::HashMap<String, FlowId>>,
    draft: ComposeDraft,
) -> Result<FlowSummary, OchError> {
    let method = Method::from_bytes(draft.method.trim().as_bytes()).map_err(|e| {
        OchError::invalid_input(format!("invalid HTTP method '{}': {e}", draft.method))
    })?;
    let parsed_uri: Uri = draft
        .url
        .trim()
        .parse()
        .map_err(|e| OchError::invalid_input(format!("invalid URL '{}': {e}", draft.url)))?;
    let scheme = parsed_uri
        .scheme_str()
        .unwrap_or("http")
        .to_ascii_lowercase();
    let is_https = scheme == "https";
    let host = parsed_uri
        .host()
        .ok_or_else(|| OchError::invalid_input("compose URL missing host"))?
        .to_string();
    let default_port = if is_https { 443 } else { 80 };
    let port = parsed_uri.port_u16().unwrap_or(default_port);
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let pq = parsed_uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let req_uri = if is_https {
        pq.parse::<Uri>()
            .map_err(|e| OchError::invalid_input(format!("invalid path '{pq}': {e}")))?
    } else {
        format!("http://{authority}{pq}")
            .parse::<Uri>()
            .map_err(|e| OchError::invalid_input(format!("invalid HTTP URI: {e}")))?
    };

    let body_bytes = Bytes::from(draft.body_text);
    let nonce = format!(
        "och-cmp-{}-{}",
        now_epoch_ms(),
        REPLAY_NONCE_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let mut builder = Request::builder().method(method).uri(req_uri);
    if let Ok(hv) = HeaderValue::from_str(&authority) {
        builder = builder.header(HOST, hv);
    }
    for h in draft.headers.iter().filter(|h| h.enabled) {
        let name_l = h.name.trim().to_ascii_lowercase();
        if matches!(
            name_l.as_str(),
            "" | "host" | "content-length" | "connection" | "proxy-connection"
        ) {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(h.name.trim().as_bytes()),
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
        .map_err(|e| OchError::proxy(format!("failed to build compose request: {e}")))?;

    let mut tcp = TcpStream::connect(proxy_addr).await?;
    let _ = tcp.set_nodelay(true);

    if is_https {
        let connect_req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        tcp.write_all(connect_req.as_bytes()).await?;
        let mut resp_buf = [0u8; 64];
        let n = tcp.read(&mut resp_buf).await?;
        if !String::from_utf8_lossy(&resp_buf[..n]).starts_with("HTTP/1.1 200") {
            return Err(OchError::proxy("compose CONNECT tunnel rejected"));
        }
        let mut roots = RootCertStore::empty();
        roots
            .add(ca.ca_cert_der().clone())
            .map_err(|e| OchError::cert(format!("failed to trust local CA: {e}")))?;
        let mut tls_cfg =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| OchError::tls(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| OchError::tls(format!("invalid compose SNI '{host}': {e}")))?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| OchError::tls(format!("compose TLS handshake failed: {e}")))?;
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| OchError::proxy(format!("compose H1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| OchError::proxy(format!("compose HTTPS request failed: {e}")))?;
        let _ = res.into_body().collect().await;
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| OchError::proxy(format!("compose HTTP handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| OchError::proxy(format!("compose HTTP request failed: {e}")))?;
        let _ = res.into_body().collect().await;
    }

    let new_flow_id = replay_map.lock().remove(&nonce).ok_or_else(|| {
        OchError::proxy("compose completed but correlation nonce was not recorded by proxy")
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
        .ok_or_else(|| OchError::storage(format!("composed flow {new_flow_id} missing from L1")))
}

/// Parses a POSIX `curl` command into a [`ComposeDraft`].
pub fn parse_curl_to_draft(raw: &str) -> Result<ComposeDraft, OchError> {
    let tokens = tokenize_shell_command(raw);
    if tokens.is_empty() {
        return Err(OchError::invalid_input("empty curl command"));
    }
    let mut method: Option<String> = None;
    let mut url: Option<String> = None;
    let mut headers: Vec<ComposeHeader> = Vec::new();
    let mut body_parts: Vec<String> = Vec::new();

    let mut i = 0usize;
    if tokens[0] == "curl" {
        i = 1;
    }
    while i < tokens.len() {
        let tok = &tokens[i];
        match tok.as_str() {
            "-X" | "--request" => {
                i += 1;
                if let Some(m) = tokens.get(i) {
                    method = Some(m.to_ascii_uppercase());
                }
            }
            "-H" | "--header" => {
                i += 1;
                if let Some(h) = tokens.get(i)
                    && let Some((name, val)) = h.split_once(':')
                {
                    headers.push(ComposeHeader {
                        name: name.trim().to_string(),
                        value: val.trim().to_string(),
                        enabled: true,
                    });
                }
            }
            "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-urlencode" => {
                i += 1;
                if let Some(d) = tokens.get(i) {
                    body_parts.push(d.clone());
                }
            }
            "-u" | "--user" => {
                i += 1;
                if let Some(creds) = tokens.get(i) {
                    let encoded = BASE64_STANDARD.encode(creds.as_bytes());
                    headers.push(ComposeHeader {
                        name: "Authorization".to_string(),
                        value: format!("Basic {encoded}"),
                        enabled: true,
                    });
                }
            }
            "--url" => {
                i += 1;
                if let Some(u) = tokens.get(i) {
                    url = Some(u.clone());
                }
            }
            "-I" | "--head" => {
                method = Some("HEAD".to_string());
            }
            "-s" | "--silent" | "-S" | "--show-error" | "-i" | "--include" | "-L"
            | "--location" | "-k" | "--insecure" | "--compressed" => {}
            other if other.starts_with('-') => {
                // Skip unknown flags cleanly (skip value token if separate flag takes argument).
            }
            candidate => {
                if url.is_none()
                    && (candidate.starts_with("http://") || candidate.starts_with("https://"))
                {
                    url = Some(candidate.to_string());
                }
            }
        }
        i += 1;
    }

    let final_url = url.ok_or_else(|| OchError::invalid_input("no URL found in curl command"))?;
    let body_text = body_parts.join("&");
    let final_method = method.unwrap_or_else(|| {
        if body_text.is_empty() {
            "GET".to_string()
        } else {
            "POST".to_string()
        }
    });

    Ok(ComposeDraft {
        method: final_method,
        url: final_url,
        headers,
        body_text,
    })
}

fn tokenize_shell_command(input: &str) -> Vec<String> {
    let cleaned = input.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cleaned.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
        } else if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                _ => cur.push(ch),
            }
        } else {
            match ch {
                '\'' => in_single = true,
                '"' => in_double = true,
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(ch),
            }
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn is_probably_text_mime(ct: &str) -> bool {
    let lower = ct.to_ascii_lowercase();
    lower.contains("json")
        || lower.contains("text/")
        || lower.contains("xml")
        || lower.contains("javascript")
        || lower.contains("x-www-form-urlencoded")
        || lower.contains("event-stream")
}

fn detect_lan_ipv4s() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
        && sock.connect("8.8.8.8:80").is_ok()
        && let Ok(local) = sock.local_addr()
        && let IpAddr::V4(v4) = local.ip()
        && !v4.is_loopback()
    {
        ips.push(v4.to_string());
    }
    if ips.is_empty() {
        ips.push("127.0.0.1".to_string());
    }
    ips
}

fn resolve_och_binary_hint() -> String {
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join("och");
        if sibling.exists() {
            return sibling.display().to_string();
        }
    }
    "och".to_string()
}

fn ingest_imported_detail(storage: &StorageEngine, fid: FlowId, mut detail: FlowDetail) {
    detail.summary.id = fid;
    let meta = FlowMeta {
        id: fid,
        scheme: detail.summary.scheme.clone(),
        method: detail.summary.method.clone(),
        host: detail.summary.host.clone(),
        port: detail.summary.port,
        path: detail.summary.path.clone(),
        url: detail.url.clone(),
        http_version: detail.http_version.clone(),
        client_addr: None,
        process: detail.process.clone(),
        tls: detail.tls.clone(),
        started_at_ms: detail.summary.started_at_ms,
    };
    let _ = storage.record_event_sync(FlowLifecycleEvent::Started {
        meta: Box::new(meta),
        request_headers: detail.request_headers.clone(),
        is_tunnel: detail.summary.state == FlowState::Tunneled,
    });
    if let Some(status) = detail.summary.status {
        let _ = storage.record_event_sync(FlowLifecycleEvent::ResponseHead {
            id: fid,
            status,
            http_version: detail.http_version.clone(),
            headers: detail.response_headers.clone(),
            content_type: detail.summary.content_type.clone(),
            ttfb_ms: detail.timing.ttfb_ms.unwrap_or(detail.summary.duration_ms),
        });
    }
    let _ = storage.record_event_sync(FlowLifecycleEvent::Completed {
        id: fid,
        status: detail.summary.status,
        req_bytes: detail.summary.req_bytes,
        res_bytes: detail.summary.res_bytes,
        response_body: detail.response_body.clone(),
        response_preview: detail.response_preview.clone(),
        timing: detail.timing.clone(),
    });
    if !detail.response_trailers.is_empty() {
        let _ = storage.record_event_sync(FlowLifecycleEvent::ResponseTrailersRecorded {
            id: fid,
            trailers: detail.response_trailers,
        });
    }
}

fn parse_har_entry(entry: &serde_json::Value, id: u64) -> Option<FlowDetail> {
    let req = entry.get("request")?;
    let res = entry.get("response")?;
    let url = req.get("url")?.as_str()?.to_string();
    let uri: Uri = url.parse().ok()?;
    let scheme = uri.scheme_str().unwrap_or("https").to_string();
    let host = uri.host()?.to_string();
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let path = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let method = req
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("GET")
        .to_string();
    let status = res
        .get("status")
        .and_then(|v| v.as_u64())
        .map(|v| v as u16);
    let duration_ms = entry.get("time").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let req_headers = extract_json_headers(req.get("headers"));
    let res_headers = extract_json_headers(res.get("headers"));
    let content_type = res
        .get("content")
        .and_then(|c| c.get("mimeType"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let request_preview = req
        .get("postData")
        .and_then(|p| p.get("text"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let response_preview = res
        .get("content")
        .and_then(|c| c.get("text"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    Some(FlowDetail {
        summary: FlowSummary {
            id: FlowId(id),
            state: FlowState::Completed,
            scheme,
            method,
            host,
            port,
            path,
            status,
            content_type,
            req_bytes: req.get("bodySize").and_then(|v| v.as_u64()).unwrap_or(0),
            res_bytes: res.get("bodySize").and_then(|v| v.as_u64()).unwrap_or(0),
            started_at_ms: now_epoch_ms(),
            duration_ms,
            mitm: true,
            error: None,
            paused: false,
            row_flags_ext: 0,
            ai_model: None,
            rule_badge: None,
            process_name: None,
        },
        url,
        http_version: req
            .get("httpVersion")
            .and_then(|v| v.as_str())
            .unwrap_or("HTTP/1.1")
            .to_string(),
        request_headers: req_headers,
        response_headers: res_headers,
        response_trailers: Vec::new(),
        request_body: None,
        response_body: None,
        request_preview,
        response_preview,
        timing: TimingMetrics {
            started_at_ms: now_epoch_ms(),
            dns_ms: None,
            tcp_connect_ms: None,
            tls_handshake_ms: None,
            ttfb_ms: entry
                .get("timings")
                .and_then(|t| t.get("wait"))
                .and_then(|v| v.as_f64()),
            total_ms: duration_ms,
        },
        tls: None,
        process: None,
    })
}

fn parse_chlsj_entry(entry: &serde_json::Value, id: u64) -> Option<FlowDetail> {
    let host = entry.get("host")?.as_str()?.to_string();
    let scheme = entry
        .get("scheme")
        .and_then(|v| v.as_str())
        .unwrap_or("https")
        .to_string();
    let port = entry
        .get("actualPort")
        .and_then(|v| v.as_u64())
        .unwrap_or(if scheme == "https" { 443 } else { 80 }) as u16;
    let path = entry
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("/")
        .to_string();
    let method = entry
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("GET")
        .to_string();
    let status = entry
        .get("response")
        .and_then(|r| r.get("status"))
        .and_then(|v| v.as_u64())
        .map(|v| v as u16);
    let duration_ms = entry
        .get("durations")
        .and_then(|d| d.get("total"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let req_headers = extract_json_headers(
        entry
            .get("request")
            .and_then(|r| r.get("header"))
            .and_then(|h| h.get("headers")),
    );
    let res_headers = extract_json_headers(
        entry
            .get("response")
            .and_then(|r| r.get("header"))
            .and_then(|h| h.get("headers")),
    );
    let req_preview = entry
        .get("request")
        .and_then(|r| r.get("body"))
        .and_then(|b| b.get("text"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let res_preview = entry
        .get("response")
        .and_then(|r| r.get("body"))
        .and_then(|b| b.get("text"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let authority = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Some(FlowDetail {
        summary: FlowSummary {
            id: FlowId(id),
            state: FlowState::Completed,
            scheme: scheme.clone(),
            method,
            host,
            port,
            path: path.clone(),
            status,
            content_type: res_headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                .map(|h| h.value.clone()),
            req_bytes: entry
                .get("request")
                .and_then(|r| r.get("sizes"))
                .and_then(|s| s.get("body"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            res_bytes: entry
                .get("response")
                .and_then(|r| r.get("sizes"))
                .and_then(|s| s.get("body"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            started_at_ms: entry
                .get("times")
                .and_then(|t| t.get("start"))
                .and_then(|v| v.as_u64())
                .unwrap_or_else(now_epoch_ms),
            duration_ms,
            mitm: true,
            error: None,
            paused: false,
            row_flags_ext: 0,
            ai_model: None,
            rule_badge: None,
            process_name: None,
        },
        url: format!("{scheme}://{authority}{path}"),
        http_version: entry
            .get("protocolVersion")
            .and_then(|v| v.as_str())
            .unwrap_or("HTTP/1.1")
            .to_string(),
        request_headers: req_headers,
        response_headers: res_headers,
        response_trailers: Vec::new(),
        request_body: None,
        response_body: None,
        request_preview: req_preview,
        response_preview: res_preview,
        timing: TimingMetrics {
            started_at_ms: now_epoch_ms(),
            total_ms: duration_ms,
            ..TimingMetrics::default()
        },
        tls: None,
        process: None,
    })
}

fn extract_json_headers(val: Option<&serde_json::Value>) -> Vec<HeaderPair> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let name = item.get("name")?.as_str()?;
            let value = item.get("value").and_then(|v| v.as_str()).unwrap_or("");
            Some(HeaderPair::new(name, value))
        })
        .collect()
}

/// Helper re-exported for `ReplayHeaderOverride` callers keeping lint quiet.
#[allow(dead_code)]
fn _keep_replay_override_used(_: &ReplayHeaderOverride) {}

pub(crate) fn format_provider_name_pub(kind: och_ai::AiProviderKind) -> String {
    match kind {
        och_ai::AiProviderKind::OpenAiChat => "OpenAI Chat".to_string(),
        och_ai::AiProviderKind::OpenAiResponses => "OpenAI Responses".to_string(),
        och_ai::AiProviderKind::AnthropicMessages => "Anthropic Messages".to_string(),
        och_ai::AiProviderKind::GoogleGemini => "Google Gemini".to_string(),
        och_ai::AiProviderKind::CompatibleGateway => "OpenAI-Compatible".to_string(),
        och_ai::AiProviderKind::McpProtocol => "MCP HTTP".to_string(),
    }
}

pub(crate) fn build_ca_trust_info(ca: &CertificateAuthority, ca_cert_path: &Path) -> CaTrustInfo {
    let digest = Sha256::digest(ca.ca_cert_der().as_ref());
    let sha256_fingerprint = digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let cert_path = ca_cert_path.display().to_string();
    let install_command = format!(
        "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain '{}'",
        cert_path.replace('\'', "'\\''")
    );
    CaTrustInfo {
        cert_path,
        sha256_fingerprint,
        trusted: false,
        lan_ipv4s: detect_lan_ipv4s(),
        install_command,
        note: "OpenCharles never mutates macOS Keychain automatically during tests. Run the trust command manually or install via http://chls.pro/ssl on mobile devices.".to_string(),
    }
}

pub(crate) fn build_lan_pairing_info(
    ca: &CertificateAuthority,
    listen_addr: SocketAddr,
    allow_lan: bool,
) -> LanPairingInfo {
    let digest = Sha256::digest(ca.ca_cert_der().as_ref());
    let sha256_fingerprint = digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let lan_ipv4s = detect_lan_ipv4s();
    let selected_lan_ip = lan_ipv4s
        .first()
        .cloned()
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let proxy_port = listen_addr.port();
    let base_host = if allow_lan {
        selected_lan_ip.as_str()
    } else {
        "127.0.0.1"
    };
    let pair_url = format!("http://{base_host}:{proxy_port}/pair");
    let ssl_pem_url = format!("http://{base_host}:{proxy_port}/ssl");
    let ios_mobileconfig_url = format!("http://{base_host}:{proxy_port}/ios.mobileconfig");
    LanPairingInfo {
        allow_lan,
        listen_addr: listen_addr.to_string(),
        proxy_port,
        lan_ipv4s,
        selected_lan_ip,
        pair_url,
        ssl_pem_url,
        ios_mobileconfig_url,
        sha256_fingerprint,
    }
}

pub(crate) fn redact_json_value(
    redactor: &och_redact::Redactor,
    val: &serde_json::Value,
) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => serde_json::Value::String(redactor.redact_text(s)),
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(|v| redact_json_value(redactor, v)).collect())
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if let serde_json::Value::String(sv) = v
                    && matches!(
                        lower.as_str(),
                        "api_key"
                            | "api-key"
                            | "apikey"
                            | "access_token"
                            | "refresh_token"
                            | "client_secret"
                            | "password"
                            | "secret"
                            | "authorization"
                            | "token"
                            | "internal_token"
                    )
                {
                    let masked = if lower == "authorization" {
                        redactor.redact_header_value(k, sv)
                    } else {
                        redactor.redact_secret_auto(sv, "secret")
                    };
                    out.insert(k.clone(), serde_json::Value::String(masked));
                } else {
                    out.insert(k.clone(), redact_json_value(redactor, v));
                }
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

pub(crate) async fn inspect_structured_body_with_deps(
    storage: &StorageEngine,
    redactor: &och_redact::Redactor,
    flow_id: FlowId,
    part: BodyPart,
    redacted: bool,
) -> Result<StructuredBodyInspection, OchError> {
    const MAX_INSPECT_BYTES: usize = 8 * 1024 * 1024;
    let mut detail = storage.get_flow_detail(flow_id).await?;
    if detail.is_none() {
        let _ = storage.flush().await;
        detail = storage.get_flow_detail(flow_id).await?;
    }
    let Some(detail) = detail else {
        return Err(OchError::storage(format!("flow {flow_id} not found")));
    };
    let (handle_opt, headers) = match part {
        BodyPart::Request => (detail.request_body, detail.request_headers),
        BodyPart::Response => (detail.response_body, detail.response_headers),
    };
    let content_type = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.as_str());

    let (bytes, raw_size, truncated) = match handle_opt {
        Some(ref handle) if handle.raw_size > 0 => {
            let cap = (handle.raw_size as usize).min(MAX_INSPECT_BYTES);
            let slice = storage.l3().read_slice(handle, 0, cap)?;
            let is_trunc = handle.truncated || (slice.len() as u64) < handle.raw_size;
            (slice, handle.raw_size, is_trunc)
        }
        _ => (Bytes::new(), 0, false),
    };

    let mut inspection = inspect_body_bytes(
        &detail.summary.method,
        content_type,
        &bytes,
        raw_size,
        truncated,
    );
    if redacted {
        redact_structured_body(&mut inspection, redactor);
    }
    Ok(inspection)
}

fn redact_structured_body(insp: &mut StructuredBodyInspection, redactor: &och_redact::Redactor) {
    match &mut insp.body {
        StructuredBodyKind::FormUrlEncoded(form) => {
            for field in &mut form.fields {
                let lower = field.name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "password" | "passwd" | "secret" | "token" | "access_token" | "refresh_token"
                        | "client_secret" | "api_key" | "api-key" | "apikey" | "authorization"
                ) {
                    field.value = och_redact::Redactor::redact_secret("secret", &field.value);
                } else {
                    field.value = redactor.redact_text(&field.value);
                }
            }
        }
        StructuredBodyKind::MultipartForm(mp) => {
            for part in &mut mp.parts {
                for h in &mut part.headers {
                    h.value = redactor.redact_header_value(&h.name, &h.value);
                }
                if !part.is_binary {
                    let is_secret_field = part.name.as_deref().is_some_and(|n| {
                        matches!(
                            n.to_ascii_lowercase().as_str(),
                            "password" | "secret" | "token" | "api_key" | "client_secret"
                        )
                    });
                    if is_secret_field {
                        part.preview = och_redact::Redactor::redact_secret("secret", &part.preview);
                    } else {
                        part.preview = redactor.redact_text(&part.preview);
                    }
                }
            }
        }
        StructuredBodyKind::GraphQl(gql) => {
            gql.query = redactor.redact_text(&gql.query);
            if let Some(ref vars) = gql.variables {
                gql.variables = Some(redact_json_value(redactor, vars));
            }
            for item in &mut gql.batch_items {
                item.query = redactor.redact_text(&item.query);
                if let Some(ref vars) = item.variables {
                    item.variables = Some(redact_json_value(redactor, vars));
                }
                if let Some(ref ext) = item.extensions {
                    item.extensions = Some(redact_json_value(redactor, ext));
                }
            }
        }
        StructuredBodyKind::MessagePack(mp) => {
            mp.decoded_json = redact_json_value(redactor, &mp.decoded_json);
        }
        StructuredBodyKind::Json { value } => {
            *value = redact_json_value(redactor, value);
        }
        StructuredBodyKind::PlainText { text } => {
            *text = redactor.redact_text(text);
        }
        StructuredBodyKind::Binary { .. } => {}
    }
}

pub(crate) fn read_stream_frames_with_deps(
    frame_store: &StreamFrameStore,
    redactor: &och_redact::Redactor,
    flow_id: FlowId,
    offset: usize,
    limit: usize,
    redacted: bool,
) -> Result<(u64, Vec<StreamFrameRecord>), OchError> {
    let (total, mut frames) = frame_store.read_frames(flow_id, offset, limit.min(500))?;
    if redacted {
        for f in &mut frames {
            f.preview = redactor.redact_text(&f.preview);
            if let Some(ref reason) = f.close_reason {
                f.close_reason = Some(redactor.redact_text(reason));
            }
        }
    }
    Ok((total, frames))
}

pub(crate) async fn inspect_grpc_flow_with_deps(
    storage: &StorageEngine,
    proto: &ProtoService,
    redactor: &och_redact::Redactor,
    flow_id: FlowId,
    redacted: bool,
) -> Result<GrpcFlowInspection, OchError> {
    let mut detail = storage.get_flow_detail(flow_id).await?;
    if detail.is_none() {
        let _ = storage.flush().await;
        detail = storage.get_flow_detail(flow_id).await?;
    }
    let Some(detail) = detail else {
        return Err(OchError::storage(format!("flow {flow_id} not found")));
    };

    let req_ct = detail
        .request_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.as_str());
    let res_ct = detail
        .summary
        .content_type
        .as_deref()
        .or_else(|| {
            detail
                .response_headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                .map(|h| h.value.as_str())
        });

    let active_ct = res_ct.or(req_ct);
    let is_connect_stream = active_ct
        .is_some_and(|ct| ct.trim().to_ascii_lowercase().starts_with("application/connect+"));
    let is_connect_unary = active_ct
        .is_some_and(|ct| ct.trim().to_ascii_lowercase().starts_with("application/proto"));
    let is_grpc = is_grpc_or_connect_content_type(active_ct);
    let protocol = if is_connect_stream || is_connect_unary {
        "ConnectRPC"
    } else if is_grpc {
        "gRPC"
    } else {
        "HTTP"
    }
    .to_string();

    let authority = format!("{}:{}", detail.summary.host, detail.summary.port);
    let path_clean = detail
        .summary
        .path
        .split('?')
        .next()
        .unwrap_or(&detail.summary.path)
        .to_string();

    let req_enc = detail
        .request_headers
        .iter()
        .find(|h| {
            h.name.eq_ignore_ascii_case(if is_connect_stream {
                "connect-content-encoding"
            } else {
                "grpc-encoding"
            })
        })
        .map(|h| h.value.as_str());
    let res_enc = detail
        .response_headers
        .iter()
        .find(|h| {
            h.name.eq_ignore_ascii_case(if is_connect_stream {
                "connect-content-encoding"
            } else {
                "grpc-encoding"
            })
        })
        .map(|h| h.value.as_str());

    let mut request_frames = Vec::new();
    let mut response_frames = Vec::new();
    let mut connect_end_stream = None;
    let mut best_tier: Option<String> = None;

    if let Some(ref handle) = detail.request_body
        && handle.raw_size > 0
    {
        let raw = storage
            .l3()
            .read_slice(handle, 0, handle.raw_size.min(4 * 1024 * 1024) as usize)
            .unwrap_or_default();
        let raw_frames = if is_connect_stream {
            decode_connect_stream(&raw, req_enc)
                .map(|d| d.frames)
                .unwrap_or_default()
        } else if is_connect_unary {
            vec![och_proto::LengthPrefixedFrame {
                flags: 0,
                compressed: false,
                payload: raw,
            }]
        } else {
            let mut dec = GrpcFrameDecoder::new(req_enc);
            dec.push(&raw).unwrap_or_default()
        };
        for (idx, frame) in raw_frames.into_iter().enumerate() {
            let decoded =
                proto.decode_rpc_message(Some(&authority), &path_clean, false, &frame.payload);
            best_tier = pick_best_tier(best_tier, &decoded.decode_tier);
            let value = if redacted {
                redact_json_value(redactor, &decoded.value)
            } else {
                decoded.value
            };
            let json_text =
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
            request_frames.push(GrpcMessageFrameInfo {
                index: idx as u32,
                direction: "request".to_string(),
                decode_tier: decoded.decode_tier,
                message_type: decoded.message_type,
                compressed: frame.compressed,
                raw_len: frame.payload.len() as u64,
                json_text,
            });
        }
    }

    if let Some(ref handle) = detail.response_body
        && handle.raw_size > 0
    {
        let raw = storage
            .l3()
            .read_slice(handle, 0, handle.raw_size.min(4 * 1024 * 1024) as usize)
            .unwrap_or_default();
        let raw_frames = if is_connect_stream {
            match decode_connect_stream(&raw, res_enc) {
                Ok(d) => {
                    if let Some(es) = d.end_stream {
                        let meta_val = serde_json::to_value(&es.metadata)
                            .unwrap_or_else(|_| serde_json::json!({}));
                        let meta_val = if redacted {
                            redact_json_value(redactor, &meta_val)
                        } else {
                            meta_val
                        };
                        connect_end_stream = Some(ConnectEndStreamInfo {
                            error_code: es.error.as_ref().map(|e| e.code.clone()),
                            error_message: es.error.as_ref().map(|e| {
                                if redacted {
                                    redactor.redact_text(&e.message)
                                } else {
                                    e.message.clone()
                                }
                            }),
                            metadata_json: serde_json::to_string_pretty(&meta_val)
                                .unwrap_or_else(|_| "{}".to_string()),
                        });
                    }
                    d.frames
                }
                Err(_) => Vec::new(),
            }
        } else if is_connect_unary {
            vec![och_proto::LengthPrefixedFrame {
                flags: 0,
                compressed: false,
                payload: raw,
            }]
        } else {
            let mut dec = GrpcFrameDecoder::new(res_enc);
            dec.push(&raw).unwrap_or_default()
        };
        for (idx, frame) in raw_frames.into_iter().enumerate() {
            let decoded =
                proto.decode_rpc_message(Some(&authority), &path_clean, true, &frame.payload);
            best_tier = pick_best_tier(best_tier, &decoded.decode_tier);
            let value = if redacted {
                redact_json_value(redactor, &decoded.value)
            } else {
                decoded.value
            };
            let json_text =
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
            response_frames.push(GrpcMessageFrameInfo {
                index: idx as u32,
                direction: "response".to_string(),
                decode_tier: decoded.decode_tier,
                message_type: decoded.message_type,
                compressed: frame.compressed,
                raw_len: frame.payload.len() as u64,
                json_text,
            });
        }
    }

    let decode_tier = best_tier.unwrap_or_else(|| "wire_heuristic".to_string());
    if decode_tier == "wire_heuristic" && is_grpc {
        proto.prefetch_reflection(authority.clone(), path_clean.clone());
    }

    let mut status_summary = extract_grpc_status_summary(
        &detail.response_headers,
        &detail.response_trailers,
        Some(&authority),
        Some(proto),
    );
    if redacted && let Some(ref mut ss) = status_summary {
        if let Some(ref msg) = ss.message {
            ss.message = Some(redactor.redact_text(msg));
        }
        for d in &mut ss.details {
            d.value = redact_json_value(redactor, &d.value);
        }
    }

    let response_trailers = if redacted {
        redactor.redact_headers(&detail.response_trailers)
    } else {
        detail.response_trailers
    };

    Ok(GrpcFlowInspection {
        flow_id: flow_id.as_u64(),
        protocol,
        service_method: path_clean,
        decode_tier,
        request_frames,
        response_frames,
        response_trailers,
        status_summary,
        connect_end_stream,
        proto_loaded_files: proto.registry().loaded_file_count() as u32,
    })
}

fn pick_best_tier(current: Option<String>, next: &str) -> Option<String> {
    let rank = |s: &str| match s {
        "protox" => 3,
        "reflection" => 2,
        _ => 1,
    };
    match current {
        Some(ref c) if rank(c) >= rank(next) => current,
        _ => Some(next.to_string()),
    }
}

pub(crate) async fn execute_compose_draft_wrapper(
    proxy_addr: SocketAddr,
    ca: &CertificateAuthority,
    storage: &StorageEngine,
    replay_map: &Mutex<std::collections::HashMap<String, FlowId>>,
    draft: ComposeDraft,
) -> Result<FlowSummary, OchError> {
    execute_compose_draft(proxy_addr, ca, storage, replay_map, draft).await
}

pub(crate) async fn export_curl_with_deps(
    storage: &StorageEngine,
    redactor: &och_redact::Redactor,
    flow_id: FlowId,
    redacted: bool,
) -> Result<String, OchError> {
    let mut detail = storage.get_flow_detail(flow_id).await?;
    if detail.is_none() {
        let _ = storage.flush().await;
        detail = storage.get_flow_detail(flow_id).await?;
    }
    let Some(mut detail) = detail else {
        return Err(OchError::invalid_input(format!("flow {flow_id} not found")));
    };
    if redacted {
        detail.url = redactor.redact_url(&detail.url);
        detail.summary.path = redactor.redact_url(&detail.summary.path);
        detail.request_headers = redactor.redact_headers(&detail.request_headers);
        detail.response_headers = redactor.redact_headers(&detail.response_headers);
        detail.response_trailers = redactor.redact_headers(&detail.response_trailers);
    }
    let mut parts = vec![format!("curl -i -X {}", shell_quote(&detail.summary.method))];
    parts.push(shell_quote(&detail.url));
    for h in &detail.request_headers {
        if matches!(
            h.name.to_ascii_lowercase().as_str(),
            "content-length" | "host" | "connection" | "proxy-connection"
        ) {
            continue;
        }
        parts.push(format!("-H {}", shell_quote(&format!("{}: {}", h.name, h.value))));
    }
    if let Some(ref handle) = detail.request_body
        && handle.raw_size > 0
    {
        let slice = storage
            .l3()
            .read_slice(handle, 0, handle.raw_size.min(64 * 1024) as usize)?;
        let mut body_text = String::from_utf8_lossy(&slice).into_owned();
        if redacted {
            body_text = redactor.redact_text(&body_text);
        }
        parts.push(format!("--data-raw {}", shell_quote(&body_text)));
    }
    Ok(parts.join(" \\\n  "))
}

pub(crate) async fn compose_init_with_deps(
    storage: &StorageEngine,
    source_flow_id: Option<FlowId>,
    curl_text: Option<&str>,
) -> Result<ComposeDraft, OchError> {
    if let Some(curl) = curl_text
        && !curl.trim().is_empty()
    {
        return parse_curl_to_draft(curl);
    }
    if let Some(fid) = source_flow_id {
        let mut detail = storage.get_flow_detail(fid).await?;
        if detail.is_none() {
            let _ = storage.flush().await;
            detail = storage.get_flow_detail(fid).await?;
        }
        let Some(detail) = detail else {
            return Err(OchError::invalid_input(format!("flow {fid} not found")));
        };
        let body_bytes = if let Some(ref handle) = detail.request_body {
            storage
                .l3()
                .read_slice(handle, 0, handle.raw_size.min(512 * 1024) as usize)
                .unwrap_or_default()
        } else {
            Bytes::new()
        };
        let headers = detail
            .request_headers
            .into_iter()
            .filter(|h| {
                !matches!(
                    h.name.to_ascii_lowercase().as_str(),
                    "host" | "content-length" | "connection" | "proxy-connection"
                )
            })
            .map(|h| ComposeHeader {
                name: h.name,
                value: h.value,
                enabled: true,
            })
            .collect();
        return Ok(ComposeDraft {
            method: detail.summary.method,
            url: detail.url,
            headers,
            body_text: String::from_utf8_lossy(&body_bytes).into_owned(),
        });
    }
    Ok(ComposeDraft {
        method: "GET".to_string(),
        url: "https://api.example.com/v1/health".to_string(),
        headers: vec![ComposeHeader {
            name: "Accept".to_string(),
            value: "application/json".to_string(),
            enabled: true,
        }],
        body_text: String::new(),
    })
}
