use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Monotonically increasing identifier for a captured HTTP flow or TLS tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FlowId(pub u64);

impl FlowId {
    #[inline]
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for FlowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u64> for FlowId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

/// Lock-free monotonic [`FlowId`] generator starting at 1.
#[derive(Debug)]
pub struct FlowIdGenerator {
    next: AtomicU64,
}

impl Default for FlowIdGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowIdGenerator {
    pub fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
        }
    }

    #[inline]
    pub fn next_id(&self) -> FlowId {
        FlowId(self.next.fetch_add(1, Ordering::Relaxed))
    }
}

/// Traffic direction relative to the client initiating the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

/// Identifies whether a body stream belongs to the request or response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyPart {
    Request,
    Response,
}

/// Lifecycle state of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowState {
    Pending,
    Streaming,
    Completed,
    Tunneled,
    Blocked,
    Failed,
}

/// Decision returned by a traffic interceptor during TLS CONNECT handling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptDecision {
    MitmInspect,
    Tunnel,
    TunnelPinned,
    Block { status: u16, reason: String },
}

/// Single HTTP header preserving original casing and order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderPair {
    pub name: String,
    pub value: String,
}

impl HeaderPair {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Content-addressed blob reference stored in L3 or inlined for small (`<= 4 KiB`) bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobHandle {
    pub hash_hex: String,
    pub raw_size: u64,
    pub stored_size: u64,
    pub compressed: bool,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_b64: Option<String>,
}

impl BlobHandle {
    pub fn empty() -> Self {
        Self {
            hash_hex: String::new(),
            raw_size: 0,
            stored_size: 0,
            compressed: false,
            truncated: false,
            inline_b64: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.raw_size == 0
    }

    pub fn is_inline(&self) -> bool {
        self.inline_b64.is_some()
    }
}

/// Metadata extracted from a non-destructive TLS ClientHello sniff.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsMetadata {
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub tls_version: Option<u16>,
    pub cipher_suites: Vec<u16>,
    pub ja3_raw: Option<String>,
    pub ja3_hash: Option<String>,
    pub mitm_applied: bool,
    #[serde(default)]
    pub pinned_bypass: bool,
}

/// Per-flow timing breakdown in milliseconds.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TimingMetrics {
    pub started_at_ms: u64,
    pub dns_ms: Option<f64>,
    pub tcp_connect_ms: Option<f64>,
    pub tls_handshake_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub total_ms: f64,
}

/// `OCHV v1.1` row state tag representing an active Breakpoint pause.
pub const OCHV_STATE_PAUSED: u8 = 6;

/// `OCHV v1.1` row flag bitmask constants.
pub const ROW_FLAG_MITM: u8 = 0x01;
pub const ROW_FLAG_IS_AI: u8 = 0x02;
pub const ROW_FLAG_HAS_RULE_HIT: u8 = 0x04;
pub const ROW_FLAG_PINNED_BYPASS: u8 = 0x08;
pub const ROW_FLAG_IS_WEBSOCKET: u8 = 0x10;
pub const ROW_FLAG_IS_GRPC: u8 = 0x20;
pub const ROW_FLAG_IS_THROTTLED: u8 = 0x40;

/// Returns `true` if the `Content-Type` header denotes gRPC, ConnectRPC, or raw Protobuf.
pub fn is_grpc_or_connect_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let b = ct.trim().as_bytes();
    (b.len() >= 16 && b[..16].eq_ignore_ascii_case(b"application/grpc"))
        || (b.len() >= 20 && b[..20].eq_ignore_ascii_case(b"application/connect+"))
        || (b.len() >= 17 && b[..17].eq_ignore_ascii_case(b"application/proto"))
}

/// Local originating process attribution metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub executable: Option<String>,
}

impl ProcessInfo {
    /// Display label encoded into `OCHV v1.1` (`"<name> (<pid>)"`).
    pub fn display_label(&self) -> String {
        format!("{} ({})", self.name, self.pid)
    }
}

/// Compact metadata describing a request or tunnel at start time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowMeta {
    pub id: FlowId,
    pub scheme: String,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub url: String,
    pub http_version: String,
    pub client_addr: Option<String>,
    pub process: Option<ProcessInfo>,
    pub tls: Option<TlsMetadata>,
    pub started_at_ms: u64,
}

/// Fixed-purpose lightweight summary retained in L1 ring buffer and pushed to viewports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowSummary {
    pub id: FlowId,
    pub state: FlowState,
    pub scheme: String,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub req_bytes: u64,
    pub res_bytes: u64,
    pub started_at_ms: u64,
    pub duration_ms: f64,
    pub mitm: bool,
    pub error: Option<String>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub row_flags_ext: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_badge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
}

impl FlowSummary {
    pub fn from_meta(meta: &FlowMeta, initial_state: FlowState) -> Self {
        let pinned = meta.tls.as_ref().is_some_and(|t| t.pinned_bypass);
        Self {
            id: meta.id,
            state: initial_state,
            scheme: meta.scheme.clone(),
            method: meta.method.clone(),
            host: meta.host.clone(),
            port: meta.port,
            path: meta.path.clone(),
            status: None,
            content_type: None,
            req_bytes: 0,
            res_bytes: 0,
            started_at_ms: meta.started_at_ms,
            duration_ms: 0.0,
            mitm: meta.tls.as_ref().is_some_and(|t| t.mitm_applied),
            error: None,
            paused: false,
            row_flags_ext: if pinned { ROW_FLAG_PINNED_BYPASS } else { 0 },
            ai_model: None,
            rule_badge: None,
            process_name: meta.process.as_ref().map(ProcessInfo::display_label),
        }
    }

    /// Returns the `OCHV v1.1` state tag (`0..=6`, where `6` = Paused).
    pub fn effective_state_tag(&self) -> u8 {
        if self.paused {
            return OCHV_STATE_PAUSED;
        }
        match self.state {
            FlowState::Pending => 0,
            FlowState::Streaming => 1,
            FlowState::Completed => 2,
            FlowState::Tunneled => 3,
            FlowState::Blocked => 4,
            FlowState::Failed => 5,
        }
    }

    /// Returns the lowercase state name including `"paused"`.
    pub fn effective_state_name(&self) -> &'static str {
        if self.paused {
            return "paused";
        }
        match self.state {
            FlowState::Pending => "pending",
            FlowState::Streaming => "streaming",
            FlowState::Completed => "completed",
            FlowState::Tunneled => "tunneled",
            FlowState::Blocked => "blocked",
            FlowState::Failed => "failed",
        }
    }

    /// Computes the `OCHV v1.1` `rowFlags` bitmask (`0x01..0x40`).
    pub fn computed_row_flags(&self) -> u8 {
        let mut flags = self.row_flags_ext;
        if self.mitm {
            flags |= ROW_FLAG_MITM;
        }
        if self.ai_model.is_some()
            || crate::viewport::is_ai_endpoint_hint(
                &self.host,
                &self.path,
                self.content_type.as_deref(),
            )
        {
            flags |= ROW_FLAG_IS_AI;
        }
        if is_grpc_or_connect_content_type(self.content_type.as_deref()) {
            flags |= ROW_FLAG_IS_GRPC;
        }
        flags
    }
}

/// Full persisted record stored in L2 SQLite and referencing L3 blobs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowDetail {
    pub summary: FlowSummary,
    pub url: String,
    pub http_version: String,
    pub request_headers: Vec<HeaderPair>,
    pub response_headers: Vec<HeaderPair>,
    #[serde(default)]
    pub response_trailers: Vec<HeaderPair>,
    pub request_body: Option<BlobHandle>,
    pub response_body: Option<BlobHandle>,
    pub request_preview: String,
    pub response_preview: String,
    pub timing: TimingMetrics,
    pub tls: Option<TlsMetadata>,
    pub process: Option<ProcessInfo>,
}

/// Incremental lifecycle events emitted from the proxy kernel into storage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlowLifecycleEvent {
    Started {
        meta: Box<FlowMeta>,
        request_headers: Vec<HeaderPair>,
        is_tunnel: bool,
    },
    RequestBodyRecorded {
        id: FlowId,
        body: BlobHandle,
        preview: String,
    },
    ResponseHead {
        id: FlowId,
        status: u16,
        http_version: String,
        headers: Vec<HeaderPair>,
        content_type: Option<String>,
        ttfb_ms: f64,
    },
    Completed {
        id: FlowId,
        status: Option<u16>,
        req_bytes: u64,
        res_bytes: u64,
        response_body: Option<BlobHandle>,
        response_preview: String,
        timing: TimingMetrics,
    },
    TunnelClosed {
        id: FlowId,
        tx_bytes: u64,
        rx_bytes: u64,
        duration_ms: f64,
    },
    Failed {
        id: FlowId,
        error: String,
        duration_ms: f64,
    },
    ResponseTrailersRecorded {
        id: FlowId,
        trailers: Vec<HeaderPair>,
    },
    BreakpointStateChanged {
        id: FlowId,
        paused: bool,
    },
    ProcessAttributed {
        id: FlowId,
        process: ProcessInfo,
    },
    MetadataAnnotated {
        id: FlowId,
        add_flags: u8,
        ai_model: Option<String>,
        rule_badge: Option<String>,
        method: Option<String>,
        scheme: Option<String>,
        host: Option<String>,
        port: Option<u16>,
        path: Option<String>,
        url: Option<String>,
        request_headers: Option<Vec<HeaderPair>>,
    },
}

/// Returns current Unix epoch timestamp in milliseconds.
pub fn now_epoch_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
