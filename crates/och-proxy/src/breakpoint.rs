use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use och_core::{FlowId, FlowLifecycleEvent, HeaderPair, now_epoch_ms};
use och_rules::{BreakpointTimeoutAction, MatchedBreakpoint};
use och_storage::StorageSink;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

use crate::interceptor::ProxyBody;

/// Hard cap on simultaneously suspended breakpoint connections.
pub const MAX_PENDING_BREAKPOINTS: usize = 64;
/// Maximum editable body buffered for a single breakpoint (`2 MiB`).
pub const MAX_BREAKPOINT_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Global memory pool shared across all concurrent suspended breakpoints (`32 MiB`, tracked in KiB).
pub const GLOBAL_BREAKPOINT_POOL_KIB: usize = 32 * 1024;
/// Prefetch timeout when buffering unknown-length non-streaming request/response bodies.
pub const BREAKPOINT_PREFETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Phase at which a breakpoint paused the flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointPhase {
    Request,
    Response,
}

/// Body buffering mode protecting SSE/gRPC streams from deadlocks and big bodies from OOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BreakpointBodyMode {
    FullEditable,
    StreamingHeadersOnly,
    OversizeHeadersOnly { declared_bytes: u64 },
    PrefixReadOnlyHeadersEditable { prefix_bytes: usize },
}

/// Snapshot of a currently suspended breakpoint returned to Desktop UI / MCP tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBreakpointInfo {
    pub hit_id: u64,
    pub flow_id: u64,
    pub rule_id: String,
    pub rule_name: String,
    pub phase: BreakpointPhase,
    pub body_mode: BreakpointBodyMode,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub headers: Vec<HeaderPair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_b64: Option<String>,
    pub body_is_utf8: bool,
}

/// Patch / resume command submitted via Desktop UI or MCP `manage_breakpoints`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BreakpointEdit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Full header replacement (used by Desktop UI editing the unredacted view).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_headers: Option<Vec<HeaderPair>>,
    /// Incremental header patch (used by MCP agents; values containing `[REDACTED:` are ignored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_headers: Option<Vec<HeaderPair>>,
    /// Header names to remove (case-insensitive) when patching.
    #[serde(default)]
    pub remove_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_b64: Option<String>,
}

/// Resolution sent over the per-hit oneshot channel.
#[derive(Debug, Clone)]
pub enum BreakpointResolution {
    Execute(Box<BreakpointEdit>),
    Abort,
}

struct PendingEntry {
    info: PendingBreakpointInfo,
    tx: oneshot::Sender<BreakpointResolution>,
    _pool_permit: Option<OwnedSemaphorePermit>,
}

/// Prefixed stream yielding already-read preview bytes before delegating seamlessly to `tail`.
pub struct PrefixedBody {
    prefix: Option<Bytes>,
    tail: ProxyBody,
}

impl PrefixedBody {
    pub fn new(prefix: Bytes, tail: ProxyBody) -> Self {
        Self {
            prefix: (!prefix.is_empty()).then_some(prefix),
            tail,
        }
    }
}

impl Body for PrefixedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(bytes) = self.prefix.take() {
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        Pin::new(&mut self.tail).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_none() && self.tail.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = self.tail.size_hint();
        if let Some(ref p) = self.prefix {
            let add = p.len() as u64;
            hint.set_lower(hint.lower().saturating_add(add));
            if let Some(u) = hint.upper() {
                hint.set_upper(u.saturating_add(add));
            }
        }
        hint
    }
}

/// Prepared body result after applying the 3-tier anti-deadlock / anti-OOM strategy.
pub struct PreparedBreakpointBody {
    pub mode: BreakpointBodyMode,
    pub body_bytes: Option<Bytes>,
    pub passthrough_body: ProxyBody,
    pub pool_permit: Option<OwnedSemaphorePermit>,
}

/// RAII guard restoring flow paused state if a suspended task exits or times out.
struct PauseGuard {
    storage: Option<Arc<dyn StorageSink>>,
    flow_id: FlowId,
}

impl PauseGuard {
    fn arm(storage: Option<Arc<dyn StorageSink>>, flow_id: FlowId) -> Self {
        if let Some(ref st) = storage {
            let _ = st.record_flow_event_fast(FlowLifecycleEvent::BreakpointStateChanged {
                id: flow_id,
                paused: true,
            });
        }
        Self { storage, flow_id }
    }
}

impl Drop for PauseGuard {
    fn drop(&mut self) {
        if let Some(ref st) = self.storage {
            let _ = st.record_flow_event_fast(FlowLifecycleEvent::BreakpointStateChanged {
                id: self.flow_id,
                paused: false,
            });
        }
    }
}

/// Asynchronous timeout-guarded breakpoint queue with hard concurrency and RAM caps.
pub struct BreakpointQueue {
    next_hit_id: AtomicU64,
    overflow_bypassed: AtomicU64,
    timed_out_count: AtomicU64,
    pending: Mutex<HashMap<u64, PendingEntry>>,
    pool_sem: Arc<Semaphore>,
    storage: parking_lot::RwLock<Option<Arc<dyn StorageSink>>>,
    timeout_override: parking_lot::RwLock<Option<Duration>>,
}

impl Default for BreakpointQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl BreakpointQueue {
    pub fn new() -> Self {
        Self {
            next_hit_id: AtomicU64::new(1),
            overflow_bypassed: AtomicU64::new(0),
            timed_out_count: AtomicU64::new(0),
            pending: Mutex::new(HashMap::new()),
            pool_sem: Arc::new(Semaphore::new(GLOBAL_BREAKPOINT_POOL_KIB)),
            storage: parking_lot::RwLock::new(None),
            timeout_override: parking_lot::RwLock::new(None),
        }
    }

    pub fn set_storage(&self, storage: Arc<dyn StorageSink>) {
        *self.storage.write() = Some(storage);
    }

    /// Overrides the effective timeout duration (for fast unit tests without sleeping 5s).
    pub fn set_timeout_override(&self, dur: Option<Duration>) {
        *self.timeout_override.write() = dur;
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().len()
    }

    pub fn overflow_bypassed_count(&self) -> u64 {
        self.overflow_bypassed.load(Ordering::Relaxed)
    }

    pub fn timed_out_count(&self) -> u64 {
        self.timed_out_count.load(Ordering::Relaxed)
    }

    pub fn list_pending(&self) -> Vec<PendingBreakpointInfo> {
        let mut items: Vec<PendingBreakpointInfo> = self
            .pending
            .lock()
            .values()
            .map(|e| e.info.clone())
            .collect();
        items.sort_by_key(|i| i.hit_id);
        items
    }

    pub fn resolve(&self, hit_id: u64, resolution: BreakpointResolution) -> bool {
        let entry = self.pending.lock().remove(&hit_id);
        if let Some(e) = entry {
            let _ = e.tx.send(resolution);
            true
        } else {
            false
        }
    }

    pub fn execute_all(&self) -> usize {
        let entries: Vec<PendingEntry> = self.pending.lock().drain().map(|(_, v)| v).collect();
        let count = entries.len();
        for e in entries {
            let _ = e.tx.send(BreakpointResolution::Execute(Box::default()));
        }
        count
    }

    pub fn abort_all(&self) -> usize {
        let entries: Vec<PendingEntry> = self.pending.lock().drain().map(|(_, v)| v).collect();
        let count = entries.len();
        for e in entries {
            let _ = e.tx.send(BreakpointResolution::Abort);
        }
        count
    }

    /// Prepares a body according to the 3-tier anti-deadlock / anti-OOM strategy.
    pub async fn prepare_body(
        &self,
        body: ProxyBody,
        headers: &http::HeaderMap,
        status: Option<u16>,
    ) -> PreparedBreakpointBody {
        if is_streaming_headers_only(headers, status) {
            return PreparedBreakpointBody {
                mode: BreakpointBodyMode::StreamingHeadersOnly,
                body_bytes: None,
                passthrough_body: body,
                pool_permit: None,
            };
        }

        if let Some(declared) = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            && declared > MAX_BREAKPOINT_BODY_BYTES as u64
        {
            return PreparedBreakpointBody {
                mode: BreakpointBodyMode::OversizeHeadersOnly {
                    declared_bytes: declared,
                },
                body_bytes: None,
                passthrough_body: body,
                pool_permit: None,
            };
        }

        // Incremental bounded prefetch up to 2 MiB + 1 byte with a 5s guard.
        let mut body = body;
        let mut buf = Vec::new();
        let mut exceeded = false;
        let mut timed_out = false;
        let deadline = tokio::time::Instant::now() + BREAKPOINT_PREFETCH_TIMEOUT;

        loop {
            let next_res = tokio::time::timeout_at(deadline, body.frame()).await;
            match next_res {
                Ok(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        buf.extend_from_slice(data);
                        if buf.len() > MAX_BREAKPOINT_BODY_BYTES {
                            exceeded = true;
                            break;
                        }
                    }
                }
                Ok(Some(Err(_))) | Ok(None) => break,
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
        }

        if exceeded || timed_out {
            let prefix = Bytes::from(buf);
            let prefix_len = prefix.len();
            return PreparedBreakpointBody {
                mode: BreakpointBodyMode::PrefixReadOnlyHeadersEditable {
                    prefix_bytes: prefix_len,
                },
                body_bytes: Some(prefix.clone()),
                passthrough_body: PrefixedBody::new(prefix, body).boxed(),
                pool_permit: None,
            };
        }

        let need_kib = buf.len().div_ceil(1024).max(1) as u32;
        let permit = Arc::clone(&self.pool_sem)
            .try_acquire_many_owned(need_kib)
            .ok();
        let bytes = Bytes::from(buf);
        if permit.is_none() && !bytes.is_empty() {
            return PreparedBreakpointBody {
                mode: BreakpointBodyMode::OversizeHeadersOnly {
                    declared_bytes: bytes.len() as u64,
                },
                body_bytes: None,
                passthrough_body: http_body_util::Full::new(bytes)
                    .map_err(|never| match never {})
                    .boxed(),
                pool_permit: None,
            };
        }

        PreparedBreakpointBody {
            mode: BreakpointBodyMode::FullEditable,
            body_bytes: (!bytes.is_empty()).then_some(bytes.clone()),
            passthrough_body: http_body_util::Full::new(bytes)
                .map_err(|never| match never {})
                .boxed(),
            pool_permit: permit,
        }
    }

    /// Suspends the current flow until resolved by user/MCP or until `effective_timeout` elapses.
    #[allow(clippy::too_many_arguments)]
    pub async fn pause(
        &self,
        flow_id: FlowId,
        matched: &MatchedBreakpoint,
        phase: BreakpointPhase,
        body_mode: BreakpointBodyMode,
        method: String,
        scheme: String,
        host: String,
        port: u16,
        path: String,
        query: String,
        status: Option<u16>,
        headers: Vec<HeaderPair>,
        body_bytes: Option<&Bytes>,
        pool_permit: Option<OwnedSemaphorePermit>,
    ) -> BreakpointResolution {
        if self.pending.lock().len() >= MAX_PENDING_BREAKPOINTS {
            self.overflow_bypassed.fetch_add(1, Ordering::Relaxed);
            return BreakpointResolution::Execute(Box::default());
        }

        let hit_id = self.next_hit_id.fetch_add(1, Ordering::Relaxed);
        let timeout_dur = self
            .timeout_override
            .read()
            .unwrap_or_else(|| Duration::from_secs(matched.timeout_secs.clamp(5, 300) as u64));
        let now_ms = now_epoch_ms();
        let expires_at_ms = now_ms.saturating_add(timeout_dur.as_millis() as u64);

        let (body_text, body_b64, body_is_utf8) = match body_bytes {
            Some(bytes) if !bytes.is_empty() => match std::str::from_utf8(bytes) {
                Ok(text) => (Some(text.to_string()), None, true),
                Err(_) => (None, Some(B64_STD.encode(bytes)), false),
            },
            _ => (None, None, true),
        };

        let info = PendingBreakpointInfo {
            hit_id,
            flow_id: flow_id.as_u64(),
            rule_id: matched.rule_id.clone(),
            rule_name: matched.rule_name.clone(),
            phase,
            body_mode,
            created_at_ms: now_ms,
            expires_at_ms,
            method,
            scheme,
            host,
            port,
            path,
            query,
            status,
            headers,
            body_text,
            body_b64,
            body_is_utf8,
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.pending.lock();
            if map.len() >= MAX_PENDING_BREAKPOINTS {
                self.overflow_bypassed.fetch_add(1, Ordering::Relaxed);
                return BreakpointResolution::Execute(Box::default());
            }
            map.insert(
                hit_id,
                PendingEntry {
                    info,
                    tx,
                    _pool_permit: pool_permit,
                },
            );
        }

        let storage_opt = self.storage.read().clone();
        let _guard = PauseGuard::arm(storage_opt, flow_id);

        match tokio::time::timeout(timeout_dur, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => BreakpointResolution::Execute(Box::default()),
            Err(_) => {
                self.pending.lock().remove(&hit_id);
                self.timed_out_count.fetch_add(1, Ordering::Relaxed);
                match matched.on_timeout {
                    BreakpointTimeoutAction::AutoContinue => {
                        BreakpointResolution::Execute(Box::default())
                    }
                    BreakpointTimeoutAction::Abort => BreakpointResolution::Abort,
                }
            }
        }
    }
}

/// Applies incremental header edits while **never** writing `[REDACTED:...]` placeholders back upstream.
pub fn merge_headers_safe(existing: &mut Vec<HeaderPair>, edit: &BreakpointEdit) {
    if let Some(ref replace) = edit.replace_headers {
        let mut next = Vec::with_capacity(replace.len());
        for pair in replace {
            if contains_redaction_mask(&pair.value) {
                // Keep original unredacted value if present instead of writing redacted mask.
                if let Some(orig) = existing.iter().find(|h| h.name.eq_ignore_ascii_case(&pair.name))
                {
                    next.push(orig.clone());
                }
                continue;
            }
            next.push(pair.clone());
        }
        *existing = next;
        return;
    }

    if !edit.remove_headers.is_empty() {
        existing.retain(|h| {
            !edit
                .remove_headers
                .iter()
                .any(|rem| h.name.eq_ignore_ascii_case(rem))
        });
    }
    if let Some(ref patches) = edit.patch_headers {
        for patch in patches {
            if contains_redaction_mask(&patch.value) {
                continue;
            }
            if let Some(slot) = existing
                .iter_mut()
                .find(|h| h.name.eq_ignore_ascii_case(&patch.name))
            {
                slot.name = patch.name.clone();
                slot.value = patch.value.clone();
            } else {
                existing.push(patch.clone());
            }
        }
    }
}

/// Fixes `Content-Length`, `Transfer-Encoding`, and (for plain-text response edits) `Content-Encoding`.
pub fn apply_body_edit_protocol_fixups(
    headers: &mut Vec<HeaderPair>,
    new_len: usize,
    is_response_text_edit: bool,
) {
    headers.retain(|h| {
        let l = h.name.to_ascii_lowercase();
        if l == TRANSFER_ENCODING.as_str() || l == CONTENT_LENGTH.as_str() {
            return false;
        }
        if is_response_text_edit && l == CONTENT_ENCODING.as_str() {
            return false;
        }
        true
    });
    headers.push(HeaderPair::new("Content-Length", new_len.to_string()));
}

/// Decodes edited body bytes from either UTF-8 text or Base64 binary.
pub fn decode_edit_body(edit: &BreakpointEdit) -> Option<(Bytes, bool)> {
    if let Some(ref text) = edit.body_text {
        return Some((Bytes::copy_from_slice(text.as_bytes()), true));
    }
    if let Some(ref b64) = edit.body_b64
        && let Ok(raw) = B64_STD.decode(b64.trim().as_bytes())
    {
        return Some((Bytes::from(raw), false));
    }
    None
}

fn contains_redaction_mask(value: &str) -> bool {
    value.contains("[REDACTED:")
}

fn is_streaming_headers_only(headers: &http::HeaderMap, status: Option<u16>) -> bool {
    if status == Some(101) {
        return true;
    }
    let has_content_length = headers.contains_key(CONTENT_LENGTH);
    if let Some(ct) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        let lower = ct.trim().to_ascii_lowercase();
        if lower.starts_with("text/event-stream") {
            return true;
        }
        if !has_content_length
            && (lower.starts_with("application/grpc")
                || lower.starts_with("application/connect+proto"))
        {
            return true;
        }
    }
    false
}
