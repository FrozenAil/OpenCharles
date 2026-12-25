use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use och_core::{Direction, FlowId, OchError};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::websocket::{MAX_WS_PREVIEW_BYTES, StreamFrameRecord, WsFrameKind, WsParsedFrame};

/// Hot frame buffer retained in RAM per active/historical flow.
pub const MAX_HOT_FRAMES_PER_FLOW: usize = 1_000;
const OCHF_MAGIC: &[u8; 8] = b"OCHF\x01\0\0\0";

/// Compact 12-byte random-access offset record inside `<flow_id>.ochf`.
#[derive(Debug, Clone, Copy)]
struct FrameIndexEntry {
    file_offset: u64,
    compressed_len: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredFramePayload {
    pub index: u64,
    pub direction: Direction,
    pub kind: String,
    pub timestamp_ms: u64,
    pub delta_ms: u64,
    pub raw_len: usize,
    pub truncated: bool,
    pub preview: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
    pub payload_b64: String,
}

/// Summary metadata for a flow's captured gRPC or WebSocket stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSummary {
    pub total_frames: u64,
    pub hot_frames: usize,
    pub evicted_to_disk: u64,
    pub last_kind: Option<String>,
}

#[derive(Default)]
struct FlowFramesState {
    next_index: u64,
    hot: VecDeque<StreamFrameRecord>,
    index_entries: Vec<FrameIndexEntry>,
    evicted_to_disk: u64,
    last_kind: Option<String>,
}

/// Unified bounded frame store for WebSocket and gRPC streams (`1,000` hot frames + L3 `.ochf`).
pub struct StreamFrameStore {
    frames_dir: PathBuf,
    flows: Mutex<HashMap<FlowId, FlowFramesState>>,
}

impl StreamFrameStore {
    pub fn open(data_dir: &Path) -> Result<Self, OchError> {
        let frames_dir = data_dir.join("blobs").join("frames");
        fs::create_dir_all(&frames_dir)?;
        Ok(Self {
            frames_dir,
            flows: Mutex::new(HashMap::new()),
        })
    }

    pub fn frames_dir(&self) -> &Path {
        &self.frames_dir
    }

    /// Appends a parsed WebSocket frame to the hot ring and L3 `.ochf` segment file.
    pub fn append_ws_frame(&self, flow_id: FlowId, frame: WsParsedFrame) -> StreamFrameRecord {
        use base64::Engine as _;
        let (close_code, close_reason) = match &frame.kind {
            WsFrameKind::Close { code, reason } => (*code, Some(reason.clone())),
            _ => (None, None),
        };
        let preview = frame.preview_text();
        let kind = frame.kind_label().to_string();
        let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&frame.payload);
        self.append_generic(
            flow_id,
            frame.direction,
            kind,
            frame.timestamp_ms,
            frame.delta_ms,
            frame.raw_len,
            frame.truncated,
            preview,
            close_code,
            close_reason,
            payload_b64,
        )
    }

    /// Appends a decoded gRPC or ConnectRPC frame preview + raw payload bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn append_proto_frame(
        &self,
        flow_id: FlowId,
        direction: Direction,
        kind: impl Into<String>,
        timestamp_ms: u64,
        delta_ms: u64,
        raw_bytes: &[u8],
        preview: String,
    ) -> StreamFrameRecord {
        use base64::Engine as _;
        let truncated = preview.len() > MAX_WS_PREVIEW_BYTES;
        let preview_clamped = if truncated {
            preview.chars().take(MAX_WS_PREVIEW_BYTES).collect()
        } else {
            preview
        };
        let payload_b64 = base64::engine::general_purpose::STANDARD.encode(raw_bytes);
        self.append_generic(
            flow_id,
            direction,
            kind.into(),
            timestamp_ms,
            delta_ms,
            raw_bytes.len(),
            truncated,
            preview_clamped,
            None,
            None,
            payload_b64,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_generic(
        &self,
        flow_id: FlowId,
        direction: Direction,
        kind: String,
        timestamp_ms: u64,
        delta_ms: u64,
        raw_len: usize,
        truncated: bool,
        preview: String,
        close_code: Option<u16>,
        close_reason: Option<String>,
        payload_b64: String,
    ) -> StreamFrameRecord {
        let mut map = self.flows.lock();
        let state = map.entry(flow_id).or_default();
        let index = state.next_index;
        state.next_index += 1;

        let record = StreamFrameRecord {
            index,
            direction,
            kind: kind.clone(),
            timestamp_ms,
            delta_ms,
            raw_len,
            truncated,
            preview: preview.clone(),
            close_code,
            close_reason: close_reason.clone(),
        };

        let stored = StoredFramePayload {
            index,
            direction,
            kind: kind.clone(),
            timestamp_ms,
            delta_ms,
            raw_len,
            truncated,
            preview,
            close_code,
            close_reason,
            payload_b64,
        };
        if let Ok(entry) = write_ochf_record(&self.frames_dir, flow_id, &stored) {
            state.index_entries.push(entry);
        }

        if state.hot.len() >= MAX_HOT_FRAMES_PER_FLOW {
            state.hot.pop_front();
            state.evicted_to_disk += 1;
        }
        state.last_kind = Some(kind);
        state.hot.push_back(record.clone());
        record
    }

    pub fn summary(&self, flow_id: FlowId) -> Option<StreamSummary> {
        let map = self.flows.lock();
        let st = map.get(&flow_id)?;
        Some(StreamSummary {
            total_frames: st.next_index,
            hot_frames: st.hot.len(),
            evicted_to_disk: st.evicted_to_disk,
            last_kind: st.last_kind.clone(),
        })
    }

    /// Reads `[offset, offset + limit)` frames seamlessly from hot RAM or L3 `.ochf`.
    pub fn read_frames(
        &self,
        flow_id: FlowId,
        offset: usize,
        limit: usize,
    ) -> Result<(u64, Vec<StreamFrameRecord>), OchError> {
        if limit == 0 {
            let total = self
                .flows
                .lock()
                .get(&flow_id)
                .map(|s| s.next_index)
                .unwrap_or(0);
            return Ok((total, Vec::new()));
        }

        let (total, hot_start, hot_slice, disk_entries) = {
            let map = self.flows.lock();
            let Some(st) = map.get(&flow_id) else {
                return Ok((0, Vec::new()));
            };
            let total = st.next_index;
            let hot_start = st.evicted_to_disk as usize;
            let end = offset.saturating_add(limit).min(total as usize);
            if offset >= hot_start {
                let rel_start = offset - hot_start;
                let rel_end = end.saturating_sub(hot_start).min(st.hot.len());
                let slice: Vec<StreamFrameRecord> = st
                    .hot
                    .iter()
                    .skip(rel_start)
                    .take(rel_end.saturating_sub(rel_start))
                    .cloned()
                    .collect();
                (total, hot_start, slice, Vec::new())
            } else {
                let disk_end = end.min(st.index_entries.len());
                let entries: Vec<FrameIndexEntry> = st
                    .index_entries
                    .get(offset..disk_end)
                    .unwrap_or(&[])
                    .to_vec();
                (total, hot_start, Vec::new(), entries)
            }
        };

        if !disk_entries.is_empty() {
            let path = ochf_path(&self.frames_dir, flow_id);
            let mut file = File::open(&path)?;
            let mut out = Vec::with_capacity(disk_entries.len());
            for entry in disk_entries {
                file.seek(SeekFrom::Start(entry.file_offset))?;
                let mut compressed = vec![0u8; entry.compressed_len as usize];
                file.read_exact(&mut compressed)?;
                let decompressed = zstd::stream::decode_all(compressed.as_slice())
                    .map_err(|e| OchError::storage(format!("ochf zstd decode failed: {e}")))?;
                let stored: StoredFramePayload = serde_json::from_slice(&decompressed)
                    .map_err(|e| OchError::storage(format!("ochf JSON decode failed: {e}")))?;
                out.push(StreamFrameRecord {
                    index: stored.index,
                    direction: stored.direction,
                    kind: stored.kind,
                    timestamp_ms: stored.timestamp_ms,
                    delta_ms: stored.delta_ms,
                    raw_len: stored.raw_len,
                    truncated: stored.truncated,
                    preview: stored.preview,
                    close_code: stored.close_code,
                    close_reason: stored.close_reason,
                });
            }
            return Ok((total, out));
        }

        let _ = hot_start;
        Ok((total, hot_slice))
    }

    pub fn clear(&self) {
        self.flows.lock().clear();
    }
}

fn ochf_path(dir: &Path, flow_id: FlowId) -> PathBuf {
    dir.join(format!("{}.ochf", flow_id.as_u64()))
}

fn write_ochf_record(
    dir: &Path,
    flow_id: FlowId,
    payload: &StoredFramePayload,
) -> Result<FrameIndexEntry, OchError> {
    let path = ochf_path(dir, flow_id);
    let is_new = !path.exists();
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    if is_new {
        file.write_all(OCHF_MAGIC)?;
    }
    let raw = serde_json::to_vec(payload)
        .map_err(|e| OchError::storage(format!("ochf JSON encode failed: {e}")))?;
    let compressed = zstd::stream::encode_all(raw.as_slice(), 1)
        .map_err(|e| OchError::storage(format!("ochf zstd encode failed: {e}")))?;
    let file_offset = file.metadata()?.len();
    file.write_all(&compressed)?;
    Ok(FrameIndexEntry {
        file_offset,
        compressed_len: compressed.len() as u32,
    })
}
