use std::io::Read;

use flate2::{Decompress, FlushDecompress};
use och_core::Direction;
use serde::{Deserialize, Serialize};
use tokio_tungstenite::tungstenite::protocol::frame::coding::OpCode;

/// Maximum captured single WebSocket frame payload (`1 MiB`).
pub const MAX_WS_FRAME_CAPTURE_BYTES: usize = 1024 * 1024;
/// Inline preview cap retained in hot RAM per frame (`4 KiB`).
pub const MAX_WS_PREVIEW_BYTES: usize = 4 * 1024;

/// Parsed RFC 6455 frame kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsFrameKind {
    Text,
    Binary,
    Continuation,
    Ping,
    Pong,
    Close { code: Option<u16>, reason: String },
}

/// Captured WebSocket or gRPC stream frame persisted in [`crate::StreamFrameStore`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamFrameRecord {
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
}

/// Passive zero-blocking RFC 6455 wire-frame tap supporting masking and `permessage-deflate`.
pub struct WsWireTap {
    direction: Direction,
    permessage_deflate: bool,
    buf: Vec<u8>,
    last_ts_ms: Option<u64>,
    inflater: Option<Decompress>,
}

impl WsWireTap {
    pub fn new(direction: Direction, permessage_deflate: bool) -> Self {
        let inflater = permessage_deflate.then(|| Decompress::new(false));
        Self {
            direction,
            permessage_deflate,
            buf: Vec::new(),
            last_ts_ms: None,
            inflater,
        }
    }

    /// Feeds raw wire bytes (never mutating the forwarded copy) and emits all complete frames.
    pub fn push(&mut self, bytes: &[u8], now_ms: u64) -> Vec<WsParsedFrame> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 2 {
                break;
            }
            let b0 = self.buf[0];
            let b1 = self.buf[1];
            let rsv1 = (b0 & 0x40) != 0;
            let opcode = OpCode::from(b0 & 0x0f);
            let masked = (b1 & 0x80) != 0;
            let mut len = (b1 & 0x7f) as usize;
            let mut header_len = 2usize;

            if len == 126 {
                if self.buf.len() < 4 {
                    break;
                }
                len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
                header_len = 4;
            } else if len == 127 {
                if self.buf.len() < 10 {
                    break;
                }
                let raw_u64 = u64::from_be_bytes([
                    self.buf[2],
                    self.buf[3],
                    self.buf[4],
                    self.buf[5],
                    self.buf[6],
                    self.buf[7],
                    self.buf[8],
                    self.buf[9],
                ]);
                len = usize::try_from(raw_u64).unwrap_or(MAX_WS_FRAME_CAPTURE_BYTES + 1);
                header_len = 10;
            }

            let mask_bytes = if masked {
                if self.buf.len() < header_len + 4 {
                    break;
                }
                let m = [
                    self.buf[header_len],
                    self.buf[header_len + 1],
                    self.buf[header_len + 2],
                    self.buf[header_len + 3],
                ];
                header_len += 4;
                Some(m)
            } else {
                None
            };

            let Some(frame_end) = header_len.checked_add(len) else {
                self.buf.clear();
                break;
            };
            if self.buf.len() < frame_end {
                break;
            }

            let mut payload = self.buf[header_len..frame_end].to_vec();
            self.buf.drain(..frame_end);

            if let Some(mask) = mask_bytes {
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[i & 3];
                }
            }

            let mut truncated = false;
            if payload.len() > MAX_WS_FRAME_CAPTURE_BYTES {
                payload.truncate(MAX_WS_FRAME_CAPTURE_BYTES);
                truncated = true;
            }

            if rsv1 && self.permessage_deflate && !payload.is_empty()
                && let Some(decompressed) = self.inflate_message(&payload)
            {
                payload = decompressed;
            }

            let delta_ms = self
                .last_ts_ms
                .map(|prev| now_ms.saturating_sub(prev))
                .unwrap_or(0);
            self.last_ts_ms = Some(now_ms);

            let kind = match opcode {
                OpCode::Data(tokio_tungstenite::tungstenite::protocol::frame::coding::Data::Text) => {
                    WsFrameKind::Text
                }
                OpCode::Data(
                    tokio_tungstenite::tungstenite::protocol::frame::coding::Data::Binary,
                ) => WsFrameKind::Binary,
                OpCode::Data(
                    tokio_tungstenite::tungstenite::protocol::frame::coding::Data::Continue,
                ) => WsFrameKind::Continuation,
                OpCode::Control(
                    tokio_tungstenite::tungstenite::protocol::frame::coding::Control::Ping,
                ) => WsFrameKind::Ping,
                OpCode::Control(
                    tokio_tungstenite::tungstenite::protocol::frame::coding::Control::Pong,
                ) => WsFrameKind::Pong,
                OpCode::Control(
                    tokio_tungstenite::tungstenite::protocol::frame::coding::Control::Close,
                ) => {
                    let (code, reason) = if payload.len() >= 2 {
                        let c = u16::from_be_bytes([payload[0], payload[1]]);
                        let r = String::from_utf8_lossy(&payload[2..]).into_owned();
                        (Some(c), r)
                    } else {
                        (None, String::new())
                    };
                    WsFrameKind::Close { code, reason }
                }
                _ => WsFrameKind::Binary,
            };

            out.push(WsParsedFrame {
                direction: self.direction,
                kind,
                timestamp_ms: now_ms,
                delta_ms,
                raw_len: len,
                truncated,
                payload,
            });
        }
        out
    }

    fn inflate_message(&mut self, compressed: &[u8]) -> Option<Vec<u8>> {
        let inflater = self.inflater.as_mut()?;
        let mut input = Vec::with_capacity(compressed.len() + 4);
        input.extend_from_slice(compressed);
        input.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]);
        let mut out = vec![0u8; (compressed.len() * 4).clamp(1024, MAX_WS_FRAME_CAPTURE_BYTES)];
        let before = inflater.total_out();
        let res = inflater.decompress(&input, &mut out, FlushDecompress::Sync);
        if res.is_err() {
            return None;
        }
        let written = (inflater.total_out() - before) as usize;
        out.truncate(written.min(MAX_WS_FRAME_CAPTURE_BYTES));
        let _ = std::io::empty().read(&mut []);
        Some(out)
    }
}

/// Complete RFC 6455 frame emitted by [`WsWireTap`].
#[derive(Debug, Clone)]
pub struct WsParsedFrame {
    pub direction: Direction,
    pub kind: WsFrameKind,
    pub timestamp_ms: u64,
    pub delta_ms: u64,
    pub raw_len: usize,
    pub truncated: bool,
    pub payload: Vec<u8>,
}

impl WsParsedFrame {
    pub fn kind_label(&self) -> &'static str {
        match self.kind {
            WsFrameKind::Text => "text",
            WsFrameKind::Binary => "binary",
            WsFrameKind::Continuation => "continuation",
            WsFrameKind::Ping => "ping",
            WsFrameKind::Pong => "pong",
            WsFrameKind::Close { .. } => "close",
        }
    }

    pub fn preview_text(&self) -> String {
        let slice = &self.payload[..self.payload.len().min(MAX_WS_PREVIEW_BYTES)];
        match &self.kind {
            WsFrameKind::Text | WsFrameKind::Continuation | WsFrameKind::Ping | WsFrameKind::Pong => {
                String::from_utf8_lossy(slice).into_owned()
            }
            WsFrameKind::Close { code, reason } => {
                if let Some(c) = code {
                    format!("close({c}): {reason}")
                } else {
                    "close".to_string()
                }
            }
            WsFrameKind::Binary => {
                if let Ok(s) = std::str::from_utf8(slice)
                    && !s.is_empty()
                    && s.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
                {
                    return s.to_string();
                }
                let mut hex = String::with_capacity(slice.len().min(128) * 2);
                for b in &slice[..slice.len().min(128)] {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{b:02x}");
                }
                hex
            }
        }
    }
}
