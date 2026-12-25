use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::grpc::{GrpcFrameDecoder, LengthPrefixedFrame};
use och_core::OchError;

/// Identifies the ConnectRPC framing mode from a `Content-Type` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectMode {
    UnaryProto,
    UnaryJson,
    StreamingProto,
    StreamingJson,
}

/// Detects ConnectRPC mode from the `Content-Type` header.
pub fn detect_connect_mode(content_type: Option<&str>) -> Option<ConnectMode> {
    let ct = content_type?.split(';').next()?.trim().to_ascii_lowercase();
    match ct.as_str() {
        "application/proto" => Some(ConnectMode::UnaryProto),
        "application/json" => Some(ConnectMode::UnaryJson),
        "application/connect+proto" => Some(ConnectMode::StreamingProto),
        "application/connect+json" => Some(ConnectMode::StreamingJson),
        _ => None,
    }
}

/// Parsed ConnectRPC EndStreamResponse (`flags & 0x02 != 0`) envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectEndStream {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ConnectError>,
    #[serde(default)]
    pub metadata: HashMap<String, Vec<String>>,
}

/// ConnectRPC structured error inside EndStreamResponse.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectError {
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub details: Vec<Value>,
}

/// Decoded ConnectRPC stream result splitting message frames from the terminal EndStream envelope.
#[derive(Debug, Clone)]
pub struct ConnectStreamDecoded {
    pub frames: Vec<LengthPrefixedFrame>,
    pub end_stream: Option<ConnectEndStream>,
}

/// Parses a ConnectRPC enveloped stream (`application/connect+proto` / `application/connect+json`).
pub fn decode_connect_stream(
    body: &[u8],
    connect_content_encoding: Option<&str>,
) -> Result<ConnectStreamDecoded, OchError> {
    let mut decoder = GrpcFrameDecoder::new(connect_content_encoding);
    let raw_frames = decoder.push(body)?;
    let mut frames = Vec::with_capacity(raw_frames.len());
    let mut end_stream = None;

    for frame in raw_frames {
        if frame.is_end_stream() {
            let parsed: ConnectEndStream = serde_json::from_slice(&frame.payload).map_err(|e| {
                OchError::protocol(format!("invalid ConnectRPC EndStreamResponse JSON: {e}"))
            })?;
            end_stream = Some(parsed);
        } else {
            frames.push(frame);
        }
    }

    Ok(ConnectStreamDecoded { frames, end_stream })
}
