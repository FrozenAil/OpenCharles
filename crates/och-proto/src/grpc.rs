use std::io::Read;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD as B64_NO_PAD};
use bytes::{BufMut, Bytes, BytesMut};
use flate2::read::GzDecoder;
use och_core::{HeaderPair, OchError};
use prost::Message;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ProtoService;

/// Hard decompression cap per gRPC or ConnectRPC frame (`16 MiB`) preventing zip bombs.
pub const MAX_GRPC_FRAME_DECODE_BYTES: usize = 16 * 1024 * 1024;

/// A single length-prefixed gRPC or ConnectRPC message frame after decompression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LengthPrefixedFrame {
    /// Raw flags byte (`0` uncompressed, `1` compressed; ConnectRPC adds `0x02` EndStream).
    pub flags: u8,
    pub compressed: bool,
    pub payload: Bytes,
}

impl LengthPrefixedFrame {
    pub fn is_end_stream(&self) -> bool {
        (self.flags & 0x02) != 0
    }
}

/// Incremental splitter for 5-byte length-prefixed gRPC and ConnectRPC streams.
#[derive(Debug, Default)]
pub struct GrpcFrameDecoder {
    buf: BytesMut,
    encoding: String,
    max_frame_bytes: usize,
}

impl GrpcFrameDecoder {
    pub fn new(grpc_encoding: Option<&str>) -> Self {
        Self {
            buf: BytesMut::new(),
            encoding: grpc_encoding
                .unwrap_or("identity")
                .trim()
                .to_ascii_lowercase(),
            max_frame_bytes: MAX_GRPC_FRAME_DECODE_BYTES,
        }
    }

    pub fn with_max_frame_bytes(mut self, max_bytes: usize) -> Self {
        self.max_frame_bytes = max_bytes.max(1);
        self
    }

    /// Feeds raw HTTP body bytes and extracts all complete decompressed frames.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<LengthPrefixedFrame>, OchError> {
        self.buf.put_slice(chunk);
        let mut out = Vec::new();
        while self.buf.len() >= 5 {
            let flags = self.buf[0];
            let msg_len =
                u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
            if msg_len > self.max_frame_bytes {
                return Err(OchError::protocol(format!(
                    "gRPC frame declared length {msg_len} exceeds {} byte cap",
                    self.max_frame_bytes
                )));
            }
            if self.buf.len() < 5 + msg_len {
                break;
            }
            let _ = self.buf.split_to(5);
            let raw = self.buf.split_to(msg_len).freeze();
            let compressed = (flags & 0x01) != 0;
            let payload = if compressed {
                decompress_grpc_payload(&raw, &self.encoding, self.max_frame_bytes)?
            } else {
                raw
            };
            out.push(LengthPrefixedFrame {
                flags,
                compressed,
                payload,
            });
        }
        Ok(out)
    }

    pub fn pending_bytes(&self) -> usize {
        self.buf.len()
    }
}

/// Encodes a single 5-byte length-prefixed gRPC frame (for tests and reflection calls).
pub fn encode_grpc_frame(payload: &[u8], flags: u8) -> Bytes {
    let mut buf = BytesMut::with_capacity(5 + payload.len());
    buf.put_u8(flags);
    buf.put_u32(payload.len() as u32);
    buf.put_slice(payload);
    buf.freeze()
}

/// Decompresses a gRPC/ConnectRPC payload (`identity`, `gzip`, `zstd`) with a strict cap.
pub fn decompress_grpc_payload(
    raw: &[u8],
    encoding: &str,
    max_bytes: usize,
) -> Result<Bytes, OchError> {
    match encoding.trim().to_ascii_lowercase().as_str() {
        "" | "identity" => {
            if raw.len() > max_bytes {
                return Err(OchError::protocol("gRPC identity frame exceeds size cap"));
            }
            Ok(Bytes::copy_from_slice(raw))
        }
        "gzip" => {
            let decoder = GzDecoder::new(raw);
            read_bounded(decoder, max_bytes, "gzip")
        }
        "zstd" => {
            let decoder = zstd::stream::read::Decoder::new(raw)
                .map_err(|e| OchError::protocol(format!("zstd gRPC init failed: {e}")))?;
            read_bounded(decoder, max_bytes, "zstd")
        }
        other => Err(OchError::protocol(format!(
            "unsupported gRPC compression encoding '{other}'"
        ))),
    }
}

fn read_bounded(reader: impl Read, max_bytes: usize, label: &str) -> Result<Bytes, OchError> {
    let cap = (max_bytes as u64).saturating_add(1);
    let mut out = Vec::new();
    let read = reader
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| OchError::protocol(format!("{label} gRPC decompression failed: {e}")))?;
    if read > max_bytes {
        return Err(OchError::protocol(format!(
            "{label} gRPC decompressed frame exceeds {max_bytes} byte cap"
        )));
    }
    Ok(Bytes::from(out))
}

/// Parses a gRPC HTTP path (`/{package.Service}/{Method}`) into `(service_full_name, method_name)`.
pub fn parse_grpc_path(path: &str) -> Option<(String, String)> {
    let base = path.split('?').next().unwrap_or(path);
    let trimmed = base.strip_prefix('/')?;
    let (service, method) = trimmed.split_once('/')?;
    if service.is_empty() || method.is_empty() || method.contains('/') {
        return None;
    }
    Some((service.to_string(), method.to_string()))
}

/// Decoded `google.protobuf.Any` entry inside `google.rpc.Status.details`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedStatusDetail {
    pub type_url: String,
    pub decode_tier: String,
    pub value: Value,
}

/// Parsed gRPC status metadata from HTTP/2 Trailers or Trailers-Only headers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrpcStatusSummary {
    pub code: i32,
    pub code_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub trailers_only: bool,
    #[serde(default)]
    pub details: Vec<DecodedStatusDetail>,
}

/// Canonical `google.rpc.Status` wire representation (`code = 1`, `message = 2`, `details = 3`).
#[derive(Clone, PartialEq, Message)]
pub struct GoogleRpcStatus {
    #[prost(int32, tag = "1")]
    pub code: i32,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(message, repeated, tag = "3")]
    pub details: Vec<GoogleProtobufAny>,
}

/// Canonical `google.protobuf.Any` wire representation (`type_url = 1`, `value = 2`).
#[derive(Clone, PartialEq, Message)]
pub struct GoogleProtobufAny {
    #[prost(string, tag = "1")]
    pub type_url: String,
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// Extracts `grpc-status`, percent-decoded `grpc-message`, and decoded `grpc-status-details-bin`
/// from response trailers or Trailers-Only initial response headers.
pub fn extract_grpc_status_summary(
    response_headers: &[HeaderPair],
    response_trailers: &[HeaderPair],
    authority: Option<&str>,
    proto_service: Option<&ProtoService>,
) -> Option<GrpcStatusSummary> {
    let from_trailers = find_header_ci(response_trailers, "grpc-status").is_some();
    let source = if from_trailers {
        response_trailers
    } else if find_header_ci(response_headers, "grpc-status").is_some() {
        response_headers
    } else {
        return None;
    };

    let code = find_header_ci(source, "grpc-status")?
        .trim()
        .parse::<i32>()
        .ok()?;
    let message = find_header_ci(source, "grpc-message")
        .or_else(|| find_header_ci(response_headers, "grpc-message"))
        .map(percent_decode);

    let details_b64 = find_header_ci(source, "grpc-status-details-bin")
        .or_else(|| find_header_ci(response_headers, "grpc-status-details-bin"));
    let mut details = Vec::new();
    if let Some(raw_b64) = details_b64
        && let Ok(bin) = decode_b64_flexible(raw_b64.trim())
        && let Ok(status_msg) = GoogleRpcStatus::decode(bin.as_slice())
    {
        for any in status_msg.details {
            let type_name = any
                .type_url
                .rsplit('/')
                .next()
                .unwrap_or(&any.type_url);
            let (decode_tier, value) = if let Some(svc) = proto_service {
                let d = svc.decode_message_by_name(authority, type_name, &any.value);
                (d.decode_tier, d.value)
            } else {
                ("wire_heuristic".to_string(), crate::protobuf_wire::decode_wire_heuristic(&any.value))
            };
            details.push(DecodedStatusDetail {
                type_url: any.type_url,
                decode_tier,
                value,
            });
        }
    }

    Some(GrpcStatusSummary {
        code,
        code_name: grpc_code_name(code).to_string(),
        message,
        trailers_only: !from_trailers,
        details,
    })
}

/// Formats a `GrpcStatusSummary` fallback JSON when details couldn't be unpacked.
pub fn grpc_code_name(code: i32) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "UNKNOWN_CODE",
    }
}

/// Converts decoded gRPC/ConnectRPC JSON summary to a `serde_json::Value`.
pub fn status_summary_to_json(summary: &GrpcStatusSummary) -> Value {
    json!({
        "code": summary.code,
        "code_name": summary.code_name,
        "message": summary.message,
        "trailers_only": summary.trailers_only,
        "details": summary.details,
    })
}

fn find_header_ci<'a>(headers: &'a [HeaderPair], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn decode_b64_flexible(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    B64_STD.decode(s).or_else(|_| B64_NO_PAD.decode(s))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
