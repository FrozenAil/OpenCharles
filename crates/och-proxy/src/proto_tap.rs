use std::sync::Arc;

use och_core::{Direction, FlowId, HeaderPair, is_grpc_or_connect_content_type};
use och_proto::{
    GrpcFrameDecoder, ProtoService, StreamFrameStore, parse_grpc_path,
};

use crate::body::BodySideTap;

/// Passive zero-blocking side tap decoding gRPC / ConnectRPC frames into [`StreamFrameStore`].
pub struct ProtoBodyTap {
    flow_id: FlowId,
    direction: Direction,
    authority: String,
    path: String,
    is_response: bool,
    is_connect: bool,
    splitter: GrpcFrameDecoder,
    proto: Arc<ProtoService>,
    frames: Arc<StreamFrameStore>,
    last_ts_ms: Option<u64>,
}

impl ProtoBodyTap {
    #[allow(clippy::too_many_arguments)]
    pub fn maybe_create(
        proto: Option<&Arc<ProtoService>>,
        frames: Option<&Arc<StreamFrameStore>>,
        flow_id: FlowId,
        direction: Direction,
        host: &str,
        port: u16,
        path: &str,
        content_type: Option<&str>,
        headers: &[HeaderPair],
        is_response: bool,
    ) -> Option<Box<dyn BodySideTap>> {
        let proto = proto?;
        let frames = frames?;
        if !is_grpc_or_connect_content_type(content_type) {
            return None;
        }
        let authority = format!("{host}:{port}");
        let ct_b = content_type.unwrap_or("").trim().as_bytes();
        let is_connect = ct_b.len() >= 20 && ct_b[..20].eq_ignore_ascii_case(b"application/connect+");
        let enc_header = if is_connect {
            "connect-content-encoding"
        } else {
            "grpc-encoding"
        };
        let encoding = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(enc_header))
            .map(|h| h.value.as_str());

        if parse_grpc_path(path).is_some() {
            proto.prefetch_reflection(authority.clone(), path.to_string());
        }

        Some(Box::new(Self {
            flow_id,
            direction,
            authority,
            path: path.to_string(),
            is_response,
            is_connect,
            splitter: GrpcFrameDecoder::new(encoding),
            proto: Arc::clone(proto),
            frames: Arc::clone(frames),
            last_ts_ms: None,
        }))
    }
}

impl BodySideTap for ProtoBodyTap {
    fn on_chunk(&mut self, chunk: &[u8], now_ms: u64) {
        let Ok(parsed_frames) = self.splitter.push(chunk) else {
            return;
        };
        for frame in parsed_frames {
            let delta_ms = self
                .last_ts_ms
                .map(|p| now_ms.saturating_sub(p))
                .unwrap_or(0);
            self.last_ts_ms = Some(now_ms);
            let (kind, preview) = if self.is_connect && frame.is_end_stream() {
                (
                    "connect_end_stream".to_string(),
                    String::from_utf8_lossy(&frame.payload).into_owned(),
                )
            } else {
                let decoded = self.proto.decode_rpc_message(
                    Some(&self.authority),
                    &self.path,
                    self.is_response,
                    &frame.payload,
                );
                let kind = if self.is_connect {
                    format!("connect:{}", decoded.decode_tier)
                } else {
                    format!("grpc:{}", decoded.decode_tier)
                };
                let preview = serde_json::to_string(&decoded.value).unwrap_or_default();
                (kind, preview)
            };
            self.frames.append_proto_frame(
                self.flow_id,
                self.direction,
                kind,
                now_ms,
                delta_ms,
                &frame.payload,
                preview,
            );
        }
    }

    fn on_finish(self: Box<Self>, _end_ms: u64) {}

    fn on_error(self: Box<Self>, _end_ms: u64) {}
}

/// Multiplexes two [`BodySideTap`] implementations (e.g. `AiResponseTap` + `ProtoBodyTap`).
pub struct ChainedSideTap {
    a: Box<dyn BodySideTap>,
    b: Box<dyn BodySideTap>,
}

impl ChainedSideTap {
    pub fn combine(
        first: Option<Box<dyn BodySideTap>>,
        second: Option<Box<dyn BodySideTap>>,
    ) -> Option<Box<dyn BodySideTap>> {
        match (first, second) {
            (Some(a), Some(b)) => Some(Box::new(Self { a, b })),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
}

impl BodySideTap for ChainedSideTap {
    fn on_chunk(&mut self, chunk: &[u8], now_ms: u64) {
        self.a.on_chunk(chunk, now_ms);
        self.b.on_chunk(chunk, now_ms);
    }

    fn on_trailers(&mut self, trailers: &http::HeaderMap, now_ms: u64) {
        self.a.on_trailers(trailers, now_ms);
        self.b.on_trailers(trailers, now_ms);
    }

    fn on_finish(self: Box<Self>, end_ms: u64) {
        self.a.on_finish(end_ms);
        self.b.on_finish(end_ms);
    }

    fn on_error(self: Box<Self>, end_ms: u64) {
        self.a.on_error(end_ms);
        self.b.on_error(end_ms);
    }
}
