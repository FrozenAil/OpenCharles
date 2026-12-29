pub mod body_inspector;
pub mod connect;
pub mod frame_store;
pub mod grpc;
pub mod proto_registry;
pub mod protobuf_wire;
pub mod reflection;
pub mod websocket;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use och_core::OchError;
use prost_reflect::{DescriptorPool, DynamicMessage, MessageDescriptor, SerializeOptions};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use body_inspector::{
    FormField, FormUrlEncodedPayload, GraphQlOperation, GraphQlPayload, MAX_MSGPACK_DEPTH,
    MAX_MSGPACK_ELEMENTS, MAX_MSGPACK_INPUT_BYTES, MAX_MULTIPART_PARTS, MAX_PART_PREVIEW_BYTES,
    MessagePackPayload, MultipartFormPayload, MultipartPartInfo, StructuredBodyInspection,
    StructuredBodyKind, extract_multipart_boundary, inspect_body_bytes, is_msgpack_content_type,
    parse_form_urlencoded, parse_graphql_payload, parse_msgpack_payload, parse_multipart_form_data,
};

pub use connect::{
    ConnectEndStream, ConnectError, ConnectMode, ConnectStreamDecoded, decode_connect_stream,
    detect_connect_mode,
};
pub use frame_store::{MAX_HOT_FRAMES_PER_FLOW, StreamFrameStore, StreamSummary};
pub use grpc::{
    DecodedStatusDetail, GoogleProtobufAny, GoogleRpcStatus, GrpcFrameDecoder, GrpcStatusSummary,
    LengthPrefixedFrame, MAX_GRPC_FRAME_DECODE_BYTES, decompress_grpc_payload, encode_grpc_frame,
    extract_grpc_status_summary, grpc_code_name, parse_grpc_path, status_summary_to_json,
};
pub use proto_registry::{ProtoRegistry, ProtoWorkspaceConfig};
pub use protobuf_wire::decode_wire_heuristic;
pub use reflection::{
    ErrorResponse, FileDescriptorResponse, REFLECTION_NEGATIVE_TTL, REFLECTION_POSITIVE_TTL,
    REFLECTION_V1_PATH, REFLECTION_V1ALPHA_PATH, ReflectionCache, ReflectionRpcReply,
    ReflectionTransport, ServerReflectionRequest, ServerReflectionResponse,
};
pub use websocket::{
    MAX_WS_FRAME_CAPTURE_BYTES, MAX_WS_PREVIEW_BYTES, StreamFrameRecord, WsFrameKind,
    WsParsedFrame, WsWireTap,
};

/// Result of the 3-tier Protobuf decoding pipeline (`protox` -> `reflection` -> `wire_heuristic`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedProtoMessage {
    pub decode_tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_type: Option<String>,
    pub value: Value,
}

/// Facade coordinating local `.proto` (`protox`), Server Reflection cache, and wire fallback.
pub struct ProtoService {
    registry: Arc<ProtoRegistry>,
    reflection: Arc<ReflectionCache>,
}

impl Default for ProtoService {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ProtoService {
    pub fn new(data_dir: Option<&Path>) -> Self {
        Self {
            registry: Arc::new(ProtoRegistry::new(data_dir)),
            reflection: Arc::new(ReflectionCache::new()),
        }
    }

    pub fn registry(&self) -> &Arc<ProtoRegistry> {
        &self.registry
    }

    pub fn reflection(&self) -> &Arc<ReflectionCache> {
        &self.reflection
    }

    pub fn set_reflection_transport(&self, transport: Arc<dyn ReflectionTransport>) {
        self.reflection.set_transport(transport);
    }

    pub fn set_workspace(&self, roots: Vec<PathBuf>, files: Vec<PathBuf>) -> Result<usize, OchError> {
        self.registry.set_workspace(roots, files)
    }

    pub fn reload(&self) -> Result<usize, OchError> {
        self.registry.reload()
    }

    /// Triggers an asynchronous best-effort Reflection lookup without blocking request forwarding.
    pub fn prefetch_reflection(&self, authority: String, path: String) {
        let Some((service, _)) = parse_grpc_path(&path) else {
            return;
        };
        let reflection = Arc::clone(&self.reflection);
        tokio::spawn(async move {
            let _ = reflection.resolve_symbol(&authority, &service).await;
        });
    }

    /// Decodes a gRPC/ConnectRPC message payload for `/{service}/{method}` using the 3-tier chain.
    pub fn decode_rpc_message(
        &self,
        authority: Option<&str>,
        path: &str,
        is_response: bool,
        payload: &[u8],
    ) -> DecodedProtoMessage {
        if let Some((service_name, method_name)) = parse_grpc_path(path) {
            // Tier 1: Local protox DescriptorPool
            let local_pool = self.registry.snapshot();
            if let Some(decoded) =
                try_decode_method(&local_pool, &service_name, &method_name, is_response, payload)
            {
                return DecodedProtoMessage {
                    decode_tier: "protox".to_string(),
                    message_type: Some(decoded.0),
                    value: decoded.1,
                };
            }

            // Tier 2: Cached Server Reflection DescriptorPool
            if let Some(auth) = authority
                && let Some(refl_pool) = self.reflection.get_cached_pool(auth, &service_name)
                && let Some(decoded) =
                    try_decode_method(&refl_pool, &service_name, &method_name, is_response, payload)
            {
                return DecodedProtoMessage {
                    decode_tier: "reflection".to_string(),
                    message_type: Some(decoded.0),
                    value: decoded.1,
                };
            }
        }

        // Tier 3: Schema-less heuristic wire decode
        DecodedProtoMessage {
            decode_tier: "wire_heuristic".to_string(),
            message_type: None,
            value: decode_wire_heuristic(payload),
        }
    }

    /// Decodes a typed protobuf message (e.g. `google.protobuf.Any` inside `google.rpc.Status`).
    pub fn decode_message_by_name(
        &self,
        authority: Option<&str>,
        full_name: &str,
        payload: &[u8],
    ) -> DecodedProtoMessage {
        let name = full_name.trim_start_matches('.');
        let local_pool = self.registry.snapshot();
        if let Some(desc) = local_pool.get_message_by_name(name)
            && let Some(val) = decode_dynamic(&desc, payload)
        {
            return DecodedProtoMessage {
                decode_tier: "protox".to_string(),
                message_type: Some(desc.full_name().to_string()),
                value: val,
            };
        }
        if let Some(auth) = authority
            && let Some(refl_pool) = self.reflection.get_cached_pool(auth, name)
            && let Some(desc) = refl_pool.get_message_by_name(name)
            && let Some(val) = decode_dynamic(&desc, payload)
        {
            return DecodedProtoMessage {
                decode_tier: "reflection".to_string(),
                message_type: Some(desc.full_name().to_string()),
                value: val,
            };
        }
        DecodedProtoMessage {
            decode_tier: "wire_heuristic".to_string(),
            message_type: Some(name.to_string()),
            value: decode_wire_heuristic(payload),
        }
    }
}

fn try_decode_method(
    pool: &DescriptorPool,
    service_name: &str,
    method_name: &str,
    is_response: bool,
    payload: &[u8],
) -> Option<(String, Value)> {
    let svc = pool.get_service_by_name(service_name)?;
    let method = svc.methods().find(|m| m.name() == method_name)?;
    let desc = if is_response {
        method.output()
    } else {
        method.input()
    };
    let val = decode_dynamic(&desc, payload)?;
    Some((desc.full_name().to_string(), val))
}

fn decode_dynamic(desc: &MessageDescriptor, payload: &[u8]) -> Option<Value> {
    let msg = DynamicMessage::decode(desc.clone(), payload).ok()?;
    let opts = SerializeOptions::new().stringify_64_bit_integers(false);
    let mut ser = serde_json::value::Serializer;
    let _ = &mut ser;
    serde_json::to_value(msg.serialize_with_options(ser, &opts).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use prost::Message;

    fn write_sample_proto(dir: &Path) -> PathBuf {
        let p = dir.join("greeter.proto");
        std::fs::write(
            &p,
            r#"syntax = "proto3";
package demo.v1;
message HelloRequest {
  string name = 1;
  int32 count = 2;
}
message HelloReply {
  string greeting = 1;
}
service Greeter {
  rpc SayHello (HelloRequest) returns (HelloReply);
}
"#,
        )
        .unwrap();
        p
    }

    #[test]
    fn protox_compiles_and_decodes_gzip_grpc_frame() {
        let dir = tempfile::tempdir().unwrap();
        let proto_path = write_sample_proto(dir.path());
        let svc = ProtoService::new(Some(dir.path()));
        let count = svc
            .set_workspace(vec![dir.path().to_path_buf()], vec![proto_path])
            .unwrap();
        assert_eq!(count, 1);

        // Encode HelloRequest { name: "world", count: 7 }
        let msg_bytes = vec![0x0a, 0x05, b'w', b'o', b'r', b'l', b'd', 0x10, 0x07];
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&msg_bytes).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let wire = encode_grpc_frame(&gz_bytes, 1);

        let mut splitter = GrpcFrameDecoder::new(Some("gzip"));
        let frames = splitter.push(&wire[..3]).unwrap();
        assert!(frames.is_empty());
        let frames = splitter.push(&wire[3..]).unwrap();
        assert_eq!(frames.len(), 1);
        assert!(frames[0].compressed);

        let decoded =
            svc.decode_rpc_message(Some("api.local"), "/demo.v1.Greeter/SayHello", false, &frames[0].payload);
        assert_eq!(decoded.decode_tier, "protox");
        assert_eq!(decoded.message_type.as_deref(), Some("demo.v1.HelloRequest"));
        assert_eq!(decoded.value["name"], "world");
        assert_eq!(decoded.value["count"], 7);
    }

    #[test]
    fn grpc_zip_bomb_exceeding_16mib_is_rejected() {
        let bomb = vec![0u8; MAX_GRPC_FRAME_DECODE_BYTES + 1024];
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&bomb).unwrap();
        let compressed = gz.finish().unwrap();
        let err = decompress_grpc_payload(&compressed, "gzip", MAX_GRPC_FRAME_DECODE_BYTES)
            .expect_err("zip bomb must fail cap");
        assert!(err.to_string().contains("exceeds"));
    }

    struct MockReflection {
        v1_calls: AtomicUsize,
        v1alpha_calls: AtomicUsize,
        fail_all: bool,
        fdp_bytes: Vec<u8>,
    }

    #[async_trait]
    impl ReflectionTransport for MockReflection {
        async fn call_reflection(
            &self,
            _authority: &str,
            reflection_path: &str,
            _requests: Vec<ServerReflectionRequest>,
            _timeout: Duration,
        ) -> Result<ReflectionRpcReply, OchError> {
            if reflection_path == REFLECTION_V1_PATH {
                self.v1_calls.fetch_add(1, Ordering::Relaxed);
                return Ok(ReflectionRpcReply {
                    grpc_status: 12, // UNIMPLEMENTED
                    responses: Vec::new(),
                });
            }
            self.v1alpha_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_all {
                return Ok(ReflectionRpcReply {
                    grpc_status: 12,
                    responses: Vec::new(),
                });
            }
            Ok(ReflectionRpcReply {
                grpc_status: 0,
                responses: vec![ServerReflectionResponse {
                    valid_host: "svc.local".to_string(),
                    file_descriptor_response: Some(FileDescriptorResponse {
                        file_descriptor_proto: vec![self.fdp_bytes.clone()],
                    }),
                    error_response: None,
                }],
            })
        }
    }

    #[tokio::test]
    async fn reflection_falls_back_v1_to_v1alpha_and_caches_positive_and_negative() {
        let dir = tempfile::tempdir().unwrap();
        let proto_path = write_sample_proto(dir.path());
        let mut compiler = protox::Compiler::new([dir.path()]).unwrap();
        compiler.open_files([&proto_path]).unwrap();
        let fds = compiler.file_descriptor_set();
        let fdp_bytes = fds.file[0].encode_to_vec();

        let mock = Arc::new(MockReflection {
            v1_calls: AtomicUsize::new(0),
            v1alpha_calls: AtomicUsize::new(0),
            fail_all: false,
            fdp_bytes,
        });
        let svc = ProtoService::new(None);
        svc.set_reflection_transport(mock.clone());

        let pool = svc
            .reflection()
            .resolve_symbol("svc.local:443", "demo.v1.Greeter")
            .await
            .expect("v1alpha fallback should succeed");
        assert!(pool.get_service_by_name("demo.v1.Greeter").is_some());
        assert_eq!(mock.v1_calls.load(Ordering::Relaxed), 1);
        assert_eq!(mock.v1alpha_calls.load(Ordering::Relaxed), 1);

        // Positive cache hit must NOT re-probe upstream.
        let _ = svc
            .reflection()
            .resolve_symbol("svc.local:443", "demo.v1.Greeter")
            .await;
        assert_eq!(mock.v1_calls.load(Ordering::Relaxed), 1);

        // Negative backoff must NOT re-probe upstream within 60s.
        let neg_mock = Arc::new(MockReflection {
            v1_calls: AtomicUsize::new(0),
            v1alpha_calls: AtomicUsize::new(0),
            fail_all: true,
            fdp_bytes: Vec::new(),
        });
        let neg_cache = ReflectionCache::new();
        neg_cache.set_transport(neg_mock.clone());
        assert!(neg_cache.resolve_symbol("down.local", "foo.Bar").await.is_none());
        assert!(neg_cache.resolve_symbol("down.local", "foo.Bar").await.is_none());
        assert_eq!(neg_mock.v1_calls.load(Ordering::Relaxed), 1);
        assert_eq!(neg_mock.v1alpha_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn wire_heuristic_connect_end_stream_and_google_rpc_status_unpack() {
        // Wire fallback decodes unknown proto bytes without schema.
        let raw = vec![0x0a, 0x05, b'h', b'e', b'l', b'l', b'o', 0x10, 0x2a];
        let h = decode_wire_heuristic(&raw);
        assert_eq!(h["field_1"], "hello");
        assert_eq!(h["field_2"]["uint64"], 42);

        // ConnectRPC EndStreamResponse frame (flags = 0x02).
        let end_json = br#"{"error":{"code":"invalid_argument","message":"bad id"},"metadata":{"x-req":["1"]}}"#;
        let stream = encode_grpc_frame(end_json, 0x02);
        let decoded = decode_connect_stream(&stream, None).unwrap();
        assert!(decoded.frames.is_empty());
        assert_eq!(
            decoded.end_stream.unwrap().error.unwrap().code,
            "invalid_argument"
        );

        // google.rpc.Status inside Trailers-Only headers.
        let status = GoogleRpcStatus {
            code: 3,
            message: "bad field".to_string(),
            details: vec![GoogleProtobufAny {
                type_url: "type.googleapis.com/custom.Detail".to_string(),
                value: raw,
            }],
        };
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(status.encode_to_vec());
        let headers = vec![
            och_core::HeaderPair::new("grpc-status", "3"),
            och_core::HeaderPair::new("grpc-message", "invalid%20request"),
            och_core::HeaderPair::new("grpc-status-details-bin", b64),
        ];
        let summary = extract_grpc_status_summary(&headers, &[], None, None).unwrap();
        assert_eq!(summary.code, 3);
        assert_eq!(summary.code_name, "INVALID_ARGUMENT");
        assert!(summary.trailers_only);
        assert_eq!(summary.message.as_deref(), Some("invalid request"));
        assert_eq!(summary.details[0].value["field_1"], "hello");
    }

    #[test]
    fn stream_frame_store_caps_hot_buffer_at_1000_and_reads_ochf_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let store = StreamFrameStore::open(dir.path()).unwrap();
        let fid = och_core::FlowId(77);

        for i in 0..1_200u64 {
            let payload = format!("msg-{i}").into_bytes();
            let parsed = WsParsedFrame {
                direction: och_core::Direction::ServerToClient,
                kind: WsFrameKind::Text,
                timestamp_ms: 1_700_000_000_000 + i * 5,
                delta_ms: 5,
                raw_len: payload.len(),
                truncated: false,
                payload,
            };
            store.append_ws_frame(fid, parsed);
        }

        let summary = store.summary(fid).unwrap();
        assert_eq!(summary.total_frames, 1_200);
        assert_eq!(summary.hot_frames, 1_000);
        assert_eq!(summary.evicted_to_disk, 200);

        let (total, cold_page) = store.read_frames(fid, 0, 50).unwrap();
        assert_eq!(total, 1_200);
        assert_eq!(cold_page.len(), 50);
        assert_eq!(cold_page[0].preview, "msg-0");
        assert_eq!(cold_page[49].preview, "msg-49");

        let (_, hot_page) = store.read_frames(fid, 1_190, 20).unwrap();
        assert_eq!(hot_page.len(), 10);
        assert_eq!(hot_page[0].preview, "msg-1190");
        assert_eq!(hot_page[9].preview, "msg-1199");
    }
}
