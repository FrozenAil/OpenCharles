pub mod error;
pub mod flow;
pub mod viewport;

pub use error::OchError;
pub use flow::{
    BlobHandle, BodyPart, Direction, FlowDetail, FlowId, FlowIdGenerator, FlowLifecycleEvent,
    FlowMeta, FlowState, FlowSummary, HeaderPair, InterceptDecision, OCHV_STATE_PAUSED,
    ProcessInfo, ROW_FLAG_HAS_RULE_HIT, ROW_FLAG_IS_AI, ROW_FLAG_IS_GRPC, ROW_FLAG_IS_THROTTLED,
    ROW_FLAG_IS_WEBSOCKET, ROW_FLAG_MITM, ROW_FLAG_PINNED_BYPASS, TimingMetrics, TlsMetadata,
    is_grpc_or_connect_content_type, now_epoch_ms,
};
pub use viewport::{
    HostTreeNode, SortField, SortOrder, ViewportQuery, ViewportSnapshot, is_ai_endpoint_hint,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_id_generator_is_monotonic() {
        let id_gen = FlowIdGenerator::new();
        let a = id_gen.next_id();
        let b = id_gen.next_id();
        let c = id_gen.next_id();
        assert_eq!(a.as_u64(), 1);
        assert_eq!(b.as_u64(), 2);
        assert_eq!(c.as_u64(), 3);
        assert!(a < b && b < c);
        assert_eq!(format!("{b}"), "2");
    }

    #[test]
    fn flow_summary_and_viewport_roundtrip_json() {
        let meta = FlowMeta {
            id: FlowId(42),
            scheme: "https".to_string(),
            method: "POST".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            path: "/v1/chat/completions".to_string(),
            url: "https://api.example.com/v1/chat/completions".to_string(),
            http_version: "HTTP/1.1".to_string(),
            client_addr: Some("127.0.0.1:54321".to_string()),
            process: Some(ProcessInfo {
                pid: 1234,
                name: "node".to_string(),
                executable: None,
            }),
            tls: Some(TlsMetadata {
                sni: Some("api.example.com".to_string()),
                alpn: vec!["h2".to_string()],
                tls_version: Some(0x0304),
                cipher_suites: vec![0x1301],
                ja3_raw: None,
                ja3_hash: None,
                mitm_applied: true,
                pinned_bypass: false,
            }),
            started_at_ms: 1_700_000_000_000,
        };
        let summary = FlowSummary::from_meta(&meta, FlowState::Pending);
        assert!(summary.mitm);
        let json = serde_json::to_string(&summary).expect("serialize summary");
        let decoded: FlowSummary = serde_json::from_str(&json).expect("deserialize summary");
        assert_eq!(decoded, summary);
    }
}
