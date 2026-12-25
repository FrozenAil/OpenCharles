use och_core::{Direction, FlowMeta};

/// Confidence score returned by a [`ProtocolDecoder`] during passive side-channel sniffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DetectionScore {
    None,
    Low,
    Medium,
    High,
}

/// Generic event emitted by an incremental protocol decoder (SSE, gRPC, LLM trace, etc.).
#[derive(Debug, Clone)]
pub struct DecodedEvent {
    pub kind: String,
    pub payload_json: String,
    pub timestamp_ms: u64,
}

/// Final protocol summary computed when a stream terminates.
#[derive(Debug, Clone)]
pub struct ProtocolSummary {
    pub protocol_id: &'static str,
    pub summary_json: String,
}

/// Incremental application-layer protocol decoder seam (Phase 1+ `och-proto` / `och-ai`).
pub trait ProtocolDecoder: Send + Sync {
    fn id(&self) -> &'static str;
    fn detect(&self, meta: &FlowMeta, initial_bytes: &[u8]) -> DetectionScore;
    fn create_session(&self, meta: &FlowMeta) -> Box<dyn StreamDecodeSession>;
}

/// Per-flow stateful decoder invoked strictly off the forwarding hot path.
pub trait StreamDecodeSession: Send {
    fn feed_chunk(&mut self, dir: Direction, chunk: &[u8], timestamp_ms: u64) -> Vec<DecodedEvent>;
    fn finish(&mut self, timestamp_ms: u64) -> Option<ProtocolSummary>;
}
