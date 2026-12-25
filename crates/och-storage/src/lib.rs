pub mod har;
pub mod l1_ring;
pub mod l2_sqlite;
pub mod l3_blob;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use och_core::{
    BlobHandle, BodyPart, FlowDetail, FlowId, FlowLifecycleEvent, FlowSummary, OchError,
    ViewportQuery, ViewportSnapshot,
};
use serde_json::Value;

pub use l1_ring::{DEFAULT_L1_CAPACITY, HotRingBuffer};
pub use l2_sqlite::SqliteIndex;
pub use l3_blob::{
    AsyncBlobDone, AsyncBlobRecorder, BlobStreamWriter, CasBlobStore, DEFAULT_MAX_BODY_BYTES,
    FinishedBlob, INLINE_BODY_THRESHOLD,
};

/// Storage seam consumed by `och-proxy` and `och-host`.
#[async_trait]
pub trait StorageSink: Send + Sync {
    async fn record_flow_event(&self, event: FlowLifecycleEvent) -> Result<(), OchError>;

    /// Non-blocking hot-path event enqueue (no boxed future or `tokio::spawn`).
    fn record_flow_event_fast(&self, event: FlowLifecycleEvent) -> Result<(), OchError> {
        let _ = event;
        Ok(())
    }

    async fn create_blob_writer(
        &self,
        flow_id: FlowId,
        part: BodyPart,
    ) -> Result<BlobStreamWriter, OchError>;

    /// Returns a hot-path recorder that keeps `0..=4 KiB` bodies in memory and spills larger
    /// bodies onto dedicated background OS threads.
    fn create_async_blob_recorder(
        &self,
        _flow_id: FlowId,
        _part: BodyPart,
    ) -> Option<AsyncBlobRecorder> {
        None
    }

    async fn query_viewport(&self, query: &ViewportQuery) -> Result<ViewportSnapshot, OchError>;
    async fn read_blob_slice(
        &self,
        handle: &BlobHandle,
        offset: u64,
        limit: usize,
    ) -> Result<Bytes, OchError>;
}

/// Configuration for the three-tier OpenCharles storage engine.
#[derive(Debug, Clone)]
pub struct StorageConfig {
    pub l1_capacity: usize,
    pub max_body_bytes: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            l1_capacity: DEFAULT_L1_CAPACITY,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// Unified three-tier storage engine:
/// - L1: Bounded in-memory ring buffer (`HotRingBuffer`)
/// - L2: SQLite WAL + FTS5 micro-batch index (`SqliteIndex`)
/// - L3: `blake3` content-addressed `zstd` level-1 blob store (`CasBlobStore`)
pub struct StorageEngine {
    l1: HotRingBuffer,
    l2: SqliteIndex,
    l3: CasBlobStore,
    recording: AtomicBool,
}

impl StorageEngine {
    pub fn open(base_dir: &Path, config: StorageConfig) -> Result<Self, OchError> {
        let l1 = HotRingBuffer::new(config.l1_capacity);
        let l2 = SqliteIndex::open(base_dir)?;
        let l3 = CasBlobStore::open(base_dir, config.max_body_bytes)?;
        Ok(Self {
            l1,
            l2,
            l3,
            recording: AtomicBool::new(true),
        })
    }

    pub fn is_recording(&self) -> bool {
        self.recording.load(Ordering::Acquire)
    }

    pub fn set_recording(&self, enabled: bool) -> bool {
        self.recording.store(enabled, Ordering::Release);
        enabled
    }

    pub fn l1(&self) -> &HotRingBuffer {
        &self.l1
    }

    pub fn l2(&self) -> &SqliteIndex {
        &self.l2
    }

    pub fn l3(&self) -> &CasBlobStore {
        &self.l3
    }

    pub fn revision(&self) -> u64 {
        self.l1.revision()
    }

    pub fn record_event_sync(&self, event: FlowLifecycleEvent) -> Result<(), OchError> {
        if !self.is_recording() {
            match &event {
                FlowLifecycleEvent::Started { .. } => return Ok(()),
                FlowLifecycleEvent::RequestBodyRecorded { id, .. }
                | FlowLifecycleEvent::ResponseHead { id, .. }
                | FlowLifecycleEvent::Completed { id, .. }
                | FlowLifecycleEvent::TunnelClosed { id, .. }
                | FlowLifecycleEvent::Failed { id, .. }
                | FlowLifecycleEvent::ResponseTrailersRecorded { id, .. }
                | FlowLifecycleEvent::BreakpointStateChanged { id, .. }
                | FlowLifecycleEvent::ProcessAttributed { id, .. }
                | FlowLifecycleEvent::MetadataAnnotated { id, .. } => {
                    if self.l1.get(*id).is_none() {
                        return Ok(());
                    }
                }
            }
        }
        self.l1.apply_event(&event);
        self.l2.enqueue(event)
    }

    pub fn query_viewport_sync(&self, query: &ViewportQuery) -> ViewportSnapshot {
        self.l1.query_viewport(query)
    }

    pub fn list_summaries(&self) -> Vec<FlowSummary> {
        self.l1.snapshot_all()
    }

    pub async fn get_flow_detail(&self, id: FlowId) -> Result<Option<FlowDetail>, OchError> {
        self.l2.get_flow_detail(id)
    }

    pub async fn search_fts(&self, query: &str, limit: usize) -> Result<Vec<FlowId>, OchError> {
        self.l2.search_fts(query, limit)
    }

    pub async fn flush(&self) -> Result<(), OchError> {
        self.l3.flush_async().await;
        self.l2.flush().await
    }

    pub async fn shutdown(&self) -> Result<(), OchError> {
        self.l3.flush_async().await;
        self.l2.shutdown().await
    }

    pub async fn export_har_1_2(&self, limit: usize) -> Result<Value, OchError> {
        self.l2.flush().await?;
        let details = self.l2.list_recent_details(limit)?;
        Ok(har::build_har_1_2(&details))
    }

    pub fn export_json_summaries(&self) -> Result<String, OchError> {
        let summaries = self.l1.snapshot_all();
        har::build_json_summaries(&summaries).map_err(|e| OchError::storage(e.to_string()))
    }
}

#[async_trait]
impl StorageSink for StorageEngine {
    async fn record_flow_event(&self, event: FlowLifecycleEvent) -> Result<(), OchError> {
        self.record_event_sync(event)
    }

    fn record_flow_event_fast(&self, event: FlowLifecycleEvent) -> Result<(), OchError> {
        self.record_event_sync(event)
    }

    async fn create_blob_writer(
        &self,
        flow_id: FlowId,
        part: BodyPart,
    ) -> Result<BlobStreamWriter, OchError> {
        self.l3.create_writer(flow_id, part)
    }

    fn create_async_blob_recorder(
        &self,
        flow_id: FlowId,
        part: BodyPart,
    ) -> Option<AsyncBlobRecorder> {
        if !self.is_recording() && self.l1.get(flow_id).is_none() {
            return None;
        }
        Some(self.l3.create_async_recorder(flow_id, part))
    }

    async fn query_viewport(&self, query: &ViewportQuery) -> Result<ViewportSnapshot, OchError> {
        Ok(self.l1.query_viewport(query))
    }

    async fn read_blob_slice(
        &self,
        handle: &BlobHandle,
        offset: u64,
        limit: usize,
    ) -> Result<Bytes, OchError> {
        self.l3.read_slice(handle, offset, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use och_core::{FlowMeta, HeaderPair, SortField, SortOrder, TimingMetrics};

    fn make_started(id: u64, host: &str, path: &str, method: &str) -> FlowLifecycleEvent {
        FlowLifecycleEvent::Started {
            meta: Box::new(FlowMeta {
                id: FlowId(id),
                scheme: "https".to_string(),
                method: method.to_string(),
                host: host.to_string(),
                port: 443,
                path: path.to_string(),
                url: format!("https://{host}{path}"),
                http_version: "HTTP/1.1".to_string(),
                client_addr: None,
                process: None,
                tls: None,
                started_at_ms: 1_700_000_000_000 + id,
            }),
            request_headers: vec![HeaderPair::new("Host", host)],
            is_tunnel: false,
        }
    }

    #[test]
    fn l1_ring_evicts_oldest_and_aggregates_focus_hosts() {
        let ring = HotRingBuffer::new(3);
        ring.apply_event(&make_started(1, "old.example", "/a", "GET"));
        ring.apply_event(&make_started(2, "api.core", "/v1/orders", "POST"));
        ring.apply_event(&make_started(3, "noise.cdn", "/app.js", "GET"));
        ring.apply_event(&make_started(4, "api.core", "/v1/users", "GET"));

        assert_eq!(ring.len(), 3);
        assert!(ring.get(FlowId(1)).is_none(), "oldest flow must be evicted");

        ring.apply_event(&FlowLifecycleEvent::Completed {
            id: FlowId(2),
            status: Some(500),
            req_bytes: 120,
            res_bytes: 400,
            response_body: None,
            response_preview: String::new(),
            timing: TimingMetrics {
                total_ms: 42.5,
                ..TimingMetrics::default()
            },
        });

        let snap = ring.query_viewport(&ViewportQuery {
            focus_hosts: vec!["api.core".to_string()],
            sort_by: SortField::Duration,
            sort_order: SortOrder::Desc,
            ..ViewportQuery::default()
        });

        assert_eq!(snap.total_flows, 3);
        assert_eq!(snap.matched_flows, 2);
        assert_eq!(snap.other_hosts_count, 1);
        assert_eq!(snap.rows[0].id, FlowId(2));
        assert_eq!(snap.host_tree[0].host, "api.core");
        assert!(snap.host_tree[0].focused);
        assert_eq!(snap.host_tree[0].flow_count, 2);
        assert_eq!(snap.host_tree[0].error_count, 1);
    }

    #[tokio::test]
    async fn l2_sqlite_wal_fts5_and_har_export() {
        let dir = tempfile::tempdir().unwrap();
        let engine = StorageEngine::open(dir.path(), StorageConfig::default()).unwrap();

        let mode = engine.l2().journal_mode().unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        engine
            .record_event_sync(make_started(10, "llm.gateway", "/v1/messages", "POST"))
            .unwrap();
        engine
            .record_event_sync(FlowLifecycleEvent::ResponseHead {
                id: FlowId(10),
                status: 200,
                http_version: "HTTP/1.1".to_string(),
                headers: vec![HeaderPair::new("X-Trace-Id", "trace-unicorn-999")],
                content_type: Some("application/json".to_string()),
                ttfb_ms: 12.3,
            })
            .unwrap();
        engine
            .record_event_sync(FlowLifecycleEvent::Completed {
                id: FlowId(10),
                status: Some(200),
                req_bytes: 50,
                res_bytes: 128,
                response_body: None,
                response_preview: r#"{"assistant":"quantum photon ready"}"#.to_string(),
                timing: TimingMetrics {
                    started_at_ms: 1_700_000_000_010,
                    ttfb_ms: Some(12.3),
                    total_ms: 25.6,
                    ..TimingMetrics::default()
                },
            })
            .unwrap();

        engine.flush().await.unwrap();

        let hits = engine.search_fts("photon", 10).await.unwrap();
        assert_eq!(hits, vec![FlowId(10)]);
        let header_hits = engine.search_fts("unicorn", 10).await.unwrap();
        assert_eq!(header_hits, vec![FlowId(10)]);

        let detail = engine.get_flow_detail(FlowId(10)).await.unwrap().unwrap();
        assert_eq!(detail.summary.status, Some(200));
        assert_eq!(detail.response_headers[0].name, "X-Trace-Id");

        let har = engine.export_har_1_2(10).await.unwrap();
        assert_eq!(har["log"]["version"], "1.2");
        assert_eq!(har["log"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(har["log"]["entries"][0]["response"]["status"], 200);

        engine.shutdown().await.unwrap();
    }

    #[test]
    fn l3_blake3_deduplication_slice_roundtrip_and_truncation_cap() {
        let dir = tempfile::tempdir().unwrap();
        let store = CasBlobStore::open(dir.path(), DEFAULT_MAX_BODY_BYTES).unwrap();

        let payload: Vec<u8> = (0..100_000u32)
            .flat_map(|i| i.to_le_bytes())
            .collect();

        let mut w1 = store.create_writer(FlowId(1), BodyPart::Response).unwrap();
        w1.write_chunk(&payload[..50_000]).unwrap();
        w1.write_chunk(&payload[50_000..]).unwrap();
        let b1 = w1.finish().unwrap();
        assert!(!b1.deduplicated);
        assert!(!b1.handle.truncated);
        assert_eq!(b1.handle.raw_size, payload.len() as u64);
        assert!(b1.handle.stored_size < b1.handle.raw_size);

        let mut w2 = store.create_writer(FlowId(2), BodyPart::Response).unwrap();
        w2.write_chunk(&payload).unwrap();
        let b2 = w2.finish().unwrap();
        assert!(b2.deduplicated);
        assert_eq!(b1.handle.hash_hex, b2.handle.hash_hex);
        assert_eq!(store.count_unique_blobs().unwrap(), 1);

        let slice = store.read_slice(&b1.handle, 123_456, 4096).unwrap();
        assert_eq!(slice.as_ref(), &payload[123_456..123_456 + 4096]);

        // Test streaming truncation past the 32 MiB hard cap without buffering full payload in RAM.
        let mut w3 = store.create_writer(FlowId(3), BodyPart::Response).unwrap();
        let chunk = vec![b'A'; 1024 * 1024]; // 1 MiB
        for _ in 0..34 {
            w3.write_chunk(&chunk).unwrap();
        }
        let b3 = w3.finish().unwrap();
        assert!(b3.handle.truncated);
        assert_eq!(b3.handle.raw_size, 34 * 1024 * 1024);

        let tail = store
            .read_slice(&b3.handle, DEFAULT_MAX_BODY_BYTES - 16, 64)
            .unwrap();
        assert_eq!(tail.len(), 16, "decompressed blob must stop strictly at 32 MiB cap");
        assert!(tail.iter().all(|&b| b == b'A'));
    }

    #[test]
    fn empty_and_small_bodies_skip_l3_disk_and_read_transparently() {
        let dir = tempfile::tempdir().unwrap();
        let store = CasBlobStore::open(dir.path(), DEFAULT_MAX_BODY_BYTES).unwrap();

        let empty = store.create_writer(FlowId(1), BodyPart::Request).unwrap().finish().unwrap();
        assert_eq!(empty.handle.raw_size, 0);
        assert!(empty.handle.inline_b64.is_none());
        assert_eq!(store.read_slice(&empty.handle, 0, 16).unwrap().len(), 0);
        assert_eq!(store.count_unique_blobs().unwrap(), 0);

        let small_payload = vec![b'x'; INLINE_BODY_THRESHOLD];
        let mut w_small = store.create_writer(FlowId(2), BodyPart::Response).unwrap();
        w_small.write_chunk(&small_payload).unwrap();
        let small = w_small.finish().unwrap();
        assert_eq!(small.handle.raw_size, INLINE_BODY_THRESHOLD as u64);
        assert!(small.handle.is_inline());
        assert!(!small.handle.compressed);
        assert_eq!(store.count_unique_blobs().unwrap(), 0);

        let slice = store.read_slice(&small.handle, 100, 256).unwrap();
        assert_eq!(slice.len(), 256);
        assert!(slice.iter().all(|&b| b == b'x'));
    }
}
