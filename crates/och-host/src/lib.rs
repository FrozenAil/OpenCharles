pub mod frame;

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use och_cert::CertificateAuthority;
use och_core::{OchError, ViewportQuery};
use och_proxy::{ProxyConfig, ProxyHandle, ProxyServer, default_interceptor};
use och_redact::Redactor;
use och_storage::{StorageConfig, StorageEngine};
use och_tls::RustlsUpstreamProvider;
use parking_lot::RwLock;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

pub use frame::{decode_viewport_frame, encode_viewport_frame};

pub const VIEWPORT_TICK_INTERVAL: Duration = Duration::from_millis(33); // ~30 Hz

/// Startup configuration for [`OpenCharlesHost`].
#[derive(Debug, Clone)]
pub struct HostConfig {
    pub listen_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub mitm_hosts: Vec<String>,
    pub strip_alt_svc: bool,
    pub extra_root_ca_pem: Option<PathBuf>,
    pub storage: StorageConfig,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8888)),
            data_dir: PathBuf::from(".opencharles"),
            mitm_hosts: Vec::new(),
            strip_alt_svc: true,
            extra_root_ca_pem: None,
            storage: StorageConfig::default(),
        }
    }
}

/// Unified headless business host composing CA, TLS, three-tier storage, MITM proxy,
/// redaction gate, and the 30 Hz dirty-flag binary viewport frame ticker.
pub struct OpenCharlesHost {
    listen_addr: SocketAddr,
    ca_cert_path: PathBuf,
    ca: Arc<CertificateAuthority>,
    storage: Arc<StorageEngine>,
    redactor: Redactor,
    viewport_query: Arc<RwLock<ViewportQuery>>,
    frame_tx: broadcast::Sender<Bytes>,
    ticker_shutdown_tx: watch::Sender<bool>,
    ticker_task: Option<JoinHandle<()>>,
    proxy: Option<ProxyHandle>,
}

impl OpenCharlesHost {
    pub async fn start(config: HostConfig) -> Result<Self, OchError> {
        fs::create_dir_all(&config.data_dir)?;
        let (ca, ca_cert_path) = CertificateAuthority::load_or_generate(&config.data_dir)?;
        let ca = Arc::new(ca);

        let mut upstream = RustlsUpstreamProvider::new();
        if let Some(ref pem_path) = config.extra_root_ca_pem {
            let pem_bytes = fs::read(pem_path)?;
            upstream = upstream.with_extra_root_pem(&pem_bytes)?;
        }
        let upstream = Arc::new(upstream);

        let storage = Arc::new(StorageEngine::open(&config.data_dir, config.storage)?);
        let interceptor = default_interceptor(&config.mitm_hosts, config.strip_alt_svc)?;

        let proxy = ProxyServer::bind(
            ProxyConfig {
                listen_addr: config.listen_addr,
                strip_alt_svc: config.strip_alt_svc,
                ..ProxyConfig::default()
            },
            Arc::clone(&ca),
            upstream,
            interceptor,
            storage.clone(),
        )
        .await?;
        let listen_addr = proxy.listen_addr();

        let viewport_query = Arc::new(RwLock::new(ViewportQuery::default()));
        let (frame_tx, _rx) = broadcast::channel::<Bytes>(16);
        let (ticker_shutdown_tx, mut ticker_shutdown_rx) = watch::channel(false);

        let ticker_storage = Arc::clone(&storage);
        let ticker_query = Arc::clone(&viewport_query);
        let ticker_tx = frame_tx.clone();
        let ticker_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(VIEWPORT_TICK_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_revision = u64::MAX;
            loop {
                tokio::select! {
                    biased;
                    _ = ticker_shutdown_rx.changed() => {
                        if *ticker_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let rev = ticker_storage.revision();
                        if rev != last_revision && ticker_tx.receiver_count() > 0 {
                            let query = ticker_query.read().clone();
                            let snap = ticker_storage.query_viewport_sync(&query);
                            last_revision = snap.revision;
                            let frame = encode_viewport_frame(&snap);
                            let _ = ticker_tx.send(frame);
                        }
                    }
                }
            }
        });

        Ok(Self {
            listen_addr,
            ca_cert_path,
            ca,
            storage,
            redactor: Redactor::new(),
            viewport_query,
            frame_tx,
            ticker_shutdown_tx,
            ticker_task: Some(ticker_task),
            proxy: Some(proxy),
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn ca_cert_path(&self) -> &PathBuf {
        &self.ca_cert_path
    }

    pub fn ca(&self) -> &Arc<CertificateAuthority> {
        &self.ca
    }

    pub fn storage(&self) -> &Arc<StorageEngine> {
        &self.storage
    }

    pub fn redactor(&self) -> Redactor {
        self.redactor
    }

    pub fn set_viewport_query(&self, query: ViewportQuery) {
        *self.viewport_query.write() = query;
    }

    pub fn subscribe_viewport_frames(&self) -> broadcast::Receiver<Bytes> {
        self.frame_tx.subscribe()
    }

    /// Stops accepting traffic, stops the 30 Hz viewport ticker, and flushes/checkpoints SQLite WAL.
    pub async fn shutdown(mut self) -> Result<(), OchError> {
        let _ = self.ticker_shutdown_tx.send(true);
        if let Some(proxy) = self.proxy.take() {
            proxy.shutdown().await;
        }
        if let Some(ticker) = self.ticker_task.take() {
            let _ = ticker.await;
        }
        self.storage.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use och_core::{FlowId, FlowState, FlowSummary, HostTreeNode, ViewportSnapshot};

    #[test]
    fn viewport_binary_frame_roundtrip() {
        let snapshot = ViewportSnapshot {
            revision: 42,
            total_flows: 100,
            matched_flows: 2,
            other_hosts_count: 98,
            offset: 0,
            host_tree: vec![HostTreeNode {
                host: "api.openai.com".to_string(),
                scheme: "https".to_string(),
                port: 443,
                flow_count: 2,
                total_bytes: 4096,
                error_count: 1,
                focused: true,
            }],
            rows: vec![
                FlowSummary {
                    id: FlowId(10),
                    state: FlowState::Completed,
                    scheme: "https".to_string(),
                    method: "POST".to_string(),
                    host: "api.openai.com".to_string(),
                    port: 443,
                    path: "/v1/chat/completions".to_string(),
                    status: Some(200),
                    content_type: Some("text/event-stream".to_string()),
                    req_bytes: 512,
                    res_bytes: 2048,
                    started_at_ms: 1_700_000_000_010,
                    duration_ms: 123.45,
                    mitm: true,
                    error: None,
                },
                FlowSummary {
                    id: FlowId(11),
                    state: FlowState::Failed,
                    scheme: "https".to_string(),
                    method: "GET".to_string(),
                    host: "api.openai.com".to_string(),
                    port: 443,
                    path: "/v1/models".to_string(),
                    status: None,
                    content_type: None,
                    req_bytes: 0,
                    res_bytes: 0,
                    started_at_ms: 1_700_000_000_011,
                    duration_ms: 1.25,
                    mitm: false,
                    error: Some("reset by peer".to_string()),
                },
            ],
        };

        let encoded = encode_viewport_frame(&snapshot);
        assert!(encoded.starts_with(b"OCHV"));
        let decoded = decode_viewport_frame(&encoded).expect("decode viewport frame");
        assert_eq!(decoded, snapshot);
    }
}
