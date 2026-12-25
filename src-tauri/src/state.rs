use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use och_core::OchError;
use och_host::{
    DesktopProxyCaptureManager, HostConfig, OpenCharlesHost, ProxyCaptureMode,
    process_rss_bytes_current,
};
use och_mcp::default_user_discovery_path;
use parking_lot::Mutex;
use tokio::sync::{RwLock, watch};

use crate::dto::{HostStatusDto, McpStatusDto};

/// Thin desktop state wrapper holding the embedded [`OpenCharlesHost`] and safe proxy controller.
/// Contains zero proxy, storage, rules, or AI business logic.
pub struct DesktopHostState {
    host: Arc<RwLock<Option<OpenCharlesHost>>>,
    proxy_capture: Mutex<DesktopProxyCaptureManager>,
    data_dir: PathBuf,
    daemon_mode: String,
    discovery_path: PathBuf,
    quitting: AtomicBool,
    viewport_subs: Mutex<HashMap<u32, watch::Sender<bool>>>,
    active_stream_sub: Mutex<Option<watch::Sender<bool>>>,
    inflight_cancels: Mutex<HashMap<u32, watch::Sender<bool>>>,
}

impl DesktopHostState {
    pub async fn start_from_env() -> Result<Self, OchError> {
        let data_dir = resolve_data_dir();
        let listen_addr = resolve_listen_addr();
        let daemon_mode = detect_daemon_mode(&data_dir);
        let discovery_path = default_user_discovery_path()
            .unwrap_or_else(|| data_dir.join("mcp-discovery.json"));

        let host = OpenCharlesHost::start(HostConfig {
            listen_addr,
            data_dir: data_dir.clone(),
            ..HostConfig::default()
        })
        .await?;
        let bound_addr = host.listen_addr();
        let proxy_capture = DesktopProxyCaptureManager::from_env(bound_addr, data_dir.clone());

        Ok(Self {
            host: Arc::new(RwLock::new(Some(host))),
            proxy_capture: Mutex::new(proxy_capture),
            data_dir,
            daemon_mode,
            discovery_path,
            quitting: AtomicBool::new(false),
            viewport_subs: Mutex::new(HashMap::new()),
            active_stream_sub: Mutex::new(None),
            inflight_cancels: Mutex::new(HashMap::new()),
        })
    }

    pub async fn start_isolated(data_dir: PathBuf, listen_addr: SocketAddr) -> Result<Self, OchError> {
        let discovery_path = data_dir.join("mcp-discovery.json");
        let host = OpenCharlesHost::start(HostConfig {
            listen_addr,
            data_dir: data_dir.clone(),
            ..HostConfig::default()
        })
        .await?;
        let bound_addr = host.listen_addr();
        let proxy_capture =
            DesktopProxyCaptureManager::new(ProxyCaptureMode::DryRun, bound_addr, data_dir.clone());

        Ok(Self {
            host: Arc::new(RwLock::new(Some(host))),
            proxy_capture: Mutex::new(proxy_capture),
            data_dir,
            daemon_mode: "embedded".to_string(),
            discovery_path,
            quitting: AtomicBool::new(false),
            viewport_subs: Mutex::new(HashMap::new()),
            active_stream_sub: Mutex::new(None),
            inflight_cancels: Mutex::new(HashMap::new()),
        })
    }

    pub fn host_arc(&self) -> Arc<RwLock<Option<OpenCharlesHost>>> {
        Arc::clone(&self.host)
    }

    pub fn proxy_capture(&self) -> &Mutex<DesktopProxyCaptureManager> {
        &self.proxy_capture
    }

    pub fn discovery_path(&self) -> &PathBuf {
        &self.discovery_path
    }

    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::Acquire)
    }

    pub fn mark_quitting(&self) {
        self.quitting.store(true, Ordering::Release);
    }

    pub fn register_viewport_sub(&self, subscription_id: u32) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        if let Some(old) = self.viewport_subs.lock().insert(subscription_id, tx) {
            let _ = old.send(true);
        }
        rx
    }

    pub fn replace_active_stream_sub(&self) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        if let Some(old) = self.active_stream_sub.lock().replace(tx) {
            let _ = old.send(true);
        }
        rx
    }

    pub fn register_cancel(&self, request_id: u32) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        if let Some(old) = self.inflight_cancels.lock().insert(request_id, tx) {
            let _ = old.send(true);
        }
        rx
    }

    pub fn finish_cancel(&self, request_id: u32) {
        self.inflight_cancels.lock().remove(&request_id);
    }

    pub fn cancel_request(&self, request_id: u32) {
        if let Some(tx) = self.inflight_cancels.lock().remove(&request_id) {
            let _ = tx.send(true);
        }
    }

    pub async fn status_dto(&self) -> Result<HostStatusDto, OchError> {
        let guard = self.host.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(OchError::proxy("host is shutting down"));
        };
        let rules = host.list_rules();
        let ml_active = if rules.map_local_enabled {
            rules.map_local.iter().filter(|r| r.enabled).count()
        } else {
            0
        };
        let mr_active = if rules.map_remote_enabled {
            rules.map_remote.iter().filter(|r| r.enabled).count()
        } else {
            0
        };
        let rw_active = if rules.rewrite_enabled {
            rules.rewrite.iter().filter(|r| r.enabled).count()
        } else {
            0
        };
        let proxy_st = self.proxy_capture.lock().status();
        let mcp_addr = host.mcp_http_addr();

        Ok(HostStatusDto {
            listen_addr: host.listen_addr().to_string(),
            recording: host.is_recording(),
            system_proxy_enabled: proxy_st.enabled,
            system_proxy_mode: match proxy_st.mode {
                ProxyCaptureMode::DryRun => "dry_run".to_string(),
                ProxyCaptureMode::Live => "live".to_string(),
            },
            watchdog_active: proxy_st.watchdog_active,
            ssl_proxying_enabled: rules.ssl_proxying.enabled,
            mitm_host_count: rules.ssl_proxying.include.len() as u32,
            active_rules_count: (ml_active + mr_active + rw_active) as u32,
            map_local_active_count: ml_active as u32,
            map_remote_active_count: mr_active as u32,
            rewrite_active_count: rw_active as u32,
            ca_trusted: false,
            mcp_enabled: mcp_addr.is_some(),
            mcp_addr: mcp_addr.map(|a| a.to_string()),
            l1_count: host.storage().l1().len() as u64,
            rss_bytes: process_rss_bytes_current(),
            daemon_mode: self.daemon_mode.clone(),
            data_dir: self.data_dir.display().to_string(),
        })
    }

    pub async fn mcp_status_dto(&self) -> Result<McpStatusDto, OchError> {
        let guard = self.host.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(OchError::proxy("host is shutting down"));
        };
        let addr = host.mcp_http_addr();
        Ok(McpStatusDto {
            enabled: addr.is_some(),
            http_listen_addr: addr.map(|a| a.to_string()),
            discovery_file_path: self.discovery_path.display().to_string(),
            redaction_enforced: true,
        })
    }

    pub fn watchdog_recovered_on_startup(&self) -> bool {
        self.proxy_capture.lock().recovered_on_startup()
    }

    /// Strict teardown order: cancel streams -> restore system proxy & disarm watchdog -> shutdown host.
    pub async fn shutdown(&self) {
        self.mark_quitting();
        for (_, tx) in self.viewport_subs.lock().drain() {
            let _ = tx.send(true);
        }
        if let Some(tx) = self.active_stream_sub.lock().take() {
            let _ = tx.send(true);
        }
        for (_, tx) in self.inflight_cancels.lock().drain() {
            let _ = tx.send(true);
        }
        self.proxy_capture.lock().shutdown();
        let host = self.host.write().await.take();
        if let Some(h) = host {
            let _ = h.shutdown().await;
        }
    }
}

fn resolve_data_dir() -> PathBuf {
    if let Ok(val) = std::env::var("OPENCHARLES_DATA_DIR")
        && !val.trim().is_empty()
    {
        return PathBuf::from(val);
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".opencharles");
    }
    PathBuf::from(".opencharles")
}

fn resolve_listen_addr() -> SocketAddr {
    if let Ok(val) = std::env::var("OPENCHARLES_LISTEN_ADDR")
        && let Ok(addr) = val.parse::<SocketAddr>()
    {
        return addr;
    }
    SocketAddr::from(([127, 0, 0, 1], 8888))
}

fn detect_daemon_mode(data_dir: &Path) -> String {
    let daemon_file = data_dir.join("run").join("daemon.json");
    if daemon_file.exists() {
        "attached-hint".to_string()
    } else {
        "embedded".to_string()
    }
}
