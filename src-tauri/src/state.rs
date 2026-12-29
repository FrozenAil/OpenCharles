use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use och_core::{OchError, ViewportQuery};
use och_host::{
    DesktopProxyCaptureManager, HostConfig, OpenCharlesHost, ProxyCaptureMode, RemoteDaemonClient,
    probe_existing_daemon, process_rss_bytes_current,
};
use och_rules::RuleSetConfig;
use parking_lot::Mutex;
use serde_json::json;
use tokio::sync::{RwLock, watch};

use crate::dto::{HostStatusDto, McpStatusDto, format_throttle_label, format_throttle_preset_slug};

/// Dual-mode backend routing: either an embedded `OpenCharlesHost` or an attached loopback `opencharlesd`.
#[derive(Clone)]
pub enum HostBackend {
    Embedded(Arc<RwLock<Option<OpenCharlesHost>>>),
    Attached(Arc<RemoteDaemonClient>),
}

/// Thin desktop state wrapper holding either an embedded [`OpenCharlesHost`] or an attached [`RemoteDaemonClient`].
/// Contains zero proxy, storage, rules, or AI business logic.
pub struct DesktopHostState {
    backend: HostBackend,
    proxy_capture: Mutex<DesktopProxyCaptureManager>,
    data_dir: PathBuf,
    daemon_mode: String,
    attached_pid: Option<u32>,
    discovery_path: PathBuf,
    quitting: AtomicBool,
    viewport_subs: Mutex<HashMap<u32, watch::Sender<bool>>>,
    active_stream_sub: Mutex<Option<watch::Sender<bool>>>,
    inflight_cancels: Mutex<HashMap<u32, watch::Sender<bool>>>,
    attached_query: Arc<parking_lot::RwLock<ViewportQuery>>,
}

impl DesktopHostState {
    pub async fn start_from_env() -> Result<Self, OchError> {
        let data_dir = resolve_data_dir();
        let listen_addr = resolve_listen_addr();
        Self::attach_or_start(data_dir, listen_addr).await
    }

    /// Probes `<data_dir>/run/daemon.json` first; attaches if a live `opencharlesd` responds,
    /// otherwise boots an embedded `OpenCharlesHost`.
    pub async fn attach_or_start(data_dir: PathBuf, listen_addr: SocketAddr) -> Result<Self, OchError> {
        let discovery_path = data_dir.join("mcp-discovery.json");

        if let Some(client) = probe_existing_daemon(&data_dir).await {
            let pid = client.pid();
            let proxy_addr = client
                .proxy_addr()
                .parse::<SocketAddr>()
                .unwrap_or(listen_addr);
            let proxy_capture =
                DesktopProxyCaptureManager::new(ProxyCaptureMode::DryRun, proxy_addr, data_dir.clone());
            tracing::info!("attached to running opencharlesd PID {pid} at {}", client.control_addr());
            return Ok(Self {
                backend: HostBackend::Attached(Arc::new(client)),
                proxy_capture: Mutex::new(proxy_capture),
                data_dir,
                daemon_mode: "attached".to_string(),
                attached_pid: Some(pid),
                discovery_path,
                quitting: AtomicBool::new(false),
                viewport_subs: Mutex::new(HashMap::new()),
                active_stream_sub: Mutex::new(None),
                inflight_cancels: Mutex::new(HashMap::new()),
                attached_query: Arc::new(parking_lot::RwLock::new(ViewportQuery::default())),
            });
        }

        let host = OpenCharlesHost::start(HostConfig {
            listen_addr,
            data_dir: data_dir.clone(),
            ..HostConfig::default()
        })
        .await?;
        let bound_addr = host.listen_addr();
        let proxy_capture = DesktopProxyCaptureManager::from_env(bound_addr, data_dir.clone());

        Ok(Self {
            backend: HostBackend::Embedded(Arc::new(RwLock::new(Some(host)))),
            proxy_capture: Mutex::new(proxy_capture),
            data_dir,
            daemon_mode: "embedded".to_string(),
            attached_pid: None,
            discovery_path,
            quitting: AtomicBool::new(false),
            viewport_subs: Mutex::new(HashMap::new()),
            active_stream_sub: Mutex::new(None),
            inflight_cancels: Mutex::new(HashMap::new()),
            attached_query: Arc::new(parking_lot::RwLock::new(ViewportQuery::default())),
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
        let proxy_capture = DesktopProxyCaptureManager::new(
            ProxyCaptureMode::DryRun,
            bound_addr,
            data_dir.clone(),
        )
        .with_os_probe(false);

        Ok(Self {
            backend: HostBackend::Embedded(Arc::new(RwLock::new(Some(host)))),
            proxy_capture: Mutex::new(proxy_capture),
            data_dir,
            daemon_mode: "embedded".to_string(),
            attached_pid: None,
            discovery_path,
            quitting: AtomicBool::new(false),
            viewport_subs: Mutex::new(HashMap::new()),
            active_stream_sub: Mutex::new(None),
            inflight_cancels: Mutex::new(HashMap::new()),
            attached_query: Arc::new(parking_lot::RwLock::new(ViewportQuery::default())),
        })
    }

    pub fn backend(&self) -> HostBackend {
        self.backend.clone()
    }

    pub fn host_arc(&self) -> Option<Arc<RwLock<Option<OpenCharlesHost>>>> {
        match &self.backend {
            HostBackend::Embedded(arc) => Some(Arc::clone(arc)),
            HostBackend::Attached(_) => None,
        }
    }

    pub fn remote_client(&self) -> Option<Arc<RemoteDaemonClient>> {
        match &self.backend {
            HostBackend::Embedded(_) => None,
            HostBackend::Attached(client) => Some(Arc::clone(client)),
        }
    }

    pub fn attached_query_arc(&self) -> Arc<parking_lot::RwLock<ViewportQuery>> {
        Arc::clone(&self.attached_query)
    }

    pub fn daemon_mode(&self) -> &str {
        &self.daemon_mode
    }

    pub fn attached_pid(&self) -> Option<u32> {
        self.attached_pid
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
        let proxy_st = self.proxy_capture.lock().status();
        match &self.backend {
            HostBackend::Embedded(host_arc) => {
                let guard = host_arc.read().await;
                let Some(host) = guard.as_ref() else {
                    return Err(OchError::proxy("host is shutting down"));
                };
                let rules = host.list_rules();
                let mcp_addr = host.mcp_http_addr();
                let listen_sock = host.listen_addr();
                let detected_system_proxy = self
                    .proxy_capture
                    .lock()
                    .detected_external_proxy(listen_sock);
                Ok(build_host_status_dto(
                    listen_sock.to_string(),
                    host.is_recording(),
                    host.allow_lan(),
                    host.upstream_proxy_redacted(),
                    detected_system_proxy,
                    &proxy_st,
                    &rules,
                    host.breakpoints().pending_count() as u32,
                    host.proto().registry().loaded_file_count() as u32,
                    mcp_addr.map(|a| a.to_string()),
                    host.storage().l1().len() as u64,
                    self.daemon_mode.clone(),
                    self.attached_pid,
                    self.data_dir.display().to_string(),
                ))
            }
            HostBackend::Attached(client) => {
                let val = client.post_rpc_value("host_info", &json!({})).await?;
                let listen_addr = val
                    .get("proxy_addr")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| client.proxy_addr())
                    .to_string();
                let listen_sock = listen_addr
                    .parse::<SocketAddr>()
                    .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 8888)));
                let detected_system_proxy = self
                    .proxy_capture
                    .lock()
                    .detected_external_proxy(listen_sock);
                let upstream_proxy_url = val
                    .get("upstream_proxy_redacted")
                    .or_else(|| val.get("upstream_proxy_url"))
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                let recording = val
                    .get("recording")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let allow_lan = val
                    .get("allow_lan")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let l1_count = val.get("l1_count").and_then(|v| v.as_u64()).unwrap_or(0);
                let pending_bp = val
                    .get("pending_breakpoints")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                let proto_files = val
                    .get("proto_loaded_files")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                let mcp_addr = val
                    .get("mcp_addr")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                let rules: RuleSetConfig = val
                    .get("rules")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();

                Ok(build_host_status_dto(
                    listen_addr,
                    recording,
                    allow_lan,
                    upstream_proxy_url,
                    detected_system_proxy,
                    &proxy_st,
                    &rules,
                    pending_bp,
                    proto_files,
                    mcp_addr,
                    l1_count,
                    self.daemon_mode.clone(),
                    self.attached_pid,
                    self.data_dir.display().to_string(),
                ))
            }
        }
    }

    pub async fn mcp_status_dto(&self) -> Result<McpStatusDto, OchError> {
        match &self.backend {
            HostBackend::Embedded(host_arc) => {
                let guard = host_arc.read().await;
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
            HostBackend::Attached(client) => {
                let val = client.post_rpc_value("host_info", &json!({})).await?;
                let addr = val
                    .get("mcp_addr")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                Ok(McpStatusDto {
                    enabled: addr.is_some(),
                    http_listen_addr: addr,
                    discovery_file_path: self.discovery_path.display().to_string(),
                    redaction_enforced: true,
                })
            }
        }
    }

    pub fn watchdog_recovered_on_startup(&self) -> bool {
        self.proxy_capture.lock().recovered_on_startup()
    }

    /// Strict teardown order: cancel streams -> restore system proxy & disarm watchdog
    /// -> shutdown embedded host ONLY (never kills an attached `opencharlesd` daemon!).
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
        if let HostBackend::Embedded(host_arc) = &self.backend {
            let host = host_arc.write().await.take();
            if let Some(h) = host {
                let _ = h.shutdown().await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_host_status_dto(
    listen_addr: String,
    recording: bool,
    allow_lan: bool,
    upstream_proxy_url: Option<String>,
    detected_system_proxy: Option<String>,
    proxy_st: &och_host::SystemProxyStatus,
    rules: &RuleSetConfig,
    pending_breakpoints_count: u32,
    proto_loaded_files: u32,
    mcp_addr: Option<String>,
    l1_count: u64,
    daemon_mode: String,
    attached_pid: Option<u32>,
    data_dir: String,
) -> HostStatusDto {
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
    let bp_active = if rules.breakpoints_enabled {
        rules.breakpoints.iter().filter(|r| r.enabled).count()
    } else {
        0
    };
    let sc_active = if rules.scripts_enabled {
        rules.scripts.iter().filter(|r| r.enabled).count()
    } else {
        0
    };
    let bl_active = if rules.block_list_enabled {
        rules.block_list.iter().filter(|r| r.enabled).count()
    } else {
        0
    };
    let al_active = if rules.allow_list_enabled {
        rules.allow_list.iter().filter(|r| r.enabled).count()
    } else {
        0
    };
    let nc_active = usize::from(rules.no_caching.enabled);
    let dns_active = if rules.dns_spoofing.enabled {
        rules.dns_spoofing.rules.iter().filter(|r| r.enabled).count()
    } else {
        0
    };
    let mirror_active = usize::from(rules.mirror.enabled);
    let rp_active = if rules.reverse_proxies_enabled {
        rules.reverse_proxies.iter().filter(|r| r.enabled).count()
    } else {
        0
    };
    let cc_active = if rules.client_certificates_enabled {
        rules
            .client_certificates
            .iter()
            .filter(|r| r.enabled)
            .count()
    } else {
        0
    };
    let throttle_label = format_throttle_label(&rules.throttle);
    let throttle_preset = format_throttle_preset_slug(rules.throttle.default_profile.preset).to_string();

    HostStatusDto {
        listen_addr,
        recording,
        allow_lan,
        upstream_proxy_redacted: upstream_proxy_url.clone(),
        upstream_proxy_url,
        detected_system_proxy,
        system_proxy_enabled: proxy_st.enabled,
        system_proxy_mode: match proxy_st.mode {
            ProxyCaptureMode::DryRun => "dry_run".to_string(),
            ProxyCaptureMode::Live => "live".to_string(),
        },
        watchdog_active: proxy_st.watchdog_active,
        ssl_proxying_enabled: rules.ssl_proxying.enabled,
        mitm_host_count: rules.ssl_proxying.include.len() as u32,
        active_rules_count: (ml_active
            + mr_active
            + rw_active
            + bp_active
            + sc_active
            + bl_active
            + al_active
            + nc_active
            + dns_active
            + mirror_active
            + rp_active
            + cc_active) as u32,
        map_local_active_count: ml_active as u32,
        map_remote_active_count: mr_active as u32,
        rewrite_active_count: rw_active as u32,
        breakpoints_enabled: rules.breakpoints_enabled,
        breakpoints_active_count: bp_active as u32,
        pending_breakpoints_count,
        throttle_enabled: rules.throttle.enabled,
        throttle_preset,
        throttle_label,
        scripts_enabled: rules.scripts_enabled,
        scripts_active_count: sc_active as u32,
        proto_loaded_files,
        ca_trusted: false,
        mcp_enabled: mcp_addr.is_some(),
        mcp_addr,
        l1_count,
        rss_bytes: process_rss_bytes_current(),
        daemon_mode,
        attached_pid,
        data_dir,
    }
}

fn parse_cli_flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    let mut i = 1usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == flag
            && let Some(val) = args.get(i + 1)
            && !val.trim().is_empty()
        {
            return Some(val.trim().to_string());
        }
        if let Some(rest) = arg.strip_prefix(&prefix)
            && !rest.trim().is_empty()
        {
            return Some(rest.trim().to_string());
        }
        i += 1;
    }
    None
}

fn resolve_data_dir_from(args: &[String], env_override: Option<&str>, home: Option<&str>) -> PathBuf {
    if let Some(val) = parse_cli_flag_value(args, "--data-dir") {
        return PathBuf::from(val);
    }
    if let Some(val) = env_override
        && !val.trim().is_empty()
    {
        return PathBuf::from(val.trim());
    }
    if let Some(home_dir) = home
        && !home_dir.trim().is_empty()
    {
        return PathBuf::from(home_dir).join(".opencharles");
    }
    PathBuf::from(".opencharles")
}

fn resolve_listen_addr_from(args: &[String], env_override: Option<&str>) -> SocketAddr {
    if let Some(val) = parse_cli_flag_value(args, "--listen")
        && let Ok(addr) = val.parse::<SocketAddr>()
    {
        return addr;
    }
    if let Some(val) = env_override
        && let Ok(addr) = val.trim().parse::<SocketAddr>()
    {
        return addr;
    }
    SocketAddr::from(([127, 0, 0, 1], 8888))
}

fn resolve_data_dir() -> PathBuf {
    let args: Vec<String> = std::env::args().collect();
    let env_override = std::env::var("OPENCHARLES_DATA_DIR").ok();
    let home = std::env::var("HOME").ok();
    resolve_data_dir_from(&args, env_override.as_deref(), home.as_deref())
}

fn resolve_listen_addr() -> SocketAddr {
    let args: Vec<String> = std::env::args().collect();
    let env_override = std::env::var("OPENCHARLES_LISTEN_ADDR").ok();
    resolve_listen_addr_from(&args, env_override.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_cli_flags_before_env_for_data_dir_and_listen_addr() {
        let args = vec![
            "opencharles-desktop".to_string(),
            "--data-dir".to_string(),
            "/tmp/och-local".to_string(),
            "--listen=127.0.0.1:8899".to_string(),
        ];
        assert_eq!(
            resolve_data_dir_from(&args, Some("/tmp/env-dir"), Some("/Users/test")),
            PathBuf::from("/tmp/och-local")
        );
        assert_eq!(
            resolve_listen_addr_from(&args, Some("127.0.0.1:9999")),
            "127.0.0.1:8899".parse::<SocketAddr>().unwrap()
        );

        let empty: Vec<String> = vec!["opencharles-desktop".to_string()];
        assert_eq!(
            resolve_data_dir_from(&empty, Some("/tmp/env-dir"), Some("/Users/test")),
            PathBuf::from("/tmp/env-dir")
        );
        assert_eq!(
            resolve_data_dir_from(&empty, None, Some("/Users/test")),
            PathBuf::from("/Users/test/.opencharles")
        );
        assert_eq!(
            resolve_listen_addr_from(&empty, None),
            "127.0.0.1:8888".parse::<SocketAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn attach_or_start_isolates_mcp_discovery_path_to_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let state = DesktopHostState::attach_or_start(
            dir.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(state.discovery_path(), &dir.path().join("mcp-discovery.json"));
        state.shutdown().await;
    }
}
