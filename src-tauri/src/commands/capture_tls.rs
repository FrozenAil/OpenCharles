use std::path::PathBuf;

use och_host::{CaTrustInfo, LanPairingInfo};
use och_rules::{LocationPattern, PinnedHostInfo, SslProxyingConfig};
use serde_json::json;
use tauri::{AppHandle, State};
use tauri_specta::Event;

use crate::dto::{
    CaTrustStatusDto, HostStatusDto, LanPairingStatusDto, SslProxyingConfigDto,
    SystemProxyStatusDto,
};
use crate::error::IpcError;
use crate::events::OchEvent;
use crate::state::{DesktopHostState, HostBackend};

fn parse_ssl_dto(val: &serde_json::Value) -> SslProxyingConfigDto {
    let cfg: SslProxyingConfig = val
        .get("ssl_proxying")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let strip = val
        .get("strip_alt_svc")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let pinned: Vec<PinnedHostInfo> = val
        .get("pinned")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    SslProxyingConfigDto::from_parts(cfg, strip, pinned)
}

#[tauri::command]
#[specta::specta]
pub async fn system_proxy_set(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    enabled: bool,
) -> Result<SystemProxyStatusDto, IpcError> {
    let st = state.proxy_capture().lock().set_enabled(enabled)?;
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(st.into())
}

#[tauri::command]
#[specta::specta]
pub async fn upstream_proxy_set(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    url: Option<String>,
) -> Result<HostStatusDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.set_upstream_proxy(url.as_deref())?;
        }
        HostBackend::Attached(client) => {
            let _ = client
                .post_rpc_value("upstream_proxy_set", &json!({ "url": url }))
                .await?;
        }
    }
    let status = state.status_dto().await?;
    let _ = (OchEvent::HostStatusChanged {
        status: status.clone(),
    })
    .emit(&app);
    Ok(status)
}

#[tauri::command]
#[specta::specta]
pub async fn ca_trust_status(
    state: State<'_, DesktopHostState>,
) -> Result<CaTrustStatusDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            Ok(host.ca_trust_info().into())
        }
        HostBackend::Attached(client) => {
            let info: CaTrustInfo = client.post_rpc("ca_trust_info", &json!({})).await?;
            Ok(info.into())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn ca_install_system_trust(
    state: State<'_, DesktopHostState>,
) -> Result<CaTrustStatusDto, IpcError> {
    // Non-mutating safety gate: return instructions rather than calling sudo/Keychain automatically.
    ca_trust_status(state).await
}

#[tauri::command]
#[specta::specta]
pub async fn ca_export_pem(
    state: State<'_, DesktopHostState>,
    dest_path: String,
) -> Result<(), IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.export_ca_pem(&PathBuf::from(dest_path))
                .map_err(Into::into)
        }
        HostBackend::Attached(_) => Err(IpcError::invalid_input(
            "CA export is only available in Embedded mode (read ~/.opencharles/opencharles-ca-cert.pem directly)",
        )),
    }
}

#[tauri::command]
#[specta::specta]
pub async fn lan_pairing_status(
    state: State<'_, DesktopHostState>,
) -> Result<LanPairingStatusDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            Ok(host.lan_pairing_info().into())
        }
        HostBackend::Attached(client) => {
            let info: LanPairingInfo = client.post_rpc("lan_pairing_info", &json!({})).await?;
            Ok(info.into())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn set_lan_access(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    allow_lan: bool,
) -> Result<LanPairingStatusDto, IpcError> {
    let out = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let mut guard = host_arc.write().await;
            let Some(host) = guard.as_mut() else {
                return Err(IpcError::io("host unavailable"));
            };
            let _ = host.set_lan_access(allow_lan).await?;
            LanPairingStatusDto::from(host.lan_pairing_info())
        }
        HostBackend::Attached(_) => {
            return Err(IpcError::invalid_input(
                "LAN listener binding is managed by the attached opencharlesd daemon",
            ));
        }
    };
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(out)
}

#[tauri::command]
#[specta::specta]
pub async fn ssl_proxying_get(
    state: State<'_, DesktopHostState>,
) -> Result<SslProxyingConfigDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let cfg = host.list_rules().ssl_proxying;
            let pinned = host.rules().list_pinned_hosts();
            Ok(SslProxyingConfigDto::from_parts(
                cfg,
                host.strip_alt_svc(),
                pinned,
            ))
        }
        HostBackend::Attached(client) => {
            let val = client.post_rpc_value("ssl_get", &json!({})).await?;
            Ok(parse_ssl_dto(&val))
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn ssl_proxying_update(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    config: SslProxyingConfigDto,
) -> Result<SslProxyingConfigDto, IpcError> {
    let ssl_cfg = SslProxyingConfig {
        enabled: config.enabled,
        include: config
            .include_rules
            .into_iter()
            .map(LocationPattern::from)
            .collect(),
        exclude: config
            .exclude_rules
            .into_iter()
            .map(LocationPattern::from)
            .collect(),
    };
    let out = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.set_strip_alt_svc(config.strip_alt_svc);
            let updated = host.update_ssl_proxying(ssl_cfg)?;
            let pinned = host.rules().list_pinned_hosts();
            SslProxyingConfigDto::from_parts(updated, host.strip_alt_svc(), pinned)
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value(
                    "ssl_update",
                    &json!({
                        "strip_alt_svc": config.strip_alt_svc,
                        "ssl_proxying": ssl_cfg,
                    }),
                )
                .await?;
            parse_ssl_dto(&val)
        }
    };
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(out)
}

#[tauri::command]
#[specta::specta]
pub async fn ssl_proxying_quick_toggle_host(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    host: String,
    port: Option<u16>,
    enable: bool,
) -> Result<SslProxyingConfigDto, IpcError> {
    let out = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(h) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let updated = h.quick_toggle_ssl_host(&host, port, enable)?;
            let pinned = h.rules().list_pinned_hosts();
            SslProxyingConfigDto::from_parts(updated, h.strip_alt_svc(), pinned)
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value(
                    "ssl_quick_toggle",
                    &json!({ "host": host, "port": port, "enable": enable }),
                )
                .await?;
            parse_ssl_dto(&val)
        }
    };
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(out)
}

#[tauri::command]
#[specta::specta]
pub async fn ssl_proxying_unpin_host(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    host: String,
) -> Result<SslProxyingConfigDto, IpcError> {
    let out = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(h) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let _ = h.delete_rule(&format!("pinned:{host}"))?;
            let cfg = h.list_rules().ssl_proxying;
            let pinned = h.rules().list_pinned_hosts();
            SslProxyingConfigDto::from_parts(cfg, h.strip_alt_svc(), pinned)
        }
        HostBackend::Attached(client) => {
            let _ = client
                .post_rpc_value("rules_delete", &json!({ "rule_id": format!("pinned:{host}") }))
                .await?;
            let val = client.post_rpc_value("ssl_get", &json!({})).await?;
            parse_ssl_dto(&val)
        }
    };
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(out)
}
