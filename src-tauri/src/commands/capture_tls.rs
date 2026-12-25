use std::path::PathBuf;

use och_rules::{LocationPattern, SslProxyingConfig};
use tauri::{AppHandle, State};
use tauri_specta::Event;

use crate::dto::{CaTrustStatusDto, SslProxyingConfigDto, SystemProxyStatusDto};
use crate::error::IpcError;
use crate::events::OchEvent;
use crate::state::DesktopHostState;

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
pub async fn ca_trust_status(
    state: State<'_, DesktopHostState>,
) -> Result<CaTrustStatusDto, IpcError> {
    let host_arc = state.host_arc();
    let guard = host_arc.read().await;
    let Some(host) = guard.as_ref() else {
        return Err(IpcError::io("host unavailable"));
    };
    Ok(host.ca_trust_info().into())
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
    let host_arc = state.host_arc();
    let guard = host_arc.read().await;
    let Some(host) = guard.as_ref() else {
        return Err(IpcError::io("host unavailable"));
    };
    host.export_ca_pem(&PathBuf::from(dest_path))
        .map_err(Into::into)
}

#[tauri::command]
#[specta::specta]
pub async fn ssl_proxying_get(
    state: State<'_, DesktopHostState>,
) -> Result<SslProxyingConfigDto, IpcError> {
    let host_arc = state.host_arc();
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

#[tauri::command]
#[specta::specta]
pub async fn ssl_proxying_update(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    config: SslProxyingConfigDto,
) -> Result<SslProxyingConfigDto, IpcError> {
    let out = {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        host.set_strip_alt_svc(config.strip_alt_svc);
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
        let updated = host.update_ssl_proxying(ssl_cfg)?;
        let pinned = host.rules().list_pinned_hosts();
        SslProxyingConfigDto::from_parts(updated, host.strip_alt_svc(), pinned)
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
    let out = {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(h) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        let updated = h.quick_toggle_ssl_host(&host, port, enable)?;
        let pinned = h.rules().list_pinned_hosts();
        SslProxyingConfigDto::from_parts(updated, h.strip_alt_svc(), pinned)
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
    let out = {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(h) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        let _ = h.delete_rule(&format!("pinned:{host}"))?;
        let cfg = h.list_rules().ssl_proxying;
        let pinned = h.rules().list_pinned_hosts();
        SslProxyingConfigDto::from_parts(cfg, h.strip_alt_svc(), pinned)
    };
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(out)
}
