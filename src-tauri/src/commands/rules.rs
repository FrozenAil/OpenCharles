use std::fs;
use std::path::PathBuf;

use och_core::HeaderPair;
use och_host::ReverseProxyStatus;
use och_rules::{CharlesImportReport, RuleEntry, RuleSetConfig, RuleTestResult, RuleToolKind, ThrottleConfig};
use serde_json::json;
use tauri::{AppHandle, State};
use tauri_specta::Event;

use crate::dto::{
    BreakpointRuleDto, HeaderPairDto, MapLocalRuleDto, MapRemoteRuleDto, ReverseProxyStatusDto,
    RewriteRuleDto, RuleEntryDto, RuleImportReportDto, RuleSetDto, RuleTestResultDto,
    RuleToolKindDto, ScriptRuleDto, ThrottleConfigDto,
};
use crate::error::IpcError;
use crate::events::OchEvent;
use crate::state::{DesktopHostState, HostBackend};

async fn emit_rules_changed(app: &AppHandle, state: &DesktopHostState) {
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::RulesChanged {
            active_count: status.active_rules_count,
        })
        .emit(app);
        let _ = (OchEvent::HostStatusChanged { status }).emit(app);
    }
}

async fn upsert_entry(state: &DesktopHostState, entry: RuleEntry) -> Result<(), IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.upsert_rule(entry)?;
            Ok(())
        }
        HostBackend::Attached(client) => {
            let val = serde_json::to_value(entry)
                .map_err(|e| IpcError::invalid_input(e.to_string()))?;
            let _ = client.post_rpc_value("rules_upsert", &val).await?;
            Ok(())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn rules_list(state: State<'_, DesktopHostState>) -> Result<RuleSetDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            Ok(host.list_rules().into())
        }
        HostBackend::Attached(client) => {
            let cfg: RuleSetConfig = client.post_rpc("rules_list", &json!({})).await?;
            Ok(cfg.into())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn rules_set_tool_enabled(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    tool: RuleToolKindDto,
    enabled: bool,
) -> Result<(), IpcError> {
    let core_tool: RuleToolKind = tool.into();
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.set_rule_tool_enabled(core_tool, enabled)?;
        }
        HostBackend::Attached(client) => {
            let _ = client
                .post_rpc_value(
                    "rules_set_tool_enabled",
                    &json!({ "tool": core_tool, "enabled": enabled }),
                )
                .await?;
        }
    }
    emit_rules_changed(&app, &state).await;
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn rules_upsert_map_local(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    rule: MapLocalRuleDto,
) -> Result<MapLocalRuleDto, IpcError> {
    upsert_entry(&state, RuleEntry::MapLocal(rule.clone().into())).await?;
    emit_rules_changed(&app, &state).await;
    Ok(rule)
}

#[tauri::command]
#[specta::specta]
pub async fn rules_upsert_map_remote(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    rule: MapRemoteRuleDto,
) -> Result<MapRemoteRuleDto, IpcError> {
    upsert_entry(&state, RuleEntry::MapRemote(rule.clone().into())).await?;
    emit_rules_changed(&app, &state).await;
    Ok(rule)
}

#[tauri::command]
#[specta::specta]
pub async fn rules_upsert_rewrite(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    rule: RewriteRuleDto,
) -> Result<RewriteRuleDto, IpcError> {
    upsert_entry(&state, RuleEntry::Rewrite(rule.clone().into())).await?;
    emit_rules_changed(&app, &state).await;
    Ok(rule)
}

#[tauri::command]
#[specta::specta]
pub async fn rules_upsert_breakpoint(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    rule: BreakpointRuleDto,
) -> Result<BreakpointRuleDto, IpcError> {
    upsert_entry(&state, RuleEntry::Breakpoint(rule.clone().into())).await?;
    emit_rules_changed(&app, &state).await;
    Ok(rule)
}

#[tauri::command]
#[specta::specta]
pub async fn rules_upsert_script(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    rule: ScriptRuleDto,
) -> Result<ScriptRuleDto, IpcError> {
    upsert_entry(&state, RuleEntry::Script(rule.clone().into())).await?;
    emit_rules_changed(&app, &state).await;
    Ok(rule)
}

#[tauri::command]
#[specta::specta]
pub async fn rules_upsert_entry(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    entry: RuleEntryDto,
) -> Result<RuleSetDto, IpcError> {
    let core_entry: RuleEntry = entry.into();
    let sync_rp = matches!(core_entry, RuleEntry::ReverseProxy(_));
    upsert_entry(&state, core_entry).await?;
    if sync_rp && let HostBackend::Embedded(host_arc) = state.backend() {
        let guard = host_arc.read().await;
        if let Some(host) = guard.as_ref() {
            let _ = host.sync_reverse_proxies().await;
        }
    }
    emit_rules_changed(&app, &state).await;
    rules_list(state).await
}

#[tauri::command]
#[specta::specta]
pub async fn reverse_proxy_statuses(
    state: State<'_, DesktopHostState>,
) -> Result<Vec<ReverseProxyStatusDto>, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let list = host.sync_reverse_proxies().await?;
            Ok(list.into_iter().map(Into::into).collect())
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value("reverse_proxies_status", &json!({}))
                .await?;
            let list: Vec<ReverseProxyStatus> = val
                .get("reverse_proxies")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            Ok(list.into_iter().map(Into::into).collect())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn throttle_get(
    state: State<'_, DesktopHostState>,
) -> Result<ThrottleConfigDto, IpcError> {
    let rules = rules_list(state).await?;
    Ok(rules.throttle)
}

#[tauri::command]
#[specta::specta]
pub async fn throttle_update(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    config: ThrottleConfigDto,
) -> Result<ThrottleConfigDto, IpcError> {
    let core_cfg: ThrottleConfig = config.clone().into();
    upsert_entry(&state, RuleEntry::ThrottleSettings(core_cfg)).await?;
    emit_rules_changed(&app, &state).await;
    Ok(config)
}

#[tauri::command]
#[specta::specta]
pub async fn rules_delete(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    tool: RuleToolKindDto,
    rule_id: String,
) -> Result<(), IpcError> {
    let _ = tool;
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let _ = host.delete_rule(&rule_id)?;
        }
        HostBackend::Attached(client) => {
            let _ = client
                .post_rpc_value("rules_delete", &json!({ "rule_id": rule_id }))
                .await?;
        }
    }
    emit_rules_changed(&app, &state).await;
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn rules_reorder(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    tool: RuleToolKindDto,
    ordered_ids: Vec<String>,
) -> Result<(), IpcError> {
    let core_tool: RuleToolKind = tool.into();
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.reorder_rules(core_tool, &ordered_ids)?;
        }
        HostBackend::Attached(client) => {
            let _ = client
                .post_rpc_value(
                    "rules_reorder",
                    &json!({ "tool": core_tool, "ordered_ids": ordered_ids }),
                )
                .await?;
        }
    }
    emit_rules_changed(&app, &state).await;
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn rules_test_match(
    state: State<'_, DesktopHostState>,
    method: String,
    url: String,
    sample_headers: Vec<HeaderPairDto>,
) -> Result<RuleTestResultDto, IpcError> {
    let headers: Vec<HeaderPair> = sample_headers.into_iter().map(Into::into).collect();
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.test_rule_url_match(&method, &url, &headers)
                .map(Into::into)
                .map_err(Into::into)
        }
        HostBackend::Attached(client) => {
            let res: RuleTestResult = client
                .post_rpc(
                    "rules_test",
                    &json!({ "method": method, "url": url, "headers": headers }),
                )
                .await?;
            Ok(res.into())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn rules_import_charles_xml(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    xml_path: String,
) -> Result<RuleImportReportDto, IpcError> {
    let xml = fs::read_to_string(&xml_path).map_err(|e| IpcError::io(e.to_string()))?;
    let report = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.import_charles_xml(&xml)?
        }
        HostBackend::Attached(client) => {
            let rep: CharlesImportReport = client
                .post_rpc("rules_import_xml", &json!({ "xml": xml }))
                .await?;
            rep
        }
    };
    emit_rules_changed(&app, &state).await;
    Ok(report.into())
}

#[tauri::command]
#[specta::specta]
pub async fn rules_export_json(
    state: State<'_, DesktopHostState>,
    dest_path: String,
) -> Result<(), IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.rules()
                .save_json(&PathBuf::from(dest_path))
                .map_err(Into::into)
        }
        HostBackend::Attached(client) => {
            let cfg: RuleSetConfig = client.post_rpc("rules_list", &json!({})).await?;
            let text = serde_json::to_string_pretty(&cfg)
                .map_err(|e| IpcError::io(format!("serialize rules: {e}")))?;
            fs::write(&dest_path, text).map_err(|e| IpcError::io(e.to_string()))
        }
    }
}
