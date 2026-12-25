use std::fs;
use std::path::PathBuf;

use och_core::HeaderPair;
use och_rules::RuleEntry;
use tauri::{AppHandle, State};
use tauri_specta::Event;

use crate::dto::{
    HeaderPairDto, MapLocalRuleDto, MapRemoteRuleDto, RewriteRuleDto, RuleImportReportDto,
    RuleSetDto, RuleTestResultDto, RuleToolKindDto,
};
use crate::error::IpcError;
use crate::events::OchEvent;
use crate::state::DesktopHostState;

async fn emit_rules_changed(app: &AppHandle, state: &DesktopHostState) {
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::RulesChanged {
            active_count: status.active_rules_count,
        })
        .emit(app);
        let _ = (OchEvent::HostStatusChanged { status }).emit(app);
    }
}

#[tauri::command]
#[specta::specta]
pub async fn rules_list(state: State<'_, DesktopHostState>) -> Result<RuleSetDto, IpcError> {
    let host_arc = state.host_arc();
    let guard = host_arc.read().await;
    let Some(host) = guard.as_ref() else {
        return Err(IpcError::io("host unavailable"));
    };
    Ok(host.list_rules().into())
}

#[tauri::command]
#[specta::specta]
pub async fn rules_set_tool_enabled(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    tool: RuleToolKindDto,
    enabled: bool,
) -> Result<(), IpcError> {
    {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        host.set_rule_tool_enabled(tool.into(), enabled)?;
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
    let out = {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        host.upsert_rule(RuleEntry::MapLocal(rule.clone().into()))?;
        rule
    };
    emit_rules_changed(&app, &state).await;
    Ok(out)
}

#[tauri::command]
#[specta::specta]
pub async fn rules_upsert_map_remote(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    rule: MapRemoteRuleDto,
) -> Result<MapRemoteRuleDto, IpcError> {
    let out = {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        host.upsert_rule(RuleEntry::MapRemote(rule.clone().into()))?;
        rule
    };
    emit_rules_changed(&app, &state).await;
    Ok(out)
}

#[tauri::command]
#[specta::specta]
pub async fn rules_upsert_rewrite(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    rule: RewriteRuleDto,
) -> Result<RewriteRuleDto, IpcError> {
    let out = {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        host.upsert_rule(RuleEntry::Rewrite(rule.clone().into()))?;
        rule
    };
    emit_rules_changed(&app, &state).await;
    Ok(out)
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
    {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        let _ = host.delete_rule(&rule_id)?;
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
    {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        host.reorder_rules(tool.into(), &ordered_ids)?;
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
    let host_arc = state.host_arc();
    let guard = host_arc.read().await;
    let Some(host) = guard.as_ref() else {
        return Err(IpcError::io("host unavailable"));
    };
    let headers: Vec<HeaderPair> = sample_headers.into_iter().map(Into::into).collect();
    host.test_rule_url_match(&method, &url, &headers)
        .map(Into::into)
        .map_err(Into::into)
}

#[tauri::command]
#[specta::specta]
pub async fn rules_import_charles_xml(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    xml_path: String,
) -> Result<RuleImportReportDto, IpcError> {
    let xml = fs::read_to_string(&xml_path).map_err(|e| IpcError::io(e.to_string()))?;
    let report = {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        host.import_charles_xml(&xml)?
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
    let host_arc = state.host_arc();
    let guard = host_arc.read().await;
    let Some(host) = guard.as_ref() else {
        return Err(IpcError::io("host unavailable"));
    };
    host.rules()
        .save_json(&PathBuf::from(dest_path))
        .map_err(Into::into)
}
