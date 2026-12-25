use och_host::{OCH_SCRIPT_DTS, ScriptLogEntry};
use serde_json::json;
use tauri::State;

use crate::dto::ScriptLogEntryDto;
use crate::error::IpcError;
use crate::state::{DesktopHostState, HostBackend};

#[tauri::command]
#[specta::specta]
pub async fn script_get_dts() -> Result<String, IpcError> {
    Ok(OCH_SCRIPT_DTS.to_string())
}

#[tauri::command]
#[specta::specta]
pub async fn script_logs_list(
    state: State<'_, DesktopHostState>,
    rule_id: Option<String>,
) -> Result<Vec<ScriptLogEntryDto>, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let entries = if let Some(ref rid) = rule_id {
                host.scripts().get_logs(rid)
            } else {
                let mut all: Vec<ScriptLogEntry> = host
                    .scripts()
                    .logs()
                    .list_all()
                    .into_values()
                    .flatten()
                    .collect();
                all.sort_by_key(|e| e.timestamp_ms);
                all
            };
            Ok(entries.into_iter().map(Into::into).collect())
        }
        HostBackend::Attached(client) => {
            let body = if let Some(ref rid) = rule_id {
                json!({ "rule_id": rid })
            } else {
                json!({})
            };
            let val = client.post_rpc_value("script_logs", &body).await?;
            let entries: Vec<ScriptLogEntry> = if rule_id.is_some() {
                val.get("logs")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default()
            } else {
                let map: std::collections::HashMap<String, Vec<ScriptLogEntry>> = val
                    .get("logs")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                let mut all: Vec<ScriptLogEntry> = map.into_values().flatten().collect();
                all.sort_by_key(|e| e.timestamp_ms);
                all
            };
            Ok(entries.into_iter().map(Into::into).collect())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn script_logs_clear(
    state: State<'_, DesktopHostState>,
    rule_id: Option<String>,
) -> Result<(), IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.scripts().logs().clear(rule_id.as_deref());
            Ok(())
        }
        HostBackend::Attached(client) => {
            let _ = client
                .post_rpc_value("script_logs_clear", &json!({ "rule_id": rule_id }))
                .await?;
            Ok(())
        }
    }
}
