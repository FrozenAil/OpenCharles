use och_host::{BreakpointEdit, BreakpointResolution, PendingBreakpointInfo};
use serde_json::json;
use tauri::{AppHandle, State};
use tauri_specta::Event;

use crate::dto::{BreakpointEditDto, BreakpointPendingListDto, PendingBreakpointDto};
use crate::error::IpcError;
use crate::events::OchEvent;
use crate::state::{DesktopHostState, HostBackend};

async fn emit_status(app: &AppHandle, state: &DesktopHostState) {
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(app);
    }
}

#[tauri::command]
#[specta::specta]
pub async fn breakpoints_list_pending(
    state: State<'_, DesktopHostState>,
) -> Result<BreakpointPendingListDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let q = host.breakpoints();
            Ok(BreakpointPendingListDto {
                pending: q.list_pending().into_iter().map(Into::into).collect(),
                overflow_bypassed: q.overflow_bypassed_count(),
                timed_out: q.timed_out_count(),
            })
        }
        HostBackend::Attached(client) => {
            let val = client.post_rpc_value("breakpoints_list", &json!({})).await?;
            let pending_raw: Vec<PendingBreakpointInfo> = val
                .get("pending")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let overflow_bypassed = val
                .get("overflow_bypassed")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let timed_out = val.get("timed_out").and_then(|v| v.as_u64()).unwrap_or(0);
            Ok(BreakpointPendingListDto {
                pending: pending_raw
                    .into_iter()
                    .map(PendingBreakpointDto::from)
                    .collect(),
                overflow_bypassed,
                timed_out,
            })
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn breakpoints_execute(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    hit_id: u64,
    edit: BreakpointEditDto,
) -> Result<bool, IpcError> {
    let core_edit: BreakpointEdit = edit.into();
    let ok = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.breakpoints()
                .resolve(hit_id, BreakpointResolution::Execute(Box::new(core_edit)))
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value(
                    "breakpoints_resolve",
                    &json!({ "action": "execute", "hit_id": hit_id, "edit": core_edit }),
                )
                .await?;
            val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
        }
    };
    emit_status(&app, &state).await;
    Ok(ok)
}

#[tauri::command]
#[specta::specta]
pub async fn breakpoints_abort(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    hit_id: u64,
) -> Result<bool, IpcError> {
    let ok = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.breakpoints().resolve(hit_id, BreakpointResolution::Abort)
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value(
                    "breakpoints_resolve",
                    &json!({ "action": "abort", "hit_id": hit_id }),
                )
                .await?;
            val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
        }
    };
    emit_status(&app, &state).await;
    Ok(ok)
}

#[tauri::command]
#[specta::specta]
pub async fn breakpoints_execute_all(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
) -> Result<u32, IpcError> {
    let count = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.breakpoints().execute_all() as u32
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value("breakpoints_resolve", &json!({ "action": "execute_all" }))
                .await?;
            val.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as u32
        }
    };
    emit_status(&app, &state).await;
    Ok(count)
}

#[tauri::command]
#[specta::specta]
pub async fn breakpoints_abort_all(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
) -> Result<u32, IpcError> {
    let count = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.breakpoints().abort_all() as u32
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value("breakpoints_resolve", &json!({ "action": "abort_all" }))
                .await?;
            val.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as u32
        }
    };
    emit_status(&app, &state).await;
    Ok(count)
}
