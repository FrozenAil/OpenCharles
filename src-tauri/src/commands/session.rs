use och_core::FlowId;
use tauri::{AppHandle, State};
use tauri_specta::Event;

use crate::dto::{FlowDetailDto, HostStatusDto, ViewportQueryDto, format_provider_name};
use crate::error::IpcError;
use crate::events::OchEvent;
use crate::state::DesktopHostState;

#[tauri::command]
#[specta::specta]
pub async fn host_status(state: State<'_, DesktopHostState>) -> Result<HostStatusDto, IpcError> {
    state.status_dto().await.map_err(Into::into)
}

#[tauri::command]
#[specta::specta]
pub async fn recording_set(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    enabled: bool,
) -> Result<bool, IpcError> {
    let result = {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        host.set_recording(enabled)
    };
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(result)
}

#[tauri::command]
#[specta::specta]
pub async fn session_clear(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
) -> Result<(), IpcError> {
    {
        let host_arc = state.host_arc();
        let guard = host_arc.read().await;
        let Some(host) = guard.as_ref() else {
            return Err(IpcError::io("host unavailable"));
        };
        host.clear_session_full(false).await?;
    }
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn viewport_set_query(
    state: State<'_, DesktopHostState>,
    query: ViewportQueryDto,
) -> Result<(), IpcError> {
    let host_arc = state.host_arc();
    let guard = host_arc.read().await;
    let Some(host) = guard.as_ref() else {
        return Err(IpcError::io("host unavailable"));
    };
    host.set_viewport_query(query.into());
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn flow_get_detail(
    state: State<'_, DesktopHostState>,
    flow_id: u64,
    redacted_preview: bool,
) -> Result<Option<FlowDetailDto>, IpcError> {
    let host_arc = state.host_arc();
    let guard = host_arc.read().await;
    let Some(host) = guard.as_ref() else {
        return Err(IpcError::io("host unavailable"));
    };
    let Some(detail) = host
        .get_flow_detail_for_ui(FlowId(flow_id), redacted_preview)
        .await?
    else {
        return Ok(None);
    };
    let ai_provider = host
        .get_ai_trace(FlowId(flow_id))
        .map(|t| format_provider_name(t.provider));
    let rule_badge = detail
        .response_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("x-opencharles-mock"))
        .map(|h| format!("Mock: {}", h.value));
    Ok(Some(FlowDetailDto::from_detail(
        detail,
        ai_provider,
        rule_badge,
    )))
}

#[tauri::command]
#[specta::specta]
pub async fn flow_search_fts(
    state: State<'_, DesktopHostState>,
    query: String,
    limit: u32,
) -> Result<Vec<u64>, IpcError> {
    let host_arc = state.host_arc();
    let guard = host_arc.read().await;
    let Some(host) = guard.as_ref() else {
        return Err(IpcError::io("host unavailable"));
    };
    let ids = host.storage().search_fts(&query, limit as usize).await?;
    Ok(ids.into_iter().map(|id| id.as_u64()).collect())
}

#[tauri::command]
#[specta::specta]
pub async fn cancel_request(
    state: State<'_, DesktopHostState>,
    request_id: u32,
) -> Result<(), IpcError> {
    state.cancel_request(request_id);
    Ok(())
}
