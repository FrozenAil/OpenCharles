use och_core::{BodyPart, FlowDetail, FlowId};
use serde_json::json;
use tauri::{AppHandle, State};
use tauri_specta::Event;

use crate::dto::{
    BodyPartDto, FlowDetailDto, HostStatusDto, StructuredBodyInspectionDto, ViewportQueryDto,
    format_provider_name,
};
use crate::error::IpcError;
use crate::events::OchEvent;
use crate::state::{DesktopHostState, HostBackend};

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
    let result = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.set_recording(enabled)
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value("recording_set", &json!({ "enabled": enabled }))
                .await?;
            val.get("recording").and_then(|v| v.as_bool()).unwrap_or(enabled)
        }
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
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.clear_session_full(false).await?;
        }
        HostBackend::Attached(client) => {
            let _ = client.post_rpc_value("session_clear", &json!({})).await?;
        }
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
    let core_q: och_core::ViewportQuery = query.into();
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.set_viewport_query(core_q);
        }
        HostBackend::Attached(client) => {
            *state.attached_query_arc().write() = core_q.clone();
            let _ = client.set_viewport_query_and_fetch(&core_q).await?;
        }
    }
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn flow_get_detail(
    state: State<'_, DesktopHostState>,
    flow_id: u64,
    redacted_preview: bool,
) -> Result<Option<FlowDetailDto>, IpcError> {
    let (detail, ai_provider) = match state.backend() {
        HostBackend::Embedded(host_arc) => {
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
            (detail, ai_provider)
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value(
                    "flow_detail",
                    &json!({ "flow_id": flow_id, "redacted": redacted_preview }),
                )
                .await?;
            let Some(d_val) = val.get("detail").filter(|v| !v.is_null()) else {
                return Ok(None);
            };
            let detail: FlowDetail = serde_json::from_value(d_val.clone())
                .map_err(|e| IpcError::io(format!("decode flow detail: {e}")))?;
            let ai_provider = val
                .get("ai_provider")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            (detail, ai_provider)
        }
    };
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
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let ids = host.storage().search_fts(&query, limit as usize).await?;
            Ok(ids.into_iter().map(|id| id.as_u64()).collect())
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value("flow_search_fts", &json!({ "query": query, "limit": limit }))
                .await?;
            let ids: Vec<u64> = val
                .get("ids")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            Ok(ids)
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn inspect_structured_body(
    state: State<'_, DesktopHostState>,
    flow_id: u64,
    part: BodyPartDto,
    redacted_preview: bool,
) -> Result<StructuredBodyInspectionDto, IpcError> {
    let core_part: BodyPart = part.into();
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let info = host
                .inspect_structured_body(FlowId(flow_id), core_part, redacted_preview)
                .await?;
            Ok(info.into())
        }
        HostBackend::Attached(client) => {
            let info = client
                .inspect_structured_body(FlowId(flow_id), core_part, redacted_preview)
                .await?;
            Ok(info.into())
        }
    }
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
