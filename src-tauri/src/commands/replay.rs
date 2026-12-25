use och_core::{FlowId, FlowSummary};
use och_host::{ComposeDraft, RepeatAdvancedParams};
use och_mcp::ReplayFlowParams;
use serde_json::json;
use tauri::State;

use crate::dto::{ComposeDraftDto, RepeatAdvancedReqDto, RepeatSummaryDto};
use crate::error::IpcError;
use crate::state::{DesktopHostState, HostBackend};

#[tauri::command]
#[specta::specta]
pub async fn flow_repeat(
    state: State<'_, DesktopHostState>,
    flow_id: u64,
) -> Result<u64, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let summary = host
                .replay_flow(ReplayFlowParams {
                    flow_id,
                    method: None,
                    path: None,
                    override_headers: Vec::new(),
                    body: None,
                })
                .await?;
            Ok(summary.id.as_u64())
        }
        HostBackend::Attached(client) => {
            let summary: FlowSummary = client
                .post_rpc("flow_replay", &json!({ "flow_id": flow_id }))
                .await?;
            Ok(summary.id.as_u64())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn flow_repeat_advanced(
    state: State<'_, DesktopHostState>,
    request_id: u32,
    req: RepeatAdvancedReqDto,
) -> Result<RepeatSummaryDto, IpcError> {
    let cancel_rx = state.register_cancel(request_id);
    let result = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                state.finish_cancel(request_id);
                return Err(IpcError::io("host unavailable"));
            };
            host.repeat_advanced(
                RepeatAdvancedParams {
                    flow_id: req.flow_id,
                    iterations: req.iterations,
                    concurrency: req.concurrency,
                    delay_ms: req.delay_ms,
                },
                cancel_rx,
            )
            .await
        }
        HostBackend::Attached(_) => {
            state.finish_cancel(request_id);
            return Err(IpcError::invalid_input(
                "Repeat Advanced is currently available in Embedded mode",
            ));
        }
    };
    state.finish_cancel(request_id);
    result.map(Into::into).map_err(Into::into)
}

#[tauri::command]
#[specta::specta]
pub async fn flow_compose_init(
    state: State<'_, DesktopHostState>,
    source_flow_id: Option<u64>,
    curl_text: Option<String>,
) -> Result<ComposeDraftDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.compose_init(source_flow_id.map(FlowId), curl_text.as_deref())
                .await
                .map(Into::into)
                .map_err(Into::into)
        }
        HostBackend::Attached(client) => {
            let draft: ComposeDraft = client
                .post_rpc(
                    "compose_init",
                    &json!({ "source_flow_id": source_flow_id, "curl_text": curl_text }),
                )
                .await?;
            Ok(draft.into())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn flow_compose_execute(
    state: State<'_, DesktopHostState>,
    draft: ComposeDraftDto,
) -> Result<u64, IpcError> {
    let core_draft: ComposeDraft = draft.into();
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let summary = host.compose_execute(core_draft).await?;
            Ok(summary.id.as_u64())
        }
        HostBackend::Attached(client) => {
            let val = serde_json::to_value(core_draft)
                .map_err(|e| IpcError::invalid_input(e.to_string()))?;
            let summary: FlowSummary = client.post_rpc("compose_execute", &val).await?;
            Ok(summary.id.as_u64())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn flow_export_curl(
    state: State<'_, DesktopHostState>,
    flow_id: u64,
    redacted: bool,
) -> Result<String, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.export_curl(FlowId(flow_id), redacted)
                .await
                .map_err(Into::into)
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value(
                    "export_curl",
                    &json!({ "flow_id": flow_id, "redacted": redacted }),
                )
                .await?;
            Ok(val
                .get("curl")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string())
        }
    }
}
