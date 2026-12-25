use och_ai::{AiTraceRecord, NormalizedPrompt, PromptDiffReport};
use och_core::FlowId;
use serde_json::json;
use tauri::State;

use crate::dto::{AiPromptDiffDto, AiTraceDetailDto, default_ai_filter};
use crate::error::IpcError;
use crate::state::{DesktopHostState, HostBackend};

#[tauri::command]
#[specta::specta]
pub async fn ai_get_trace(
    state: State<'_, DesktopHostState>,
    flow_id: u64,
) -> Result<Option<AiTraceDetailDto>, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            Ok(host.get_ai_trace(FlowId(flow_id)).map(Into::into))
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value("ai_get_trace", &json!({ "flow_id": flow_id }))
                .await?;
            let trace: Option<AiTraceRecord> = val
                .get("trace")
                .filter(|v| !v.is_null())
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok());
            Ok(trace.map(Into::into))
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn ai_list_traces(
    state: State<'_, DesktopHostState>,
    limit: u32,
) -> Result<Vec<AiTraceDetailDto>, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            Ok(host
                .list_ai_traces(&default_ai_filter(limit))
                .into_iter()
                .map(Into::into)
                .collect())
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value("ai_list_traces", &json!({ "limit": limit }))
                .await?;
            let traces: Vec<AiTraceRecord> = val
                .get("traces")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            Ok(traces.into_iter().map(Into::into).collect())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn ai_diff_prompts(
    state: State<'_, DesktopHostState>,
    base_flow_id: u64,
    target_flow_id: u64,
) -> Result<AiPromptDiffDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let report = host.diff_ai_prompts(FlowId(base_flow_id), FlowId(target_flow_id))?;
            let base_prompt = host
                .get_ai_trace(FlowId(base_flow_id))
                .and_then(|r| r.prompt);
            let target_prompt = host
                .get_ai_trace(FlowId(target_flow_id))
                .and_then(|r| r.prompt);
            Ok(AiPromptDiffDto::from_report(
                base_flow_id,
                target_flow_id,
                report,
                base_prompt.as_ref(),
                target_prompt.as_ref(),
            ))
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value(
                    "ai_diff_prompts",
                    &json!({ "base_flow_id": base_flow_id, "target_flow_id": target_flow_id }),
                )
                .await?;
            let report: PromptDiffReport = serde_json::from_value(
                val.get("report").cloned().unwrap_or(serde_json::Value::Null),
            )
            .map_err(|e| IpcError::io(e.to_string()))?;
            let base_prompt: Option<NormalizedPrompt> = val
                .get("base_prompt")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok());
            let target_prompt: Option<NormalizedPrompt> = val
                .get("target_prompt")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok());
            Ok(AiPromptDiffDto::from_report(
                base_flow_id,
                target_flow_id,
                report,
                base_prompt.as_ref(),
                target_prompt.as_ref(),
            ))
        }
    }
}
