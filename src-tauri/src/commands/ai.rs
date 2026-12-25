use och_core::FlowId;
use tauri::State;

use crate::dto::{AiPromptDiffDto, AiTraceDetailDto, default_ai_filter};
use crate::error::IpcError;
use crate::state::DesktopHostState;

#[tauri::command]
#[specta::specta]
pub async fn ai_get_trace(
    state: State<'_, DesktopHostState>,
    flow_id: u64,
) -> Result<Option<AiTraceDetailDto>, IpcError> {
    let host_arc = state.host_arc();
    let guard = host_arc.read().await;
    let Some(host) = guard.as_ref() else {
        return Err(IpcError::io("host unavailable"));
    };
    Ok(host.get_ai_trace(FlowId(flow_id)).map(Into::into))
}

#[tauri::command]
#[specta::specta]
pub async fn ai_list_traces(
    state: State<'_, DesktopHostState>,
    limit: u32,
) -> Result<Vec<AiTraceDetailDto>, IpcError> {
    let host_arc = state.host_arc();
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

#[tauri::command]
#[specta::specta]
pub async fn ai_diff_prompts(
    state: State<'_, DesktopHostState>,
    base_flow_id: u64,
    target_flow_id: u64,
) -> Result<AiPromptDiffDto, IpcError> {
    let host_arc = state.host_arc();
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
