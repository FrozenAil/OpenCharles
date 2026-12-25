use std::time::Duration;

use och_core::FlowId;
use tauri::State;
use tauri::ipc::{Channel, InvokeResponseBody};

use crate::dto::ViewportQueryDto;
use crate::error::IpcError;
use crate::state::{DesktopHostState, HostBackend};

/// Raw binary `OCHV v1.1` viewport stream command.
/// Bypassed from `tauri-specta` so `InvokeResponseBody::Raw` transfers directly as `ArrayBuffer`
/// without degrading into JSON integer arrays.
#[tauri::command]
pub async fn viewport_subscribe(
    state: State<'_, DesktopHostState>,
    subscription_id: u32,
    initial_query: ViewportQueryDto,
    on_frame: Channel<InvokeResponseBody>,
) -> Result<(), IpcError> {
    let mut cancel_rx = state.register_viewport_sub(subscription_id);
    let core_query: och_core::ViewportQuery = initial_query.into();

    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let (initial_frame, mut rx) = {
                let guard = host_arc.read().await;
                let Some(host) = guard.as_ref() else {
                    return Err(IpcError::io("host unavailable"));
                };
                host.set_viewport_query(core_query);
                let frame = host.current_viewport_frame();
                let rx = host.subscribe_viewport_frames();
                (frame, rx)
            };

            let _ = on_frame.send(InvokeResponseBody::Raw(initial_frame.to_vec()));

            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => {
                            if *cancel_rx.borrow() {
                                break;
                            }
                        }
                        msg = rx.recv() => {
                            match msg {
                                Ok(bytes) => {
                                    if on_frame.send(InvokeResponseBody::Raw(bytes.to_vec())).is_err() {
                                        break;
                                    }
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                    let guard = host_arc.read().await;
                                    if let Some(host) = guard.as_ref() {
                                        let frame = host.current_viewport_frame();
                                        if on_frame.send(InvokeResponseBody::Raw(frame.to_vec())).is_err() {
                                            break;
                                        }
                                    } else {
                                        break;
                                    }
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            });
        }
        HostBackend::Attached(client) => {
            *state.attached_query_arc().write() = core_query.clone();
            let initial_frame = client.set_viewport_query_and_fetch(&core_query).await?;
            let _ = on_frame.send(InvokeResponseBody::Raw(initial_frame.to_vec()));
            let mut last_bytes = initial_frame;
            tauri::async_runtime::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(120));
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => {
                            if *cancel_rx.borrow() {
                                break;
                            }
                        }
                        _ = interval.tick() => {
                            match client.fetch_viewport_frame().await {
                                Ok(bytes) => {
                                    if bytes != last_bytes {
                                        last_bytes = bytes.clone();
                                        if on_frame.send(InvokeResponseBody::Raw(bytes.to_vec())).is_err() {
                                            break;
                                        }
                                    }
                                }
                                Err(_) => {
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }
    }

    Ok(())
}

/// Raw binary single-flow streaming channel for active SSE / AI responses and WS/gRPC frame counts.
#[tauri::command]
pub async fn active_stream_subscribe(
    state: State<'_, DesktopHostState>,
    flow_id: u64,
    on_chunk: Channel<InvokeResponseBody>,
) -> Result<(), IpcError> {
    let mut cancel_rx = state.replace_active_stream_sub();
    let backend = state.backend();

    tauri::async_runtime::spawn(async move {
        let mut last_len = 0usize;
        let mut last_frame_total = 0u64;
        let mut interval = tokio::time::interval(Duration::from_millis(80));
        loop {
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    match &backend {
                        HostBackend::Embedded(host_arc) => {
                            let guard = host_arc.read().await;
                            let Some(host) = guard.as_ref() else {
                                break;
                            };
                            if let Some(trace) = host.get_ai_trace(FlowId(flow_id)) {
                                let combined_len = trace.thinking_text.len() + trace.assistant_text.len();
                                if combined_len != last_len {
                                    last_len = combined_len;
                                    if let Ok(json) = serde_json::to_vec(&trace)
                                        && on_chunk.send(InvokeResponseBody::Raw(json)).is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            if let Some(summary) = host.frame_store().summary(FlowId(flow_id))
                                && summary.total_frames != last_frame_total
                            {
                                last_frame_total = summary.total_frames;
                                let pending_bp = host.breakpoints().pending_count();
                                if let Ok(json) = serde_json::to_vec(&serde_json::json!({
                                    "stream_frames_total": summary.total_frames,
                                    "pending_breakpoints": pending_bp,
                                }))
                                    && on_chunk.send(InvokeResponseBody::Raw(json)).is_err()
                                {
                                    break;
                                }
                            }
                            if let Some(summary) = host.storage().l1().get(FlowId(flow_id))
                                && !summary.paused
                                && summary.state != och_core::FlowState::Streaming
                                && summary.state != och_core::FlowState::Pending
                            {
                                break;
                            }
                        }
                        HostBackend::Attached(_) => {
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(())
}
