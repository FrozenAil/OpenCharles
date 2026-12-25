use std::path::PathBuf;

use och_core::FlowId;
use och_host::{GrpcFlowInspection, ProtoWorkspaceConfig, StreamFrameRecord};
use serde_json::json;
use tauri::{AppHandle, State};
use tauri_specta::Event;

use crate::dto::{
    GrpcFlowInspectionDto, ProtoStatusDto, ProtoWorkspaceDto, StreamFramePageDto,
};
use crate::error::IpcError;
use crate::events::OchEvent;
use crate::state::{DesktopHostState, HostBackend};

fn parse_proto_status_json(val: &serde_json::Value) -> ProtoStatusDto {
    let config: ProtoWorkspaceConfig = val
        .get("config")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let loaded_files = val
        .get("loaded_files")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let last_error = val
        .get("last_error")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    ProtoStatusDto {
        config: config.into(),
        loaded_files,
        last_error,
    }
}

#[tauri::command]
#[specta::specta]
pub async fn proto_status(state: State<'_, DesktopHostState>) -> Result<ProtoStatusDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let reg = host.proto().registry();
            Ok(ProtoStatusDto {
                config: reg.config().into(),
                loaded_files: reg.loaded_file_count() as u32,
                last_error: reg.last_error(),
            })
        }
        HostBackend::Attached(client) => {
            let val = client.post_rpc_value("proto_status", &json!({})).await?;
            Ok(parse_proto_status_json(&val))
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn proto_set_workspace(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    workspace: ProtoWorkspaceDto,
) -> Result<ProtoStatusDto, IpcError> {
    let out = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let roots: Vec<PathBuf> = workspace.roots.into_iter().map(PathBuf::from).collect();
            let files: Vec<PathBuf> = workspace.files.into_iter().map(PathBuf::from).collect();
            let loaded = host.proto().set_workspace(roots, files)? as u32;
            let reg = host.proto().registry();
            ProtoStatusDto {
                config: reg.config().into(),
                loaded_files: loaded,
                last_error: reg.last_error(),
            }
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value(
                    "proto_set_workspace",
                    &json!({ "roots": workspace.roots, "files": workspace.files }),
                )
                .await?;
            parse_proto_status_json(&val)
        }
    };
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(out)
}

#[tauri::command]
#[specta::specta]
pub async fn proto_reload(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
) -> Result<ProtoStatusDto, IpcError> {
    let out = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let loaded = host.proto().reload()? as u32;
            let reg = host.proto().registry();
            ProtoStatusDto {
                config: reg.config().into(),
                loaded_files: loaded,
                last_error: reg.last_error(),
            }
        }
        HostBackend::Attached(client) => {
            let val = client.post_rpc_value("proto_reload", &json!({})).await?;
            parse_proto_status_json(&val)
        }
    };
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(out)
}

#[tauri::command]
#[specta::specta]
pub async fn grpc_inspect_flow(
    state: State<'_, DesktopHostState>,
    flow_id: u64,
    redacted_preview: bool,
) -> Result<GrpcFlowInspectionDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let inspection = host
                .inspect_grpc_flow(FlowId(flow_id), redacted_preview)
                .await?;
            Ok(inspection.into())
        }
        HostBackend::Attached(client) => {
            let inspection: GrpcFlowInspection = client
                .post_rpc(
                    "grpc_inspect",
                    &json!({ "flow_id": flow_id, "redacted": redacted_preview }),
                )
                .await?;
            Ok(inspection.into())
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn frames_read(
    state: State<'_, DesktopHostState>,
    flow_id: u64,
    offset: u64,
    limit: u32,
    redacted_preview: bool,
) -> Result<StreamFramePageDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            let (total, frames) = host.read_stream_frames(
                FlowId(flow_id),
                offset as usize,
                limit as usize,
                redacted_preview,
            )?;
            Ok(StreamFramePageDto {
                total,
                offset,
                frames: frames.into_iter().map(Into::into).collect(),
            })
        }
        HostBackend::Attached(client) => {
            let val = client
                .post_rpc_value(
                    "frames_read",
                    &json!({
                        "flow_id": flow_id,
                        "offset": offset,
                        "limit": limit,
                        "redacted": redacted_preview,
                    }),
                )
                .await?;
            let total = val.get("total").and_then(|v| v.as_u64()).unwrap_or(0);
            let frames: Vec<StreamFrameRecord> = val
                .get("frames")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            Ok(StreamFramePageDto {
                total,
                offset,
                frames: frames.into_iter().map(Into::into).collect(),
            })
        }
    }
}
