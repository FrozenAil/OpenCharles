use std::path::PathBuf;

use och_host::SessionExportParams;
use tauri::State;

use crate::dto::{SessionExportReportDto, SessionExportReqDto, SessionImportReportDto};
use crate::error::IpcError;
use crate::state::{DesktopHostState, HostBackend};

#[tauri::command]
#[specta::specta]
pub async fn session_export(
    state: State<'_, DesktopHostState>,
    request_id: u32,
    req: SessionExportReqDto,
) -> Result<SessionExportReportDto, IpcError> {
    let _cancel_rx = state.register_cancel(request_id);
    let result = match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                state.finish_cancel(request_id);
                return Err(IpcError::io("host unavailable"));
            };
            host.export_session(SessionExportParams {
                format: req.format.into(),
                scope: req.scope.into(),
                dest_path: PathBuf::from(req.dest_path),
                selected_flow_ids: req.selected_flow_ids,
                focus_hosts: req.focus_hosts,
                redacted: req.redacted,
            })
            .await
        }
        HostBackend::Attached(_) => {
            state.finish_cancel(request_id);
            return Err(IpcError::invalid_input(
                "Session export is currently available in Embedded mode",
            ));
        }
    };
    state.finish_cancel(request_id);
    result.map(Into::into).map_err(Into::into)
}

#[tauri::command]
#[specta::specta]
pub async fn session_import(
    state: State<'_, DesktopHostState>,
    file_path: String,
) -> Result<SessionImportReportDto, IpcError> {
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            host.import_session(&PathBuf::from(file_path))
                .await
                .map(Into::into)
                .map_err(Into::into)
        }
        HostBackend::Attached(_) => Err(IpcError::invalid_input(
            "Session import is currently available in Embedded mode",
        )),
    }
}
