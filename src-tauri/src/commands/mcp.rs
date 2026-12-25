use std::net::SocketAddr;

use tauri::{AppHandle, State};
use tauri_specta::Event;

use crate::dto::{McpClientSnippetsDto, McpStatusDto};
use crate::error::IpcError;
use crate::events::OchEvent;
use crate::state::DesktopHostState;

#[tauri::command]
#[specta::specta]
pub async fn mcp_status(state: State<'_, DesktopHostState>) -> Result<McpStatusDto, IpcError> {
    state.mcp_status_dto().await.map_err(Into::into)
}

#[tauri::command]
#[specta::specta]
pub async fn mcp_set_enabled(
    app: AppHandle,
    state: State<'_, DesktopHostState>,
    enabled: bool,
) -> Result<McpStatusDto, IpcError> {
    {
        let host_arc = state.host_arc();
        let mut guard = host_arc.write().await;
        let Some(host) = guard.as_mut() else {
            return Err(IpcError::io("host unavailable"));
        };
        if enabled {
            let bind_addr = SocketAddr::from(([127, 0, 0, 1], 18889));
            let discovery = Some(state.discovery_path().clone());
            host.start_mcp_http(bind_addr, discovery).await?;
        } else {
            host.stop_mcp_http().await;
        }
    }
    let mcp = state.mcp_status_dto().await?;
    if let Ok(status) = state.status_dto().await {
        let _ = (OchEvent::HostStatusChanged { status }).emit(&app);
    }
    Ok(mcp)
}

#[tauri::command]
#[specta::specta]
pub async fn mcp_get_client_snippets(
    state: State<'_, DesktopHostState>,
) -> Result<McpClientSnippetsDto, IpcError> {
    let host_arc = state.host_arc();
    let guard = host_arc.read().await;
    let Some(host) = guard.as_ref() else {
        return Err(IpcError::io("host unavailable"));
    };
    Ok(host.mcp_client_snippets().into())
}
