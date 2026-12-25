use std::net::SocketAddr;

use tauri::{AppHandle, State};
use tauri_specta::Event;

use crate::dto::{McpClientSnippetsDto, McpStatusDto};
use crate::error::IpcError;
use crate::events::OchEvent;
use crate::state::{DesktopHostState, HostBackend};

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
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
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
        HostBackend::Attached(_) => {
            return Err(IpcError::invalid_input(
                "MCP HTTP server lifecycle is managed by the attached opencharlesd daemon",
            ));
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
    match state.backend() {
        HostBackend::Embedded(host_arc) => {
            let guard = host_arc.read().await;
            let Some(host) = guard.as_ref() else {
                return Err(IpcError::io("host unavailable"));
            };
            Ok(host.mcp_client_snippets().into())
        }
        HostBackend::Attached(client) => {
            let port = client
                .mcp_addr()
                .and_then(|a| a.rsplit(':').next())
                .unwrap_or("18889");
            Ok(McpClientSnippetsDto {
                claude_code_cli: "claude mcp add opencharles -- \"och\" mcp".to_string(),
                cursor_mcp_json: serde_json::to_string_pretty(&serde_json::json!({
                    "mcpServers": {
                        "opencharles": {
                            "command": "och",
                            "args": ["mcp"]
                        }
                    }
                }))
                .unwrap_or_default(),
                codex_toml: "[mcp_servers.opencharles]\ncommand = \"och\"\nargs = [\"mcp\"]\n"
                    .to_string(),
                streamable_http_url: format!("http://127.0.0.1:{port}/mcp"),
            })
        }
    }
}
