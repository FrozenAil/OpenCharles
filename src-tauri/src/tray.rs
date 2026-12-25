use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_specta::Event;

use crate::events::OchEvent;
use crate::state::DesktopHostState;

pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "Show OpenCharles", true, None::<&str>)?;
    let copy_proxy = MenuItem::with_id(
        app,
        "copy_proxy",
        "Copy Proxy URL (127.0.0.1:8888)",
        true,
        None::<&str>,
    )?;
    let toggle_rec = MenuItem::with_id(app, "toggle_recording", "Toggle Recording", true, None::<&str>)?;
    let toggle_proxy = MenuItem::with_id(
        app,
        "toggle_system_proxy",
        "Toggle System Proxy (DryRun unless env set)",
        true,
        None::<&str>,
    )?;
    let copy_mcp = MenuItem::with_id(
        app,
        "copy_mcp_claude",
        "MCP Server — Copy Claude Code Command",
        true,
        None::<&str>,
    )?;
    let clear_item = MenuItem::with_id(app, "clear_session", "Clear Current Session", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit OpenCharles", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &show_item,
            &copy_proxy,
            &PredefinedMenuItem::separator(app)?,
            &toggle_rec,
            &toggle_proxy,
            &copy_mcp,
            &PredefinedMenuItem::separator(app)?,
            &clear_item,
            &quit_item,
        ],
    )?;

    let icon_bytes = include_bytes!("../icons/tray-icon.png");
    let icon = Image::from_bytes(icon_bytes)?;

    TrayIconBuilder::with_id("opencharles-tray")
        .icon(icon)
        .tooltip("OpenCharles")
        .menu(&menu)
        .on_menu_event(|app, event| {
            let id = event.id().as_ref().to_string();
            let app_clone = app.clone();
            match id.as_str() {
                "show" => {
                    if let Some(win) = app.get_webview_window("main") {
                        let _ = win.show();
                        let _ = win.set_focus();
                    }
                }
                "copy_proxy" => {
                    tauri::async_runtime::spawn(async move {
                        let state = app_clone.state::<DesktopHostState>();
                        if let Ok(st) = state.status_dto().await {
                            let _ = app_clone
                                .clipboard()
                                .write_text(format!("http://{}", st.listen_addr));
                        }
                    });
                }
                "toggle_recording" => {
                    tauri::async_runtime::spawn(async move {
                        let state = app_clone.state::<DesktopHostState>();
                        match state.backend() {
                            crate::state::HostBackend::Embedded(host_arc) => {
                                if let Some(host) = host_arc.read().await.as_ref() {
                                    let next = !host.is_recording();
                                    host.set_recording(next);
                                }
                            }
                            crate::state::HostBackend::Attached(client) => {
                                if let Ok(st) = state.status_dto().await {
                                    let _ = client
                                        .post_rpc_value(
                                            "recording_set",
                                            &serde_json::json!({ "enabled": !st.recording }),
                                        )
                                        .await;
                                }
                            }
                        }
                        if let Ok(status) = state.status_dto().await {
                            let _ = (OchEvent::HostStatusChanged { status }).emit(&app_clone);
                        }
                    });
                }
                "toggle_system_proxy" => {
                    tauri::async_runtime::spawn(async move {
                        let state = app_clone.state::<DesktopHostState>();
                        {
                            let mut mgr = state.proxy_capture().lock();
                            let next = !mgr.status().enabled;
                            let _ = mgr.set_enabled(next);
                        }
                        if let Ok(status) = state.status_dto().await {
                            let _ = (OchEvent::HostStatusChanged { status }).emit(&app_clone);
                        }
                    });
                }
                "copy_mcp_claude" => {
                    tauri::async_runtime::spawn(async move {
                        let state = app_clone.state::<DesktopHostState>();
                        if let Some(host_arc) = state.host_arc() {
                            if let Some(host) = host_arc.read().await.as_ref() {
                                let snips = host.mcp_client_snippets();
                                let _ = app_clone.clipboard().write_text(snips.claude_code_cli);
                            }
                        } else {
                            let _ = app_clone
                                .clipboard()
                                .write_text("claude mcp add opencharles -- \"och\" mcp".to_string());
                        }
                    });
                }
                "clear_session" => {
                    tauri::async_runtime::spawn(async move {
                        let state = app_clone.state::<DesktopHostState>();
                        match state.backend() {
                            crate::state::HostBackend::Embedded(host_arc) => {
                                if let Some(host) = host_arc.read().await.as_ref() {
                                    let _ = host.clear_session_full(false).await;
                                }
                            }
                            crate::state::HostBackend::Attached(client) => {
                                let _ = client
                                    .post_rpc_value("session_clear", &serde_json::json!({}))
                                    .await;
                            }
                        }
                        if let Ok(status) = state.status_dto().await {
                            let _ = (OchEvent::HostStatusChanged { status }).emit(&app_clone);
                        }
                    });
                }
                "quit" => {
                    tauri::async_runtime::spawn(async move {
                        let state = app_clone.state::<DesktopHostState>();
                        state.shutdown().await;
                        app_clone.exit(0);
                    });
                }
                _ => {}
            }
        })
        .build(app)?;

    Ok(())
}
