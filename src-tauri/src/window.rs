use tauri::{AppHandle, Manager, Window, WindowEvent};

use crate::state::DesktopHostState;

pub fn handle_window_event(window: &Window, event: &WindowEvent) {
    if let WindowEvent::CloseRequested { api, .. } = event {
        let state = window.app_handle().state::<DesktopHostState>();
        if !state.is_quitting() {
            api.prevent_close();
            let _ = window.hide();
        }
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
}
