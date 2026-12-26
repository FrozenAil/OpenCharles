use serde::{Deserialize, Serialize};
use specta::Type;
use tauri_specta::Event;

use crate::dto::HostStatusDto;

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize, Type, Event)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum OchEvent {
    HostStatusChanged { status: HostStatusDto },
    SslPinningBypassed { host: String, reason: String },
    WatchdogRecoveredProxy { restored: bool },
    RulesChanged { active_count: u32 },
}
