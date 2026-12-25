use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use och_core::{OchError, now_epoch_ms};
use serde::{Deserialize, Serialize};

/// Discovery metadata written to `~/.opencharles/mcp-discovery.json` (or configured override).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpDiscoveryInfo {
    pub pid: u32,
    pub transport: String,
    pub listen_addr: String,
    pub endpoint: String,
    pub started_at_ms: u64,
}

impl McpDiscoveryInfo {
    pub fn for_http(listen_addr: SocketAddr) -> Self {
        Self {
            pid: std::process::id(),
            transport: "streamable-http".to_string(),
            listen_addr: listen_addr.to_string(),
            endpoint: format!("http://{listen_addr}/mcp"),
            started_at_ms: now_epoch_ms(),
        }
    }
}

/// Returns default user discovery path `~/.opencharles/mcp-discovery.json`.
/// Never called automatically inside tests — tests must pass explicit temp paths.
pub fn default_user_discovery_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".opencharles").join("mcp-discovery.json"))
}

pub fn write_discovery_file(path: &Path, info: &McpDiscoveryInfo) -> Result<(), OchError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(info)
        .map_err(|e| OchError::config(format!("failed to serialize MCP discovery JSON: {e}")))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn remove_discovery_file(path: &Path) {
    let _ = fs::remove_file(path);
}
