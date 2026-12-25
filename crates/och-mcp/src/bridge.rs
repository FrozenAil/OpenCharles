use std::net::SocketAddr;
use std::path::PathBuf;

use async_trait::async_trait;
use och_core::{FlowId, FlowSummary, HeaderPair, OchError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters accepted by `replay_flow` (shared across `och-mcp` and `och-host`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReplayFlowParams {
    pub flow_id: u64,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub override_headers: Vec<ReplayHeaderOverride>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReplayHeaderOverride {
    pub name: String,
    pub value: String,
}

impl From<ReplayHeaderOverride> for HeaderPair {
    fn from(h: ReplayHeaderOverride) -> Self {
        HeaderPair::new(h.name, h.value)
    }
}

/// Breakpoint management request forwarded through [`McpHostBridge`] (keeps `och-mcp` decoupled from `och-proxy`).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ManageBreakpointsBridgeParams {
    /// Action: `"list_pending"`, `"execute"`, `"abort"`, or `"abort_all"`.
    pub action: String,
    #[serde(default)]
    pub hit_id: Option<u64>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub scheme: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub patch_headers: Option<Vec<ReplayHeaderOverride>>,
    #[serde(default)]
    pub remove_headers: Vec<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub body_base64: Option<String>,
}

/// Host callback seam keeping `och-mcp` decoupled from `och-proxy` and `och-host`.
#[async_trait]
pub trait McpHostBridge: Send + Sync {
    fn proxy_listen_addr(&self) -> Option<SocketAddr>;
    fn ca_cert_path(&self) -> Option<PathBuf>;
    fn allow_lan(&self) -> bool {
        false
    }
    fn pending_breakpoint_count(&self) -> usize {
        0
    }
    async fn replay_flow(&self, req: ReplayFlowParams) -> Result<FlowSummary, OchError>;
    async fn clear_session(&self, clear_pinned: bool) -> Result<usize, OchError>;
    async fn manage_breakpoints(
        &self,
        _req: ManageBreakpointsBridgeParams,
    ) -> Result<Value, OchError> {
        Ok(serde_json::json!({ "pending": [], "supported": false }))
    }
}

/// Default no-op bridge for standalone tests or inspection-only sessions.
pub struct NullMcpHostBridge;

#[async_trait]
impl McpHostBridge for NullMcpHostBridge {
    fn proxy_listen_addr(&self) -> Option<SocketAddr> {
        None
    }

    fn ca_cert_path(&self) -> Option<PathBuf> {
        None
    }

    async fn replay_flow(&self, req: ReplayFlowParams) -> Result<FlowSummary, OchError> {
        Err(OchError::proxy(format!(
            "replay_flow({}) unavailable without active proxy host",
            FlowId(req.flow_id)
        )))
    }

    async fn clear_session(&self, _clear_pinned: bool) -> Result<usize, OchError> {
        Ok(0)
    }
}
