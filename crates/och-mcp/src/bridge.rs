use std::net::SocketAddr;
use std::path::PathBuf;

use async_trait::async_trait;
use och_core::{FlowId, FlowSummary, HeaderPair, OchError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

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

/// Host callback seam keeping `och-mcp` decoupled from `och-proxy` and `och-host`.
#[async_trait]
pub trait McpHostBridge: Send + Sync {
    fn proxy_listen_addr(&self) -> Option<SocketAddr>;
    fn ca_cert_path(&self) -> Option<PathBuf>;
    async fn replay_flow(&self, req: ReplayFlowParams) -> Result<FlowSummary, OchError>;
    async fn clear_session(&self, clear_pinned: bool) -> Result<usize, OchError>;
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
