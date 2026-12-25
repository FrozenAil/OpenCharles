use serde::{Deserialize, Serialize};

use crate::flow::{FlowState, FlowSummary};

/// Sortable columns supported by the L1 viewport projector.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortField {
    #[default]
    Id,
    Host,
    Status,
    Duration,
    Size,
}

/// Sort direction for viewport queries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortOrder {
    #[default]
    Asc,
    Desc,
}

/// Query executed on the Rust side against the L1 hot ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewportQuery {
    pub filter_text: Option<String>,
    pub method: Option<String>,
    pub status_min: Option<u16>,
    pub status_max: Option<u16>,
    pub state: Option<FlowState>,
    pub focus_hosts: Vec<String>,
    #[serde(default)]
    pub only_ai: bool,
    #[serde(default)]
    pub only_mitm: bool,
    pub sort_by: SortField,
    pub sort_order: SortOrder,
    pub offset: u32,
    pub limit: u32,
}

impl Default for ViewportQuery {
    fn default() -> Self {
        Self {
            filter_text: None,
            method: None,
            status_min: None,
            status_max: None,
            state: None,
            focus_hosts: Vec::new(),
            only_ai: false,
            only_mitm: false,
            sort_by: SortField::Id,
            sort_order: SortOrder::Asc,
            offset: 0,
            limit: 120,
        }
    }
}

/// Zero-allocation heuristic determining whether a flow summary likely targets an LLM or MCP endpoint.
pub fn is_ai_endpoint_hint(host: &str, path: &str, content_type: Option<&str>) -> bool {
    let host_l = host.to_ascii_lowercase();
    let path_base = path.split('?').next().unwrap_or(path);
    let path_l = path_base.to_ascii_lowercase();

    if host_l.contains("api.openai.com")
        || host_l.contains("api.anthropic.com")
        || host_l.contains("generativelanguage.googleapis.com")
        || host_l.contains("openrouter.ai")
        || host_l.contains("api.deepseek.com")
        || host_l.contains("api.groq.com")
        || host_l.contains("api.mistral.ai")
        || host_l.contains("api.cohere.ai")
    {
        return true;
    }

    if path_l.contains("/v1/chat/completions")
        || path_l.contains("/v1/responses")
        || path_l.contains("/v1/messages")
        || path_l.contains(":streamgeneratecontent")
        || path_l.contains(":generatecontent")
        || path_l == "/mcp"
        || path_l.ends_with("/mcp")
        || path_l.starts_with("/mcp/")
    {
        return true;
    }

    if let Some(ct) = content_type
        && ct.to_ascii_lowercase().contains("text/event-stream")
        && path_l.contains("/v1/")
    {
        return true;
    }

    false
}

/// Aggregated host node for the Structure (domain tree) view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTreeNode {
    pub host: String,
    pub scheme: String,
    pub port: u16,
    pub flow_count: u64,
    pub total_bytes: u64,
    pub error_count: u64,
    pub focused: bool,
}

/// Filtered, aggregated, and paginated snapshot projected from L1.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewportSnapshot {
    pub revision: u64,
    pub total_flows: u64,
    pub matched_flows: u64,
    pub other_hosts_count: u64,
    pub offset: u32,
    pub host_tree: Vec<HostTreeNode>,
    pub rows: Vec<FlowSummary>,
}
