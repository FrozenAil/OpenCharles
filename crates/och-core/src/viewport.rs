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
            sort_by: SortField::Id,
            sort_order: SortOrder::Asc,
            offset: 0,
            limit: 120,
        }
    }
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
