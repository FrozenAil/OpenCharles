use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

use och_core::{
    FlowId, FlowLifecycleEvent, FlowState, FlowSummary, HostTreeNode, ROW_FLAG_IS_GRPC,
    ROW_FLAG_IS_WEBSOCKET, SortField, SortOrder, ViewportQuery, ViewportSnapshot,
    is_grpc_or_connect_content_type,
};
use parking_lot::RwLock;

pub const DEFAULT_L1_CAPACITY: usize = 20_000;

struct RingState {
    order: VecDeque<FlowId>,
    entries: HashMap<FlowId, FlowSummary>,
}

/// Bounded in-memory hot tier holding the latest `capacity` [`FlowSummary`] records.
///
/// Filtering, Focus Host grouping, Structure tree aggregation, and sorting all execute here
/// in Rust so the UI only receives compact viewport slices.
pub struct HotRingBuffer {
    capacity: usize,
    state: RwLock<RingState>,
    revision: AtomicU64,
    total_recorded: AtomicU64,
}

impl HotRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            state: RwLock::new(RingState {
                order: VecDeque::with_capacity(cap.min(8192)),
                entries: HashMap::with_capacity(cap.min(8192)),
            }),
            revision: AtomicU64::new(0),
            total_recorded: AtomicU64::new(0),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.state.read().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all hot L1 summaries and bumps revision, returning the evicted count.
    pub fn clear(&self) -> usize {
        let mut guard = self.state.write();
        let count = guard.entries.len();
        guard.order.clear();
        guard.entries.clear();
        self.revision.fetch_add(1, Ordering::Release);
        count
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub fn total_recorded(&self) -> u64 {
        self.total_recorded.load(Ordering::Acquire)
    }

    pub fn get(&self, id: FlowId) -> Option<FlowSummary> {
        self.state.read().entries.get(&id).cloned()
    }

    pub fn snapshot_all(&self) -> Vec<FlowSummary> {
        let guard = self.state.read();
        guard
            .order
            .iter()
            .filter_map(|id| guard.entries.get(id).cloned())
            .collect()
    }

    /// Applies a [`FlowLifecycleEvent`] in-place (or inserts and evicts oldest when full).
    pub fn apply_event(&self, event: &FlowLifecycleEvent) {
        if let FlowLifecycleEvent::Started {
            meta, is_tunnel, ..
        } = event
        {
            let state = if *is_tunnel {
                FlowState::Tunneled
            } else {
                FlowState::Pending
            };
            // Clone summary strings before acquiring the exclusive write lock.
            let summary = FlowSummary::from_meta(meta, state);
            let mut guard = self.state.write();
            if !guard.entries.contains_key(&meta.id) {
                while guard.order.len() >= self.capacity {
                    if let Some(evicted) = guard.order.pop_front() {
                        guard.entries.remove(&evicted);
                    }
                }
                guard.order.push_back(meta.id);
                self.total_recorded.fetch_add(1, Ordering::Relaxed);
            }
            guard.entries.insert(meta.id, summary);
            self.revision.fetch_add(1, Ordering::Release);
            return;
        }

        let mut guard = self.state.write();
        match event {
            FlowLifecycleEvent::Started { .. } => unreachable!(),
            FlowLifecycleEvent::RequestBodyRecorded { id, body, .. } => {
                if let Some(entry) = guard.entries.get_mut(id) {
                    entry.req_bytes = body.raw_size;
                }
            }
            FlowLifecycleEvent::ResponseHead {
                id,
                status,
                content_type,
                ..
            } => {
                if let Some(entry) = guard.entries.get_mut(id) {
                    entry.status = Some(*status);
                    entry.content_type = content_type.clone();
                    entry.state = FlowState::Streaming;
                    entry.paused = false;
                    if *status == 101 {
                        entry.row_flags_ext |= ROW_FLAG_IS_WEBSOCKET;
                    }
                    if is_grpc_or_connect_content_type(content_type.as_deref()) {
                        entry.row_flags_ext |= ROW_FLAG_IS_GRPC;
                    }
                }
            }
            FlowLifecycleEvent::Completed {
                id,
                status,
                req_bytes,
                res_bytes,
                timing,
                ..
            } => {
                if let Some(entry) = guard.entries.get_mut(id) {
                    if let Some(st) = status {
                        entry.status = Some(*st);
                    }
                    entry.req_bytes = *req_bytes;
                    entry.res_bytes = *res_bytes;
                    entry.duration_ms = timing.total_ms;
                    entry.state = FlowState::Completed;
                    entry.paused = false;
                }
            }
            FlowLifecycleEvent::TunnelClosed {
                id,
                tx_bytes,
                rx_bytes,
                duration_ms,
            } => {
                if let Some(entry) = guard.entries.get_mut(id) {
                    entry.req_bytes = *tx_bytes;
                    entry.res_bytes = *rx_bytes;
                    entry.duration_ms = *duration_ms;
                    entry.state = FlowState::Tunneled;
                    entry.paused = false;
                }
            }
            FlowLifecycleEvent::Failed {
                id,
                error,
                duration_ms,
            } => {
                if let Some(entry) = guard.entries.get_mut(id) {
                    entry.state = FlowState::Failed;
                    entry.error = Some(error.clone());
                    entry.duration_ms = *duration_ms;
                    entry.paused = false;
                }
            }
            FlowLifecycleEvent::ResponseTrailersRecorded { id, trailers } => {
                if let Some(entry) = guard.entries.get_mut(id)
                    && trailers
                        .iter()
                        .any(|h| h.name.eq_ignore_ascii_case("grpc-status"))
                {
                    entry.row_flags_ext |= ROW_FLAG_IS_GRPC;
                }
            }
            FlowLifecycleEvent::BreakpointStateChanged { id, paused } => {
                if let Some(entry) = guard.entries.get_mut(id) {
                    entry.paused = *paused;
                }
            }
            FlowLifecycleEvent::ProcessAttributed { id, process } => {
                if let Some(entry) = guard.entries.get_mut(id) {
                    entry.process_name = Some(process.display_label());
                }
            }
            FlowLifecycleEvent::MetadataAnnotated {
                id,
                add_flags,
                ai_model,
                rule_badge,
                method,
                scheme,
                host,
                port,
                path,
                ..
            } => {
                if let Some(entry) = guard.entries.get_mut(id) {
                    entry.row_flags_ext |= *add_flags;
                    if let Some(m) = ai_model {
                        entry.ai_model = Some(m.clone());
                    }
                    if let Some(b) = rule_badge {
                        entry.rule_badge = Some(b.clone());
                    }
                    if let Some(m) = method {
                        entry.method = m.clone();
                    }
                    if let Some(s) = scheme {
                        entry.scheme = s.clone();
                    }
                    if let Some(h) = host {
                        entry.host = h.clone();
                    }
                    if let Some(p) = port {
                        entry.port = *p;
                    }
                    if let Some(p) = path {
                        entry.path = p.clone();
                    }
                }
            }
        }
        self.revision.fetch_add(1, Ordering::Release);
    }

    /// Executes filtering, Focus Host accounting, Structure tree aggregation, sorting, and slicing.
    pub fn query_viewport(&self, query: &ViewportQuery) -> ViewportSnapshot {
        let filter_lower = query
            .filter_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let method_upper = query
            .method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_uppercase);
        let focus_set: HashSet<String> = query
            .focus_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();

        let guard = self.state.read();
        let total_flows = guard.entries.len() as u64;

        let mut tree_map: BTreeMap<(String, String, u16), HostTreeNode> = BTreeMap::new();
        let mut matched: Vec<FlowSummary> = Vec::new();
        let mut other_hosts_count = 0u64;

        for id in &guard.order {
            let Some(summary) = guard.entries.get(id) else {
                continue;
            };
            let host_lower = summary.host.to_ascii_lowercase();
            let is_focused = !focus_set.is_empty() && focus_set.contains(&host_lower);
            let is_error = matches!(summary.state, FlowState::Failed)
                || summary.status.is_some_and(|s| s >= 400);

            let key = (host_lower.clone(), summary.scheme.clone(), summary.port);
            let node = tree_map.entry(key).or_insert_with(|| HostTreeNode {
                host: summary.host.clone(),
                scheme: summary.scheme.clone(),
                port: summary.port,
                flow_count: 0,
                total_bytes: 0,
                error_count: 0,
                focused: is_focused,
            });
            node.flow_count += 1;
            node.total_bytes += summary.req_bytes.saturating_add(summary.res_bytes);
            if is_error {
                node.error_count += 1;
            }

            if !focus_set.is_empty() && !is_focused {
                other_hosts_count += 1;
                continue;
            }

            if let Some(ref method) = method_upper
                && !summary.method.eq_ignore_ascii_case(method)
            {
                continue;
            }
            if let Some(expected_state) = query.state
                && summary.state != expected_state
            {
                continue;
            }
            if let Some(min_s) = query.status_min
                && summary.status.is_none_or(|s| s < min_s)
            {
                continue;
            }
            if let Some(max_s) = query.status_max
                && summary.status.is_none_or(|s| s > max_s)
            {
                continue;
            }
            if query.only_mitm && !summary.mitm {
                continue;
            }
            if query.only_ai
                && !och_core::is_ai_endpoint_hint(
                    &summary.host,
                    &summary.path,
                    summary.content_type.as_deref(),
                )
            {
                continue;
            }
            if let Some(ref needle) = filter_lower {
                let in_host = host_lower.contains(needle.as_str());
                let in_path = summary.path.to_ascii_lowercase().contains(needle.as_str());
                let in_method = summary.method.to_ascii_lowercase().contains(needle.as_str());
                let in_ct = summary
                    .content_type
                    .as_deref()
                    .is_some_and(|ct| ct.to_ascii_lowercase().contains(needle.as_str()));
                if !(in_host || in_path || in_method || in_ct) {
                    continue;
                }
            }

            matched.push(summary.clone());
        }
        drop(guard);

        let mut host_tree: Vec<HostTreeNode> = tree_map.into_values().collect();
        host_tree.sort_by(|a, b| {
            b.focused
                .cmp(&a.focused)
                .then_with(|| b.flow_count.cmp(&a.flow_count))
                .then_with(|| a.host.cmp(&b.host))
        });

        sort_flows(&mut matched, query.sort_by, query.sort_order);

        let matched_flows = matched.len() as u64;
        let offset = query.offset as usize;
        let limit = query.limit as usize;
        let rows = if offset >= matched.len() || limit == 0 {
            Vec::new()
        } else {
            let end = offset.saturating_add(limit).min(matched.len());
            matched[offset..end].to_vec()
        };

        ViewportSnapshot {
            revision: self.revision(),
            total_flows,
            matched_flows,
            other_hosts_count,
            offset: query.offset,
            host_tree,
            rows,
        }
    }
}

fn sort_flows(rows: &mut [FlowSummary], field: SortField, order: SortOrder) {
    rows.sort_by(|a, b| {
        let ord = match field {
            SortField::Id => a.id.cmp(&b.id),
            SortField::Host => a
                .host
                .cmp(&b.host)
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.id.cmp(&b.id)),
            SortField::Status => a
                .status
                .unwrap_or(0)
                .cmp(&b.status.unwrap_or(0))
                .then_with(|| a.id.cmp(&b.id)),
            SortField::Duration => a
                .duration_ms
                .total_cmp(&b.duration_ms)
                .then_with(|| a.id.cmp(&b.id)),
            SortField::Size => a
                .req_bytes
                .saturating_add(a.res_bytes)
                .cmp(&b.req_bytes.saturating_add(b.res_bytes))
                .then_with(|| a.id.cmp(&b.id)),
        };
        match order {
            SortOrder::Asc => ord,
            SortOrder::Desc => ord.reverse(),
        }
    });
}
