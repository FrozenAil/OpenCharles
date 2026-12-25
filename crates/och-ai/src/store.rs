use std::collections::{HashMap, VecDeque};

use och_core::FlowId;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::detector::AiProviderKind;
use crate::metrics::LlmMetrics;
use crate::pricing::PricingTable;
use crate::request::{NormalizedPrompt, ReassembledToolCall};

pub const DEFAULT_AI_TRACE_CAPACITY: usize = 5_000;

/// Stored AI Inspector trace linked to a captured [`FlowId`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiTraceRecord {
    pub flow_id: FlowId,
    pub provider: AiProviderKind,
    pub model: Option<String>,
    pub status: Option<u16>,
    pub stream: bool,
    pub prompt: Option<NormalizedPrompt>,
    pub assistant_text: String,
    pub thinking_text: String,
    pub tool_calls: Vec<ReassembledToolCall>,
    pub stop_reason: Option<String>,
    pub sse_event_count: usize,
    pub metrics: LlmMetrics,
}

/// Filter options for querying stored AI traces.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AiTraceFilter {
    #[serde(default)]
    pub provider: Option<AiProviderKind>,
    #[serde(default)]
    pub model_contains: Option<String>,
    #[serde(default)]
    pub has_tool_calls: Option<bool>,
    #[serde(default)]
    pub has_thinking: Option<bool>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Aggregate session statistics returned by `och ai-summary`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AiSessionSummary {
    pub trace_count: usize,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cached_tokens: u64,
    pub total_estimated_cost_usd: f64,
    pub avg_ttft_ms: Option<f64>,
    pub avg_tps: Option<f64>,
    pub by_model: Vec<ModelAggregate>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelAggregate {
    pub model: String,
    pub calls: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub cost_usd: f64,
}

struct TraceRing {
    order: VecDeque<FlowId>,
    entries: HashMap<FlowId, AiTraceRecord>,
}

/// Bounded in-memory store for reassembled LLM / MCP traces.
pub struct AiTraceStore {
    capacity: usize,
    pricing: RwLock<PricingTable>,
    state: RwLock<TraceRing>,
}

impl Default for AiTraceStore {
    fn default() -> Self {
        Self::new(DEFAULT_AI_TRACE_CAPACITY)
    }
}

impl AiTraceStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            pricing: RwLock::new(PricingTable::builtin()),
            state: RwLock::new(TraceRing {
                order: VecDeque::new(),
                entries: HashMap::new(),
            }),
        }
    }

    pub fn pricing(&self) -> PricingTable {
        self.pricing.read().clone()
    }

    pub fn set_pricing(&self, table: PricingTable) {
        *self.pricing.write() = table;
    }

    pub fn upsert(&self, record: AiTraceRecord) {
        let mut guard = self.state.write();
        let id = record.flow_id;
        if !guard.entries.contains_key(&id) {
            while guard.order.len() >= self.capacity {
                if let Some(evicted) = guard.order.pop_front() {
                    guard.entries.remove(&evicted);
                }
            }
            guard.order.push_back(id);
        }
        guard.entries.insert(id, record);
    }

    pub fn get(&self, flow_id: FlowId) -> Option<AiTraceRecord> {
        self.state.read().entries.get(&flow_id).cloned()
    }

    pub fn contains(&self, flow_id: FlowId) -> bool {
        self.state.read().entries.contains_key(&flow_id)
    }

    pub fn len(&self) -> usize {
        self.state.read().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) -> usize {
        let mut guard = self.state.write();
        let count = guard.entries.len();
        guard.order.clear();
        guard.entries.clear();
        count
    }

    pub fn list(&self, filter: &AiTraceFilter) -> Vec<AiTraceRecord> {
        let model_needle = filter
            .model_contains
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let limit = filter.limit.unwrap_or(100);
        let guard = self.state.read();
        let mut out = Vec::new();
        for id in guard.order.iter().rev() {
            let Some(rec) = guard.entries.get(id) else {
                continue;
            };
            if let Some(p) = filter.provider
                && rec.provider != p
            {
                continue;
            }
            if let Some(ref needle) = model_needle
                && !rec
                    .model
                    .as_deref()
                    .is_some_and(|m| m.to_ascii_lowercase().contains(needle))
            {
                continue;
            }
            if let Some(want_tc) = filter.has_tool_calls
                && (!rec.tool_calls.is_empty()) != want_tc
            {
                continue;
            }
            if let Some(want_th) = filter.has_thinking
                && (!rec.thinking_text.is_empty()) != want_th
            {
                continue;
            }
            out.push(rec.clone());
            if out.len() >= limit {
                break;
            }
        }
        out
    }

    pub fn summarize(&self) -> AiSessionSummary {
        let guard = self.state.read();
        let mut summary = AiSessionSummary::default();
        let mut ttft_sum = 0.0;
        let mut ttft_n = 0usize;
        let mut tps_sum = 0.0;
        let mut tps_n = 0usize;
        let mut models: HashMap<String, ModelAggregate> = HashMap::new();

        for id in &guard.order {
            let Some(rec) = guard.entries.get(id) else {
                continue;
            };
            summary.trace_count += 1;
            summary.total_input_tokens += rec.metrics.input_tokens;
            summary.total_output_tokens += rec.metrics.output_tokens;
            summary.total_cached_tokens += rec.metrics.cached_tokens;
            let cost = rec.metrics.estimated_cost_usd.unwrap_or(0.0);
            summary.total_estimated_cost_usd += cost;
            if let Some(ttft) = rec.metrics.ttft_ms {
                ttft_sum += ttft;
                ttft_n += 1;
            }
            if let Some(tps) = rec.metrics.tps {
                tps_sum += tps;
                tps_n += 1;
            }
            let model_key = rec.model.clone().unwrap_or_else(|| "unknown".to_string());
            let agg = models.entry(model_key.clone()).or_insert(ModelAggregate {
                model: model_key,
                calls: 0,
                input_tokens: 0,
                output_tokens: 0,
                cached_tokens: 0,
                cost_usd: 0.0,
            });
            agg.calls += 1;
            agg.input_tokens += rec.metrics.input_tokens;
            agg.output_tokens += rec.metrics.output_tokens;
            agg.cached_tokens += rec.metrics.cached_tokens;
            agg.cost_usd += cost;
        }
        if ttft_n > 0 {
            summary.avg_ttft_ms = Some(ttft_sum / ttft_n as f64);
        }
        if tps_n > 0 {
            summary.avg_tps = Some(tps_sum / tps_n as f64);
        }
        let mut by_model: Vec<ModelAggregate> = models.into_values().collect();
        by_model.sort_by(|a, b| b.calls.cmp(&a.calls).then_with(|| a.model.cmp(&b.model)));
        summary.by_model = by_model;
        summary
    }
}
