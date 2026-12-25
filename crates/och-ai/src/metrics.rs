use serde::{Deserialize, Serialize};

/// Performance, token usage, and cost telemetry recorded for an LLM request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LlmMetrics {
    pub ttft_ms: Option<f64>,
    pub total_duration_ms: f64,
    pub generation_duration_ms: Option<f64>,
    pub tps: Option<f64>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub usage_estimated: bool,
    pub estimated_cost_usd: Option<f64>,
}

/// Deterministic heuristic token estimator used when provider omits `usage` (e.g. aborted SSE).
/// Roughly 1 token per 4 UTF-8 bytes for ASCII/Latin text, higher density for CJK.
pub fn estimate_tokens(text: &str) -> u64 {
    if text.is_empty() {
        return 0;
    }
    let mut ascii_chars = 0usize;
    let mut non_ascii_chars = 0usize;
    for ch in text.chars() {
        if ch.is_ascii() {
            ascii_chars += 1;
        } else {
            non_ascii_chars += 1;
        }
    }
    let est = (ascii_chars as f64 / 4.0) + (non_ascii_chars as f64 * 1.1);
    est.ceil().max(1.0) as u64
}
