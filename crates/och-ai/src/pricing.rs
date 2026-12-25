use std::collections::BTreeMap;

use och_core::OchError;
use serde::{Deserialize, Serialize};

/// Per-million-token pricing entry in USD.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ModelPrice {
    pub input_per_mtok_usd: f64,
    pub output_per_mtok_usd: f64,
    pub cached_input_per_mtok_usd: f64,
}

impl ModelPrice {
    pub fn estimate_cost_usd(
        self,
        input_tokens: u64,
        output_tokens: u64,
        cached_tokens: u64,
    ) -> f64 {
        let cached = cached_tokens.min(input_tokens);
        let uncached = input_tokens.saturating_sub(cached);
        (uncached as f64 * self.input_per_mtok_usd
            + cached as f64 * self.cached_input_per_mtok_usd
            + output_tokens as f64 * self.output_per_mtok_usd)
            / 1_000_000.0
    }
}

/// Extensible model pricing lookup table with built-in rates for common frontier/fast models.
#[derive(Debug, Clone)]
pub struct PricingTable {
    entries: BTreeMap<String, ModelPrice>,
}

impl Default for PricingTable {
    fn default() -> Self {
        Self::builtin()
    }
}

impl PricingTable {
    pub fn builtin() -> Self {
        let mut entries = BTreeMap::new();
        // OpenAI (USD per 1M tokens)
        let builtins = [
            ("gpt-4o-mini", 0.15, 0.60, 0.075),
            ("gpt-4o", 2.50, 10.00, 1.25),
            ("gpt-4.1-mini", 0.40, 1.60, 0.10),
            ("gpt-4.1", 2.00, 8.00, 0.50),
            ("gpt-5", 1.25, 10.00, 0.125),
            ("o4-mini", 1.10, 4.40, 0.275),
            ("o3", 2.00, 8.00, 0.50),
            // Anthropic
            ("claude-opus-4", 15.00, 75.00, 1.50),
            ("claude-sonnet-4", 3.00, 15.00, 0.30),
            ("claude-3-7-sonnet", 3.00, 15.00, 0.30),
            ("claude-3-5-sonnet", 3.00, 15.00, 0.30),
            ("claude-3-5-haiku", 0.80, 4.00, 0.08),
            // Google Gemini
            ("gemini-2.5-pro", 1.25, 10.00, 0.3125),
            ("gemini-2.5-flash", 0.30, 2.50, 0.075),
            ("gemini-2.0-flash", 0.10, 0.40, 0.025),
            // DeepSeek
            ("deepseek-reasoner", 0.55, 2.19, 0.14),
            ("deepseek-chat", 0.27, 1.10, 0.07),
        ];
        for (model, input, output, cached) in builtins {
            entries.insert(
                model.to_string(),
                ModelPrice {
                    input_per_mtok_usd: input,
                    output_per_mtok_usd: output,
                    cached_input_per_mtok_usd: cached,
                },
            );
        }
        Self { entries }
    }

    pub fn upsert_price(&mut self, model_prefix: impl Into<String>, price: ModelPrice) {
        self.entries
            .insert(model_prefix.into().to_ascii_lowercase(), price);
    }

    pub fn from_json_str(json: &str) -> Result<Self, OchError> {
        let mut table = Self::builtin();
        let overrides: BTreeMap<String, ModelPrice> = serde_json::from_str(json)
            .map_err(|e| OchError::config(format!("invalid pricing JSON: {e}")))?;
        for (k, v) in overrides {
            table.upsert_price(k, v);
        }
        Ok(table)
    }

    /// Resolves price by exact match first, then longest matching lowercase prefix (e.g. dated snapshots).
    pub fn lookup(&self, model: &str) -> Option<ModelPrice> {
        let lower = model.trim().to_ascii_lowercase();
        if let Some(exact) = self.entries.get(&lower) {
            return Some(*exact);
        }
        // Handle provider-prefixed names like "openai/gpt-4o-mini-2024-07-18"
        let stripped = lower.rsplit('/').next().unwrap_or(&lower);
        if let Some(exact) = self.entries.get(stripped) {
            return Some(*exact);
        }
        self.entries
            .iter()
            .filter(|(k, _)| stripped.starts_with(k.as_str()) || lower.starts_with(k.as_str()))
            .max_by_key(|(k, _)| k.len())
            .map(|(_, v)| *v)
    }

    pub fn estimate_cost_usd(
        &self,
        model: Option<&str>,
        input_tokens: u64,
        output_tokens: u64,
        cached_tokens: u64,
    ) -> Option<f64> {
        let price = self.lookup(model?)?;
        Some(price.estimate_cost_usd(input_tokens, output_tokens, cached_tokens))
    }
}
