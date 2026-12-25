use std::sync::Arc;

use och_ai::{AiProviderKind, AiTraceFilter, AiTraceStore, diff_prompts};
use och_core::{BodyPart, FlowId};
use och_redact::Redactor;
use och_rules::{CompiledRegex, LocationPattern, RuleEngine, RuleEntry};
use och_storage::StorageEngine;
use rmcp::handler::server::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::{ErrorData, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::bridge::{McpHostBridge, ReplayFlowParams};
use crate::jsonpath::extract_json_path;

const DEFAULT_READ_LIMIT: usize = 16 * 1024;
const MAX_READ_LIMIT: usize = 256 * 1024;

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct EmptyParams {}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListFlowsParams {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub status_min: Option<u16>,
    #[serde(default)]
    pub status_max: Option<u16>,
    #[serde(default)]
    pub ai_only: bool,
    #[serde(default)]
    pub keyword: Option<String>,
    #[serde(default)]
    pub offset: Option<u32>,
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FlowIdParams {
    pub flow_id: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadFlowBodyParams {
    pub flow_id: u64,
    #[serde(default = "default_part_response")]
    pub part: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub json_path: Option<String>,
    #[serde(default)]
    pub regex: Option<String>,
}

fn default_part_response() -> String {
    "response".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchFlowsParams {
    pub query: String,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListAiTracesParams {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub model_contains: Option<String>,
    #[serde(default)]
    pub has_tool_calls: Option<bool>,
    #[serde(default)]
    pub has_thinking: Option<bool>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DiffAiPromptsParams {
    pub flow_id_a: u64,
    pub flow_id_b: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpsertRuleParams {
    /// JSON object matching `och_rules::RuleEntry` (tagged by `rule_kind`:
    /// `ssl_include`, `ssl_exclude`, `map_local`, `map_remote`, or `rewrite`).
    pub rule: Value,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeleteRuleParams {
    /// Rule ID (or `ssl_include:<host>:<port>`, `ssl_exclude:<host>:<port>`, `pinned:<host>`).
    pub rule_id: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ClearSessionParams {
    #[serde(default)]
    pub clear_pinned: bool,
}

/// High-signal-to-noise native MCP server exposing exactly 12 orthogonal debugging tools.
///
/// Every header, cookie, query secret, URL, preview, prompt snippet, and body slice emitted by
/// this server passes unconditionally through [`Redactor`] (`redacted: true`).
#[derive(Clone)]
pub struct OpenCharlesMcpServer {
    storage: Arc<StorageEngine>,
    rules: Arc<RuleEngine>,
    ai_traces: Arc<AiTraceStore>,
    bridge: Arc<dyn McpHostBridge>,
    redactor: Redactor,
    tool_router: ToolRouter<Self>,
}

impl OpenCharlesMcpServer {
    pub fn new(
        storage: Arc<StorageEngine>,
        rules: Arc<RuleEngine>,
        ai_traces: Arc<AiTraceStore>,
        bridge: Arc<dyn McpHostBridge>,
    ) -> Self {
        Self {
            storage,
            rules,
            ai_traces,
            bridge,
            redactor: Redactor::new(),
            tool_router: Self::tool_router(),
        }
    }

    fn json_ok(&self, value: &impl Serialize) -> Result<CallToolResult, ErrorData> {
        let text = serde_json::to_string_pretty(value)
            .map_err(|e| ErrorData::internal_error(format!("JSON serialization error: {e}"), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    fn redact_summary(&self, s: &och_core::FlowSummary) -> Value {
        json!({
            "id": s.id.as_u64(),
            "state": s.state,
            "scheme": s.scheme,
            "method": s.method,
            "host": s.host,
            "port": s.port,
            "path": self.redactor.redact_url(&s.path),
            "status": s.status,
            "content_type": s.content_type,
            "req_bytes": s.req_bytes,
            "res_bytes": s.res_bytes,
            "duration_ms": (s.duration_ms * 100.0).round() / 100.0,
            "mitm": s.mitm,
            "is_ai": self.ai_traces.contains(s.id),
            "error": s.error.as_deref().map(|e| self.redactor.redact_text(e)),
        })
    }

    fn redact_json_value(&self, val: &Value) -> Value {
        match val {
            Value::String(s) => Value::String(self.redactor.redact_text(s)),
            Value::Array(arr) => Value::Array(arr.iter().map(|v| self.redact_json_value(v)).collect()),
            Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    let lower = k.to_ascii_lowercase();
                    if let Value::String(sv) = v
                        && matches!(
                            lower.as_str(),
                            "api_key"
                                | "api-key"
                                | "apikey"
                                | "access_token"
                                | "refresh_token"
                                | "client_secret"
                                | "password"
                                | "secret"
                                | "authorization"
                                | "token"
                                | "internal_token"
                        )
                    {
                        out.insert(k.clone(), Value::String(self.redactor.redact_header_value(k, sv)));
                    } else {
                        out.insert(k.clone(), self.redact_json_value(v));
                    }
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
}

#[tool_router]
impl OpenCharlesMcpServer {
    #[tool(description = "Get OpenCharles proxy listen address, CA path, recording stats, active rules, pinned domains, and AI trace count.")]
    async fn proxy_status(
        &self,
        Parameters(_): Parameters<EmptyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let cfg = self.rules.get_config();
        let ssl_domains = cfg.ssl_proxying.include.len() + cfg.ssl_proxying.exclude.len();
        let payload = json!({
            "redacted": true,
            "listen_addr": self.bridge.proxy_listen_addr().map(|a| a.to_string()),
            "ca_cert_path": self.bridge.ca_cert_path().map(|p| p.display().to_string()),
            "recorded_flows_in_l1": self.storage.l1().len(),
            "total_flows_recorded": self.storage.l1().total_recorded(),
            "ai_trace_count": self.ai_traces.len(),
            "ssl_proxying_enabled": cfg.ssl_proxying.enabled,
            "ssl_domain_rules": ssl_domains,
            "pinned_bypass_hosts": self.rules.list_pinned_hosts().len(),
            "active_rules": self.rules.active_rule_count(),
        });
        self.json_ok(&payload)
    }

    #[tool(description = "List compact, redacted HTTP/HTTPS flow summaries with optional filtering and pagination.")]
    async fn list_flows(
        &self,
        Parameters(p): Parameters<ListFlowsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let limit = p.limit.unwrap_or(50).min(200) as usize;
        let offset = p.offset.unwrap_or(0) as usize;
        let host_needle = p.host.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
        let kw_needle = p.keyword.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);

        let all = self.storage.list_summaries();
        let mut filtered: Vec<Value> = Vec::new();
        let mut matched_total = 0usize;

        for s in all.iter().rev() {
            if let Some(ref h) = host_needle
                && !s.host.to_ascii_lowercase().contains(h)
            {
                continue;
            }
            if let Some(ref m) = p.method
                && !m.trim().is_empty()
                && !s.method.eq_ignore_ascii_case(m.trim())
            {
                continue;
            }
            if let Some(min_s) = p.status_min
                && s.status.is_none_or(|st| st < min_s)
            {
                continue;
            }
            if let Some(max_s) = p.status_max
                && s.status.is_none_or(|st| st > max_s)
            {
                continue;
            }
            if p.ai_only && !self.ai_traces.contains(s.id) {
                continue;
            }
            if let Some(ref kw) = kw_needle {
                let in_host = s.host.to_ascii_lowercase().contains(kw);
                let in_path = s.path.to_ascii_lowercase().contains(kw);
                let in_ct = s
                    .content_type
                    .as_deref()
                    .is_some_and(|ct| ct.to_ascii_lowercase().contains(kw));
                if !(in_host || in_path || in_ct) {
                    continue;
                }
            }
            if matched_total >= offset && filtered.len() < limit {
                filtered.push(self.redact_summary(s));
            }
            matched_total += 1;
        }

        let payload = json!({
            "redacted": true,
            "total_in_l1": all.len(),
            "matched": matched_total,
            "offset": offset,
            "limit": limit,
            "flows": filtered,
        });
        self.json_ok(&payload)
    }

    #[tool(description = "Get metadata, timing, redacted headers, TLS/JA3 info, and AI summary for a flow without dumping large bodies.")]
    async fn get_flow_detail(
        &self,
        Parameters(p): Parameters<FlowIdParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let id = FlowId(p.flow_id);
        let mut detail = self
            .storage
            .get_flow_detail(id)
            .await
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        if detail.is_none() && self.storage.l1().get(id).is_some() {
            let _ = self.storage.flush().await;
            detail = self
                .storage
                .get_flow_detail(id)
                .await
                .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        }
        let Some(detail) = detail else {
            return Err(ErrorData::invalid_params(format!("flow {p:?} not found"), None));
        };

        let ai_summary = self.ai_traces.get(id).map(|rec| {
            json!({
                "provider": rec.provider,
                "model": rec.model,
                "stream": rec.stream,
                "stop_reason": rec.stop_reason,
                "has_thinking": !rec.thinking_text.is_empty(),
                "has_tool_calls": !rec.tool_calls.is_empty(),
                "tool_names": rec.tool_calls.iter().map(|t| t.name.clone()).collect::<Vec<_>>(),
                "metrics": rec.metrics,
            })
        });

        let payload = json!({
            "redacted": true,
            "summary": self.redact_summary(&detail.summary),
            "url": self.redactor.redact_url(&detail.url),
            "http_version": detail.http_version,
            "request_headers": self.redactor.redact_headers(&detail.request_headers),
            "response_headers": self.redactor.redact_headers(&detail.response_headers),
            "request_body_size": detail.request_body.as_ref().map(|b| b.raw_size).unwrap_or(detail.summary.req_bytes),
            "response_body_size": detail.response_body.as_ref().map(|b| b.raw_size).unwrap_or(detail.summary.res_bytes),
            "request_body_truncated": detail.request_body.as_ref().is_some_and(|b| b.truncated),
            "response_body_truncated": detail.response_body.as_ref().is_some_and(|b| b.truncated),
            "timing": detail.timing,
            "tls": detail.tls,
            "process": detail.process,
            "ai_summary": ai_summary,
        });
        self.json_ok(&payload)
    }

    #[tool(description = "Read a redacted request/response body slice by offset/limit, or extract fields server-side using json_path or regex.")]
    async fn read_flow_body(
        &self,
        Parameters(p): Parameters<ReadFlowBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let id = FlowId(p.flow_id);
        let mut detail = self
            .storage
            .get_flow_detail(id)
            .await
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        if detail.is_none() {
            let _ = self.storage.flush().await;
            detail = self
                .storage
                .get_flow_detail(id)
                .await
                .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        }
        let Some(detail) = detail else {
            return Err(ErrorData::invalid_params(format!("flow {} not found", p.flow_id), None));
        };

        let part = match p.part.to_ascii_lowercase().as_str() {
            "request" | "req" => BodyPart::Request,
            "response" | "res" => BodyPart::Response,
            other => {
                return Err(ErrorData::invalid_params(
                    format!("invalid part '{other}', expected 'request' or 'response'"),
                    None,
                ));
            }
        };

        let handle_opt = match part {
            BodyPart::Request => detail.request_body.as_ref(),
            BodyPart::Response => detail.response_body.as_ref(),
        };
        let Some(handle) = handle_opt else {
            let payload = json!({
                "redacted": true,
                "flow_id": p.flow_id,
                "part": p.part,
                "total_bytes": 0,
                "offset": 0,
                "returned_bytes": 0,
                "content": "",
            });
            return self.json_ok(&payload);
        };

        if let Some(ref jp) = p.json_path {
            let raw = self
                .storage
                .l3()
                .read_slice(handle, 0, handle.raw_size.min(4 * 1024 * 1024) as usize)
                .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
            let json_val: Value = serde_json::from_slice(&raw)
                .map_err(|e| ErrorData::invalid_params(format!("body is not valid JSON: {e}"), None))?;
            let extracted = extract_json_path(&json_val, jp)
                .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
            let redacted_matches: Vec<Value> = extracted
                .into_iter()
                .map(|v| self.redact_json_value(v))
                .collect();
            let payload = json!({
                "redacted": true,
                "flow_id": p.flow_id,
                "part": p.part,
                "json_path": jp,
                "matches": redacted_matches,
            });
            return self.json_ok(&payload);
        }

        if let Some(ref rx_pat) = p.regex {
            let re = CompiledRegex::compile(rx_pat)
                .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
            let raw = self
                .storage
                .l3()
                .read_slice(handle, 0, handle.raw_size.min(4 * 1024 * 1024) as usize)
                .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
            let text = String::from_utf8_lossy(&raw);
            let hits: Vec<String> = re
                .find_all(&text, 64)
                .into_iter()
                .map(|h| self.redactor.redact_text(&h))
                .collect();
            let payload = json!({
                "redacted": true,
                "flow_id": p.flow_id,
                "part": p.part,
                "regex": rx_pat,
                "matches": hits,
            });
            return self.json_ok(&payload);
        }

        let offset = p.offset.unwrap_or(0);
        let limit = p.limit.unwrap_or(DEFAULT_READ_LIMIT).min(MAX_READ_LIMIT);
        let slice = self
            .storage
            .l3()
            .read_slice(handle, offset, limit)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        let text = String::from_utf8_lossy(&slice);
        let redacted = self.redactor.redact_text(&text);

        let payload = json!({
            "redacted": true,
            "flow_id": p.flow_id,
            "part": p.part,
            "total_bytes": handle.raw_size,
            "offset": offset,
            "returned_bytes": slice.len(),
            "has_more": offset.saturating_add(slice.len() as u64) < handle.raw_size,
            "content": redacted,
        });
        self.json_ok(&payload)
    }

    #[tool(description = "Full-text search across URLs, hosts, headers, and body previews via L2 SQLite FTS5.")]
    async fn search_flows(
        &self,
        Parameters(p): Parameters<SearchFlowsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let _ = self.storage.flush().await;
        let limit = p.limit.unwrap_or(25).min(100);
        let ids = self
            .storage
            .search_fts(&p.query, limit)
            .await
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;

        let mut results = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(s) = self.storage.l1().get(id) {
                results.push(self.redact_summary(&s));
            } else if let Ok(Some(detail)) = self.storage.get_flow_detail(id).await {
                results.push(self.redact_summary(&detail.summary));
            }
        }
        let payload = json!({
            "redacted": true,
            "query": p.query,
            "count": results.len(),
            "flows": results,
        });
        self.json_ok(&payload)
    }

    #[tool(description = "List captured LLM/AI traffic traces with model, TTFT, TPS, token/cache usage, cost, thinking, and tool call flags.")]
    async fn list_ai_traces(
        &self,
        Parameters(p): Parameters<ListAiTracesParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let provider = p.provider.as_deref().and_then(parse_provider_kind);
        let traces = self.ai_traces.list(&AiTraceFilter {
            provider,
            model_contains: p.model_contains,
            has_tool_calls: p.has_tool_calls,
            has_thinking: p.has_thinking,
            limit: p.limit,
        });

        let items: Vec<Value> = traces
            .into_iter()
            .map(|r| {
                json!({
                    "flow_id": r.flow_id.as_u64(),
                    "provider": r.provider,
                    "model": r.model,
                    "status": r.status,
                    "stream": r.stream,
                    "stop_reason": r.stop_reason,
                    "has_thinking": !r.thinking_text.is_empty(),
                    "thinking_preview": self.redactor.redact_text(&truncate_chars(&r.thinking_text, 240)),
                    "assistant_preview": self.redactor.redact_text(&truncate_chars(&r.assistant_text, 240)),
                    "has_tool_calls": !r.tool_calls.is_empty(),
                    "tool_names": r.tool_calls.iter().map(|t| t.name.clone()).collect::<Vec<_>>(),
                    "metrics": r.metrics,
                })
            })
            .collect();

        let payload = json!({
            "redacted": true,
            "count": items.len(),
            "traces": items,
        });
        self.json_ok(&payload)
    }

    #[tool(description = "Diff two LLM requests' System Prompts, tool specs, and message prefixes to locate the first Prompt Cache invalidation.")]
    async fn diff_ai_prompts(
        &self,
        Parameters(p): Parameters<DiffAiPromptsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let a = self
            .ai_traces
            .get(FlowId(p.flow_id_a))
            .and_then(|r| r.prompt)
            .ok_or_else(|| {
                ErrorData::invalid_params(
                    format!("AI prompt for flow {} not found", p.flow_id_a),
                    None,
                )
            })?;
        let b = self
            .ai_traces
            .get(FlowId(p.flow_id_b))
            .and_then(|r| r.prompt)
            .ok_or_else(|| {
                ErrorData::invalid_params(
                    format!("AI prompt for flow {} not found", p.flow_id_b),
                    None,
                )
            })?;

        let report = diff_prompts(&a, &b);
        let raw_val = serde_json::to_value(&report)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        let payload = json!({
            "redacted": true,
            "flow_id_a": p.flow_id_a,
            "flow_id_b": p.flow_id_b,
            "diff": self.redact_json_value(&raw_val),
        });
        self.json_ok(&payload)
    }

    #[tool(description = "List all active SSL Proxying, dynamically pinned bypass hosts, Map Local, Map Remote, and Rewrite rules.")]
    async fn list_rules(
        &self,
        Parameters(_): Parameters<EmptyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let cfg = self.rules.get_config();
        let pinned = self.rules.list_pinned_hosts();
        let payload = json!({
            "redacted": true,
            "ssl_proxying": cfg.ssl_proxying,
            "pinned_hosts": pinned,
            "map_local": cfg.map_local,
            "map_remote": cfg.map_remote,
            "rewrite": cfg.rewrite,
        });
        self.json_ok(&payload)
    }

    #[tool(description = "Dynamically insert or update an SSL Proxying, Map Local, Map Remote, or Rewrite rule.")]
    async fn upsert_rule(
        &self,
        Parameters(p): Parameters<UpsertRuleParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let entry: RuleEntry = serde_json::from_value(p.rule)
            .map_err(|e| ErrorData::invalid_params(format!("invalid RuleEntry: {e}"), None))?;
        let rule_id = self
            .rules
            .upsert_rule(entry)
            .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
        let payload = json!({
            "redacted": true,
            "ok": true,
            "rule_id": rule_id,
            "active_rules": self.rules.active_rule_count(),
        });
        self.json_ok(&payload)
    }

    #[tool(description = "Delete a rule by ID (or unpin an auto-bypassed host with 'pinned:<host>').")]
    async fn delete_rule(
        &self,
        Parameters(p): Parameters<DeleteRuleParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let deleted = self
            .rules
            .delete_rule(&p.rule_id)
            .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
        let payload = json!({
            "redacted": true,
            "ok": true,
            "deleted": deleted,
            "rule_id": p.rule_id,
            "active_rules": self.rules.active_rule_count(),
        });
        self.json_ok(&payload)
    }

    #[tool(description = "Replay a captured flow through the proxy with optional method, path, header, or body overrides.")]
    async fn replay_flow(
        &self,
        Parameters(p): Parameters<ReplayFlowParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let new_summary = self
            .bridge
            .replay_flow(p)
            .await
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        let payload = json!({
            "redacted": true,
            "replayed_flow": self.redact_summary(&new_summary),
        });
        self.json_ok(&payload)
    }

    #[tool(description = "Clear the current session L1 hot flow buffer and AI trace cache (optionally clearing pinned hosts).")]
    async fn clear_session(
        &self,
        Parameters(p): Parameters<ClearSessionParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let cleared = self
            .bridge
            .clear_session(p.clear_pinned)
            .await
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        let payload = json!({
            "redacted": true,
            "ok": true,
            "cleared_flows": cleared,
            "clear_pinned": p.clear_pinned,
        });
        self.json_ok(&payload)
    }
}

#[tool_handler(
    router = self.tool_router,
    name = "opencharles",
    version = "0.1.0",
    instructions = "OpenCharles native debugging proxy MCP server. All outputs are deterministically redacted via och-redact."
)]
impl rmcp::ServerHandler for OpenCharlesMcpServer {}

fn parse_provider_kind(s: &str) -> Option<AiProviderKind> {
    match s.trim().to_ascii_lowercase().as_str() {
        "openai_chat" | "openai" => Some(AiProviderKind::OpenAiChat),
        "openai_responses" | "responses" => Some(AiProviderKind::OpenAiResponses),
        "anthropic_messages" | "anthropic" | "claude" => Some(AiProviderKind::AnthropicMessages),
        "google_gemini" | "gemini" => Some(AiProviderKind::GoogleGemini),
        "compatible_gateway" | "compatible" => Some(AiProviderKind::CompatibleGateway),
        "mcp_protocol" | "mcp" => Some(AiProviderKind::McpProtocol),
        _ => None,
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

/// Convenience helper for converting a location shorthand if needed by tests/callers.
pub fn ssl_include_entry(host: &str, port: Option<u16>) -> RuleEntry {
    RuleEntry::SslInclude {
        location: LocationPattern::new(host, port),
    }
}
