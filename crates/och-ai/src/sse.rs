use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::detector::AiProviderKind;
use crate::metrics::{LlmMetrics, estimate_tokens};
use crate::pricing::PricingTable;
use crate::request::{NormalizedPrompt, ReassembledToolCall};

const MAX_RAW_JSON_ACCUM_BYTES: usize = 4 * 1024 * 1024;

/// Final reassembled LLM response state produced by [`SseLlmReassembler::finish`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReassembledLlmResponse {
    pub provider: AiProviderKind,
    pub model: Option<String>,
    pub stream: bool,
    pub stop_reason: Option<String>,
    pub assistant_text: String,
    pub thinking_text: String,
    pub tool_calls: Vec<ReassembledToolCall>,
    pub sse_event_count: usize,
    pub metrics: LlmMetrics,
}

/// Incremental SSE (and fallback non-stream JSON) LLM reassembler.
///
/// Safe against arbitrary cross-chunk byte splits (including mid-line, mid-CRLF, and mid-UTF-8).
pub struct SseLlmReassembler {
    provider: AiProviderKind,
    started_at_ms: u64,
    is_sse_hint: bool,
    prompt_text_for_est: String,
    raw_line_buf: Vec<u8>,
    raw_json_buf: Vec<u8>,
    current_event: Option<String>,
    current_data_lines: Vec<String>,
    saw_sse_frame: bool,
    sse_event_count: usize,

    model: Option<String>,
    stop_reason: Option<String>,
    assistant_text: String,
    thinking_text: String,
    tool_calls_by_index: BTreeMap<usize, ReassembledToolCall>,
    next_tool_idx: usize,

    first_token_at_ms: Option<u64>,
    last_token_at_ms: Option<u64>,

    input_tokens: u64,
    output_tokens: u64,
    cached_tokens: u64,
    usage_present: bool,
}

impl SseLlmReassembler {
    pub fn new(
        provider: AiProviderKind,
        started_at_ms: u64,
        prompt: Option<&NormalizedPrompt>,
        res_content_type: Option<&str>,
    ) -> Self {
        let is_sse_hint = res_content_type
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
        let model = prompt.and_then(|p| p.model.clone());
        let prompt_text_for_est = prompt.map(NormalizedPrompt::estimated_text).unwrap_or_default();

        Self {
            provider,
            started_at_ms,
            is_sse_hint,
            prompt_text_for_est,
            raw_line_buf: Vec::new(),
            raw_json_buf: Vec::new(),
            current_event: None,
            current_data_lines: Vec::new(),
            saw_sse_frame: false,
            sse_event_count: 0,
            model,
            stop_reason: None,
            assistant_text: String::new(),
            thinking_text: String::new(),
            tool_calls_by_index: BTreeMap::new(),
            next_tool_idx: 0,
            first_token_at_ms: None,
            last_token_at_ms: None,
            input_tokens: 0,
            output_tokens: 0,
            cached_tokens: 0,
            usage_present: false,
        }
    }

    /// Feeds an arbitrary chunk of response bytes, incrementally updating reconstructed state.
    pub fn feed_chunk(&mut self, chunk: &[u8], now_ms: u64) {
        if chunk.is_empty() {
            return;
        }
        if !self.is_sse_hint && !self.saw_sse_frame && self.raw_json_buf.len() < MAX_RAW_JSON_ACCUM_BYTES {
            let take = (MAX_RAW_JSON_ACCUM_BYTES - self.raw_json_buf.len()).min(chunk.len());
            self.raw_json_buf.extend_from_slice(&chunk[..take]);
        }

        self.raw_line_buf.extend_from_slice(chunk);
        while let Some(nl_pos) = self.raw_line_buf.iter().position(|&b| b == b'\n') {
            let mut line_bytes: Vec<u8> = self.raw_line_buf.drain(..=nl_pos).collect();
            line_bytes.pop(); // drop '\n'
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes).into_owned();
            self.process_sse_line(&line, now_ms);
        }
    }

    fn process_sse_line(&mut self, line: &str, now_ms: u64) {
        if line.is_empty() {
            self.dispatch_current_event(now_ms);
            return;
        }
        if line.starts_with(':') {
            return;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            self.current_event = Some(rest.trim_start().to_string());
        } else if let Some(rest) = line.strip_prefix("data:") {
            self.saw_sse_frame = true;
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            self.current_data_lines.push(payload.to_string());
        }
    }

    fn dispatch_current_event(&mut self, now_ms: u64) {
        if self.current_data_lines.is_empty() {
            self.current_event = None;
            return;
        }
        let event_name = self.current_event.take();
        let data = self.current_data_lines.join("\n");
        self.current_data_lines.clear();

        if data.trim() == "[DONE]" {
            self.sse_event_count += 1;
            return;
        }

        let Ok(val) = serde_json::from_str::<Value>(&data) else {
            return;
        };
        self.sse_event_count += 1;
        self.process_json_event(event_name.as_deref(), &val, now_ms);
    }

    fn mark_token_activity(&mut self, now_ms: u64) {
        if self.first_token_at_ms.is_none() {
            self.first_token_at_ms = Some(now_ms);
        }
        self.last_token_at_ms = Some(now_ms);
    }

    fn process_json_event(&mut self, event_name: Option<&str>, val: &Value, now_ms: u64) {
        if let Some(m) = val.get("model").and_then(Value::as_str)
            && !m.is_empty()
        {
            self.model = Some(m.to_string());
        }

        match self.provider {
            AiProviderKind::OpenAiChat | AiProviderKind::CompatibleGateway => {
                self.handle_openai_chat_value(val, now_ms);
            }
            AiProviderKind::OpenAiResponses => {
                self.handle_openai_responses_event(event_name, val, now_ms);
            }
            AiProviderKind::AnthropicMessages => {
                self.handle_anthropic_event(event_name, val, now_ms);
            }
            AiProviderKind::GoogleGemini => {
                self.handle_gemini_value(val, now_ms);
            }
            AiProviderKind::McpProtocol => {
                if let Some(result) = val.get("result") {
                    self.assistant_text = result.to_string();
                    self.mark_token_activity(now_ms);
                }
            }
        }
    }

    fn handle_openai_chat_value(&mut self, val: &Value, now_ms: u64) {
        if let Some(choices) = val.get("choices").and_then(Value::as_array) {
            for choice in choices {
                if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
                    self.stop_reason = Some(fr.to_string());
                }
                if let Some(delta) = choice.get("delta") {
                    if let Some(content) = delta.get("content").and_then(Value::as_str)
                        && !content.is_empty()
                    {
                        self.assistant_text.push_str(content);
                        self.mark_token_activity(now_ms);
                    }
                    if let Some(reasoning) = delta
                        .get("reasoning_content")
                        .or_else(|| delta.get("reasoning"))
                        .and_then(Value::as_str)
                        && !reasoning.is_empty()
                    {
                        self.thinking_text.push_str(reasoning);
                        self.mark_token_activity(now_ms);
                    }
                    if let Some(tc_arr) = delta.get("tool_calls").and_then(Value::as_array) {
                        for tc in tc_arr {
                            let idx = tc
                                .get("index")
                                .and_then(Value::as_u64)
                                .map(|i| i as usize)
                                .unwrap_or_else(|| {
                                    let i = self.next_tool_idx;
                                    self.next_tool_idx += 1;
                                    i
                                });
                            let mut saw_activity = false;
                            {
                                let entry = self.tool_calls_by_index.entry(idx).or_default();
                                if let Some(id) = tc.get("id").and_then(Value::as_str)
                                    && !id.is_empty()
                                {
                                    entry.id = id.to_string();
                                }
                                if let Some(func) = tc.get("function") {
                                    if let Some(name) = func.get("name").and_then(Value::as_str)
                                        && !name.is_empty()
                                    {
                                        entry.name.push_str(name);
                                        saw_activity = true;
                                    }
                                    if let Some(args) =
                                        func.get("arguments").and_then(Value::as_str)
                                        && !args.is_empty()
                                    {
                                        entry.arguments_json.push_str(args);
                                        saw_activity = true;
                                    }
                                }
                            }
                            if saw_activity {
                                self.mark_token_activity(now_ms);
                            }
                        }
                    }
                } else if let Some(msg) = choice.get("message") {
                    if let Some(content) = msg.get("content").and_then(Value::as_str)
                        && !content.is_empty()
                    {
                        self.assistant_text.push_str(content);
                        self.mark_token_activity(now_ms);
                    }
                    if let Some(reasoning) = msg
                        .get("reasoning_content")
                        .or_else(|| msg.get("reasoning"))
                        .and_then(Value::as_str)
                        && !reasoning.is_empty()
                    {
                        self.thinking_text.push_str(reasoning);
                        self.mark_token_activity(now_ms);
                    }
                    if let Some(tc_arr) = msg.get("tool_calls").and_then(Value::as_array) {
                        for tc in tc_arr {
                            let idx = self.next_tool_idx;
                            self.next_tool_idx += 1;
                            let id = tc
                                .get("id")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_string();
                            let func = tc.get("function");
                            let name = func
                                .and_then(|f| f.get("name"))
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_string();
                            let arguments_json = func
                                .and_then(|f| f.get("arguments"))
                                .and_then(Value::as_str)
                                .unwrap_or("{}")
                                .to_string();
                            self.tool_calls_by_index.insert(
                                idx,
                                ReassembledToolCall {
                                    id,
                                    name,
                                    arguments_json,
                                },
                            );
                            self.mark_token_activity(now_ms);
                        }
                    }
                }
            }
        }

        if let Some(usage) = val.get("usage").and_then(Value::as_object) {
            if let Some(pt) = usage.get("prompt_tokens").and_then(Value::as_u64) {
                self.input_tokens = pt;
                self.usage_present = true;
            }
            if let Some(ct) = usage.get("completion_tokens").and_then(Value::as_u64) {
                self.output_tokens = ct;
                self.usage_present = true;
            }
            if let Some(cached) = usage
                .get("prompt_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
                .and_then(Value::as_u64)
            {
                self.cached_tokens = cached;
            }
        }
    }

    fn handle_openai_responses_event(&mut self, event_name: Option<&str>, val: &Value, now_ms: u64) {
        let ty = val.get("type").and_then(Value::as_str).or(event_name);
        match ty {
            Some("response.output_text.delta") => {
                if let Some(d) = val.get("delta").and_then(Value::as_str)
                    && !d.is_empty()
                {
                    self.assistant_text.push_str(d);
                    self.mark_token_activity(now_ms);
                }
            }
            Some("response.reasoning_summary_text.delta") | Some("response.reasoning.delta") => {
                if let Some(d) = val.get("delta").and_then(Value::as_str)
                    && !d.is_empty()
                {
                    self.thinking_text.push_str(d);
                    self.mark_token_activity(now_ms);
                }
            }
            Some("response.output_item.added") => {
                if let Some(item) = val.get("item")
                    && item.get("type").and_then(Value::as_str) == Some("function_call")
                {
                    let idx = val
                        .get("output_index")
                        .and_then(Value::as_u64)
                        .map(|i| i as usize)
                        .unwrap_or_else(|| {
                            let i = self.next_tool_idx;
                            self.next_tool_idx += 1;
                            i
                        });
                    let entry = self.tool_calls_by_index.entry(idx).or_default();
                    if let Some(id) = item
                        .get("call_id")
                        .or_else(|| item.get("id"))
                        .and_then(Value::as_str)
                    {
                        entry.id = id.to_string();
                    }
                    if let Some(name) = item.get("name").and_then(Value::as_str) {
                        entry.name = name.to_string();
                    }
                    self.mark_token_activity(now_ms);
                }
            }
            Some("response.function_call_arguments.delta") => {
                let idx = val
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .map(|i| i as usize)
                    .unwrap_or(0);
                if let Some(d) = val.get("delta").and_then(Value::as_str)
                    && !d.is_empty()
                {
                    let entry = self.tool_calls_by_index.entry(idx).or_default();
                    entry.arguments_json.push_str(d);
                    self.mark_token_activity(now_ms);
                }
            }
            Some("response.completed") | None => {
                let resp = val.get("response").unwrap_or(val);
                if let Some(m) = resp.get("model").and_then(Value::as_str) {
                    self.model = Some(m.to_string());
                }
                if let Some(usage) = resp.get("usage").and_then(Value::as_object) {
                    if let Some(it) = usage.get("input_tokens").and_then(Value::as_u64) {
                        self.input_tokens = it;
                        self.usage_present = true;
                    }
                    if let Some(ot) = usage.get("output_tokens").and_then(Value::as_u64) {
                        self.output_tokens = ot;
                        self.usage_present = true;
                    }
                    if let Some(cached) = usage
                        .get("input_tokens_details")
                        .and_then(|d| d.get("cached_tokens"))
                        .and_then(Value::as_u64)
                    {
                        self.cached_tokens = cached;
                    }
                }
                if self.assistant_text.is_empty()
                    && let Some(output_arr) = resp.get("output").and_then(Value::as_array)
                {
                    for item in output_arr {
                        match item.get("type").and_then(Value::as_str) {
                            Some("message") => {
                                if let Some(content) =
                                    item.get("content").and_then(Value::as_array)
                                {
                                    for c in content {
                                        if let Some(t) = c.get("text").and_then(Value::as_str) {
                                            self.assistant_text.push_str(t);
                                            self.mark_token_activity(now_ms);
                                        }
                                    }
                                }
                            }
                            Some("function_call") => {
                                let idx = self.next_tool_idx;
                                self.next_tool_idx += 1;
                                self.tool_calls_by_index.insert(
                                    idx,
                                    ReassembledToolCall {
                                        id: item
                                            .get("call_id")
                                            .and_then(Value::as_str)
                                            .unwrap_or_default()
                                            .to_string(),
                                        name: item
                                            .get("name")
                                            .and_then(Value::as_str)
                                            .unwrap_or_default()
                                            .to_string(),
                                        arguments_json: item
                                            .get("arguments")
                                            .and_then(Value::as_str)
                                            .unwrap_or("{}")
                                            .to_string(),
                                    },
                                );
                                self.mark_token_activity(now_ms);
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_anthropic_event(&mut self, event_name: Option<&str>, val: &Value, now_ms: u64) {
        let ty = val.get("type").and_then(Value::as_str).or(event_name);
        match ty {
            Some("message_start") => {
                if let Some(msg) = val.get("message") {
                    if let Some(m) = msg.get("model").and_then(Value::as_str) {
                        self.model = Some(m.to_string());
                    }
                    if let Some(usage) = msg.get("usage").and_then(Value::as_object) {
                        if let Some(it) = usage.get("input_tokens").and_then(Value::as_u64) {
                            self.input_tokens = it;
                            self.usage_present = true;
                        }
                        if let Some(cr) =
                            usage.get("cache_read_input_tokens").and_then(Value::as_u64)
                        {
                            self.cached_tokens = cr;
                        }
                    }
                }
            }
            Some("content_block_start") => {
                let idx = val
                    .get("index")
                    .and_then(Value::as_u64)
                    .map(|i| i as usize)
                    .unwrap_or_else(|| {
                        let i = self.next_tool_idx;
                        self.next_tool_idx += 1;
                        i
                    });
                if let Some(block) = val.get("content_block")
                    && block.get("type").and_then(Value::as_str) == Some("tool_use")
                {
                    let entry = self.tool_calls_by_index.entry(idx).or_default();
                    if let Some(id) = block.get("id").and_then(Value::as_str) {
                        entry.id = id.to_string();
                    }
                    if let Some(name) = block.get("name").and_then(Value::as_str) {
                        entry.name = name.to_string();
                    }
                    self.mark_token_activity(now_ms);
                }
            }
            Some("content_block_delta") => {
                let idx = val
                    .get("index")
                    .and_then(Value::as_u64)
                    .map(|i| i as usize)
                    .unwrap_or(0);
                if let Some(delta) = val.get("delta") {
                    match delta.get("type").and_then(Value::as_str) {
                        Some("text_delta") => {
                            if let Some(t) = delta.get("text").and_then(Value::as_str)
                                && !t.is_empty()
                            {
                                self.assistant_text.push_str(t);
                                self.mark_token_activity(now_ms);
                            }
                        }
                        Some("thinking_delta") => {
                            if let Some(t) = delta.get("thinking").and_then(Value::as_str)
                                && !t.is_empty()
                            {
                                self.thinking_text.push_str(t);
                                self.mark_token_activity(now_ms);
                            }
                        }
                        Some("input_json_delta") => {
                            if let Some(p) = delta.get("partial_json").and_then(Value::as_str)
                                && !p.is_empty()
                            {
                                let entry = self.tool_calls_by_index.entry(idx).or_default();
                                entry.arguments_json.push_str(p);
                                self.mark_token_activity(now_ms);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some("message_delta") => {
                if let Some(sr) = val
                    .get("delta")
                    .and_then(|d| d.get("stop_reason"))
                    .and_then(Value::as_str)
                {
                    self.stop_reason = Some(sr.to_string());
                }
                if let Some(usage) = val.get("usage").and_then(Value::as_object) {
                    if let Some(ot) = usage.get("output_tokens").and_then(Value::as_u64) {
                        self.output_tokens = ot;
                        self.usage_present = true;
                    }
                    if let Some(it) = usage.get("input_tokens").and_then(Value::as_u64) {
                        self.input_tokens = it;
                    }
                }
            }
            Some("message") => {
                if let Some(sr) = val.get("stop_reason").and_then(Value::as_str) {
                    self.stop_reason = Some(sr.to_string());
                }
                if let Some(content) = val.get("content").and_then(Value::as_array) {
                    for block in content {
                        match block.get("type").and_then(Value::as_str) {
                            Some("text") => {
                                if let Some(t) = block.get("text").and_then(Value::as_str) {
                                    self.assistant_text.push_str(t);
                                    self.mark_token_activity(now_ms);
                                }
                            }
                            Some("thinking") => {
                                if let Some(t) = block.get("thinking").and_then(Value::as_str) {
                                    self.thinking_text.push_str(t);
                                    self.mark_token_activity(now_ms);
                                }
                            }
                            Some("tool_use") => {
                                let idx = self.next_tool_idx;
                                self.next_tool_idx += 1;
                                self.tool_calls_by_index.insert(
                                    idx,
                                    ReassembledToolCall {
                                        id: block
                                            .get("id")
                                            .and_then(Value::as_str)
                                            .unwrap_or_default()
                                            .to_string(),
                                        name: block
                                            .get("name")
                                            .and_then(Value::as_str)
                                            .unwrap_or_default()
                                            .to_string(),
                                        arguments_json: block
                                            .get("input")
                                            .map(Value::to_string)
                                            .unwrap_or_else(|| "{}".to_string()),
                                    },
                                );
                                self.mark_token_activity(now_ms);
                            }
                            _ => {}
                        }
                    }
                }
                if let Some(usage) = val.get("usage").and_then(Value::as_object) {
                    if let Some(it) = usage.get("input_tokens").and_then(Value::as_u64) {
                        self.input_tokens = it;
                        self.usage_present = true;
                    }
                    if let Some(ot) = usage.get("output_tokens").and_then(Value::as_u64) {
                        self.output_tokens = ot;
                        self.usage_present = true;
                    }
                    if let Some(cr) =
                        usage.get("cache_read_input_tokens").and_then(Value::as_u64)
                    {
                        self.cached_tokens = cr;
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_gemini_value(&mut self, val: &Value, now_ms: u64) {
        if let Some(mv) = val.get("modelVersion").and_then(Value::as_str) {
            self.model = Some(mv.to_string());
        }
        if let Some(cands) = val.get("candidates").and_then(Value::as_array) {
            for cand in cands {
                if let Some(fr) = cand.get("finishReason").and_then(Value::as_str) {
                    self.stop_reason = Some(fr.to_string());
                }
                if let Some(parts) = cand
                    .get("content")
                    .and_then(|c| c.get("parts"))
                    .and_then(Value::as_array)
                {
                    for p in parts {
                        if let Some(text) = p.get("text").and_then(Value::as_str)
                            && !text.is_empty()
                        {
                            if p.get("thought").and_then(Value::as_bool) == Some(true) {
                                self.thinking_text.push_str(text);
                            } else {
                                self.assistant_text.push_str(text);
                            }
                            self.mark_token_activity(now_ms);
                        }
                        if let Some(fc) = p.get("functionCall") {
                            let idx = self.next_tool_idx;
                            self.next_tool_idx += 1;
                            self.tool_calls_by_index.insert(
                                idx,
                                ReassembledToolCall {
                                    id: String::new(),
                                    name: fc
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default()
                                        .to_string(),
                                    arguments_json: fc
                                        .get("args")
                                        .map(Value::to_string)
                                        .unwrap_or_else(|| "{}".to_string()),
                                },
                            );
                            self.mark_token_activity(now_ms);
                        }
                    }
                }
            }
        }
        if let Some(usage) = val.get("usageMetadata").and_then(Value::as_object) {
            if let Some(pt) = usage.get("promptTokenCount").and_then(Value::as_u64) {
                self.input_tokens = pt;
                self.usage_present = true;
            }
            let cand_tok = usage
                .get("candidatesTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let thought_tok = usage
                .get("thoughtsTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if cand_tok > 0 || thought_tok > 0 {
                self.output_tokens = cand_tok + thought_tok;
                self.usage_present = true;
            }
            if let Some(cached) = usage
                .get("cachedContentTokenCount")
                .and_then(Value::as_u64)
            {
                self.cached_tokens = cached;
            }
        }
    }

    /// Finalizes parsing (flushing any trailing partial line or fallback JSON body) and computes
    /// TTFT, TPS, token usage (with explicit `usage_estimated` fallback), and USD cost.
    pub fn finish(mut self, end_ms: u64, pricing: &PricingTable) -> ReassembledLlmResponse {
        if !self.raw_line_buf.is_empty() {
            let mut rem = std::mem::take(&mut self.raw_line_buf);
            if rem.last() == Some(&b'\r') {
                rem.pop();
            }
            let line = String::from_utf8_lossy(&rem).into_owned();
            self.process_sse_line(&line, end_ms);
        }
        if !self.current_data_lines.is_empty() {
            self.dispatch_current_event(end_ms);
        }

        // If no SSE frames appeared, parse accumulated response as a single non-streaming JSON body.
        if !self.saw_sse_frame
            && !self.raw_json_buf.is_empty()
            && let Ok(val) = serde_json::from_slice::<Value>(&self.raw_json_buf)
        {
            self.process_json_event(None, &val, end_ms);
        }

        let tool_calls: Vec<ReassembledToolCall> =
            self.tool_calls_by_index.into_values().collect();

        let mut usage_estimated = false;
        if !self.usage_present {
            usage_estimated = true;
            self.input_tokens = estimate_tokens(&self.prompt_text_for_est);
            let mut out_text = String::new();
            out_text.push_str(&self.thinking_text);
            out_text.push_str(&self.assistant_text);
            for tc in &tool_calls {
                out_text.push_str(&tc.name);
                out_text.push_str(&tc.arguments_json);
            }
            self.output_tokens = estimate_tokens(&out_text);
        }

        let total_duration_ms = end_ms.saturating_sub(self.started_at_ms) as f64;
        let ttft_ms = self
            .first_token_at_ms
            .map(|first| first.saturating_sub(self.started_at_ms) as f64);
        let generation_duration_ms = match (self.first_token_at_ms, self.last_token_at_ms) {
            (Some(first), Some(last)) => {
                let effective_end = last.max(end_ms);
                let delta = effective_end.saturating_sub(first) as f64;
                (delta > 0.0).then_some(delta)
            }
            _ => None,
        };
        let tps = match generation_duration_ms {
            Some(gen_ms) if gen_ms > 0.0 && self.output_tokens > 0 => {
                Some(self.output_tokens as f64 / (gen_ms / 1000.0))
            }
            _ => None,
        };
        let estimated_cost_usd = pricing.estimate_cost_usd(
            self.model.as_deref(),
            self.input_tokens,
            self.output_tokens,
            self.cached_tokens,
        );

        ReassembledLlmResponse {
            provider: self.provider,
            model: self.model,
            stream: self.saw_sse_frame || self.is_sse_hint,
            stop_reason: self.stop_reason,
            assistant_text: self.assistant_text,
            thinking_text: self.thinking_text,
            tool_calls,
            sse_event_count: self.sse_event_count,
            metrics: LlmMetrics {
                ttft_ms,
                total_duration_ms,
                generation_duration_ms,
                tps,
                input_tokens: self.input_tokens,
                output_tokens: self.output_tokens,
                cached_tokens: self.cached_tokens,
                usage_estimated,
                estimated_cost_usd,
            },
        }
    }
}
