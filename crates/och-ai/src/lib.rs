pub mod detector;
pub mod diff;
pub mod metrics;
pub mod pricing;
pub mod request;
pub mod sse;
pub mod store;

pub use detector::{AiProviderKind, detect_ai_traffic, might_be_ai_candidate};
pub use diff::{DivergenceKind, PromptDiffReport, diff_prompts};
pub use metrics::{LlmMetrics, estimate_tokens};
pub use pricing::{ModelPrice, PricingTable};
pub use request::{
    NormalizedMessage, NormalizedPrompt, ReassembledToolCall, ToolSpecSummary,
    extract_gemini_model_from_path, parse_normalized_prompt,
};
pub use sse::{ReassembledLlmResponse, SseLlmReassembler};
pub use store::{
    AiSessionSummary, AiTraceFilter, AiTraceRecord, AiTraceStore, DEFAULT_AI_TRACE_CAPACITY,
    ModelAggregate,
};

#[cfg(test)]
mod tests {
    use super::*;
    use och_core::{FlowId, FlowMeta, HeaderPair};

    fn dummy_meta(path: &str) -> FlowMeta {
        FlowMeta {
            id: FlowId(1),
            scheme: "https".to_string(),
            method: "POST".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            path: path.to_string(),
            url: format!("https://api.example.com{path}"),
            http_version: "HTTP/1.1".to_string(),
            client_addr: None,
            process: None,
            tls: None,
            started_at_ms: 1000,
        }
    }

    #[test]
    fn detector_identifies_openai_anthropic_gemini_compatible_and_mcp() {
        assert_eq!(
            detect_ai_traffic(&dummy_meta("/v1/chat/completions"), &[], None, None),
            Some(AiProviderKind::OpenAiChat)
        );
        assert_eq!(
            detect_ai_traffic(&dummy_meta("/v1/responses"), &[], None, None),
            Some(AiProviderKind::OpenAiResponses)
        );
        assert_eq!(
            detect_ai_traffic(&dummy_meta("/v1/messages"), &[], None, None),
            Some(AiProviderKind::AnthropicMessages)
        );
        assert_eq!(
            detect_ai_traffic(
                &dummy_meta("/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"),
                &[],
                None,
                None
            ),
            Some(AiProviderKind::GoogleGemini)
        );
        assert_eq!(
            detect_ai_traffic(
                &dummy_meta("/relay/custom"),
                &[HeaderPair::new("Content-Type", "application/json")],
                Some(br#"{"model":"qwen-max","messages":[{"role":"user","content":"hi"}]}"#),
                None
            ),
            Some(AiProviderKind::CompatibleGateway)
        );
        assert_eq!(
            detect_ai_traffic(
                &dummy_meta("/mcp"),
                &[HeaderPair::new("Mcp-Session-Id", "abc")],
                None,
                None
            ),
            Some(AiProviderKind::McpProtocol)
        );
    }

    #[test]
    fn openai_sse_cross_chunk_split_reasoning_tool_calls_and_usage() {
        let req = br#"{
          "model": "gpt-4o",
          "stream": true,
          "messages": [
            {"role": "system", "content": "You are a helpful coding assistant."},
            {"role": "user", "content": "What is the weather in Tokyo?"}
          ]
        }"#;
        let prompt = parse_normalized_prompt(AiProviderKind::OpenAiChat, "/v1/chat/completions", req).unwrap();

        let sse = concat!(
            "data: {\"id\":\"c1\",\"model\":\"gpt-4o-2024-11-20\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"Need weather \"}}]}\r\n\r\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"tool.\"}}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"get_\",\"arguments\":\"{\\\"city\\\":\"}}]}}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"weather\",\"arguments\":\"\\\"Tokyo\\\"}\"}}]}}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Sunny, \"}}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"22C.\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":50,\"prompt_tokens_details\":{\"cached_tokens\":40}}}\n\n",
            "data: [DONE]\n\n"
        );

        let mut asm = SseLlmReassembler::new(
            AiProviderKind::OpenAiChat,
            1000,
            Some(&prompt),
            Some("text/event-stream"),
        );
        // Feed in adversarial 7-byte slices to stress cross-line / mid-CRLF splitting.
        let mut ts = 1100u64;
        for chunk in sse.as_bytes().chunks(7) {
            asm.feed_chunk(chunk, ts);
            ts += 2;
        }
        let res = asm.finish(2100, &PricingTable::builtin());

        assert!(res.stream);
        assert_eq!(res.model.as_deref(), Some("gpt-4o-2024-11-20"));
        assert_eq!(res.thinking_text, "Need weather tool.");
        assert_eq!(res.assistant_text, "Sunny, 22C.");
        assert_eq!(res.stop_reason.as_deref(), Some("stop"));
        assert_eq!(res.tool_calls.len(), 1);
        assert_eq!(res.tool_calls[0].id, "call_1");
        assert_eq!(res.tool_calls[0].name, "get_weather");
        assert_eq!(res.tool_calls[0].arguments_json, r#"{"city":"Tokyo"}"#);
        assert!(!res.metrics.usage_estimated);
        assert_eq!(res.metrics.input_tokens, 100);
        assert_eq!(res.metrics.output_tokens, 50);
        assert_eq!(res.metrics.cached_tokens, 40);
        assert!(res.metrics.ttft_ms.unwrap() > 0.0);
        assert!(res.metrics.tps.unwrap() > 0.0);
        assert!(res.metrics.estimated_cost_usd.unwrap() > 0.0);
    }

    #[test]
    fn anthropic_sse_thinking_tool_use_and_cache_read_tokens() {
        let req = br#"{
          "model": "claude-sonnet-4-20250514",
          "system": "Be concise.",
          "messages": [{"role": "user", "content": "Run check"}]
        }"#;
        let prompt =
            parse_normalized_prompt(AiProviderKind::AnthropicMessages, "/v1/messages", req)
                .unwrap();

        let sse = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-20250514\",\"usage\":{\"input_tokens\":200,\"cache_read_input_tokens\":150}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Analyzing request...\"}}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"run_tests\",\"input\":{}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"suite\\\":\\\"unit\\\"}\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"text_delta\",\"text\":\"All green!\"}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":32}}\n\n"
        );

        let mut asm = SseLlmReassembler::new(
            AiProviderKind::AnthropicMessages,
            500,
            Some(&prompt),
            Some("text/event-stream"),
        );
        for chunk in sse.as_bytes().chunks(13) {
            asm.feed_chunk(chunk, 700);
        }
        let res = asm.finish(1700, &PricingTable::builtin());

        assert_eq!(res.thinking_text, "Analyzing request...");
        assert_eq!(res.assistant_text, "All green!");
        assert_eq!(res.stop_reason.as_deref(), Some("tool_use"));
        assert_eq!(res.tool_calls[0].id, "toolu_1");
        assert_eq!(res.tool_calls[0].name, "run_tests");
        assert_eq!(res.tool_calls[0].arguments_json, r#"{"suite":"unit"}"#);
        assert_eq!(res.metrics.input_tokens, 200);
        assert_eq!(res.metrics.output_tokens, 32);
        assert_eq!(res.metrics.cached_tokens, 150);
        assert_eq!(res.metrics.ttft_ms, Some(200.0));
        assert!(!res.metrics.usage_estimated);
    }

    #[test]
    fn gemini_sse_and_aborted_stream_usage_estimation() {
        let req = br#"{
          "systemInstruction": {"parts": [{"text": "You are terse."}]},
          "contents": [{"role": "user", "parts": [{"text": "Hi Gemini"}]}]
        }"#;
        let path = "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse";
        let prompt = parse_normalized_prompt(AiProviderKind::GoogleGemini, path, req).unwrap();
        assert_eq!(prompt.model.as_deref(), Some("gemini-2.5-flash"));

        let sse = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Thinking step\",\"thought\":true}]}}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"name\":\"lookup\",\"args\":{\"k\":\"v\"}}}]},\"finishReason\":\"STOP\"}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Done.\"}]}}],\"usageMetadata\":{\"promptTokenCount\":40,\"candidatesTokenCount\":12,\"thoughtsTokenCount\":8,\"cachedContentTokenCount\":10}}\n\n"
        );
        let mut asm = SseLlmReassembler::new(
            AiProviderKind::GoogleGemini,
            0,
            Some(&prompt),
            Some("text/event-stream"),
        );
        asm.feed_chunk(sse.as_bytes(), 50);
        let res = asm.finish(1050, &PricingTable::builtin());
        assert_eq!(res.thinking_text, "Thinking step");
        assert_eq!(res.assistant_text, "Done.");
        assert_eq!(res.tool_calls[0].name, "lookup");
        assert_eq!(res.metrics.input_tokens, 40);
        assert_eq!(res.metrics.output_tokens, 20);
        assert_eq!(res.metrics.cached_tokens, 10);
        assert!(!res.metrics.usage_estimated);

        // Aborted stream without usage chunk sets usage_estimated = true.
        let mut aborted = SseLlmReassembler::new(
            AiProviderKind::OpenAiChat,
            0,
            Some(&prompt),
            Some("text/event-stream"),
        );
        aborted.feed_chunk(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"Partial answer before disconnect\"}}]}\n\n",
            100,
        );
        let est = aborted.finish(500, &PricingTable::builtin());
        assert!(est.metrics.usage_estimated);
        assert!(est.metrics.input_tokens > 0);
        assert!(est.metrics.output_tokens > 0);
    }

    #[test]
    fn diff_prompts_pinpoints_system_mutation_message_mutation_and_pure_append() {
        let base = NormalizedPrompt {
            provider: AiProviderKind::OpenAiChat,
            model: Some("gpt-4o".to_string()),
            stream: true,
            system_prompts: vec!["Rule 1: Be safe.\nCurrent time: 2026-12-25T10:00:00Z".to_string()],
            messages: vec![
                NormalizedMessage {
                    role: "user".to_string(),
                    content: "Hello".to_string(),
                    tool_calls: Vec::new(),
                    tool_call_id: None,
                },
                NormalizedMessage {
                    role: "assistant".to_string(),
                    content: "Hi!".to_string(),
                    tool_calls: Vec::new(),
                    tool_call_id: None,
                },
            ],
            tools: Vec::new(),
        };

        // 1. Dynamic timestamp in system prompt line 2 breaks cache!
        let mut sys_mut = base.clone();
        sys_mut.system_prompts[0] =
            "Rule 1: Be safe.\nCurrent time: 2026-12-25T10:00:05Z".to_string();
        let d_sys = diff_prompts(&base, &sys_mut);
        assert!(d_sys.cache_invalidated);
        match d_sys.divergence {
            DivergenceKind::SystemPromptDiverged {
                block_index,
                line,
                before_snippet,
                after_snippet,
                ..
            } => {
                assert_eq!(block_index, 0);
                assert_eq!(line, 2);
                assert!(before_snippet.contains("10:00:00Z"));
                assert!(after_snippet.contains("10:00:05Z"));
            }
            other => panic!("expected SystemPromptDiverged, got {other:?}"),
        }

        // 2. Pure multi-turn append keeps cache prefix intact!
        let mut appended = base.clone();
        appended.messages.push(NormalizedMessage {
            role: "user".to_string(),
            content: "Next question".to_string(),
            tool_calls: Vec::new(),
            tool_call_id: None,
        });
        let d_app = diff_prompts(&base, &appended);
        assert!(!d_app.cache_invalidated);
        assert_eq!(d_app.shared_messages, 2);
        assert_eq!(
            d_app.divergence,
            DivergenceKind::PureAppend {
                appended_messages: 1
            }
        );

        // 3. Mutated historical message #1 breaks cache at index 1.
        let mut msg_mut = base.clone();
        msg_mut.messages[1].content = "Hello there!".to_string();
        let d_msg = diff_prompts(&base, &msg_mut);
        assert!(d_msg.cache_invalidated);
        match d_msg.divergence {
            DivergenceKind::MessageDiverged { message_index, .. } => {
                assert_eq!(message_index, 1);
            }
            other => panic!("expected MessageDiverged, got {other:?}"),
        }
    }
}
