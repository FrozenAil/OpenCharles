use och_core::{FlowMeta, HeaderPair};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Recognized LLM / Agent HTTP protocol family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    OpenAiChat,
    OpenAiResponses,
    AnthropicMessages,
    GoogleGemini,
    CompatibleGateway,
    McpProtocol,
}

impl AiProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiChat => "openai_chat",
            Self::OpenAiResponses => "openai_responses",
            Self::AnthropicMessages => "anthropic_messages",
            Self::GoogleGemini => "google_gemini",
            Self::CompatibleGateway => "compatible_gateway",
            Self::McpProtocol => "mcp_protocol",
        }
    }
}

/// Ultra-fast pre-filter executed on the proxy hot path to skip non-AI traffic immediately.
#[inline]
pub fn might_be_ai_candidate(method: &str, path: &str, req_headers: &[HeaderPair]) -> bool {
    if method.eq_ignore_ascii_case("GET")
        && !path.contains("mcp")
        && !path.contains("MCP")
        && req_headers.iter().all(|h| {
            !h.name.eq_ignore_ascii_case("mcp-session-id")
                && !h.name.eq_ignore_ascii_case("mcp-protocol-version")
        })
    {
        return false;
    }

    let lower_path = path.to_ascii_lowercase();
    if lower_path.contains("/chat/completions")
        || lower_path.contains("/responses")
        || lower_path.contains("/messages")
        || lower_path.contains(":generatecontent")
        || lower_path.contains(":streamgeneratecontent")
        || lower_path.contains("/mcp")
    {
        return true;
    }

    for h in req_headers {
        let name = h.name.to_ascii_lowercase();
        if name == "anthropic-version"
            || name == "mcp-session-id"
            || name == "mcp-protocol-version"
        {
            return true;
        }
    }

    // Heuristic: only POST JSON payloads could belong to an unknown compatible relay gateway.
    if method.eq_ignore_ascii_case("POST") {
        for h in req_headers {
            if h.name.eq_ignore_ascii_case("content-type")
                && h.value.to_ascii_lowercase().contains("json")
            {
                return true;
            }
        }
    }

    false
}

/// Identifies LLM or MCP traffic from endpoint path, headers, request body sample, and content type.
pub fn detect_ai_traffic(
    meta: &FlowMeta,
    req_headers: &[HeaderPair],
    req_body_sample: Option<&[u8]>,
    res_content_type: Option<&str>,
) -> Option<AiProviderKind> {
    let path_only = meta.path.split('?').next().unwrap_or(&meta.path);
    let lower_path = path_only.to_ascii_lowercase();

    // Explicit MCP detection first.
    let has_mcp_header = req_headers.iter().any(|h| {
        let n = h.name.to_ascii_lowercase();
        n == "mcp-session-id" || n == "mcp-protocol-version"
    });
    if has_mcp_header || lower_path == "/mcp" || lower_path.ends_with("/mcp") {
        return Some(AiProviderKind::McpProtocol);
    }

    // Explicit LLM endpoint patterns.
    if lower_path.ends_with("/v1/chat/completions") || lower_path.ends_with("/chat/completions") {
        return Some(AiProviderKind::OpenAiChat);
    }
    if lower_path.ends_with("/v1/responses") || lower_path.ends_with("/responses") {
        return Some(AiProviderKind::OpenAiResponses);
    }
    if lower_path.ends_with("/v1/messages")
        || lower_path.ends_with("/messages")
        || req_headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("anthropic-version"))
    {
        return Some(AiProviderKind::AnthropicMessages);
    }
    if lower_path.contains(":generatecontent") || lower_path.contains(":streamgeneratecontent") {
        return Some(AiProviderKind::GoogleGemini);
    }

    // Payload-based heuristics for compatible relay gateways and JSON-RPC MCP.
    if let Some(sample) = req_body_sample
        && let Ok(val) = serde_json::from_slice::<Value>(sample)
        && let Some(obj) = val.as_object()
    {
        if obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
            && let Some(method) = obj.get("method").and_then(Value::as_str)
            && (method == "initialize"
                || method.starts_with("tools/")
                || method.starts_with("resources/")
                || method.starts_with("prompts/")
                || method.starts_with("notifications/"))
        {
            return Some(AiProviderKind::McpProtocol);
        }

        if obj.get("model").is_some() {
            if obj.get("messages").is_some_and(Value::is_array) {
                if obj.get("max_tokens").is_some() && obj.get("system").is_some() {
                    return Some(AiProviderKind::AnthropicMessages);
                }
                return Some(AiProviderKind::CompatibleGateway);
            }
            if obj.get("input").is_some() {
                return Some(AiProviderKind::OpenAiResponses);
            }
        }
        if obj.get("contents").is_some_and(Value::is_array)
            && (obj.get("generationConfig").is_some()
                || obj.get("systemInstruction").is_some()
                || obj.get("system_instruction").is_some())
        {
            return Some(AiProviderKind::GoogleGemini);
        }
    }

    let _ = res_content_type;
    None
}
