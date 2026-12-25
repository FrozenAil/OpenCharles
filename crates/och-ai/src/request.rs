use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::detector::AiProviderKind;

/// Reassembled tool/function call emitted by an LLM (either historical or streamed response).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReassembledToolCall {
    pub id: String,
    pub name: String,
    pub arguments_json: String,
}

/// Normalized summary of a tool definition passed in an LLM request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSpecSummary {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub schema_json: String,
}

/// Normalized conversation message across OpenAI, Anthropic, and Gemini schemas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedMessage {
    pub role: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ReassembledToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

/// Normalized prompt representation used for AI Inspector display and Prompt Cache Diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedPrompt {
    pub provider: AiProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub stream: bool,
    #[serde(default)]
    pub system_prompts: Vec<String>,
    #[serde(default)]
    pub messages: Vec<NormalizedMessage>,
    #[serde(default)]
    pub tools: Vec<ToolSpecSummary>,
}

impl NormalizedPrompt {
    pub fn estimated_text(&self) -> String {
        let mut out = String::new();
        for s in &self.system_prompts {
            out.push_str(s);
            out.push('\n');
        }
        for m in &self.messages {
            out.push_str(&m.role);
            out.push_str(": ");
            out.push_str(&m.content);
            for tc in &m.tool_calls {
                out.push_str(&tc.name);
                out.push_str(&tc.arguments_json);
            }
            out.push('\n');
        }
        for t in &self.tools {
            out.push_str(&t.name);
            out.push_str(&t.schema_json);
        }
        out
    }
}

/// Parses an LLM request JSON body into a [`NormalizedPrompt`].
pub fn parse_normalized_prompt(
    provider: AiProviderKind,
    path: &str,
    body: &[u8],
) -> Option<NormalizedPrompt> {
    let val: Value = serde_json::from_slice(body).ok()?;
    let obj = val.as_object()?;

    let mut model = obj
        .get("model")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    if model.is_none() && provider == AiProviderKind::GoogleGemini {
        model = extract_gemini_model_from_path(path);
    }

    let stream = obj
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| path.to_ascii_lowercase().contains(":streamgeneratecontent"));

    let mut system_prompts = Vec::new();
    let mut messages = Vec::new();
    let mut tools = Vec::new();

    match provider {
        AiProviderKind::GoogleGemini => {
            if let Some(sys) = obj
                .get("systemInstruction")
                .or_else(|| obj.get("system_instruction"))
            {
                let text = extract_gemini_parts_text(sys);
                if !text.is_empty() {
                    system_prompts.push(text);
                }
            }
            if let Some(contents) = obj.get("contents").and_then(Value::as_array) {
                for item in contents {
                    let role = item
                        .get("role")
                        .and_then(Value::as_str)
                        .unwrap_or("user")
                        .to_string();
                    let (content, tool_calls) = extract_gemini_parts(item);
                    messages.push(NormalizedMessage {
                        role,
                        content,
                        tool_calls,
                        tool_call_id: None,
                    });
                }
            }
            if let Some(tool_arr) = obj.get("tools").and_then(Value::as_array) {
                for t in tool_arr {
                    if let Some(decls) = t.get("functionDeclarations").and_then(Value::as_array) {
                        for d in decls {
                            let name = d
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_string();
                            let description = d
                                .get("description")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned);
                            let schema_json = d
                                .get("parameters")
                                .map(Value::to_string)
                                .unwrap_or_else(|| "{}".to_string());
                            tools.push(ToolSpecSummary {
                                name,
                                description,
                                schema_json,
                            });
                        }
                    }
                }
            }
        }
        AiProviderKind::OpenAiResponses => {
            if let Some(inst) = obj.get("instructions").and_then(Value::as_str)
                && !inst.is_empty()
            {
                system_prompts.push(inst.to_string());
            }
            if let Some(input) = obj.get("input") {
                if let Some(s) = input.as_str() {
                    messages.push(NormalizedMessage {
                        role: "user".to_string(),
                        content: s.to_string(),
                        tool_calls: Vec::new(),
                        tool_call_id: None,
                    });
                } else if let Some(arr) = input.as_array() {
                    for item in arr {
                        let role = item
                            .get("role")
                            .and_then(Value::as_str)
                            .unwrap_or("user")
                            .to_string();
                        let text = item
                            .get("content")
                            .map(extract_content_text)
                            .unwrap_or_default();
                        if role == "system" || role == "developer" {
                            if !text.is_empty() {
                                system_prompts.push(text);
                            }
                        } else {
                            messages.push(NormalizedMessage {
                                role,
                                content: text,
                                tool_calls: Vec::new(),
                                tool_call_id: item
                                    .get("call_id")
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned),
                            });
                        }
                    }
                }
            }
            tools = extract_openai_or_anthropic_tools(obj.get("tools"));
        }
        AiProviderKind::AnthropicMessages
        | AiProviderKind::OpenAiChat
        | AiProviderKind::CompatibleGateway => {
            if let Some(sys) = obj.get("system") {
                let text = extract_content_text(sys);
                if !text.is_empty() {
                    system_prompts.push(text);
                }
            }
            if let Some(msg_arr) = obj.get("messages").and_then(Value::as_array) {
                for m in msg_arr {
                    let role = m
                        .get("role")
                        .and_then(Value::as_str)
                        .unwrap_or("user")
                        .to_string();
                    let (content, mut tool_calls) = extract_content_and_tools(m.get("content"));
                    if let Some(tc_arr) = m.get("tool_calls").and_then(Value::as_array) {
                        for tc in tc_arr {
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
                            tool_calls.push(ReassembledToolCall {
                                id,
                                name,
                                arguments_json,
                            });
                        }
                    }
                    let tool_call_id = m
                        .get("tool_call_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    if role == "system" || role == "developer" {
                        if !content.is_empty() {
                            system_prompts.push(content);
                        }
                    } else {
                        messages.push(NormalizedMessage {
                            role,
                            content,
                            tool_calls,
                            tool_call_id,
                        });
                    }
                }
            }
            tools = extract_openai_or_anthropic_tools(obj.get("tools"));
        }
        AiProviderKind::McpProtocol => {
            if let Some(method) = obj.get("method").and_then(Value::as_str) {
                messages.push(NormalizedMessage {
                    role: "mcp_request".to_string(),
                    content: format!("{method} {}", obj.get("params").unwrap_or(&Value::Null)),
                    tool_calls: Vec::new(),
                    tool_call_id: obj.get("id").map(Value::to_string),
                });
            }
        }
    }

    Some(NormalizedPrompt {
        provider,
        model,
        stream,
        system_prompts,
        messages,
        tools,
    })
}

pub fn extract_gemini_model_from_path(path: &str) -> Option<String> {
    let idx = path.find("/models/")?;
    let after = &path[idx + "/models/".len()..];
    let model = after.split(':').next()?.split('?').next()?.trim();
    (!model.is_empty()).then(|| model.to_string())
}

fn extract_content_text(val: &Value) -> String {
    extract_content_and_tools(Some(val)).0
}

fn extract_content_and_tools(val: Option<&Value>) -> (String, Vec<ReassembledToolCall>) {
    let Some(val) = val else {
        return (String::new(), Vec::new());
    };
    if let Some(s) = val.as_str() {
        return (s.to_string(), Vec::new());
    }
    let Some(arr) = val.as_array() else {
        return (String::new(), Vec::new());
    };

    let mut text_parts = Vec::new();
    let mut tool_calls = Vec::new();
    for block in arr {
        let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
        match btype {
            "text" | "input_text" | "output_text" => {
                if let Some(t) = block.get("text").and_then(Value::as_str) {
                    text_parts.push(t.to_string());
                }
            }
            "thinking" => {
                if let Some(t) = block.get("thinking").and_then(Value::as_str) {
                    text_parts.push(format!("[thinking] {t}"));
                }
            }
            "tool_use" => {
                let id = block
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let arguments_json = block
                    .get("input")
                    .map(Value::to_string)
                    .unwrap_or_else(|| "{}".to_string());
                tool_calls.push(ReassembledToolCall {
                    id,
                    name,
                    arguments_json,
                });
            }
            "tool_result" => {
                let content = block
                    .get("content")
                    .map(extract_content_text)
                    .unwrap_or_default();
                text_parts.push(content);
            }
            _ => {
                if let Some(t) = block.get("text").and_then(Value::as_str) {
                    text_parts.push(t.to_string());
                }
            }
        }
    }
    (text_parts.join("\n"), tool_calls)
}

fn extract_gemini_parts_text(node: &Value) -> String {
    extract_gemini_parts(node).0
}

fn extract_gemini_parts(node: &Value) -> (String, Vec<ReassembledToolCall>) {
    let mut texts = Vec::new();
    let mut tool_calls = Vec::new();
    if let Some(parts) = node.get("parts").and_then(Value::as_array) {
        for p in parts {
            if let Some(t) = p.get("text").and_then(Value::as_str) {
                texts.push(t.to_string());
            } else if let Some(fc) = p.get("functionCall") {
                let name = fc
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let arguments_json = fc
                    .get("args")
                    .map(Value::to_string)
                    .unwrap_or_else(|| "{}".to_string());
                tool_calls.push(ReassembledToolCall {
                    id: String::new(),
                    name,
                    arguments_json,
                });
            }
        }
    }
    (texts.join("\n"), tool_calls)
}

fn extract_openai_or_anthropic_tools(tools_val: Option<&Value>) -> Vec<ToolSpecSummary> {
    let Some(arr) = tools_val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for t in arr {
        if let Some(func) = t.get("function") {
            let name = func
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let description = func
                .get("description")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let schema_json = func
                .get("parameters")
                .map(Value::to_string)
                .unwrap_or_else(|| "{}".to_string());
            out.push(ToolSpecSummary {
                name,
                description,
                schema_json,
            });
        } else {
            let name = t
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let description = t
                .get("description")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let schema_json = t
                .get("input_schema")
                .or_else(|| t.get("parameters"))
                .map(Value::to_string)
                .unwrap_or_else(|| "{}".to_string());
            out.push(ToolSpecSummary {
                name,
                description,
                schema_json,
            });
        }
    }
    out
}
