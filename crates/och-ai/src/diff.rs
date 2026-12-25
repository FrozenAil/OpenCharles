use serde::{Deserialize, Serialize};

use crate::request::NormalizedPrompt;

/// Pinpoints the exact first divergence affecting LLM Prompt Cache prefix reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DivergenceKind {
    Identical,
    PureAppend {
        appended_messages: usize,
    },
    ToolsChanged {
        tool_index: usize,
        detail: String,
    },
    SystemPromptDiverged {
        block_index: usize,
        line: usize,
        column: usize,
        before_snippet: String,
        after_snippet: String,
    },
    MessageDiverged {
        message_index: usize,
        role_a: String,
        role_b: String,
        line: usize,
        column: usize,
        before_snippet: String,
        after_snippet: String,
    },
}

/// Result of comparing two LLM requests via [`diff_prompts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptDiffReport {
    pub cache_invalidated: bool,
    pub shared_system_blocks: usize,
    pub shared_messages: usize,
    pub divergence: DivergenceKind,
}

/// Compares the tool definitions, system prompts, and message prefixes of two [`NormalizedPrompt`]s
/// to pinpoint the first divergence breaking Prompt Cache hits.
pub fn diff_prompts(a: &NormalizedPrompt, b: &NormalizedPrompt) -> PromptDiffReport {
    // 1. Tool specs come first in most provider cache keys.
    let min_tools = a.tools.len().min(b.tools.len());
    for idx in 0..min_tools {
        if a.tools[idx] != b.tools[idx] {
            return PromptDiffReport {
                cache_invalidated: true,
                shared_system_blocks: 0,
                shared_messages: 0,
                divergence: DivergenceKind::ToolsChanged {
                    tool_index: idx,
                    detail: format!("tool '{}' != '{}'", a.tools[idx].name, b.tools[idx].name),
                },
            };
        }
    }
    if a.tools.len() != b.tools.len() {
        return PromptDiffReport {
            cache_invalidated: true,
            shared_system_blocks: 0,
            shared_messages: 0,
            divergence: DivergenceKind::ToolsChanged {
                tool_index: min_tools,
                detail: format!("tool count changed {} -> {}", a.tools.len(), b.tools.len()),
            },
        };
    }

    // 2. System prompt prefix.
    let min_sys = a.system_prompts.len().min(b.system_prompts.len());
    for idx in 0..min_sys {
        if a.system_prompts[idx] != b.system_prompts[idx] {
            let (line, column, before_snippet, after_snippet) =
                first_text_divergence(&a.system_prompts[idx], &b.system_prompts[idx]);
            return PromptDiffReport {
                cache_invalidated: true,
                shared_system_blocks: idx,
                shared_messages: 0,
                divergence: DivergenceKind::SystemPromptDiverged {
                    block_index: idx,
                    line,
                    column,
                    before_snippet,
                    after_snippet,
                },
            };
        }
    }
    if a.system_prompts.len() != b.system_prompts.len() {
        let before = a.system_prompts.get(min_sys).map(String::as_str).unwrap_or("");
        let after = b.system_prompts.get(min_sys).map(String::as_str).unwrap_or("");
        let (line, column, before_snippet, after_snippet) = first_text_divergence(before, after);
        return PromptDiffReport {
            cache_invalidated: true,
            shared_system_blocks: min_sys,
            shared_messages: 0,
            divergence: DivergenceKind::SystemPromptDiverged {
                block_index: min_sys,
                line,
                column,
                before_snippet,
                after_snippet,
            },
        };
    }

    // 3. Conversation history prefix.
    let min_msgs = a.messages.len().min(b.messages.len());
    for idx in 0..min_msgs {
        let ma = &a.messages[idx];
        let mb = &b.messages[idx];
        if ma != mb {
            let text_a = if ma.role != mb.role {
                format!("role={} {}", ma.role, ma.content)
            } else if ma.content != mb.content {
                ma.content.clone()
            } else {
                serde_json::to_string(&ma.tool_calls).unwrap_or_default()
            };
            let text_b = if ma.role != mb.role {
                format!("role={} {}", mb.role, mb.content)
            } else if ma.content != mb.content {
                mb.content.clone()
            } else {
                serde_json::to_string(&mb.tool_calls).unwrap_or_default()
            };
            let (line, column, before_snippet, after_snippet) =
                first_text_divergence(&text_a, &text_b);
            return PromptDiffReport {
                cache_invalidated: true,
                shared_system_blocks: a.system_prompts.len(),
                shared_messages: idx,
                divergence: DivergenceKind::MessageDiverged {
                    message_index: idx,
                    role_a: ma.role.clone(),
                    role_b: mb.role.clone(),
                    line,
                    column,
                    before_snippet,
                    after_snippet,
                },
            };
        }
    }

    if a.messages.len() == b.messages.len() {
        PromptDiffReport {
            cache_invalidated: false,
            shared_system_blocks: a.system_prompts.len(),
            shared_messages: min_msgs,
            divergence: DivergenceKind::Identical,
        }
    } else {
        PromptDiffReport {
            cache_invalidated: false,
            shared_system_blocks: a.system_prompts.len(),
            shared_messages: min_msgs,
            divergence: DivergenceKind::PureAppend {
                appended_messages: b.messages.len().abs_diff(a.messages.len()),
            },
        }
    }
}

fn first_text_divergence(a: &str, b: &str) -> (usize, usize, String, String) {
    let mut line = 1usize;
    let mut col = 1usize;
    let mut byte_idx = 0usize;
    let mut ia = a.chars();
    let mut ib = b.chars();

    loop {
        match (ia.next(), ib.next()) {
            (Some(ca), Some(cb)) if ca == cb => {
                byte_idx += ca.len_utf8();
                if ca == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
            }
            _ => break,
        }
    }

    let before_snippet = line_snippet(a, line);
    let after_snippet = line_snippet(b, line);
    let _ = byte_idx;
    (line, col, before_snippet, after_snippet)
}

fn line_snippet(text: &str, target_line: usize) -> String {
    let line = text
        .lines()
        .nth(target_line.saturating_sub(1))
        .unwrap_or("");
    let max_chars = 160;
    if line.chars().count() <= max_chars {
        line.to_string()
    } else {
        let mut s: String = line.chars().take(max_chars).collect();
        s.push('…');
        s
    }
}
