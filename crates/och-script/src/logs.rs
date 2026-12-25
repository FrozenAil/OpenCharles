use std::collections::{HashMap, VecDeque};

use och_core::now_epoch_ms;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Maximum console log entries retained per script rule.
pub const MAX_LOGS_PER_RULE: usize = 200;
/// Maximum byte length of a single formatted log line.
pub const MAX_LOG_LINE_BYTES: usize = 4 * 1024;

/// A single console or runtime error line captured from a QuickJS script rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptLogEntry {
    pub rule_id: String,
    pub flow_id: u64,
    pub level: String,
    pub message: String,
    pub timestamp_ms: u64,
}

/// Thread-safe bounded ring-buffer log store scoped per `rule_id`.
#[derive(Default)]
pub struct ScriptLogStore {
    rings: Mutex<HashMap<String, VecDeque<ScriptLogEntry>>>,
}

impl ScriptLogStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, rule_id: &str, flow_id: u64, level: &str, raw_message: &str) {
        let message = if raw_message.len() > MAX_LOG_LINE_BYTES {
            let mut end = MAX_LOG_LINE_BYTES;
            while !raw_message.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}…", &raw_message[..end])
        } else {
            raw_message.to_string()
        };

        let entry = ScriptLogEntry {
            rule_id: rule_id.to_string(),
            flow_id,
            level: level.to_string(),
            message,
            timestamp_ms: now_epoch_ms(),
        };

        let mut map = self.rings.lock();
        let ring = map
            .entry(rule_id.to_string())
            .or_insert_with(|| VecDeque::with_capacity(MAX_LOGS_PER_RULE.min(32)));
        if ring.len() >= MAX_LOGS_PER_RULE {
            ring.pop_front();
        }
        ring.push_back(entry);
    }

    pub fn list(&self, rule_id: &str) -> Vec<ScriptLogEntry> {
        self.rings
            .lock()
            .get(rule_id)
            .map(|r| r.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn list_all(&self) -> HashMap<String, Vec<ScriptLogEntry>> {
        self.rings
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
            .collect()
    }

    pub fn clear(&self, rule_id: Option<&str>) {
        let mut map = self.rings.lock();
        if let Some(id) = rule_id {
            map.remove(id);
        } else {
            map.clear();
        }
    }
}
