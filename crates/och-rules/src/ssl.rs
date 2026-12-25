use std::collections::HashMap;

use globset::{GlobBuilder, GlobMatcher};
use och_core::{OchError, now_epoch_ms};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::matcher::normalize_host;

pub const DEFAULT_PINNING_THRESHOLD: u32 = 2;

/// Host + optional port entry for SSL Proxying Include/Exclude lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationPattern {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl LocationPattern {
    pub fn new(host: impl Into<String>, port: Option<u16>) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}

/// Declarative SSL Proxying routing configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SslProxyingConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub include: Vec<LocationPattern>,
    #[serde(default)]
    pub exclude: Vec<LocationPattern>,
}

impl Default for SslProxyingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            include: Vec::new(),
            exclude: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

/// Outcome returned when deciding whether to decrypt or tunnel a TLS connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SslDecision {
    Mitm,
    Bypass,
    BypassPinned,
}

/// Snapshot of a dynamically pinned (auto-bypassed) host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedHostInfo {
    pub host: String,
    pub consecutive_failures: u32,
    pub pinned: bool,
    pub pinned_at_ms: Option<u64>,
    pub last_error: String,
}

pub(crate) struct CompiledLocation {
    matcher: GlobMatcher,
    port: Option<u16>,
}

impl CompiledLocation {
    pub(crate) fn compile(loc: &LocationPattern) -> Result<Self, OchError> {
        let host = normalize_host(&loc.host);
        let pat = if host.is_empty() { "*" } else { &host };
        let glob = GlobBuilder::new(pat)
            .case_insensitive(true)
            .build()
            .map_err(|e| OchError::config(format!("invalid SSL location pattern '{}': {e}", loc.host)))?;
        Ok(Self {
            matcher: glob.compile_matcher(),
            port: loc.port,
        })
    }

    pub(crate) fn matches(&self, host_norm: &str, port: u16) -> bool {
        if let Some(p) = self.port
            && p != port
        {
            return false;
        }
        self.matcher.is_match(host_norm)
    }
}

#[derive(Debug, Clone)]
struct PinEntry {
    consecutive_failures: u32,
    pinned: bool,
    pinned_at_ms: Option<u64>,
    last_error: String,
}

/// Adaptive SSL Pinning circuit breaker.
///
/// Automatically transitions a domain into dynamic `Pinned` bypass after `failure_threshold`
/// (default `2`) consecutive TLS Alert / UnknownCA / BadCertificate handshake failures.
pub struct PinningTracker {
    failure_threshold: u32,
    entries: RwLock<HashMap<String, PinEntry>>,
}

impl Default for PinningTracker {
    fn default() -> Self {
        Self::new(DEFAULT_PINNING_THRESHOLD)
    }
}

impl PinningTracker {
    pub fn new(failure_threshold: u32) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            entries: RwLock::new(HashMap::new()),
        }
    }

    pub fn failure_threshold(&self) -> u32 {
        self.failure_threshold
    }

    /// Records a downstream TLS handshake error. Returns `true` if this failure caused the host
    /// to transition into the dynamically `Pinned` bypass state (or was already pinned).
    pub fn record_handshake_failure(&self, host: &str, error_msg: &str) -> bool {
        if !looks_like_pinning_or_tls_alert(error_msg) {
            return false;
        }
        let key = normalize_host(host);
        if key.is_empty() {
            return false;
        }
        let mut guard = self.entries.write();
        let entry = guard.entry(key).or_insert_with(|| PinEntry {
            consecutive_failures: 0,
            pinned: false,
            pinned_at_ms: None,
            last_error: String::new(),
        });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_error = error_msg.to_string();
        if entry.consecutive_failures >= self.failure_threshold && !entry.pinned {
            entry.pinned = true;
            entry.pinned_at_ms = Some(now_epoch_ms());
        }
        entry.pinned
    }

    /// Resets consecutive failure count on a successful MITM handshake (unless already pinned).
    pub fn record_handshake_success(&self, host: &str) {
        let key = normalize_host(host);
        let mut guard = self.entries.write();
        if let Some(entry) = guard.get_mut(&key)
            && !entry.pinned
        {
            entry.consecutive_failures = 0;
            entry.last_error.clear();
        }
    }

    pub fn is_pinned(&self, host: &str) -> bool {
        let key = normalize_host(host);
        self.entries
            .read()
            .get(&key)
            .is_some_and(|entry| entry.pinned)
    }

    pub fn unpin(&self, host: &str) -> bool {
        let key = normalize_host(host);
        self.entries.write().remove(&key).is_some()
    }

    pub fn clear(&self) {
        self.entries.write().clear();
    }

    pub fn list_pinned(&self) -> Vec<PinnedHostInfo> {
        let mut out: Vec<PinnedHostInfo> = self
            .entries
            .read()
            .iter()
            .filter(|(_, e)| e.pinned)
            .map(|(host, e)| PinnedHostInfo {
                host: host.clone(),
                consecutive_failures: e.consecutive_failures,
                pinned: e.pinned,
                pinned_at_ms: e.pinned_at_ms,
                last_error: e.last_error.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.host.cmp(&b.host));
        out
    }

    pub fn list_all(&self) -> Vec<PinnedHostInfo> {
        let mut out: Vec<PinnedHostInfo> = self
            .entries
            .read()
            .iter()
            .map(|(host, e)| PinnedHostInfo {
                host: host.clone(),
                consecutive_failures: e.consecutive_failures,
                pinned: e.pinned,
                pinned_at_ms: e.pinned_at_ms,
                last_error: e.last_error.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.host.cmp(&b.host));
        out
    }
}

fn looks_like_pinning_or_tls_alert(error_msg: &str) -> bool {
    let lower = error_msg.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "unknownca",
        "unknown ca",
        "unknown_ca",
        "certificateunknown",
        "certificate unknown",
        "badcertificate",
        "bad certificate",
        "accessdenied",
        "alert",
        "certificate",
        "handshake",
        "eof",
        "reset",
        "decrypt",
    ];
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}
