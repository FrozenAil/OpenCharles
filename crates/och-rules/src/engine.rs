use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use globset::{GlobBuilder, GlobMatcher};
use och_core::{HeaderPair, OchError};
use parking_lot::Mutex;

use crate::charles_xml::{CharlesImportReport, import_charles_xml};
use crate::matcher::{CompiledMatcher, RequestMatchInput, normalize_host};
use crate::model::{
    BlockAction, BlockListRule, BreakpointRule, BreakpointTimeoutAction, ClientCertRule,
    DEFAULT_MIRROR_MAX_FILE_BYTES, MapLocalRule, MapRemoteRule, RewriteActionKind, RewritePhase,
    RewriteRule, RuleEntry, RuleSetConfig, RuleToolKind, ScriptRule, TextMatch,
};
use crate::regex_router::CompiledRegex;
use crate::ssl::{CompiledLocation, PinnedHostInfo, PinningTracker, SslDecision, SslProxyingConfig};
use crate::throttle::CompiledThrottleHandle;
use serde::{Deserialize, Serialize};

static COMPILED_RULESET_REV: AtomicU64 = AtomicU64::new(1);

const MAX_MIRROR_FILE_BYTES_CAP: u64 = 256 * 1024 * 1024;

/// Deterministic access control decision enforcing `Block List > Allow List > Normal Pipeline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessControlDecision {
    Allow,
    BlockedByBlockList {
        rule_id: String,
        action: BlockAction,
    },
    BlockedByAllowList {
        action: BlockAction,
    },
}

/// Diagnostic outcome of evaluating a sample HTTP request against the active ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleTestResult {
    pub ssl_decision: SslDecision,
    pub map_local_rule_id: Option<String>,
    pub map_local_status: Option<u16>,
    pub map_remote_rule_id: Option<String>,
    pub map_remote_target: Option<String>,
    pub rewrite_applied: bool,
    pub resulting_url: String,
    pub resulting_headers: Vec<HeaderPair>,
    #[serde(default)]
    pub blocked_by_rule_id: Option<String>,
    #[serde(default)]
    pub allow_list_blocked: bool,
    #[serde(default)]
    pub no_caching_applied: bool,
    #[serde(default)]
    pub dns_spoofed_target: Option<String>,
    #[serde(default)]
    pub mirror_matched: bool,
    #[serde(default)]
    pub client_cert_rule_id: Option<String>,
}

/// Resolved Map Local synthetic response ready to send to the client.
#[derive(Debug, Clone)]
pub struct ResolvedMapLocal {
    pub rule_id: String,
    pub status: u16,
    pub content_type: String,
    pub headers: Vec<HeaderPair>,
    pub body: Bytes,
}

/// Resolved Map Remote destination rewrite.
#[derive(Debug, Clone)]
pub struct ResolvedMapRemote {
    pub rule_id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub preserve_host: bool,
    pub preserve_header_case: bool,
}

enum CompiledTextMatch {
    Exact(String),
    Regex(CompiledRegex),
}

impl CompiledTextMatch {
    fn compile(spec: &TextMatch) -> Result<Self, OchError> {
        if spec.is_regex {
            Ok(Self::Regex(CompiledRegex::compile(&spec.pattern)?))
        } else {
            Ok(Self::Exact(spec.pattern.clone()))
        }
    }

    fn is_match(&self, text: &str) -> bool {
        match self {
            Self::Exact(s) => text.contains(s.as_str()),
            Self::Regex(re) => re.is_match(text),
        }
    }

    fn replace_all(&self, text: &str, replacement: &str) -> String {
        match self {
            Self::Exact(s) => text.replace(s.as_str(), replacement),
            Self::Regex(re) => re.replace_all(text, replacement),
        }
    }
}

enum CompiledActionKind {
    AddHeader {
        name: String,
        value: String,
    },
    ModifyHeader {
        name_lower: String,
        value_match: Option<CompiledTextMatch>,
        new_name: Option<String>,
        new_value: String,
    },
    RemoveHeader {
        name_matcher: GlobMatcher,
    },
    SetHost {
        host: String,
    },
    RewritePath {
        match_spec: CompiledTextMatch,
        replace_with: String,
    },
    SetQueryParam {
        name: String,
        value: String,
    },
    ModifyQueryParam {
        name: String,
        value_match: Option<CompiledTextMatch>,
        new_value: String,
    },
    RemoveQueryParam {
        name: String,
    },
    SetStatusCode {
        from: Option<u16>,
        to: u16,
    },
    RewriteBody {
        match_spec: CompiledTextMatch,
        replace_with: String,
    },
}

struct CompiledRewriteAction {
    phase: RewritePhase,
    action: CompiledActionKind,
}

struct CompiledMapLocal {
    raw: MapLocalRule,
    matcher: CompiledMatcher,
}

struct CompiledMapRemote {
    raw: MapRemoteRule,
    matcher: CompiledMatcher,
}

struct CompiledRewrite {
    matcher: CompiledMatcher,
    actions: Vec<CompiledRewriteAction>,
}

struct CompiledBreakpoint {
    raw: BreakpointRule,
    matcher: CompiledMatcher,
}

struct CompiledThrottleRule {
    hosts: Vec<CompiledLocation>,
    handle: Arc<CompiledThrottleHandle>,
}

struct CompiledScript {
    raw: ScriptRule,
    matcher: CompiledMatcher,
}

struct CompiledBlockRule {
    raw: BlockListRule,
    matcher: CompiledMatcher,
}

struct CompiledAllowRule {
    matcher: CompiledMatcher,
}

struct CompiledDnsSpoof {
    matcher: GlobMatcher,
    address: String,
}

struct CompiledMirrorRule {
    matcher: CompiledMatcher,
}

struct CompiledClientCert {
    raw: ClientCertRule,
    location: CompiledLocation,
}

/// Resolved breakpoint hit policy including effective timeout and fallback action.
#[derive(Debug, Clone)]
pub struct MatchedBreakpoint {
    pub rule_id: String,
    pub rule_name: String,
    pub timeout_secs: u32,
    pub on_timeout: BreakpointTimeoutAction,
}

/// Immutable compiled ruleset swapped atomically for lock-free hot-path evaluation.
pub struct CompiledRuleSet {
    pub revision: u64,
    pub ssl_enabled: bool,
    ssl_include: Vec<CompiledLocation>,
    ssl_exclude: Vec<CompiledLocation>,
    map_local: Vec<CompiledMapLocal>,
    map_remote: Vec<CompiledMapRemote>,
    rewrite: Vec<CompiledRewrite>,
    breakpoints: Vec<CompiledBreakpoint>,
    breakpoint_default_timeout_secs: u32,
    breakpoint_default_timeout_action: BreakpointTimeoutAction,
    throttle_only_selected: bool,
    throttle_selected_hosts: Vec<CompiledLocation>,
    throttle_default: Option<Arc<CompiledThrottleHandle>>,
    throttle_rules: Vec<CompiledThrottleRule>,
    scripts: Vec<CompiledScript>,
    block_list: Vec<CompiledBlockRule>,
    allow_list_action: BlockAction,
    allow_list: Vec<CompiledAllowRule>,
    no_caching_enabled: bool,
    no_caching_only_selected: bool,
    no_caching_hosts: Vec<CompiledLocation>,
    dns_spoof: Vec<CompiledDnsSpoof>,
    mirror_output_dir: Option<PathBuf>,
    mirror_only_selected: bool,
    mirror_max_file_bytes: u64,
    mirror_rules: Vec<CompiledMirrorRule>,
    client_certs: Vec<CompiledClientCert>,
    pub has_any_request_rules: bool,
    pub has_any_response_rules: bool,
    pub has_request_body_rewrites: bool,
    pub has_response_body_rewrites: bool,
    pub has_request_breakpoints: bool,
    pub has_response_breakpoints: bool,
    pub has_request_scripts: bool,
    pub has_response_scripts: bool,
    pub has_request_script_bodies: bool,
    pub has_response_script_bodies: bool,
    pub has_throttle: bool,
    pub has_access_control: bool,
    pub has_no_caching: bool,
    pub has_dns_spoofing: bool,
    pub has_mirror: bool,
    pub has_client_certs: bool,
    pub active_rule_count: usize,
}

impl CompiledRuleSet {
    pub fn compile(cfg: &RuleSetConfig) -> Result<Self, OchError> {
        Self::compile_reusing_buckets(cfg, None)
    }

    fn compile_reusing_buckets(
        cfg: &RuleSetConfig,
        prev: Option<&CompiledRuleSet>,
    ) -> Result<Self, OchError> {
        let mut ssl_include = Vec::with_capacity(cfg.ssl_proxying.include.len());
        for loc in &cfg.ssl_proxying.include {
            ssl_include.push(CompiledLocation::compile(loc)?);
        }
        let mut ssl_exclude = Vec::with_capacity(cfg.ssl_proxying.exclude.len());
        for loc in &cfg.ssl_proxying.exclude {
            ssl_exclude.push(CompiledLocation::compile(loc)?);
        }

        let mut map_local = Vec::new();
        if cfg.map_local_enabled {
            for rule in &cfg.map_local {
                if !rule.enabled {
                    continue;
                }
                map_local.push(CompiledMapLocal {
                    matcher: CompiledMatcher::compile(&rule.matcher)?,
                    raw: rule.clone(),
                });
            }
        }

        let mut map_remote = Vec::new();
        if cfg.map_remote_enabled {
            for rule in &cfg.map_remote {
                if !rule.enabled {
                    continue;
                }
                map_remote.push(CompiledMapRemote {
                    matcher: CompiledMatcher::compile(&rule.matcher)?,
                    raw: rule.clone(),
                });
            }
        }

        let mut rewrite = Vec::new();
        let mut has_req_rewrite = false;
        let mut has_res_rewrite = false;
        let mut has_request_body_rewrites = false;
        let mut has_response_body_rewrites = false;

        if cfg.rewrite_enabled {
            for rule in &cfg.rewrite {
                if !rule.enabled {
                    continue;
                }
                let matcher = CompiledMatcher::compile(&rule.matcher)?;
                let mut actions = Vec::new();
                for act in &rule.actions {
                    if !act.enabled {
                        continue;
                    }
                    let is_body_mut = matches!(act.action, RewriteActionKind::RewriteBody { .. });
                    if matches!(act.phase, RewritePhase::Request | RewritePhase::Both) {
                        has_req_rewrite = true;
                        if is_body_mut || matcher.requires_body() {
                            has_request_body_rewrites = true;
                        }
                    }
                    if matches!(act.phase, RewritePhase::Response | RewritePhase::Both) {
                        has_res_rewrite = true;
                        if is_body_mut || matcher.requires_body() {
                            has_response_body_rewrites = true;
                        }
                    }
                    let compiled_kind = match &act.action {
                        RewriteActionKind::AddHeader { name, value } => {
                            CompiledActionKind::AddHeader {
                                name: name.clone(),
                                value: value.clone(),
                            }
                        }
                        RewriteActionKind::ModifyHeader {
                            name,
                            value_match,
                            new_name,
                            new_value,
                        } => CompiledActionKind::ModifyHeader {
                            name_lower: name.trim().to_ascii_lowercase(),
                            value_match: value_match
                                .as_ref()
                                .map(CompiledTextMatch::compile)
                                .transpose()?,
                            new_name: new_name.clone(),
                            new_value: new_value.clone(),
                        },
                        RewriteActionKind::RemoveHeader { name } => {
                            let glob = GlobBuilder::new(&name.trim().to_ascii_lowercase())
                                .case_insensitive(true)
                                .build()
                                .map_err(|e| {
                                    OchError::config(format!("invalid header glob '{name}': {e}"))
                                })?;
                            CompiledActionKind::RemoveHeader {
                                name_matcher: glob.compile_matcher(),
                            }
                        }
                        RewriteActionKind::SetHost { host } => {
                            CompiledActionKind::SetHost { host: host.clone() }
                        }
                        RewriteActionKind::RewritePath {
                            match_spec,
                            replace_with,
                        } => CompiledActionKind::RewritePath {
                            match_spec: CompiledTextMatch::compile(match_spec)?,
                            replace_with: replace_with.clone(),
                        },
                        RewriteActionKind::SetQueryParam { name, value } => {
                            CompiledActionKind::SetQueryParam {
                                name: name.clone(),
                                value: value.clone(),
                            }
                        }
                        RewriteActionKind::ModifyQueryParam {
                            name,
                            value_match,
                            new_value,
                        } => CompiledActionKind::ModifyQueryParam {
                            name: name.clone(),
                            value_match: value_match
                                .as_ref()
                                .map(CompiledTextMatch::compile)
                                .transpose()?,
                            new_value: new_value.clone(),
                        },
                        RewriteActionKind::RemoveQueryParam { name } => {
                            CompiledActionKind::RemoveQueryParam { name: name.clone() }
                        }
                        RewriteActionKind::SetStatusCode { from, to } => {
                            CompiledActionKind::SetStatusCode {
                                from: *from,
                                to: *to,
                            }
                        }
                        RewriteActionKind::RewriteBody {
                            match_spec,
                            replace_with,
                        } => CompiledActionKind::RewriteBody {
                            match_spec: CompiledTextMatch::compile(match_spec)?,
                            replace_with: replace_with.clone(),
                        },
                    };
                    actions.push(CompiledRewriteAction {
                        phase: act.phase,
                        action: compiled_kind,
                    });
                }
                if !actions.is_empty() {
                    rewrite.push(CompiledRewrite { matcher, actions });
                }
            }
        }

        let mut breakpoints = Vec::new();
        let mut has_request_breakpoints = false;
        let mut has_response_breakpoints = false;
        if cfg.breakpoints_enabled {
            for bp in &cfg.breakpoints {
                if !bp.enabled || (!bp.intercept_request && !bp.intercept_response) {
                    continue;
                }
                if bp.intercept_request {
                    has_request_breakpoints = true;
                }
                if bp.intercept_response {
                    has_response_breakpoints = true;
                }
                breakpoints.push(CompiledBreakpoint {
                    matcher: CompiledMatcher::compile(&bp.matcher)?,
                    raw: bp.clone(),
                });
            }
        }

        let mut prev_handles: HashMap<&str, &Arc<CompiledThrottleHandle>> = HashMap::new();
        if let Some(prev_rs) = prev {
            if let Some(ref d) = prev_rs.throttle_default {
                prev_handles.insert(d.id.as_str(), d);
            }
            for tr in &prev_rs.throttle_rules {
                prev_handles.insert(tr.handle.id.as_str(), &tr.handle);
            }
        }

        let mut throttle_selected_hosts = Vec::new();
        let mut throttle_default = None;
        let mut throttle_rules = Vec::new();
        let mut has_throttle = false;
        if cfg.throttle.enabled {
            for loc in &cfg.throttle.selected_hosts {
                throttle_selected_hosts.push(CompiledLocation::compile(loc)?);
            }
            for rule in &cfg.throttle.rules {
                if !rule.enabled || rule.hosts.is_empty() {
                    continue;
                }
                let mut hosts = Vec::with_capacity(rule.hosts.len());
                for loc in &rule.hosts {
                    hosts.push(CompiledLocation::compile(loc)?);
                }
                let prev_h = prev_handles.get(rule.id.as_str()).copied();
                let handle = Arc::new(CompiledThrottleHandle::new(
                    rule.id.clone(),
                    &rule.profile,
                    prev_h.and_then(|h| h.downlink.clone()),
                    prev_h.and_then(|h| h.uplink.clone()),
                ));
                throttle_rules.push(CompiledThrottleRule { hosts, handle });
            }
            let prev_def = prev_handles.get("__default__").copied();
            let def_handle = Arc::new(CompiledThrottleHandle::new(
                "__default__".to_string(),
                &cfg.throttle.default_profile,
                prev_def.and_then(|h| h.downlink.clone()),
                prev_def.and_then(|h| h.uplink.clone()),
            ));
            let default_is_active = !cfg.throttle.only_selected_hosts
                || !throttle_selected_hosts.is_empty();
            if default_is_active
                && (def_handle.downlink.is_some()
                    || def_handle.uplink.is_some()
                    || def_handle.latency_ms > 0
                    || def_handle.jitter_ms > 0)
            {
                throttle_default = Some(def_handle);
            }
            has_throttle = !throttle_rules.is_empty() || throttle_default.is_some();
        }

        let mut scripts = Vec::new();
        let mut has_request_scripts = false;
        let mut has_response_scripts = false;
        let mut has_request_script_bodies = false;
        let mut has_response_script_bodies = false;
        if cfg.scripts_enabled {
            for sc in &cfg.scripts {
                if !sc.enabled || sc.code.trim().is_empty() {
                    continue;
                }
                let matcher = CompiledMatcher::compile(&sc.matcher)?;
                if matches!(sc.phase, RewritePhase::Request | RewritePhase::Both) {
                    has_request_scripts = true;
                    if sc.include_body || matcher.requires_body() {
                        has_request_script_bodies = true;
                    }
                }
                if matches!(sc.phase, RewritePhase::Response | RewritePhase::Both) {
                    has_response_scripts = true;
                    if sc.include_body || matcher.requires_body() {
                        has_response_script_bodies = true;
                    }
                }
                scripts.push(CompiledScript {
                    raw: sc.clone(),
                    matcher,
                });
            }
        }

        let mut block_list = Vec::new();
        if cfg.block_list_enabled {
            for rule in &cfg.block_list {
                if !rule.enabled {
                    continue;
                }
                block_list.push(CompiledBlockRule {
                    matcher: CompiledMatcher::compile(&rule.matcher)?,
                    raw: rule.clone(),
                });
            }
        }

        let mut allow_list = Vec::new();
        if cfg.allow_list_enabled {
            for rule in &cfg.allow_list {
                if !rule.enabled {
                    continue;
                }
                allow_list.push(CompiledAllowRule {
                    matcher: CompiledMatcher::compile(&rule.matcher)?,
                });
            }
        }

        let mut no_caching_hosts = Vec::new();
        if cfg.no_caching.enabled {
            for loc in &cfg.no_caching.selected_hosts {
                no_caching_hosts.push(CompiledLocation::compile(loc)?);
            }
        }
        let has_no_caching = cfg.no_caching.enabled
            && (!cfg.no_caching.only_selected_hosts || !no_caching_hosts.is_empty());

        let mut dns_spoof = Vec::new();
        if cfg.dns_spoofing.enabled {
            for rule in &cfg.dns_spoofing.rules {
                if !rule.enabled {
                    continue;
                }
                let addr_clean = validate_dns_spoof_address(&rule.address)?;
                let host_norm = normalize_host(&rule.host);
                if host_norm.is_empty() {
                    return Err(OchError::config("DNS spoofing host pattern cannot be empty"));
                }
                let glob = GlobBuilder::new(&host_norm)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| {
                        OchError::config(format!("invalid DNS spoofing host glob '{}': {e}", rule.host))
                    })?;
                dns_spoof.push(CompiledDnsSpoof {
                    matcher: glob.compile_matcher(),
                    address: addr_clean,
                });
            }
        }

        let mut mirror_rules = Vec::new();
        let mirror_output_dir = cfg
            .mirror
            .output_dir
            .clone()
            .filter(|p| !p.as_os_str().is_empty());
        if cfg.mirror.enabled && mirror_output_dir.is_some() {
            for rule in &cfg.mirror.rules {
                if !rule.enabled {
                    continue;
                }
                mirror_rules.push(CompiledMirrorRule {
                    matcher: CompiledMatcher::compile(&rule.matcher)?,
                });
            }
        }
        let mirror_max_file_bytes = if cfg.mirror.max_file_bytes == 0 {
            DEFAULT_MIRROR_MAX_FILE_BYTES
        } else {
            cfg.mirror.max_file_bytes.min(MAX_MIRROR_FILE_BYTES_CAP)
        };
        let has_mirror = cfg.mirror.enabled
            && mirror_output_dir.is_some()
            && (!cfg.mirror.only_selected_locations || !mirror_rules.is_empty());

        if cfg.reverse_proxies_enabled {
            for rp in &cfg.reverse_proxies {
                if !rp.enabled {
                    continue;
                }
                let scheme = rp.remote_scheme.trim().to_ascii_lowercase();
                if scheme != "http" && scheme != "https" {
                    return Err(OchError::config(format!(
                        "reverse proxy '{}' has unsupported remote_scheme '{}' (expected http or https)",
                        rp.id, rp.remote_scheme
                    )));
                }
                if rp.remote_host.trim().is_empty() {
                    return Err(OchError::config(format!(
                        "reverse proxy '{}' remote_host cannot be empty",
                        rp.id
                    )));
                }
            }
        }

        let mut client_certs = Vec::new();
        if cfg.client_certificates_enabled {
            for cc in &cfg.client_certificates {
                if !cc.enabled {
                    continue;
                }
                validate_client_cert_rule(cc)?;
                let location = CompiledLocation::compile(&crate::ssl::LocationPattern::new(
                    cc.host.clone(),
                    cc.port,
                ))?;
                client_certs.push(CompiledClientCert {
                    raw: cc.clone(),
                    location,
                });
            }
        }

        let has_access_control = !block_list.is_empty() || !allow_list.is_empty();
        let has_dns_spoofing = !dns_spoof.is_empty();
        let has_client_certs = !client_certs.is_empty();

        let has_any_request_rules = has_access_control
            || has_no_caching
            || !map_local.is_empty()
            || !map_remote.is_empty()
            || has_req_rewrite
            || has_request_breakpoints
            || has_request_scripts;
        let has_any_response_rules =
            has_no_caching || has_res_rewrite || has_response_breakpoints || has_response_scripts;
        let active_rp_count = if cfg.reverse_proxies_enabled {
            cfg.reverse_proxies.iter().filter(|r| r.enabled).count()
        } else {
            0
        };
        let active_rule_count = ssl_include.len()
            + ssl_exclude.len()
            + map_local.len()
            + map_remote.len()
            + rewrite.len()
            + breakpoints.len()
            + throttle_rules.len()
            + usize::from(throttle_default.is_some())
            + scripts.len()
            + block_list.len()
            + allow_list.len()
            + usize::from(has_no_caching)
            + dns_spoof.len()
            + usize::from(has_mirror)
            + active_rp_count
            + client_certs.len();

        Ok(Self {
            revision: COMPILED_RULESET_REV.fetch_add(1, Ordering::Relaxed),
            ssl_enabled: cfg.ssl_proxying.enabled,
            ssl_include,
            ssl_exclude,
            map_local,
            map_remote,
            rewrite,
            breakpoints,
            breakpoint_default_timeout_secs: cfg.breakpoint_default_timeout_secs.clamp(5, 300),
            breakpoint_default_timeout_action: cfg.breakpoint_default_timeout_action,
            throttle_only_selected: cfg.throttle.only_selected_hosts,
            throttle_selected_hosts,
            throttle_default,
            throttle_rules,
            scripts,
            block_list,
            allow_list_action: cfg.allow_list_action.clone(),
            allow_list,
            no_caching_enabled: cfg.no_caching.enabled,
            no_caching_only_selected: cfg.no_caching.only_selected_hosts,
            no_caching_hosts,
            dns_spoof,
            mirror_output_dir: has_mirror.then_some(mirror_output_dir).flatten(),
            mirror_only_selected: cfg.mirror.only_selected_locations,
            mirror_max_file_bytes,
            mirror_rules,
            client_certs,
            has_any_request_rules,
            has_any_response_rules,
            has_request_body_rewrites,
            has_response_body_rewrites,
            has_request_breakpoints,
            has_response_breakpoints,
            has_request_scripts,
            has_response_scripts,
            has_request_script_bodies,
            has_response_script_bodies,
            has_throttle,
            has_access_control,
            has_no_caching,
            has_dns_spoofing,
            has_mirror,
            has_client_certs,
            active_rule_count,
        })
    }

    /// Evaluates Block List & Allow List with strict priority:
    /// `Block List > Allow List (when enabled & non-empty) > Normal Pipeline`.
    #[inline]
    pub fn evaluate_access_control(&self, input: &RequestMatchInput<'_>) -> AccessControlDecision {
        if !self.has_access_control {
            return AccessControlDecision::Allow;
        }
        for rule in &self.block_list {
            if rule.matcher.matches(input) {
                return AccessControlDecision::BlockedByBlockList {
                    rule_id: rule.raw.id.clone(),
                    action: rule.raw.action.clone(),
                };
            }
        }
        if !self.allow_list.is_empty() {
            if self.allow_list.iter().any(|r| r.matcher.matches(input)) {
                return AccessControlDecision::Allow;
            }
            return AccessControlDecision::BlockedByAllowList {
                action: self.allow_list_action.clone(),
            };
        }
        AccessControlDecision::Allow
    }

    /// Evaluates tunnel-level access control at `CONNECT` time.
    ///
    /// When `will_mitm` is `true` and the matched action is `RejectStatus`, returns `Allow`
    /// so MITM decrypts and `on_request` returns the exact HTTP status code and message.
    #[inline]
    pub fn evaluate_connect_access_control(
        &self,
        host: &str,
        port: u16,
        will_mitm: bool,
    ) -> AccessControlDecision {
        if !self.has_access_control {
            return AccessControlDecision::Allow;
        }
        for rule in &self.block_list {
            if rule.matcher.is_host_port_only()
                && rule.matcher.matches_connect_host_port("https", host, port)
            {
                if !will_mitm || matches!(rule.raw.action, BlockAction::CloseConnection) {
                    return AccessControlDecision::BlockedByBlockList {
                        rule_id: rule.raw.id.clone(),
                        action: rule.raw.action.clone(),
                    };
                }
                // Let MITM run so HTTP layer responds with RejectStatus { status_code, message }.
                return AccessControlDecision::Allow;
            }
        }
        if !self.allow_list.is_empty()
            && !self
                .allow_list
                .iter()
                .any(|r| r.matcher.matches_connect_host_port("https", host, port))
            && (!will_mitm || matches!(self.allow_list_action, BlockAction::CloseConnection))
        {
            return AccessControlDecision::BlockedByAllowList {
                action: self.allow_list_action.clone(),
            };
        }
        AccessControlDecision::Allow
    }

    /// Returns `true` when No Caching applies to `host:port`.
    #[inline]
    pub fn should_disable_cache(&self, host: &str, port: u16) -> bool {
        if !self.has_no_caching || !self.no_caching_enabled {
            return false;
        }
        if !self.no_caching_only_selected {
            return true;
        }
        let host_norm = normalize_host(host);
        self.no_caching_hosts
            .iter()
            .any(|loc| loc.matches(&host_norm, port))
    }

    /// Mutates request headers to disable upstream HTTP caching.
    pub fn apply_request_no_caching(headers: &mut Vec<HeaderPair>) {
        headers.retain(|h| {
            !matches!(
                h.name.to_ascii_lowercase().as_str(),
                "if-modified-since" | "if-none-match" | "pragma" | "cache-control"
            )
        });
        headers.push(HeaderPair::new("Pragma", "no-cache"));
        headers.push(HeaderPair::new("Cache-Control", "no-cache"));
    }

    /// Mutates response headers to disable client HTTP caching.
    pub fn apply_response_no_caching(headers: &mut Vec<HeaderPair>) {
        headers.retain(|h| {
            !matches!(
                h.name.to_ascii_lowercase().as_str(),
                "etag" | "last-modified" | "expires" | "pragma" | "cache-control"
            )
        });
        headers.push(HeaderPair::new(
            "Cache-Control",
            "no-cache, no-store, must-revalidate",
        ));
        headers.push(HeaderPair::new("Pragma", "no-cache"));
    }

    /// Resolves a DNS Spoofing override address for `host`, if any rule matches.
    #[inline]
    pub fn resolve_dns_spoof(&self, host: &str) -> Option<String> {
        if !self.has_dns_spoofing {
            return None;
        }
        let host_norm = normalize_host(host);
        for rule in &self.dns_spoof {
            if rule.matcher.is_match(&host_norm) {
                return Some(rule.address.clone());
            }
        }
        None
    }

    /// Returns `(output_dir, max_file_bytes)` if Mirror matches the given flow.
    #[inline]
    pub fn resolve_mirror_target(&self, input: &RequestMatchInput<'_>) -> Option<(PathBuf, u64)> {
        if !self.has_mirror {
            return None;
        }
        let out_dir = self.mirror_output_dir.as_ref()?;
        if !self.mirror_only_selected || self.mirror_rules.iter().any(|r| r.matcher.matches(input)) {
            return Some((out_dir.clone(), self.mirror_max_file_bytes));
        }
        None
    }

    /// Resolves the first enabled mTLS client certificate rule matching `host:port`.
    #[inline]
    pub fn resolve_client_cert_rule(&self, host: &str, port: u16) -> Option<ClientCertRule> {
        if !self.has_client_certs {
            return None;
        }
        let host_norm = normalize_host(host);
        for rule in &self.client_certs {
            if rule.location.matches(&host_norm, port) {
                return Some(rule.raw.clone());
            }
        }
        None
    }

    /// Wait-free throttle lookup returning `None` immediately when disabled or host is unmatched.
    #[inline]
    pub fn resolve_throttle(&self, host: &str, port: u16) -> Option<Arc<CompiledThrottleHandle>> {
        if !self.has_throttle {
            return None;
        }
        let host_norm = normalize_host(host);
        for rule in &self.throttle_rules {
            if rule.hosts.iter().any(|l| l.matches(&host_norm, port)) {
                return Some(Arc::clone(&rule.handle));
            }
        }
        if let Some(ref def) = self.throttle_default
            && (!self.throttle_only_selected
                || self
                    .throttle_selected_hosts
                    .iter()
                    .any(|l| l.matches(&host_norm, port)))
        {
            return Some(Arc::clone(def));
        }
        None
    }

    /// Matches the first active request-phase breakpoint rule, if any.
    pub fn match_request_breakpoint(&self, input: &RequestMatchInput<'_>) -> Option<MatchedBreakpoint> {
        if !self.has_request_breakpoints {
            return None;
        }
        for bp in &self.breakpoints {
            if bp.raw.intercept_request && bp.matcher.matches(input) {
                return Some(MatchedBreakpoint {
                    rule_id: bp.raw.id.clone(),
                    rule_name: bp.raw.name.clone(),
                    timeout_secs: bp
                        .raw
                        .timeout_secs
                        .unwrap_or(self.breakpoint_default_timeout_secs)
                        .clamp(5, 300),
                    on_timeout: bp
                        .raw
                        .on_timeout
                        .unwrap_or(self.breakpoint_default_timeout_action),
                });
            }
        }
        None
    }

    /// Matches the first active response-phase breakpoint rule, if any.
    pub fn match_response_breakpoint(&self, input: &RequestMatchInput<'_>) -> Option<MatchedBreakpoint> {
        if !self.has_response_breakpoints {
            return None;
        }
        for bp in &self.breakpoints {
            if bp.raw.intercept_response && bp.matcher.matches(input) {
                return Some(MatchedBreakpoint {
                    rule_id: bp.raw.id.clone(),
                    rule_name: bp.raw.name.clone(),
                    timeout_secs: bp
                        .raw
                        .timeout_secs
                        .unwrap_or(self.breakpoint_default_timeout_secs)
                        .clamp(5, 300),
                    on_timeout: bp
                        .raw
                        .on_timeout
                        .unwrap_or(self.breakpoint_default_timeout_action),
                });
            }
        }
        None
    }

    /// Returns all enabled script rules whose matcher hits the request.
    pub fn matching_request_scripts(&self, input: &RequestMatchInput<'_>) -> Vec<ScriptRule> {
        if !self.has_request_scripts {
            return Vec::new();
        }
        self.scripts
            .iter()
            .filter(|s| {
                matches!(s.raw.phase, RewritePhase::Request | RewritePhase::Both)
                    && s.matcher.matches(input)
            })
            .map(|s| s.raw.clone())
            .collect()
    }

    /// Returns all enabled script rules whose matcher hits the response.
    pub fn matching_response_scripts(&self, input: &RequestMatchInput<'_>) -> Vec<ScriptRule> {
        if !self.has_response_scripts {
            return Vec::new();
        }
        self.scripts
            .iter()
            .filter(|s| {
                matches!(s.raw.phase, RewritePhase::Response | RewritePhase::Both)
                    && s.matcher.matches(input)
            })
            .map(|s| s.raw.clone())
            .collect()
    }

    pub fn decide_ssl(&self, host: &str, port: u16, pinning: &PinningTracker) -> SslDecision {
        let host_norm = normalize_host(host);
        if pinning.is_pinned(&host_norm) {
            return SslDecision::BypassPinned;
        }
        if !self.ssl_enabled {
            return SslDecision::Bypass;
        }
        if self.ssl_exclude.iter().any(|l| l.matches(&host_norm, port)) {
            return SslDecision::Bypass;
        }
        if self.ssl_include.iter().any(|l| l.matches(&host_norm, port)) {
            return SslDecision::Mitm;
        }
        SslDecision::Bypass
    }

    pub fn evaluate_map_local(&self, input: &RequestMatchInput<'_>) -> Option<ResolvedMapLocal> {
        for rule in &self.map_local {
            if !rule.matcher.matches(input) {
                continue;
            }
            match resolve_map_local(&rule.raw, input.path) {
                Ok(resolved) => return Some(resolved),
                Err(err) => {
                    tracing::warn!(rule_id = %rule.raw.id, error = %err, "map local resolution failed");
                    return Some(ResolvedMapLocal {
                        rule_id: rule.raw.id.clone(),
                        status: 500,
                        content_type: "text/plain; charset=utf-8".to_string(),
                        headers: Vec::new(),
                        body: Bytes::from(format!("Map Local error: {err}")),
                    });
                }
            }
        }
        None
    }

    pub fn evaluate_map_remote(&self, input: &RequestMatchInput<'_>) -> Option<ResolvedMapRemote> {
        for rule in &self.map_remote {
            if !rule.matcher.matches(input) {
                continue;
            }
            let r = &rule.raw;
            let scheme = r
                .dest_scheme
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(input.scheme)
                .to_ascii_lowercase();
            let host = r
                .dest_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(input.host)
                .to_string();
            let port = r.dest_port.unwrap_or_else(|| {
                if r.dest_scheme.is_some() {
                    if scheme == "https" { 443 } else { 80 }
                } else {
                    input.port
                }
            });
            let path = if let Some(ref dest_path) = r.dest_path {
                rewrite_remote_path(r.matcher.path.as_deref(), input.path, dest_path)
            } else {
                input.path.to_string()
            };
            let query = match r.dest_query.as_deref() {
                Some(q) => q.trim_start_matches('?'),
                None => input.query,
            };
            let path_and_query = if query.is_empty() {
                path
            } else {
                format!("{path}?{query}")
            };
            return Some(ResolvedMapRemote {
                rule_id: r.id.clone(),
                scheme,
                host,
                port,
                path_and_query,
                preserve_host: r.preserve_host,
                preserve_header_case: r.preserve_header_case,
            });
        }
        None
    }

    /// Applies all matching request Rewrite actions in-place.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_request_rewrites(
        &self,
        scheme: &str,
        method: &str,
        host: &mut String,
        port: u16,
        path: &mut String,
        query: &mut String,
        headers: &mut Vec<HeaderPair>,
        body: &mut Option<String>,
    ) -> bool {
        let mut modified = false;
        for rule in &self.rewrite {
            let matches = {
                let input = RequestMatchInput {
                    scheme,
                    method,
                    host: host.as_str(),
                    port,
                    path: path.as_str(),
                    query: query.as_str(),
                    headers: headers.as_slice(),
                    body: body.as_deref(),
                };
                rule.matcher.matches(&input)
            };
            if !matches {
                continue;
            }
            for act in &rule.actions {
                if !matches!(act.phase, RewritePhase::Request | RewritePhase::Both) {
                    continue;
                }
                match &act.action {
                    CompiledActionKind::AddHeader { name, value } => {
                        headers.push(HeaderPair::new(name.clone(), value.clone()));
                        modified = true;
                    }
                    CompiledActionKind::ModifyHeader {
                        name_lower,
                        value_match,
                        new_name,
                        new_value,
                    } => {
                        for h in headers.iter_mut() {
                            if !h.name.eq_ignore_ascii_case(name_lower) {
                                continue;
                            }
                            if let Some(vm) = value_match {
                                if vm.is_match(&h.value) {
                                    h.value = vm.replace_all(&h.value, new_value);
                                    if let Some(nn) = new_name {
                                        h.name = nn.clone();
                                    }
                                    modified = true;
                                }
                            } else {
                                h.value = new_value.clone();
                                if let Some(nn) = new_name {
                                    h.name = nn.clone();
                                }
                                modified = true;
                            }
                        }
                    }
                    CompiledActionKind::RemoveHeader { name_matcher } => {
                        let before = headers.len();
                        headers.retain(|h| !name_matcher.is_match(h.name.to_ascii_lowercase()));
                        if headers.len() != before {
                            modified = true;
                        }
                    }
                    CompiledActionKind::SetHost { host: new_host } => {
                        *host = new_host.clone();
                        let mut found = false;
                        for h in headers.iter_mut() {
                            if h.name.eq_ignore_ascii_case("host") {
                                h.value = new_host.clone();
                                found = true;
                            }
                        }
                        if !found {
                            headers.push(HeaderPair::new("Host", new_host.clone()));
                        }
                        modified = true;
                    }
                    CompiledActionKind::RewritePath {
                        match_spec,
                        replace_with,
                    } => {
                        if match_spec.is_match(path) {
                            *path = match_spec.replace_all(path, replace_with);
                            modified = true;
                        }
                    }
                    CompiledActionKind::SetQueryParam { name, value } => {
                        *query = set_query_param(query, name, value);
                        modified = true;
                    }
                    CompiledActionKind::ModifyQueryParam {
                        name,
                        value_match,
                        new_value,
                    } => {
                        let (updated, changed) =
                            modify_query_param(query, name, value_match.as_ref(), new_value);
                        if changed {
                            *query = updated;
                            modified = true;
                        }
                    }
                    CompiledActionKind::RemoveQueryParam { name } => {
                        let (updated, changed) = remove_query_param(query, name);
                        if changed {
                            *query = updated;
                            modified = true;
                        }
                    }
                    CompiledActionKind::RewriteBody {
                        match_spec,
                        replace_with,
                    } => {
                        if let Some(b) = body.as_mut()
                            && match_spec.is_match(b)
                        {
                            *b = match_spec.replace_all(b, replace_with);
                            modified = true;
                        }
                    }
                    CompiledActionKind::SetStatusCode { .. } => {}
                }
            }
        }
        modified
    }

    /// Applies all matching response Rewrite actions in-place.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_response_rewrites(
        &self,
        scheme: &str,
        method: &str,
        host: &str,
        port: u16,
        path: &str,
        query: &str,
        status: &mut u16,
        headers: &mut Vec<HeaderPair>,
        body: &mut Option<String>,
    ) -> bool {
        let mut modified = false;
        for rule in &self.rewrite {
            let matches = {
                let input = RequestMatchInput {
                    scheme,
                    method,
                    host,
                    port,
                    path,
                    query,
                    headers: headers.as_slice(),
                    body: body.as_deref(),
                };
                rule.matcher.matches(&input)
            };
            if !matches {
                continue;
            }
            for act in &rule.actions {
                if !matches!(act.phase, RewritePhase::Response | RewritePhase::Both) {
                    continue;
                }
                match &act.action {
                    CompiledActionKind::AddHeader { name, value } => {
                        headers.push(HeaderPair::new(name.clone(), value.clone()));
                        modified = true;
                    }
                    CompiledActionKind::ModifyHeader {
                        name_lower,
                        value_match,
                        new_name,
                        new_value,
                    } => {
                        for h in headers.iter_mut() {
                            if !h.name.eq_ignore_ascii_case(name_lower) {
                                continue;
                            }
                            if let Some(vm) = value_match {
                                if vm.is_match(&h.value) {
                                    h.value = vm.replace_all(&h.value, new_value);
                                    if let Some(nn) = new_name {
                                        h.name = nn.clone();
                                    }
                                    modified = true;
                                }
                            } else {
                                h.value = new_value.clone();
                                if let Some(nn) = new_name {
                                    h.name = nn.clone();
                                }
                                modified = true;
                            }
                        }
                    }
                    CompiledActionKind::RemoveHeader { name_matcher } => {
                        let before = headers.len();
                        headers.retain(|h| !name_matcher.is_match(h.name.to_ascii_lowercase()));
                        if headers.len() != before {
                            modified = true;
                        }
                    }
                    CompiledActionKind::SetStatusCode { from, to } => {
                        if from.is_none_or(|expected| expected == *status) {
                            *status = *to;
                            modified = true;
                        }
                    }
                    CompiledActionKind::RewriteBody {
                        match_spec,
                        replace_with,
                    } => {
                        if let Some(b) = body.as_mut()
                            && match_spec.is_match(b)
                        {
                            *b = match_spec.replace_all(b, replace_with);
                            modified = true;
                        }
                    }
                    CompiledActionKind::SetHost { .. }
                    | CompiledActionKind::RewritePath { .. }
                    | CompiledActionKind::SetQueryParam { .. }
                    | CompiledActionKind::ModifyQueryParam { .. }
                    | CompiledActionKind::RemoveQueryParam { .. } => {}
                }
            }
        }
        modified
    }
}

/// Lock-free hot-reload rules handle backed by [`ArcSwap`] and [`PinningTracker`].
pub struct RuleEngine {
    config: Mutex<RuleSetConfig>,
    compiled: ArcSwap<CompiledRuleSet>,
    pinning: Arc<PinningTracker>,
    revision_tx: tokio::sync::watch::Sender<u64>,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new(RuleSetConfig::default()).expect("empty ruleset always compiles")
    }
}

impl RuleEngine {
    pub fn new(config: RuleSetConfig) -> Result<Self, OchError> {
        let compiled = CompiledRuleSet::compile(&config)?;
        let (revision_tx, _rx) = tokio::sync::watch::channel(compiled.revision);
        Ok(Self {
            config: Mutex::new(config),
            compiled: ArcSwap::from_pointee(compiled),
            pinning: Arc::new(PinningTracker::default()),
            revision_tx,
        })
    }

    pub fn with_pinning_threshold(config: RuleSetConfig, threshold: u32) -> Result<Self, OchError> {
        let compiled = CompiledRuleSet::compile(&config)?;
        let (revision_tx, _rx) = tokio::sync::watch::channel(compiled.revision);
        Ok(Self {
            config: Mutex::new(config),
            compiled: ArcSwap::from_pointee(compiled),
            pinning: Arc::new(PinningTracker::new(threshold)),
            revision_tx,
        })
    }

    pub fn subscribe_revisions(&self) -> tokio::sync::watch::Receiver<u64> {
        self.revision_tx.subscribe()
    }

    fn commit_compiled(&self, cfg: RuleSetConfig, compiled: CompiledRuleSet) {
        let rev = compiled.revision;
        *self.config.lock() = cfg;
        self.compiled.store(Arc::new(compiled));
        let _ = self.revision_tx.send(rev);
    }

    pub fn load_json(path: &Path) -> Result<Self, OchError> {
        let text = fs::read_to_string(path)?;
        let cfg: RuleSetConfig = serde_json::from_str(&text)
            .map_err(|e| OchError::config(format!("invalid rules JSON {}: {e}", path.display())))?;
        Self::new(cfg)
    }

    pub fn save_json(&self, path: &Path) -> Result<(), OchError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let cfg = self.config.lock().clone();
        let text = serde_json::to_string_pretty(&cfg)
            .map_err(|e| OchError::config(format!("failed to serialize rules JSON: {e}")))?;
        fs::write(path, text)?;
        Ok(())
    }

    /// Wait-free snapshot read for proxy data-plane threads.
    #[inline]
    pub fn snapshot(&self) -> arc_swap::Guard<Arc<CompiledRuleSet>> {
        self.compiled.load()
    }

    pub fn pinning(&self) -> &Arc<PinningTracker> {
        &self.pinning
    }

    pub fn decide_ssl_proxying(&self, host: &str, port: u16) -> SslDecision {
        self.compiled.load().decide_ssl(host, port, &self.pinning)
    }

    pub fn get_config(&self) -> RuleSetConfig {
        self.config.lock().clone()
    }

    pub fn active_rule_count(&self) -> usize {
        self.compiled.load().active_rule_count
    }

    pub fn replace_config(&self, new_cfg: RuleSetConfig) -> Result<(), OchError> {
        let prev = self.compiled.load();
        let compiled = CompiledRuleSet::compile_reusing_buckets(&new_cfg, Some(&prev))?;
        self.commit_compiled(new_cfg, compiled);
        Ok(())
    }

    pub fn upsert_rule(&self, entry: RuleEntry) -> Result<String, OchError> {
        let mut cfg = self.config.lock().clone();
        let id = match entry {
            RuleEntry::SslInclude { location } => {
                let id = format!(
                    "ssl_include:{}:{}",
                    normalize_host(&location.host),
                    location.port.map_or("*".to_string(), |p| p.to_string())
                );
                cfg.ssl_proxying.enabled = true;
                if !cfg.ssl_proxying.include.iter().any(|l| {
                    l.host.eq_ignore_ascii_case(&location.host) && l.port == location.port
                }) {
                    cfg.ssl_proxying.include.push(location);
                }
                id
            }
            RuleEntry::SslExclude { location } => {
                let id = format!(
                    "ssl_exclude:{}:{}",
                    normalize_host(&location.host),
                    location.port.map_or("*".to_string(), |p| p.to_string())
                );
                if !cfg.ssl_proxying.exclude.iter().any(|l| {
                    l.host.eq_ignore_ascii_case(&location.host) && l.port == location.port
                }) {
                    cfg.ssl_proxying.exclude.push(location);
                }
                id
            }
            RuleEntry::MapLocal(rule) => {
                let id = rule.id.clone();
                if let Some(pos) = cfg.map_local.iter().position(|r| r.id == id) {
                    cfg.map_local[pos] = rule;
                } else {
                    cfg.map_local.push(rule);
                }
                id
            }
            RuleEntry::MapRemote(rule) => {
                let id = rule.id.clone();
                if let Some(pos) = cfg.map_remote.iter().position(|r| r.id == id) {
                    cfg.map_remote[pos] = rule;
                } else {
                    cfg.map_remote.push(rule);
                }
                id
            }
            RuleEntry::Rewrite(rule) => {
                let id = rule.id.clone();
                if let Some(pos) = cfg.rewrite.iter().position(|r| r.id == id) {
                    cfg.rewrite[pos] = rule;
                } else {
                    cfg.rewrite.push(rule);
                }
                id
            }
            RuleEntry::Breakpoint(rule) => {
                let id = rule.id.clone();
                if rule.enabled {
                    cfg.breakpoints_enabled = true;
                }
                if let Some(pos) = cfg.breakpoints.iter().position(|r| r.id == id) {
                    cfg.breakpoints[pos] = rule;
                } else {
                    cfg.breakpoints.push(rule);
                }
                id
            }
            RuleEntry::Throttle(rule) => {
                let id = rule.id.clone();
                if rule.enabled {
                    cfg.throttle.enabled = true;
                }
                if let Some(pos) = cfg.throttle.rules.iter().position(|r| r.id == id) {
                    cfg.throttle.rules[pos] = rule;
                } else {
                    cfg.throttle.rules.push(rule);
                }
                id
            }
            RuleEntry::ThrottleSettings(throttle_cfg) => {
                cfg.throttle = throttle_cfg;
                "__throttle_settings__".to_string()
            }
            RuleEntry::Script(rule) => {
                let id = rule.id.clone();
                if rule.enabled {
                    cfg.scripts_enabled = true;
                }
                if let Some(pos) = cfg.scripts.iter().position(|r| r.id == id) {
                    cfg.scripts[pos] = rule;
                } else {
                    cfg.scripts.push(rule);
                }
                id
            }
            RuleEntry::BlockList(rule) => {
                let id = rule.id.clone();
                if rule.enabled {
                    cfg.block_list_enabled = true;
                }
                if let Some(pos) = cfg.block_list.iter().position(|r| r.id == id) {
                    cfg.block_list[pos] = rule;
                } else {
                    cfg.block_list.push(rule);
                }
                id
            }
            RuleEntry::AllowList(rule) => {
                let id = rule.id.clone();
                if rule.enabled {
                    cfg.allow_list_enabled = true;
                }
                if let Some(pos) = cfg.allow_list.iter().position(|r| r.id == id) {
                    cfg.allow_list[pos] = rule;
                } else {
                    cfg.allow_list.push(rule);
                }
                id
            }
            RuleEntry::AllowListSettings { enabled, action } => {
                cfg.allow_list_enabled = enabled;
                cfg.allow_list_action = action;
                "__allow_list_settings__".to_string()
            }
            RuleEntry::NoCachingSettings(nc_cfg) => {
                cfg.no_caching = nc_cfg;
                "__no_caching_settings__".to_string()
            }
            RuleEntry::DnsSpoof(rule) => {
                let id = rule.id.clone();
                if rule.enabled {
                    cfg.dns_spoofing.enabled = true;
                }
                if let Some(pos) = cfg.dns_spoofing.rules.iter().position(|r| r.id == id) {
                    cfg.dns_spoofing.rules[pos] = rule;
                } else {
                    cfg.dns_spoofing.rules.push(rule);
                }
                id
            }
            RuleEntry::DnsSpoofingSettings(dns_cfg) => {
                cfg.dns_spoofing = dns_cfg;
                "__dns_spoofing_settings__".to_string()
            }
            RuleEntry::Mirror(rule) => {
                let id = rule.id.clone();
                if let Some(pos) = cfg.mirror.rules.iter().position(|r| r.id == id) {
                    cfg.mirror.rules[pos] = rule;
                } else {
                    cfg.mirror.rules.push(rule);
                }
                id
            }
            RuleEntry::MirrorSettings(mirror_cfg) => {
                cfg.mirror = mirror_cfg;
                "__mirror_settings__".to_string()
            }
            RuleEntry::ReverseProxy(rule) => {
                let id = rule.id.clone();
                if rule.enabled {
                    cfg.reverse_proxies_enabled = true;
                }
                if let Some(pos) = cfg.reverse_proxies.iter().position(|r| r.id == id) {
                    cfg.reverse_proxies[pos] = rule;
                } else {
                    cfg.reverse_proxies.push(rule);
                }
                id
            }
            RuleEntry::ClientCert(mut rule) => {
                let id = rule.id.clone();
                if rule.enabled {
                    cfg.client_certificates_enabled = true;
                }
                if let Some(pos) = cfg.client_certificates.iter().position(|r| r.id == id) {
                    let keep_existing_key = rule.key_path.is_none()
                        && rule.key_pem.as_deref().is_none_or(|s| {
                            let trimmed = s.trim();
                            trimmed.is_empty() || trimmed.starts_with("[REDACTED:")
                        });
                    if keep_existing_key {
                        rule.key_pem = cfg.client_certificates[pos].key_pem.clone();
                    }
                    cfg.client_certificates[pos] = rule;
                } else {
                    cfg.client_certificates.push(rule);
                }
                id
            }
        };
        let prev = self.compiled.load();
        let compiled = CompiledRuleSet::compile_reusing_buckets(&cfg, Some(&prev))?;
        self.commit_compiled(cfg, compiled);
        Ok(id)
    }

    pub fn delete_rule(&self, rule_id: &str) -> Result<bool, OchError> {
        if let Some(host) = rule_id.strip_prefix("pinned:") {
            return Ok(self.pinning.unpin(host));
        }
        let mut cfg = self.config.lock().clone();
        let mut removed = false;

        if let Some(rest) = rule_id.strip_prefix("ssl_include:") {
            let before = cfg.ssl_proxying.include.len();
            cfg.ssl_proxying.include.retain(|l| {
                let key = format!(
                    "{}:{}",
                    normalize_host(&l.host),
                    l.port.map_or("*".to_string(), |p| p.to_string())
                );
                key != rest && !l.host.eq_ignore_ascii_case(rest)
            });
            removed |= cfg.ssl_proxying.include.len() != before;
        }
        if let Some(rest) = rule_id.strip_prefix("ssl_exclude:") {
            let before = cfg.ssl_proxying.exclude.len();
            cfg.ssl_proxying.exclude.retain(|l| {
                let key = format!(
                    "{}:{}",
                    normalize_host(&l.host),
                    l.port.map_or("*".to_string(), |p| p.to_string())
                );
                key != rest && !l.host.eq_ignore_ascii_case(rest)
            });
            removed |= cfg.ssl_proxying.exclude.len() != before;
        }

        let ml_before = cfg.map_local.len();
        cfg.map_local.retain(|r| r.id != rule_id);
        removed |= cfg.map_local.len() != ml_before;

        let mr_before = cfg.map_remote.len();
        cfg.map_remote.retain(|r| r.id != rule_id);
        removed |= cfg.map_remote.len() != mr_before;

        let rw_before = cfg.rewrite.len();
        cfg.rewrite.retain(|r| r.id != rule_id);
        removed |= cfg.rewrite.len() != rw_before;

        let bp_before = cfg.breakpoints.len();
        cfg.breakpoints.retain(|r| r.id != rule_id);
        removed |= cfg.breakpoints.len() != bp_before;

        let th_before = cfg.throttle.rules.len();
        cfg.throttle.rules.retain(|r| r.id != rule_id);
        removed |= cfg.throttle.rules.len() != th_before;

        let sc_before = cfg.scripts.len();
        cfg.scripts.retain(|r| r.id != rule_id);
        removed |= cfg.scripts.len() != sc_before;

        let bl_before = cfg.block_list.len();
        cfg.block_list.retain(|r| r.id != rule_id);
        removed |= cfg.block_list.len() != bl_before;

        let al_before = cfg.allow_list.len();
        cfg.allow_list.retain(|r| r.id != rule_id);
        removed |= cfg.allow_list.len() != al_before;

        let dns_before = cfg.dns_spoofing.rules.len();
        cfg.dns_spoofing.rules.retain(|r| r.id != rule_id);
        removed |= cfg.dns_spoofing.rules.len() != dns_before;

        let mirror_before = cfg.mirror.rules.len();
        cfg.mirror.rules.retain(|r| r.id != rule_id);
        removed |= cfg.mirror.rules.len() != mirror_before;

        let rp_before = cfg.reverse_proxies.len();
        cfg.reverse_proxies.retain(|r| r.id != rule_id);
        removed |= cfg.reverse_proxies.len() != rp_before;

        let cc_before = cfg.client_certificates.len();
        cfg.client_certificates.retain(|r| r.id != rule_id);
        removed |= cfg.client_certificates.len() != cc_before;

        if removed {
            let prev = self.compiled.load();
            let compiled = CompiledRuleSet::compile_reusing_buckets(&cfg, Some(&prev))?;
            self.commit_compiled(cfg, compiled);
        }
        Ok(removed)
    }

    pub fn import_charles_xml_merge(&self, xml: &str) -> Result<CharlesImportReport, OchError> {
        let (imported, report) = import_charles_xml(xml)?;
        let mut cfg = self.config.lock().clone();
        cfg.ssl_proxying.enabled |= imported.ssl_proxying.enabled;
        for loc in imported.ssl_proxying.include {
            if !cfg
                .ssl_proxying
                .include
                .iter()
                .any(|x| x.host.eq_ignore_ascii_case(&loc.host) && x.port == loc.port)
            {
                cfg.ssl_proxying.include.push(loc);
            }
        }
        for loc in imported.ssl_proxying.exclude {
            if !cfg
                .ssl_proxying
                .exclude
                .iter()
                .any(|x| x.host.eq_ignore_ascii_case(&loc.host) && x.port == loc.port)
            {
                cfg.ssl_proxying.exclude.push(loc);
            }
        }
        cfg.map_local.extend(imported.map_local);
        cfg.map_remote.extend(imported.map_remote);
        cfg.rewrite.extend(imported.rewrite);
        if imported.breakpoints_enabled {
            cfg.breakpoints_enabled = true;
        }
        cfg.breakpoints.extend(imported.breakpoints);
        if imported.throttle.enabled {
            cfg.throttle.enabled = true;
            cfg.throttle.default_profile = imported.throttle.default_profile;
        }
        if imported.throttle.only_selected_hosts {
            cfg.throttle.only_selected_hosts = true;
        }
        cfg.throttle
            .selected_hosts
            .extend(imported.throttle.selected_hosts);
        cfg.throttle.rules.extend(imported.throttle.rules);
        if !imported.block_list.is_empty() {
            cfg.block_list_enabled |= imported.block_list_enabled;
            cfg.block_list.extend(imported.block_list);
        }
        if !imported.allow_list.is_empty() {
            cfg.allow_list_enabled |= imported.allow_list_enabled;
            cfg.allow_list_action = imported.allow_list_action;
            cfg.allow_list.extend(imported.allow_list);
        }
        if imported.no_caching.enabled {
            cfg.no_caching.enabled = true;
            cfg.no_caching.only_selected_hosts |= imported.no_caching.only_selected_hosts;
            cfg.no_caching
                .selected_hosts
                .extend(imported.no_caching.selected_hosts);
        }
        if !imported.dns_spoofing.rules.is_empty() {
            cfg.dns_spoofing.enabled |= imported.dns_spoofing.enabled;
            cfg.dns_spoofing.rules.extend(imported.dns_spoofing.rules);
        }
        if imported.mirror.enabled || imported.mirror.output_dir.is_some() {
            cfg.mirror.enabled |= imported.mirror.enabled;
            if imported.mirror.output_dir.is_some() {
                cfg.mirror.output_dir = imported.mirror.output_dir;
            }
            cfg.mirror.only_selected_locations |= imported.mirror.only_selected_locations;
            cfg.mirror.rules.extend(imported.mirror.rules);
        }
        if !imported.reverse_proxies.is_empty() {
            cfg.reverse_proxies_enabled |= imported.reverse_proxies_enabled;
            cfg.reverse_proxies.extend(imported.reverse_proxies);
        }
        if !imported.client_certificates.is_empty() {
            cfg.client_certificates_enabled |= imported.client_certificates_enabled;
            cfg.client_certificates
                .extend(imported.client_certificates);
        }
        let prev = self.compiled.load();
        let compiled = CompiledRuleSet::compile_reusing_buckets(&cfg, Some(&prev))?;
        self.commit_compiled(cfg, compiled);
        Ok(report)
    }

    pub fn list_pinned_hosts(&self) -> Vec<PinnedHostInfo> {
        self.pinning.list_pinned()
    }

    pub fn set_tool_enabled(&self, tool: RuleToolKind, enabled: bool) -> Result<(), OchError> {
        let mut cfg = self.config.lock().clone();
        match tool {
            RuleToolKind::MapLocal => cfg.map_local_enabled = enabled,
            RuleToolKind::MapRemote => cfg.map_remote_enabled = enabled,
            RuleToolKind::Rewrite => cfg.rewrite_enabled = enabled,
            RuleToolKind::Breakpoints => cfg.breakpoints_enabled = enabled,
            RuleToolKind::Throttle => cfg.throttle.enabled = enabled,
            RuleToolKind::Scripts => cfg.scripts_enabled = enabled,
            RuleToolKind::BlockList => cfg.block_list_enabled = enabled,
            RuleToolKind::AllowList => cfg.allow_list_enabled = enabled,
            RuleToolKind::NoCaching => cfg.no_caching.enabled = enabled,
            RuleToolKind::DnsSpoofing => cfg.dns_spoofing.enabled = enabled,
            RuleToolKind::Mirror => cfg.mirror.enabled = enabled,
            RuleToolKind::ReverseProxies => cfg.reverse_proxies_enabled = enabled,
            RuleToolKind::ClientCertificates => cfg.client_certificates_enabled = enabled,
        }
        let prev = self.compiled.load();
        let compiled = CompiledRuleSet::compile_reusing_buckets(&cfg, Some(&prev))?;
        self.commit_compiled(cfg, compiled);
        Ok(())
    }

    pub fn reorder_rules(&self, tool: RuleToolKind, ordered_ids: &[String]) -> Result<(), OchError> {
        let mut cfg = self.config.lock().clone();
        match tool {
            RuleToolKind::MapLocal => reorder_by_id(&mut cfg.map_local, ordered_ids, |r| &r.id),
            RuleToolKind::MapRemote => reorder_by_id(&mut cfg.map_remote, ordered_ids, |r| &r.id),
            RuleToolKind::Rewrite => reorder_by_id(&mut cfg.rewrite, ordered_ids, |r| &r.id),
            RuleToolKind::Breakpoints => reorder_by_id(&mut cfg.breakpoints, ordered_ids, |r| &r.id),
            RuleToolKind::Throttle => reorder_by_id(&mut cfg.throttle.rules, ordered_ids, |r| &r.id),
            RuleToolKind::Scripts => reorder_by_id(&mut cfg.scripts, ordered_ids, |r| &r.id),
            RuleToolKind::BlockList => reorder_by_id(&mut cfg.block_list, ordered_ids, |r| &r.id),
            RuleToolKind::AllowList => reorder_by_id(&mut cfg.allow_list, ordered_ids, |r| &r.id),
            RuleToolKind::DnsSpoofing => {
                reorder_by_id(&mut cfg.dns_spoofing.rules, ordered_ids, |r| &r.id)
            }
            RuleToolKind::Mirror => reorder_by_id(&mut cfg.mirror.rules, ordered_ids, |r| &r.id),
            RuleToolKind::ReverseProxies => {
                reorder_by_id(&mut cfg.reverse_proxies, ordered_ids, |r| &r.id)
            }
            RuleToolKind::ClientCertificates => {
                reorder_by_id(&mut cfg.client_certificates, ordered_ids, |r| &r.id)
            }
            RuleToolKind::NoCaching => {}
        }
        let prev = self.compiled.load();
        let compiled = CompiledRuleSet::compile_reusing_buckets(&cfg, Some(&prev))?;
        self.commit_compiled(cfg, compiled);
        Ok(())
    }

    pub fn update_ssl_proxying(&self, ssl: SslProxyingConfig) -> Result<SslProxyingConfig, OchError> {
        let mut cfg = self.config.lock().clone();
        cfg.ssl_proxying = ssl.clone();
        let compiled = CompiledRuleSet::compile(&cfg)?;
        self.commit_compiled(cfg, compiled);
        Ok(ssl)
    }

    pub fn quick_toggle_ssl_host(
        &self,
        host: &str,
        port: Option<u16>,
        enable: bool,
    ) -> Result<SslProxyingConfig, OchError> {
        let host_norm = normalize_host(host);
        if host_norm.is_empty() {
            return Err(OchError::invalid_input("SSL host cannot be empty"));
        }
        let mut cfg = self.config.lock().clone();
        if enable {
            cfg.ssl_proxying.enabled = true;
            cfg.ssl_proxying
                .exclude
                .retain(|l| !(l.host.eq_ignore_ascii_case(&host_norm) && (l.port == port || l.port.is_none())));
            if !cfg
                .ssl_proxying
                .include
                .iter()
                .any(|l| l.host.eq_ignore_ascii_case(&host_norm) && l.port == port)
            {
                cfg.ssl_proxying
                    .include
                    .push(crate::ssl::LocationPattern::new(host_norm.clone(), port));
            }
            self.pinning.unpin(&host_norm);
        } else {
            cfg.ssl_proxying
                .include
                .retain(|l| !(l.host.eq_ignore_ascii_case(&host_norm) && (port.is_none() || l.port == port)));
        }
        let updated = cfg.ssl_proxying.clone();
        let compiled = CompiledRuleSet::compile(&cfg)?;
        self.commit_compiled(cfg, compiled);
        Ok(updated)
    }

    /// Evaluates a sample URL and headers against the active compiled ruleset (using Rust `regex` + `fancy-regex`).
    pub fn test_url_match(
        &self,
        method: &str,
        url: &str,
        sample_headers: &[HeaderPair],
    ) -> Result<RuleTestResult, OchError> {
        let (scheme, mut host, port, mut path, mut query) = parse_sample_url(url)?;
        let snap = self.compiled.load();
        let ssl_decision = snap.decide_ssl(&host, port, &self.pinning);

        let mut headers = sample_headers.to_vec();
        let mut body: Option<String> = None;

        let access_decision = {
            let input = RequestMatchInput {
                scheme: &scheme,
                method,
                host: &host,
                port,
                path: &path,
                query: &query,
                headers: &headers,
                body: None,
            };
            snap.evaluate_access_control(&input)
        };
        let (blocked_by_rule_id, allow_list_blocked) = match access_decision {
            AccessControlDecision::Allow => (None, false),
            AccessControlDecision::BlockedByBlockList { rule_id, .. } => (Some(rule_id), false),
            AccessControlDecision::BlockedByAllowList { .. } => (None, true),
        };

        let no_caching_applied = snap.should_disable_cache(&host, port);
        if no_caching_applied {
            CompiledRuleSet::apply_request_no_caching(&mut headers);
        }

        let rewrite_applied = snap.apply_request_rewrites(
            &scheme,
            method,
            &mut host,
            port,
            &mut path,
            &mut query,
            &mut headers,
            &mut body,
        );

        let match_input = RequestMatchInput {
            scheme: &scheme,
            method,
            host: &host,
            port,
            path: &path,
            query: &query,
            headers: &headers,
            body: body.as_deref(),
        };

        let map_local = snap.evaluate_map_local(&match_input);
        let map_remote = snap.evaluate_map_remote(&match_input);
        let dns_spoofed_target = snap.resolve_dns_spoof(&host);
        let mirror_matched = snap.resolve_mirror_target(&match_input).is_some();
        let client_cert_rule_id = snap
            .resolve_client_cert_rule(&host, port)
            .map(|r| r.id);

        let resulting_url = if let Some(ref mr) = map_remote {
            let auth = format_sample_authority(&mr.host, &mr.scheme, mr.port);
            format!("{}://{}{}", mr.scheme, auth, mr.path_and_query)
        } else {
            let auth = format_sample_authority(&host, &scheme, port);
            if query.is_empty() {
                format!("{scheme}://{auth}{path}")
            } else {
                format!("{scheme}://{auth}{path}?{query}")
            }
        };

        Ok(RuleTestResult {
            ssl_decision,
            map_local_rule_id: map_local.as_ref().map(|m| m.rule_id.clone()),
            map_local_status: map_local.as_ref().map(|m| m.status),
            map_remote_rule_id: map_remote.as_ref().map(|m| m.rule_id.clone()),
            map_remote_target: map_remote
                .as_ref()
                .map(|mr| format!("{}://{}{}", mr.scheme, format_sample_authority(&mr.host, &mr.scheme, mr.port), mr.path_and_query)),
            rewrite_applied,
            resulting_url,
            resulting_headers: headers,
            blocked_by_rule_id,
            allow_list_blocked,
            no_caching_applied,
            dns_spoofed_target,
            mirror_matched,
            client_cert_rule_id,
        })
    }
}

fn reorder_by_id<T>(items: &mut Vec<T>, ordered_ids: &[String], id_of: fn(&T) -> &str) {
    let mut next = Vec::with_capacity(items.len());
    for wanted in ordered_ids {
        if let Some(pos) = items.iter().position(|item| id_of(item) == wanted) {
            next.push(items.remove(pos));
        }
    }
    next.append(items);
    *items = next;
}

fn parse_sample_url(url: &str) -> Result<(String, String, u16, String, String), OchError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(OchError::invalid_input("sample URL cannot be empty"));
    }
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("https".to_string(), trimmed),
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let default_port = if scheme == "https" || scheme == "wss" { 443 } else { 80 };
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        match after.split_once("]:") {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(default_port)),
            None => (after.trim_end_matches(']').to_string(), default_port),
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port_num) = p.parse::<u16>() {
            (h.to_string(), port_num)
        } else {
            (authority.to_string(), default_port)
        }
    } else {
        (authority.to_string(), default_port)
    };
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path_and_query.to_string(), String::new()),
    };
    Ok((scheme, host, port, path, query))
}

fn format_sample_authority(host: &str, scheme: &str, port: u16) -> String {
    let default_port = if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss") {
        443
    } else {
        80
    };
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

fn resolve_map_local(rule: &MapLocalRule, req_path: &str) -> Result<ResolvedMapLocal, OchError> {
    let (body, inferred_from_path) = if let Some(ref b64) = rule.inline_body_b64 {
        let decoded = BASE64_STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| OchError::invalid_input(format!("invalid inline_body_b64: {e}")))?;
        (Bytes::from(decoded), None)
    } else if let Some(ref text) = rule.inline_body {
        (Bytes::copy_from_slice(text.as_bytes()), None)
    } else if let Some(ref base_path) = rule.local_path {
        let resolved_path = if base_path.is_dir() {
            let prefix = rule
                .matcher
                .path
                .as_deref()
                .unwrap_or("")
                .trim_end_matches('*');
            let rel = req_path
                .strip_prefix(prefix)
                .unwrap_or(req_path)
                .trim_start_matches('/');
            safe_join_dir(base_path, rel)?
        } else {
            base_path.clone()
        };
        let bytes = fs::read(&resolved_path)?;
        (Bytes::from(bytes), Some(resolved_path))
    } else {
        (Bytes::new(), None)
    };

    let content_type = rule
        .content_type
        .clone()
        .or_else(|| inferred_from_path.as_deref().and_then(infer_mime_from_ext))
        .unwrap_or_else(|| infer_mime_from_bytes(&body))
        .to_string();

    Ok(ResolvedMapLocal {
        rule_id: rule.id.clone(),
        status: if rule.status == 0 { 200 } else { rule.status },
        content_type,
        headers: rule.headers.clone(),
        body,
    })
}

fn safe_join_dir(base: &Path, relative: &str) -> Result<PathBuf, OchError> {
    let mut target = base.to_path_buf();
    for comp in Path::new(relative).components() {
        match comp {
            Component::Normal(seg) => target.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(OchError::invalid_input(format!(
                    "path traversal rejected for Map Local relative path '{relative}'"
                )));
            }
        }
    }
    Ok(target)
}

pub fn infer_mime_from_ext(path: &Path) -> Option<String> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    let mime = match ext.as_str() {
        "json" => "application/json; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "txt" | "log" | "md" => "text/plain; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "wasm" => "application/wasm",
        _ => return None,
    };
    Some(mime.to_string())
}

fn infer_mime_from_bytes(body: &[u8]) -> String {
    let trimmed = body
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace());
    match trimmed {
        Some(b'{') | Some(b'[') => "application/json; charset=utf-8".to_string(),
        Some(b'<') => "text/html; charset=utf-8".to_string(),
        _ => "text/plain; charset=utf-8".to_string(),
    }
}

fn rewrite_remote_path(src_pat: Option<&str>, req_path: &str, dest_path: &str) -> String {
    let Some(src) = src_pat else {
        return ensure_leading_slash(dest_path);
    };
    if let Some(prefix) = src.strip_suffix('*') {
        let suffix = req_path.strip_prefix(prefix).unwrap_or("");
        let dest_base = dest_path.trim_end_matches('*').trim_end_matches('/');
        if suffix.is_empty() {
            return ensure_leading_slash(dest_base);
        }
        let joined = format!("{dest_base}/{}", suffix.trim_start_matches('/'));
        ensure_leading_slash(&joined)
    } else {
        ensure_leading_slash(dest_path)
    }
}

fn ensure_leading_slash(path: &str) -> String {
    if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn parse_query_pairs(query: &str) -> Vec<(String, Option<String>)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (part.to_string(), None),
        })
        .collect()
}

fn format_query_pairs(pairs: &[(String, Option<String>)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| match v {
            Some(val) => format!("{k}={val}"),
            None => k.clone(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn set_query_param(query: &str, name: &str, value: &str) -> String {
    let mut pairs = parse_query_pairs(query);
    let mut found = false;
    for (k, v) in &mut pairs {
        if k == name {
            *v = Some(value.to_string());
            found = true;
        }
    }
    if !found {
        pairs.push((name.to_string(), Some(value.to_string())));
    }
    format_query_pairs(&pairs)
}

fn modify_query_param(
    query: &str,
    name: &str,
    value_match: Option<&CompiledTextMatch>,
    new_value: &str,
) -> (String, bool) {
    let mut pairs = parse_query_pairs(query);
    let mut changed = false;
    for (k, v) in &mut pairs {
        if k != name {
            continue;
        }
        let current = v.as_deref().unwrap_or("");
        match value_match {
            Some(vm) => {
                if vm.is_match(current) {
                    *v = Some(vm.replace_all(current, new_value));
                    changed = true;
                }
            }
            None => {
                *v = Some(new_value.to_string());
                changed = true;
            }
        }
    }
    (format_query_pairs(&pairs), changed)
}

fn remove_query_param(query: &str, name: &str) -> (String, bool) {
    let mut pairs = parse_query_pairs(query);
    let before = pairs.len();
    pairs.retain(|(k, _)| k != name);
    let changed = pairs.len() != before;
    (format_query_pairs(&pairs), changed)
}

fn validate_dns_spoof_address(raw: &str) -> Result<String, OchError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if stripped.is_empty() || stripped.contains("://") || stripped.chars().any(char::is_whitespace) {
        return Err(OchError::config(format!(
            "invalid DNS spoofing target address '{raw}' (expected IPv4, IPv6, or hostname without scheme)"
        )));
    }
    Ok(stripped.to_string())
}

fn validate_client_cert_rule(rule: &ClientCertRule) -> Result<(), OchError> {
    if normalize_host(&rule.host).is_empty() {
        return Err(OchError::config(format!(
            "client certificate rule '{}' host cannot be empty",
            rule.id
        )));
    }
    if let Some(ref cp) = rule.cert_path {
        let lower = cp.to_string_lossy().to_ascii_lowercase();
        if lower.ends_with(".p12") || lower.ends_with(".pfx") {
            let p = cp.display();
            return Err(OchError::config(format!(
                "PKCS#12 (.p12/.pfx) client certificates are not supported without OpenSSL. Convert '{p}' to PEM first:\n  openssl pkcs12 -in '{p}' -clcerts -nokeys -out client-cert.pem\n  openssl pkcs12 -in '{p}' -nocerts -nodes -out client-key.pem"
            )));
        }
    }
    if let Some(ref kp) = rule.key_path {
        let lower = kp.to_string_lossy().to_ascii_lowercase();
        if lower.ends_with(".p12") || lower.ends_with(".pfx") {
            let p = kp.display();
            return Err(OchError::config(format!(
                "PKCS#12 (.p12/.pfx) client certificates are not supported without OpenSSL. Convert '{p}' to PEM first:\n  openssl pkcs12 -in '{p}' -clcerts -nokeys -out client-cert.pem\n  openssl pkcs12 -in '{p}' -nocerts -nodes -out client-key.pem"
            )));
        }
    }
    if rule.cert_path.is_none() && rule.cert_pem.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err(OchError::config(format!(
            "client certificate rule '{}' must specify cert_path or cert_pem",
            rule.id
        )));
    }
    Ok(())
}

#[allow(dead_code)]
fn _keep_rewrite_rule_used(_: &RewriteRule) {}
