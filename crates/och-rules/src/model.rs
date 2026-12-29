use std::path::PathBuf;

use och_core::HeaderPair;
use serde::{Deserialize, Serialize};

use crate::matcher::RuleMatcher;
use crate::ssl::{LocationPattern, SslProxyingConfig};
use crate::throttle::{ThrottleConfig, ThrottleRule};

fn default_true() -> bool {
    true
}

fn default_status_200() -> u16 {
    200
}

fn default_breakpoint_timeout_secs() -> u32 {
    30
}

fn default_script_timeout_ms() -> u32 {
    250
}

fn default_status_403() -> u16 {
    403
}

fn default_block_message() -> String {
    "Blocked by OpenCharles".to_string()
}

fn default_scheme_http() -> String {
    "http".to_string()
}

pub const DEFAULT_MIRROR_MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

fn default_mirror_max_file_bytes() -> u64 {
    DEFAULT_MIRROR_MAX_FILE_BYTES
}

/// Action taken when a Block List rule (or Allow List rejection) matches a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BlockAction {
    RejectStatus {
        #[serde(default = "default_status_403")]
        status_code: u16,
        #[serde(default = "default_block_message")]
        message: String,
    },
    CloseConnection,
}

impl Default for BlockAction {
    fn default() -> Self {
        Self::RejectStatus {
            status_code: default_status_403(),
            message: default_block_message(),
        }
    }
}

/// Blacklist rule blocking matching requests (evaluated before Allow List and normal pipeline).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockListRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: RuleMatcher,
    #[serde(default)]
    pub action: BlockAction,
}

/// Whitelist rule permitting matching requests when Allow List is enabled and non-empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowListRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: RuleMatcher,
}

/// No Caching tool configuration (global toggle or scoped host list).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoCachingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub only_selected_hosts: bool,
    #[serde(default)]
    pub selected_hosts: Vec<LocationPattern>,
}

impl NoCachingConfig {
    pub fn global(enabled: bool) -> Self {
        Self {
            enabled,
            only_selected_hosts: false,
            selected_hosts: Vec::new(),
        }
    }

    pub fn for_hosts(hosts: Vec<LocationPattern>) -> Self {
        Self {
            enabled: true,
            only_selected_hosts: true,
            selected_hosts: hosts,
        }
    }
}

/// Local DNS/Host override entry redirecting TCP dial address while keeping Host header & SNI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSpoofRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub host: String,
    pub address: String,
}

/// Collection of DNS Spoofing rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSpoofingConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<DnsSpoofRule>,
}

impl Default for DnsSpoofingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rules: Vec::new(),
        }
    }
}

/// Host/Path filter rule controlling which responses are mirrored to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: RuleMatcher,
}

/// Mirror tool configuration asynchronously writing response bodies to disk off the Tokio hot path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<PathBuf>,
    #[serde(default)]
    pub only_selected_locations: bool,
    #[serde(default)]
    pub rules: Vec<MirrorRule>,
    #[serde(default = "default_mirror_max_file_bytes")]
    pub max_file_bytes: u64,
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            output_dir: None,
            only_selected_locations: false,
            rules: Vec::new(),
            max_file_bytes: DEFAULT_MIRROR_MAX_FILE_BYTES,
        }
    }
}

/// Local reverse proxy listener mapping `local_port` to an upstream `remote_scheme://remote_host:remote_port`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseProxyRule {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub local_port: u16,
    #[serde(default = "default_scheme_http")]
    pub remote_scheme: String,
    pub remote_host: String,
    pub remote_port: u16,
    #[serde(default)]
    pub preserve_host: bool,
}

/// Per-host mTLS client certificate rule using pure-Rust PEM cert + private key loading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCertRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_pem: Option<String>,
}

/// Map Local rule serving a local file/directory or inline response directly from OpenCharles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapLocalRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: RuleMatcher,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_body_b64: Option<String>,
    #[serde(default = "default_status_200")]
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default)]
    pub headers: Vec<HeaderPair>,
}

/// Map Remote rule rewriting target scheme/host/port/path/query while keeping header casing intact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapRemoteRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: RuleMatcher,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_query: Option<String>,
    #[serde(default)]
    pub preserve_host: bool,
    #[serde(default = "default_true")]
    pub preserve_header_case: bool,
}

/// Phase in which a rewrite action runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewritePhase {
    Request,
    Response,
    Both,
}

/// Exact or regex text match descriptor (supports automatic `fancy-regex` fallback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextMatch {
    pub pattern: String,
    #[serde(default)]
    pub is_regex: bool,
}

/// Individual mutation executed by a [`RewriteRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RewriteActionKind {
    AddHeader {
        name: String,
        value: String,
    },
    ModifyHeader {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value_match: Option<TextMatch>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_name: Option<String>,
        new_value: String,
    },
    RemoveHeader {
        name: String,
    },
    SetHost {
        host: String,
    },
    RewritePath {
        match_spec: TextMatch,
        replace_with: String,
    },
    SetQueryParam {
        name: String,
        value: String,
    },
    ModifyQueryParam {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value_match: Option<TextMatch>,
        new_value: String,
    },
    RemoveQueryParam {
        name: String,
    },
    SetStatusCode {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<u16>,
        to: u16,
    },
    RewriteBody {
        match_spec: TextMatch,
        replace_with: String,
    },
}

/// One phased rewrite mutation action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteAction {
    pub phase: RewritePhase,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub action: RewriteActionKind,
}

/// Named group of Rewrite mutations scoped by a [`RuleMatcher`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: RuleMatcher,
    #[serde(default)]
    pub actions: Vec<RewriteAction>,
}

/// Timeout policy applied when an interactive breakpoint exceeds its TTL.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointTimeoutAction {
    #[default]
    AutoContinue,
    Abort,
}

/// Interactive breakpoint rule pausing matching requests and/or responses before forwarding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakpointRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: RuleMatcher,
    #[serde(default = "default_true")]
    pub intercept_request: bool,
    #[serde(default)]
    pub intercept_response: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_timeout: Option<BreakpointTimeoutAction>,
}

/// Sandboxed QuickJS scripting rule executing in `och-script`'s isolated worker pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: RuleMatcher,
    pub phase: RewritePhase,
    #[serde(default)]
    pub include_body: bool,
    #[serde(default = "default_script_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default = "default_true")]
    pub fail_open: bool,
    pub code: String,
}

/// Identifies one of the declarative traffic transformation rule tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleToolKind {
    MapLocal,
    MapRemote,
    Rewrite,
    Breakpoints,
    Throttle,
    Scripts,
    BlockList,
    AllowList,
    NoCaching,
    DnsSpoofing,
    Mirror,
    ReverseProxies,
    ClientCertificates,
}

/// Complete persisted declarative ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetConfig {
    #[serde(default)]
    pub ssl_proxying: SslProxyingConfig,
    #[serde(default = "default_true")]
    pub map_local_enabled: bool,
    #[serde(default = "default_true")]
    pub map_remote_enabled: bool,
    #[serde(default = "default_true")]
    pub rewrite_enabled: bool,
    #[serde(default)]
    pub map_local: Vec<MapLocalRule>,
    #[serde(default)]
    pub map_remote: Vec<MapRemoteRule>,
    #[serde(default)]
    pub rewrite: Vec<RewriteRule>,
    #[serde(default)]
    pub breakpoints_enabled: bool,
    #[serde(default = "default_breakpoint_timeout_secs")]
    pub breakpoint_default_timeout_secs: u32,
    #[serde(default)]
    pub breakpoint_default_timeout_action: BreakpointTimeoutAction,
    #[serde(default)]
    pub breakpoints: Vec<BreakpointRule>,
    #[serde(default)]
    pub throttle: ThrottleConfig,
    #[serde(default = "default_true")]
    pub scripts_enabled: bool,
    #[serde(default)]
    pub scripts: Vec<ScriptRule>,
    #[serde(default = "default_true")]
    pub block_list_enabled: bool,
    #[serde(default)]
    pub block_list: Vec<BlockListRule>,
    #[serde(default)]
    pub allow_list_enabled: bool,
    #[serde(default)]
    pub allow_list_action: BlockAction,
    #[serde(default)]
    pub allow_list: Vec<AllowListRule>,
    #[serde(default)]
    pub no_caching: NoCachingConfig,
    #[serde(default)]
    pub dns_spoofing: DnsSpoofingConfig,
    #[serde(default)]
    pub mirror: MirrorConfig,
    #[serde(default = "default_true")]
    pub reverse_proxies_enabled: bool,
    #[serde(default)]
    pub reverse_proxies: Vec<ReverseProxyRule>,
    #[serde(default = "default_true")]
    pub client_certificates_enabled: bool,
    #[serde(default)]
    pub client_certificates: Vec<ClientCertRule>,
}

impl Default for RuleSetConfig {
    fn default() -> Self {
        Self {
            ssl_proxying: SslProxyingConfig::default(),
            map_local_enabled: true,
            map_remote_enabled: true,
            rewrite_enabled: true,
            map_local: Vec::new(),
            map_remote: Vec::new(),
            rewrite: Vec::new(),
            breakpoints_enabled: false,
            breakpoint_default_timeout_secs: 30,
            breakpoint_default_timeout_action: BreakpointTimeoutAction::AutoContinue,
            breakpoints: Vec::new(),
            throttle: ThrottleConfig::default(),
            scripts_enabled: true,
            scripts: Vec::new(),
            block_list_enabled: true,
            block_list: Vec::new(),
            allow_list_enabled: false,
            allow_list_action: BlockAction::default(),
            allow_list: Vec::new(),
            no_caching: NoCachingConfig::default(),
            dns_spoofing: DnsSpoofingConfig::default(),
            mirror: MirrorConfig::default(),
            reverse_proxies_enabled: true,
            reverse_proxies: Vec::new(),
            client_certificates_enabled: true,
            client_certificates: Vec::new(),
        }
    }
}

/// Discriminated rule entry used by `upsert_rule` APIs and MCP tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule_kind", rename_all = "snake_case")]
pub enum RuleEntry {
    SslInclude { location: LocationPattern },
    SslExclude { location: LocationPattern },
    MapLocal(MapLocalRule),
    MapRemote(MapRemoteRule),
    Rewrite(RewriteRule),
    Breakpoint(BreakpointRule),
    Throttle(ThrottleRule),
    ThrottleSettings(ThrottleConfig),
    Script(ScriptRule),
    BlockList(BlockListRule),
    AllowList(AllowListRule),
    AllowListSettings { enabled: bool, action: BlockAction },
    NoCachingSettings(NoCachingConfig),
    DnsSpoof(DnsSpoofRule),
    DnsSpoofingSettings(DnsSpoofingConfig),
    Mirror(MirrorRule),
    MirrorSettings(MirrorConfig),
    ReverseProxy(ReverseProxyRule),
    ClientCert(ClientCertRule),
}
