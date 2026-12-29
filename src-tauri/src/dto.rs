use std::path::PathBuf;

use och_ai::{
    AiProviderKind, AiTraceFilter, AiTraceRecord, DivergenceKind, NormalizedMessage,
    NormalizedPrompt, PromptDiffReport, ReassembledToolCall, ToolSpecSummary,
};
use och_core::{
    BlobHandle, BodyPart, FlowDetail, FlowState, FlowSummary, HeaderPair, ProcessInfo,
    ROW_FLAG_IS_GRPC, ROW_FLAG_IS_THROTTLED, ROW_FLAG_IS_WEBSOCKET, SortField, SortOrder,
    TimingMetrics, TlsMetadata, ViewportQuery,
};
use och_host::{
    BreakpointBodyMode, BreakpointEdit, BreakpointPhase, CaTrustInfo, ComposeDraft, ComposeHeader,
    ConnectEndStreamInfo, DecodedStatusDetail, FormField, FormUrlEncodedPayload,
    GraphQlOperation, GraphQlPayload, GrpcFlowInspection, GrpcMessageFrameInfo, GrpcStatusSummary,
    LanPairingInfo, McpClientSnippets, MessagePackPayload, MultipartFormPayload, MultipartPartInfo,
    PendingBreakpointInfo, ProtoWorkspaceConfig, ProxyCaptureMode, RepeatSummary,
    ReverseProxyStatus, ScriptLogEntry, SessionExportFormat, SessionExportReport,
    SessionExportScope, SessionImportReport, StreamFrameRecord, StructuredBodyInspection,
    StructuredBodyKind, SystemProxyStatus,
};
use och_rules::{
    AllowListRule, BlockAction, BlockListRule, BreakpointRule, BreakpointTimeoutAction,
    CharlesImportReport, ClientCertRule, DnsSpoofRule, DnsSpoofingConfig, HeaderCondition,
    LocationPattern, MapLocalRule, MapRemoteRule, MirrorConfig, MirrorRule, NoCachingConfig,
    PinnedHostInfo, ReverseProxyRule, RewriteAction, RewriteActionKind, RewritePhase, RewriteRule,
    RuleEntry, RuleMatcher, RuleSetConfig, RuleTestResult, RuleToolKind, ScriptRule, SslDecision,
    SslProxyingConfig, TextMatch, ThrottleConfig, ThrottlePreset, ThrottleProfile, ThrottleRule,
};
use serde::{Deserialize, Serialize};
use specta::Type;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum FlowStateDto {
    Pending,
    Streaming,
    Completed,
    Tunneled,
    Blocked,
    Failed,
    Paused,
}

impl From<FlowState> for FlowStateDto {
    fn from(s: FlowState) -> Self {
        match s {
            FlowState::Pending => Self::Pending,
            FlowState::Streaming => Self::Streaming,
            FlowState::Completed => Self::Completed,
            FlowState::Tunneled => Self::Tunneled,
            FlowState::Blocked => Self::Blocked,
            FlowState::Failed => Self::Failed,
        }
    }
}

impl FlowStateDto {
    pub fn to_core_opt(self) -> Option<FlowState> {
        match self {
            Self::Pending => Some(FlowState::Pending),
            Self::Streaming => Some(FlowState::Streaming),
            Self::Completed => Some(FlowState::Completed),
            Self::Tunneled => Some(FlowState::Tunneled),
            Self::Blocked => Some(FlowState::Blocked),
            Self::Failed => Some(FlowState::Failed),
            Self::Paused => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum SortFieldDto {
    Id,
    Host,
    Status,
    Duration,
    Size,
}

impl From<SortFieldDto> for SortField {
    fn from(v: SortFieldDto) -> Self {
        match v {
            SortFieldDto::Id => Self::Id,
            SortFieldDto::Host => Self::Host,
            SortFieldDto::Status => Self::Status,
            SortFieldDto::Duration => Self::Duration,
            SortFieldDto::Size => Self::Size,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum SortOrderDto {
    Asc,
    Desc,
}

impl From<SortOrderDto> for SortOrder {
    fn from(v: SortOrderDto) -> Self {
        match v {
            SortOrderDto::Asc => Self::Asc,
            SortOrderDto::Desc => Self::Desc,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ViewportQueryDto {
    pub filter_text: Option<String>,
    pub method: Option<String>,
    pub status_min: Option<u16>,
    pub status_max: Option<u16>,
    pub state: Option<FlowStateDto>,
    pub focus_hosts: Vec<String>,
    pub only_ai: bool,
    pub only_mitm: bool,
    pub sort_by: SortFieldDto,
    pub sort_order: SortOrderDto,
    pub offset: u32,
    pub limit: u32,
}

impl From<ViewportQueryDto> for ViewportQuery {
    fn from(q: ViewportQueryDto) -> Self {
        Self {
            filter_text: q.filter_text,
            method: q.method,
            status_min: q.status_min,
            status_max: q.status_max,
            state: q.state.and_then(FlowStateDto::to_core_opt),
            focus_hosts: q.focus_hosts,
            only_ai: q.only_ai,
            only_mitm: q.only_mitm,
            sort_by: q.sort_by.into(),
            sort_order: q.sort_order.into(),
            offset: q.offset,
            limit: q.limit,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HostStatusDto {
    pub listen_addr: String,
    pub recording: bool,
    pub allow_lan: bool,
    pub upstream_proxy_url: Option<String>,
    pub upstream_proxy_redacted: Option<String>,
    pub detected_system_proxy: Option<String>,
    pub system_proxy_enabled: bool,
    pub system_proxy_mode: String,
    pub watchdog_active: bool,
    pub ssl_proxying_enabled: bool,
    pub mitm_host_count: u32,
    pub active_rules_count: u32,
    pub map_local_active_count: u32,
    pub map_remote_active_count: u32,
    pub rewrite_active_count: u32,
    pub breakpoints_enabled: bool,
    pub breakpoints_active_count: u32,
    pub pending_breakpoints_count: u32,
    pub throttle_enabled: bool,
    pub throttle_preset: String,
    pub throttle_label: String,
    pub scripts_enabled: bool,
    pub scripts_active_count: u32,
    pub proto_loaded_files: u32,
    pub ca_trusted: bool,
    pub mcp_enabled: bool,
    pub mcp_addr: Option<String>,
    pub l1_count: u64,
    pub rss_bytes: u64,
    pub daemon_mode: String,
    pub attached_pid: Option<u32>,
    pub data_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HeaderPairDto {
    pub name: String,
    pub value: String,
}

impl From<HeaderPair> for HeaderPairDto {
    fn from(h: HeaderPair) -> Self {
        Self {
            name: h.name,
            value: h.value,
        }
    }
}

impl From<HeaderPairDto> for HeaderPair {
    fn from(h: HeaderPairDto) -> Self {
        Self::new(h.name, h.value)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct BlobHandleDto {
    pub hash_hex: String,
    pub raw_size: u64,
    pub stored_size: u64,
    pub compressed: bool,
    pub truncated: bool,
    pub is_inline: bool,
}

impl From<BlobHandle> for BlobHandleDto {
    fn from(b: BlobHandle) -> Self {
        Self {
            hash_hex: b.hash_hex,
            raw_size: b.raw_size,
            stored_size: b.stored_size,
            compressed: b.compressed,
            truncated: b.truncated,
            is_inline: b.inline_b64.is_some(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct TimingMetricsDto {
    pub started_at_ms: u64,
    pub dns_ms: Option<f64>,
    pub tcp_connect_ms: Option<f64>,
    pub tls_handshake_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub total_ms: f64,
}

impl From<TimingMetrics> for TimingMetricsDto {
    fn from(t: TimingMetrics) -> Self {
        Self {
            started_at_ms: t.started_at_ms,
            dns_ms: t.dns_ms,
            tcp_connect_ms: t.tcp_connect_ms,
            tls_handshake_ms: t.tls_handshake_ms,
            ttfb_ms: t.ttfb_ms,
            total_ms: t.total_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct TlsMetadataDto {
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub tls_version: Option<u16>,
    pub cipher_suites: Vec<u16>,
    pub ja3_raw: Option<String>,
    pub ja3_hash: Option<String>,
    pub mitm_applied: bool,
    pub pinned_bypass: bool,
}

impl From<TlsMetadata> for TlsMetadataDto {
    fn from(t: TlsMetadata) -> Self {
        Self {
            sni: t.sni,
            alpn: t.alpn,
            tls_version: t.tls_version,
            cipher_suites: t.cipher_suites,
            ja3_raw: t.ja3_raw,
            ja3_hash: t.ja3_hash,
            mitm_applied: t.mitm_applied,
            pinned_bypass: t.pinned_bypass,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfoDto {
    pub pid: u32,
    pub name: String,
    pub executable: Option<String>,
}

impl From<ProcessInfo> for ProcessInfoDto {
    fn from(p: ProcessInfo) -> Self {
        Self {
            pid: p.pid,
            name: p.name,
            executable: p.executable,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct FlowSummaryDto {
    pub id: u64,
    pub state: FlowStateDto,
    pub scheme: String,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub req_bytes: u64,
    pub res_bytes: u64,
    pub started_at_ms: u64,
    pub duration_ms: f64,
    pub mitm: bool,
    pub paused: bool,
    pub is_throttled: bool,
    pub is_websocket: bool,
    pub is_grpc: bool,
    pub ai_model: Option<String>,
    pub rule_badge: Option<String>,
    pub process_name: Option<String>,
    pub error: Option<String>,
}

impl From<FlowSummary> for FlowSummaryDto {
    fn from(s: FlowSummary) -> Self {
        let flags = s.computed_row_flags();
        let state = if s.paused {
            FlowStateDto::Paused
        } else {
            s.state.into()
        };
        Self {
            id: s.id.as_u64(),
            state,
            scheme: s.scheme,
            method: s.method,
            host: s.host,
            port: s.port,
            path: s.path,
            status: s.status,
            content_type: s.content_type,
            req_bytes: s.req_bytes,
            res_bytes: s.res_bytes,
            started_at_ms: s.started_at_ms,
            duration_ms: s.duration_ms,
            mitm: s.mitm,
            paused: s.paused,
            is_throttled: (flags & ROW_FLAG_IS_THROTTLED) != 0,
            is_websocket: (flags & ROW_FLAG_IS_WEBSOCKET) != 0,
            is_grpc: (flags & ROW_FLAG_IS_GRPC) != 0,
            ai_model: s.ai_model,
            rule_badge: s.rule_badge,
            process_name: s.process_name,
            error: s.error,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct FlowDetailDto {
    pub summary: FlowSummaryDto,
    pub url: String,
    pub http_version: String,
    pub request_headers: Vec<HeaderPairDto>,
    pub response_headers: Vec<HeaderPairDto>,
    pub response_trailers: Vec<HeaderPairDto>,
    pub request_body: Option<BlobHandleDto>,
    pub response_body: Option<BlobHandleDto>,
    pub request_preview: String,
    pub response_preview: String,
    pub timing: TimingMetricsDto,
    pub tls: Option<TlsMetadataDto>,
    pub process: Option<ProcessInfoDto>,
    pub ai_provider: Option<String>,
    pub rule_badge: Option<String>,
}

impl FlowDetailDto {
    pub fn from_detail(detail: FlowDetail, ai_provider: Option<String>, rule_badge: Option<String>) -> Self {
        let merged_badge = rule_badge.or_else(|| detail.summary.rule_badge.clone());
        Self {
            summary: detail.summary.into(),
            url: detail.url,
            http_version: detail.http_version,
            request_headers: detail.request_headers.into_iter().map(Into::into).collect(),
            response_headers: detail.response_headers.into_iter().map(Into::into).collect(),
            response_trailers: detail.response_trailers.into_iter().map(Into::into).collect(),
            request_body: detail.request_body.map(Into::into),
            response_body: detail.response_body.map(Into::into),
            request_preview: detail.request_preview,
            response_preview: detail.response_preview,
            timing: detail.timing.into(),
            tls: detail.tls.map(Into::into),
            process: detail.process.map(Into::into),
            ai_provider,
            rule_badge: merged_badge,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxyStatusDto {
    pub enabled: bool,
    pub mode: String,
    pub watchdog_active: bool,
    pub watchdog_pid: Option<u32>,
    pub proxy_addr: String,
    pub last_note: String,
}

impl From<SystemProxyStatus> for SystemProxyStatusDto {
    fn from(s: SystemProxyStatus) -> Self {
        Self {
            enabled: s.enabled,
            mode: match s.mode {
                ProxyCaptureMode::DryRun => "dry_run".to_string(),
                ProxyCaptureMode::Live => "live".to_string(),
            },
            watchdog_active: s.watchdog_active,
            watchdog_pid: s.watchdog_pid,
            proxy_addr: s.proxy_addr,
            last_note: s.last_note,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CaTrustStatusDto {
    pub cert_path: String,
    pub sha256_fingerprint: String,
    pub trusted: bool,
    pub lan_ipv4s: Vec<String>,
    pub install_command: String,
    pub note: String,
}

impl From<CaTrustInfo> for CaTrustStatusDto {
    fn from(c: CaTrustInfo) -> Self {
        Self {
            cert_path: c.cert_path,
            sha256_fingerprint: c.sha256_fingerprint,
            trusted: c.trusted,
            lan_ipv4s: c.lan_ipv4s,
            install_command: c.install_command,
            note: c.note,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HostPortPatternDto {
    pub host: String,
    pub port: Option<u16>,
}

impl From<LocationPattern> for HostPortPatternDto {
    fn from(l: LocationPattern) -> Self {
        Self {
            host: l.host,
            port: l.port,
        }
    }
}

impl From<HostPortPatternDto> for LocationPattern {
    fn from(l: HostPortPatternDto) -> Self {
        Self::new(l.host, l.port)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PinnedHostDto {
    pub host: String,
    pub consecutive_failures: u32,
    pub pinned: bool,
    pub pinned_at_ms: Option<u64>,
    pub last_error: String,
}

impl From<PinnedHostInfo> for PinnedHostDto {
    fn from(p: PinnedHostInfo) -> Self {
        Self {
            host: p.host,
            consecutive_failures: p.consecutive_failures,
            pinned: p.pinned,
            pinned_at_ms: p.pinned_at_ms,
            last_error: p.last_error,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SslProxyingConfigDto {
    pub enabled: bool,
    pub strip_alt_svc: bool,
    pub include_rules: Vec<HostPortPatternDto>,
    pub exclude_rules: Vec<HostPortPatternDto>,
    pub auto_bypassed_pinned_hosts: Vec<PinnedHostDto>,
}

impl SslProxyingConfigDto {
    pub fn from_parts(cfg: SslProxyingConfig, strip_alt_svc: bool, pinned: Vec<PinnedHostInfo>) -> Self {
        Self {
            enabled: cfg.enabled,
            strip_alt_svc,
            include_rules: cfg.include.into_iter().map(Into::into).collect(),
            exclude_rules: cfg.exclude.into_iter().map(Into::into).collect(),
            auto_bypassed_pinned_hosts: pinned.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum RuleToolKindDto {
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

impl From<RuleToolKindDto> for RuleToolKind {
    fn from(t: RuleToolKindDto) -> Self {
        match t {
            RuleToolKindDto::MapLocal => Self::MapLocal,
            RuleToolKindDto::MapRemote => Self::MapRemote,
            RuleToolKindDto::Rewrite => Self::Rewrite,
            RuleToolKindDto::Breakpoints => Self::Breakpoints,
            RuleToolKindDto::Throttle => Self::Throttle,
            RuleToolKindDto::Scripts => Self::Scripts,
            RuleToolKindDto::BlockList => Self::BlockList,
            RuleToolKindDto::AllowList => Self::AllowList,
            RuleToolKindDto::NoCaching => Self::NoCaching,
            RuleToolKindDto::DnsSpoofing => Self::DnsSpoofing,
            RuleToolKindDto::Mirror => Self::Mirror,
            RuleToolKindDto::ReverseProxies => Self::ReverseProxies,
            RuleToolKindDto::ClientCertificates => Self::ClientCertificates,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HeaderConditionDto {
    pub name: String,
    pub value_pattern: Option<String>,
    pub is_regex: bool,
}

impl From<HeaderCondition> for HeaderConditionDto {
    fn from(c: HeaderCondition) -> Self {
        Self {
            name: c.name,
            value_pattern: c.value_pattern,
            is_regex: c.is_regex,
        }
    }
}

impl From<HeaderConditionDto> for HeaderCondition {
    fn from(c: HeaderConditionDto) -> Self {
        Self {
            name: c.name,
            value_pattern: c.value_pattern,
            is_regex: c.is_regex,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RuleMatcherDto {
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub path_is_regex: bool,
    pub query: Option<String>,
    pub header: Option<HeaderConditionDto>,
    pub body_contains: Option<String>,
    pub body_regex: Option<String>,
}

impl From<RuleMatcher> for RuleMatcherDto {
    fn from(m: RuleMatcher) -> Self {
        Self {
            scheme: m.scheme,
            host: m.host,
            port: m.port,
            method: m.method,
            path: m.path,
            path_is_regex: m.path_is_regex,
            query: m.query,
            header: m.header.map(Into::into),
            body_contains: m.body_contains,
            body_regex: m.body_regex,
        }
    }
}

impl From<RuleMatcherDto> for RuleMatcher {
    fn from(m: RuleMatcherDto) -> Self {
        Self {
            scheme: m.scheme,
            host: m.host,
            port: m.port,
            method: m.method,
            path: m.path,
            path_is_regex: m.path_is_regex,
            query: m.query,
            header: m.header.map(Into::into),
            body_contains: m.body_contains,
            body_regex: m.body_regex,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct MapLocalRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub matcher: RuleMatcherDto,
    pub local_path: Option<String>,
    pub inline_body: Option<String>,
    pub status: u16,
    pub content_type: Option<String>,
    pub headers: Vec<HeaderPairDto>,
}

impl From<MapLocalRule> for MapLocalRuleDto {
    fn from(r: MapLocalRule) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            local_path: r.local_path.map(|p| p.display().to_string()),
            inline_body: r.inline_body,
            status: r.status,
            content_type: r.content_type,
            headers: r.headers.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<MapLocalRuleDto> for MapLocalRule {
    fn from(r: MapLocalRuleDto) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            local_path: r.local_path.filter(|s| !s.trim().is_empty()).map(PathBuf::from),
            inline_body: r.inline_body,
            inline_body_b64: None,
            status: if r.status == 0 { 200 } else { r.status },
            content_type: r.content_type,
            headers: r.headers.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct MapRemoteRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub matcher: RuleMatcherDto,
    pub dest_scheme: Option<String>,
    pub dest_host: Option<String>,
    pub dest_port: Option<u16>,
    pub dest_path: Option<String>,
    pub dest_query: Option<String>,
    pub preserve_host: bool,
    pub preserve_header_case: bool,
}

impl From<MapRemoteRule> for MapRemoteRuleDto {
    fn from(r: MapRemoteRule) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            dest_scheme: r.dest_scheme,
            dest_host: r.dest_host,
            dest_port: r.dest_port,
            dest_path: r.dest_path,
            dest_query: r.dest_query,
            preserve_host: r.preserve_host,
            preserve_header_case: r.preserve_header_case,
        }
    }
}

impl From<MapRemoteRuleDto> for MapRemoteRule {
    fn from(r: MapRemoteRuleDto) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            dest_scheme: r.dest_scheme,
            dest_host: r.dest_host,
            dest_port: r.dest_port,
            dest_path: r.dest_path,
            dest_query: r.dest_query,
            preserve_host: r.preserve_host,
            preserve_header_case: r.preserve_header_case,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum RewritePhaseDto {
    Request,
    Response,
    Both,
}

impl From<RewritePhase> for RewritePhaseDto {
    fn from(p: RewritePhase) -> Self {
        match p {
            RewritePhase::Request => Self::Request,
            RewritePhase::Response => Self::Response,
            RewritePhase::Both => Self::Both,
        }
    }
}

impl From<RewritePhaseDto> for RewritePhase {
    fn from(p: RewritePhaseDto) -> Self {
        match p {
            RewritePhaseDto::Request => Self::Request,
            RewritePhaseDto::Response => Self::Response,
            RewritePhaseDto::Both => Self::Both,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct TextMatchDto {
    pub pattern: String,
    pub is_regex: bool,
}

impl From<TextMatch> for TextMatchDto {
    fn from(t: TextMatch) -> Self {
        Self {
            pattern: t.pattern,
            is_regex: t.is_regex,
        }
    }
}

impl From<TextMatchDto> for TextMatch {
    fn from(t: TextMatchDto) -> Self {
        Self {
            pattern: t.pattern,
            is_regex: t.is_regex,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum RewriteActionKindDto {
    AddHeader {
        name: String,
        value: String,
    },
    ModifyHeader {
        name: String,
        value_match: Option<TextMatchDto>,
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
        match_spec: TextMatchDto,
        replace_with: String,
    },
    SetQueryParam {
        name: String,
        value: String,
    },
    ModifyQueryParam {
        name: String,
        value_match: Option<TextMatchDto>,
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
        match_spec: TextMatchDto,
        replace_with: String,
    },
}

impl From<RewriteActionKind> for RewriteActionKindDto {
    fn from(k: RewriteActionKind) -> Self {
        match k {
            RewriteActionKind::AddHeader { name, value } => Self::AddHeader { name, value },
            RewriteActionKind::ModifyHeader {
                name,
                value_match,
                new_name,
                new_value,
            } => Self::ModifyHeader {
                name,
                value_match: value_match.map(Into::into),
                new_name,
                new_value,
            },
            RewriteActionKind::RemoveHeader { name } => Self::RemoveHeader { name },
            RewriteActionKind::SetHost { host } => Self::SetHost { host },
            RewriteActionKind::RewritePath {
                match_spec,
                replace_with,
            } => Self::RewritePath {
                match_spec: match_spec.into(),
                replace_with,
            },
            RewriteActionKind::SetQueryParam { name, value } => {
                Self::SetQueryParam { name, value }
            }
            RewriteActionKind::ModifyQueryParam {
                name,
                value_match,
                new_value,
            } => Self::ModifyQueryParam {
                name,
                value_match: value_match.map(Into::into),
                new_value,
            },
            RewriteActionKind::RemoveQueryParam { name } => Self::RemoveQueryParam { name },
            RewriteActionKind::SetStatusCode { from, to } => Self::SetStatusCode { from, to },
            RewriteActionKind::RewriteBody {
                match_spec,
                replace_with,
            } => Self::RewriteBody {
                match_spec: match_spec.into(),
                replace_with,
            },
        }
    }
}

impl From<RewriteActionKindDto> for RewriteActionKind {
    fn from(k: RewriteActionKindDto) -> Self {
        match k {
            RewriteActionKindDto::AddHeader { name, value } => Self::AddHeader { name, value },
            RewriteActionKindDto::ModifyHeader {
                name,
                value_match,
                new_name,
                new_value,
            } => Self::ModifyHeader {
                name,
                value_match: value_match.map(Into::into),
                new_name,
                new_value,
            },
            RewriteActionKindDto::RemoveHeader { name } => Self::RemoveHeader { name },
            RewriteActionKindDto::SetHost { host } => Self::SetHost { host },
            RewriteActionKindDto::RewritePath {
                match_spec,
                replace_with,
            } => Self::RewritePath {
                match_spec: match_spec.into(),
                replace_with,
            },
            RewriteActionKindDto::SetQueryParam { name, value } => {
                Self::SetQueryParam { name, value }
            }
            RewriteActionKindDto::ModifyQueryParam {
                name,
                value_match,
                new_value,
            } => Self::ModifyQueryParam {
                name,
                value_match: value_match.map(Into::into),
                new_value,
            },
            RewriteActionKindDto::RemoveQueryParam { name } => Self::RemoveQueryParam { name },
            RewriteActionKindDto::SetStatusCode { from, to } => Self::SetStatusCode { from, to },
            RewriteActionKindDto::RewriteBody {
                match_spec,
                replace_with,
            } => Self::RewriteBody {
                match_spec: match_spec.into(),
                replace_with,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RewriteActionDto {
    pub phase: RewritePhaseDto,
    pub enabled: bool,
    pub action: RewriteActionKindDto,
}

impl From<RewriteAction> for RewriteActionDto {
    fn from(a: RewriteAction) -> Self {
        Self {
            phase: a.phase.into(),
            enabled: a.enabled,
            action: a.action.into(),
        }
    }
}

impl From<RewriteActionDto> for RewriteAction {
    fn from(a: RewriteActionDto) -> Self {
        Self {
            phase: a.phase.into(),
            enabled: a.enabled,
            action: a.action.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RewriteRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub matcher: RuleMatcherDto,
    pub actions: Vec<RewriteActionDto>,
}

impl From<RewriteRule> for RewriteRuleDto {
    fn from(r: RewriteRule) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            actions: r.actions.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<RewriteRuleDto> for RewriteRule {
    fn from(r: RewriteRuleDto) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            actions: r.actions.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetDto {
    pub map_local_enabled: bool,
    pub map_remote_enabled: bool,
    pub rewrite_enabled: bool,
    pub map_local: Vec<MapLocalRuleDto>,
    pub map_remote: Vec<MapRemoteRuleDto>,
    pub rewrite: Vec<RewriteRuleDto>,
    pub breakpoints_enabled: bool,
    pub breakpoint_default_timeout_secs: u32,
    pub breakpoint_default_timeout_action: BreakpointTimeoutActionDto,
    pub breakpoints: Vec<BreakpointRuleDto>,
    pub throttle: ThrottleConfigDto,
    pub scripts_enabled: bool,
    pub scripts: Vec<ScriptRuleDto>,
    pub block_list_enabled: bool,
    pub block_list: Vec<BlockListRuleDto>,
    pub allow_list_enabled: bool,
    pub allow_list_action: BlockActionDto,
    pub allow_list: Vec<AllowListRuleDto>,
    pub no_caching: NoCachingConfigDto,
    pub dns_spoofing: DnsSpoofingConfigDto,
    pub mirror: MirrorConfigDto,
    pub reverse_proxies_enabled: bool,
    pub reverse_proxies: Vec<ReverseProxyRuleDto>,
    pub client_certificates_enabled: bool,
    pub client_certificates: Vec<ClientCertRuleDto>,
}

impl From<RuleSetConfig> for RuleSetDto {
    fn from(c: RuleSetConfig) -> Self {
        Self {
            map_local_enabled: c.map_local_enabled,
            map_remote_enabled: c.map_remote_enabled,
            rewrite_enabled: c.rewrite_enabled,
            map_local: c.map_local.into_iter().map(Into::into).collect(),
            map_remote: c.map_remote.into_iter().map(Into::into).collect(),
            rewrite: c.rewrite.into_iter().map(Into::into).collect(),
            breakpoints_enabled: c.breakpoints_enabled,
            breakpoint_default_timeout_secs: c.breakpoint_default_timeout_secs,
            breakpoint_default_timeout_action: c.breakpoint_default_timeout_action.into(),
            breakpoints: c.breakpoints.into_iter().map(Into::into).collect(),
            throttle: c.throttle.into(),
            scripts_enabled: c.scripts_enabled,
            scripts: c.scripts.into_iter().map(Into::into).collect(),
            block_list_enabled: c.block_list_enabled,
            block_list: c.block_list.into_iter().map(Into::into).collect(),
            allow_list_enabled: c.allow_list_enabled,
            allow_list_action: c.allow_list_action.into(),
            allow_list: c.allow_list.into_iter().map(Into::into).collect(),
            no_caching: c.no_caching.into(),
            dns_spoofing: c.dns_spoofing.into(),
            mirror: c.mirror.into(),
            reverse_proxies_enabled: c.reverse_proxies_enabled,
            reverse_proxies: c.reverse_proxies.into_iter().map(Into::into).collect(),
            client_certificates_enabled: c.client_certificates_enabled,
            client_certificates: c.client_certificates.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RuleTestResultDto {
    pub ssl_decision: String,
    pub map_local_rule_id: Option<String>,
    pub map_local_status: Option<u16>,
    pub map_remote_rule_id: Option<String>,
    pub map_remote_target: Option<String>,
    pub rewrite_applied: bool,
    pub resulting_url: String,
    pub resulting_headers: Vec<HeaderPairDto>,
    pub blocked_by_rule_id: Option<String>,
    pub allow_list_blocked: bool,
    pub no_caching_applied: bool,
    pub dns_spoofed_target: Option<String>,
    pub mirror_matched: bool,
    pub client_cert_rule_id: Option<String>,
}

impl From<RuleTestResult> for RuleTestResultDto {
    fn from(r: RuleTestResult) -> Self {
        Self {
            ssl_decision: match r.ssl_decision {
                SslDecision::Mitm => "mitm".to_string(),
                SslDecision::Bypass => "bypass".to_string(),
                SslDecision::BypassPinned => "bypass_pinned".to_string(),
            },
            map_local_rule_id: r.map_local_rule_id,
            map_local_status: r.map_local_status,
            map_remote_rule_id: r.map_remote_rule_id,
            map_remote_target: r.map_remote_target,
            rewrite_applied: r.rewrite_applied,
            resulting_url: r.resulting_url,
            resulting_headers: r.resulting_headers.into_iter().map(Into::into).collect(),
            blocked_by_rule_id: r.blocked_by_rule_id,
            allow_list_blocked: r.allow_list_blocked,
            no_caching_applied: r.no_caching_applied,
            dns_spoofed_target: r.dns_spoofed_target,
            mirror_matched: r.mirror_matched,
            client_cert_rule_id: r.client_cert_rule_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RuleImportReportDto {
    pub ssl_includes_imported: u32,
    pub ssl_excludes_imported: u32,
    pub map_local_imported: u32,
    pub map_remote_imported: u32,
    pub rewrite_sets_imported: u32,
    pub rewrite_actions_imported: u32,
    pub breakpoints_imported: u32,
    pub throttle_hosts_imported: u32,
    pub block_list_imported: u32,
    pub allow_list_imported: u32,
    pub dns_spoofing_imported: u32,
    pub no_caching_imported: u32,
    pub mirror_imported: u32,
    pub reverse_proxies_imported: u32,
    pub client_certs_imported: u32,
    pub warnings: Vec<String>,
}

impl From<CharlesImportReport> for RuleImportReportDto {
    fn from(r: CharlesImportReport) -> Self {
        Self {
            ssl_includes_imported: r.ssl_includes_imported as u32,
            ssl_excludes_imported: r.ssl_excludes_imported as u32,
            map_local_imported: r.map_local_imported as u32,
            map_remote_imported: r.map_remote_imported as u32,
            rewrite_sets_imported: r.rewrite_sets_imported as u32,
            rewrite_actions_imported: r.rewrite_actions_imported as u32,
            breakpoints_imported: r.breakpoints_imported as u32,
            throttle_hosts_imported: r.throttle_hosts_imported as u32,
            block_list_imported: r.block_list_imported as u32,
            allow_list_imported: r.allow_list_imported as u32,
            dns_spoofing_imported: r.dns_spoofing_imported as u32,
            no_caching_imported: r.no_caching_imported as u32,
            mirror_imported: r.mirror_imported as u32,
            reverse_proxies_imported: r.reverse_proxies_imported as u32,
            client_certs_imported: r.client_certs_imported as u32,
            warnings: r.warnings,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AiToolCallDto {
    pub id: String,
    pub name: String,
    pub arguments_json: String,
    pub valid_json: bool,
}

impl From<ReassembledToolCall> for AiToolCallDto {
    fn from(t: ReassembledToolCall) -> Self {
        let valid_json = serde_json::from_str::<serde_json::Value>(&t.arguments_json).is_ok();
        Self {
            id: t.id,
            name: t.name,
            arguments_json: t.arguments_json,
            valid_json,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AiToolSpecDto {
    pub name: String,
    pub description: Option<String>,
    pub schema_json: String,
}

impl From<ToolSpecSummary> for AiToolSpecDto {
    fn from(t: ToolSpecSummary) -> Self {
        Self {
            name: t.name,
            description: t.description,
            schema_json: t.schema_json,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AiMessageDto {
    pub role: String,
    pub content: String,
    pub tool_calls: Vec<AiToolCallDto>,
    pub tool_call_id: Option<String>,
}

impl From<NormalizedMessage> for AiMessageDto {
    fn from(m: NormalizedMessage) -> Self {
        Self {
            role: m.role,
            content: m.content,
            tool_calls: m.tool_calls.into_iter().map(Into::into).collect(),
            tool_call_id: m.tool_call_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AiTraceDetailDto {
    pub flow_id: u64,
    pub provider: String,
    pub model: Option<String>,
    pub status: Option<u16>,
    pub stream: bool,
    pub system_prompts: Vec<String>,
    pub messages: Vec<AiMessageDto>,
    pub tools: Vec<AiToolSpecDto>,
    pub assistant_text: String,
    pub thinking_text: String,
    pub tool_calls: Vec<AiToolCallDto>,
    pub stop_reason: Option<String>,
    pub sse_event_count: u32,
    pub ttft_ms: Option<f64>,
    pub total_duration_ms: f64,
    pub generation_duration_ms: Option<f64>,
    pub tps: Option<f64>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub usage_estimated: bool,
    pub estimated_cost_usd: Option<f64>,
}

pub fn format_provider_name(kind: AiProviderKind) -> String {
    match kind {
        AiProviderKind::OpenAiChat => "OpenAI Chat".to_string(),
        AiProviderKind::OpenAiResponses => "OpenAI Responses".to_string(),
        AiProviderKind::AnthropicMessages => "Anthropic Messages".to_string(),
        AiProviderKind::GoogleGemini => "Google Gemini".to_string(),
        AiProviderKind::CompatibleGateway => "OpenAI-Compatible".to_string(),
        AiProviderKind::McpProtocol => "MCP HTTP".to_string(),
    }
}

impl From<AiTraceRecord> for AiTraceDetailDto {
    fn from(r: AiTraceRecord) -> Self {
        let (system_prompts, messages, tools) = match r.prompt {
            Some(p) => (
                p.system_prompts,
                p.messages.into_iter().map(Into::into).collect(),
                p.tools.into_iter().map(Into::into).collect(),
            ),
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        Self {
            flow_id: r.flow_id.as_u64(),
            provider: format_provider_name(r.provider),
            model: r.model,
            status: r.status,
            stream: r.stream,
            system_prompts,
            messages,
            tools,
            assistant_text: r.assistant_text,
            thinking_text: r.thinking_text,
            tool_calls: r.tool_calls.into_iter().map(Into::into).collect(),
            stop_reason: r.stop_reason,
            sse_event_count: r.sse_event_count as u32,
            ttft_ms: r.metrics.ttft_ms,
            total_duration_ms: r.metrics.total_duration_ms,
            generation_duration_ms: r.metrics.generation_duration_ms,
            tps: r.metrics.tps,
            input_tokens: r.metrics.input_tokens,
            output_tokens: r.metrics.output_tokens,
            cached_tokens: r.metrics.cached_tokens,
            usage_estimated: r.metrics.usage_estimated,
            estimated_cost_usd: r.metrics.estimated_cost_usd,
        }
    }
}

pub fn default_ai_filter(limit: u32) -> AiTraceFilter {
    AiTraceFilter {
        limit: Some(limit as usize),
        ..AiTraceFilter::default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AiPromptDiffDto {
    pub base_flow_id: u64,
    pub target_flow_id: u64,
    pub cache_invalidated: bool,
    pub shared_system_blocks: u32,
    pub shared_messages: u32,
    pub cache_prefix_broken_at_msg: Option<u32>,
    pub broken_line: Option<u32>,
    pub invalidated_tokens: u64,
    pub diagnosis: String,
    pub base_text: String,
    pub target_text: String,
}

impl AiPromptDiffDto {
    pub fn from_report(
        base_flow_id: u64,
        target_flow_id: u64,
        report: PromptDiffReport,
        base_prompt: Option<&NormalizedPrompt>,
        target_prompt: Option<&NormalizedPrompt>,
    ) -> Self {
        let base_text = base_prompt.map(format_prompt_for_diff).unwrap_or_default();
        let target_text = target_prompt.map(format_prompt_for_diff).unwrap_or_default();
        let (broken_msg, broken_line, diagnosis) = match report.divergence {
            DivergenceKind::Identical => (
                None,
                None,
                "Prompts are identical — full Prompt Cache prefix reuse expected.".to_string(),
            ),
            DivergenceKind::PureAppend { appended_messages } => (
                None,
                None,
                format!(
                    "Cache prefix intact across {} shared message(s); +{appended_messages} appended turn(s).",
                    report.shared_messages
                ),
            ),
            DivergenceKind::ToolsChanged { tool_index, detail } => (
                None,
                None,
                format!("Prompt Cache invalidated at tool schema #{tool_index}: {detail}"),
            ),
            DivergenceKind::SystemPromptDiverged {
                block_index,
                line,
                column,
                ..
            } => (
                None,
                Some(line as u32),
                format!(
                    "Prompt Cache broken in System Prompt block #{block_index} (line {line}, col {column})."
                ),
            ),
            DivergenceKind::MessageDiverged {
                message_index,
                role_a,
                role_b,
                line,
                column,
                ..
            } => (
                Some(message_index as u32),
                Some(line as u32),
                format!(
                    "Prompt Cache broken at message #{message_index} ({role_a} -> {role_b}, line {line}, col {column})."
                ),
            ),
        };
        let invalidated_tokens = if report.cache_invalidated {
            (target_text.len() / 4) as u64
        } else {
            0
        };
        Self {
            base_flow_id,
            target_flow_id,
            cache_invalidated: report.cache_invalidated,
            shared_system_blocks: report.shared_system_blocks as u32,
            shared_messages: report.shared_messages as u32,
            cache_prefix_broken_at_msg: broken_msg,
            broken_line,
            invalidated_tokens,
            diagnosis,
            base_text,
            target_text,
        }
    }
}

fn format_prompt_for_diff(p: &NormalizedPrompt) -> String {
    let mut lines = Vec::new();
    for (idx, t) in p.tools.iter().enumerate() {
        lines.push(format!("[tool:{idx}] {} {}", t.name, t.schema_json));
    }
    for (idx, s) in p.system_prompts.iter().enumerate() {
        lines.push(format!("=== system[{idx}] ==="));
        lines.push(s.clone());
    }
    for (idx, m) in p.messages.iter().enumerate() {
        lines.push(format!("=== message[{idx}] role={} ===", m.role));
        lines.push(m.content.clone());
        for tc in &m.tool_calls {
            lines.push(format!("tool_call {}({})", tc.name, tc.arguments_json));
        }
    }
    lines.join("\n")
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct McpStatusDto {
    pub enabled: bool,
    pub http_listen_addr: Option<String>,
    pub discovery_file_path: String,
    pub redaction_enforced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct McpClientSnippetsDto {
    pub claude_code_cli: String,
    pub cursor_mcp_json: String,
    pub codex_toml: String,
    pub streamable_http_url: String,
}

impl From<McpClientSnippets> for McpClientSnippetsDto {
    fn from(s: McpClientSnippets) -> Self {
        Self {
            claude_code_cli: s.claude_code_cli,
            cursor_mcp_json: s.cursor_mcp_json,
            codex_toml: s.codex_toml,
            streamable_http_url: s.streamable_http_url,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RepeatAdvancedReqDto {
    pub flow_id: u64,
    pub iterations: u32,
    pub concurrency: u32,
    pub delay_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RepeatSummaryDto {
    pub total: u32,
    pub succeeded: u32,
    pub failed: u32,
    pub cancelled: bool,
    pub last_flow_id: Option<u64>,
    pub avg_duration_ms: f64,
}

impl From<RepeatSummary> for RepeatSummaryDto {
    fn from(s: RepeatSummary) -> Self {
        Self {
            total: s.total,
            succeeded: s.succeeded,
            failed: s.failed,
            cancelled: s.cancelled,
            last_flow_id: s.last_flow_id,
            avg_duration_ms: s.avg_duration_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ComposeHeaderDto {
    pub name: String,
    pub value: String,
    pub enabled: bool,
}

impl From<ComposeHeader> for ComposeHeaderDto {
    fn from(h: ComposeHeader) -> Self {
        Self {
            name: h.name,
            value: h.value,
            enabled: h.enabled,
        }
    }
}

impl From<ComposeHeaderDto> for ComposeHeader {
    fn from(h: ComposeHeaderDto) -> Self {
        Self {
            name: h.name,
            value: h.value,
            enabled: h.enabled,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ComposeDraftDto {
    pub method: String,
    pub url: String,
    pub headers: Vec<ComposeHeaderDto>,
    pub body_text: String,
}

impl From<ComposeDraft> for ComposeDraftDto {
    fn from(d: ComposeDraft) -> Self {
        Self {
            method: d.method,
            url: d.url,
            headers: d.headers.into_iter().map(Into::into).collect(),
            body_text: d.body_text,
        }
    }
}

impl From<ComposeDraftDto> for ComposeDraft {
    fn from(d: ComposeDraftDto) -> Self {
        Self {
            method: d.method,
            url: d.url,
            headers: d.headers.into_iter().map(Into::into).collect(),
            body_text: d.body_text,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum SessionExportFormatDto {
    Och,
    Har,
    Chlsj,
}

impl From<SessionExportFormatDto> for SessionExportFormat {
    fn from(f: SessionExportFormatDto) -> Self {
        match f {
            SessionExportFormatDto::Och => Self::Och,
            SessionExportFormatDto::Har => Self::Har,
            SessionExportFormatDto::Chlsj => Self::Chlsj,
        }
    }
}

impl From<SessionExportFormat> for SessionExportFormatDto {
    fn from(f: SessionExportFormat) -> Self {
        match f {
            SessionExportFormat::Och => Self::Och,
            SessionExportFormat::Har => Self::Har,
            SessionExportFormat::Chlsj => Self::Chlsj,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum SessionExportScopeDto {
    All,
    Focused,
    Selected,
}

impl From<SessionExportScopeDto> for SessionExportScope {
    fn from(s: SessionExportScopeDto) -> Self {
        match s {
            SessionExportScopeDto::All => Self::All,
            SessionExportScopeDto::Focused => Self::Focused,
            SessionExportScopeDto::Selected => Self::Selected,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SessionExportReqDto {
    pub format: SessionExportFormatDto,
    pub scope: SessionExportScopeDto,
    pub dest_path: String,
    pub selected_flow_ids: Vec<u64>,
    pub focus_hosts: Vec<String>,
    pub redacted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SessionExportReportDto {
    pub dest_path: String,
    pub format: SessionExportFormatDto,
    pub exported_count: u32,
    pub bytes_written: u64,
}

impl From<SessionExportReport> for SessionExportReportDto {
    fn from(r: SessionExportReport) -> Self {
        Self {
            dest_path: r.dest_path,
            format: r.format.into(),
            exported_count: r.exported_count as u32,
            bytes_written: r.bytes_written,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SessionImportReportDto {
    pub imported_count: u32,
    pub warnings: Vec<String>,
}

impl From<SessionImportReport> for SessionImportReportDto {
    fn from(r: SessionImportReport) -> Self {
        Self {
            imported_count: r.imported_count as u32,
            warnings: r.warnings,
        }
    }
}

// =========================================================================
// Phase 2 DTOs (Breakpoints, Throttle, gRPC/Proto, WS Frames, Scripts, LAN)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum BreakpointTimeoutActionDto {
    AutoContinue,
    Abort,
}

impl From<BreakpointTimeoutAction> for BreakpointTimeoutActionDto {
    fn from(a: BreakpointTimeoutAction) -> Self {
        match a {
            BreakpointTimeoutAction::AutoContinue => Self::AutoContinue,
            BreakpointTimeoutAction::Abort => Self::Abort,
        }
    }
}

impl From<BreakpointTimeoutActionDto> for BreakpointTimeoutAction {
    fn from(a: BreakpointTimeoutActionDto) -> Self {
        match a {
            BreakpointTimeoutActionDto::AutoContinue => Self::AutoContinue,
            BreakpointTimeoutActionDto::Abort => Self::Abort,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct BreakpointRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub matcher: RuleMatcherDto,
    pub intercept_request: bool,
    pub intercept_response: bool,
    pub timeout_secs: Option<u32>,
    pub on_timeout: Option<BreakpointTimeoutActionDto>,
}

impl From<BreakpointRule> for BreakpointRuleDto {
    fn from(r: BreakpointRule) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            intercept_request: r.intercept_request,
            intercept_response: r.intercept_response,
            timeout_secs: r.timeout_secs,
            on_timeout: r.on_timeout.map(Into::into),
        }
    }
}

impl From<BreakpointRuleDto> for BreakpointRule {
    fn from(r: BreakpointRuleDto) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            intercept_request: r.intercept_request,
            intercept_response: r.intercept_response,
            timeout_secs: r.timeout_secs,
            on_timeout: r.on_timeout.map(Into::into),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum BreakpointPhaseDto {
    Request,
    Response,
}

impl From<BreakpointPhase> for BreakpointPhaseDto {
    fn from(p: BreakpointPhase) -> Self {
        match p {
            BreakpointPhase::Request => Self::Request,
            BreakpointPhase::Response => Self::Response,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(tag = "mode", rename_all = "camelCase")]
pub enum BreakpointBodyModeDto {
    FullEditable,
    StreamingHeadersOnly,
    OversizeHeadersOnly { declared_bytes: u64 },
    PrefixReadOnlyHeadersEditable { prefix_bytes: u64 },
}

impl From<BreakpointBodyMode> for BreakpointBodyModeDto {
    fn from(m: BreakpointBodyMode) -> Self {
        match m {
            BreakpointBodyMode::FullEditable => Self::FullEditable,
            BreakpointBodyMode::StreamingHeadersOnly => Self::StreamingHeadersOnly,
            BreakpointBodyMode::OversizeHeadersOnly { declared_bytes } => {
                Self::OversizeHeadersOnly { declared_bytes }
            }
            BreakpointBodyMode::PrefixReadOnlyHeadersEditable { prefix_bytes } => {
                Self::PrefixReadOnlyHeadersEditable {
                    prefix_bytes: prefix_bytes as u64,
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PendingBreakpointDto {
    pub hit_id: u64,
    pub flow_id: u64,
    pub rule_id: String,
    pub rule_name: String,
    pub phase: BreakpointPhaseDto,
    pub body_mode: BreakpointBodyModeDto,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
    pub status: Option<u16>,
    pub headers: Vec<HeaderPairDto>,
    pub body_text: Option<String>,
    pub body_b64: Option<String>,
    pub body_is_utf8: bool,
}

impl From<PendingBreakpointInfo> for PendingBreakpointDto {
    fn from(p: PendingBreakpointInfo) -> Self {
        Self {
            hit_id: p.hit_id,
            flow_id: p.flow_id,
            rule_id: p.rule_id,
            rule_name: p.rule_name,
            phase: p.phase.into(),
            body_mode: p.body_mode.into(),
            created_at_ms: p.created_at_ms,
            expires_at_ms: p.expires_at_ms,
            method: p.method,
            scheme: p.scheme,
            host: p.host,
            port: p.port,
            path: p.path,
            query: p.query,
            status: p.status,
            headers: p.headers.into_iter().map(Into::into).collect(),
            body_text: p.body_text,
            body_b64: p.body_b64,
            body_is_utf8: p.body_is_utf8,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct BreakpointPendingListDto {
    pub pending: Vec<PendingBreakpointDto>,
    pub overflow_bypassed: u64,
    pub timed_out: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct BreakpointEditDto {
    pub method: Option<String>,
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub path: Option<String>,
    pub query: Option<String>,
    pub status: Option<u16>,
    pub replace_headers: Option<Vec<HeaderPairDto>>,
    pub patch_headers: Option<Vec<HeaderPairDto>>,
    pub remove_headers: Vec<String>,
    pub body_text: Option<String>,
    pub body_b64: Option<String>,
}

impl From<BreakpointEditDto> for BreakpointEdit {
    fn from(e: BreakpointEditDto) -> Self {
        Self {
            method: e.method,
            scheme: e.scheme,
            host: e.host,
            port: e.port,
            path: e.path,
            query: e.query,
            status: e.status,
            replace_headers: e
                .replace_headers
                .map(|list| list.into_iter().map(Into::into).collect()),
            patch_headers: e
                .patch_headers
                .map(|list| list.into_iter().map(Into::into).collect()),
            remove_headers: e.remove_headers,
            body_text: e.body_text,
            body_b64: e.body_b64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ThrottlePresetDto {
    ThreeG,
    SlowFourG,
    FastFourG,
    HighLatency,
    Custom,
}

impl From<ThrottlePreset> for ThrottlePresetDto {
    fn from(p: ThrottlePreset) -> Self {
        match p {
            ThrottlePreset::ThreeG => Self::ThreeG,
            ThrottlePreset::SlowFourG => Self::SlowFourG,
            ThrottlePreset::FastFourG => Self::FastFourG,
            ThrottlePreset::HighLatency => Self::HighLatency,
            ThrottlePreset::Custom => Self::Custom,
        }
    }
}

impl From<ThrottlePresetDto> for ThrottlePreset {
    fn from(p: ThrottlePresetDto) -> Self {
        match p {
            ThrottlePresetDto::ThreeG => Self::ThreeG,
            ThrottlePresetDto::SlowFourG => Self::SlowFourG,
            ThrottlePresetDto::FastFourG => Self::FastFourG,
            ThrottlePresetDto::HighLatency => Self::HighLatency,
            ThrottlePresetDto::Custom => Self::Custom,
        }
    }
}

pub fn format_throttle_preset_slug(p: ThrottlePreset) -> &'static str {
    match p {
        ThrottlePreset::ThreeG => "threeG",
        ThrottlePreset::SlowFourG => "slowFourG",
        ThrottlePreset::FastFourG => "fastFourG",
        ThrottlePreset::HighLatency => "highLatency",
        ThrottlePreset::Custom => "custom",
    }
}

pub fn format_throttle_label(cfg: &ThrottleConfig) -> String {
    if !cfg.enabled {
        return "Off".to_string();
    }
    match cfg.default_profile.preset {
        ThrottlePreset::ThreeG => "3G".to_string(),
        ThrottlePreset::SlowFourG => "Slow 4G".to_string(),
        ThrottlePreset::FastFourG => "Fast 4G".to_string(),
        ThrottlePreset::HighLatency => "High Latency".to_string(),
        ThrottlePreset::Custom => "Custom".to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ThrottleProfileDto {
    pub preset: ThrottlePresetDto,
    pub downlink_kbps: Option<u64>,
    pub uplink_kbps: Option<u64>,
    pub latency_ms: u32,
    pub jitter_ms: u32,
}

impl From<ThrottleProfile> for ThrottleProfileDto {
    fn from(p: ThrottleProfile) -> Self {
        Self {
            preset: p.preset.into(),
            downlink_kbps: p.downlink_kbps,
            uplink_kbps: p.uplink_kbps,
            latency_ms: p.latency_ms,
            jitter_ms: p.jitter_ms,
        }
    }
}

impl From<ThrottleProfileDto> for ThrottleProfile {
    fn from(p: ThrottleProfileDto) -> Self {
        Self {
            preset: p.preset.into(),
            downlink_kbps: p.downlink_kbps,
            uplink_kbps: p.uplink_kbps,
            latency_ms: p.latency_ms,
            jitter_ms: p.jitter_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ThrottleRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub hosts: Vec<HostPortPatternDto>,
    pub profile: ThrottleProfileDto,
}

impl From<ThrottleRule> for ThrottleRuleDto {
    fn from(r: ThrottleRule) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            hosts: r.hosts.into_iter().map(Into::into).collect(),
            profile: r.profile.into(),
        }
    }
}

impl From<ThrottleRuleDto> for ThrottleRule {
    fn from(r: ThrottleRuleDto) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            hosts: r.hosts.into_iter().map(Into::into).collect(),
            profile: r.profile.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ThrottleConfigDto {
    pub enabled: bool,
    pub default_profile: ThrottleProfileDto,
    pub only_selected_hosts: bool,
    pub selected_hosts: Vec<HostPortPatternDto>,
    pub rules: Vec<ThrottleRuleDto>,
}

impl From<ThrottleConfig> for ThrottleConfigDto {
    fn from(c: ThrottleConfig) -> Self {
        Self {
            enabled: c.enabled,
            default_profile: c.default_profile.into(),
            only_selected_hosts: c.only_selected_hosts,
            selected_hosts: c.selected_hosts.into_iter().map(Into::into).collect(),
            rules: c.rules.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<ThrottleConfigDto> for ThrottleConfig {
    fn from(c: ThrottleConfigDto) -> Self {
        Self {
            enabled: c.enabled,
            default_profile: c.default_profile.into(),
            only_selected_hosts: c.only_selected_hosts,
            selected_hosts: c.selected_hosts.into_iter().map(Into::into).collect(),
            rules: c.rules.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ProtoWorkspaceDto {
    pub roots: Vec<String>,
    pub files: Vec<String>,
}

impl From<ProtoWorkspaceConfig> for ProtoWorkspaceDto {
    fn from(c: ProtoWorkspaceConfig) -> Self {
        Self {
            roots: c.roots.into_iter().map(|p| p.display().to_string()).collect(),
            files: c.files.into_iter().map(|p| p.display().to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ProtoStatusDto {
    pub config: ProtoWorkspaceDto,
    pub loaded_files: u32,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct GrpcMessageFrameDto {
    pub index: u32,
    pub direction: String,
    pub decode_tier: String,
    pub message_type: Option<String>,
    pub compressed: bool,
    pub raw_len: u64,
    pub json_text: String,
}

impl From<GrpcMessageFrameInfo> for GrpcMessageFrameDto {
    fn from(f: GrpcMessageFrameInfo) -> Self {
        Self {
            index: f.index,
            direction: f.direction,
            decode_tier: f.decode_tier,
            message_type: f.message_type,
            compressed: f.compressed,
            raw_len: f.raw_len,
            json_text: f.json_text,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct GrpcStatusDetailDto {
    pub type_url: String,
    pub decode_tier: String,
    pub json_text: String,
}

impl From<DecodedStatusDetail> for GrpcStatusDetailDto {
    fn from(d: DecodedStatusDetail) -> Self {
        let json_text =
            serde_json::to_string_pretty(&d.value).unwrap_or_else(|_| d.value.to_string());
        Self {
            type_url: d.type_url,
            decode_tier: d.decode_tier,
            json_text,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct GrpcStatusSummaryDto {
    pub code: i32,
    pub code_name: String,
    pub message: Option<String>,
    pub trailers_only: bool,
    pub details: Vec<GrpcStatusDetailDto>,
}

impl From<GrpcStatusSummary> for GrpcStatusSummaryDto {
    fn from(s: GrpcStatusSummary) -> Self {
        Self {
            code: s.code,
            code_name: s.code_name,
            message: s.message,
            trailers_only: s.trailers_only,
            details: s.details.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ConnectEndStreamDto {
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub metadata_json: String,
}

impl From<ConnectEndStreamInfo> for ConnectEndStreamDto {
    fn from(c: ConnectEndStreamInfo) -> Self {
        Self {
            error_code: c.error_code,
            error_message: c.error_message,
            metadata_json: c.metadata_json,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct GrpcFlowInspectionDto {
    pub flow_id: u64,
    pub protocol: String,
    pub service_method: String,
    pub decode_tier: String,
    pub request_frames: Vec<GrpcMessageFrameDto>,
    pub response_frames: Vec<GrpcMessageFrameDto>,
    pub response_trailers: Vec<HeaderPairDto>,
    pub status_summary: Option<GrpcStatusSummaryDto>,
    pub connect_end_stream: Option<ConnectEndStreamDto>,
    pub proto_loaded_files: u32,
}

impl From<GrpcFlowInspection> for GrpcFlowInspectionDto {
    fn from(g: GrpcFlowInspection) -> Self {
        Self {
            flow_id: g.flow_id,
            protocol: g.protocol,
            service_method: g.service_method,
            decode_tier: g.decode_tier,
            request_frames: g.request_frames.into_iter().map(Into::into).collect(),
            response_frames: g.response_frames.into_iter().map(Into::into).collect(),
            response_trailers: g.response_trailers.into_iter().map(Into::into).collect(),
            status_summary: g.status_summary.map(Into::into),
            connect_end_stream: g.connect_end_stream.map(Into::into),
            proto_loaded_files: g.proto_loaded_files,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct StreamFrameDto {
    pub index: u64,
    pub direction: String,
    pub kind: String,
    pub timestamp_ms: u64,
    pub delta_ms: u64,
    pub raw_len: u64,
    pub truncated: bool,
    pub preview: String,
    pub close_code: Option<u16>,
    pub close_reason: Option<String>,
}

impl From<StreamFrameRecord> for StreamFrameDto {
    fn from(r: StreamFrameRecord) -> Self {
        let direction = match r.direction {
            och_core::Direction::ClientToServer => "send",
            och_core::Direction::ServerToClient => "recv",
        }
        .to_string();
        Self {
            index: r.index,
            direction,
            kind: r.kind,
            timestamp_ms: r.timestamp_ms,
            delta_ms: r.delta_ms,
            raw_len: r.raw_len as u64,
            truncated: r.truncated,
            preview: r.preview,
            close_code: r.close_code,
            close_reason: r.close_reason,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct StreamFramePageDto {
    pub total: u64,
    pub offset: u64,
    pub frames: Vec<StreamFrameDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScriptRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub matcher: RuleMatcherDto,
    pub phase: RewritePhaseDto,
    pub include_body: bool,
    pub timeout_ms: u32,
    pub fail_open: bool,
    pub code: String,
}

impl From<ScriptRule> for ScriptRuleDto {
    fn from(r: ScriptRule) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            phase: r.phase.into(),
            include_body: r.include_body,
            timeout_ms: r.timeout_ms,
            fail_open: r.fail_open,
            code: r.code,
        }
    }
}

impl From<ScriptRuleDto> for ScriptRule {
    fn from(r: ScriptRuleDto) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            phase: r.phase.into(),
            include_body: r.include_body,
            timeout_ms: r.timeout_ms.clamp(10, 2_000),
            fail_open: r.fail_open,
            code: r.code,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScriptLogEntryDto {
    pub rule_id: String,
    pub flow_id: u64,
    pub level: String,
    pub message: String,
    pub timestamp_ms: u64,
}

impl From<ScriptLogEntry> for ScriptLogEntryDto {
    fn from(e: ScriptLogEntry) -> Self {
        Self {
            rule_id: e.rule_id,
            flow_id: e.flow_id,
            level: e.level,
            message: e.message,
            timestamp_ms: e.timestamp_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct LanPairingStatusDto {
    pub allow_lan: bool,
    pub listen_addr: String,
    pub proxy_port: u16,
    pub lan_ipv4s: Vec<String>,
    pub selected_lan_ip: String,
    pub pair_url: String,
    pub ssl_pem_url: String,
    pub ios_mobileconfig_url: String,
    pub sha256_fingerprint: String,
}

impl From<LanPairingInfo> for LanPairingStatusDto {
    fn from(info: LanPairingInfo) -> Self {
        Self {
            allow_lan: info.allow_lan,
            listen_addr: info.listen_addr,
            proxy_port: info.proxy_port,
            lan_ipv4s: info.lan_ipv4s,
            selected_lan_ip: info.selected_lan_ip,
            pair_url: info.pair_url,
            ssl_pem_url: info.ssl_pem_url,
            ios_mobileconfig_url: info.ios_mobileconfig_url,
            sha256_fingerprint: info.sha256_fingerprint,
        }
    }
}

// =========================================================================
// v0.2B DTOs (Charles Classic Tools, Reverse Proxies, mTLS, Structured Body)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum BlockActionDto {
    RejectStatus {
        #[serde(rename = "statusCode")]
        status_code: u16,
        message: String,
    },
    CloseConnection,
}

impl From<BlockAction> for BlockActionDto {
    fn from(a: BlockAction) -> Self {
        match a {
            BlockAction::RejectStatus {
                status_code,
                message,
            } => Self::RejectStatus {
                status_code,
                message,
            },
            BlockAction::CloseConnection => Self::CloseConnection,
        }
    }
}

impl From<BlockActionDto> for BlockAction {
    fn from(a: BlockActionDto) -> Self {
        match a {
            BlockActionDto::RejectStatus {
                status_code,
                message,
            } => Self::RejectStatus {
                status_code: if status_code == 0 { 403 } else { status_code },
                message,
            },
            BlockActionDto::CloseConnection => Self::CloseConnection,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct BlockListRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub matcher: RuleMatcherDto,
    pub action: BlockActionDto,
}

impl From<BlockListRule> for BlockListRuleDto {
    fn from(r: BlockListRule) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            action: r.action.into(),
        }
    }
}

impl From<BlockListRuleDto> for BlockListRule {
    fn from(r: BlockListRuleDto) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
            action: r.action.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AllowListRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub matcher: RuleMatcherDto,
}

impl From<AllowListRule> for AllowListRuleDto {
    fn from(r: AllowListRule) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
        }
    }
}

impl From<AllowListRuleDto> for AllowListRule {
    fn from(r: AllowListRuleDto) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AllowListSettingsDto {
    pub enabled: bool,
    pub action: BlockActionDto,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct NoCachingConfigDto {
    pub enabled: bool,
    pub only_selected_hosts: bool,
    pub selected_hosts: Vec<HostPortPatternDto>,
}

impl From<NoCachingConfig> for NoCachingConfigDto {
    fn from(c: NoCachingConfig) -> Self {
        Self {
            enabled: c.enabled,
            only_selected_hosts: c.only_selected_hosts,
            selected_hosts: c.selected_hosts.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<NoCachingConfigDto> for NoCachingConfig {
    fn from(c: NoCachingConfigDto) -> Self {
        Self {
            enabled: c.enabled,
            only_selected_hosts: c.only_selected_hosts,
            selected_hosts: c.selected_hosts.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct DnsSpoofRuleDto {
    pub id: String,
    pub enabled: bool,
    pub host: String,
    pub address: String,
}

impl From<DnsSpoofRule> for DnsSpoofRuleDto {
    fn from(r: DnsSpoofRule) -> Self {
        Self {
            id: r.id,
            enabled: r.enabled,
            host: r.host,
            address: r.address,
        }
    }
}

impl From<DnsSpoofRuleDto> for DnsSpoofRule {
    fn from(r: DnsSpoofRuleDto) -> Self {
        Self {
            id: r.id,
            enabled: r.enabled,
            host: r.host,
            address: r.address,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct DnsSpoofingConfigDto {
    pub enabled: bool,
    pub rules: Vec<DnsSpoofRuleDto>,
}

impl From<DnsSpoofingConfig> for DnsSpoofingConfigDto {
    fn from(c: DnsSpoofingConfig) -> Self {
        Self {
            enabled: c.enabled,
            rules: c.rules.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<DnsSpoofingConfigDto> for DnsSpoofingConfig {
    fn from(c: DnsSpoofingConfigDto) -> Self {
        Self {
            enabled: c.enabled,
            rules: c.rules.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct MirrorRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub matcher: RuleMatcherDto,
}

impl From<MirrorRule> for MirrorRuleDto {
    fn from(r: MirrorRule) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
        }
    }
}

impl From<MirrorRuleDto> for MirrorRule {
    fn from(r: MirrorRuleDto) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            matcher: r.matcher.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct MirrorConfigDto {
    pub enabled: bool,
    pub output_dir: Option<String>,
    pub only_selected_locations: bool,
    pub rules: Vec<MirrorRuleDto>,
    pub max_file_bytes: u64,
}

impl From<MirrorConfig> for MirrorConfigDto {
    fn from(c: MirrorConfig) -> Self {
        Self {
            enabled: c.enabled,
            output_dir: c.output_dir.map(|p| p.display().to_string()),
            only_selected_locations: c.only_selected_locations,
            rules: c.rules.into_iter().map(Into::into).collect(),
            max_file_bytes: c.max_file_bytes,
        }
    }
}

impl From<MirrorConfigDto> for MirrorConfig {
    fn from(c: MirrorConfigDto) -> Self {
        Self {
            enabled: c.enabled,
            output_dir: c
                .output_dir
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from),
            only_selected_locations: c.only_selected_locations,
            rules: c.rules.into_iter().map(Into::into).collect(),
            max_file_bytes: c.max_file_bytes,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ReverseProxyRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub local_port: u16,
    pub remote_scheme: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub preserve_host: bool,
}

impl From<ReverseProxyRule> for ReverseProxyRuleDto {
    fn from(r: ReverseProxyRule) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            local_port: r.local_port,
            remote_scheme: r.remote_scheme,
            remote_host: r.remote_host,
            remote_port: r.remote_port,
            preserve_host: r.preserve_host,
        }
    }
}

impl From<ReverseProxyRuleDto> for ReverseProxyRule {
    fn from(r: ReverseProxyRuleDto) -> Self {
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            local_port: r.local_port,
            remote_scheme: r.remote_scheme,
            remote_host: r.remote_host,
            remote_port: r.remote_port,
            preserve_host: r.preserve_host,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ReverseProxyStatusDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub local_port: u16,
    pub bound_addr: Option<String>,
    pub remote_scheme: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub preserve_host: bool,
    pub error: Option<String>,
}

impl From<ReverseProxyStatus> for ReverseProxyStatusDto {
    fn from(s: ReverseProxyStatus) -> Self {
        Self {
            id: s.id,
            name: s.name,
            enabled: s.enabled,
            local_port: s.local_port,
            bound_addr: s.bound_addr,
            remote_scheme: s.remote_scheme,
            remote_host: s.remote_host,
            remote_port: s.remote_port,
            preserve_host: s.preserve_host,
            error: s.error,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ClientCertRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub host: String,
    pub port: Option<u16>,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub cert_pem: Option<String>,
    /// Write-only input field. Outbound responses ALWAYS set this to `None`.
    pub key_pem: Option<String>,
    pub has_key_pem: bool,
}

impl From<ClientCertRule> for ClientCertRuleDto {
    fn from(r: ClientCertRule) -> Self {
        let has_key_pem = r.key_pem.as_deref().is_some_and(|s| !s.trim().is_empty());
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            host: r.host,
            port: r.port,
            cert_path: r.cert_path.map(|p| p.display().to_string()),
            key_path: r.key_path.map(|p| p.display().to_string()),
            cert_pem: r.cert_pem,
            key_pem: None,
            has_key_pem,
        }
    }
}

impl From<ClientCertRuleDto> for ClientCertRule {
    fn from(r: ClientCertRuleDto) -> Self {
        let key_pem = r.key_pem.and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.starts_with("[REDACTED:") {
                None
            } else {
                Some(s)
            }
        });
        Self {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            host: r.host,
            port: r.port,
            cert_path: r
                .cert_path
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from),
            key_path: r
                .key_path
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from),
            cert_pem: r.cert_pem.filter(|s| !s.trim().is_empty()),
            key_pem,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(tag = "ruleKind", rename_all = "camelCase")]
pub enum RuleEntryDto {
    SslInclude { location: HostPortPatternDto },
    SslExclude { location: HostPortPatternDto },
    MapLocal(MapLocalRuleDto),
    MapRemote(MapRemoteRuleDto),
    Rewrite(RewriteRuleDto),
    Breakpoint(BreakpointRuleDto),
    Throttle(ThrottleRuleDto),
    ThrottleSettings(ThrottleConfigDto),
    Script(ScriptRuleDto),
    BlockList(BlockListRuleDto),
    AllowList(AllowListRuleDto),
    AllowListSettings(AllowListSettingsDto),
    NoCachingSettings(NoCachingConfigDto),
    DnsSpoof(DnsSpoofRuleDto),
    DnsSpoofingSettings(DnsSpoofingConfigDto),
    Mirror(MirrorRuleDto),
    MirrorSettings(MirrorConfigDto),
    ReverseProxy(ReverseProxyRuleDto),
    ClientCert(ClientCertRuleDto),
}

impl From<RuleEntryDto> for RuleEntry {
    fn from(entry: RuleEntryDto) -> Self {
        match entry {
            RuleEntryDto::SslInclude { location } => Self::SslInclude {
                location: location.into(),
            },
            RuleEntryDto::SslExclude { location } => Self::SslExclude {
                location: location.into(),
            },
            RuleEntryDto::MapLocal(r) => Self::MapLocal(r.into()),
            RuleEntryDto::MapRemote(r) => Self::MapRemote(r.into()),
            RuleEntryDto::Rewrite(r) => Self::Rewrite(r.into()),
            RuleEntryDto::Breakpoint(r) => Self::Breakpoint(r.into()),
            RuleEntryDto::Throttle(r) => Self::Throttle(r.into()),
            RuleEntryDto::ThrottleSettings(c) => Self::ThrottleSettings(c.into()),
            RuleEntryDto::Script(r) => Self::Script(r.into()),
            RuleEntryDto::BlockList(r) => Self::BlockList(r.into()),
            RuleEntryDto::AllowList(r) => Self::AllowList(r.into()),
            RuleEntryDto::AllowListSettings(s) => Self::AllowListSettings {
                enabled: s.enabled,
                action: s.action.into(),
            },
            RuleEntryDto::NoCachingSettings(c) => Self::NoCachingSettings(c.into()),
            RuleEntryDto::DnsSpoof(r) => Self::DnsSpoof(r.into()),
            RuleEntryDto::DnsSpoofingSettings(c) => Self::DnsSpoofingSettings(c.into()),
            RuleEntryDto::Mirror(r) => Self::Mirror(r.into()),
            RuleEntryDto::MirrorSettings(c) => Self::MirrorSettings(c.into()),
            RuleEntryDto::ReverseProxy(r) => Self::ReverseProxy(r.into()),
            RuleEntryDto::ClientCert(r) => Self::ClientCert(r.into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum BodyPartDto {
    Request,
    Response,
}

impl From<BodyPartDto> for BodyPart {
    fn from(p: BodyPartDto) -> Self {
        match p {
            BodyPartDto::Request => Self::Request,
            BodyPartDto::Response => Self::Response,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct FormFieldDto {
    pub name: String,
    pub value: String,
}

impl From<FormField> for FormFieldDto {
    fn from(f: FormField) -> Self {
        Self {
            name: f.name,
            value: f.value,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct FormUrlEncodedPayloadDto {
    pub fields: Vec<FormFieldDto>,
}

impl From<FormUrlEncodedPayload> for FormUrlEncodedPayloadDto {
    fn from(p: FormUrlEncodedPayload) -> Self {
        Self {
            fields: p.fields.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct MultipartPartDto {
    pub name: Option<String>,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub headers: Vec<FormFieldDto>,
    pub byte_size: u64,
    pub is_binary: bool,
    pub preview: String,
    pub preview_truncated: bool,
}

impl From<MultipartPartInfo> for MultipartPartDto {
    fn from(p: MultipartPartInfo) -> Self {
        Self {
            name: p.name,
            filename: p.filename,
            content_type: p.content_type,
            headers: p.headers.into_iter().map(Into::into).collect(),
            byte_size: p.byte_size,
            is_binary: p.is_binary,
            preview: p.preview,
            preview_truncated: p.preview_truncated,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct MultipartFormPayloadDto {
    pub boundary: String,
    pub parts: Vec<MultipartPartDto>,
    pub truncated_parts: bool,
}

impl From<MultipartFormPayload> for MultipartFormPayloadDto {
    fn from(p: MultipartFormPayload) -> Self {
        Self {
            boundary: p.boundary,
            parts: p.parts.into_iter().map(Into::into).collect(),
            truncated_parts: p.truncated_parts,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct GraphQlOperationDto {
    pub operation_type: Option<String>,
    pub operation_name: Option<String>,
    pub query: String,
    pub variables_json: Option<String>,
    pub extensions_json: Option<String>,
}

impl From<GraphQlOperation> for GraphQlOperationDto {
    fn from(op: GraphQlOperation) -> Self {
        Self {
            operation_type: op.operation_type,
            operation_name: op.operation_name,
            query: op.query,
            variables_json: op
                .variables
                .map(|v| serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())),
            extensions_json: op
                .extensions
                .map(|v| serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct GraphQlPayloadDto {
    pub is_batch: bool,
    pub operation_type: Option<String>,
    pub operation_name: Option<String>,
    pub query: String,
    pub variables_json: Option<String>,
    pub batch_items: Vec<GraphQlOperationDto>,
}

impl From<GraphQlPayload> for GraphQlPayloadDto {
    fn from(p: GraphQlPayload) -> Self {
        Self {
            is_batch: p.is_batch,
            operation_type: p.operation_type,
            operation_name: p.operation_name,
            query: p.query,
            variables_json: p
                .variables
                .map(|v| serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())),
            batch_items: p.batch_items.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct MessagePackPayloadDto {
    pub decoded_json: String,
    pub input_bytes: u64,
    pub element_count: u64,
}

impl From<MessagePackPayload> for MessagePackPayloadDto {
    fn from(p: MessagePackPayload) -> Self {
        let decoded_json = serde_json::to_string_pretty(&p.decoded_json)
            .unwrap_or_else(|_| p.decoded_json.to_string());
        Self {
            decoded_json,
            input_bytes: p.input_bytes,
            element_count: p.element_count as u64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct JsonBodyPayloadDto {
    pub json_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PlainTextPayloadDto {
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct BinaryBodyPayloadDto {
    pub byte_size: u64,
    pub preview_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StructuredBodyKindDto {
    FormUrlEncoded(FormUrlEncodedPayloadDto),
    MultipartForm(MultipartFormPayloadDto),
    GraphQl(GraphQlPayloadDto),
    MessagePack(MessagePackPayloadDto),
    Json(JsonBodyPayloadDto),
    PlainText(PlainTextPayloadDto),
    Binary(BinaryBodyPayloadDto),
}

impl From<StructuredBodyKind> for StructuredBodyKindDto {
    fn from(k: StructuredBodyKind) -> Self {
        match k {
            StructuredBodyKind::FormUrlEncoded(p) => Self::FormUrlEncoded(p.into()),
            StructuredBodyKind::MultipartForm(p) => Self::MultipartForm(p.into()),
            StructuredBodyKind::GraphQl(p) => Self::GraphQl(p.into()),
            StructuredBodyKind::MessagePack(p) => Self::MessagePack(p.into()),
            StructuredBodyKind::Json { value } => Self::Json(JsonBodyPayloadDto {
                json_text: serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string()),
            }),
            StructuredBodyKind::PlainText { text } => Self::PlainText(PlainTextPayloadDto { text }),
            StructuredBodyKind::Binary {
                byte_size,
                preview_hex,
            } => Self::Binary(BinaryBodyPayloadDto {
                byte_size,
                preview_hex,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct StructuredBodyInspectionDto {
    pub content_type: Option<String>,
    pub raw_size: u64,
    pub captured_size: u64,
    pub truncated: bool,
    pub body: StructuredBodyKindDto,
}

impl From<StructuredBodyInspection> for StructuredBodyInspectionDto {
    fn from(i: StructuredBodyInspection) -> Self {
        Self {
            content_type: i.content_type,
            raw_size: i.raw_size,
            captured_size: i.captured_size,
            truncated: i.truncated,
            body: i.body.into(),
        }
    }
}
