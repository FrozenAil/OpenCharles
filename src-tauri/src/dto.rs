use std::path::PathBuf;

use och_ai::{
    AiProviderKind, AiTraceFilter, AiTraceRecord, DivergenceKind, NormalizedMessage,
    NormalizedPrompt, PromptDiffReport, ReassembledToolCall, ToolSpecSummary,
};
use och_core::{
    BlobHandle, FlowDetail, FlowState, FlowSummary, HeaderPair, ProcessInfo, SortField, SortOrder,
    TimingMetrics, TlsMetadata, ViewportQuery,
};
use och_host::{
    CaTrustInfo, ComposeDraft, ComposeHeader, McpClientSnippets, ProxyCaptureMode, RepeatSummary,
    SessionExportFormat, SessionExportReport, SessionExportScope, SessionImportReport,
    SystemProxyStatus,
};
use och_rules::{
    CharlesImportReport, HeaderCondition, LocationPattern, MapLocalRule, MapRemoteRule,
    PinnedHostInfo, RewriteAction, RewriteActionKind, RewritePhase, RewriteRule, RuleMatcher,
    RuleSetConfig, RuleTestResult, RuleToolKind, SslDecision, SslProxyingConfig, TextMatch,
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

impl From<FlowStateDto> for FlowState {
    fn from(s: FlowStateDto) -> Self {
        match s {
            FlowStateDto::Pending => Self::Pending,
            FlowStateDto::Streaming => Self::Streaming,
            FlowStateDto::Completed => Self::Completed,
            FlowStateDto::Tunneled => Self::Tunneled,
            FlowStateDto::Blocked => Self::Blocked,
            FlowStateDto::Failed => Self::Failed,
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
            state: q.state.map(Into::into),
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
    pub system_proxy_enabled: bool,
    pub system_proxy_mode: String,
    pub watchdog_active: bool,
    pub ssl_proxying_enabled: bool,
    pub mitm_host_count: u32,
    pub active_rules_count: u32,
    pub map_local_active_count: u32,
    pub map_remote_active_count: u32,
    pub rewrite_active_count: u32,
    pub ca_trusted: bool,
    pub mcp_enabled: bool,
    pub mcp_addr: Option<String>,
    pub l1_count: u64,
    pub rss_bytes: u64,
    pub daemon_mode: String,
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
    pub error: Option<String>,
}

impl From<FlowSummary> for FlowSummaryDto {
    fn from(s: FlowSummary) -> Self {
        Self {
            id: s.id.as_u64(),
            state: s.state.into(),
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
        Self {
            summary: detail.summary.into(),
            url: detail.url,
            http_version: detail.http_version,
            request_headers: detail.request_headers.into_iter().map(Into::into).collect(),
            response_headers: detail.response_headers.into_iter().map(Into::into).collect(),
            request_body: detail.request_body.map(Into::into),
            response_body: detail.response_body.map(Into::into),
            request_preview: detail.request_preview,
            response_preview: detail.response_preview,
            timing: detail.timing.into(),
            tls: detail.tls.map(Into::into),
            process: detail.process.map(Into::into),
            ai_provider,
            rule_badge,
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
}

impl From<RuleToolKindDto> for RuleToolKind {
    fn from(t: RuleToolKindDto) -> Self {
        match t {
            RuleToolKindDto::MapLocal => Self::MapLocal,
            RuleToolKindDto::MapRemote => Self::MapRemote,
            RuleToolKindDto::Rewrite => Self::Rewrite,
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
