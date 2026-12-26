pub mod ai_tap;
pub mod body;
pub mod breakpoint;
pub mod decoder;
pub mod interceptor;
pub mod pairing;
pub mod proto_tap;
pub mod rule_interceptor;
pub mod server;
pub mod throttle_io;
pub mod upstream_proxy;

pub use ai_tap::AiResponseTap;
pub use body::{BodySideTap, RecordingBody};
pub use breakpoint::{
    BREAKPOINT_PREFETCH_TIMEOUT, BreakpointBodyMode, BreakpointEdit, BreakpointPhase,
    BreakpointQueue, BreakpointResolution, GLOBAL_BREAKPOINT_POOL_KIB, MAX_BREAKPOINT_BODY_BYTES,
    MAX_PENDING_BREAKPOINTS, PendingBreakpointInfo, PrefixedBody,
    apply_body_edit_protocol_fixups, decode_edit_body, merge_headers_safe,
};
pub use decoder::{DecodedEvent, DetectionScore, ProtocolDecoder, ProtocolSummary, StreamDecodeSession};
pub use interceptor::{
    ConnectContext, DefaultTrafficInterceptor, FlowContext, ProxyBody, ProxyRequest, ProxyResponse,
    RuleVerdict, TrafficInterceptor, default_interceptor,
};
pub use pairing::{build_ios_mobileconfig, build_pairing_html, ca_sha256_fingerprint};
pub use proto_tap::{ChainedSideTap, ProtoBodyTap};
pub use rule_interceptor::RuleBasedTrafficInterceptor;
pub use server::{ProxyConfig, ProxyContext, ProxyExtensions, ProxyHandle, ProxyServer, REPLAY_NONCE_HEADER};
pub use throttle_io::{ThrottleDir, ThrottledBody, ThrottledIo, sleep_half_rtt};
pub use upstream_proxy::{
    UpstreamProxyConfig, UpstreamProxyScheme, connect_via_upstream_proxy,
};
