use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use globset::{Glob, GlobSet, GlobSetBuilder};
use http::header::ALT_SVC;
use http::{Request, Response};
use http_body_util::combinators::BoxBody;
use och_core::{FlowId, FlowMeta, HeaderPair, InterceptDecision, OchError, TlsMetadata};

use crate::body::BodySideTap;

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;
pub type ProxyRequest = Request<ProxyBody>;
pub type ProxyResponse = Response<ProxyBody>;

/// Connection-level context passed into [`TrafficInterceptor::on_connect`].
#[derive(Debug, Clone)]
pub struct ConnectContext {
    pub flow_id: FlowId,
    pub target_host: String,
    pub target_port: u16,
    pub client_addr: SocketAddr,
    pub tls: Option<TlsMetadata>,
}

/// Flow-level context passed into request and response interceptor hooks.
#[derive(Debug, Clone)]
pub struct FlowContext {
    pub meta: FlowMeta,
}

/// Result returned from request/response interceptor hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleVerdict {
    Continue,
    RespondImmediate {
        status: u16,
        reason: String,
    },
    SyntheticResponse {
        status: u16,
        content_type: String,
        headers: Vec<och_core::HeaderPair>,
        body: Bytes,
    },
    MapRemote {
        scheme: String,
        host: String,
        port: u16,
        path_and_query: String,
        preserve_host: bool,
        preserve_header_case: bool,
    },
    CloseConnection,
    Abort,
}

/// Interceptor abstraction boundary for SSL Proxying routing, Map/Rewrite, Adaptive Pinning, etc.
#[async_trait]
pub trait TrafficInterceptor: Send + Sync {
    async fn on_connect(&self, ctx: &ConnectContext) -> InterceptDecision;

    fn on_tls_handshake_failure(&self, _host: &str, _error: &str) -> bool {
        false
    }

    fn on_tls_handshake_success(&self, _host: &str) {}

    /// Wait-free throttle handle lookup for `host:port` (returns `None` when disabled/unmatched).
    fn resolve_throttle(
        &self,
        _host: &str,
        _port: u16,
    ) -> Option<Arc<och_rules::CompiledThrottleHandle>> {
        None
    }

    /// Wait-free DNS spoofing override returning the target dial IP/hostname (if any).
    fn resolve_dns_spoof(&self, _host: &str) -> Option<String> {
        None
    }

    /// Resolves an optional mTLS client certificate identity matching `host:port`.
    fn resolve_client_cert(
        &self,
        _host: &str,
        _port: u16,
    ) -> Option<Arc<och_tls::ClientCertIdentity>> {
        None
    }

    /// Returns an optional non-blocking background Mirror tap for a proxied response.
    fn resolve_mirror_tap(
        &self,
        _ctx: &FlowContext,
        _req_headers: &[HeaderPair],
        _res_headers: &[HeaderPair],
    ) -> Option<Box<dyn BodySideTap>> {
        None
    }

    /// Mirrors an already-buffered synthetic response body if Mirror matches.
    fn maybe_mirror_bytes(
        &self,
        _ctx: &FlowContext,
        _req_headers: &[HeaderPair],
        _res_headers: &[HeaderPair],
        _body: &Bytes,
    ) {
    }

    async fn on_request(
        &self,
        _ctx: &mut FlowContext,
        _req: &mut ProxyRequest,
    ) -> Result<RuleVerdict, OchError> {
        Ok(RuleVerdict::Continue)
    }

    async fn on_response(
        &self,
        _ctx: &mut FlowContext,
        _res: &mut ProxyResponse,
    ) -> Result<RuleVerdict, OchError> {
        Ok(RuleVerdict::Continue)
    }
}

/// Default interceptor backed by glob host matching for SSL Proxying and optional `Alt-Svc` stripping.
pub struct DefaultTrafficInterceptor {
    mitm_hosts: GlobSet,
    strip_alt_svc: bool,
}

impl DefaultTrafficInterceptor {
    pub fn new(mitm_patterns: &[String], strip_alt_svc: bool) -> Result<Self, OchError> {
        let mut builder = GlobSetBuilder::new();
        for pat in mitm_patterns {
            let trimmed = pat.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            let glob = Glob::new(&trimmed)
                .map_err(|e| OchError::config(format!("invalid MITM host pattern '{pat}': {e}")))?;
            builder.add(glob);
        }
        let mitm_hosts = builder
            .build()
            .map_err(|e| OchError::config(format!("failed to compile MITM host globset: {e}")))?;
        Ok(Self {
            mitm_hosts,
            strip_alt_svc,
        })
    }

    pub fn strip_alt_svc(&self) -> bool {
        self.strip_alt_svc
    }

    pub fn should_mitm(&self, host: &str) -> bool {
        let normalized = host
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host.trim())
            .trim_end_matches('.')
            .to_ascii_lowercase();
        self.mitm_hosts.is_match(&normalized)
    }
}

#[async_trait]
impl TrafficInterceptor for DefaultTrafficInterceptor {
    async fn on_connect(&self, ctx: &ConnectContext) -> InterceptDecision {
        let effective_host = ctx
            .tls
            .as_ref()
            .and_then(|t| t.sni.as_deref())
            .unwrap_or(&ctx.target_host);
        if self.should_mitm(effective_host) || self.should_mitm(&ctx.target_host) {
            InterceptDecision::MitmInspect
        } else {
            InterceptDecision::Tunnel
        }
    }

    async fn on_response(
        &self,
        _ctx: &mut FlowContext,
        res: &mut ProxyResponse,
    ) -> Result<RuleVerdict, OchError> {
        if self.strip_alt_svc {
            res.headers_mut().remove(ALT_SVC);
        }
        Ok(RuleVerdict::Continue)
    }
}

/// Convenience helper for wrapping an interceptor in `Arc`.
pub fn default_interceptor(
    mitm_patterns: &[String],
    strip_alt_svc: bool,
) -> Result<Arc<dyn TrafficInterceptor>, OchError> {
    Ok(Arc::new(DefaultTrafficInterceptor::new(
        mitm_patterns,
        strip_alt_svc,
    )?))
}
