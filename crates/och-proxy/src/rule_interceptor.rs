use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{ALT_SVC, CONTENT_LENGTH, HOST, HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use och_core::{HeaderPair, InterceptDecision, OchError};
use och_rules::{RequestMatchInput, RuleEngine, SslDecision};

use crate::interceptor::{
    ConnectContext, FlowContext, ProxyBody, ProxyRequest, ProxyResponse, RuleVerdict,
    TrafficInterceptor,
};

const MAX_REWRITE_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Interceptor backed by lock-free [`RuleEngine`] (`ArcSwap<CompiledRuleSet>` + Adaptive Pinning).
pub struct RuleBasedTrafficInterceptor {
    rules: Arc<RuleEngine>,
    strip_alt_svc: Arc<AtomicBool>,
}

impl RuleBasedTrafficInterceptor {
    pub fn new(rules: Arc<RuleEngine>, strip_alt_svc: bool) -> Self {
        Self {
            rules,
            strip_alt_svc: Arc::new(AtomicBool::new(strip_alt_svc)),
        }
    }

    pub fn new_shared(rules: Arc<RuleEngine>, strip_alt_svc: Arc<AtomicBool>) -> Self {
        Self {
            rules,
            strip_alt_svc,
        }
    }

    pub fn strip_alt_svc_flag(&self) -> &Arc<AtomicBool> {
        &self.strip_alt_svc
    }

    pub fn rules(&self) -> &Arc<RuleEngine> {
        &self.rules
    }
}

#[async_trait]
impl TrafficInterceptor for RuleBasedTrafficInterceptor {
    async fn on_connect(&self, ctx: &ConnectContext) -> InterceptDecision {
        let sni = ctx.tls.as_ref().and_then(|t| t.sni.as_deref());
        let primary = sni.unwrap_or(&ctx.target_host);
        let d_primary = self.rules.decide_ssl_proxying(primary, ctx.target_port);
        if d_primary == SslDecision::BypassPinned {
            return InterceptDecision::TunnelPinned;
        }
        if sni.is_some() {
            let d_target = self
                .rules
                .decide_ssl_proxying(&ctx.target_host, ctx.target_port);
            if d_target == SslDecision::BypassPinned {
                return InterceptDecision::TunnelPinned;
            }
            if d_primary == SslDecision::Mitm || d_target == SslDecision::Mitm {
                return InterceptDecision::MitmInspect;
            }
            return InterceptDecision::Tunnel;
        }
        match d_primary {
            SslDecision::Mitm => InterceptDecision::MitmInspect,
            SslDecision::Bypass => InterceptDecision::Tunnel,
            SslDecision::BypassPinned => InterceptDecision::TunnelPinned,
        }
    }

    fn on_tls_handshake_failure(&self, host: &str, error: &str) -> bool {
        self.rules.pinning().record_handshake_failure(host, error)
    }

    fn on_tls_handshake_success(&self, host: &str) {
        self.rules.pinning().record_handshake_success(host);
    }

    async fn on_request(
        &self,
        ctx: &mut FlowContext,
        req: &mut ProxyRequest,
    ) -> Result<RuleVerdict, OchError> {
        let snap = self.rules.snapshot();
        if !snap.has_any_request_rules {
            return Ok(RuleVerdict::Continue);
        }

        let (mut path, mut query) = split_path_query(&ctx.meta.path);
        let mut host = ctx.meta.host.clone();
        let mut headers = extract_header_pairs(req.headers());
        let method = ctx.meta.method.clone();
        let scheme = ctx.meta.scheme.clone();
        let port = ctx.meta.port;

        let mut body_text: Option<String> = None;
        let mut collected_body = false;
        if snap.has_request_body_rewrites {
            let placeholder = http_body_util::Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed();
            let orig_body = std::mem::replace(req.body_mut(), placeholder);
            let collected = orig_body
                .collect()
                .await
                .map_err(|e| OchError::proxy(format!("request body read for rewrite failed: {e}")))?
                .to_bytes();
            if collected.len() <= MAX_REWRITE_BODY_BYTES {
                body_text = Some(String::from_utf8_lossy(&collected).into_owned());
                collected_body = true;
            } else {
                *req.body_mut() = full_body(collected);
            }
        }

        let orig_body_ref = body_text.clone();
        let rewritten = snap.apply_request_rewrites(
            &scheme,
            &method,
            &mut host,
            port,
            &mut path,
            &mut query,
            &mut headers,
            &mut body_text,
        );

        if rewritten {
            replace_header_map(req.headers_mut(), &headers);
            let pq = join_path_query(&path, &query);
            ctx.meta.host = host.clone();
            ctx.meta.path = pq.clone();
            let authority = format_authority(&host, &scheme, port);
            ctx.meta.url = format!("{scheme}://{authority}{pq}");
            if req.uri().scheme().is_some() {
                if let Ok(new_uri) = ctx.meta.url.parse::<Uri>() {
                    *req.uri_mut() = new_uri;
                }
            } else if let Ok(new_uri) = pq.parse::<Uri>() {
                *req.uri_mut() = new_uri;
            }
            if let Ok(hv) = HeaderValue::from_str(&authority)
                && !req.headers().contains_key(HOST)
            {
                req.headers_mut().insert(HOST, hv);
            }
        }

        if collected_body && let Some(text) = body_text.take() {
            let bytes = Bytes::from(text);
            if orig_body_ref.as_deref().map(str::len) != Some(bytes.len())
                && let Ok(hv) = HeaderValue::from_str(&bytes.len().to_string())
            {
                req.headers_mut().insert(CONTENT_LENGTH, hv);
            }
            *req.body_mut() = full_body(bytes);
        }

        let match_input = RequestMatchInput {
            scheme: &ctx.meta.scheme,
            method: &ctx.meta.method,
            host: &ctx.meta.host,
            port: ctx.meta.port,
            path: &path,
            query: &query,
            headers: &headers,
            body: orig_body_ref.as_deref(),
        };

        if let Some(local) = snap.evaluate_map_local(&match_input) {
            return Ok(RuleVerdict::SyntheticResponse {
                status: local.status,
                content_type: local.content_type,
                headers: local.headers,
                body: local.body,
            });
        }

        if let Some(remote) = snap.evaluate_map_remote(&match_input) {
            return Ok(RuleVerdict::MapRemote {
                scheme: remote.scheme,
                host: remote.host,
                port: remote.port,
                path_and_query: remote.path_and_query,
                preserve_host: remote.preserve_host,
                preserve_header_case: remote.preserve_header_case,
            });
        }

        Ok(RuleVerdict::Continue)
    }

    async fn on_response(
        &self,
        ctx: &mut FlowContext,
        res: &mut ProxyResponse,
    ) -> Result<RuleVerdict, OchError> {
        if self.strip_alt_svc.load(Ordering::Acquire) {
            res.headers_mut().remove(ALT_SVC);
        }
        let snap = self.rules.snapshot();
        if !snap.has_any_response_rules {
            return Ok(RuleVerdict::Continue);
        }

        let (path, query) = split_path_query(&ctx.meta.path);
        let mut status = res.status().as_u16();
        let mut headers = extract_header_pairs(res.headers());

        let mut body_text: Option<String> = None;
        let mut collected_body = false;
        if snap.has_response_body_rewrites {
            let placeholder = http_body_util::Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed();
            let orig_body = std::mem::replace(res.body_mut(), placeholder);
            let collected = orig_body
                .collect()
                .await
                .map_err(|e| OchError::proxy(format!("response body read for rewrite failed: {e}")))?
                .to_bytes();
            if collected.len() <= MAX_REWRITE_BODY_BYTES {
                body_text = Some(String::from_utf8_lossy(&collected).into_owned());
                collected_body = true;
            } else {
                *res.body_mut() = full_body(collected);
            }
        }

        let orig_len = body_text.as_ref().map(String::len);
        let rewritten = snap.apply_response_rewrites(
            &ctx.meta.scheme,
            &ctx.meta.method,
            &ctx.meta.host,
            ctx.meta.port,
            &path,
            &query,
            &mut status,
            &mut headers,
            &mut body_text,
        );

        if rewritten {
            if let Ok(st) = StatusCode::from_u16(status) {
                *res.status_mut() = st;
            }
            replace_header_map(res.headers_mut(), &headers);
        }

        if collected_body && let Some(text) = body_text.take() {
            let bytes = Bytes::from(text);
            if orig_len != Some(bytes.len())
                && let Ok(hv) = HeaderValue::from_str(&bytes.len().to_string())
            {
                res.headers_mut().insert(CONTENT_LENGTH, hv);
            }
            *res.body_mut() = full_body(bytes);
        }

        Ok(RuleVerdict::Continue)
    }
}

fn split_path_query(pq: &str) -> (String, String) {
    match pq.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (pq.to_string(), String::new()),
    }
}

fn join_path_query(path: &str, query: &str) -> String {
    if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    }
}

fn format_authority(host: &str, scheme: &str, port: u16) -> String {
    let default_port = if scheme.eq_ignore_ascii_case("https") {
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

fn extract_header_pairs(headers: &HeaderMap) -> Vec<HeaderPair> {
    headers
        .iter()
        .map(|(k, v)| HeaderPair::new(k.as_str(), v.to_str().unwrap_or("")))
        .collect()
}

fn replace_header_map(target: &mut HeaderMap, pairs: &[HeaderPair]) {
    target.clear();
    for pair in pairs {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(pair.name.as_bytes()),
            HeaderValue::from_str(&pair.value),
        ) {
            target.append(name, val);
        }
    }
}

fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed()
}
