use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{ALT_SVC, CONTENT_LENGTH, HOST, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use och_core::{FlowLifecycleEvent, HeaderPair, InterceptDecision, OchError, ROW_FLAG_HAS_RULE_HIT};
use och_rules::{CompiledThrottleHandle, RequestMatchInput, RuleEngine, SslDecision};
use och_script::{ScriptOutcome, ScriptPool, ScriptRequestInput, ScriptResponseInput};
use och_storage::StorageSink;

use crate::breakpoint::{
    BreakpointPhase, BreakpointQueue, BreakpointResolution, apply_body_edit_protocol_fixups,
    decode_edit_body, merge_headers_safe,
};
use crate::interceptor::{
    ConnectContext, FlowContext, ProxyBody, ProxyRequest, ProxyResponse, RuleVerdict,
    TrafficInterceptor,
};

const MAX_REWRITE_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_SCRIPT_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Interceptor backed by lock-free [`RuleEngine`] (`ArcSwap<CompiledRuleSet>` + Adaptive Pinning),
/// optional QuickJS [`ScriptPool`], and optional timeout-guarded [`BreakpointQueue`].
pub struct RuleBasedTrafficInterceptor {
    rules: Arc<RuleEngine>,
    strip_alt_svc: Arc<AtomicBool>,
    scripts: Option<Arc<ScriptPool>>,
    breakpoints: Option<Arc<BreakpointQueue>>,
    storage: Option<Arc<dyn StorageSink>>,
}

impl RuleBasedTrafficInterceptor {
    pub fn new(rules: Arc<RuleEngine>, strip_alt_svc: bool) -> Self {
        Self {
            rules,
            strip_alt_svc: Arc::new(AtomicBool::new(strip_alt_svc)),
            scripts: None,
            breakpoints: None,
            storage: None,
        }
    }

    pub fn new_shared(rules: Arc<RuleEngine>, strip_alt_svc: Arc<AtomicBool>) -> Self {
        Self {
            rules,
            strip_alt_svc,
            scripts: None,
            breakpoints: None,
            storage: None,
        }
    }

    pub fn with_scripts(mut self, scripts: Arc<ScriptPool>) -> Self {
        self.scripts = Some(scripts);
        self
    }

    pub fn with_breakpoints(mut self, breakpoints: Arc<BreakpointQueue>) -> Self {
        self.breakpoints = Some(breakpoints);
        self
    }

    pub fn with_storage(mut self, storage: Arc<dyn StorageSink>) -> Self {
        self.storage = Some(storage);
        self
    }

    fn emit_rule_hit(
        &self,
        ctx: &FlowContext,
        badge: &'static str,
        include_request_meta: bool,
        headers: Option<&[HeaderPair]>,
    ) {
        let Some(ref storage) = self.storage else {
            return;
        };
        let _ = storage.record_flow_event_fast(FlowLifecycleEvent::MetadataAnnotated {
            id: ctx.meta.id,
            add_flags: ROW_FLAG_HAS_RULE_HIT,
            ai_model: None,
            rule_badge: Some(badge.to_string()),
            method: include_request_meta.then(|| ctx.meta.method.clone()),
            scheme: include_request_meta.then(|| ctx.meta.scheme.clone()),
            host: include_request_meta.then(|| ctx.meta.host.clone()),
            port: include_request_meta.then_some(ctx.meta.port),
            path: include_request_meta.then(|| ctx.meta.path.clone()),
            url: include_request_meta.then(|| ctx.meta.url.clone()),
            request_headers: headers.map(ToOwned::to_owned),
        });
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

    fn resolve_throttle(&self, host: &str, port: u16) -> Option<Arc<CompiledThrottleHandle>> {
        self.rules.snapshot().resolve_throttle(host, port)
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
        let mut scheme = ctx.meta.scheme.clone();
        let mut port = ctx.meta.port;
        let mut method = ctx.meta.method.clone();
        let mut headers = extract_header_pairs(req.headers());

        let mut body_text: Option<String> = None;
        let mut collected_body = false;
        if snap.has_request_body_rewrites {
            let orig_body = take_body(req.body_mut());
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
        // Stage 1: Declarative Rewrite (Request)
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
            apply_request_metadata(req, ctx, &method, &scheme, &host, port, &path, &query, &headers);
            self.emit_rule_hit(ctx, "Rewrite", true, Some(&headers));
        }
        if collected_body && let Some(text) = body_text.as_deref() {
            let bytes = Bytes::copy_from_slice(text.as_bytes());
            if orig_body_ref.as_deref().map(str::len) != Some(bytes.len())
                && let Ok(hv) = HeaderValue::from_str(&bytes.len().to_string())
            {
                req.headers_mut().insert(CONTENT_LENGTH, hv);
            }
            *req.body_mut() = full_body(bytes);
        }

        // Stage 2: QuickJS Script (onRequest)
        if snap.has_request_scripts
            && let Some(ref script_pool) = self.scripts
        {
            let pre_input = RequestMatchInput {
                scheme: &scheme,
                method: &method,
                host: &host,
                port,
                path: &path,
                query: &query,
                headers: &headers,
                body: body_text.as_deref(),
            };
            let matched_scripts = snap.matching_request_scripts(&pre_input);
            if !matched_scripts.is_empty() {
                let want_body = matched_scripts.iter().any(|s| s.include_body);
                if want_body && body_text.is_none() {
                    let orig_body = take_body(req.body_mut());
                    let collected = orig_body
                        .collect()
                        .await
                        .map_err(|e| OchError::proxy(format!("request body read for script failed: {e}")))?
                        .to_bytes();
                    if collected.len() <= MAX_SCRIPT_BODY_BYTES {
                        body_text = Some(String::from_utf8_lossy(&collected).into_owned());
                        collected_body = true;
                    } else {
                        *req.body_mut() = full_body(collected);
                    }
                }
                let prev_body_len = body_text.as_deref().map(str::len);
                let out = script_pool
                    .execute_request(
                        matched_scripts,
                        snap.revision,
                        ScriptRequestInput {
                            flow_id: ctx.meta.id.as_u64(),
                            method: method.clone(),
                            scheme: scheme.clone(),
                            host: host.clone(),
                            port,
                            path: path.clone(),
                            query: query.clone(),
                            headers: headers.clone(),
                            body_text: body_text.clone(),
                        },
                    )
                    .await?;
                match out {
                    ScriptOutcome::Abort => {
                        self.emit_rule_hit(ctx, "Script", false, None);
                        return Ok(RuleVerdict::Abort);
                    }
                    ScriptOutcome::Respond {
                        status,
                        headers: res_hdrs,
                        body,
                    } => {
                        self.emit_rule_hit(ctx, "Script", false, None);
                        let ct = res_hdrs
                            .iter()
                            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                            .map(|h| h.value.clone())
                            .unwrap_or_else(|| "text/plain; charset=utf-8".to_string());
                        return Ok(RuleVerdict::SyntheticResponse {
                            status,
                            content_type: ct,
                            headers: res_hdrs,
                            body: Bytes::from(body),
                        });
                    }
                    ScriptOutcome::Continue(mutated) => {
                        method = mutated.method;
                        scheme = mutated.scheme;
                        host = mutated.host;
                        port = mutated.port;
                        path = mutated.path;
                        query = mutated.query;
                        headers = mutated.headers;
                        apply_request_metadata(
                            req, ctx, &method, &scheme, &host, port, &path, &query, &headers,
                        );
                        if let Some(new_text) = mutated.body_text
                            && (collected_body || prev_body_len != Some(new_text.len()))
                        {
                            let bytes = Bytes::from(new_text.clone());
                            apply_body_edit_protocol_fixups(&mut headers, bytes.len(), false);
                            replace_header_map(req.headers_mut(), &headers);
                            *req.body_mut() = full_body(bytes);
                            body_text = Some(new_text);
                        }
                        self.emit_rule_hit(ctx, "Script", true, Some(&headers));
                    }
                }
            }
        }

        // Stage 3: Interactive Timeout-Guarded Breakpoint (Request)
        if snap.has_request_breakpoints
            && let Some(ref bp_queue) = self.breakpoints
        {
            let bp_input = RequestMatchInput {
                scheme: &scheme,
                method: &method,
                host: &host,
                port,
                path: &path,
                query: &query,
                headers: &headers,
                body: body_text.as_deref(),
            };
            if let Some(matched) = snap.match_request_breakpoint(&bp_input) {
                self.emit_rule_hit(ctx, "Breakpoint", false, None);
                let orig_scheme = scheme.clone();
                let orig_host = host.clone();
                let orig_port = port;

                let orig_body = take_body(req.body_mut());
                let prepared = bp_queue.prepare_body(orig_body, req.headers(), None).await;
                let resolution = bp_queue
                    .pause(
                        ctx.meta.id,
                        &matched,
                        BreakpointPhase::Request,
                        prepared.mode,
                        method.clone(),
                        scheme.clone(),
                        host.clone(),
                        port,
                        path.clone(),
                        query.clone(),
                        None,
                        headers.clone(),
                        prepared.body_bytes.as_ref(),
                        prepared.pool_permit,
                    )
                    .await;
                *req.body_mut() = prepared.passthrough_body;

                match resolution {
                    BreakpointResolution::Abort => return Ok(RuleVerdict::Abort),
                    BreakpointResolution::Execute(edit) => {
                        if let Some(m) = edit.method.clone()
                            && !m.trim().is_empty()
                        {
                            method = m.trim().to_ascii_uppercase();
                        }
                        if let Some(s) = edit.scheme.clone()
                            && !s.trim().is_empty()
                        {
                            scheme = s.trim().to_ascii_lowercase();
                        }
                        if let Some(h) = edit.host.clone()
                            && !h.trim().is_empty()
                        {
                            host = h.trim().to_string();
                        }
                        if let Some(p) = edit.port {
                            port = p;
                        }
                        if let Some(p) = edit.path.clone() {
                            path = if p.starts_with('/') { p } else { format!("/{p}") };
                        }
                        if let Some(q) = edit.query.clone() {
                            query = q.trim_start_matches('?').to_string();
                        }
                        merge_headers_safe(&mut headers, &edit);
                        if let Some((new_bytes, _is_utf8)) = decode_edit_body(&edit) {
                            apply_body_edit_protocol_fixups(&mut headers, new_bytes.len(), false);
                            body_text = Some(String::from_utf8_lossy(&new_bytes).into_owned());
                            *req.body_mut() = full_body(new_bytes);
                        }
                        apply_request_metadata(
                            req, ctx, &method, &scheme, &host, port, &path, &query, &headers,
                        );
                        self.emit_rule_hit(ctx, "Breakpoint", true, Some(&headers));

                        if scheme != orig_scheme || host != orig_host || port != orig_port {
                            let pq = join_path_query(&path, &query);
                            return Ok(RuleVerdict::MapRemote {
                                scheme,
                                host,
                                port,
                                path_and_query: pq,
                                preserve_host: false,
                                preserve_header_case: true,
                            });
                        }
                    }
                }
            }
        }

        // Stage 4: Map Local / Map Remote
        let match_input = RequestMatchInput {
            scheme: &ctx.meta.scheme,
            method: &ctx.meta.method,
            host: &ctx.meta.host,
            port: ctx.meta.port,
            path: &path,
            query: &query,
            headers: &headers,
            body: body_text.as_deref().or(orig_body_ref.as_deref()),
        };

        if let Some(local) = snap.evaluate_map_local(&match_input) {
            self.emit_rule_hit(ctx, "Map Local", false, None);
            return Ok(RuleVerdict::SyntheticResponse {
                status: local.status,
                content_type: local.content_type,
                headers: local.headers,
                body: local.body,
            });
        }

        if let Some(remote) = snap.evaluate_map_remote(&match_input) {
            self.emit_rule_hit(ctx, "Map Remote", false, None);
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
            let orig_body = take_body(res.body_mut());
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
        // Stage 1: Rewrite (Response)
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
            self.emit_rule_hit(ctx, "Rewrite", false, None);
        }
        if collected_body && let Some(text) = body_text.as_deref() {
            let bytes = Bytes::copy_from_slice(text.as_bytes());
            if orig_len != Some(bytes.len())
                && let Ok(hv) = HeaderValue::from_str(&bytes.len().to_string())
            {
                res.headers_mut().insert(CONTENT_LENGTH, hv);
            }
            *res.body_mut() = full_body(bytes);
        }

        // Stage 2: QuickJS Script (onResponse)
        if snap.has_response_scripts
            && let Some(ref script_pool) = self.scripts
        {
            let pre_input = RequestMatchInput {
                scheme: &ctx.meta.scheme,
                method: &ctx.meta.method,
                host: &ctx.meta.host,
                port: ctx.meta.port,
                path: &path,
                query: &query,
                headers: &headers,
                body: body_text.as_deref(),
            };
            let matched_scripts = snap.matching_response_scripts(&pre_input);
            if !matched_scripts.is_empty() {
                let want_body = matched_scripts.iter().any(|s| s.include_body);
                if want_body && body_text.is_none() {
                    let orig_body = take_body(res.body_mut());
                    let collected = orig_body
                        .collect()
                        .await
                        .map_err(|e| OchError::proxy(format!("response body read for script failed: {e}")))?
                        .to_bytes();
                    if collected.len() <= MAX_SCRIPT_BODY_BYTES {
                        body_text = Some(String::from_utf8_lossy(&collected).into_owned());
                        collected_body = true;
                    } else {
                        *res.body_mut() = full_body(collected);
                    }
                }
                let prev_len = body_text.as_deref().map(str::len);
                let out = script_pool
                    .execute_response(
                        matched_scripts,
                        snap.revision,
                        ScriptResponseInput {
                            flow_id: ctx.meta.id.as_u64(),
                            method: ctx.meta.method.clone(),
                            scheme: ctx.meta.scheme.clone(),
                            host: ctx.meta.host.clone(),
                            port: ctx.meta.port,
                            path: path.clone(),
                            query: query.clone(),
                            status,
                            headers: headers.clone(),
                            body_text: body_text.clone(),
                        },
                    )
                    .await?;
                match out {
                    ScriptOutcome::Abort => {
                        self.emit_rule_hit(ctx, "Script", false, None);
                        return Ok(RuleVerdict::Abort);
                    }
                    ScriptOutcome::Respond {
                        status: new_st,
                        headers: new_hdrs,
                        body,
                    } => {
                        self.emit_rule_hit(ctx, "Script", false, None);
                        let bytes = Bytes::from(body);
                        let mut hdrs = new_hdrs;
                        apply_body_edit_protocol_fixups(&mut hdrs, bytes.len(), true);
                        if let Ok(sc) = StatusCode::from_u16(new_st) {
                            *res.status_mut() = sc;
                        }
                        replace_header_map(res.headers_mut(), &hdrs);
                        *res.body_mut() = full_body(bytes);
                        return Ok(RuleVerdict::Continue);
                    }
                    ScriptOutcome::Continue(mutated) => {
                        status = mutated.status;
                        headers = mutated.headers;
                        if let Ok(sc) = StatusCode::from_u16(status) {
                            *res.status_mut() = sc;
                        }
                        if let Some(new_text) = mutated.body_text
                            && (collected_body || prev_len != Some(new_text.len()))
                        {
                            let bytes = Bytes::from(new_text.clone());
                            apply_body_edit_protocol_fixups(&mut headers, bytes.len(), true);
                            *res.body_mut() = full_body(bytes);
                            body_text = Some(new_text);
                        }
                        replace_header_map(res.headers_mut(), &headers);
                        self.emit_rule_hit(ctx, "Script", false, None);
                    }
                }
            }
        }

        // Stage 3: Interactive Timeout-Guarded Breakpoint (Response)
        if snap.has_response_breakpoints
            && let Some(ref bp_queue) = self.breakpoints
        {
            let bp_input = RequestMatchInput {
                scheme: &ctx.meta.scheme,
                method: &ctx.meta.method,
                host: &ctx.meta.host,
                port: ctx.meta.port,
                path: &path,
                query: &query,
                headers: &headers,
                body: body_text.as_deref(),
            };
            if let Some(matched) = snap.match_response_breakpoint(&bp_input) {
                self.emit_rule_hit(ctx, "Breakpoint", false, None);
                let orig_body = take_body(res.body_mut());
                let prepared = bp_queue
                    .prepare_body(orig_body, res.headers(), Some(status))
                    .await;
                let resolution = bp_queue
                    .pause(
                        ctx.meta.id,
                        &matched,
                        BreakpointPhase::Response,
                        prepared.mode,
                        ctx.meta.method.clone(),
                        ctx.meta.scheme.clone(),
                        ctx.meta.host.clone(),
                        ctx.meta.port,
                        path,
                        query,
                        Some(status),
                        headers.clone(),
                        prepared.body_bytes.as_ref(),
                        prepared.pool_permit,
                    )
                    .await;
                *res.body_mut() = prepared.passthrough_body;

                match resolution {
                    BreakpointResolution::Abort => return Ok(RuleVerdict::Abort),
                    BreakpointResolution::Execute(edit) => {
                        if let Some(new_st) = edit.status
                            && let Ok(sc) = StatusCode::from_u16(new_st)
                        {
                            *res.status_mut() = sc;
                        }
                        merge_headers_safe(&mut headers, &edit);
                        if let Some((new_bytes, is_utf8)) = decode_edit_body(&edit) {
                            apply_body_edit_protocol_fixups(
                                &mut headers,
                                new_bytes.len(),
                                is_utf8,
                            );
                            *res.body_mut() = full_body(new_bytes);
                        }
                        replace_header_map(res.headers_mut(), &headers);
                    }
                }
            }
        }

        Ok(RuleVerdict::Continue)
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_request_metadata(
    req: &mut ProxyRequest,
    ctx: &mut FlowContext,
    method: &str,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    query: &str,
    headers: &[HeaderPair],
) {
    if let Ok(m) = Method::from_bytes(method.as_bytes()) {
        *req.method_mut() = m;
    }
    replace_header_map(req.headers_mut(), headers);
    let pq = join_path_query(path, query);
    ctx.meta.method = method.to_string();
    ctx.meta.scheme = scheme.to_string();
    ctx.meta.host = host.to_string();
    ctx.meta.port = port;
    ctx.meta.path = pq.clone();
    let authority = format_authority(host, scheme, port);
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

fn take_body(slot: &mut ProxyBody) -> ProxyBody {
    let placeholder = http_body_util::Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed();
    std::mem::replace(slot, placeholder)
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
