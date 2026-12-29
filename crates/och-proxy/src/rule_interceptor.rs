use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{ALT_SVC, CONTENT_LENGTH, HOST, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use och_core::{FlowLifecycleEvent, HeaderPair, InterceptDecision, OchError, ROW_FLAG_HAS_RULE_HIT};
use och_rules::{
    AccessControlDecision, BlockAction, CompiledRuleSet, CompiledThrottleHandle, RequestMatchInput,
    RuleEngine, SslDecision,
};
use och_script::{ScriptOutcome, ScriptPool, ScriptRequestInput, ScriptResponseInput};
use och_storage::StorageSink;
use och_tls::ClientCertIdentity;
use parking_lot::RwLock;

use crate::body::BodySideTap;
use crate::breakpoint::{
    BreakpointPhase, BreakpointQueue, BreakpointResolution, apply_body_edit_protocol_fixups,
    decode_edit_body, merge_headers_safe,
};
use crate::interceptor::{
    ConnectContext, FlowContext, ProxyBody, ProxyRequest, ProxyResponse, RuleVerdict,
    TrafficInterceptor,
};
use crate::mirror::{MirrorResponseTap, spawn_mirror_bytes};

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
    client_cert_cache: RwLock<HashMap<(u64, String), Arc<ClientCertIdentity>>>,
}

impl RuleBasedTrafficInterceptor {
    pub fn new(rules: Arc<RuleEngine>, strip_alt_svc: bool) -> Self {
        Self {
            rules,
            strip_alt_svc: Arc::new(AtomicBool::new(strip_alt_svc)),
            scripts: None,
            breakpoints: None,
            storage: None,
            client_cert_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn new_shared(rules: Arc<RuleEngine>, strip_alt_svc: Arc<AtomicBool>) -> Self {
        Self {
            rules,
            strip_alt_svc,
            scripts: None,
            breakpoints: None,
            storage: None,
            client_cert_cache: RwLock::new(HashMap::new()),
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
        let mut decision = if d_primary == SslDecision::BypassPinned {
            InterceptDecision::TunnelPinned
        } else if sni.is_some() {
            let d_target = self
                .rules
                .decide_ssl_proxying(&ctx.target_host, ctx.target_port);
            if d_target == SslDecision::BypassPinned {
                InterceptDecision::TunnelPinned
            } else if d_primary == SslDecision::Mitm || d_target == SslDecision::Mitm {
                InterceptDecision::MitmInspect
            } else {
                InterceptDecision::Tunnel
            }
        } else {
            match d_primary {
                SslDecision::Mitm => InterceptDecision::MitmInspect,
                SslDecision::Bypass => InterceptDecision::Tunnel,
                SslDecision::BypassPinned => InterceptDecision::TunnelPinned,
            }
        };

        let snap = self.rules.snapshot();
        if snap.has_access_control {
            let will_mitm = matches!(decision, InterceptDecision::MitmInspect);
            let ac = snap.evaluate_connect_access_control(primary, ctx.target_port, will_mitm);
            let ac = match ac {
                AccessControlDecision::Allow if sni.is_some() && primary != ctx.target_host => {
                    snap.evaluate_connect_access_control(&ctx.target_host, ctx.target_port, will_mitm)
                }
                other => other,
            };
            match ac {
                AccessControlDecision::Allow => {}
                AccessControlDecision::BlockedByBlockList { action, .. }
                | AccessControlDecision::BlockedByAllowList { action } => {
                    decision = match action {
                        BlockAction::RejectStatus {
                            status_code,
                            message,
                        } => InterceptDecision::Block {
                            status: status_code,
                            reason: message,
                        },
                        BlockAction::CloseConnection => InterceptDecision::Block {
                            status: 0,
                            reason: "connection closed by access control rule".to_string(),
                        },
                    };
                }
            }
        }
        decision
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

    fn resolve_dns_spoof(&self, host: &str) -> Option<String> {
        self.rules.snapshot().resolve_dns_spoof(host)
    }

    fn resolve_client_cert(&self, host: &str, port: u16) -> Option<Arc<ClientCertIdentity>> {
        let snap = self.rules.snapshot();
        if !snap.has_client_certs {
            return None;
        }
        let rule = snap.resolve_client_cert_rule(host, port)?;
        let cache_key = (snap.revision, rule.id.clone());
        if let Some(cached) = self.client_cert_cache.read().get(&cache_key) {
            return Some(Arc::clone(cached));
        }
        let loaded = match (&rule.cert_pem, &rule.key_pem, &rule.cert_path, &rule.key_path) {
            (Some(cert_pem), Some(key_pem), _, _) => {
                ClientCertIdentity::from_pem(cert_pem.as_bytes(), key_pem.as_bytes())
            }
            (Some(cert_pem), None, _, _) => ClientCertIdentity::from_combined_pem(cert_pem.as_bytes()),
            (_, _, Some(cert_path), key_path) => {
                ClientCertIdentity::from_paths(cert_path, key_path.as_deref())
            }
            _ => return None,
        };
        match loaded {
            Ok(identity) => {
                let arc = Arc::new(identity);
                let mut guard = self.client_cert_cache.write();
                if guard.len() > 128 {
                    guard.clear();
                }
                guard.insert(cache_key, Arc::clone(&arc));
                Some(arc)
            }
            Err(err) => {
                tracing::warn!(rule_id = %rule.id, host = %host, error = %err, "failed to load mTLS client certificate");
                None
            }
        }
    }

    fn resolve_mirror_tap(
        &self,
        ctx: &FlowContext,
        req_headers: &[HeaderPair],
        res_headers: &[HeaderPair],
    ) -> Option<Box<dyn BodySideTap>> {
        let snap = self.rules.snapshot();
        if !snap.has_mirror {
            return None;
        }
        let (path, query) = split_path_query(&ctx.meta.path);
        let input = RequestMatchInput {
            scheme: &ctx.meta.scheme,
            method: &ctx.meta.method,
            host: &ctx.meta.host,
            port: ctx.meta.port,
            path: &path,
            query: &query,
            headers: req_headers,
            body: None,
        };
        let (out_dir, max_bytes) = snap.resolve_mirror_target(&input)?;
        MirrorResponseTap::maybe_create(
            &out_dir,
            max_bytes,
            ctx.meta.id,
            &ctx.meta.host,
            &ctx.meta.path,
            res_headers,
        )
    }

    fn maybe_mirror_bytes(
        &self,
        ctx: &FlowContext,
        req_headers: &[HeaderPair],
        _res_headers: &[HeaderPair],
        body: &Bytes,
    ) {
        let snap = self.rules.snapshot();
        if !snap.has_mirror {
            return;
        }
        let (path, query) = split_path_query(&ctx.meta.path);
        let input = RequestMatchInput {
            scheme: &ctx.meta.scheme,
            method: &ctx.meta.method,
            host: &ctx.meta.host,
            port: ctx.meta.port,
            path: &path,
            query: &query,
            headers: req_headers,
            body: None,
        };
        if let Some((out_dir, max_bytes)) = snap.resolve_mirror_target(&input) {
            spawn_mirror_bytes(
                &out_dir,
                max_bytes,
                ctx.meta.id,
                &ctx.meta.host,
                &ctx.meta.path,
                body.clone(),
            );
        }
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

        // Stage 0a: Block List & Allow List (strict priority: Block > Allow > Normal Pipeline)
        if snap.has_access_control {
            let ac_input = RequestMatchInput {
                scheme: &scheme,
                method: &method,
                host: &host,
                port,
                path: &path,
                query: &query,
                headers: &headers,
                body: None,
            };
            match snap.evaluate_access_control(&ac_input) {
                AccessControlDecision::Allow => {}
                AccessControlDecision::BlockedByBlockList { action, .. } => {
                    self.emit_rule_hit(ctx, "Block List", false, None);
                    return Ok(match action {
                        BlockAction::RejectStatus {
                            status_code,
                            message,
                        } => RuleVerdict::RespondImmediate {
                            status: status_code,
                            reason: message,
                        },
                        BlockAction::CloseConnection => RuleVerdict::CloseConnection,
                    });
                }
                AccessControlDecision::BlockedByAllowList { action } => {
                    self.emit_rule_hit(ctx, "Allow List", false, None);
                    return Ok(match action {
                        BlockAction::RejectStatus {
                            status_code,
                            message,
                        } => RuleVerdict::RespondImmediate {
                            status: status_code,
                            reason: message,
                        },
                        BlockAction::CloseConnection => RuleVerdict::CloseConnection,
                    });
                }
            }
        }

        // Stage 0b: No Caching (Request)
        if snap.should_disable_cache(&host, port) {
            CompiledRuleSet::apply_request_no_caching(&mut headers);
            replace_header_map(req.headers_mut(), &headers);
            self.emit_rule_hit(ctx, "No Caching", false, Some(&headers));
        }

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

        // Stage 0: No Caching (Response)
        if snap.should_disable_cache(&ctx.meta.host, ctx.meta.port) {
            CompiledRuleSet::apply_response_no_caching(&mut headers);
            replace_header_map(res.headers_mut(), &headers);
            self.emit_rule_hit(ctx, "No Caching", false, None);
        }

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
