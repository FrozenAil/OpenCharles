use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread;
use std::time::Instant;

use och_core::{HeaderPair, OchError};
use och_rules::ScriptRule;
use rquickjs::{Context, Runtime};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::builtins::{ActiveScriptMeta, install_sandbox_builtins};
use crate::logs::{ScriptLogEntry, ScriptLogStore};

/// Hard per-runtime QuickJS heap memory cap (`16 MiB`).
pub const SCRIPT_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
/// Hard per-runtime JS call stack cap (`512 KiB`).
pub const SCRIPT_MAX_STACK_BYTES: usize = 512 * 1024;
/// Threshold triggering explicit post-invocation garbage collection (`4 MiB`).
pub const SCRIPT_GC_THRESHOLD_BYTES: usize = 4 * 1024 * 1024;
/// Bounded job queue capacity shared across the worker pool.
pub const SCRIPT_QUEUE_CAPACITY: usize = 256;

/// Request payload snapshot handed to `onRequest(ctx)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptRequestInput {
    pub flow_id: u64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
    pub headers: Vec<HeaderPair>,
    pub body_text: Option<String>,
}

/// Response payload snapshot handed to `onResponse(ctx)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptResponseInput {
    pub flow_id: u64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
    pub status: u16,
    pub headers: Vec<HeaderPair>,
    pub body_text: Option<String>,
}

/// Mutated request returned by a script rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutatedRequest {
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
    pub headers: Vec<HeaderPair>,
    pub body_text: Option<String>,
}

/// Mutated response returned by a script rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutatedResponse {
    pub status: u16,
    pub headers: Vec<HeaderPair>,
    pub body_text: Option<String>,
}

/// Unified outcome of running one or more script rules.
#[derive(Debug, Clone)]
pub enum ScriptOutcome<T> {
    Continue(T),
    Respond {
        status: u16,
        headers: Vec<HeaderPair>,
        body: String,
    },
    Abort,
}

enum ScriptJob {
    Request {
        rules: Vec<ScriptRule>,
        revision: u64,
        input: ScriptRequestInput,
        reply: oneshot::Sender<Result<ScriptOutcome<MutatedRequest>, OchError>>,
    },
    Response {
        rules: Vec<ScriptRule>,
        revision: u64,
        input: ScriptResponseInput,
        reply: oneshot::Sender<Result<ScriptOutcome<MutatedResponse>, OchError>>,
    },
}

struct PoolInner {
    senders: Vec<mpsc::SyncSender<ScriptJob>>,
    next_worker: AtomicUsize,
}

/// Lazy-initialized `2..=4` OS-thread QuickJS sandbox pool.
///
/// Constructing [`ScriptPool`] spawns zero threads until the first script actually executes,
/// guaranteeing zero idle RSS and cold-start impact on non-scripted traffic.
pub struct ScriptPool {
    inner: OnceLock<PoolInner>,
    logs: Arc<ScriptLogStore>,
    worker_count: usize,
}

impl Default for ScriptPool {
    fn default() -> Self {
        Self::new()
    }
}

impl ScriptPool {
    pub fn new() -> Self {
        let cpus = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let worker_count = (cpus / 2).clamp(2, 4);
        Self {
            inner: OnceLock::new(),
            logs: Arc::new(ScriptLogStore::new()),
            worker_count,
        }
    }

    pub fn worker_count(&self) -> usize {
        self.worker_count
    }

    pub fn is_initialized(&self) -> bool {
        self.inner.get().is_some()
    }

    pub fn logs(&self) -> &Arc<ScriptLogStore> {
        &self.logs
    }

    pub fn get_logs(&self, rule_id: &str) -> Vec<ScriptLogEntry> {
        self.logs.list(rule_id)
    }

    pub fn clear_logs(&self, rule_id: Option<&str>) {
        self.logs.clear(rule_id);
    }

    fn ensure_pool(&self) -> &PoolInner {
        self.inner.get_or_init(|| {
            let per_worker_cap = (SCRIPT_QUEUE_CAPACITY / self.worker_count).max(16);
            let mut senders = Vec::with_capacity(self.worker_count);
            for idx in 0..self.worker_count {
                let (tx, rx) = mpsc::sync_channel::<ScriptJob>(per_worker_cap);
                let logs = Arc::clone(&self.logs);
                let _ = thread::Builder::new()
                    .name(format!("och-qjs-{idx}"))
                    .spawn(move || worker_loop(rx, logs));
                senders.push(tx);
            }
            PoolInner {
                senders,
                next_worker: AtomicUsize::new(0),
            }
        })
    }

    /// Executes matching request-phase script rules in sequence inside an isolated QuickJS worker.
    pub async fn execute_request(
        &self,
        rules: Vec<ScriptRule>,
        revision: u64,
        input: ScriptRequestInput,
    ) -> Result<ScriptOutcome<MutatedRequest>, OchError> {
        if rules.is_empty() {
            return Ok(ScriptOutcome::Continue(MutatedRequest {
                method: input.method,
                scheme: input.scheme,
                host: input.host,
                port: input.port,
                path: input.path,
                query: input.query,
                headers: input.headers,
                body_text: input.body_text,
            }));
        }
        let pool = self.ensure_pool();
        let idx = pool.next_worker.fetch_add(1, Ordering::Relaxed) % pool.senders.len();
        let (reply_tx, reply_rx) = oneshot::channel();
        pool.senders[idx]
            .try_send(ScriptJob::Request {
                rules,
                revision,
                input,
                reply: reply_tx,
            })
            .map_err(|_| OchError::proxy("script worker queue saturated"))?;
        reply_rx
            .await
            .map_err(|_| OchError::proxy("script worker dropped reply"))?
    }

    /// Executes matching response-phase script rules in sequence inside an isolated QuickJS worker.
    pub async fn execute_response(
        &self,
        rules: Vec<ScriptRule>,
        revision: u64,
        input: ScriptResponseInput,
    ) -> Result<ScriptOutcome<MutatedResponse>, OchError> {
        if rules.is_empty() {
            return Ok(ScriptOutcome::Continue(MutatedResponse {
                status: input.status,
                headers: input.headers,
                body_text: input.body_text,
            }));
        }
        let pool = self.ensure_pool();
        let idx = pool.next_worker.fetch_add(1, Ordering::Relaxed) % pool.senders.len();
        let (reply_tx, reply_rx) = oneshot::channel();
        pool.senders[idx]
            .try_send(ScriptJob::Response {
                rules,
                revision,
                input,
                reply: reply_tx,
            })
            .map_err(|_| OchError::proxy("script worker queue saturated"))?;
        reply_rx
            .await
            .map_err(|_| OchError::proxy("script worker dropped reply"))?
    }
}

#[derive(Deserialize)]
struct JsExecEnvelope {
    kind: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    headers: Option<HashMap<String, String>>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    ctx: Option<serde_json::Value>,
}

fn worker_loop(rx: mpsc::Receiver<ScriptJob>, logs: Arc<ScriptLogStore>) {
    let epoch = Instant::now();
    let deadline_ns = Arc::new(AtomicU64::new(u64::MAX));
    let meta = Arc::new(ActiveScriptMeta::default());

    let rt = match Runtime::new() {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(error = %err, "failed to create QuickJS runtime");
            return;
        }
    };
    rt.set_memory_limit(SCRIPT_MEMORY_LIMIT_BYTES);
    rt.set_max_stack_size(SCRIPT_MAX_STACK_BYTES);

    // CRITICAL: register interrupt handler ONCE OUTSIDE ctx.with to avoid RefCell panic!
    let dl_check = Arc::clone(&deadline_ns);
    rt.set_interrupt_handler(Some(Box::new(move || {
        let dl = dl_check.load(Ordering::Relaxed);
        if dl == u64::MAX {
            return false;
        }
        (epoch.elapsed().as_nanos() as u64) >= dl
    })));

    let ctx = match Context::full(&rt) {
        Ok(c) => c,
        Err(err) => {
            tracing::error!(error = %err, "failed to create QuickJS context");
            return;
        }
    };

    if let Err(err) = ctx.with(|js| install_sandbox_builtins(&js, Arc::clone(&logs), Arc::clone(&meta)))
    {
        tracing::error!(error = %err, "failed to initialize QuickJS sandbox builtins");
        return;
    }

    let mut compiled_cache: HashMap<String, (u64, String)> = HashMap::new();

    while let Ok(job) = rx.recv() {
        match job {
            ScriptJob::Request {
                rules,
                revision,
                input,
                reply,
            } => {
                let res = run_request_rules(
                    &rt,
                    &ctx,
                    epoch,
                    &deadline_ns,
                    &meta,
                    &logs,
                    &mut compiled_cache,
                    &rules,
                    revision,
                    input,
                );
                let _ = reply.send(res);
            }
            ScriptJob::Response {
                rules,
                revision,
                input,
                reply,
            } => {
                let res = run_response_rules(
                    &rt,
                    &ctx,
                    epoch,
                    &deadline_ns,
                    &meta,
                    &logs,
                    &mut compiled_cache,
                    &rules,
                    revision,
                    input,
                );
                let _ = reply.send(res);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_request_rules(
    rt: &Runtime,
    ctx: &Context,
    epoch: Instant,
    deadline_ns: &AtomicU64,
    meta: &ActiveScriptMeta,
    logs: &ScriptLogStore,
    compiled_cache: &mut HashMap<String, (u64, String)>,
    rules: &[ScriptRule],
    revision: u64,
    input: ScriptRequestInput,
) -> Result<ScriptOutcome<MutatedRequest>, OchError> {
    let mut cur = MutatedRequest {
        method: input.method,
        scheme: input.scheme,
        host: input.host,
        port: input.port,
        path: input.path,
        query: input.query,
        headers: input.headers,
        body_text: input.body_text,
    };

    for rule in rules {
        *meta.rule_id.lock() = rule.id.clone();
        meta.flow_id.store(input.flow_id, Ordering::Relaxed);
        let timeout_ms = rule.timeout_ms.clamp(10, 2_000) as u64;
        let ctx_json = build_req_ctx_json(input.flow_id, &cur);
        let code_src = cached_rule_source(compiled_cache, rule, revision);

        let now_ns = epoch.elapsed().as_nanos() as u64;
        deadline_ns.store(
            now_ns.saturating_add(timeout_ms * 1_000_000),
            Ordering::Release,
        );
        let wrapper = format!(
            "(function(){{\n\
               try {{\n\
                 var __och_mod = {{}};\n\
                 var __och_res = (function(){{\n\
                   {code_src}\n\
                   if (typeof onRequest === 'function') {{\n\
                     var ctx = {ctx_json};\n\
                     ctx.json = function() {{ return JSON.parse(ctx.bodyText || 'null'); }};\n\
                     var r = onRequest(ctx);\n\
                     if (r && r.action === 'abort') return {{ kind: 'abort' }};\n\
                     if (r && r.action === 'respond') return {{ kind: 'respond', status: r.status || 200, headers: r.headers || {{}}, body: r.body === undefined ? '' : String(r.body) }};\n\
                     return {{ kind: 'continue', ctx: {{ method: ctx.method, scheme: ctx.scheme, host: ctx.host, port: ctx.port, path: ctx.path, query: ctx.query, headers: ctx.headers, rawHeaders: ctx.rawHeaders, bodyText: ctx.bodyText }} }};\n\
                   }}\n\
                   return {{ kind: 'continue' }};\n\
                 }})();\n\
                 return JSON.stringify(__och_res);\n\
               }} catch (e) {{\n\
                 return JSON.stringify({{ kind: 'error', error: String(e && e.stack ? e.stack : e) }});\n\
               }}\n\
             }})()"
        );

        let exec_res = ctx.with(|js| js.eval::<String, _>(wrapper));
        deadline_ns.store(u64::MAX, Ordering::Release);

        let had_error = exec_res.is_err();
        let outcome = match exec_res {
            Ok(json_str) => match serde_json::from_str::<JsExecEnvelope>(&json_str) {
                Ok(env) => match env.kind.as_str() {
                    "abort" => return Ok(ScriptOutcome::Abort),
                    "respond" => {
                        let headers = env
                            .headers
                            .unwrap_or_default()
                            .into_iter()
                            .map(|(k, v)| HeaderPair::new(k, v))
                            .collect();
                        return Ok(ScriptOutcome::Respond {
                            status: env.status.unwrap_or(200),
                            headers,
                            body: env.body.unwrap_or_default(),
                        });
                    }
                    "error" => {
                        let msg = env.error.unwrap_or_else(|| "script runtime error".to_string());
                        logs.push(&rule.id, input.flow_id, "error", &msg);
                        if !rule.fail_open {
                            return Err(OchError::proxy(format!("script '{}' failed: {msg}", rule.id)));
                        }
                        true
                    }
                    _ => {
                        if let Some(updated) = env.ctx {
                            apply_req_ctx_updates(&mut cur, &updated);
                        }
                        false
                    }
                },
                Err(e) => {
                    logs.push(&rule.id, input.flow_id, "error", &format!("decode error: {e}"));
                    if !rule.fail_open {
                        return Err(OchError::proxy(format!("script '{}' decode error: {e}", rule.id)));
                    }
                    true
                }
            },
            Err(err) => {
                let msg = format!("{err}");
                logs.push(&rule.id, input.flow_id, "error", &msg);
                if !rule.fail_open {
                    return Err(OchError::proxy(format!("script '{}' aborted: {msg}", rule.id)));
                }
                true
            }
        };

        if had_error || outcome || rt.memory_usage().malloc_size > SCRIPT_GC_THRESHOLD_BYTES as i64 {
            rt.run_gc();
        }
    }

    Ok(ScriptOutcome::Continue(cur))
}

#[allow(clippy::too_many_arguments)]
fn run_response_rules(
    rt: &Runtime,
    ctx: &Context,
    epoch: Instant,
    deadline_ns: &AtomicU64,
    meta: &ActiveScriptMeta,
    logs: &ScriptLogStore,
    compiled_cache: &mut HashMap<String, (u64, String)>,
    rules: &[ScriptRule],
    revision: u64,
    input: ScriptResponseInput,
) -> Result<ScriptOutcome<MutatedResponse>, OchError> {
    let mut cur = MutatedResponse {
        status: input.status,
        headers: input.headers,
        body_text: input.body_text,
    };

    for rule in rules {
        *meta.rule_id.lock() = rule.id.clone();
        meta.flow_id.store(input.flow_id, Ordering::Relaxed);
        let timeout_ms = rule.timeout_ms.clamp(10, 2_000) as u64;
        let ctx_json = build_res_ctx_json(
            input.flow_id,
            &input.method,
            &input.scheme,
            &input.host,
            input.port,
            &input.path,
            &input.query,
            &cur,
        );
        let code_src = cached_rule_source(compiled_cache, rule, revision);

        let now_ns = epoch.elapsed().as_nanos() as u64;
        deadline_ns.store(
            now_ns.saturating_add(timeout_ms * 1_000_000),
            Ordering::Release,
        );
        let wrapper = format!(
            "(function(){{\n\
               try {{\n\
                 var __och_res = (function(){{\n\
                   {code_src}\n\
                   if (typeof onResponse === 'function') {{\n\
                     var ctx = {ctx_json};\n\
                     ctx.json = function() {{ return JSON.parse(ctx.bodyText || 'null'); }};\n\
                     var r = onResponse(ctx);\n\
                     if (r && r.action === 'abort') return {{ kind: 'abort' }};\n\
                     if (r && r.action === 'respond') return {{ kind: 'respond', status: r.status || ctx.status, headers: r.headers || {{}}, body: r.body === undefined ? '' : String(r.body) }};\n\
                     return {{ kind: 'continue', ctx: {{ status: ctx.status, headers: ctx.headers, rawHeaders: ctx.rawHeaders, bodyText: ctx.bodyText }} }};\n\
                   }}\n\
                   return {{ kind: 'continue' }};\n\
                 }})();\n\
                 return JSON.stringify(__och_res);\n\
               }} catch (e) {{\n\
                 return JSON.stringify({{ kind: 'error', error: String(e && e.stack ? e.stack : e) }});\n\
               }}\n\
             }})()"
        );

        let exec_res = ctx.with(|js| js.eval::<String, _>(wrapper));
        deadline_ns.store(u64::MAX, Ordering::Release);

        let had_error = exec_res.is_err();
        let outcome = match exec_res {
            Ok(json_str) => match serde_json::from_str::<JsExecEnvelope>(&json_str) {
                Ok(env) => match env.kind.as_str() {
                    "abort" => return Ok(ScriptOutcome::Abort),
                    "respond" => {
                        let headers = env
                            .headers
                            .unwrap_or_default()
                            .into_iter()
                            .map(|(k, v)| HeaderPair::new(k, v))
                            .collect();
                        return Ok(ScriptOutcome::Respond {
                            status: env.status.unwrap_or(cur.status),
                            headers,
                            body: env.body.unwrap_or_default(),
                        });
                    }
                    "error" => {
                        let msg = env.error.unwrap_or_else(|| "script runtime error".to_string());
                        logs.push(&rule.id, input.flow_id, "error", &msg);
                        if !rule.fail_open {
                            return Err(OchError::proxy(format!("script '{}' failed: {msg}", rule.id)));
                        }
                        true
                    }
                    _ => {
                        if let Some(updated) = env.ctx {
                            apply_res_ctx_updates(&mut cur, &updated);
                        }
                        false
                    }
                },
                Err(e) => {
                    logs.push(&rule.id, input.flow_id, "error", &format!("decode error: {e}"));
                    if !rule.fail_open {
                        return Err(OchError::proxy(format!("script '{}' decode error: {e}", rule.id)));
                    }
                    true
                }
            },
            Err(err) => {
                let msg = format!("{err}");
                logs.push(&rule.id, input.flow_id, "error", &msg);
                if !rule.fail_open {
                    return Err(OchError::proxy(format!("script '{}' aborted: {msg}", rule.id)));
                }
                true
            }
        };

        if had_error || outcome || rt.memory_usage().malloc_size > SCRIPT_GC_THRESHOLD_BYTES as i64 {
            rt.run_gc();
        }
    }

    Ok(ScriptOutcome::Continue(cur))
}

fn cached_rule_source<'a>(
    cache: &'a mut HashMap<String, (u64, String)>,
    rule: &ScriptRule,
    revision: u64,
) -> &'a str {
    let needs_update = cache
        .get(&rule.id)
        .is_none_or(|(cached_rev, _)| *cached_rev != revision);
    if needs_update {
        cache.insert(rule.id.clone(), (revision, rule.code.clone()));
    }
    &cache.get(&rule.id).expect("cache populated").1
}

fn build_req_ctx_json(flow_id: u64, req: &MutatedRequest) -> String {
    let mut header_map = serde_json::Map::with_capacity(req.headers.len());
    let mut raw_headers = Vec::with_capacity(req.headers.len());
    for h in &req.headers {
        header_map.insert(
            h.name.to_ascii_lowercase(),
            serde_json::Value::String(h.value.clone()),
        );
        raw_headers.push(serde_json::json!([h.name, h.value]));
    }
    let val = serde_json::json!({
        "flowId": flow_id,
        "method": req.method,
        "scheme": req.scheme,
        "host": req.host,
        "port": req.port,
        "path": req.path,
        "query": req.query,
        "headers": header_map,
        "rawHeaders": raw_headers,
        "bodyText": req.body_text,
    });
    serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string())
}

#[allow(clippy::too_many_arguments)]
fn build_res_ctx_json(
    flow_id: u64,
    method: &str,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    query: &str,
    res: &MutatedResponse,
) -> String {
    let mut header_map = serde_json::Map::with_capacity(res.headers.len());
    let mut raw_headers = Vec::with_capacity(res.headers.len());
    for h in &res.headers {
        header_map.insert(
            h.name.to_ascii_lowercase(),
            serde_json::Value::String(h.value.clone()),
        );
        raw_headers.push(serde_json::json!([h.name, h.value]));
    }
    let val = serde_json::json!({
        "flowId": flow_id,
        "method": method,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "query": query,
        "status": res.status,
        "headers": header_map,
        "rawHeaders": raw_headers,
        "bodyText": res.body_text,
    });
    serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string())
}

fn apply_req_ctx_updates(cur: &mut MutatedRequest, updated: &serde_json::Value) {
    if let Some(m) = updated.get("method").and_then(|v| v.as_str()) {
        cur.method = m.to_string();
    }
    if let Some(s) = updated.get("scheme").and_then(|v| v.as_str()) {
        cur.scheme = s.to_string();
    }
    if let Some(h) = updated.get("host").and_then(|v| v.as_str()) {
        cur.host = h.to_string();
    }
    if let Some(p) = updated.get("port").and_then(|v| v.as_u64()) {
        cur.port = p as u16;
    }
    if let Some(p) = updated.get("path").and_then(|v| v.as_str()) {
        cur.path = p.to_string();
    }
    if let Some(q) = updated.get("query").and_then(|v| v.as_str()) {
        cur.query = q.to_string();
    }
    apply_headers_merge(&mut cur.headers, updated.get("headers"));
    if let Some(b) = updated.get("bodyText").and_then(|v| v.as_str()) {
        cur.body_text = Some(b.to_string());
    }
}

fn apply_res_ctx_updates(cur: &mut MutatedResponse, updated: &serde_json::Value) {
    if let Some(st) = updated.get("status").and_then(|v| v.as_u64()) {
        cur.status = st as u16;
    }
    apply_headers_merge(&mut cur.headers, updated.get("headers"));
    if let Some(b) = updated.get("bodyText").and_then(|v| v.as_str()) {
        cur.body_text = Some(b.to_string());
    }
}

fn apply_headers_merge(target: &mut Vec<HeaderPair>, obj_opt: Option<&serde_json::Value>) {
    let Some(obj) = obj_opt.and_then(|v| v.as_object()) else {
        return;
    };
    // Preserve original casing for unchanged headers while adding/updating/removing keys.
    target.retain(|h| obj.contains_key(&h.name.to_ascii_lowercase()));
    for (k, v) in obj {
        let Some(val_str) = v.as_str() else {
            continue;
        };
        if let Some(existing) = target.iter_mut().find(|h| h.name.eq_ignore_ascii_case(k)) {
            existing.value = val_str.to_string();
        } else {
            target.push(HeaderPair::new(k.clone(), val_str.to_string()));
        }
    }
}
