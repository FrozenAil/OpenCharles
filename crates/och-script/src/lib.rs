pub mod builtins;
pub mod logs;
pub mod pool;

pub use builtins::{OCH_SCRIPT_DTS, hmac_sha256};
pub use logs::{MAX_LOG_LINE_BYTES, MAX_LOGS_PER_RULE, ScriptLogEntry, ScriptLogStore};
pub use pool::{
    MutatedRequest, MutatedResponse, SCRIPT_GC_THRESHOLD_BYTES, SCRIPT_MAX_STACK_BYTES,
    SCRIPT_MEMORY_LIMIT_BYTES, SCRIPT_QUEUE_CAPACITY, ScriptOutcome, ScriptPool,
    ScriptRequestInput, ScriptResponseInput,
};

#[cfg(test)]
mod tests {
    use super::*;
    use och_core::HeaderPair;
    use och_rules::{RewritePhase, RuleMatcher, ScriptRule};
    use std::time::{Duration, Instant};

    fn make_rule(id: &str, code: &str, timeout_ms: u32, fail_open: bool) -> ScriptRule {
        ScriptRule {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            matcher: RuleMatcher::default(),
            phase: RewritePhase::Both,
            include_body: true,
            timeout_ms,
            fail_open,
            code: code.to_string(),
        }
    }

    fn sample_req(flow_id: u64) -> ScriptRequestInput {
        ScriptRequestInput {
            flow_id,
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            path: "/v1/orders".to_string(),
            query: "a=1".to_string(),
            headers: vec![HeaderPair::new("X-Trace", "trace-1")],
            body_text: Some(r#"{"id":42}"#.to_string()),
        }
    }

    #[tokio::test]
    async fn rewrites_headers_with_hmac_logs_console_and_blocks_external_io() {
        let pool = ScriptPool::new();
        assert!(!pool.is_initialized(), "pool must stay lazy until first execution");

        let rule = make_rule(
            "sc-sign",
            r#"
            function onRequest(ctx) {
              if (typeof fetch !== "undefined" || typeof process !== "undefined" || typeof WebSocket !== "undefined") {
                throw new Error("sandbox leaked external IO global");
              }
              const sig = och.crypto.hmacSha256Hex("secret-key", ctx.bodyText || "");
              ctx.headers["x-och-sig"] = sig;
              ctx.headers["x-parsed-id"] = String(ctx.json().id);
              console.log("signed flow", ctx.flowId, sig.slice(0, 8));
            }
            "#,
            250,
            false,
        );

        let res = pool
            .execute_request(vec![rule], 1, sample_req(10))
            .await
            .expect("script should succeed");
        assert!(pool.is_initialized());
        match res {
            ScriptOutcome::Continue(req) => {
                assert!(req.headers.iter().any(|h| h.name == "x-och-sig" && h.value.len() == 64));
                assert!(req.headers.iter().any(|h| h.name == "x-parsed-id" && h.value == "42"));
            }
            other => panic!("expected Continue, got {other:?}"),
        }

        let logs = pool.get_logs("sc-sign");
        assert_eq!(logs.len(), 1);
        assert!(logs[0].message.contains("signed flow 10"));
    }

    #[tokio::test]
    async fn supports_short_circuit_respond_and_abort() {
        let pool = ScriptPool::new();
        let respond_rule = make_rule(
            "sc-resp",
            r#"function onRequest(ctx) { return { action: "respond", status: 418, headers: { "x-teapot": "yes" }, body: "short" }; }"#,
            250,
            false,
        );
        match pool
            .execute_request(vec![respond_rule], 1, sample_req(1))
            .await
            .unwrap()
        {
            ScriptOutcome::Respond {
                status,
                headers,
                body,
            } => {
                assert_eq!(status, 418);
                assert_eq!(body, "short");
                assert!(headers.iter().any(|h| h.name == "x-teapot" && h.value == "yes"));
            }
            other => panic!("expected Respond, got {other:?}"),
        }

        let abort_rule = make_rule(
            "sc-abort",
            r#"function onRequest() { return { action: "abort" }; }"#,
            250,
            false,
        );
        assert!(matches!(
            pool.execute_request(vec![abort_rule], 1, sample_req(2))
                .await
                .unwrap(),
            ScriptOutcome::Abort
        ));
    }

    #[tokio::test]
    async fn infinite_loop_interrupts_cleanly_and_oom_self_heals() {
        let pool = ScriptPool::new();

        let loop_open = make_rule(
            "sc-loop-open",
            r#"function onRequest() { while (true) {} }"#,
            40,
            true,
        );
        let t0 = Instant::now();
        let res = pool
            .execute_request(vec![loop_open], 1, sample_req(3))
            .await
            .expect("fail_open should continue on timeout");
        assert!(t0.elapsed() < Duration::from_millis(500));
        assert!(matches!(res, ScriptOutcome::Continue(_)));
        assert!(!pool.get_logs("sc-loop-open").is_empty());

        let loop_closed = make_rule(
            "sc-loop-closed",
            r#"function onRequest() { while (true) {} }"#,
            40,
            false,
        );
        assert!(
            pool.execute_request(vec![loop_closed], 1, sample_req(4))
                .await
                .is_err()
        );

        let mem_bomb = make_rule(
            "sc-oom",
            r#"function onRequest() { const arr = []; while (true) { arr.push("x".repeat(1024 * 1024)); } }"#,
            500,
            false,
        );
        assert!(
            pool.execute_request(vec![mem_bomb], 1, sample_req(5))
                .await
                .is_err(),
            "32 MiB+ allocation bomb must be rejected by 16 MiB cap"
        );

        // Verify worker pool completely self-healed across all workers.
        for i in 0..8u64 {
            let ok_rule = make_rule(
                "sc-ok",
                r#"function onRequest(ctx) { ctx.headers["x-healed"] = "1"; }"#,
                250,
                false,
            );
            match pool
                .execute_request(vec![ok_rule], 2, sample_req(100 + i))
                .await
                .expect("runtime must recover cleanly after OOM/timeout")
            {
                ScriptOutcome::Continue(req) => {
                    assert!(req.headers.iter().any(|h| h.name == "x-healed" && h.value == "1"));
                }
                other => panic!("expected Continue, got {other:?}"),
            }
        }
    }
}
