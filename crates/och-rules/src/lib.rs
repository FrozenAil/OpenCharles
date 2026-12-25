pub mod charles_xml;
pub mod engine;
pub mod matcher;
pub mod model;
pub mod regex_router;
pub mod ssl;
pub mod throttle;

pub use charles_xml::{CharlesImportReport, import_charles_xml};
pub use engine::{
    CompiledRuleSet, MatchedBreakpoint, ResolvedMapLocal, ResolvedMapRemote, RuleEngine,
    RuleTestResult, infer_mime_from_ext,
};
pub use matcher::{CompiledMatcher, HeaderCondition, RequestMatchInput, RuleMatcher};
pub use model::{
    BreakpointRule, BreakpointTimeoutAction, MapLocalRule, MapRemoteRule, RewriteAction,
    RewriteActionKind, RewritePhase, RewriteRule, RuleEntry, RuleSetConfig, RuleToolKind,
    ScriptRule, TextMatch,
};
pub use regex_router::{CompiledRegex, DEFAULT_BACKTRACK_LIMIT};
pub use ssl::{
    DEFAULT_PINNING_THRESHOLD, LocationPattern, PinnedHostInfo, PinningTracker, SslDecision,
    SslProxyingConfig,
};
pub use throttle::{
    CompiledThrottleHandle, ThrottleConfig, ThrottlePreset, ThrottleProfile, ThrottleRule,
    TokenBucket,
};

#[cfg(test)]
mod tests {
    use super::*;
    use och_core::HeaderPair;

    #[test]
    fn smart_regex_prefers_linear_and_falls_back_to_fancy_regex_for_lookaround() {
        let linear = CompiledRegex::compile(r"orders/\d+").unwrap();
        assert!(!linear.is_fancy_fallback());
        assert!(linear.is_match("/v1/orders/42"));
        assert_eq!(linear.replace_all("/v1/orders/42", "orders/99"), "/v1/orders/99");

        // Positive lookbehind + negative lookahead require fancy-regex fallback.
        let lookbehind = CompiledRegex::compile(r"(?<=Bearer\s)\w+").unwrap();
        assert!(lookbehind.is_fancy_fallback());
        assert!(lookbehind.is_match("Authorization: Bearer tok123"));
        assert_eq!(
            lookbehind.find_all("Authorization: Bearer tok123", 4),
            vec!["tok123"]
        );
        assert_eq!(
            lookbehind.replace_all("Authorization: Bearer tok123", "REDACTED"),
            "Authorization: Bearer REDACTED"
        );

        let neg_lookahead = CompiledRegex::compile(r"foo(?!bar)").unwrap();
        assert!(neg_lookahead.is_fancy_fallback());
        assert!(neg_lookahead.is_match("foobaz"));
        assert!(!neg_lookahead.is_match("foobar"));

        // Adversarial ReDoS input hits backtrack limit cleanly without hanging or panicking.
        let evil = CompiledRegex::compile_with_limit(r"(a+)+b", 5_000).unwrap();
        let _ = evil.is_match(&"a".repeat(60));
    }

    #[test]
    fn map_local_file_dir_inline_and_traversal_guard() {
        let dir = tempfile::tempdir().unwrap();
        let mock_file = dir.path().join("orders.json");
        std::fs::write(&mock_file, r#"{"orders":[1,2]}"#).unwrap();

        let engine = RuleEngine::new(RuleSetConfig {
            map_local: vec![
                MapLocalRule {
                    id: "ml-inline".to_string(),
                    name: "Inline mock".to_string(),
                    enabled: true,
                    matcher: RuleMatcher {
                        host: Some("api.example.com".to_string()),
                        path: Some("/mock/*".to_string()),
                        ..RuleMatcher::default()
                    },
                    local_path: None,
                    inline_body: Some(r#"{"mock":true}"#.to_string()),
                    inline_body_b64: None,
                    status: 201,
                    content_type: None,
                    headers: vec![HeaderPair::new("X-Mock-Source", "inline")],
                },
                MapLocalRule {
                    id: "ml-dir".to_string(),
                    name: "Dir mock".to_string(),
                    enabled: true,
                    matcher: RuleMatcher {
                        host: Some("*.example.com".to_string()),
                        path: Some("/static/*".to_string()),
                        ..RuleMatcher::default()
                    },
                    local_path: Some(dir.path().to_path_buf()),
                    inline_body: None,
                    inline_body_b64: None,
                    status: 200,
                    content_type: None,
                    headers: Vec::new(),
                },
            ],
            ..RuleSetConfig::default()
        })
        .unwrap();

        let snap = engine.snapshot();
        let inline_hit = snap
            .evaluate_map_local(&RequestMatchInput {
                scheme: "https",
                method: "GET",
                host: "api.example.com",
                port: 443,
                path: "/mock/v1",
                query: "",
                headers: &[],
                body: None,
            })
            .unwrap();
        assert_eq!(inline_hit.status, 201);
        assert!(inline_hit.content_type.contains("application/json"));
        assert_eq!(inline_hit.body.as_ref(), br#"{"mock":true}"#);

        let dir_hit = snap
            .evaluate_map_local(&RequestMatchInput {
                scheme: "https",
                method: "GET",
                host: "cdn.example.com",
                port: 443,
                path: "/static/orders.json",
                query: "",
                headers: &[],
                body: None,
            })
            .unwrap();
        assert_eq!(dir_hit.status, 200);
        assert!(dir_hit.content_type.contains("application/json"));
        assert_eq!(dir_hit.body.as_ref(), br#"{"orders":[1,2]}"#);

        let traversal = snap
            .evaluate_map_local(&RequestMatchInput {
                scheme: "https",
                method: "GET",
                host: "cdn.example.com",
                port: 443,
                path: "/static/../secret.txt",
                query: "",
                headers: &[],
                body: None,
            })
            .unwrap();
        assert_eq!(traversal.status, 500);
    }

    #[test]
    fn map_remote_and_rewrite_request_response_pipeline() {
        let engine = RuleEngine::new(RuleSetConfig {
            map_remote: vec![MapRemoteRule {
                id: "mr-1".to_string(),
                name: "Prod to Local".to_string(),
                enabled: true,
                matcher: RuleMatcher {
                    scheme: Some("https".to_string()),
                    host: Some("api.prod.example".to_string()),
                    path: Some("/v1/*".to_string()),
                    ..RuleMatcher::default()
                },
                dest_scheme: Some("http".to_string()),
                dest_host: Some("127.0.0.1".to_string()),
                dest_port: Some(8080),
                dest_path: Some("/local/*".to_string()),
                dest_query: None,
                preserve_host: true,
                preserve_header_case: true,
            }],
            rewrite: vec![RewriteRule {
                id: "rw-1".to_string(),
                name: "Mutate headers, query, status, body".to_string(),
                enabled: true,
                matcher: RuleMatcher {
                    host: Some("*.prod.example".to_string()),
                    ..RuleMatcher::default()
                },
                actions: vec![
                    RewriteAction {
                        phase: RewritePhase::Request,
                        enabled: true,
                        action: RewriteActionKind::AddHeader {
                            name: "X-Debug-Injected".to_string(),
                            value: "1".to_string(),
                        },
                    },
                    RewriteAction {
                        phase: RewritePhase::Request,
                        enabled: true,
                        action: RewriteActionKind::SetQueryParam {
                            name: "env".to_string(),
                            value: "staging".to_string(),
                        },
                    },
                    RewriteAction {
                        phase: RewritePhase::Response,
                        enabled: true,
                        action: RewriteActionKind::SetStatusCode {
                            from: Some(503),
                            to: 200,
                        },
                    },
                    RewriteAction {
                        phase: RewritePhase::Response,
                        enabled: true,
                        action: RewriteActionKind::RewriteBody {
                            match_spec: TextMatch {
                                pattern: r#"(?<=status":")fail"#.to_string(),
                                is_regex: true,
                            },
                            replace_with: "ok".to_string(),
                        },
                    },
                ],
            }],
            ..RuleSetConfig::default()
        })
        .unwrap();

        let snap = engine.snapshot();
        let mr = snap
            .evaluate_map_remote(&RequestMatchInput {
                scheme: "https",
                method: "GET",
                host: "api.prod.example",
                port: 443,
                path: "/v1/orders",
                query: "page=2",
                headers: &[],
                body: None,
            })
            .unwrap();
        assert_eq!(mr.scheme, "http");
        assert_eq!(mr.host, "127.0.0.1");
        assert_eq!(mr.port, 8080);
        assert_eq!(mr.path_and_query, "/local/orders?page=2");
        assert!(mr.preserve_host);

        let mut host = "api.prod.example".to_string();
        let mut path = "/v1/orders".to_string();
        let mut query = "page=2".to_string();
        let mut req_headers = vec![HeaderPair::new("Host", "api.prod.example")];
        let mut req_body = None;
        assert!(snap.apply_request_rewrites(
            "https",
            "GET",
            &mut host,
            443,
            &mut path,
            &mut query,
            &mut req_headers,
            &mut req_body
        ));
        assert_eq!(query, "page=2&env=staging");
        assert!(req_headers.iter().any(|h| h.name == "X-Debug-Injected" && h.value == "1"));

        let mut status = 503u16;
        let mut res_headers = Vec::new();
        let mut res_body = Some(r#"{"status":"fail"}"#.to_string());
        assert!(snap.apply_response_rewrites(
            "https",
            "GET",
            &host,
            443,
            &path,
            &query,
            &mut status,
            &mut res_headers,
            &mut res_body
        ));
        assert_eq!(status, 200);
        assert_eq!(res_body.as_deref(), Some(r#"{"status":"ok"}"#));
    }

    #[test]
    fn adaptive_pinning_circuit_breaker_bypasses_after_two_tls_alerts() {
        let engine = RuleEngine::new(RuleSetConfig {
            ssl_proxying: SslProxyingConfig {
                enabled: true,
                include: vec![LocationPattern::new("*.apple.com", Some(443))],
                exclude: vec![LocationPattern::new("excluded.apple.com", None)],
            },
            ..RuleSetConfig::default()
        })
        .unwrap();

        assert_eq!(
            engine.decide_ssl_proxying("excluded.apple.com", 443),
            SslDecision::Bypass
        );
        assert_eq!(
            engine.decide_ssl_proxying("push.apple.com", 443),
            SslDecision::Mitm
        );

        assert!(!engine
            .pinning()
            .record_handshake_failure("push.apple.com", "received fatal alert: UnknownCA"));
        assert_eq!(
            engine.decide_ssl_proxying("push.apple.com", 443),
            SslDecision::Mitm
        );

        assert!(engine
            .pinning()
            .record_handshake_failure("push.apple.com", "received fatal alert: CertificateUnknown"));
        assert_eq!(
            engine.decide_ssl_proxying("push.apple.com", 443),
            SslDecision::BypassPinned
        );
        assert_eq!(engine.list_pinned_hosts().len(), 1);

        assert!(engine.pinning().unpin("push.apple.com"));
        assert_eq!(
            engine.decide_ssl_proxying("push.apple.com", 443),
            SslDecision::Mitm
        );
    }

    #[test]
    fn charles_xml_import_and_json_persistence_roundtrip() {
        let xml = r#"<?xml version='1.0' encoding='UTF-8' ?>
        <charles-export>
          <sslProxying>
            <enabled>true</enabled>
            <locations>
              <locationMatch><location><host>*.openai.com</host><port>443</port></location></locationMatch>
            </locations>
            <excludeLocations>
              <locationMatch><location><host>pin.openai.com</host></location></locationMatch>
            </excludeLocations>
          </sslProxying>
          <mapLocal>
            <toolEnabled>true</toolEnabled>
            <mappings>
              <mapLocalMapping>
                <sourceLocation><protocol>https</protocol><host>api.test.local</host><path>/v1/mock</path></sourceLocation>
                <dest>/tmp/mock.json</dest>
                <enabled>true</enabled>
              </mapLocalMapping>
            </mappings>
          </mapLocal>
          <map>
            <toolEnabled>true</toolEnabled>
            <mappings>
              <mapMapping>
                <sourceLocation><protocol>https</protocol><host>prod.test.local</host><path>/api/*</path></sourceLocation>
                <destLocation><protocol>http</protocol><host>127.0.0.1</host><port>3000</port><path>/api/*</path></destLocation>
                <preserveHostHeader>true</preserveHostHeader>
                <enabled>true</enabled>
              </mapMapping>
            </mappings>
          </map>
          <rewrite>
            <toolEnabled>true</toolEnabled>
            <sets>
              <rewriteSet>
                <name>Add Trace Header</name>
                <active>true</active>
                <hosts>
                  <locationMatch><location><host>api.test.local</host></location></locationMatch>
                </hosts>
                <rules>
                  <rewriteRule>
                    <ruleType>1</ruleType>
                    <newHeader>X-Charles-Migrated</newHeader>
                    <newValue>yes</newValue>
                    <matchRequest>true</matchRequest>
                    <active>true</active>
                  </rewriteRule>
                  <rewriteRule>
                    <ruleType>99</ruleType>
                    <active>true</active>
                  </rewriteRule>
                </rules>
              </rewriteSet>
            </sets>
          </rewrite>
          <unknownTool><foo>bar</foo></unknownTool>
        </charles-export>"#;

        let (cfg, report) = import_charles_xml(xml).unwrap();
        assert_eq!(report.ssl_includes_imported, 1);
        assert_eq!(report.ssl_excludes_imported, 1);
        assert_eq!(report.map_local_imported, 1);
        assert_eq!(report.map_remote_imported, 1);
        assert_eq!(report.rewrite_sets_imported, 1);
        assert_eq!(report.rewrite_actions_imported, 1);
        assert!(report.warnings.len() >= 2);

        let dir = tempfile::tempdir().unwrap();
        let json_path = dir.path().join("rules.json");
        let engine = RuleEngine::new(cfg.clone()).unwrap();
        engine.save_json(&json_path).unwrap();
        let reloaded = RuleEngine::load_json(&json_path).unwrap();
        assert_eq!(reloaded.get_config(), cfg);
    }
}
