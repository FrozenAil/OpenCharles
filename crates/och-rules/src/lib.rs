pub mod charles_xml;
pub mod engine;
pub mod matcher;
pub mod model;
pub mod regex_router;
pub mod ssl;
pub mod throttle;

pub use charles_xml::{CharlesImportReport, import_charles_xml};
pub use engine::{
    AccessControlDecision, CompiledRuleSet, MatchedBreakpoint, ResolvedMapLocal, ResolvedMapRemote,
    RuleEngine, RuleTestResult, infer_mime_from_ext,
};
pub use matcher::{CompiledMatcher, HeaderCondition, RequestMatchInput, RuleMatcher};
pub use model::{
    AllowListRule, BlockAction, BlockListRule, BreakpointRule, BreakpointTimeoutAction,
    ClientCertRule, DEFAULT_MIRROR_MAX_FILE_BYTES, DnsSpoofRule, DnsSpoofingConfig, MapLocalRule,
    MapRemoteRule, MirrorConfig, MirrorRule, NoCachingConfig, ReverseProxyRule, RewriteAction,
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

    #[test]
    fn block_list_overrides_allow_list_and_allow_list_enforces_whitelist() {
        let engine = RuleEngine::new(RuleSetConfig {
            block_list_enabled: true,
            block_list: vec![BlockListRule {
                id: "bl-deny".to_string(),
                name: "Block secret path".to_string(),
                enabled: true,
                matcher: RuleMatcher {
                    host: Some("api.example.com".to_string()),
                    path: Some("/admin/*".to_string()),
                    ..RuleMatcher::default()
                },
                action: BlockAction::RejectStatus {
                    status_code: 451,
                    message: "denied".to_string(),
                },
            }],
            allow_list_enabled: true,
            allow_list_action: BlockAction::CloseConnection,
            allow_list: vec![AllowListRule {
                id: "al-api".to_string(),
                name: "Allow api.example.com".to_string(),
                enabled: true,
                matcher: RuleMatcher {
                    host: Some("api.example.com".to_string()),
                    ..RuleMatcher::default()
                },
            }],
            ..RuleSetConfig::default()
        })
        .unwrap();

        let snap = engine.snapshot();
        // Priority 1: Block List beats Allow List.
        let blocked = snap.evaluate_access_control(&RequestMatchInput {
            scheme: "https",
            method: "GET",
            host: "api.example.com",
            port: 443,
            path: "/admin/keys",
            query: "",
            headers: &[],
            body: None,
        });
        assert!(matches!(
            blocked,
            AccessControlDecision::BlockedByBlockList {
                rule_id,
                action: BlockAction::RejectStatus { status_code: 451, .. }
            } if rule_id == "bl-deny"
        ));

        // Priority 2: Allowed host passes.
        let allowed = snap.evaluate_access_control(&RequestMatchInput {
            scheme: "https",
            method: "GET",
            host: "api.example.com",
            port: 443,
            path: "/v1/health",
            query: "",
            headers: &[],
            body: None,
        });
        assert_eq!(allowed, AccessControlDecision::Allow);

        // Priority 3: Unlisted host is rejected by Allow List.
        let denied = snap.evaluate_access_control(&RequestMatchInput {
            scheme: "https",
            method: "GET",
            host: "other.example.com",
            port: 443,
            path: "/v1/health",
            query: "",
            headers: &[],
            body: None,
        });
        assert_eq!(
            denied,
            AccessControlDecision::BlockedByAllowList {
                action: BlockAction::CloseConnection,
            }
        );

        // Empty allow list must NOT block requests even when enabled.
        let empty_allow = RuleEngine::new(RuleSetConfig {
            allow_list_enabled: true,
            allow_list: Vec::new(),
            ..RuleSetConfig::default()
        })
        .unwrap();
        assert_eq!(
            empty_allow.snapshot().evaluate_access_control(&RequestMatchInput {
                scheme: "https",
                method: "GET",
                host: "any.example.com",
                port: 443,
                path: "/",
                query: "",
                headers: &[],
                body: None,
            }),
            AccessControlDecision::Allow
        );
    }

    #[test]
    fn no_caching_mutates_request_and_response_headers_deterministically() {
        let mut req_headers = vec![
            HeaderPair::new("If-Modified-Since", "Wed, 21 Oct 2015 07:28:00 GMT"),
            HeaderPair::new("If-None-Match", "\"abc\""),
            HeaderPair::new("Cache-Control", "max-age=60"),
            HeaderPair::new("X-Keep", "1"),
        ];
        CompiledRuleSet::apply_request_no_caching(&mut req_headers);
        assert!(!req_headers.iter().any(|h| h.name.eq_ignore_ascii_case("if-modified-since")));
        assert!(!req_headers.iter().any(|h| h.name.eq_ignore_ascii_case("if-none-match")));
        assert!(req_headers.iter().any(|h| h.name == "Pragma" && h.value == "no-cache"));
        assert!(req_headers.iter().any(|h| h.name == "Cache-Control" && h.value == "no-cache"));
        assert!(req_headers.iter().any(|h| h.name == "X-Keep" && h.value == "1"));

        let mut res_headers = vec![
            HeaderPair::new("ETag", "\"xyz\""),
            HeaderPair::new("Last-Modified", "Thu, 01 Jan 1970 00:00:00 GMT"),
            HeaderPair::new("Expires", "Fri, 01 Jan 2030 00:00:00 GMT"),
            HeaderPair::new("Content-Type", "application/json"),
        ];
        CompiledRuleSet::apply_response_no_caching(&mut res_headers);
        assert!(!res_headers.iter().any(|h| h.name.eq_ignore_ascii_case("etag")));
        assert!(!res_headers.iter().any(|h| h.name.eq_ignore_ascii_case("last-modified")));
        assert!(!res_headers.iter().any(|h| h.name.eq_ignore_ascii_case("expires")));
        assert!(res_headers.iter().any(|h| {
            h.name == "Cache-Control" && h.value == "no-cache, no-store, must-revalidate"
        }));
        assert!(res_headers.iter().any(|h| h.name == "Pragma" && h.value == "no-cache"));
    }

    #[test]
    fn client_cert_p12_is_rejected_with_openssl_hint_and_charles_xml_imports_v02a_tools() {
        let p12_err = RuleEngine::new(RuleSetConfig {
            client_certificates_enabled: true,
            client_certificates: vec![ClientCertRule {
                id: "cc-1".to_string(),
                name: "bad".to_string(),
                enabled: true,
                host: "*.mtls.example".to_string(),
                port: Some(443),
                cert_path: Some(std::path::PathBuf::from("/tmp/client.p12")),
                key_path: None,
                cert_pem: None,
                key_pem: None,
            }],
            ..RuleSetConfig::default()
        });
        let msg = p12_err.err().expect("p12 must fail").to_string();
        assert!(msg.contains("openssl pkcs12"), "expected openssl hint, got: {msg}");

        let xml = r#"<?xml version='1.0' encoding='UTF-8' ?>
        <charles-export>
          <blacklist>
            <toolEnabled>true</toolEnabled>
            <action>1</action>
            <locations>
              <locationPatterns>
                <locationMatch><location><host>ads.example.com</host></location><enabled>true</enabled></locationMatch>
              </locationPatterns>
            </locations>
          </blacklist>
          <whitelist>
            <toolEnabled>true</toolEnabled>
            <action>0</action>
            <locations>
              <locationPatterns>
                <locationMatch><location><host>api.example.com</host><port>443</port></location><enabled>true</enabled></locationMatch>
              </locationPatterns>
            </locations>
          </whitelist>
          <dnsSpoofing>
            <toolEnabled>true</toolEnabled>
            <spoofs>
              <dnsSpoof><host>*.staging.example</host><address>127.0.0.1</address><enabled>true</enabled></dnsSpoof>
            </spoofs>
          </dnsSpoofing>
          <noCaching>
            <toolEnabled>true</toolEnabled>
            <useSelectedLocations>true</useSelectedLocations>
            <locations>
              <locationMatch><location><host>nocache.example</host></location></locationMatch>
            </locations>
          </noCaching>
          <mirror>
            <toolEnabled>true</toolEnabled>
            <savePath>/tmp/och-mirror</savePath>
            <useSelectedLocations>true</useSelectedLocations>
            <locations>
              <locationMatch><location><host>cdn.example</host></location></locationMatch>
            </locations>
          </mirror>
          <reverseProxies>
            <enabled>true</enabled>
            <reverseProxies>
              <reverseProxy>
                <localPort>19090</localPort>
                <remoteHost>127.0.0.1</remoteHost>
                <remotePort>8080</remotePort>
                <preserveHostHeader>true</preserveHostHeader>
                <enabled>true</enabled>
              </reverseProxy>
            </reverseProxies>
          </reverseProxies>
          <clientCertificates>
            <toolEnabled>true</toolEnabled>
            <certificates>
              <clientCertificate>
                <location><host>legacy.mtls.example</host><port>443</port></location>
                <file>/tmp/legacy.p12</file>
                <enabled>true</enabled>
              </clientCertificate>
              <clientCertificate>
                <location><host>modern.mtls.example</host><port>443</port></location>
                <file>/tmp/client-cert.pem</file>
                <keyFile>/tmp/client-key.pem</keyFile>
                <enabled>true</enabled>
              </clientCertificate>
            </certificates>
          </clientCertificates>
        </charles-export>"#;

        let (cfg, report) = import_charles_xml(xml).unwrap();
        assert_eq!(report.block_list_imported, 1);
        assert_eq!(report.allow_list_imported, 1);
        assert_eq!(report.dns_spoofing_imported, 1);
        assert_eq!(report.no_caching_imported, 1);
        assert_eq!(report.mirror_imported, 1);
        assert_eq!(report.reverse_proxies_imported, 1);
        assert_eq!(report.client_certs_imported, 1);
        assert!(report.warnings.iter().any(|w| w.contains("openssl pkcs12")));
        assert_eq!(cfg.dns_spoofing.rules[0].address, "127.0.0.1");
        assert!(cfg.reverse_proxies[0].preserve_host);
        assert_eq!(cfg.allow_list_action, BlockAction::CloseConnection);

        let engine = RuleEngine::new(cfg).unwrap();
        let test_res = engine
            .test_url_match("GET", "https://api.staging.example/v1/x", &[])
            .unwrap();
        assert_eq!(test_res.dns_spoofed_target.as_deref(), Some("127.0.0.1"));
        assert!(test_res.allow_list_blocked);
    }
}
