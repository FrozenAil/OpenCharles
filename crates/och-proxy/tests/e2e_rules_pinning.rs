use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use och_cert::CertificateAuthority;
use och_core::{FlowState, HeaderPair, ViewportQuery};
use och_proxy::{ProxyConfig, ProxyServer, RuleBasedTrafficInterceptor};
use och_rules::{
    LocationPattern, MapLocalRule, MapRemoteRule, RewriteAction, RewriteActionKind, RewritePhase,
    RewriteRule, RuleEngine, RuleMatcher, RuleSetConfig, SslDecision, SslProxyingConfig, TextMatch,
};
use och_storage::{StorageConfig, StorageEngine};
use och_tls::RustlsUpstreamProvider;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Debug)]
struct FixedCertResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

async fn spawn_https_origin(origin_ca: Arc<CertificateAuthority>, host: &str) -> SocketAddr {
    let leaf = origin_ca.issue_leaf_uncached(host).unwrap();
    let key = aws_lc_rs::sign::any_ecdsa_type(&leaf.private_key_der()).unwrap();
    let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![leaf.cert_der], key));
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCertResolver(certified)));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let mut reader = BufReader::new(tls);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        if line.trim().is_empty() {
                            break;
                        }
                    }
                    let body = r#"{"origin":"pinned-ok"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                    let _ = reader.get_mut().shutdown().await;
                }
            });
        }
    });
    addr
}

async fn spawn_http_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut first = String::new();
                if reader.read_line(&mut first).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut headers = Vec::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    headers.push(trimmed.to_string());
                }
                let body = format!(
                    r#"{{"line":"{}","has_rw_hdr":{}}}"#,
                    first.trim(),
                    headers.iter().any(|h| h.eq_ignore_ascii_case("x-rule-req: active"))
                );
                let resp = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                let _ = reader.get_mut().flush().await;
            });
        }
    });
    addr
}

fn tls_connector_trusting(ca: &CertificateAuthority) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_cert_der().clone()).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

async fn connect_via_proxy(proxy_addr: SocketAddr, host: &str, port: u16) -> TcpStream {
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tcp.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    tcp
}

#[tokio::test]
async fn adaptive_pinning_auto_bypasses_after_two_rejected_mitm_handshakes() {
    let dir = tempfile::tempdir().unwrap();
    let origin_ca = Arc::new(CertificateAuthority::generate("Pinned Origin CA").unwrap());
    let proxy_ca = Arc::new(CertificateAuthority::generate("Untrusted Proxy CA").unwrap());
    let origin_addr = spawn_https_origin(Arc::clone(&origin_ca), "localhost").await;

    let rules = Arc::new(
        RuleEngine::new(RuleSetConfig {
            ssl_proxying: SslProxyingConfig {
                enabled: true,
                include: vec![LocationPattern::new("localhost", None)],
                exclude: Vec::new(),
            },
            ..RuleSetConfig::default()
        })
        .unwrap(),
    );

    let upstream = Arc::new(
        RustlsUpstreamProvider::new()
            .with_extra_root_pem(origin_ca.ca_cert_pem().as_bytes())
            .unwrap(),
    );
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let interceptor = Arc::new(RuleBasedTrafficInterceptor::new(Arc::clone(&rules), true));
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            strip_alt_svc: true,
            ..ProxyConfig::default()
        },
        Arc::clone(&proxy_ca),
        upstream,
        interceptor,
        storage.clone(),
    )
    .await
    .unwrap();

    // Client strictly trusts ONLY origin_ca (simulating SSL Pinning rejecting proxy_ca).
    let pinned_client = tls_connector_trusting(&origin_ca);

    // Attempt 1 & 2 fail MITM TLS handshake and trigger adaptive pinning circuit breaker.
    for attempt in 1..=2 {
        let tcp = connect_via_proxy(proxy.listen_addr(), "localhost", origin_addr.port()).await;
        let res = pinned_client
            .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
            .await;
        assert!(res.is_err(), "attempt {attempt} should fail MITM cert check");
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    assert_eq!(
        rules.decide_ssl_proxying("localhost", origin_addr.port()),
        SslDecision::BypassPinned
    );

    // Attempt 3 succeeds transparently as a pinned passthrough tunnel!
    let tcp3 = connect_via_proxy(proxy.listen_addr(), "localhost", origin_addr.port()).await;
    let mut tls3 = pinned_client
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp3)
        .await
        .expect("3rd attempt must succeed via auto-pinned passthrough tunnel");
    tls3.write_all(b"GET /check HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tls3.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.contains("pinned-ok"), "got: {resp_str}");

    tokio::time::sleep(Duration::from_millis(60)).await;
    storage.flush().await.unwrap();
    let snap = storage.query_viewport_sync(&ViewportQuery::default());
    assert!(snap.rows.iter().any(|r| r.state == FlowState::Tunneled));

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn proxy_executes_map_local_map_remote_and_rewrite_rules() {
    let dir = tempfile::tempdir().unwrap();
    let origin_addr = spawn_http_origin().await;

    let rules = Arc::new(
        RuleEngine::new(RuleSetConfig {
            map_local: vec![MapLocalRule {
                id: "ml-1".to_string(),
                name: "Mock endpoint".to_string(),
                enabled: true,
                matcher: RuleMatcher {
                    path: Some("/mock/*".to_string()),
                    ..RuleMatcher::default()
                },
                local_path: None,
                inline_body: Some(r#"{"mocked":true}"#.to_string()),
                inline_body_b64: None,
                status: 201,
                content_type: None,
                headers: vec![HeaderPair::new("X-Local-Mock", "hit")],
            }],
            map_remote: vec![MapRemoteRule {
                id: "mr-1".to_string(),
                name: "Route virtual host to local origin".to_string(),
                enabled: true,
                matcher: RuleMatcher {
                    host: Some("virtual.service.local".to_string()),
                    path: Some("/remote/*".to_string()),
                    ..RuleMatcher::default()
                },
                dest_scheme: Some("http".to_string()),
                dest_host: Some("127.0.0.1".to_string()),
                dest_port: Some(origin_addr.port()),
                dest_path: Some("/backend/*".to_string()),
                dest_query: None,
                preserve_host: false,
                preserve_header_case: true,
            }],
            rewrite: vec![RewriteRule {
                id: "rw-1".to_string(),
                name: "Inject req header and fix 502 -> 200".to_string(),
                enabled: true,
                matcher: RuleMatcher {
                    host: Some("virtual.service.local".to_string()),
                    ..RuleMatcher::default()
                },
                actions: vec![
                    RewriteAction {
                        phase: RewritePhase::Request,
                        enabled: true,
                        action: RewriteActionKind::AddHeader {
                            name: "X-Rule-Req".to_string(),
                            value: "active".to_string(),
                        },
                    },
                    RewriteAction {
                        phase: RewritePhase::Response,
                        enabled: true,
                        action: RewriteActionKind::SetStatusCode {
                            from: Some(502),
                            to: 200,
                        },
                    },
                    RewriteAction {
                        phase: RewritePhase::Response,
                        enabled: true,
                        action: RewriteActionKind::RewriteBody {
                            match_spec: TextMatch {
                                pattern: "/backend/".to_string(),
                                is_regex: false,
                            },
                            replace_with: "/rewritten/".to_string(),
                        },
                    },
                ],
            }],
            ..RuleSetConfig::default()
        })
        .unwrap(),
    );

    let ca = Arc::new(CertificateAuthority::generate("Rules E2E CA").unwrap());
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            strip_alt_svc: true,
            ..ProxyConfig::default()
        },
        ca,
        Arc::new(RustlsUpstreamProvider::new()),
        Arc::new(RuleBasedTrafficInterceptor::new(rules, true)),
        storage.clone(),
    )
    .await
    .unwrap();

    // 1. Map Local
    let mut s1 = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    s1.write_all(b"GET http://any.invalid/mock/orders HTTP/1.1\r\nHost: any.invalid\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf1 = Vec::new();
    s1.read_to_end(&mut buf1).await.unwrap();
    let resp1 = String::from_utf8_lossy(&buf1);
    assert!(resp1.starts_with("HTTP/1.1 201"), "got: {resp1}");
    assert!(resp1.contains("X-Local-Mock: hit") || resp1.to_ascii_lowercase().contains("x-local-mock: hit"));
    assert!(resp1.contains(r#"{"mocked":true}"#));

    // 2. Map Remote + Request/Response Rewrite
    let mut s2 = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    s2.write_all(
        b"GET http://virtual.service.local/remote/ping HTTP/1.1\r\nHost: virtual.service.local\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf2 = Vec::new();
    s2.read_to_end(&mut buf2).await.unwrap();
    let resp2 = String::from_utf8_lossy(&buf2);
    assert!(resp2.starts_with("HTTP/1.1 200"), "status should be rewritten 502->200, got: {resp2}");
    assert!(resp2.contains("/rewritten/ping"), "path body should be rewritten, got: {resp2}");
    assert!(resp2.contains(r#""has_rw_hdr":true"#), "request header rewrite missing, got: {resp2}");

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}
