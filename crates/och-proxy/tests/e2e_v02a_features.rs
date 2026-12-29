use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use och_cert::CertificateAuthority;
use och_core::FlowState;
use och_proxy::{
    ProxyConfig, ProxyExtensions, ProxyServer, RuleBasedTrafficInterceptor, UpstreamProxyConfig,
    sanitize_mirror_target_path,
};
use och_rules::{
    AllowListRule, BlockAction, BlockListRule, ClientCertRule, DnsSpoofRule, DnsSpoofingConfig,
    LocationPattern, MirrorConfig, MirrorRule, NoCachingConfig, RuleEngine, RuleMatcher,
    RuleSetConfig, SslProxyingConfig,
};
use och_storage::{StorageConfig, StorageEngine};
use och_tls::{ClientHelloSniffer, RustlsUpstreamProvider};
use rustls::crypto::aws_lc_rs;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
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

async fn read_http_response<S: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
) -> (String, Vec<String>, String) {
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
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
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body).await;
    }
    (
        status_line.trim().to_string(),
        headers,
        String::from_utf8_lossy(&body).into_owned(),
    )
}

async fn spawn_echo_http_origin(
    captured_headers: Arc<Mutex<Vec<String>>>,
    response_body: String,
    cache_headers: bool,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let captured = Arc::clone(&captured_headers);
            let body = response_body.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut hdrs = Vec::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let t = line.trim_end_matches(['\r', '\n']);
                    if t.is_empty() {
                        break;
                    }
                    hdrs.push(t.to_string());
                }
                captured.lock().await.extend(hdrs);
                let extra = if cache_headers {
                    "ETag: \"v1\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nExpires: Thu, 01 Jan 2030 00:00:00 GMT\r\n"
                } else {
                    ""
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                let _ = reader.get_mut().flush().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn e2e_block_list_allow_list_reject_status_and_close_connection() {
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin = spawn_echo_http_origin(Arc::clone(&seen), "origin-ok".to_string(), false).await;

    let rules = Arc::new(
        RuleEngine::new(RuleSetConfig {
            block_list_enabled: true,
            block_list: vec![
                BlockListRule {
                    id: "bl-status".into(),
                    name: "Reject secret".into(),
                    enabled: true,
                    matcher: RuleMatcher {
                        host: Some("api.allow.test".into()),
                        path: Some("/secret/*".into()),
                        ..RuleMatcher::default()
                    },
                    action: BlockAction::RejectStatus {
                        status_code: 451,
                        message: "blocked-by-policy".into(),
                    },
                },
                BlockListRule {
                    id: "bl-drop".into(),
                    name: "Drop evil".into(),
                    enabled: true,
                    matcher: RuleMatcher {
                        path: Some("/drop".into()),
                        ..RuleMatcher::default()
                    },
                    action: BlockAction::CloseConnection,
                },
            ],
            allow_list_enabled: true,
            allow_list_action: BlockAction::RejectStatus {
                status_code: 403,
                message: "not-in-allowlist".into(),
            },
            allow_list: vec![AllowListRule {
                id: "al-1".into(),
                name: "Allow host".into(),
                enabled: true,
                matcher: RuleMatcher {
                    host: Some("api.allow.test".into()),
                    ..RuleMatcher::default()
                },
            }],
            dns_spoofing: DnsSpoofingConfig {
                enabled: true,
                rules: vec![DnsSpoofRule {
                    id: "dns-1".into(),
                    enabled: true,
                    host: "api.allow.test".into(),
                    address: "127.0.0.1".into(),
                }],
            },
            ..RuleSetConfig::default()
        })
        .unwrap(),
    );

    let ca = Arc::new(CertificateAuthority::generate("ACL E2E CA").unwrap());
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        ca,
        Arc::new(RustlsUpstreamProvider::new()),
        Arc::new(RuleBasedTrafficInterceptor::new(rules, true)),
        storage.clone(),
    )
    .await
    .unwrap();

    // 1. Allowed host + non-blocked path succeeds.
    let s = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    let mut r = BufReader::new(s);
    r.get_mut()
        .write_all(
            format!(
                "GET http://api.allow.test:{}/ok HTTP/1.1\r\nHost: api.allow.test:{}\r\nConnection: close\r\n\r\n",
                origin.port(),
                origin.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (st, _, body) = read_http_response(&mut r).await;
    assert!(st.starts_with("HTTP/1.1 200"), "got {st}");
    assert_eq!(body, "origin-ok");

    // 2. Block List overrides Allow List with RejectStatus 451.
    let s = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    let mut r = BufReader::new(s);
    r.get_mut()
        .write_all(
            format!(
                "GET http://api.allow.test:{}/secret/token HTTP/1.1\r\nHost: api.allow.test:{}\r\nConnection: close\r\n\r\n",
                origin.port(),
                origin.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (st, _, body) = read_http_response(&mut r).await;
    assert!(st.starts_with("HTTP/1.1 451"), "got {st}");
    assert_eq!(body, "blocked-by-policy");

    // 3. Block List CloseConnection drops socket with zero response bytes.
    let mut s = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    s.write_all(
        format!(
            "GET http://api.allow.test:{}/drop HTTP/1.1\r\nHost: api.allow.test:{}\r\nConnection: close\r\n\r\n",
            origin.port(),
            origin.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let res = s.read_to_end(&mut buf).await;
    assert!(res.is_err() || buf.is_empty(), "expected abrupt drop, got: {buf:?}");

    // 4. Non-whitelisted host rejected by Allow List.
    let s = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    let mut r = BufReader::new(s);
    r.get_mut()
        .write_all(
            format!(
                "GET http://denied.other.test:{}/x HTTP/1.1\r\nHost: denied.other.test:{}\r\nConnection: close\r\n\r\n",
                origin.port(),
                origin.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (st, _, body) = read_http_response(&mut r).await;
    assert!(st.starts_with("HTTP/1.1 403"), "got {st}");
    assert_eq!(body, "not-in-allowlist");

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_no_caching_strips_conditional_and_cache_headers_both_sides() {
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin = spawn_echo_http_origin(Arc::clone(&seen), "fresh".to_string(), true).await;

    let rules = Arc::new(
        RuleEngine::new(RuleSetConfig {
            no_caching: NoCachingConfig::for_hosts(vec![LocationPattern::new("127.0.0.1", None)]),
            ..RuleSetConfig::default()
        })
        .unwrap(),
    );

    let ca = Arc::new(CertificateAuthority::generate("NoCache CA").unwrap());
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        ca,
        Arc::new(RustlsUpstreamProvider::new()),
        Arc::new(RuleBasedTrafficInterceptor::new(rules, true)),
        storage.clone(),
    )
    .await
    .unwrap();

    let s = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    let mut r = BufReader::new(s);
    let req = format!(
        "GET http://127.0.0.1:{}/asset.js HTTP/1.1\r\n\
Host: 127.0.0.1:{}\r\n\
If-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n\
If-None-Match: \"old\"\r\n\
Connection: close\r\n\r\n",
        origin.port(),
        origin.port()
    );
    r.get_mut().write_all(req.as_bytes()).await.unwrap();
    let (st, res_hdrs, body) = read_http_response(&mut r).await;
    assert!(
        st.starts_with("HTTP/1.1 200"),
        "unexpected status: {st}, body: {body}"
    );
    assert_eq!(body, "fresh");

    let origin_hdrs = seen.lock().await.clone();
    assert!(!origin_hdrs.iter().any(|h| h.to_ascii_lowercase().starts_with("if-modified-since:")));
    assert!(!origin_hdrs.iter().any(|h| h.to_ascii_lowercase().starts_with("if-none-match:")));
    assert!(origin_hdrs.iter().any(|h| h.eq_ignore_ascii_case("pragma: no-cache")));
    assert!(origin_hdrs.iter().any(|h| h.eq_ignore_ascii_case("cache-control: no-cache")));

    assert!(!res_hdrs.iter().any(|h| h.to_ascii_lowercase().starts_with("etag:")));
    assert!(!res_hdrs.iter().any(|h| h.to_ascii_lowercase().starts_with("last-modified:")));
    assert!(!res_hdrs.iter().any(|h| h.to_ascii_lowercase().starts_with("expires:")));
    assert!(res_hdrs.iter().any(|h| h.eq_ignore_ascii_case("cache-control: no-cache, no-store, must-revalidate")));
    assert!(res_hdrs.iter().any(|h| h.eq_ignore_ascii_case("pragma: no-cache")));

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_dns_spoofing_redirects_dial_preserving_host_and_tls_sni() {
    let dir = tempfile::tempdir().unwrap();
    let origin_ca = Arc::new(CertificateAuthority::generate("Spoof Origin CA").unwrap());
    let proxy_ca = Arc::new(CertificateAuthority::generate("Spoof Proxy CA").unwrap());

    let spoof_host = "spoofed.prod.example";
    let leaf = origin_ca.issue_leaf_uncached(spoof_host).unwrap();
    let key = aws_lc_rs::sign::any_ecdsa_type(&leaf.private_key_der()).unwrap();
    let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![leaf.cert_der], key));
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCertResolver(certified)));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));

    let seen_sni = Arc::new(Mutex::new(None::<String>));
    let seen_host = Arc::new(Mutex::new(None::<String>));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_origin_port = listener.local_addr().unwrap().port();
    let sni_ref = Arc::clone(&seen_sni);
    let host_ref = Arc::clone(&seen_host);
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok((Some(ch), prefixed)) =
                ClientHelloSniffer::sniff_client_hello(tcp, Duration::from_secs(2)).await
        {
            *sni_ref.lock().await = ch.sni;
            if let Ok(tls) = acceptor.accept(prefixed).await {
                let mut reader = BufReader::new(tls);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let t = line.trim_end_matches(['\r', '\n']);
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':')
                        && k.trim().eq_ignore_ascii_case("host")
                    {
                        *host_ref.lock().await = Some(v.trim().to_string());
                    }
                }
                let body = "spoof-https-ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                let _ = reader.get_mut().flush().await;
            }
        }
    });

    let rules = Arc::new(
        RuleEngine::new(RuleSetConfig {
            ssl_proxying: SslProxyingConfig {
                enabled: true,
                include: vec![LocationPattern::new(spoof_host, None)],
                exclude: Vec::new(),
            },
            dns_spoofing: DnsSpoofingConfig {
                enabled: true,
                rules: vec![DnsSpoofRule {
                    id: "dns-1".into(),
                    enabled: true,
                    host: "*.prod.example".into(),
                    address: "127.0.0.1".into(),
                }],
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
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        Arc::clone(&proxy_ca),
        upstream,
        Arc::new(RuleBasedTrafficInterceptor::new(rules, true)),
        storage.clone(),
    )
    .await
    .unwrap();

    let mut tcp = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    tcp.write_all(
        format!("CONNECT {spoof_host}:{https_origin_port} HTTP/1.1\r\nHost: {spoof_host}:{https_origin_port}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut b = [0u8; 64];
    let n = tcp.read(&mut b).await.unwrap();
    assert!(String::from_utf8_lossy(&b[..n]).starts_with("HTTP/1.1 200"));

    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca.ca_cert_der().clone()).unwrap();
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tls = TlsConnector::from(Arc::new(client_cfg))
        .connect(ServerName::try_from(spoof_host.to_string()).unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(
        format!("GET /v1/test HTTP/1.1\r\nHost: {spoof_host}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut reader = BufReader::new(tls);
    let (st, _, body) = read_http_response(&mut reader).await;
    assert!(
        st.starts_with("HTTP/1.1 200"),
        "unexpected status: {st}, body: {body}"
    );
    assert_eq!(body, "spoof-https-ok");
    assert_eq!(seen_sni.lock().await.as_deref(), Some(spoof_host));
    assert_eq!(seen_host.lock().await.as_deref(), Some(spoof_host));

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_mirror_writes_async_blocks_traversal_and_enforces_max_file_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let mirror_root = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror_root).unwrap();

    // Verify traversal guard rejects literal, backslash, and percent-encoded traversal.
    assert!(sanitize_mirror_target_path(&mirror_root, "a.test", "/../../etc/passwd").is_err());
    assert!(sanitize_mirror_target_path(&mirror_root, "a.test", r"/..\secret.txt").is_err());
    assert!(sanitize_mirror_target_path(&mirror_root, "a.test", "/%2e%2e/escape.txt").is_err());
    assert!(sanitize_mirror_target_path(&mirror_root, "../../evil", "/ok.txt").is_err());
    let safe = sanitize_mirror_target_path(&mirror_root, "api.test", "/v1/data.json?token=1").unwrap();
    assert_eq!(safe, mirror_root.join("api.test").join("v1").join("data.json"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
                let body = if req_line.contains("/huge") {
                    "X".repeat(2048)
                } else {
                    "mirrored-payload-ok".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                let _ = reader.get_mut().flush().await;
            });
        }
    });

    let rules = Arc::new(
        RuleEngine::new(RuleSetConfig {
            mirror: MirrorConfig {
                enabled: true,
                output_dir: Some(mirror_root.clone()),
                only_selected_locations: true,
                rules: vec![MirrorRule {
                    id: "mr-1".into(),
                    name: "local".into(),
                    enabled: true,
                    matcher: RuleMatcher {
                        host: Some("127.0.0.1".into()),
                        ..RuleMatcher::default()
                    },
                }],
                max_file_bytes: 512,
            },
            ..RuleSetConfig::default()
        })
        .unwrap(),
    );

    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let ca = Arc::new(CertificateAuthority::generate("Mirror CA").unwrap());
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        ca,
        Arc::new(RustlsUpstreamProvider::new()),
        Arc::new(RuleBasedTrafficInterceptor::new(rules, true)),
        storage.clone(),
    )
    .await
    .unwrap();

    for path in ["/v1/small.txt", "/v1/huge.txt", "/%2e%2e/escaped.txt"] {
        let s = TcpStream::connect(proxy.listen_addr()).await.unwrap();
        let mut r = BufReader::new(s);
        r.get_mut()
            .write_all(
                format!(
                    "GET http://127.0.0.1:{origin_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let (st, _, _) = read_http_response(&mut r).await;
        assert!(st.starts_with("HTTP/1.1 200"), "unexpected status: {st}");
    }

    let expected = mirror_root.join("127.0.0.1").join("v1").join("small.txt");
    for _ in 0..50 {
        if expected.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(std::fs::read_to_string(&expected).unwrap(), "mirrored-payload-ok");
    assert!(!mirror_root.join("127.0.0.1").join("v1").join("huge.txt").exists());
    assert!(!dir.path().join("escaped.txt").exists());
    assert!(!mirror_root.join("escaped.txt").exists());

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_socks5_inbound_routes_http_and_https_mitm() {
    let dir = tempfile::tempdir().unwrap();
    let seen_http = Arc::new(Mutex::new(Vec::new()));
    let http_origin = spawn_echo_http_origin(Arc::clone(&seen_http), "socks5-http-ok".into(), false).await;

    let origin_ca = Arc::new(CertificateAuthority::generate("SOCKS5 Origin CA").unwrap());
    let proxy_ca = Arc::new(CertificateAuthority::generate("SOCKS5 Proxy CA").unwrap());
    let leaf = origin_ca.issue_leaf_uncached("localhost").unwrap();
    let key = aws_lc_rs::sign::any_ecdsa_type(&leaf.private_key_der()).unwrap();
    let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![leaf.cert_der], key));
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCertResolver(certified)));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_port = https_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = https_listener.accept().await
            && let Ok(tls) = acceptor.accept(tcp).await
        {
            let mut r = BufReader::new(tls);
            loop {
                let mut l = String::new();
                if r.read_line(&mut l).await.unwrap_or(0) == 0 || l == "\r\n" {
                    break;
                }
            }
            let body = "socks5-mitm-ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = r.get_mut().write_all(resp.as_bytes()).await;
            let _ = r.get_mut().flush().await;
        }
    });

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
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        Arc::clone(&proxy_ca),
        upstream,
        Arc::new(RuleBasedTrafficInterceptor::new(rules, true)),
        storage.clone(),
    )
    .await
    .unwrap();

    // Helper for RFC 1928 SOCKS5 CONNECT to loopback port.
    async fn socks5_connect_domain(proxy_addr: SocketAddr, host: &str, port: u16) -> TcpStream {
        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut rep = [0u8; 2];
        tcp.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&port.to_be_bytes());
        tcp.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0..2], [0x05, 0x00]);
        tcp
    }

    // 1. Plain HTTP over SOCKS5 inbound
    let mut s_http = socks5_connect_domain(proxy.listen_addr(), "127.0.0.1", http_origin.port()).await;
    s_http
        .write_all(b"GET /hello-socks HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut r_http = BufReader::new(s_http);
    let (st, _, body) = read_http_response(&mut r_http).await;
    assert!(
        st.starts_with("HTTP/1.1 200"),
        "unexpected status: {st}, body: {body}"
    );
    assert_eq!(body, "socks5-http-ok");

    // 2. HTTPS MITM over SOCKS5 inbound
    let s_tls = socks5_connect_domain(proxy.listen_addr(), "localhost", https_port).await;
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca.ca_cert_der().clone()).unwrap();
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tls = TlsConnector::from(Arc::new(client_cfg))
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), s_tls)
        .await
        .unwrap();
    tls.write_all(b"GET /mitm-socks HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut r_tls = BufReader::new(tls);
    let (st2, _, body2) = read_http_response(&mut r_tls).await;
    assert!(st2.starts_with("HTTP/1.1 200"));
    assert_eq!(body2, "socks5-mitm-ok");

    for _ in 0..50 {
        if storage.l1().len() >= 2
            && storage
                .list_summaries()
                .iter()
                .filter(|s| s.state == FlowState::Completed)
                .count()
                >= 2
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let summaries = storage.list_summaries();
    assert_eq!(summaries.len(), 2);
    assert!(summaries.iter().any(|s| s.path == "/hello-socks"));
    assert!(summaries.iter().any(|s| s.path == "/mitm-socks" && s.mitm));

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_upstream_auth_http_basic_socks5_rfc1929_and_redacts_password() {
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin = spawn_echo_http_origin(Arc::clone(&seen), "authed-upstream-ok".into(), false).await;

    let expected_basic = format!("Basic {}", B64.encode(b"alice:p@ss:word"));

    // Mock HTTP proxy demanding Proxy-Authorization: Basic
    let http_up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_up_addr = http_up_listener.local_addr().unwrap();
    let exp_b = expected_basic.clone();
    tokio::spawn(async move {
        if let Ok((stream, _)) = http_up_listener.accept().await {
            let mut r = BufReader::new(stream);
            let mut req_line = String::new();
            let _ = r.read_line(&mut req_line).await;
            let mut got_auth = None;
            loop {
                let mut l = String::new();
                if r.read_line(&mut l).await.unwrap_or(0) == 0 || l == "\r\n" {
                    break;
                }
                if let Some((k, v)) = l.split_once(':')
                    && k.trim().eq_ignore_ascii_case("proxy-authorization")
                {
                    got_auth = Some(v.trim().to_string());
                }
            }
            if got_auth.as_deref() == Some(exp_b.as_str()) {
                let mut up = TcpStream::connect(origin).await.unwrap();
                up.write_all(b"GET /ok HTTP/1.1\r\nHost: origin\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy(&mut up, r.get_mut()).await;
            } else {
                let _ = r
                    .get_mut()
                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }
    });

    // Mock SOCKS5 proxy demanding RFC 1929 username/password auth (method 0x02)
    let socks_up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_up_addr = socks_up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut c, _)) = socks_up_listener.accept().await {
            let mut g = [0u8; 2];
            c.read_exact(&mut g).await.unwrap();
            let mut methods = vec![0u8; usize::from(g[1])];
            c.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&0x02));
            c.write_all(&[0x05, 0x02]).await.unwrap();

            let mut ver_ulen = [0u8; 2];
            c.read_exact(&mut ver_ulen).await.unwrap();
            assert_eq!(ver_ulen[0], 0x01);
            let mut user = vec![0u8; usize::from(ver_ulen[1])];
            c.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            c.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; usize::from(plen[0])];
            c.read_exact(&mut pass).await.unwrap();
            assert_eq!(user, b"alice");
            assert_eq!(pass, b"p@ss:word");
            c.write_all(&[0x01, 0x00]).await.unwrap();

            let mut head = [0u8; 4];
            c.read_exact(&mut head).await.unwrap();
            let mut len = [0u8; 1];
            c.read_exact(&mut len).await.unwrap();
            let mut dom = vec![0u8; usize::from(len[0])];
            c.read_exact(&mut dom).await.unwrap();
            let mut port = [0u8; 2];
            c.read_exact(&mut port).await.unwrap();
            c.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut up = TcpStream::connect(origin).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
        }
    });

    let http_up_cfg =
        UpstreamProxyConfig::parse(&format!("http://alice:p%40ss%3Aword@{http_up_addr}"))
            .unwrap()
            .unwrap();
    assert!(!format!("{http_up_cfg:?}").contains("p@ss:word"));
    assert!(!format!("{http_up_cfg}").contains("p%40ss"));
    assert!(http_up_cfg.display_redacted().contains("alice:***@"));

    let upstream_handle = Arc::new(parking_lot::RwLock::new(Some(http_up_cfg)));
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let ca = Arc::new(CertificateAuthority::generate("Auth Upstream CA").unwrap());
    let proxy = ProxyServer::bind_with_phase2_extensions(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        ca,
        Arc::new(RustlsUpstreamProvider::new()),
        Arc::new(RuleBasedTrafficInterceptor::new(Arc::new(RuleEngine::default()), true)),
        storage.clone(),
        None,
        Arc::new(parking_lot::Mutex::new(HashMap::new())),
        ProxyExtensions {
            upstream_proxy_handle: Some(Arc::clone(&upstream_handle)),
            ..ProxyExtensions::default()
        },
    )
    .await
    .unwrap();

    // 1. Authenticated HTTP upstream proxy
    let s1 = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    let mut r1 = BufReader::new(s1);
    r1.get_mut()
        .write_all(b"GET http://corp.example.test/ok HTTP/1.1\r\nHost: corp.example.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let (st1, _, b1) = read_http_response(&mut r1).await;
    assert!(st1.starts_with("HTTP/1.1 200"), "got {st1}");
    assert_eq!(b1, "authed-upstream-ok");

    // 2. Authenticated SOCKS5 RFC 1929 upstream proxy
    *upstream_handle.write() =
        UpstreamProxyConfig::parse(&format!("socks5://alice:p%40ss%3Aword@{socks_up_addr}"))
            .unwrap();
    let s2 = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    let mut r2 = BufReader::new(s2);
    r2.get_mut()
        .write_all(b"GET http://corp.example.test/ok HTTP/1.1\r\nHost: corp.example.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let (st2, _, b2) = read_http_response(&mut r2).await;
    assert!(st2.starts_with("HTTP/1.1 200"), "got {st2}");
    assert_eq!(b2, "authed-upstream-ok");

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_mtls_client_cert_rule_fails_without_cert_and_succeeds_with_pem() {
    let dir = tempfile::tempdir().unwrap();
    let server_ca = Arc::new(CertificateAuthority::generate("mTLS Server CA").unwrap());
    let client_ca = Arc::new(CertificateAuthority::generate("mTLS Client CA").unwrap());
    let proxy_ca = Arc::new(CertificateAuthority::generate("mTLS Proxy CA").unwrap());

    let mtls_host = "api.mtls.example";
    let srv_leaf = server_ca.issue_leaf_uncached(mtls_host).unwrap();
    let srv_key = aws_lc_rs::sign::any_ecdsa_type(&srv_leaf.private_key_der()).unwrap();
    let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![srv_leaf.cert_der], srv_key));

    let mut client_roots = RootCertStore::empty();
    client_roots.add(client_ca.ca_cert_der().clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::new(aws_lc_rs::default_provider()),
    )
    .build()
    .unwrap();

    let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(FixedCertResolver(certified)));
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let mut r = BufReader::new(tls);
                    loop {
                        let mut l = String::new();
                        if r.read_line(&mut l).await.unwrap_or(0) == 0 || l == "\r\n" {
                            break;
                        }
                    }
                    let body = "mtls-verified-ok";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = r.get_mut().write_all(resp.as_bytes()).await;
                    let _ = r.get_mut().flush().await;
                }
            });
        }
    });

    // Issue PEM client cert signed by client_ca.
    let cli_leaf = client_ca
        .issue_client_leaf_uncached("client-app.internal")
        .unwrap();
    let cert_path = dir.path().join("client-cert.pem");
    let key_path = dir.path().join("client-key.pem");
    std::fs::write(&cert_path, &cli_leaf.cert_pem).unwrap();
    std::fs::write(&key_path, &cli_leaf.key_pem).unwrap();

    // Start WITHOUT client cert rule -> handshake must fail.
    let rules = Arc::new(
        RuleEngine::new(RuleSetConfig {
            ssl_proxying: SslProxyingConfig {
                enabled: true,
                include: vec![LocationPattern::new("*.mtls.example", None)],
                exclude: Vec::new(),
            },
            dns_spoofing: DnsSpoofingConfig {
                enabled: true,
                rules: vec![DnsSpoofRule {
                    id: "dns-mtls".into(),
                    enabled: true,
                    host: mtls_host.into(),
                    address: "127.0.0.1".into(),
                }],
            },
            ..RuleSetConfig::default()
        })
        .unwrap(),
    );
    let upstream = Arc::new(
        RustlsUpstreamProvider::new()
            .with_extra_root_pem(server_ca.ca_cert_pem().as_bytes())
            .unwrap(),
    );
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        Arc::clone(&proxy_ca),
        upstream,
        Arc::new(RuleBasedTrafficInterceptor::new(Arc::clone(&rules), true)),
        storage.clone(),
    )
    .await
    .unwrap();

    let mut proxy_roots = RootCertStore::empty();
    proxy_roots.add(proxy_ca.ca_cert_der().clone()).unwrap();
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(proxy_roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    // Attempt 1: no client cert configured -> proxy cannot complete upstream mTLS handshake.
    let mut tcp1 = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    tcp1.write_all(
        format!("CONNECT {mtls_host}:{mtls_port} HTTP/1.1\r\nHost: {mtls_host}:{mtls_port}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = [0u8; 64];
    let _ = tcp1.read(&mut buf).await.unwrap();
    match connector
        .connect(ServerName::try_from(mtls_host.to_string()).unwrap(), tcp1)
        .await
    {
        Err(_) => {}
        Ok(mut tls1) => {
            tls1.write_all(
                format!("GET /secure HTTP/1.1\r\nHost: {mtls_host}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let mut raw1 = Vec::new();
            let _ = tls1.read_to_end(&mut raw1).await;
            let txt1 = String::from_utf8_lossy(&raw1);
            assert!(
                txt1.starts_with("HTTP/1.1 502") || txt1.is_empty(),
                "expected 502 Bad Gateway or closed stream without mTLS cert, got: {txt1}"
            );
            assert!(!txt1.contains("mtls-verified-ok"));
        }
    }

    // Clear auto-pinning from failed attempt & add wildcard ClientCertRule.
    rules.pinning().clear();
    rules
        .upsert_rule(och_rules::RuleEntry::ClientCert(ClientCertRule {
            id: "cc-mtls".into(),
            name: "mtls wildcard".into(),
            enabled: true,
            host: "*.mtls.example".into(),
            port: None,
            cert_path: Some(cert_path),
            key_path: Some(key_path),
            cert_pem: None,
            key_pem: None,
        }))
        .unwrap();

    // Attempt 2: mTLS succeeds!
    let mut tcp2 = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    tcp2.write_all(
        format!("CONNECT {mtls_host}:{mtls_port} HTTP/1.1\r\nHost: {mtls_host}:{mtls_port}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let _ = tcp2.read(&mut buf).await.unwrap();
    let mut tls2 = connector
        .connect(ServerName::try_from(mtls_host.to_string()).unwrap(), tcp2)
        .await
        .unwrap();
    tls2.write_all(
        format!("GET /secure HTTP/1.1\r\nHost: {mtls_host}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut r2 = BufReader::new(tls2);
    let (st, _, body) = read_http_response(&mut r2).await;
    assert!(
        st.starts_with("HTTP/1.1 200"),
        "unexpected status: {st}, body: {body}"
    );
    assert_eq!(body, "mtls-verified-ok");

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}
