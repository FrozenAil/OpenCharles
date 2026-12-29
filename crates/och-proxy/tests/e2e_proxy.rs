use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use och_cert::CertificateAuthority;
use och_core::{FlowState, ViewportQuery};
use och_proxy::{ProxyConfig, ProxyServer, default_interceptor};
use och_storage::{StorageConfig, StorageEngine};
use och_tls::RustlsUpstreamProvider;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::{TlsAcceptor, TlsConnector};

async fn spawn_raw_http_origin(
    seen_raw_headers: Arc<Mutex<Vec<String>>>,
    include_alt_svc: bool,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_raw_headers);
            tokio::spawn(async move {
                serve_raw_http1_stream(stream, seen, include_alt_svc).await;
            });
        }
    });
    addr
}

async fn spawn_raw_https_origin(
    origin_ca: Arc<CertificateAuthority>,
    host: &str,
    seen_raw_headers: Arc<Mutex<Vec<String>>>,
    include_alt_svc: bool,
) -> SocketAddr {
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
            let seen = Arc::clone(&seen_raw_headers);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    serve_raw_http1_stream(tls, seen, include_alt_svc).await;
                }
            });
        }
    });
    addr
}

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

async fn serve_raw_http1_stream<S>(
    stream: S,
    seen_raw_headers: Arc<Mutex<Vec<String>>>,
    include_alt_svc: bool,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    loop {
        let mut request_line = String::new();
        match reader.read_line(&mut request_line).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if request_line.trim().is_empty() {
            continue;
        }
        let mut headers = Vec::new();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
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
        if content_length > 0 && reader.read_exact(&mut body).await.is_err() {
            break;
        }
        let client_wants_close = headers.iter().any(|h| {
            h.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("connection")
                    && v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("close"))
            })
        });
        seen_raw_headers.lock().await.extend(headers);

        let body_str = String::from_utf8_lossy(&body);
        let resp_body = format!(
            "{{\"method_line\":\"{}\",\"echo\":\"{}\"}}",
            request_line.trim(),
            body_str
        );
        let conn_hdr = if client_wants_close {
            "close"
        } else {
            "keep-alive"
        };
        let alt_svc_hdr = if include_alt_svc {
            "Alt-Svc: h3=\":443\"; ma=86400\r\n"
        } else {
            ""
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/json\r\n\
             X-Server-MixedCase: Kept-Intact\r\n\
             {alt_svc_hdr}\
             Content-Length: {}\r\n\
             Connection: {conn_hdr}\r\n\
             \r\n\
             {}",
            resp_body.len(),
            resp_body
        );
        if reader.get_mut().write_all(response.as_bytes()).await.is_err() {
            break;
        }
        let _ = reader.get_mut().flush().await;
        if client_wants_close {
            let _ = reader.get_mut().shutdown().await;
            break;
        }
    }
}

async fn read_raw_http_response<S>(reader: &mut BufReader<S>) -> (String, Vec<String>, String)
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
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
        reader.read_exact(&mut body).await.unwrap();
    }
    (
        status_line.trim().to_string(),
        headers,
        String::from_utf8(body).unwrap(),
    )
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

async fn wait_for_flows(storage: &StorageEngine, expected: usize) {
    for _ in 0..100 {
        if storage.l1().len() >= expected {
            let done = storage
                .list_summaries()
                .iter()
                .filter(|s| {
                    s.state == FlowState::Completed
                        || (s.state == FlowState::Tunneled && (s.req_bytes > 0 || s.res_bytes > 0))
                })
                .count();
            if done >= expected {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn e2e_http_get_and_post_recorded_in_l1_l2_l3() {
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin = spawn_raw_http_origin(Arc::clone(&seen), false).await;

    let ca = Arc::new(CertificateAuthority::generate("OpenCharles E2E CA").unwrap());
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            strip_alt_svc: true,
            ..ProxyConfig::default()
        },
        Arc::clone(&ca),
        Arc::new(RustlsUpstreamProvider::new()),
        default_interceptor(&[], true).unwrap(),
        storage.clone(),
    )
    .await
    .unwrap();

    let stream = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    let mut reader = BufReader::new(stream);

    // GET
    let get_req = format!(
        "GET http://127.0.0.1:{}/items HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive\r\n\r\n",
        origin.port(),
        origin.port()
    );
    reader.get_mut().write_all(get_req.as_bytes()).await.unwrap();
    let (st1, _, body1) = read_raw_http_response(&mut reader).await;
    assert!(st1.starts_with("HTTP/1.1 200"));
    assert!(body1.contains("/items"));

    // POST
    let payload = r#"{"hello":"opencharles"}"#;
    let post_req = format!(
        "POST http://127.0.0.1:{}/submit HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        origin.port(),
        origin.port(),
        payload.len(),
        payload
    );
    reader.get_mut().write_all(post_req.as_bytes()).await.unwrap();
    let (st2, _, body2) = read_raw_http_response(&mut reader).await;
    assert!(st2.starts_with("HTTP/1.1 200"));
    assert!(body2.contains("opencharles"));

    wait_for_flows(&storage, 2).await;
    storage.flush().await.unwrap();

    let snap = storage.query_viewport_sync(&ViewportQuery::default());
    assert_eq!(snap.total_flows, 2);
    let post_flow = snap.rows.iter().find(|r| r.method == "POST").unwrap();
    assert_eq!(post_flow.status, Some(200));
    assert_eq!(post_flow.req_bytes, payload.len() as u64);

    let detail = storage.get_flow_detail(post_flow.id).await.unwrap().unwrap();
    let req_handle = detail.request_body.unwrap();
    let stored_req = storage.l3().read_slice(&req_handle, 0, 1024).unwrap();
    assert_eq!(stored_req.as_ref(), payload.as_bytes());
    let res_handle = detail.response_body.unwrap();
    let stored_res = storage.l3().read_slice(&res_handle, 0, 1024).unwrap();
    assert_eq!(stored_res.as_ref(), body2.as_bytes());

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_https_mitm_preserves_header_case_and_records_bodies() {
    let dir = tempfile::tempdir().unwrap();
    let origin_ca = Arc::new(CertificateAuthority::generate("Origin Test CA").unwrap());
    let proxy_ca = Arc::new(CertificateAuthority::generate("OpenCharles Proxy CA").unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin = spawn_raw_https_origin(Arc::clone(&origin_ca), "localhost", Arc::clone(&seen), true).await;

    let upstream = Arc::new(
        RustlsUpstreamProvider::new()
            .with_extra_root_pem(origin_ca.ca_cert_pem().as_bytes())
            .unwrap(),
    );
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            strip_alt_svc: true,
            ..ProxyConfig::default()
        },
        Arc::clone(&proxy_ca),
        upstream,
        default_interceptor(&["localhost".to_string()], true).unwrap(),
        storage.clone(),
    )
    .await
    .unwrap();

    let mut tcp = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    let connect = format!("CONNECT localhost:{}\x20HTTP/1.1\r\nHost: localhost:{}\r\n\r\n", origin.port(), origin.port());
    tcp.write_all(connect.as_bytes()).await.unwrap();
    let mut connect_buf = [0u8; 64];
    let n = tcp.read(&mut connect_buf).await.unwrap();
    let connect_resp = String::from_utf8_lossy(&connect_buf[..n]);
    assert!(connect_resp.starts_with("HTTP/1.1 200"));

    // Client trusts ONLY proxy_ca, proving MITM decryption.
    let tls_stream = tls_connector_trusting(&proxy_ca)
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
        .await
        .unwrap();
    let mut reader = BufReader::new(tls_stream);

    let payload = "mitm-secret-payload";
    let req = format!(
        "POST /v1/echo HTTP/1.1\r\nHost: localhost:{}\r\nX-Custom-MixedCase: Value-123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        origin.port(),
        payload.len(),
        payload
    );
    reader.get_mut().write_all(req.as_bytes()).await.unwrap();
    let (status_line, resp_headers, resp_body) = read_raw_http_response(&mut reader).await;
    assert!(status_line.starts_with("HTTP/1.1 200"));
    assert!(resp_body.contains(payload));
    assert!(
        resp_headers.iter().any(|h| h == "X-Server-MixedCase: Kept-Intact"),
        "response mixed-case header must be preserved verbatim, got: {resp_headers:?}"
    );
    assert!(
        !resp_headers
            .iter()
            .any(|h| h.to_ascii_lowercase().starts_with("alt-svc:")),
        "Alt-Svc must be stripped by default, got: {resp_headers:?}"
    );

    let origin_headers = seen.lock().await.clone();
    assert!(
        origin_headers.iter().any(|h| h == "X-Custom-MixedCase: Value-123"),
        "request mixed-case header must be preserved verbatim at origin, got: {origin_headers:?}"
    );

    wait_for_flows(&storage, 1).await;
    storage.flush().await.unwrap();
    let snap = storage.query_viewport_sync(&ViewportQuery::default());
    assert_eq!(snap.total_flows, 1);
    assert!(snap.rows[0].mitm);
    let detail = storage.get_flow_detail(snap.rows[0].id).await.unwrap().unwrap();
    assert!(detail.tls.as_ref().and_then(|t| t.ja3_hash.as_deref()).is_some());
    let req_bytes = storage
        .l3()
        .read_slice(&detail.request_body.unwrap(), 0, 1024)
        .unwrap();
    assert_eq!(req_bytes.as_ref(), payload.as_bytes());

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_https_passthrough_tunnel_records_bytes_without_mitm() {
    let dir = tempfile::tempdir().unwrap();
    let origin_ca = Arc::new(CertificateAuthority::generate("Origin Only CA").unwrap());
    let proxy_ca = Arc::new(CertificateAuthority::generate("Untrusted Proxy CA").unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin = spawn_raw_https_origin(Arc::clone(&origin_ca), "localhost", Arc::clone(&seen), false).await;

    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    // Empty MITM patterns => passthrough tunnel for all hosts.
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            strip_alt_svc: true,
            ..ProxyConfig::default()
        },
        Arc::clone(&proxy_ca),
        Arc::new(RustlsUpstreamProvider::new()),
        default_interceptor(&[], true).unwrap(),
        storage.clone(),
    )
    .await
    .unwrap();

    let mut tcp = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    let connect = format!("CONNECT localhost:{} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n", origin.port(), origin.port());
    tcp.write_all(connect.as_bytes()).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tcp.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));

    // Client trusts ONLY origin_ca (NOT proxy_ca), proving untouched passthrough TLS tunnel.
    let tls_stream = tls_connector_trusting(&origin_ca)
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
        .await
        .unwrap();
    let mut reader = BufReader::new(tls_stream);
    let req = format!("GET /tunnel HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n", origin.port());
    reader.get_mut().write_all(req.as_bytes()).await.unwrap();
    let (status_line, _, body) = read_raw_http_response(&mut reader).await;
    assert!(status_line.starts_with("HTTP/1.1 200"));
    assert!(body.contains("/tunnel"));
    let _ = reader.get_mut().shutdown().await;
    drop(reader);

    wait_for_flows(&storage, 1).await;
    storage.flush().await.unwrap();
    let snap = storage.query_viewport_sync(&ViewportQuery::default());
    assert_eq!(snap.total_flows, 1);
    assert_eq!(snap.rows[0].state, FlowState::Tunneled);
    assert!(!snap.rows[0].mitm);
    assert!(snap.rows[0].req_bytes > 0);
    assert!(snap.rows[0].res_bytes > 0);

    let detail = storage.get_flow_detail(snap.rows[0].id).await.unwrap().unwrap();
    let tls = detail.tls.unwrap();
    assert_eq!(tls.sni.as_deref(), Some("localhost"));
    assert_eq!(tls.ja3_hash.as_deref().map(str::len), Some(32));

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_alt_svc_preserved_when_strip_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin = spawn_raw_http_origin(Arc::clone(&seen), true).await;
    let ca = Arc::new(CertificateAuthority::generate("OpenCharles AltSvc CA").unwrap());
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());

    // strip_alt_svc = false
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            strip_alt_svc: false,
            ..ProxyConfig::default()
        },
        Arc::clone(&ca),
        Arc::new(RustlsUpstreamProvider::new()),
        default_interceptor(&[], false).unwrap(),
        storage.clone(),
    )
    .await
    .unwrap();

    let stream = TcpStream::connect(proxy.listen_addr()).await.unwrap();
    let mut reader = BufReader::new(stream);
    let req = format!(
        "GET http://127.0.0.1:{}/h3check HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        origin.port(),
        origin.port()
    );
    reader.get_mut().write_all(req.as_bytes()).await.unwrap();
    let (st, headers, _) = read_raw_http_response(&mut reader).await;
    assert!(st.starts_with("HTTP/1.1 200"));
    assert!(
        headers
            .iter()
            .any(|h| h.to_ascii_lowercase().starts_with("alt-svc: h3=")),
        "Alt-Svc must be preserved when strip_alt_svc is false, got: {headers:?}"
    );

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_concurrency_stress_20x50_requests_zero_loss() {
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin = spawn_raw_http_origin(Arc::clone(&seen), false).await;
    let ca = Arc::new(CertificateAuthority::generate("OpenCharles Stress CA").unwrap());
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            strip_alt_svc: true,
            ..ProxyConfig::default()
        },
        Arc::clone(&ca),
        Arc::new(RustlsUpstreamProvider::new()),
        default_interceptor(&[], true).unwrap(),
        storage.clone(),
    )
    .await
    .unwrap();

    let proxy_addr = proxy.listen_addr();
    let origin_port = origin.port();
    let mut tasks = Vec::new();
    for worker in 0..20usize {
        tasks.push(tokio::spawn(async move {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut reader = BufReader::new(stream);
            for i in 0..50usize {
                let conn = if i + 1 == 50 { "close" } else { "keep-alive" };
                let req = format!(
                    "GET http://127.0.0.1:{origin_port}/w/{worker}/r/{i} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: {conn}\r\n\r\n"
                );
                reader.get_mut().write_all(req.as_bytes()).await.unwrap();
                let (st, _, body) = read_raw_http_response(&mut reader).await;
                assert!(st.starts_with("HTTP/1.1 200"), "worker {worker} req {i}: {st}");
                assert!(body.contains(&format!("/w/{worker}/r/{i}")));
            }
        }));
    }

    for task in tasks {
        task.await.unwrap();
    }

    wait_for_flows(&storage, 1_000).await;
    storage.flush().await.unwrap();
    assert_eq!(storage.l1().len(), 1_000);

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

async fn spawn_mock_http_upstream_proxy(
    origin_addr: SocketAddr,
    seen_via_proxy: Arc<Mutex<Vec<String>>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_via_proxy);
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut client);
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).await.unwrap_or(0) == 0 {
                    return;
                }
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
                seen.lock().await.push(request_line.trim().to_string());
                if request_line.starts_with("CONNECT ") {
                    let Ok(mut upstream) = TcpStream::connect(origin_addr).await else {
                        let _ = reader
                            .get_mut()
                            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                            .await;
                        return;
                    };
                    let _ = reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let _ = tokio::io::copy_bidirectional(reader.get_mut(), &mut upstream).await;
                } else {
                    let parts: Vec<&str> = request_line.split_whitespace().collect();
                    let raw_uri = parts.get(1).copied().unwrap_or("/");
                    let path = raw_uri
                        .split_once("://")
                        .and_then(|(_, rest)| rest.split_once('/'))
                        .map(|(_, p)| format!("/{p}"))
                        .unwrap_or_else(|| "/".to_string());
                    if let Ok(mut upstream) = TcpStream::connect(origin_addr).await {
                        let req = format!(
                            "GET {path} HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = upstream.write_all(req.as_bytes()).await;
                        let _ = tokio::io::copy(&mut upstream, reader.get_mut()).await;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_mock_socks5_upstream_proxy(
    origin_addr: SocketAddr,
    seen_targets: Arc<Mutex<Vec<String>>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_targets);
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt as _;
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; usize::from(greeting[1])];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]).await;

                let mut head = [0u8; 4];
                if client.read_exact(&mut head).await.is_err() || head[1] != 0x01 {
                    return;
                }
                let target_host = match head[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; usize::from(len[0])];
                        if client.read_exact(&mut dom).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&dom).into_owned()
                    }
                    _ => return,
                };
                let mut port_buf = [0u8; 2];
                if client.read_exact(&mut port_buf).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(port_buf);
                seen.lock().await.push(format!("{target_host}:{port}"));

                let Ok(mut upstream) = TcpStream::connect(origin_addr).await else {
                    return;
                };
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn e2e_upstream_proxy_chaining_http_socks5_hot_swap_and_loopback_bypass() {
    let dir = tempfile::tempdir().unwrap();
    let seen_origin = Arc::new(Mutex::new(Vec::new()));
    let http_origin = spawn_raw_http_origin(Arc::clone(&seen_origin), false).await;
    let ca = Arc::new(CertificateAuthority::generate("OpenCharles Upstream Chain CA").unwrap());
    let server_ca = Arc::new(CertificateAuthority::generate("OpenCharles Test Origin CA").unwrap());
    let seen_https_origin = Arc::new(Mutex::new(Vec::new()));
    let https_origin = spawn_raw_https_origin(
        Arc::clone(&server_ca),
        "chain.example.test",
        seen_https_origin,
        false,
    )
    .await;

    let seen_http_up = Arc::new(Mutex::new(Vec::new()));
    let mock_http_up = spawn_mock_http_upstream_proxy(http_origin, Arc::clone(&seen_http_up)).await;
    let seen_https_up = Arc::new(Mutex::new(Vec::new()));
    let mock_https_up =
        spawn_mock_http_upstream_proxy(https_origin, Arc::clone(&seen_https_up)).await;
    let seen_socks_up = Arc::new(Mutex::new(Vec::new()));
    let mock_socks_up =
        spawn_mock_socks5_upstream_proxy(http_origin, Arc::clone(&seen_socks_up)).await;

    let upstream_handle = Arc::new(parking_lot::RwLock::new(
        och_proxy::UpstreamProxyConfig::parse(&format!("http://{mock_http_up}")).unwrap(),
    ));
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let upstream_tls = Arc::new(
        RustlsUpstreamProvider::new()
            .with_extra_root_der(server_ca.ca_cert_der().clone())
            .unwrap(),
    );

    let proxy = ProxyServer::bind_with_phase2_extensions(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            strip_alt_svc: true,
            ..ProxyConfig::default()
        },
        Arc::clone(&ca),
        upstream_tls,
        default_interceptor(&["chain.example.test".to_string()], true).unwrap(),
        storage.clone(),
        None,
        Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
        och_proxy::ProxyExtensions {
            upstream_proxy_handle: Some(Arc::clone(&upstream_handle)),
            ..och_proxy::ProxyExtensions::default()
        },
    )
    .await
    .unwrap();

    // 1. Plain HTTP to non-loopback hostname routes through HTTP upstream proxy.
    {
        let stream = TcpStream::connect(proxy.listen_addr()).await.unwrap();
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(
                b"GET http://chain.example.test/via-http-up HTTP/1.1\r\nHost: chain.example.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let (st, _, body) = read_raw_http_response(&mut reader).await;
        assert!(st.starts_with("HTTP/1.1 200"), "got {st}");
        assert!(body.contains("/via-http-up"));
        assert!(
            seen_http_up
                .lock()
                .await
                .iter()
                .any(|l| l.contains("chain.example.test/via-http-up"))
        );
    }

    // 2. Loopback target MUST bypass the upstream proxy.
    {
        let before = seen_http_up.lock().await.len();
        let stream = TcpStream::connect(proxy.listen_addr()).await.unwrap();
        let mut reader = BufReader::new(stream);
        let req = format!(
            "GET http://127.0.0.1:{}/direct-loopback HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            http_origin.port(),
            http_origin.port()
        );
        reader.get_mut().write_all(req.as_bytes()).await.unwrap();
        let (st, _, body) = read_raw_http_response(&mut reader).await;
        assert!(st.starts_with("HTTP/1.1 200"), "got {st}");
        assert!(body.contains("/direct-loopback"));
        assert_eq!(seen_http_up.lock().await.len(), before);
    }

    // 3. Hot-swap to HTTP upstream proxy pointing at HTTPS origin -> HTTPS MITM chains via CONNECT.
    *upstream_handle.write() =
        och_proxy::UpstreamProxyConfig::parse(&format!("http://{mock_https_up}")).unwrap();
    {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.ca_cert_der().clone()).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));

        let mut tcp = TcpStream::connect(proxy.listen_addr()).await.unwrap();
        tcp.write_all(
            b"CONNECT chain.example.test:443 HTTP/1.1\r\nHost: chain.example.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::io::AsyncReadExt::read(&mut tcp, &mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));

        let sni = rustls_pki_types::ServerName::try_from("chain.example.test").unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        tls.write_all(
            b"GET /via-https-mitm HTTP/1.1\r\nHost: chain.example.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut reader = BufReader::new(tls);
        let (st, _, _) = read_raw_http_response(&mut reader).await;
        assert!(st.starts_with("HTTP/1.1 200"), "got {st}");
        assert!(
            seen_https_up
                .lock()
                .await
                .iter()
                .any(|l| l.starts_with("CONNECT chain.example.test:443"))
        );
    }

    // 4. Hot-swap to SOCKS5 upstream proxy for plain HTTP forwarding.
    *upstream_handle.write() =
        och_proxy::UpstreamProxyConfig::parse(&format!("socks5://{mock_socks_up}")).unwrap();
    {
        let stream = TcpStream::connect(proxy.listen_addr()).await.unwrap();
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(
                b"GET http://chain.example.test/via-socks5 HTTP/1.1\r\nHost: chain.example.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let (st, _, body) = read_raw_http_response(&mut reader).await;
        assert!(st.starts_with("HTTP/1.1 200"), "got {st}");
        assert!(body.contains("/via-socks5"));
        assert!(
            seen_socks_up
                .lock()
                .await
                .iter()
                .any(|t| t == "chain.example.test:80")
        );
    }

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}
