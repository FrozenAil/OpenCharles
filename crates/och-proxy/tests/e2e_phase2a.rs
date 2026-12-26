use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use och_cert::CertificateAuthority;
use och_core::{FlowId, OchError};
use och_proto::{ProtoService, StreamFrameStore};
use och_proxy::{
    BreakpointBodyMode, BreakpointEdit, BreakpointQueue, BreakpointResolution, ProxyConfig,
    ProxyExtensions, ProxyServer, RuleBasedTrafficInterceptor,
};
use och_rules::{
    BreakpointRule, BreakpointTimeoutAction, LocationPattern, RuleEngine, RuleMatcher,
    RuleSetConfig, ThrottleConfig, ThrottlePreset, ThrottleProfile, ThrottleRule,
};
use och_storage::{StorageConfig, StorageEngine};
use och_tls::RustlsUpstreamProvider;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

async fn spawn_echo_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let is_ws = req
                        .headers()
                        .get(header::UPGRADE)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
                    if is_ws {
                        let up_fut = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            let Ok(io) = up_fut.await else {
                                return;
                            };
                            let mut io = TokioIo::new(io);
                            let mut buf = [0u8; 4096];
                            loop {
                                match io.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        // Echo unmasked text frame back when receiving masked client frame.
                                        if n >= 6 && buf[0] == 0x81 && (buf[1] & 0x80) != 0 {
                                            let len = (buf[1] & 0x7f) as usize;
                                            let mask = [buf[2], buf[3], buf[4], buf[5]];
                                            if n >= 6 + len {
                                                let mut reply = vec![0x81, len as u8];
                                                for i in 0..len {
                                                    reply.push(buf[6 + i] ^ mask[i & 3]);
                                                }
                                                let _ = io.write_all(&reply).await;
                                                let _ = io.flush().await;
                                                continue;
                                            }
                                        }
                                        let _ = io.write_all(&buf[..n]).await;
                                    }
                                }
                            }
                        });
                        return Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::SWITCHING_PROTOCOLS)
                                .header(header::CONNECTION, "Upgrade")
                                .header(header::UPGRADE, "websocket")
                                .header("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        );
                    }
                    if path == "/sse" {
                        return Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/event-stream")
                            .body(Full::new(Bytes::from_static(b"data: hello\n\n")))
                            .unwrap());
                    }
                    if path == "/big" {
                        let data = vec![b'Z'; 2 * 1024 * 1024 + 512];
                        return Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/octet-stream")
                            .body(Full::new(Bytes::from(data)))
                            .unwrap());
                    }
                    let req_auth = req
                        .headers()
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let injected = req
                        .headers()
                        .get("x-bp-edited")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let resp = serde_json::json!({
                        "path": path,
                        "auth": req_auth,
                        "bp_edited": injected,
                        "body": String::from_utf8_lossy(&body),
                    });
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from(resp.to_string())))
                        .unwrap())
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

async fn send_http(
    proxy_addr: SocketAddr,
    origin_addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Bytes,
) -> (StatusCode, Bytes) {
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let uri = format!("http://127.0.0.1:{}{path}", origin_addr.port());
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, format!("127.0.0.1:{}", origin_addr.port()));
    for (k, v) in extra_headers {
        b = b.header(*k, *v);
    }
    let req = b.body(Full::new(body)).unwrap();
    let res = sender.send_request(req).await.unwrap();
    let st = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (st, bytes)
}

#[tokio::test]
async fn breakpoint_edit_timeout_overflow_sse_and_prefixed_body() {
    let dir = tempfile::tempdir().unwrap();
    let origin = spawn_echo_origin().await;
    let ca = Arc::new(CertificateAuthority::generate("BP Test CA").unwrap());
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let bp_queue = Arc::new(BreakpointQueue::new());
    bp_queue.set_storage(storage.clone());
    let frame_store = Arc::new(StreamFrameStore::open(dir.path()).unwrap());

    let rules = Arc::new(
        RuleEngine::new(RuleSetConfig {
            breakpoints_enabled: true,
            breakpoint_default_timeout_secs: 5,
            breakpoint_default_timeout_action: BreakpointTimeoutAction::AutoContinue,
            breakpoints: vec![
                BreakpointRule {
                    id: "bp-req".to_string(),
                    name: "Req BP".to_string(),
                    enabled: true,
                    matcher: RuleMatcher {
                        path: Some("/edit".to_string()),
                        ..RuleMatcher::default()
                    },
                    intercept_request: true,
                    intercept_response: false,
                    timeout_secs: None,
                    on_timeout: None,
                },
                BreakpointRule {
                    id: "bp-abort".to_string(),
                    name: "Abort BP".to_string(),
                    enabled: true,
                    matcher: RuleMatcher {
                        path: Some("/timeout-abort".to_string()),
                        ..RuleMatcher::default()
                    },
                    intercept_request: true,
                    intercept_response: false,
                    timeout_secs: None,
                    on_timeout: Some(BreakpointTimeoutAction::Abort),
                },
            ],
            ..RuleSetConfig::default()
        })
        .unwrap(),
    );

    let interceptor = Arc::new(
        RuleBasedTrafficInterceptor::new(Arc::clone(&rules), true)
            .with_breakpoints(Arc::clone(&bp_queue)),
    );
    let proxy = ProxyServer::bind_with_phase2_extensions(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        ca,
        Arc::new(RustlsUpstreamProvider::new()),
        interceptor,
        storage.clone(),
        None,
        Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
        ProxyExtensions {
            process_resolver: None,
            proto_service: Some(Arc::new(ProtoService::default())),
            frame_store: Some(Arc::clone(&frame_store)),
            upstream_proxy_handle: None,
        },
    )
    .await
    .unwrap();
    let proxy_addr = proxy.listen_addr();

    // 1. Request edit with header patch + body edit + Content-Length fixup.
    let q_clone = Arc::clone(&bp_queue);
    let req_task = tokio::spawn(async move {
        send_http(
            proxy_addr,
            origin,
            "POST",
            "/edit",
            &[("Authorization", "Bearer real-token")],
            Bytes::from_static(b"orig"),
        )
        .await
    });
    let hit = loop {
        let list = q_clone.list_pending();
        if let Some(h) = list.into_iter().next() {
            break h;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert!(q_clone.resolve(
        hit.hit_id,
        BreakpointResolution::Execute(Box::new(BreakpointEdit {
            patch_headers: Some(vec![
                och_core::HeaderPair::new("Authorization", "Bearer [REDACTED:bearer#deadbe]"),
                och_core::HeaderPair::new("X-Bp-Edited", "yes"),
            ]),
            body_text: Some("edited-payload".to_string()),
            ..BreakpointEdit::default()
        })),
    ));
    let (st, resp_bytes) = req_task.await.unwrap();
    assert_eq!(st, StatusCode::OK);
    let val: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(val["auth"], "Bearer real-token", "redacted mask must NEVER overwrite original header");
    assert_eq!(val["bp_edited"], "yes");
    assert_eq!(val["body"], "edited-payload");

    // 2. Short timeout Abort policy.
    bp_queue.set_timeout_override(Some(Duration::from_millis(80)));
    let (st_abort, _) = send_http(
        proxy_addr,
        origin,
        "GET",
        "/timeout-abort",
        &[],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_abort, StatusCode::BAD_GATEWAY);
    assert!(bp_queue.timed_out_count() >= 1);

    // 3. SSE stream must use StreamingHeadersOnly (never hangs collecting body).
    let mut sse_headers = HeaderMap::new();
    sse_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    let sse_prep = bp_queue
        .prepare_body(
            Full::new(Bytes::from_static(b"data: 1\n\n"))
                .map_err(|n| match n {})
                .boxed(),
            &sse_headers,
            Some(200),
        )
        .await;
    assert_eq!(sse_prep.mode, BreakpointBodyMode::StreamingHeadersOnly);

    // 4. >2 MiB body falls back to PrefixReadOnlyHeadersEditable with ZERO lost bytes.
    let big_len = 2 * 1024 * 1024 + 512;
    let big_payload = Bytes::from(vec![b'Q'; big_len]);
    let big_prep = bp_queue
        .prepare_body(
            Full::new(big_payload.clone())
                .map_err(|n| match n {})
                .boxed(),
            &HeaderMap::new(),
            Some(200),
        )
        .await;
    assert!(matches!(
        big_prep.mode,
        BreakpointBodyMode::PrefixReadOnlyHeadersEditable { .. }
    ));
    let reassembled = big_prep.passthrough_body.collect().await.unwrap().to_bytes();
    assert_eq!(reassembled.len(), big_len, "PrefixedBody must preserve every single byte");

    // 5. 64 pending queue hard cap bypasses #65 cleanly.
    bp_queue.set_timeout_override(Some(Duration::from_secs(10)));
    let matched = och_rules::MatchedBreakpoint {
        rule_id: "r".to_string(),
        rule_name: "r".to_string(),
        timeout_secs: 10,
        on_timeout: BreakpointTimeoutAction::AutoContinue,
    };
    let mut waiters = Vec::new();
    for i in 0..64u64 {
        let q = Arc::clone(&bp_queue);
        let m = matched.clone();
        waiters.push(tokio::spawn(async move {
            q.pause(
                FlowId(1000 + i),
                &m,
                och_proxy::BreakpointPhase::Request,
                BreakpointBodyMode::FullEditable,
                "GET".to_string(),
                "http".to_string(),
                "127.0.0.1".to_string(),
                80,
                "/".to_string(),
                String::new(),
                None,
                Vec::new(),
                None,
                None,
            )
            .await
        }));
    }
    while bp_queue.pending_count() < 64 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let overflow_res = bp_queue
        .pause(
            FlowId(9999),
            &matched,
            och_proxy::BreakpointPhase::Request,
            BreakpointBodyMode::FullEditable,
            "GET".to_string(),
            "http".to_string(),
            "127.0.0.1".to_string(),
            80,
            "/".to_string(),
            String::new(),
            None,
            Vec::new(),
            None,
            None,
        )
        .await;
    assert!(matches!(overflow_res, BreakpointResolution::Execute(_)));
    assert_eq!(bp_queue.overflow_bypassed_count(), 1);
    bp_queue.abort_all();
    for w in waiters {
        let _ = w.await;
    }

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn throttle_delays_matched_host_and_keeps_unmatched_host_fast() {
    let dir = tempfile::tempdir().unwrap();
    let origin = spawn_echo_origin().await;
    let ca = Arc::new(CertificateAuthority::generate("Throttle CA").unwrap());
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let rules = Arc::new(
        RuleEngine::new(RuleSetConfig {
            throttle: ThrottleConfig {
                enabled: true,
                default_profile: ThrottlePreset::Custom.to_profile(),
                only_selected_hosts: true,
                selected_hosts: Vec::new(),
                rules: vec![ThrottleRule {
                    id: "th-localhost".to_string(),
                    name: "Slow localhost".to_string(),
                    enabled: true,
                    hosts: vec![LocationPattern::new("127.0.0.1", Some(origin.port()))],
                    profile: ThrottleProfile {
                        preset: ThrottlePreset::Custom,
                        downlink_kbps: Some(40_000),
                        uplink_kbps: Some(40_000),
                        latency_ms: 160,
                        jitter_ms: 0,
                    },
                }],
            },
            ..RuleSetConfig::default()
        })
        .unwrap(),
    );

    let interceptor = Arc::new(RuleBasedTrafficInterceptor::new(Arc::clone(&rules), true));
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        ca,
        Arc::new(RustlsUpstreamProvider::new()),
        interceptor,
        storage.clone(),
    )
    .await
    .unwrap();

    // Matched host experiences >= 70ms half-RTT delay.
    let t0 = Instant::now();
    let (st, _) = send_http(proxy.listen_addr(), origin, "GET", "/slow", &[], Bytes::new()).await;
    let slow_elapsed = t0.elapsed();
    assert_eq!(st, StatusCode::OK);
    assert!(slow_elapsed >= Duration::from_millis(70), "expected throttle delay, got {slow_elapsed:?}");

    // Unmatched host (different origin port) stays fast.
    let fast_origin = spawn_echo_origin().await;
    let t1 = Instant::now();
    let (st2, _) = send_http(proxy.listen_addr(), fast_origin, "GET", "/fast", &[], Bytes::new()).await;
    let fast_elapsed = t1.elapsed();
    assert_eq!(st2, StatusCode::OK);
    assert!(fast_elapsed < Duration::from_millis(50), "unthrottled host unexpectedly delayed: {fast_elapsed:?}");

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn websocket_upgrade_echo_pairing_routes_and_h2_trailers_capture() {
    let dir = tempfile::tempdir().unwrap();
    let origin = spawn_echo_origin().await;
    let ca = Arc::new(CertificateAuthority::generate("WS Test CA").unwrap());
    let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
    let frame_store = Arc::new(StreamFrameStore::open(dir.path()).unwrap());

    let proxy = ProxyServer::bind_with_phase2_extensions(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        Arc::clone(&ca),
        Arc::new(RustlsUpstreamProvider::new()),
        Arc::new(RuleBasedTrafficInterceptor::new(
            Arc::new(RuleEngine::default()),
            true,
        )),
        storage.clone(),
        None,
        Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
        ProxyExtensions {
            process_resolver: None,
            proto_service: Some(Arc::new(ProtoService::default())),
            frame_store: Some(Arc::clone(&frame_store)),
            upstream_proxy_handle: None,
        },
    )
    .await
    .unwrap();
    let proxy_addr = proxy.listen_addr();

    // 1. /ssl stays raw PEM, /pair serves HTML, /ios.mobileconfig serves Apple profile.
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(b"GET /ssl HTTP/1.1\r\nHost: chls.pro\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).await.unwrap();
    let ssl_text = String::from_utf8_lossy(&raw);
    assert!(ssl_text.contains("application/x-x509-ca-cert"));
    assert!(ssl_text.contains("BEGIN CERTIFICATE"));

    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(b"GET /pair HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: iPhone\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).await.unwrap();
    let pair_text = String::from_utf8_lossy(&raw);
    assert!(pair_text.contains("200 OK"));
    assert!(pair_text.contains("iOS Detected"));
    assert!(pair_text.contains("/ios.mobileconfig"));

    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(b"GET /ios.mobileconfig HTTP/1.1\r\nHost: chls.pro\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).await.unwrap();
    let profile_text = String::from_utf8_lossy(&raw);
    assert!(profile_text.contains("application/x-apple-aspen-config"));
    assert!(profile_text.contains("com.apple.security.root"));

    // 2. WebSocket 101 upgrade lossless echo + WsWireTap frame capture.
    let mut ws_tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let handshake = format!(
        "GET http://127.0.0.1:{}/ws HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        origin.port(),
        origin.port()
    );
    ws_tcp.write_all(handshake.as_bytes()).await.unwrap();
    let mut hdr_buf = [0u8; 512];
    let n = ws_tcp.read(&mut hdr_buf).await.unwrap();
    let hdr_str = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(hdr_str.starts_with("HTTP/1.1 101"), "expected 101, got: {hdr_str}");

    // Send masked client text frame "ping!"
    let mask = [0x11u8, 0x22, 0x33, 0x44];
    let msg = b"ping!";
    let mut frame = vec![0x81, 0x80 | msg.len() as u8];
    frame.extend_from_slice(&mask);
    for (i, b) in msg.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    ws_tcp.write_all(&frame).await.unwrap();
    ws_tcp.flush().await.unwrap();
    let mut echo = [0u8; 7];
    ws_tcp.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, &[0x81, 5, b'p', b'i', b'n', b'g', b'!']);
    drop(ws_tcp);

    tokio::time::sleep(Duration::from_millis(50)).await;
    storage.flush().await.unwrap();
    let ws_flow = storage
        .l1()
        .snapshot_all()
        .into_iter()
        .find(|f| f.status == Some(101))
        .expect("WS 101 flow recorded");
    let (total_frames, frames) = frame_store.read_frames(ws_flow.id, 0, 10).unwrap();
    assert_eq!(total_frames, 2, "expected client + server WS frames captured");
    assert_eq!(frames[0].preview, "ping!");
    assert_eq!(frames[1].preview, "ping!");

    // 3. HTTP/2 gRPC trailers capture end-to-end through MITM proxy.
    struct GrpcTrailerBody {
        data: Option<Bytes>,
        trailers: Option<HeaderMap>,
    }
    impl hyper::body::Body for GrpcTrailerBody {
        type Data = Bytes;
        type Error = hyper::Error;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            if let Some(d) = self.data.take() {
                return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(d))));
            }
            if let Some(t) = self.trailers.take() {
                return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::trailers(t))));
            }
            std::task::Poll::Ready(None)
        }
    }
    #[derive(Debug)]
    struct FixedKey(Arc<rustls::sign::CertifiedKey>);
    impl rustls::server::ResolvesServerCert for FixedKey {
        fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    let origin_ca = CertificateAuthority::generate("H2 Origin CA").unwrap();
    let leaf = origin_ca.issue_leaf_uncached("localhost").unwrap();
    let key = aws_lc_rs::sign::any_ecdsa_type(&leaf.private_key_der()).unwrap();
    let ck = Arc::new(rustls::sign::CertifiedKey::new(vec![leaf.cert_der], key));
    let mut h2_server_cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedKey(ck)));
    h2_server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(h2_server_cfg));

    let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = h2_listener.accept().await
            && let Ok(tls) = acceptor.accept(tcp).await
        {
            let svc = service_fn(|_req: Request<Incoming>| async move {
                let frame_payload = Bytes::from_static(&[0, 0, 0, 0, 7, 0x0a, 0x05, b'h', b'e', b'l', b'l', b'o']);
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                trailers.insert("grpc-message", HeaderValue::from_static("all%20good"));
                Ok::<_, hyper::Error>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/grpc")
                        .body(GrpcTrailerBody {
                            data: Some(frame_payload),
                            trailers: Some(trailers),
                        })
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        }
    });

    // Spin a MITM-enabled proxy trusting origin_ca for localhost.
    let mitm_dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(CertificateAuthority::generate("MITM Trailers CA").unwrap());
    let mitm_storage = Arc::new(StorageEngine::open(mitm_dir.path(), StorageConfig::default()).unwrap());
    let mitm_rules = Arc::new(
        RuleEngine::new(RuleSetConfig {
            ssl_proxying: och_rules::SslProxyingConfig {
                enabled: true,
                include: vec![LocationPattern::new("localhost", None)],
                exclude: Vec::new(),
            },
            ..RuleSetConfig::default()
        })
        .unwrap(),
    );
    let upstream = RustlsUpstreamProvider::new()
        .with_extra_root_pem(origin_ca.ca_cert_pem().as_bytes())
        .unwrap();
    let mitm_proxy = ProxyServer::bind_with_phase2_extensions(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ProxyConfig::default()
        },
        Arc::clone(&mitm_ca),
        Arc::new(upstream),
        Arc::new(RuleBasedTrafficInterceptor::new(mitm_rules, true)),
        mitm_storage.clone(),
        None,
        Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
        ProxyExtensions {
            process_resolver: None,
            proto_service: Some(Arc::new(ProtoService::default())),
            frame_store: Some(Arc::new(StreamFrameStore::open(mitm_dir.path()).unwrap())),
            upstream_proxy_handle: None,
        },
    )
    .await
    .unwrap();

    let mut conn_tcp = TcpStream::connect(mitm_proxy.listen_addr()).await.unwrap();
    let connect_line = format!("CONNECT localhost:{} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n", h2_addr.port(), h2_addr.port());
    conn_tcp.write_all(connect_line.as_bytes()).await.unwrap();
    let mut cbuf = [0u8; 64];
    let n = conn_tcp.read(&mut cbuf).await.unwrap();
    assert!(String::from_utf8_lossy(&cbuf[..n]).starts_with("HTTP/1.1 200"));

    let mut roots = RootCertStore::empty();
    roots.add(mitm_ca.ca_cert_der().clone()).unwrap();
    let mut cli_cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cli_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls_cli = TlsConnector::from(Arc::new(cli_cfg))
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), conn_tcp)
        .await
        .unwrap();
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_cli))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let grpc_req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://localhost:{}/demo.v1.Greeter/SayHello", h2_addr.port()))
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let grpc_res = h2_sender.send_request(grpc_req).await.unwrap();
    let collected = grpc_res.into_body().collect().await.unwrap();
    assert_eq!(
        collected.trailers().unwrap().get("grpc-status").unwrap().to_str().unwrap(),
        "0"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    mitm_storage.flush().await.unwrap();
    let grpc_flow = mitm_storage
        .l1()
        .snapshot_all()
        .into_iter()
        .find(|f| f.path.contains("SayHello"))
        .expect("gRPC flow recorded");
    let detail = mitm_storage.get_flow_detail(grpc_flow.id).await.unwrap().unwrap();
    assert!(
        detail.response_trailers.iter().any(|h| h.name == "grpc-status" && h.value == "0"),
        "expected response_trailers captured in SQLite, got: {:?}",
        detail.response_trailers
    );
    assert!(
        detail.response_trailers.iter().any(|h| h.name == "grpc-message" && h.value == "all%20good"),
        "expected grpc-message trailer captured"
    );
    let _ = OchError::proxy("");
    mitm_proxy.shutdown().await;
    mitm_storage.shutdown().await.unwrap();

    proxy.shutdown().await;
    storage.shutdown().await.unwrap();
}
