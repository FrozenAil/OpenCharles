use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use och_core::{BodyPart, FlowState};
use och_host::{HostConfig, OpenCharlesHost, StructuredBodyKind};
use och_rules::{
    ReverseProxyRule, RewriteAction, RewriteActionKind, RewritePhase, RewriteRule, RuleEntry,
    RuleMatcher,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use std::sync::Arc;

async fn read_http_response(reader: &mut BufReader<TcpStream>) -> (String, String) {
    let mut status = String::new();
    reader.read_line(&mut status).await.unwrap();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).await.unwrap();
    }
    (status.trim().to_string(), String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn e2e_reverse_proxy_dynamic_start_stop_preserve_host_rewrite_ai_trace_and_mcp() {
    let dir = tempfile::tempdir().unwrap();
    let seen_host = Arc::new(Mutex::new(None::<String>));
    let seen_rw = Arc::new(Mutex::new(false));

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let h_ref = Arc::clone(&seen_host);
    let rw_ref = Arc::clone(&seen_rw);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let h_ref = Arc::clone(&h_ref);
            let rw_ref = Arc::clone(&rw_ref);
            tokio::spawn(async move {
                let mut r = BufReader::new(stream);
                let mut req_line = String::new();
                if r.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut cl = 0usize;
                loop {
                    let mut l = String::new();
                    if r.read_line(&mut l).await.unwrap_or(0) == 0 || l == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = l.split_once(':') {
                        let kn = k.trim();
                        if kn.eq_ignore_ascii_case("host") {
                            *h_ref.lock().await = Some(v.trim().to_string());
                        }
                        if kn.eq_ignore_ascii_case("x-rp-rewrite") && v.trim() == "applied" {
                            *rw_ref.lock().await = true;
                        }
                        if kn.eq_ignore_ascii_case("content-length") {
                            cl = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; cl];
                if cl > 0 {
                    let _ = r.read_exact(&mut body).await;
                }
                let reply = r#"{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"rp-ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = r.get_mut().write_all(resp.as_bytes()).await;
                let _ = r.get_mut().flush().await;
            });
        }
    });

    let host = OpenCharlesHost::start(HostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: dir.path().to_path_buf(),
        mcp_http_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        ..HostConfig::default()
    })
    .await
    .unwrap();

    // Register a Rewrite rule and a Reverse Proxy rule dynamically.
    host.upsert_rule(RuleEntry::Rewrite(RewriteRule {
        id: "rw-rp".into(),
        name: "Inject RP header".into(),
        enabled: true,
        matcher: RuleMatcher {
            path: Some("/v1/*".into()),
            ..RuleMatcher::default()
        },
        actions: vec![RewriteAction {
            phase: RewritePhase::Request,
            enabled: true,
            action: RewriteActionKind::AddHeader {
                name: "X-RP-Rewrite".into(),
                value: "applied".into(),
            },
        }],
    }))
    .unwrap();

    host.upsert_rule(RuleEntry::ReverseProxy(ReverseProxyRule {
        id: "rp-1".into(),
        name: "Local LLM RP".into(),
        enabled: true,
        local_port: 0,
        remote_scheme: "http".into(),
        remote_host: "127.0.0.1".into(),
        remote_port: origin_port,
        preserve_host: true,
    }))
    .unwrap();

    let statuses = host.sync_reverse_proxies().await.unwrap();
    assert_eq!(statuses.len(), 1);
    let rp_addr: SocketAddr = statuses[0].bound_addr.as_deref().unwrap().parse().unwrap();

    // Send an OpenAI-style POST through the reverse proxy port.
    let ai_req_body = r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}"#;
    let tcp = TcpStream::connect(rp_addr).await.unwrap();
    let mut reader = BufReader::new(tcp);
    reader
        .get_mut()
        .write_all(
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: custom.client.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ai_req_body}",
                ai_req_body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (status, resp_body) = read_http_response(&mut reader).await;
    assert!(status.starts_with("HTTP/1.1 200"));
    assert!(resp_body.contains("rp-ok"));
    assert_eq!(seen_host.lock().await.as_deref(), Some("custom.client.local"));
    assert!(*seen_rw.lock().await);

    for _ in 0..50 {
        if !host.storage().l1().is_empty()
            && host
                .storage()
                .list_summaries()
                .iter()
                .any(|s| s.state == FlowState::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    host.storage().flush().await.unwrap();
    assert_eq!(host.ai_traces().len(), 1);

    // Verify MCP Streamable HTTP server sees the reverse-proxied flow.
    let mcp_addr = host.mcp_http_addr().unwrap();
    async fn mcp_post(
        addr: SocketAddr,
        sid: Option<&str>,
        proto: Option<&str>,
        body: &Value,
    ) -> (u16, Option<String>, String) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, addr.to_string())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(s) = sid {
            b = b.header("mcp-session-id", s);
        }
        if let Some(p) = proto {
            b = b.header("mcp-protocol-version", p);
        }
        let res = sender
            .send_request(b.body(Full::new(Bytes::from(serde_json::to_vec(body).unwrap()))).unwrap())
            .await
            .unwrap();
        let status = res.status().as_u16();
        let session = res
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let raw = res.into_body().collect().await.unwrap().to_bytes();
        (status, session, String::from_utf8_lossy(&raw).into_owned())
    }

    let (init_st, sid_opt, _) = mcp_post(
        mcp_addr,
        None,
        None,
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"} }
        }),
    )
    .await;
    assert_eq!(init_st, 200);
    let sid = sid_opt.unwrap();
    let _ = mcp_post(
        mcp_addr,
        Some(&sid),
        Some("2025-03-26"),
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;
    let (list_st, _, list_body) = mcp_post(
        mcp_addr,
        Some(&sid),
        Some("2025-03-26"),
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "list_flows", "arguments": {} } }),
    )
    .await;
    assert_eq!(list_st, 200);
    assert!(list_body.contains("/v1/chat/completions"), "got: {list_body}");

    // Delete reverse proxy rule and confirm listener stops.
    assert!(host.delete_rule("rp-1").unwrap());
    let after = host.sync_reverse_proxies().await.unwrap();
    assert!(after.is_empty());
    assert!(TcpStream::connect(rp_addr).await.is_err());

    host.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_inspect_structured_body_form_multipart_graphql_msgpack_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut r = BufReader::new(stream);
                let mut req_line = String::new();
                if r.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut cl = 0usize;
                loop {
                    let mut l = String::new();
                    if r.read_line(&mut l).await.unwrap_or(0) == 0 || l == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = l.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        cl = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                let mut buf = vec![0u8; cl];
                if cl > 0 {
                    let _ = r.read_exact(&mut buf).await;
                }
                let body = "ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = r.get_mut().write_all(resp.as_bytes()).await;
                let _ = r.get_mut().flush().await;
            });
        }
    });

    let host = OpenCharlesHost::start(HostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: dir.path().to_path_buf(),
        mcp_http_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        ..HostConfig::default()
    })
    .await
    .unwrap();

    async fn send_post(proxy: SocketAddr, port: u16, path: &str, ct: &str, payload: &[u8]) {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        let head = format!(
            "POST http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        s.write_all(head.as_bytes()).await.unwrap();
        s.write_all(payload).await.unwrap();
        let mut r = BufReader::new(s);
        let (st, _) = read_http_response(&mut r).await;
        assert!(st.starts_with("HTTP/1.1 200"));
    }

    let form_bytes = b"tag=one&password=super-secret-pw&tag=two";
    send_post(
        host.listen_addr(),
        origin_port,
        "/form",
        "application/x-www-form-urlencoded",
        form_bytes,
    )
    .await;

    let mp_bytes = b"--xyz\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello-mp\r\n--xyz--\r\n";
    send_post(
        host.listen_addr(),
        origin_port,
        "/upload",
        "multipart/form-data; boundary=xyz",
        mp_bytes,
    )
    .await;

    let gql_bytes = br#"{"operationName":"Viewer","query":"query Viewer { viewer { name } }","variables":{"token":"tok-secret-99"}}"#;
    send_post(
        host.listen_addr(),
        origin_port,
        "/graphql",
        "application/json",
        gql_bytes,
    )
    .await;

    let msgpack_bytes = rmp_serde::to_vec_named(&json!({"user":"bob","api_key":"sk-1234567890abcdefghij"})).unwrap();
    send_post(
        host.listen_addr(),
        origin_port,
        "/msgpack",
        "application/msgpack",
        &msgpack_bytes,
    )
    .await;

    for _ in 0..50 {
        if host.storage().l1().len() >= 4
            && host
                .storage()
                .list_summaries()
                .iter()
                .filter(|s| s.state == FlowState::Completed)
                .count()
                >= 4
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    host.storage().flush().await.unwrap();

    let flows = host.storage().list_summaries();
    let find_id = |p: &str| flows.iter().find(|s| s.path == p).unwrap().id;

    let form_insp = host
        .inspect_structured_body(find_id("/form"), BodyPart::Request, true)
        .await
        .unwrap();
    match form_insp.body {
        StructuredBodyKind::FormUrlEncoded(f) => {
            assert_eq!(f.fields.len(), 3);
            assert_eq!(f.fields[0].value, "one");
            assert!(f.fields[1].value.starts_with("[REDACTED:secret#"));
            assert_eq!(f.fields[2].value, "two");
        }
        other => panic!("expected FormUrlEncoded, got {other:?}"),
    }

    let mp_insp = host
        .inspect_structured_body(find_id("/upload"), BodyPart::Request, false)
        .await
        .unwrap();
    match mp_insp.body {
        StructuredBodyKind::MultipartForm(mp) => {
            assert_eq!(mp.parts.len(), 1);
            assert_eq!(mp.parts[0].filename.as_deref(), Some("a.txt"));
            assert_eq!(mp.parts[0].preview, "hello-mp");
        }
        other => panic!("expected MultipartForm, got {other:?}"),
    }

    let gql_insp = host
        .inspect_structured_body(find_id("/graphql"), BodyPart::Request, true)
        .await
        .unwrap();
    match gql_insp.body {
        StructuredBodyKind::GraphQl(g) => {
            assert_eq!(g.operation_name.as_deref(), Some("Viewer"));
            assert!(g.variables.unwrap()["token"].as_str().unwrap().starts_with("[REDACTED:"));
        }
        other => panic!("expected GraphQl, got {other:?}"),
    }

    let msgpack_insp = host
        .inspect_structured_body(find_id("/msgpack"), BodyPart::Request, true)
        .await
        .unwrap();
    match msgpack_insp.body {
        StructuredBodyKind::MessagePack(m) => {
            assert_eq!(m.decoded_json["user"], "bob");
            assert!(m.decoded_json["api_key"].as_str().unwrap().starts_with("[REDACTED:"));
        }
        other => panic!("expected MessagePack, got {other:?}"),
    }

    host.shutdown().await.unwrap();
}
