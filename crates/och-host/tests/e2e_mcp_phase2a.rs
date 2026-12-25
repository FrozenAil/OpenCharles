use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use och_host::{DaemonDiscovery, HostConfig, OpenCharlesHost, decode_viewport_frame};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut reader = BufReader::new(tcp);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut auth = String::new();
                let mut custom = String::new();
                let mut cl = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let t = line.trim_end_matches(['\r', '\n']);
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':') {
                        match k.trim().to_ascii_lowercase().as_str() {
                            "authorization" => auth = v.trim().to_string(),
                            "x-mcp-added" => custom = v.trim().to_string(),
                            "content-length" => cl = v.trim().parse().unwrap_or(0),
                            _ => {}
                        }
                    }
                }
                let mut body = vec![0u8; cl];
                if cl > 0 {
                    let _ = reader.read_exact(&mut body).await;
                }
                let payload = json!({
                    "auth": auth,
                    "x_mcp_added": custom,
                    "body": String::from_utf8_lossy(&body),
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

async fn mcp_post(
    mcp_addr: SocketAddr,
    session_id: Option<&str>,
    proto: Option<&str>,
    payload: &Value,
) -> (u16, Option<String>, Option<Value>) {
    let tcp = TcpStream::connect(mcp_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut b = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, mcp_addr.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(sid) = session_id {
        b = b.header("mcp-session-id", sid);
    }
    if let Some(pv) = proto {
        b = b.header("mcp-protocol-version", pv);
    }
    let res = sender
        .send_request(b.body(Full::new(Bytes::from(serde_json::to_vec(payload).unwrap()))).unwrap())
        .await
        .unwrap();
    let status = res.status().as_u16();
    let sid = res
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let raw = res.into_body().collect().await.unwrap().to_bytes();
    let parsed = if raw.is_empty() {
        None
    } else if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
        Some(v)
    } else {
        let txt = String::from_utf8_lossy(&raw);
        txt.lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .find(|l| !l.is_empty())
            .and_then(|d| serde_json::from_str::<Value>(d).ok())
    };
    (status, sid, parsed)
}

async fn mcp_call(
    mcp_addr: SocketAddr,
    sid: &str,
    proto: &str,
    id: u64,
    tool: &str,
    args: Value,
) -> (Value, String) {
    let (st, _, body) = mcp_post(
        mcp_addr,
        Some(sid),
        Some(proto),
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        }),
    )
    .await;
    assert_eq!(st, 200, "tool {tool} failed: {body:?}");
    let rpc = body.unwrap();
    assert!(rpc.get("error").is_none(), "tool {tool} rpc error: {rpc}");
    let text = rpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    (serde_json::from_str(&text).unwrap(), text)
}

#[tokio::test]
async fn mcp_14_tools_breakpoint_header_patch_proto_decode_control_api_and_lan_toggle() {
    let dir = tempfile::tempdir().unwrap();
    let origin = spawn_origin().await;

    let proto_path = dir.path().join("echo.proto");
    std::fs::write(
        &proto_path,
        r#"syntax = "proto3";
package test.v1;
message SecretMsg {
  string api_key = 1;
  string note = 2;
}
service Echo {
  rpc Send (SecretMsg) returns (SecretMsg);
}
"#,
    )
    .unwrap();

    let mut host = OpenCharlesHost::start(HostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: dir.path().to_path_buf(),
        mcp_http_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        enable_control_api: true,
        write_daemon_json: true,
        ..HostConfig::default()
    })
    .await
    .unwrap();

    let proxy_addr = host.listen_addr();
    let mcp_addr = host.mcp_http_addr().unwrap();
    let ctrl_addr = host.control_addr().unwrap();
    let daemon_json_path = host.daemon_json_path().unwrap().to_path_buf();
    assert!(daemon_json_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&daemon_json_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "daemon.json must be chmod 0600");
    }
    let disc: DaemonDiscovery =
        serde_json::from_slice(&std::fs::read(&daemon_json_path).unwrap()).unwrap();
    assert_eq!(disc.pid, std::process::id());

    // Control API requires Bearer token (401 without, 200 with).
    let tcp = TcpStream::connect(ctrl_addr).await.unwrap();
    let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = c.await;
    });
    let unauth = s
        .send_request(
            Request::builder()
                .uri("/v1/health")
                .header(header::HOST, ctrl_addr.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let tcp = TcpStream::connect(ctrl_addr).await.unwrap();
    let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = c.await;
    });
    let ok_res = s
        .send_request(
            Request::builder()
                .uri("/v1/health")
                .header(header::HOST, ctrl_addr.to_string())
                .header(header::AUTHORIZATION, format!("Bearer {}", disc.auth_token))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_res.status().as_u16(), 200);

    // Initialize MCP session.
    let (_, sid_opt, init_body) = mcp_post(
        mcp_addr,
        None,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "och-p2a-test", "version": "0.1.0"}
            }
        }),
    )
    .await;
    let sid = sid_opt.unwrap();
    let proto = init_body.unwrap()["result"]["protocolVersion"]
        .as_str()
        .unwrap_or("2025-03-26")
        .to_string();

    // 1. configure_proto loads local .proto directory via protox.
    let (cp_json, _) = mcp_call(
        mcp_addr,
        &sid,
        &proto,
        2,
        "configure_proto",
        json!({
            "action": "set_roots",
            "roots": [dir.path().display().to_string()],
            "files": [proto_path.display().to_string()]
        }),
    )
    .await;
    assert_eq!(cp_json["loaded_files"], 1);

    // 2. upsert_rule adds Breakpoint rule; manage_breakpoints uses Header Patch without mask writeback.
    let (up_json, _) = mcp_call(
        mcp_addr,
        &sid,
        &proto,
        3,
        "upsert_rule",
        json!({
            "rule": {
                "rule_kind": "breakpoint",
                "id": "bp-mcp",
                "name": "MCP BP",
                "enabled": true,
                "matcher": { "path": "/secret" },
                "intercept_request": true,
                "intercept_response": false
            }
        }),
    )
    .await;
    assert_eq!(up_json["ok"], true);

    let req_task = tokio::spawn(async move {
        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "POST http://127.0.0.1:{}/secret HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer sk-supersecret1234567890\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
            origin.port(),
            origin.port()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        tcp.read_to_end(&mut raw).await.unwrap();
        String::from_utf8_lossy(&raw).into_owned()
    });

    let pending_hit_id = loop {
        let (list_json, list_text) = mcp_call(
            mcp_addr,
            &sid,
            &proto,
            4,
            "manage_breakpoints",
            json!({ "action": "list_pending" }),
        )
        .await;
        assert!(!list_text.contains("sk-supersecret1234567890"), "breakpoint list leaked secret!");
        if let Some(arr) = list_json["pending"].as_array()
            && !arr.is_empty()
        {
            break arr[0]["hit_id"].as_u64().unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    let (exec_json, _) = mcp_call(
        mcp_addr,
        &sid,
        &proto,
        5,
        "manage_breakpoints",
        json!({
            "action": "execute",
            "hit_id": pending_hit_id,
            "patch_headers": [
                { "name": "Authorization", "value": "Bearer [REDACTED:sk#000000]" },
                { "name": "X-Mcp-Added", "value": "patched-ok" }
            ],
            "body": "world"
        }),
    )
    .await;
    assert_eq!(exec_json["ok"], true);

    let resp_raw = req_task.await.unwrap();
    let resp_body = resp_raw.split_once("\r\n\r\n").unwrap().1;
    let resp_val: Value = serde_json::from_str(resp_body).unwrap();
    assert_eq!(
        resp_val["auth"],
        "Bearer sk-supersecret1234567890",
        "real Authorization token must survive MCP Header Patch"
    );
    assert_eq!(resp_val["x_mcp_added"], "patched-ok");
    assert_eq!(resp_val["body"], "world");

    // 3. Seed a gRPC flow with a secret inside protobuf and verify read_flow_body json_path + redaction.
    let secret_str = "sk-grpcsecret999988887777";
    let mut pb_msg = Vec::new();
    pb_msg.push(0x0a);
    pb_msg.push(secret_str.len() as u8);
    pb_msg.extend_from_slice(secret_str.as_bytes());
    pb_msg.extend_from_slice(&[0x12, 0x05, b'h', b'e', b'l', b'l', b'o']);
    let frame = och_proto::encode_grpc_frame(&pb_msg, 0);
    let mut w = host
        .storage()
        .l3()
        .create_writer(och_core::FlowId(500), och_core::BodyPart::Response)
        .unwrap();
    w.write_chunk(&frame).unwrap();
    let finished = w.finish().unwrap();
    host.storage()
        .record_event_sync(och_core::FlowLifecycleEvent::Started {
            meta: Box::new(och_core::FlowMeta {
                id: och_core::FlowId(500),
                scheme: "https".to_string(),
                method: "POST".to_string(),
                host: "grpc.local".to_string(),
                port: 443,
                path: "/test.v1.Echo/Send".to_string(),
                url: "https://grpc.local/test.v1.Echo/Send".to_string(),
                http_version: "HTTP/2".to_string(),
                client_addr: None,
                process: Some(och_core::ProcessInfo {
                    pid: 4242,
                    name: "grpcurl".to_string(),
                    executable: None,
                }),
                tls: None,
                started_at_ms: 1_700_000_000_500,
            }),
            request_headers: Vec::new(),
            is_tunnel: false,
        })
        .unwrap();
    host.storage()
        .record_event_sync(och_core::FlowLifecycleEvent::ResponseHead {
            id: och_core::FlowId(500),
            status: 200,
            http_version: "HTTP/2".to_string(),
            headers: vec![och_core::HeaderPair::new("content-type", "application/grpc")],
            content_type: Some("application/grpc".to_string()),
            ttfb_ms: 5.0,
        })
        .unwrap();
    host.storage()
        .record_event_sync(och_core::FlowLifecycleEvent::Completed {
            id: och_core::FlowId(500),
            status: Some(200),
            req_bytes: 0,
            res_bytes: frame.len() as u64,
            response_body: Some(finished.handle),
            response_preview: String::new(),
            timing: och_core::TimingMetrics::default(),
        })
        .unwrap();
    host.storage().flush().await.unwrap();

    // list_flows filters by process & protocol.
    let (lf_json, _) = mcp_call(
        mcp_addr,
        &sid,
        &proto,
        6,
        "list_flows",
        json!({ "process": "grpcurl", "protocol": "grpc" }),
    )
    .await;
    assert_eq!(lf_json["matched"], 1);
    assert_eq!(lf_json["flows"][0]["process"], "grpcurl (4242)");

    // read_flow_body decodes gRPC via protox, redacts api_key, and extracts $.frames[0].value.note.
    let (rf_json, rf_text) = mcp_call(
        mcp_addr,
        &sid,
        &proto,
        7,
        "read_flow_body",
        json!({
            "flow_id": 500,
            "part": "response",
            "decode_mode": "grpc_frames",
            "json_path": "$.frames[0].value.note"
        }),
    )
    .await;
    assert!(!rf_text.contains(secret_str));
    assert_eq!(rf_json["matches"][0], "hello");

    let (rf_full, rf_full_text) = mcp_call(
        mcp_addr,
        &sid,
        &proto,
        8,
        "read_flow_body",
        json!({
            "flow_id": 500,
            "part": "response",
            "decode_mode": "grpc_frames"
        }),
    )
    .await;
    assert!(!rf_full_text.contains(secret_str));
    assert_eq!(rf_full["frames"][0]["decode_tier"], "protox");
    assert!(rf_full_text.contains("[REDACTED:sk#"));

    // 4. Control API /v1/viewport/stream returns valid OCHV v1.1 with process_name.
    let tcp = TcpStream::connect(ctrl_addr).await.unwrap();
    let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = c.await;
    });
    let vp_res = s
        .send_request(
            Request::builder()
                .uri("/v1/viewport/stream")
                .header(header::HOST, ctrl_addr.to_string())
                .header(header::AUTHORIZATION, format!("Bearer {}", disc.auth_token))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let vp_raw = vp_res.into_body().collect().await.unwrap().to_bytes();
    let frame_len = u32::from_le_bytes(vp_raw[..4].try_into().unwrap()) as usize;
    let frame_bytes = &vp_raw[4..4 + frame_len];
    assert_eq!(frame_bytes[5], och_host::OCHV_HEADER_FLAG_EXT_V1_1);
    let snap = decode_viewport_frame(frame_bytes).unwrap();
    let row500 = snap.rows.iter().find(|r| r.id.as_u64() == 500).unwrap();
    assert_eq!(row500.process_name.as_deref(), Some("grpcurl (4242)"));

    // 5. set_lan_access hot rebind keeps storage intact.
    let lan_addr = host.set_lan_access(true).await.unwrap();
    assert!(host.allow_lan());
    assert!(lan_addr.ip().is_unspecified());
    assert!(host.storage().l1().get(och_core::FlowId(500)).is_some());
    let local_addr = host.set_lan_access(false).await.unwrap();
    assert!(!host.allow_lan());
    assert!(local_addr.ip().is_loopback());

    host.shutdown().await.unwrap();
    assert!(!daemon_json_path.exists(), "daemon.json must be deleted on shutdown");
}
