use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use och_host::{HostConfig, OpenCharlesHost};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_mock_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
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
                    if let Some((k, v)) = trimmed.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body).await;
                }

                if req_line.contains("/v1/chat/completions") {
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = reader.get_mut().write_all(head.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                    tokio::time::sleep(Duration::from_millis(20)).await;

                    let events = [
                        "data: {\"id\":\"cmpl-1\",\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"Checking order status.\"}}]}\n\n",
                        "data: {\"id\":\"cmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_42\",\"function\":{\"name\":\"fetch_order\",\"arguments\":\"{\\\"id\\\":\\\"ord-42\\\"}\"}}]}}]}\n\n",
                        "data: {\"id\":\"cmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Order ord-42 is shipped.\"},\"finish_reason\":\"stop\"}]}\n\n",
                        "data: {\"id\":\"cmpl-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":30,\"prompt_tokens_details\":{\"cached_tokens\":80}}}\n\n",
                        "data: [DONE]\n\n",
                    ];
                    for ev in events {
                        let chunk = format!("{:x}\r\n{ev}\r\n", ev.len());
                        let _ = reader.get_mut().write_all(chunk.as_bytes()).await;
                        let _ = reader.get_mut().flush().await;
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    let _ = reader.get_mut().write_all(b"0\r\n\r\n").await;
                    let _ = reader.get_mut().flush().await;
                } else {
                    let resp_body = r#"{"order_id":"ord-42","internal_token":"sk-bodysecret9876543210","status":"ok"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });
    addr
}

async fn send_proxied_http(
    proxy_addr: SocketAddr,
    origin_addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let mut req = format!(
        "{method} http://127.0.0.1:{}{path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body_out)
}

async fn mcp_post(
    mcp_addr: SocketAddr,
    session_id: Option<&str>,
    protocol_version: Option<&str>,
    payload: &Value,
) -> (u16, Option<String>, Option<Value>) {
    let tcp = TcpStream::connect(mcp_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let body = Bytes::from(serde_json::to_vec(payload).unwrap());
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, mcp_addr.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(sid) = session_id {
        builder = builder.header("mcp-session-id", sid);
    }
    if let Some(pv) = protocol_version {
        builder = builder.header("mcp-protocol-version", pv);
    }
    let req = builder.body(Full::new(body)).unwrap();
    let res = sender.send_request(req).await.unwrap();
    let status = res.status().as_u16();
    let next_sid = res
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let raw_bytes = res.into_body().collect().await.unwrap().to_bytes();
    let parsed = if raw_bytes.is_empty() {
        None
    } else if let Ok(v) = serde_json::from_slice::<Value>(&raw_bytes) {
        Some(v)
    } else {
        let txt = String::from_utf8_lossy(&raw_bytes);
        let data_line = txt
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .find(|l| !l.is_empty());
        match data_line.and_then(|d| serde_json::from_str::<Value>(d).ok()) {
            Some(v) => Some(v),
            None => panic!("unparseable MCP HTTP response (status={status}): {txt}"),
        }
    };
    (status, next_sid, parsed)
}

async fn mcp_call_tool(
    mcp_addr: SocketAddr,
    sid: &str,
    proto: &str,
    req_id: u64,
    tool_name: &str,
    arguments: Value,
) -> (Value, String) {
    let (st, _, body) = mcp_post(
        mcp_addr,
        Some(sid),
        Some(proto),
        &json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "tool {tool_name} failed HTTP {st}: {body:?}");
    let rpc = body.expect("RPC JSON body");
    assert!(rpc.get("error").is_none(), "tool {tool_name} returned error: {rpc}");
    let text = rpc["result"]["content"][0]["text"]
        .as_str()
        .expect("text content")
        .to_string();
    let parsed: Value = serde_json::from_str(&text).expect("tool JSON text");
    (parsed, text)
}

#[tokio::test]
async fn e2e_mcp_12_tools_redaction_ai_trace_diff_map_local_and_replay() {
    let dir = tempfile::tempdir().unwrap();
    let discovery_path = dir.path().join("mcp-discovery.json");
    let origin = spawn_mock_origin().await;

    let host = OpenCharlesHost::start(HostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: dir.path().to_path_buf(),
        mitm_hosts: Vec::new(),
        strip_alt_svc: true,
        mcp_http_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        mcp_discovery_path: Some(discovery_path.clone()),
        ..HostConfig::default()
    })
    .await
    .unwrap();

    let proxy_addr = host.listen_addr();
    let mcp_addr = host.mcp_http_addr().expect("MCP HTTP addr");
    assert!(discovery_path.exists(), "discovery file must be written on start");

    // 1. Send normal API request carrying secrets in Authorization header, query param, and response JSON.
    let (st_api, body_api) = send_proxied_http(
        proxy_addr,
        origin,
        "GET",
        "/api/orders?api_key=querysecret999&page=1",
        &[("Authorization", "Bearer sk-secret1234567890abcd")],
        "",
    )
    .await;
    assert_eq!(st_api, 200);
    assert!(body_api.contains("ord-42"));

    // 2. Send two OpenAI SSE requests with a mutated System Prompt line to trigger Prompt Cache Diff.
    let llm_req_1 = r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"system","content":"You are helpful.\nCurrent date: 2026-12-25"},{"role":"user","content":"Check ord-42"}]}"#;
    let llm_req_2 = r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"system","content":"You are helpful.\nCurrent date: 2026-12-26"},{"role":"user","content":"Check ord-42"}]}"#;
    let (st_llm1, _) = send_proxied_http(
        proxy_addr,
        origin,
        "POST",
        "/v1/chat/completions",
        &[("Content-Type", "application/json")],
        llm_req_1,
    )
    .await;
    assert_eq!(st_llm1, 200);
    let (st_llm2, _) = send_proxied_http(
        proxy_addr,
        origin,
        "POST",
        "/v1/chat/completions",
        &[("Content-Type", "application/json")],
        llm_req_2,
    )
    .await;
    assert_eq!(st_llm2, 200);

    tokio::time::sleep(Duration::from_millis(80)).await;
    host.storage().flush().await.unwrap();

    // 3. Initialize MCP Streamable HTTP session.
    let (init_st, sid_opt, init_body) = mcp_post(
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
                "clientInfo": {"name": "och-e2e-test", "version": "0.1.0"}
            }
        }),
    )
    .await;
    assert_eq!(init_st, 200, "initialize failed: {init_body:?}");
    let sid = sid_opt.expect("mcp-session-id header");
    let proto = init_body.unwrap()["result"]["protocolVersion"]
        .as_str()
        .unwrap_or("2025-03-26")
        .to_string();

    let (notif_st, _, _) = mcp_post(
        mcp_addr,
        Some(&sid),
        Some(&proto),
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await;
    assert!(notif_st == 200 || notif_st == 202, "notif status={notif_st}");

    // 4. Verify all 14 tools registered.
    let (list_st, _, list_body) = mcp_post(
        mcp_addr,
        Some(&sid),
        Some(&proto),
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    )
    .await;
    assert_eq!(list_st, 200);
    let tool_names: Vec<String> = list_body.unwrap()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(tool_names.len(), 14, "expected 14 MCP tools, got: {tool_names:?}");
    for expected in [
        "proxy_status",
        "list_flows",
        "get_flow_detail",
        "read_flow_body",
        "search_flows",
        "list_ai_traces",
        "diff_ai_prompts",
        "list_rules",
        "upsert_rule",
        "delete_rule",
        "replay_flow",
        "clear_session",
        "manage_breakpoints",
        "configure_proto",
    ] {
        assert!(tool_names.contains(&expected.to_string()), "missing tool {expected}");
    }

    // 5. proxy_status
    let (status_json, _) = mcp_call_tool(mcp_addr, &sid, &proto, 3, "proxy_status", json!({})).await;
    assert_eq!(status_json["redacted"], true);
    assert_eq!(status_json["total_flows_recorded"], 3);
    assert_eq!(status_json["ai_trace_count"], 2);

    // 6. list_flows (verify query secret redacted)
    let (flows_json, flows_text) = mcp_call_tool(mcp_addr, &sid, &proto, 4, "list_flows", json!({})).await;
    assert_eq!(flows_json["redacted"], true);
    assert!(!flows_text.contains("querysecret999"), "query secret leaked: {flows_text}");
    assert!(flows_text.contains("[REDACTED:secret#"));

    let order_flow_id = flows_json["flows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"].as_str().is_some_and(|p| p.contains("/api/orders")))
        .unwrap()["id"]
        .as_u64()
        .unwrap();

    // 7. get_flow_detail (verify Bearer sk-secret1234567890abcd redacted)
    let (detail_json, detail_text) = mcp_call_tool(
        mcp_addr,
        &sid,
        &proto,
        5,
        "get_flow_detail",
        json!({"flow_id": order_flow_id}),
    )
    .await;
    assert_eq!(detail_json["redacted"], true);
    assert!(!detail_text.contains("sk-secret1234567890abcd"), "Bearer leaked: {detail_text}");
    assert!(detail_text.contains("[REDACTED:sk#"));

    // 8. read_flow_body (both raw chunk and json_path extraction)
    let (body_json, body_text) = mcp_call_tool(
        mcp_addr,
        &sid,
        &proto,
        6,
        "read_flow_body",
        json!({"flow_id": order_flow_id, "part": "response", "offset": 0, "limit": 512}),
    )
    .await;
    assert_eq!(body_json["redacted"], true);
    assert!(!body_text.contains("sk-bodysecret9876543210"), "body token leaked: {body_text}");
    assert!(body_text.contains("[REDACTED:sk#"));

    let (jp_json, _) = mcp_call_tool(
        mcp_addr,
        &sid,
        &proto,
        7,
        "read_flow_body",
        json!({"flow_id": order_flow_id, "part": "response", "json_path": "$.order_id"}),
    )
    .await;
    assert_eq!(jp_json["matches"][0], "ord-42");

    // 9. search_flows (FTS5)
    let (search_json, search_text) = mcp_call_tool(
        mcp_addr,
        &sid,
        &proto,
        8,
        "search_flows",
        json!({"query": "ord-42"}),
    )
    .await;
    assert!(search_json["count"].as_u64().unwrap() >= 1);
    assert!(!search_text.contains("sk-secret1234567890abcd"));

    // 10. list_ai_traces & diff_ai_prompts
    let (ai_json, _) = mcp_call_tool(mcp_addr, &sid, &proto, 9, "list_ai_traces", json!({})).await;
    assert_eq!(ai_json["count"], 2);
    let traces = ai_json["traces"].as_array().unwrap();
    let t0 = &traces[0];
    assert_eq!(t0["model"], "gpt-4o");
    assert_eq!(t0["has_thinking"], true);
    assert_eq!(t0["has_tool_calls"], true);
    assert_eq!(t0["tool_names"][0], "fetch_order");
    assert_eq!(t0["metrics"]["input_tokens"], 120);
    assert_eq!(t0["metrics"]["output_tokens"], 30);
    assert_eq!(t0["metrics"]["cached_tokens"], 80);
    assert!(t0["metrics"]["ttft_ms"].as_f64().unwrap() > 0.0);

    let flow_id_a = traces[1]["flow_id"].as_u64().unwrap();
    let flow_id_b = traces[0]["flow_id"].as_u64().unwrap();
    let (diff_json, _) = mcp_call_tool(
        mcp_addr,
        &sid,
        &proto,
        10,
        "diff_ai_prompts",
        json!({"flow_id_a": flow_id_a, "flow_id_b": flow_id_b}),
    )
    .await;
    assert_eq!(diff_json["diff"]["cache_invalidated"], true);
    assert_eq!(diff_json["diff"]["divergence"]["kind"], "system_prompt_diverged");
    assert_eq!(diff_json["diff"]["divergence"]["line"], 2);

    // 11. upsert_rule -> Map Local on /api/orders -> replay_flow -> verify mock took effect!
    let (upsert_json, _) = mcp_call_tool(
        mcp_addr,
        &sid,
        &proto,
        11,
        "upsert_rule",
        json!({
            "rule": {
                "rule_kind": "map_local",
                "id": "mcp-mock-orders",
                "name": "MCP Mock Orders",
                "enabled": true,
                "matcher": { "path": "/api/orders" },
                "inline_body": "{\"order_id\":\"mocked-by-mcp\",\"status\":\"fixed\"}",
                "status": 200
            }
        }),
    )
    .await;
    assert_eq!(upsert_json["ok"], true);
    assert_eq!(upsert_json["rule_id"], "mcp-mock-orders");

    let (rules_json, _) = mcp_call_tool(mcp_addr, &sid, &proto, 12, "list_rules", json!({})).await;
    assert_eq!(rules_json["map_local"].as_array().unwrap().len(), 1);

    let (replay_json, _) = mcp_call_tool(
        mcp_addr,
        &sid,
        &proto,
        13,
        "replay_flow",
        json!({"flow_id": order_flow_id}),
    )
    .await;
    let replayed_id = replay_json["replayed_flow"]["id"].as_u64().unwrap();
    assert_ne!(replayed_id, order_flow_id);

    let (replayed_body, _) = mcp_call_tool(
        mcp_addr,
        &sid,
        &proto,
        14,
        "read_flow_body",
        json!({"flow_id": replayed_id, "part": "response"}),
    )
    .await;
    assert_eq!(
        replayed_body["content"],
        r#"{"order_id":"mocked-by-mcp","status":"fixed"}"#
    );

    // 12. delete_rule & clear_session
    let (del_json, _) = mcp_call_tool(
        mcp_addr,
        &sid,
        &proto,
        15,
        "delete_rule",
        json!({"rule_id": "mcp-mock-orders"}),
    )
    .await;
    assert_eq!(del_json["deleted"], true);

    let (clear_json, _) = mcp_call_tool(
        mcp_addr,
        &sid,
        &proto,
        16,
        "clear_session",
        json!({"clear_pinned": true}),
    )
    .await;
    assert_eq!(clear_json["ok"], true);
    assert!(clear_json["cleared_flows"].as_u64().unwrap() >= 4);

    host.shutdown().await.unwrap();
    assert!(!discovery_path.exists(), "discovery file must be removed on shutdown");
}
