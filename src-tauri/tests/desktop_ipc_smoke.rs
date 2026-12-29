use std::net::SocketAddr;
use std::time::Duration;

use http::{Method, Request, StatusCode, header};
use och_core::{BodyPart, FlowId, FlowLifecycleEvent, FlowMeta, HeaderPair, TimingMetrics};
use och_host::{HostConfig, OpenCharlesHost, decode_viewport_frame};
use och_rules::{ClientCertRule, ReverseProxyRule, RuleEntry};
use opencharles_desktop_lib::blob_protocol::serve_blob_request;
use opencharles_desktop_lib::dto::{
    ClientCertRuleDto, ReverseProxyStatusDto, RuleSetDto, StructuredBodyInspectionDto,
    StructuredBodyKindDto,
};
use opencharles_desktop_lib::state::DesktopHostState;

#[tokio::test]
async fn desktop_state_ochv_blob_protocol_range_and_csp_smoke() {
    let dir = tempfile::tempdir().unwrap();
    let state = DesktopHostState::start_isolated(
        dir.path().to_path_buf(),
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .await
    .expect("start isolated desktop state");

    let status = state.status_dto().await.expect("status dto");
    assert_eq!(status.system_proxy_mode, "dry_run");
    assert_eq!(status.daemon_mode, "embedded");
    assert!(status.attached_pid.is_none());
    assert!(!status.system_proxy_enabled);
    assert!(status.upstream_proxy_url.is_none());
    assert!(status.detected_system_proxy.is_none());

    // Seed a flow with a >4 KiB body so it lands in L3 CAS storage for Range testing.
    let payload = "hello-opencharles-blob-".repeat(300); // ~6.9 KiB
    let hash_hex = {
        let host_arc = state.host_arc().expect("embedded host");
        let guard = host_arc.read().await;
        let host = guard.as_ref().unwrap();

        let mut writer = host
            .storage()
            .l3()
            .create_writer(FlowId(1), och_core::BodyPart::Response)
            .unwrap();
        writer.write_chunk(payload.as_bytes()).unwrap();
        let finished = writer.finish().unwrap();
        let hash_hex = finished.handle.hash_hex.clone();

        host.storage()
            .record_event_sync(FlowLifecycleEvent::Started {
                meta: Box::new(FlowMeta {
                    id: FlowId(1),
                    scheme: "https".to_string(),
                    method: "POST".to_string(),
                    host: "api.openai.com".to_string(),
                    port: 443,
                    path: "/v1/chat/completions".to_string(),
                    url: "https://api.openai.com/v1/chat/completions".to_string(),
                    http_version: "HTTP/1.1".to_string(),
                    client_addr: None,
                    process: None,
                    tls: None,
                    started_at_ms: 1_700_000_000_001,
                }),
                request_headers: vec![HeaderPair::new("Authorization", "Bearer sk-testsecret1234567890")],
                is_tunnel: false,
            })
            .unwrap();
        host.storage()
            .record_event_sync(FlowLifecycleEvent::ResponseHead {
                id: FlowId(1),
                status: 200,
                http_version: "HTTP/1.1".to_string(),
                headers: vec![HeaderPair::new("Content-Type", "text/plain; charset=utf-8")],
                content_type: Some("text/plain; charset=utf-8".to_string()),
                ttfb_ms: 12.0,
            })
            .unwrap();
        host.storage()
            .record_event_sync(FlowLifecycleEvent::Completed {
                id: FlowId(1),
                status: Some(200),
                req_bytes: 0,
                res_bytes: payload.len() as u64,
                response_body: Some(finished.handle),
                response_preview: payload[..64].to_string(),
                timing: TimingMetrics {
                    started_at_ms: 1_700_000_000_001,
                    ttfb_ms: Some(12.0),
                    total_ms: 20.0,
                    ..TimingMetrics::default()
                },
            })
            .unwrap();
        host.storage().flush().await.unwrap();

        let frame = host.current_viewport_frame();
        assert!(frame.starts_with(b"OCHV"));
        let decoded = decode_viewport_frame(&frame).unwrap();
        assert_eq!(decoded.matched_flows, 1);
        assert_eq!(decoded.rows[0].host, "api.openai.com");
        hash_hex
    };

    // Verify /flow/1/response offset+limit + mandatory sandbox CSP header.
    let flow_req = Request::builder()
        .method(Method::GET)
        .uri("och-blob://localhost/flow/1/response?offset=6&limit=11")
        .body(Vec::new())
        .unwrap();
    let flow_resp = serve_blob_request(state.host_arc().unwrap(), &flow_req).await;
    assert_eq!(flow_resp.status(), StatusCode::OK);
    assert_eq!(
        flow_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap(),
        "sandbox; default-src 'none'"
    );
    assert_eq!(
        flow_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    assert_eq!(String::from_utf8_lossy(flow_resp.body()), "opencharles");

    // Verify /cas/<hash> HTTP Range returns 206 Partial Content.
    let cas_req = Request::builder()
        .method(Method::GET)
        .uri(format!("och-blob://localhost/cas/{hash_hex}?mime=text%2Fplain"))
        .header(header::RANGE, "bytes=0-16")
        .body(Vec::new())
        .unwrap();
    let cas_resp = serve_blob_request(state.host_arc().unwrap(), &cas_req).await;
    assert_eq!(cas_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        String::from_utf8_lossy(cas_resp.body()),
        "hello-opencharles"
    );
    assert!(
        cas_resp
            .headers()
            .get(header::CONTENT_RANGE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("bytes 0-16/")
    );

    // DryRun system proxy toggle + shutdown must leave OS completely untouched.
    let on = state.proxy_capture().lock().set_enabled(true).unwrap();
    assert!(on.enabled);
    state.shutdown().await;
}

#[tokio::test]
async fn desktop_attaches_to_live_daemon_and_detaches_without_killing_it() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = OpenCharlesHost::start(HostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: dir.path().to_path_buf(),
        enable_control_api: true,
        control_api_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        write_daemon_json: true,
        ..HostConfig::default()
    })
    .await
    .expect("start simulated opencharlesd");

    assert!(daemon.daemon_json_path().is_some_and(|p| p.exists()));

    let state = DesktopHostState::attach_or_start(
        dir.path().to_path_buf(),
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .await
    .expect("attach to running daemon");

    assert_eq!(state.daemon_mode(), "attached");
    assert_eq!(state.attached_pid(), Some(std::process::id()));
    let st = state.status_dto().await.expect("attached status dto");
    assert_eq!(st.daemon_mode, "attached");
    assert_eq!(st.attached_pid, Some(std::process::id()));
    assert_eq!(st.listen_addr, daemon.listen_addr().to_string());

    // Shutting down the desktop shell MUST NOT kill or disrupt the daemon.
    let client = state.remote_client().expect("remote client");
    state.shutdown().await;
    assert!(client.health(Duration::from_millis(200)).await.is_ok());

    daemon.shutdown().await.expect("shutdown daemon cleanly");
}

#[tokio::test]
async fn desktop_v02b_redaction_client_cert_reverse_proxy_and_structured_body_parity() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = OpenCharlesHost::start(HostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: dir.path().to_path_buf(),
        enable_control_api: true,
        control_api_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        write_daemon_json: true,
        ..HostConfig::default()
    })
    .await
    .expect("start simulated opencharlesd");

    daemon
        .set_upstream_proxy(Some("socks5://alice:secret123@127.0.0.1:7897"))
        .expect("set upstream proxy");
    assert_eq!(
        daemon.upstream_proxy_redacted().as_deref(),
        Some("socks5://alice:***@127.0.0.1:7897")
    );

    // Seed a ClientCertRule with inline PEM and verify DTO strips key_pem while preserving it on edit.
    let fake_cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let fake_key = "-----BEGIN PRIVATE KEY-----\nTOPSECRETKEY\n-----END PRIVATE KEY-----\n";
    daemon
        .upsert_rule(RuleEntry::ClientCert(ClientCertRule {
            id: "cc-1".to_string(),
            name: "mTLS API".to_string(),
            enabled: true,
            host: "mtls.internal".to_string(),
            port: Some(8443),
            cert_path: None,
            key_path: None,
            cert_pem: Some(fake_cert.to_string()),
            key_pem: Some(fake_key.to_string()),
        }))
        .expect("upsert client cert");
    let dto_rules: RuleSetDto = daemon.list_rules().into();
    assert_eq!(dto_rules.client_certificates.len(), 1);
    assert!(dto_rules.client_certificates[0].key_pem.is_none());
    assert!(dto_rules.client_certificates[0].has_key_pem);

    // Editing metadata with key_pem=None must preserve the stored key on disk/memory.
    let edited_dto = ClientCertRuleDto {
        name: "mTLS API Renamed".to_string(),
        ..dto_rules.client_certificates[0].clone()
    };
    daemon
        .upsert_rule(RuleEntry::ClientCert(edited_dto.into()))
        .expect("update client cert without key_pem");
    let stored = daemon.list_rules();
    assert_eq!(stored.client_certificates[0].name, "mTLS API Renamed");
    assert_eq!(
        stored.client_certificates[0].key_pem.as_deref(),
        Some(fake_key)
    );

    // Seed a ReverseProxy rule and verify live bound_addr status.
    daemon
        .upsert_rule(RuleEntry::ReverseProxy(ReverseProxyRule {
            id: "rp-smoke".to_string(),
            name: "Smoke RP".to_string(),
            enabled: true,
            local_port: 0,
            remote_scheme: "http".to_string(),
            remote_host: "127.0.0.1".to_string(),
            remote_port: 9,
            preserve_host: false,
        }))
        .expect("upsert reverse proxy");
    let rp_embedded: Vec<ReverseProxyStatusDto> = daemon
        .sync_reverse_proxies()
        .await
        .expect("sync rp")
        .into_iter()
        .map(Into::into)
        .collect();
    assert_eq!(rp_embedded.len(), 1);
    assert!(rp_embedded[0].bound_addr.is_some());

    // Seed a form_urlencoded request flow and inspect structured body in Embedded mode.
    let form_body = b"tag=alpha&tag=beta&token=sk-proj-formsecret1234";
    let mut writer = daemon
        .storage()
        .l3()
        .create_writer(FlowId(77), BodyPart::Request)
        .unwrap();
    writer.write_chunk(form_body).unwrap();
    let finished = writer.finish().unwrap();
    daemon
        .storage()
        .record_event_sync(FlowLifecycleEvent::Started {
            meta: Box::new(FlowMeta {
                id: FlowId(77),
                scheme: "https".to_string(),
                method: "POST".to_string(),
                host: "form.internal".to_string(),
                port: 443,
                path: "/submit".to_string(),
                url: "https://form.internal/submit".to_string(),
                http_version: "HTTP/1.1".to_string(),
                client_addr: None,
                process: None,
                tls: None,
                started_at_ms: 1_700_000_000_077,
            }),
            request_headers: vec![HeaderPair::new(
                "Content-Type",
                "application/x-www-form-urlencoded",
            )],
            is_tunnel: false,
        })
        .unwrap();
    daemon
        .storage()
        .record_event_sync(FlowLifecycleEvent::RequestBodyRecorded {
            id: FlowId(77),
            body: finished.handle,
            preview: String::from_utf8_lossy(form_body).into_owned(),
        })
        .unwrap();
    daemon.storage().flush().await.unwrap();

    let embedded_body: StructuredBodyInspectionDto = daemon
        .inspect_structured_body(FlowId(77), BodyPart::Request, false)
        .await
        .expect("embedded structured body")
        .into();
    match embedded_body.body {
        StructuredBodyKindDto::FormUrlEncoded(ref f) => {
            assert_eq!(f.fields.len(), 3);
            assert_eq!(f.fields[0].name, "tag");
            assert_eq!(f.fields[0].value, "alpha");
            assert_eq!(f.fields[1].value, "beta");
        }
        other => panic!("expected FormUrlEncoded, got {other:?}"),
    }

    // Attach desktop state and verify Control API redacts upstream password & key_pem and matches body/rp results.
    let state = DesktopHostState::attach_or_start(
        dir.path().to_path_buf(),
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .await
    .expect("attach to daemon");
    let attached_status = state.status_dto().await.expect("attached status");
    assert_eq!(
        attached_status.upstream_proxy_redacted.as_deref(),
        Some("socks5://alice:***@127.0.0.1:7897")
    );
    assert_eq!(
        attached_status.upstream_proxy_url.as_deref(),
        Some("socks5://alice:***@127.0.0.1:7897")
    );
    assert!(!attached_status.upstream_proxy_url.unwrap().contains("secret123"));

    let client = state.remote_client().expect("remote client");
    let host_info = client
        .post_rpc_value("host_info", &serde_json::json!({}))
        .await
        .expect("host_info rpc");
    let host_info_text = host_info.to_string();
    assert!(!host_info_text.contains("secret123"));
    assert!(!host_info_text.contains("TOPSECRETKEY"));

    let attached_body: StructuredBodyInspectionDto = client
        .inspect_structured_body(FlowId(77), BodyPart::Request, false)
        .await
        .expect("attached structured body")
        .into();
    assert!(matches!(
        attached_body.body,
        StructuredBodyKindDto::FormUrlEncoded(_)
    ));

    let rp_val = client
        .post_rpc_value("reverse_proxies_status", &serde_json::json!({}))
        .await
        .expect("attached rp status");
    let rp_arr = rp_val
        .get("reverse_proxies")
        .and_then(|v| v.as_array())
        .expect("reverse_proxies array");
    assert_eq!(rp_arr.len(), 1);
    assert!(rp_arr[0].get("bound_addr").and_then(|v| v.as_str()).is_some());

    state.shutdown().await;
    daemon.shutdown().await.expect("shutdown daemon cleanly");
}
