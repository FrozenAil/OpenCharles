use std::process::Command;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[tokio::test]
async fn och_run_injects_isolated_env_and_captures_child_traffic() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let mut reader = BufReader::new(stream);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            let body = "hello-from-origin";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
            let _ = reader.get_mut().flush().await;
        }
    });

    let och_bin = env!("CARGO_BIN_EXE_och");
    let py_script = format!(
        concat!(
            "import os, socket\n",
            "for k in ['HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','SSL_CERT_FILE','NODE_EXTRA_CA_CERTS','REQUESTS_CA_BUNDLE','CURL_CA_BUNDLE','NO_PROXY']:\n",
            "    assert k in os.environ and os.environ[k], f'missing {{k}}'\n",
            "assert os.environ['NO_PROXY'] == 'localhost,127.0.0.1'\n",
            "hp = os.environ['HTTP_PROXY'].replace('http://','').split(':')\n",
            "s = socket.create_connection((hp[0], int(hp[1])))\n",
            "s.sendall(b'GET http://127.0.0.1:{}/och-run-smoke HTTP/1.1\\r\\nHost: 127.0.0.1:{}\\r\\nConnection: close\\r\\n\\r\\n')\n",
            "data = b''\n",
            "while True:\n",
            "    chunk = s.recv(4096)\n",
            "    if not chunk:\n",
            "        break\n",
            "    data += chunk\n",
            "assert b'hello-from-origin' in data, data\n",
            "print('CHILD_OK')\n"
        ),
        origin_addr.port(),
        origin_addr.port()
    );

    let output = tokio::task::spawn_blocking(move || {
        Command::new(och_bin)
            .args(["run", "--", "python3", "-c", &py_script])
            .output()
            .expect("spawn och run")
    })
    .await
    .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "och run failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
        output.status
    );
    assert!(stdout.contains("CHILD_OK"), "stdout={stdout}");
    assert!(
        stdout.contains("OpenCharles Capture Summary"),
        "stdout={stdout}"
    );
    assert!(stdout.contains("/och-run-smoke"), "stdout={stdout}");

    server.abort();
}

#[test]
fn och_rules_import_charles_and_ai_summary_cli_smoke() {
    let dir = tempfile::tempdir().unwrap();
    let xml_path = dir.path().join("charles.xml");
    let rules_json_path = dir.path().join("rules.json");

    let xml = r#"<?xml version='1.0' encoding='UTF-8' ?>
    <charles-export>
      <sslProxying>
        <enabled>true</enabled>
        <locations>
          <locationMatch><location><host>api.example.com</host><port>443</port></location></locationMatch>
        </locations>
      </sslProxying>
      <mapLocal>
        <toolEnabled>true</toolEnabled>
        <mappings>
          <mapLocalMapping>
            <sourceLocation><protocol>https</protocol><host>api.example.com</host><path>/mock</path></sourceLocation>
            <dest>/tmp/mock.json</dest>
            <enabled>true</enabled>
          </mapLocalMapping>
        </mappings>
      </mapLocal>
    </charles-export>"#;
    std::fs::write(&xml_path, xml).unwrap();

    let och_bin = env!("CARGO_BIN_EXE_och");
    let import_out = Command::new(och_bin)
        .args([
            "rules",
            "import-charles",
            xml_path.to_str().unwrap(),
            "--output",
            rules_json_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn och rules import-charles");
    let import_stderr = String::from_utf8_lossy(&import_out.stderr);
    assert!(
        import_out.status.success(),
        "import-charles failed: stderr={import_stderr}"
    );
    assert!(rules_json_path.exists());
    let rules_text = std::fs::read_to_string(&rules_json_path).unwrap();
    assert!(rules_text.contains("api.example.com"));

    let ai_out = Command::new(och_bin)
        .args([
            "ai-summary",
            "--data-dir",
            dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("spawn och ai-summary");
    let ai_stdout = String::from_utf8_lossy(&ai_out.stdout);
    let ai_stderr = String::from_utf8_lossy(&ai_out.stderr);
    assert!(
        ai_out.status.success(),
        "ai-summary failed: stdout={ai_stdout}\nstderr={ai_stderr}"
    );
    let summary: serde_json::Value = serde_json::from_str(&ai_stdout).expect("valid JSON summary");
    assert_eq!(summary["trace_count"], 0);
}
