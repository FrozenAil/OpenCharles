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
