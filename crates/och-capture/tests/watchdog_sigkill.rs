#[cfg(unix)]
#[test]
fn sigkill_parent_triggers_watchdog_dry_run_rollback_under_100ms() {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use och_capture::{
        ProxyEndpointState, ServiceProxySnapshot, SystemProxySnapshot, WatchdogRollbackReport,
    };

    let dir = tempfile::tempdir().unwrap();
    let snap_path = dir.path().join("proxy-snapshot.json");
    let marker_path = dir.path().join("rollback-marker.json");

    let snapshot = SystemProxySnapshot {
        captured_at_ms: 1_700_000_000_000,
        platform: "macos".to_string(),
        services: vec![ServiceProxySnapshot {
            service: "Wi-Fi".to_string(),
            web: ProxyEndpointState {
                enabled: false,
                server: String::new(),
                port: 0,
            },
            secure_web: ProxyEndpointState {
                enabled: true,
                server: "prev.proxy.local".to_string(),
                port: 3128,
            },
            socks: ProxyEndpointState {
                enabled: false,
                server: String::new(),
                port: 0,
            },
        }],
    };
    fs::write(&snap_path, serde_json::to_string(&snapshot).unwrap()).unwrap();

    let watchdog_bin = env!("CARGO_BIN_EXE_och-watchdog");
    let mut victim = Command::new(watchdog_bin)
        .args([
            "--test-victim-parent",
            watchdog_bin,
            snap_path.to_str().unwrap(),
            marker_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn victim parent");

    let mut ready_line = String::new();
    let stdout = victim.stdout.take().unwrap();
    BufReader::new(stdout).read_line(&mut ready_line).unwrap();
    assert!(
        ready_line.starts_with("VICTIM_READY PID="),
        "unexpected victim line: {ready_line:?}"
    );

    let victim_pid = victim.id() as libc::pid_t;
    let kill_time = Instant::now();
    let rc = unsafe { libc::kill(victim_pid, libc::SIGKILL) };
    assert_eq!(rc, 0, "SIGKILL failed");
    let _ = victim.wait();

    // Poll at 1ms granularity for rollback marker written by orphaned och-watchdog.
    let deadline = kill_time + Duration::from_secs(2);
    let mut elapsed_to_marker = None;
    while Instant::now() < deadline {
        if marker_path.exists() {
            elapsed_to_marker = Some(kill_time.elapsed());
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    let elapsed = elapsed_to_marker.expect("watchdog rollback marker was never written");
    assert!(
        elapsed < Duration::from_millis(100),
        "watchdog rollback took {elapsed:?}, expected < 100ms"
    );

    let report: WatchdogRollbackReport =
        serde_json::from_str(&fs::read_to_string(&marker_path).unwrap()).unwrap();
    assert!(report.rolled_back);
    assert!(
        report
            .commands
            .iter()
            .any(|c| c == &vec!["-setwebproxystate", "Wi-Fi", "off"])
    );
    assert!(
        report
            .commands
            .iter()
            .any(|c| c == &vec!["-setsecurewebproxy", "Wi-Fi", "prev.proxy.local", "3128"])
    );
    assert!(!snap_path.exists(), "snapshot file should be cleaned up");
}
