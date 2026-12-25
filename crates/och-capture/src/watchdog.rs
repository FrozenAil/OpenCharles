use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use och_core::OchError;
use serde::{Deserialize, Serialize};

use crate::macos_proxy::{
    CommandRunner, StdCommandRunner, SystemProxySnapshot, build_macos_restore_commands,
};

pub const WATCHDOG_READY_LINE: &str = "WATCHDOG_READY";

/// Execution mode for `och-watchdog`.
#[derive(Debug, Clone)]
pub enum WatchdogMode {
    /// Safe rollback test mode: writes a JSON marker file instead of calling `networksetup`.
    DryRunMarker(PathBuf),
    /// Production macOS mode: invokes `networksetup` restore commands. **Never use in tests.**
    LiveMacOs,
}

/// JSON report emitted by `och-watchdog` in [`WatchdogMode::DryRunMarker`] mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogRollbackReport {
    pub rolled_back: bool,
    pub rollback_us: u64,
    pub commands: Vec<Vec<String>>,
}

/// Live handle keeping the anonymous stdin pipe open for `och-watchdog`.
pub struct WatchdogGuard {
    _stdin: Option<ChildStdin>,
    child: Child,
}

impl WatchdogGuard {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Gracefully closes the stdin pipe and waits for the watchdog process to finish rollback.
    pub fn disarm_and_wait(mut self) -> Result<std::process::ExitStatus, OchError> {
        drop(self._stdin.take());
        Ok(self.child.wait()?)
    }
}

/// Spawns `och-watchdog` bound to this process via an anonymous stdin pipe.
///
/// Whether this process exits normally or is killed with `SIGKILL`, the OS kernel closes the
/// pipe immediately, waking `och-watchdog` from blocking `read()` to roll back system proxies.
pub fn spawn_watchdog(
    watchdog_exe: &Path,
    extra_subcommand: Option<&str>,
    snapshot: &SystemProxySnapshot,
    snapshot_path: &Path,
    mode: WatchdogMode,
) -> Result<WatchdogGuard, OchError> {
    if let Some(parent) = snapshot_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(snapshot)
        .map_err(|e| OchError::config(format!("failed to serialize proxy snapshot: {e}")))?;
    fs::write(snapshot_path, json)?;

    let mut cmd = Command::new(watchdog_exe);
    if let Some(sub) = extra_subcommand {
        cmd.arg(sub);
    }
    cmd.arg("--snapshot").arg(snapshot_path);
    match mode {
        WatchdogMode::DryRunMarker(marker_path) => {
            cmd.arg("--dry-run-marker").arg(marker_path);
        }
        WatchdogMode::LiveMacOs => {
            cmd.arg("--live-macos");
        }
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = cmd.spawn()?;
    let stdin = child
        ._stdin_take_fallback()
        .ok_or_else(|| OchError::proxy("watchdog stdin unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| OchError::proxy("watchdog stdout unavailable"))?;

    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.trim() != WATCHDOG_READY_LINE {
        let _ = child.kill();
        return Err(OchError::proxy(format!(
            "watchdog failed readiness handshake, got: {:?}",
            line.trim()
        )));
    }

    Ok(WatchdogGuard {
        _stdin: Some(stdin),
        child,
    })
}

trait ChildStdinExt {
    fn _stdin_take_fallback(&mut self) -> Option<ChildStdin>;
}

impl ChildStdinExt for Child {
    fn _stdin_take_fallback(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }
}

/// Entrypoint shared by both the standalone `och-watchdog` binary and `och watchdog`.
///
/// Pure synchronous `std` execution avoids Tokio startup overhead so rollback happens in < 10 ms.
pub fn run_watchdog_cli(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("--help" | "-h") => {
            println!(
                "och-watchdog {}\nPipe-bound system proxy crash rollback watchdog\n\nUsage:\n  och-watchdog --snapshot <path> (--dry-run-marker <path> | --live-macos)\n  och-watchdog --help\n  och-watchdog --version",
                env!("CARGO_PKG_VERSION")
            );
            return 0;
        }
        Some("--version" | "-V") => {
            println!("och-watchdog {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        _ => {}
    }

    // Internal helper used exclusively by `tests/watchdog_sigkill.rs` to test real SIGKILL.
    if args.first().map(String::as_str) == Some("--test-victim-parent") {
        if args.len() != 4 {
            eprintln!("usage: --test-victim-parent <watchdog_bin> <snapshot_path> <marker_path>");
            return 2;
        }
        return run_test_victim_parent(&args[1], &args[2], &args[3]);
    }

    let mut snapshot_path: Option<PathBuf> = None;
    let mut dry_run_marker: Option<PathBuf> = None;
    let mut live_macos = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--snapshot" => {
                i += 1;
                snapshot_path = args.get(i).map(PathBuf::from);
            }
            "--dry-run-marker" => {
                i += 1;
                dry_run_marker = args.get(i).map(PathBuf::from);
            }
            "--live-macos" => {
                live_macos = true;
            }
            other => {
                eprintln!("unknown watchdog argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let Some(snap_path) = snapshot_path else {
        eprintln!("watchdog error: --snapshot <path> is required");
        return 2;
    };
    let mode = match (dry_run_marker, live_macos) {
        (Some(marker), false) => WatchdogMode::DryRunMarker(marker),
        (None, true) => WatchdogMode::LiveMacOs,
        _ => {
            eprintln!("watchdog error: specify exactly one of --dry-run-marker or --live-macos");
            return 2;
        }
    };

    // Pre-load snapshot into RAM before signalling ready so EOF rollback requires zero reads.
    let snap_text = match fs::read_to_string(&snap_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("watchdog error: failed to read snapshot {}: {err}", snap_path.display());
            return 1;
        }
    };
    let snapshot: SystemProxySnapshot = match serde_json::from_str(&snap_text) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("watchdog error: invalid snapshot JSON: {err}");
            return 1;
        }
    };

    {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{WATCHDOG_READY_LINE}");
        let _ = out.flush();
    }

    // Block on stdin until parent exits normally or is SIGKILLed by the OS.
    let mut stdin = std::io::stdin().lock();
    let mut buf = [0u8; 64];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }

    let t0 = Instant::now();
    let commands = build_macos_restore_commands(&snapshot);
    match mode {
        WatchdogMode::DryRunMarker(marker_path) => {
            let report = WatchdogRollbackReport {
                rolled_back: true,
                rollback_us: t0.elapsed().as_micros() as u64,
                commands,
            };
            if let Some(parent) = marker_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp_marker = marker_path.with_extension("tmp");
            if let Ok(json) = serde_json::to_string_pretty(&report)
                && fs::write(&tmp_marker, json).is_ok()
            {
                let _ = fs::rename(&tmp_marker, &marker_path);
            }
        }
        WatchdogMode::LiveMacOs => {
            let runner = StdCommandRunner;
            for cmd in &commands {
                let _ = runner.run("networksetup", cmd);
            }
        }
    }

    let _ = fs::remove_file(&snap_path);
    0
}

fn run_test_victim_parent(watchdog_bin: &str, snapshot_path: &str, marker_path: &str) -> i32 {
    let snap_path = Path::new(snapshot_path);
    let snapshot: SystemProxySnapshot = match fs::read_to_string(snap_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
    {
        Some(s) => s,
        None => {
            eprintln!("victim parent failed to load snapshot");
            return 1;
        }
    };
    let _guard = match spawn_watchdog(
        Path::new(watchdog_bin),
        None,
        &snapshot,
        snap_path,
        WatchdogMode::DryRunMarker(PathBuf::from(marker_path)),
    ) {
        Ok(g) => g,
        Err(err) => {
            eprintln!("victim parent failed to spawn watchdog: {err}");
            return 1;
        }
    };
    {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "VICTIM_READY PID={}", std::process::id());
        let _ = out.flush();
    }
    std::thread::sleep(Duration::from_secs(60));
    0
}
