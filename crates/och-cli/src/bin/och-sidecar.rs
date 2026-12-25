// Zero-dependency std-only Unix exec trampoline that forwards bundled `och` invocations
// to sibling `opencharles-desktop --och-cli ...`, eliminating ~20+ MiB of duplicate binary size.
use std::process::Command;

fn main() {
    let exe_path = match std::env::current_exe() {
        Ok(p) => std::fs::canonicalize(&p).unwrap_or(p),
        Err(err) => {
            eprintln!("och-sidecar: failed to resolve current executable path: {err}");
            std::process::exit(127);
        }
    };

    let Some(dir) = exe_path.parent() else {
        eprintln!(
            "och-sidecar: executable has no parent directory: {}",
            exe_path.display()
        );
        std::process::exit(127);
    };

    let desktop_name = if cfg!(windows) {
        "opencharles-desktop.exe"
    } else {
        "opencharles-desktop"
    };
    let desktop_bin = dir.join(desktop_name);
    if !desktop_bin.exists() {
        eprintln!(
            "och-sidecar: sibling desktop binary not found at {}",
            desktop_bin.display()
        );
        std::process::exit(127);
    }

    let mut cmd = Command::new(&desktop_bin);
    cmd.arg("--och-cli");
    cmd.args(std::env::args_os().skip(1));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        eprintln!(
            "och-sidecar: exec {} failed: {err}",
            desktop_bin.display()
        );
        std::process::exit(127);
    }

    #[cfg(not(unix))]
    {
        match cmd.status() {
            Ok(status) => std::process::exit(status.code().unwrap_or(1)),
            Err(err) => {
                eprintln!(
                    "och-sidecar: spawn {} failed: {err}",
                    desktop_bin.display()
                );
                std::process::exit(127);
            }
        }
    }
}
