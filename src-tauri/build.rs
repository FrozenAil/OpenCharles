use std::fs;
use std::path::PathBuf;

fn ensure_sidecar_stub(bin_name: &str, target: &str) {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let binaries_dir = manifest_dir.join("binaries");
    let _ = fs::create_dir_all(&binaries_dir);
    let ext = if target.contains("windows") { ".exe" } else { "" };
    let dest = binaries_dir.join(format!("{bin_name}-{target}{ext}"));
    if dest.exists() {
        return;
    }
    let release_candidate = manifest_dir
        .join("..")
        .join("target")
        .join("release")
        .join(format!("{bin_name}{ext}"));
    if release_candidate.exists() {
        let _ = fs::copy(&release_candidate, &dest);
    } else {
        // Minimal placeholder solely so `cargo check` / `cargo test` succeeds before `prepare-sidecars`.
        let _ = fs::write(&dest, "#!/bin/sh\nexit 0\n");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o755));
    }
}

fn main() {
    if let Ok(target) = std::env::var("TARGET") {
        ensure_sidecar_stub("och", &target);
        ensure_sidecar_stub("och-watchdog", &target);
    }
    tauri_build::build();
}
