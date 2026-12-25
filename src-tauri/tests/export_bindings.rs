use std::fs;
use std::path::PathBuf;

#[test]
fn export_bindings_ts() {
    let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("src")
        .join("bindings.ts");
    opencharles_desktop_lib::export_typescript_bindings(&out_path)
        .expect("export tauri-specta bindings");
    let content = fs::read_to_string(&out_path).expect("read generated bindings.ts");
    assert!(content.contains("hostStatus"), "expected hostStatus binding");
    assert!(content.contains("rulesTestMatch"), "expected rulesTestMatch binding");
    assert!(content.contains("aiDiffPrompts"), "expected aiDiffPrompts binding");
    assert!(
        !content.contains(": any;") && !content.contains(": any,"),
        "generated bindings must not leak untyped `any`"
    );
}
