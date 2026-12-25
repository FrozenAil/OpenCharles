use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
#[cfg(feature = "plugins")]
use och_plugin::PluginFlowMeta;
use och_plugin::{PluginService, wasm_runtime_compiled};
use serde_json::json;

#[derive(Debug, Args)]
pub struct PluginArgs {
    #[arg(long, default_value = ".opencharles")]
    pub data_dir: PathBuf,

    #[command(subcommand)]
    pub action: PluginAction,
}

#[derive(Debug, Subcommand)]
pub enum PluginAction {
    /// List discovered plugin manifests under <data-dir>/plugins
    List,
    /// Inspect a plugin directory or plugin ID and validate its manifest/component
    Inspect {
        /// Plugin ID or path to a directory containing plugin.toml
        target: String,
    },
    /// Execute a plugin hook in the zero-capability WASI-P2 sandbox
    Test(PluginTestArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PluginHookKind {
    Decode,
    Redact,
    Export,
}

#[derive(Debug, Args)]
pub struct PluginTestArgs {
    /// Plugin ID or path to a plugin directory containing plugin.toml
    pub target: String,

    #[arg(long, value_enum, default_value_t = PluginHookKind::Decode)]
    pub hook: PluginHookKind,

    #[arg(long, default_value = "")]
    pub payload_hex: String,

    #[arg(long, default_value = "x-corp-token")]
    pub header_name: String,

    #[arg(long, default_value = "")]
    pub header_value: String,

    #[arg(long, default_value = "audit")]
    pub format: String,

    #[arg(long, default_value = "[]")]
    pub flows_json: String,
}

pub fn run_plugin(args: PluginArgs) -> i32 {
    let svc = match PluginService::open(&args.data_dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to initialize plugin service: {err}");
            return 1;
        }
    };

    match args.action {
        PluginAction::List => {
            let payload = json!({
                "runtime_compiled": wasm_runtime_compiled(),
                "data_dir": args.data_dir,
                "plugins_root": svc.plugins_root(),
                "plugins": svc.list_manifests(),
            });
            println!("{}", serde_json::to_string_pretty(&payload).expect("serialize plugins list"));
            0
        }
        PluginAction::Inspect { target } => match svc.inspect_plugin(&target) {
            Ok(report) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serialize plugin inspect")
                );
                0
            }
            Err(err) => {
                eprintln!("error: {err}");
                1
            }
        },
        PluginAction::Test(test_args) => run_plugin_test(&args.data_dir, &svc, test_args),
    }
}

fn run_plugin_test(data_dir: &std::path::Path, svc: &PluginService, test_args: PluginTestArgs) -> i32 {
    #[cfg(not(feature = "plugins"))]
    {
        let _ = (data_dir, svc, test_args);
        eprintln!(
            "error: WASI plugin runtime is not compiled in this binary (rebuild with --features plugins)"
        );
        1
    }

    #[cfg(feature = "plugins")]
    {
        let _ = data_dir;
        let report = match svc.inspect_plugin(&test_args.target) {
            Ok(r) => r,
            Err(err) => {
                eprintln!("error: {err}");
                return 1;
            }
        };

        let mut temp_svc: Option<och_plugin::WasmPluginHost> = None;
        if report.wasm_exists
            && let Ok(bytes) = std::fs::read(&report.wasm_path)
            && let Ok(host) =
                och_plugin::WasmPluginHost::new_empty(svc.plugins_root().to_path_buf())
            && host
                .register_component_bytes(report.manifest.clone(), &bytes)
                .is_ok()
        {
            temp_svc = Some(host);
        }

        match test_args.hook {
            PluginHookKind::Decode => {
                let payload = match decode_hex(&test_args.payload_hex) {
                    Ok(b) => b,
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        return 2;
                    }
                };
                let meta = PluginFlowMeta {
                    flow_id: 1,
                    direction: "response".to_string(),
                    host: "sandbox.local".to_string(),
                    path: "/plugin-test".to_string(),
                    content_type: Some("application/octet-stream".to_string()),
                };
                let res = if let Some(ref host) = temp_svc {
                    och_plugin::PluginRegistry::decode_payload(host, &meta, &payload)
                } else {
                    svc.decode_payload(&meta, &payload)
                };
                match res {
                    Ok(decoded) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({ "decoded": decoded }))
                                .expect("serialize decode result")
                        );
                        0
                    }
                    Err(err) => {
                        eprintln!("error: {err}");
                        1
                    }
                }
            }
            PluginHookKind::Redact => {
                let res = if let Some(ref host) = temp_svc {
                    och_plugin::PluginRegistry::redact_header_value(
                        host,
                        &test_args.header_name,
                        &test_args.header_value,
                    )
                } else {
                    svc.redact_header_value(&test_args.header_name, &test_args.header_value)
                };
                match res {
                    Ok(value) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "header": test_args.header_name,
                                "redacted": value,
                            }))
                            .expect("serialize redact result")
                        );
                        0
                    }
                    Err(err) => {
                        eprintln!("error: {err}");
                        1
                    }
                }
            }
            PluginHookKind::Export => {
                let res = if let Some(ref host) = temp_svc {
                    och_plugin::PluginRegistry::export_flows(
                        host,
                        Some(&report.manifest.id),
                        &test_args.format,
                        &test_args.flows_json,
                    )
                } else {
                    svc.export_flows(
                        Some(&report.manifest.id),
                        &test_args.format,
                        &test_args.flows_json,
                    )
                };
                match res {
                    Ok(bytes) => {
                        let utf8 = String::from_utf8_lossy(&bytes);
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "bytes_len": bytes.len(),
                                "preview_utf8": utf8,
                            }))
                            .expect("serialize export result")
                        );
                        0
                    }
                    Err(err) => {
                        eprintln!("error: {err}");
                        1
                    }
                }
            }
        }
    }
}

#[cfg(feature = "plugins")]
fn decode_hex(raw: &str) -> Result<Vec<u8>, String> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(2) {
        return Err("payload hex string must have an even number of digits".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[cfg(feature = "plugins")]
fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(10 + b - b'a'),
        b'A'..=b'F' => Ok(10 + b - b'A'),
        _ => Err(format!("invalid hex character '{}'", b as char)),
    }
}
