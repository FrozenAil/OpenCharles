use std::path::PathBuf;

use clap::{Args, Subcommand};
use och_proto::ProtoService;

#[derive(Debug, Args)]
pub struct ProtoArgs {
    #[arg(long, default_value = ".opencharles")]
    pub data_dir: PathBuf,

    #[command(subcommand)]
    pub action: ProtoAction,
}

#[derive(Debug, Subcommand)]
pub enum ProtoAction {
    /// List configured .proto workspace roots and files
    List,
    /// Add one or more .proto roots or files and compile with protox
    Add {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Clear configured .proto roots and files
    Clear,
}

pub fn run_proto(args: ProtoArgs) -> i32 {
    let svc = ProtoService::new(Some(&args.data_dir));
    match args.action {
        ProtoAction::List => {
            let cfg = svc.registry().config();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "roots": cfg.roots,
                    "files": cfg.files,
                    "loaded_files": svc.registry().loaded_file_count(),
                    "last_error": svc.registry().last_error(),
                }))
                .expect("serialize proto status")
            );
            0
        }
        ProtoAction::Add { paths } => {
            let mut cfg = svc.registry().config();
            for p in paths {
                if p.extension().and_then(|s| s.to_str()) == Some("proto") {
                    if !cfg.files.contains(&p) {
                        cfg.files.push(p);
                    }
                } else if !cfg.roots.contains(&p) {
                    cfg.roots.push(p);
                }
            }
            match svc.set_workspace(cfg.roots, cfg.files) {
                Ok(count) => {
                    println!("Compiled {count} .proto file(s) successfully.");
                    0
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
        ProtoAction::Clear => match svc.set_workspace(Vec::new(), Vec::new()) {
            Ok(_) => {
                println!("Cleared proto workspace.");
                0
            }
            Err(err) => {
                eprintln!("error: {err}");
                1
            }
        },
    }
}
