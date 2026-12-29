use std::fs;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use och_rules::{RuleEngine, import_charles_xml};

#[derive(Debug, Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    pub action: RulesAction,
}

#[derive(Debug, Subcommand)]
pub enum RulesAction {
    /// Import a Charles Proxy XML tool configuration file
    ImportCharles {
        /// Path to the Charles XML file
        xml_file: PathBuf,
        /// Optional path to write the converted OpenCharles JSON ruleset
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
}

pub fn run_rules(args: RulesArgs) -> i32 {
    match args.action {
        RulesAction::ImportCharles { xml_file, output } => {
            let xml = match fs::read_to_string(&xml_file) {
                Ok(text) => text,
                Err(err) => {
                    eprintln!("error: failed to read {}: {err}", xml_file.display());
                    return 1;
                }
            };
            let (cfg, report) = match import_charles_xml(&xml) {
                Ok(res) => res,
                Err(err) => {
                    eprintln!("error: failed to import Charles XML: {err}");
                    return 1;
                }
            };
            if let Some(out_path) = output {
                let engine = match RuleEngine::new(cfg) {
                    Ok(e) => e,
                    Err(err) => {
                        eprintln!("error: failed to compile imported rules: {err}");
                        return 1;
                    }
                };
                if let Err(err) = engine.save_json(&out_path) {
                    eprintln!("error: failed to save {}: {err}", out_path.display());
                    return 1;
                }
                println!("Saved rules JSON to {}", out_path.display());
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&cfg).expect("serialize imported rules")
                );
            }
            eprintln!(
                "Imported: ssl_include={} ssl_exclude={} map_local={} map_remote={} rewrite_sets={} rewrite_actions={} block_list={} allow_list={} dns_spoof={} no_caching={} mirror={} reverse_proxies={} client_certs={}",
                report.ssl_includes_imported,
                report.ssl_excludes_imported,
                report.map_local_imported,
                report.map_remote_imported,
                report.rewrite_sets_imported,
                report.rewrite_actions_imported,
                report.block_list_imported,
                report.allow_list_imported,
                report.dns_spoofing_imported,
                report.no_caching_imported,
                report.mirror_imported,
                report.reverse_proxies_imported,
                report.client_certs_imported
            );
            for w in &report.warnings {
                eprintln!("warning: {w}");
            }
            0
        }
    }
}
