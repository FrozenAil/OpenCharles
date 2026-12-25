use std::path::PathBuf;

use clap::{Args, Subcommand};
use och_rules::{LocationPattern, RuleEngine, RuleSetConfig, ThrottlePreset};

#[derive(Debug, Args)]
pub struct ThrottleArgs {
    #[arg(long, default_value = ".opencharles/rules.json")]
    pub rules: PathBuf,

    #[command(subcommand)]
    pub action: ThrottleAction,
}

#[derive(Debug, Subcommand)]
pub enum ThrottleAction {
    /// Show current throttle configuration
    Status,
    /// Enable a preset (3g, slow_4g, fast_4g, high_latency) optionally scoped to hosts
    Preset {
        name: String,
        #[arg(long, value_delimiter = ',')]
        hosts: Vec<String>,
    },
    /// Disable global throttling
    Off,
}

pub fn run_throttle(args: ThrottleArgs) -> i32 {
    let engine = if args.rules.exists() {
        match RuleEngine::load_json(&args.rules) {
            Ok(e) => e,
            Err(err) => {
                eprintln!("error: failed to load {}: {err}", args.rules.display());
                return 1;
            }
        }
    } else {
        RuleEngine::new(RuleSetConfig::default()).expect("default ruleset compiles")
    };

    match args.action {
        ThrottleAction::Status => {
            let cfg = engine.get_config().throttle;
            println!(
                "{}",
                serde_json::to_string_pretty(&cfg).expect("serialize throttle config")
            );
            0
        }
        ThrottleAction::Preset { name, hosts } => {
            let preset = match name.trim().to_ascii_lowercase().as_str() {
                "3g" | "three_g" => ThrottlePreset::ThreeG,
                "slow_4g" | "slow_four_g" | "slow4g" => ThrottlePreset::SlowFourG,
                "fast_4g" | "fast_four_g" | "fast4g" => ThrottlePreset::FastFourG,
                "high_latency" | "highlatency" => ThrottlePreset::HighLatency,
                other => {
                    eprintln!("error: unknown preset '{other}' (expected 3g, slow_4g, fast_4g, high_latency)");
                    return 1;
                }
            };
            let mut cfg = engine.get_config();
            cfg.throttle.enabled = true;
            cfg.throttle.default_profile = preset.to_profile();
            if hosts.is_empty() {
                cfg.throttle.only_selected_hosts = false;
                cfg.throttle.selected_hosts.clear();
            } else {
                cfg.throttle.only_selected_hosts = true;
                cfg.throttle.selected_hosts = hosts
                    .into_iter()
                    .filter(|h| !h.trim().is_empty())
                    .map(|h| LocationPattern::new(h, None))
                    .collect();
            }
            if let Err(err) = engine.replace_config(cfg) {
                eprintln!("error: {err}");
                return 1;
            }
            if let Err(err) = engine.save_json(&args.rules) {
                eprintln!("error: failed to save {}: {err}", args.rules.display());
                return 1;
            }
            println!("Throttle preset '{name}' saved to {}.", args.rules.display());
            0
        }
        ThrottleAction::Off => {
            let mut cfg = engine.get_config();
            cfg.throttle.enabled = false;
            if let Err(err) = engine.replace_config(cfg) {
                eprintln!("error: {err}");
                return 1;
            }
            if let Err(err) = engine.save_json(&args.rules) {
                eprintln!("error: failed to save {}: {err}", args.rules.display());
                return 1;
            }
            println!("Throttle disabled in {}.", args.rules.display());
            0
        }
    }
}
