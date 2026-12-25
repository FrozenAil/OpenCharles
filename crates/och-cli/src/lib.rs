mod cmd_ai;
mod cmd_bench;
mod cmd_mcp;
mod cmd_plugin;
mod cmd_proto;
mod cmd_rules;
mod cmd_run;
mod cmd_start;
mod cmd_throttle;
mod rss;

use std::ffi::OsString;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "och",
    version,
    about = "OpenCharles headless CLI proxy runner, rules, AI inspector, MCP server & benchmark suite"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run OpenCharles proxy headlessly
    Start(cmd_start::StartArgs),
    /// Run a child command with isolated proxy and CA env vars injected
    Run(cmd_run::RunArgs),
    /// Start OpenCharles MCP server (stdio or loopback Streamable HTTP)
    Mcp(cmd_mcp::McpArgs),
    /// Manage declarative rules (import Charles XML, etc.)
    Rules(cmd_rules::RulesArgs),
    /// Manage local .proto workspace directories/files for gRPC decoding
    Proto(cmd_proto::ProtoArgs),
    /// Discover, inspect, and test WASI-P2 plugins
    Plugin(cmd_plugin::PluginArgs),
    /// Manage network throttling presets (3g, slow_4g, fast_4g, high_latency)
    Throttle(cmd_throttle::ThrottleArgs),
    /// Print AI/LLM cost, token, TTFT, and TPS summary for a session data dir
    AiSummary(cmd_ai::AiSummaryArgs),
    /// Internal pipe-bound system proxy crash rollback watchdog
    Watchdog {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Benchmark loopback direct vs OpenCharles proxy throughput and latency
    Bench(cmd_bench::BenchArgs),
}

/// Shared CLI entry point used by both the standalone `och` binary and the multicall
/// `opencharles-desktop --och-cli` dispatch path.
pub fn run_cli_from_args<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .try_init();

    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(err) => {
            let _ = err.print();
            return err.exit_code();
        }
    };

    if let Commands::Watchdog { args } = cli.command {
        return och_capture::run_watchdog_cli(&args);
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to build Tokio runtime: {err}");
            return 1;
        }
    };

    rt.block_on(async move {
        match cli.command {
            Commands::Start(args) => cmd_start::run_start(args).await,
            Commands::Run(args) => cmd_run::run_command(args).await,
            Commands::Mcp(args) => cmd_mcp::run_mcp(args).await,
            Commands::Rules(args) => cmd_rules::run_rules(args),
            Commands::Proto(args) => cmd_proto::run_proto(args),
            Commands::Plugin(args) => cmd_plugin::run_plugin(args),
            Commands::Throttle(args) => cmd_throttle::run_throttle(args),
            Commands::AiSummary(args) => cmd_ai::run_ai_summary(args),
            Commands::Watchdog { args } => och_capture::run_watchdog_cli(&args),
            Commands::Bench(args) => cmd_bench::run_bench(args).await,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_version_and_plugin_list_work_across_feature_modes() {
        assert_eq!(run_cli_from_args(["och", "--version"]), 0);
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_str().unwrap();
        assert_eq!(
            run_cli_from_args(["och", "plugin", "--data-dir", data_dir, "list"]),
            0
        );
        assert_eq!(
            och_plugin::wasm_runtime_compiled(),
            cfg!(feature = "plugins")
        );
    }
}
