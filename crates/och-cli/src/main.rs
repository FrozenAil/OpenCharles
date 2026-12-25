mod cmd_ai;
mod cmd_bench;
mod cmd_mcp;
mod cmd_proto;
mod cmd_rules;
mod cmd_run;
mod cmd_start;
mod cmd_throttle;
mod rss;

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

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let code = match cli.command {
        Commands::Start(args) => cmd_start::run_start(args).await,
        Commands::Run(args) => cmd_run::run_command(args).await,
        Commands::Mcp(args) => cmd_mcp::run_mcp(args).await,
        Commands::Rules(args) => cmd_rules::run_rules(args),
        Commands::Proto(args) => cmd_proto::run_proto(args),
        Commands::Throttle(args) => cmd_throttle::run_throttle(args),
        Commands::AiSummary(args) => cmd_ai::run_ai_summary(args),
        Commands::Watchdog { args } => och_capture::run_watchdog_cli(&args),
        Commands::Bench(args) => cmd_bench::run_bench(args).await,
    };
    std::process::exit(code);
}
