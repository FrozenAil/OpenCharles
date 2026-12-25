mod cmd_bench;
mod cmd_run;
mod cmd_start;
mod rss;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "och",
    version,
    about = "OpenCharles headless CLI proxy runner & benchmark suite"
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
        Commands::Bench(args) => cmd_bench::run_bench(args).await,
    };
    std::process::exit(code);
}
