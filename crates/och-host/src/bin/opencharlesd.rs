use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use och_host::{HostConfig, OpenCharlesHost};

#[derive(Debug, Parser)]
#[command(name = "opencharlesd", about = "OpenCharles headless proxy daemon")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8888")]
    listen: SocketAddr,

    #[arg(long, default_value = ".opencharles")]
    data_dir: PathBuf,

    #[arg(long, value_delimiter = ',')]
    mitm_hosts: Vec<String>,

    #[arg(long)]
    no_strip_alt_svc: bool,

    #[arg(long)]
    extra_root_ca: Option<PathBuf>,

    #[arg(long)]
    rules: Option<PathBuf>,

    #[arg(long)]
    import_charles: Option<PathBuf>,

    #[arg(long)]
    mcp_http: Option<SocketAddr>,

    #[arg(long)]
    mcp_discovery: Option<PathBuf>,

    #[arg(long)]
    control_api: Option<SocketAddr>,

    #[arg(long)]
    no_control_api: bool,

    /// Upstream proxy URL (e.g. http://user:pass@127.0.0.1:7897 or socks5://user:pass@127.0.0.1:1080)
    #[arg(long)]
    upstream_proxy: Option<String>,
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

    let args = Args::parse();
    let cfg = HostConfig {
        listen_addr: args.listen,
        data_dir: args.data_dir,
        mitm_hosts: args.mitm_hosts,
        strip_alt_svc: !args.no_strip_alt_svc,
        extra_root_ca_pem: args.extra_root_ca,
        rules_path: args.rules,
        import_charles_xml_path: args.import_charles,
        mcp_http_addr: args.mcp_http,
        mcp_discovery_path: args.mcp_discovery,
        enable_control_api: !args.no_control_api,
        control_api_addr: args.control_api,
        write_daemon_json: !args.no_control_api,
        upstream_proxy: args.upstream_proxy,
        ..HostConfig::default()
    };

    let host = match OpenCharlesHost::start(cfg).await {
        Ok(h) => h,
        Err(err) => {
            eprintln!("opencharlesd failed to start: {err}");
            std::process::exit(1);
        }
    };

    println!("LISTEN_ADDR={}", host.listen_addr());
    println!("CA_CERT={}", host.ca_cert_path().display());
    if let Some(mcp_addr) = host.mcp_http_addr() {
        println!("MCP_ADDR={mcp_addr}");
    }
    if let Some(ctrl_addr) = host.control_addr() {
        println!("CONTROL_ADDR={ctrl_addr}");
    }
    let _ = std::io::stdout().flush();

    wait_for_shutdown_signal().await;

    if let Err(err) = host.shutdown().await {
        eprintln!("opencharlesd shutdown error: {err}");
        std::process::exit(1);
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("register SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
