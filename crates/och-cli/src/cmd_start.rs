use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use och_host::{HostConfig, OpenCharlesHost};

#[derive(Debug, Args)]
pub struct StartArgs {
    #[arg(long, default_value = "127.0.0.1:8888")]
    pub listen: SocketAddr,

    #[arg(long, default_value = ".opencharles")]
    pub data_dir: PathBuf,

    #[arg(long, value_delimiter = ',')]
    pub mitm_hosts: Vec<String>,

    #[arg(long)]
    pub no_strip_alt_svc: bool,

    #[arg(long)]
    pub rules: Option<PathBuf>,

    #[arg(long)]
    pub import_charles: Option<PathBuf>,

    #[arg(long)]
    pub mcp_http: Option<SocketAddr>,

    #[arg(long)]
    pub mcp_discovery: Option<PathBuf>,

    /// Upstream proxy URL (e.g. http://user:pass@127.0.0.1:7897 or socks5://user:pass@127.0.0.1:1080)
    #[arg(long)]
    pub upstream_proxy: Option<String>,
}

pub async fn run_start(args: StartArgs) -> i32 {
    let cfg = HostConfig {
        listen_addr: args.listen,
        data_dir: args.data_dir,
        mitm_hosts: args.mitm_hosts,
        strip_alt_svc: !args.no_strip_alt_svc,
        rules_path: args.rules,
        import_charles_xml_path: args.import_charles,
        mcp_http_addr: args.mcp_http,
        mcp_discovery_path: args.mcp_discovery,
        upstream_proxy: args.upstream_proxy,
        ..HostConfig::default()
    };

    let host = match OpenCharlesHost::start(cfg).await {
        Ok(h) => h,
        Err(err) => {
            eprintln!("error: failed to start OpenCharles proxy: {err}");
            return 1;
        }
    };

    println!("OpenCharles proxy listening on http://{}", host.listen_addr());
    println!("CA certificate: {}", host.ca_cert_path().display());
    if let Some(mcp_addr) = host.mcp_http_addr() {
        println!("MCP Streamable HTTP: http://{mcp_addr}/mcp");
    }
    println!("Press Ctrl-C to stop.");

    wait_for_shutdown().await;

    if let Err(err) = host.shutdown().await {
        eprintln!("error: shutdown failed: {err}");
        return 1;
    }
    0
}

async fn wait_for_shutdown() {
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
