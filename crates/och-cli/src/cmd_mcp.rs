use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use och_host::{HostConfig, OpenCharlesHost};
use och_mcp::{default_user_discovery_path, serve_stdio};

#[derive(Debug, Args)]
pub struct McpArgs {
    /// Serve MCP over stdio (default when --http is omitted).
    #[arg(long)]
    pub stdio: bool,

    /// Serve MCP over loopback Streamable HTTP (e.g. 127.0.0.1:8890).
    #[arg(long)]
    pub http: Option<SocketAddr>,

    /// Proxy listen address for the embedded OpenCharles host.
    #[arg(long, default_value = "127.0.0.1:8888")]
    pub listen: SocketAddr,

    #[arg(long, default_value = ".opencharles")]
    pub data_dir: PathBuf,

    #[arg(long, value_delimiter = ',')]
    pub mitm_hosts: Vec<String>,

    #[arg(long)]
    pub rules: Option<PathBuf>,

    #[arg(long)]
    pub import_charles: Option<PathBuf>,

    #[arg(long)]
    pub discovery_file: Option<PathBuf>,
}

pub async fn run_mcp(args: McpArgs) -> i32 {
    let discovery_path = args
        .http
        .and_then(|_| args.discovery_file.or_else(default_user_discovery_path));

    let host = match OpenCharlesHost::start(HostConfig {
        listen_addr: args.listen,
        data_dir: args.data_dir,
        mitm_hosts: args.mitm_hosts,
        strip_alt_svc: true,
        rules_path: args.rules,
        import_charles_xml_path: args.import_charles,
        mcp_http_addr: args.http,
        mcp_discovery_path: discovery_path,
        ..HostConfig::default()
    })
    .await
    {
        Ok(h) => h,
        Err(err) => {
            eprintln!("error: failed to start OpenCharles MCP host: {err}");
            return 1;
        }
    };

    if let Some(http_addr) = host.mcp_http_addr() {
        eprintln!("OpenCharles proxy listening on http://{}", host.listen_addr());
        eprintln!("OpenCharles MCP listening on http://{http_addr}/mcp");
        wait_for_shutdown().await;
    } else {
        // Stdio mode: keep stdout strictly reserved for JSON-RPC MCP frames.
        eprintln!("OpenCharles proxy listening on http://{}", host.listen_addr());
        if let Err(err) = serve_stdio(host.mcp_server()).await {
            eprintln!("error: MCP stdio server failed: {err}");
            let _ = host.shutdown().await;
            return 1;
        }
    }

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
