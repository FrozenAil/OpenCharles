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
}

pub async fn run_start(args: StartArgs) -> i32 {
    let cfg = HostConfig {
        listen_addr: args.listen,
        data_dir: args.data_dir,
        mitm_hosts: args.mitm_hosts,
        strip_alt_svc: !args.no_strip_alt_svc,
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
