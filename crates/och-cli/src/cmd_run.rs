use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use och_core::FlowSummary;
use och_host::{HostConfig, OpenCharlesHost};
use tokio::process::Command;

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(long)]
    pub data_dir: Option<PathBuf>,

    #[arg(long, value_delimiter = ',')]
    pub mitm_hosts: Vec<String>,

    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

pub async fn run_command(args: RunArgs) -> i32 {
    let temp_dir = if args.data_dir.is_none() {
        match tempfile::tempdir() {
            Ok(d) => Some(d),
            Err(err) => {
                eprintln!("error: failed to create temp data dir: {err}");
                return 1;
            }
        }
    } else {
        None
    };

    let data_dir = args
        .data_dir
        .unwrap_or_else(|| temp_dir.as_ref().unwrap().path().to_path_buf());
    let mitm_hosts = if args.mitm_hosts.is_empty() {
        vec!["*".to_string()]
    } else {
        args.mitm_hosts
    };

    let host = match OpenCharlesHost::start(HostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir,
        mitm_hosts,
        strip_alt_svc: true,
        ..HostConfig::default()
    })
    .await
    {
        Ok(h) => h,
        Err(err) => {
            eprintln!("error: failed to start ephemeral proxy: {err}");
            return 1;
        }
    };

    let proxy_url = format!("http://{}", host.listen_addr());
    let ca_path = host.ca_cert_path().display().to_string();

    let (program, cmd_args) = match args.command.split_first() {
        Some((p, rest)) => (p, rest),
        None => {
            let _ = host.shutdown().await;
            return 2;
        }
    };

    let status = Command::new(program)
        .args(cmd_args)
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env("SSL_CERT_FILE", &ca_path)
        .env("NODE_EXTRA_CA_CERTS", &ca_path)
        .env("REQUESTS_CA_BUNDLE", &ca_path)
        .env("CURL_CA_BUNDLE", &ca_path)
        .env("NO_PROXY", "localhost,127.0.0.1")
        .env("no_proxy", "localhost,127.0.0.1")
        .status()
        .await;

    let exit_code = match status {
        Ok(st) => st.code().unwrap_or(1),
        Err(err) => {
            eprintln!("error: failed to spawn '{program}': {err}");
            127
        }
    };

    // Allow in-flight completion callbacks to enqueue into storage before flushing.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let _ = host.storage().flush().await;
    let flows = host.storage().list_summaries();
    print_summary_table(&flows);

    let _ = host.shutdown().await;
    exit_code
}

pub fn print_summary_table(flows: &[FlowSummary]) {
    println!();
    println!("=== OpenCharles Capture Summary ({} flows) ===", flows.len());
    if flows.is_empty() {
        println!("(no flows captured)");
        return;
    }
    println!(
        "{:<8} {:<7} {:<28} {:<36} {:>9} {:>10}",
        "METHOD", "STATUS", "HOST", "PATH", "DURATION", "SIZE"
    );
    for flow in flows {
        let status = flow
            .status
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{:?}", flow.state));
        let host = truncate(&flow.host, 28);
        let path = truncate(&flow.path, 36);
        let duration = format!("{:.2}ms", flow.duration_ms);
        let total_size = format_bytes(flow.req_bytes.saturating_add(flow.res_bytes));
        println!(
            "{:<8} {:<7} {:<28} {:<36} {:>9} {:>10}",
            truncate(&flow.method, 8),
            truncate(&status, 7),
            host,
            path,
            duration,
            total_size
        );
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2}MB", bytes as f64 / (1024.0 * 1024.0))
    }
}
