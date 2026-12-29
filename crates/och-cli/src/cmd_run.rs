use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use och_capture::ProxyEnvInjector;
use och_core::FlowSummary;
use och_host::{HostConfig, OpenCharlesHost};
use tokio::process::Command;

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(long)]
    pub data_dir: Option<PathBuf>,

    #[arg(long, value_delimiter = ',')]
    pub mitm_hosts: Vec<String>,

    #[arg(long)]
    pub rules: Option<PathBuf>,

    #[arg(long)]
    pub import_charles: Option<PathBuf>,

    /// Start an ephemeral loopback MCP Streamable HTTP server alongside the proxy.
    #[arg(long)]
    pub mcp: bool,

    /// Bind MCP Streamable HTTP server to an explicit loopback address.
    #[arg(long)]
    pub mcp_http: Option<SocketAddr>,

    /// Upstream proxy URL (e.g. http://user:pass@127.0.0.1:7897 or socks5://user:pass@127.0.0.1:1080)
    #[arg(long)]
    pub upstream_proxy: Option<String>,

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

    let mcp_http_addr = args
        .mcp_http
        .or_else(|| args.mcp.then(|| SocketAddr::from(([127, 0, 0, 1], 0))));
    let mcp_discovery_path = mcp_http_addr.map(|_| data_dir.join("mcp-discovery.json"));

    let host = match OpenCharlesHost::start(HostConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir,
        mitm_hosts,
        strip_alt_svc: true,
        rules_path: args.rules,
        import_charles_xml_path: args.import_charles,
        mcp_http_addr,
        mcp_discovery_path,
        upstream_proxy: args.upstream_proxy,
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

    if let Some(mcp_addr) = host.mcp_http_addr() {
        eprintln!("OpenCharles MCP Streamable HTTP: http://{mcp_addr}/mcp");
    }

    let (program, cmd_args) = match args.command.split_first() {
        Some((p, rest)) => (p, rest),
        None => {
            let _ = host.shutdown().await;
            return 2;
        }
    };

    let injector = ProxyEnvInjector::new(host.listen_addr(), host.ca_cert_path());
    let mut cmd = Command::new(program);
    cmd.args(cmd_args);
    injector.apply_tokio(&mut cmd);
    let status = cmd.status().await;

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

    let ai_summary = host.ai_session_summary();
    if ai_summary.trace_count > 0 {
        println!(
            "AI Traces: {} | in={} out={} cached={} | est_cost=${:.6}",
            ai_summary.trace_count,
            ai_summary.total_input_tokens,
            ai_summary.total_output_tokens,
            ai_summary.total_cached_tokens,
            ai_summary.total_estimated_cost_usd
        );
    }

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
