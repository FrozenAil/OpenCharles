use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use clap::Args;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use och_cert::CertificateAuthority;
use och_core::OchError;
use och_host::{HostConfig, OpenCharlesHost};
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::ServerName;
use rustls_pki_types::pem::PemObject;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::rss::{bytes_to_mb, process_rss_bytes};

#[derive(Debug, Args)]
pub struct BenchArgs {
    #[arg(long, default_value_t = 5000)]
    pub requests: usize,

    #[arg(long, default_value_t = 50)]
    pub concurrency: usize,

    #[arg(long)]
    pub mitm: bool,

    #[arg(long)]
    pub json: bool,

    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub mode: String,
    pub requests: usize,
    pub concurrency: usize,
    pub isolated_daemon: bool,
    pub cold_start_ms: f64,
    pub idle_rss_mb: Option<f64>,
    pub post_load_rss_mb: Option<f64>,
    pub peak_rss_mb: Option<f64>,
    pub direct_rps: f64,
    pub proxy_rps: f64,
    pub direct_p50_ms: f64,
    pub direct_p95_ms: f64,
    pub direct_p99_ms: f64,
    pub proxy_p50_ms: f64,
    pub proxy_p95_ms: f64,
    pub proxy_p99_ms: f64,
    pub added_latency_p50_ms: f64,
    pub added_latency_p95_ms: f64,
    pub added_latency_p99_ms: f64,
}

#[derive(Debug)]
struct FixedCertResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

pub async fn run_bench(args: BenchArgs) -> i32 {
    match execute_bench(&args).await {
        Ok(report) => {
            let json_text = serde_json::to_string_pretty(&report).expect("serialize bench report");
            if let Some(ref out_path) = args.output
                && let Err(err) = std::fs::write(out_path, &json_text)
            {
                eprintln!("error: failed to write benchmark report: {err}");
                return 1;
            }
            if args.json {
                println!("{json_text}");
            } else {
                print_bench_table(&report);
            }
            0
        }
        Err(err) => {
            eprintln!("error: benchmark failed: {err}");
            1
        }
    }
}

async fn execute_bench(args: &BenchArgs) -> Result<BenchReport, OchError> {
    let temp = tempfile::tempdir()?;
    let requests = args.requests.max(1);
    let concurrency = args.concurrency.max(1).min(requests);

    let origin_ca = if args.mitm {
        Some(Arc::new(CertificateAuthority::generate("Bench Origin CA")?))
    } else {
        None
    };

    let extra_ca_path = if let Some(ref ca) = origin_ca {
        let p = temp.path().join("origin-ca.pem");
        std::fs::write(&p, ca.ca_cert_pem())?;
        Some(p)
    } else {
        None
    };

    let (origin_addr, origin_task) = spawn_origin_server(origin_ca.clone()).await?;

    // Run direct baseline first against the loopback origin.
    let direct_origin_connector = origin_ca.as_deref().map(tls_connector_from_ca);
    let direct_warmup = concurrency.min(16);
    let _ = run_load(
        LoadTarget::Direct {
            origin_addr,
            tls: direct_origin_connector.clone(),
        },
        direct_warmup,
        concurrency.min(direct_warmup),
        None,
    )
    .await?;
    let (direct_rps, direct_latencies, _) = run_load(
        LoadTarget::Direct {
            origin_addr,
            tls: direct_origin_connector,
        },
        requests,
        concurrency,
        None,
    )
    .await?;

    // Launch isolated opencharlesd daemon if available; fallback to in-process OpenCharlesHost.
    let daemon_data_dir = temp.path().join("proxy-data");
    let mitm_hosts = if args.mitm {
        vec!["localhost".to_string()]
    } else {
        Vec::new()
    };

    let start_instant = Instant::now();
    let mut daemon_child = None;
    let mut in_proc_host = None;
    let (proxy_addr, ca_cert_path, target_pid, isolated_daemon) =
        if let Some(bin_path) = find_daemon_binary() {
            let mut cmd = tokio::process::Command::new(bin_path);
            cmd.arg("--listen")
                .arg("127.0.0.1:0")
                .arg("--data-dir")
                .arg(&daemon_data_dir)
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            if !mitm_hosts.is_empty() {
                cmd.arg("--mitm-hosts").arg(mitm_hosts.join(","));
            }
            if let Some(ref ca_p) = extra_ca_path {
                cmd.arg("--extra-root-ca").arg(ca_p);
            }
            let mut child = cmd.spawn().map_err(OchError::Io)?;
            let pid = child.id().unwrap_or(0);
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| OchError::proxy("opencharlesd stdout unavailable"))?;
            let (addr, ca_path) = read_daemon_ready(stdout).await?;
            daemon_child = Some(child);
            (addr, ca_path, pid, true)
        } else {
            let host = OpenCharlesHost::start(HostConfig {
                listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                data_dir: daemon_data_dir,
                mitm_hosts,
                strip_alt_svc: true,
                extra_root_ca_pem: extra_ca_path,
                ..HostConfig::default()
            })
            .await?;
            let addr = host.listen_addr();
            let ca_path = host.ca_cert_path().clone();
            in_proc_host = Some(host);
            (addr, ca_path, std::process::id(), false)
        };
    let cold_start_ms = start_instant.elapsed().as_secs_f64() * 1000.0;

    let idle_rss = process_rss_bytes(target_pid);
    let peak_rss_bytes = Arc::new(AtomicU64::new(idle_rss.unwrap_or(0)));

    let proxy_tls = if args.mitm {
        let pem = std::fs::read(&ca_cert_path)?;
        Some(tls_connector_from_pem(&pem)?)
    } else {
        None
    };

    // Warm up proxy connections & leaf certificate cache.
    let warmup_reqs = concurrency.min(16);
    let _ = run_load(
        LoadTarget::Proxy {
            proxy_addr,
            origin_addr,
            tls: proxy_tls.clone(),
        },
        warmup_reqs,
        concurrency.min(warmup_reqs),
        Some(Arc::clone(&peak_rss_bytes)),
    )
    .await?;

    let (proxy_rps, proxy_latencies, post_rss) = {
        let stop_sampler = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop_sampler);
        let peak_ref = Arc::clone(&peak_rss_bytes);
        let sampler = tokio::spawn(async move {
            while !stop_flag.load(Ordering::Acquire) {
                if let Some(rss) = process_rss_bytes(target_pid) {
                    peak_ref.fetch_max(rss, Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let res = run_load(
            LoadTarget::Proxy {
                proxy_addr,
                origin_addr,
                tls: proxy_tls,
            },
            requests,
            concurrency,
            Some(Arc::clone(&peak_rss_bytes)),
        )
        .await;

        stop_sampler.store(true, Ordering::Release);
        let _ = sampler.await;
        let (rps, lats, sampled_peak) = res?;
        let post = process_rss_bytes(target_pid);
        if let Some(p) = post {
            sampled_peak.fetch_max(p, Ordering::Relaxed);
        }
        (rps, lats, post)
    };

    let peak_rss = {
        let val = peak_rss_bytes.load(Ordering::Acquire);
        if val > 0 { Some(val) } else { None }
    };

    if let Some(mut child) = daemon_child {
        #[cfg(unix)]
        if let Some(pid) = child.id() {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    }
    if let Some(host) = in_proc_host {
        let _ = host.shutdown().await;
    }
    origin_task.abort();

    let (direct_p50_ms, direct_p95_ms, direct_p99_ms) = percentiles(&direct_latencies);
    let (proxy_p50_ms, proxy_p95_ms, proxy_p99_ms) = percentiles(&proxy_latencies);

    Ok(BenchReport {
        mode: if args.mitm {
            "https_mitm".to_string()
        } else {
            "http".to_string()
        },
        requests,
        concurrency,
        isolated_daemon,
        cold_start_ms,
        idle_rss_mb: idle_rss.map(bytes_to_mb),
        post_load_rss_mb: post_rss.map(bytes_to_mb),
        peak_rss_mb: peak_rss.map(bytes_to_mb),
        direct_rps,
        proxy_rps,
        direct_p50_ms,
        direct_p95_ms,
        direct_p99_ms,
        proxy_p50_ms,
        proxy_p95_ms,
        proxy_p99_ms,
        added_latency_p50_ms: proxy_p50_ms - direct_p50_ms,
        added_latency_p95_ms: proxy_p95_ms - direct_p95_ms,
        added_latency_p99_ms: proxy_p99_ms - direct_p99_ms,
    })
}

fn find_daemon_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let name = if cfg!(windows) {
        "opencharlesd.exe"
    } else {
        "opencharlesd"
    };
    let candidate = dir.join(name);
    candidate.exists().then_some(candidate)
}

async fn read_daemon_ready(stdout: tokio::process::ChildStdout) -> Result<(SocketAddr, PathBuf), OchError> {
    let mut reader = BufReader::new(stdout);
    let mut listen_addr = None;
    let mut ca_cert = None;

    let fut = async {
        while listen_addr.is_none() || ca_cert.is_none() {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(OchError::proxy("opencharlesd exited before printing readiness"));
            }
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("LISTEN_ADDR=") {
                listen_addr = Some(
                    rest.parse::<SocketAddr>()
                        .map_err(|e| OchError::proxy(format!("invalid LISTEN_ADDR: {e}")))?,
                );
            } else if let Some(rest) = trimmed.strip_prefix("CA_CERT=") {
                ca_cert = Some(PathBuf::from(rest));
            }
        }
        Ok((listen_addr.unwrap(), ca_cert.unwrap()))
    };

    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .map_err(|_| OchError::proxy("timed out waiting for opencharlesd readiness"))?
}

async fn spawn_origin_server(
    origin_ca: Option<Arc<CertificateAuthority>>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), OchError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let tls_acceptor = if let Some(ca) = origin_ca {
        let leaf = ca.issue_leaf_uncached("localhost")?;
        let key = aws_lc_rs::sign::any_ecdsa_type(&leaf.private_key_der())
            .map_err(|e| OchError::tls(format!("bench origin key error: {e}")))?;
        let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![leaf.cert_der], key));
        let mut cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| OchError::tls(e.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCertResolver(certified)));
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(TlsAcceptor::from(Arc::new(cfg)))
    } else {
        None
    };

    let task = tokio::spawn(async move {
        let payload = Bytes::from_static(br#"{"ok":true,"service":"opencharles-bench"}"#);
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let _ = tcp.set_nodelay(true);
            let acceptor = tls_acceptor.clone();
            let body = payload.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let body = body.clone();
                    async move {
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .header(CONTENT_LENGTH, body.len())
                                .body(Full::new(body))
                                .expect("valid bench response"),
                        )
                    }
                });
                if let Some(acc) = acceptor {
                    if let Ok(tls) = acc.accept(tcp).await {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    }
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                }
            });
        }
    });

    Ok((addr, task))
}

#[derive(Clone)]
enum LoadTarget {
    Direct {
        origin_addr: SocketAddr,
        tls: Option<TlsConnector>,
    },
    Proxy {
        proxy_addr: SocketAddr,
        origin_addr: SocketAddr,
        tls: Option<TlsConnector>,
    },
}

async fn run_load(
    target: LoadTarget,
    total_requests: usize,
    concurrency: usize,
    rss_peak: Option<Arc<AtomicU64>>,
) -> Result<(f64, Vec<f64>, Arc<AtomicU64>), OchError> {
    let peak = rss_peak.unwrap_or_else(|| Arc::new(AtomicU64::new(0)));
    let next_idx = Arc::new(AtomicU64::new(0));
    let start = Instant::now();

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let target = target.clone();
        let next_idx = Arc::clone(&next_idx);
        let peak = Arc::clone(&peak);
        handles.push(tokio::spawn(async move {
            let mut latencies = Vec::new();
            let mut client = connect_worker_client(&target).await?;

            loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed) as usize;
                if idx >= total_requests {
                    break;
                }
                let t0 = Instant::now();
                let req = build_worker_request(&target, idx)?;
                let res = client
                    .send_request(req)
                    .await
                    .map_err(|e| OchError::proxy(format!("bench request failed: {e}")))?;
                let _bytes = res
                    .into_body()
                    .collect()
                    .await
                    .map_err(|e| OchError::proxy(format!("bench body read failed: {e}")))?
                    .to_bytes();
        latencies.push(t0.elapsed().as_secs_f64() * 1000.0);
        let _ = &peak;
            }
            Ok::<_, OchError>(latencies)
        }));
    }

    let mut all_latencies = Vec::with_capacity(total_requests);
    for h in handles {
        let lats = h
            .await
            .map_err(|e| OchError::proxy(format!("bench worker join failed: {e}")))??;
        all_latencies.extend(lats);
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let rps = (total_requests as f64) / elapsed;
    Ok((rps, all_latencies, peak))
}

enum WorkerClient {
    H1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
}

impl WorkerClient {
    async fn send_request(
        &mut self,
        req: Request<Full<Bytes>>,
    ) -> Result<Response<Incoming>, hyper::Error> {
        match self {
            WorkerClient::H1(s) => s.send_request(req).await,
        }
    }
}

async fn connect_worker_client(target: &LoadTarget) -> Result<WorkerClient, OchError> {
    match target {
        LoadTarget::Direct { origin_addr, tls } => {
            let tcp = TcpStream::connect(origin_addr).await?;
            let _ = tcp.set_nodelay(true);
            if let Some(connector) = tls {
                let tls_stream = connector
                    .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
                    .await
                    .map_err(|e| OchError::tls(format!("direct bench TLS error: {e}")))?;
                let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|e| OchError::proxy(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(WorkerClient::H1(sender))
            } else {
                let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                    .await
                    .map_err(|e| OchError::proxy(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(WorkerClient::H1(sender))
            }
        }
        LoadTarget::Proxy {
            proxy_addr,
            origin_addr,
            tls,
        } => {
            let mut tcp = TcpStream::connect(proxy_addr).await?;
            let _ = tcp.set_nodelay(true);
            if let Some(connector) = tls {
                let connect_req = format!(
                    "CONNECT localhost:{} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
                    origin_addr.port(),
                    origin_addr.port()
                );
                tcp.write_all(connect_req.as_bytes()).await?;
                let mut resp = [0u8; 64];
                let n = tcp.read(&mut resp).await?;
                if !String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200") {
                    return Err(OchError::proxy("CONNECT handshake rejected during benchmark"));
                }
                let tls_stream = connector
                    .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
                    .await
                    .map_err(|e| OchError::tls(format!("proxy bench TLS error: {e}")))?;
                let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|e| OchError::proxy(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(WorkerClient::H1(sender))
            } else {
                let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                    .await
                    .map_err(|e| OchError::proxy(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(WorkerClient::H1(sender))
            }
        }
    }
}

fn build_worker_request(target: &LoadTarget, idx: usize) -> Result<Request<Full<Bytes>>, OchError> {
    let uri = match target {
        LoadTarget::Direct { .. }
        | LoadTarget::Proxy {
            tls: Some(_), ..
        } => format!("/bench/{idx}"),
        LoadTarget::Proxy {
            origin_addr,
            tls: None,
            ..
        } => format!("http://127.0.0.1:{}/bench/{idx}", origin_addr.port()),
    };
    let host_hdr = match target {
        LoadTarget::Direct { origin_addr, tls: Some(_) }
        | LoadTarget::Proxy { origin_addr, tls: Some(_), .. } => {
            format!("localhost:{}", origin_addr.port())
        }
        LoadTarget::Direct { origin_addr, tls: None }
        | LoadTarget::Proxy { origin_addr, tls: None, .. } => {
            format!("127.0.0.1:{}", origin_addr.port())
        }
    };
    Request::builder()
        .method("GET")
        .uri(uri)
        .header("Host", host_hdr)
        .body(Full::new(Bytes::new()))
        .map_err(|e| OchError::proxy(e.to_string()))
}

fn tls_connector_from_ca(ca: &CertificateAuthority) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_cert_der().clone()).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

fn tls_connector_from_pem(pem_bytes: &[u8]) -> Result<TlsConnector, OchError> {
    let mut roots = RootCertStore::empty();
    for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = cert.map_err(|e| OchError::cert(format!("parse CA PEM failed: {e}")))?;
        roots
            .add(cert)
            .map_err(|e| OchError::cert(format!("add CA PEM failed: {e}")))?;
    }
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| OchError::tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn percentiles(samples: &[f64]) -> (f64, f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    (
        pick_pct(&sorted, 0.50),
        pick_pct(&sorted, 0.95),
        pick_pct(&sorted, 0.99),
    )
}

fn pick_pct(sorted: &[f64], p: f64) -> f64 {
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn print_bench_table(r: &BenchReport) {
    println!("=== OpenCharles Phase 1A Loopback Benchmark ({}) ===", r.mode);
    println!("Requests / Concurrency : {} / {}", r.requests, r.concurrency);
    println!(
        "Target Process         : {}",
        if r.isolated_daemon {
            "opencharlesd (isolated)"
        } else {
            "in-process OpenCharlesHost"
        }
    );
    println!("Cold Start             : {:.2} ms", r.cold_start_ms);
    if let Some(idle) = r.idle_rss_mb {
        println!("Idle RSS               : {:.2} MB", idle);
    }
    if let Some(post) = r.post_load_rss_mb {
        println!("Post-load RSS          : {:.2} MB", post);
    }
    if let Some(peak) = r.peak_rss_mb {
        println!("Peak RSS               : {:.2} MB", peak);
    }
    println!(
        "Throughput (req/s)     : direct {:.0} | proxy {:.0}",
        r.direct_rps, r.proxy_rps
    );
    println!(
        "Latency P50 (ms)       : direct {:.3} | proxy {:.3} | overhead {:+.3}",
        r.direct_p50_ms, r.proxy_p50_ms, r.added_latency_p50_ms
    );
    println!(
        "Latency P95 (ms)       : direct {:.3} | proxy {:.3} | overhead {:+.3}",
        r.direct_p95_ms, r.proxy_p95_ms, r.added_latency_p95_ms
    );
    println!(
        "Latency P99 (ms)       : direct {:.3} | proxy {:.3} | overhead {:+.3}",
        r.direct_p99_ms, r.proxy_p99_ms, r.added_latency_p99_ms
    );
}
