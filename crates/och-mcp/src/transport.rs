use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use och_core::OchError;
use rmcp::ServiceExt;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::discovery::{McpDiscoveryInfo, remove_discovery_file, write_discovery_file};
use crate::tools::OpenCharlesMcpServer;

/// Running handle for a loopback-only MCP Streamable HTTP server.
pub struct McpHttpHandle {
    listen_addr: SocketAddr,
    discovery_path: Option<PathBuf>,
    cancel_token: CancellationToken,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl McpHttpHandle {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn endpoint_url(&self) -> String {
        format!("http://{}/mcp", self.listen_addr)
    }

    pub fn discovery_path(&self) -> Option<&PathBuf> {
        self.discovery_path.as_ref()
    }

    pub async fn shutdown(self) {
        self.cancel_token.cancel();
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
        if let Some(ref path) = self.discovery_path {
            remove_discovery_file(path);
        }
    }
}

/// Runs the OpenCharles MCP server over stdio until EOF.
/// Note: callers must ensure tracing logs write strictly to stderr.
pub async fn serve_stdio(server: OpenCharlesMcpServer) -> Result<(), OchError> {
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| OchError::protocol(format!("MCP stdio init failed: {e}")))?;
    running
        .waiting()
        .await
        .map_err(|e| OchError::protocol(format!("MCP stdio server error: {e}")))?;
    Ok(())
}

/// Starts a loopback-only Streamable HTTP MCP server using `rmcp`'s official transport.
pub async fn start_streamable_http(
    server: OpenCharlesMcpServer,
    bind_addr: SocketAddr,
    discovery_path: Option<PathBuf>,
) -> Result<McpHttpHandle, OchError> {
    if !bind_addr.ip().is_loopback() {
        return Err(OchError::config(format!(
            "MCP HTTP server must bind to a loopback address (got {bind_addr})"
        )));
    }

    let listener = TcpListener::bind(bind_addr).await?;
    let actual_addr = listener.local_addr()?;

    if let Some(ref path) = discovery_path {
        write_discovery_file(path, &McpDiscoveryInfo::for_http(actual_addr))?;
    }

    let cancel_token = CancellationToken::new();
    let config = StreamableHttpServerConfig::default()
        .with_json_response(true)
        .with_legacy_session_mode(true)
        .with_cancellation_token(cancel_token.clone());

    let session_manager = Arc::new(LocalSessionManager::default());
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        session_manager,
        config,
    );

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((tcp, _peer)) => {
                            let _ = tcp.set_nodelay(true);
                            let svc = TowerToHyperService::new(service.clone());
                            tokio::spawn(async move {
                                let _ = hyper::server::conn::http1::Builder::new()
                                    .keep_alive(true)
                                    .serve_connection(TokioIo::new(tcp), svc)
                                    .await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "MCP HTTP accept error");
                        }
                    }
                }
            }
        }
    });

    Ok(McpHttpHandle {
        listen_addr: actual_addr,
        discovery_path,
        cancel_token,
        shutdown_tx,
        task,
    })
}
