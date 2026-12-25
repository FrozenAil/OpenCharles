use std::net::SocketAddr;
use std::path::Path;

/// Constructs consistent proxy and Root CA environment variables for isolated subprocess capture.
#[derive(Debug, Clone)]
pub struct ProxyEnvInjector {
    pub proxy_url: String,
    pub ca_cert_path: String,
    pub no_proxy: String,
}

impl ProxyEnvInjector {
    pub fn new(proxy_addr: SocketAddr, ca_cert_path: &Path) -> Self {
        Self::with_no_proxy(proxy_addr, ca_cert_path, "localhost,127.0.0.1")
    }

    pub fn with_no_proxy(proxy_addr: SocketAddr, ca_cert_path: &Path, no_proxy: &str) -> Self {
        Self {
            proxy_url: format!("http://{proxy_addr}"),
            ca_cert_path: ca_cert_path.display().to_string(),
            no_proxy: no_proxy.to_string(),
        }
    }

    /// Returns all injected `(key, value)` environment variable pairs.
    pub fn env_pairs(&self) -> Vec<(String, String)> {
        vec![
            ("HTTP_PROXY".to_string(), self.proxy_url.clone()),
            ("HTTPS_PROXY".to_string(), self.proxy_url.clone()),
            ("ALL_PROXY".to_string(), self.proxy_url.clone()),
            ("http_proxy".to_string(), self.proxy_url.clone()),
            ("https_proxy".to_string(), self.proxy_url.clone()),
            ("all_proxy".to_string(), self.proxy_url.clone()),
            ("SSL_CERT_FILE".to_string(), self.ca_cert_path.clone()),
            ("NODE_EXTRA_CA_CERTS".to_string(), self.ca_cert_path.clone()),
            ("REQUESTS_CA_BUNDLE".to_string(), self.ca_cert_path.clone()),
            ("CURL_CA_BUNDLE".to_string(), self.ca_cert_path.clone()),
            (
                "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH".to_string(),
                self.ca_cert_path.clone(),
            ),
            ("NO_PROXY".to_string(), self.no_proxy.clone()),
            ("no_proxy".to_string(), self.no_proxy.clone()),
        ]
    }

    pub fn apply_std(&self, cmd: &mut std::process::Command) {
        for (k, v) in self.env_pairs() {
            cmd.env(k, v);
        }
    }

    pub fn apply_tokio(&self, cmd: &mut tokio::process::Command) {
        for (k, v) in self.env_pairs() {
            cmd.env(k, v);
        }
    }
}
