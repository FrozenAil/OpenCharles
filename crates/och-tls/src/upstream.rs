use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use och_core::OchError;
use parking_lot::RwLock;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Marker trait for type-erased async duplex TLS streams.
pub trait AsyncIoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIoStream for T {}

/// Established upstream TLS stream along with its negotiated ALPN protocol (if any).
pub struct UpstreamTlsConnection {
    pub stream: Box<dyn AsyncIoStream>,
    pub negotiated_alpn: Option<Vec<u8>>,
}

/// Extension point for upstream TLS engines (default `rustls` + `aws-lc-rs`, future optional `boring`).
#[async_trait]
pub trait UpstreamTlsProvider: Send + Sync {
    async fn connect(
        &self,
        tcp: TcpStream,
        host: &str,
        alpn_protocols: &[Vec<u8>],
    ) -> Result<UpstreamTlsConnection, OchError>;

    /// Connects TLS over an already-wrapped async stream (e.g. `ThrottledIo<TcpStream>`).
    async fn connect_io(
        &self,
        _io: Box<dyn AsyncIoStream>,
        _host: &str,
        _alpn_protocols: &[Vec<u8>],
    ) -> Result<UpstreamTlsConnection, OchError> {
        Err(OchError::tls("connect_io unsupported by this upstream TLS provider"))
    }
}

/// Default upstream TLS provider backed by `rustls` + `aws-lc-rs` and `webpki-roots`.
pub struct RustlsUpstreamProvider {
    roots: Arc<RootCertStore>,
    config_cache: RwLock<HashMap<Vec<Vec<u8>>, Arc<ClientConfig>>>,
}

impl Default for RustlsUpstreamProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl RustlsUpstreamProvider {
    pub fn new() -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self {
            roots: Arc::new(roots),
            config_cache: RwLock::new(HashMap::new()),
        }
    }

    /// Adds a custom DER-encoded root CA certificate (for local dev servers / tests).
    pub fn with_extra_root_der(mut self, cert_der: CertificateDer<'static>) -> Result<Self, OchError> {
        let roots = Arc::make_mut(&mut self.roots);
        roots
            .add(cert_der)
            .map_err(|e| OchError::tls(format!("failed to add custom root CA DER: {e}")))?;
        self.config_cache.write().clear();
        Ok(self)
    }

    /// Adds one or more custom PEM-encoded root CA certificates.
    pub fn with_extra_root_pem(mut self, pem_bytes: &[u8]) -> Result<Self, OchError> {
        let roots = Arc::make_mut(&mut self.roots);
        let mut count = 0usize;
        for cert in CertificateDer::pem_slice_iter(pem_bytes) {
            let cert = cert
                .map_err(|e| OchError::tls(format!("failed to parse custom root CA PEM: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| OchError::tls(format!("failed to trust custom root CA: {e}")))?;
            count += 1;
        }
        if count == 0 {
            return Err(OchError::tls("no certificates found in custom root CA PEM"));
        }
        self.config_cache.write().clear();
        Ok(self)
    }

    fn client_config_for_alpn(&self, alpn_protocols: &[Vec<u8>]) -> Result<Arc<ClientConfig>, OchError> {
        if let Some(cfg) = self.config_cache.read().get(alpn_protocols) {
            return Ok(Arc::clone(cfg));
        }

        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| OchError::tls(format!("failed to configure upstream TLS versions: {e}")))?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_no_client_auth();
        cfg.alpn_protocols = alpn_protocols.to_vec();
        let arc_cfg = Arc::new(cfg);

        self.config_cache
            .write()
            .insert(alpn_protocols.to_vec(), Arc::clone(&arc_cfg));
        Ok(arc_cfg)
    }
}

#[async_trait]
impl UpstreamTlsProvider for RustlsUpstreamProvider {
    async fn connect(
        &self,
        tcp: TcpStream,
        host: &str,
        alpn_protocols: &[Vec<u8>],
    ) -> Result<UpstreamTlsConnection, OchError> {
        self.connect_generic(tcp, host, alpn_protocols).await
    }

    async fn connect_io(
        &self,
        io: Box<dyn AsyncIoStream>,
        host: &str,
        alpn_protocols: &[Vec<u8>],
    ) -> Result<UpstreamTlsConnection, OchError> {
        self.connect_generic(io, host, alpn_protocols).await
    }
}

impl RustlsUpstreamProvider {
    async fn connect_generic<S>(
        &self,
        stream: S,
        host: &str,
        alpn_protocols: &[Vec<u8>],
    ) -> Result<UpstreamTlsConnection, OchError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let normalized = host
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host.trim())
            .trim_end_matches('.')
            .to_string();
        let server_name = ServerName::try_from(normalized.clone())
            .map_err(|e| OchError::tls(format!("invalid upstream server name '{normalized}': {e}")))?;
        let cfg = self.client_config_for_alpn(alpn_protocols)?;
        let connector = TlsConnector::from(cfg);
        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| OchError::tls(format!("upstream TLS handshake failed for '{normalized}': {e}")))?;
        let negotiated_alpn = tls_stream
            .get_ref()
            .1
            .alpn_protocol()
            .map(|p| p.to_vec());
        Ok(UpstreamTlsConnection {
            stream: Box::new(tls_stream),
            negotiated_alpn,
        })
    }
}
