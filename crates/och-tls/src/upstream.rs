use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use och_core::OchError;
use parking_lot::RwLock;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Marker trait for type-erased async duplex TLS streams.
pub trait AsyncIoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIoStream for T {}

/// Pure-Rust mTLS client certificate + private key pair loaded from PEM (PKCS#8, SEC1, or PKCS#1).
///
/// Private key material is never exposed in `Debug` output.
pub struct ClientCertIdentity {
    certs: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
    fingerprint: String,
}

impl fmt::Debug for ClientCertIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCertIdentity")
            .field("cert_count", &self.certs.len())
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl ClientCertIdentity {
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, OchError> {
        ensure_looks_like_pem(cert_pem, "client certificate")?;
        ensure_looks_like_pem(key_pem, "client private key")?;

        let mut certs = Vec::new();
        for cert in CertificateDer::pem_slice_iter(cert_pem) {
            let cert = cert
                .map_err(|e| OchError::tls(format!("failed to parse client cert PEM: {e}")))?
                .into_owned();
            certs.push(cert);
        }
        if certs.is_empty() {
            return Err(OchError::tls("no certificates found in client cert PEM"));
        }

        let key_der = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|e| OchError::tls(format!("failed to parse client private key PEM: {e}")))?
            .clone_key();

        Self::validate_and_build(certs, key_der)
    }

    pub fn from_combined_pem(pem: &[u8]) -> Result<Self, OchError> {
        ensure_looks_like_pem(pem, "combined client certificate/key")?;

        let mut certs = Vec::new();
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert
                .map_err(|e| OchError::tls(format!("failed to parse cert from combined PEM: {e}")))?
                .into_owned();
            certs.push(cert);
        }
        if certs.is_empty() {
            return Err(OchError::tls("no certificates found in combined PEM"));
        }

        let key_der = PrivateKeyDer::from_pem_slice(pem)
            .map_err(|e| {
                OchError::tls(format!(
                    "no supported private key found in combined PEM (provide key_path or key_pem): {e}"
                ))
            })?
            .clone_key();

        Self::validate_and_build(certs, key_der)
    }

    pub fn from_paths(cert_path: &Path, key_path: Option<&Path>) -> Result<Self, OchError> {
        reject_pkcs12_path(cert_path)?;
        if let Some(kp) = key_path {
            reject_pkcs12_path(kp)?;
        }
        let cert_bytes = fs::read(cert_path).map_err(|e| {
            OchError::tls(format!(
                "failed to read client certificate '{}': {e}",
                cert_path.display()
            ))
        })?;
        if let Some(kp) = key_path {
            let key_bytes = fs::read(kp).map_err(|e| {
                OchError::tls(format!(
                    "failed to read client private key '{}': {e}",
                    kp.display()
                ))
            })?;
            Self::from_pem(&cert_bytes, &key_bytes)
        } else {
            Self::from_combined_pem(&cert_bytes)
        }
    }

    fn validate_and_build(
        certs: Vec<CertificateDer<'static>>,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Self, OchError> {
        // Eagerly validate key compatibility with aws-lc-rs so misconfigured rules fail immediately.
        let provider = aws_lc_rs::default_provider();
        let _ = provider
            .key_provider
            .load_private_key(key_der.clone_key())
            .map_err(|e| OchError::tls(format!("invalid client private key for aws-lc-rs: {e}")))?;

        let mut hasher = Sha256::new();
        for cert in &certs {
            hasher.update(cert.as_ref());
        }
        let digest = hasher.finalize();
        let mut fingerprint = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut fingerprint, "{b:02x}");
        }
        Ok(Self {
            certs,
            key_der,
            fingerprint,
        })
    }
}

fn reject_pkcs12_path(path: &Path) -> Result<(), OchError> {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.ends_with(".p12") || lower.ends_with(".pfx") {
        let p = path.display();
        return Err(OchError::tls(format!(
            "PKCS#12 (.p12/.pfx) client certificates are not supported without OpenSSL. Convert '{p}' to PEM first:\n  openssl pkcs12 -in '{p}' -clcerts -nokeys -out client-cert.pem\n  openssl pkcs12 -in '{p}' -nocerts -nodes -out client-key.pem"
        )));
    }
    Ok(())
}

fn ensure_looks_like_pem(bytes: &[u8], label: &str) -> Result<(), OchError> {
    if !bytes.windows(5).any(|w| w == b"-----") {
        return Err(OchError::tls(format!(
            "{label} does not appear to be PEM-encoded. If you have a .p12/.pfx bundle, convert it with:\n  openssl pkcs12 -in client.p12 -clcerts -nokeys -out client-cert.pem\n  openssl pkcs12 -in client.p12 -nocerts -nodes -out client-key.pem"
        )));
    }
    Ok(())
}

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

    async fn connect_with_client_cert(
        &self,
        tcp: TcpStream,
        host: &str,
        alpn_protocols: &[Vec<u8>],
        client_cert: Option<&ClientCertIdentity>,
    ) -> Result<UpstreamTlsConnection, OchError> {
        if client_cert.is_some() {
            return Err(OchError::tls(
                "mTLS client certificates unsupported by this upstream TLS provider",
            ));
        }
        self.connect(tcp, host, alpn_protocols).await
    }

    async fn connect_io_with_client_cert(
        &self,
        io: Box<dyn AsyncIoStream>,
        host: &str,
        alpn_protocols: &[Vec<u8>],
        client_cert: Option<&ClientCertIdentity>,
    ) -> Result<UpstreamTlsConnection, OchError> {
        if client_cert.is_some() {
            return Err(OchError::tls(
                "mTLS client certificates unsupported by this upstream TLS provider",
            ));
        }
        self.connect_io(io, host, alpn_protocols).await
    }
}

type MtlsCacheKey = (Vec<Vec<u8>>, String);

/// Default upstream TLS provider backed by `rustls` + `aws-lc-rs` and `webpki-roots`.
pub struct RustlsUpstreamProvider {
    roots: Arc<RootCertStore>,
    config_cache: RwLock<HashMap<Vec<Vec<u8>>, Arc<ClientConfig>>>,
    mtls_config_cache: RwLock<HashMap<MtlsCacheKey, Arc<ClientConfig>>>,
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
            mtls_config_cache: RwLock::new(HashMap::new()),
        }
    }

    /// Adds a custom DER-encoded root CA certificate (for local dev servers / tests).
    pub fn with_extra_root_der(mut self, cert_der: CertificateDer<'static>) -> Result<Self, OchError> {
        let roots = Arc::make_mut(&mut self.roots);
        roots
            .add(cert_der)
            .map_err(|e| OchError::tls(format!("failed to add custom root CA DER: {e}")))?;
        self.config_cache.write().clear();
        self.mtls_config_cache.write().clear();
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
        self.mtls_config_cache.write().clear();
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

    fn client_config_for_mtls(
        &self,
        alpn_protocols: &[Vec<u8>],
        client_cert: &ClientCertIdentity,
    ) -> Result<Arc<ClientConfig>, OchError> {
        let cache_key = (alpn_protocols.to_vec(), client_cert.fingerprint.clone());
        if let Some(cfg) = self.mtls_config_cache.read().get(&cache_key) {
            return Ok(Arc::clone(cfg));
        }

        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| OchError::tls(format!("failed to configure upstream mTLS versions: {e}")))?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_client_auth_cert(client_cert.certs.clone(), client_cert.key_der.clone_key())
            .map_err(|e| OchError::tls(format!("failed to attach mTLS client cert: {e}")))?;
        cfg.alpn_protocols = alpn_protocols.to_vec();
        let arc_cfg = Arc::new(cfg);

        self.mtls_config_cache
            .write()
            .insert(cache_key, Arc::clone(&arc_cfg));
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
        self.connect_generic(tcp, host, alpn_protocols, None).await
    }

    async fn connect_io(
        &self,
        io: Box<dyn AsyncIoStream>,
        host: &str,
        alpn_protocols: &[Vec<u8>],
    ) -> Result<UpstreamTlsConnection, OchError> {
        self.connect_generic(io, host, alpn_protocols, None).await
    }

    async fn connect_with_client_cert(
        &self,
        tcp: TcpStream,
        host: &str,
        alpn_protocols: &[Vec<u8>],
        client_cert: Option<&ClientCertIdentity>,
    ) -> Result<UpstreamTlsConnection, OchError> {
        self.connect_generic(tcp, host, alpn_protocols, client_cert)
            .await
    }

    async fn connect_io_with_client_cert(
        &self,
        io: Box<dyn AsyncIoStream>,
        host: &str,
        alpn_protocols: &[Vec<u8>],
        client_cert: Option<&ClientCertIdentity>,
    ) -> Result<UpstreamTlsConnection, OchError> {
        self.connect_generic(io, host, alpn_protocols, client_cert)
            .await
    }
}

impl RustlsUpstreamProvider {
    async fn connect_generic<S>(
        &self,
        stream: S,
        host: &str,
        alpn_protocols: &[Vec<u8>],
        client_cert: Option<&ClientCertIdentity>,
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
        let cfg = match client_cert {
            Some(id) => self.client_config_for_mtls(alpn_protocols, id)?,
            None => self.client_config_for_alpn(alpn_protocols)?,
        };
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
