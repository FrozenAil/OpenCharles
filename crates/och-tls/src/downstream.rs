use std::sync::Arc;

use och_cert::{CertificateAuthority, IssuedLeafCert};
use och_core::OchError;
use parking_lot::RwLock;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// Dynamic SNI certificate resolver backed by [`CertificateAuthority`].
///
/// Hosts should be pre-warmed asynchronously via [`DownstreamTlsAcceptor::prepare_host`] so
/// `resolve` stays zero-latency on the TLS handshake thread.
pub struct DynamicSniCertResolver {
    ca: Arc<CertificateAuthority>,
    fallback_host: String,
    key_cache: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for DynamicSniCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicSniCertResolver")
            .field("fallback_host", &self.fallback_host)
            .finish()
    }
}

impl DynamicSniCertResolver {
    pub fn new(ca: Arc<CertificateAuthority>, fallback_host: String) -> Self {
        Self {
            ca,
            fallback_host: fallback_host.to_ascii_lowercase(),
            key_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn insert_leaf(&self, leaf: &IssuedLeafCert) -> Result<Arc<CertifiedKey>, OchError> {
        let certified = leaf_to_certified_key(leaf)?;
        self.key_cache
            .write()
            .insert(leaf.host.to_ascii_lowercase(), Arc::clone(&certified));
        Ok(certified)
    }

    fn resolve_for_host(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        let normalized = normalize_host(host);
        if let Some(hit) = self.key_cache.read().get(&normalized) {
            return Some(Arc::clone(hit));
        }
        let issued = self.ca.issue_leaf_uncached(&normalized).ok()?;
        self.insert_leaf(&issued).ok()
    }
}

impl ResolvesServerCert for DynamicSniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello
            .server_name()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.fallback_host);
        self.resolve_for_host(host)
    }
}

type ServerConfigKey = (String, Vec<Vec<u8>>);

/// Builds `rustls::ServerConfig` acceptors backed by dynamic ECDSA certs from [`CertificateAuthority`].
#[derive(Clone)]
pub struct DownstreamTlsAcceptor {
    ca: Arc<CertificateAuthority>,
    resolver_cache: Arc<RwLock<HashMap<String, Arc<CertifiedKey>>>>,
    server_config_cache: Arc<RwLock<HashMap<ServerConfigKey, Arc<ServerConfig>>>>,
}

impl DownstreamTlsAcceptor {
    pub fn new(ca: Arc<CertificateAuthority>) -> Self {
        Self {
            ca,
            resolver_cache: Arc::new(RwLock::new(HashMap::new())),
            server_config_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Asynchronously pre-warms (single-flight) the leaf certificate for `host`.
    pub async fn prepare_host(&self, host: &str) -> Result<Arc<CertifiedKey>, OchError> {
        let normalized = normalize_host(host);
        if let Some(cached) = self.resolver_cache.read().get(&normalized) {
            return Ok(Arc::clone(cached));
        }
        let leaf = self.ca.get_or_issue(&normalized).await?;
        let certified = leaf_to_certified_key(&leaf)?;
        self.resolver_cache
            .write()
            .insert(normalized, Arc::clone(&certified));
        Ok(certified)
    }

    /// Accepts a downstream TLS connection, matching `alpn_protocols` and using dynamic SNI cert resolution.
    pub async fn accept<S>(
        &self,
        stream: S,
        fallback_host: &str,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<TlsStream<S>, OchError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let normalized = normalize_host(fallback_host);
        let cache_key = (normalized.clone(), alpn_protocols.clone());
        let cfg = if let Some(cached) = self.server_config_cache.read().get(&cache_key) {
            Arc::clone(cached)
        } else {
            let fallback_key = self.prepare_host(&normalized).await?;
            let resolver = Arc::new(DynamicSniCertResolver::new(
                Arc::clone(&self.ca),
                normalized.clone(),
            ));
            resolver
                .key_cache
                .write()
                .insert(normalized, fallback_key);

            let provider = Arc::new(aws_lc_rs::default_provider());
            let mut built = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| OchError::tls(format!("failed to build server TLS versions: {e}")))?
                .with_no_client_auth()
                .with_cert_resolver(resolver);
            built.alpn_protocols = alpn_protocols;
            let arc_cfg = Arc::new(built);
            self.server_config_cache
                .write()
                .insert(cache_key, Arc::clone(&arc_cfg));
            arc_cfg
        };

        let acceptor = TlsAcceptor::from(cfg);
        acceptor
            .accept(stream)
            .await
            .map_err(|e| OchError::tls(format!("downstream TLS accept failed: {e}")))
    }
}

fn leaf_to_certified_key(leaf: &IssuedLeafCert) -> Result<Arc<CertifiedKey>, OchError> {
    let signing_key = aws_lc_rs::sign::any_ecdsa_type(&leaf.private_key_der())
        .map_err(|e| OchError::tls(format!("failed to load leaf ECDSA key: {e}")))?;
    Ok(Arc::new(CertifiedKey::new(
        vec![leaf.cert_der.clone()],
        signing_key,
    )))
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}
