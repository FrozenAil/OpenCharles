use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use moka::future::Cache;
use och_core::OchError;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};

pub const CA_CERT_FILENAME: &str = "opencharles-ca-cert.pem";
pub const CA_KEY_FILENAME: &str = "opencharles-ca-key.pem";
pub const DEFAULT_LEAF_CACHE_CAPACITY: u64 = 4_096;

/// Dynamically issued leaf certificate + private key pair ready for TLS termination.
#[derive(Debug)]
pub struct IssuedLeafCert {
    pub host: String,
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivatePkcs8KeyDer<'static>,
    pub cert_pem: String,
    pub key_pem: String,
}

impl IssuedLeafCert {
    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.key_der.clone_key())
    }
}

/// ECDSA P-256 Root Certificate Authority with single-flight dynamic leaf caching.
pub struct CertificateAuthority {
    ca_cert_der: CertificateDer<'static>,
    ca_cert_pem: String,
    ca_key_pem: String,
    issuer: Issuer<'static, KeyPair>,
    leaf_cache: Cache<String, Arc<IssuedLeafCert>>,
    issuance_count: AtomicUsize,
}

impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("issuance_count", &self.issuance_count())
            .field("cache_entry_count", &self.leaf_cache.entry_count())
            .finish()
    }
}

impl CertificateAuthority {
    /// Generates a fresh ECDSA P-256 Root CA with 10-year validity and -24h clock-skew margin.
    pub fn generate(common_name: &str) -> Result<Self, OchError> {
        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| OchError::cert(format!("failed to create CA params: {e}")))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        dn.push(DnType::OrganizationName, "OpenCharles");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(24);
        params.not_after = now + Duration::days(3650);

        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| OchError::cert(format!("failed to generate ECDSA P-256 CA key: {e}")))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| OchError::cert(format!("failed to self-sign CA cert: {e}")))?;

        let ca_cert_der = cert.der().clone();
        let ca_cert_pem = cert.pem();
        let ca_key_pem = key_pair.serialize_pem();
        let issuer = Issuer::new(params, key_pair);

        Ok(Self {
            ca_cert_der,
            ca_cert_pem,
            ca_key_pem,
            issuer,
            leaf_cache: Cache::builder()
                .max_capacity(DEFAULT_LEAF_CACHE_CAPACITY)
                .build(),
            issuance_count: AtomicUsize::new(0),
        })
    }

    /// Reconstructs a [`CertificateAuthority`] from PEM-encoded certificate and private key strings.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, OchError> {
        let key_pair = KeyPair::from_pem(key_pem)
            .map_err(|e| OchError::cert(format!("failed to parse CA private key PEM: {e}")))?;
        let ca_cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| OchError::cert(format!("failed to parse CA certificate PEM: {e}")))?
            .into_owned();
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key_pair)
            .map_err(|e| OchError::cert(format!("failed to build CA issuer from PEM: {e}")))?;

        Ok(Self {
            ca_cert_der,
            ca_cert_pem: cert_pem.to_string(),
            ca_key_pem: key_pem.to_string(),
            issuer,
            leaf_cache: Cache::builder()
                .max_capacity(DEFAULT_LEAF_CACHE_CAPACITY)
                .build(),
            issuance_count: AtomicUsize::new(0),
        })
    }

    /// Persists the CA certificate and private key into `dir`.
    pub fn save_to_dir(&self, dir: &Path) -> Result<(PathBuf, PathBuf), OchError> {
        fs::create_dir_all(dir)?;
        let cert_path = dir.join(CA_CERT_FILENAME);
        let key_path = dir.join(CA_KEY_FILENAME);

        fs::write(&cert_path, &self.ca_cert_pem)?;
        fs::write(&key_path, &self.ca_key_pem)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        }

        Ok((cert_path, key_path))
    }

    /// Loads an existing CA from `dir`.
    pub fn load_from_dir(dir: &Path) -> Result<Self, OchError> {
        let cert_path = dir.join(CA_CERT_FILENAME);
        let key_path = dir.join(CA_KEY_FILENAME);
        let cert_pem = fs::read_to_string(&cert_path)?;
        let key_pem = fs::read_to_string(&key_path)?;
        Self::from_pem(&cert_pem, &key_pem)
    }

    /// Loads a CA from `dir` if both PEM files exist, otherwise generates and saves a new CA.
    pub fn load_or_generate(dir: &Path) -> Result<(Self, PathBuf), OchError> {
        let cert_path = dir.join(CA_CERT_FILENAME);
        let key_path = dir.join(CA_KEY_FILENAME);
        if cert_path.exists() && key_path.exists() {
            let ca = Self::load_from_dir(dir)?;
            Ok((ca, cert_path))
        } else {
            let ca = Self::generate("OpenCharles Root CA")?;
            let (saved_cert, _) = ca.save_to_dir(dir)?;
            Ok((ca, saved_cert))
        }
    }

    pub fn ca_cert_der(&self) -> &CertificateDer<'static> {
        &self.ca_cert_der
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn ca_key_pem(&self) -> &str {
        &self.ca_key_pem
    }

    pub fn issuance_count(&self) -> usize {
        self.issuance_count.load(Ordering::Acquire)
    }

    pub async fn get_cached(&self, host: &str) -> Option<Arc<IssuedLeafCert>> {
        let key = normalize_host(host);
        self.leaf_cache.get(&key).await
    }

    /// Returns a cached leaf certificate or issues one with single-flight deduplication across concurrent callers.
    pub async fn get_or_issue(&self, host: &str) -> Result<Arc<IssuedLeafCert>, OchError> {
        let normalized = normalize_host(host);
        self.leaf_cache
            .try_get_with(normalized.clone(), async move {
                self.issue_leaf_uncached(&normalized).map(Arc::new)
            })
            .await
            .map_err(|e| OchError::cert(e.to_string()))
    }

    /// Issues a 365-day server leaf certificate (notBefore = now - 24h) strictly populated with SAN.
    pub fn issue_leaf_uncached(&self, host: &str) -> Result<IssuedLeafCert, OchError> {
        self.issue_leaf_with_eku(host, ExtendedKeyUsagePurpose::ServerAuth)
    }

    /// Issues a 365-day client authentication leaf certificate (mTLS) signed by this CA.
    pub fn issue_client_leaf_uncached(&self, host: &str) -> Result<IssuedLeafCert, OchError> {
        self.issue_leaf_with_eku(host, ExtendedKeyUsagePurpose::ClientAuth)
    }

    fn issue_leaf_with_eku(
        &self,
        host: &str,
        eku: ExtendedKeyUsagePurpose,
    ) -> Result<IssuedLeafCert, OchError> {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return Err(OchError::invalid_input("certificate host cannot be empty"));
        }

        let san = if let Ok(ip) = normalized.parse::<IpAddr>() {
            SanType::IpAddress(ip)
        } else {
            let dns = normalized
                .clone()
                .try_into()
                .map_err(|e| OchError::cert(format!("invalid DNS SAN '{normalized}': {e}")))?;
            SanType::DnsName(dns)
        };

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized.clone());
        params.distinguished_name = dn;
        params.subject_alt_names = vec![san];
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![eku];

        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(24);
        params.not_after = now + Duration::days(365);

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| OchError::cert(format!("failed to generate leaf key: {e}")))?;
        let leaf_cert = params
            .signed_by(&leaf_key, &self.issuer)
            .map_err(|e| OchError::cert(format!("failed to sign leaf cert for '{normalized}': {e}")))?;

        self.issuance_count.fetch_add(1, Ordering::Release);

        let cert_der = leaf_cert.der().clone();
        let cert_pem = leaf_cert.pem();
        let key_pem = leaf_key.serialize_pem();
        let key_der = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());

        Ok(IssuedLeafCert {
            host: normalized,
            cert_der,
            key_der,
            cert_pem,
            key_pem,
        })
    }
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::{ServerName, UnixTime};
    use tokio::sync::Barrier;
    use webpki::{EndEntityCert, anchor_from_trusted_cert};

    fn verify_leaf_against_ca(ca: &CertificateAuthority, leaf: &IssuedLeafCert, host: &str) {
        let anchor = anchor_from_trusted_cert(ca.ca_cert_der()).expect("trust anchor");
        let end_entity = EndEntityCert::try_from(&leaf.cert_der).expect("parse leaf cert");
        let now = UnixTime::now();
        end_entity
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &[anchor],
                &[],
                now,
                webpki::KeyUsage::server_auth(),
                None,
                None,
            )
            .expect("leaf cert signature chain should verify against CA");

        let server_name = ServerName::try_from(host.to_string()).expect("server name");
        end_entity
            .verify_is_valid_for_subject_name(&server_name)
            .expect("leaf SAN should match requested host");
    }

    #[tokio::test]
    async fn single_flight_issues_once_for_50_concurrent_requests() {
        let ca = Arc::new(CertificateAuthority::generate("OpenCharles Test CA").unwrap());
        let barrier = Arc::new(Barrier::new(50));

        let mut handles = Vec::with_capacity(50);
        for _ in 0..50 {
            let ca = Arc::clone(&ca);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                ca.get_or_issue("API.Service.Internal").await.unwrap()
            }));
        }

        let mut first_der = None;
        for h in handles {
            let leaf = h.await.unwrap();
            match &first_der {
                None => first_der = Some(leaf.cert_der.as_ref().to_vec()),
                Some(expected) => assert_eq!(leaf.cert_der.as_ref(), expected.as_slice()),
            }
        }

        assert_eq!(
            ca.issuance_count(),
            1,
            "50 concurrent lookups must coalesce into exactly 1 issuance"
        );
    }

    #[test]
    fn chain_and_san_verification_for_dns_and_ip() {
        let ca = CertificateAuthority::generate("OpenCharles Test CA").unwrap();
        let dns_leaf = ca.issue_leaf_uncached("example.internal").unwrap();
        verify_leaf_against_ca(&ca, &dns_leaf, "example.internal");

        let ip_leaf = ca.issue_leaf_uncached("127.0.0.1").unwrap();
        verify_leaf_against_ca(&ca, &ip_leaf, "127.0.0.1");
    }

    #[test]
    fn pem_save_and_reload_roundtrip_preserves_chain() {
        let dir = tempfile::tempdir().unwrap();
        let ca = CertificateAuthority::generate("OpenCharles Roundtrip CA").unwrap();
        let (cert_path, key_path) = ca.save_to_dir(dir.path()).unwrap();
        assert!(cert_path.exists());
        assert!(key_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let reloaded = CertificateAuthority::load_from_dir(dir.path()).unwrap();
        assert_eq!(reloaded.ca_cert_der().as_ref(), ca.ca_cert_der().as_ref());
        assert_eq!(reloaded.ca_cert_pem(), ca.ca_cert_pem());

        let leaf = reloaded.issue_leaf_uncached("reloaded.local").unwrap();
        verify_leaf_against_ca(&ca, &leaf, "reloaded.local");
        verify_leaf_against_ca(&reloaded, &leaf, "reloaded.local");
    }
}
