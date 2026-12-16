//! OpenSSL-backed TLS 1.3 configuration (`rustls` + `rustls-native-ossl`) for
//! HTTPS/2 (`ALPN: h2`) transport.

use std::sync::Arc;

use native_ossl::x509::{X509, X509Store, X509StoreCtx};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme,
};
use rustls_native_ossl::cert_verifier::{
    CertChainVerifier, OsslChainVerifier, OsslServerCertVerifier, verify_ml_dsa_tls13_signature,
};

use crate::error::{Error, Result};

/// ALPN protocol identifier for HTTP/2.
const ALPN_H2: &[u8] = b"h2";

const ML_DSA_SCHEMES: [SignatureScheme; 3] = [
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
];

/// TLS certificate verification policy for the outer HTTPS layer.
///
/// The inner PQPN handshake always authenticates the gateway against its
/// pinned ML-DSA [`PeerId`](pqpn_crypto::PeerId), so `InnerPinOnly` remains
/// authenticated end-to-end even with self-signed TLS certificates.
#[derive(Debug, Clone)]
pub enum TlsCertPolicy {
    /// Verify the server TLS certificate against the provided PEM CA roots.
    CaRootsPem(Vec<u8>),
    /// Verify the server TLS certificate against the system trust store as
    /// resolved by OpenSSL (bundle file or hashed `CApath` directory).
    SystemRoots,
    /// Accept any TLS certificate and rely on the inner ML-DSA `PeerId` pin.
    InnerPinOnly,
}

/// Build an OpenSSL-backed [`ServerConfig`] negotiating HTTP/2 (`ALPN: h2`).
///
/// # Errors
///
/// Returns [`Error::Protocol`] if PEM parsing fails, or [`Error::Tls`].
pub fn server_config(cert_chain_pem: &[u8], key_pem: &[u8]) -> Result<Arc<ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_chain_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::Protocol("invalid server TLS certificate PEM"))?;
    if certs.is_empty() {
        return Err(Error::Protocol("no certificates found in PEM"));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| Error::Protocol("invalid server TLS private key PEM"))?;

    let provider = Arc::new(rustls_native_ossl::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![ALPN_H2.to_vec()];
    Ok(Arc::new(cfg))
}

/// Build an OpenSSL-backed [`ClientConfig`] negotiating HTTP/2 (`ALPN: h2`).
///
/// # Errors
///
/// Returns [`Error::Protocol`] if CA PEM parsing fails, or [`Error::Tls`].
pub fn client_config(policy: &TlsCertPolicy) -> Result<Arc<ClientConfig>> {
    client_config_with_alpn(policy, vec![ALPN_H2.to_vec()])
}

/// Build an OpenSSL-backed [`ClientConfig`] negotiating HTTP/1.1 (`ALPN: http/1.1`).
///
/// Used by the pre-auth `kuipa` recovery relay when connecting to upstream
/// `https://` `FreeIPA` / `kuipad` endpoints (which may use ML-DSA certificates).
///
/// # Errors
///
/// Returns [`Error::Protocol`] if CA PEM parsing fails, or [`Error::Tls`].
pub fn http1_client_config(policy: &TlsCertPolicy) -> Result<Arc<ClientConfig>> {
    client_config_with_alpn(policy, vec![b"http/1.1".to_vec()])
}

/// Chain verifier that delegates to OpenSSL's default trust store
/// (`X509_STORE_set_default_paths`).
///
/// OpenSSL resolves the system CA location itself, whether that is a bundle
/// file or a hashed `CApath` directory (Fedora 45+), so no bundle layout is
/// assumed here. Only server-certificate verification is supported.
struct SystemStoreVerifier {
    store: X509Store,
}

impl SystemStoreVerifier {
    fn new() -> Result<Self> {
        let mut store = X509Store::new().map_err(|e| TlsError::General(format!("OpenSSL: {e}")))?;
        store
            .set_default_paths()
            .map_err(|e| TlsError::General(format!("OpenSSL default CA paths: {e}")))?;
        Ok(Self::from_store(store))
    }

    const fn from_store(store: X509Store) -> Self {
        Self { store }
    }
}

impl std::fmt::Debug for SystemStoreVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemStoreVerifier")
            .finish_non_exhaustive()
    }
}

impl CertChainVerifier for SystemStoreVerifier {
    fn verify_chain(
        &self,
        end_entity: &X509,
        intermediates: &[X509],
        server_name: Option<&ServerName<'_>>,
        now: UnixTime,
    ) -> std::result::Result<(), TlsError> {
        /// `X509_PURPOSE_SSL_SERVER`.
        const PURPOSE_SSL_SERVER: i32 = 2;
        /// `X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`: match SANs only.
        const HOST_FLAG_NEVER_CHECK_SUBJECT: u32 = 0x20;

        let general =
            |op: &str, e: &dyn std::fmt::Display| TlsError::General(format!("OpenSSL ({op}): {e}"));
        // Hostname checking is mandatory; never fall through without a name.
        let Some(name) = server_name else {
            return Err(TlsError::UnsupportedNameType);
        };
        if end_entity.is_ca() {
            return Err(TlsError::General(
                "CA certificate cannot be used as an end-entity certificate".into(),
            ));
        }
        let mut ctx = X509StoreCtx::new().map_err(|e| general("ctx alloc", &e))?;
        ctx.init_with_chain(&self.store, end_entity, intermediates)
            .map_err(|e| general("ctx init", &e))?;
        ctx.set_time(now.as_secs())
            .map_err(|e| general("set time", &e))?;
        ctx.set_purpose(PURPOSE_SSL_SERVER)
            .map_err(|e| general("set purpose", &e))?;
        ctx.set_hostflags(HOST_FLAG_NEVER_CHECK_SUBJECT)
            .map_err(|e| general("set host flags", &e))?;
        match name {
            ServerName::DnsName(dns) => ctx
                .set_host(dns.as_ref())
                .map_err(|e| general("set host", &e))?,
            ServerName::IpAddress(ip) => ctx
                .set_ip(&std::net::IpAddr::from(*ip).to_string())
                .map_err(|e| general("set ip", &e))?,
            _ => return Err(TlsError::UnsupportedNameType),
        }
        match ctx.verify() {
            Ok(true) => Ok(()),
            Ok(false) => Err(TlsError::General(format!(
                "upstream certificate rejected by system trust store (X509_V_ERR {})",
                ctx.error()
            ))),
            Err(e) => Err(general("verify", &e)),
        }
    }

    fn hash_config(&self, h: &mut dyn std::hash::Hasher) {
        h.write(b"pqpn-system-store");
    }
}

fn verifying_client_config(
    provider: Arc<rustls::crypto::CryptoProvider>,
    chain_verifier: Arc<dyn CertChainVerifier>,
) -> Result<ClientConfig> {
    let verifier = OsslServerCertVerifier::builder_with_verifier(chain_verifier).build();
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

fn client_config_with_alpn(
    policy: &TlsCertPolicy,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls_native_ossl::default_provider());
    let mut cfg = match policy {
        TlsCertPolicy::CaRootsPem(pem) => {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(pem.as_slice())
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|_| Error::Protocol("invalid CA certificate PEM"))?;
            if certs.is_empty() {
                return Err(Error::Protocol("no CA certificates found in PEM"));
            }
            verifying_client_config(provider, Arc::new(OsslChainVerifier::new(&certs)?))?
        }
        TlsCertPolicy::SystemRoots => {
            verifying_client_config(provider, Arc::new(SystemStoreVerifier::new()?))?
        }
        TlsCertPolicy::InnerPinOnly => ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InnerPinVerifier(provider)))
            .with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct InnerPinVerifier(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for InnerPinVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        if ML_DSA_SCHEMES.contains(&dss.scheme) {
            return verify_ml_dsa_tls13_signature(message, cert, dss);
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = self.0.signature_verification_algorithms.supported_schemes();
        schemes.extend(ML_DSA_SCHEMES);
        schemes
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use super::*;

    fn openssl(dir: &Path, args: &[&str]) {
        let out = Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("openssl available");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn load(dir: &Path, name: &str) -> X509 {
        X509::from_pem(&std::fs::read(dir.join(name)).unwrap()).unwrap()
    }

    #[test]
    fn system_roots_config_builds_via_openssl_default_store() {
        client_config(&TlsCertPolicy::SystemRoots).expect("system store config");
        http1_client_config(&TlsCertPolicy::SystemRoots).expect("system store config");
    }

    /// Create `ca.pem`, a `localhost` leaf it issued, and an untrusted self-signed `rogue.pem`.
    fn generate_pki(dir: &Path) {
        let ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"];
        // Trusted CA and a leaf for `localhost` issued by it.
        openssl(
            dir,
            &[
                &[
                    "req",
                    "-x509",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=test-ca",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-keyout",
                    "ca.key",
                    "-out",
                    "ca.pem",
                ][..],
                &ec,
            ]
            .concat(),
        );
        openssl(
            dir,
            &[
                &[
                    "req",
                    "-nodes",
                    "-subj",
                    "/CN=localhost",
                    "-keyout",
                    "leaf.key",
                    "-out",
                    "leaf.csr",
                ][..],
                &ec,
            ]
            .concat(),
        );
        std::fs::write(dir.join("ext"), "subjectAltName=DNS:localhost\n").unwrap();
        openssl(
            dir,
            &[
                "x509",
                "-req",
                "-in",
                "leaf.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-days",
                "1",
                "-extfile",
                "ext",
                "-out",
                "leaf.pem",
            ],
        );
        // Self-signed certificate from a CA that is not in the store.
        openssl(
            dir,
            &[
                &[
                    "req",
                    "-x509",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-addext",
                    "subjectAltName=DNS:localhost",
                    "-keyout",
                    "rogue.key",
                    "-out",
                    "rogue.pem",
                ][..],
                &ec,
            ]
            .concat(),
        );
    }

    #[test]
    fn system_store_verifier_trusts_only_stored_roots_and_names() {
        let dir = std::env::temp_dir().join(format!("pqpn-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        generate_pki(&dir);
        let mut store = X509Store::new().unwrap();
        store.add_cert(&load(&dir, "ca.pem")).unwrap();
        let verifier = SystemStoreVerifier::from_store(store);
        let now = UnixTime::now();
        let name = |n: &'static str| ServerName::try_from(n).unwrap();

        let leaf = load(&dir, "leaf.pem");
        verifier
            .verify_chain(&leaf, &[], Some(&name("localhost")), now)
            .expect("trusted chain");
        assert!(
            verifier
                .verify_chain(&leaf, &[], Some(&name("other.example")), now)
                .is_err(),
            "wrong host name must be rejected"
        );
        assert!(
            verifier.verify_chain(&leaf, &[], None, now).is_err(),
            "a missing server name must be rejected"
        );
        assert!(
            verifier
                .verify_chain(&load(&dir, "rogue.pem"), &[], Some(&name("localhost")), now)
                .is_err(),
            "certificate from an untrusted root must be rejected"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
