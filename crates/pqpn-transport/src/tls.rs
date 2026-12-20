//! OpenSSL-backed TLS 1.3 configuration (`rustls` + `rustls-native-ossl`) for
//! HTTPS/2 (`ALPN: h2`) transport.

use std::sync::{Arc, RwLock};

use native_ossl::x509::{X509, X509Store, X509StoreCtx};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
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

/// Hot-reloadable TLS certificate resolver for [`ServerConfig`].
#[derive(Debug)]
pub struct DynamicServerCertResolver {
    provider: Arc<CryptoProvider>,
    active: RwLock<Arc<CertifiedKey>>,
}

impl DynamicServerCertResolver {
    /// Validate and atomically replace the active TLS certificate and key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if PEM parsing fails or [`Error::Tls`] if the
    /// key does not match the certificate; the existing certificate remains active.
    pub fn reload(&self, cert_chain_pem: &[u8], key_pem: &[u8]) -> Result<()> {
        let next = parse_certified_key(cert_chain_pem, key_pem, &self.provider)?;
        if let Ok(mut guard) = self.active.write() {
            *guard = next;
        }
        Ok(())
    }
}

impl ResolvesServerCert for DynamicServerCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.active.read().ok().map(|g| Arc::clone(&g))
    }
}

fn parse_certified_key(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_chain_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::Protocol("invalid server TLS certificate PEM"))?;
    if certs.is_empty() {
        return Err(Error::Protocol("no certificates found in PEM"));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| Error::Protocol("invalid server TLS private key PEM"))?;
    Ok(Arc::new(CertifiedKey::from_der(certs, key, provider)?))
}

/// Build an OpenSSL-backed [`ServerConfig`] with a hot-reloadable certificate resolver.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if PEM parsing fails, or [`Error::Tls`].
pub fn server_config_dynamic(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Arc<ServerConfig>, Arc<DynamicServerCertResolver>)> {
    let provider = Arc::new(rustls_native_ossl::default_provider());
    let initial = parse_certified_key(cert_chain_pem, key_pem, &provider)?;
    let resolver = Arc::new(DynamicServerCertResolver {
        provider: Arc::clone(&provider),
        active: RwLock::new(initial),
    });
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
    cfg.alpn_protocols = vec![ALPN_H2.to_vec()];
    Ok((Arc::new(cfg), resolver))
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
    use std::io;
    use std::time::Duration;

    use native_ossl::pkey::{KeygenCtx, Pkey, Public};
    use native_ossl::x509::{X509Builder, X509NameOwned};
    use rustls::{ClientConnection, ServerConnection};

    use super::*;

    /// Fixed verification timestamp (`2031-01-01 00:00:00 UTC`), inside the
    /// `[2026-12-16, 2036-12-13]` validity window of the static test fixtures.
    const TEST_VALID_TIME: u64 = 1_924_992_000;

    // Public-only test certificates (P-256, valid 2026-12-16 .. 2036-12-13):
    // - `TEST_CA_PEM`: CA (`CN=pqpn-test-ca`, `CA:TRUE`)
    // - `TEST_LEAF_PEM`: end-entity (`SAN=DNS:localhost`, `serverAuth`) signed by `TEST_CA_PEM`
    // - `TEST_ROGUE_PEM`: untrusted self-signed end-entity (`SAN=DNS:localhost`, `serverAuth`)
    const TEST_CA_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBcjCCARigAwIBAgIUYCx4dYfgtmBjKJdLlNa8YUcoP4QwCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMcHFwbi10ZXN0LWNhMB4XDTI2MTIxNjEyMTIyM1oXDTM2MTIx\n\
MzEyMTIyM1owFzEVMBMGA1UEAwwMcHFwbi10ZXN0LWNhMFkwEwYHKoZIzj0CAQYI\n\
KoZIzj0DAQcDQgAEd3SM2PYZIKZue0EzeJf6kOnMZ9dN9dD5uUIQlgD2//BM75O/\n\
x9PKdg6AC+3lyeX+6zTdxcNhqab0Up+iNqO8OqNCMEAwHQYDVR0OBBYEFCBNkk0X\n\
n1Er24yObygfbsB8EPyZMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEG\n\
MAoGCCqGSM49BAMCA0gAMEUCIDFuRTCS/akZDkVU2WcemHYyU+lzxX6AKpj+mCWk\n\
xQNpAiEAwI1e/Lt4WSLXAYW/oOCeK2OX5qstNhlCbjPILxb2HfY=\n\
-----END CERTIFICATE-----\n";

    const TEST_LEAF_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBdzCCAR6gAwIBAgIUa3cpKf86ypx7I7NfGP01TfSyDNMwCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMcHFwbi10ZXN0LWNhMB4XDTI2MTIxNjEyMTIyM1oXDTM2MTIx\n\
MzEyMTIyM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI\n\
zj0DAQcDQgAEyHKBU4Jvk6Lv7Yi8xzgHKW6/K+dsrv/5mdoJzdOBIAyZGwXryjqy\n\
CBHzo+KgsGASXpnnAJcZWFHF9iyvOL3z3qNLMEkwDAYDVR0TAQH/BAIwADAOBgNV\n\
HQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwFAYDVR0RBA0wC4IJbG9j\n\
YWxob3N0MAoGCCqGSM49BAMCA0cAMEQCIDW7AG4MFTMe80fcjYZ0UzUorSxxM/LW\n\
l+LyQ66SP5XDAiBJWSqD7RGCmxDPAhwi5WVJ1kHYCeqcs+Ro2P0kx/oa5Q==\n\
-----END CERTIFICATE-----\n";

    const TEST_ROGUE_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBhDCCASqgAwIBAgIUHGyLjszPtbSRs+hATjIqd1HS4K4wCgYIKoZIzj0EAwIw\n\
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxNjEyMTIyM1oXDTM2MTIxMzEy\n\
MTIyM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\n\
AQcDQgAEqFKZ1upfRJyjZpbeUpgNl3HnwcCwpsvgElixN/cKkT1XLdIQhfApA9vo\n\
W12FL1z/eFam9BCh7GkcwJ0tnktDyaNaMFgwHQYDVR0OBBYEFO1AVvkE7Tm7cuE+\n\
5bRPr98syc71MAwGA1UdEwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwFAYD\n\
VR0RBA0wC4IJbG9jYWxob3N0MAoGCCqGSM49BAMCA0gAMEUCIQDh9p5Ox6BpqbCV\n\
y0xtccHJf9D9E/JLAJkS02y6m0/pIgIgY060Fc8e49QNYnKYjWRccRqt350JEAgg\n\
6zsS8Jw6kLQ=\n\
-----END CERTIFICATE-----\n";

    fn ephemeral_self_signed_pem() -> (Vec<u8>, Vec<u8>) {
        let mut kgen = KeygenCtx::new(c"ED25519").expect("ed25519 keygen");
        let priv_key = kgen.generate().expect("generate key");
        let pub_key = Pkey::<Public>::from(priv_key.clone());
        let mut name = X509NameOwned::new().expect("x509 name");
        name.add_entry_by_txt(c"CN", b"localhost").expect("add CN");
        let cert = X509Builder::new()
            .expect("x509 builder")
            .set_version(2)
            .expect("v3")
            .set_serial_number(1)
            .expect("serial")
            .set_not_before_offset(-60)
            .expect("not_before")
            .set_not_after_offset(3600)
            .expect("not_after")
            .set_subject_name(&name)
            .expect("subject")
            .set_issuer_name(&name)
            .expect("issuer")
            .set_public_key(&pub_key)
            .expect("pubkey")
            .sign(&priv_key, None)
            .expect("sign")
            .build();
        (
            cert.to_pem().expect("cert pem"),
            priv_key.to_pem().expect("key pem"),
        )
    }

    fn handshake(
        client_cfg: Arc<ClientConfig>,
        server_cfg: Arc<ServerConfig>,
    ) -> std::result::Result<(), TlsError> {
        let sni = ServerName::try_from("localhost").expect("sni");
        let mut client = ClientConnection::new(client_cfg, sni)?;
        let mut server = ServerConnection::new(server_cfg)?;
        let mut buf = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            buf.clear();
            let _ = client.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut rd = io::Cursor::new(buf.as_slice());
                let _ = server.read_tls(&mut rd);
                server.process_new_packets()?;
            }
            buf.clear();
            let _ = server.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut rd = io::Cursor::new(buf.as_slice());
                let _ = client.read_tls(&mut rd);
                client.process_new_packets()?;
            }
        }
        Ok(())
    }

    #[test]
    fn system_roots_policy_rejects_untrusted_server_cert() {
        let (cert_pem, key_pem) = ephemeral_self_signed_pem();
        let h2_server = server_config(&cert_pem, &key_pem).expect("server config");
        let mut h1_server = (*h2_server).clone();
        h1_server.alpn_protocols = vec![b"http/1.1".to_vec()];
        let h1_server = Arc::new(h1_server);

        handshake(
            client_config(&TlsCertPolicy::InnerPinOnly).expect("inner pin"),
            Arc::clone(&h2_server),
        )
        .expect("InnerPinOnly accepts self-signed cert");
        assert!(
            handshake(
                client_config(&TlsCertPolicy::SystemRoots).expect("system roots h2"),
                h2_server,
            )
            .is_err(),
            "SystemRoots (h2) must reject untrusted self-signed cert"
        );
        assert!(
            handshake(
                http1_client_config(&TlsCertPolicy::SystemRoots).expect("system roots h1"),
                h1_server,
            )
            .is_err(),
            "SystemRoots (http/1.1) must reject untrusted self-signed cert"
        );
    }

    #[test]
    fn system_store_verifier_trusts_only_stored_roots_and_names() {
        let ca = X509::from_pem(TEST_CA_PEM).expect("parse CA");
        let leaf = X509::from_pem(TEST_LEAF_PEM).expect("parse leaf");
        let rogue = X509::from_pem(TEST_ROGUE_PEM).expect("parse rogue");

        let mut store = X509Store::new().expect("store");
        store.add_cert(&ca).expect("add CA");
        let verifier = SystemStoreVerifier::from_store(store);
        let now = UnixTime::since_unix_epoch(Duration::from_secs(TEST_VALID_TIME));
        let name = |n: &'static str| ServerName::try_from(n).expect("server name");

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
                .verify_chain(&rogue, &[], Some(&name("localhost")), now)
                .is_err(),
            "certificate from an untrusted root must be rejected"
        );
        assert!(
            verifier
                .verify_chain(&ca, &[], Some(&name("pqpn-test-ca")), now)
                .is_err(),
            "CA certificate must be rejected as an end-entity"
        );
    }

    #[tokio::test]
    async fn connect_https_flags_certificate_failures_but_not_network_ones() {
        use crate::tunnel::H2Connection;
        use tokio::net::TcpListener;

        let (cert_pem, key_pem) = ephemeral_self_signed_pem();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&cert_pem, &key_pem).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(tcp).await;
        });

        let err = H2Connection::connect_https(&addr, "localhost", &TlsCertPolicy::SystemRoots)
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(
            err.is_tls_failure(),
            "untrusted cert is a TLS failure: {err}"
        );
        server.await.unwrap();

        // Nothing listens any more: a network error, not a TLS one.
        let err = H2Connection::connect_https(&addr, "localhost", &TlsCertPolicy::SystemRoots)
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(
            !err.is_tls_failure(),
            "refused connection is not TLS: {err}"
        );
    }

    #[test]
    fn dynamic_server_cert_resolver_reloads_and_rejects_bad_pem() {
        let (cert1, key1) = ephemeral_self_signed_pem();
        let (cert2, key2) = ephemeral_self_signed_pem();
        let (_cfg, resolver) = server_config_dynamic(&cert1, &key1).unwrap();
        let before = resolver
            .active
            .read()
            .unwrap()
            .cert
            .first()
            .unwrap()
            .as_ref()
            .to_vec();
        assert!(resolver.reload(b"not valid pem", &key2).is_err());
        assert_eq!(
            resolver
                .active
                .read()
                .unwrap()
                .cert
                .first()
                .unwrap()
                .as_ref(),
            before.as_slice()
        );
        resolver.reload(&cert2, &key2).unwrap();
        assert_ne!(
            resolver
                .active
                .read()
                .unwrap()
                .cert
                .first()
                .unwrap()
                .as_ref(),
            before.as_slice()
        );
    }
}
