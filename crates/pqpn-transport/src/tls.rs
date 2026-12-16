//! OpenSSL-backed TLS 1.3 configuration (`rustls` + `rustls-native-ossl`) for
//! HTTPS/2 (`ALPN: h2`) transport.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme,
};
use rustls_native_ossl::cert_verifier::{
    OsslChainVerifier, OsslServerCertVerifier, verify_ml_dsa_tls13_signature,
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
            let verifier = OsslServerCertVerifier::builder_with_verifier(Arc::new(
                OsslChainVerifier::new(&certs)?,
            ))
            .build();
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth()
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
