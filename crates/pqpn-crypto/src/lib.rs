//! Post-quantum cryptographic primitives for PQPN over OpenSSL (`native-ossl`).
//!
//! All cryptography is delegated to OpenSSL 3.5+/4.0: FIPS 203 ML-KEM for key
//! encapsulation, FIPS 204 ML-DSA for mutual peer authentication, HKDF-SHA2 for
//! key schedule derivation, and AES-256-GCM for tunnel traffic encryption.

mod aead;
mod alg;
pub mod cert;
mod error;
pub mod kdf;
mod keys;
mod replay;

pub use aead::{IV_PREFIX_LEN, KEY_LEN, TAG_LEN, TrafficKey};
pub use alg::{CipherSuite, KemAlg, SigAlg};
pub use cert::{
    ClientCertVerifier, MAX_CERT_CHAIN_LEN, VerifiedClientCert, cert_der_to_pem, pem_certs_to_der,
};
pub use error::{Error, Result};
pub use keys::{IdentityKeyPair, IdentityPublicKey, KemKeyPair, KemPublicKey, PeerId};
pub use native_ossl::util::SecretBuf;
pub use replay::ReplayWindow;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_round_trip_and_seed_persistence() {
        let pair = KemKeyPair::generate(KemAlg::MlKem768).expect("keygen");
        let json = pair.to_seed_json().expect("export");
        let reloaded = KemKeyPair::from_seed_json(json.as_ref()).expect("import");
        assert_eq!(pair.public(), reloaded.public());

        let (ct, ss_enc) = reloaded.public().encapsulate().expect("encaps");
        let ss_dec = pair.decapsulate(&ct).expect("decaps");
        assert_eq!(ss_enc.as_ref(), ss_dec.as_ref());
    }

    #[test]
    fn ml_dsa_sign_verify_and_peer_id_round_trip() {
        let id = IdentityKeyPair::generate(SigAlg::MlDsa65).expect("keygen");
        let peer_id_str = id.peer_id().to_string();
        let parsed: PeerId = peer_id_str.parse().expect("parse peer id");
        assert_eq!(parsed, id.peer_id());

        let sig = id
            .sign_with_context(b"handshake transcript", b"pqpn-test")
            .expect("sign");
        assert!(
            id.public()
                .verify_with_context(b"handshake transcript", b"pqpn-test", &sig)
                .is_ok()
        );
        assert!(
            id.public()
                .verify_with_context(b"handshake transcript", b"wrong-ctx", &sig)
                .is_err()
        );
    }

    #[test]
    fn traffic_key_seal_open_and_tamper_rejection() {
        let key = kdf::random_secret(KEY_LEN).expect("rand");
        let tk = TrafficKey::try_new(key, [1, 2, 3, 4]).expect("traffic key");
        let ct = tk
            .seal(42, b"header-aad", b"ip packet bytes")
            .expect("seal");
        let pt = tk.open(42, b"header-aad", &ct).expect("open");
        assert_eq!(pt, b"ip packet bytes");

        assert!(tk.open(43, b"header-aad", &ct).is_err());
        assert!(tk.open(42, b"wrong-aad", &ct).is_err());
    }
}
