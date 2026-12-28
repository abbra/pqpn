//! Shared `kuipa` fleet seal host attestation over the inner E2E handshake hash.
//!
//! An administrator seals one ML-DSA fleet attestation private key to a
//! host-only shared `kuipa` seal (`--require device,ticket`, shared with the
//! `screenshare-hosts` `FreeIPA` hostgroup). Each screenshare host unlocks that
//! key in RAM and signs `seal_id || host_peer_id || h2` inside the inner E2E
//! `pqpn/v1` session. Viewers hold only the public key (or its `PeerId`) and
//! verify the signature end-to-end without trusting the gateway or needing a
//! local `kuipa` CLI.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqpn_crypto::{CipherSuite, IdentityKeyPair, IdentityPublicKey, PeerId};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::types::SealId;

/// Domain-separated ML-DSA signing context for screenshare fleet attestations.
pub const FLEET_ATTEST_CONTEXT: &[u8] = b"pqpn-screenshare/v1/fleet-attest";

/// Transcript-bound proof sent by a screenshare host inside `E2eHandoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetAttestation {
    /// 16-byte `kuipa` [`SealId`] encoded as 32 lowercase hex characters on the wire.
    pub seal_id: SealId,
    /// Base64-encoded raw ML-DSA public key of the fleet attestation keypair.
    pub pubkey_b64: String,
    /// Base64-encoded ML-DSA signature over `seal_id || host_peer_id || h2`.
    pub sig_b64: String,
}

/// Trusted fleet seal entry configured on a viewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedFleetSeal {
    /// Human-readable label (e.g. `"corp-screenshare-hosts"`).
    pub name: String,
    /// Expected 16-byte `kuipa` [`SealId`].
    pub seal_id: SealId,
    /// Expected base64 ML-DSA public key (or 64-hex `PeerId` of that key).
    pub pubkey_or_peer_id: String,
}

/// Parse a 16-byte `kuipa` `SealId` from 32 hex chars (hyphens ignored).
///
/// # Errors
///
/// Returns [`Error::Protocol`] if the string is not 32 hexadecimal digits.
pub fn parse_seal_id(text: &str) -> Result<[u8; 16]> {
    Ok(*text.parse::<SealId>()?.as_bytes())
}

/// Format a 16-byte `kuipa` `SealId` as 32 lowercase hex chars.
#[must_use]
pub fn format_seal_id(seal_id: &[u8; 16]) -> String {
    SealId::from_bytes(*seal_id).to_string()
}

fn attest_message(seal_id: SealId, host_peer_id: PeerId, handshake_hash: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(16 + 32 + handshake_hash.len());
    msg.extend_from_slice(seal_id.as_bytes());
    msg.extend_from_slice(host_peer_id.as_bytes());
    msg.extend_from_slice(handshake_hash);
    msg
}

/// Sign a channel-bound fleet seal attestation on the screenshare host.
///
/// # Errors
///
/// Returns [`Error::Crypto`] if OpenSSL ML-DSA signing fails.
pub fn sign_fleet_attestation(
    attest_key: &IdentityKeyPair,
    seal_id: SealId,
    host_peer_id: PeerId,
    handshake_hash: &[u8],
) -> Result<FleetAttestation> {
    let msg = attest_message(seal_id, host_peer_id, handshake_hash);
    let sig = attest_key.sign_with_context(&msg, FLEET_ATTEST_CONTEXT)?;
    Ok(FleetAttestation {
        seal_id,
        pubkey_b64: B64.encode(attest_key.public().as_bytes()),
        sig_b64: B64.encode(sig),
    })
}

/// Verify a host's [`FleetAttestation`] against the viewer's trusted fleet seals.
///
/// Returns the matched trusted seal's name on success.
///
/// # Errors
///
/// Returns [`Error::Trust`] if the seal is unknown, the public key does not
/// match, or the ML-DSA signature over `seal_id || host_peer_id || h2` is invalid.
pub fn verify_fleet_attestation(
    att: &FleetAttestation,
    trusted: &[TrustedFleetSeal],
    suite: CipherSuite,
    host_peer_id: PeerId,
    handshake_hash: &[u8],
) -> Result<String> {
    let pk_bytes = B64
        .decode(att.pubkey_b64.trim())
        .map_err(|_| Error::Trust("malformed base64 in fleet attestation pubkey".to_owned()))?;
    let pk = IdentityPublicKey::from_bytes(suite.sig(), &pk_bytes)
        .map_err(|_| Error::Trust("invalid ML-DSA fleet attestation public key".to_owned()))?;
    let pk_peer_id = pk.peer_id().to_string();

    let matched = trusted
        .iter()
        .find(|entry| {
            entry.seal_id == att.seal_id
                && (entry.pubkey_or_peer_id.trim() == att.pubkey_b64.trim()
                    || entry
                        .pubkey_or_peer_id
                        .trim()
                        .eq_ignore_ascii_case(&pk_peer_id))
        })
        .ok_or_else(|| {
            Error::Trust(format!(
                "fleet attestation seal `{}` / key `{pk_peer_id}` is not trusted",
                att.seal_id
            ))
        })?;

    let sig_bytes = B64
        .decode(att.sig_b64.trim())
        .map_err(|_| Error::Trust("malformed base64 in fleet attestation signature".to_owned()))?;
    let msg = attest_message(att.seal_id, host_peer_id, handshake_hash);
    pk.verify_with_context(&msg, FLEET_ATTEST_CONTEXT, &sig_bytes)
        .map_err(|_| Error::Trust("invalid fleet attestation ML-DSA signature".to_owned()))?;

    Ok(matched.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_attestation_verifies_by_pubkey_and_peer_id_and_rejects_tampering() {
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let fleet_key = IdentityKeyPair::generate(suite.sig()).expect("fleet key");
        let host_id = IdentityKeyPair::generate(suite.sig()).expect("host id");
        let seal_id = SealId::from_bytes([0xab; 16]);
        let h2 = [0x42u8; 32];

        let att = sign_fleet_attestation(&fleet_key, seal_id, host_id.peer_id(), &h2)
            .expect("sign attestation");

        // Match by PeerId of the fleet attestation key.
        let trusted_by_id = vec![TrustedFleetSeal {
            name: "corp-hosts".to_owned(),
            seal_id,
            pubkey_or_peer_id: fleet_key.peer_id().to_string(),
        }];
        let name = verify_fleet_attestation(&att, &trusted_by_id, suite, host_id.peer_id(), &h2)
            .expect("verify by peer_id");
        assert_eq!(name, "corp-hosts");

        // Wrong transcript hash h2 must fail closed (prevents gateway replay/MITM).
        let wrong_h2 = [0x99u8; 32];
        assert!(
            verify_fleet_attestation(&att, &trusted_by_id, suite, host_id.peer_id(), &wrong_h2)
                .is_err()
        );

        // Wrong host_peer_id must fail closed.
        let other_host = PeerId::from_bytes([0xee; 32]);
        assert!(verify_fleet_attestation(&att, &trusted_by_id, suite, other_host, &h2).is_err());

        // Untrusted fleet key must fail closed.
        let rogue_key = IdentityKeyPair::generate(suite.sig()).expect("rogue key");
        let rogue_att =
            sign_fleet_attestation(&rogue_key, seal_id, host_id.peer_id(), &h2).expect("sign");
        assert!(
            verify_fleet_attestation(&rogue_att, &trusted_by_id, suite, host_id.peer_id(), &h2)
                .is_err()
        );
    }
}
