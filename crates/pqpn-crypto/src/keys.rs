//! Post-quantum identity (ML-DSA) and key-exchange (ML-KEM) key pairs.

use std::ffi::CStr;
use std::fmt;
use std::str::FromStr;

use native_ossl::params::{ParamBuilder, Params};
use native_ossl::pkey::{
    DecapCtx, EncapCtx, KeygenCtx, MessageSigner, MessageVerifier, Pkey, Private, Public,
    SigAlg as OsslSigAlg,
};
use native_ossl::pkey_builder::RawKeyBuilder;
use native_ossl::pkey_params;
use native_ossl::util::SecretBuf;
use serde::{Deserialize, Serialize};

use crate::alg::{KemAlg, SigAlg};
use crate::error::{Error, Result};
use crate::kdf;

/// Maximum FIPS 204 ML-DSA context string length in bytes.
const MAX_CONTEXT_LEN: usize = 255;

fn raw_public_key(pkey: &Pkey<Public>, expected_len: usize) -> Result<Box<[u8]>> {
    let exported = pkey.export()?;
    let raw = exported.get_octet_string(pkey_params::PUB_KEY)?;
    if raw.len() == expected_len {
        Ok(raw.into())
    } else {
        Err(Error::UnsupportedKey)
    }
}

fn keygen_from_seed(alg: &CStr, seed: &SecretBuf) -> Result<Pkey<Private>> {
    let params = ParamBuilder::new()?
        .push_octet_slice(pkey_params::ML_DSA_SEED, seed.as_ref())?
        .build()?;
    let mut ctx = KeygenCtx::new(alg)?;
    ctx.set_params(&params)?;
    Ok(ctx.generate()?)
}

fn context_params(context: &[u8]) -> Result<Option<Params<'static>>> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::Malformed("ML-DSA context longer than 255 bytes"));
    }
    if context.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        ParamBuilder::new()?
            .push_octet_slice(pkey_params::CONTEXT_STRING, context)?
            .build()?,
    ))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(Error::Malformed("hex string"));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::Malformed("hex digit")),
    }
}

// ── PeerId ──────────────────────────────────────────────────────────────────

/// SHA-256 identity thumbprint of a peer's ML-DSA public key.
///
/// Used to pin server identities on clients and to authorize client identities
/// in server allowlists without storing multi-kilobyte public keys in configs.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId([u8; 32]);

impl PeerId {
    /// Compute the [`PeerId`] of an ML-DSA public key.
    fn from_identity_key(alg: SigAlg, raw_public_key: &[u8]) -> Result<Self> {
        let hash = kdf::sha256(&[b"pqpn-peer-id/v1", &[alg.id()], raw_public_key])?;
        Ok(Self(hash))
    }

    /// Raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Construct from raw 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Short 60-bit human-verifiable Crockford Base32 fingerprint (`XXXX-XXXX-XXXX`).
    #[must_use]
    pub fn short_fingerprint(&self) -> String {
        const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let top64 = u64::from_be_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ]);
        let top60 = top64 >> 4;
        let mut out = String::with_capacity(14);
        for i in 0..12 {
            if i == 4 || i == 8 {
                out.push('-');
            }
            let shift = 55 - i * 5;
            let idx = usize::try_from((top60 >> shift) & 0x1f).unwrap_or(0);
            out.push(char::from(ALPHABET[idx]));
        }
        out
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode_hex(&self.0))
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({self})")
    }
}

impl FromStr for PeerId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex(s.trim())?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::Malformed("peer id length"))?;
        Ok(Self(arr))
    }
}

impl Serialize for PeerId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PeerId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

// ── ML-KEM keys ─────────────────────────────────────────────────────────────

/// Public ML-KEM encapsulation key.
#[derive(Clone)]
pub struct KemPublicKey {
    alg: KemAlg,
    pkey: Pkey<Public>,
    encoded: Box<[u8]>,
}

impl KemPublicKey {
    fn from_pkey(pkey: Pkey<Public>) -> Result<Self> {
        let alg = KemAlg::of(&pkey).ok_or(Error::UnsupportedKey)?;
        let encoded = raw_public_key(&pkey, alg.encapsulation_key_len())?;
        Ok(Self { alg, pkey, encoded })
    }

    /// Parse a raw FIPS 203 ML-KEM encapsulation key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] for an unexpected length or an OpenSSL
    /// error if OpenSSL rejects the key.
    pub fn from_bytes(alg: KemAlg, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != alg.encapsulation_key_len() {
            return Err(Error::Malformed("ML-KEM public key"));
        }
        let pkey = RawKeyBuilder::new(alg.ossl_name())
            .pub_key(bytes)
            .build_public()?;
        Self::from_pkey(pkey)
    }

    /// The KEM algorithm.
    #[must_use]
    pub const fn alg(&self) -> KemAlg {
        self.alg
    }

    /// Raw FIPS 203 public key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    /// Encapsulate a fresh 32-byte shared secret to this key.
    ///
    /// Returns `(ciphertext, shared_secret)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DisabledBySystemPolicy`] or [`Error::OpenSsl`].
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SecretBuf)> {
        self.alg.ensure_allowed()?;
        let res = EncapCtx::new(&self.pkey)?.encapsulate()?;
        Ok((res.wrapped_key, SecretBuf::new(res.shared_secret)))
    }
}

impl PartialEq for KemPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.alg == other.alg && self.encoded == other.encoded
    }
}

impl Eq for KemPublicKey {}

impl fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemPublicKey")
            .field("alg", &self.alg)
            .field("len", &self.encoded.len())
            .finish_non_exhaustive()
    }
}

/// Private ML-KEM key pair with FIPS 203 seed retained in a wiping [`SecretBuf`].
pub struct KemKeyPair {
    pkey: Pkey<Private>,
    public: KemPublicKey,
    seed: SecretBuf,
}

#[derive(Serialize, Deserialize)]
struct SeedKeyJson {
    alg: String,
    seed_hex: String,
}

impl KemKeyPair {
    /// Generate a fresh ML-KEM key pair using OpenSSL's private DRBG.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DisabledBySystemPolicy`] or [`Error::OpenSsl`].
    pub fn generate(alg: KemAlg) -> Result<Self> {
        alg.ensure_allowed()?;
        let seed = kdf::random_secret(KemAlg::SEED_LEN)?;
        Self::from_seed(alg, seed)
    }

    /// Reconstruct an ML-KEM key pair from a 64-byte FIPS 203 seed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if `seed` is not 64 bytes, or OpenSSL errors.
    pub fn from_seed_bytes(alg: KemAlg, seed: &[u8]) -> Result<Self> {
        if seed.len() != KemAlg::SEED_LEN {
            return Err(Error::Malformed("ML-KEM seed must be 64 bytes"));
        }
        alg.ensure_allowed()?;
        Self::from_seed(alg, SecretBuf::from_slice(seed))
    }

    fn from_seed(alg: KemAlg, seed: SecretBuf) -> Result<Self> {
        let pkey = keygen_from_seed(alg.ossl_name(), &seed)?;
        let held = KemPublicKey::from_pkey(Pkey::<Public>::from(pkey.clone()))?;
        let public = KemPublicKey::from_bytes(held.alg, &held.encoded)?;
        Ok(Self { pkey, public, seed })
    }

    /// Public encapsulation key.
    #[must_use]
    pub fn public(&self) -> &KemPublicKey {
        &self.public
    }

    /// Decapsulate `ciphertext` (with FIPS 203 implicit rejection).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] for wrong ciphertext length,
    /// [`Error::DisabledBySystemPolicy`], or [`Error::OpenSsl`].
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBuf> {
        self.public.alg.ensure_allowed()?;
        if ciphertext.len() != self.public.alg.ciphertext_len() {
            return Err(Error::Malformed("ML-KEM ciphertext"));
        }
        let ss = DecapCtx::new(&self.pkey)?.decapsulate(ciphertext)?;
        Ok(SecretBuf::new(ss))
    }

    /// Serialize this key pair in seed JSON format for disk storage.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if JSON encoding fails.
    pub fn to_seed_json(&self) -> Result<SecretBuf> {
        let doc = SeedKeyJson {
            alg: self.public.alg.as_str().to_owned(),
            seed_hex: encode_hex(self.seed.as_ref()),
        };
        let bytes = serde_json::to_vec_pretty(&doc).map_err(|_| Error::Malformed("key json"))?;
        Ok(SecretBuf::new(bytes))
    }

    /// Load a key pair from seed JSON format.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] or OpenSSL errors.
    pub fn from_seed_json(json: &[u8]) -> Result<Self> {
        let doc: SeedKeyJson =
            serde_json::from_slice(json).map_err(|_| Error::Malformed("ML-KEM seed json"))?;
        let alg: KemAlg = doc.alg.parse()?;
        let seed = decode_hex(&doc.seed_hex)?;
        Self::from_seed_bytes(alg, &seed)
    }
}

impl fmt::Debug for KemKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

// ── ML-DSA identity keys ────────────────────────────────────────────────────

/// Public ML-DSA verifying key identifying a VPN peer or gateway.
#[derive(Clone)]
pub struct IdentityPublicKey {
    alg: SigAlg,
    pkey: Pkey<Public>,
    encoded: Box<[u8]>,
    peer_id: PeerId,
}

impl IdentityPublicKey {
    fn from_pkey(pkey: Pkey<Public>) -> Result<Self> {
        let alg = SigAlg::of(&pkey).ok_or(Error::UnsupportedKey)?;
        let encoded = raw_public_key(&pkey, alg.public_key_len())?;
        let peer_id = PeerId::from_identity_key(alg, &encoded)?;
        Ok(Self {
            alg,
            pkey,
            encoded,
            peer_id,
        })
    }

    /// Parse a raw FIPS 204 ML-DSA public key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] or OpenSSL errors.
    pub fn from_bytes(alg: SigAlg, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != alg.public_key_len() {
            return Err(Error::Malformed("ML-DSA public key"));
        }
        let pkey = RawKeyBuilder::new(alg.ossl_name())
            .pub_key(bytes)
            .build_public()?;
        Self::from_pkey(pkey)
    }

    /// The signature algorithm.
    #[must_use]
    pub const fn alg(&self) -> SigAlg {
        self.alg
    }

    /// The peer's SHA-256 [`PeerId`].
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Raw FIPS 204 public key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    /// Verify a pure ML-DSA signature with an explicit FIPS 204 context string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSignature`], [`Error::DisabledBySystemPolicy`],
    /// or [`Error::Malformed`].
    pub fn verify_with_context(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        self.alg.ensure_allowed()?;
        if signature.len() != self.alg.signature_len() {
            return Err(Error::InvalidSignature);
        }
        let alg = OsslSigAlg::fetch(self.alg.ossl_name(), None)?;
        let params = context_params(context)?;
        let mut verifier = MessageVerifier::new(&self.pkey, &alg, params.as_ref())?;
        if verifier.verify(message, signature)? {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

impl PartialEq for IdentityPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.alg == other.alg && self.encoded == other.encoded
    }
}

impl Eq for IdentityPublicKey {}

impl fmt::Debug for IdentityPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityPublicKey")
            .field("alg", &self.alg)
            .field("peer_id", &self.peer_id)
            .finish_non_exhaustive()
    }
}

/// Private ML-DSA signing key pair identifying a VPN peer or gateway.
pub struct IdentityKeyPair {
    pkey: Pkey<Private>,
    public: IdentityPublicKey,
    seed: Option<SecretBuf>,
}

impl IdentityKeyPair {
    /// Generate a fresh ML-DSA identity key pair using OpenSSL's private DRBG.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DisabledBySystemPolicy`] or [`Error::OpenSsl`].
    pub fn generate(alg: SigAlg) -> Result<Self> {
        alg.ensure_allowed()?;
        let seed = kdf::random_secret(SigAlg::SEED_LEN)?;
        Self::from_seed(alg, seed)
    }

    /// Reconstruct an ML-DSA key pair from a 32-byte FIPS 204 seed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if `seed` is not 32 bytes, or OpenSSL errors.
    pub fn from_seed_bytes(alg: SigAlg, seed: &[u8]) -> Result<Self> {
        if seed.len() != SigAlg::SEED_LEN {
            return Err(Error::Malformed("ML-DSA seed must be 32 bytes"));
        }
        alg.ensure_allowed()?;
        Self::from_seed(alg, SecretBuf::from_slice(seed))
    }

    fn from_seed(alg: SigAlg, seed: SecretBuf) -> Result<Self> {
        let pkey = keygen_from_seed(alg.ossl_name(), &seed)?;
        let public = IdentityPublicKey::from_pkey(Pkey::<Public>::from(pkey.clone()))?;
        Ok(Self {
            pkey,
            public,
            seed: Some(seed),
        })
    }

    /// Load an ML-DSA identity key pair from a PKCS#8 PEM private key (such as
    /// one generated by `ipa-getcert`, `certmonger`, or `openssl genpkey`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedKey`], [`Error::DisabledBySystemPolicy`], or
    /// [`Error::OpenSsl`].
    pub fn from_pkcs8_pem(pem: &[u8]) -> Result<Self> {
        let pkey = Pkey::<Private>::from_pem(pem)?;
        let public = IdentityPublicKey::from_pkey(Pkey::<Public>::from(pkey.clone()))?;
        public.alg.ensure_allowed()?;
        Ok(Self {
            pkey,
            public,
            seed: None,
        })
    }

    /// Load an ML-DSA identity key pair from either PQPN seed JSON
    /// (`identity.json`) or PKCS#8 PEM (`host.key`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`], [`Error::UnsupportedKey`], or OpenSSL errors.
    pub fn from_key_bytes(bytes: &[u8]) -> Result<Self> {
        let trimmed = bytes.trim_ascii_start();
        if trimmed.starts_with(b"-----BEGIN ") {
            Self::from_pkcs8_pem(bytes)
        } else {
            Self::from_seed_json(bytes)
        }
    }

    /// Public verifying key.
    #[must_use]
    pub fn public(&self) -> &IdentityPublicKey {
        &self.public
    }

    /// This identity's [`PeerId`].
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.public.peer_id()
    }

    /// Produce a hedged pure ML-DSA signature with a FIPS 204 context string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DisabledBySystemPolicy`], [`Error::Malformed`], or
    /// [`Error::OpenSsl`].
    pub fn sign_with_context(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        self.public.alg.ensure_allowed()?;
        let alg = OsslSigAlg::fetch(self.public.alg.ossl_name(), None)?;
        let params = context_params(context)?;
        let mut signer = MessageSigner::new(&self.pkey, &alg, params.as_ref())?;
        let mut sig = vec![0u8; self.public.alg.signature_len()];
        let n = signer.sign(message, Some(&mut sig))?;
        sig.truncate(n);
        Ok(sig)
    }

    /// Serialize this key pair in seed JSON format for disk storage.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if JSON encoding fails.
    pub fn to_seed_json(&self) -> Result<SecretBuf> {
        let seed = self
            .seed
            .as_ref()
            .ok_or(Error::Malformed("PKCS#8 PEM key has no raw seed"))?;
        let doc = SeedKeyJson {
            alg: self.public.alg.as_str().to_owned(),
            seed_hex: encode_hex(seed.as_ref()),
        };
        let bytes = serde_json::to_vec_pretty(&doc).map_err(|_| Error::Malformed("key json"))?;
        Ok(SecretBuf::new(bytes))
    }

    /// Load an identity key pair from seed JSON format.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] or OpenSSL errors.
    pub fn from_seed_json(json: &[u8]) -> Result<Self> {
        let doc: SeedKeyJson =
            serde_json::from_slice(json).map_err(|_| Error::Malformed("ML-DSA seed json"))?;
        let alg: SigAlg = doc.alg.parse()?;
        let seed = decode_hex(&doc.seed_hex)?;
        Self::from_seed_bytes(alg, &seed)
    }
}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::PeerId;

    #[test]
    fn short_fingerprint_is_deterministic_and_formatted() {
        let a = PeerId::from_bytes([0xAB; 32]);
        let b = PeerId::from_bytes([0xCD; 32]);
        let fp_a = a.short_fingerprint();
        let fp_b = b.short_fingerprint();
        assert_eq!(fp_a, a.short_fingerprint());
        assert_ne!(fp_a, fp_b);
        assert_eq!(fp_a.len(), 14);
        assert_eq!(&fp_a[4..5], "-");
        assert_eq!(&fp_a[9..10], "-");
    }
}
