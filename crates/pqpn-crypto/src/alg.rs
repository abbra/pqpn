//! Post-quantum algorithm identifiers and cipher suites.

use std::ffi::CStr;
use std::fmt;
use std::str::FromStr;

use native_ossl::pkey::{HasPublic, Pkey};
use native_ossl::system_policy::SystemPolicy;

use crate::error::{Error, Result};
use crate::kdf::{SHA256, SHA384};

fn system_policy() -> Result<&'static SystemPolicy> {
    SystemPolicy::current().map_err(Error::SystemPolicy)
}

/// FIPS 203 ML-KEM parameter sets supported by PQPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemAlg {
    /// ML-KEM-768 (NIST category 3).
    MlKem768,
    /// ML-KEM-1024 (NIST category 5, CNSA 2.0).
    MlKem1024,
}

impl KemAlg {
    /// FIPS 203 private-key seed length (`d || z`).
    pub const SEED_LEN: usize = 64;

    /// Shared secret length produced by ML-KEM.
    pub const SHARED_SECRET_LEN: usize = 32;

    const fn level(self) -> u16 {
        match self {
            Self::MlKem768 => 768,
            Self::MlKem1024 => 1024,
        }
    }

    /// OpenSSL algorithm name.
    #[must_use]
    pub const fn ossl_name(self) -> &'static CStr {
        match self {
            Self::MlKem768 => c"ML-KEM-768",
            Self::MlKem1024 => c"ML-KEM-1024",
        }
    }

    /// Canonical textual algorithm name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }

    /// Wire identifier byte.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::MlKem768 => 0x01,
            Self::MlKem1024 => 0x02,
        }
    }

    /// Decode from wire identifier byte.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedAlgorithm`] for an unknown identifier.
    pub const fn from_id(id: u8) -> Result<Self> {
        match id {
            0x01 => Ok(Self::MlKem768),
            0x02 => Ok(Self::MlKem1024),
            other => Err(Error::UnsupportedAlgorithm(other)),
        }
    }

    /// Paired hash algorithm (SHA-256 for category 3, SHA-384 for category 5).
    #[must_use]
    pub const fn hash(self) -> &'static CStr {
        match self {
            Self::MlKem768 => SHA256,
            Self::MlKem1024 => SHA384,
        }
    }

    /// Encapsulation (public) key length in bytes.
    #[must_use]
    pub const fn encapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }

    /// Ciphertext length in bytes.
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }

    /// Inspect an OpenSSL key to determine its [`KemAlg`].
    pub(crate) fn of<K: HasPublic>(pkey: &Pkey<K>) -> Option<Self> {
        if pkey.is_a(c"ML-KEM-768") {
            Some(Self::MlKem768)
        } else if pkey.is_a(c"ML-KEM-1024") {
            Some(Self::MlKem1024)
        } else {
            None
        }
    }

    /// Fail unless the system crypto policy allows this KEM.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DisabledBySystemPolicy`] or [`Error::SystemPolicy`].
    pub fn ensure_allowed(self) -> Result<()> {
        if system_policy()?.allows_ml_kem(self.level()) {
            Ok(())
        } else {
            Err(Error::DisabledBySystemPolicy(self.as_str()))
        }
    }
}

impl fmt::Display for KemAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KemAlg {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "ML-KEM-768" | "ml-kem-768" => Ok(Self::MlKem768),
            "ML-KEM-1024" | "ml-kem-1024" => Ok(Self::MlKem1024),
            _ => Err(Error::Malformed("KEM algorithm name")),
        }
    }
}

/// FIPS 204 ML-DSA parameter sets supported by PQPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigAlg {
    /// ML-DSA-65 (NIST category 3).
    MlDsa65,
    /// ML-DSA-87 (NIST category 5, CNSA 2.0).
    MlDsa87,
}

impl SigAlg {
    /// FIPS 204 private-key seed length (`xi`).
    pub const SEED_LEN: usize = 32;

    const fn level(self) -> u16 {
        match self {
            Self::MlDsa65 => 65,
            Self::MlDsa87 => 87,
        }
    }

    /// OpenSSL algorithm name.
    #[must_use]
    pub const fn ossl_name(self) -> &'static CStr {
        match self {
            Self::MlDsa65 => c"ML-DSA-65",
            Self::MlDsa87 => c"ML-DSA-87",
        }
    }

    /// Canonical textual algorithm name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Wire identifier byte.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::MlDsa65 => 0x01,
            Self::MlDsa87 => 0x02,
        }
    }

    /// Decode from wire identifier byte.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedAlgorithm`] for an unknown identifier.
    pub const fn from_id(id: u8) -> Result<Self> {
        match id {
            0x01 => Ok(Self::MlDsa65),
            0x02 => Ok(Self::MlDsa87),
            other => Err(Error::UnsupportedAlgorithm(other)),
        }
    }

    /// Public key length in bytes.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Signature length in bytes.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// Inspect an OpenSSL key to determine its [`SigAlg`].
    pub(crate) fn of<K: HasPublic>(pkey: &Pkey<K>) -> Option<Self> {
        if pkey.is_a(c"ML-DSA-65") {
            Some(Self::MlDsa65)
        } else if pkey.is_a(c"ML-DSA-87") {
            Some(Self::MlDsa87)
        } else {
            None
        }
    }

    /// Fail unless the system crypto policy allows this signature algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DisabledBySystemPolicy`] or [`Error::SystemPolicy`].
    pub fn ensure_allowed(self) -> Result<()> {
        if system_policy()?.allows_ml_dsa(self.level()) {
            Ok(())
        } else {
            Err(Error::DisabledBySystemPolicy(self.as_str()))
        }
    }
}

impl fmt::Display for SigAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SigAlg {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "ML-DSA-65" | "ml-dsa-65" => Ok(Self::MlDsa65),
            "ML-DSA-87" | "ml-dsa-87" => Ok(Self::MlDsa87),
            _ => Err(Error::Malformed("signature algorithm name")),
        }
    }
}

/// Negotiated PQPN cipher suite combining KEM, signature, and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CipherSuite {
    /// ML-KEM-768 + ML-DSA-65 + AES-256-GCM + SHA-256 (default, NIST category 3).
    #[default]
    MlKem768MlDsa65Aes256Gcm,
    /// ML-KEM-1024 + ML-DSA-87 + AES-256-GCM + SHA-384 (CNSA 2.0, NIST category 5).
    MlKem1024MlDsa87Aes256Gcm,
}

impl CipherSuite {
    /// Wire identifier byte.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::MlKem768MlDsa65Aes256Gcm => 0x01,
            Self::MlKem1024MlDsa87Aes256Gcm => 0x02,
        }
    }

    /// Decode from wire identifier byte.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedAlgorithm`] for an unknown identifier.
    pub const fn from_id(id: u8) -> Result<Self> {
        match id {
            0x01 => Ok(Self::MlKem768MlDsa65Aes256Gcm),
            0x02 => Ok(Self::MlKem1024MlDsa87Aes256Gcm),
            other => Err(Error::UnsupportedAlgorithm(other)),
        }
    }

    /// The KEM algorithm of this suite.
    #[must_use]
    pub const fn kem(self) -> KemAlg {
        match self {
            Self::MlKem768MlDsa65Aes256Gcm => KemAlg::MlKem768,
            Self::MlKem1024MlDsa87Aes256Gcm => KemAlg::MlKem1024,
        }
    }

    /// The signature algorithm of this suite.
    #[must_use]
    pub const fn sig(self) -> SigAlg {
        match self {
            Self::MlKem768MlDsa65Aes256Gcm => SigAlg::MlDsa65,
            Self::MlKem1024MlDsa87Aes256Gcm => SigAlg::MlDsa87,
        }
    }

    /// The hash algorithm of this suite.
    #[must_use]
    pub const fn hash(self) -> &'static CStr {
        self.kem().hash()
    }
}

impl fmt::Display for CipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MlKem768MlDsa65Aes256Gcm => f.write_str("ML-KEM-768/ML-DSA-65/AES-256-GCM"),
            Self::MlKem1024MlDsa87Aes256Gcm => f.write_str("ML-KEM-1024/ML-DSA-87/AES-256-GCM"),
        }
    }
}
