//! Minimal `md-5` 0.10 shim backed by system OpenSSL via `native-ossl`.
//!
//! `ironrdp-pdu` depends on `md-5` and `sha1` for legacy MS-RDPELE license
//! helpers (unused by PQPN's pure-PQC `plain-in-e2e` sessions). Patching both
//! crates to OpenSSL keeps every cryptographic primitive in the active
//! dependency graph backed by system OpenSSL and eliminates `RustCrypto`
//! `digest`/`md-5`/`sha1` from `Cargo.lock` and vendor tarballs.

use native_ossl::digest::{DigestCtx, cached};

/// Subset of the `digest::Digest` trait used by `ironrdp-pdu`.
pub trait Digest: Sized {
    /// Fixed-size digest output type.
    type Output: AsRef<[u8]>;

    /// Create a fresh hasher instance.
    #[must_use]
    fn new() -> Self;

    /// Absorb `data` into the hasher state.
    fn update(&mut self, data: impl AsRef<[u8]>);

    /// Finalize and return the digest bytes.
    #[must_use]
    fn finalize(self) -> Self::Output;
}

/// OpenSSL-backed MD5 hasher.
#[derive(Debug)]
pub struct Md5 {
    ctx: DigestCtx,
}

impl Default for Md5 {
    /// Create a fresh MD5 hasher.
    ///
    /// # Panics
    ///
    /// Panics if OpenSSL cannot initialize an MD5 digest context (for example,
    /// when OpenSSL FIPS mode disables MD5).
    fn default() -> Self {
        Self::new()
    }
}

impl Digest for Md5 {
    type Output = [u8; 16];

    /// Create a fresh MD5 hasher.
    ///
    /// # Panics
    ///
    /// Panics if OpenSSL cannot initialize an MD5 digest context (for example,
    /// when OpenSSL FIPS mode disables MD5).
    fn new() -> Self {
        let alg = cached(c"MD5").expect("OpenSSL MD5 digest unavailable");
        let mut ctx = DigestCtx::new_empty().expect("OpenSSL EVP_MD_CTX allocation failed");
        ctx.reinit(&alg, None)
            .expect("OpenSSL MD5 context initialization failed");
        Self { ctx }
    }

    fn update(&mut self, data: impl AsRef<[u8]>) {
        self.ctx
            .update(data.as_ref())
            .expect("OpenSSL MD5 update failed");
    }

    fn finalize(mut self) -> Self::Output {
        let mut out = [0u8; 16];
        let n = self
            .ctx
            .finish(&mut out)
            .expect("OpenSSL MD5 finalize failed");
        assert_eq!(n, out.len(), "unexpected MD5 digest length");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{Digest, Md5};

    #[test]
    fn rfc1321_abc_vector() {
        let mut h = Md5::new();
        h.update(b"abc");
        let got = h.finalize();
        let expected: [u8; 16] = [
            0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
            0x7f, 0x72,
        ];
        assert_eq!(got, expected);
    }
}
