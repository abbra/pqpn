//! Minimal `sha1` 0.10 shim backed by system OpenSSL via `native-ossl`.
//!
//! Re-exports [`Digest`] from `shims/md-5` so consumers importing `md5::Digest`
//! can drive both `Md5` and `Sha1` through the same trait without pulling in
//! `RustCrypto`'s `digest` crate.

use native_ossl::digest::{DigestCtx, cached};

pub use md_5::Digest;

/// OpenSSL-backed SHA-1 hasher.
#[derive(Debug)]
pub struct Sha1 {
    ctx: DigestCtx,
}

impl Default for Sha1 {
    /// Create a fresh SHA-1 hasher.
    ///
    /// # Panics
    ///
    /// Panics if OpenSSL cannot initialize a SHA-1 digest context.
    fn default() -> Self {
        Self::new()
    }
}

impl Digest for Sha1 {
    type Output = [u8; 20];

    /// Create a fresh SHA-1 hasher.
    ///
    /// # Panics
    ///
    /// Panics if OpenSSL cannot initialize a SHA-1 digest context.
    fn new() -> Self {
        let alg = cached(c"SHA1").expect("OpenSSL SHA1 digest unavailable");
        let mut ctx = DigestCtx::new_empty().expect("OpenSSL EVP_MD_CTX allocation failed");
        ctx.reinit(&alg, None)
            .expect("OpenSSL SHA1 context initialization failed");
        Self { ctx }
    }

    fn update(&mut self, data: impl AsRef<[u8]>) {
        self.ctx
            .update(data.as_ref())
            .expect("OpenSSL SHA1 update failed");
    }

    fn finalize(mut self) -> Self::Output {
        let mut out = [0u8; 20];
        let n = self
            .ctx
            .finish(&mut out)
            .expect("OpenSSL SHA1 finalize failed");
        assert_eq!(n, out.len(), "unexpected SHA-1 digest length");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{Digest, Sha1};

    #[test]
    fn fips180_abc_vector() {
        let mut h = Sha1::new();
        h.update(b"abc");
        let got = h.finalize();
        let expected: [u8; 20] = [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
        ];
        assert_eq!(got, expected);
    }
}
