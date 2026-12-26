//! AES-256-GCM traffic encryption with monotonic 64-bit packet counters.

use std::fmt;
use std::sync::OnceLock;

use native_ossl::cipher::{AeadDecryptCtx, AeadEncryptCtx, CipherAlg};
use native_ossl::util::SecretBuf;

use crate::error::{Error, Result};

/// AES-256-GCM key length in bytes.
pub const KEY_LEN: usize = 32;

/// Fixed 4-byte IV prefix combined with a 64-bit counter to form the 12-byte GCM nonce.
pub const IV_PREFIX_LEN: usize = 4;

/// AES-256-GCM authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

static AES_256_GCM: OnceLock<CipherAlg> = OnceLock::new();

fn aes_256_gcm() -> Result<&'static CipherAlg> {
    if let Some(alg) = AES_256_GCM.get() {
        return Ok(alg);
    }
    let alg = CipherAlg::fetch(c"AES-256-GCM", None)?;
    Ok(AES_256_GCM.get_or_init(|| alg))
}

fn make_nonce(prefix: [u8; IV_PREFIX_LEN], counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..IV_PREFIX_LEN].copy_from_slice(&prefix);
    nonce[IV_PREFIX_LEN..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// Directional AES-256-GCM traffic key held in a wiping [`SecretBuf`].
pub struct TrafficKey {
    key: SecretBuf,
    iv_prefix: [u8; IV_PREFIX_LEN],
}

impl TrafficKey {
    /// Construct a directional traffic key from raw 32-byte key material and 4-byte IV prefix.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if `key` is not [`KEY_LEN`] bytes.
    pub fn try_new(key: SecretBuf, iv_prefix: [u8; IV_PREFIX_LEN]) -> Result<Self> {
        if key.len() != KEY_LEN {
            return Err(Error::Malformed("AES-256-GCM traffic key"));
        }
        Ok(Self { key, iv_prefix })
    }

    /// Seal `plaintext` under `counter` and `aad`, returning `ciphertext || tag`.
    ///
    /// Callers must never reuse `counter` with the same [`TrafficKey`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenSsl`] if encryption fails.
    pub fn seal(&self, counter: u64, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = make_nonce(self.iv_prefix, counter);
        let mut ctx = AeadEncryptCtx::new(aes_256_gcm()?, self.key.as_ref(), &nonce, None)?;
        if !aad.is_empty() {
            ctx.set_aad(aad)?;
        }
        let mut out = vec![0u8; plaintext.len() + TAG_LEN];
        let n = ctx.update(plaintext, &mut out)?;
        let n = n + ctx.finalize(&mut out[n..])?;
        ctx.tag(&mut out[n..n + TAG_LEN])?;
        out.truncate(n + TAG_LEN);
        Ok(out)
    }

    /// Like [`seal`](Self::seal) but appends `ciphertext || tag` to `out`,
    /// letting callers build a wire buffer (header first) without a second copy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenSsl`] if encryption fails; `out` is left unchanged.
    pub fn seal_into(
        &self,
        counter: u64,
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let nonce = make_nonce(self.iv_prefix, counter);
        let mut ctx = AeadEncryptCtx::new(aes_256_gcm()?, self.key.as_ref(), &nonce, None)?;
        if !aad.is_empty() {
            ctx.set_aad(aad)?;
        }
        let start = out.len();
        out.resize(start + plaintext.len() + TAG_LEN, 0);
        let res = (|| {
            let buf = &mut out[start..];
            let n = ctx.update(plaintext, buf)?;
            let n = n + ctx.finalize(&mut buf[n..])?;
            ctx.tag(&mut buf[n..n + TAG_LEN])?;
            Ok(n + TAG_LEN)
        })();
        match res {
            Ok(total) => {
                out.truncate(start + total);
                Ok(())
            }
            Err(e) => {
                out.truncate(start);
                Err(e)
            }
        }
    }

    /// Seal `buf[..buf.len() - TAG_LEN]` in place under `counter` and `aad`,
    /// writing the authentication tag into the trailing [`TAG_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if `buf.len() < TAG_LEN` or [`Error::OpenSsl`]
    /// if encryption fails.
    pub fn seal_in_place(&self, counter: u64, aad: &[u8], buf: &mut [u8]) -> Result<()> {
        if buf.len() < TAG_LEN {
            return Err(Error::Malformed("in-place seal buffer too small"));
        }
        let pt_len = buf.len() - TAG_LEN;
        let (data, tag) = buf.split_at_mut(pt_len);
        let nonce = make_nonce(self.iv_prefix, counter);
        let mut ctx = AeadEncryptCtx::new(aes_256_gcm()?, self.key.as_ref(), &nonce, None)?;
        if !aad.is_empty() {
            ctx.set_aad(aad)?;
        }
        let n = ctx.update_in_place(data)?;
        let final_n = ctx.finalize(&mut tag[..0])?;
        if n + final_n != pt_len {
            return Err(Error::Malformed("unexpected AEAD seal output length"));
        }
        ctx.tag(tag)?;
        Ok(())
    }

    /// Open `sealed` (`ciphertext || tag`) under `counter` and `aad`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DecryptionFailed`] if the ciphertext is truncated or
    /// authentication fails.
    pub fn open(&self, counter: u64, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < TAG_LEN {
            return Err(Error::DecryptionFailed);
        }
        let (ct, tag) = sealed.split_at(sealed.len() - TAG_LEN);
        let nonce = make_nonce(self.iv_prefix, counter);
        let mut ctx = AeadDecryptCtx::new(aes_256_gcm()?, self.key.as_ref(), &nonce, None)?;
        if !aad.is_empty() {
            ctx.set_aad(aad)?;
        }
        ctx.set_tag(tag)?;
        let mut out = vec![0u8; ct.len()];
        let n = ctx
            .update(ct, &mut out)
            .map_err(|_| Error::DecryptionFailed)?;
        let final_n = ctx
            .finalize(&mut out[n..])
            .map_err(|_| Error::DecryptionFailed)?;
        out.truncate(n + final_n);
        Ok(out)
    }

    /// Open `sealed` (`ciphertext || tag`) in place under `counter` and `aad`,
    /// returning the plaintext length at the start of `sealed`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DecryptionFailed`] if the ciphertext is truncated or
    /// authentication fails.
    pub fn open_in_place(&self, counter: u64, aad: &[u8], sealed: &mut [u8]) -> Result<usize> {
        if sealed.len() < TAG_LEN {
            return Err(Error::DecryptionFailed);
        }
        let ct_len = sealed.len() - TAG_LEN;
        let (ct, tag) = sealed.split_at_mut(ct_len);
        let nonce = make_nonce(self.iv_prefix, counter);
        let mut ctx = AeadDecryptCtx::new(aes_256_gcm()?, self.key.as_ref(), &nonce, None)?;
        if !aad.is_empty() {
            ctx.set_aad(aad)?;
        }
        ctx.set_tag(tag)?;
        let n = ctx
            .update_in_place(ct)
            .map_err(|_| Error::DecryptionFailed)?;
        let final_n = ctx.finalize(&mut []).map_err(|_| Error::DecryptionFailed)?;
        Ok(n + final_n)
    }
}

impl fmt::Debug for TrafficKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrafficKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_in_place_matches_open_and_rejects_tampering() {
        let key = SecretBuf::from_slice(&[0x11; KEY_LEN]);
        let tk = TrafficKey::try_new(key, [1, 2, 3, 4]).expect("key");
        let aad = b"header";
        let pt = b"post-quantum dataplane payload";
        let sealed = tk.seal(7, aad, pt).expect("seal");
        assert_eq!(tk.open(7, aad, &sealed).expect("open"), pt);

        let mut buf = sealed.clone();
        let n = tk.open_in_place(7, aad, &mut buf).expect("open_in_place");
        assert_eq!(&buf[..n], pt);

        let mut bad = sealed;
        bad[0] ^= 1;
        assert!(tk.open_in_place(7, aad, &mut bad).is_err());

        let mut in_place = Vec::from(pt.as_slice());
        in_place.resize(pt.len() + TAG_LEN, 0);
        tk.seal_in_place(7, aad, &mut in_place)
            .expect("seal_in_place");
        assert_eq!(in_place, tk.seal(7, aad, pt).expect("seal"));
        let n2 = tk.open_in_place(7, aad, &mut in_place).expect("open2");
        assert_eq!(&in_place[..n2], pt);
    }
}
