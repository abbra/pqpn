//! The `ring` 0.17 API backed by OpenSSL, so any transitive consumer that
//! references `ring` (such as `rustls-webpki`'s optional `ring` feature)
//! resolves against the system OpenSSL instead of pulling in `ring`'s vendored
//! `BoringSSL` — matching `kuipa`'s `shims/ring` and `rustls-native-ossl`.
//!
//! Patched in for `ring` in the workspace `Cargo.toml`.  The implementation
//! is `ring-native-ossl`, from the same native-ossl project as
//! `rustls-native-ossl`; this shim only binds it to the name and version
//! consumers require.

pub use ring_native_ossl::*;
