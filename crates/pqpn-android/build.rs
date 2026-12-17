//! `native-ossl-sys` only links `libcrypto` when pointed at a prebuilt
//! OpenSSL through `NATIVE_OSSL_OPENSSL_SOURCES`, but the TLS stack
//! (`native-ossl`'s `ssl` module) also needs `libssl`. A cdylib links with
//! undefined symbols, so the gap only shows when Android loads the library.

fn main() {
    println!("cargo:rerun-if-env-changed=NATIVE_OSSL_OPENSSL_SOURCES");
    if let Ok(dir) = std::env::var("NATIVE_OSSL_OPENSSL_SOURCES") {
        println!("cargo:rustc-link-search=native={dir}");
        println!("cargo:rustc-link-lib=static=ssl");
    }
}
