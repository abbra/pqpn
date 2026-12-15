//! Wire-format inspectors for `kuipa` sealed files (`IPUF`/`IPUS`) and escrow
//! recovery requests (`IPEQ`).
//!
//! These read-only parsers let `pqpn` inspect `kuipa` envelopes without linking
//! the `kuipa` crates:
//! - On the **client**, [`inspect_sealed_file`] extracts the principal, seal ID,
//!   and list of IPA servers embedded in an `identity.json.sealed` file so
//!   `pqpn connect` can configure its local `KUIPA_ENDPOINTS` shim automatically.
//! - On the **gateway**, [`inspect_escrow_request`] validates the structure of
//!   relayed `POST /ipa/ku/rec/{kid}` payloads before forwarding them to
//!   `kuipad`, and extracts the requesting principal for same-connection
//!   fresh-unlock authorization binding.

use crate::error::{Error, Result};
use crate::wire::Reader;

/// Magic header of a `kuipa` online sealed file (`SealedFile`).
pub const KUIPA_SEALED_FILE_MAGIC: [u8; 4] = *b"IPUF";
/// Magic header of a `kuipa` offline-session sealed file (`SessionSealedFile`).
pub const KUIPA_OFFLINE_FILE_MAGIC: [u8; 4] = *b"IPUS";
/// Magic header of a `kuipa` escrow recovery request (`EscrowRequest`).
pub const KUIPA_ESCROW_REQ_MAGIC: [u8; 4] = *b"IPEQ";

/// Maximum byte size of a relayed `EscrowRequest` accepted by `pqpn server`.
pub const MAX_KUIPA_REQUEST_LEN: usize = 65_536;
const MAX_PRINCIPAL_LEN: usize = 256;
const MAX_SERVER_NAME_LEN: usize = 255;

/// Parsed metadata from a `kuipa` sealed file (`IPUF` or `IPUS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedFileMeta {
    /// Owning IPA principal (e.g. `alice@CORP.EXAMPLE`).
    pub principal: String,
    /// 16-byte `SealId`.
    pub seal_id: [u8; 16],
    /// IPA server hostnames embedded in the sealed file's server slots (empty
    /// for offline-session `IPUS` files).
    pub servers: Vec<String>,
    /// `true` for offline-session files (`IPUS`), `false` for online (`IPUF`).
    pub offline: bool,
}

/// Parsed metadata from a `kuipa` `EscrowRequest` (`IPEQ` v1/v2/v3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowRequestMeta {
    /// Requesting IPA principal.
    pub principal: String,
    /// 16-byte `SealId`.
    pub seal_id: [u8; 16],
    /// Wire format version (`1`, `2` = release request, `3` = passkey).
    pub version: u8,
    /// Optional 32-byte device key thumbprint.
    pub device_id: Option<[u8; 32]>,
}

/// Check that a principal string has plausible characters (matches `kuipad`'s
/// pre-logging shape check).
#[must_use]
pub fn is_plausible_principal(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PRINCIPAL_LEN
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"' | b'\''))
}

/// Check that an IPA server name or `kid` path segment is safe for URL/map
/// lookup (no slashes, control characters, or path traversal).
#[must_use]
pub fn is_safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SERVER_NAME_LEN
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn read_utf8<'a>(r: &mut Reader<'a>, max_len: usize) -> Result<&'a str> {
    let bytes = r.bytes_u32(max_len)?;
    std::str::from_utf8(bytes).map_err(|_| Error::Malformed("kuipa utf-8 string"))
}

/// Inspect a `kuipa` sealed file (`IPUF` online or `IPUS` offline session).
///
/// # Errors
///
/// Returns [`Error::Malformed`] or [`Error::UnsupportedVersion`] if `bytes` is
/// not a valid `kuipa` sealed file envelope.
pub fn inspect_sealed_file(bytes: &[u8]) -> Result<SealedFileMeta> {
    let mut r = Reader::new(bytes, "kuipa sealed file");
    let magic = r.fixed::<4>()?;
    let version = r.u8()?;
    if version != 1 {
        return Err(Error::UnsupportedVersion(version));
    }
    let principal = read_utf8(&mut r, MAX_PRINCIPAL_LEN)?;
    if !is_plausible_principal(principal) {
        return Err(Error::Malformed("kuipa sealed file principal"));
    }
    let seal_id = r.fixed::<16>()?;

    if magic == KUIPA_OFFLINE_FILE_MAGIC {
        let _epoch = r.u64()?;
        let _ct_e = r.bytes_u32(bytes.len())?;
        let _wrapped_a = r.bytes_u32(bytes.len())?;
        let dev_count = usize::from(r.u8()?);
        for _ in 0..dev_count {
            let _id = r.fixed::<32>()?;
            let _ct = r.bytes_u32(bytes.len())?;
            let _wrapped = r.bytes_u32(bytes.len())?;
        }
        let _ciphertext = r.bytes_u32(bytes.len())?;
        r.finish()?;
        return Ok(SealedFileMeta {
            principal: principal.to_owned(),
            seal_id,
            servers: Vec::new(),
            offline: true,
        });
    }

    if magic != KUIPA_SEALED_FILE_MAGIC {
        return Err(Error::Malformed("kuipa sealed file magic"));
    }

    let srv_count = usize::from(r.u8()?);
    let mut servers = Vec::with_capacity(srv_count);
    for _ in 0..srv_count {
        let srv = read_utf8(&mut r, MAX_SERVER_NAME_LEN)?;
        if !is_safe_segment(srv) {
            return Err(Error::Malformed("kuipa sealed file server name"));
        }
        servers.push(srv.to_owned());
        let _binding = r.bytes_u32(bytes.len())?;
        let _escrow_key = r.bytes_u32(bytes.len())?;
        let _commitment = r.fixed::<32>()?;
        let _wrapped = r.bytes_u32(bytes.len())?;
    }
    let dev_count = usize::from(r.u8()?);
    for _ in 0..dev_count {
        let _id = r.fixed::<32>()?;
        let _ct = r.bytes_u32(bytes.len())?;
        let _wrapped = r.bytes_u32(bytes.len())?;
    }
    let _ciphertext = r.bytes_u32(bytes.len())?;
    r.finish()?;

    Ok(SealedFileMeta {
        principal: principal.to_owned(),
        seal_id,
        servers,
        offline: false,
    })
}

/// Validate and inspect a `kuipa` `EscrowRequest` (`IPEQ` v1, v2, or v3).
///
/// Verifies the full structural framing (magic, version, principal, seal ID,
/// commitment, recovery request, device ID, session token, Kerberos ticket,
/// and optional release/passkey fields) with no trailing garbage.
///
/// # Errors
///
/// Returns [`Error::Malformed`], [`Error::UnsupportedVersion`], or
/// [`Error::FrameTooLarge`] if `bytes` is not a valid `EscrowRequest`.
pub fn inspect_escrow_request(bytes: &[u8]) -> Result<EscrowRequestMeta> {
    if bytes.len() > MAX_KUIPA_REQUEST_LEN {
        return Err(Error::FrameTooLarge(bytes.len()));
    }
    let mut r = Reader::new(bytes, "kuipa escrow request");
    let magic = r.fixed::<4>()?;
    if magic != KUIPA_ESCROW_REQ_MAGIC {
        return Err(Error::Malformed("kuipa escrow request magic"));
    }
    let version = r.u8()?;
    if !matches!(version, 1..=3) {
        return Err(Error::UnsupportedVersion(version));
    }
    let principal = read_utf8(&mut r, MAX_PRINCIPAL_LEN)?;
    if !is_plausible_principal(principal) {
        return Err(Error::Malformed("kuipa escrow request principal"));
    }
    let seal_id = r.fixed::<16>()?;
    let _commitment = r.fixed::<32>()?;
    let recovery = r.bytes_u32(MAX_KUIPA_REQUEST_LEN)?;
    if recovery.is_empty() {
        return Err(Error::Malformed("empty kuipa recovery payload"));
    }
    let device_bytes = r.bytes_u32(32)?;
    let device_id = match device_bytes.len() {
        0 => None,
        32 => Some(
            device_bytes
                .try_into()
                .map_err(|_| Error::Malformed("kuipa device id"))?,
        ),
        _ => return Err(Error::Malformed("kuipa device id length")),
    };
    let _session = r.bytes_u32(MAX_KUIPA_REQUEST_LEN)?;
    let _ticket = r.bytes_u32(MAX_KUIPA_REQUEST_LEN)?;
    match version {
        1 => {}
        2 => {
            let _release = r.fixed::<16>()?;
        }
        3 => {
            let release = r.bytes_u32(16)?;
            if !release.is_empty() && release.len() != 16 {
                return Err(Error::Malformed("kuipa release id length"));
            }
            let _passkey = r.bytes_u32(MAX_KUIPA_REQUEST_LEN)?;
        }
        _ => unreachable!(),
    }
    r.finish()?;

    Ok(EscrowRequestMeta {
        principal: principal.to_owned(),
        seal_id,
        version,
        device_id,
    })
}

/// Build a synthetic `EscrowRequest` (`IPEQ` v1) byte buffer for testing or
/// protocol tooling.
#[must_use]
pub fn encode_test_escrow_request(
    principal: &str,
    seal_id: [u8; 16],
    recovery_bytes: &[u8],
    device_id: Option<[u8; 32]>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&KUIPA_ESCROW_REQ_MAGIC);
    out.push(1);
    push_bytes(&mut out, principal.as_bytes());
    out.extend_from_slice(&seal_id);
    out.extend_from_slice(&[0x11u8; 32]); // commitment
    push_bytes(&mut out, recovery_bytes);
    push_bytes(&mut out, device_id.as_ref().map_or(&[][..], |d| &d[..]));
    push_bytes(&mut out, &[]); // session
    push_bytes(&mut out, &[]); // ticket
    out
}

/// Build a synthetic `SealedFile` (`IPUF` v1) byte buffer for testing.
///
/// # Panics
///
/// Panics if `servers.len() > 255`.
#[must_use]
pub fn encode_test_sealed_file(
    principal: &str,
    seal_id: [u8; 16],
    servers: &[&str],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&KUIPA_SEALED_FILE_MAGIC);
    out.push(1);
    push_bytes(&mut out, principal.as_bytes());
    out.extend_from_slice(&seal_id);
    out.push(u8::try_from(servers.len()).expect("at most 255 servers"));
    for srv in servers {
        push_bytes(&mut out, srv.as_bytes());
        push_bytes(&mut out, b"binding");
        push_bytes(&mut out, b"escrow-key");
        out.extend_from_slice(&[0x22u8; 32]); // commitment
        push_bytes(&mut out, b"wrapped");
    }
    out.push(0); // devices
    push_bytes(&mut out, ciphertext);
    out
}

fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("test buffer fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escrow_request_v1_v2_v3_parse_and_reject_malformed() {
        let seal = [0xAA; 16];
        let dev = [0xBB; 32];
        let v1 = encode_test_escrow_request("alice@CORP.EXAMPLE", seal, b"rec-payload", Some(dev));
        let meta = inspect_escrow_request(&v1).expect("v1");
        assert_eq!(meta.principal, "alice@CORP.EXAMPLE");
        assert_eq!(meta.seal_id, seal);
        assert_eq!(meta.version, 1);
        assert_eq!(meta.device_id, Some(dev));

        // v2 adds a 16-byte release ID.
        let mut v2 = v1.clone();
        v2[4] = 2;
        v2.extend_from_slice(&[0xCC; 16]);
        assert_eq!(inspect_escrow_request(&v2).expect("v2").version, 2);

        // v3 adds length-prefixed release + passkey assertion.
        let mut v3 = v1.clone();
        v3[4] = 3;
        push_bytes(&mut v3, &[]);
        push_bytes(&mut v3, b"fido2-assertion");
        assert_eq!(inspect_escrow_request(&v3).expect("v3").version, 3);

        // Trailing garbage or bad magic is rejected.
        let mut bad = v1.clone();
        bad.push(0);
        assert!(inspect_escrow_request(&bad).is_err());
        let mut bad_magic = v1;
        bad_magic[0] = b'X';
        assert!(inspect_escrow_request(&bad_magic).is_err());
    }

    #[test]
    fn sealed_file_online_and_offline_parse() {
        let seal = [0x55; 16];
        let online = encode_test_sealed_file(
            "alice@CORP.EXAMPLE",
            seal,
            &["ipa1.corp.example", "ipa2.corp.example"],
            b"ciphertext",
        );
        let meta = inspect_sealed_file(&online).expect("online");
        assert!(!meta.offline);
        assert_eq!(meta.principal, "alice@CORP.EXAMPLE");
        assert_eq!(meta.seal_id, seal);
        assert_eq!(meta.servers, vec!["ipa1.corp.example", "ipa2.corp.example"]);

        // Offline IPUS file.
        let mut offline = Vec::new();
        offline.extend_from_slice(&KUIPA_OFFLINE_FILE_MAGIC);
        offline.push(1);
        push_bytes(&mut offline, b"bob@CORP.EXAMPLE");
        offline.extend_from_slice(&seal);
        offline.extend_from_slice(&42u64.to_be_bytes());
        push_bytes(&mut offline, b"ct_e");
        push_bytes(&mut offline, b"wrapped_a");
        offline.push(0);
        push_bytes(&mut offline, b"ciphertext");
        let off = inspect_sealed_file(&offline).expect("offline");
        assert!(off.offline);
        assert_eq!(off.principal, "bob@CORP.EXAMPLE");
        assert!(off.servers.is_empty());
    }
}
