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
/// Magic header of a `kuipa` host join request (`IPJQ`).
pub const KUIPA_JOIN_REQ_MAGIC: [u8; 4] = *b"IPJQ";

/// Maximum byte size of a relayed `kuipa` request accepted by `pqpn server`.
pub const MAX_KUIPA_REQUEST_LEN: usize = 65_536;
const MAX_PRINCIPAL_LEN: usize = 256;
const MAX_SERVER_NAME_LEN: usize = 255;

/// Authenticator type carried in a `kuipa` join request (`IPJQ`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum JoinAuthType {
    /// Host one-time password checked by `FreeIPA` LDAP (`--ldap-otp`).
    Otp = 1,
    /// Kerberos GSS-API authenticator.
    Kerberos = 2,
    /// Post-quantum ML-DSA enrollment voucher (`ipa-ku-voucher1:...`).
    Voucher = 3,
}

impl JoinAuthType {
    /// Parse from the 1-byte wire tag.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] for unknown values.
    pub fn from_wire(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Otp),
            2 => Ok(Self::Kerberos),
            3 => Ok(Self::Voucher),
            _ => Err(Error::Malformed("kuipa join auth_type")),
        }
    }

    /// Lowercase configuration name (`otp`, `kerberos`, `voucher`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Otp => "otp",
            Self::Kerberos => "kerberos",
            Self::Voucher => "voucher",
        }
    }

    /// Parse a case-insensitive configuration name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] for unknown names.
    pub fn from_name(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "otp" => Ok(Self::Otp),
            "kerberos" | "krb5" => Ok(Self::Kerberos),
            "voucher" => Ok(Self::Voucher),
            _ => Err(Error::Malformed("kuipa join auth_type name")),
        }
    }
}

/// Parsed metadata from a `kuipa` host join request (`POST /ipa/ku/join/{kid}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinRequestMeta {
    /// Target Kerberos realm (e.g. `IPA.TEST`).
    pub realm: String,
    /// Enrolling host FQDN (e.g. `client3.ipa.test`).
    pub fqdn: String,
    /// Authenticator type (`Otp`, `Kerberos`, or `Voucher`).
    pub auth_type: JoinAuthType,
}

/// Public metadata parsed from a `kuipa` enrollment string (`ipa-ku1:...` or
/// `ipa-ku2:...`). The secret (if present) is never stored here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentStringMeta {
    /// Target Kerberos realm.
    pub realm: String,
    /// Pinned realm anchor thumbprint.
    pub anchor: String,
    /// Expiry timestamp in Unix seconds.
    pub exp: u64,
    /// `true` for `ipa-ku2:` strings that pin a vouch head `(size, root)`.
    pub has_head: bool,
    /// `true` when an OTP / bundle secret is present in the string.
    pub has_secret: bool,
}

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

/// Validate and inspect a `kuipa` host join request (`IPJQ`).
///
/// Verifies the structural framing (`magic`, `alg`, `kid`, `realm`, `fqdn`,
/// `auth_type`, `enctypes`, `ciphertext`, `ephemeral_key`, `sealed`) with no
/// trailing garbage. The secret payload remains ML-KEM encrypted end-to-end.
///
/// # Errors
///
/// Returns [`Error::Malformed`] or [`Error::FrameTooLarge`] if `bytes` is not
/// a valid `IPJQ` request.
pub fn inspect_join_request(bytes: &[u8]) -> Result<JoinRequestMeta> {
    if bytes.len() > MAX_KUIPA_REQUEST_LEN {
        return Err(Error::FrameTooLarge(bytes.len()));
    }
    let mut r = Reader::new(bytes, "kuipa join request");
    let magic = r.fixed::<4>()?;
    if magic != KUIPA_JOIN_REQ_MAGIC {
        return Err(Error::Malformed("kuipa join request magic"));
    }
    let version = r.u8()?;
    if version != 1 {
        return Err(Error::UnsupportedVersion(version));
    }
    let _alg = r.u8()?;
    let _kid = r.fixed::<32>()?;
    let realm = read_utf8(&mut r, MAX_PRINCIPAL_LEN)?;
    if !is_plausible_principal(realm) {
        return Err(Error::Malformed("kuipa join request realm"));
    }
    let fqdn = read_utf8(&mut r, MAX_SERVER_NAME_LEN)?;
    if !is_plausible_principal(fqdn) {
        return Err(Error::Malformed("kuipa join request fqdn"));
    }
    let auth_type = JoinAuthType::from_wire(r.u8()?)?;
    let enctype_count = usize::from(r.u8()?);
    for _ in 0..enctype_count {
        let _enctype = r.fixed::<4>()?;
    }
    let _ciphertext = r.bytes_u32(bytes.len())?;
    let _ephemeral_key = r.bytes_u32(bytes.len())?;
    let _sealed = r.bytes_u32(bytes.len())?;
    r.finish()?;
    Ok(JoinRequestMeta {
        realm: realm.to_owned(),
        fqdn: fqdn.to_owned(),
        auth_type,
    })
}

/// Parse public metadata from a `kuipa` enrollment string:
/// `ipa-ku1:<REALM>:<anchor>:<exp>[:<secret>]` or
/// `ipa-ku2:<REALM>:<anchor>:<exp>:<size>:<root>[:<secret>]`.
///
/// # Errors
///
/// Returns [`Error::Malformed`] if the string does not match the `kuipa`
/// enrollment string syntax.
pub fn inspect_enrollment_string(text: &str) -> Result<EnrollmentStringMeta> {
    let trimmed = text.trim();
    let (prefix, rest) = trimmed
        .split_once(':')
        .ok_or(Error::Malformed("kuipa enrollment string"))?;
    let has_head = match prefix {
        "ipa-ku1" => false,
        "ipa-ku2" => true,
        _ => return Err(Error::Malformed("kuipa enrollment string prefix")),
    };
    let mut fields = rest.splitn(if has_head { 6 } else { 4 }, ':');
    let realm = fields
        .next()
        .filter(|r| !r.is_empty() && is_plausible_principal(r))
        .ok_or(Error::Malformed("kuipa enrollment string realm"))?;
    let anchor = fields
        .next()
        .filter(|a| !a.is_empty() && is_safe_segment(a))
        .ok_or(Error::Malformed("kuipa enrollment string anchor"))?;
    let exp = fields
        .next()
        .filter(|e| !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|e| e.parse::<u64>().ok())
        .ok_or(Error::Malformed("kuipa enrollment string expiry"))?;
    if has_head {
        let size = fields
            .next()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|s| *s > 0)
            .ok_or(Error::Malformed("kuipa enrollment string head size"))?;
        let _ = size;
        let root = fields
            .next()
            .filter(|r| !r.is_empty())
            .ok_or(Error::Malformed("kuipa enrollment string head root"))?;
        let _ = root;
    }
    let has_secret = match fields.next() {
        None => false,
        Some("") => return Err(Error::Malformed("kuipa enrollment string empty secret")),
        Some(_) => true,
    };
    Ok(EnrollmentStringMeta {
        realm: realm.to_owned(),
        anchor: anchor.to_owned(),
        exp,
        has_head,
        has_secret,
    })
}

/// Build a synthetic `IPJQ` join request for tests.
#[must_use]
pub fn encode_test_join_request(
    realm: &str,
    fqdn: &str,
    auth_type: JoinAuthType,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&KUIPA_JOIN_REQ_MAGIC);
    out.push(1); // wire format version
    out.push(1); // ML-KEM-768
    out.extend_from_slice(&[0x33u8; 32]); // kid
    push_bytes(&mut out, realm.as_bytes());
    push_bytes(&mut out, fqdn.as_bytes());
    out.push(auth_type as u8);
    out.push(1); // 1 enctype
    out.extend_from_slice(&18i32.to_be_bytes());
    push_bytes(&mut out, b"kem-ciphertext");
    push_bytes(&mut out, b"ephemeral-key");
    push_bytes(&mut out, b"sealed-body");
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

    #[test]
    fn join_request_and_enrollment_string_parse() {
        let req = encode_test_join_request("IPA.TEST", "client3.ipa.test", JoinAuthType::Otp);
        let meta = inspect_join_request(&req).expect("otp join");
        assert_eq!(meta.realm, "IPA.TEST");
        assert_eq!(meta.fqdn, "client3.ipa.test");
        assert_eq!(meta.auth_type, JoinAuthType::Otp);

        let vreq =
            encode_test_join_request("IPA.TEST", "ci-1.ipa.test", JoinAuthType::Voucher);
        assert_eq!(
            inspect_join_request(&vreq).expect("voucher").auth_type,
            JoinAuthType::Voucher
        );

        let mut bad = req;
        bad.push(0);
        assert!(inspect_join_request(&bad).is_err());

        let s1 = inspect_enrollment_string("ipa-ku1:IPA.TEST:abcd1234:1893456000:s3cr:et\n")
            .expect("v1 with secret");
        assert_eq!(s1.realm, "IPA.TEST");
        assert_eq!(s1.anchor, "abcd1234");
        assert_eq!(s1.exp, 1_893_456_000);
        assert!(!s1.has_head);
        assert!(s1.has_secret);

        let s2 = inspect_enrollment_string("ipa-ku2:IPA.TEST:abcd1234:1893456000:5:rootb64")
            .expect("v2 without secret");
        assert!(s2.has_head);
        assert!(!s2.has_secret);

        assert!(inspect_enrollment_string("ipa-ku1:IPA.TEST:abcd1234:1893456000:").is_err());
        assert!(inspect_enrollment_string("not-a-string").is_err());
    }
}
