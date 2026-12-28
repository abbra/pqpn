//! Viewer-side host identity trust store (shared `kuipa` fleet seal + TOFU).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use pqpn_crypto::{CipherSuite, PeerId};
use serde::{Deserialize, Serialize};

use crate::attest::{FleetAttestation, TrustedFleetSeal, verify_fleet_attestation};
use crate::error::{Error, Result};

/// How a viewer verifies the screenshare host's ML-DSA identity during the
/// mandatory nested E2E `pqpn/v1` handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "kebab-case")]
pub enum HostTrustMode {
    /// Accept hosts proving a trusted shared `kuipa` fleet seal automatically;
    /// fall back to TOFU pinning for unattested personal/ad-hoc hosts.
    #[default]
    KuipaSealOrTofu,
    /// Enterprise strict mode: require a valid trusted shared `kuipa` fleet seal
    /// attestation; reject unattested hosts fail-closed.
    KuipaSeal,
    /// Use local TOFU pinning (`screenshare_known_hosts`) only.
    Tofu,
}

impl HostTrustMode {
    /// Config/CLI string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KuipaSealOrTofu => "kuipa-seal-or-tofu",
            Self::KuipaSeal => "kuipa-seal",
            Self::Tofu => "tofu",
        }
    }
}

impl fmt::Display for HostTrustMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HostTrustMode {
    type Err = Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "kuipa-seal-or-tofu" | "both" => Ok(Self::KuipaSealOrTofu),
            "kuipa-seal" | "seal" => Ok(Self::KuipaSeal),
            "tofu" => Ok(Self::Tofu),
            _ => Err(Error::Protocol(format!(
                "invalid screenshare host trust mode `{s}` (expected kuipa-seal-or-tofu, kuipa-seal, or tofu)"
            ))),
        }
    }
}

/// Interactive or policy decision when encountering an unpinned TOFU host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TofuDecision {
    /// Trust this host fingerprint and pin it for future connections.
    AcceptAndPin,
    /// Reject this unpinned host fail-closed.
    Reject,
}

/// Provenance recorded in `screenshare_known_hosts` for a pinned host entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnownHostSource {
    /// Pinned via Trust On First Use (`"tofu"`).
    Tofu,
    /// Verified by a named shared `kuipa` fleet seal (`"kuipa-seal:<name>"`).
    KuipaSeal(String),
}

impl fmt::Display for KnownHostSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tofu => f.write_str("tofu"),
            Self::KuipaSeal(name) => write!(f, "kuipa-seal:{}", sanitize_field(name)),
        }
    }
}

impl FromStr for KnownHostSource {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed == "tofu" {
            Ok(Self::Tofu)
        } else if let Some(name) = trimmed.strip_prefix("kuipa-seal:") {
            Ok(Self::KuipaSeal(sanitize_field(name)))
        } else {
            Err(Error::Protocol(format!(
                "unknown known-host trust source `{s}`"
            )))
        }
    }
}

/// One pinned host entry in `screenshare_known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHost {
    /// Gateway peer ID scoping this host label.
    pub gateway_peer_id: PeerId,
    /// Host name/label (or peer-ID prefix if unlabeled).
    pub host_name: String,
    /// Pinned host ML-DSA peer ID.
    pub host_peer_id: PeerId,
    /// How this pin was established (`Tofu` or `KuipaSeal(name)`).
    pub source: KnownHostSource,
    /// Unix seconds when first pinned.
    pub first_seen_unix: u64,
}

/// Persistent TOFU pin file (`~/.config/pqpn/screenshare_known_hosts`).
#[derive(Debug, Clone)]
pub struct KnownHostStore {
    path: PathBuf,
}

/// Outcome of verifying a screenshare host's identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustOutcome {
    /// Verified automatically by a trusted shared `kuipa` fleet seal.
    FleetSeal {
        /// Configured trusted seal name.
        seal_name: String,
    },
    /// Matched an existing TOFU pin.
    Pinned,
    /// Newly accepted via TOFU and saved to the store.
    PinnedNew,
}

impl KnownHostStore {
    /// Open or create a store backed by `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Backing file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load all valid entries; a missing file returns an empty list.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if the file exists but cannot be read.
    pub fn list(&self) -> Result<Vec<KnownHost>> {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::Io(e)),
        };
        let mut out = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 5 {
                continue;
            }
            let (Ok(gw), Ok(host), Ok(ts)) = (
                parts[0].parse::<PeerId>(),
                parts[2].parse::<PeerId>(),
                parts[4].parse::<u64>(),
            ) else {
                continue;
            };
            let source = parts[3]
                .parse::<KnownHostSource>()
                .unwrap_or(KnownHostSource::Tofu);
            out.push(KnownHost {
                gateway_peer_id: gw,
                host_name: parts[1].to_owned(),
                host_peer_id: host,
                source,
                first_seen_unix: ts,
            });
        }
        Ok(out)
    }

    /// Remove entries matching `host_name` (or peer-ID prefix) across all gateways.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] on read/write failure.
    pub fn remove(&self, selector: &str) -> Result<usize> {
        let mut entries = self.list()?;
        let before = entries.len();
        let needle = selector.trim().to_ascii_lowercase();
        entries.retain(|e| {
            !(e.host_name.eq_ignore_ascii_case(&needle)
                || e.host_peer_id.to_string().starts_with(&needle))
        });
        let removed = before - entries.len();
        if removed > 0 {
            self.write_all(&entries)?;
        }
        Ok(removed)
    }

    /// Pin `(gateway_peer_id, host_name) -> host_peer_id`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] on persistence failure.
    pub fn record(
        &self,
        gateway_peer_id: PeerId,
        host_name: &str,
        host_peer_id: PeerId,
        source: KnownHostSource,
    ) -> Result<()> {
        let normalized = sanitize_field(host_name.trim());
        let mut entries = self.list()?;
        entries.retain(|e| {
            !(e.gateway_peer_id == gateway_peer_id && e.host_name.eq_ignore_ascii_case(&normalized))
        });
        entries.push(KnownHost {
            gateway_peer_id,
            host_name: normalized,
            host_peer_id,
            source,
            first_seen_unix: unix_now(),
        });
        self.write_all(&entries)
    }

    fn write_all(&self, entries: &[KnownHost]) -> Result<()> {
        use std::io::Write as _;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt as _;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = String::from(
            "# pqpn screenshare known hosts: gateway_peer_id\\thost_name\\thost_peer_id\\tsource\\tfirst_seen_unix\n",
        );
        for e in entries {
            use std::fmt::Write as _;
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}",
                e.gateway_peer_id, e.host_name, e.host_peer_id, e.source, e.first_seen_unix
            );
        }
        let mut rand_bytes = [0u8; 8];
        let _ = pqpn_crypto::kdf::fill_random(&mut rand_bytes);
        let mut suffix = String::with_capacity(16);
        for b in rand_bytes {
            use std::fmt::Write as _;
            let _ = write!(suffix, "{b:02x}");
        }
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("screenshare_known_hosts");
        let tmp = self
            .path
            .with_file_name(format!(".{file_name}.{}.{suffix}.tmp", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp)?;
        if let Err(e) = file
            .write_all(out.as_bytes())
            .and_then(|()| file.sync_all())
        {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Io(e));
        }
        drop(file);
        if let Err(e) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Io(e));
        }
        Ok(())
    }
}

/// TOFU pin backing storage and confirmation callback.
pub enum TofuBackend<'a, F> {
    /// Desktop persistent TSV store (`screenshare_known_hosts`).
    FileStore {
        /// Local known-hosts file store.
        store: &'a KnownHostStore,
        /// Authenticated gateway peer ID scoping entries in `store`.
        gateway_peer_id: PeerId,
        /// Prompt/decision callback invoked only for unpinned hosts.
        confirm_new: F,
    },
    /// Stateless/mobile backend where the caller supplies any existing pin.
    InMemory {
        /// Previously pinned host peer ID from caller-managed storage (if any).
        pinned_peer_id: Option<PeerId>,
        /// Prompt/decision callback invoked only for unpinned hosts.
        confirm_new: F,
    },
}

impl<'a, F> TofuBackend<'a, F>
where
    F: FnOnce(&str, PeerId) -> TofuDecision,
{
    /// Construct a file-backed TOFU backend with HRTB-inferred confirmation closure.
    #[must_use]
    pub const fn file_store(
        store: &'a KnownHostStore,
        gateway_peer_id: PeerId,
        confirm_new: F,
    ) -> Self {
        Self::FileStore {
            store,
            gateway_peer_id,
            confirm_new,
        }
    }

    /// Construct an in-memory TOFU backend with HRTB-inferred confirmation closure.
    #[must_use]
    pub const fn in_memory(pinned_peer_id: Option<PeerId>, confirm_new: F) -> Self {
        Self::InMemory {
            pinned_peer_id,
            confirm_new,
        }
    }
}

impl<F> fmt::Debug for TofuBackend<'_, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileStore {
                store,
                gateway_peer_id,
                ..
            } => f
                .debug_struct("FileStore")
                .field("store", &store.path())
                .field("gateway_peer_id", gateway_peer_id)
                .finish_non_exhaustive(),
            Self::InMemory { pinned_peer_id, .. } => f
                .debug_struct("InMemory")
                .field("pinned_peer_id", pinned_peer_id)
                .finish_non_exhaustive(),
        }
    }
}

/// Typed host-identity verification policy.
///
/// Unlike passing a loose `HostTrustMode` alongside unused stores or callbacks,
/// [`HostTrustPolicy::KuipaSeal`] takes no TOFU callback at all.
pub enum HostTrustPolicy<'a, F = fn(&str, PeerId) -> TofuDecision> {
    /// Require a valid trusted shared `kuipa` fleet seal attestation; never
    /// falls back to TOFU. Optionally records attested pins into a known-hosts
    /// file for display.
    KuipaSeal {
        /// Trusted shared `kuipa` fleet seal entries.
        trusted_seals: &'a [TrustedFleetSeal],
        /// Optional known-hosts store to record attested host identities.
        record_store: Option<(&'a KnownHostStore, PeerId)>,
    },
    /// Verify solely via TOFU pinning.
    Tofu(TofuBackend<'a, F>),
    /// Prefer fleet seal attestation; fall back to TOFU for unattested hosts.
    KuipaSealOrTofu {
        /// Trusted shared `kuipa` fleet seal entries.
        trusted_seals: &'a [TrustedFleetSeal],
        /// TOFU fallback backend.
        tofu: TofuBackend<'a, F>,
    },
}

impl<'a> HostTrustPolicy<'a, fn(&str, PeerId) -> TofuDecision> {
    /// Strict enterprise fleet-seal policy requiring no TOFU callback.
    #[must_use]
    pub const fn kuipa_seal(
        trusted_seals: &'a [TrustedFleetSeal],
        record_store: Option<(&'a KnownHostStore, PeerId)>,
    ) -> Self {
        Self::KuipaSeal {
            trusted_seals,
            record_store,
        }
    }
}

impl<'a, F> HostTrustPolicy<'a, F> {
    /// Build a [`HostTrustPolicy`] from a configured [`HostTrustMode`], seal
    /// list, and TOFU backend.
    #[must_use]
    pub fn from_mode(
        mode: HostTrustMode,
        trusted_seals: &'a [TrustedFleetSeal],
        tofu: TofuBackend<'a, F>,
    ) -> Self {
        match mode {
            HostTrustMode::KuipaSeal => {
                let record_store = match tofu {
                    TofuBackend::FileStore {
                        store,
                        gateway_peer_id,
                        ..
                    } => Some((store, gateway_peer_id)),
                    TofuBackend::InMemory { .. } => None,
                };
                Self::KuipaSeal {
                    trusted_seals,
                    record_store,
                }
            }
            HostTrustMode::Tofu => Self::Tofu(tofu),
            HostTrustMode::KuipaSealOrTofu => Self::KuipaSealOrTofu {
                trusted_seals,
                tofu,
            },
        }
    }
}

impl<F> fmt::Debug for HostTrustPolicy<'_, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KuipaSeal { trusted_seals, .. } => f
                .debug_struct("KuipaSeal")
                .field("trusted_seals", &trusted_seals.len())
                .finish_non_exhaustive(),
            Self::Tofu(tofu) => f.debug_tuple("Tofu").field(tofu).finish(),
            Self::KuipaSealOrTofu {
                trusted_seals,
                tofu,
            } => f
                .debug_struct("KuipaSealOrTofu")
                .field("trusted_seals", &trusted_seals.len())
                .field("tofu", tofu)
                .finish(),
        }
    }
}

/// Cryptographic host identity details bound to one inner E2E handshake.
#[derive(Debug, Clone, Copy)]
pub struct HostTrustIdentity<'a> {
    /// Requested host name/label.
    pub host_name: &'a str,
    /// Host peer ID authenticated in the inner E2E `pqpn/v1` handshake.
    pub host_peer_id: PeerId,
    /// Cipher suite of the inner E2E handshake.
    pub suite: CipherSuite,
    /// Transcript hash `h2` of the inner E2E handshake.
    pub handshake_hash: &'a [u8],
    /// Optional fleet seal attestation sent by the host inside `E2eHandoff`.
    pub attestation: Option<&'a FleetAttestation>,
}

fn verify_tofu<F>(
    identity: &HostTrustIdentity<'_>,
    tofu: TofuBackend<'_, F>,
) -> Result<TrustOutcome>
where
    F: FnOnce(&str, PeerId) -> TofuDecision,
{
    let normalized = sanitize_field(identity.host_name.trim());
    let (existing, file_store, confirm_new) = match tofu {
        TofuBackend::FileStore {
            store,
            gateway_peer_id,
            confirm_new,
        } => {
            let existing = store
                .list()?
                .into_iter()
                .find(|e| {
                    e.gateway_peer_id == gateway_peer_id
                        && e.host_name.eq_ignore_ascii_case(&normalized)
                })
                .map(|e| e.host_peer_id);
            (existing, Some((store, gateway_peer_id)), confirm_new)
        }
        TofuBackend::InMemory {
            pinned_peer_id,
            confirm_new,
        } => (pinned_peer_id, None, confirm_new),
    };

    if let Some(pinned) = existing {
        if pinned == identity.host_peer_id {
            return Ok(TrustOutcome::Pinned);
        }
        return Err(Error::Trust(format!(
            "HOST IDENTITY CHANGED for `{}`! Expected {} ({}), got {} ({}). \
             Refusing to connect (possible MITM). If the host was intentionally re-keyed, run: \
             pqpn screenshare trust remove {}",
            normalized,
            pinned.short_fingerprint(),
            pinned,
            identity.host_peer_id.short_fingerprint(),
            identity.host_peer_id,
            normalized
        )));
    }

    if confirm_new(&normalized, identity.host_peer_id) != TofuDecision::AcceptAndPin {
        return Err(Error::Trust(format!(
            "untrusted host `{}` ({}) rejected",
            normalized,
            identity.host_peer_id.short_fingerprint()
        )));
    }

    if let Some((store, gateway_peer_id)) = file_store {
        store.record(
            gateway_peer_id,
            identity.host_name,
            identity.host_peer_id,
            KnownHostSource::Tofu,
        )?;
    }

    Ok(TrustOutcome::PinnedNew)
}

/// Verify a screenshare host's identity against `policy`.
///
/// # Errors
///
/// Returns [`Error::Trust`] if verification fails, a pinned key changed, or
/// an unpinned TOFU host was rejected.
pub fn verify_host_trust<F>(
    identity: &HostTrustIdentity<'_>,
    policy: HostTrustPolicy<'_, F>,
) -> Result<TrustOutcome>
where
    F: FnOnce(&str, PeerId) -> TofuDecision,
{
    match policy {
        HostTrustPolicy::KuipaSeal {
            trusted_seals,
            record_store,
        } => {
            let Some(att) = identity.attestation else {
                return Err(Error::Trust(format!(
                    "host `{}` did not present a trusted kuipa fleet seal attestation (host_trust = kuipa-seal)",
                    identity.host_name
                )));
            };
            let seal_name = verify_fleet_attestation(
                att,
                trusted_seals,
                identity.suite,
                identity.host_peer_id,
                identity.handshake_hash,
            )?;
            if let Some((store, gw)) = record_store {
                let _ = store.record(
                    gw,
                    identity.host_name,
                    identity.host_peer_id,
                    KnownHostSource::KuipaSeal(seal_name.clone()),
                );
            }
            Ok(TrustOutcome::FleetSeal { seal_name })
        }
        HostTrustPolicy::Tofu(tofu) => verify_tofu(identity, tofu),
        HostTrustPolicy::KuipaSealOrTofu {
            trusted_seals,
            tofu,
        } => {
            if let Some(att) = identity.attestation {
                let seal_name = verify_fleet_attestation(
                    att,
                    trusted_seals,
                    identity.suite,
                    identity.host_peer_id,
                    identity.handshake_hash,
                )?;
                if let TofuBackend::FileStore {
                    store,
                    gateway_peer_id,
                    ..
                } = tofu
                {
                    let _ = store.record(
                        gateway_peer_id,
                        identity.host_name,
                        identity.host_peer_id,
                        KnownHostSource::KuipaSeal(seal_name.clone()),
                    );
                }
                return Ok(TrustOutcome::FleetSeal { seal_name });
            }
            verify_tofu(identity, tofu)
        }
    }
}

fn sanitize_field(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() || c == '\t' { ' ' } else { c })
        .collect()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use pqpn_crypto::IdentityKeyPair;

    use super::*;
    use crate::attest::sign_fleet_attestation;
    use crate::types::SealId;

    fn temp_store(tag: &str) -> KnownHostStore {
        let dir = std::env::temp_dir().join(format!("pqpn-ss-trust-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        KnownHostStore::new(dir.join("screenshare_known_hosts"))
    }

    #[test]
    fn tofu_pins_first_connect_and_rejects_key_change() {
        let store = temp_store("tofu");
        let gw = PeerId::from_bytes([0x01; 32]);
        let host_v1 = PeerId::from_bytes([0x11; 32]);
        let host_v2 = PeerId::from_bytes([0x22; 32]);
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;

        let outcome = verify_host_trust(
            &HostTrustIdentity {
                host_name: "workstation",
                host_peer_id: host_v1,
                suite,
                handshake_hash: &[0u8; 32],
                attestation: None,
            },
            HostTrustPolicy::Tofu(TofuBackend::file_store(&store, gw, |_, _| {
                TofuDecision::AcceptAndPin
            })),
        )
        .expect("first connect pins");
        assert_eq!(outcome, TrustOutcome::PinnedNew);

        let second = verify_host_trust(
            &HostTrustIdentity {
                host_name: "workstation",
                host_peer_id: host_v1,
                suite,
                handshake_hash: &[0u8; 32],
                attestation: None,
            },
            HostTrustPolicy::Tofu(TofuBackend::file_store(&store, gw, |_, _| {
                panic!("must not prompt once pinned")
            })),
        )
        .expect("pinned matches");
        assert_eq!(second, TrustOutcome::Pinned);

        let mismatch = verify_host_trust(
            &HostTrustIdentity {
                host_name: "workstation",
                host_peer_id: host_v2,
                suite,
                handshake_hash: &[0u8; 32],
                attestation: None,
            },
            HostTrustPolicy::Tofu(TofuBackend::file_store(&store, gw, |_, _| {
                TofuDecision::AcceptAndPin
            })),
        );
        assert!(mismatch.is_err(), "changed host key must fail closed");

        assert_eq!(store.remove("workstation").expect("remove"), 1);
        let _ = fs::remove_dir_all(store.path().parent().unwrap());
    }

    #[test]
    fn kuipa_seal_mode_verifies_without_tofu_prompt_and_rejects_unattested() {
        let store = temp_store("seal");
        let gw = PeerId::from_bytes([0x01; 32]);
        let suite = CipherSuite::MlKem768MlDsa65Aes256Gcm;
        let fleet_key = IdentityKeyPair::generate(suite.sig()).expect("fleet");
        let host_id = IdentityKeyPair::generate(suite.sig()).expect("host");
        let seal_id = SealId::from_bytes([0x77; 16]);
        let h2 = [0x33u8; 32];
        let att = sign_fleet_attestation(&fleet_key, seal_id, host_id.peer_id(), &h2).expect("sig");
        let trusted = vec![TrustedFleetSeal {
            name: "corp-hosts".to_owned(),
            seal_id,
            pubkey_or_peer_id: fleet_key.peer_id().to_string(),
        }];

        // Unattested host fails closed in KuipaSeal mode — note no TOFU callback needed!
        assert!(
            verify_host_trust(
                &HostTrustIdentity {
                    host_name: "gw-sandbox",
                    host_peer_id: host_id.peer_id(),
                    suite,
                    handshake_hash: &h2,
                    attestation: None,
                },
                HostTrustPolicy::kuipa_seal(&trusted, Some((&store, gw))),
            )
            .is_err()
        );

        // Attested host succeeds with zero prompt and records attested provenance.
        let ok = verify_host_trust(
            &HostTrustIdentity {
                host_name: "gw-sandbox",
                host_peer_id: host_id.peer_id(),
                suite,
                handshake_hash: &h2,
                attestation: Some(&att),
            },
            HostTrustPolicy::kuipa_seal(&trusted, Some((&store, gw))),
        )
        .expect("verified by fleet seal");
        assert_eq!(
            ok,
            TrustOutcome::FleetSeal {
                seal_name: "corp-hosts".to_owned()
            }
        );
        let listed = store.list().expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0].source,
            KnownHostSource::KuipaSeal("corp-hosts".to_owned())
        );

        let _ = fs::remove_dir_all(store.path().parent().unwrap());
    }
}
