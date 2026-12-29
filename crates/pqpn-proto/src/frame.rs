//! Session identifiers, handshake messages, and encrypted tunnel frames.

use std::fmt;
use std::str::FromStr;

use pqpn_crypto::{CipherSuite, kdf};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::wire::{Reader, Writer};

/// Protocol version byte for PQPN v1.
pub const PROTOCOL_VERSION: u8 = 1;

/// Magic header prefix for encrypted tunnel frames.
pub const FRAME_MAGIC: [u8; 2] = *b"PQ";

/// Maximum plaintext payload per tunnel frame (64 KiB).
pub const MAX_FRAME_PAYLOAD: usize = 65_536;

/// Fixed byte size of the authenticated frame header.
pub const FRAME_HEADER_LEN: usize = 2 + 1 + 1 + 4 + 4 + 8 + 16 + 4;

/// 128-bit cryptographically random identifier for a VPN session.
///
/// Survives mobile network transitions (Wi-Fi to cellular) so a client can
/// resume or migrate its session across new HTTPS/2 connections.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId([u8; 16]);

impl SessionId {
    /// Generate a fresh random [`SessionId`] from OpenSSL's DRBG.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`] if random generation fails.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; 16];
        kdf::fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Raw 16-byte representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Wrap 16 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionId({self})")
    }
}

impl FromStr for SessionId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.len() != 32 {
            return Err(Error::Malformed("session id"));
        }
        let mut out = [0u8; 16];
        for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let text = std::str::from_utf8(chunk).map_err(|_| Error::Malformed("session id"))?;
            out[i] = u8::from_str_radix(text, 16).map_err(|_| Error::Malformed("session id"))?;
        }
        Ok(Self(out))
    }
}

impl Serialize for SessionId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

// ── Handshake wire messages ─────────────────────────────────────────────────

/// Maximum DER size of a single X.509 certificate carried in [`ClientHello`].
const MAX_CLIENT_CERT_DER_LEN: usize = 32 * 1024;
/// Maximum number of certificates in [`ClientHello::client_cert_chain`].
const MAX_CLIENT_CERT_CHAIN_LEN: usize = 8;

/// First handshake message: client to server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    /// Proposed post-quantum cipher suite.
    pub suite: CipherSuite,
    /// Client's 32-byte random nonce.
    pub client_nonce: [u8; 32],
    /// Client's ML-DSA identity public key bytes.
    pub client_identity_pk: Vec<u8>,
    /// Client's ephemeral ML-KEM encapsulation key bytes.
    pub client_ephemeral_kem_pk: Vec<u8>,
    /// Optional DER X.509 client certificate chain (leaf first) binding
    /// `client_identity_pk` to a realm CA such as `FreeIPA`.
    pub client_cert_chain: Vec<Vec<u8>>,
}

impl ClientHello {
    /// Encode to canonical wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FrameTooLarge`] if a field exceeds wire bounds.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.client_cert_chain.len() > MAX_CLIENT_CERT_CHAIN_LEN {
            return Err(Error::FrameTooLarge(self.client_cert_chain.len()));
        }
        let mut w = Writer::with_capacity(4096);
        w.u8(PROTOCOL_VERSION)
            .u8(self.suite.id())
            .fixed(&self.client_nonce)
            .bytes_u32(&self.client_identity_pk)?
            .bytes_u32(&self.client_ephemeral_kem_pk)?;
        if !self.client_cert_chain.is_empty() {
            let count = u8::try_from(self.client_cert_chain.len())
                .map_err(|_| Error::FrameTooLarge(self.client_cert_chain.len()))?;
            w.u8(count);
            for der in &self.client_cert_chain {
                if der.len() > MAX_CLIENT_CERT_DER_LEN {
                    return Err(Error::FrameTooLarge(der.len()));
                }
                w.bytes_u32(der)?;
            }
        }
        Ok(w.finish())
    }

    /// Decode from canonical wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedVersion`], [`Error::Crypto`], or [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "ClientHello");
        let ver = r.u8()?;
        if ver != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion(ver));
        }
        let suite = CipherSuite::from_id(r.u8()?)?;
        let client_nonce = r.fixed::<32>()?;
        let client_identity_pk = r.bytes_u32(suite.sig().public_key_len())?.to_vec();
        let client_ephemeral_kem_pk = r.bytes_u32(suite.kem().encapsulation_key_len())?.to_vec();
        let mut client_cert_chain = Vec::new();
        if r.remaining() > 0 {
            let count = usize::from(r.u8()?);
            if count == 0 || count > MAX_CLIENT_CERT_CHAIN_LEN {
                return Err(Error::Malformed("ClientHello cert chain count"));
            }
            client_cert_chain.reserve(count);
            for _ in 0..count {
                let der = r.bytes_u32(MAX_CLIENT_CERT_DER_LEN)?.to_vec();
                if der.is_empty() {
                    return Err(Error::Malformed("ClientHello empty cert DER"));
                }
                client_cert_chain.push(der);
            }
        }
        r.finish()?;
        Ok(Self {
            suite,
            client_nonce,
            client_identity_pk,
            client_ephemeral_kem_pk,
            client_cert_chain,
        })
    }
}

/// Second handshake message: server to client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    /// Negotiated post-quantum cipher suite.
    pub suite: CipherSuite,
    /// Server-assigned session identifier.
    pub session_id: SessionId,
    /// Server's 32-byte random nonce.
    pub server_nonce: [u8; 32],
    /// Server's ML-DSA identity public key bytes.
    pub server_identity_pk: Vec<u8>,
    /// Server's ML-KEM public key bytes (for the second encapsulation).
    pub server_kem_pk: Vec<u8>,
    /// ML-KEM ciphertext encapsulated to the client's ephemeral key.
    pub kem_ciphertext: Vec<u8>,
    /// ML-DSA signature over the handshake transcript.
    pub server_signature: Vec<u8>,
}

impl ServerHello {
    /// Encode to canonical wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FrameTooLarge`] if a field exceeds `u32::MAX`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(10_240);
        w.u8(PROTOCOL_VERSION)
            .u8(self.suite.id())
            .fixed(self.session_id.as_bytes())
            .fixed(&self.server_nonce)
            .bytes_u32(&self.server_identity_pk)?
            .bytes_u32(&self.server_kem_pk)?
            .bytes_u32(&self.kem_ciphertext)?
            .bytes_u32(&self.server_signature)?;
        Ok(w.finish())
    }

    /// Decode from canonical wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedVersion`], [`Error::Crypto`], or [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "ServerHello");
        let ver = r.u8()?;
        if ver != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion(ver));
        }
        let suite = CipherSuite::from_id(r.u8()?)?;
        let session_id = SessionId::from_bytes(r.fixed::<16>()?);
        let server_nonce = r.fixed::<32>()?;
        let server_identity_pk = r.bytes_u32(suite.sig().public_key_len())?.to_vec();
        let server_kem_pk = r.bytes_u32(suite.kem().encapsulation_key_len())?.to_vec();
        let kem_ciphertext = r.bytes_u32(suite.kem().ciphertext_len())?.to_vec();
        let server_signature = r.bytes_u32(suite.sig().signature_len())?.to_vec();
        r.finish()?;
        Ok(Self {
            suite,
            session_id,
            server_nonce,
            server_identity_pk,
            server_kem_pk,
            kem_ciphertext,
            server_signature,
        })
    }
}

/// Third handshake message: client to server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientFinish {
    /// Session identifier echoed from [`ServerHello`].
    pub session_id: SessionId,
    /// ML-KEM ciphertext encapsulated to the server's KEM key.
    pub kem_ciphertext: Vec<u8>,
    /// Client's ML-DSA signature over the complete transcript.
    pub client_signature: Vec<u8>,
}

impl ClientFinish {
    /// Encode to canonical wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FrameTooLarge`] if a field exceeds `u32::MAX`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(6400);
        w.u8(PROTOCOL_VERSION)
            .fixed(self.session_id.as_bytes())
            .bytes_u32(&self.kem_ciphertext)?
            .bytes_u32(&self.client_signature)?;
        Ok(w.finish())
    }

    /// Decode from canonical wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedVersion`] or [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8], suite: CipherSuite) -> Result<Self> {
        let mut r = Reader::new(bytes, "ClientFinish");
        let ver = r.u8()?;
        if ver != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion(ver));
        }
        let session_id = SessionId::from_bytes(r.fixed::<16>()?);
        let kem_ciphertext = r.bytes_u32(suite.kem().ciphertext_len())?.to_vec();
        let client_signature = r.bytes_u32(suite.sig().signature_len())?.to_vec();
        r.finish()?;
        Ok(Self {
            session_id,
            kem_ciphertext,
            client_signature,
        })
    }
}

// ── Tunnel data plane frames ────────────────────────────────────────────────

/// Semantic kind of a tunnel data-plane frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameKind {
    /// Raw L3 IPv4/IPv6 packet (for TUN / mobile `VpnService` / `NEPacketTunnelProvider`).
    IpPacket = 0x01,
    /// Request to open a proxied TCP stream to `host:port` (unprivileged SOCKS5/CONNECT mode).
    TcpOpen = 0x02,
    /// Proxied TCP stream payload bytes.
    TcpData = 0x03,
    /// Half-close or reset of a proxied TCP stream.
    TcpClose = 0x04,
    /// Proxied UDP datagram.
    UdpDatagram = 0x05,
    /// Keepalive / liveness probe.
    Keepalive = 0x06,
    /// In-band ML-KEM rekey initiation (carries fresh ephemeral ML-KEM public key).
    RekeyInit = 0x07,
    /// In-band ML-KEM rekey acknowledgement (carries ML-KEM ciphertext).
    RekeyAck = 0x08,
    /// Graceful session teardown.
    Close = 0x09,
    /// Gateway-pushed virtual IP, DNS, and CIDR route configuration.
    RouteConfig = 0x0A,
    /// Several raw L3 packets sealed together (see [`pack_ip_batch`]); amortises
    /// the per-frame AEAD and framing cost of small packets.
    IpPacketBatch = 0x0B,
    /// Sent first on an additional connection to bind it to an existing
    /// session's virtual IP as a data *shard*; payload is the primary
    /// [`SessionId`] (16 bytes). Only honoured for the same authenticated peer.
    ShardJoin = 0x0C,
    /// Gateway acknowledgement that the outbound connection for a [`TcpOpen`](Self::TcpOpen)
    /// stream is established. Peers that predate it drop the unknown frame.
    TcpOpenOk = 0x0D,
    /// Gateway-pushed list of the services shared with this peer (JSON, as `shares.list`
    /// returns it). Sent at the start of a session and after the list changed. Peers that
    /// predate it drop the unknown frame.
    Shares = 0x0E,
    /// L3 TCP GSO super-packet prefixed with a 10-byte `virtio_net_hdr`.
    /// Only sent when both peers advertised [`FrameKind::VnetCaps`].
    IpGsoPacket = 0x0F,
    /// Empty capability advertisement indicating support for [`FrameKind::IpGsoPacket`].
    VnetCaps = 0x10,
    /// In-band control signaling for direct peer-to-peer paths (`pqpn-direct/v1`).
    /// Peers that predate it drop the unknown frame.
    DirectControl = 0x11,
}

impl FrameKind {
    /// Decode from wire tag byte.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] for an unknown frame kind.
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::IpPacket),
            0x02 => Ok(Self::TcpOpen),
            0x03 => Ok(Self::TcpData),
            0x04 => Ok(Self::TcpClose),
            0x05 => Ok(Self::UdpDatagram),
            0x06 => Ok(Self::Keepalive),
            0x07 => Ok(Self::RekeyInit),
            0x08 => Ok(Self::RekeyAck),
            0x09 => Ok(Self::Close),
            0x0A => Ok(Self::RouteConfig),
            0x0B => Ok(Self::IpPacketBatch),
            0x0C => Ok(Self::ShardJoin),
            0x0D => Ok(Self::TcpOpenOk),
            0x0E => Ok(Self::Shares),
            0x0F => Ok(Self::IpGsoPacket),
            0x10 => Ok(Self::VnetCaps),
            0x11 => Ok(Self::DirectControl),
            _ => Err(Error::Malformed("frame kind")),
        }
    }
}

/// Why the gateway closed a [`FrameKind::TcpOpen`] stream before establishing it. Carried as the
/// single payload byte of the [`FrameKind::TcpClose`]; an empty payload means no reason given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OpenFailure {
    /// The target name did not resolve on the gateway.
    ResolveFailed = 1,
    /// The gateway's egress policy forbids this destination for this peer.
    Denied = 2,
    /// The destination refused or could not be reached.
    ConnectFailed = 3,
    /// The destination did not answer before the gateway's connect timeout.
    Timeout = 4,
    /// The session already has the maximum number of open streams.
    Busy = 5,
}

impl OpenFailure {
    /// Decode a close payload; `None` for an empty or unknown payload.
    #[must_use]
    pub fn from_payload(payload: &[u8]) -> Option<Self> {
        match payload.first()? {
            1 => Some(Self::ResolveFailed),
            2 => Some(Self::Denied),
            3 => Some(Self::ConnectFailed),
            4 => Some(Self::Timeout),
            5 => Some(Self::Busy),
            _ => None,
        }
    }
}

/// Concatenate L3 packets into an [`FrameKind::IpPacketBatch`] payload:
/// `repeat { u16_be length || packet }`.
///
/// # Errors
///
/// Returns [`Error::Malformed`] if a packet is empty or longer than `u16::MAX`.
pub fn pack_ip_batch<T: AsRef<[u8]>>(packets: &[T]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    pack_ip_batch_into(packets, &mut out)?;
    Ok(out)
}

/// Like [`pack_ip_batch`], but replaces the contents of `out`, whose memory is reused.
///
/// # Errors
///
/// Same as [`pack_ip_batch`].
pub fn pack_ip_batch_into<T: AsRef<[u8]>>(packets: &[T], out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    out.reserve(packets.iter().map(|p| 2 + p.as_ref().len()).sum());
    for packet in packets {
        let packet = packet.as_ref();
        let len = u16::try_from(packet.len())
            .ok()
            .filter(|&l| l > 0)
            .ok_or(Error::Malformed("ip batch packet length"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(packet);
    }
    Ok(())
}

/// Iterate over the packets of an [`FrameKind::IpPacketBatch`] payload.
///
/// # Errors
///
/// Returns [`Error::Malformed`] (from the iterator) if the payload is truncated.
pub fn unpack_ip_batch(payload: &[u8]) -> impl Iterator<Item = Result<&[u8]>> {
    let mut rest = payload;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let Some((hdr, tail)) = rest.split_first_chunk::<2>() else {
            rest = &[];
            return Some(Err(Error::Malformed("ip batch truncated")));
        };
        let len = usize::from(u16::from_be_bytes(*hdr));
        if len == 0 || tail.len() < len {
            rest = &[];
            return Some(Err(Error::Malformed("ip batch truncated")));
        }
        let (packet, tail) = tail.split_at(len);
        rest = tail;
        Some(Ok(packet))
    })
}

/// Decrypted tunnel frame delivered to or from the application layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainFrame {
    /// Semantic kind of the frame.
    pub kind: FrameKind,
    /// Logical multiplexed stream identifier (`0` for control / L3 IP packets).
    pub stream_id: u32,
    /// Plaintext payload bytes.
    pub payload: Vec<u8>,
}

/// Parsed fixed header of an [`EncryptedFrame`] (everything but the ciphertext).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Frame kind (authenticated via AAD).
    pub kind: FrameKind,
    /// Key epoch under which the frame was encrypted.
    pub epoch: u32,
    /// Logical multiplexed stream identifier.
    pub stream_id: u32,
    /// Strictly monotonic per-direction packet counter.
    pub counter: u64,
    /// Session identifier this frame belongs to.
    pub session_id: SessionId,
}

impl FrameHeader {
    /// Parse a wire frame into its header and a borrowed ciphertext slice,
    /// without copying the ciphertext.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`], [`Error::UnsupportedVersion`], or
    /// [`Error::FrameTooLarge`].
    pub fn parse(bytes: &[u8]) -> Result<(Self, &[u8])> {
        let mut r = Reader::new(bytes, "EncryptedFrame");
        let magic = r.fixed::<2>()?;
        if magic != FRAME_MAGIC {
            return Err(Error::Malformed("frame magic"));
        }
        let ver = r.u8()?;
        if ver != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion(ver));
        }
        let kind = FrameKind::from_u8(r.u8()?)?;
        let epoch = r.u32()?;
        let stream_id = r.u32()?;
        let counter = r.u64()?;
        let session_id = SessionId::from_bytes(r.fixed::<16>()?);
        let max_ct = MAX_FRAME_PAYLOAD + pqpn_crypto::TAG_LEN;
        let ciphertext = r.bytes_u32(max_ct)?;
        r.finish()?;
        Ok((
            Self {
                kind,
                epoch,
                stream_id,
                counter,
                session_id,
            },
            ciphertext,
        ))
    }
}

/// Authenticated and encrypted wire frame ready to send over HTTPS/2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedFrame {
    /// Frame kind (authenticated via AAD).
    pub kind: FrameKind,
    /// Key epoch under which this frame was encrypted.
    pub epoch: u32,
    /// Logical multiplexed stream identifier.
    pub stream_id: u32,
    /// Strictly monotonic per-direction packet counter.
    pub counter: u64,
    /// Session identifier this frame belongs to.
    pub session_id: SessionId,
    /// AES-256-GCM `ciphertext || tag`.
    pub ciphertext: Vec<u8>,
}

impl EncryptedFrame {
    /// Build the canonical 40-byte header used both on the wire and as AEAD AAD.
    #[must_use]
    pub fn header_bytes(
        kind: FrameKind,
        epoch: u32,
        stream_id: u32,
        counter: u64,
        session_id: SessionId,
        ciphertext_len: u32,
    ) -> [u8; FRAME_HEADER_LEN] {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        hdr[0..2].copy_from_slice(&FRAME_MAGIC);
        hdr[2] = PROTOCOL_VERSION;
        hdr[3] = kind as u8;
        hdr[4..8].copy_from_slice(&epoch.to_be_bytes());
        hdr[8..12].copy_from_slice(&stream_id.to_be_bytes());
        hdr[12..20].copy_from_slice(&counter.to_be_bytes());
        hdr[20..36].copy_from_slice(session_id.as_bytes());
        hdr[36..40].copy_from_slice(&ciphertext_len.to_be_bytes());
        hdr
    }

    /// Encode header and ciphertext into a single wire buffer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FrameTooLarge`] if ciphertext exceeds `u32::MAX`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let ct_len = u32::try_from(self.ciphertext.len())
            .map_err(|_| Error::FrameTooLarge(self.ciphertext.len()))?;
        let hdr = Self::header_bytes(
            self.kind,
            self.epoch,
            self.stream_id,
            self.counter,
            self.session_id,
            ct_len,
        );
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + self.ciphertext.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }

    /// Decode a wire frame from `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`], [`Error::UnsupportedVersion`], or
    /// [`Error::FrameTooLarge`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "EncryptedFrame");
        let magic = r.fixed::<2>()?;
        if magic != FRAME_MAGIC {
            return Err(Error::Malformed("frame magic"));
        }
        let ver = r.u8()?;
        if ver != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion(ver));
        }
        let kind = FrameKind::from_u8(r.u8()?)?;
        let epoch = r.u32()?;
        let stream_id = r.u32()?;
        let counter = r.u64()?;
        let session_id = SessionId::from_bytes(r.fixed::<16>()?);
        let max_ct = MAX_FRAME_PAYLOAD + pqpn_crypto::TAG_LEN;
        let ciphertext = r.bytes_u32(max_ct)?.to_vec();
        r.finish()?;
        Ok(Self {
            kind,
            epoch,
            stream_id,
            counter,
            session_id,
            ciphertext,
        })
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    #[test]
    fn ip_batch_round_trip() {
        let pkts = [vec![1u8; 20], vec![2u8; 1380], vec![3u8; 40]];
        let wire = pack_ip_batch(&pkts).unwrap();
        let got: Vec<_> = unpack_ip_batch(&wire)
            .map(|r| r.unwrap().to_vec())
            .collect();
        assert_eq!(got, pkts);
    }

    #[test]
    fn ip_batch_rejects_truncation_and_empty() {
        assert!(pack_ip_batch(&[Vec::<u8>::new()]).is_err());
        let mut wire = pack_ip_batch(&[vec![9u8; 10]]).unwrap();
        wire.pop();
        assert!(unpack_ip_batch(&wire).any(|r| r.is_err()));
        assert!(unpack_ip_batch(&[0, 0]).any(|r| r.is_err()));
    }

    #[test]
    fn batch_kind_wire_tag() {
        assert_eq!(FrameKind::from_u8(0x0B).unwrap(), FrameKind::IpPacketBatch);
    }
}
