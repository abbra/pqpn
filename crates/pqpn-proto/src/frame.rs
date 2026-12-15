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
}

impl ClientHello {
    /// Encode to canonical wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FrameTooLarge`] if a field exceeds `u32::MAX`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(4096);
        w.u8(PROTOCOL_VERSION)
            .u8(self.suite.id())
            .fixed(&self.client_nonce)
            .bytes_u32(&self.client_identity_pk)?
            .bytes_u32(&self.client_ephemeral_kem_pk)?;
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
        r.finish()?;
        Ok(Self {
            suite,
            client_nonce,
            client_identity_pk,
            client_ephemeral_kem_pk,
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
            _ => Err(Error::Malformed("frame kind")),
        }
    }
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
