//! Typestate [`Session`] implementing the PQPN v1 handshake, data plane, and
//! in-band ML-KEM epoch rekeying.

use std::marker::PhantomData;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use pqpn_crypto::{
    CipherSuite, IV_PREFIX_LEN, IdentityKeyPair, IdentityPublicKey, KEY_LEN, KemKeyPair,
    KemPublicKey, PeerId, ReplayWindow, SecretBuf, TrafficKey, kdf,
};

use crate::error::{Error, Result};
use crate::frame::{
    ClientFinish, ClientHello, EncryptedFrame, FRAME_HEADER_LEN, FrameHeader, FrameKind,
    MAX_FRAME_PAYLOAD, PlainFrame, ServerHello, SessionId,
};
use crate::state::{
    ActiveKeys, AuthenticatedState, AwaitingFinish, Client, Closed, Established, HelloSent, Init,
    RekeyableState, Rekeying, Role, Server, SessionState, TrafficState,
};

/// FIPS 204 context string for server handshake signatures.
const CTX_SERVER_HELLO: &[u8] = b"pqpn/v1/server-hello";

/// FIPS 204 context string for client handshake signatures.
const CTX_CLIENT_FINISH: &[u8] = b"pqpn/v1/client-finish";

/// A peer allowlist checked by the server during handshake.
pub trait PeerAuthorizer {
    /// Return `true` if `peer_id` is authorized to establish a VPN session.
    fn is_authorized(&self, peer_id: PeerId) -> bool;

    /// Authorize a full [`ClientHello`] (including any optional X.509 client
    /// certificate chain). Defaults to [`Self::is_authorized`].
    fn authorize_hello(&self, hello: &ClientHello, peer_id: PeerId) -> bool {
        let _ = hello;
        self.is_authorized(peer_id)
    }
}

impl<F: Fn(PeerId) -> bool> PeerAuthorizer for F {
    fn is_authorized(&self, peer_id: PeerId) -> bool {
        self(peer_id)
    }
}

/// Typestate post-quantum VPN session parameterized by [`Role`] (`Client` or
/// `Server`) and [`SessionState`].
///
/// Every transition consumes `self` by value and returns the next typed state,
/// making protocol state-machine violations compile-time errors.
#[derive(Debug)]
pub struct Session<R: Role, S: SessionState> {
    role: PhantomData<R>,
    state: S,
}

impl<R: Role, S: SessionState> Session<R, S> {
    /// Human-readable name of the current protocol state.
    #[must_use]
    pub const fn state_name(&self) -> &'static str {
        S::NAME
    }

    /// Borrow the inner state value.
    #[must_use]
    pub const fn state(&self) -> &S {
        &self.state
    }
}

impl<R: Role, S: AuthenticatedState> Session<R, S> {
    /// The negotiated 128-bit [`SessionId`].
    #[must_use]
    pub fn session_id(&self) -> SessionId {
        self.state.session_id()
    }

    /// The authenticated remote [`PeerId`].
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.state.peer_id()
    }

    /// The negotiated [`CipherSuite`].
    #[must_use]
    pub fn suite(&self) -> CipherSuite {
        self.state.suite()
    }

    /// Current traffic key epoch.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.state.epoch()
    }
}

// ── Key schedule derivation ─────────────────────────────────────────────────

struct DerivedEpoch {
    send_key: TrafficKey,
    recv_key: TrafficKey,
    rekey_secret: SecretBuf,
}

fn derive_initial_keys<R: Role>(
    suite: CipherSuite,
    session_id: SessionId,
    ss_1: &[u8],
    ss_2: &[u8],
    transcript_hash: &[u8],
) -> Result<DerivedEpoch> {
    let hash = suite.hash();
    // 32 (c2s key) + 4 (c2s iv) + 32 (s2c key) + 4 (s2c iv) + 32 (rekey secret) = 104 bytes
    let mut okm = SecretBuf::with_len(104);
    kdf::Domain::PQPN_V1.hkdf(
        hash,
        &[ss_1, ss_2],
        "initial-traffic",
        &[&[suite.id()], session_id.as_bytes(), transcript_hash],
        okm.as_mut_slice(),
    )?;
    split_epoch_material::<R>(okm.as_ref())
}

fn derive_rekey_epoch<R: Role>(
    suite: CipherSuite,
    session_id: SessionId,
    next_epoch: u32,
    prev_rekey_secret: &[u8],
    fresh_ss: &[u8],
) -> Result<DerivedEpoch> {
    let hash = suite.hash();
    let mut okm = SecretBuf::with_len(104);
    kdf::Domain::PQPN_V1.hkdf(
        hash,
        &[prev_rekey_secret, fresh_ss],
        "epoch-rekey",
        &[
            &[suite.id()],
            session_id.as_bytes(),
            &next_epoch.to_be_bytes(),
        ],
        okm.as_mut_slice(),
    )?;
    split_epoch_material::<R>(okm.as_ref())
}

fn split_epoch_material<R: Role>(okm: &[u8]) -> Result<DerivedEpoch> {
    let c2s_key = SecretBuf::from_slice(&okm[0..KEY_LEN]);
    let c2s_iv: [u8; IV_PREFIX_LEN] = okm[KEY_LEN..KEY_LEN + IV_PREFIX_LEN]
        .try_into()
        .map_err(|_| Error::Malformed("c2s iv"))?;
    let s2c_key = SecretBuf::from_slice(&okm[36..36 + KEY_LEN]);
    let s2c_iv: [u8; IV_PREFIX_LEN] = okm[68..68 + IV_PREFIX_LEN]
        .try_into()
        .map_err(|_| Error::Malformed("s2c iv"))?;
    let rekey_secret = SecretBuf::from_slice(&okm[72..104]);

    let c2s = TrafficKey::try_new(c2s_key, c2s_iv)?;
    let s2c = TrafficKey::try_new(s2c_key, s2c_iv)?;

    let (send_key, recv_key) = if R::IS_CLIENT { (c2s, s2c) } else { (s2c, c2s) };
    Ok(DerivedEpoch {
        send_key,
        recv_key,
        rekey_secret,
    })
}

fn transcript_h1(
    suite: CipherSuite,
    client_hello_bytes: &[u8],
    session_id: SessionId,
    server_nonce: &[u8; 32],
    server_identity_pk: &[u8],
    server_kem_pk: &[u8],
    kem_ct_1: &[u8],
) -> Result<Vec<u8>> {
    Ok(kdf::digest(
        suite.hash(),
        &[
            kdf::Domain::PQPN_V1.label().as_bytes(),
            b"h1",
            client_hello_bytes,
            session_id.as_bytes(),
            server_nonce,
            server_identity_pk,
            server_kem_pk,
            kem_ct_1,
        ],
    )?)
}

fn transcript_h2(suite: CipherSuite, h1: &[u8], kem_ct_2: &[u8]) -> Result<Vec<u8>> {
    Ok(kdf::digest(
        suite.hash(),
        &[kdf::Domain::PQPN_V1.label().as_bytes(), b"h2", h1, kem_ct_2],
    )?)
}

// ── Client handshake transitions ────────────────────────────────────────────

impl Session<Client, Init> {
    /// Create a new client session in the [`Init`] state.
    #[must_use]
    pub const fn new_client() -> Self {
        Self {
            role: PhantomData,
            state: Init,
        }
    }

    /// Begin a post-quantum handshake, transitioning `Init -> HelloSent`.
    ///
    /// Generates a fresh ephemeral ML-KEM key pair and 32-byte nonce, returning
    /// the typed `Session<Client, HelloSent>` and the [`ClientHello`] message
    /// to transmit to the gateway.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SuiteMismatch`] if `identity` does not match `suite`,
    /// or [`Error::Crypto`] on OpenSSL failure.
    pub fn start_handshake(
        self,
        suite: CipherSuite,
        identity: &IdentityKeyPair,
        pinned_server: PeerId,
    ) -> Result<(Session<Client, HelloSent>, ClientHello)> {
        self.start_handshake_with_cert(suite, identity, pinned_server, Vec::new())
    }

    /// Begin a post-quantum handshake presenting an optional DER X.509 client
    /// certificate chain (leaf first) binding `identity` to a realm CA.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SuiteMismatch`] if `identity` does not match `suite`,
    /// or [`Error::Crypto`] on OpenSSL failure.
    pub fn start_handshake_with_cert(
        self,
        suite: CipherSuite,
        identity: &IdentityKeyPair,
        pinned_server: PeerId,
        client_cert_chain: Vec<Vec<u8>>,
    ) -> Result<(Session<Client, HelloSent>, ClientHello)> {
        if identity.public().alg() != suite.sig() {
            return Err(Error::SuiteMismatch);
        }
        let ephemeral_kem = KemKeyPair::generate(suite.kem())?;
        let mut client_nonce = [0u8; 32];
        kdf::fill_random(&mut client_nonce)?;

        let hello = ClientHello {
            suite,
            client_nonce,
            client_identity_pk: identity.public().as_bytes().to_vec(),
            client_ephemeral_kem_pk: ephemeral_kem.public().as_bytes().to_vec(),
            client_cert_chain,
        };
        let client_hello_bytes = hello.to_bytes()?;
        Ok((
            Session {
                role: PhantomData,
                state: HelloSent {
                    suite,
                    pinned_server,
                    ephemeral_kem,
                    client_hello_bytes,
                },
            },
            hello,
        ))
    }
}

impl Session<Client, HelloSent> {
    /// Process [`ServerHello`], verify the pinned server's ML-DSA signature,
    /// perform the second ML-KEM encapsulation, and transition
    /// `HelloSent -> Established`.
    ///
    /// Returns the active `Session<Client, Established>` and the
    /// [`ClientFinish`] message to send to the server.
    ///
    /// # Errors
    ///
    /// Returns [`Error::WrongGateway`] if the server's `PeerId` does not
    /// match the pinned identity, [`Error::Crypto`] if ML-DSA verification or
    /// ML-KEM fails, or [`Error::SuiteMismatch`].
    pub fn handle_server_hello(
        self,
        identity: &IdentityKeyPair,
        server_hello: &ServerHello,
    ) -> Result<(Session<Client, Established>, ClientFinish)> {
        let st = self.state;
        if server_hello.suite != st.suite {
            return Err(Error::SuiteMismatch);
        }
        let server_id_pk =
            IdentityPublicKey::from_bytes(st.suite.sig(), &server_hello.server_identity_pk)?;
        if server_id_pk.peer_id() != st.pinned_server {
            return Err(Error::WrongGateway(server_id_pk.peer_id()));
        }

        let h1 = transcript_h1(
            st.suite,
            &st.client_hello_bytes,
            server_hello.session_id,
            &server_hello.server_nonce,
            &server_hello.server_identity_pk,
            &server_hello.server_kem_pk,
            &server_hello.kem_ciphertext,
        )?;
        server_id_pk.verify_with_context(&h1, CTX_SERVER_HELLO, &server_hello.server_signature)?;

        let ss_1 = st.ephemeral_kem.decapsulate(&server_hello.kem_ciphertext)?;
        let server_kem_pk = KemPublicKey::from_bytes(st.suite.kem(), &server_hello.server_kem_pk)?;
        let (kem_ct_2, ss_2) = server_kem_pk.encapsulate()?;

        let h2 = transcript_h2(st.suite, &h1, &kem_ct_2)?;
        let client_signature = identity.sign_with_context(&h2, CTX_CLIENT_FINISH)?;

        let derived = derive_initial_keys::<Client>(
            st.suite,
            server_hello.session_id,
            ss_1.as_ref(),
            ss_2.as_ref(),
            &h2,
        )?;

        let finish = ClientFinish {
            session_id: server_hello.session_id,
            kem_ciphertext: kem_ct_2,
            client_signature,
        };
        let established = Session {
            role: PhantomData,
            state: Established {
                keys: ActiveKeys {
                    session_id: server_hello.session_id,
                    peer_id: server_id_pk.peer_id(),
                    peer_public_key: server_id_pk,
                    suite: st.suite,
                    epoch: 0,
                    handshake_hash: h2,
                    send_key: derived.send_key,
                    recv_key: derived.recv_key,
                    send_counter: AtomicU64::new(0),
                    recv_window: Mutex::new(ReplayWindow::new()),
                    rekey_secret: derived.rekey_secret,
                    prev_recv: None,
                },
            },
        };
        Ok((established, finish))
    }
}

// ── Server handshake transitions ────────────────────────────────────────────

impl Session<Server, Init> {
    /// Create a new server session in the [`Init`] state.
    #[must_use]
    pub const fn new_server() -> Self {
        Self {
            role: PhantomData,
            state: Init,
        }
    }

    /// Validate [`ClientHello`] against `authorizer`, encapsulate `ss_1` to
    /// the client's ephemeral ML-KEM key, sign the transcript with the
    /// server's ML-DSA key, and transition `Init -> AwaitingFinish`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnauthorizedPeer`] if the client's `PeerId` is not
    /// authorized, [`Error::SuiteMismatch`] if server keys do not match the
    /// proposed suite, or [`Error::Crypto`].
    pub fn accept_client_hello<A: PeerAuthorizer>(
        self,
        server_identity: &IdentityKeyPair,
        server_kem: &KemKeyPair,
        authorizer: &A,
        client_hello: &ClientHello,
    ) -> Result<(Session<Server, AwaitingFinish>, ServerHello)> {
        let suite = client_hello.suite;
        if server_identity.public().alg() != suite.sig() || server_kem.public().alg() != suite.kem()
        {
            return Err(Error::SuiteMismatch);
        }

        let client_id_pk =
            IdentityPublicKey::from_bytes(suite.sig(), &client_hello.client_identity_pk)?;
        if !authorizer.authorize_hello(client_hello, client_id_pk.peer_id()) {
            return Err(Error::UnauthorizedPeer(client_id_pk.peer_id()));
        }

        let client_kem_pk =
            KemPublicKey::from_bytes(suite.kem(), &client_hello.client_ephemeral_kem_pk)?;
        let (kem_ct_1, ss_1) = client_kem_pk.encapsulate()?;

        let session_id = SessionId::generate()?;
        let mut server_nonce = [0u8; 32];
        kdf::fill_random(&mut server_nonce)?;

        let client_hello_bytes = client_hello.to_bytes()?;
        let server_identity_pk = server_identity.public().as_bytes().to_vec();
        let server_kem_pk = server_kem.public().as_bytes().to_vec();

        let h1 = transcript_h1(
            suite,
            &client_hello_bytes,
            session_id,
            &server_nonce,
            &server_identity_pk,
            &server_kem_pk,
            &kem_ct_1,
        )?;
        let server_signature = server_identity.sign_with_context(&h1, CTX_SERVER_HELLO)?;

        let server_hello = ServerHello {
            suite,
            session_id,
            server_nonce,
            server_identity_pk,
            server_kem_pk,
            kem_ciphertext: kem_ct_1,
            server_signature,
        };

        Ok((
            Session {
                role: PhantomData,
                state: AwaitingFinish {
                    suite,
                    session_id,
                    client_identity: client_id_pk,
                    ss_1,
                    transcript_h1: h1,
                },
            },
            server_hello,
        ))
    }
}

impl Session<Server, AwaitingFinish> {
    /// The provisionally assigned [`SessionId`] awaiting client confirmation.
    #[must_use]
    pub const fn pending_session_id(&self) -> SessionId {
        self.state.session_id
    }

    /// Verify [`ClientFinish`], decapsulate `ss_2`, and transition
    /// `AwaitingFinish -> Established`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SessionMismatch`] if `finish.session_id` does not
    /// match, or [`Error::Crypto`] if ML-DSA verification or ML-KEM fails.
    pub fn handle_client_finish(
        self,
        server_kem: &KemKeyPair,
        finish: &ClientFinish,
    ) -> Result<Session<Server, Established>> {
        let st = self.state;
        if finish.session_id != st.session_id {
            return Err(Error::SessionMismatch);
        }

        let h2 = transcript_h2(st.suite, &st.transcript_h1, &finish.kem_ciphertext)?;
        st.client_identity
            .verify_with_context(&h2, CTX_CLIENT_FINISH, &finish.client_signature)?;

        let ss_2 = server_kem.decapsulate(&finish.kem_ciphertext)?;
        let derived = derive_initial_keys::<Server>(
            st.suite,
            st.session_id,
            st.ss_1.as_ref(),
            ss_2.as_ref(),
            &h2,
        )?;

        Ok(Session {
            role: PhantomData,
            state: Established {
                keys: ActiveKeys {
                    session_id: st.session_id,
                    peer_id: st.client_identity.peer_id(),
                    peer_public_key: st.client_identity,
                    suite: st.suite,
                    epoch: 0,
                    handshake_hash: h2,
                    send_key: derived.send_key,
                    recv_key: derived.recv_key,
                    send_counter: AtomicU64::new(0),
                    recv_window: Mutex::new(ReplayWindow::new()),
                    rekey_secret: derived.rekey_secret,
                    prev_recv: None,
                },
            },
        })
    }
}

// ── Authenticated data plane (any S: TrafficState) ──────────────────────────

impl<R: Role, S: TrafficState> Session<R, S> {
    /// Final handshake transcript hash (`h2`) bound to both peers' identities
    /// and ephemeral ML-KEM exchanges, suitable for channel-bound attestations.
    #[must_use]
    pub fn handshake_hash(&self) -> &[u8] {
        &self.state.keys().handshake_hash
    }

    /// The authenticated remote peer's ML-DSA [`IdentityPublicKey`].
    #[must_use]
    pub fn peer_public_key(&self) -> &IdentityPublicKey {
        &self.state.keys().peer_public_key
    }

    /// Encrypt and authenticate a [`PlainFrame`] under the current epoch's
    /// send key, advancing the monotonic packet counter.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FrameTooLarge`] if payload exceeds
    /// [`MAX_FRAME_PAYLOAD`], or [`Error::Crypto`] if the counter overflows or
    /// OpenSSL fails.
    pub fn seal_frame(&self, frame: &PlainFrame) -> Result<EncryptedFrame> {
        if frame.payload.len() > MAX_FRAME_PAYLOAD {
            return Err(Error::FrameTooLarge(frame.payload.len()));
        }
        let keys = self.state.keys();
        let counter = next_send_counter(&keys.send_counter)?;

        let expected_ct_len = u32::try_from(frame.payload.len() + pqpn_crypto::TAG_LEN)
            .map_err(|_| Error::FrameTooLarge(frame.payload.len()))?;
        let aad = EncryptedFrame::header_bytes(
            frame.kind,
            keys.epoch,
            frame.stream_id,
            counter,
            keys.session_id,
            expected_ct_len,
        );
        let ciphertext = keys.send_key.seal(counter, &aad, &frame.payload)?;

        Ok(EncryptedFrame {
            kind: frame.kind,
            epoch: keys.epoch,
            stream_id: frame.stream_id,
            counter,
            session_id: keys.session_id,
            ciphertext,
        })
    }

    /// Seal `frame` directly into canonical wire bytes (header `||`
    /// ciphertext), avoiding the intermediate [`EncryptedFrame`] copy.
    /// Equivalent to `seal_frame(frame)?.to_bytes()`.
    ///
    /// # Errors
    ///
    /// Same as [`seal_frame`](Self::seal_frame).
    pub fn seal_frame_wire(&self, frame: &PlainFrame) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.seal_frame_wire_into(frame, &mut out)?;
        Ok(out)
    }

    /// Like [`seal_frame_wire`](Self::seal_frame_wire), but replaces the contents of
    /// `out`, whose memory is reused.
    ///
    /// # Errors
    ///
    /// Same as [`seal_frame`](Self::seal_frame).
    pub fn seal_frame_wire_into(&self, frame: &PlainFrame, out: &mut Vec<u8>) -> Result<()> {
        self.seal_raw_wire_into(frame.kind, frame.stream_id, &frame.payload, out)
    }

    /// Seal `kind`, `stream_id`, and `payload` directly into canonical wire
    /// bytes in `out`, reusing its capacity.
    ///
    /// # Errors
    ///
    /// Same as [`seal_frame`](Self::seal_frame).
    pub fn seal_raw_wire_into(
        &self,
        kind: FrameKind,
        stream_id: u32,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(Error::FrameTooLarge(payload.len()));
        }
        let keys = self.state.keys();
        let counter = next_send_counter(&keys.send_counter)?;
        let ct_len = u32::try_from(payload.len() + pqpn_crypto::TAG_LEN)
            .map_err(|_| Error::FrameTooLarge(payload.len()))?;
        let hdr = EncryptedFrame::header_bytes(
            kind,
            keys.epoch,
            stream_id,
            counter,
            keys.session_id,
            ct_len,
        );
        out.clear();
        out.reserve(hdr.len() + ct_len as usize);
        out.extend_from_slice(&hdr);
        keys.send_key.seal_into(counter, &hdr, payload, out)?;
        Ok(())
    }

    /// Seal `buf` in place: `buf` must have length
    /// `FRAME_HEADER_LEN + pt_len + TAG_LEN`, with the plaintext already
    /// placed in `buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt_len]`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FrameTooLarge`] if the plaintext exceeds
    /// [`MAX_FRAME_PAYLOAD`], or [`Error::Malformed`] / [`Error::Crypto`] if
    /// `buf` is too small or sealing fails.
    pub fn seal_wire_in_place(
        &self,
        kind: FrameKind,
        stream_id: u32,
        buf: &mut [u8],
    ) -> Result<()> {
        let overhead = FRAME_HEADER_LEN + pqpn_crypto::TAG_LEN;
        if buf.len() < overhead {
            return Err(Error::Malformed("in-place wire buffer too small"));
        }
        let pt_len = buf.len() - overhead;
        if pt_len > MAX_FRAME_PAYLOAD {
            return Err(Error::FrameTooLarge(pt_len));
        }
        let keys = self.state.keys();
        let counter = next_send_counter(&keys.send_counter)?;
        let ct_len = u32::try_from(pt_len + pqpn_crypto::TAG_LEN)
            .map_err(|_| Error::FrameTooLarge(pt_len))?;
        let hdr = EncryptedFrame::header_bytes(
            kind,
            keys.epoch,
            stream_id,
            counter,
            keys.session_id,
            ct_len,
        );
        buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
        keys.send_key
            .seal_in_place(counter, &hdr, &mut buf[FRAME_HEADER_LEN..])?;
        Ok(())
    }

    /// Authenticate, anti-replay check, and decrypt an [`EncryptedFrame`].
    ///
    /// Supports both the current epoch and the immediately preceding epoch
    /// (for in-flight frames during key rotation).
    ///
    /// # Errors
    ///
    /// Returns [`Error::SessionMismatch`], [`Error::UnknownEpoch`], or
    /// [`Error::Crypto`] (including replay or AEAD authentication failure).
    pub fn open_frame(&self, frame: &EncryptedFrame) -> Result<PlainFrame> {
        let hdr = FrameHeader {
            kind: frame.kind,
            epoch: frame.epoch,
            stream_id: frame.stream_id,
            counter: frame.counter,
            session_id: frame.session_id,
        };
        self.open_parts(&hdr, &frame.ciphertext)
    }

    /// Parse and open a wire frame in one step without copying the ciphertext.
    /// Equivalent to `open_frame(&EncryptedFrame::from_bytes(wire)?)`.
    ///
    /// # Errors
    ///
    /// Parse errors from [`FrameHeader::parse`] plus those of
    /// [`open_frame`](Self::open_frame).
    pub fn open_wire(&self, wire: &[u8]) -> Result<PlainFrame> {
        let (hdr, ciphertext) = FrameHeader::parse(wire)?;
        self.open_parts(&hdr, ciphertext)
    }

    /// Parse and decrypt a wire frame in place without allocating an
    /// intermediate plaintext `Vec<u8>`.
    ///
    /// On success, the plaintext occupies
    /// `&wire[FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt_len]`.
    ///
    /// # Errors
    ///
    /// Parse errors from [`FrameHeader::parse`] plus those of
    /// [`open_frame`](Self::open_frame).
    pub fn open_wire_in_place(&self, wire: &mut [u8]) -> Result<(FrameHeader, usize)> {
        let (hdr, ct) = FrameHeader::parse(wire)?;
        let ct_len = ct.len();
        let sealed = &mut wire[crate::frame::FRAME_HEADER_LEN..];
        let pt_len = self.open_with_epoch(&hdr, ct_len, |key, aad| {
            key.open_in_place(hdr.counter, aad, sealed)
        })?;
        Ok((hdr, pt_len))
    }

    fn open_parts(&self, frame: &FrameHeader, ciphertext: &[u8]) -> Result<PlainFrame> {
        let payload = self.open_with_epoch(frame, ciphertext.len(), |key, aad| {
            key.open(frame.counter, aad, ciphertext)
        })?;
        Ok(PlainFrame {
            kind: frame.kind,
            stream_id: frame.stream_id,
            payload,
        })
    }

    fn open_with_epoch<T, F>(&self, hdr: &FrameHeader, ct_len: usize, decrypt: F) -> Result<T>
    where
        F: FnOnce(&TrafficKey, &[u8]) -> pqpn_crypto::Result<T>,
    {
        let keys = self.state.keys();
        if hdr.session_id != keys.session_id {
            return Err(Error::SessionMismatch);
        }
        let ct_len_u32 = u32::try_from(ct_len).map_err(|_| Error::FrameTooLarge(ct_len))?;
        let aad = EncryptedFrame::header_bytes(
            hdr.kind,
            hdr.epoch,
            hdr.stream_id,
            hdr.counter,
            hdr.session_id,
            ct_len_u32,
        );
        let (recv_key, recv_window) = if hdr.epoch == keys.epoch {
            (&keys.recv_key, &keys.recv_window)
        } else if let Some((prev_epoch, prev_key, prev_window)) = &keys.prev_recv
            && *prev_epoch == hdr.epoch
        {
            (prev_key, prev_window)
        } else {
            return Err(Error::UnknownEpoch(hdr.epoch));
        };
        check_window(recv_window, hdr.counter)?;
        let out = decrypt(recv_key, &aad)?;
        accept_window(recv_window, hdr.counter)?;
        Ok(out)
    }

    /// Gracefully close the session, consuming `self` and wiping all key
    /// material.
    #[must_use]
    pub fn close(self) -> Session<R, Closed> {
        let keys = self.state.keys();
        let closed = Closed {
            session_id: keys.session_id,
            peer_id: keys.peer_id,
            final_epoch: keys.epoch,
        };
        Session {
            role: PhantomData,
            state: closed,
        }
    }
}

// ── In-band ML-KEM epoch rekeying (typestate enforced!) ─────────────────────

impl<R: Role, S: RekeyableState> Session<R, S>
where
    S: Into<Established>,
{
    /// Initiate a post-quantum epoch rekey (`Established -> Rekeying`).
    ///
    /// Generates a fresh ephemeral ML-KEM key pair and returns an encrypted
    /// [`FrameKind::RekeyInit`] frame to transmit over the tunnel.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`] or [`Error::FrameTooLarge`].
    pub fn initiate_rekey(self) -> Result<(Session<R, Rekeying>, EncryptedFrame)> {
        let suite = self.suite();
        let pending_kem = KemKeyPair::generate(suite.kem())?;
        let rekey_frame = self.seal_frame(&PlainFrame {
            kind: FrameKind::RekeyInit,
            stream_id: 0,
            payload: pending_kem.public().as_bytes().to_vec(),
        })?;
        let est: Established = self.state.into();
        Ok((
            Session {
                role: PhantomData,
                state: Rekeying {
                    keys: est.keys,
                    pending_kem,
                },
            },
            rekey_frame,
        ))
    }
}

impl<R: Role> Session<R, Established> {
    /// Respond to a peer's decrypted [`FrameKind::RekeyInit`] payload,
    /// rotating traffic keys into `epoch + 1` and returning the encrypted
    /// [`FrameKind::RekeyAck`] frame (sealed under the *old* epoch so the peer
    /// can open it before switching).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if the payload is not a valid ML-KEM
    /// public key, or [`Error::Crypto`].
    pub fn respond_rekey(&mut self, rekey_init_payload: &[u8]) -> Result<EncryptedFrame> {
        let suite = self.state.keys.suite;
        let peer_ephemeral_kem = KemPublicKey::from_bytes(suite.kem(), rekey_init_payload)?;
        let (ct, fresh_ss) = peer_ephemeral_kem.encapsulate()?;

        // Send RekeyAck under the *current* epoch so the peer can decrypt it.
        let ack_frame = self.seal_frame(&PlainFrame {
            kind: FrameKind::RekeyAck,
            stream_id: 0,
            payload: ct,
        })?;

        rotate_keys::<R>(&mut self.state.keys, fresh_ss.as_ref())?;
        Ok(ack_frame)
    }
}

impl<R: Role> Session<R, Rekeying> {
    /// Complete an in-flight rekey upon receiving the peer's decrypted
    /// [`FrameKind::RekeyAck`] payload, transitioning `Rekeying -> Established`
    /// at `epoch + 1`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`] if decapsulation or HKDF fails.
    pub fn complete_rekey(mut self, rekey_ack_payload: &[u8]) -> Result<Session<R, Established>> {
        let fresh_ss = self.state.pending_kem.decapsulate(rekey_ack_payload)?;
        rotate_keys::<R>(&mut self.state.keys, fresh_ss.as_ref())?;
        Ok(Session {
            role: PhantomData,
            state: Established {
                keys: self.state.keys,
            },
        })
    }
}

fn rotate_keys<R: Role>(keys: &mut ActiveKeys, fresh_ss: &[u8]) -> Result<()> {
    let next_epoch = keys
        .epoch
        .checked_add(1)
        .ok_or(pqpn_crypto::Error::CounterExhausted)?;
    let derived = derive_rekey_epoch::<R>(
        keys.suite,
        keys.session_id,
        next_epoch,
        keys.rekey_secret.as_ref(),
        fresh_ss,
    )?;

    let old_epoch = keys.epoch;
    let old_recv = std::mem::replace(&mut keys.recv_key, derived.recv_key);
    let old_window = std::mem::replace(&mut keys.recv_window, Mutex::new(ReplayWindow::new()));

    keys.prev_recv = Some((old_epoch, old_recv, old_window));
    keys.epoch = next_epoch;
    keys.send_key = derived.send_key;
    keys.send_counter = AtomicU64::new(0);
    keys.rekey_secret = derived.rekey_secret;
    Ok(())
}

fn next_send_counter(counter: &AtomicU64) -> Result<u64> {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let next = cur
            .checked_add(1)
            .ok_or(pqpn_crypto::Error::CounterExhausted)?;
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Ok(cur),
            Err(observed) => cur = observed,
        }
    }
}

fn check_window(window: &Mutex<ReplayWindow>, counter: u64) -> Result<()> {
    let guard = window
        .lock()
        .map_err(|_| Error::Crypto(pqpn_crypto::Error::DecryptionFailed))?;
    Ok(guard.check(counter)?)
}

fn accept_window(window: &Mutex<ReplayWindow>, counter: u64) -> Result<()> {
    let mut guard = window
        .lock()
        .map_err(|_| Error::Crypto(pqpn_crypto::Error::DecryptionFailed))?;
    Ok(guard.accept(counter)?)
}

// Compile-time Send + Sync guarantees for async multi-threaded runtimes.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Session<Client, Init>>();
    assert_send_sync::<Session<Client, HelloSent>>();
    assert_send_sync::<Session<Client, Established>>();
    assert_send_sync::<Session<Client, Rekeying>>();
    assert_send_sync::<Session<Client, Closed>>();
    assert_send_sync::<Session<Server, Init>>();
    assert_send_sync::<Session<Server, AwaitingFinish>>();
    assert_send_sync::<Session<Server, Established>>();
    assert_send_sync::<Session<Server, Rekeying>>();
    assert_send_sync::<Session<Server, Closed>>();
};

#[cfg(test)]
mod in_place_tests {
    use pqpn_crypto::TrafficKey;

    use super::*;

    #[test]
    fn seal_wire_in_place_matches_open_wire_in_place() {
        let raw = [0x22; pqpn_crypto::KEY_LEN];
        let send_key =
            TrafficKey::try_new(pqpn_crypto::SecretBuf::from_slice(&raw), [1, 2, 3, 4]).unwrap();
        let recv_key =
            TrafficKey::try_new(pqpn_crypto::SecretBuf::from_slice(&raw), [1, 2, 3, 4]).unwrap();
        let session_id = SessionId::from_bytes([9; 16]);
        let dummy_pk = IdentityKeyPair::generate(pqpn_crypto::CipherSuite::default().sig())
            .unwrap()
            .public()
            .clone();
        let peer_id = dummy_pk.peer_id();
        let keys_s = ActiveKeys {
            suite: pqpn_crypto::CipherSuite::default(),
            session_id,
            peer_id,
            peer_public_key: dummy_pk.clone(),
            epoch: 0,
            handshake_hash: Vec::new(),
            send_key,
            send_counter: AtomicU64::new(0),
            recv_key: TrafficKey::try_new(
                pqpn_crypto::SecretBuf::from_slice(&[0x33; pqpn_crypto::KEY_LEN]),
                [5, 6, 7, 8],
            )
            .unwrap(),
            recv_window: Mutex::new(ReplayWindow::new()),
            prev_recv: None,
            rekey_secret: pqpn_crypto::SecretBuf::from_slice(&[0; 32]),
        };
        let keys_c = ActiveKeys {
            suite: pqpn_crypto::CipherSuite::default(),
            session_id,
            peer_id,
            peer_public_key: dummy_pk,
            epoch: 0,
            handshake_hash: Vec::new(),
            send_key: TrafficKey::try_new(
                pqpn_crypto::SecretBuf::from_slice(&[0x33; pqpn_crypto::KEY_LEN]),
                [5, 6, 7, 8],
            )
            .unwrap(),
            send_counter: AtomicU64::new(0),
            recv_key,
            recv_window: Mutex::new(ReplayWindow::new()),
            prev_recv: None,
            rekey_secret: pqpn_crypto::SecretBuf::from_slice(&[0; 32]),
        };
        let server = Session::<crate::Server, Established> {
            role: std::marker::PhantomData,
            state: Established { keys: keys_s },
        };
        let client = Session::<crate::Client, Established> {
            role: std::marker::PhantomData,
            state: Established { keys: keys_c },
        };
        let pt = b"hello in-place seal";
        let mut buf = vec![0u8; FRAME_HEADER_LEN + pt.len() + pqpn_crypto::TAG_LEN];
        buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt.len()].copy_from_slice(pt);
        server
            .seal_wire_in_place(FrameKind::IpPacket, 0, &mut buf)
            .unwrap();
        let (hdr, pt_len) = client.open_wire_in_place(&mut buf).unwrap();
        assert_eq!(hdr.kind, FrameKind::IpPacket);
        assert_eq!(&buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + pt_len], pt);
    }
}
