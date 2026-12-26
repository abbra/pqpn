//! Length-prefixed binary message framing over bidirectional HTTP/2 streams.

use bytes::{BufMut, Bytes, BytesMut};
use h2::{RecvStream, SendStream};

use crate::buffers::BufferRing;
use crate::error::{Error, Result};
use crate::ws::{self, WsFrame};

/// Maximum single message size on an HTTP/2 tunnel stream (128 KiB).
pub const MAX_H2_MESSAGE_LEN: usize = 131_072;

#[derive(Clone, Copy)]
enum FrameMode {
    RawH2,
    WebSocket,
}

/// Buffered reader for 4-byte length-prefixed messages over an HTTP/2 [`RecvStream`].
pub struct H2FrameReader {
    stream: RecvStream,
    buf: BytesMut,
    ring: BufferRing,
    mode: FrameMode,
}

impl H2FrameReader {
    /// Wrap an HTTP/2 receive stream.
    #[must_use]
    pub fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            buf: BytesMut::with_capacity(128 * 1024),
            ring: BufferRing::default(),
            mode: FrameMode::RawH2,
        }
    }

    /// Wrap an RFC 8441 WebSocket-over-HTTP/2 receive stream.
    #[must_use]
    pub fn new_websocket(stream: RecvStream) -> Self {
        Self {
            stream,
            buf: BytesMut::with_capacity(128 * 1024),
            ring: BufferRing::default(),
            mode: FrameMode::WebSocket,
        }
    }

    /// Read the next length-prefixed message from the HTTP/2 stream.
    ///
    /// Returns `Ok(None)` on clean EOF.
    ///
    /// # Errors
    ///
    /// Returns [`Error::H2`] on HTTP/2 errors or [`Error::Protocol`] if a
    /// message exceeds [`MAX_H2_MESSAGE_LEN`] or is truncated at EOF.
    pub async fn read_message(&mut self) -> Result<Option<Bytes>> {
        Ok(self.read_message_mut().await?.map(BytesMut::freeze))
    }

    /// Read the next length-prefixed message as a mutable [`BytesMut`] buffer
    /// (suitable for in-place AEAD decryption without extra copies).
    ///
    /// Returns `Ok(None)` on clean EOF.
    ///
    /// # Errors
    ///
    /// Returns [`Error::H2`] on HTTP/2 errors or [`Error::Protocol`] if a
    /// message exceeds [`MAX_H2_MESSAGE_LEN`] or is truncated at EOF.
    pub async fn read_message_mut(&mut self) -> Result<Option<BytesMut>> {
        loop {
            match self.mode {
                FrameMode::RawH2 => {
                    if self.buf.len() >= 4 {
                        let len = u32::from_be_bytes([
                            self.buf[0],
                            self.buf[1],
                            self.buf[2],
                            self.buf[3],
                        ]) as usize;
                        if len > MAX_H2_MESSAGE_LEN {
                            return Err(Error::Protocol("h2 message exceeds max length"));
                        }
                        if self.buf.len() >= 4 + len {
                            let _ = self.buf.split_to(4);
                            let msg = self.buf.split_to(len);
                            return Ok(Some(msg));
                        }
                    }
                }
                FrameMode::WebSocket => {
                    while let Some(frame) =
                        ws::try_decode_client_frame(&mut self.buf, MAX_H2_MESSAGE_LEN)?
                    {
                        match frame {
                            WsFrame::Binary(payload) => return Ok(Some(payload)),
                            WsFrame::Close => return Ok(None),
                            WsFrame::Ping(_) | WsFrame::Pong => {}
                        }
                    }
                }
            }

            if self.buf.is_empty() && self.buf.capacity() < 65_536 {
                let old = std::mem::replace(&mut self.buf, self.ring.take(128 * 1024));
                self.ring.put(old);
            }

            match self.stream.data().await {
                Some(Ok(chunk)) => {
                    let _ = self.stream.flow_control().release_capacity(chunk.len());
                    self.buf.extend_from_slice(&chunk);
                }
                Some(Err(err)) => return Err(Error::H2(err)),
                None => {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(Error::Protocol("truncated message at h2 EOF"));
                }
            }
        }
    }
}

/// Writer for 4-byte length-prefixed messages over an HTTP/2 [`SendStream`].
pub struct H2FrameWriter {
    stream: SendStream<Bytes>,
    mode: FrameMode,
    /// Buffers that the HTTP/2 stream may still be sending.
    used: BufferRing,
}

impl H2FrameWriter {
    /// Wrap an HTTP/2 send stream.
    #[must_use]
    pub fn new(stream: SendStream<Bytes>) -> Self {
        Self {
            stream,
            mode: FrameMode::RawH2,
            used: BufferRing::default(),
        }
    }

    /// Wrap an RFC 8441 WebSocket-over-HTTP/2 send stream.
    #[must_use]
    pub fn new_websocket(stream: SendStream<Bytes>) -> Self {
        Self {
            stream,
            mode: FrameMode::WebSocket,
            used: BufferRing::default(),
        }
    }

    /// Write a single length-prefixed message, respecting HTTP/2 flow control.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if `payload` exceeds [`MAX_H2_MESSAGE_LEN`]
    /// or [`Error::H2`] on send failure.
    pub async fn write_message(&mut self, payload: &[u8]) -> Result<()> {
        self.write_messages(&[payload]).await
    }

    /// Write several length-prefixed messages coalesced into as few HTTP/2
    /// `DATA` frames as flow control allows.
    ///
    /// Batching amortises the per-frame cost (capacity negotiation, `h2`
    /// connection-task wakeups, TLS record framing) that dominates when the
    /// payloads are small L3 packets.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if any payload exceeds [`MAX_H2_MESSAGE_LEN`]
    /// or [`Error::H2`] on send failure.
    pub async fn write_messages<T: AsRef<[u8]>>(&mut self, payloads: &[T]) -> Result<()> {
        let header_bytes = match self.mode {
            FrameMode::RawH2 => 4,
            FrameMode::WebSocket => 10,
        };
        let total: usize = payloads
            .iter()
            .map(|p| header_bytes + p.as_ref().len())
            .sum();
        let mut framed = self.used.take(total);
        for payload in payloads {
            let payload = payload.as_ref();
            if payload.len() > MAX_H2_MESSAGE_LEN {
                return Err(Error::Protocol("outgoing h2 message exceeds max length"));
            }
            match self.mode {
                FrameMode::RawH2 => {
                    let len = u32::try_from(payload.len())
                        .map_err(|_| Error::Protocol("outgoing message too large"))?;
                    framed.put_u32(len);
                    framed.extend_from_slice(payload);
                }
                FrameMode::WebSocket => {
                    ws::encode_server_binary(payload, &mut framed)?;
                }
            }
        }
        let mut remaining = framed.split().freeze();
        self.used.put(framed);

        while !remaining.is_empty() {
            self.stream.reserve_capacity(remaining.len());
            let available = std::future::poll_fn(|cx| self.stream.poll_capacity(cx))
                .await
                .ok_or(Error::Closed)??;
            let chunk = remaining.split_to(available.min(remaining.len()));
            self.stream.send_data(chunk, false)?;
        }
        Ok(())
    }

    /// Whether this writer uses raw length-prefixed HTTP/2 framing (not WebSocket).
    #[must_use]
    pub(crate) fn is_raw_h2(&self) -> bool {
        matches!(self.mode, FrameMode::RawH2)
    }

    /// Write pre-framed messages (`[4-byte big-endian length][payload]`)
    /// directly onto the HTTP/2 stream without an intermediate copy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if any message exceeds [`MAX_H2_MESSAGE_LEN`]
    /// or [`Error::H2`] on send failure.
    pub(crate) async fn write_preframed(&mut self, chunks: &mut Vec<Bytes>) -> Result<()> {
        if !self.is_raw_h2() {
            let slices: Vec<&[u8]> = chunks.iter().map(|c| &c[4..]).collect();
            let res = self.write_messages(&slices).await;
            chunks.clear();
            return res;
        }
        for mut remaining in chunks.drain(..) {
            if remaining.len() < 4 || remaining.len() - 4 > MAX_H2_MESSAGE_LEN {
                return Err(Error::Protocol("outgoing h2 message exceeds max length"));
            }
            while !remaining.is_empty() {
                self.stream.reserve_capacity(remaining.len());
                let available = std::future::poll_fn(|cx| self.stream.poll_capacity(cx))
                    .await
                    .ok_or(Error::Closed)??;
                let chunk = remaining.split_to(available.min(remaining.len()));
                self.stream.send_data(chunk, false)?;
            }
        }
        Ok(())
    }

    /// Free the memory that is kept for the next messages.
    pub(crate) fn release_buffers(&mut self) {
        self.used.clear();
    }

    /// Gracefully finish the HTTP/2 send stream with `END_STREAM`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::H2`] if sending the empty final frame fails.
    pub fn finish(&mut self) -> Result<()> {
        self.stream.send_data(Bytes::new(), true)?;
        Ok(())
    }
}
