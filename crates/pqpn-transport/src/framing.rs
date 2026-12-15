//! Length-prefixed binary message framing over bidirectional HTTP/2 streams.

use bytes::{BufMut, Bytes, BytesMut};
use h2::{RecvStream, SendStream};

use crate::error::{Error, Result};

/// Maximum single message size on an HTTP/2 tunnel stream (128 KiB).
pub const MAX_H2_MESSAGE_LEN: usize = 131_072;

/// Buffered reader for 4-byte length-prefixed messages over an HTTP/2 [`RecvStream`].
pub struct H2FrameReader {
    stream: RecvStream,
    buf: BytesMut,
}

impl H2FrameReader {
    /// Wrap an HTTP/2 receive stream.
    #[must_use]
    pub fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            buf: BytesMut::with_capacity(8192),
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
    pub async fn read_message(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if self.buf.len() >= 4 {
                let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]])
                    as usize;
                if len > MAX_H2_MESSAGE_LEN {
                    return Err(Error::Protocol("h2 message exceeds max length"));
                }
                if self.buf.len() >= 4 + len {
                    let _ = self.buf.split_to(4);
                    let msg = self.buf.split_to(len);
                    return Ok(Some(msg.to_vec()));
                }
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
}

impl H2FrameWriter {
    /// Wrap an HTTP/2 send stream.
    #[must_use]
    pub fn new(stream: SendStream<Bytes>) -> Self {
        Self { stream }
    }

    /// Write a single length-prefixed message, respecting HTTP/2 flow control.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if `payload` exceeds [`MAX_H2_MESSAGE_LEN`]
    /// or [`Error::H2`] on send failure.
    pub async fn write_message(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_H2_MESSAGE_LEN {
            return Err(Error::Protocol("outgoing h2 message exceeds max length"));
        }
        let len = u32::try_from(payload.len())
            .map_err(|_| Error::Protocol("outgoing message too large"))?;
        let mut framed = BytesMut::with_capacity(4 + payload.len());
        framed.put_u32(len);
        framed.extend_from_slice(payload);
        let mut remaining = framed.freeze();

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
