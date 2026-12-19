//! Minimal RFC 6455 binary-frame codec for RFC 8441 WebSocket-over-HTTP/2
//! (`/pqpn/v1/ws`).

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::{Error, Result};

/// HTTP/2 Extended CONNECT path for WebSocket-framed `pqpn/v1` tunnels.
pub const WS_TUNNEL_PATH: &str = "/pqpn/v1/ws";

const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

/// Decoded WebSocket frame from a browser client.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WsFrame {
    /// Complete binary message payload (unmasked).
    Binary(BytesMut),
    /// Control ping payload.
    Ping(Bytes),
    /// Control pong.
    Pong,
    /// Control close.
    Close,
}

/// Try to decode one masked RFC 6455 client frame from `buf`.
///
/// Returns `Ok(None)` when more bytes are needed. Rejects fragmented frames,
/// unmasked client frames, unsupported opcodes, and payloads exceeding
/// `max_len`.
pub(crate) fn try_decode_client_frame(
    buf: &mut BytesMut,
    max_len: usize,
) -> Result<Option<WsFrame>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = buf[0] & 0x80 != 0;
    let rsv = buf[0] & 0x70;
    let opcode = buf[0] & 0x0f;
    let masked = buf[1] & 0x80 != 0;
    let len7 = buf[1] & 0x7f;

    if !fin || rsv != 0 {
        return Err(Error::Protocol(
            "unsupported fragmented or RSV WebSocket frame",
        ));
    }
    if !masked {
        return Err(Error::Protocol("unmasked client WebSocket frame"));
    }

    let (header_len, payload_len) = match len7 {
        0..=125 => (2usize, usize::from(len7)),
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            let n = u16::from_be_bytes([buf[2], buf[3]]);
            (4usize, usize::from(n))
        }
        _ => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let raw = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            let n = usize::try_from(raw)
                .map_err(|_| Error::Protocol("WebSocket frame length overflow"))?;
            (10usize, n)
        }
    };

    if payload_len > max_len {
        return Err(Error::Protocol("WebSocket frame exceeds max length"));
    }
    let total_len = header_len + 4 + payload_len;
    if buf.len() < total_len {
        return Ok(None);
    }

    let _ = buf.split_to(header_len);
    let mask_bytes = buf.split_to(4);
    let mask = [mask_bytes[0], mask_bytes[1], mask_bytes[2], mask_bytes[3]];
    let mut payload = buf.split_to(payload_len);
    apply_ws_mask(&mut payload, mask);

    match opcode {
        OPCODE_BINARY => Ok(Some(WsFrame::Binary(payload))),
        OPCODE_PING => Ok(Some(WsFrame::Ping(payload.freeze()))),
        OPCODE_PONG => Ok(Some(WsFrame::Pong)),
        OPCODE_CLOSE => Ok(Some(WsFrame::Close)),
        _ => Err(Error::Protocol("unsupported WebSocket opcode")),
    }
}

/// XOR `payload` in place with the 4-byte WebSocket mask, tiled to 32-byte
/// blocks so LLVM lowers the bulk loop directly to wide SIMD (`vpxor`/`eor`).
fn apply_ws_mask(payload: &mut [u8], mask: [u8; 4]) {
    let [m0, m1, m2, m3] = mask;
    let mask32 = [
        m0, m1, m2, m3, m0, m1, m2, m3, m0, m1, m2, m3, m0, m1, m2, m3, m0, m1, m2, m3, m0, m1, m2,
        m3, m0, m1, m2, m3, m0, m1, m2, m3,
    ];
    let (chunks, tail) = payload.as_chunks_mut::<32>();
    for chunk in chunks {
        for (dst, &m) in chunk.iter_mut().zip(&mask32) {
            *dst ^= m;
        }
    }
    for (idx, dst) in tail.iter_mut().enumerate() {
        *dst ^= mask[idx & 3];
    }
}

/// Encode an unmasked server RFC 6455 binary frame into `dst`.
pub(crate) fn encode_server_binary(payload: &[u8], dst: &mut BytesMut) -> Result<()> {
    let len = payload.len();
    dst.put_u8(0x80 | OPCODE_BINARY);
    if len <= 125 {
        let len_u8 = u8::try_from(len).map_err(|_| Error::Protocol("WebSocket length overflow"))?;
        dst.put_u8(len_u8);
    } else if let Ok(len_u16) = u16::try_from(len) {
        dst.put_u8(126);
        dst.put_u16(len_u16);
    } else {
        let len_u64 =
            u64::try_from(len).map_err(|_| Error::Protocol("WebSocket length overflow"))?;
        dst.put_u8(127);
        dst.put_u64(len_u64);
    }
    dst.extend_from_slice(payload);
    Ok(())
}

/// Test/client helper: encode a masked client WebSocket frame.
#[cfg(test)]
pub(crate) fn encode_client_masked(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | opcode);
    if payload.len() <= 125 {
        out.push(0x80 | u8::try_from(payload.len()).unwrap());
    } else if let Ok(len16) = u16::try_from(payload.len()) {
        out.push(0x80 | 0x7e);
        out.extend_from_slice(&len16.to_be_bytes());
    } else {
        out.push(0x80 | 0x7f);
        out.extend_from_slice(&u64::try_from(payload.len()).unwrap().to_be_bytes());
    }
    out.extend_from_slice(&mask);
    let start = out.len();
    out.extend_from_slice(payload);
    apply_ws_mask(&mut out[start..], mask);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_masked_client_frames_across_length_encodings() {
        let mask = [0x12, 0x34, 0x56, 0x78];
        for size in [0usize, 5, 126, 70_000] {
            let payload = vec![0xab; size];
            let wire = encode_client_masked(OPCODE_BINARY, &payload, mask);
            let mut buf = BytesMut::from(&wire[..wire.len() / 2]);
            assert_eq!(try_decode_client_frame(&mut buf, 131_072).unwrap(), None);
            buf.extend_from_slice(&wire[wire.len() / 2..]);
            let frame = try_decode_client_frame(&mut buf, 131_072)
                .unwrap()
                .expect("complete frame");
            assert_eq!(frame, WsFrame::Binary(BytesMut::from(&payload[..])));
            assert!(buf.is_empty());
        }
    }

    #[test]
    fn rejects_unmasked_and_handles_control_opcodes() {
        let mut unmasked = BytesMut::from(&[0x82u8, 0x02, b'h', b'i'][..]);
        assert!(try_decode_client_frame(&mut unmasked, 1024).is_err());

        let mask = [1, 2, 3, 4];
        let mut ping = BytesMut::from(&encode_client_masked(OPCODE_PING, b"p", mask)[..]);
        assert_eq!(
            try_decode_client_frame(&mut ping, 1024).unwrap(),
            Some(WsFrame::Ping(Bytes::from_static(b"p")))
        );

        let mut close = BytesMut::from(&encode_client_masked(OPCODE_CLOSE, b"", mask)[..]);
        assert_eq!(
            try_decode_client_frame(&mut close, 1024).unwrap(),
            Some(WsFrame::Close)
        );
    }

    #[test]
    fn encodes_server_binary_frames() {
        let mut dst = BytesMut::new();
        encode_server_binary(b"abc", &mut dst).unwrap();
        assert_eq!(&dst[..], &[0x82, 3, b'a', b'b', b'c']);

        dst.clear();
        let med = vec![0x55; 200];
        encode_server_binary(&med, &mut dst).unwrap();
        assert_eq!(&dst[..4], &[0x82, 126, 0, 200]);
        assert_eq!(&dst[4..], &med[..]);
    }

    #[test]
    fn ws_mask_matches_scalar_across_chunk_boundaries() {
        let mask = [0x13, 0x37, 0xde, 0xad];
        for size in [0usize, 1, 3, 4, 15, 16, 17, 31, 32, 33, 63, 64, 65, 1025] {
            let input: Vec<u8> = (0..size).map(|i| u8::try_from(i & 0xff).unwrap()).collect();
            let mut expected = input.clone();
            for (idx, b) in expected.iter_mut().enumerate() {
                *b ^= mask[idx & 3];
            }
            let mut actual = input;
            apply_ws_mask(&mut actual, mask);
            assert_eq!(actual, expected, "mismatch for size {size}");
        }
    }
}
