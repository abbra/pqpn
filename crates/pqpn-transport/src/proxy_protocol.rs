//! `HAProxy` PROXY protocol v1/v2 header parsing, so a gateway behind a layer-4
//! load balancer still sees the real client address.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

const V2_SIG: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// Longest legal v1 line, including CRLF.
const V1_MAX: usize = 107;
/// Cap on the v2 payload (addresses plus TLVs) we are willing to buffer.
const V2_MAX_LEN: usize = 536;

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Read one PROXY header from the start of `io` and return the client address
/// it carries (`None` for `LOCAL`/`UNKNOWN`, i.e. a health check). Consumes
/// exactly the header bytes, nothing of the TLS stream behind it.
pub(crate) async fn read_header<R: AsyncRead + Unpin>(
    io: &mut R,
) -> io::Result<Option<SocketAddr>> {
    let mut head = [0u8; 12];
    io.read_exact(&mut head[..5]).await?;
    if &head[..5] == b"PROXY" {
        return read_v1(io).await;
    }
    io.read_exact(&mut head[5..]).await?;
    if head != V2_SIG {
        return Err(bad("missing PROXY protocol header"));
    }
    let mut meta = [0u8; 4];
    io.read_exact(&mut meta).await?;
    let len = usize::from(u16::from_be_bytes([meta[2], meta[3]]));
    if meta[0] >> 4 != 2 || len > V2_MAX_LEN {
        return Err(bad("unsupported PROXY v2 header"));
    }
    let mut body = vec![0u8; len];
    io.read_exact(&mut body).await?;
    if matches!(meta[0] & 0x0f, 0) {
        return Ok(None); // LOCAL
    }
    parse_v2_addr(meta[1], &body)
}

fn parse_v2_addr(fam: u8, b: &[u8]) -> io::Result<Option<SocketAddr>> {
    let port = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
    match fam {
        0x11 | 0x12 if b.len() >= 12 => Ok(Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
            port(8),
        ))),
        0x21 | 0x22 if b.len() >= 36 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[..16]);
            Ok(Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(a)),
                port(32),
            )))
        }
        0x00 | 0x31 | 0x32 => Ok(None),
        _ => Err(bad("malformed PROXY v2 address block")),
    }
}

async fn read_v1<R: AsyncRead + Unpin>(io: &mut R) -> io::Result<Option<SocketAddr>> {
    // "PROXY" already consumed; read byte-wise to the CRLF.
    let mut line = Vec::with_capacity(V1_MAX);
    loop {
        let b = io.read_u8().await?;
        line.push(b);
        if line.ends_with(b"\r\n") {
            break;
        }
        if line.len() + 5 > V1_MAX {
            return Err(bad("PROXY v1 line too long"));
        }
    }
    let text =
        std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| bad("PROXY v1 not UTF-8"))?;
    let mut it = text.split(' ').skip(1); // leading empty token after "PROXY"
    match it.next() {
        Some("TCP4" | "TCP6") => {
            let src = it.next().ok_or_else(|| bad("PROXY v1 missing source"))?;
            let _dst = it.next();
            let sport = it.next().ok_or_else(|| bad("PROXY v1 missing port"))?;
            let ip: IpAddr = src
                .parse()
                .map_err(|_| bad("PROXY v1 bad source address"))?;
            let port: u16 = sport.parse().map_err(|_| bad("PROXY v1 bad source port"))?;
            Ok(Some(SocketAddr::new(ip, port)))
        }
        Some("UNKNOWN") => Ok(None),
        _ => Err(bad("PROXY v1 unknown protocol")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse(bytes: &[u8]) -> (io::Result<Option<SocketAddr>>, usize) {
        let mut cur = bytes;
        let r = read_header(&mut cur).await;
        (r, cur.len())
    }

    #[tokio::test]
    async fn v1_tcp4_consumes_only_the_header() {
        let (r, left) = parse(b"PROXY TCP4 203.0.113.9 10.0.0.1 51000 443\r\n\x16\x03\x01").await;
        assert_eq!(r.unwrap(), Some("203.0.113.9:51000".parse().unwrap()));
        assert_eq!(left, 3, "TLS bytes must stay in the stream");
    }

    #[tokio::test]
    async fn v1_unknown_and_garbage() {
        assert_eq!(parse(b"PROXY UNKNOWN\r\n").await.0.unwrap(), None);
        assert!(
            parse(b"\x16\x03\x01\x02\x00 not proxy at all")
                .await
                .0
                .is_err()
        );
        assert!(parse(b"PROXY TCP4 nope\r\n").await.0.is_err());
    }

    #[tokio::test]
    async fn v2_ipv4_and_ipv6() {
        let mut v4 = V2_SIG.to_vec();
        v4.extend([
            0x21, 0x11, 0, 12, 203, 0, 113, 9, 10, 0, 0, 1, 0xC7, 0x38, 0x01, 0xBB,
        ]);
        v4.push(0x16);
        let (r, left) = parse(&v4).await;
        assert_eq!(r.unwrap(), Some("203.0.113.9:51000".parse().unwrap()));
        assert_eq!(left, 1);

        let mut v6 = V2_SIG.to_vec();
        v6.extend([0x21, 0x21, 0, 36]);
        v6.extend("2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
        v6.extend([0u8; 16]);
        v6.extend([0xC7, 0x38, 0x01, 0xBB]);
        assert_eq!(
            parse(&v6).await.0.unwrap(),
            Some("[2001:db8::7]:51000".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn v2_local_is_a_health_check() {
        let mut p = V2_SIG.to_vec();
        p.extend([0x20, 0x00, 0, 0]);
        assert_eq!(parse(&p).await.0.unwrap(), None);
    }
}
