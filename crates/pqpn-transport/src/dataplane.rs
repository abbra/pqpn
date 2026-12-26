//! Unprivileged dataplane adapters: local SOCKS5 + HTTP `CONNECT` proxy and
//! cross-platform L3 [`PacketDevice`] abstraction.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;

use pqpn_proto::{SplitAction, SplitTunnelPolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::error::{Error, Result};
use crate::tunnel::TunnelMux;

/// A passthrough GSO super-packet: `(virtio_net_hdr, byte_range_in_batch)`.
pub type GsoPacketEntry = ([u8; 10], Range<usize>);

/// Packets read from a [`PacketDevice`], one after another in one buffer.
#[derive(Debug, Default)]
pub struct PacketBatch {
    data: Vec<u8>,
    packets: Vec<Range<usize>>,
    gso: Vec<GsoPacketEntry>,
}

impl PacketBatch {
    /// The most one read of a device returns.
    pub const READ_SIZE: usize = 65_536;
    /// As many packets as go into one frame of the tunnel.
    const MAX_PACKETS: usize = crate::tunnel::IP_BATCH_MAX;

    /// An empty batch.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// For the next read: the buffer, with space to append
    /// [`READ_SIZE`](Self::READ_SIZE) bytes, and the places of the packets in it.
    pub fn buffer(&mut self) -> (&mut Vec<u8>, &mut Vec<Range<usize>>) {
        self.data.reserve(Self::READ_SIZE);
        (&mut self.data, &mut self.packets)
    }

    /// Record a GSO super-packet whose payload is already in `data` at `range`.
    pub fn push_gso(&mut self, hdr: [u8; 10], range: Range<usize>) {
        self.gso.push((hdr, range));
    }

    /// Whether to add another read, if there is one, before passing the packets on.
    #[must_use]
    pub fn has_room(&self) -> bool {
        (self.packets.len() + self.gso.len()) < Self::MAX_PACKETS
            && self.data.len() < Self::READ_SIZE / 2
    }

    /// Whether there is no packet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty() && self.gso.is_empty()
    }

    /// The buffer, and where the plain packets are in it.
    #[must_use]
    pub fn packets(&self) -> (&[u8], &[Range<usize>]) {
        (&self.data, &self.packets)
    }

    /// The buffer, and where any passthrough GSO super-packets are in it.
    #[must_use]
    pub fn gso_packets(&self) -> (&[u8], &[GsoPacketEntry]) {
        (&self.data, &self.gso)
    }

    /// Remove the packets, but keep the memory.
    pub fn clear(&mut self) {
        self.data.clear();
        self.packets.clear();
        self.gso.clear();
    }
}

/// Platform-agnostic L3 IP packet device abstraction.
///
/// Implementations bridge OS tunnel interfaces without requiring privileges
/// inside the core VPN engine:
/// - **Android**: `VpnService.Builder.establish().detachFd()`
/// - **iOS / macOS**: `NEPacketTunnelProvider` / `utun`
/// - **Linux**: pre-opened TUN file descriptor passed by systemd or helper
/// - **Windows**: Wintun session adapter
pub trait PacketDevice: Send + Sync {
    /// Read the next raw IPv4/IPv6 packet from the OS interface into `buf`.
    fn read_packet(&self, buf: &mut [u8]) -> impl Future<Output = Result<usize>> + Send;

    /// Non-blocking read of an already-queued packet, used to batch several
    /// packets per wake-up. Returns `None` if nothing is immediately
    /// available (the default, which disables batching for this device).
    fn try_read_packet(&self, _buf: &mut [u8]) -> Option<Result<usize>> {
        None
    }

    /// Wait for packets and add them to `batch`, with those that are already queued
    /// if the device can read several. An empty batch means that the device has ended.
    fn read_packets(&self, batch: &mut PacketBatch) -> impl Future<Output = Result<()>> + Send {
        async move {
            let (data, packets) = batch.buffer();
            let start = data.len();
            data.resize(start + PacketBatch::READ_SIZE, 0);
            let read = self.read_packet(&mut data[start..]).await;
            let end = start + *read.as_ref().unwrap_or(&0);
            data.truncate(end);
            if read? > 0 {
                packets.push(start..end);
            }
            Ok(())
        }
    }

    /// Whether this device supports `virtio_net_hdr` GSO passthrough.
    fn supports_vnet_hdr(&self) -> bool {
        false
    }

    /// Wait for packets and add them to `batch`, keeping GSO super-packets
    /// unsegmented when `allow_gso` is true and the device supports it.
    fn read_packets_with_gso(
        &self,
        batch: &mut PacketBatch,
        _allow_gso: bool,
    ) -> impl Future<Output = Result<()>> + Send {
        self.read_packets(batch)
    }

    /// Write a decrypted raw IPv4/IPv6 packet to the OS interface.
    fn write_packet(&self, packet: &[u8]) -> impl Future<Output = Result<()>> + Send;

    /// Write a decrypted GSO/checksum-offload packet with its 10-byte
    /// `virtio_net_hdr` to the OS interface.
    fn write_vnet_packet(
        &self,
        _hdr: &[u8; 10],
        packet: &[u8],
    ) -> impl Future<Output = Result<()>> + Send {
        self.write_packet(packet)
    }
}

/// Unprivileged local proxy exposing both **SOCKS5 (RFC 1928)** and **HTTP
/// `CONNECT`** on a single loopback TCP port.
///
/// Requires zero elevated capabilities (`CAP_NET_ADMIN` or root are not
/// needed), making PQPN immediately usable by any ordinary user on Linux,
/// macOS, Windows, and mobile developer environments.
pub struct ProxyServer {
    listener: TcpListener,
    mux: TunnelMux,
    policy: Arc<SplitTunnelPolicy>,
}

impl ProxyServer {
    /// Bind the local proxy on `bind_addr` (for example `"127.0.0.1:1080"`),
    /// tunneling all destinations through the VPN.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if binding fails.
    pub async fn bind(bind_addr: &str, mux: TunnelMux) -> Result<Self> {
        Self::bind_with_policy(bind_addr, mux, SplitTunnelPolicy::tunnel_all()).await
    }

    /// Bind the local proxy with an explicit client-side [`SplitTunnelPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if binding fails.
    pub async fn bind_with_policy(
        bind_addr: &str,
        mux: TunnelMux,
        policy: SplitTunnelPolicy,
    ) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        Ok(Self {
            listener,
            mux,
            policy: Arc::new(policy),
        })
    }

    /// Return the actual bound local [`SocketAddr`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if querying the socket fails.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept incoming local proxy connections until an I/O error occurs.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if accepting a connection fails.
    pub async fn serve(self) -> Result<()> {
        let addr = self.listener.local_addr()?;
        tracing::info!(%addr, "unprivileged SOCKS5 / HTTP CONNECT proxy listening");
        loop {
            let (stream, peer) = self.listener.accept().await?;
            let _ = stream.set_nodelay(true);
            let mux = self.mux.clone();
            let policy = Arc::clone(&self.policy);
            tokio::spawn(async move {
                if let Err(err) = handle_proxy_client(stream, mux, policy).await {
                    tracing::debug!(%peer, error = %err, "proxy client ended");
                }
            });
        }
    }
}

/// Decide how to route `target` without any local DNS lookup.
///
/// Only literal IP targets are subject to split-tunnel rules. Hostnames are
/// always tunneled so the gateway resolves them: resolving locally would leak
/// queries outside the VPN and let attacker-influenced DNS answers steer
/// traffic onto the direct path.
fn resolve_split_action(target: &str, policy: &SplitTunnelPolicy) -> SplitAction {
    if let Ok(sock) = target.parse::<SocketAddr>() {
        return policy.decide(sock.ip());
    }
    if let Some((host, _)) = target.rsplit_once(':')
        && let Ok(ip) = host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
    {
        return policy.decide(ip);
    }
    SplitAction::Tunnel
}

async fn handle_proxy_client(
    mut stream: TcpStream,
    mux: TunnelMux,
    policy: Arc<SplitTunnelPolicy>,
) -> Result<()> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;

    let target = if first[0] == 0x05 {
        negotiate_socks5(&mut stream).await?
    } else {
        negotiate_http_connect(&mut stream, first[0]).await?
    };

    match resolve_split_action(&target, &policy) {
        SplitAction::Block => {
            tracing::debug!(%target, "blocked by local split-tunnel policy");
            return Ok(());
        }
        SplitAction::Direct => {
            tracing::debug!(%target, "routing direct (bypassing VPN tunnel)");
            let mut outbound = TcpStream::connect(&target).await?;
            let _ = outbound.set_nodelay(true);
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut outbound).await;
            return Ok(());
        }
        SplitAction::Tunnel => {}
    }

    tracing::debug!(%target, "tunneling proxied TCP connection");
    let (stream_id, mut incoming) = mux.open_tcp_stream(&target).await?;
    let (mut rd, mut wr) = stream.into_split();

    let mux_send = mux.clone();
    let upload = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if mux_send
                        .send_tcp_data(stream_id, buf[..n].to_vec())
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        mux_send.close_tcp_stream(stream_id).await;
    });

    while let Some(chunk) = incoming.recv().await {
        if wr.write_all(&chunk).await.is_err() {
            break;
        }
    }
    let _ = wr.shutdown().await;
    upload.abort();
    mux.close_tcp_stream(stream_id).await;
    Ok(())
}

async fn negotiate_socks5(stream: &mut TcpStream) -> Result<String> {
    let mut nmethods = [0u8; 1];
    stream.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; usize::from(nmethods[0])];
    stream.read_exact(&mut methods).await?;
    // Reply: SOCKS5, no authentication required (0x00)
    stream.write_all(&[0x05, 0x00]).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 {
        return Err(Error::Protocol("unsupported SOCKS5 command (only CONNECT)"));
    }

    let host = match hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut domain).await?;
            String::from_utf8(domain).map_err(|_| Error::Protocol("invalid SOCKS5 domain"))?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            format!("[{}]", Ipv6Addr::from(ip))
        }
        _ => return Err(Error::Protocol("unsupported SOCKS5 address type")),
    };

    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    // Reply: succeeded, bound 0.0.0.0:0
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(format!("{host}:{port}"))
}

async fn negotiate_http_connect(stream: &mut TcpStream, first_byte: u8) -> Result<String> {
    let mut buf = vec![first_byte];
    let mut tmp = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(Error::Protocol("EOF in HTTP CONNECT request"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 8192 {
            return Err(Error::Protocol("HTTP CONNECT headers too large"));
        }
    }

    let req_str =
        std::str::from_utf8(&buf).map_err(|_| Error::Protocol("non-UTF8 HTTP CONNECT"))?;
    let first_line = req_str
        .lines()
        .next()
        .ok_or(Error::Protocol("empty HTTP CONNECT"))?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts
        .next()
        .ok_or(Error::Protocol("missing CONNECT target"))?;
    if !method.eq_ignore_ascii_case("CONNECT") {
        stream
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            .await?;
        return Err(Error::Protocol("only HTTP CONNECT is supported"));
    }

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    Ok(target.to_owned())
}
