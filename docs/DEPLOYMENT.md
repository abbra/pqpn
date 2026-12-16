# Deployment & Cross-Platform Integration Guide

This guide covers running `pqpn` reliably as an unprivileged user on Linux,
scaling gateways behind an HTTPS/2 edge, and embedding `pqpn-proto` +
`pqpn-transport` on mobile and desktop platforms.

---

## 1. Unprivileged Linux Client (systemd User Service)

Because `pqpn connect` needs no root privileges, you can run it as a personal
`systemd --user` service.

Create `~/.config/systemd/user/pqpn.service`:

```ini
[Unit]
Description=PQPN Post-Quantum VPN Client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/pqpn connect \
  --server vpn.example.com:443 \
  --sni vpn.example.com \
  --server-peer-id <GATEWAY_PEER_ID> \
  --identity %h/.config/pqpn/identity.json \
  --ca-cert /etc/pki/tls/certs/ca-bundle.crt \
  --proxy-listen 127.0.0.1:1080 \
  --exclude-route 192.168.0.0/16 \
  --exclude-route 127.0.0.0/8
Restart=on-failure
RestartSec=3
Environment=RUST_LOG=info

[Install]
WantedBy=default.target
```

Enable and start it without `sudo`:

```sh
systemctl --user daemon-reload
systemctl --user enable --now pqpn.service
journalctl --user -u pqpn.service -f
```

---

## 2. Scalable Gateway Deployment

### Unprivileged Systemd Service on Port 8444

Run `pqpn server` under a dedicated unprivileged system user (`pqpn`) with
strict sandboxing:

```ini
[Unit]
Description=PQPN Post-Quantum HTTPS/2 VPN Gateway
After=network-online.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=pqpn
ConfigurationDirectory=pqpn
ExecStart=/usr/local/bin/pqpn server \
  --listen 0.0.0.0:8444 \
  --identity /etc/pqpn/identity.json \
  --kem /etc/pqpn/kem.json \
  --tls-cert /etc/pqpn/fullchain.pem \
  --tls-key /etc/pqpn/privkey.pem \
  --subnet 10.100.0.0/16 \
  --push-route 0.0.0.0/0 \
  --allow-peer <PEER_ID_1>
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

### Placing Behind a Port-443 HTTPS/2 Reverse Proxy or L7 Load Balancer

Because `pqpn` uses standard HTTP/2 (`POST /pqpn/v1/tunnel`), you can front a
fleet of unprivileged gateways behind Nginx, HAProxy, Envoy, or a CDN edge on
TCP port 443:

- **End-to-end security is preserved**: even if the edge terminates outer TLS
  1.3, all VPN traffic inside `/pqpn/v1/tunnel` remains authenticated and
  encrypted end-to-end with ML-DSA + dual ML-KEM + AES-256-GCM.
- **Required proxy settings**:
  - Enable HTTP/2 upstream (`proxy_http_version 2` / `grpc_pass` or h2c/h2
    backend).
  - Disable request and response buffering (`proxy_request_buffering off;
    proxy_buffering off;`) so bidirectional tunnel frames flush immediately.
  - Set long idle read/send timeouts (e.g., `3600s`).

### Scalability Characteristics

- `SessionTable` is sharded across 16 independent `RwLock` buckets keyed by
  `SessionId` to avoid global lock contention.
- Each connected device multiplexes all TCP/UDP/IP flows over a single
  persistent HTTP/2 connection with 4 MiB per-stream / 8 MiB connection
  flow-control windows.
- Single-core throughput reaches **2.38 GiB/s (~19 Gbps)** end-to-end in
  local benchmarks and **~608 ML-KEM-768/ML-DSA-65 handshakes/sec per core**.

---

## 3. Mobile Integration (Android & iOS)

`pqpn-proto` has **zero OS or async runtime dependencies**, and
`pqpn-transport` exposes the platform-agnostic `PacketDevice` trait +
`TunnelMux::bridge_packet_device`.

### Android (`VpnService`)

1. Build `pqpn-proto` + `pqpn-transport` as a `cdylib` targeting
   `aarch64-linux-android` (linked against OpenSSL 3.5+/4.0 for Android).
2. In Kotlin/Java, configure `VpnService.Builder` using the gateway-pushed
   `RouteConfig`:
   - `addAddress(cfg.assignedIpv4, 32)`
   - `addRoute(net.network, net.prefixLen)` for each CIDR in `cfg.routes`
   - `addDnsServer(dns)` for each resolver in `cfg.dnsServers`
   - `setMtu(cfg.mtu)`
3. Call `establish().detachFd()` and wrap the detached TUN file descriptor in
   a `PacketDevice` implementation, then call
   `mux.bridge_packet_device(tun_device)`.
4. **Wi-Fi ↔ 5G roaming**: when Android's `ConnectivityManager` reports a
   network change, open a fresh HTTPS/2 connection and re-establish or resume
   the session seamlessly.

### iOS & macOS (`NEPacketTunnelProvider`)

1. Compile `pqpn-proto` + `pqpn-transport` as a static library (`staticlib`)
   with a minimal C-FFI shim for Swift.
2. In `NEPacketTunnelProvider.startTunnel`, apply `RouteConfig` to
   `NEPacketTunnelNetworkSettings` (`NEIPv4Settings`, `NEDNSSettings`, `mtu`).
3. Implement `PacketDevice` over `packetFlow.readPackets` /
   `packetFlow.writePackets` and bridge it to `TunnelMux`.

---

## 4. Windows & macOS Desktop

- **Available today (unprivileged)**: run `pqpn connect` and point browsers,
  system proxy settings, or SSH at `127.0.0.1:1080` (SOCKS5 + HTTP `CONNECT`).
- **Linux without root**: `pqpn connect --netns -- <command>` (see the CLI reference).
- **Full-device L3 tunnel**: implement `PacketDevice` over **Wintun** (Windows)
  or `utun` / `NEPacketTunnelProvider` (macOS) and connect it via
  `TunnelMux::bridge_packet_device`.

---

## 5. Running Benchmarks

To measure performance on your target hardware:

```sh
# Protocol microbenchmarks (handshakes, epoch rekey, AEAD round-trip)
cargo bench -p pqpn-proto --bench protocol

# End-to-end HTTPS/2 + unprivileged proxy throughput
cargo bench -p pqpn-transport --bench transport
```
