//! Virtio-net header (`IFF_VNET_HDR`) checksum finalization and TCP GSO
//! segmentation for Linux TUN devices.

use std::collections::VecDeque;

/// Standard `struct virtio_net_hdr` size (10 bytes, `TUN_VNET_HDR` default).
pub(crate) const VNET_HDR_LEN: usize = 10;

/// All-zero `virtio_net_hdr` prepended to outbound TUN writes when `IFF_VNET_HDR`
/// is enabled (indicates a complete packet with no offload needed).
pub(crate) const ZERO_VNET_HDR: [u8; VNET_HDR_LEN] = [0u8; VNET_HDR_LEN];

const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_CWR: u8 = 0x80;

#[derive(Debug, Clone, Copy)]
struct VnetHdr {
    flags: u8,
    gso_type: u8,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
}

impl VnetHdr {
    fn parse(bytes: &[u8]) -> Self {
        Self {
            flags: bytes[0],
            gso_type: bytes[1],
            gso_size: u16::from_le_bytes([bytes[4], bytes[5]]),
            csum_start: u16::from_le_bytes([bytes[6], bytes[7]]),
            csum_offset: u16::from_le_bytes([bytes[8], bytes[9]]),
        }
    }
}

fn checksum_add(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, tail) = data.as_chunks::<2>();
    for &[a, b] in chunks {
        sum += u32::from(u16::from_be_bytes([a, b]));
    }
    if let [last] = tail {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    sum
}

fn checksum_fold(mut sum: u32) -> [u8; 2] {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let folded = u16::try_from(sum).unwrap_or(0);
    (!folded).to_be_bytes()
}

fn ipv6_find_transport_header(pkt: &[u8]) -> Option<(u8, usize)> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return None;
    }
    let mut next_hdr = pkt[6];
    let mut offset = 40usize;
    loop {
        match next_hdr {
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if offset + 8 > pkt.len() {
                    return None;
                }
                let hdr_len = (usize::from(pkt[offset + 1]) + 1) * 8;
                if offset + hdr_len > pkt.len() {
                    return None;
                }
                next_hdr = pkt[offset];
                offset += hdr_len;
            }
            // Fragment (44)
            44 => {
                if offset + 8 > pkt.len() {
                    return None;
                }
                next_hdr = pkt[offset];
                offset += 8;
            }
            _ => return Some((next_hdr, offset)),
        }
    }
}

fn is_udp_packet(pkt: &[u8]) -> bool {
    if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        return pkt[9] == 17;
    }
    ipv6_find_transport_header(pkt).is_some_and(|(proto, _)| proto == 17)
}

fn finish_partial_checksum(pkt: &mut [u8], csum_start: usize, csum_offset: usize) {
    let csum_pos = csum_start.saturating_add(csum_offset);
    if csum_start >= pkt.len() || csum_pos + 2 > pkt.len() {
        return;
    }
    let sum = checksum_add(0, &pkt[csum_start..]);
    let mut csum = checksum_fold(sum);
    if csum == [0, 0] && is_udp_packet(pkt) {
        csum = [0xff, 0xff];
    }
    pkt[csum_pos..csum_pos + 2].copy_from_slice(&csum);
}

fn tcp_v4_checksum(src: [u8; 4], dst: [u8; 4], tcp_segment: &[u8]) -> [u8; 2] {
    let mut sum = checksum_add(0, &src);
    sum = checksum_add(sum, &dst);
    let len_u16 = u16::try_from(tcp_segment.len()).unwrap_or(u16::MAX);
    sum += u32::from(6u16) + u32::from(len_u16);
    sum = checksum_add(sum, tcp_segment);
    checksum_fold(sum)
}

fn tcp_v6_checksum(src: [u8; 16], dst: [u8; 16], tcp_segment: &[u8]) -> [u8; 2] {
    let mut sum = checksum_add(0, &src);
    sum = checksum_add(sum, &dst);
    let len_u32 = u32::try_from(tcp_segment.len()).unwrap_or(u32::MAX);
    sum = checksum_add(sum, &len_u32.to_be_bytes());
    sum += 6u32;
    sum = checksum_add(sum, tcp_segment);
    checksum_fold(sum)
}

/// Segment an IPv4 TCP GSO frame into `out`.
///
/// Returns `true` if the frame was handled (segmented or dropped as malformed),
/// or `false` if it has no payload beyond headers and should fall through to
/// normal non-GSO processing (including `VIRTIO_NET_HDR_F_NEEDS_CSUM`).
fn segment_tcp_v4(payload: &[u8], gso_size: usize, out: &mut VecDeque<Vec<u8>>) -> bool {
    if payload.len() < 40 || (payload[0] >> 4) != 4 {
        return true;
    }
    let ip_hdr_len = usize::from(payload[0] & 0x0f) * 4;
    if ip_hdr_len < 20 || payload.len() < ip_hdr_len + 20 || payload[9] != 6 {
        return true;
    }
    let tcp_hdr_len = usize::from(payload[ip_hdr_len + 12] >> 4) * 4;
    let hdr_total = ip_hdr_len + tcp_hdr_len;
    if tcp_hdr_len < 20 || payload.len() <= hdr_total {
        return false;
    }

    let hdrs = &payload[..hdr_total];
    let data = &payload[hdr_total..];
    let total_chunks = data.len().div_ceil(gso_size);
    let base_id = u16::from_be_bytes([hdrs[4], hdrs[5]]);
    let base_seq = u32::from_be_bytes([
        hdrs[ip_hdr_len + 4],
        hdrs[ip_hdr_len + 5],
        hdrs[ip_hdr_len + 6],
        hdrs[ip_hdr_len + 7],
    ]);
    let src: [u8; 4] = hdrs[12..16].try_into().unwrap_or([0; 4]);
    let dst: [u8; 4] = hdrs[16..20].try_into().unwrap_or([0; 4]);

    for (idx, chunk) in data.chunks(gso_size).enumerate() {
        let mut seg = Vec::with_capacity(hdr_total + chunk.len());
        seg.extend_from_slice(hdrs);
        seg.extend_from_slice(chunk);

        let Ok(tot_len) = u16::try_from(seg.len()) else {
            continue;
        };
        seg[2..4].copy_from_slice(&tot_len.to_be_bytes());
        let seg_id = base_id.wrapping_add(u16::try_from(idx).unwrap_or(0));
        seg[4..6].copy_from_slice(&seg_id.to_be_bytes());
        seg[10..12].copy_from_slice(&[0, 0]);
        let ip_csum = checksum_fold(checksum_add(0, &seg[..ip_hdr_len]));
        seg[10..12].copy_from_slice(&ip_csum);

        let seq_off = u32::try_from(idx * gso_size).unwrap_or(0);
        let seg_seq = base_seq.wrapping_add(seq_off);
        seg[ip_hdr_len + 4..ip_hdr_len + 8].copy_from_slice(&seg_seq.to_be_bytes());

        if idx + 1 < total_chunks {
            seg[ip_hdr_len + 13] &= !(TCP_FIN | TCP_PSH);
        }
        if idx > 0 {
            seg[ip_hdr_len + 13] &= !TCP_CWR;
        }
        seg[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&[0, 0]);
        let tcp_csum = tcp_v4_checksum(src, dst, &seg[ip_hdr_len..]);
        seg[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&tcp_csum);

        out.push_back(seg);
    }
    true
}

/// Segment an IPv6 TCP GSO frame into `out`.
///
/// Walks standard IPv6 extension headers so packets with Hop-by-Hop, Routing,
/// Destination Options, or Fragment headers are segmented cleanly.
fn segment_tcp_v6(payload: &[u8], gso_size: usize, out: &mut VecDeque<Vec<u8>>) -> bool {
    let Some((proto, ip_hdr_len)) = ipv6_find_transport_header(payload) else {
        return true;
    };
    if proto != 6 || payload.len() < ip_hdr_len + 20 {
        return true;
    }
    let tcp_hdr_len = usize::from(payload[ip_hdr_len + 12] >> 4) * 4;
    let hdr_total = ip_hdr_len + tcp_hdr_len;
    if tcp_hdr_len < 20 || payload.len() <= hdr_total {
        return false;
    }

    let hdrs = &payload[..hdr_total];
    let data = &payload[hdr_total..];
    let total_chunks = data.len().div_ceil(gso_size);
    let ext_hdr_len = ip_hdr_len - 40;
    let base_seq = u32::from_be_bytes([
        hdrs[ip_hdr_len + 4],
        hdrs[ip_hdr_len + 5],
        hdrs[ip_hdr_len + 6],
        hdrs[ip_hdr_len + 7],
    ]);
    let src: [u8; 16] = hdrs[8..24].try_into().unwrap_or([0; 16]);
    let dst: [u8; 16] = hdrs[24..40].try_into().unwrap_or([0; 16]);

    for (idx, chunk) in data.chunks(gso_size).enumerate() {
        let mut seg = Vec::with_capacity(hdr_total + chunk.len());
        seg.extend_from_slice(hdrs);
        seg.extend_from_slice(chunk);

        let Ok(v6_payload_len) = u16::try_from(ext_hdr_len + tcp_hdr_len + chunk.len()) else {
            continue;
        };
        seg[4..6].copy_from_slice(&v6_payload_len.to_be_bytes());

        let seq_off = u32::try_from(idx * gso_size).unwrap_or(0);
        let seg_seq = base_seq.wrapping_add(seq_off);
        seg[ip_hdr_len + 4..ip_hdr_len + 8].copy_from_slice(&seg_seq.to_be_bytes());

        if idx + 1 < total_chunks {
            seg[ip_hdr_len + 13] &= !(TCP_FIN | TCP_PSH);
        }
        if idx > 0 {
            seg[ip_hdr_len + 13] &= !TCP_CWR;
        }
        seg[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&[0, 0]);
        let tcp_csum = tcp_v6_checksum(src, dst, &seg[ip_hdr_len..]);
        seg[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&tcp_csum);

        out.push_back(seg);
    }
    true
}

/// Decode one `IFF_VNET_HDR` TUN read into one or more valid L3 IP packets.
pub(crate) fn decode_vnet_frame(frame: &[u8], out: &mut VecDeque<Vec<u8>>) {
    if frame.len() <= VNET_HDR_LEN {
        return;
    }
    let hdr = VnetHdr::parse(&frame[..VNET_HDR_LEN]);
    let payload = &frame[VNET_HDR_LEN..];
    let gso_type = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    if gso_type != VIRTIO_NET_HDR_GSO_NONE && hdr.gso_size > 0 {
        let mss = usize::from(hdr.gso_size);
        let handled = match gso_type {
            VIRTIO_NET_HDR_GSO_TCPV4 => segment_tcp_v4(payload, mss, out),
            VIRTIO_NET_HDR_GSO_TCPV6 => segment_tcp_v6(payload, mss, out),
            _ => false,
        };
        if handled {
            return;
        }
    }
    let mut pkt = payload.to_vec();
    if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
        finish_partial_checksum(
            &mut pkt,
            usize::from(hdr.csum_start),
            usize::from(hdr.csum_offset),
        );
    }
    out.push_back(pkt);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_csum_completes_tcp_checksum() {
        let mut frame = vec![0u8; VNET_HDR_LEN + 40];
        frame[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        frame[6..8].copy_from_slice(&20u16.to_le_bytes());
        frame[8..10].copy_from_slice(&16u16.to_le_bytes());

        let pkt = &mut frame[VNET_HDR_LEN..];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 100, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 100, 0, 3]);
        pkt[32] = 0x50;
        // Pseudo-header seed at TCP checksum offset (16).
        let seed = checksum_fold(checksum_add(
            0,
            &[10, 100, 0, 2, 10, 100, 0, 3, 0, 6, 0, 20],
        ));
        let inv = [!seed[0], !seed[1]];
        pkt[36..38].copy_from_slice(&inv);

        let mut out = VecDeque::new();
        decode_vnet_frame(&frame, &mut out);
        assert_eq!(out.len(), 1);
        let res = out.pop_front().unwrap();
        // Zeroing checksum before verifying
        let mut verify = res.clone();
        verify[36..38].copy_from_slice(&[0, 0]);
        assert_eq!(
            &res[36..38],
            &tcp_v4_checksum([10, 100, 0, 2], [10, 100, 0, 3], &verify[20..])
        );
    }

    #[test]
    fn tcp_v4_gso_splits_segments_with_valid_headers() {
        let mut frame = vec![0u8; VNET_HDR_LEN + 40 + 2500];
        frame[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        frame[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        frame[4..6].copy_from_slice(&1000u16.to_le_bytes());

        let pkt = &mut frame[VNET_HDR_LEN..];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(40u16 + 2500).to_be_bytes());
        pkt[4..6].copy_from_slice(&100u16.to_be_bytes());
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 100, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 100, 0, 3]);
        pkt[24..28].copy_from_slice(&5000u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = TCP_FIN | TCP_PSH | TCP_CWR;
        for (i, b) in pkt[40..].iter_mut().enumerate() {
            *b = u8::try_from(i & 0xff).unwrap();
        }

        let mut out = VecDeque::new();
        decode_vnet_frame(&frame, &mut out);
        assert_eq!(out.len(), 3);
        let s0 = out.pop_front().unwrap();
        let s1 = out.pop_front().unwrap();
        let s2 = out.pop_front().unwrap();
        assert_eq!(s0.len(), 1040);
        assert_eq!(s1.len(), 1040);
        assert_eq!(s2.len(), 540);
        assert_eq!(u16::from_be_bytes([s0[4], s0[5]]), 100);
        assert_eq!(u16::from_be_bytes([s1[4], s1[5]]), 101);
        assert_eq!(u16::from_be_bytes([s2[4], s2[5]]), 102);
        assert_eq!(u32::from_be_bytes([s0[24], s0[25], s0[26], s0[27]]), 5000);
        assert_eq!(u32::from_be_bytes([s1[24], s1[25], s1[26], s1[27]]), 6000);
        assert_eq!(u32::from_be_bytes([s2[24], s2[25], s2[26], s2[27]]), 7000);
        assert_eq!(s0[33] & (TCP_FIN | TCP_PSH), 0);
        assert_eq!(s2[33] & (TCP_FIN | TCP_PSH), TCP_FIN | TCP_PSH);
        assert_eq!(s1[33] & TCP_CWR, 0);
    }

    #[test]
    fn tcp_v6_gso_splits_segments() {
        let mut frame = vec![0u8; VNET_HDR_LEN + 60 + 1500];
        frame[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        frame[1] = VIRTIO_NET_HDR_GSO_TCPV6;
        frame[4..6].copy_from_slice(&1000u16.to_le_bytes());

        let pkt = &mut frame[VNET_HDR_LEN..];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&1520u16.to_be_bytes());
        pkt[6] = 6;
        pkt[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt[44..48].copy_from_slice(&1234u32.to_be_bytes());
        pkt[52] = 0x50;
        pkt[53] = TCP_PSH;

        let mut out = VecDeque::new();
        decode_vnet_frame(&frame, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].len(), 1060);
        assert_eq!(out[1].len(), 560);
    }

    #[test]
    fn udp_zero_checksum_maps_to_0xffff() {
        let mut frame = vec![0u8; VNET_HDR_LEN + 28];
        frame[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        frame[6..8].copy_from_slice(&20u16.to_le_bytes());
        frame[8..10].copy_from_slice(&6u16.to_le_bytes());

        let pkt = &mut frame[VNET_HDR_LEN..];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[9] = 17;
        pkt[24..26].copy_from_slice(&8u16.to_be_bytes());
        pkt[26..28].copy_from_slice(&(!8u16).to_be_bytes());

        let mut out = VecDeque::new();
        decode_vnet_frame(&frame, &mut out);
        let res = out.pop_front().unwrap();
        assert_eq!(&res[26..28], &[0xff, 0xff]);
    }

    #[test]
    fn header_only_gso_frame_completes_partial_checksum() {
        let mut frame = vec![0u8; VNET_HDR_LEN + 40];
        frame[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        frame[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        frame[4..6].copy_from_slice(&1000u16.to_le_bytes());
        frame[6..8].copy_from_slice(&20u16.to_le_bytes());
        frame[8..10].copy_from_slice(&16u16.to_le_bytes());

        let pkt = &mut frame[VNET_HDR_LEN..];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 100, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 100, 0, 3]);
        pkt[32] = 0x50;
        let seed = checksum_fold(checksum_add(
            0,
            &[10, 100, 0, 2, 10, 100, 0, 3, 0, 6, 0, 20],
        ));
        pkt[36..38].copy_from_slice(&[!seed[0], !seed[1]]);

        let mut out = VecDeque::new();
        decode_vnet_frame(&frame, &mut out);
        assert_eq!(out.len(), 1);
        let res = out.pop_front().unwrap();
        let mut verify = res.clone();
        verify[36..38].copy_from_slice(&[0, 0]);
        assert_eq!(
            &res[36..38],
            &tcp_v4_checksum([10, 100, 0, 2], [10, 100, 0, 3], &verify[20..])
        );
    }

    #[test]
    fn tcp_v6_gso_with_extension_header_splits_segments() {
        let mut frame = vec![0u8; VNET_HDR_LEN + 40 + 8 + 20 + 1500];
        frame[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        frame[1] = VIRTIO_NET_HDR_GSO_TCPV6;
        frame[4..6].copy_from_slice(&1000u16.to_le_bytes());

        let pkt = &mut frame[VNET_HDR_LEN..];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&1528u16.to_be_bytes());
        pkt[6] = 60; // Destination Options
        pkt[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt[40] = 6; // Next Header = TCP
        pkt[41] = 0; // 8-byte Destination Options header
        pkt[52..56].copy_from_slice(&1234u32.to_be_bytes());
        pkt[60] = 0x50;
        pkt[61] = TCP_PSH;

        let mut out = VecDeque::new();
        decode_vnet_frame(&frame, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].len(), 1068);
        assert_eq!(out[1].len(), 568);
    }
}
