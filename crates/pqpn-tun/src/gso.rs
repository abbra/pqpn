//! Virtio-net header (`IFF_VNET_HDR`) checksum finalization and TCP GSO
//! segmentation for Linux TUN devices.

use std::ops::Range;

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

fn checksum_add(sum: u32, data: &[u8]) -> u32 {
    let mut acc = u64::from(sum);
    let (chunks, tail) = data.as_chunks::<4>();
    for &c in chunks {
        acc += u64::from(u32::from_be_bytes(c));
    }
    let (pairs, rem) = tail.as_chunks::<2>();
    for &[a, b] in pairs {
        acc += u64::from(u16::from_be_bytes([a, b]));
    }
    if let [last] = rem {
        acc += u64::from(u16::from_be_bytes([*last, 0]));
    }
    while (acc >> 32) != 0 {
        acc = (acc & 0xffff_ffff) + (acc >> 32);
    }
    u32::try_from(acc).unwrap_or(0)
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

/// The lengths of the IP header with its extensions and of the TCP header at `pkt`.
/// `Err` if it is not a TCP packet of this IP version.
fn tcp_header_lengths(pkt: &[u8], v6: bool) -> Result<(usize, usize), ()> {
    let ip_len = if v6 {
        match ipv6_find_transport_header(pkt) {
            Some((6, len)) => len,
            _ => return Err(()),
        }
    } else {
        if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
            return Err(());
        }
        usize::from(pkt[0] & 0x0f) * 4
    };
    if ip_len < 20 || pkt.len() < ip_len + 20 {
        return Err(());
    }
    Ok((ip_len, usize::from(pkt[ip_len + 12] >> 4) * 4))
}

/// Make `seg`, which begins with a copy of the headers of the whole, the TCP
/// segment number `idx`.
fn finish_segment(seg: &mut [u8], idx: usize, last: bool, ip_len: usize, mss: usize, v6: bool) {
    let seq_at = ip_len + 4;
    if let Some(seq) = seg[seq_at..].first_chunk_mut::<4>() {
        let offset = u32::try_from(idx * mss).unwrap_or(0);
        *seq = u32::from_be_bytes(*seq).wrapping_add(offset).to_be_bytes();
    }
    let flags = &mut seg[ip_len + 13];
    if !last {
        *flags &= !(TCP_FIN | TCP_PSH);
    }
    if idx > 0 {
        *flags &= !TCP_CWR;
    }
    let checksum_at = ip_len + 16;
    seg[checksum_at..checksum_at + 2].fill(0);
    let checksum = if v6 {
        let length = u16::try_from(seg.len() - 40).unwrap_or(0);
        seg[4..6].copy_from_slice(&length.to_be_bytes());
        let (src, dst) = (seg[8..24].try_into(), seg[24..40].try_into());
        tcp_v6_checksum(
            src.unwrap_or([0; 16]),
            dst.unwrap_or([0; 16]),
            &seg[ip_len..],
        )
    } else {
        let length = u16::try_from(seg.len()).unwrap_or(0);
        seg[2..4].copy_from_slice(&length.to_be_bytes());
        let id = u16::from_be_bytes([seg[4], seg[5]]);
        let id = id.wrapping_add(u16::try_from(idx).unwrap_or(0));
        seg[4..6].copy_from_slice(&id.to_be_bytes());
        seg[10..12].fill(0);
        let header = checksum_fold(checksum_add(0, &seg[..ip_len]));
        seg[10..12].copy_from_slice(&header);
        let (src, dst) = (seg[12..16].try_into(), seg[16..20].try_into());
        tcp_v4_checksum(src.unwrap_or([0; 4]), dst.unwrap_or([0; 4]), &seg[ip_len..])
    };
    seg[checksum_at..checksum_at + 2].copy_from_slice(&checksum);
}

/// Split the TCP GSO packet that begins at `start` and ends `data` into packets with
/// `mss` bytes of payload each, in place: every part moves back to make space for its
/// headers.
///
/// Returns `true` if the packet was handled (split, or dropped as malformed), or `false`
/// if it has no payload beyond headers and should fall through to normal non-GSO
/// processing (including `VIRTIO_NET_HDR_F_NEEDS_CSUM`).
fn split_tcp(
    data: &mut Vec<u8>,
    start: usize,
    mss: usize,
    v6: bool,
    packets: &mut Vec<Range<usize>>,
) -> bool {
    let Ok((ip_len, tcp_len)) = tcp_header_lengths(&data[start..], v6) else {
        return true;
    };
    let headers = ip_len + tcp_len;
    let payload = (data.len() - start).saturating_sub(headers);
    if tcp_len < 20 || payload == 0 {
        return false;
    }
    let count = payload.div_ceil(mss);
    data.resize(start + payload + count * headers, 0);
    // From the last to the first, so that no part is overwritten before it moves.
    for idx in (1..count).rev() {
        let from = start + headers + idx * mss;
        let len = mss.min(payload - idx * mss);
        let to = start + idx * (headers + mss);
        data.copy_within(from..from + len, to + headers);
        data.copy_within(start..start + headers, to);
    }
    for idx in 0..count {
        let at = start + idx * (headers + mss);
        let end = data.len().min(at + headers + mss);
        let length = if v6 { end - at - 40 } else { end - at };
        if u16::try_from(length).is_err() {
            continue;
        }
        let last = idx + 1 == count;
        finish_segment(&mut data[at..end], idx, last, ip_len, mss, v6);
        packets.push(at..end);
    }
    true
}

/// Whether `hdr` is a valid `virtio_net_hdr` for `pkt` (safe to pass to `writev`).
pub(crate) fn valid_vnet_hdr(hdr: &[u8; VNET_HDR_LEN], pkt: &[u8]) -> bool {
    let h = VnetHdr::parse(hdr);
    let gso_type = h.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    if !matches!(
        gso_type,
        VIRTIO_NET_HDR_GSO_NONE | VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6
    ) {
        return false;
    }
    if (h.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
        let pos = usize::from(h.csum_start).saturating_add(usize::from(h.csum_offset));
        if pos.saturating_add(2) > pkt.len() {
            return false;
        }
    }
    if gso_type != VIRTIO_NET_HDR_GSO_NONE {
        if h.gso_size == 0 {
            return false;
        }
        let v6 = gso_type == VIRTIO_NET_HDR_GSO_TCPV6;
        let Ok((ip_len, tcp_len)) = tcp_header_lengths(pkt, v6) else {
            return false;
        };
        if tcp_len < 20 || ip_len + tcp_len >= pkt.len() {
            return false;
        }
    }
    true
}

/// Whether a read with `hdr` and `pkt` should be forwarded unsegmented as `IpGsoPacket`.
pub(crate) fn is_passthrough_gso(hdr: &[u8; VNET_HDR_LEN], pkt: &[u8]) -> bool {
    // 65_536 - 10 = 65_526 max packet payload inside MAX_FRAME_PAYLOAD.
    const MAX_GSO_PKT: usize = 65_536 - VNET_HDR_LEN;
    let h = VnetHdr::parse(hdr);
    let gso_type = h.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    matches!(
        gso_type,
        VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6
    ) && pkt.len() <= MAX_GSO_PKT
        && valid_vnet_hdr(hdr, pkt)
}

/// Turn the `IFF_VNET_HDR` TUN read that begins at `start` and ends `data` into one or more
/// valid L3 IP packets, whose places are added to `packets`.
pub(crate) fn decode_vnet_read(
    hdr: &[u8; VNET_HDR_LEN],
    data: &mut Vec<u8>,
    start: usize,
    packets: &mut Vec<Range<usize>>,
) {
    if data.len() <= start {
        return;
    }
    let hdr = VnetHdr::parse(hdr);
    let gso_type = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    if gso_type != VIRTIO_NET_HDR_GSO_NONE && hdr.gso_size > 0 {
        let mss = usize::from(hdr.gso_size);
        let handled = match gso_type {
            VIRTIO_NET_HDR_GSO_TCPV4 => split_tcp(data, start, mss, false, packets),
            VIRTIO_NET_HDR_GSO_TCPV6 => split_tcp(data, start, mss, true, packets),
            _ => false,
        };
        if handled {
            return;
        }
    }
    if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
        finish_partial_checksum(
            &mut data[start..],
            usize::from(hdr.csum_start),
            usize::from(hdr.csum_offset),
        );
    }
    packets.push(start..data.len());
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// The packets in one read, behind an earlier packet.
    fn decode_vnet_frame(frame: &[u8], out: &mut VecDeque<Vec<u8>>) {
        let (hdr, packet) = frame.split_first_chunk().unwrap();
        let mut data = b"earlier".to_vec();
        data.extend_from_slice(packet);
        let mut packets = Vec::new();
        decode_vnet_read(hdr, &mut data, 7, &mut packets);
        assert_eq!(&data[..7], b"earlier");
        out.extend(packets.into_iter().map(|p| data[p].to_vec()));
    }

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

    #[test]
    fn checksum_add_matches_16bit_reference_across_lengths() {
        fn ref_add(mut sum: u32, data: &[u8]) -> u32 {
            let (chunks, tail) = data.as_chunks::<2>();
            for &[a, b] in chunks {
                sum += u32::from(u16::from_be_bytes([a, b]));
            }
            if let [last] = tail {
                sum += u32::from(u16::from_be_bytes([*last, 0]));
            }
            sum
        }
        for len in 0..=67u8 {
            let data: Vec<u8> = (0..len)
                .map(|i| i.wrapping_mul(37).wrapping_add(13))
                .collect();
            assert_eq!(
                checksum_fold(checksum_add(0x1234, &data)),
                checksum_fold(ref_add(0x1234, &data)),
                "len={len}"
            );
        }
    }
}
