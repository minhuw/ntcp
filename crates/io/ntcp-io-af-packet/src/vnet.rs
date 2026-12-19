use std::{io, num::NonZeroU16};
pub(super) const LEN: usize = 10;
fn invalid() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "invalid receive offload metadata") }
fn word(h: &[u8], off: usize) -> u16 { u16::from_ne_bytes([h[off], h[off + 1]]) }

// Decodes legacy native-endian PACKET_VNET_HDR (IPv4 TCP coalescing + CHECKSUM_PARTIAL).
pub(super) fn decode(h: &[u8; LEN], frame: &mut [u8]) -> io::Result<Option<NonZeroU16>> {
    if h[0] & !3 != 0 || h[0] == 3 { return Err(invalid()); }
    let kind = h[1];
    if kind == 0 && h[0] & 1 == 0 { return if word(h, 4) == 0 { Ok(None) } else { Err(invalid()) }; }
    if !matches!(kind, 0 | 1 | 0x81) { return Err(invalid()); }
    if frame.len() < 34 || frame[12..14] != [8, 0] || frame[14] >> 4 != 4 { return Err(invalid()); }
    let ihl = usize::from(frame[14] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    if ihl < 20 || total < ihl + 20 || total + 14 > frame.len() || frame[23] != 6 || u16::from_be_bytes([frame[20], frame[21]]) & 0x3fff != 0 {
        return Err(invalid());
    }
    let tcp = 14 + ihl;
    let header = usize::from(frame[tcp + 12] >> 4) * 4;
    if header < 20 || header > total - ihl { return Err(invalid()); }
    let segmentation = if kind != 0 {
        let size = NonZeroU16::new(word(h, 4)).ok_or_else(invalid)?;
        if usize::from(size.get()) > total - ihl - header || frame[tcp + 13] & 0x10 == 0 || frame[tcp + 13] & 0x26 != 0
            || usize::from(word(h, 2)) < tcp + header || usize::from(word(h, 2)) > total + 14
        {
            return Err(invalid());
        }
        Some(size)
    } else if word(h, 4) != 0 {
        return Err(invalid());
    } else {
        None
    };
    if h[0] & 1 != 0 {
        if usize::from(word(h, 6)) != tcp || word(h, 8) != 16 { return Err(invalid()); }
        let mut sum = 0u32;
        for pair in frame[tcp..14 + total].chunks(2) {
            sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        }
        while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
        frame[tcp + 16..tcp + 18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }
    Ok(segmentation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AfPacket, PacketIo, TxOutcome};

    fn frame(len: usize) -> Vec<u8> {
        let ip = ntcp::IpMetadata { source: "192.0.2.1".parse().unwrap(), destination: "192.0.2.2".parse().unwrap() };
        let mut pkt = vec![0; 54 + len];
        pkt[12..14].copy_from_slice(&[8, 0]);
        ntcp::wire::encode(
            ip,
            ntcp::wire::Header { source_port: 1, destination_port: 2, sequence: 1, acknowledgment: 1, flags: ntcp::wire::ACK, ae: false, window: 32000, urgent_pointer: 0 },
            &[], &vec![0x68; len], &mut pkt[34..],
        ).unwrap();
        ntcp_ip::encode(
            &mut pkt[14..],
            ntcp::Transmit { connection: None, tx_timestamp: None, ip, len: 20 + len, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0, ipv4_options: Default::default(), mark: 0 },
            0,
        ).unwrap();
        pkt
    }
    fn header(size: u16) -> [u8; LEN] {
        let mut h = [0; LEN];
        h[1] = 1;
        h[2..4].copy_from_slice(&54u16.to_ne_bytes());
        h[4..6].copy_from_slice(&size.to_ne_bytes());
        h
    }
    fn check(pkt: &[u8]) {
        let ip = ntcp_ip::parse(&pkt[14..], false).unwrap();
        ntcp::wire::parse(ip.ip, ip.payload).unwrap();
    }

    #[test]
    fn vnet_decode_partial_checksum_malformed_and_roundtrip() {
        for len in [10000, 10037] {
            let (mut p, mut h) = (frame(len), header(1000));
            assert_eq!(decode(&h, &mut p).unwrap(), NonZeroU16::new(1000));
            check(&p);
            h[0] = 1;
            h[6..8].copy_from_slice(&34u16.to_ne_bytes());
            h[8..10].copy_from_slice(&16u16.to_ne_bytes());
            let mut pseudo = Vec::from(&p[26..34]);
            pseudo.extend_from_slice(&[0, 6]);
            pseudo.extend_from_slice(&((len + 20) as u16).to_be_bytes());
            p[50..52].copy_from_slice(&(!ntcp_ip::checksum(&pseudo)).to_be_bytes());
            assert_eq!(decode(&h, &mut p).unwrap(), NonZeroU16::new(1000));
            check(&p);
            p[54] ^= 1;
            let ip = ntcp_ip::parse(&p[14..], false).unwrap();
            assert!(ntcp::wire::parse(ip.ip, ip.payload).is_err());
        }

        let (original, good) = (frame(10000), header(1000));
        for (off, val) in [(0, 8), (0, 3), (1, 3), (5, 255), (2, 0)] {
            let (mut h, mut p) = (good, original.clone());
            h[off] = val;
            assert!(decode(&h, &mut p).is_err() && p == original);
        }
        let mut h = good;
        h[4..6].fill(0);
        assert!(decode(&h, &mut original.clone()).is_err());
        for flags in [0x02, 0x14, 0x30] { let mut p = original.clone(); p[47] = flags; assert!(decode(&good, &mut p).is_err()); }
        for len in [0, 13, 33, 53, 100] { assert!(decode(&good, &mut original[..len].to_vec()).is_err()); }
        let mut h = good;
        h[0] = 1;
        h[6..8].copy_from_slice(&35u16.to_ne_bytes());
        h[8..10].copy_from_slice(&16u16.to_ne_bytes());
        assert!(decode(&h, &mut original.clone()).is_err());
        assert_eq!(decode(&[0; LEN], &mut original.clone()).unwrap(), None);

        let (fd, peer) = crate::tests::pair();
        let (mut receiver, mut sender) = (AfPacket::from_test_fd(fd, true), AfPacket::from_test_fd(peer, false));
        for io in [&sender, &receiver] {
            use std::os::fd::AsRawFd;
            crate::set_sockopt(io.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, &65536i32).unwrap();
        }
        let p = frame(10037);
        let mut bytes = header(1000).to_vec();
        bytes.extend_from_slice(&p);
        assert_eq!(sender.transmit(&bytes).unwrap(), TxOutcome::Submitted);
        let mut out = vec![0; 20000];
        let got = receiver.receive_with_metadata(&mut out).unwrap().unwrap();
        assert_eq!((got.len, got.tcp_segment_size, &out[..got.len]), (p.len(), NonZeroU16::new(1000), p.as_slice()));
        assert_eq!(receiver.transmit(&p).unwrap(), TxOutcome::Submitted);
        let n = sender.receive(&mut out).unwrap().unwrap();
        assert_eq!((n, &out[..LEN], &out[LEN..n]), (p.len() + LEN, &[0; LEN][..], p.as_slice()));
        sender.transmit(&bytes).unwrap();
        assert_eq!((receiver.receive(&mut out[..8]).unwrap_err().kind(), receiver.receive(&mut out).unwrap()), (io::ErrorKind::InvalidData, None));
    }
}
