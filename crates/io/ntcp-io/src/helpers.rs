//! Shared driver helpers: L3/L4 offload parsing, TSO header validation,
//! same-flow RX checks, RSS/RETA/queue-slot/sysfs helpers, PCI/MAC parsing,
//! and error conversions.

use crate::{TcpSegmentationCapabilities, TcpSegmentationError, TransmitError};
use std::{
    fs, io,
    path::Path,
    sync::{Mutex, MutexGuard},
};

/// RSS state of a port, as queried or configured on the NIC.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rss {
    pub key: Vec<u8>,
    pub algorithm: RssAlgorithm,
    pub ipv4_tcp: bool,
    pub ipv4: bool,
    pub ipv4_fragments: bool,
    pub reta: Vec<u16>,
}

/// RSS hash function reported or configured on a NIC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RssAlgorithm {
    Default,
    Toeplitz,
    SimpleXor,
    SymmetricToeplitz,
    SymmetricToeplitzSort,
    Other(u32),
}

/// Acquire a `Mutex` guard even if a previous holder panicked.
#[inline]
pub fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Claim a queue handle slot from a shared `Mutex<Vec<Option<T>>>`.
pub fn take_queue_slot<T>(slots: &Mutex<Vec<Option<T>>>, index: usize) -> io::Result<T> {
    let mut guard = lock_unpoisoned(slots);
    let len = guard.len();
    let slot = guard.get_mut(index).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("queue {index} out of range (0..{len})"),
        )
    })?;
    slot.take().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("queue {index} already taken"),
        )
    })
}

/// Build an even round-robin RSS redirection table of length `len` across `queues`.
pub fn build_default_reta(queues: u16, len: usize) -> Vec<u16> {
    let q = queues.max(1);
    (0..len).map(|i| (i % usize::from(q)) as u16).collect()
}

/// Validate an RSS redirection table's length and queue bounds.
pub fn validate_reta(reta: &[u16], expected_len: usize, queues: u16) -> io::Result<()> {
    if reta.len() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("RETA length {} does not match required {expected_len}", reta.len()),
        ));
    }
    if let Some((i, &q)) = reta.iter().enumerate().find(|&(_, &q)| q >= queues) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("RETA entry {i} targets queue {q} >= {queues}"),
        ));
    }
    Ok(())
}

/// 64-bit FNV-1a hash (used for stable device clock identifiers from PCI BDF).
pub fn fnv1a64(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Read a sysfs text file and return its trimmed contents.
pub fn read_trimmed(path: &Path) -> io::Result<String> {
    Ok(fs::read_to_string(path)?.trim().to_owned())
}

/// Parse a sysfs hexadecimal `u16` attribute (with optional `0x`/`0X` prefix).
pub fn read_hex_u16(path: &Path) -> io::Result<u16> {
    let raw = read_trimmed(path)?;
    let hex = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")).unwrap_or(&raw);
    u16::from_str_radix(hex, 16).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, format!("invalid hex u16 {raw:?} in {}", path.display()))
    })
}

/// Read `dir/numa_node`, returning `-1` when absent or unparseable.
pub fn read_numa_node(dir: &Path) -> i32 {
    fs::read_to_string(dir.join("numa_node"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(-1)
}

/// Network header length of an Ethernet IPv4 frame fitting in `header` and `total_len`.
#[inline]
pub fn ipv4_frame_l3(header: &[u8], total_len: usize) -> Option<u16> {
    let ip = header.get(14..)?;
    if u16::from_be_bytes([header[12], header[13]]) != 0x0800 || (*ip.first()? >> 4) != 4 {
        return None;
    }
    let l3 = u16::from(ip[0] & 0x0f) * 4;
    (l3 >= 20 && ip.len() >= usize::from(l3) && total_len >= 14 + usize::from(l3)).then_some(l3)
}

/// Network header length of an Ethernet TCP frame (IPv4 any IHL, or IPv6 base header).
#[inline]
pub fn tcp_frame_l3(header: &[u8], total_len: usize) -> Option<u16> {
    let ip = header.get(14..)?;
    let l3 = match (u16::from_be_bytes([header[12], header[13]]), ip.first()? >> 4) {
        (0x0800, 4) if *ip.get(9)? == 6 => u16::from(ip[0] & 0x0f) * 4,
        (0x86dd, 6) if *ip.get(6)? == 6 => 40,
        _ => return None,
    };
    (l3 >= 20 && ip.len() >= usize::from(l3) + 20 && total_len >= 14 + usize::from(l3) + 20)
        .then_some(l3)
}

/// Returns `true` if two raw Ethernet frames are plain IPv4 (or IPv6 when
/// `allow_ipv6` is set) TCP packets belonging to the same 4-tuple flow.
#[inline(always)]
pub fn frames_same_tcp_flow(fa: &[u8], fb: &[u8], allow_ipv6: bool) -> bool {
    let (la, lb) = (fa.len(), fb.len());
    if la < 54 || lb < 54 {
        return false;
    }
    let eth = [fa[12], fa[13]];
    if eth != [fb[12], fb[13]] {
        return false;
    }
    if eth == [0x08, 0x00] {
        fa[14] == 0x45 && fb[14] == 0x45 && fa[23] == 6 && fb[23] == 6
            && fa[34..38] == fb[34..38] && fa[26..34] == fb[26..34]
    } else if allow_ipv6 && eth == [0x86, 0xdd] {
        la >= 74 && lb >= 74 && fa[20] == 6 && fb[20] == 6
            && fa[54..58] == fb[54..58] && fa[22..54] == fb[22..54]
    } else {
        false
    }
}

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_ECE: u8 = 0x40;
const TCP_CWR: u8 = 0x80;

/// Validate an Ethernet TCP aggregate header prefix against `total_len`, `mss`,
/// and `caps`, returning `(l3_len, l4_len)`.
pub fn validate_tso_header(
    p: &[u8],
    total_len: usize,
    mss: usize,
    caps: TcpSegmentationCapabilities,
    allow_ipv6: bool,
) -> Result<(u16, u16), TcpSegmentationError> {
    if total_len > caps.max_aggregate_len
        || total_len < 54
        || p.len() < 54
        || p.len() > total_len
        || mss == 0
        || mss > usize::from(u16::MAX)
    {
        return Err(TcpSegmentationError::InvalidInput);
    }
    let word = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]);
    let l3 = match word(12) {
        0x0800 => {
            if p[14] != 0x45 || p[23] != 6 || (word(20) & !0x4000) != 0 || (p[15] & 3) == 3 {
                return Err(TcpSegmentationError::Unsupported);
            }
            if usize::from(word(16)) != total_len - 14 || word(24) != 0 {
                return Err(TcpSegmentationError::InvalidInput);
            }
            20usize
        }
        0x86dd if allow_ipv6 => {
            if total_len < 74 || p.len() < 74 {
                return Err(TcpSegmentationError::InvalidInput);
            }
            if (p[14] >> 4) != 6 || p[20] != 6 || (p[15] & 0x30) == 0x30 {
                return Err(TcpSegmentationError::Unsupported);
            }
            if usize::from(word(18)) != total_len - 54 {
                return Err(TcpSegmentationError::InvalidInput);
            }
            40usize
        }
        _ => return Err(TcpSegmentationError::Unsupported),
    };
    let tcp = 14 + l3;
    let l4 = usize::from(p[tcp + 12] >> 4) * 4;
    if l4 < 20 || tcp + l4 > p.len() || tcp + l4 >= total_len || word(tcp + 16) != 0 {
        return Err(TcpSegmentationError::InvalidInput);
    }
    let flags = p[tcp + 13];
    let allowed = TCP_ACK
        | TCP_ECE
        | if caps.allow_psh { TCP_PSH | TCP_FIN } else { 0 }
        | if caps.allow_cwr { TCP_CWR } else { 0 };
    if (p[tcp + 12] & 0x0e) != 0
        || (flags & TCP_ACK) == 0
        || (flags & !allowed) != 0
        || word(tcp + 18) != 0
    {
        return Err(TcpSegmentationError::Unsupported);
    }
    validate_tso_tcp_options(&p[tcp + 20..tcp + l4])?;
    let headers = tcp + l4;
    let payload = total_len - headers;
    let count = payload.div_ceil(mss);
    let wire = count.checked_sub(1).and_then(|full| {
        full.checked_mul((headers + mss).max(60))
            .and_then(|bytes| bytes.checked_add((headers + payload - full * mss).max(60)))
    });
    if payload == 0
        || count > caps.max_segments
        || wire.is_none_or(|w| w > caps.max_wire_bytes)
        || l3 + l4 + mss.min(payload) > caps.local_ip_mtu as usize
    {
        return Err(TcpSegmentationError::InvalidInput);
    }
    Ok((l3 as u16, l4 as u16))
}

/// Validate TCP options copied into every TSO segment (rejecting TCP-MD5/AO and malformed lengths).
pub fn validate_tso_tcp_options(mut o: &[u8]) -> Result<(), TcpSegmentationError> {
    while let [kind, rest @ ..] = o {
        o = match (kind, rest) {
            (0, _) => return Ok(()),
            (1, _) => rest,
            (19 | 29, _) => return Err(TcpSegmentationError::Unsupported),
            (_, [len, ..]) if (2..=o.len()).contains(&usize::from(*len)) => &o[usize::from(*len)..],
            _ => return Err(TcpSegmentationError::InvalidInput),
        };
    }
    Ok(())
}

#[inline]
pub fn transmit_error_to_io(err: TransmitError) -> io::Error {
    match err {
        TransmitError::Unsupported => io::Error::new(io::ErrorKind::Unsupported, "transmit unsupported"),
        TransmitError::InvalidInput => io::Error::new(io::ErrorKind::InvalidInput, "invalid transmit input"),
        TransmitError::Other(e) => e,
    }
}

#[inline]
pub fn transmit_error_to_seg(err: TransmitError) -> TcpSegmentationError {
    match err {
        TransmitError::Unsupported => TcpSegmentationError::Unsupported,
        TransmitError::InvalidInput => TcpSegmentationError::InvalidInput,
        TransmitError::Other(e) => TcpSegmentationError::Other(e),
    }
}

/// Normalize a PCI BDF string (`"0000:3b:00.0"` or `"3b:00.0"`) into lowercase `"dddd:bb:dd.f"`.
pub fn normalize_pci_addr(spec: &str) -> Option<String> {
    let b = spec.as_bytes();
    let hex = |idxs: &[usize]| idxs.iter().all(|&i| b[i].is_ascii_hexdigit());
    match b.len() {
        7 if hex(&[0, 1, 3, 4]) && b[2] == b':' && b[5] == b'.' && matches!(b[6], b'0'..=b'7') => {
            Some(format!("0000:{}", spec.to_ascii_lowercase()))
        }
        12 if hex(&[0, 1, 2, 3, 5, 6, 8, 9]) && b[4] == b':' && b[7] == b':' && b[10] == b'.' && matches!(b[11], b'0'..=b'7') => {
            Some(spec.to_ascii_lowercase())
        }
        _ => None,
    }
}

/// Parse a colon-separated 6-octet MAC address string (`"04:3f:72:dc:20:b4"`).
pub fn parse_mac_address(text: &str) -> io::Result<[u8; 6]> {
    let trimmed = text.trim();
    let mut octets = [0u8; 6];
    let mut parts = trimmed.split(':');
    for slot in &mut octets {
        let part = parts.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid MAC {trimmed:?}: expected 6 octets"))
        })?;
        if part.len() != 2 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("invalid MAC octet {part:?} in {trimmed:?}")));
        }
        *slot = u8::from_str_radix(part, 16).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, format!("non-hex MAC octet {part:?} in {trimmed:?}"))
        })?;
    }
    if parts.next().is_some() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("invalid MAC {trimmed:?}: too many octets")));
    }
    Ok(octets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_mac_reta_and_queue_slot_helpers() {
        assert_eq!(normalize_pci_addr("3B:00.0").as_deref(), Some("0000:3b:00.0"));
        assert_eq!(normalize_pci_addr("0000:AF:01.7").as_deref(), Some("0000:af:01.7"));
        assert!(normalize_pci_addr("0000:af:01.8").is_none() && normalize_pci_addr("eth0").is_none());
        assert_eq!(parse_mac_address("04:3f:72:dc:20:b4\n").unwrap(), [0x04, 0x3f, 0x72, 0xdc, 0x20, 0xb4]);
        for bad in ["04:3f:72:dc:20", "04:3f:72:dc:20:b4:00", "04:3f:72:dc:20:zz"] {
            assert_eq!(parse_mac_address(bad).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(build_default_reta(2, 6), vec![0, 1, 0, 1, 0, 1]);
        assert!(validate_reta(&[0, 1, 0, 1], 4, 2).is_ok());
        assert_eq!(validate_reta(&[0, 1], 4, 2).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(validate_reta(&[0, 2, 0, 1], 4, 2).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_ne!(fnv1a64("0000:af:01.0"), fnv1a64("0000:af:01.1"));
        let slots = Mutex::new(vec![Some(10u8), Some(20u8)]);
        assert_eq!(take_queue_slot(&slots, 1).unwrap(), 20);
        assert_eq!(take_queue_slot(&slots, 1).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(take_queue_slot(&slots, 2).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn tso_ipv6_gating_and_frame_helpers() {
        let mut v6 = vec![0u8; 14 + 40 + 20 + 100];
        v6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        (v6[14], v6[20], v6[54 + 12], v6[54 + 13]) = (0x60, 6, 0x50, 0x10);
        v6[18..20].copy_from_slice(&120u16.to_be_bytes());
        let caps = TcpSegmentationCapabilities {
            max_aggregate_len: 65535, max_segments: 64, max_wire_bytes: 100_000,
            local_ip_mtu: 1500, allow_psh: false, allow_cwr: false,
        };
        assert!(matches!(validate_tso_header(&v6, v6.len(), 1440, caps, false), Err(TcpSegmentationError::Unsupported)));
        assert!(matches!(validate_tso_header(&v6, v6.len(), 1440, caps, true), Ok((40, 20))));
        assert!(frames_same_tcp_flow(&v6, &v6, true) && !frames_same_tcp_flow(&v6, &v6, false));
    }

    #[test]
    fn tso_ecn_ece_ae_and_cwr_validation() {
        let base_caps = TcpSegmentationCapabilities {
            max_aggregate_len: 65535, max_segments: 64, max_wire_bytes: 100_000,
            local_ip_mtu: 1500, allow_psh: false, allow_cwr: false,
        };
        let psh_caps = TcpSegmentationCapabilities { allow_psh: true, ..base_caps };
        let cwr_caps = TcpSegmentationCapabilities { allow_cwr: true, ..base_caps };
        let psh_cwr_caps = TcpSegmentationCapabilities { allow_psh: true, allow_cwr: true, ..base_caps };

        for v6 in [false, true] {
            let (l3, tcp) = if v6 { (40usize, 54usize) } else { (20, 34) };
            let make = || {
                let mut p = vec![0u8; tcp + 20 + 3000];
                p[12..14].copy_from_slice(&(if v6 { 0x86ddu16 } else { 0x0800 }).to_be_bytes());
                if v6 {
                    (p[14], p[20]) = (0x60, 6);
                    p[18..20].copy_from_slice(&3020u16.to_be_bytes());
                } else {
                    (p[14], p[23]) = (0x45, 6);
                    p[16..18].copy_from_slice(&3040u16.to_be_bytes());
                }
                (p[tcp + 12], p[tcp + 13]) = (0x50, TCP_ACK);
                p
            };

            // IP ECN codepoints: Not-ECT (0), ECT(1) (1), ECT(0) (2) allowed; CE (3) rejected.
            for (ecn, ok) in [(0u8, true), (1, true), (2, true), (3, false)] {
                let mut p = make();
                if v6 {
                    let tc = (46u8 << 2) | ecn; // include non-zero DSCP
                    p[14] = 0x60 | (tc >> 4);
                    p[15] = (tc << 4) | 0x0a; // include non-zero flow label nibble
                } else {
                    p[15] = (46u8 << 2) | ecn;
                }
                let res = validate_tso_header(&p, p.len(), 1400, base_caps, true);
                if ok {
                    assert_eq!(res.unwrap(), (l3 as u16, 20));
                } else {
                    assert!(matches!(res, Err(TcpSegmentationError::Unsupported)));
                }
            }

            // TCP ECE is unconditionally allowed alongside ACK.
            let mut ece = make();
            ece[tcp + 13] = TCP_ACK | TCP_ECE;
            assert_eq!(validate_tso_header(&ece, ece.len(), 1400, base_caps, true).unwrap(), (l3 as u16, 20));

            // TCP byte 12 bit 0 (AccECN AE) is allowed; reserved bits 3..1 are rejected.
            let mut ae = make();
            ae[tcp + 12] = 0x51;
            ae[tcp + 13] = TCP_ACK | TCP_ECE;
            assert_eq!(validate_tso_header(&ae, ae.len(), 1400, base_caps, true).unwrap(), (l3 as u16, 20));
            for res_bit in [0x02u8, 0x04, 0x08, 0x03, 0x0f] {
                let mut bad = make();
                bad[tcp + 12] = 0x50 | res_bit;
                assert!(matches!(validate_tso_header(&bad, bad.len(), 1400, psh_cwr_caps, true), Err(TcpSegmentationError::Unsupported)));
            }

            // TCP CWR is gated strictly by caps.allow_cwr (keeping allow_cwr: false safe for AccECN).
            for flags in [TCP_ACK | TCP_CWR, TCP_ACK | TCP_ECE | TCP_CWR] {
                let mut p = make();
                p[tcp + 13] = flags;
                assert!(matches!(validate_tso_header(&p, p.len(), 1400, base_caps, true), Err(TcpSegmentationError::Unsupported)));
                assert!(matches!(validate_tso_header(&p, p.len(), 1400, psh_caps, true), Err(TcpSegmentationError::Unsupported)));
                assert_eq!(validate_tso_header(&p, p.len(), 1400, cwr_caps, true).unwrap(), (l3 as u16, 20));
                assert_eq!(validate_tso_header(&p, p.len(), 1400, psh_cwr_caps, true).unwrap(), (l3 as u16, 20));
            }
            let mut cwr_psh = make();
            cwr_psh[tcp + 13] = TCP_ACK | TCP_PSH | TCP_FIN | TCP_ECE | TCP_CWR;
            assert!(matches!(validate_tso_header(&cwr_psh, cwr_psh.len(), 1400, psh_caps, true), Err(TcpSegmentationError::Unsupported)));
            assert!(matches!(validate_tso_header(&cwr_psh, cwr_psh.len(), 1400, cwr_caps, true), Err(TcpSegmentationError::Unsupported)));
            assert_eq!(validate_tso_header(&cwr_psh, cwr_psh.len(), 1400, psh_cwr_caps, true).unwrap(), (l3 as u16, 20));

            // CWR without ACK is still rejected even when allow_cwr is true.
            let mut no_ack = make();
            no_ack[tcp + 13] = TCP_CWR | TCP_ECE;
            assert!(matches!(validate_tso_header(&no_ack, no_ack.len(), 1400, psh_cwr_caps, true), Err(TcpSegmentationError::Unsupported)));
        }
    }
}
