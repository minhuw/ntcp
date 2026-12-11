//! Shared driver helpers: L3/L4 offload parsing, TSO header validation,
//! same-flow RX batching checks, RSS descriptors, PCI/MAC parsing, and error
//! conversions.

use crate::{TcpSegmentationCapabilities, TcpSegmentationError, TransmitError};
use std::io;

/// RSS state of a port, as queried or configured on the NIC.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rss {
    /// Hash key.
    pub key: Vec<u8>,
    /// Active hardware hash function.
    pub algorithm: RssAlgorithm,
    /// Unfragmented IPv4 TCP hashes over source/destination addresses and ports.
    pub ipv4_tcp: bool,
    /// Other IPv4 hashes over source/destination addresses.
    pub ipv4: bool,
    /// IPv4 fragments hash over source/destination addresses.
    pub ipv4_fragments: bool,
    /// Redirection table mapping low hash bits to RX queue indices.
    pub reta: Vec<u16>,
}

/// RSS hash function reported or configured on a NIC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RssAlgorithm {
    /// Unreported / driver default (e.g. DPDK `RTE_ETH_HASH_FUNCTION_DEFAULT`).
    Default,
    Toeplitz,
    SimpleXor,
    /// Toeplitz over the exclusive or of source and destination.
    SymmetricToeplitz,
    /// Toeplitz over source and destination sorted, addresses and ports each.
    SymmetricToeplitzSort,
    /// Driver-specific hash function code.
    Other(u32),
}

/// Network header length of an Ethernet IPv4 frame whose IPv4 header fits in
/// `header` and `total_len`.
#[inline]
pub fn ipv4_frame_l3(header: &[u8], total_len: usize) -> Option<u16> {
    let ip = header.get(14..)?;
    if u16::from_be_bytes([header[12], header[13]]) != 0x0800 || (*ip.first()? >> 4) != 4 {
        return None;
    }
    let l3 = u16::from(ip[0] & 0x0f) * 4;
    (l3 >= 20 && ip.len() >= usize::from(l3) && total_len >= 14 + usize::from(l3)).then_some(l3)
}

/// Network header length of an Ethernet TCP frame (IPv4 any header length, or
/// IPv6 base header with Next Header TCP) validated against `header` and
/// `total_len` without copying payload bytes.
#[inline]
pub fn tcp_frame_l3(header: &[u8], total_len: usize) -> Option<u16> {
    let ip = header.get(14..)?;
    let l3 = match (
        u16::from_be_bytes([header[12], header[13]]),
        ip.first()? >> 4,
    ) {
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
    let la = fa.len();
    let lb = fb.len();
    if la < 54 || lb < 54 {
        return false;
    }
    let eth = [fa[12], fa[13]];
    if eth != [fb[12], fb[13]] {
        return false;
    }
    if eth == [0x08, 0x00] {
        fa[14] == 0x45
            && fb[14] == 0x45
            && fa[23] == 6
            && fb[23] == 6
            && fa[34..38] == fb[34..38]
            && fa[26..34] == fb[26..34]
    } else if allow_ipv6 && eth == [0x86, 0xdd] {
        la >= 74
            && lb >= 74
            && fa[20] == 6
            && fb[20] == 6
            && fa[54..58] == fb[54..58]
            && fa[22..54] == fb[22..54]
    } else {
        false
    }
}

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

/// Validate an Ethernet TCP aggregate header prefix against `total_len`, `mss`,
/// and `caps`, returning `(l3_len, l4_len)`. When `allow_ipv6` is `false`, IPv6
/// aggregates are rejected with [`TcpSegmentationError::Unsupported`].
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
            if p[14] != 0x45 || p[23] != 6 || (word(20) & !0x4000) != 0 || (p[15] & 3) != 0 {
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
            if (p[14] >> 4) != 6 || p[20] != 6 || (p[15] & 0x30) != 0 {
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
    let allowed = TCP_ACK | if caps.allow_psh { TCP_PSH | TCP_FIN } else { 0 };
    if (p[tcp + 12] & 0x0f) != 0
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
    // Ethernet pads frames shorter than 60 bytes (excluding FCS). Account for
    // that too: especially small MSS must not evade the wire-work bound.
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

/// Validate TCP options copied into every TSO segment (rejecting TCP-MD5 /
/// TCP-AO per-segment authenticators and malformed option lengths).
pub fn validate_tso_tcp_options(mut o: &[u8]) -> Result<(), TcpSegmentationError> {
    while let [kind, rest @ ..] = o {
        o = match (kind, rest) {
            (0, _) => return Ok(()),
            (1, _) => rest,
            (19 | 29, _) => return Err(TcpSegmentationError::Unsupported),
            (_, [len, ..]) if (2..=o.len()).contains(&usize::from(*len)) => {
                &o[usize::from(*len)..]
            }
            _ => return Err(TcpSegmentationError::InvalidInput),
        };
    }
    Ok(())
}

/// Convert a [`TransmitError`] into an [`io::Error`].
#[inline]
pub fn transmit_error_to_io(err: TransmitError) -> io::Error {
    match err {
        TransmitError::Unsupported => {
            io::Error::new(io::ErrorKind::Unsupported, "transmit unsupported")
        }
        TransmitError::InvalidInput => {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid transmit input")
        }
        TransmitError::Other(e) => e,
    }
}

/// Convert a [`TransmitError`] into a [`TcpSegmentationError`].
#[inline]
pub fn transmit_error_to_seg(err: TransmitError) -> TcpSegmentationError {
    match err {
        TransmitError::Unsupported => TcpSegmentationError::Unsupported,
        TransmitError::InvalidInput => TcpSegmentationError::InvalidInput,
        TransmitError::Other(e) => TcpSegmentationError::Other(e),
    }
}

/// Normalize a PCI BDF string (`"0000:3b:00.0"`, `"0000:3B:00.0"`, or short
/// `"3b:00.0"`) into canonical lowercase `"dddd:bb:dd.f"` form.
pub fn normalize_pci_addr(spec: &str) -> Option<String> {
    let bytes = spec.as_bytes();
    let is_hex = |b: u8| b.is_ascii_hexdigit();
    let is_func = |b: u8| matches!(b, b'0'..=b'7');

    match bytes.len() {
        7 if is_hex(bytes[0])
            && is_hex(bytes[1])
            && bytes[2] == b':'
            && is_hex(bytes[3])
            && is_hex(bytes[4])
            && bytes[5] == b'.'
            && is_func(bytes[6]) =>
        {
            Some(format!("0000:{}", spec.to_ascii_lowercase()))
        }
        12 if is_hex(bytes[0])
            && is_hex(bytes[1])
            && is_hex(bytes[2])
            && is_hex(bytes[3])
            && bytes[4] == b':'
            && is_hex(bytes[5])
            && is_hex(bytes[6])
            && bytes[7] == b':'
            && is_hex(bytes[8])
            && is_hex(bytes[9])
            && bytes[10] == b'.'
            && is_func(bytes[11]) =>
        {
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
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid MAC address {trimmed:?}: expected 6 octets"),
            )
        })?;
        if part.len() != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid MAC octet {part:?} in {trimmed:?}"),
            ));
        }
        *slot = u8::from_str_radix(part, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("non-hex MAC octet {part:?} in {trimmed:?}"),
            )
        })?;
    }
    if parts.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid MAC address {trimmed:?}: too many octets"),
        ));
    }
    Ok(octets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_and_mac_parsing() {
        assert_eq!(
            normalize_pci_addr("3B:00.0").as_deref(),
            Some("0000:3b:00.0")
        );
        assert_eq!(
            normalize_pci_addr("0000:AF:01.7").as_deref(),
            Some("0000:af:01.7")
        );
        assert_eq!(normalize_pci_addr("0000:af:01.8"), None);
        assert_eq!(normalize_pci_addr("eth0"), None);

        assert_eq!(
            parse_mac_address("04:3f:72:dc:20:b4\n").unwrap(),
            [0x04, 0x3f, 0x72, 0xdc, 0x20, 0xb4]
        );
        assert_eq!(
            parse_mac_address("04:3f:72:dc:20").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            parse_mac_address("04:3f:72:dc:20:b4:00")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            parse_mac_address("04:3f:72:dc:20:zz").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn tso_ipv6_gating_and_frame_helpers() {
        let mut v6 = vec![0u8; 14 + 40 + 20 + 100];
        v6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        v6[14] = 0x60;
        v6[18..20].copy_from_slice(&120u16.to_be_bytes());
        v6[20] = 6;
        v6[54 + 12] = 0x50;
        v6[54 + 13] = 0x10;
        let caps = TcpSegmentationCapabilities {
            max_aggregate_len: 65535,
            max_segments: 64,
            max_wire_bytes: 100_000,
            local_ip_mtu: 1500,
            allow_psh: false,
            allow_cwr: false,
        };
        assert_eq!(
            validate_tso_header(&v6, v6.len(), 60, caps, true).unwrap(),
            (40, 20)
        );
        assert!(matches!(
            validate_tso_header(&v6, v6.len(), 60, caps, false),
            Err(TcpSegmentationError::Unsupported)
        ));
        assert_eq!(tcp_frame_l3(&v6, v6.len()), Some(40));
        assert_eq!(ipv4_frame_l3(&v6, v6.len()), None);
        assert!(frames_same_tcp_flow(&v6, &v6, true));
        assert!(!frames_same_tcp_flow(&v6, &v6, false));
    }
}
