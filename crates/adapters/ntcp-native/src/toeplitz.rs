// RSS Toeplitz hash using precomputed per-octet lookup tables (12 KiB).
use std::net::Ipv4Addr;

/// Default 40-octet RSS key matching mlx5 / DPDK `rss_hash_default_key`.
pub const DEFAULT_KEY: [u8; 40] = [
    0x2c, 0xc6, 0x81, 0xd1, 0x5b, 0xdb, 0xf4, 0xf7, 0xfc, 0xa2, 0x83, 0x19, 0xdb, 0x1a, 0x3e, 0x94,
    0x6b, 0x9e, 0x38, 0xd9, 0x2c, 0x9c, 0x03, 0xd1, 0xad, 0x99, 0x44, 0xa7, 0xd9, 0x56, 0x3d, 0x59,
    0x06, 0x3c, 0x25, 0xf3, 0xfc, 0x1f, 0xdc, 0x2a,
];

/// Longest hashed input: IPv4 address pair and TCP/UDP ports (12 octets).
pub(crate) const MAX_INPUT: usize = 12;

pub(crate) struct Toeplitz {
    tables: Box<[[u32; 256]; MAX_INPUT]>,
}

impl Toeplitz {
    pub(crate) fn new(key: &[u8]) -> Option<Self> {
        if key.len() < MAX_INPUT + 4 {
            return None;
        }
        let mut padded = [0; MAX_INPUT + 7];
        padded[..MAX_INPUT + 4].copy_from_slice(&key[..MAX_INPUT + 4]);
        let mut tables = Box::new([[0; 256]; MAX_INPUT]);
        for (n, table) in tables.iter_mut().enumerate() {
            let octets = u64::from_be_bytes(padded[n..n + 8].try_into().unwrap());
            let windows: [u32; 8] = std::array::from_fn(|b| (octets << b >> 32) as u32);
            for (value, entry) in table.iter_mut().enumerate() {
                *entry = (0..8)
                    .filter(|b| value & (0x80 >> b) != 0)
                    .fold(0, |hash, b| hash ^ windows[b]);
            }
        }
        Some(Self { tables })
    }
    #[inline]
    pub(crate) fn hash(&self, input: &[u8]) -> u32 {
        assert!(input.len() <= MAX_INPUT);
        input
            .iter()
            .zip(self.tables.iter())
            .fold(0, |hash, (&octet, table)| hash ^ table[usize::from(octet)])
    }
    #[inline]
    pub(crate) fn ipv4(&self, source: Ipv4Addr, destination: Ipv4Addr) -> u32 {
        let ([s0, s1, s2, s3], [d0, d1, d2, d3]) = (source.octets(), destination.octets());
        self.hash(&[s0, s1, s2, s3, d0, d1, d2, d3])
    }
    #[inline]
    pub(crate) fn ipv4_ports(
        &self,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        source_port: u16,
        destination_port: u16,
    ) -> u32 {
        let ([s0, s1, s2, s3], [d0, d1, d2, d3]) = (source.octets(), destination.octets());
        let ([sp0, sp1], [dp0, dp1]) = (source_port.to_be_bytes(), destination_port.to_be_bytes());
        self.hash(&[s0, s1, s2, s3, d0, d1, d2, d3, sp0, sp1, dp0, dp1])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(key: &[u8], input: &[u8]) -> u32 {
        let bit = |i: usize| u32::from(key[i / 8] >> (7 - i % 8) & 1);
        let (mut window, mut result) = (u32::from_be_bytes(key[..4].try_into().unwrap()), 0);
        for (n, &octet) in input.iter().enumerate() {
            for b in 0..8 {
                if octet & (0x80 >> b) != 0 {
                    result ^= window;
                }
                window = window << 1 | bit(32 + n * 8 + b);
            }
        }
        result
    }

    // Microsoft RSS IPv4 verification suite (82599 datasheet 7.1.2.8.3).
    const VERIFICATION_KEY: [u8; 40] = [
        0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f,
        0xb0, 0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30,
        0xf2, 0x0c, 0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
    ];
    const VECTORS: [([u8; 4], [u8; 4], u16, u16, u32, u32); 5] = [
        ([161, 142, 100, 80], [66, 9, 149, 187], 1766, 2794, 0x323e8fc2, 0x51ccc178),
        ([65, 69, 140, 83], [199, 92, 111, 2], 4739, 14230, 0xd718262a, 0xc626b0ea),
        ([12, 22, 207, 184], [24, 19, 198, 95], 38024, 12898, 0xd2d0a5de, 0x5c2b394a),
        ([209, 142, 163, 6], [38, 27, 205, 30], 2217, 48228, 0x82989176, 0xafc7327f),
        ([202, 188, 127, 2], [153, 39, 163, 191], 1303, 44251, 0x5d1809c5, 0x10e828a2),
    ];

    #[test]
    fn matches_rss_verification_suite_and_key_bounds() {
        let toeplitz = Toeplitz::new(&VERIFICATION_KEY).unwrap();
        for (dst, src, dst_port, src_port, l3, l4) in VECTORS {
            let (source, destination) = (Ipv4Addr::from(src), Ipv4Addr::from(dst));
            assert_eq!(toeplitz.ipv4(source, destination), l3);
            assert_eq!(toeplitz.ipv4_ports(source, destination, src_port, dst_port), l4);
        }
        for len in 0..MAX_INPUT + 4 {
            assert!(Toeplitz::new(&DEFAULT_KEY[..len]).is_none());
        }
        let default = Toeplitz::new(&DEFAULT_KEY[..MAX_INPUT + 4]).unwrap();
        assert_eq!((DEFAULT_KEY[0], DEFAULT_KEY[39]), (0x2c, 0x2a));
        assert_eq!(
            default.ipv4_ports(Ipv4Addr::new(66, 9, 149, 187), Ipv4Addr::new(161, 142, 100, 80), 2794, 1766),
            reference(&DEFAULT_KEY, &[66, 9, 149, 187, 161, 142, 100, 80, 10, 234, 6, 230])
        );
    }

    #[test]
    fn tables_match_the_bitwise_definition() {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut fill = |bytes: &mut [u8]| {
            for b in bytes {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                *b = s as u8;
            }
        };
        for keys in 0..64 {
            let mut key = vec![0; MAX_INPUT + 4 + keys % 25];
            fill(&mut key);
            let toeplitz = Toeplitz::new(&key).unwrap();
            for len in 0..=MAX_INPUT {
                for _ in 0..64 {
                    let mut input = [0; MAX_INPUT];
                    fill(&mut input[..len]);
                    assert_eq!(toeplitz.hash(&input[..len]), reference(&key, &input[..len]));
                }
            }
        }
    }
}
