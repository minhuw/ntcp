use ntcp_io::{TcpSegmentationCapabilities, TcpSegmentationError as Error, validate_tso_header};

pub(crate) fn validate(p: &[u8], mss: usize, caps: TcpSegmentationCapabilities) -> Result<(u16, u16), Error> {
    validate_header(p, p.len(), mss, caps)
}

pub(crate) fn validate_header(p: &[u8], total_len: usize, mss: usize, caps: TcpSegmentationCapabilities) -> Result<(u16, u16), Error> {
    validate_tso_header(p, total_len, mss, caps, true)
}

pub(crate) fn psh_on_last_segment(driver: &str) -> bool {
    matches!(driver, "mlx5_pci" | "mlx5_auxiliary")
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn packet(v6: bool, payload: usize) -> Vec<u8> { with_options(v6, &[], payload) }

    fn with_options(v6: bool, options: &[u8], payload: usize) -> Vec<u8> {
        let (l3, l4) = (if v6 { 40 } else { 20 }, 20 + options.len());
        let mut p = vec![0; 14 + l3 + l4 + payload];
        p[12..14].copy_from_slice(&(if v6 { 0x86ddu16 } else { 0x0800 }).to_be_bytes());
        if v6 {
            (p[14], p[20]) = (0x60, 6);
            p[18..20].copy_from_slice(&((l4 + payload) as u16).to_be_bytes());
        } else {
            (p[14], p[23]) = (0x45, 6);
            p[16..18].copy_from_slice(&((20 + l4 + payload) as u16).to_be_bytes());
        }
        (p[14 + l3 + 12], p[14 + l3 + 13]) = ((l4 as u8 / 4) << 4, 0x10);
        p[14 + l3 + 20..14 + l3 + l4].copy_from_slice(options);
        p
    }

    const TIMESTAMPS: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 9];
    const CAPS: TcpSegmentationCapabilities = TcpSegmentationCapabilities {
        max_aggregate_len: 65535, max_segments: 64, max_wire_bytes: 100000,
        local_ip_mtu: 1500, allow_psh: false, allow_cwr: false,
    };

    #[test]
    fn headers_bounds_and_flags() {
        let small = packet(false, 2);
        assert!(validate(&small, 1, TcpSegmentationCapabilities { max_wire_bytes: 119, ..CAPS }).is_err());
        assert!(validate(&small, 1, TcpSegmentationCapabilities { max_wire_bytes: 120, ..CAPS }).is_ok());
        assert!(validate(&packet(false, 0), 1, CAPS).is_err() && validate(&packet(false, 65535 - 54), 1400, CAPS).is_ok() && validate(&packet(false, 65536 - 54), 1400, CAPS).is_err());
        let mut flags = packet(false, 3000);
        for f in [0x01, 0x02, 0x04, 0x08, 0x20, 0x80] {
            flags[47] = 0x10 | f;
            assert!(matches!(validate(&flags, 1400, CAPS), Err(Error::Unsupported)));
        }
        flags[47] = 0x10 | 0x40;
        assert_eq!(validate(&flags, 1400, CAPS).unwrap(), (20, 20));
        for ecn in [1u8, 2] {
            let mut ect4 = packet(false, 3000);
            ect4[15] = ecn;
            assert_eq!(validate(&ect4, 1400, CAPS).unwrap(), (20, 20));
            let mut ect6 = packet(true, 3000);
            ect6[15] = ecn << 4;
            assert_eq!(validate(&ect6, 1400, CAPS).unwrap(), (40, 20));
        }
        for (off, val) in [(14, 0x46), (15, 3), (20, 0x20), (21, 1), (24, 1)] {
            let mut bad = packet(false, 3000);
            bad[off] = val;
            assert!(validate(&bad, 1400, CAPS).is_err());
        }
        for (off, val) in [(15, 0x30), (20, 0)] {
            let mut bad = packet(true, 3000);
            bad[off] = val;
            assert!(matches!(validate(&bad, 1400, CAPS), Err(Error::Unsupported)));
        }
        for v6 in [false, true] {
            let (p, tcp) = (packet(v6, 3000), if v6 { 54 } else { 34 });
            assert_eq!(validate(&p, 1400, CAPS).unwrap(), (if v6 { 40 } else { 20 }, 20));
            let mut ae = p.clone();
            ae[tcp + 12] = 0x51;
            assert_eq!(validate(&ae, 1400, CAPS).unwrap(), (if v6 { 40 } else { 20 }, 20));
            for mss in [0, usize::MAX, 1500, 1] { assert!(validate(&p, mss, CAPS).is_err()); }
            for c in [
                TcpSegmentationCapabilities { max_segments: 2, ..CAPS },
                TcpSegmentationCapabilities { max_wire_bytes: 3000, ..CAPS },
                TcpSegmentationCapabilities { max_aggregate_len: 3000, ..CAPS },
            ] { assert!(validate(&p, 1400, c).is_err()); }
            for len in 0..p.len() { assert!(validate(&p[..len], 1400, CAPS).is_err()); }
            for (off, val) in [(tcp + 12, 0x40), (tcp + 12, 0x52), (tcp + 12, 0x54), (tcp + 12, 0x58), (tcp + 13, 0x18), (tcp + 16, 1), (tcp + 18, 1), (14, 0)] {
                let mut bad = p.clone();
                bad[off] = val;
                assert!(validate(&bad, 1400, CAPS).is_err());
            }
            let mut wrap = p.clone();
            wrap[tcp + 4..tcp + 8].fill(255);
            assert!(validate(&wrap, 1400, CAPS).is_ok());
        }
    }

    #[test]
    fn psh_fin_and_driver_capability() {
        let psh = TcpSegmentationCapabilities { allow_psh: true, ..CAPS };
        let cwr = TcpSegmentationCapabilities { allow_cwr: true, ..psh };
        for v6 in [false, true] {
            let (tcp, mut p) = (if v6 { 54 } else { 34 }, with_options(v6, &TIMESTAMPS, 3000));
            for (flags, ok_base, ok_psh, ok_cwr) in [
                (0x10, true, true, true), (0x50, true, true, true),
                (0x18, false, true, true), (0x11, false, true, true), (0x19, false, true, true), (0x59, false, true, true),
                (0x90, false, false, true), (0x99, false, false, true), (0xd0, false, false, true), (0xd9, false, false, true),
                (0x00, false, false, false), (0x01, false, false, false), (0x08, false, false, false), (0x09, false, false, false),
                (0x12, false, false, false), (0x14, false, false, false), (0x1b, false, false, false), (0x30, false, false, false), (0x80, false, false, false),
            ] {
                p[tcp + 13] = flags;
                for (caps, allowed) in [(CAPS, ok_base), (psh, ok_psh), (cwr, ok_cwr)] {
                    match validate(&p, 1400, caps) {
                        Ok(lens) => assert!(allowed && lens == (if v6 { 40 } else { 20 }, 32)),
                        Err(Error::Unsupported) => assert!(!allowed),
                        Err(e) => panic!("{flags:#x}: {e:?}"),
                    }
                }
            }
        }
        for n in ["mlx5_pci", "mlx5_auxiliary"] { assert!(psh_on_last_segment(n)); }
        for n in ["net_mlx5", "mlx5", "mlx5_pci ", "MLX5_PCI", "mlx4_pci", "net_mlx4", "net_ring", "net_null", "net_tap", "net_ice", "net_i40e", "net_ixgbe", "net_virtio", ""] {
            assert!(!psh_on_last_segment(n));
        }
    }

    #[test]
    fn tcp_options_and_split_header_validation() {
        let maximum: Vec<u8> = TIMESTAMPS.into_iter().chain([1, 1, 5, 26]).chain(1..=24).collect();
        assert_eq!(maximum.len(), 40);
        for v6 in [false, true] {
            let (l3, tcp) = (if v6 { 40 } else { 20 }, if v6 { 54 } else { 34 });
            for options in [&TIMESTAMPS[..], &maximum] {
                let (l4, p) = (20 + options.len(), with_options(v6, options, 3000));
                assert_eq!((p[tcp + 12] >> 4, validate(&p, 1400, CAPS).unwrap()), (l4 as u8 / 4, (l3 as u16, l4 as u16)));
                let mss = 1500 - l3 - l4;
                assert!(validate(&p, mss, CAPS).is_ok() && matches!(validate(&p, mss + 1, CAPS), Err(Error::InvalidInput)));
                for f in [0x01, 0x02, 0x04, 0x08, 0x20, 0x80] {
                    let mut bad = p.clone();
                    bad[tcp + 13] |= f;
                    assert!(matches!(validate(&bad, 1400, CAPS), Err(Error::Unsupported)));
                }
                let mut ece = p.clone();
                ece[tcp + 13] |= 0x40;
                assert_eq!(validate(&ece, 1400, CAPS).unwrap(), (l3 as u16, l4 as u16));
            }
            let small = with_options(v6, &TIMESTAMPS, 2);
            let wire = 2 * (small.len() - 1);
            assert!(validate(&small, 1, TcpSegmentationCapabilities { max_wire_bytes: wire - 1, ..CAPS }).is_err());
            assert!(validate(&small, 1, TcpSegmentationCapabilities { max_wire_bytes: wire, ..CAPS }).is_ok());

            let mut p = with_options(v6, &TIMESTAMPS, 28);
            for off in [0, 1, 2, 3, 4, 15] { p[tcp + 12] = off << 4; assert!(matches!(validate(&p, 10, CAPS), Err(Error::InvalidInput))); }
            p[tcp + 12] = 14 << 4;
            assert_eq!(validate(&p, 10, CAPS).unwrap(), (l3 as u16, 56));
            for (opts, unsup) in [([1, 1, 2, 0], false), ([1, 1, 1, 8], false), ([1, 1, 3, 3], false), ([1, 2, 1, 1], false), ([19, 18, 0, 0], true), ([29, 4, 0, 0], true)] {
                assert!(matches!(validate(&with_options(v6, &opts, 30), 10, CAPS), Err(Error::Unsupported) if unsup) || matches!(validate(&with_options(v6, &opts, 30), 10, CAPS), Err(Error::InvalidInput) if !unsup));
            }
            for opts in [[0, 19, 29, 1], [1, 4, 2, 0], [1, 1, 1, 1]] { assert!(validate(&with_options(v6, &opts, 30), 10, CAPS).is_ok()); }

            let full = with_options(v6, &TIMESTAMPS, 4000);
            let hdr_len = 14 + l3 + 20 + TIMESTAMPS.len();
            let hdr = &full[..hdr_len];
            assert_eq!(validate_header(hdr, full.len(), 1400, CAPS).unwrap(), (l3 as u16, (20 + TIMESTAMPS.len()) as u16));
            let empty = with_options(v6, &TIMESTAMPS, 0);
            for (s, tot) in [(&hdr[..hdr_len - 1], full.len()), (&hdr[..53], full.len()), (&empty[..], empty.len()), (hdr, full.len() + 1)] {
                assert!(matches!(validate_header(s, tot, 1400, CAPS), Err(Error::InvalidInput)));
            }
        }
    }
}
