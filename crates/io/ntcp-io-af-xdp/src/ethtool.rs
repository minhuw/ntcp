// ethtool channel counts, RSS config/fields, and RX classification rules via SIOCETHTOOL.

use std::{ffi::c_void, io, mem::size_of, net::Ipv4Addr, os::fd::{AsRawFd, OwnedFd}};

const ETHTOOL_GCHANNELS: u32 = 0x3c;
const ETHTOOL_GRXFH: u32 = 0x29;
const ETHTOOL_GRXCLSRLCNT: u32 = 0x2e;
const ETHTOOL_GRXCLSRLALL: u32 = 0x30;
const ETHTOOL_SRXCLSRLDEL: u32 = 0x31;
const ETHTOOL_SRXCLSRLINS: u32 = 0x32;
const ETHTOOL_GRSSH: u32 = 0x46;
const TCP_V4_FLOW: u32 = 0x01;
const IP_USER_FLOW: u32 = 0x0d;
const ETHER_FLOW: u32 = 0x12;
const ETH_RX_NFC_IP4: u8 = 1;
const RX_CLS_LOC_SPECIAL: u64 = 0x8000_0000;
const RX_CLS_LOC_ANY: u32 = 0xffff_ffff;
const ETH_RSS_HASH_TOP: u8 = 1 << 0;
const ETH_RSS_HASH_XOR: u8 = 1 << 1;
const ETH_RSS_HASH_CRC32: u8 = 1 << 2;
const RXH_XFRM_NO_CHANGE: u8 = 0xff;
const RXH_IP_SRC: u64 = 1 << 4;
const RXH_IP_DST: u64 = 1 << 5;
const RXH_L4_B_0_1: u64 = 1 << 6;
const RXH_L4_B_2_3: u64 = 1 << 7;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Match {
    Ipv4Destination(Ipv4Addr),
    EtherType(u16),
    TcpIpv4Destination { address: Ipv4Addr, port: u16, mask: u16 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rss {
    pub key: Vec<u8>,
    pub table: Vec<u32>,
    pub function: RssFunction,
    pub input_transform: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RssFields(pub u64);

impl RssFields {
    pub const SOURCE_ADDRESS: u64 = RXH_IP_SRC;
    pub const DESTINATION_ADDRESS: u64 = RXH_IP_DST;
    pub const SOURCE_PORT: u64 = RXH_L4_B_0_1;
    pub const DESTINATION_PORT: u64 = RXH_L4_B_2_3;

    pub fn addresses_and_ports(self) -> bool {
        self.0 == RXH_IP_SRC | RXH_IP_DST | RXH_L4_B_0_1 | RXH_L4_B_2_3
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RssFunction { Toeplitz, Xor, Crc32, Other(u8) }

impl RssFunction {
    fn from_hfunc(hfunc: u8) -> Self {
        match hfunc {
            ETH_RSS_HASH_TOP => Self::Toeplitz,
            ETH_RSS_HASH_XOR => Self::Xor,
            ETH_RSS_HASH_CRC32 => Self::Crc32,
            other => Self::Other(other),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FlowSpec {
    flow_type: u32,
    h_u: [u8; 52],
    h_ext: [u8; 20],
    m_u: [u8; 52],
    m_ext: [u8; 20],
    ring_cookie: u64,
    location: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rxnfc { cmd: u32, flow_type: u32, data: u64, fs: FlowSpec, rule_cnt: u32 }

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rxfh {
    cmd: u32,
    rss_context: u32,
    indir_size: u32,
    key_size: u32,
    hfunc: u8,
    input_xfrm: u8,
    rsvd8: [u8; 2],
    rsvd32: u32,
}

#[repr(C)]
struct Ifreq { name: [libc::c_char; libc::IFNAMSIZ], data: *mut c_void, _union_rest: [u8; 16] }

impl Rxnfc {
    fn new(cmd: u32) -> Self { Self { cmd, ..unsafe { std::mem::zeroed() } } }
}

fn spec(rule: Match, queue: u32, location: u32) -> FlowSpec {
    let mut s = FlowSpec {
        flow_type: 0,
        h_u: [0; 52],
        h_ext: [0; 20],
        m_u: [0; 52],
        m_ext: [0; 20],
        ring_cookie: u64::from(queue),
        location,
    };
    match rule {
        Match::Ipv4Destination(addr) => {
            s.flow_type = IP_USER_FLOW;
            s.h_u[4..8].copy_from_slice(&addr.octets());
            s.h_u[13] = ETH_RX_NFC_IP4;
            s.m_u[4..8].fill(0xff);
        }
        Match::EtherType(et) => {
            s.flow_type = ETHER_FLOW;
            s.h_u[12..14].copy_from_slice(&et.to_be_bytes());
            s.m_u[12..14].fill(0xff);
        }
        Match::TcpIpv4Destination { address, port, mask } => {
            s.flow_type = TCP_V4_FLOW;
            s.h_u[4..8].copy_from_slice(&address.octets());
            s.h_u[10..12].copy_from_slice(&port.to_be_bytes());
            s.m_u[4..8].fill(0xff);
            s.m_u[10..12].copy_from_slice(&mask.to_be_bytes());
        }
    }
    s
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Placement { First, Last }

fn free_location(size: u32, used: &[u32], placement: Placement) -> Option<u32> {
    let free = |loc: &u32| !used.contains(loc);
    match placement {
        Placement::First => (0..size).find(free),
        Placement::Last => (0..size).rev().find(free),
    }
}

fn ioctl(socket: &OwnedFd, ifindex: u32, data: *mut c_void) -> io::Result<()> {
    let mut req = Ifreq { name: [0; libc::IFNAMSIZ], data, _union_rest: [0; 16] };
    if unsafe { libc::if_indextoname(ifindex, req.name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCETHTOOL as _, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn ioctl_ctx(socket: &OwnedFd, ifindex: u32, data: *mut c_void, what: &str) -> io::Result<()> {
    ioctl(socket, ifindex, data).map_err(|e| {
        let kind = if e.raw_os_error() == Some(libc::EOPNOTSUPP) { io::ErrorKind::Unsupported } else { e.kind() };
        io::Error::new(kind, format!("{what}: {e}"))
    })
}

pub(crate) fn rx_channels(socket: &OwnedFd, ifindex: u32) -> io::Result<u32> {
    let mut channels = [0u32; 9];
    channels[0] = ETHTOOL_GCHANNELS;
    ioctl_ctx(socket, ifindex, channels.as_mut_ptr().cast(), "ETHTOOL_GCHANNELS")?;
    Ok(channels[5].saturating_add(channels[8]))
}

pub(crate) fn rss(socket: &OwnedFd, ifindex: u32) -> io::Result<Option<Rss>> {
    let mut sizes = Rxfh { cmd: ETHTOOL_GRSSH, ..Rxfh::default() };
    match ioctl(socket, ifindex, (&mut sizes as *mut Rxfh).cast()) {
        Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => return Ok(None),
        Err(e) => return Err(io::Error::new(e.kind(), format!("ETHTOOL_GRSSH: {e}"))),
        Ok(()) => {}
    }
    if sizes.indir_size == 0 && sizes.key_size == 0 {
        return Ok(None);
    }
    let (header, table, key) = (size_of::<Rxfh>() / 4, sizes.indir_size as usize, sizes.key_size as usize);
    let mut buf = vec![0u32; header + table + key.div_ceil(4)];
    unsafe {
        buf.as_mut_ptr().cast::<Rxfh>().write(Rxfh {
            cmd: ETHTOOL_GRSSH,
            indir_size: sizes.indir_size,
            key_size: sizes.key_size,
            ..Rxfh::default()
        });
    }
    ioctl_ctx(socket, ifindex, buf.as_mut_ptr().cast(), "ETHTOOL_GRSSH")?;
    let reply = unsafe { buf.as_ptr().cast::<Rxfh>().read() };
    Ok(Some(decode_rss(&reply, &buf[header..], table, key)))
}

fn decode_rss(reply: &Rxfh, config: &[u32], table: usize, key: usize) -> Rss {
    Rss {
        key: config[table..].iter().flat_map(|w| w.to_ne_bytes()).take(key.min(reply.key_size as usize)).collect(),
        table: config[..table].to_vec(),
        function: RssFunction::from_hfunc(reply.hfunc),
        input_transform: if reply.input_xfrm == RXH_XFRM_NO_CHANGE { 0 } else { reply.input_xfrm },
    }
}

fn tcp4_fields_request() -> Rxnfc {
    Rxnfc { flow_type: TCP_V4_FLOW, ..Rxnfc::new(ETHTOOL_GRXFH) }
}

pub(crate) fn rss_tcp4_fields(socket: &OwnedFd, ifindex: u32) -> io::Result<Option<RssFields>> {
    let mut req = tcp4_fields_request();
    match ioctl(socket, ifindex, (&mut req as *mut Rxnfc).cast()) {
        Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => return Ok(None),
        Err(e) => return Err(io::Error::new(e.kind(), format!("ETHTOOL_GRXFH: {e}"))),
        Ok(()) => Ok(Some(RssFields(req.data))),
    }
}

pub(crate) fn insert(socket: &OwnedFd, ifindex: u32, rule: Match, queue: u32, placement: Placement) -> io::Result<u32> {
    let mut count = Rxnfc::new(ETHTOOL_GRXCLSRLCNT);
    ioctl_ctx(socket, ifindex, (&mut count as *mut Rxnfc).cast(), "ETHTOOL_GRXCLSRLCNT")?;
    let location = if count.data & RX_CLS_LOC_SPECIAL != 0 {
        RX_CLS_LOC_ANY
    } else {
        let mut buf = vec![0u64; (size_of::<Rxnfc>() + 4 * count.rule_cnt as usize).div_ceil(8)];
        let header = buf.as_mut_ptr().cast::<Rxnfc>();
        unsafe { header.write(Rxnfc { rule_cnt: count.rule_cnt, ..Rxnfc::new(ETHTOOL_GRXCLSRLALL) }); }
        ioctl_ctx(socket, ifindex, buf.as_mut_ptr().cast(), "ETHTOOL_GRXCLSRLALL")?;
        let (size, used) = unsafe {
            let returned = (*header).rule_cnt.min(count.rule_cnt) as usize;
            let size = ((*header).data & !RX_CLS_LOC_SPECIAL) as u32;
            (size, std::slice::from_raw_parts(buf.as_ptr().cast::<u8>().add(188).cast::<u32>(), returned))
        };
        free_location(size, used, placement)
            .ok_or_else(|| io::Error::new(io::ErrorKind::StorageFull, "no free RX classification rule location"))?
    };
    let mut req = Rxnfc { fs: spec(rule, queue, location), ..Rxnfc::new(ETHTOOL_SRXCLSRLINS) };
    req.flow_type = req.fs.flow_type;
    ioctl_ctx(socket, ifindex, (&mut req as *mut Rxnfc).cast(), "ETHTOOL_SRXCLSRLINS")?;
    Ok(req.fs.location)
}

pub(crate) fn delete(socket: &OwnedFd, ifindex: u32, location: u32) -> io::Result<()> {
    let mut req = Rxnfc::new(ETHTOOL_SRXCLSRLDEL);
    req.fs.location = location;
    ioctl_ctx(socket, ifindex, (&mut req as *mut Rxnfc).cast(), "ETHTOOL_SRXCLSRLDEL")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn layout_matches_uapi() {
        assert_eq!(
            (size_of::<FlowSpec>(), offset_of!(FlowSpec, h_u), offset_of!(FlowSpec, h_ext),
             offset_of!(FlowSpec, m_u), offset_of!(FlowSpec, m_ext),
             offset_of!(FlowSpec, ring_cookie), offset_of!(FlowSpec, location)),
            (168, 4, 56, 76, 128, 152, 160)
        );
        assert_eq!(
            (size_of::<Rxnfc>(), offset_of!(Rxnfc, flow_type), offset_of!(Rxnfc, data),
             offset_of!(Rxnfc, fs), offset_of!(Rxnfc, rule_cnt), size_of::<Ifreq>()),
            (192, 4, 8, 16, 184, 40)
        );
        assert_eq!(
            (size_of::<Rxfh>(), offset_of!(Rxfh, rss_context), offset_of!(Rxfh, indir_size),
             offset_of!(Rxfh, key_size), offset_of!(Rxfh, hfunc),
             offset_of!(Rxfh, input_xfrm), offset_of!(Rxfh, rsvd32)),
            (24, 4, 8, 12, 16, 17, 20)
        );
    }

    #[test]
    fn flow_specs_and_free_locations() {
        let tcp = spec(Match::TcpIpv4Destination { address: Ipv4Addr::new(10, 80, 0, 12), port: 0x1230, mask: 0xfff0 }, 2, 5);
        assert_eq!((tcp.flow_type, tcp.ring_cookie, tcp.location), (TCP_V4_FLOW, 2, 5));
        assert_eq!(tcp.h_u[..13], [0, 0, 0, 0, 10, 80, 0, 12, 0, 0, 0x12, 0x30, 0]);
        assert_eq!(tcp.m_u[..13], [0, 0, 0, 0, 255, 255, 255, 255, 0, 0, 0xff, 0xf0, 0]);
        assert!(tcp.h_u[13..].iter().chain(&tcp.m_u[13..]).chain(&tcp.h_ext).chain(&tcp.m_ext).all(|&b| b == 0));

        let ip = spec(Match::Ipv4Destination(Ipv4Addr::new(10, 80, 0, 12)), 3, 7);
        assert_eq!((ip.flow_type, ip.ring_cookie, ip.location), (IP_USER_FLOW, 3, 7));
        assert_eq!(ip.h_u[..16], [0, 0, 0, 0, 10, 80, 0, 12, 0, 0, 0, 0, 0, 1, 0, 0]);
        assert_eq!(ip.m_u[..16], [0, 0, 0, 0, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(ip.h_u[16..].iter().chain(&ip.m_u[16..]).all(|&b| b == 0));

        let arp = spec(Match::EtherType(0x0806), 0, RX_CLS_LOC_ANY);
        assert_eq!((arp.flow_type, &arp.h_u[12..14], &arp.m_u[12..14]), (ETHER_FLOW, &[0x08, 0x06][..], &[0xff, 0xff][..]));
        let mut rest = arp.h_u.to_vec();
        rest.extend_from_slice(&arp.m_u);
        rest.drain(64..66);
        rest.drain(12..14);
        assert!(rest.iter().chain(&arp.h_ext).chain(&arp.m_ext).all(|&b| b == 0));

        use Placement::{First, Last};
        for (size, used, p, exp) in [
            (4, &[][..], Last, Some(3)), (4, &[3, 1], Last, Some(2)), (4, &[3, 2], Last, Some(1)),
            (2, &[0, 1], Last, None), (0, &[], Last, None),
            (4, &[], First, Some(0)), (4, &[0, 2], First, Some(1)), (4, &[1, 0], First, Some(2)),
            (2, &[1, 0], First, None), (0, &[], First, None),
        ] {
            assert_eq!(free_location(size, used, p), exp);
        }
    }

    #[test]
    fn rss_decode_fields_and_loopback() {
        let reply = Rxfh { cmd: ETHTOOL_GRSSH, indir_size: 4, key_size: 6, hfunc: ETH_RSS_HASH_TOP, ..Rxfh::default() };
        let key = [0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b];
        let cfg = [0, 1, 0, 1, u32::from_ne_bytes(key[..4].try_into().unwrap()), u32::from_ne_bytes([key[4], key[5], 0, 0])];
        assert_eq!(decode_rss(&reply, &cfg, 4, 6), Rss { key: key.to_vec(), table: vec![0, 1, 0, 1], function: RssFunction::Toeplitz, input_transform: 0 });
        let r2 = decode_rss(&Rxfh { key_size: 0, hfunc: 0, input_xfrm: 1, ..reply }, &cfg, 4, 6);
        assert_eq!((r2.key.is_empty(), r2.function, r2.input_transform), (true, RssFunction::Other(0), 1));
        let r3 = decode_rss(&Rxfh { hfunc: ETH_RSS_HASH_CRC32, input_xfrm: RXH_XFRM_NO_CHANGE, ..reply }, &cfg, 4, 6);
        assert_eq!((r3.function, r3.input_transform), (RssFunction::Crc32, 0));
        for xfrm in [2u8, 1 << 5] {
            assert_eq!(decode_rss(&Rxfh { input_xfrm: xfrm, ..reply }, &cfg, 4, 6).input_transform, xfrm);
        }

        let req = tcp4_fields_request();
        let bytes: [u8; 16] = unsafe { std::ptr::from_ref(&req).cast::<[u8; 16]>().read() };
        let mut expected = [0; 16];
        expected[..4].copy_from_slice(&0x29u32.to_ne_bytes());
        expected[4..8].copy_from_slice(&1u32.to_ne_bytes());
        assert_eq!(bytes, expected);
        let fields = RssFields(0xf0);
        assert!(fields.addresses_and_ports());
        assert_eq!(fields.0, RssFields::SOURCE_ADDRESS | RssFields::DESTINATION_ADDRESS | RssFields::SOURCE_PORT | RssFields::DESTINATION_PORT);
        for bad in [RXH_IP_SRC | RXH_IP_DST, 0xf0 | (1 << 3), 0] {
            assert!(!RssFields(bad).addresses_and_ports());
        }

        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        assert!(raw >= 0);
        let sock = unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw) };
        let lo = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        assert_ne!(lo, 0);
        assert_eq!((rss(&sock, lo).unwrap(), rss_tcp4_fields(&sock, lo).unwrap()), (None, None));
    }
}
