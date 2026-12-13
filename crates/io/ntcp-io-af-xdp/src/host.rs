//! Opt-in AF_XDP host: attaches an XDP program (`steer.bpf.c`), tracks IPv4
//! addresses, optionally installs ethtool ntuple rules, and hands out per-queue
//! `HostedQueue`s. Program detaches on last handle drop; rules delete on drop.

use crate::{
    AfXdp, Config, Rss, RssFields,
    ethtool::{self, Placement},
};
use std::{
    ffi::{CString, c_char, c_int, c_void},
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    ptr::NonNull,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[repr(C)]
struct BpfObject { _private: [u8; 0] }
#[repr(C)]
struct BpfMap { _private: [u8; 0] }
#[repr(C)]
struct BpfProgram { _private: [u8; 0] }

// struct bpf_link_create_opts up to `flags`; explicit `_zero` guarantees zeroed
// padding bytes required by libbpf OPTS_ZEROED.
#[repr(C)]
struct LinkCreateOpts { sz: usize, flags: u32, _zero: u32 }
impl LinkCreateOpts {
    fn new(flags: u32) -> Self { Self { sz: size_of::<Self>(), flags, _zero: 0 } }
}

unsafe extern "C" {
    fn bpf_object__open_mem(buffer: *const c_void, size: usize, opts: *const c_void) -> *mut BpfObject;
    fn bpf_object__find_map_by_name(object: *const BpfObject, name: *const c_char) -> *mut BpfMap;
    fn bpf_object__find_program_by_name(object: *const BpfObject, name: *const c_char) -> *mut BpfProgram;
    fn bpf_map__set_max_entries(map: *mut BpfMap, entries: u32) -> c_int;
    fn bpf_object__load(object: *mut BpfObject) -> c_int;
    fn bpf_object__close(object: *mut BpfObject);
    fn bpf_map__fd(map: *const BpfMap) -> c_int;
    fn bpf_program__fd(program: *const BpfProgram) -> c_int;
    fn bpf_link_create(program: c_int, target: c_int, attach_type: u32, opts: *const LinkCreateOpts) -> c_int;
    fn bpf_map_update_elem(map: c_int, key: *const c_void, value: *const c_void, flags: u64) -> c_int;
    fn bpf_map_delete_elem(map: c_int, key: *const c_void) -> c_int;
    fn bpf_map_lookup_elem(map: c_int, key: *const c_void, value: *mut c_void) -> c_int;
    fn libbpf_num_possible_cpus() -> c_int;
}

const BPF_XDP: u32 = 37;
const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
const BPF_ANY: u64 = 0;
const BPF_NOEXIST: u64 = 1;
const IFLA_ADDRESS: u16 = 1;
const IFLA_NUM_RX_QUEUES: u16 = 32;
const ETH_P_ARP: u16 = 0x0806;

#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);
static OBJECT: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/steer.bpf.o")));

fn bpf_result(context: &str, result: c_int) -> io::Result<c_int> {
    if result < 0 {
        let error = io::Error::from_raw_os_error(-result);
        return Err(io::Error::new(error.kind(), format!("{context}: {error}")));
    }
    Ok(result)
}

fn bpf_pointer<T>(context: &str, pointer: *mut T) -> io::Result<NonNull<T>> {
    NonNull::new(pointer).ok_or_else(|| {
        let error = io::Error::last_os_error();
        io::Error::new(error.kind(), format!("{context}: {error}"))
    })
}

fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
    let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if raw < 0 { return Err(io::Error::last_os_error()); }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

struct Object(NonNull<BpfObject>);
impl Object {
    fn open() -> io::Result<Self> {
        let obj = unsafe { bpf_object__open_mem(OBJECT.0.as_ptr().cast(), OBJECT.0.len(), std::ptr::null()) };
        bpf_pointer("bpf_object__open_mem", obj).map(Self)
    }
    fn map(&self, name: &str) -> io::Result<NonNull<BpfMap>> {
        let name = CString::new(name).unwrap();
        bpf_pointer("bpf_object__find_map_by_name", unsafe { bpf_object__find_map_by_name(self.0.as_ptr(), name.as_ptr()) })
    }
    fn program(&self) -> io::Result<NonNull<BpfProgram>> {
        bpf_pointer("bpf_object__find_program_by_name", unsafe { bpf_object__find_program_by_name(self.0.as_ptr(), c"ntcp_steer".as_ptr()) })
    }
}
impl Drop for Object {
    fn drop(&mut self) { unsafe { bpf_object__close(self.0.as_ptr()) }; }
}

struct Loaded { program: OwnedFd, addresses: OwnedFd, sockets: OwnedFd, unsteered: OwnedFd }
impl Loaded {
    fn load(queues: u32) -> io::Result<Self> {
        let object = Object::open()?;
        for name in ["ntcp_addresses", "ntcp_sockets"] {
            bpf_result("bpf_map__set_max_entries", unsafe { bpf_map__set_max_entries(object.map(name)?.as_ptr(), queues) })?;
        }
        bpf_result("bpf_object__load", unsafe { bpf_object__load(object.0.as_ptr()) })?;
        let map_fd = |name| duplicate(bpf_result("bpf_map__fd", unsafe { bpf_map__fd(object.map(name)?.as_ptr()) })?);
        let program = duplicate(bpf_result("bpf_program__fd", unsafe { bpf_program__fd(object.program()?.as_ptr()) })?)?;
        Ok(Self {
            program,
            addresses: map_fd("ntcp_addresses")?,
            sockets: map_fd("ntcp_sockets")?,
            unsteered: map_fd("ntcp_unsteered")?,
        })
    }
}

fn update(map: &OwnedFd, key: &[u8], value: &[u8], flags: u64) -> c_int {
    unsafe { bpf_map_update_elem(map.as_raw_fd(), key.as_ptr().cast(), value.as_ptr().cast(), flags) }
}
fn delete(map: &OwnedFd, key: &[u8]) -> c_int {
    unsafe { bpf_map_delete_elem(map.as_raw_fd(), key.as_ptr().cast()) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XdpMode { Native, Generic }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortConfig {
    pub interface: String,
    pub mode: XdpMode,
    pub frame_size: u32,
    pub frame_count: u32,
    pub ring_size: u32,
    pub headroom: u32,
    pub mtu: u32,
}

impl PortConfig {
    pub fn new(interface: impl Into<String>) -> Self {
        Self { interface: interface.into(), mode: XdpMode::Native, frame_size: 2048, frame_count: 16384, ring_size: 1024, headroom: 0, mtu: 1500 }
    }
}

struct PortInner {
    // Drop order: link first (detaches XDP program), then maps.
    _link: OwnedFd,
    addresses: OwnedFd,
    sockets: OwnedFd,
    unsteered: OwnedFd,
    control: OwnedFd,
    ifindex: u32,
    mode: XdpMode,
    taken: Box<[AtomicBool]>,
    socket: Config,
}

/// XDP program attached to one interface; detached when the port and all derived handles drop.
pub struct Port { inner: Arc<PortInner> }

impl Port {
    pub fn attach(config: PortConfig) -> io::Result<Port> {
        let name = CString::new(config.interface.as_str())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
        let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if ifindex == 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(error.kind(), format!("interface {}: {error}", config.interface)));
        }
        let socket = Config {
            ifindex,
            queue_id: 0,
            frame_size: config.frame_size,
            frame_count: config.frame_count,
            ring_size: config.ring_size,
            headroom: config.headroom,
            mtu: config.mtu,
        };
        socket.validate()?;
        let queues = rx_queues(ifindex)?;
        let loaded = Loaded::load(queues)?;
        let flags = match config.mode { XdpMode::Native => XDP_FLAGS_DRV_MODE, XdpMode::Generic => XDP_FLAGS_SKB_MODE };
        let opts = LinkCreateOpts::new(flags);
        let link = bpf_result(
            &format!("attach XDP program to {} ({:?})", config.interface, config.mode),
            unsafe { bpf_link_create(loaded.program.as_raw_fd(), ifindex as c_int, BPF_XDP, &opts) },
        )?;
        let link = unsafe { OwnedFd::from_raw_fd(link) };
        let control = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if control < 0 { return Err(io::Error::last_os_error()); }
        let control = unsafe { OwnedFd::from_raw_fd(control) };
        Ok(Port {
            inner: Arc::new(PortInner {
                _link: link,
                addresses: loaded.addresses,
                sockets: loaded.sockets,
                unsteered: loaded.unsteered,
                control,
                ifindex,
                mode: config.mode,
                taken: (0..queues).map(|_| AtomicBool::new(false)).collect(),
                socket,
            }),
        })
    }

    pub fn ifindex(&self) -> u32 { self.inner.ifindex }
    pub fn mode(&self) -> XdpMode { self.inner.mode }
    pub fn queues(&self) -> u32 { self.inner.taken.len() as u32 }
    pub fn enabled_queues(&self) -> io::Result<u32> { ethtool::rx_channels(&self.inner.control, self.inner.ifindex) }
    pub fn rss(&self) -> io::Result<Option<Rss>> { ethtool::rss(&self.inner.control, self.inner.ifindex) }
    pub fn rss_tcp4_fields(&self) -> io::Result<Option<RssFields>> { ethtool::rss_tcp4_fields(&self.inner.control, self.inner.ifindex) }
    pub fn unsteered(&self) -> io::Result<u64> { unsteered(&self.inner.unsteered) }

    pub fn mac_address(&self) -> io::Result<[u8; 6]> {
        ntcp_io::linux::with_link(self.inner.ifindex, |attrs| {
            ntcp_io::linux::attribute(attrs, IFLA_ADDRESS)?
                .and_then(|b| <[u8; 6]>::try_from(b).ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "interface has no MAC address"))
        })
    }

    pub fn add_ipv4(&self, address: Ipv4Addr) -> io::Result<Address> {
        let result = update(&self.inner.addresses, &address.octets(), &[1], BPF_NOEXIST);
        if result == -libc::EEXIST {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{address} already added")));
        }
        if result == -libc::E2BIG {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "address map full: one address per RX queue"));
        }
        bpf_result("add address", result)?;
        Ok(Address { port: self.inner.clone(), address })
    }

    pub fn steer_ipv4(&self, address: Ipv4Addr, queue: u32) -> io::Result<Rule> {
        self.steer(ethtool::Match::Ipv4Destination(address), queue, Placement::Last)
    }

    pub fn steer_arp(&self, queue: u32) -> io::Result<Rule> {
        self.steer(ethtool::Match::EtherType(ETH_P_ARP), queue, Placement::Last)
    }

    pub fn steer_tcp_port(&self, address: Ipv4Addr, port: u16, mask: u16, queue: u32) -> io::Result<Rule> {
        if port & !mask != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "TCP port has bits outside its mask"));
        }
        self.steer(ethtool::Match::TcpIpv4Destination { address, port, mask }, queue, Placement::First)
    }

    fn steer(&self, rule: ethtool::Match, queue: u32, placement: Placement) -> io::Result<Rule> {
        if queue >= self.queues() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "steering target queue out of range"));
        }
        let location = ethtool::insert(&self.inner.control, self.inner.ifindex, rule, queue, placement)?;
        Ok(Rule { port: self.inner.clone(), location })
    }

    pub fn take_queue(&self, index: u32) -> io::Result<QueueHandle> {
        let taken = self.inner.taken.get(index as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "queue index out of range"))?;
        if taken.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "queue already taken"));
        }
        Ok(QueueHandle { claim: Claim { port: self.inner.clone(), queue: index } })
    }
}

fn rx_queues(ifindex: u32) -> io::Result<u32> {
    ntcp_io::linux::with_link(ifindex, |attrs| {
        Ok(ntcp_io::linux::attribute(attrs, IFLA_NUM_RX_QUEUES)?
            .and_then(|b| b.try_into().ok())
            .map(u32::from_ne_bytes))
    })?
    .filter(|&n| n != 0)
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "interface reports no RX queue count"))
}

fn unsteered(map: &OwnedFd) -> io::Result<u64> {
    let cpus = bpf_result("libbpf_num_possible_cpus", unsafe { libbpf_num_possible_cpus() })?;
    let mut values = vec![0u64; cpus as usize];
    let rc = unsafe { bpf_map_lookup_elem(map.as_raw_fd(), (&0u32 as *const u32).cast(), values.as_mut_ptr().cast()) };
    bpf_result("read unsteered count", rc)?;
    Ok(values.iter().sum())
}

pub struct Address { port: Arc<PortInner>, address: Ipv4Addr }
impl Address { pub fn address(&self) -> Ipv4Addr { self.address } }
impl Drop for Address { fn drop(&mut self) { delete(&self.port.addresses, &self.address.octets()); } }

pub struct Rule { port: Arc<PortInner>, location: u32 }
impl Rule { pub fn location(&self) -> u32 { self.location } }
impl Drop for Rule { fn drop(&mut self) { let _ = ethtool::delete(&self.port.control, self.port.ifindex, self.location); } }

struct Claim { port: Arc<PortInner>, queue: u32 }
impl Drop for Claim { fn drop(&mut self) { self.port.taken[self.queue as usize].store(false, Ordering::Release); } }

pub struct QueueHandle { claim: Claim }
impl QueueHandle {
    pub fn queue(&self) -> u32 { self.claim.queue }
    pub fn attach(self) -> io::Result<HostedQueue> {
        let port = &self.claim.port;
        let io = AfXdp::new(Config { queue_id: self.claim.queue, ..port.socket })?;
        bpf_result(
            "register AF_XDP socket",
            update(&port.sockets, &self.claim.queue.to_ne_bytes(), &io.as_raw_fd().to_ne_bytes(), BPF_ANY),
        )?;
        Ok(HostedQueue { io, claim: self.claim })
    }
}

pub struct HostedQueue {
    // Drop order: unregister (Drop), close socket, then release queue claim.
    io: AfXdp,
    claim: Claim,
}
impl HostedQueue {
    pub fn queue(&self) -> u32 { self.claim.queue }
    pub fn ifindex(&self) -> u32 { self.claim.port.ifindex }
}
impl Drop for HostedQueue {
    fn drop(&mut self) { delete(&self.claim.port.sockets, &self.claim.queue.to_ne_bytes()); }
}

ntcp_io::delegate_packet_io!(impl PacketIo for HostedQueue => io);

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" {
        fn bpf_map__type(map: *const BpfMap) -> u32;
        fn bpf_map__key_size(map: *const BpfMap) -> u32;
        fn bpf_map__value_size(map: *const BpfMap) -> u32;
        fn bpf_map__max_entries(map: *const BpfMap) -> u32;
        fn bpf_program__type(program: *const BpfProgram) -> u32;
        fn bpf_prog_test_run_opts(program: c_int, opts: *mut TestRunOpts) -> c_int;
    }

    #[repr(C)]
    struct TestRunOpts {
        sz: usize,
        data_in: *const c_void,
        data_out: *mut c_void,
        data_size_in: u32,
        data_size_out: u32,
        ctx_in: *const c_void,
        ctx_out: *mut c_void,
        ctx_size_in: u32,
        ctx_size_out: u32,
        retval: u32,
        repeat: i32,
        duration: u32,
        flags: u32,
        cpu: u32,
        batch_size: u32,
    }

    #[test]
    fn embedded_program_maps_and_opts_layout() {
        let object = Object::open().unwrap();
        unsafe {
            assert_eq!(bpf_program__type(object.program().unwrap().as_ptr()), 6);
            for (name, kind, key, val) in [
                ("ntcp_addresses", 1, 4, 1),
                ("ntcp_sockets", 17, 4, 4),
                ("ntcp_unsteered", 6, 4, 8),
            ] {
                let map = object.map(name).unwrap().as_ptr();
                assert_eq!((bpf_map__type(map), bpf_map__key_size(map), bpf_map__value_size(map)), (kind, key, val), "{name}");
            }
            let map = object.map("ntcp_addresses").unwrap().as_ptr();
            assert_eq!((bpf_map__set_max_entries(map, 8), bpf_map__max_entries(map)), (0, 8));
        }
        assert!(object.map("missing").is_err());

        // libbpf checks OPTS_ZEROED bytewise; verify no implicit padding & zeroed trailing field.
        assert_eq!(size_of::<LinkCreateOpts>(), size_of::<usize>() + 2 * size_of::<u32>());
        assert_eq!(size_of::<TestRunOpts>(), size_of::<usize>() + 4 * size_of::<*const c_void>() + 10 * size_of::<u32>());
        let mut slot = std::mem::MaybeUninit::<LinkCreateOpts>::uninit();
        unsafe { slot.as_mut_ptr().write_bytes(0xaa, 1) };
        slot.write(LinkCreateOpts::new(XDP_FLAGS_DRV_MODE));
        let bytes = unsafe { std::slice::from_raw_parts(slot.as_ptr().cast::<u8>(), size_of::<LinkCreateOpts>()) };
        let mut expected = size_of::<LinkCreateOpts>().to_ne_bytes().to_vec();
        expected.extend_from_slice(&XDP_FLAGS_DRV_MODE.to_ne_bytes());
        expected.extend_from_slice(&[0; 4]);
        assert_eq!(bytes, expected);
        let rc = unsafe { bpf_link_create(-1, 1, BPF_XDP, slot.as_ptr()) };
        assert!([-libc::EBADF, -libc::EPERM].contains(&rc), "bpf_link_create: {rc}");
    }

    fn run(program: &OwnedFd, frame: &[u8]) -> u32 {
        let mut out = [0u8; 256];
        let mut opts = TestRunOpts {
            sz: size_of::<TestRunOpts>(),
            data_in: frame.as_ptr().cast(),
            data_out: out.as_mut_ptr().cast(),
            data_size_in: frame.len() as u32,
            data_size_out: out.len() as u32,
            ctx_in: std::ptr::null(),
            ctx_out: std::ptr::null_mut(),
            ctx_size_in: 0,
            ctx_size_out: 0,
            retval: u32::MAX,
            repeat: 1,
            duration: 0,
            flags: 0,
            cpu: 0,
            batch_size: 0,
        };
        bpf_result("bpf_prog_test_run_opts", unsafe { bpf_prog_test_run_opts(program.as_raw_fd(), &mut opts) }).unwrap();
        opts.retval
    }

    fn eth(et: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&et.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }
    fn ipv4(dst: [u8; 4]) -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1];
        h.extend_from_slice(&dst);
        eth(0x0800, &h)
    }
    fn arp(target: [u8; 4], plen: u8) -> Vec<u8> {
        let mut b = vec![0, 1, 8, 0, 6, plen, 0, 1, 2, 0, 0, 0, 0, 2, 10, 0, 0, 1];
        b.extend_from_slice(&[0; 6]);
        b.extend_from_slice(&target);
        eth(0x0806, &b)
    }

    #[test]
    #[ignore = "requires CAP_BPF and CAP_NET_ADMIN (BPF_PROG_LOAD, BPF_PROG_TEST_RUN)"]
    fn program_verdicts() {
        const XDP_DROP: u32 = 1;
        const XDP_PASS: u32 = 2;
        let loaded = Loaded::load(1).unwrap();
        let (ours, other) = ([10, 80, 0, 12], [10, 80, 0, 13]);
        assert_eq!((update(&loaded.addresses, &ours, &[1], BPF_NOEXIST), update(&loaded.addresses, &other, &[1], BPF_NOEXIST)), (0, -libc::E2BIG));
        let count = || unsteered(&loaded.unsteered).unwrap();
        assert_eq!((count(), run(&loaded.program, &ipv4(ours)), run(&loaded.program, &arp(ours, 4)), count()), (0, XDP_DROP, XDP_DROP, 2));
        let (mut trunc, mut arp_trunc, mut tagged, mut ipv6) = (ipv4(ours), arp(ours, 4), ipv4(ours), ipv4(ours));
        trunc.pop();
        arp_trunc.pop();
        tagged.splice(12..12, [0x81, 0x00, 0x00, 0x01]);
        ipv6[12..14].copy_from_slice(&[0x86, 0xdd]);
        for frame in [ipv4(other), arp(other, 4), arp(ours, 16), trunc, arp_trunc, tagged, ipv6, eth(0x0800, &[])] {
            assert_eq!(run(&loaded.program, &frame), XDP_PASS, "{frame:02x?}");
        }
        assert_eq!((count(), delete(&loaded.addresses, &ours), run(&loaded.program, &ipv4(ours)), count()), (2, 0, XDP_PASS, 2));
    }
}
