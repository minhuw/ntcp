// Partitioned IPv4 TCP flow ownership, cross-queue handoff inboxes,
// SO_REUSEPORT SYN redirects, and shared buffer memory across port workers.
use crate::{
    Error, Result,
    inbox::{Handed, Inbox},
    toeplitz::Toeplitz,
};
use std::{
    collections::{HashMap, hash_map::Entry},
    fs::File, io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    num::NonZeroU16, ops::{Range, RangeInclusive},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence},
    },
};

pub use crate::toeplitz::DEFAULT_KEY as DEFAULT_FLOW_KEY;

/// How members of a [`SharedFlows`] group partition IPv4 flows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FlowOwnership {
    /// Each member owns flows addressed to its distinct local IPv4 address.
    ByAddress,
    /// Members share one IPv4 address; RSS Toeplitz `key` and indirection `table` select owners.
    Hash { key: Vec<u8>, table: Vec<usize> },
    /// Like `Hash`, except local ports matching `prefix`/`prefix_mask` map directly by low bits.
    TaggedPorts { key: Vec<u8>, table: Vec<usize>, prefix: u16, prefix_mask: u16 },
}

/// Capacity limits and shared buffer-memory settings for [`SharedFlows::new`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedFlowLimits {
    /// Number of member slots (`0..members`).
    pub members: usize,
    /// Per-member handoff inbox capacity in packets.
    pub inbox_packets: usize,
    /// Preallocated byte capacity per inbox slot (at least the largest member IP packet).
    pub packet_bytes: usize,
    /// Max flows of each member's share concurrently held elsewhere via SYN redirect.
    pub redirected_flows: usize,
    /// Shared buffer-memory thresholds; `None` sums active members' thresholds.
    pub buffer_memory: Option<ntcp::BufferMemory>,
    /// Per-member reserve batch size (1 MiB default; `0` disables shared buffer memory).
    pub memory_batch_bytes: usize,
}

impl SharedFlowLimits {
    /// Limits with default shared buffer memory (sum of members, 1 MiB reserve batch).
    pub fn new(members: usize, inbox_packets: usize, packet_bytes: usize, redirected_flows: usize) -> Self {
        Self { members, inbox_packets, packet_bytes, redirected_flows, ..Self::default() }
    }
}

impl Default for SharedFlowLimits {
    fn default() -> Self {
        Self {
            members: 0, inbox_packets: 0, packet_bytes: 0, redirected_flows: 0,
            buffer_memory: None, memory_batch_bytes: ntcp::SharedBufferMemory::DEFAULT_BATCH,
        }
    }
}

/// Port-wide flow partition shared by per-queue `Network`s via `Network::with_shared_flows`.
#[derive(Clone)]
pub struct SharedFlows {
    shared: Arc<Shared>,
}

struct Shared {
    ownership: Ownership,
    limits: SharedFlowLimits,
    slots: Box<[Slot]>,
    registry: Mutex<Registry>,
    listened: Box<[AtomicU64]>,
    memory: Option<ntcp::SharedBufferMemory>,
}

enum Ownership {
    ByAddress,
    Hashed { key: Box<[u8]>, hash: Toeplitz, table: Box<[usize]>, tags: Option<Tags> },
}

struct Tags {
    prefix: u16,
    mask: u16,
    low: u16,
    members: usize,
}

impl Tags {
    fn new(prefix: u16, mask: u16, members: usize) -> Result<Self> {
        let low = members.checked_next_power_of_two().and_then(|n| u16::try_from(n - 1).ok());
        match low {
            Some(low) if mask != 0 && mask & low == 0 && prefix & !mask == 0 => {
                Ok(Self { prefix, mask, low, members })
            }
            _ => Err(Error::InvalidConfig(
                "a port tag is a prefix within a nonzero mask that spares the member bits",
            )),
        }
    }
    #[inline]
    fn member(&self, port: u16) -> Option<usize> {
        let member = usize::from(port & self.low);
        (port & self.mask == self.prefix && member < self.members).then_some(member)
    }
    fn rule(&self, member: usize) -> Option<PortRule> {
        (member < self.members).then(|| PortRule { value: self.prefix | member as u16, mask: self.mask | self.low })
    }
}

/// Bitmask rule `(value, mask)` describing one member's tagged local ports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PortRule {
    value: u16,
    mask: u16,
}

impl PortRule {
    pub(crate) fn first_in(self, ports: RangeInclusive<u16>) -> Option<u16> {
        let (start, end) = ports.into_inner();
        let near = start & !self.mask | self.value;
        let first = match (near ^ start).checked_ilog2() {
            None => start,
            Some(top) if near > start => near & !(!self.mask & ((1 << top) - 1)),
            Some(top) => {
                let carried = (start | self.mask | u16::MAX >> (15 - top)).checked_add(1)?;
                carried & !self.mask | self.value
            }
        };
        (first <= end).then_some(first)
    }
}

fn reserve_vec<T>(cap: usize) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap).map_err(|_| Error::Capacity)?;
    Ok(v)
}

fn reserve_with<T>(len: usize, f: impl FnMut() -> T) -> Result<Vec<T>> {
    let mut v = reserve_vec(len)?;
    v.resize_with(len, f);
    Ok(v)
}

fn hashed_ownership(key: Vec<u8>, table: Vec<usize>, tag: Option<(u16, u16)>, members: usize) -> Result<Ownership> {
    if !table.len().is_power_of_two() || table.iter().any(|&m| m >= members) {
        return Err(Error::InvalidConfig("a flow table has a power-of-two length and names members"));
    }
    let hash = Toeplitz::new(&key).ok_or(Error::InvalidConfig("a flow key covers IPv4 addresses and ports"))?;
    let tags = tag.map(|(p, m)| Tags::new(p, m, members)).transpose()?;
    let table = match table[..] {
        [first, ..] if table.iter().all(|&m| m == first) => vec![first],
        _ => table,
    };
    Ok(Ownership::Hashed { key: key.into_boxed_slice(), hash, table: table.into_boxed_slice(), tags })
}

#[inline]
fn select(table: &[usize], toeplitz: &Toeplitz, hash: impl FnOnce(&Toeplitz) -> u32) -> usize {
    match table {
        [member] => *member,
        _ => table[hash(toeplitz) as usize & (table.len() - 1)],
    }
}

struct Slot {
    address: AtomicU64,
    held: AtomicUsize,
    redirected: Mutex<Redirected>,
    inbox: Inbox<Handoff>,
    wake: Wake,
    handoff_memory_waiting: AtomicBool,
    handoff_memory_woken: AtomicBool,
}

// Pre-reserved SipHash map bounded to `bound` flows; reserving 2*bound keeps load < 0.5
// so hashbrown rehashes in place without allocating on the packet path.
struct Redirected {
    map: HashMap<u64, usize>,
    bound: usize,
}

impl Redirected {
    fn new(bound: usize) -> Result<Self> {
        let mut map = HashMap::new();
        map.try_reserve(bound.checked_mul(2).ok_or(Error::Capacity)?).map_err(|_| Error::Capacity)?;
        Ok(Self { map, bound })
    }
    fn get(&self, key: u64) -> Option<usize> { self.map.get(&key).copied() }
    fn insert(&mut self, key: u64, member: usize) -> Result<usize> {
        if let Some(&holder) = self.map.get(&key) {
            return Ok(holder);
        }
        if self.map.len() == self.bound {
            return Err(Error::Capacity);
        }
        self.map.insert(key, member);
        Ok(member)
    }
    fn remove(&mut self, key: u64, member: usize) -> bool {
        match self.map.entry(key) {
            Entry::Occupied(e) if *e.get() == member => { e.remove(); true }
            _ => false,
        }
    }
    fn purge(&mut self, member: usize) { self.map.retain(|_, &mut m| m != member); }
}

#[inline]
fn flow_key(local: SocketAddrV4, remote: SocketAddrV4) -> u64 {
    u64::from(u32::from(*remote.ip())) << 32 | u64::from(remote.port()) << 16 | u64::from(local.port())
}

// Store-buffering wake state paired with `Inlet::begin` and `Member::woke` SeqCst fences.
#[derive(Default)]
#[repr(align(128))]
struct Wake {
    woken: AtomicBool,
    armed: AtomicBool,
    file: Mutex<Option<Arc<File>>>,
}

impl Wake {
    #[inline]
    fn wake(&self) {
        if !self.woken.load(Ordering::Relaxed)
            && !self.woken.swap(true, Ordering::Relaxed)
            && self.armed.load(Ordering::Relaxed)
            && let Some(file) = &*lock(&self.file)
        {
            let _ = (&**file).write(&1u64.to_ne_bytes());
        }
    }
}

struct Registry {
    listening: Vec<(u16, usize)>,
    reserved: usize,
    reassembly: Vec<Option<Option<usize>>>,
}

impl Registry {
    fn listeners(&self, port: u16) -> Range<usize> {
        let start = self.listening.partition_point(|&(p, _)| p < port);
        start..self.listening.partition_point(|&(p, _)| p <= port)
    }
    fn listen(&mut self, port: u16, member: usize, listened: &[AtomicU64]) {
        let at = self.listening.partition_point(|&entry| entry < (port, member));
        self.listening.insert(at, (port, member));
        listened[usize::from(port) / 64].fetch_or(1 << (port % 64), Ordering::Release);
    }
    fn unlisten(&mut self, port: u16, member: usize, listened: &[AtomicU64]) {
        if let Ok(at) = self.listening.binary_search(&(port, member)) {
            self.listening.remove(at);
            if self.listeners(port).is_empty() {
                listened[usize::from(port) / 64].fetch_and(!(1 << (port % 64)), Ordering::Release);
            }
        }
    }
}

const PACKET_BYTES: Error =
    Error::InvalidConfig("the packets of shared flows hold a member's largest IP packet");

#[inline]
fn present(address: Ipv4Addr) -> u64 { 1 << 32 | u64::from(u32::from(address)) }

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SharedFlows {
    pub fn new(ownership: FlowOwnership, limits: SharedFlowLimits) -> Result<Self> {
        if limits.members == 0 || limits.inbox_packets == 0 || limits.packet_bytes == 0 {
            return Err(Error::InvalidConfig("shared flows need members, inbox packets and packet octets"));
        }
        let ownership = match ownership {
            FlowOwnership::ByAddress => Ownership::ByAddress,
            FlowOwnership::Hash { key, table } => hashed_ownership(key, table, None, limits.members)?,
            FlowOwnership::TaggedPorts { key, table, prefix, prefix_mask } => {
                hashed_ownership(key, table, Some((prefix, prefix_mask)), limits.members)?
            }
        };
        let mut slots = reserve_vec(limits.members)?;
        for _ in 0..limits.members {
            slots.push(Slot {
                address: AtomicU64::new(0),
                held: AtomicUsize::new(0),
                redirected: Mutex::new(Redirected::new(limits.redirected_flows)?),
                inbox: Inbox::new(limits.inbox_packets, limits.packet_bytes)?,
                wake: Wake::default(),
                handoff_memory_waiting: AtomicBool::new(false),
                handoff_memory_woken: AtomicBool::new(false),
            });
        }
        let reassembly = reserve_with(limits.members, || None)?;
        let listened = reserve_with(1 << 10, AtomicU64::default)?;
        let memory = match limits.memory_batch_bytes {
            0 => None,
            batch => Some(
                ntcp::SharedBufferMemory::new(limits.members, limits.buffer_memory, batch)
                    .map_err(|_| Error::InvalidConfig("shared buffer memory needs low < pressure <= its cap"))?,
            ),
        };
        Ok(Self {
            shared: Arc::new(Shared {
                ownership,
                limits,
                slots: slots.into_boxed_slice(),
                registry: Mutex::new(Registry { listening: Vec::new(), reserved: 0, reassembly }),
                listened: listened.into_boxed_slice(),
                memory,
            }),
        })
    }
    pub fn limits(&self) -> SharedFlowLimits { self.shared.limits }
    /// Shared buffer memory for the group, or `None` when `memory_batch_bytes == 0`.
    pub fn buffer_memory(&self) -> Option<&ntcp::SharedBufferMemory> { self.shared.memory.as_ref() }
    /// Member currently owning the IPv4 TCP flow between `local` and `remote` (including redirects).
    pub fn owner(&self, local: SocketAddrV4, remote: SocketAddrV4) -> Option<usize> {
        self.shared.flow(local, remote, None).map(|(member, _)| member)
    }
    /// Count of flows in `member`'s share currently held by other members via SYN redirect.
    pub fn redirected(&self, member: usize) -> usize {
        self.shared.slots.get(member).map_or(0, |slot| slot.held.load(Ordering::Acquire))
    }
    /// Member responsible for reassembling IPv4 fragments from `source` to `destination`.
    pub fn reassembler(&self, source: Ipv4Addr, destination: Ipv4Addr) -> Option<usize> {
        self.shared.route(destination, None, None, |hash| hash.ipv4(source, destination))
    }
    /// Under `TaggedPorts`, returns `(value, mask)` for NIC destination-port steering of `member`.
    pub fn port_rule(&self, member: usize) -> Option<(u16, u16)> {
        self.tagged(member).map(|rule| (rule.value, rule.mask))
    }
    pub(crate) fn tagged(&self, member: usize) -> Option<PortRule> { self.shared.tagged(member) }
    pub(crate) fn join(&self, index: usize, address: IpAddr, mtu: usize, listeners: usize) -> Result<Member> {
        let IpAddr::V4(address) = address else {
            return Err(Error::Unsupported("shared flows of IPv6 addresses"));
        };
        let shared = &self.shared;
        let slot = shared
            .slots
            .get(index)
            .ok_or(Error::InvalidConfig("members of shared flows are numbered below their count"))?;
        if let Ownership::Hashed { table, tags: None, .. } = &shared.ownership && !table.contains(&index) {
            return Err(Error::InvalidConfig("members of hashed shared flows are named by their table"));
        }
        if mtu > shared.limits.packet_bytes {
            return Err(PACKET_BYTES);
        }
        let listeners = if shared.registers() { listeners } else { 0 };
        let mut registry = lock(&shared.registry);
        if slot.address.load(Ordering::Relaxed) != 0 {
            return Err(Error::InvalidConfig("a member of shared flows joins them once"));
        }
        let word = present(address);
        let mut joined = shared.slots.iter().map(|s| s.address.load(Ordering::Relaxed)).filter(|&a| a != 0);
        match shared.ownership {
            Ownership::ByAddress if joined.any(|a| a == word) => {
                return Err(Error::InvalidConfig("members of shared flows by address have distinct addresses"));
            }
            Ownership::Hashed { .. } if joined.any(|a| a != word) => {
                return Err(Error::InvalidConfig("members of hashed shared flows serve one address"));
            }
            _ => {}
        }
        let listening = reserve_vec(listeners)?;
        let reserved = registry.reserved.checked_add(listeners).ok_or(Error::Capacity)?;
        let len = registry.listening.len();
        registry.listening.try_reserve_exact(reserved - len).map_err(|_| Error::Capacity)?;
        registry.reserved = reserved;
        slot.inbox.drain_handed(shared.limits.inbox_packets, |_, _| {});
        slot.wake.woken.store(false, Ordering::Relaxed);
        slot.address.store(word, Ordering::Release);
        Ok(Member { shared: shared.clone(), index, address, listeners, listening })
    }
}

impl Shared {
    fn flow_owner(&self, local: SocketAddrV4, remote: SocketAddrV4, me: Option<(usize, Ipv4Addr)>) -> Option<usize> {
        self.route(*local.ip(), me, Some(local.port()), |hash| {
            hash.ipv4_ports(*remote.ip(), *local.ip(), remote.port(), local.port())
        })
    }
    fn flow(&self, local: SocketAddrV4, remote: SocketAddrV4, me: Option<(usize, Ipv4Addr)>) -> Option<(usize, bool)> {
        let owner = self.flow_owner(local, remote, me)?;
        let slot = &self.slots[owner];
        if slot.held.load(Ordering::Acquire) == 0 {
            return Some((owner, false));
        }
        Some(match lock(&slot.redirected).get(flow_key(local, remote)) {
            Some(holder) => (holder, true),
            None => (owner, false),
        })
    }
    fn route(
        &self,
        address: Ipv4Addr,
        me: Option<(usize, Ipv4Addr)>,
        port: Option<u16>,
        hash: impl FnOnce(&Toeplitz) -> u32,
    ) -> Option<usize> {
        match &self.ownership {
            Ownership::ByAddress => match me {
                Some((index, own)) if own == address => Some(index),
                _ => self.serving(address),
            },
            Ownership::Hashed { hash: toeplitz, table, tags, .. } => self.serves(address, me).then(|| {
                tags.as_ref()
                    .and_then(|t| port.and_then(|p| t.member(p)))
                    .unwrap_or_else(|| select(table, toeplitz, hash))
            }),
        }
    }
    fn serves(&self, address: Ipv4Addr, me: Option<(usize, Ipv4Addr)>) -> bool {
        match me {
            Some((_, own)) => own == address,
            None => self.serving(address).is_some(),
        }
    }
    fn tagged(&self, member: usize) -> Option<PortRule> {
        match &self.ownership {
            Ownership::Hashed { tags: Some(tags), .. } => tags.rule(member),
            _ => None,
        }
    }
    fn registers(&self) -> bool { !matches!(self.ownership, Ownership::ByAddress) }
    fn serving(&self, address: Ipv4Addr) -> Option<usize> {
        let word = present(address);
        self.slots.iter().position(|s| s.address.load(Ordering::Acquire) == word)
    }
}

/// Classification key deciding which member owns an arriving IPv4 packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Key {
    Local,
    Fragment { source: Ipv4Addr, destination: Ipv4Addr },
    Flow { local: SocketAddrV4, remote: SocketAddrV4, syn: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Route {
    pub(crate) to: Option<usize>,
    pub(crate) held: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Redirect {
    To(usize),
    Full,
    Nobody,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Held {
    owner: usize,
    key: u64,
}

impl Held {
    pub(crate) fn key(self) -> u64 { self.key }
}

const ICMP: u8 = 1;
const TCP: u8 = 6;
const SYN: u8 = 0x02;
const SYN_ACK_RST: u8 = 0x16;
const MORE: u16 = 0x2000;
const OFFSET: u16 = 0x1fff;

struct Header {
    len: usize,
    fragment: u16,
    protocol: u8,
    source: Ipv4Addr,
    destination: Ipv4Addr,
}

#[inline]
fn header(packet: &[u8]) -> Option<Header> {
    let first = *packet.first()?;
    let len = usize::from(first & 15) * 4;
    if first >> 4 != 4 || len < 20 || packet.len() < len {
        return None;
    }
    let addr = |i: usize| Ipv4Addr::new(packet[i], packet[i + 1], packet[i + 2], packet[i + 3]);
    Some(Header {
        len,
        fragment: u16::from_be_bytes([packet[6], packet[7]]),
        protocol: packet[9],
        source: addr(12),
        destination: addr(16),
    })
}

#[inline]
fn ports(transport: &[u8]) -> Option<(u16, u16)> {
    let p = transport.get(..4)?;
    Some((u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]])))
}

/// Classify a raw IPv4 packet (Ethernet padding allowed) for flow steering.
#[inline]
pub(crate) fn key(packet: &[u8]) -> Key {
    let Some(header) = header(packet) else { return Key::Local };
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let Some(payload) = packet.get(header.len..total) else { return Key::Local };
    if header.fragment & (MORE | OFFSET) != 0 {
        return Key::Fragment { source: header.source, destination: header.destination };
    }
    match header.protocol {
        TCP => match ports(payload) {
            Some((source, destination)) => Key::Flow {
                local: SocketAddrV4::new(header.destination, destination),
                remote: SocketAddrV4::new(header.source, source),
                syn: payload.get(13).is_some_and(|f| f & SYN_ACK_RST == SYN),
            },
            None => Key::Local,
        },
        ICMP => quoted(payload).unwrap_or(Key::Local),
        _ => Key::Local,
    }
}

fn quoted(message: &[u8]) -> Option<Key> {
    if !matches!(message.first()?, 3 | 4 | 5 | 11 | 12) {
        return None;
    }
    let quote = message.get(8..)?;
    let header = header(quote)?;
    if header.protocol != TCP || header.fragment & OFFSET != 0 {
        return None;
    }
    let (source, destination) = ports(quote.get(header.len..header.len + 8)?)?;
    Some(Key::Flow {
        local: SocketAddrV4::new(header.source, source),
        remote: SocketAddrV4::new(header.destination, destination),
        syn: false,
    })
}

#[derive(Clone, Copy)]
pub(crate) struct Handoff {
    pub(crate) timestamps: ntcp_io::PacketTimestamps,
    pub(crate) tcp_segment_size: Option<NonZeroU16>,
    pub(crate) fragment: bool,
    pub(crate) reassembled: Option<ntcp_host::Envelope>,
    pub(crate) syn: bool,
    pub(crate) held: bool,
}

pub(crate) struct Member {
    shared: Arc<Shared>,
    index: usize,
    address: Ipv4Addr,
    listeners: usize,
    listening: Vec<u16>,
}

pub(crate) struct Inlet {
    shared: Arc<Shared>,
    index: usize,
}

impl Inlet {
    #[inline]
    pub(crate) fn begin(&self) {
        let wake = &self.shared.slots[self.index].wake;
        if wake.woken.load(Ordering::Relaxed) {
            wake.woken.store(false, Ordering::Relaxed);
            fence(Ordering::SeqCst);
        }
    }
    #[inline]
    pub(crate) fn pending(&self) -> bool { !self.shared.slots[self.index].inbox.is_empty() }
    #[inline]
    pub(crate) fn drain(&self, budget: usize, f: impl FnMut(Handed<'_>, Handoff)) -> usize {
        self.shared.slots[self.index].inbox.drain_handed(budget, f)
    }
}

impl Member {
    fn me(&self) -> Option<(usize, Ipv4Addr)> { Some((self.index, self.address)) }
    pub(crate) fn elsewhere(&self, key: Key) -> Route {
        let (to, held) = match key {
            Key::Local => (None, false),
            Key::Fragment { source, destination } => {
                (self.shared.route(destination, self.me(), None, |h| h.ipv4(source, destination)), false)
            }
            Key::Flow { local, remote, .. } => self
                .shared
                .flow(local, remote, self.me())
                .map_or((None, false), |(to, held)| (Some(to), held)),
        };
        Route { to: to.filter(|&m| m != self.index), held }
    }
    pub(crate) fn rss_key_matches(&self, nic_key: &[u8]) -> bool {
        matches!(&self.shared.ownership, Ownership::Hashed { key, .. } if key.as_ref() == nic_key)
    }
    /// Fast-path ownership check for an unfragmented, optionless IPv4/TCP segment;
    /// defers bare SYNs and shares with active redirects (`slot.held != 0`).
    #[inline]
    pub(crate) fn fast_owns_plain_tcp(
        &self,
        dst_ip: Ipv4Addr,
        src_ip: Ipv4Addr,
        dst_port: u16,
        src_port: u16,
        syn: bool,
        trusted_rss_hash: Option<u32>,
    ) -> bool {
        if syn || dst_ip != self.address {
            return false;
        }
        let owner = match &self.shared.ownership {
            Ownership::ByAddress => self.index,
            Ownership::Hashed { hash, table, tags, .. } => {
                if let Some(member) = tags.as_ref().and_then(|t| t.member(dst_port)) {
                    member
                } else {
                    select(table, hash, |h| {
                        trusted_rss_hash.unwrap_or_else(|| h.ipv4_ports(src_ip, dst_ip, src_port, dst_port))
                    })
                }
            }
        };
        owner == self.index && self.shared.slots[self.index].held.load(Ordering::Acquire) == 0
    }
    pub(crate) fn owns(&self, port: u16, peer: SocketAddr) -> bool {
        let SocketAddr::V4(peer) = peer else { return true };
        self.shared
            .flow(SocketAddrV4::new(self.address, port), peer, self.me())
            .is_none_or(|(m, _)| m == self.index)
    }
    #[inline]
    pub(crate) fn unheard(&self, port: u16) -> bool { !self.listening.contains(&port) && self.listened(port) }
    pub(crate) fn redirect(&self, local: SocketAddrV4, remote: SocketAddrV4) -> Redirect {
        let shared = &*self.shared;
        let registry = lock(&shared.registry);
        let listeners = &registry.listening[registry.listeners(local.port())];
        let Ownership::Hashed { hash, .. } = &shared.ownership else { return Redirect::Nobody };
        if listeners.is_empty() {
            return Redirect::Nobody;
        }
        let h = hash.ipv4_ports(*remote.ip(), *local.ip(), remote.port(), local.port());
        let (_, listener) = listeners[((u64::from(h) * listeners.len() as u64) >> 32) as usize];
        debug_assert_ne!(listener, self.index);
        let slot = &shared.slots[self.index];
        let mut redirected = lock(&slot.redirected);
        match redirected.insert(flow_key(local, remote), listener) {
            Ok(holder) => {
                slot.held.store(redirected.map.len(), Ordering::Release);
                Redirect::To(holder)
            }
            Err(_) => Redirect::Full,
        }
    }
    pub(crate) fn held(&self, local: SocketAddrV4, remote: SocketAddrV4) -> Option<Held> {
        let owner = self.shared.flow_owner(local, remote, self.me())?;
        (owner != self.index).then(|| Held { owner, key: flow_key(local, remote) })
    }
    pub(crate) fn tuple(&self, held: Held) -> (SocketAddrV4, SocketAddrV4) {
        (
            SocketAddrV4::new(self.address, held.key as u16),
            SocketAddrV4::new(Ipv4Addr::from((held.key >> 32) as u32), (held.key >> 16) as u16),
        )
    }
    pub(crate) fn release(&self, held: Held) {
        let slot = &self.shared.slots[held.owner];
        let mut redirected = lock(&slot.redirected);
        if redirected.remove(held.key, self.index) {
            slot.held.store(redirected.map.len(), Ordering::Release);
        }
    }
    pub(crate) fn tagged(&self) -> Option<PortRule> { self.shared.tagged(self.index) }
    pub(crate) fn may_listen(&self, port: u16) -> bool {
        match &self.shared.ownership {
            Ownership::Hashed { tags: Some(tags), .. } => tags.member(port).is_none_or(|m| m == self.index),
            _ => true,
        }
    }
    #[inline]
    pub(crate) fn hand_off(&self, to: usize, packet: &[u8], handoff: Handoff) -> bool {
        let slot = &self.shared.slots[to];
        if slot.address.load(Ordering::Acquire) == 0 || !slot.inbox.push(packet, handoff) {
            return false;
        }
        self.woke(slot);
        true
    }
    #[inline]
    pub(crate) fn hand_off_frame(&self, to: usize, frame: ntcp::RxFrame, handoff: Handoff) -> core::result::Result<(), ntcp::RxFrame> {
        let slot = &self.shared.slots[to];
        if slot.address.load(Ordering::Acquire) == 0 {
            return Err(frame);
        }
        slot.inbox.push_frame(frame, handoff)?;
        self.woke(slot);
        Ok(())
    }
    #[inline]
    fn woke(&self, slot: &Slot) {
        fence(Ordering::SeqCst);
        slot.wake.wake();
    }
    pub(crate) fn share_buffer_memory(&self, endpoint: &mut ntcp::Endpoint) -> Result<()> {
        if let Some(memory) = &self.shared.memory {
            endpoint.share_buffer_memory(memory, self.index)?;
        }
        Ok(())
    }
    #[inline]
    pub(crate) fn set_handoff_memory_waiting(&self, waiting: bool) {
        let slot = &self.shared.slots[self.index];
        slot.handoff_memory_waiting.store(waiting, Ordering::Release);
        if !waiting {
            slot.handoff_memory_woken.store(false, Ordering::Relaxed);
        }
    }
    #[inline]
    pub(crate) fn handoff_memory_woken(&self) -> bool {
        self.shared.slots[self.index]
            .handoff_memory_woken
            .load(Ordering::Acquire)
    }
    #[inline]
    pub(crate) fn take_handoff_memory_woken(&self) -> bool {
        self.shared.slots[self.index]
            .handoff_memory_woken
            .swap(false, Ordering::AcqRel)
    }
    #[inline(never)]
    pub(crate) fn wake_memory_waiters(&self) {
        let Some(memory) = &self.shared.memory else { return };
        for (index, slot) in self.shared.slots.iter().enumerate() {
            if index != self.index {
                let handoff = slot.handoff_memory_waiting.load(Ordering::Acquire);
                if handoff {
                    slot.handoff_memory_woken.store(true, Ordering::Release);
                }
                if handoff || memory.waiting(index) {
                    slot.wake.wake();
                }
            }
        }
    }
    pub(crate) fn redirects(&self) -> bool { self.shared.registers() }
    #[inline]
    pub(crate) fn can_hand_off(&self) -> bool { self.shared.slots.len() > 1 }
    pub(crate) fn inlet(&self) -> Inlet { Inlet { shared: self.shared.clone(), index: self.index } }
    pub(crate) fn reassemble(&self, capacity: Option<usize>) -> Result<()> {
        if matches!(self.shared.ownership, Ownership::ByAddress) {
            return Ok(());
        }
        if capacity.is_some_and(|c| c > self.shared.limits.packet_bytes) {
            return Err(PACKET_BYTES);
        }
        let mut registry = lock(&self.shared.registry);
        if registry.reassembly.iter().flatten().any(|&c| c != capacity) {
            return Err(Error::InvalidConfig("members of hashed shared flows reassemble alike"));
        }
        registry.reassembly[self.index] = Some(capacity);
        Ok(())
    }
    pub(crate) fn set_wake(&self, file: Arc<File>) {
        let wake = &self.shared.slots[self.index].wake;
        *lock(&wake.file) = Some(file);
        wake.armed.store(true, Ordering::Relaxed);
    }
    #[inline]
    pub(crate) fn listened(&self, port: u16) -> bool {
        self.shared.listened[usize::from(port) / 64].load(Ordering::Acquire) & 1 << (port % 64) != 0
    }
    pub(crate) fn listen(&mut self, port: u16) {
        if !self.shared.registers() { return; }
        debug_assert!(self.listening.len() < self.listeners);
        lock(&self.shared.registry).listen(port, self.index, &self.shared.listened);
        self.listening.push(port);
    }
    pub(crate) fn unlisten(&mut self, port: u16) {
        let Some(at) = self.listening.iter().position(|&p| p == port) else { return };
        self.listening.swap_remove(at);
        lock(&self.shared.registry).unlisten(port, self.index, &self.shared.listened);
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        let slot = &self.shared.slots[self.index];
        let mut registry = lock(&self.shared.registry);
        for &port in &self.listening {
            registry.unlisten(port, self.index, &self.shared.listened);
        }
        for other in &self.shared.slots {
            let mut redirected = lock(&other.redirected);
            if other.held.load(Ordering::Relaxed) != 0 {
                redirected.purge(self.index);
                other.held.store(redirected.map.len(), Ordering::Release);
            }
        }
        registry.reserved -= self.listeners;
        registry.reassembly[self.index] = None;
        slot.address.store(0, Ordering::Release);
        slot.wake.armed.store(false, Ordering::Relaxed);
        *lock(&slot.wake.file) = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
    const MTU: usize = 64;

    fn ipv4(len: usize, total: usize, frag: u16, proto: u8, src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut h = vec![0; len];
        h[0] = 0x40 | (len / 4) as u8;
        h[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        h[6..8].copy_from_slice(&frag.to_be_bytes());
        h[8] = 64;
        h[9] = proto;
        h[12..16].copy_from_slice(&src.octets());
        h[16..20].copy_from_slice(&dst.octets());
        h
    }
    fn tcp(src: u16, dst: u16, len: usize) -> Vec<u8> {
        let mut s = vec![0; len.max(4)];
        s[..2].copy_from_slice(&src.to_be_bytes());
        s[2..4].copy_from_slice(&dst.to_be_bytes());
        s.truncate(len);
        s
    }
    fn packet(frag: u16, proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = ipv4(20, 20 + payload.len(), frag, proto, REMOTE, LOCAL);
        p.extend_from_slice(payload);
        p
    }
    fn seg(remote: SocketAddrV4, local_port: u16) -> Vec<u8> {
        let mut p = ipv4(20, 40, 0, TCP, *remote.ip(), LOCAL);
        p.extend_from_slice(&tcp(remote.port(), local_port, 20));
        p
    }
    fn icmp(kind: u8, quote: &[u8]) -> Vec<u8> {
        let mut p = ipv4(20, 28 + quote.len(), 0, ICMP, ROUTER, LOCAL);
        p.extend_from_slice(&[kind, 0, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(quote);
        p
    }
    fn sent(len: usize, frag: u16, proto: u8, transport: usize) -> Vec<u8> {
        let mut q = ipv4(len, 1500, frag, proto, LOCAL, REMOTE);
        q.extend_from_slice(&tcp(40000, 80, transport));
        q
    }
    fn flow(local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16)) -> Key {
        Key::Flow { local: SocketAddrV4::new(local.0, local.1), remote: SocketAddrV4::new(remote.0, remote.1), syn: false }
    }
    fn limits(members: usize) -> SharedFlowLimits { SharedFlowLimits::new(members, 2, MTU, 2) }
    fn hashed(members: usize, table: Vec<usize>) -> SharedFlows {
        SharedFlows::new(FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table }, limits(members)).unwrap()
    }
    fn tagged(members: usize, table: Vec<usize>, prefix: u16, prefix_mask: u16) -> Result<SharedFlows> {
        SharedFlows::new(FlowOwnership::TaggedPorts { key: DEFAULT_FLOW_KEY.to_vec(), table, prefix, prefix_mask }, limits(members))
    }
    fn join_all(flows: &SharedFlows, n: usize, listeners: usize) -> Vec<Member> {
        (0..n).map(|k| flows.join(k, LOCAL.into(), MTU, listeners).unwrap()).collect()
    }
    fn handoff() -> Handoff {
        Handoff { timestamps: Default::default(), tcp_segment_size: None, fragment: false, reassembled: None, syn: false, held: false }
    }
    fn assert_invalid<T>(res: Result<T>) { assert!(matches!(res, Err(Error::InvalidConfig(_)))); }
    fn assert_owner(members: &[Member], port: u16, remote: SocketAddrV4, owner: usize) {
        let segment = seg(remote, port);
        for m in members {
            assert_eq!(m.to(key(&segment)), (owner != m.index).then_some(owner));
            assert_eq!(m.owns(port, remote.into()), owner == m.index);
        }
    }
    impl Member {
        fn to(&self, key: Key) -> Option<usize> { self.elsewhere(key).to }
    }

    #[test]
    fn key_parses_tcp_fragments_and_icmp_and_rejects_malformed() {
        for frag in [0, 0x4000] {
            assert_eq!(key(&packet(frag, TCP, &tcp(40000, 80, 20))), flow((LOCAL, 80), (REMOTE, 40000)));
        }
        let mut padded = ipv4(28, 32, 0, TCP, REMOTE, LOCAL);
        padded.extend_from_slice(&tcp(1, 2, 4));
        padded.resize(46, 0xee);
        assert_eq!(key(&padded), flow((LOCAL, 2), (REMOTE, 1)));
        for (word, proto) in [(MORE, TCP), (MORE | 185, TCP), (370, TCP), (0x4000 | 3, TCP), (MORE, 17), (MORE, ICMP)] {
            assert_eq!(key(&packet(word, proto, &tcp(40000, 80, 24))), Key::Fragment { source: REMOTE, destination: LOCAL });
        }
        for kind in [3, 4, 5, 11, 12] {
            assert_eq!(key(&icmp(kind, &sent(20, 0, TCP, 8))), flow((LOCAL, 40000), (REMOTE, 80)));
        }
        for (len, word) in [(24, 0), (20, MORE), (20, 0x4000), (32, MORE | 0x4000)] {
            assert_eq!(key(&icmp(3, &sent(len, word, TCP, 8))), flow((LOCAL, 40000), (REMOTE, 80)));
        }
        let segment = packet(0, TCP, &tcp(40000, 80, 20));
        let mut short = ipv4(20, 22, 0, TCP, REMOTE, LOCAL);
        short.extend_from_slice(&tcp(40000, 80, 4));
        let mut short_total = segment.clone();
        short_total[2..4].copy_from_slice(&19u16.to_be_bytes());
        let mut v6 = segment.clone();
        v6[0] = 0x60;
        let mut bad_quote = sent(20, 0, TCP, 8);
        bad_quote[0] = 0x65;
        for bad in [
            &segment[..19], &segment[..39], &[], &short, &short_total, &v6,
            &packet(0, 17, &tcp(53, 53, 8)), &icmp(8, &[0; 8]), &icmp(0, &sent(20, 0, TCP, 8)),
            &icmp(3, &sent(20, 0, TCP, 7)), &icmp(3, &sent(24, 0, TCP, 0)[..22]),
            &icmp(3, &sent(20, 185, TCP, 8)), &icmp(3, &sent(20, MORE | 1, TCP, 8)),
            &icmp(11, &sent(20, 0, 17, 8)), &icmp(3, &bad_quote), &icmp(3, &[]),
        ] {
            assert_eq!(key(bad), Key::Local);
        }
        for ihl in [0, 4, 15] {
            let mut bad = segment.clone();
            bad[0] = 0x40 | ihl;
            assert_eq!(key(&bad), Key::Local);
        }
    }

    #[test]
    fn hashed_and_single_member_tables_route_flows_and_fragments() {
        let flows = hashed(2, vec![0, 1, 1, 0]);
        let toeplitz = Toeplitz::new(&DEFAULT_FLOW_KEY).unwrap();
        let (local, remote) = (SocketAddrV4::new(LOCAL, 80), SocketAddrV4::new(REMOTE, 40000));
        assert_eq!((flows.owner(local, remote), flows.reassembler(REMOTE, LOCAL)), (None, None));
        let members = join_all(&flows, 2, 1);
        let owner = [0, 1, 1, 0][toeplitz.ipv4_ports(REMOTE, LOCAL, 40000, 80) as usize & 3];
        let reassembler = [0, 1, 1, 0][toeplitz.ipv4(REMOTE, LOCAL) as usize & 3];
        assert_eq!((flows.owner(local, remote), flows.reassembler(REMOTE, LOCAL)), (Some(owner), Some(reassembler)));
        assert_owner(&members, 80, remote, owner);
        for m in &members {
            assert_eq!(m.to(key(&packet(MORE, TCP, &[0; 8]))), (reassembler != m.index).then_some(reassembler));
            assert_eq!(m.to(Key::Local), None);
        }
        let other = SocketAddrV4::new(ROUTER, 80);
        assert_eq!((flows.owner(other, remote), members[0].to(Key::Flow { local: other, remote, syn: false })), (None, None));
        let c = hashed(3, vec![0, 1, 2, 0]);
        let _c0 = c.join(0, LOCAL.into(), MTU, 0).unwrap();
        assert_invalid(c.join(1, REMOTE.into(), MTU, 0));

        for table in [vec![0], vec![0; 8]] {
            let (one, two) = (hashed(1, table.clone()), tagged(2, table, 0xc000, 0xc000).unwrap());
            let (m1, m2) = (join_all(&one, 1, 0), join_all(&two, 2, 0));
            for port in (0..=u16::MAX).step_by(61).chain([0xc000, 0xc001]) {
                let local = SocketAddrV4::new(LOCAL, port);
                let owner2 = (port & 0xc000 == 0xc000).then_some(usize::from(port & 1)).unwrap_or(0);
                for remote in [SocketAddrV4::new(REMOTE, 80), SocketAddrV4::new(ROUTER, 40000)] {
                    assert_eq!((one.owner(local, remote), two.owner(local, remote)), (Some(0), Some(owner2)));
                    assert_owner(&m1, port, remote, 0);
                    assert_owner(&m2, port, remote, owner2);
                }
            }
            let frag = key(&packet(MORE, TCP, &[0; 8]));
            assert_eq!((one.reassembler(REMOTE, LOCAL), m1[0].to(frag)), (Some(0), None));
            assert_eq!((two.reassembler(REMOTE, LOCAL), m2[0].to(frag), m2[1].to(frag)), (Some(0), None, Some(0)));
        }
    }

    #[test]
    fn flows_by_address_belong_to_the_member_addressed() {
        let flows = SharedFlows::new(FlowOwnership::ByAddress, limits(3)).unwrap();
        let a = flows.join(0, LOCAL.into(), MTU, 1).unwrap();
        let b = flows.join(2, ROUTER.into(), MTU, 1).unwrap();
        let remote = SocketAddrV4::new(REMOTE, 1234);
        assert_eq!((flows.owner(SocketAddrV4::new(LOCAL, 80), remote), flows.owner(SocketAddrV4::new(ROUTER, 80), remote)), (Some(0), Some(2)));
        assert_eq!((flows.reassembler(REMOTE, ROUTER), flows.reassembler(LOCAL, REMOTE)), (Some(2), None));
        assert_eq!((b.to(key(&packet(0, TCP, &tcp(1234, 80, 20)))), a.to(key(&packet(MORE, TCP, &[0; 8])))), (Some(0), None));
        assert!(a.owns(1, remote.into()) && b.owns(1, remote.into()));
        assert_invalid(flows.join(1, LOCAL.into(), MTU, 0));
        assert!(matches!(flows.join(1, "2001:db8::1".parse().unwrap(), MTU, 0), Err(Error::Unsupported(_))));
        assert_invalid(flows.join(2, REMOTE.into(), MTU, 0));
        assert_invalid(flows.join(3, REMOTE.into(), MTU, 0));
        drop(b);
        assert_eq!(flows.owner(SocketAddrV4::new(ROUTER, 80), remote), None);
        let mut quote = ipv4(20, 40, 0, TCP, ROUTER, REMOTE);
        quote.extend_from_slice(&tcp(80, 1234, 8));
        assert_eq!(a.to(key(&icmp(3, &quote))), None);
        let _b = flows.join(2, REMOTE.into(), MTU, 0).unwrap();
    }

    #[test]
    fn handoffs_reach_present_members_and_trigger_wakes() {
        let flows = hashed(2, vec![0, 1]);
        let [a, b]: [Member; 2] = join_all(&flows, 2, 0).try_into().ok().unwrap();
        let inlet = b.inlet();
        assert!(!inlet.pending());
        inlet.begin();
        assert!(a.hand_off(1, &[1, 2, 3], handoff()) && a.hand_off(1, &[4], handoff()));
        assert!(!a.hand_off(1, &[5], handoff()) && inlet.pending());
        let mut taken = Vec::new();
        assert_eq!(inlet.drain(8, |p, _| taken.push(match p { Handed::Bytes(b) => b.to_vec(), Handed::Frame(f) => f.to_vec() })), 2);
        assert_eq!(taken, [vec![1, 2, 3], vec![4]]);
        assert!(!inlet.pending() && a.hand_off(1, &[6], handoff()));
        drop((b, inlet));
        assert!(!a.hand_off(1, &[7], handoff()));
        let b = flows.join(1, LOCAL.into(), MTU, 0).unwrap();
        assert!(!b.inlet().pending());

        #[cfg(unix)]
        {
            use std::io::Read;
            let (mut reader, writer) = std::io::pipe().unwrap();
            assert!(a.hand_off(1, &[0], handoff()));
            b.set_wake(Arc::new(File::from(std::os::fd::OwnedFd::from(writer))));
            let inlet = b.inlet();
            inlet.begin();
            inlet.drain(8, |_, _| {});
            assert!(a.hand_off(1, &[1], handoff()) && a.hand_off(1, &[1], handoff()));
            inlet.begin();
            inlet.drain(8, |_, _| {});
            inlet.begin();
            assert!(a.hand_off(1, &[2], handoff()));
            drop((b, inlet, a, flows));
            let mut written = Vec::new();
            reader.read_to_end(&mut written).unwrap();
            assert_eq!(written.len(), 16);
        }
    }

    #[test]
    fn redirected_flows_table_and_syn_redirect_lifecycle() {
        let mut table = Redirected::new(4).unwrap();
        for k in 0..4 { assert_eq!(table.insert(k, k as usize % 2).unwrap(), k as usize % 2); }
        assert!(table.insert(0, 9).unwrap() == 0 && table.insert(99, 0).is_err());
        assert!(!table.remove(0, 1) && table.remove(0, 0) && table.get(0).is_none());
        table.purge(1);
        assert_eq!((table.get(1), table.get(2), table.get(3)), (None, Some(0), None));
        let mut none = Redirected::new(0).unwrap();
        assert!(none.insert(1, 0).is_err() && none.get(1).is_none() && !none.remove(1, 0));
        none.purge(0);

        let flows = hashed(3, vec![0, 1, 2, 0]);
        let mut members = join_all(&flows, 3, 2);
        let local = SocketAddrV4::new(LOCAL, 80);
        let remotes: Vec<_> = (40000..)
            .map(|p| SocketAddrV4::new(REMOTE, p))
            .filter(|&r| flows.owner(local, r) == Some(0))
            .take(3)
            .collect();
        assert!(!members[0].unheard(80) && members[0].redirect(local, remotes[0]) == Redirect::Nobody);
        members[1].listen(80);
        members[2].listen(80);
        assert!(members[0].unheard(80) && !members[1].unheard(80));
        let toeplitz = Toeplitz::new(&DEFAULT_FLOW_KEY).unwrap();
        let mut holders = Vec::new();
        for &remote in &remotes[..2] {
            let expected = 1 + ((u64::from(toeplitz.ipv4_ports(REMOTE, LOCAL, remote.port(), 80)) * 2) >> 32) as usize;
            assert_eq!(members[0].redirect(local, remote), Redirect::To(expected));
            members[3 - expected].unlisten(80);
            assert_eq!(members[0].redirect(local, remote), Redirect::To(expected));
            members[3 - expected].listen(80);
            assert_eq!(flows.owner(local, remote), Some(expected));
            assert_eq!(members[0].elsewhere(Key::Flow { local, remote, syn: false }), Route { to: Some(expected), held: true });
            assert!(members[expected].owns(80, remote.into()) && !members[0].owns(80, remote.into()));
            holders.push(expected);
        }
        assert_eq!((flows.redirected(0), members[0].redirect(local, remotes[2])), (2, Redirect::Full));
        let held = members[holders[0]].held(local, remotes[0]).unwrap();
        members[3 - holders[0]].release(held);
        assert_eq!(flows.redirected(0), 2);
        members[holders[0]].release(held);
        assert_eq!((flows.redirected(0), flows.owner(local, remotes[0]), members[0].held(local, remotes[0])), (1, Some(0), None));
        drop(members.remove(holders[1]));
        assert_eq!((flows.redirected(0), flows.owner(local, remotes[1])), (0, Some(0)));
    }

    #[test]
    fn listeners_join_checks_and_reassembly_bounds() {
        let flows = hashed(2, vec![0, 1]);
        let [mut a, mut b]: [Member; 2] = join_all(&flows, 2, 2).try_into().ok().unwrap();
        a.listen(80);
        b.listen(80);
        a.listen(443);
        assert!(a.listened(80) && b.listened(443));
        a.unlisten(80);
        assert!(b.listened(80));
        b.unlisten(80);
        assert!(!a.listened(80));
        b.listen(8080);
        drop(b);
        assert!(!a.listened(8080) && a.listened(443));
        a.unlisten(443);
        assert!(!a.listened(443));

        let by_addr = SharedFlows::new(FlowOwnership::ByAddress, limits(2)).unwrap();
        let mut a = by_addr.join(0, LOCAL.into(), MTU, 1).unwrap();
        let b = by_addr.join(1, ROUTER.into(), MTU, 1).unwrap();
        a.listen(80);
        assert!(!b.listened(80));
        a.unlisten(80);
        a.reassemble(Some(MTU + 1)).unwrap();

        let flows = hashed(3, vec![0, 1, 0, 1]);
        assert_invalid(flows.join(2, LOCAL.into(), MTU, 0));
        assert_invalid(flows.join(1, LOCAL.into(), MTU + 1, 0));
        let _a = flows.join(0, LOCAL.into(), MTU, 0).unwrap();
        let b = flows.join(1, LOCAL.into(), MTU, 0).unwrap();
        assert_invalid(b.reassemble(Some(MTU + 1)));
        b.reassemble(Some(MTU)).unwrap();

        let tags = tagged(3, vec![0, 1], 0xc000, 0xc000).unwrap();
        let _c = tags.join(2, LOCAL.into(), MTU, 0).unwrap();
        assert_eq!(tags.owner(SocketAddrV4::new(LOCAL, 0xc002), SocketAddrV4::new(REMOTE, 80)), Some(2));
    }

    #[test]
    fn tagged_ports_routing_icmp_validation_and_range_search() {
        let toeplitz = Toeplitz::new(&DEFAULT_FLOW_KEY).unwrap();
        let remotes = [SocketAddrV4::new(REMOTE, 80), SocketAddrV4::new(ROUTER, 40000)];
        for (n, low) in [(1, 0), (2, 1), (3, 3), (4, 3), (8, 7)] {
            let table: Vec<usize> = (0..8).map(|i| i % n).collect();
            let flows = tagged(n, table.clone(), 0xc000, 0xc000).unwrap();
            let members = join_all(&flows, n, 0);
            for k in 0..n {
                let rule = (0xc000 | k as u16, 0xc000 | low);
                assert_eq!((flows.port_rule(k), members[k].tagged().map(|r| (r.value, r.mask))), (Some(rule), Some(rule)));
            }
            assert_eq!(flows.port_rule(n), None);
            for port in 0..=u16::MAX {
                let tag = Some(usize::from(port & low)).filter(|&m| port & 0xc000 == 0xc000 && m < n);
                assert!((0..n).filter(|&k| { let (v, m) = flows.port_rule(k).unwrap(); port & m == v }).eq(tag));
                for m in &members { assert_eq!(m.may_listen(port), tag.is_none_or(|t| t == m.index)); }
                if port % 61 != 0 && port < 0xfff0 { continue; }
                let local = SocketAddrV4::new(LOCAL, port);
                for remote in remotes {
                    let owner = tag.unwrap_or(table[toeplitz.ipv4_ports(*remote.ip(), LOCAL, remote.port(), port) as usize & 7]);
                    assert_eq!(flows.owner(local, remote), Some(owner));
                    assert_owner(&members, port, remote, owner);
                }
            }
            assert_eq!(flows.reassembler(REMOTE, LOCAL), Some(table[toeplitz.ipv4(REMOTE, LOCAL) as usize & 7]));
            assert_eq!(flows.owner(SocketAddrV4::new(ROUTER, 0xc000), remotes[0]), None);
            if n > 1 { assert_invalid(flows.join(n - 1, REMOTE.into(), MTU, 0)); }
        }
        let h_flows = hashed(2, vec![0, 1]);
        let h_member = h_flows.join(0, LOCAL.into(), MTU, 0).unwrap();
        assert!(h_flows.port_rule(0).is_none() && h_member.tagged().is_none() && h_member.may_listen(0xc001));
        assert_eq!(SharedFlows::new(FlowOwnership::ByAddress, limits(2)).unwrap().port_rule(0), None);

        let tflows = tagged(4, vec![0, 1, 2, 3], 0xc000, 0xc000).unwrap();
        let tmembers = join_all(&tflows, 4, 0);
        for tag in 0..4 {
            let port = 0xd000 | tag as u16;
            let mut quote = ipv4(20, 1500, 0x4000, TCP, LOCAL, REMOTE);
            quote.extend_from_slice(&tcp(port, 80, 8));
            for kind in [3, 4, 5, 11, 12] {
                let err = icmp(kind, &quote);
                assert_eq!(key(&err), flow((LOCAL, port), (REMOTE, 80)));
                for m in &tmembers { assert_eq!(m.to(key(&err)), (m.index != tag).then_some(tag)); }
            }
            assert_eq!(tflows.owner(SocketAddrV4::new(LOCAL, port), remotes[0]), Some(tag));
        }

        for (n, p, m) in [(1, 1, 1), (2, 0, 0x8000), (4, 0x8000, 0xfffc), (5, 0xc000, 0xfff8)] {
            assert!(tagged(n, vec![0], p, m).is_ok());
        }
        for (n, p, m) in [
            (2, 0, 0), (2, 0xc000, 0x8000), (2, 0xc001, 0xc001), (3, 0xc000, 0xc002),
            (4, 0xc000, 0xc002), (8, 0xc004, 0xc004), (1 << 16, 0, 0x8000), ((1 << 16) + 1, 0, 0x8000),
        ] {
            assert_invalid(tagged(n, vec![0], p, m));
        }
        for table in [vec![0, 1, 0], vec![0, 2]] { assert_invalid(tagged(2, table, 0xc000, 0xc000)); }
        assert_invalid(SharedFlows::new(
            FlowOwnership::TaggedPorts { key: vec![0; 15], table: vec![0], prefix: 0xc000, prefix_mask: 0xc000 },
            limits(1),
        ));

        for (value, mask) in [
            (0xc000, 0xc000), (0xc002, 0xc003), (0xc005, 0xc007), (0x0005, 0x000f),
            (0x8001, 0x8001), (0x0000, 0x0001), (0x1040, 0x5a5a), (0x0000, 0xffff), (0xffff, 0xffff),
        ] {
            let (rule, mut least) = (PortRule { value, mask }, None);
            for start in (0..=u16::MAX).rev() {
                if start & mask == value { least = Some(start); }
                assert_eq!(rule.first_in(start..=u16::MAX), least);
                if let Some(port) = least {
                    assert_eq!(rule.first_in(start..=port), Some(port));
                    if port > start { assert_eq!(rule.first_in(start..=port - 1), None); }
                }
            }
        }
        assert_eq!(PortRule { value: 0, mask: 1 }.first_in(RangeInclusive::new(5, 4)), None);
    }

    #[test]
    fn fast_owns_plain_tcp_uses_trusted_rss_hash_and_defers_syn_and_held() {
        let key_vec = DEFAULT_FLOW_KEY.to_vec();
        let flows = hashed(4, vec![0, 1, 2, 3]);
        let mut members = join_all(&flows, 4, 4);
        assert!(members[0].rss_key_matches(&key_vec) && !members[0].rss_key_matches(&[0u8; 40]));

        let h = Toeplitz::new(&key_vec).unwrap().ipv4_ports(REMOTE, LOCAL, 40000, 8080);
        let (owner, other) = ((h as usize) & 3, ((h as usize) + 1) & 3);
        assert!(members[owner].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, false, Some(h)));
        assert!(members[owner].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, false, None));
        assert!(!members[other].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, false, Some(h)));
        assert!(members[other].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, false, Some(other as u32)));
        assert!(!members[owner].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, true, Some(h)));
        assert!(!members[owner].fast_owns_plain_tcp(REMOTE, REMOTE, 8080, 40000, false, Some(h)));

        members[other].listen(8080);
        assert_eq!(members[owner].redirect(SocketAddrV4::new(LOCAL, 8080), SocketAddrV4::new(REMOTE, 40000)), Redirect::To(other));
        assert!(!members[owner].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, false, Some(h)));

        let tflows = tagged(4, vec![0, 1, 2, 3], 0xc000, 0xc000).unwrap();
        let tmembers = join_all(&tflows, 4, 0);
        assert!(tmembers[2].fast_owns_plain_tcp(LOCAL, REMOTE, 0xc002, 40000, false, Some(0)));
        assert!(!tmembers[0].fast_owns_plain_tcp(LOCAL, REMOTE, 0xc002, 40000, false, Some(0)));
    }
}
