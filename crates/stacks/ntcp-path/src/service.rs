use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::{cmp::Reverse, mem::size_of, net::{IpAddr, Ipv6Addr}, num::NonZeroU64};

use crate::{Error, Ipv4Plateaus};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ContextId(u64);
impl ContextId {
    pub const fn new(value: u64) -> Self { Self(value) }
    pub const fn value(self) -> u64 { self.0 }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct Handle { context: ContextId, slot: usize, generation: NonZeroU64 }

macro_rules! handle {
    ($($name:ident),+) => {$(
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub struct $name(Handle);
        impl $name { pub const fn context(self) -> ContextId { self.0.context } }
    )+};
}
handle!(LinkId, SourceId, RouteId);

impl LinkId {
    pub const fn index(self) -> usize { self.0.slot }
    pub fn to_bytes(self) -> [u8; 24] {
        let mut b = [0; 24];
        b[..8].copy_from_slice(&self.0.context.0.to_be_bytes());
        b[8..16].copy_from_slice(&(self.0.slot as u64).to_be_bytes());
        b[16..].copy_from_slice(&self.0.generation.get().to_be_bytes());
        b
    }
}

mod cache;
mod redirect;
#[cfg(test)]
mod segment_route_tests;
pub use cache::*;
pub use redirect::NeighborLoss;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct InterfaceKey(pub u64);

//= https://www.rfc-editor.org/rfc/rfc2474#section-3
//# Six bits of the DS field are used as a codepoint (DSCP) to select the PHB a
//# packet experiences at each node. A two-bit currently unused (CU) field is
//# reserved and its definition and interpretation are outside the scope of
//# this document.
//= https://www.rfc-editor.org/rfc/rfc2474#section-4.1
//# The RECOMMENDED codepoint for the Default PHB is the bit pattern ' 000000';
//# the value '000000' MUST map to a PHB that meets these specifications.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Dscp(u8);
impl Dscp {
    pub fn new(value: u8) -> Result<Self, Error> { (value <= 63).then_some(Self(value)).ok_or(Error::InvalidArgument) }
    pub const fn from_traffic_class(value: u8) -> Self { Self(value >> 2) }
    pub const fn value(self) -> u8 { self.0 }
}

//= https://www.rfc-editor.org/rfc/rfc4007#section-6
//# This is accomplished by assigning, within the node, a distinct "zone index"
//# to each zone of the same scope to which that node is attached, and by
//# allowing all internal uses of an address to be qualified by a zone index.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ScopedAddress { address: IpAddr, zone: Option<LinkId> }
impl ScopedAddress {
    pub fn new(address: IpAddr, zone: Option<LinkId>) -> Result<Self, Error> {
        if address.is_unspecified() || address.is_multicast()
            || (is_link_local(address) != zone.is_some())
            || address == IpAddr::V4(core::net::Ipv4Addr::BROADCAST)
        {
            return Err(Error::InvalidArgument);
        }
        Ok(Self { address, zone })
    }
    pub const fn address(self) -> IpAddr { self.address }
    pub const fn zone(self) -> Option<LinkId> { self.zone }
}

pub(crate) const MAX_SEGMENTS: usize = 126;

pub fn check_segment_route(destination: IpPrefix, segments: &[Ipv6Addr]) -> Result<(), Error> {
    if segments.is_empty() || segments.len() > MAX_SEGMENTS || !destination.network.is_ipv6() || destination.scoped()
        || segments.iter().any(|s| s.is_unspecified() || s.is_multicast() || s.is_loopback() || s.is_unicast_link_local())
    {
        return Err(Error::InvalidArgument);
    }
    Ok(())
}

fn segment_list(route: Route, segments: &[Ipv6Addr]) -> Result<Box<[Ipv6Addr]>, Error> {
    if segments.is_empty() { return Ok(Box::default()); }
    check_segment_route(route.destination, segments)?;
    let mut list = vec_cap(segments.len())?;
    list.extend_from_slice(segments);
    Ok(list.into_boxed_slice())
}

//= https://www.rfc-editor.org/rfc/rfc4291#section-2.5.6
//# Link-Local addresses are for use on a single link.
const fn is_link_local(address: IpAddr) -> bool { matches!(address, IpAddr::V6(v) if v.is_unicast_link_local()) }
fn mask4(l: u8) -> u32 { if l == 0 { 0 } else { !0u32 << (32 - l) } }
fn mask6(l: u8) -> u128 { if l == 0 { 0 } else { !0u128 << (128 - l) } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpPrefix { network: IpAddr, length: u8 }
impl IpPrefix {
    pub fn new(network: IpAddr, length: u8) -> Result<Self, Error> {
        let valid = match network {
            IpAddr::V4(a) => length <= 32 && (u32::from(a) & mask4(length)) == u32::from(a),
            IpAddr::V6(a) => length <= 128 && (u128::from(a) & mask6(length)) == u128::from(a),
        };
        valid.then_some(Self { network, length }).ok_or(Error::InvalidArgument)
    }
    pub const fn network(self) -> IpAddr { self.network }
    pub const fn length(self) -> u8 { self.length }
    pub fn contains(self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(n), IpAddr::V4(a)) => u32::from(a) & mask4(self.length) == u32::from(n),
            (IpAddr::V6(n), IpAddr::V6(a)) => u128::from(a) & mask6(self.length) == u128::from(n),
            _ => false,
        }
    }
    fn scoped(self) -> bool { self.length >= 10 && is_link_local(self.network) }
}

impl core::str::FromStr for IpPrefix {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self, Error> {
        let (network, length) = text.split_once('/').ok_or(Error::InvalidArgument)?;
        if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) { return Err(Error::InvalidArgument); }
        Self::new(network.parse().map_err(|_| Error::InvalidArgument)?, length.parse().map_err(|_| Error::InvalidArgument)?)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ForwarderId(pub u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ResolvedNextHop { Address(ScopedAddress), Forwarder(ForwarderId) }
impl PartialEq<ScopedAddress> for ResolvedNextHop {
    fn eq(&self, other: &ScopedAddress) -> bool { *self == Self::Address(*other) }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NextHop { OnLink, Gateway(ScopedAddress), Forwarder(ForwarderId) }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub destination: IpPrefix, pub source: Option<IpPrefix>, pub dscp: Option<Dscp>,
    pub link: LinkId, pub next_hop: NextHop, pub metric: u32,
}
impl Route {
    fn priority(self) -> (u8, Option<u8>, bool, Reverse<u32>) {
        (self.destination.length, self.source.map(|s| s.length), self.dscp.is_some(), Reverse(self.metric))
    }
    fn ambiguous(self, other: Self) -> bool {
        self.destination == other.destination && self.source == other.source && self.dscp == other.dscp
            && self.metric == other.metric && !(self.destination.scoped() && self.link != other.link)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits { pub links: usize, pub sources: usize, pub source_owners: usize, pub routes: usize, pub paths: usize, pub clients: usize }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage { pub links: usize, pub sources: usize, pub source_owners: usize, pub routes: usize, pub paths: usize, pub clients: usize }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkInfo { pub interface: InterfaceKey, pub mtu: u32, pub version: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathRequest { pub source: SourceId, pub destination: ScopedAddress, pub dscp: Dscp }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum PathNextHop { Address(IpAddr), Forwarder(ForwarderId) }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct PathKey {
    source: SourceId, source_address: IpAddr, destination: IpAddr, forwarding_destination: IpAddr,
    dscp: Dscp, link: LinkId, next_hop: PathNextHop, route: RouteId, forwarding: u64,
}
impl PathKey {
    const fn scoped(&self, address: IpAddr) -> ScopedAddress {
        ScopedAddress { address, zone: if is_link_local(address) { Some(self.link) } else { None } }
    }
    pub const fn context(&self) -> ContextId { self.link.context() }
    pub const fn source(&self) -> SourceId { self.source }
    pub const fn source_address(&self) -> ScopedAddress { self.scoped(self.source_address) }
    pub const fn destination(&self) -> ScopedAddress { self.scoped(self.destination) }
    pub const fn forwarding_destination(&self) -> ScopedAddress { self.scoped(self.forwarding_destination) }
    pub const fn dscp(&self) -> Dscp { self.dscp }
    pub const fn link(&self) -> LinkId { self.link }
    pub const fn next_hop(&self) -> ResolvedNextHop {
        match self.next_hop {
            PathNextHop::Address(address) => ResolvedNextHop::Address(self.scoped(address)),
            PathNextHop::Forwarder(id) => ResolvedNextHop::Forwarder(id),
        }
    }
    pub const fn route(&self) -> RouteId { self.route }
    pub const fn request(&self) -> PathRequest { PathRequest { source: self.source, destination: self.destination(), dscp: self.dscp } }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedPath { key: PathKey, first_hop_mtu: u32, link_version: u64, revision: u64 }
impl ResolvedPath {
    pub const fn key(&self) -> PathKey { self.key }
    pub const fn first_hop_mtu(&self) -> u32 { self.first_hop_mtu }
    pub const fn link_version(&self) -> u64 { self.link_version }
}

#[derive(Clone, Copy)]
struct Slot<T> { generation: NonZeroU64, value: Option<T> }
struct Table<T> { slots: Vec<Slot<T>> }
impl<T: Copy> Table<T> {
    fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self { slots: vec_filled(limit, Slot { generation: NonZeroU64::MIN, value: None })? })
    }
    fn free(&self) -> Result<usize, Error> { self.slots.iter().position(|s| s.value.is_none()).ok_or(Error::Capacity) }
    fn get(&self, context: ContextId, handle: Handle) -> Result<T, Error> { self.get_ref(context, handle).copied() }
    fn get_ref(&self, context: ContextId, handle: Handle) -> Result<&T, Error> {
        if handle.context != context { return Err(Error::ForeignContext); }
        self.slots.get(handle.slot).filter(|s| s.generation == handle.generation).and_then(|s| s.value.as_ref()).ok_or(Error::StaleHandle)
    }
    fn insert(&mut self, context: ContextId, slot: usize, generation: u64, value: T) -> Handle {
        let generation = NonZeroU64::new(generation).expect("a live path-service generation");
        self.slots[slot] = Slot { generation, value: Some(value) };
        Handle { context, slot, generation }
    }
    fn iter_live(&self, context: ContextId) -> impl Iterator<Item = (Handle, T)> + '_ {
        self.slots.iter().enumerate().filter_map(move |(slot, s)| s.value.map(|v| (Handle { context, slot, generation: s.generation }, v)))
    }
    fn any(&self, mut pred: impl FnMut(T) -> bool) -> bool { self.slots.iter().any(|s| s.value.is_some_and(&mut pred)) }
    fn clear_if(&mut self, mut pred: impl FnMut(usize, T) -> bool) {
        for (slot, s) in self.slots.iter_mut().enumerate() {
            if s.value.is_some_and(|v| pred(slot, v)) { s.value = None; }
        }
    }
    fn used(&self) -> usize { self.slots.iter().filter(|s| s.value.is_some()).count() }
}

fn vec_cap<T>(n: usize) -> Result<Vec<T>, Error> { let mut v = Vec::new(); v.try_reserve_exact(n).map_err(|_| Error::Allocation)?; Ok(v) }
fn vec_filled<T: Clone>(n: usize, val: T) -> Result<Vec<T>, Error> { let mut v = vec_cap(n)?; v.resize(n, val); Ok(v) }
fn vec_default<T: Default>(n: usize) -> Result<Vec<T>, Error> { let mut v = vec_cap(n)?; v.resize_with(n, T::default); Ok(v) }

pub struct PathService {
    context: ContextId,
    links: Table<LinkInfo>, sources: Table<ScopedAddress>, owners: Table<(SourceId, LinkId)>,
    routes: Table<Route>, paths: Table<CachedPath>, clients: Table<Client>,
    free_clients: Vec<usize>, dirty_queue: VecDeque<usize>, queued: Vec<bool>,
    route_admin: Vec<RouteAdmin>, route_segments: Vec<Box<[Ipv6Addr]>>, redirects: Vec<redirect::Redirect>,
    generation: u64, revision: u64, admin_revision: u64, plateaus: Ipv4Plateaus,
    index: PathIndex, members: PathClients,
}

impl PathService {
    pub fn new(context: ContextId, limits: Limits, lookup_key: [u8; 16]) -> Result<Self, Error> {
        let mut bytes = 0usize;
        let index_accounting = PathIndex::accounting(limits.paths)?;
        let members_accounting = PathClients::accounting(limits.paths, limits.clients)?;
        for (count, size) in [
            (limits.links, size_of::<Slot<LinkInfo>>()),
            (limits.sources, size_of::<Slot<ScopedAddress>>()),
            (limits.source_owners, size_of::<Slot<(SourceId, LinkId)>>()),
            (limits.routes, size_of::<Slot<Route>>() + size_of::<RouteAdmin>() + size_of::<Box<[Ipv6Addr]>>()),
            (limits.paths, size_of::<Slot<CachedPath>>() + size_of::<redirect::Redirect>()),
            (limits.clients, size_of::<Slot<Client>>() + 2 * size_of::<usize>() + size_of::<bool>()),
        ]
        .into_iter()
        .chain(index_accounting)
        .chain(members_accounting)
        {
            bytes = bytes.checked_add(count.checked_mul(size).ok_or(Error::Capacity)?)
                .filter(|v| *v <= isize::MAX as usize).ok_or(Error::Capacity)?;
        }
        let mut free_clients = vec_cap(limits.clients)?;
        free_clients.extend((0..limits.clients).rev());
        let mut dirty_queue = VecDeque::new();
        dirty_queue.try_reserve_exact(limits.clients).map_err(|_| Error::Allocation)?;
        Ok(Self {
            context,
            links: Table::new(limits.links)?, sources: Table::new(limits.sources)?,
            owners: Table::new(limits.source_owners)?, routes: Table::new(limits.routes)?,
            paths: Table::new(limits.paths)?, clients: Table::new(limits.clients)?,
            free_clients, dirty_queue, queued: vec_filled(limits.clients, false)?,
            route_admin: vec_filled(limits.routes, RouteAdmin::default())?,
            route_segments: vec_default(limits.routes)?, redirects: vec_cap(limits.paths)?,
            generation: 0, revision: 0, admin_revision: 0, plateaus: Ipv4Plateaus::CONTEMPORARY,
            index: PathIndex::new(limits.paths, lookup_key)?,
            members: PathClients::new(limits.paths, limits.clients)?,
        })
    }

    pub const fn context(&self) -> ContextId { self.context }
    pub const fn revision(&self) -> u64 { self.revision }
    pub fn usage(&self) -> Usage {
        Usage { links: self.links.used(), sources: self.sources.used(), source_owners: self.owners.used(),
            routes: self.routes.used(), paths: self.paths.used(), clients: self.clients.used() }
    }
    fn next_revision(&self) -> Result<u64, Error> { self.revision.checked_add(1).ok_or(Error::Exhausted) }
    fn next_generation(&self) -> Result<u64, Error> { self.generation.checked_add(1).ok_or(Error::Exhausted) }
    fn check_address(&self, a: ScopedAddress) -> Result<(), Error> { a.zone.map_or(Ok(()), |l| self.link(l).map(|_| ())) }

    pub fn register_link(&mut self, interface: InterfaceKey, mtu: u32) -> Result<LinkId, Error> {
        if mtu < 68 { return Err(Error::InvalidArgument); }
        if self.links.any(|l| l.interface == interface) { return Err(Error::Duplicate); }
        let (slot, generation, revision) = (self.links.free()?, self.next_generation()?, self.next_revision()?);
        let handle = self.links.insert(self.context, slot, generation, LinkInfo { interface, mtu, version: revision });
        self.generation = generation;
        self.commit_revision(revision);
        Ok(LinkId(handle))
    }

    pub fn link(&self, link: LinkId) -> Result<LinkInfo, Error> { self.links.get(self.context, link.0) }

    pub fn set_link_mtu(&mut self, link: LinkId, mtu: u32) -> Result<(), Error> {
        let old = self.link(link)?;
        let v6 = self.owners.any(|(s, l)| l == link && self.source_address(s).is_ok_and(|a| a.address.is_ipv6()))
            || self.routes.any(|r| r.link == link && r.destination.network.is_ipv6());
        if mtu < 68 || (mtu < 1280 && v6) { return Err(Error::InvalidArgument); }
        if old.mtu == mtu { return Ok(()); }
        let revision = self.next_revision()?;
        self.links.slots[link.0.slot].value = Some(LinkInfo { mtu, version: revision, ..old });
        self.commit_revision(revision);
        Ok(())
    }

    pub fn remove_link(&mut self, link: LinkId) -> Result<(), Error> {
        self.link(link)?;
        let revision = self.next_revision()?;
        self.links.slots[link.0.slot].value = None;
        let segs = &mut self.route_segments;
        self.routes.clear_if(|slot, r| { let rm = r.link == link; if rm { segs[slot] = Box::default(); } rm });
        self.owners.clear_if(|_, (_, l)| l == link);
        self.prune_sources();
        self.commit_revision(revision);
        Ok(())
    }

    pub fn register_source(&mut self, address: ScopedAddress, link: LinkId) -> Result<SourceId, Error> {
        let info = self.link(link)?;
        self.check_address(address)?;
        if address.zone.is_some_and(|z| z != link) || (address.address.is_ipv6() && info.mtu < 1280) {
            return Err(Error::InvalidArgument);
        }
        let existing = self.sources.iter_live(self.context).find_map(|(h, a)| (a == address).then_some(SourceId(h)));
        if let Some(source) = existing && self.owners.any(|o| o == (source, link)) { return Ok(source); }
        let owner_slot = self.owners.free()?;
        let source_slot = if existing.is_none() { Some(self.sources.free()?) } else { None };
        let generation = if source_slot.is_some() { self.next_generation()? } else { self.generation };
        let revision = self.next_revision()?;
        let source = existing.unwrap_or_else(|| SourceId(self.sources.insert(self.context, source_slot.unwrap(), generation, address)));
        self.owners.insert(self.context, owner_slot, generation, (source, link));
        self.generation = generation;
        self.commit_revision(revision);
        Ok(source)
    }

    pub fn local_source(&self, address: ScopedAddress, link: LinkId) -> Result<SourceId, Error> {
        self.link(link)?;
        self.sources.iter_live(self.context)
            .find_map(|(h, a)| (a == address && self.owners.any(|o| o == (SourceId(h), link))).then_some(SourceId(h)))
            .ok_or(Error::NoRoute)
    }

    pub fn sources(&self) -> impl Iterator<Item = (SourceId, ScopedAddress)> + '_ {
        self.sources.iter_live(self.context).map(|(h, a)| (SourceId(h), a))
    }
    pub fn source_address(&self, source: SourceId) -> Result<ScopedAddress, Error> { self.sources.get(self.context, source.0) }
    pub fn owns_source(&self, source: SourceId, link: LinkId) -> Result<bool, Error> {
        self.source_address(source)?; self.link(link)?;
        Ok(self.owners.any(|o| o == (source, link)))
    }

    pub fn remove_source_owner(&mut self, source: SourceId, link: LinkId) -> Result<(), Error> {
        if !self.owns_source(source, link)? { return Err(Error::SourceNotOwned); }
        let revision = self.next_revision()?;
        self.owners.clear_if(|_, o| o == (source, link));
        self.prune_sources();
        self.commit_revision(revision);
        Ok(())
    }

    fn prune_sources(&mut self) {
        let (ctx, owners) = (self.context, &self.owners);
        for (slot, record) in self.sources.slots.iter_mut().enumerate() {
            let source = SourceId(Handle { context: ctx, slot, generation: record.generation });
            if !owners.any(|(s, _)| s == source) { record.value = None; }
        }
    }

    fn validate_route(&self, route: Route, except: Option<RouteId>) -> Result<(), Error> {
        let link = self.link(route.link)?;
        if route.source.is_some_and(|s| s.network.is_ipv4() != route.destination.network.is_ipv4())
            || (route.destination.network.is_ipv6() && link.mtu < 1280)
        {
            return Err(Error::InvalidArgument);
        }
        if let NextHop::Gateway(gw) = route.next_hop {
            self.check_address(gw)?;
            if gw.address.is_ipv4() != route.destination.network.is_ipv4() || gw.zone.is_some_and(|z| z != route.link) {
                return Err(Error::InvalidArgument);
            }
        }
        for (slot, record) in self.routes.slots.iter().enumerate() {
            if except.is_none_or(|id| id.0.slot != slot) && record.value.is_some_and(|r| r.ambiguous(route)) {
                return Err(Error::Duplicate);
            }
        }
        Ok(())
    }

    pub fn add_route(&mut self, route: Route) -> Result<RouteId, Error> { self.add_segment_route(route, &[]) }

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
    //= reason=Implemented (reclassified from stale pre-T17 exception): PathService PathKey (crates/stacks/ntcp-path/src/service.rs:176-179) qualifies source-routed IPv6 paths by both route (RouteId carrying the owner-configured SRH segment list S1..Sn via PathService::add_segment_route) and forwarding_destination (S1). Distinct SRH segment lists sharing S1 and direct vs SRH routes to the same final destination receive distinct PathIds and isolated PMTU state (verified in crates/stacks/ntcp-path/src/service/segment_route_tests.rs and crates/stacks/ntcp-host/src/tests/segment_routes.rs).
    //# For source-routed packets (i.e. packets containing an IPv6 Routing header [RFC8200]),
    //# the source route may further qualify the local representation of a path.
    pub fn add_segment_route(&mut self, route: Route, segments: &[Ipv6Addr]) -> Result<RouteId, Error> {
        let list = segment_list(route, segments)?;
        self.validate_route(route, None)?;
        let (slot, generation, revision) = (self.routes.free()?, self.next_generation()?, self.next_revision()?);
        let id = RouteId(self.routes.insert(self.context, slot, generation, route));
        self.route_segments[slot] = list;
        self.generation = generation;
        self.commit_revision(revision);
        Ok(id)
    }

    pub fn route(&self, route: RouteId) -> Result<Route, Error> { self.routes.get(self.context, route.0) }
    pub fn route_segments(&self, route: RouteId) -> Result<&[Ipv6Addr], Error> { self.route(route)?; Ok(&self.route_segments[route.0.slot]) }

    pub fn replace_route(&mut self, old: RouteId, route: Route) -> Result<RouteId, Error> {
        self.route(old)?;
        self.validate_route(route, Some(old))?;
        let (generation, revision) = (self.next_generation()?, self.next_revision()?);
        self.transfer_route_admin(old, generation, route);
        let id = RouteId(self.routes.insert(self.context, old.0.slot, generation, route));
        self.route_segments[old.0.slot] = Box::default();
        self.generation = generation;
        self.commit_revision(revision);
        Ok(id)
    }

    pub fn remove_route(&mut self, route: RouteId) -> Result<(), Error> {
        self.route(route)?;
        let revision = self.next_revision()?;
        self.routes.slots[route.0.slot].value = None;
        self.route_segments[route.0.slot] = Box::default();
        self.commit_revision(revision);
        Ok(())
    }

    pub fn resolve(&self, request: PathRequest) -> Result<ResolvedPath, Error> { self.select(request, None) }
    pub fn resolve_via(&self, request: PathRequest, forwarding_destination: ScopedAddress) -> Result<ResolvedPath, Error> {
        self.select(request, (forwarding_destination != request.destination).then_some(forwarding_destination))
    }

    //= https://www.rfc-editor.org/rfc/rfc8201#section-3
    //= reason=No same-link bypass: PathService::select resolves an on-link route's next hop to the destination itself and keys, estimates and correlates that path exactly as a gateway path, so on-link destinations get the same shared estimate, Packet Too Big processing and PLPMTUD; the Host resolves the next hop by bounded host Neighbor Discovery (Host::resolve_neighbor holds output until an NS/NA exchange maps it), which changes no Path MTU state. Host test on_link_route_resolves_by_neighbor_discovery_and_keeps_pmtud: an on-link route is resolved by NS/NA before the SYN leaves and a downstream PTB correlated with a definitely submitted data segment lowers the path estimate to 1280 while the 1500 first-hop fact stays; core wire test ipv6_same_prefix_proxy_wire_path_does_not_bypass_downstream_ptb: 1500-to-1280 feedback, bounded repair and real receiver progress for a same-/64 peer. Namespace evidence (T19, AC-22; integration/rfc_host nd-proxy cases): the native runtime selects a destination inside its /64 through its on-link route, and a Linux router answers its Neighbor Solicitation for that destination, which lies behind it, as an NDP proxy (proxy_ndp with ip -6 neigh add proxy); no native segment precedes the solicited proxy NA and every segment carries the router's MAC with the destination's IPv6 address. After the router's downstream link falls from 1500 to 1280 its kernel-generated PTB (MTU 1280, valid checksum, Icmp6OutPktTooBigs rising by the PTBs captured) quotes a captured native packet larger than 1280, the dropped range is repaired in packets of at most 1280 octets, complete bidirectional hashed streams reach EOF with the native runtime as client and as server, the 1500-octet first-hop MTU stays, and existing and new sockets report 1280 through IPV6_MTU. The black-hole variant (the router's outgoing PTBs dropped by an owned nft rule) still delivers the stream through connection-local PLPMTUD fallback without a shared-estimate change, and the gateway variant shows the same PTB processing through an io.gateway route resolved by NS/NA.
    //# Note that Path MTU Discovery must be performed even in cases where a node "thinks" a destination is attached to the same link as itself, as it might have a PMTU lower than the link MTU. In a situation such as when a neighboring router acts as proxy [ND] for some destination, the destination can appear to be directly connected, but it is in fact more than one hop away.
    fn select(&self, request: PathRequest, explicit: Option<ScopedAddress>) -> Result<ResolvedPath, Error> {
        let matched = explicit.unwrap_or(request.destination);
        let source = self.source_address(request.source)?;
        self.check_address(matched)?; self.check_address(source)?; self.check_address(request.destination)?;
        if matched.address.is_ipv4() != request.destination.address.is_ipv4()
            || source.address.is_ipv4() != request.destination.address.is_ipv4()
            || (source.zone.is_some() && request.destination.zone.is_some() && source.zone != request.destination.zone)
        {
            return Err(Error::InvalidArgument);
        }
        if !self.owners.any(|(s, _)| s == request.source) { return Err(Error::SourceNotOwned); }
        let mut selected: Option<(RouteId, Route)> = None;
        for (h, route) in self.routes.iter_live(self.context) {
            let sr = !self.route_segments[h.slot].is_empty();
            if !route.destination.contains(matched.address)
                || (sr && (explicit.is_some() || request.destination.zone.is_some()))
                || route.source.is_some_and(|p| !p.contains(source.address))
                || route.dscp.is_some_and(|d| d != request.dscp)
                || [source.zone, matched.zone, request.destination.zone].into_iter().any(|z| z.is_some_and(|l| l != route.link))
            {
                continue;
            }
            if selected.is_none_or(|(_, old)| route.priority() > old.priority()) { selected = Some((RouteId(h), route)); }
        }
        let (id, route) = selected.ok_or(Error::NoRoute)?;
        let link = self.link(route.link)?;
        let fwd = self.route_segments[id.0.slot].first()
            .map_or(matched, |&first| ScopedAddress { address: IpAddr::V6(first), zone: None });
        let (next_hop, forwarding) = match self.redirect_for(id, fwd, request.dscp) {
            Some(r) => (PathNextHop::Address(r.target().address), r.generation()),
            None => (match route.next_hop {
                NextHop::OnLink => PathNextHop::Address(fwd.address),
                NextHop::Gateway(g) => PathNextHop::Address(g.address),
                NextHop::Forwarder(id) => PathNextHop::Forwarder(id),
            }, 0),
        };
        Ok(ResolvedPath {
            revision: self.revision, first_hop_mtu: link.mtu, link_version: link.version,
            key: PathKey {
                source: request.source, source_address: source.address, destination: request.destination.address,
                forwarding_destination: fwd.address, dscp: request.dscp, link: route.link, next_hop, route: id, forwarding,
            },
        })
    }

    pub fn validate_selection(&self, key: PathKey) -> Result<ResolvedPath, Error> {
        if key.context() != self.context { return Err(Error::ForeignContext); }
        self.link(key.link)?;
        let current = if self.route_segments(key.route)?.is_empty() {
            self.resolve_via(key.request(), key.forwarding_destination())?
        } else {
            self.resolve(key.request())?
        };
        (current.key == key).then_some(current).ok_or(Error::SelectionChanged)
    }

    pub const fn ipv4_plateaus(&self) -> Ipv4Plateaus { self.plateaus }

    //= https://www.rfc-editor.org/rfc/rfc1191#section-7
    //= reason=T7 canonical bounded16 IPv4 policy selects nine contemporary values from AWS EC2 and Google VPC MTU documentation, RFC2516 PPPoE and RFC791 wire/fallback/floor limits. PathService defaults to this compact policy and atomically replaces validated tables at runtime without source changes; public tests exercise historical/custom/contemporary replacement and fallback. The low-level ntcp adapter preserves historical defaults and Error compatibility. The Host owner also replaces the table at runtime through Host::admin_set_ipv4_plateaus (the Administration capability, the same validated PathService replacement), which the ntcp-pathctl utility's plateaus command reaches through the opt-in local control socket of the native runtime and tun_echo, the counterpart of the suggested ioctl (ntcp-path-control tests/control.rs).
    //# We do not expect that the values in the table, especially for higher MTU levels, are going to be valid forever. The values given here are an implementation suggestion, NOT a specification or requirement. Implementors should use up-to-date references to pick a set of plateaus; it is important that the table not contain too many entries or the process of searching for a PMTU might waste Internet resources. Implementors should also make it convenient for customers without source code to update the table values in their systems (for example, the table in a BSD-derived Unix kernel could be changed using a new "ioctl" command).
    pub fn set_ipv4_plateaus(&mut self, table: Ipv4Plateaus) -> Result<(), Error> {
        if self.plateaus == table { return Ok(()); }
        let revision = self.next_revision()?;
        self.plateaus = table;
        self.commit_revision(revision);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhausted_counters_and_revisions_fail_before_mutation() {
        let mut s = PathService::new(ContextId::new(1), Limits { links: 1, sources: 1, source_owners: 1, routes: 1, paths: 2, clients: 2 }, [1; 16]).unwrap();
        s.generation = u64::MAX;
        assert_eq!((s.register_link(InterfaceKey(1), 1500), s.usage().links, s.revision()), (Err(Error::Exhausted), 0, 0));
        s.generation = 0;
        let link = s.register_link(InterfaceKey(1), 1500).unwrap();
        let rt = Route { destination: IpPrefix::new("0.0.0.0".parse().unwrap(), 0).unwrap(), source: None, dscp: None, link, next_hop: NextHop::OnLink, metric: 0 };
        let id = s.add_route(rt).unwrap();
        let rev = s.revision();
        s.generation = u64::MAX;
        assert_eq!((s.replace_route(id, rt), s.route(id), s.revision()), (Err(Error::Exhausted), Ok(rt), rev));
        s.generation = 10;
        s.revision = u64::MAX;
        let policy = s.ipv4_plateaus();
        assert_eq!((s.set_link_mtu(link, 1492), s.remove_link(link), s.set_ipv4_plateaus(Ipv4Plateaus::RFC1191), s.link(link).unwrap().mtu, s.ipv4_plateaus(), s.revision()),
            (Err(Error::Exhausted), Err(Error::Exhausted), Err(Error::Exhausted), 1500, policy, u64::MAX));
        s.revision = rev;
        s.admin_revision = u64::MAX;
        let change = AdminChange { target: AdminTarget::Route(id), expected: 0, policy: AdminPolicy { discovery_disabled: true, estimate: None } };
        assert_eq!((s.prepare_admin(change, 0, 600), s.route_administration(id).unwrap().policy), (Err(Error::Exhausted), AdminPolicy::default()));
        let noop = s.prepare_admin(AdminChange { policy: AdminPolicy::default(), ..change }, 0, 600).unwrap();
        assert!(noop.is_noop());
        s.commit_admin(noop).unwrap();
        assert_eq!(s.admin_revision(), u64::MAX);
    }
}
