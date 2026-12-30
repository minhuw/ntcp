use core::alloc::{GlobalAlloc, Layout};
use core::net::{IpAddr, Ipv4Addr};
use ntcp_path::*;
use std::{alloc::System, cell::Cell};

std::thread_local! {
    static COUNT: Cell<usize> = const { Cell::new(0) };
    static REFUSE: Cell<bool> = const { Cell::new(false) };
}

fn track(call: impl FnOnce() -> *mut u8) -> *mut u8 {
    let refuse = REFUSE.try_with(Cell::get).unwrap_or(false);
    let _ = COUNT.try_with(|c| c.set(c.get() + 1));
    if refuse { core::ptr::null_mut() } else { call() }
}

struct Alloc;
#[global_allocator]
static ALLOC: Alloc = Alloc;

unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { track(|| unsafe { System.alloc(l) }) }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 { track(|| unsafe { System.alloc_zeroed(l) }) }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, s: usize) -> *mut u8 { track(|| unsafe { System.realloc(p, l, s) }) }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { System.dealloc(p, l) } }
}

#[test]
fn path_service_allocates_fallibly_once_and_zero_at_runtime() {
    let limits = Limits { links: 2, sources: 2, source_owners: 2, routes: 2, paths: 4, clients: 8 };
    REFUSE.with(|r| r.set(true));
    let refused = PathService::new(ContextId::new(1), limits, [7; 16]);
    REFUSE.with(|r| r.set(false));
    assert_eq!(refused.err(), Some(Error::Allocation));

    let mut s = PathService::new(ContextId::new(1), limits, [7; 16]).unwrap();
    let dst = |n: u8| ScopedAddress::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, n)), None).unwrap();
    let src_addr = ScopedAddress::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), None).unwrap();
    let gw = ScopedAddress::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), None).unwrap();
    let alt_gw = ScopedAddress::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)), None).unwrap();
    let prefix = IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap();
    let dscp0 = Dscp::new(0).unwrap();
    let dscp1 = Dscp::new(1).unwrap();

    let before = COUNT.with(Cell::get);

    let link = s.register_link(InterfaceKey(1), 1500).unwrap();
    let src = s.register_source(src_addr, link).unwrap();
    let rt = s.add_route(Route { destination: prefix, source: None, dscp: None, link, next_hop: NextHop::Gateway(gw), metric: 10 }).unwrap();

    let mut clients = [None; 4];
    for i in 0..4u8 {
        let req = PathRequest { source: src, destination: dst(i + 1), dscp: dscp0 };
        let (c, snap) = s.acquire(req).unwrap();
        s.acknowledge(c, snap.stamp()).unwrap();
        clients[i as usize] = Some(c);
    }
    // Share path, rebind across paths, release, and evict idle slots repeatedly.
    let (shared, snap0) = s.acquire(PathRequest { source: src, destination: dst(1), dscp: dscp0 }).unwrap();
    let (shared, _) = s.rebind(shared, PathRequest { source: src, destination: dst(2), dscp: dscp0 }).unwrap();
    s.trusted_decrease_with_hold(snap0.path(), 1400, 10).unwrap();
    while let Some(c) = s.take_dirty() {
        let st = s.stamp(c).unwrap();
        s.acknowledge(c, st).unwrap();
    }
    s.confirm_delivery(snap0.path(), 1450, s.path_snapshot(snap0.path()).unwrap().negative_revision(), 20, 20).unwrap();
    s.redirect(snap0.key(), gw, alt_gw, false).unwrap();
    s.end_redirects(link, alt_gw, NeighborLoss::Unreachable).unwrap();
    let plan = s.prepare_admin(AdminChange {
        target: AdminTarget::Route(rt),
        expected: 0,
        policy: AdminPolicy { discovery_disabled: false, estimate: Some(1300) },
    }, 30, 600).unwrap();
    s.commit_admin(plan).unwrap();

    s.release(shared).unwrap();
    for slot in &mut clients {
        s.release(slot.take().unwrap()).unwrap();
    }
    for round in 0..16u8 {
        let req = PathRequest { source: src, destination: dst(20 + round), dscp: if round % 2 == 0 { dscp0 } else { dscp1 } };
        let (c, _) = s.acquire(req).unwrap();
        let (c, _) = s.rebind(c, PathRequest { dscp: dscp1, ..req }).unwrap();
        s.release(c).unwrap();
    }
    while s.take_dirty().is_some() {}

    assert_eq!(COUNT.with(Cell::get) - before, 0);
}
