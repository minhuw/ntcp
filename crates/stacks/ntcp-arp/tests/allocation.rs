use core::alloc::{GlobalAlloc, Layout};
use core::net::Ipv4Addr;
use ntcp_arp::*;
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
fn storage_is_allocated_fallibly_once() {
    let limits = ArpLimits { links: 1, entries: 2, held: 2, replies: 1, addresses: 2 };
    let mut half = || Some(1u32 << 31);
    REFUSE.with(|r| r.set(true));
    let refused = ArpCache::<u8, u8>::new(limits, ArpTimers::default(), 1000);
    REFUSE.with(|r| r.set(false));
    assert_eq!(refused.err(), Some(Error::Allocation));

    let mut c = ArpCache::<u8, u8>::new(limits, ArpTimers::default(), 1000).unwrap();
    let (local, peer) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
    let req = Arp { operation: Operation::Request, sender_mac: [2, 0, 0, 0, 0, 3], sender_ip: Ipv4Addr::new(192, 0, 2, 3), target_mac: [0; 6], target_ip: local };
    let rep = Arp { operation: Operation::Reply, sender_mac: [2, 0, 0, 0, 0, 2], sender_ip: peer, target_mac: [2, 0, 0, 0, 0, 1], target_ip: local };
    let before = COUNT.with(Cell::get);
    c.add_link(0, [2, 0, 0, 0, 0, 1], &mut half).unwrap();
    c.add_address(0, local, AddressKind::Local).unwrap();
    c.add_address(0, Ipv4Addr::new(192, 0, 2, 9), AddressKind::Published([2, 0, 0, 0, 0, 9])).unwrap();
    assert_eq!(c.resolve(0, peer, 0, 1), Ok(Resolution::Held));
    c.receive(0, &req, 0, &mut half).unwrap();
    assert_eq!((c.resolve(0, Ipv4Addr::new(192, 0, 2, 4), 0, 2), c.resolve(0, peer, 0, 3)), (Ok(Resolution::Held), Err(Error::Capacity)));
    let mut frame = [0; 60];
    for now in (0..40_000).step_by(500) {
        c.service(now, &mut |_| {});
        while let Some((ctrl, tok)) = c.next_control(0, now) { ctrl.encode(&mut frame).unwrap(); c.complete(tok, ControlOutcome::Submitted, now); }
        if now == 500 { c.receive(0, &rep, now, &mut half).unwrap(); }
        while c.next_wake(|_| true).is_some() {}
        let _ = c.resolve(0, peer, now, 1);
        c.confirm(0, peer, now, now, &mut half).unwrap();
        let _ = c.next_deadline();
    }
    c.remove_link(0);
    assert_eq!(COUNT.with(Cell::get) - before, 0);
}
