extern crate std;
use super::*;
use crate::rx_queue::{ReceiveOutcome, RxPayload, RxQueue};
use crate::test_support::{Rng, SimpleProvider, addr4, drain_endpoint, make_endpoint};
use crate::ManagedError;
use core::net::Ipv4Addr;
use ntcp_buffer::RxFrameVtable;
use std::{boxed::Box, cell::{Cell, RefCell}, vec::Vec};

std::thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static RELEASED: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}
static COUNTED: RxFrameVtable = RxFrameVtable { release };
// SAFETY: context is a Box<Vec<u8>> given up by `frame`.
unsafe fn release(context: *mut (), _: usize) {
    let mut bytes = unsafe { Box::from_raw(context.cast::<Vec<u8>>()) }; bytes.fill(0xa5);
    RELEASED.with_borrow_mut(|r| r.push(*bytes)); LIVE.set(LIVE.get() - 1);
}
fn frame(bytes: &[u8], spare: usize) -> RxFrame {
    let mut vec = Vec::with_capacity(bytes.len() + spare); vec.extend_from_slice(bytes);
    let (data, len, ts) = (vec.as_ptr(), vec.len(), vec.capacity()); LIVE.set(LIVE.get() + 1);
    // SAFETY: Vec bytes stay valid until `release` drops the Box once.
    unsafe { RxFrame::from_raw_parts(core::ptr::NonNull::new(data.cast_mut()).unwrap(), len as u32, ts as u32, &COUNTED, Box::into_raw(Box::new(vec)).cast(), 0) }
}
fn heap(bytes: &[u8], spare: usize) -> RxFrame { let mut v = Vec::with_capacity(bytes.len() + spare); v.extend_from_slice(bytes); RxFrame::from_vec(v) }
fn recheck(ip: IpMetadata, bytes: &mut [u8]) { bytes[16..18].fill(0); let sum = wire::checksum(ip, bytes).unwrap().to_be_bytes(); bytes[16..18].copy_from_slice(&sum); }

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode { Copy, Frame(usize), Heap(usize) }

fn input(ep: &mut Endpoint, mode: Mode, now: u64, ip: IpMetadata, bytes: &[u8]) -> Result<InputDisposition, EndpointError> {
    match mode {
        Mode::Copy => ep.input(now, ip, bytes),
        Mode::Frame(s) => ep.input_frame(now, ip, 0, Ipv4Options::default(), frame(bytes, s), Default::default()),
        Mode::Heap(s) => ep.input_frame(now, ip, 0, Ipv4Options::default(), heap(bytes, s), Default::default()),
    }
}
fn endpoints_with(receive: usize) -> (Endpoint, Endpoint, ListenerId, ConnectionId) {
    let cfg = EndpointConfig { max_connections: 8, max_listeners: 2, connection: ConnectionConfig { mss: 64, send_capacity: 1024, receive_capacity: receive, nagle: false, ..Default::default() }, ..Default::default() };
    let (mut a, mut b) = (make_endpoint(cfg.clone(), 1, 0), make_endpoint(cfg, 2, 0));
    let (l, c) = (b.listen(addr4(2, 8080), 4).unwrap(), a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap()); (a, b, l, c)
}
fn packets(ep: &mut Endpoint, now: u64) -> Vec<(IpMetadata, Vec<u8>)> { drain_endpoint(ep, now).into_iter().map(|(tx, b)| (tx.ip, b)).collect() }
fn pump(a: &mut Endpoint, b: &mut Endpoint, mode: Mode, now: u64) {
    for _ in 0..128 {
        let (ab, ba) = (packets(a, now), packets(b, now)); if ab.is_empty() && ba.is_empty() { return; }
        for (ip, b_) in ab { input(b, mode, now, ip, &b_).unwrap(); }
        for (ip, b_) in ba { input(a, mode, now, ip, &b_).unwrap(); }
    }
    panic!("infinite exchange");
}
fn established(mode: Mode) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let (mut a, mut b, l, c) = endpoints_with(1024); pump(&mut a, &mut b, mode, 0); let s = b.accept(l).unwrap(); (a, b, c, s)
}
fn held(b: &Endpoint, id: ConnectionId) -> usize { b.slot(id).unwrap().connection.receive_queue().storage() }
fn lent(q: &mut RxQueue, frame: RxFrame) -> &'static [u8] {
    // SAFETY (test): caller keeps frame alive until last use of slice.
    let bytes = unsafe { core::slice::from_raw_parts(frame.as_ptr(), frame.len()) }; q.lend(frame); bytes
}
fn insert(q: &mut RxQueue, seq: u32, payload: RxPayload<'_>) -> ReceiveOutcome { q.insert(Seq(seq), payload, false, false, Seq(4096), |_, _| {}) }

fn faulty_duplex(seed: u64, mode: Mode) -> (Vec<u8>, Vec<u8>) {
    let (mut a, mut b, l, client) = endpoints_with(32 * 2304); pump(&mut a, &mut b, mode, 0); let server = b.accept(l).unwrap();
    a.set_user_timeout(client, 1_000_000_000).unwrap(); b.set_user_timeout(server, 1_000_000_000).unwrap();
    let (a_data, b_data): (Vec<u8>, Vec<u8>) = ((0..4096).map(|i| ((i * 7 + seed) % 251) as u8).collect(), (0..3072).map(|i| ((i * 13 + seed) % 253) as u8).collect());
    let (mut a_s, mut b_s, mut a_cl, mut b_cl, mut a_rx, mut b_rx, mut rng, mut net) = (0, 0, false, false, Vec::new(), Vec::new(), Rng::new(seed), Vec::<(u64, bool, IpMetadata, Vec<u8>)>::new());
    for step in 1..=100_000 {
        let now = step * 10_000; a.on_timeout(now, 32).unwrap(); b.on_timeout(now, 32).unwrap();
        for (ep, id, src, sent, cl) in [(&mut a, client, &a_data, &mut a_s, &mut a_cl), (&mut b, server, &b_data, &mut b_s, &mut b_cl)] {
            if *sent < src.len() && let Ok(n) = ep.write(id, &src[*sent..src.len().min(*sent + 1 + rng.usize(197))]) { *sent += n; }
            if *sent == src.len() && !*cl { ep.shutdown(id).unwrap(); *cl = true; }
        }
        for (ep, to_b) in [(&mut a, true), (&mut b, false)] {
            for (ip, mut bytes) in packets(ep, now) {
                let c = rng.next_u64(); if c.is_multiple_of(8) || net.len() >= 128 { continue; }
                if c.is_multiple_of(17) { *bytes.last_mut().unwrap() ^= 0x80; }
                let at = now + (rng.next_u64() % 7) * 10_000;
                if c.is_multiple_of(9) { net.push((at + 20_000, to_b, ip, bytes.clone())); }
                net.push((at, to_b, ip, bytes));
            }
        }
        let mut i = 0;
        while i < net.len() {
            if net[i].0 <= now { let (_, to_b, ip, bytes) = net.swap_remove(i); let _ = input(if to_b { &mut b } else { &mut a }, mode, now, ip, &bytes); } else { i += 1; }
        }
        for (ep, id, rx) in [(&mut a, client, &mut a_rx), (&mut b, server, &mut b_rx)] {
            if rng.next_u64().is_multiple_of(4) { continue; }
            let mut out = [0; 113]; while let Ok(n) = ep.read(id, &mut out) { rx.extend_from_slice(&out[..n]); if n == 0 { break; } }
        }
        if a_rx.len() == b_data.len() && b_rx.len() == a_data.len() && a.acknowledged(client).unwrap() == a_data.len() as u64 && b.acknowledged(server).unwrap() == b_data.len() as u64 { return (a_rx, b_rx); }
    }
    panic!("duplex did not finish");
}

#[test]
fn frame_copy_equivalence_lifecycle_collapse_and_lent_refusals() {
    let copy = faulty_duplex(1, Mode::Copy);
    for spare in [0, 2304 - 64 - 52] { assert_eq!((faulty_duplex(1, Mode::Frame(spare)), LIVE.get()), (copy.clone(), 0)); }

    let (mode, ts) = (Mode::Frame(2000), |p: &(IpMetadata, Vec<u8>)| p.1.len() + 2000);
    let (mut a, mut b, c, s) = established(mode); a.write(c, &[5; 100]).unwrap();
    let data = packets(&mut a, 0); assert_eq!((LIVE.get(), data.len()), (0, 2));
    input(&mut b, mode, 0, data[1].0, &data[1].1).unwrap(); let ofo = held(&b, s); assert!(LIVE.get() == 1 && ofo >= ts(&data[1]));
    input(&mut b, mode, 0, data[1].0, &data[1].1).unwrap(); assert_eq!((LIVE.get(), held(&b, s)), (1, ofo));
    input(&mut b, mode, 0, data[0].0, &data[0].1).unwrap();
    let (frames, both, mut out) = (ts(&data[0]) + ts(&data[1]), held(&b, s), [0; 100]);
    assert!(LIVE.get() == 2 && both >= frames + 2 * size_of::<RxFrame>() && both <= frames + 16 * size_of::<RxFrame>());
    assert_eq!((b.read(s, &mut out[..63]).unwrap(), LIVE.get()), (63, 2));
    assert_eq!((b.read(s, &mut out[63..]).unwrap(), out, LIVE.get()), (37, [5; 100], 0));
    assert_ne!(held(&b, s), 0); packets(&mut b, 0); assert_eq!(held(&b, s), 0); drop((a, b)); assert_eq!(LIVE.get(), 0);

    let (mut a, mut b, l, c) = endpoints_with(16 * 2304); pump(&mut a, &mut b, mode, 0); let s = b.accept(l).unwrap();
    let data: Vec<u8> = (0..640).map(|i| (i % 251) as u8).collect(); a.write(c, &data).unwrap();
    let mut segs = packets(&mut a, 0); let first = segs.remove(0);
    for (ip, bytes) in &segs { input(&mut b, mode, 0, *ip, bytes).unwrap(); }
    assert_eq!((LIVE.get(), b.collapse_device_frames(1), LIVE.get()), (segs.len() as isize, segs.len(), 0));
    input(&mut b, mode, 0, first.0, &first.1).unwrap(); let charged = held(&b, s);
    assert!(LIVE.get() == 1 && (b.collapse_device_frames(usize::MAX), b.collapse_device_frames(usize::MAX), LIVE.get()) == (1, 0, 0) && held(&b, s) < charged);
    let (mut out, mut read) = ([0; 640], 0); while let Ok(n) = b.read(s, &mut out[read..]) { if n == 0 { break; } read += n; }
    assert_eq!((read, &out[..read]), (64 * (segs.len() + 1), &data[..read])); packets(&mut b, 0); assert_eq!(held(&b, s), 0);

    let ((mut a, mut b, w, r), data) = (established(Mode::Copy), (0..100).collect::<Vec<u8>>());
    a.write(w, &data).unwrap(); let parts = packets(&mut a, 0); let s0 = wire::parse(parts[0].0, &parts[0].1).unwrap().payload.len();
    for (ip, bytes) in &parts {
        let pkt = frame(bytes, 16); crate::allocation_tests::fail_after(0, || b.input_frame(0, *ip, 0, Default::default(), pkt, Default::default())).unwrap();
        assert_eq!((b.readable_bytes(r), LIVE.get()), (Ok(s0), 1));
    }
    input(&mut b, Mode::Heap(0), 0, parts[1].0, &parts[1].1).unwrap(); let mut out = [0; 100];
    assert_eq!((b.read(r, &mut out[..7]), LIVE.get(), b.read(r, &mut out[7..]), LIVE.get(), out.as_slice()), (Ok(7), 1, Ok(93), 0, data.as_slice()));

    let resets: Vec<_> = [Mode::Copy, Mode::Frame(512), Mode::Heap(512)].into_iter().map(|mode| {
        let (mut a, mut b, c, s) = established(mode); b.close(s).unwrap(); pump(&mut a, &mut b, mode, 0);
        a.write(c, b"late").unwrap(); let d = packets(&mut a, 0); input(&mut b, mode, 0, d[0].0, &d[0].1).unwrap();
        assert_eq!((LIVE.get(), b.close_reason(s).unwrap(), b.drop_counts()[DropReason::TcpAbortOnData]), (0, Some(crate::CloseReason::Aborted), 1));
        packets(&mut b, 0)
    }).collect();
    assert!(resets[0].len() == 1 && resets[0] == resets[1] && resets[0] == resets[2]);

    for mode in [Mode::Copy, Mode::Heap(64)] {
        let (mut a, mut b, _, c) = endpoints_with(1024);
        let syn = packets(&mut a, 0); input(&mut b, mode, 0, syn[0].0, &syn[0].1).unwrap();
        let sa = packets(&mut b, 0); input(&mut a, mode, 0, sa[0].0, &sa[0].1).unwrap(); a.abort(c).unwrap();
        let rst = packets(&mut a, 0).into_iter().find(|(_, b)| b[13] & 0x04 != 0).unwrap();
        let child = b.slots.iter().position(Option::is_some).unwrap(); let slot = b.slots[child].as_mut().unwrap();
        assert_eq!(slot.connection.state(), State::SynReceived); slot.closed_output_drained = true; let rec = b.reclaimed();
        input(&mut b, mode, 0, rst.0, &rst.1).unwrap(); assert_eq!((b.reclaimed(), b.slots[child].is_none(), b.ingress.is_none()), (rec + 1, true, true));
        #[cfg(debug_assertions)] assert!(b.ingress_bytes.is_none());
    }

    let mut q = RxQueue::new(Seq(0)); let bytes = lent(&mut q, heap(&[1; 40], 100));
    assert!(crate::allocation_tests::fail_after(0, || insert(&mut q, 0, RxPayload::Borrowed(&bytes[20..]))).refused && q.readable() == 0 && bytes == &[1; 40]);
    let f = q.end_lend().unwrap(); assert_eq!((f.len(), f.truesize()), (20, 140)); drop(f);
    assert_eq!(insert(&mut q, 20, RxPayload::Borrowed(&[3; 20])).new_bytes, 20);
    let bytes = lent(&mut q, heap(&[2; 40], 100));
    assert!(crate::allocation_tests::fail_after(0, || insert(&mut q, 0, RxPayload::Borrowed(&bytes[20..]))).refused && q.readable() == 0 && bytes == &[2; 40]);
    drop(q.end_lend().unwrap()); let bytes = lent(&mut q, heap(&[2; 40], 100));
    assert!(insert(&mut q, 0, RxPayload::Borrowed(&bytes[20..])).new_bytes == 20 && q.end_lend().is_none());
    let mut out = [0; 64]; assert_eq!((q.read(&mut out), &out[..40]), (40, [[2; 20], [3; 20]].concat().as_slice()));

    for case in 0..3 {
        let mut q = RxQueue::new(Seq(0)); if case != 2 { insert(&mut q, 100, RxPayload::Owned(heap(&[9; 10], 0))); }
        let bytes = lent(&mut q, heap(&[case as u8; 60], 2000));
        match case { 0 => assert_eq!(insert(&mut q, 0, RxPayload::Borrowed(&bytes[20..])).new_bytes, 40), 1 => assert_eq!(insert(&mut q, 50, RxPayload::Borrowed(&bytes[20..])).new_bytes, 40), _ => { let f = q.frame_of(&bytes[20..]).unwrap(); q.defer_syn(f, false, false).unwrap(); } }
        q.clear(); let f = q.end_lend().unwrap(); assert_eq!((q.rmem(), q.readable(), f.len(), f.truesize(), f[0], bytes), (0, 0, 40, 2060, case as u8, &[case as u8; 60][..])); drop(f);
    }

    let mut refusals = 0;
    for fail in 0..24 {
        let (mut a, mut b, _, _) = endpoints_with(1024); let syn = packets(&mut a, 0); b.input(0, syn[0].0, &syn[0].1).unwrap();
        let (ip, mut bytes) = packets(&mut b, 0).pop().unwrap(); bytes.extend_from_slice(b"syn-ack data"); recheck(ip, &mut bytes);
        let f = heap(&bytes, 64); let _ = crate::allocation_tests::fail_after(fail, || a.input_frame(0, ip, 0, Ipv4Options::default(), f, Default::default()));
        if a.drop_counts()[DropReason::ProtoMem] != 0 { refusals += 1; }
    }
    assert!(refusals != 0);

    let (mut a, mut b, _, _) = endpoints_with(1024); let syn = packets(&mut a, 0); b.input(0, syn[0].0, &syn[0].1).unwrap();
    let (ip, mut bytes) = packets(&mut b, 0).pop().unwrap(); bytes[13] = 0x03; recheck(ip, &mut bytes); let live = LIVE.get();
    // SAFETY (test): `seg` serves the single input before `end_ingress`.
    let seg = unsafe { a.lend_ingress(frame(&bytes, 64)) };
    a.input(0, ip, seg).unwrap(); assert_eq!(LIVE.get(), live + 1);
    let back = a.end_ingress().unwrap(); assert_eq!(&back[..], &bytes[..]); drop(back); assert_eq!(LIVE.get(), live);
}

#[test]
fn device_frames_collapse_cannot_copy_are_pruned_from_the_top_and_resent() {
    let mode = Mode::Frame(2000);
    let (mut a, mut b, l, c) = endpoints_with(16 * 2304); pump(&mut a, &mut b, mode, 0); let s = b.accept(l).unwrap();
    let data: Vec<u8> = (0..640).map(|i| (i % 251) as u8).collect(); a.write(c, &data).unwrap();
    let mut segs = packets(&mut a, 0); let first = segs.remove(0);
    for (i, (ip, bytes)) in segs.iter().enumerate() { input(&mut b, if i == 0 { Mode::Heap(0) } else { mode }, 0, *ip, bytes).unwrap(); }
    let device = segs.len() as isize - 1;
    assert_eq!((LIVE.get(), crate::allocation_tests::fail_after(0, || b.collapse_device_frames(usize::MAX)), LIVE.get()), (device, 0, device));
    let pruned = |b: &Endpoint| b.drop_counts()[DropReason::TcpOfoQueuePrune];
    assert!(device >= 2);
    assert_eq!((b.prune_device_frames(1), LIVE.get(), pruned(&b)), (1, device - 1, 1));
    assert_eq!((b.prune_device_frames(usize::MAX), LIVE.get(), pruned(&b)), (device as usize - 1, 0, device as u64));
    assert_eq!((b.prune_device_frames(usize::MAX), pruned(&b), b.slot(s).unwrap().connection.receive_queue().reset_start_predicates().1), (0, device as u64, 64));
    assert_eq!(b.transport_info(s).unwrap().receive_used, b.readable_bytes(s).unwrap() + 64);
    input(&mut b, mode, 0, first.0, &first.1).unwrap();
    let mut now = 0;
    while a.acknowledged(c).unwrap() < data.len() as u64 {
        now += 10_000; a.on_timeout(now, 32).unwrap(); b.on_timeout(now, 32).unwrap(); pump(&mut a, &mut b, mode, now);
        assert!(now < 100_000_000, "reneged data was not resent");
    }
    let (mut out, mut read) = ([0; 640], 0); while let Ok(n) = b.read(s, &mut out[read..]) { if n == 0 { break; } read += n; }
    assert_eq!((&out[..read], LIVE.get()), (&data[..], 0));
}

// The FIN waits in the adapter with the report of the segment beyond the gap, the device's frames run
// short, and the FIN is given back unsent. What it reported is gone then, and nothing may ask for it.
#[test]
fn an_output_given_back_after_a_prune_brings_no_report_of_what_was_pruned() {
    let mode = Mode::Frame(2000);
    for sack in [true, false] {
        let cfg = EndpointConfig { max_connections: 8, max_listeners: 2, connection: ConnectionConfig { mss: 64, sack, send_capacity: 1024, receive_capacity: 16 * 2304, nagle: false, ..Default::default() }, ..Default::default() };
        let (mut a, mut b) = (make_endpoint(cfg.clone(), 1, 0), make_endpoint(cfg, 2, 0));
        b.enable_output_reservations_with_packet_bytes(8, 1480, None).unwrap();
        let (l, c) = (b.listen(addr4(2, 8080), 4).unwrap(), a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap());
        pump(&mut a, &mut b, mode, 0); let s = b.accept(l).unwrap();
        let data: Vec<u8> = (0..640).map(|i| (i % 251) as u8).collect(); a.write(c, &data).unwrap();
        let segs = packets(&mut a, 0);
        input(&mut b, mode, 0, segs[2].0, &segs[2].1).unwrap();
        b.shutdown(s).unwrap();
        let mut header = [0; 256];
        let fin = loop { match b.poll_transmit_attempt(1, &mut header, 16, None).unwrap() { (_, Some(attempt)) => break attempt, (true, None) => {}, _ => panic!("no FIN") } };
        assert_eq!((header[13] & 1, b.prune_device_frames(1), LIVE.get()), (1, 1, 0));
        assert!(b.discard_unsubmitted(1, fin, None, DropReason::NeighFailed).unwrap());
        b.slot(s).unwrap().connection.receive_queue().debug_check();
        for i in [3, 0] { input(&mut b, mode, 2, segs[i].0, &segs[i].1).unwrap(); }
        let mut now = 0;
        while a.acknowledged(c).unwrap() < data.len() as u64 || a.state(c).unwrap() != State::CloseWait {
            now += 10_000; a.on_timeout(now, 32).unwrap(); b.on_timeout(now, 32).unwrap(); pump(&mut a, &mut b, mode, now);
            assert!(now < 100_000_000, "the exchange doesn't go on, SACK {sack}");
        }
        let (mut out, mut read) = ([0; 640], 0); while read < 640 { read += b.read(s, &mut out[read..]).unwrap(); }
        assert_eq!((&out[..], LIVE.get()), (&data[..], 0));
    }
}

struct ManagedPair { a: Endpoint, b: Endpoint, paths: SimpleProvider, l: ListenerId, client: ConnectionId, mode: Mode }
impl ManagedPair {
    fn new(mode: Mode, reuse_tw: bool) -> Self {
        let cfg = EndpointConfig { max_connections: 8, max_listeners: 2, reuse_time_wait: reuse_tw, connection: ConnectionConfig { mss: 64, send_capacity: 1024, receive_capacity: 8 * 2304, nagle: false, ..Default::default() }, ..Default::default() };
        let (paths, mut a, mut b) = (SimpleProvider::new(79, Ipv4Addr::new(10, 0, 0, 2)), make_endpoint(cfg.clone(), 1, 0), make_endpoint(cfg, 2, 0));
        b.enable_managed_paths(paths.service.context()).unwrap();
        let (l, client) = (b.listen(addr4(2, 8080), 4).unwrap(), a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap());
        Self { a, b, paths, l, client, mode }
    }
    fn input(&mut self, now: u64, ip: IpMetadata, bytes: &[u8]) -> (Result<InputDisposition, ManagedError<ntcp_path::Error>>, Option<RxFrame>) {
        let f = match self.mode { Mode::Copy => return (self.b.input_with_path_provider(now, self.paths.link, ip, 0, Ipv4Options::default(), bytes, Default::default(), 0, &mut self.paths), None), Mode::Frame(s) => frame(bytes, s), Mode::Heap(s) => heap(bytes, s) };
        let mut back = None; (self.b.input_frame_with_path_provider(now, self.paths.link, ip, 0, Ipv4Options::default(), f, &mut back, Default::default(), 0, &mut self.paths), back)
    }
    fn pump(&mut self, now: u64, trace: &mut Vec<(bool, Vec<u8>)>) {
        for _ in 0..128 {
            let (ab, ba) = (packets(&mut self.a, now), packets(&mut self.b, now)); if ab.is_empty() && ba.is_empty() { return; }
            for (ip, b) in ab { trace.push((true, b.clone())); self.input(now, ip, &b).0.unwrap(); }
            for (ip, b) in ba { trace.push((false, b.clone())); self.a.input(now, ip, &b).unwrap(); }
        }
        panic!("infinite managed exchange");
    }
}

#[test]
fn managed_frame_input_matches_copy_handles_reservations_aborts_and_time_wait() {
    let run = |mode| {
        let (mut m, mut trace) = (ManagedPair::new(mode, false), Vec::new()); m.pump(0, &mut trace); let s = m.b.accept(m.l).unwrap();
        let data: Vec<u8> = (0..256).map(|i| (i % 251) as u8).collect(); m.a.write(m.client, &data).unwrap();
        let mut segs = packets(&mut m.a, 1); segs.reverse(); assert_eq!(segs.len(), 4);
        for (ip, b) in &segs { trace.push((true, b.clone())); let (res, back) = m.input(1, *ip, b); assert!(res.is_ok() && back.is_none()); }
        if let Mode::Frame(_) = mode { assert_eq!(LIVE.get(), 4); }
        let (mut out, mut read) = ([0; 256], 0); while read < 256 { read += m.b.read(s, &mut out[read..read + 100.min(256 - read)]).unwrap(); }
        assert_eq!((&out[..], LIVE.get()), (&data[..], 0)); m.b.write(s, b"reply").unwrap(); m.pump(2, &mut trace);
        assert_eq!(m.a.read(m.client, &mut [0; 5]).unwrap(), 5); m.a.close(m.client).unwrap(); m.pump(3, &mut trace);
        m.b.close(s).unwrap(); m.pump(4, &mut trace); assert_eq!(LIVE.get(), 0); (trace, m.a.state(m.client), m.b.state(s))
    };
    let copy = run(Mode::Copy); assert_eq!((&copy, &copy), (&run(Mode::Frame(2000)), &run(Mode::Heap(64))));

    let (mut m, mut bytes) = (ManagedPair::new(Mode::Heap(64), false), [0; 2048]); m.b.enable_output_reservations().unwrap();
    let syn = packets(&mut m.a, 0); let (res, back) = m.input(0, syn[0].0, &syn[0].1); assert!(res.unwrap() == InputDisposition::Processed && back.is_some());
    let (out, att) = m.b.poll_reserved_transmit(0, &mut bytes, 16).unwrap(); let p = out.packet.unwrap(); assert!(m.b.accept_transmit(0, att.unwrap()).unwrap());
    m.a.input(0, p.ip, &bytes[..p.len]).unwrap(); let ack = packets(&mut m.a, 0); m.input(0, ack[0].0, &ack[0].1).0.unwrap();
    let s = m.b.accept(m.l).unwrap(); m.b.write(s, b"held").unwrap(); let att = m.b.poll_reserved_transmit(1, &mut bytes, 16).unwrap().1.unwrap();
    m.a.write(m.client, b"client data").unwrap(); let (ip, seg) = packets(&mut m.a, 1).pop().unwrap();
    let (res, back) = m.input(1, ip, &seg); assert!(matches!(res, Err(ManagedError::Endpoint(EndpointError::OutputReserved))));
    let back = back.unwrap(); assert!(&back[..] == &seg[..] && m.b.accept_transmit(1, att).unwrap());
    let (mut again, mut out) = (None, [0; 16]);
    assert_eq!(m.b.input_frame_with_path_provider(2, m.paths.link, ip, 0, Ipv4Options::default(), back, &mut again, Default::default(), 0, &mut m.paths).unwrap(), InputDisposition::Processed);
    assert!(again.is_none() && m.b.read(s, &mut out).unwrap() == 11 && &out[..11] == b"client data");

    let resets: Vec<_> = [Mode::Copy, Mode::Frame(512), Mode::Heap(512)].into_iter().map(|mode| {
        let (mut m, mut tr) = (ManagedPair::new(mode, false), Vec::new()); m.pump(0, &mut tr); let s = m.b.accept(m.l).unwrap();
        m.b.close(s).unwrap(); m.pump(0, &mut tr); m.a.write(m.client, b"late").unwrap();
        let d = packets(&mut m.a, 0); let (res, back) = m.input(0, d[0].0, &d[0].1); res.unwrap();
        if mode != Mode::Copy { assert_eq!(back.unwrap().len(), 4); }
        assert_eq!((LIVE.get(), m.b.close_reason(s).unwrap()), (0, Some(crate::CloseReason::Aborted))); packets(&mut m.b, 0)
    }).collect();
    assert!(resets[0].len() == 1 && resets[0] == resets[1] && resets[0] == resets[2]);

    let tw = |mode| {
        let (mut m, mut tr) = (ManagedPair::new(mode, true), Vec::new()); m.pump(0, &mut tr); let s = m.b.accept(m.l).unwrap();
        m.b.close(s).unwrap(); m.pump(1, &mut tr); m.a.close(m.client).unwrap(); m.pump(2, &mut tr);
        assert_eq!(m.b.state(s), Ok(State::TimeWait)); packets(&mut m.a, 1_000_000);
        m.client = m.a.connect(1_000_000, addr4(1, 40000), addr4(2, 8080)).unwrap(); m.pump(1_000_000, &mut tr);
        let repl = m.b.accept(m.l).unwrap(); assert_ne!(repl, s); m.a.write(m.client, &[7; 300]).unwrap(); m.pump(1_000_001, &mut tr);
        if let Mode::Frame(_) = mode { assert!(LIVE.get() > 0); }
        let mut out = [0; 300]; assert_eq!((m.b.read(repl, &mut out).unwrap(), out, LIVE.get()), (300, [7; 300], 0)); tr
    };
    assert_eq!(tw(Mode::Copy), tw(Mode::Frame(2000)));
}
