//! Endpoint-level randomized property tests for `TxPool` / `ChunkArena`
//! `ChunkRef` lifecycle, reservations, GSO, shared payload leases, and budget invariants.

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
};

use ntcp_buffer::{HeapChunkSource, Payload};

use crate::{
    ConnectionId, DropReason, Endpoint, EndpointConfig, EndpointError, FreshPoll, GsoLimits,
    Instant, IpMetadata, State, TransmitAttempt, TransmitGroup, TransmitGroupLimits,
    test_support::{Rng, exchange_endpoints, receipt_for},
    wire,
};

#[derive(Clone)]
struct WireSeg {
    ip: IpMetadata,
    bytes: Vec<u8>,
}

struct PendingAttempt {
    attempt: TransmitAttempt,
    ip: IpMetadata,
    bytes: Vec<u8>,
    payload: Vec<u8>,
}

struct PendingGroup {
    group: TransmitGroup,
    segments: Vec<WireSeg>,
}

struct Side {
    ep: Endpoint,
    baseline: usize,
    pending_att: Option<PendingAttempt>,
    pending_grp: Option<PendingGroup>,
}

struct Flow {
    port: u16,
    a_id: Option<ConnectionId>,
    b_id: Option<ConnectionId>,
    a_sent: Vec<u8>,
    b_recv: Vec<u8>,
    b_sent: Vec<u8>,
    a_recv: Vec<u8>,
    a_closed: bool,
    b_closed: bool,
    last_ack_a: Option<u32>,
    last_ack_b: Option<u32>,
}

impl Flow {
    fn new(port: u16) -> Self {
        Self {
            port,
            a_id: None,
            b_id: None,
            a_sent: Vec::new(),
            b_recv: Vec::new(),
            b_sent: Vec::new(),
            a_recv: Vec::new(),
            a_closed: false,
            b_closed: false,
            last_ack_a: None,
            last_ack_b: None,
        }
    }

    fn reset(&mut self, a_id: ConnectionId) {
        self.a_id = Some(a_id);
        self.a_sent.clear();
        self.b_recv.clear();
        self.b_sent.clear();
        self.a_recv.clear();
        self.a_closed = false;
        self.b_closed = false;
        self.last_ack_a = None;
        self.last_ack_b = None;
    }

    fn verify(&self) {
        assert!(self.b_recv.len() <= self.a_sent.len());
        assert_eq!(self.b_recv.as_slice(), &self.a_sent[..self.b_recv.len()]);
        assert!(self.a_recv.len() <= self.b_sent.len());
        assert_eq!(self.a_recv.as_slice(), &self.b_sent[..self.a_recv.len()]);
    }
}

#[derive(Default)]
struct Stats {
    writes: usize,
    shared_writes: usize,
    multi_chunk: usize,
    fresh_sub: usize,
    fresh_ret: usize,
    att_prep: usize,
    att_acc: usize,
    att_rej: usize,
    att_disc: usize,
    grp_acc: usize,
    grp_rej: usize,
    drops: usize,
    closes: usize,
    aborts: usize,
    rsts: usize,
    reclaimed: usize,
    verified_bytes: usize,
}

const IP_A: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const IP_B: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
const SERVER_PORT: u16 = 8080;
const GSO_LIMITS: TransmitGroupLimits = TransmitGroupLimits {
    max_bytes: 16 * 1448,
    max_segments: 16,
    allow_psh: true,
    allow_cwr: true,
    allow_options: true,
};

fn make_side(secret: [u8; 32], chunk_size: usize) -> Side {
    let mut cfg = EndpointConfig::default();
    cfg.max_connections = 16;
    cfg.reuse_time_wait = true;
    cfg.connection.sack = true;
    cfg.connection.rack = true;
    cfg.connection.timestamps = true;
    cfg.connection.nagle = false;
    cfg.connection.time_wait_us = 200_000;
    cfg.connection.send_capacity = 64 * 1024;
    cfg.connection.receive_capacity = 64 * 1024;
    cfg.max_buffer_bytes = 64 * 1024 * 1024;
    let mut ep = Endpoint::new(cfg, secret, 0, |_| true).unwrap();
    ep.enable_tx_chunk_source(Box::new(HeapChunkSource::new(chunk_size)))
        .unwrap();
    ep.enable_output_reservations_with_packet_bytes(
        8,
        1480,
        Some(GsoLimits {
            max_bytes: 16 * 1448,
            max_segments: 16,
        }),
    )
    .unwrap();
    let baseline = ep.buffer_bytes();
    assert_eq!((ep.tx_pool_live(), ep.tx_pool_bytes()), (0, 0));
    Side {
        ep,
        baseline,
        pending_att: None,
        pending_grp: None,
    }
}

fn segment_group(ep: &Endpoint, group: TransmitGroup) -> Vec<WireSeg> {
    let view = ep.transmit_group(group).unwrap();
    let payload = ep
        .with_transmit_group_parts(group, |parts| {
            let mut flat = Vec::with_capacity(view.payload_len);
            for p in parts {
                flat.extend_from_slice(p.bytes());
            }
            flat
        })
        .unwrap();
    assert_eq!(payload.len(), view.payload_len);
    let mut out = Vec::with_capacity(view.segment_count);
    let (mut off, mut idx) = (0usize, 0usize);
    while off < payload.len() {
        let end = (off + view.segment_payload_len).min(payload.len());
        let mut hdr = view.header;
        hdr.sequence = hdr.sequence.wrapping_add(off as u32);
        if end != payload.len() {
            hdr.flags &= !(wire::PSH | wire::FIN);
        }
        if idx != 0 {
            hdr.flags &= !wire::CWR;
        }
        let mut buf = vec![0u8; 64 + (end - off)];
        let n = wire::encode(view.packet.ip, hdr, view.options, &payload[off..end], &mut buf)
            .unwrap();
        buf.truncate(n);
        out.push(WireSeg {
            ip: view.packet.ip,
            bytes: buf,
        });
        off = end;
        idx += 1;
    }
    assert_eq!(out.len(), view.segment_count);
    out
}

fn capture_prepared(
    ep: &mut Endpoint,
    now: Instant,
    attempt: TransmitAttempt,
    hdr_prefix: &[u8],
) -> Option<(IpMetadata, Vec<u8>, Vec<u8>)> {
    let pkt = *ep.transmit_attempt_packet_ref(attempt).unwrap();
    match ep.prepare_transmit_submission(now, attempt) {
        Ok(Some(prepared)) => {
            let mut seg = Vec::with_capacity(pkt.len);
            seg.extend_from_slice(hdr_prefix);
            let payload = prepared.with_tx_parts(|parts| {
                let mut p = Vec::new();
                for part in parts {
                    p.extend_from_slice(part.bytes());
                    seg.extend_from_slice(part.bytes());
                }
                p
            });
            assert_eq!(seg.len(), pkt.len);
            Some((pkt.ip, seg, payload))
        }
        _ => {
            let _ = ep.abandon_transmit(attempt);
            None
        }
    }
}

fn resolve_group(
    side: &mut Side,
    now: Instant,
    wire_out: &mut VecDeque<WireSeg>,
    rng: &mut Rng,
    stats: &mut Stats,
    force: bool,
) {
    let Some(p) = side.pending_grp.take() else {
        return;
    };
    let roll = if force { 0 } else { rng.usize(10) };
    if roll < 7 {
        if matches!(side.ep.accept_transmit_group(now, p.group), Ok(true)) {
            wire_out.extend(p.segments);
            stats.grp_acc += 1;
        } else {
            let _ = side.ep.abandon_transmit_group(p.group);
        }
    } else if roll < 9 {
        if side.ep.reject_unsubmitted_group(p.group).unwrap_or(false) {
            stats.grp_rej += 1;
        }
    } else {
        let _ = side.ep.abandon_transmit_group(p.group);
    }
}

fn resolve_attempt(
    side: &mut Side,
    now: Instant,
    wire_out: &mut VecDeque<WireSeg>,
    rng: &mut Rng,
    stats: &mut Stats,
    force: bool,
) {
    let Some(p) = side.pending_att.take() else {
        return;
    };
    let roll = if force { 0 } else { rng.usize(20) };
    if roll < 8 {
        if let Ok(Some(prepared)) = side.ep.prepare_transmit_submission(now, p.attempt) {
            let parts = prepared.with_tx_parts(|ps| {
                let mut v = Vec::new();
                for part in ps {
                    v.extend_from_slice(part.bytes());
                }
                v
            });
            assert_eq!(parts, p.payload);
            prepared.submitted(receipt_for(20, p.bytes.len(), true));
            wire_out.push_back(WireSeg {
                ip: p.ip,
                bytes: p.bytes,
            });
            stats.att_prep += 1;
        } else {
            let _ = side.ep.abandon_transmit(p.attempt);
        }
    } else if roll < 13 {
        if matches!(side.ep.accept_transmit(now, p.attempt), Ok(true)) {
            wire_out.push_back(WireSeg {
                ip: p.ip,
                bytes: p.bytes,
            });
            stats.att_acc += 1;
        } else {
            let _ = side.ep.abandon_transmit(p.attempt);
        }
    } else if roll < 16 {
        if side.ep.reject_unsubmitted(p.attempt).unwrap_or(false) {
            stats.att_rej += 1;
        }
    } else if roll < 19 {
        if side
            .ep
            .discard_unsubmitted(now, p.attempt, None, DropReason::NotSpecified)
            .unwrap_or(false)
        {
            stats.att_disc += 1;
        }
    } else {
        let _ = side.ep.abandon_transmit(p.attempt);
    }
}

fn poll_one(
    side: &mut Side,
    now: Instant,
    target: Option<ConnectionId>,
    wire_out: &mut VecDeque<WireSeg>,
    rng: &mut Rng,
    stats: &mut Stats,
) {
    if side.pending_grp.is_some() {
        resolve_group(side, now, wire_out, rng, stats, false);
        return;
    }
    if side.pending_att.is_some() {
        resolve_attempt(side, now, wire_out, rng, stats, false);
        return;
    }
    if let Some(id) = target
        && rng.percent(45)
    {
        let mut buf = [0u8; 160];
        let submit = rng.percent(55);
        let mut cap = None;
        match side.ep.offer_fresh_transmit(now, id, &mut buf, 14, false, |f| {
            let hdr_len = f.header_len();
            let mut seg = Vec::with_capacity(f.packet().len);
            let mut payload = Vec::with_capacity(f.payload_len());
            f.with_tx_packet(0, |tx| {
                assert_eq!(tx.header.len(), 14 + hdr_len);
                seg.extend_from_slice(&tx.header[14..]);
                for part in tx.payload {
                    payload.extend_from_slice(part.bytes());
                    seg.extend_from_slice(part.bytes());
                }
            })
            .unwrap();
            assert_eq!(seg.len(), f.packet().len);
            cap = Some((f.packet().ip, seg, payload));
            submit.then(|| receipt_for(20, f.packet().len, true))
        }) {
            Ok(FreshPoll::Submitted { .. }) => {
                let (ip, bytes, _) = cap.unwrap();
                wire_out.push_back(WireSeg { ip, bytes });
                stats.fresh_sub += 1;
                return;
            }
            Ok(FreshPoll::Reserved { attempt, .. }) => {
                let cap = cap.or_else(|| {
                    let res = side.ep.transmit_attempt_resident_len(attempt).unwrap();
                    capture_prepared(&mut side.ep, now, attempt, &buf[14..14 + res])
                });
                if let Some((ip, bytes, payload)) = cap {
                    stats.fresh_ret += 1;
                    side.pending_att = Some(PendingAttempt {
                        attempt,
                        ip,
                        bytes,
                        payload,
                    });
                    if rng.percent(50) {
                        resolve_attempt(side, now, wire_out, rng, stats, false);
                    }
                }
                return;
            }
            _ => {}
        }
    }
    let mut hdr = [0u8; 160];
    let owner = rng.percent(50).then_some(target).flatten();
    let Ok((_, Some(attempt))) = side.ep.poll_transmit_attempt(now, &mut hdr, 8, owner) else {
        return;
    };
    if rng.percent(80)
        && let Ok(Some(group)) = side.ep.prepare_transmit_group(attempt, GSO_LIMITS)
    {
        let segments = segment_group(&side.ep, group);
        side.pending_grp = Some(PendingGroup { group, segments });
        if rng.percent(65) {
            resolve_group(side, now, wire_out, rng, stats, false);
        }
        return;
    }
    let res = side.ep.transmit_attempt_resident_len(attempt).unwrap();
    if let Some((ip, bytes, payload)) = capture_prepared(&mut side.ep, now, attempt, &hdr[..res]) {
        side.pending_att = Some(PendingAttempt {
            attempt,
            ip,
            bytes,
            payload,
        });
        if rng.percent(65) {
            resolve_attempt(side, now, wire_out, rng, stats, false);
        }
    }
}

fn deliver_wire(
    queue: &mut VecDeque<WireSeg>,
    dst: &mut Side,
    flows: &mut [Flow],
    from_a: bool,
    now: Instant,
    rng: &mut Rng,
    stats: &mut Stats,
    faults: bool,
) {
    for _ in 0..queue.len().min(8) {
        if faults && queue.len() >= 2 && rng.percent(10) {
            queue.swap(0, 1);
        }
        let Some(seg) = queue.pop_front() else {
            break;
        };
        if let Ok(p) = wire::parse_unchecked(seg.ip, &seg.bytes)
            && p.header.flags & wire::ACK != 0
        {
            let port = if from_a {
                p.header.source_port
            } else {
                p.header.destination_port
            };
            if let Some(f) = flows.iter_mut().find(|f| f.port == port) {
                *(if from_a {
                    &mut f.last_ack_a
                } else {
                    &mut f.last_ack_b
                }) = Some(p.header.acknowledgment);
            }
        }
        if faults && rng.percent(8) {
            stats.drops += 1;
            continue;
        }
        if matches!(
            dst.ep.input(now, seg.ip, &seg.bytes),
            Err(EndpointError::OutputReserved)
        ) {
            queue.push_back(seg);
        }
    }
}

fn read_side(ep: &mut Endpoint, id: ConnectionId, out: &mut Vec<u8>, stats: &mut Stats) {
    let mut buf = [0u8; 8192];
    while let Ok(n @ 1..) = ep.read(id, &mut buf) {
        out.extend_from_slice(&buf[..n]);
        stats.verified_bytes += n;
    }
    if matches!(ep.state(id), Ok(State::Closed)) {
        while let Ok(n @ 1..) = ep.read_terminal(id, &mut buf) {
            out.extend_from_slice(&buf[..n]);
            stats.verified_bytes += n;
        }
    }
}

fn drain_reads_and_reclaim(a: &mut Side, b: &mut Side, flows: &mut [Flow], stats: &mut Stats) {
    for f in flows.iter_mut() {
        if let Some(id) = f.b_id {
            read_side(&mut b.ep, id, &mut f.b_recv, stats);
        }
        if let Some(id) = f.a_id {
            read_side(&mut a.ep, id, &mut f.a_recv, stats);
        }
        f.verify();
        for (ep, slot) in [(&mut a.ep, &mut f.a_id), (&mut b.ep, &mut f.b_id)] {
            if let Some(id) = *slot
                && matches!(ep.state(id), Ok(State::Closed))
                && ep.release(id).is_ok()
            {
                *slot = None;
                stats.reclaimed += 1;
            }
        }
    }
}

fn maybe_write(
    ep: &mut Endpoint,
    id: ConnectionId,
    sent: &mut Vec<u8>,
    rng: &mut Rng,
    stats: &mut Stats,
    leases: &Arc<AtomicUsize>,
    sliced: bool,
) {
    const W: &[usize] = &[1, 7, 64, 512, 1448, 4096, 5000, 20_000];
    const S: &[usize] = &[13, 300, 1448, 4200];
    if rng.percent(32) {
        let len = S[rng.usize(S.len())];
        let data = rng.bytes(len);
        let c = leases.clone();
        c.fetch_add(1, Ordering::SeqCst);
        let payload = if sliced {
            let off = rng.usize(16);
            let mut backing = vec![0xAA; off];
            backing.extend_from_slice(&data);
            backing.extend_from_slice(&[0xBB; 8]);
            Payload::from_vec(backing)
                .with_release(move || {
                    c.fetch_sub(1, Ordering::SeqCst);
                })
                .slice(off..off + len)
                .unwrap()
        } else {
            Payload::from_vec(data.clone()).with_release(move || {
                c.fetch_sub(1, Ordering::SeqCst);
            })
        };
        if let Ok(n) = ep.write_shared(id, payload, false, false, None) {
            sent.extend_from_slice(&data[..n]);
            stats.shared_writes += 1;
        }
    } else {
        let len = W[rng.usize(W.len())];
        let data = rng.bytes(len);
        if let Ok(n) = ep.write(id, &data) {
            sent.extend_from_slice(&data[..n]);
            stats.writes += 1;
            if n > 16 * 1024 {
                stats.multi_chunk += 1;
            }
        }
    }
}

fn try_inject_rst(
    sender: &Side,
    sender_id: ConnectionId,
    dst: &mut Side,
    dst_id: ConnectionId,
    seq: Option<u32>,
    now: Instant,
) -> bool {
    let (Some(seq), Ok(st), Ok(t)) = (seq, dst.ep.state(dst_id), sender.ep.tuple(sender_id)) else {
        return false;
    };
    if matches!(st, State::Closed) {
        return false;
    }
    let ip = IpMetadata {
        source: t.local.ip(),
        destination: t.remote.ip(),
    };
    let hdr = wire::Header {
        source_port: t.local.port(),
        destination_port: t.remote.port(),
        sequence: seq,
        acknowledgment: 0,
        flags: wire::RST,
        window: 0,
        urgent_pointer: 0,
    };
    let mut seg = [0u8; 64];
    let n = wire::encode(ip, hdr, &[], &[], &mut seg).unwrap();
    dst.ep.input(now, ip, &seg[..n]).is_ok()
}

fn run_seed(seed: u64) {
    let mut rng = Rng::new(seed);
    let mut a = make_side([seed as u8; 32], 4096);
    let mut b = make_side([(seed.wrapping_add(1)) as u8; 32], 16 * 1024);
    let remote = SocketAddr::new(IP_B, SERVER_PORT);
    let listener = b.ep.listen(remote, 16).unwrap();
    let mut flows: Vec<Flow> = (0..5)
        .map(|i| Flow::new(44_000 + (seed as u16) * 16 + i))
        .collect();
    let (mut w_ab, mut w_ba) = (VecDeque::new(), VecDeque::new());
    let mut stats = Stats::default();
    let leases = Arc::new(AtomicUsize::new(0));
    let mut now: Instant = 1_000;

    for step in 0..380usize {
        now += 1_000 + (rng.next_u64() % 15_000) + if step % 40 == 39 { 250_000 } else { 0 };
        for f in &mut flows {
            if f.a_id.is_none()
                && f.b_id.is_none()
                && rng.percent(40)
                && let Ok(id) = a.ep.connect(now, SocketAddr::new(IP_A, f.port), remote)
            {
                f.reset(id);
            }
        }
        while let Ok(srv) = b.ep.accept(listener) {
            let port = b.ep.tuple(srv).unwrap().remote.port();
            if let Some(f) = flows.iter_mut().find(|f| f.port == port && f.b_id.is_none()) {
                f.b_id = Some(srv);
            } else {
                let _ = b.ep.abort(srv);
                let _ = b.ep.release(srv);
            }
        }
        for f in &mut flows {
            if let Some(id) = f.a_id
                && !f.a_closed
                && matches!(a.ep.state(id), Ok(State::Established | State::CloseWait))
                && rng.percent(45)
            {
                maybe_write(&mut a.ep, id, &mut f.a_sent, &mut rng, &mut stats, &leases, true);
            }
            if let Some(id) = f.b_id
                && !f.b_closed
                && matches!(b.ep.state(id), Ok(State::Established | State::CloseWait))
                && rng.percent(30)
            {
                maybe_write(&mut b.ep, id, &mut f.b_sent, &mut rng, &mut stats, &leases, false);
            }
        }
        if step > 20 && step % 12 == 0 {
            let (n, start, action) = (flows.len(), rng.usize(flows.len()), rng.usize(3));
            for off in 0..n {
                let f = &mut flows[(start + off) % n];
                let hit = match action {
                    0 => {
                        let mut d = false;
                        if let Some(id) = f.a_id
                            && !f.a_closed
                            && a.ep.close(id).is_ok()
                        {
                            f.a_closed = true;
                            stats.closes += 1;
                            d = true;
                        }
                        if let Some(id) = f.b_id
                            && !f.b_closed
                            && b.ep.close(id).is_ok()
                        {
                            f.b_closed = true;
                            stats.closes += 1;
                            d = true;
                        }
                        d
                    }
                    1 => {
                        let (ep, id) = if rng.percent(50) {
                            (&mut a.ep, f.a_id)
                        } else {
                            (&mut b.ep, f.b_id)
                        };
                        if let Some(id) = id
                            && ep.abort(id).is_ok()
                        {
                            stats.aborts += 1;
                            true
                        } else {
                            false
                        }
                    }
                    _ => {
                        if let (Some(aid), Some(bid)) = (f.a_id, f.b_id) {
                            let ok = if rng.percent(50) {
                                try_inject_rst(&b, bid, &mut a, aid, f.last_ack_a, now)
                            } else {
                                try_inject_rst(&a, aid, &mut b, bid, f.last_ack_b, now)
                            };
                            if ok {
                                stats.rsts += 1;
                            }
                            ok
                        } else {
                            false
                        }
                    }
                };
                if hit {
                    break;
                }
            }
        }
        for _ in 0..6 {
            let pa = flows[rng.usize(flows.len())].a_id;
            poll_one(&mut a, now, pa, &mut w_ab, &mut rng, &mut stats);
            let pb = flows[rng.usize(flows.len())].b_id;
            poll_one(&mut b, now, pb, &mut w_ba, &mut rng, &mut stats);
        }
        deliver_wire(&mut w_ab, &mut b, &mut flows, true, now, &mut rng, &mut stats, true);
        deliver_wire(&mut w_ba, &mut a, &mut flows, false, now, &mut rng, &mut stats, true);
        let _ = a.ep.on_timeout(now, 16);
        let _ = b.ep.on_timeout(now, 16);
        drain_reads_and_reclaim(&mut a, &mut b, &mut flows, &mut stats);
    }

    // Drain, close, abort, and assert zero leaked chunks, budget, or shared leases.
    now += 1_000;
    for (s, w) in [(&mut a, &mut w_ab), (&mut b, &mut w_ba)] {
        resolve_group(s, now, w, &mut rng, &mut stats, true);
        resolve_attempt(s, now, w, &mut rng, &mut stats, true);
    }
    for f in &flows {
        if let Some(id) = f.a_id {
            let _ = a.ep.close(id);
        }
        if let Some(id) = f.b_id {
            let _ = b.ep.close(id);
        }
    }
    for _ in 0..60 {
        now += 50_000;
        for _ in 0..8 {
            for (s, w) in [(&mut a, &mut w_ab), (&mut b, &mut w_ba)] {
                poll_one(s, now, None, w, &mut rng, &mut stats);
                resolve_group(s, now, w, &mut rng, &mut stats, true);
                resolve_attempt(s, now, w, &mut rng, &mut stats, true);
            }
        }
        deliver_wire(&mut w_ab, &mut b, &mut flows, true, now, &mut rng, &mut stats, false);
        deliver_wire(&mut w_ba, &mut a, &mut flows, false, now, &mut rng, &mut stats, false);
        let _ = a.ep.on_timeout(now, 32);
        let _ = b.ep.on_timeout(now, 32);
        drain_reads_and_reclaim(&mut a, &mut b, &mut flows, &mut stats);
    }
    for f in &mut flows {
        for (ep, slot) in [(&mut a.ep, &mut f.a_id), (&mut b.ep, &mut f.b_id)] {
            if let Some(id) = slot.take() {
                let _ = ep.abort(id);
                let _ = ep.release(id);
                stats.reclaimed += 1;
            }
        }
    }
    while let Ok(srv) = b.ep.accept(listener) {
        let _ = b.ep.abort(srv);
        let _ = b.ep.release(srv);
    }
    now += 5_000_000;
    let mut drain_buf = [0u8; 256];
    for s in [&mut a, &mut b] {
        let _ = s.ep.on_timeout(now, 64);
        while let Ok((_, Some(att))) = s.ep.poll_transmit_attempt(now, &mut drain_buf, 16, None) {
            let _ = s.ep.accept_transmit(now, att);
        }
        assert_eq!((s.ep.tx_pool_live(), s.ep.tx_pool_bytes()), (0, 0));
        assert_eq!(s.ep.buffer_bytes(), s.baseline);
    }
    assert_eq!(leases.load(Ordering::SeqCst), 0);
    assert!(
        stats.writes > 0
            && stats.shared_writes > 0
            && stats.multi_chunk > 0
            && stats.fresh_sub > 0
            && stats.fresh_ret > 0
            && stats.att_prep > 0
            && stats.att_acc > 0
            && stats.att_rej > 0
            && stats.att_disc > 0
            && stats.grp_acc > 0
            && stats.grp_rej > 0
            && stats.drops > 0
            && stats.closes > 0
            && stats.aborts > 0
            && stats.rsts > 0
            && stats.reclaimed > 0
            && stats.verified_bytes > 20_000,
        "seed {seed}: non-vacuous coverage missed"
    );
}

fn run_drop_with_live_data_and_reservations(seed: u64) {
    let mut rng = Rng::new(seed ^ 0xdead_beef);
    let mut a = make_side([0x11; 32], 4096);
    let mut b = make_side([0x22; 32], 4096);
    let remote = SocketAddr::new(IP_B, SERVER_PORT + 1);
    let listener = b.ep.listen(remote, 8).unwrap();
    let clients: Vec<_> = (0..3u16)
        .map(|i| a.ep.connect(10, SocketAddr::new(IP_A, 46_000 + i), remote).unwrap())
        .collect();
    exchange_endpoints(&mut a.ep, &mut b.ep, 20);
    for _ in 0..3 {
        let _ = b.ep.accept(listener).unwrap();
    }
    let leases = Arc::new(AtomicUsize::new(0));
    for &c in &clients {
        assert!(a.ep.write(c, &rng.bytes(20_000)).unwrap() > 16 * 1024);
        let cnt = leases.clone();
        cnt.fetch_add(1, Ordering::SeqCst);
        let p = Payload::from_vec(rng.bytes(4096)).with_release(move || {
            cnt.fetch_sub(1, Ordering::SeqCst);
        });
        assert_eq!(a.ep.write_shared(c, p, false, false, None).unwrap(), 4096);
    }
    let mut hdr = [0u8; 160];
    let att0 = a.ep.poll_transmit_attempt(1000, &mut hdr, 8, Some(clients[0])).unwrap().1.unwrap();
    let grp0 = a.ep.prepare_transmit_group(att0, GSO_LIMITS).unwrap().unwrap();
    let _ = segment_group(&a.ep, grp0);
    assert!(a.ep.poll_transmit_attempt(1000, &mut hdr, 8, Some(clients[1])).unwrap().1.is_some());
    let offered = a
        .ep
        .offer_fresh_transmit(1000, clients[2], &mut hdr, 14, false, |f| {
            let _ = f.with_tx_packet(60, |_| {});
            None
        })
        .unwrap();
    if matches!(offered, FreshPoll::Unavailable) {
        assert!(a.ep.poll_transmit_attempt(1000, &mut hdr, 8, Some(clients[2])).unwrap().1.is_some());
    } else {
        assert!(matches!(offered, FreshPoll::Reserved { .. }));
    }
    assert!(a.ep.tx_pool_live() > 0);
    drop(a);
    drop(b);
    assert_eq!(leases.load(Ordering::SeqCst), 0);
}

#[test]
fn d3_endpoint_randomized_tx_pool_and_chunk_ref_lifecycle() {
    for seed in [1u64, 2, 3] {
        run_seed(seed);
        run_drop_with_live_data_and_reservations(seed);
    }
}
