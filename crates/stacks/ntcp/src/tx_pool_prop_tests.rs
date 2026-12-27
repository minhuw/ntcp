use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
};

use ntcp_buffer::{HeapChunkSource, Payload};

use crate::{
    CloseReason, ConnectionId, DropReason, Endpoint, EndpointConfig, EndpointError, FreshPoll, GsoLimits,
    Instant, IpMetadata, ListenerId, State, TransmitAttempt, TransmitGroup, TransmitGroupLimits,
    test_support::{Rng, exchange_endpoints, poll_packet, receipt_for},
    wire,
};

#[derive(Clone)]
struct WireSeg { ip: IpMetadata, bytes: Vec<u8> }
struct PendingAttempt { attempt: TransmitAttempt, ip: IpMetadata, bytes: Vec<u8>, payload: Vec<u8> }
struct PendingGroup { group: TransmitGroup, segments: Vec<WireSeg> }
struct Side { ep: Endpoint, baseline: usize, pending_att: Option<PendingAttempt>, pending_grp: Option<PendingGroup>, abandoned: Vec<End> }

impl Side {
    /// Gives an output up. That ends its connection, without a reset.
    fn abandon(&mut self, out: Result<TransmitAttempt, TransmitGroup>) {
        let owner = match out {
            Ok(attempt) => self.ep.transmit_attempt_packet_ref(attempt).and_then(|p| p.connection),
            Err(group) => self.ep.transmit_group(group).and_then(|v| v.packet.connection),
        }.filter(|&id| self.ep.state(id).is_ok()).map(|id| End::new(&self.ep, id));
        let done = match out { Ok(attempt) => self.ep.abandon_transmit(attempt), Err(group) => self.ep.abandon_transmit_group(group) };
        if done.unwrap() { self.abandoned.extend(owner); }
    }
}

/// One end of a connection. Its port is used again, so only the port with both ISNs tells which connection it is.
struct End {
    id: ConnectionId, port: u16, isns: (u32, Option<u32>),
    sent: Vec<u8>, recv: Vec<u8>,
    /// The test ended this connection before its time: what arrived is only a prefix of what was sent.
    cut: bool,
    /// The server accepted this end when the port's client was already gone or another one.
    late: bool,
    /// No more is written. After a full close no more is read either than had been read by then.
    closing: bool, read_to: Option<usize>,
    closed: Option<CloseReason>,
}

impl End {
    fn new(ep: &Endpoint, id: ConnectionId) -> Self {
        let t = ep.tuple(id).unwrap();
        let port = if t.local.port() == SERVER_PORT { t.remote.port() } else { t.local.port() };
        Self { id, port, isns: ep.isns(id), sent: vec![], recv: vec![], cut: false, late: false, closing: false, read_to: None, closed: None }
    }
}

/// Every end that the test ever had, by side.
#[derive(Default)]
struct Ends([Vec<End>; 2]);

/// The octet at `pos` of what the connection `serial` of `side` writes: it names its origin.
fn octet(side: usize, serial: usize, pos: usize) -> u8 {
    let mut x = (side as u64) << 60 ^ (serial as u64) << 40 ^ pos as u64;
    x = (x ^ x >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ x >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
    (x ^ x >> 31) as u8
}

impl Ends {
    fn serial(&self, side: usize, id: ConnectionId) -> usize { self.0[side].iter().rposition(|e| e.id == id).unwrap() }
    fn end(&mut self, side: usize, id: ConnectionId) -> &mut End { let k = self.serial(side, id); &mut self.0[side][k] }
    fn open(&mut self, side: usize, new: End) {
        assert!(self.0[side].iter().all(|e| e.id != new.id && (e.port, e.isns.0) != (new.port, new.isns.0)), "an identity twice");
        self.0[side].push(new);
    }
    /// The other end of the same connection.
    fn peer(&self, side: usize, serial: usize) -> Option<usize> {
        let e = &self.0[side][serial];
        self.0[1 - side].iter().position(|p| p.port == e.port && Some(p.isns.0) == e.isns.1 && Some(e.isns.0) == p.isns.1)
    }
    /// The next `len` octets that this end writes.
    fn next(&self, side: usize, id: ConnectionId, len: usize) -> Vec<u8> {
        let k = self.serial(side, id);
        let base = self.0[side][k].sent.len();
        (base..base + len).map(|pos| octet(side, k, pos)).collect()
    }
    fn wrote(&mut self, side: usize, id: ConnectionId, data: &[u8]) { self.end(side, id).sent.extend_from_slice(data); }
    /// Each octet has to be the one that the other end of this very connection wrote at this position.
    fn got(&mut self, side: usize, id: ConnectionId, data: &[u8]) {
        let k = self.serial(side, id);
        let peer = self.peer(side, k).expect("data from a connection that nobody opened");
        let at = self.0[side][k].recv.len();
        let sent = self.0[1 - side][peer].sent.get(at..).unwrap_or(&[]);
        if let Some(i) = data.iter().enumerate().position(|(i, b)| sent.get(i) != Some(b)) {
            let run = &data[i..data.len().min(i + 24)];
            let from: Vec<_> = self.0[1 - side].iter().enumerate().flat_map(|(k, e)| (0..e.sent.len()).map(move |p| (k, p)))
                .filter(|&(k, p)| run.iter().enumerate().all(|(i, &b)| octet(1 - side, k, p + i) == b)).take(4).collect();
            panic!("connection {k} of side {side} got at {} what {peer} did not write there; origins (connection, position) {from:?}", at + i);
        }
        self.0[side][k].recv.extend_from_slice(data);
    }
    /// Reads all that every open end has, also one that no flow holds any more, and releases what is closed.
    fn drain(&mut self, side: usize, s: &mut Side, st: &mut Stats) {
        let (ep, mut buf) = (&mut s.ep, [0u8; 8192]);
        for mut e in s.abandoned.drain(..) {
            if let Some(known) = self.0[side].iter_mut().find(|k| k.id == e.id) { known.cut = true; continue; }
            // Not accepted yet, and never will be.
            (e.cut, e.closed) = (true, ep.state(e.id).is_err().then_some(CloseReason::Aborted));
            self.open(side, e);
        }
        for k in 0..self.0[side].len() {
            if self.0[side][k].closed.is_some() { continue; }
            let id = self.0[side][k].id;
            self.0[side][k].isns = ep.isns(id);
            while let Ok(n @ 1..) = ep.read(id, &mut buf) { self.got(side, id, &buf[..n]); st.verified_bytes += n; }
            if !matches!(ep.state(id), Ok(State::Closed)) { continue; }
            while let Ok(n @ 1..) = ep.read_terminal(id, &mut buf) { self.got(side, id, &buf[..n]); st.verified_bytes += n; }
            let reason = ep.close_reason(id).unwrap().unwrap();
            if ep.release(id).is_ok() { self.0[side][k].closed = Some(reason); st.reclaimed += 1; }
        }
    }
    fn close(&mut self, side: usize, ep: &mut Endpoint, id: ConnectionId, full: bool) -> bool {
        let e = self.end(side, id);
        if e.closing || (if full { ep.close(id) } else { ep.shutdown(id) }).is_err() { return false; }
        (e.closing, e.read_to) = (true, full.then_some(e.recv.len()));
        true
    }
    fn is_open(&self, side: usize, id: ConnectionId) -> bool { self.0[side][self.serial(side, id)].closed.is_none() }
    /// All ends are closed. A connection that the test let live has ended in order, with equal octets on both sides.
    fn verify(&self, st: &mut Stats) {
        for side in 0..2 {
            for (k, e) in self.0[side].iter().enumerate() {
                let reason = e.closed.expect("still open");
                st.late += usize::from(e.late && !e.recv.is_empty());
                let Some(p) = self.peer(side, k).map(|p| &self.0[1 - side][p]) else {
                    assert!(e.recv.is_empty() && (e.cut || e.sent.is_empty()), "connection {k} of side {side} ({reason:?}, {:?}, {:?}) wrote {} to nobody", e.read_to, e.isns, e.sent.len());
                    continue;
                };
                // Data that comes after a full close is answered with a reset (RFC 9293, SHLD-3).
                let unread = |e: &End, p: &End| e.read_to.is_some_and(|n| p.sent.len() > n);
                if e.cut || p.cut || unread(e, p) || unread(p, e) { assert!(p.sent.starts_with(&e.recv)); st.cut += 1; continue; }
                // Or with a reset when its FIN had to be repeated and the peer's TIME-WAIT was over.
                assert!(reason == CloseReason::Normal || reason == CloseReason::Reset && p.closed == Some(CloseReason::Normal), "connection {k} of side {side}: {reason:?}");
                assert!(e.recv == p.sent, "connection {k} of side {side} got {} of {} octets", e.recv.len(), p.sent.len());
                st.whole += 1;
            }
        }
    }
}

/// Drives one port of the client. The server's end is held only while it belongs to the client's present one.
struct Flow { port: u16, id: [Option<ConnectionId>; 2], last_ack: [Option<u32>; 2] }

impl Flow {
    fn new(port: u16) -> Self { Self { port, id: [None; 2], last_ack: [None; 2] } }
    fn holds(&self, ends: &Ends, srv: ConnectionId) -> bool {
        self.id[0].is_some_and(|id| Some(ends.0[0][ends.serial(0, id)].isns.0) == ends.0[1][ends.serial(1, srv)].isns.1)
    }
}

#[derive(Default)]
struct Stats {
    writes: usize, shared_writes: usize, multi_chunk: usize, fresh_sub: usize, fresh_ret: usize,
    att_prep: usize, att_acc: usize, att_rej: usize, att_disc: usize, grp_acc: usize, grp_rej: usize,
    drops: usize, closes: usize, aborts: usize, rsts: usize, reclaimed: usize, verified_bytes: usize,
    whole: usize, cut: usize, late: usize,
}

const IP_A: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const IP_B: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
const SERVER_PORT: u16 = 8080;
const GSO_LIMITS: TransmitGroupLimits = TransmitGroupLimits {
    max_bytes: 16 * 1448, max_segments: 16, allow_psh: true, allow_cwr: true, allow_options: true,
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
    ep.enable_tx_chunk_source(Box::new(HeapChunkSource::new(chunk_size))).unwrap();
    ep.enable_output_reservations_with_packet_bytes(
        8, 1480, Some(GsoLimits { max_bytes: 16 * 1448, max_segments: 16 }),
    ).unwrap();
    let baseline = ep.buffer_bytes();
    assert_eq!((ep.tx_pool_live(), ep.tx_pool_bytes()), (0, 0));
    Side { ep, baseline, pending_att: None, pending_grp: None, abandoned: vec![] }
}

fn segment_group(ep: &Endpoint, group: TransmitGroup) -> Vec<WireSeg> {
    let view = ep.transmit_group(group).unwrap();
    let payload = ep.with_transmit_group_parts(group, |parts| {
        parts.iter().flat_map(|p| p.bytes()).copied().collect::<Vec<_>>()
    }).unwrap();
    assert_eq!(payload.len(), view.payload_len);
    let mut out = Vec::with_capacity(view.segment_count);
    let (mut off, mut idx) = (0usize, 0usize);
    while off < payload.len() {
        let end = (off + view.segment_payload_len).min(payload.len());
        let mut hdr = view.header;
        hdr.sequence = hdr.sequence.wrapping_add(off as u32);
        if end != payload.len() { hdr.flags &= !(wire::PSH | wire::FIN); }
        if idx != 0 { hdr.flags &= !wire::CWR; }
        let mut buf = vec![0u8; 64 + (end - off)];
        let n = wire::encode(view.packet.ip, hdr, view.options, &payload[off..end], &mut buf).unwrap();
        buf.truncate(n);
        out.push(WireSeg { ip: view.packet.ip, bytes: buf });
        off = end;
        idx += 1;
    }
    assert_eq!(out.len(), view.segment_count);
    out
}

fn capture_prepared(side: &mut Side, now: Instant, attempt: TransmitAttempt, hdr_prefix: &[u8]) -> Option<(IpMetadata, Vec<u8>, Vec<u8>)> {
    let pkt = *side.ep.transmit_attempt_packet_ref(attempt).unwrap();
    match side.ep.prepare_transmit_submission(now, attempt) {
        Ok(Some(prepared)) => {
            let mut seg = hdr_prefix.to_vec();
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
        _ => { side.abandon(Ok(attempt)); None }
    }
}

fn resolve_group(side: &mut Side, now: Instant, out: &mut VecDeque<WireSeg>, rng: &mut Rng, st: &mut Stats, force: bool) {
    let Some(p) = side.pending_grp.take() else { return };
    match if force { 0 } else { rng.usize(10) } {
        0..7 => if matches!(side.ep.accept_transmit_group(now, p.group), Ok(true)) {
            out.extend(p.segments);
            st.grp_acc += 1;
        } else { side.abandon(Err(p.group)); }
        9 if rng.percent(5) => side.abandon(Err(p.group)),
        _ => if side.ep.reject_unsubmitted_group(p.group).unwrap_or(false) { st.grp_rej += 1; }
    }
}

fn resolve_attempt(side: &mut Side, now: Instant, out: &mut VecDeque<WireSeg>, rng: &mut Rng, st: &mut Stats, force: bool) {
    let Some(p) = side.pending_att.take() else { return };
    match if force { 0 } else { rng.usize(20) } {
        0..8 => if let Ok(Some(prep)) = side.ep.prepare_transmit_submission(now, p.attempt) {
            let parts: Vec<u8> = prep.with_tx_parts(|ps| ps.iter().flat_map(|x| x.bytes()).copied().collect());
            assert_eq!(parts, p.payload);
            prep.submitted(receipt_for(20, p.bytes.len(), true));
            out.push_back(WireSeg { ip: p.ip, bytes: p.bytes });
            st.att_prep += 1;
        } else { side.abandon(Ok(p.attempt)); }
        8..13 => if matches!(side.ep.accept_transmit(now, p.attempt), Ok(true)) {
            out.push_back(WireSeg { ip: p.ip, bytes: p.bytes });
            st.att_acc += 1;
        } else { side.abandon(Ok(p.attempt)); }
        19 if rng.percent(5) => side.abandon(Ok(p.attempt)),
        13..16 | 19 => if side.ep.reject_unsubmitted(p.attempt).unwrap_or(false) { st.att_rej += 1; }
        _ => if side.ep.discard_unsubmitted(now, p.attempt, None, DropReason::NotSpecified).unwrap_or(false) { st.att_disc += 1; }
    }
}

fn poll_one(side: &mut Side, now: Instant, target: Option<ConnectionId>, out: &mut VecDeque<WireSeg>, rng: &mut Rng, st: &mut Stats) {
    if side.pending_grp.is_some() { resolve_group(side, now, out, rng, st, false); return; }
    if side.pending_att.is_some() { resolve_attempt(side, now, out, rng, st, false); return; }
    if let Some(id) = target && rng.percent(45) {
        let mut buf = [0u8; 160];
        let submit = rng.percent(55);
        let mut cap = None;
        match side.ep.offer_fresh_transmit(now, id, &mut buf, 14, false, |f| {
            let (hdr_len, mut seg, mut payload) = (f.header_len(), Vec::with_capacity(f.packet().len), Vec::with_capacity(f.payload_len()));
            f.with_tx_packet(0, |tx| {
                assert_eq!(tx.header.len(), 14 + hdr_len);
                seg.extend_from_slice(&tx.header[14..]);
                for part in tx.payload {
                    payload.extend_from_slice(part.bytes());
                    seg.extend_from_slice(part.bytes());
                }
            }).unwrap();
            assert_eq!(seg.len(), f.packet().len);
            cap = Some((f.packet().ip, seg, payload));
            submit.then(|| receipt_for(20, f.packet().len, true))
        }) {
            Ok(FreshPoll::Submitted { .. }) => {
                let (ip, bytes, _) = cap.unwrap();
                out.push_back(WireSeg { ip, bytes });
                st.fresh_sub += 1;
                return;
            }
            Ok(FreshPoll::Reserved { attempt, .. }) => {
                let cap = cap.or_else(|| {
                    let res = side.ep.transmit_attempt_resident_len(attempt).unwrap();
                    capture_prepared(side, now, attempt, &buf[14..14 + res])
                });
                if let Some((ip, bytes, payload)) = cap {
                    st.fresh_ret += 1;
                    side.pending_att = Some(PendingAttempt { attempt, ip, bytes, payload });
                    if rng.percent(50) { resolve_attempt(side, now, out, rng, st, false); }
                }
                return;
            }
            _ => {}
        }
    }
    let mut hdr = [0u8; 160];
    let owner = rng.percent(50).then_some(target).flatten();
    let Ok((_, Some(attempt))) = side.ep.poll_transmit_attempt(now, &mut hdr, 8, owner) else { return };
    if rng.percent(80) && let Ok(Some(group)) = side.ep.prepare_transmit_group(attempt, GSO_LIMITS) {
        side.pending_grp = Some(PendingGroup { group, segments: segment_group(&side.ep, group) });
        if rng.percent(65) { resolve_group(side, now, out, rng, st, false); }
        return;
    }
    let res = side.ep.transmit_attempt_resident_len(attempt).unwrap();
    if let Some((ip, bytes, payload)) = capture_prepared(side, now, attempt, &hdr[..res]) {
        side.pending_att = Some(PendingAttempt { attempt, ip, bytes, payload });
        if rng.percent(65) { resolve_attempt(side, now, out, rng, st, false); }
    }
}

fn deliver_wire(q: &mut VecDeque<WireSeg>, dst: &mut Side, flows: &mut [Flow], src: usize, now: Instant, rng: &mut Rng, st: &mut Stats, faults: bool) {
    for _ in 0..q.len().min(8) {
        if faults && q.len() >= 2 && rng.percent(10) { q.swap(0, 1); }
        let Some(seg) = q.pop_front() else { break };
        if let Ok(p) = wire::parse_unchecked(seg.ip, &seg.bytes) && p.header.flags & wire::ACK != 0 {
            let port = if src == 0 { p.header.source_port } else { p.header.destination_port };
            if let Some(f) = flows.iter_mut().find(|f| f.port == port) {
                f.last_ack[src] = Some(p.header.acknowledgment);
            }
        }
        if faults && rng.percent(8) { st.drops += 1; continue; }
        if matches!(dst.ep.input(now, seg.ip, &seg.bytes), Err(EndpointError::OutputReserved)) {
            q.push_back(seg);
        }
    }
}

fn drain_reads_and_reclaim(a: &mut Side, b: &mut Side, ends: &mut Ends, flows: &mut [Flow], st: &mut Stats) {
    ends.drain(1, b, st);
    ends.drain(0, a, st);
    for f in flows { for side in 0..2 { f.id[side] = f.id[side].filter(|&id| ends.is_open(side, id)); } }
}

fn accept_all(b: &mut Side, listener: ListenerId, ends: &mut Ends, flows: &mut [Flow]) {
    while let Ok(srv) = b.ep.accept(listener) {
        ends.open(1, End::new(&b.ep, srv));
        // It can be the peer of a client that is gone: then it lives on by itself, and its octets count as its own.
        if let Some(f) = flows.iter_mut().find(|f| f.holds(ends, srv)) { f.id[1] = Some(srv); } else { ends.end(1, srv).late = true; }
    }
}

fn maybe_write(ep: &mut Endpoint, id: ConnectionId, side: usize, ends: &mut Ends, rng: &mut Rng, st: &mut Stats, leases: &Arc<AtomicUsize>) {
    const W: &[usize] = &[1, 7, 64, 512, 1448, 4096, 5000, 20_000];
    const S: &[usize] = &[13, 300, 1448, 4200];
    if rng.percent(32) {
        let len = S[rng.usize(S.len())];
        let data = ends.next(side, id, len);
        let c = leases.clone();
        c.fetch_add(1, Ordering::SeqCst);
        let payload = if side == 0 {
            let off = rng.usize(16);
            let mut backing = vec![0xAA; off];
            backing.extend_from_slice(&data);
            backing.extend_from_slice(&[0xBB; 8]);
            Payload::from_vec(backing).with_release(move || { c.fetch_sub(1, Ordering::SeqCst); }).slice(off..off + len).unwrap()
        } else {
            Payload::from_vec(data.clone()).with_release(move || { c.fetch_sub(1, Ordering::SeqCst); })
        };
        if let Ok(n) = ep.write_shared(id, payload, false, false, None) {
            ends.wrote(side, id, &data[..n]);
            st.shared_writes += 1;
        }
    } else {
        let len = W[rng.usize(W.len())];
        let data = ends.next(side, id, len);
        if let Ok(n) = ep.write(id, &data) {
            ends.wrote(side, id, &data[..n]);
            st.writes += 1;
            if n > 16 * 1024 { st.multi_chunk += 1; }
        }
    }
}

fn try_inject_rst(sender: &Side, sid: ConnectionId, dst: &mut Side, did: ConnectionId, seq: Option<u32>, now: Instant) -> bool {
    let (Some(seq), Ok(st), Ok(t)) = (seq, dst.ep.state(did), sender.ep.tuple(sid)) else { return false };
    if matches!(st, State::Closed) { return false; }
    let ip = IpMetadata { source: t.local.ip(), destination: t.remote.ip() };
    let hdr = wire::Header { source_port: t.local.port(), destination_port: t.remote.port(), sequence: seq, acknowledgment: 0, flags: wire::RST, ae: false, window: 0, urgent_pointer: 0 };
    let mut seg = [0u8; 64];
    let n = wire::encode(ip, hdr, &[], &[], &mut seg).unwrap();
    dst.ep.input(now, ip, &seg[..n]).is_ok()
}

fn run_seed(seed: u64) -> Stats {
    let mut rng = Rng::new(seed);
    let (mut a, mut b) = (make_side([seed as u8; 32], 4096), make_side([seed.wrapping_add(1) as u8; 32], 16 * 1024));
    let remote = SocketAddr::new(IP_B, SERVER_PORT);
    let listener = b.ep.listen(remote, 16).unwrap();
    let mut ends = Ends::default();
    let mut flows: Vec<Flow> = (0..5).map(|i| Flow::new(44_000 + (seed as u16) * 16 + i)).collect();
    let (mut w_ab, mut w_ba, mut st, leases, mut now) = (VecDeque::new(), VecDeque::new(), Stats::default(), Arc::new(AtomicUsize::new(0)), 1_000u64);

    for step in 0..380usize {
        now += 1_000 + (rng.next_u64() % 15_000) + if step % 40 == 39 { 250_000 } else { 0 };
        for f in &mut flows {
            if f.id == [None, None] && rng.percent(40) && let Ok(id) = a.ep.connect(now, SocketAddr::new(IP_A, f.port), remote) {
                ends.open(0, End::new(&a.ep, id));
                (f.id[0], f.last_ack) = (Some(id), [None; 2]);
            }
        }
        if rng.percent(30) { accept_all(&mut b, listener, &mut ends, &mut flows); }
        for f in &mut flows {
            for (ep, idx, pct) in [(&mut a.ep, 0, 45), (&mut b.ep, 1, 30)] {
                if let Some(id) = f.id[idx] && !ends.end(idx, id).closing && matches!(ep.state(id), Ok(State::Established | State::CloseWait)) && rng.percent(pct) {
                    maybe_write(ep, id, idx, &mut ends, &mut rng, &mut st, &leases);
                }
            }
        }
        if step > 20 && step % 12 == 0 {
            let (n, start, action) = (flows.len(), rng.usize(flows.len()), rng.usize(3));
            for off in 0..n {
                let f = &mut flows[(start + off) % n];
                let hit = match action {
                    0 => {
                        let (mut d, full) = (false, rng.percent(50));
                        for (ep, i) in [(&mut a.ep, 0), (&mut b.ep, 1)] {
                            if let Some(id) = f.id[i] && ends.close(i, ep, id, full) {
                                st.closes += 1; d = true;
                            }
                        }
                        d
                    }
                    1 => {
                        let (ep, i) = if rng.percent(50) { (&mut a.ep, 0) } else { (&mut b.ep, 1) };
                        f.id[i].is_some_and(|id| ep.abort(id).is_ok() && { ends.end(i, id).cut = true; st.aborts += 1; true })
                    }
                    _ => match (f.id[0], f.id[1]) {
                        (Some(aid), Some(bid)) => {
                            let to_a = rng.percent(50);
                            let ok = if to_a { try_inject_rst(&b, bid, &mut a, aid, f.last_ack[0], now) } else { try_inject_rst(&a, aid, &mut b, bid, f.last_ack[1], now) };
                            if ok { st.rsts += 1; }
                            // One that is not at the next octet is refused, and the connection goes on.
                            for (ep, i, id) in [(&a.ep, 0, aid), (&b.ep, 1, bid)] {
                                if ok && to_a == (i == 0) && matches!(ep.state(id), Ok(State::Closed)) { ends.end(i, id).cut = true; }
                            }
                            ok
                        }
                        _ => false,
                    },
                };
                if hit { break; }
            }
        }
        for _ in 0..6 {
            let pa = flows[rng.usize(flows.len())].id[0];
            poll_one(&mut a, now, pa, &mut w_ab, &mut rng, &mut st);
            let pb = flows[rng.usize(flows.len())].id[1];
            poll_one(&mut b, now, pb, &mut w_ba, &mut rng, &mut st);
        }
        deliver_wire(&mut w_ab, &mut b, &mut flows, 0, now, &mut rng, &mut st, true);
        deliver_wire(&mut w_ba, &mut a, &mut flows, 1, now, &mut rng, &mut st, true);
        let _ = a.ep.on_timeout(now, 16);
        let _ = b.ep.on_timeout(now, 16);
        drain_reads_and_reclaim(&mut a, &mut b, &mut ends, &mut flows, &mut st);
    }

    now += 1_000;
    for (s, w) in [(&mut a, &mut w_ab), (&mut b, &mut w_ba)] {
        resolve_group(s, now, w, &mut rng, &mut st, true);
        resolve_attempt(s, now, w, &mut rng, &mut st, true);
    }
    // No faults any more: what is left gets all its octets through and ends by itself.
    let mut rounds = 0;
    while ends.0.iter().flatten().any(|e| e.closed.is_none())
        || [&a, &b].iter().any(|s| (s.ep.tx_pool_live(), s.ep.tx_pool_bytes(), s.ep.buffer_bytes()) != (0, 0, s.baseline))
    {
        rounds += 1;
        assert!(rounds < 5_000, "seed {seed}: something never ends");
        now += if rounds < 200 { 50_000 } else { 1_000_000 };
        accept_all(&mut b, listener, &mut ends, &mut flows);
        for (s, i) in [(&mut a, 0), (&mut b, 1)] {
            for k in 0..ends.0[i].len() {
                let e = &ends.0[i][k];
                if e.closed.is_some() { continue; }
                if !e.closing {
                    ends.close(i, &mut s.ep, e.id, false);
                } else if e.read_to.is_none() && matches!(s.ep.state(e.id), Ok(State::FinWait2))
                    && ends.peer(i, k).is_some_and(|p| ends.0[1 - i][p].cut && ends.0[1 - i][p].closed.is_some())
                {
                    // A cut peer cannot send its FIN. Give up the read side that shutdown left open.
                    s.ep.close(e.id).unwrap();
                    ends.0[i][k].read_to = Some(e.recv.len());
                }
            }
        }
        for _ in 0..8 {
            for (s, w) in [(&mut a, &mut w_ab), (&mut b, &mut w_ba)] {
                poll_one(s, now, None, w, &mut rng, &mut st);
                resolve_group(s, now, w, &mut rng, &mut st, true);
                resolve_attempt(s, now, w, &mut rng, &mut st, true);
            }
        }
        deliver_wire(&mut w_ab, &mut b, &mut flows, 0, now, &mut rng, &mut st, false);
        deliver_wire(&mut w_ba, &mut a, &mut flows, 1, now, &mut rng, &mut st, false);
        let _ = a.ep.on_timeout(now, 32);
        let _ = b.ep.on_timeout(now, 32);
        drain_reads_and_reclaim(&mut a, &mut b, &mut ends, &mut flows, &mut st);
    }
    ends.verify(&mut st);
    assert_eq!(leases.load(Ordering::SeqCst), 0);
    st
}

fn assert_coverage(seed: u64, st: &Stats) {
    assert!(
        [st.writes, st.shared_writes, st.multi_chunk, st.fresh_sub, st.fresh_ret, st.att_prep,
         st.att_acc, st.att_rej, st.att_disc, st.grp_acc, st.grp_rej, st.drops, st.closes,
         st.aborts, st.rsts, st.reclaimed].into_iter().all(|n| n > 0) && st.verified_bytes > 20_000,
        "seed {seed}: non-vacuous coverage missed"
    );
}

fn run_drop_with_live_data_and_reservations(seed: u64) {
    let mut rng = Rng::new(seed ^ 0xdead_beef);
    let (mut a, mut b) = (make_side([0x11; 32], 4096), make_side([0x22; 32], 4096));
    let remote = SocketAddr::new(IP_B, SERVER_PORT + 1);
    let listener = b.ep.listen(remote, 8).unwrap();
    let clients: Vec<_> = (0..3u16).map(|i| a.ep.connect(10, SocketAddr::new(IP_A, 46_000 + i), remote).unwrap()).collect();
    exchange_endpoints(&mut a.ep, &mut b.ep, 20);
    for _ in 0..3 { let _ = b.ep.accept(listener).unwrap(); }
    let leases = Arc::new(AtomicUsize::new(0));
    for &c in &clients {
        assert!(a.ep.write(c, &rng.bytes(20_000)).unwrap() > 16 * 1024);
        let cnt = leases.clone();
        cnt.fetch_add(1, Ordering::SeqCst);
        let p = Payload::from_vec(rng.bytes(4096)).with_release(move || { cnt.fetch_sub(1, Ordering::SeqCst); });
        assert_eq!(a.ep.write_shared(c, p, false, false, None).unwrap(), 4096);
    }
    let mut hdr = [0u8; 160];
    let att0 = a.ep.poll_transmit_attempt(1000, &mut hdr, 8, Some(clients[0])).unwrap().1.unwrap();
    let grp0 = a.ep.prepare_transmit_group(att0, GSO_LIMITS).unwrap().unwrap();
    let _ = segment_group(&a.ep, grp0);
    assert!(a.ep.poll_transmit_attempt(1000, &mut hdr, 8, Some(clients[1])).unwrap().1.is_some());
    let offered = a.ep.offer_fresh_transmit(1000, clients[2], &mut hdr, 14, false, |f| { let _ = f.with_tx_packet(60, |_| {}); None }).unwrap();
    if matches!(offered, FreshPoll::Unavailable) {
        assert!(a.ep.poll_transmit_attempt(1000, &mut hdr, 8, Some(clients[2])).unwrap().1.is_some());
    } else {
        assert!(matches!(offered, FreshPoll::Reserved { .. }));
    }
    assert!(a.ep.tx_pool_live() > 0);
    drop((a, b));
    assert_eq!(leases.load(Ordering::SeqCst), 0);
}

#[test]
fn d3_endpoint_randomized_tx_pool_and_chunk_ref_lifecycle() {
    for seed in [1u64, 2, 3] {
        assert_coverage(seed, &run_seed(seed));
        run_drop_with_live_data_and_reservations(seed);
    }
    // More of them only for their octets: whole connections, and server ends accepted after their client was gone.
    let (whole, late) = (4..=32).map(run_seed).fold((0, 0), |n, st| (n.0 + st.whole, n.1 + st.late));
    assert!(whole > 0 && late > 0, "{whole} whole ends, {late} late ones");
}

/// The server accepts a connection only when its client is gone and the same port has connected again. The octets
/// are those of the first client, once and to its own peer, and the second connection carries only its own.
#[test]
fn octets_of_an_earlier_connection_on_a_port_stay_with_it() {
    let (mut a, mut b) = (make_side([0x11; 32], 4096), make_side([0x22; 32], 4096));
    let (local, remote) = (SocketAddr::new(IP_A, 47_000), SocketAddr::new(IP_B, SERVER_PORT));
    let listener = b.ep.listen(remote, 8).unwrap();
    let (mut ends, mut st) = (Ends::default(), Stats::default());
    let first = a.ep.connect(10, local, remote).unwrap();
    ends.open(0, End::new(&a.ep, first));
    exchange_endpoints(&mut a.ep, &mut b.ep, 20);
    let data = ends.next(0, first, 1_000);
    assert_eq!(a.ep.write(first, &data).unwrap(), 1_000);
    ends.wrote(0, first, &data);
    exchange_endpoints(&mut a.ep, &mut b.ep, 30);
    a.ep.abort(first).unwrap();
    ends.end(0, first).cut = true;
    // Its reset is lost.
    while poll_packet(&mut a.ep, 40, true).is_some() {}
    ends.drain(0, &mut a, &mut st);

    let second = a.ep.connect(5_000, local, remote).unwrap();
    ends.open(0, End::new(&a.ep, second));
    let srv = b.ep.accept(listener).unwrap();
    ends.open(1, End::new(&b.ep, srv));
    assert_eq!(ends.0[1][0].isns.1, Some(ends.0[0][0].isns.0));
    ends.drain(1, &mut b, &mut st);
    assert_eq!((ends.peer(1, 0), ends.0[1][0].recv.len(), ends.0[0][1].sent.len()), (Some(0), 1_000, 0));

    // The SYN meets the old connection: its ACK is refused with a reset, and the next SYN opens a new one.
    let mut now = 5_000;
    let srv = loop {
        exchange_endpoints(&mut a.ep, &mut b.ep, now);
        ends.drain(1, &mut b, &mut st);
        if let Ok(id) = b.ep.accept(listener) { break id; }
        now = a.ep.next_deadline().unwrap();
        a.ep.on_timeout(now, 16).unwrap();
        b.ep.on_timeout(now, 16).unwrap();
    };
    ends.open(1, End::new(&b.ep, srv));
    for (side, id, len) in [(0, second, 3_000), (1, srv, 500)] {
        let ep = if side == 0 { &mut a.ep } else { &mut b.ep };
        let data = ends.next(side, id, len);
        assert_eq!(ep.write(id, &data).unwrap(), len);
        ends.wrote(side, id, &data);
        assert!(ends.close(side, ep, id, false));
    }
    for _ in 0..8 {
        exchange_endpoints(&mut a.ep, &mut b.ep, now);
        ends.drain(0, &mut a, &mut st);
        ends.drain(1, &mut b, &mut st);
        now += 1_000_000;
        a.ep.on_timeout(now, 16).unwrap();
        b.ep.on_timeout(now, 16).unwrap();
    }
    ends.verify(&mut st);
    assert_eq!((st.whole, st.cut, st.verified_bytes), (2, 2, 4_500));
}
