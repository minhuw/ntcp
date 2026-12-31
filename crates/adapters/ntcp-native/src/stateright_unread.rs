//! `stateright` model of a fast connection whose application is behind: every state is a trace of
//! actions replayed on a real pair of `Network`s, breadth first. Unread data is in the stack, with
//! the adapter, or in both, while the connection leaves the fast path, returns or waits parked, and
//! while input reaches the stack by every way there is: the fast path's burst, a frame the backend
//! lends, and a datagram reassembled here.
//!
//! States are merged by what `Snapshot` sees of them: all that `actions` asks for, and of both ends
//! what a later step may depend on. Only times inside the stack's connection can't be seen from
//! here: its own clock, and when it last sent while it is off the fast path. Each distinct state is
//! also taken to its end (`end_of`): memory is back, the network delivers what is left, one write
//! returns the connection, and all is read.

use super::*;
use crate::fast_path_tests::two_fragments;
use crate::test_support::{BUDGET, FastPathHarness, Stepped, TestIo, drain_all_events, make_pattern, refuse};
use stateright::{Checker, Expectation, Model, Property};
use std::sync::{Arc, OnceLock};

// One for the pool of small buffers, one that finds no room there and is copied to a chunk on the
// heap, one that has room behind it in the chunk, and one that keeps its frame.
const SEGMENTS: [usize; 4] = [100, 200, 40, 300];
const REPLY: &[u8] = b"reply";

/// Whether a block is what the stack's queue grows by for the adapter's frames: four or more in one,
/// as fewer are the list the adapter hands over.
fn is_queue(size: usize) -> bool {
    let frame = size_of::<ntcp_io::RxFrame>();
    size >= 4 * frame && size.is_multiple_of(frame)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Action {
    /// The next segment arrives.
    Arrive,
    /// The one after it arrives, and it is late.
    ArriveAhead,
    LateArrives,
    /// As `ArriveAhead`, but in two IP fragments, of which the first arrives.
    FragmentAhead,
    /// The second one, which lacks the ports, completes the datagram.
    FragmentCompletes,
    ReadPart,
    ReadAll,
    Write,
    /// The peer takes the replies and its ACK arrives.
    Ack,
    DelayedAckTimer,
    ProbeTimer,
    MemoryGone,
    MemoryBack,
    /// The adapter hands the connection over, with and without memory for the append.
    Leave,
    LeaveRefused,
    /// The stack takes the connection off the fast path.
    StackLeaves,
    Close,
    Abort,
    Shutdown,
    PeerFin,
    PeerReset,
}
use Action::*;

impl Action {
    /// How often at most in a trace.
    fn budget(self) -> usize {
        match self {
            Arrive => 4,
            ReadPart | Write | Ack | Leave | StackLeaves => 2,
            _ => 1,
        }
    }
}
const ACTIONS: [Action; 21] = [
    Arrive, ArriveAhead, LateArrives, FragmentAhead, FragmentCompletes, ReadPart, ReadAll, Write, Ack,
    DelayedAckTimer, ProbeTimer, MemoryGone, MemoryBack, Leave, LeaveRefused, StackLeaves,
    Close, Abort, Shutdown, PeerFin, PeerReset,
];

/// What later steps depend on at one end, as far as it can be seen from here. Of the stack's
/// connection that is `TransportInfo` and, while the fast path has it, the hot entry.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct Side {
    hot: Option<String>,
    transport: Option<String>,
    facts: Vec<(&'static str, u64)>,
    /// Lengths of the frames that wait with the adapter for the application.
    frames: Vec<usize>,
}

pub(crate) fn side(net: &Network<TestIo>, id: ConnId, core: ntcp::ConnectionId, now: u64) -> Side {
    let (endpoint, slot) = (&net.endpoint, core.index() as u32);
    let fast_path = net.fast_path.as_ref().unwrap();
    let due = |at: Option<ntcp::Instant>| at.map_or(u64::MAX, |at| at.saturating_sub(now));
    let live = endpoint.fast_path_slot_hot(slot).filter(|hot| hot.fast_ok() || endpoint.fast_path_slot_sync_pending(slot));
    let queue = &fast_path.pending_fast_rx[id.slot];
    let small = fast_path.small_rx[id.slot];
    let mut facts = vec![
        ("parked", u64::from(endpoint.fast_path_slot_sync_pending(slot))),
        ("handoff", u64::from(fast_path.handoff.is_pending(slot)) + 2 * u64::from(fast_path.handoff.is_pto_latched(slot))),
        ("handoffs with news", u64::from(fast_path.handoff.has_news())),
        ("kept by the last handoff", u64::from(fast_path.handoff.was_kept(slot))),
        ("handoff retry", due(fast_path.handoff_retry_at)),
        ("handoff blocked at", fast_path.handoff_blocked_room as u64),
        ("handoff blocked tail", match fast_path.handoff_blocked_tail {
            crate::fast_path::BlockedTail::None => u64::MAX,
            crate::fast_path::BlockedTail::Multiple => u64::MAX - 1,
            crate::fast_path::BlockedTail::One(t) => t as u64,
        }),
        ("handoff blocked arena free", fast_path.handoff_blocked_arena_free as u64),
        ("handoff blocked pressure", u64::from(fast_path.handoff_blocked_pressure)),
        ("probe timer", due(endpoint.fast_path_next_pto_deadline())),
        ("stack's timer", due(endpoint.next_deadline())),
        ("adapter's timer", due(net.fast_path_timer_deadline())),
        ("delayed ACK", due(fast_path.delack_ring.earliest_deadline())),
        ("reassembly", due(net.host.next_reassembly_deadline())),
        ("ACKs to send", fast_path.pending_imm_acks.len() as u64),
        ("long read", u64::from(queue.long_read)),
        ("ack waits", u64::from(queue.ack_waits)),
        ("connections with unread data", fast_path.pending_fast_rx_count as u64),
        ("unread truesize", u64::from(queue.truesize)),
        ("small unread", if small.is_active() { small.len() as u64 } else { 0 }),
        ("small unread truesize", if small.is_active() { u64::from(small.truesize) } else { 0 }),
        // Whether the next small payload is copied behind the last one, or needs a place of its own.
        ("room behind small unread", if small.is_active() { crate::fast_path::SMALL_RX_BYTES as u64 - u64::from(small.end) } else { 0 }),
        ("room behind the last frame", queue.frames.back().map_or(0, ntcp_io::RxFrame::spare) as u64),
        ("in the burst", u64::from(fast_path.fast_rx_slots[id.slot].payload_len)),
        ("flags", u64::from(fast_path.conn_fast_path_flags[slot as usize])),
        ("send limit", u64::from(fast_path.conn_send_cap[slot as usize])),
        ("chunk flights", u64::from(fast_path.conn_has_chunk_retx(slot))),
        ("unsent", net.fast_path_pending_tx_bytes(id, slot) as u64),
        ("senders that wait", fast_path.unsent_tx_waiting as u64),
        ("one of them may be parked", u64::from(net.stack_may_have_parked_unsent(fast_path))),
        ("drive mode", u64::from(net.fast_path_drive_mode)),
        ("candidates", u64::from(net.fast_path_write_grad_candidates)),
        ("charge", endpoint.buffer_bytes() as u64),
        ("pressure", u64::from(endpoint.memory_pressure())),
        ("output", u64::from(endpoint.has_pending_output())),
        ("pruned", u64::from(net.stack_counters().prune_called != 0)),
        ("refused", endpoint.fast_path_last_graduate_reject(core).map_or(0, |r| r.index() as u64 + 1)),
        ("empty reader", u64::from(net.empty_reader.is_some())),
        ("active flows", u64::from(net.fast_path_active_flag)),
        ("ready", net.ready.len as u64),
        ("to maintain", net.maintain.len as u64),
        ("events queued", net.events.len() as u64),
        ("retained", net.retained.len() as u64),
        ("frames that wait for the device", (net.tx_pending + net.tx_held + net.tx_staged) as u64),
    ];
    if let Some(c) = net.connections[id.slot].value.as_ref() {
        facts.extend([
            ("state", c.state as u64),
            ("ends", [c.close_requested, c.abort_requested, c.shutdown_requested, c.released].iter().fold(0, |all, &f| 2 * all + u64::from(f))),
            ("events", u64::from(c.pending_events)),
            ("read", c.read_cursor),
            ("reader waits", u64::from(c.read_waiting)),
            ("writer waits", u64::from(c.write_waiting.is_some())),
            ("push at once", u64::from(c.nodelay_push)),
        ]);
    }
    Side {
        hot: live.map(|hot| format!("{:?}", ntcp::HotFastPathConn { last_tx_us: (now as u32).wrapping_sub(hot.last_tx_us), ..*hot })),
        // Without what only counts or measures.
        transport: endpoint.transport_info(core).ok().map(|info| {
            format!("{:?}", ntcp::TransportInfo {
                delivered_segments: 0, total_retrans: 0, reordering_events: 0,
                busy_time_us: 0, rwnd_limited_us: 0, sndbuf_limited_us: 0, ..info
            })
        }),
        facts,
        frames: queue.frames.iter().map(ntcp_io::RxFrame::len).collect(),
    }
}

// Without the stack's `orphan_waits` and `orphan_asked`: they count after 102 s, and no trace lasts that long.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct Snapshot {
    /// How often each of `ACTIONS` was taken, and the actions since the initial state: what is left
    /// of the budgets and of the depth.
    used: [usize; ACTIONS.len()],
    steps: usize,
    server: Side,
    client: Side,
    fast: bool,
    parked: bool,
    handoff_pending: bool,
    unread: (usize, usize),
    got: usize,
    segments: usize,
    late: Option<Vec<u8>>,
    fragment: Option<Vec<u8>>,
    memory_gone: bool,
    ended: Option<Action>,
    /// By the application, with unread data in the stack and with the adapter.
    closed_over_both: bool,
    closed: bool,
    /// The application has read since the clock last moved: the stack's connection has seen this
    /// time, and a further read of nothing takes the short way.
    read_now: bool,
    felt_shortage: bool,
    to_client: Vec<Vec<u8>>,
    to_server: Vec<Vec<u8>>,
    replies: usize,
    /// Returns to the fast path, those with unread data in the stack, refused appends: up to two.
    returns: usize,
    returns_unread: usize,
    refused_appends: usize,
    /// Newer input came past the fast path while the adapter held unread data.
    past_unread: bool,
    /// A payload was copied behind another one in a chunk.
    shared_chunk: bool,
    // What must not happen.
    starved: bool,
    in_order: bool,
    wrong_end: bool,
}

/// How a state ends if the network and the memory are fine from there on.
#[derive(Clone, Debug)]
struct End {
    returned: bool,
    /// Off the fast path for the window alone, which a prune has cut below what was offered.
    window_cut: bool,
    in_order: bool,
    delivered: bool,
    rewinds: u64,
    replies_delivered: bool,
    healthy: bool,
    charge_left: usize,
}

#[derive(Clone, Debug)]
struct Replayed {
    trace: Vec<Action>,
    seen: Snapshot,
    end: Arc<OnceLock<End>>,
}
impl PartialEq for Replayed {
    fn eq(&self, other: &Self) -> bool { self.seen == other.seen }
}
impl Eq for Replayed {}
impl std::hash::Hash for Replayed {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) { self.seen.hash(state) }
}

struct Run {
    h: FastPathHarness,
    core: ntcp::ConnectionId,
    client_core: ntcp::ConnectionId,
    slot: u32,
    data: Vec<u8>,
    segments: usize,
    sent: usize,
    late: Option<Vec<u8>>,
    fragment: Option<Vec<u8>>,
    got: Vec<u8>,
    replies: usize,
    memory_gone: bool,
    ended: Option<Action>,
    closed_over_both: bool,
    read_at: Option<u64>,
    felt_shortage: bool,
    returns: usize,
    returns_unread: usize,
    refused_appends: usize,
    past_unread: bool,
    shared_chunk: bool,
    starved: bool,
    wrong_end: bool,
}

impl Run {
    fn new() -> Self {
        let mut h = FastPathHarness::graduated(|cfg| cfg.tcp.connection.timestamps = false, |cfg| cfg.tcp.connection.timestamps = false, false, 7390);
        // Uses up the quick ACKs, so that the next one is delayed.
        for _ in 0..20 {
            h.exchange_transparent_rpc(b"ping", b"pong");
        }
        assert!(h.server_fast_ok());
        h.server_stats.lend_frames.set(true);
        // The adapter's own queue has its room before `refuse` looks at allocations of its size.
        let conn_slot = h.s.slot();
        h.server.fast_path.as_deref_mut().unwrap().pending_fast_rx[conn_slot].frames.reserve(8);
        let (core, slot) = (h.server_core(), h.server_core_slot());
        let client_core = h.client.connections[h.c.slot].value.as_ref().unwrap().core;
        Self {
            h, core, client_core, slot, data: make_pattern(SEGMENTS.iter().sum(), 7, 1), segments: 0, sent: 0, late: None, fragment: None, got: Vec::new(),
            replies: 0, memory_gone: false, ended: None, closed_over_both: false, read_at: None, felt_shortage: false, returns: 0, returns_unread: 0, refused_appends: 0,
            past_unread: false, shared_chunk: false, starved: false, wrong_end: false,
        }
    }

    fn unread(&self) -> (usize, usize) {
        let h = &self.h;
        (h.server.endpoint.stream_state(self.core).map_or(0, |s| s.readable_bytes()), h.server.fast_path_unread_rx_bytes(h.s.slot()))
    }

    /// Where the last frame that waits with the adapter begins, and its length.
    fn last_frame(&self) -> Option<(*const u8, usize)> {
        self.h.server.fast_path.as_ref().unwrap().pending_fast_rx[self.h.s.slot()].frames.back().map(|f| (f.as_ptr(), f.len()))
    }

    fn in_order(&self) -> bool { self.data.starts_with(&self.got) }

    fn fast(&self) -> bool { self.h.server.endpoint.fast_path_slot_hot(self.slot).is_some_and(|hot| hot.fast_ok()) }

    fn closed(&self) -> bool { self.h.server.endpoint.fast_path_slot_is_closed(self.slot) }

    fn drive_server(&mut self, us: u64) {
        let now = self.h.tick(us);
        self.h.server.drive_step(now, BUDGET);
    }

    /// `frame` arrives by itself, past the fast path if the connection is off it or `frame` is a
    /// fragment.
    fn arrives(&mut self, frame: Vec<u8>, past: bool) {
        self.past_unread |= past && self.unread().1 != 0;
        self.h.to_server.borrow_mut().push_back(frame);
        self.drive_server(10);
    }

    fn send_segment(&mut self) {
        let part = self.sent..self.sent + SEGMENTS[self.segments];
        let now = self.h.tick(10);
        assert_eq!(self.h.client.write_turn(self.h.c, &self.data[part.clone()], true, || now).unwrap().0, part.len());
        (self.segments, self.sent) = (self.segments + 1, part.end);
    }

    fn read(&mut self, room: usize) -> Option<usize> {
        let unread = self.unread();
        self.read_at = Some(self.h.now);
        let mut out = vec![0; room];
        match self.h.server.try_read_len(self.h.s, &mut out) {
            Ok(n) => {
                self.got.extend_from_slice(&out[..n]);
                self.starved |= n == 0 && unread != (0, 0);
                Some(n)
            }
            Err(Error::WouldBlock(_)) => {
                self.starved |= unread != (0, 0);
                None
            }
            Err(_) => {
                self.wrong_end |= self.ended.is_none();
                None
            }
        }
    }

    fn write(&mut self) {
        let now = self.h.tick(10);
        if let Ok((n, _)) = self.h.server.write_turn(self.h.s, REPLY, true, || now) {
            self.replies += n;
        }
    }

    fn take(&mut self, action: Action) {
        let (was_fast, last_frame) = (self.fast(), self.last_frame());
        match action {
            Arrive => {
                self.send_segment();
                self.drive_server(10);
            }
            ArriveAhead => {
                self.send_segment();
                self.late = self.h.to_server.borrow_mut().pop_back();
                self.send_segment();
                self.drive_server(10);
            }
            LateArrives => {
                let late = self.late.take().unwrap();
                self.arrives(late, false);
            }
            FragmentAhead => {
                self.send_segment();
                self.late = self.h.to_server.borrow_mut().pop_back();
                self.send_segment();
                // None if the client holds it back for its congestion window.
                let whole = self.h.to_server.borrow_mut().pop_back();
                if let Some(whole) = whole {
                    let [first, second] = two_fragments(&whole, 40);
                    self.fragment = Some(second);
                    self.arrives(first, true);
                }
            }
            FragmentCompletes => {
                let second = self.fragment.take().unwrap();
                self.arrives(second, true);
            }
            ReadPart => drop(self.read(150)),
            ReadAll => while self.read(4_096).is_some_and(|n| n != 0) {},
            Write => self.write(),
            Ack => {
                let now = self.h.tick(10);
                self.h.client.drive_step(now, BUDGET);
                // Past the client's delayed ACK.
                let now = self.h.tick(50_000);
                self.h.client.drive_step(now, BUDGET);
                self.h.server.drive_step(now, BUDGET);
            }
            DelayedAckTimer => self.drive_server(11_000),
            ProbeTimer => {
                self.drive_server(300_000);
                self.drive_server(10);
            }
            MemoryGone | MemoryBack => {
                self.memory_gone = action == MemoryGone;
                let limit = self.h.server.config.tcp.max_buffer_bytes;
                self.h.server.endpoint.set_embedding_charge(if self.memory_gone { limit } else { 0 });
            }
            Leave => drop(self.h.server.sync_fast_path_conn_to_cold(self.core)),
            LeaveRefused => {
                let (h, core) = (&mut self.h, self.core);
                self.refused_appends += refuse::during(is_queue, || drop(h.server.sync_fast_path_conn_to_cold(core)));
            }
            StackLeaves => drop(self.h.server.endpoint.fast_path_invalidate_slot(self.slot)),
            Close | Abort | Shutdown | PeerFin | PeerReset => self.end(action),
        }
        self.shared_chunk |= last_frame.zip(self.last_frame()).is_some_and(|(old, new)| old.0 == new.0 && old.1 < new.1);
        // Half a datagram is no input yet.
        let input = matches!(action, Arrive | ArriveAhead | LateArrives | FragmentCompletes | Ack | PeerFin | PeerReset);
        if (action == MemoryGone && was_fast) || input {
            self.felt_shortage = self.memory_gone;
        }
        if !was_fast && self.fast() {
            self.felt_shortage = false;
            self.returns += 1;
            self.returns_unread += usize::from(self.unread().0 != 0);
        }
    }

    fn end(&mut self, action: Action) {
        let unread = self.unread();
        self.ended = Some(action);
        self.closed_over_both = action == Close && unread.0 != 0 && unread.1 != 0;
        self.h.to_client.borrow_mut().clear();
        let server_call = match action {
            Close => self.h.server.close(self.h.s),
            Abort => self.h.server.abort(self.h.s),
            Shutdown => self.h.server.shutdown_write(self.h.s),
            PeerFin => self.h.client.shutdown_write(self.h.c),
            _ => self.h.client.abort(self.h.c),
        };
        // Only a hand-over that waits for memory may put it off.
        self.wrong_end |= server_call.is_err() && !self.memory_gone && !self.h.server.endpoint.fast_path_slot_sync_pending(self.slot);
        if server_call.is_err() {
            (self.ended, self.closed_over_both) = (None, false);
            return;
        }
        let now = self.h.tick(10);
        self.h.client.drive_step(now, BUDGET);
        self.past_unread |= matches!(action, PeerFin | PeerReset) && unread.1 != 0 && !self.fast();
        self.h.server.drive_step(now, BUDGET);
        // RFC 9293, SHLD-3: unread data resets. So may data under way, or past a gap.
        let resets = action == Abort || unread != (0, 0);
        if matches!(action, Close | Abort) && !self.memory_gone && (resets || self.got.len() == self.sent) {
            for _ in 0..4 {
                self.drive_server(20_000);
            }
            let (mut fin, mut reset) = (false, false);
            for frame in self.h.to_client.borrow().iter() {
                fin |= frame[47] & 0x01 != 0;
                reset |= frame[47] & 0x04 != 0;
            }
            self.wrong_end |= (fin, reset) != (!resets, resets);
        }
    }

    fn snapshot(&self, trace: &[Action], steps: usize) -> Snapshot {
        let (h, slot) = (&self.h, self.slot);
        Snapshot {
            used: ACTIONS.map(|a| trace.iter().filter(|&&b| a == b).count()),
            steps,
            server: side(&h.server, h.s, self.core, h.now),
            client: side(&h.client, h.c, self.client_core, h.now),
            fast: self.fast(),
            parked: h.server.endpoint.fast_path_slot_sync_pending(slot),
            handoff_pending: h.server.is_fast_path_handoff_pending(slot),
            unread: self.unread(),
            got: self.got.len(),
            segments: self.segments,
            late: self.late.clone(),
            fragment: self.fragment.clone(),
            memory_gone: self.memory_gone,
            ended: self.ended,
            closed_over_both: self.closed_over_both,
            closed: self.closed(),
            read_now: self.read_at == Some(self.h.now),
            felt_shortage: self.felt_shortage,
            to_client: h.to_client.borrow().iter().cloned().collect(),
            to_server: h.to_server.borrow().iter().cloned().collect(),
            replies: self.replies,
            returns: self.returns.min(2),
            returns_unread: self.returns_unread.min(2),
            refused_appends: self.refused_appends.min(1),
            past_unread: self.past_unread,
            shared_chunk: self.shared_chunk,
            starved: self.starved,
            in_order: self.in_order(),
            wrong_end: self.wrong_end,
        }
    }

    /// Memory is back and the network delivers; the application writes once, then reads.
    fn end_of(mut self) -> End {
        self.h.server.endpoint.set_embedding_charge(0);
        self.memory_gone = false;
        for frame in [self.late.take(), self.fragment.take()].into_iter().flatten() {
            self.arrives(frame, false);
        }
        for _ in 0..60 {
            self.h.step(20_000);
            drain_all_events(&mut self.h.server);
        }
        let open = self.ended.is_none();
        let healthy = !open || !self.closed();
        let (mut returned, mut window_cut) = (true, false);
        if open && healthy {
            // A loss leaves a congestion window of one segment, which an acknowledged write opens.
            for _ in 0..3 {
                self.write();
                returned = self.fast();
                if returned {
                    break;
                }
                (0..4).for_each(|_| self.h.step(20_000));
            }
            let reject = self.h.server.endpoint.fast_path_conn_state(self.core).and_then(|c| c.last_graduate_reject);
            window_cut = !returned
                && reject == Some(FastPathGraduateRejectReason::WindowOrCwndSmall)
                && self.h.server.stack_counters().prune_called != 0;
        }
        let mut replies = Vec::new();
        for _ in 0..20 {
            while self.read(170).is_some_and(|n| n != 0) {}
            replies.extend(self.h.read_client_str());
            self.h.step(20_000);
        }
        let reads = matches!(self.ended, None | Some(Shutdown | PeerFin));
        let end = End {
            returned,
            window_cut,
            in_order: self.in_order(),
            delivered: !reads || self.got.len() == self.sent,
            rewinds: self.h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind],
            replies_delivered: !open || replies.len() == self.replies,
            healthy: healthy && !self.starved && !self.wrong_end,
            charge_left: 0,
        };
        let _ = self.h.server.abort(self.h.s);
        for _ in 0..4 {
            self.h.step(20_000);
            drain_all_events(&mut self.h.server);
        }
        End { charge_left: self.h.server.endpoint.buffer_bytes(), ..end }
    }
}

fn replay(trace: &[Action]) -> Run {
    let mut run = Run::new();
    trace.iter().for_each(|&action| run.take(action));
    run
}

struct Unread {
    depth: usize,
    /// What the endpoint keeps charged without a connection.
    charge_at_rest: usize,
}

impl Unread {
    fn state(trace: Vec<Action>, steps: usize) -> Replayed {
        let seen = replay(&trace).snapshot(&trace, steps);
        Replayed { trace, seen, end: Arc::default() }
    }
}

impl Replayed {
    fn end(&self) -> &End { self.end.get_or_init(|| replay(&self.trace).end_of()) }
}

impl Model for Unread {
    type State = Replayed;
    type Action = Action;

    /// Nothing unread; fast over unread data; a fragment ahead of what it waits for; and a small
    /// payload in the burst that the next drive copies behind another one.
    fn init_states(&self) -> Vec<Replayed> {
        [vec![], vec![Arrive, Leave, Write], vec![FragmentAhead, Write], vec![Arrive; 3]].map(|trace| Self::state(trace, 0)).into()
    }

    fn actions(&self, state: &Replayed, actions: &mut Vec<Action>) {
        let seen = &state.seen;
        if seen.ended.is_some() || seen.steps == self.depth {
            return;
        }
        actions.extend(ACTIONS.into_iter().zip(seen.used).filter(|&(a, used)| {
            used < a.budget()
                && match a {
                    Arrive => seen.segments < SEGMENTS.len(),
                    ArriveAhead | FragmentAhead => seen.segments + 1 < SEGMENTS.len() && seen.late.is_none(),
                    LateArrives => seen.late.is_some(),
                    FragmentCompletes => seen.fragment.is_some(),
                    MemoryBack => seen.memory_gone,
                    Leave | LeaveRefused | StackLeaves => seen.fast || seen.parked,
                    _ => true,
                }
        }).map(|(a, _)| a));
    }

    fn next_state(&self, state: &Replayed, action: Action) -> Option<Replayed> {
        let mut trace = state.trace.clone();
        trace.push(action);
        Some(Self::state(trace, state.seen.steps + 1))
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("octets in order, none twice", |_, s: &Replayed| s.seen.in_order && s.end().in_order),
            Property::always("no octet missing", |_, s: &Replayed| s.end().delivered && s.end().replies_delivered),
            Property::always("a healthy connection is not aborted", |_, s: &Replayed| {
                (s.seen.ended.is_some() || !s.seen.closed) && !s.seen.wrong_end && s.end().healthy
            }),
            Property::always("no WouldBlock with unread data", |_, s: &Replayed| !s.seen.starved),
            Property::always("a write returns the connection", |_, s: &Replayed| s.end().returned || s.end().window_cut),
            Property::sometimes("a prune's window keeps the connection off", |_, s: &Replayed| s.end().window_cut),
            Property::always("all memory is given back", |m: &Self, s: &Replayed| s.end().charge_left == m.charge_at_rest),
            Property::sometimes("unread data in both places", |_, s: &Replayed| s.seen.fast && s.seen.unread.0 != 0 && s.seen.unread.1 != 0),
            Property::sometimes("parked with unread data", |_, s: &Replayed| s.seen.parked && s.seen.unread != (0, 0)),
            Property::sometimes("two returns over unread data", |_, s: &Replayed| s.seen.returns_unread == 2),
            Property::sometimes("a refused append", |_, s: &Replayed| s.seen.refused_appends != 0),
            Property::sometimes("newer input past the fast path and unread data", |_, s: &Replayed| s.seen.past_unread),
            Property::sometimes("a payload behind another one in its chunk", |_, s: &Replayed| s.seen.shared_chunk),
            Property::sometimes("closed with data in both places", |_, s: &Replayed| s.seen.closed_over_both),
        ]
    }
}

#[test]
fn unread_data_over_exits_and_returns_bfs() {
    // Three are enough for newer input that overtakes unread data. Six have passed, in 211 s.
    let depth = if cfg!(debug_assertions) { 3 } else { 4 };
    let start = std::time::Instant::now();
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
    let checker = Unread { depth, charge_at_rest: replay(&[]).end_of().charge_left }.checker().threads(threads).spawn_bfs().join();
    for property in checker.model().properties() {
        if property.expectation == Expectation::Always && let Some(path) = checker.discovery(property.name) {
            let last = path.last_state();
            eprintln!("{}: {:?}\n  {:?}\n  {:?}", property.name, last.trace, last.seen, last.end());
        }
    }
    let states = checker.unique_state_count();
    eprintln!("[unread data over exits and returns] {states} unique states, depth {depth}, {:?}", start.elapsed());
    checker.assert_properties();
}
