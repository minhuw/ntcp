//! `stateright` model of a fast connection whose application is behind: every state is a trace of
//! actions replayed on a real pair of `Network`s, breadth first. Unread data is in the stack, with
//! the adapter, or in both, while the connection leaves the fast path, returns or waits parked, and
//! while input reaches the stack by every way there is: the fast path's burst, a frame the backend
//! lends, and a datagram reassembled here.
//!
//! States are merged by what `Snapshot` sees of them. Each distinct one is also taken to its end
//! (`end_of`): memory is back, the network delivers what is left, one write returns the connection,
//! and all is read.

use super::*;
use crate::fast_path_tests::two_fragments;
use crate::test_support::{BUDGET, FastPathHarness, Stepped, drain_all_events, make_pattern};
use stateright::{Checker, Expectation, Model, Property};
use std::sync::{Arc, OnceLock};

/// Refuses the allocation by which the stack's queue grows for the adapter's frames.
#[allow(unsafe_code)]
mod refuse {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static REFUSED: Cell<usize> = const { Cell::new(0) };
    }

    /// Four or more frames in one block: fewer are the list the adapter hands over.
    fn refused(size: usize) -> bool {
        let frame = size_of::<ntcp_io::RxFrame>();
        let hit = size >= 4 * frame && size.is_multiple_of(frame) && ARMED.try_with(Cell::get).unwrap_or(false);
        if hit {
            REFUSED.with(|n| n.set(n.get() + 1));
        }
        hit
    }

    struct Allocator;
    #[global_allocator]
    static ALLOCATOR: Allocator = Allocator;
    // SAFETY: all of it is `System`'s, or null, which a caller has to expect.
    unsafe impl GlobalAlloc for Allocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if refused(layout.size()) { std::ptr::null_mut() } else { unsafe { System.alloc(layout) } }
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            if refused(size) { std::ptr::null_mut() } else { unsafe { System.realloc(ptr, layout, size) } }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    /// Runs `call` without memory for the queue. Returns how often it asked.
    pub(super) fn during(call: impl FnOnce()) -> usize {
        REFUSED.set(0);
        ARMED.set(true);
        call();
        ARMED.set(false);
        REFUSED.get()
    }
}

const SEGMENTS: [usize; 3] = [100, 700, 300];
const REPLY: &[u8] = b"reply";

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
            Arrive => 3,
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

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct Snapshot {
    fast: bool,
    parked: bool,
    handoff_pending: bool,
    unread: (usize, usize),
    got: usize,
    segments: usize,
    late: bool,
    fragment: bool,
    memory_gone: bool,
    ended: Option<Action>,
    closed: bool,
    /// Lengths of the frames to the client, and its unacknowledged segments.
    to_client: Vec<usize>,
    client_unacked: u32,
    server_unacked: u32,
    replies: usize,
    window: Option<(u32, u32)>,
    deadline: Option<u64>,
    recovery: bool,
    long_read: bool,
    /// Returns to the fast path, those with unread data in the stack, refused appends: up to two.
    returns: usize,
    returns_unread: usize,
    refused_appends: usize,
    /// Newer input came past the fast path while the adapter held unread data.
    past_unread: bool,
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
    /// Actions since the initial state.
    steps: usize,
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
    returns: usize,
    returns_unread: usize,
    refused_appends: usize,
    past_unread: bool,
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
        Self {
            h, core, slot, data: make_pattern(SEGMENTS.iter().sum(), 7, 1), segments: 0, sent: 0, late: None, fragment: None, got: Vec::new(),
            replies: 0, memory_gone: false, ended: None, returns: 0, returns_unread: 0, refused_appends: 0,
            past_unread: false, starved: false, wrong_end: false,
        }
    }

    fn unread(&self) -> (usize, usize) {
        let h = &self.h;
        (h.server.endpoint.stream_state(self.core).map_or(0, |s| s.readable_bytes()), h.server.fast_path_unread_rx_bytes(h.s.slot()))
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
        let was_fast = self.fast();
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
                    let [first, second] = two_fragments(&whole, 80);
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
                self.refused_appends += refuse::during(|| drop(h.server.sync_fast_path_conn_to_cold(core)));
            }
            StackLeaves => drop(self.h.server.endpoint.fast_path_invalidate_slot(self.slot)),
            Close | Abort | Shutdown | PeerFin | PeerReset => self.end(action),
        }
        if !was_fast && self.fast() {
            self.returns += 1;
            self.returns_unread += usize::from(self.unread().0 != 0);
        }
    }

    fn end(&mut self, action: Action) {
        let unread = self.unread();
        self.ended = Some(action);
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
            self.ended = None;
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

    fn snapshot(&self) -> Snapshot {
        let (h, slot) = (&self.h, self.slot);
        let info = h.server.transport_info(h.s).ok();
        let window = h.server.endpoint.fast_path_slot_hot(slot).map(|hot| (u32::from(hot.rcv_wnd_wire), hot.rcv_nxt));
        Snapshot {
            fast: self.fast(),
            parked: h.server.endpoint.fast_path_slot_sync_pending(slot),
            handoff_pending: h.server.is_fast_path_handoff_pending(slot),
            unread: self.unread(),
            got: self.got.len(),
            segments: self.segments,
            late: self.late.is_some(),
            fragment: self.fragment.is_some(),
            memory_gone: self.memory_gone,
            ended: self.ended,
            closed: self.closed(),
            to_client: h.to_client.borrow().iter().map(Vec::len).collect(),
            client_unacked: h.client.transport_info(h.c).map_or(0, |i| i.unacked as u32),
            server_unacked: info.as_ref().map_or(0, |i| i.unacked as u32),
            replies: self.replies,
            window,
            deadline: h.server.next_deadline().map(|d| d.saturating_sub(h.now)),
            recovery: info.as_ref().is_some_and(|i| i.recovery || i.loss),
            long_read: h.server.fast_path.as_ref().unwrap().pending_fast_rx_count != 0,
            returns: self.returns.min(2),
            returns_unread: self.returns_unread.min(2),
            refused_appends: self.refused_appends.min(1),
            past_unread: self.past_unread,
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
    fn state(trace: Vec<Action>) -> Replayed {
        let seen = replay(&trace).snapshot();
        Replayed { trace, steps: 0, seen, end: Arc::default() }
    }
}

impl Replayed {
    fn end(&self) -> &End { self.end.get_or_init(|| replay(&self.trace).end_of()) }
}

impl Model for Unread {
    type State = Replayed;
    type Action = Action;

    /// Nothing unread; fast over unread data; and a fragment ahead of what it waits for.
    fn init_states(&self) -> Vec<Replayed> {
        [vec![], vec![Arrive, Leave, Write], vec![FragmentAhead, Write]].map(Self::state).into()
    }

    fn actions(&self, state: &Replayed, actions: &mut Vec<Action>) {
        let seen = &state.seen;
        if seen.ended.is_some() || state.steps == self.depth {
            return;
        }
        actions.extend(ACTIONS.into_iter().filter(|&a| {
            state.trace.iter().filter(|&&b| a == b).count() < a.budget()
                && match a {
                    Arrive => seen.segments < SEGMENTS.len(),
                    ArriveAhead | FragmentAhead => seen.segments + 1 < SEGMENTS.len() && !seen.late,
                    LateArrives => seen.late,
                    FragmentCompletes => seen.fragment,
                    MemoryBack => seen.memory_gone,
                    Leave | LeaveRefused | StackLeaves => seen.fast || seen.parked,
                    _ => true,
                }
        }));
    }

    fn next_state(&self, state: &Replayed, action: Action) -> Option<Replayed> {
        let mut trace = state.trace.clone();
        trace.push(action);
        Some(Replayed { steps: state.steps + 1, ..Self::state(trace) })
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
            Property::sometimes("closed with data in both places", |_, s: &Replayed| {
                s.seen.ended == Some(Close) && s.trace.len() > 4 && {
                    let before = replay(&s.trace[..s.trace.len() - 1]);
                    before.unread().0 != 0 && before.unread().1 != 0
                }
            }),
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
