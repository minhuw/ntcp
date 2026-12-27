//! `stateright` model of when an ACK that is owed goes out: every state is a trace of actions replayed
//! on a real pair of `Network`s, breadth first. Small and full segments arrive, the application reads
//! and answers, and the connection leaves the fast path, stays off it, returns or waits parked, while
//! an ACK is owed.
//!
//! What is owed is kept here from the frames alone, apart from all that the networks note of it: a
//! segment from the drive that took it in, until a frame leaves the server that acknowledges it. Time
//! passes only as far as the server's own next deadline before the server is driven, as an embedder
//! that sleeps would do it. Each distinct state is also taken one whole delay further without a call
//! of the application (`end_of`).
//!
//! Left out is the time in which a connection waits parked for memory. Its ACK leaves with the hand-over
//! to the stack, which is what the memory is for. When it is back, no ACK may be overdue any more.
//!
//! States are merged by what `Snapshot` sees of them: `side` of both ends, and here how long ago each
//! segment that is owed for arrived, and the last one of all. Not seen is the stack connection's own
//! clock.

use super::*;
use crate::stateright_unread::{Side, side};
use crate::test_support::{BUDGET, FastPathHarness, Stepped, drain_all_events, parse_eth_ipv4_tcp};
use stateright::{Checker, Expectation, Model, Property};
use std::sync::{Arc, OnceLock};

/// The server's delay, which `FastPathHarness::graduated` sets.
const DELAY: u64 = 10_000;
/// Two of these are longer than the delay, one is not.
const STEP: u64 = 6_000;
const SMALL: usize = 40;
/// Two of these are more than may wait for a reader.
const FULL: usize = 400;
const REPLY: &[u8] = b"reply";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Action {
    /// A segment arrives.
    Small,
    Full,
    ReadPart,
    /// Also if nothing is there.
    ReadAll,
    /// One small segment is read and answered before the next drive.
    Serve,
    /// An answer to nothing that is read just now.
    Answer,
    /// The client takes what the server sent and acknowledges it.
    PeerAck,
    Wait,
    /// The adapter hands the connection over, or the stack takes it.
    Leave,
    StackLeaves,
    /// A keepalive keeps the connection off the fast path until it is switched off. What brings it back is
    /// a later call or input, or `Nodelay`, a call that does nothing else here.
    KeepOff,
    LetBack,
    Nodelay,
    MemoryGone,
    MemoryBack,
}
use Action::*;

impl Action {
    /// How often at most in a trace.
    fn budget(self) -> usize {
        match self {
            Small => 3,
            Wait | Serve | PeerAck | ReadAll => 2,
            _ => 1,
        }
    }
}
const ACTIONS: [Action; 15] = [
    Small, Full, ReadPart, ReadAll, Serve, Answer, PeerAck, Wait, Leave, StackLeaves, KeepOff, LetBack, Nodelay,
    MemoryGone, MemoryBack,
];

/// What the last action did, to show that the model gets there.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
struct Did {
    came_owing: bool,
    came_owing_with_flight: bool,
    left_owing: bool,
    parked_owing: bool,
    /// The ACK for several segments went with an answer, after a read, or when the delay was over.
    with_an_answer: bool,
    after_a_read: bool,
    in_time: bool,
    /// It went as the last of them arrived, though there was unread data.
    at_once: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct Snapshot {
    used: [usize; ACTIONS.len()],
    steps: usize,
    server: Side,
    client: Side,
    fast: bool,
    parked: bool,
    unread: (usize, usize),
    /// How long ago each segment arrived that is owed for, and the last one of all.
    owed: Vec<u64>,
    last_arrival: Option<u64>,
    kept_off: bool,
    memory_gone: bool,
    to_client: Vec<Vec<u8>>,
    /// An earlier connection had this one's slots.
    second: bool,
    did: Did,
    /// The longest that an ACK has been owed, without what waits for memory.
    longest: u64,
}

#[derive(Clone, Copy, Debug)]
struct End {
    longest: u64,
    owed: usize,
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
    /// The sequence number of the first octet that `sent` counts.
    base: u32,
    /// Ends of the segments that the client sent and the server has not taken in.
    on_the_way: VecDeque<usize>,
    sent: usize,
    got: usize,
    /// End and time of each segment that is owed for.
    owed: Vec<(usize, u64)>,
    last_arrival: Option<u64>,
    to_client: Vec<Vec<u8>>,
    kept_off: bool,
    memory_gone: bool,
    second: bool,
    did: Did,
    longest: u64,
    /// The connection has waited parked for memory since the last drive.
    without_memory: bool,
}

impl Run {
    /// With `second` an earlier connection has had the slots and ended while its ACK waited for the reader.
    fn new(second: bool) -> Self {
        let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7_392);
        if second {
            let (slot, core_slot) = (h.s.slot(), h.server_core_slot());
            let ack_waits = |h: &FastPathHarness| h.server.fast_path.as_ref().unwrap().pending_fast_rx[slot].ack_waits;
            for _ in 0..2 {
                let now = h.tick(10);
                h.client.write_turn(h.c, &[1; SMALL], true, || now).unwrap();
                h.server.drive_step(now, BUDGET);
                h.server.drive_step(now, BUDGET);
            }
            assert!(ack_waits(&h) && h.to_client.borrow().is_empty(), "the ACK for both waits");
            h.server.abort(h.s).unwrap();
            h.step(10);
            for net in [&mut h.client, &mut h.server] {
                drain_all_events(net);
            }
            h.step(10);
            assert!(!ack_waits(&h), "the mark went with its connection");
            (h.c, h.s) = h.connect_extra();
            h.exchange_transparent_rpc(b"ping", b"pong");
            assert_eq!((h.s.slot(), h.server_core_slot()), (slot, core_slot), "the slots are used again");
        }
        assert!(h.server_fast_ok());
        let (core, slot) = (h.server_core(), h.server_core_slot());
        let client_core = h.client.connections[h.c.slot].value.as_ref().unwrap().core;
        let base = h.server.endpoint.fast_path_slot_hot(slot).unwrap().rcv_nxt;
        h.to_client.borrow_mut().clear();
        Self {
            h, core, client_core, slot, base, on_the_way: VecDeque::new(), sent: 0, got: 0, owed: Vec::new(), last_arrival: None,
            to_client: Vec::new(), kept_off: false, memory_gone: false, second, did: Did::default(), longest: 0,
            without_memory: false,
        }
    }

    fn unread(&self) -> (usize, usize) {
        let h = &self.h;
        (h.server.endpoint.stream_state(self.core).map_or(0, |s| s.readable_bytes()), h.server.fast_path_unread_rx_bytes(h.s.slot()))
    }

    fn hot(&self) -> Option<&ntcp::HotFastPathConn> { self.h.server.endpoint.fast_path_slot_hot(self.slot) }
    fn fast(&self) -> bool { self.hot().is_some_and(|hot| hot.fast_ok()) }
    fn parked(&self) -> bool { self.h.server.endpoint.fast_path_slot_sync_pending(self.slot) }

    /// Drives the server until it wants no more at this time, and notes what it took in and sent.
    fn drive(&mut self, action: Action) {
        // Its bound is for memory that is gone, where the server may ask for drives that do nothing.
        for _ in 0..8 {
            let now = self.h.now;
            self.h.server.drive_step(now, BUDGET);
            let unread = self.unread();
            let taken = self.got + unread.0 + unread.1;
            while let Some(end) = self.on_the_way.pop_front_if(|end| *end <= taken) {
                self.owed.push((end, now));
                self.last_arrival = Some(now);
            }
            self.note_sent(action);
            if self.h.server.next_deadline().is_none_or(|at| at > now) {
                break;
            }
        }
        drain_all_events(&mut self.h.server);
        self.without_memory = self.memory_gone && self.parked();
        self.note_wait();
    }

    /// How long the first segment has waited: when its ACK leaves, and after each drive that sent none.
    fn note_wait(&mut self) {
        if let Some(&(_, at)) = self.owed.first()
            && !self.without_memory
        {
            self.longest = self.longest.max(self.h.now - at);
        }
    }

    fn note_sent(&mut self, action: Action) {
        let frames: Vec<_> = self.h.to_client.borrow_mut().drain(..).collect();
        for frame in &frames {
            let (_, _, payload) = parse_eth_ipv4_tcp(frame).unwrap();
            let acked = u32::from_be_bytes(frame[42..46].try_into().unwrap()).wrapping_sub(self.base) as usize;
            let (before, first) = (self.owed.len(), self.owed.first().copied());
            if first.is_some_and(|(end, _)| end <= acked) {
                self.note_wait();
            }
            self.owed.retain(|&(end, _)| end > acked);
            if before - self.owed.len() >= 2 {
                self.did.with_an_answer |= !payload.is_empty();
                if payload.is_empty() {
                    self.did.after_a_read |= action == ReadAll;
                    self.did.in_time |= action == Wait && first.is_some_and(|(_, at)| at + DELAY == self.h.now);
                    self.did.at_once |= action == Full && self.unread() != (0, 0);
                }
            }
        }
        self.to_client.extend(frames);
    }

    /// `us` pass, and the server is driven whenever it asks for it.
    fn pass(&mut self, us: u64) {
        let until = self.h.now + us;
        while self.h.now < until {
            self.h.now = self.h.server.next_deadline().map_or(until, |at| at.clamp(self.h.now + 1, until));
            self.drive(Wait);
        }
    }

    fn arrive(&mut self, len: usize) {
        let now = self.h.now;
        let (taken, _) = self.h.client.write_turn(self.h.c, &vec![7; len], true, || now).unwrap();
        // None if the client waits for an ACK.
        if self.h.to_server.borrow().is_empty() {
            self.sent += taken;
            return;
        }
        self.sent += taken;
        self.on_the_way.push_back(self.sent);
    }

    fn read(&mut self, room: usize) {
        self.got += self.h.server.try_read_len(self.h.s, &mut vec![0; room]).unwrap_or(0);
    }

    fn write(&mut self) {
        let now = self.h.now;
        let _ = self.h.server.write_turn(self.h.s, REPLY, true, || now);
    }

    fn take(&mut self, action: Action) {
        self.did = Did::default();
        let (was_fast, was_parked, owed) = (self.fast(), self.parked(), !self.owed.is_empty());
        match action {
            Small => self.arrive(SMALL),
            Full => self.arrive(FULL),
            ReadPart => self.read(10),
            ReadAll => self.read(4_096),
            Serve => {
                self.read(SMALL);
                self.write();
            }
            Answer => self.write(),
            PeerAck => {
                self.h.to_client.borrow_mut().extend(self.to_client.drain(..));
                let now = self.h.now;
                self.h.client.drive_step(now, BUDGET);
                self.h.read_client_str();
                self.h.client.drive_step(now, BUDGET);
            }
            Wait => self.pass(STEP),
            Leave => drop(self.h.server.sync_fast_path_conn_to_cold(self.core)),
            StackLeaves => drop(self.h.server.endpoint.fast_path_invalidate_slot(self.slot)),
            KeepOff | LetBack => {
                self.kept_off = action == KeepOff;
                let keepalive = self.kept_off.then(ntcp::KeepaliveConfig::default);
                if self.h.server.sync_fast_path_conn_to_cold(self.core) {
                    self.h.server.endpoint.set_keepalive(self.core, keepalive).unwrap();
                }
            }
            // Refused while the hand-over that it begins with has no memory.
            Nodelay => drop(self.h.server.set_nodelay(self.h.s, true)),
            MemoryGone | MemoryBack => {
                self.memory_gone = action == MemoryGone;
                let limit = self.h.server.config.tcp.max_buffer_bytes;
                self.h.server.endpoint.set_embedding_charge(if self.memory_gone { limit } else { 0 });
            }
        }
        // Before the drive, which may send what is owed.
        let flight = self.hot().is_some_and(|hot| hot.has_flight());
        let came = !was_fast && !was_parked && self.fast();
        self.did.came_owing |= came && owed && !flight;
        self.did.came_owing_with_flight |= came && owed && flight;
        self.did.left_owing |= was_fast && owed && !self.fast() && !self.parked();
        self.did.parked_owing |= !was_parked && owed && self.parked();
        self.drive(action);
    }

    fn snapshot(&self, trace: &[Action], steps: usize) -> Snapshot {
        let h = &self.h;
        Snapshot {
            used: ACTIONS.map(|a| trace.iter().filter(|&&b| a == b).count()),
            steps,
            server: side(&h.server, h.s, self.core, h.now),
            client: side(&h.client, h.c, self.client_core, h.now),
            fast: self.fast(),
            parked: self.parked(),
            unread: self.unread(),
            owed: self.owed.iter().map(|&(_, at)| h.now - at).collect(),
            last_arrival: self.last_arrival.map(|at| h.now - at),
            kept_off: self.kept_off,
            memory_gone: self.memory_gone,
            to_client: self.to_client.clone(),
            second: self.second,
            did: self.did,
            longest: self.longest,
        }
    }

    /// Memory is back, nobody reads or writes any more, and the delay runs out.
    fn end_of(mut self) -> End {
        if self.memory_gone {
            self.take(MemoryBack);
        }
        self.pass(DELAY);
        End { longest: self.longest, owed: self.owed.len() }
    }
}

fn replay(second: bool, trace: &[Action]) -> Run {
    let mut run = Run::new(second);
    trace.iter().for_each(|&action| run.take(action));
    run
}

struct Acks {
    depth: usize,
}

impl Acks {
    fn state(second: bool, trace: Vec<Action>, steps: usize) -> Replayed {
        let seen = replay(second, &trace).snapshot(&trace, steps);
        Replayed { trace, seen, end: Arc::default() }
    }
}

impl Replayed {
    fn end(&self) -> &End { self.end.get_or_init(|| replay(self.seen.second, &self.trace).end_of()) }

    /// Whether the ACK for several segments waits for the application, on the fast path or off it.
    fn waits_for_reader(&self, fast: bool) -> bool {
        self.seen.fast == fast && !self.seen.parked && self.seen.owed.len() >= 2 && self.seen.unread != (0, 0)
    }
}

impl Model for Acks {
    type State = Replayed;
    type Action = Action;

    /// On the fast path, there in slots that were used before, and off it with an ACK owed for some time:
    /// for a segment that is unread, for one that was read, and with an answer in flight as well.
    fn init_states(&self) -> Vec<Replayed> {
        let mut states = vec![Self::state(true, vec![], 0)];
        states.extend(
            [vec![], vec![KeepOff, Small, Wait], vec![KeepOff, Small, ReadAll, Wait], vec![KeepOff, Answer, Small, ReadAll, LetBack]]
                .map(|trace| Self::state(false, trace, 0)),
        );
        states
    }

    fn actions(&self, state: &Replayed, actions: &mut Vec<Action>) {
        let seen = &state.seen;
        if seen.steps == self.depth {
            return;
        }
        actions.extend(ACTIONS.into_iter().zip(seen.used).filter(|&(a, used)| {
            used < a.budget()
                && match a {
                    ReadPart | Serve => seen.unread != (0, 0),
                    PeerAck => !seen.to_client.is_empty(),
                    Leave | StackLeaves => seen.fast || seen.parked,
                    KeepOff => !seen.kept_off,
                    LetBack => seen.kept_off,
                    MemoryBack => seen.memory_gone,
                    _ => true,
                }
        }).map(|(a, _)| a));
    }

    fn next_state(&self, state: &Replayed, action: Action) -> Option<Replayed> {
        let mut trace = state.trace.clone();
        trace.push(action);
        Some(Self::state(state.seen.second, trace, state.seen.steps + 1))
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            // RFC 5681, section 4.2, which allows a delay of up to 500 ms.
            Property::always("no ACK is owed longer than the delay from the first segment", |_, s: &Replayed| {
                s.seen.longest <= DELAY && s.end().longest <= DELAY
            }),
            Property::always("after the delay nothing is owed", |_, s: &Replayed| s.end().owed == 0),
            Property::sometimes("an ACK for several waits for the reader on the fast path", |_, s: &Replayed| s.waits_for_reader(true)),
            Property::sometimes("an ACK for several waits for the reader off the fast path", |_, s: &Replayed| s.waits_for_reader(false)),
            Property::sometimes("comes to the fast path owing an ACK", |_, s: &Replayed| s.seen.did.came_owing),
            Property::sometimes("comes to the fast path owing an ACK, with a flight", |_, s: &Replayed| s.seen.did.came_owing_with_flight),
            Property::sometimes("leaves the fast path owing an ACK", |_, s: &Replayed| s.seen.did.left_owing),
            Property::sometimes("parked owing an ACK", |_, s: &Replayed| s.seen.did.parked_owing),
            Property::sometimes("an answer carries the ACK for several", |_, s: &Replayed| s.seen.did.with_an_answer),
            Property::sometimes("the ACK for several follows the read", |_, s: &Replayed| s.seen.did.after_a_read),
            Property::sometimes("the ACK for several goes when the delay is over", |_, s: &Replayed| s.seen.did.in_time),
            Property::sometimes("full segments are acknowledged unread", |_, s: &Replayed| s.seen.did.at_once),
            Property::sometimes("several are owed for in slots used before", |_, s: &Replayed| s.seen.second && s.seen.owed.len() >= 2),
        ]
    }
}

#[test]
fn an_owed_ack_keeps_the_time_of_its_first_segment_bfs() {
    let depth = if cfg!(debug_assertions) { 3 } else { 4 };
    let start = std::time::Instant::now();
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
    let checker = Acks { depth }.checker().threads(threads).spawn_bfs().join();
    for property in checker.model().properties() {
        if property.expectation == Expectation::Always && let Some(path) = checker.discovery(property.name) {
            let last = path.last_state();
            eprintln!("{}: {:?}, second {}\n  {:?}\n  {:?}", property.name, last.trace, last.seen.second, last.seen, last.end());
        }
    }
    eprintln!("[owed ACKs] {} unique states, depth {depth}, {:?}", checker.unique_state_count(), start.elapsed());
    checker.assert_properties();
}
