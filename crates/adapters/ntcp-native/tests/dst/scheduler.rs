use std::{
    cmp::Ordering,
    collections::{BinaryHeap, VecDeque},
};

pub const TRACE_CAPACITY: usize = 64;

/// Deterministic SplitMix64 PRNG for repeatable fault injection and tie-breaking.
#[derive(Clone, Debug)]
pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn gen_range(&mut self, upper: u64) -> u64 {
        if upper <= 1 {
            return 0;
        }
        self.next_u64() % upper
    }

    pub fn gen_range_inclusive(&mut self, lo: u64, hi: u64) -> u64 {
        debug_assert!(lo <= hi);
        lo + self.gen_range(hi - lo + 1)
    }

    /// Returns true with probability `num / den`.
    pub fn chance(&mut self, num: u32, den: u32) -> bool {
        if num == 0 || den == 0 {
            return false;
        }
        if num >= den {
            return true;
        }
        self.gen_range(u64::from(den)) < u64::from(num)
    }

    pub fn coin(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

/// Parses `NTCP_DST_SEED` (decimal or `0x`-prefixed hex) to override a test's seed matrix.
pub fn resolve_seeds(default_seeds: &[u64]) -> Vec<u64> {
    if let Ok(raw) = std::env::var("NTCP_DST_SEED") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let parsed = if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16)
            } else {
                trimmed.parse::<u64>()
            }
            .unwrap_or_else(|e| panic!("invalid NTCP_DST_SEED={raw:?}: {e}"));
            return vec![parsed];
        }
    }
    default_seeds.to_vec()
}

/// Returns whether `profile` is selected by `NTCP_DST_PROFILE` (unset/empty selects all).
pub fn profile_enabled(profile: &str) -> bool {
    match std::env::var("NTCP_DST_PROFILE") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return true;
            }
            trimmed
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .any(|pat| pat == "all" || profile == pat || profile.contains(pat))
        }
        Err(_) => true,
    }
}

/// Fixed-capacity ring trace of the last 64 DST events for deterministic failure replay.
#[derive(Clone, Debug)]
pub struct EventTrace {
    entries: VecDeque<(u64, u64, String)>,
    next_seq: u64,
}

impl Default for EventTrace {
    fn default() -> Self {
        Self::new()
    }
}

impl EventTrace {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(TRACE_CAPACITY),
            next_seq: 0,
        }
    }

    pub fn record(&mut self, time_us: u64, msg: impl Into<String>) {
        if self.entries.len() == TRACE_CAPACITY {
            self.entries.pop_front();
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.entries.push_back((seq, time_us, msg.into()));
    }

    pub fn format_lines(&self) -> String {
        let mut out = String::new();
        for (seq, t, msg) in &self.entries {
            use std::fmt::Write as _;
            let _ = writeln!(&mut out, "  #{seq:06} @{t:>10}us  {msg}");
        }
        out
    }
}

/// Context attached to every DST run for rich panic diagnostics and single-seed replay.
#[derive(Clone, Debug)]
pub struct DiagnosticContext {
    pub scenario: String,
    pub seed: u64,
    pub config: String,
    pub trace: EventTrace,
}

impl DiagnosticContext {
    pub fn new(scenario: impl Into<String>, seed: u64, config: impl Into<String>) -> Self {
        Self {
            scenario: scenario.into(),
            seed,
            config: config.into(),
            trace: EventTrace::new(),
        }
    }

    pub fn record(&mut self, time_us: u64, msg: impl Into<String>) {
        self.trace.record(time_us, msg);
    }

    pub fn panic_with(&self, detail: impl std::fmt::Display) -> ! {
        panic!(
            "\n=== DST FAILURE ===\n\
             scenario : {}\n\
             seed     : 0x{:016x} ({})\n\
             replay   : NTCP_DST_SEED=0x{:x} NTCP_DST_PROFILE={} cargo nextest run -p ntcp-native --test dst\n\
             config   : {}\n\
             reason   : {}\n\
             last {} events:\n{}\
             ===================",
            self.scenario,
            self.seed,
            self.seed,
            self.seed,
            self.scenario,
            self.config,
            detail,
            self.trace.entries.len(),
            self.trace.format_lines(),
        );
    }

    pub fn check(&self, cond: bool, detail: impl std::fmt::Display) {
        if !cond {
            self.panic_with(detail);
        }
    }
}

/// Priority-queue entry with total deterministic ordering by `(time_us, insertion_order)`.
#[derive(Debug)]
struct Entry<E> {
    time_us: u64,
    insertion_order: u64,
    event: E,
}

impl<E> PartialEq for Entry<E> {
    fn eq(&self, other: &Self) -> bool {
        self.time_us == other.time_us && self.insertion_order == other.insertion_order
    }
}
impl<E> Eq for Entry<E> {}

impl<E> PartialOrd for Entry<E> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<E> Ord for Entry<E> {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap via reverse ordering on `(time_us, insertion_order)`.
        other
            .time_us
            .cmp(&self.time_us)
            .then_with(|| other.insertion_order.cmp(&self.insertion_order))
    }
}

/// Deterministic event scheduler keyed by `(time_us, insertion_order, event)`.
pub struct Scheduler<E> {
    now_us: u64,
    next_order: u64,
    dispatched: u64,
    heap: BinaryHeap<Entry<E>>,
}

impl<E> Scheduler<E> {
    pub fn new(start_us: u64) -> Self {
        Self {
            now_us: start_us,
            next_order: 0,
            dispatched: 0,
            heap: BinaryHeap::new(),
        }
    }

    pub fn now(&self) -> u64 {
        self.now_us
    }

    pub fn dispatched(&self) -> u64 {
        self.dispatched
    }

    pub fn schedule(&mut self, time_us: u64, event: E) -> u64 {
        assert!(
            time_us >= self.now_us,
            "cannot schedule event in the past: time_us={time_us} < now_us={}",
            self.now_us
        );
        let order = self.next_order;
        self.next_order += 1;
        self.heap.push(Entry {
            time_us,
            insertion_order: order,
            event,
        });
        order
    }

    /// Schedule two same-instant events with deterministic seed-controlled tie-break ordering.
    pub fn schedule_same_instant_with_rng(&mut self, time_us: u64, a: E, b: E, rng: &mut Rng) {
        if rng.coin() {
            self.schedule(time_us, a);
            self.schedule(time_us, b);
        } else {
            self.schedule(time_us, b);
            self.schedule(time_us, a);
        }
    }

    pub fn pop(&mut self) -> Option<(u64, u64, E)> {
        let entry = self.heap.pop()?;
        debug_assert!(entry.time_us >= self.now_us);
        self.now_us = entry.time_us;
        self.dispatched += 1;
        Some((entry.time_us, entry.insertion_order, entry.event))
    }
}
