// Hierarchical non-cascading bitmap timer wheel (after Linux kernel/time/timer.c).
use alloc::{boxed::Box, vec::Vec};
use core::cell::Cell;

pub(crate) const NONE: u32 = u32::MAX;
const LEVEL_SHIFT: u32 = 3;

/// Timer wheel geometry (`EndpointConfig::timer_wheel`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TimerWheel {
    Datacenter,
    #[default]
    Internet,
    Custom { tick_ns: u64, slots: u16, levels: u8 },
}

/// Resolved `TimerWheel` geometry in caller time units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerWheelGeometry {
    pub tick: u64,
    pub slots: u16,
    pub levels: u8,
    pub coverage: u64,
}

impl TimerWheel {
    /// Resolve geometry for `units_per_second` (`1_000_000` or `1_000_000_000`).
    pub fn geometry(self, units_per_second: u64) -> Result<TimerWheelGeometry, crate::Error> {
        let (tick_ns, slots, levels) = match self {
            Self::Datacenter | Self::Internet => (1_000, 64, 13),
            Self::Custom { tick_ns, slots, levels } => (tick_ns, slots, levels),
        };
        if tick_ns == 0 || !slots.is_power_of_two() || !(64..=4096).contains(&slots)
            || !(1..=16).contains(&levels) || !matches!(units_per_second, 1_000_000 | 1_000_000_000)
        {
            return Err(crate::Error::InvalidArgument);
        }
        let units = (u128::from(tick_ns) * u128::from(units_per_second)).div_ceil(1_000_000_000);
        let tick = u64::try_from(units).ok().and_then(u64::checked_next_power_of_two).ok_or(crate::Error::InvalidArgument)?;
        let span = u128::from(slots - 1) << (LEVEL_SHIFT * u32::from(levels - 1));
        Ok(TimerWheelGeometry { tick, slots, levels, coverage: u64::try_from(span * u128::from(tick)).unwrap_or(u64::MAX) })
    }
}

impl TimerWheelGeometry {
    /// Upper bound on timer lateness for `delay` caller units.
    pub fn lateness_bound(&self, delay: u64) -> u64 {
        sat_shl(self.tick, LEVEL_SHIFT * level_of(delay.div_ceil(self.tick), u64::from(self.slots), u32::from(self.levels)))
    }
}

fn level_of(delta: u64, slots: u64, levels: u32) -> u32 {
    if delta < slots - 1 { 0 } else { ((63 - (delta / (slots - 1)).leading_zeros()) / LEVEL_SHIFT + 1).min(levels - 1) }
}

#[inline]
fn sat_shl(value: u64, shift: u32) -> u64 {
    if shift >= 64 || value > u64::MAX >> shift { u64::MAX } else { value << shift }
}

fn try_vec<T: Clone>(len: usize, val: T) -> Result<Vec<T>, ()> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| ())?;
    v.resize(len, val);
    Ok(v)
}

#[inline(always)]
fn clear_occupied_bit(occupied: &mut [u64], level_mask: &mut u16, slot_bits: u32, bucket: u32) {
    let word = (bucket >> 6) as usize;
    occupied[word] &= !(1u64 << (bucket & 63));
    if occupied[word] == 0 {
        let level = bucket >> slot_bits;
        let empty = if slot_bits == 6 {
            true
        } else {
            let words = 1usize << (slot_bits - 6);
            let base = level as usize * words;
            occupied[base..base + words].iter().all(|&w| w == 0)
        };
        if empty { *level_mask &= !(1u16 << level); }
    }
}

/// Intrusive link for a timer filed in `Wheel`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TimerLink { previous: u32, next: u32, bucket: u32 }

impl TimerLink {
    pub(crate) const UNLINKED: Self = Self { previous: NONE, next: NONE, bucket: NONE };
    pub(crate) fn linked(&self) -> bool { self.bucket != NONE }
}

/// Owner storage for intrusive timers filed in `Wheel`.
pub(crate) trait TimerLinks {
    fn timer(&mut self, id: u32) -> &mut TimerLink;
}

/// Hierarchical bitmap timer wheel for intrusive TIME-WAIT timers (no cascading, zero runtime allocs).
pub(crate) struct Wheel {
    tick_shift: u32,
    slot_bits: u32,
    levels: u32,
    clk: u64,
    heads: Vec<u32>,
    occupied: Vec<u64>,
    level_mask: u16,
    due_min: u64,
    next: Cell<u64>,
    next_bucket: Cell<u32>,
    stale: Cell<bool>,
}

impl Wheel {
    pub(crate) fn new(geometry: TimerWheelGeometry) -> Result<Self, ()> {
        let (slot_bits, levels) = (geometry.slots.trailing_zeros(), u32::from(geometry.levels));
        Ok(Self {
            tick_shift: geometry.tick.trailing_zeros(),
            slot_bits,
            levels,
            clk: 0,
            heads: try_vec(((levels as usize) << slot_bits) + 1, NONE)?,
            occupied: try_vec((levels as usize) << (slot_bits - 6), 0)?,
            level_mask: 0,
            due_min: u64::MAX,
            next: Cell::new(u64::MAX),
            next_bucket: Cell::new(NONE),
            stale: Cell::new(false),
        })
    }

    #[inline(always)] fn mask(&self) -> u64 { (1 << self.slot_bits) - 1 }
    #[inline(always)] fn due_list(&self) -> u32 { self.levels << self.slot_bits }

    #[inline]
    fn ticks(&self, deadline: u64) -> u64 {
        (deadline >> self.tick_shift) + u64::from(deadline & ((1 << self.tick_shift) - 1) != 0)
    }

    fn place(&self, deadline: u64) -> (u32, u64) {
        let t = self.ticks(deadline);
        if t <= self.clk { return (self.due_list(), self.clk); }
        let level = level_of(t - self.clk, 1 << self.slot_bits, self.levels);
        let shift = LEVEL_SHIFT * level;
        let c = self.clk >> shift;
        let pos = (t >> shift)
            .saturating_add(u64::from(t & ((1 << shift) - 1) != 0))
            .min(c.saturating_add(1 << self.slot_bits));
        ((level << self.slot_bits) | (pos & self.mask()) as u32, sat_shl(pos, shift))
    }

    fn bucket_expiry(&self, bucket: u32) -> u64 {
        let (level, pos) = (bucket >> self.slot_bits, u64::from(bucket) & self.mask());
        let shift = LEVEL_SHIFT * level;
        let c = self.clk >> shift;
        let ahead = pos.wrapping_sub(c.wrapping_add(1)) & self.mask();
        sat_shl(c.saturating_add(1).saturating_add(ahead), shift)
    }

    fn expiry_units(&self, bucket: u32) -> u64 {
        if bucket == self.due_list() { sat_shl(self.clk, self.tick_shift) }
        else { sat_shl(self.bucket_expiry(bucket), self.tick_shift) }
    }

    fn link(&mut self, links: &mut impl TimerLinks, id: u32, bucket: u32, deadline: u64, expiry: u64) {
        let head = core::mem::replace(&mut self.heads[bucket as usize], id);
        *links.timer(id) = TimerLink { previous: NONE, next: head, bucket };
        if head != NONE { links.timer(head).previous = id; }
        if bucket == self.due_list() { self.due_min = self.due_min.min(deadline); return; }
        self.occupied[(bucket >> 6) as usize] |= 1u64 << (bucket & 63);
        self.level_mask |= 1u16 << (bucket >> self.slot_bits);
        if self.next_bucket.get() == NONE || expiry < self.next.get() {
            self.next.set(expiry);
            self.next_bucket.set(bucket);
            self.stale.set(false);
        }
    }

    fn unlink(&mut self, links: &mut impl TimerLinks, id: u32) {
        let l = core::mem::replace(links.timer(id), TimerLink::UNLINKED);
        if l.previous == NONE { self.heads[l.bucket as usize] = l.next; } else { links.timer(l.previous).next = l.next; }
        if l.next != NONE { links.timer(l.next).previous = l.previous; }
        if self.heads[l.bucket as usize] != NONE { return; }
        if l.bucket == self.due_list() { self.due_min = u64::MAX; return; }
        clear_occupied_bit(&mut self.occupied, &mut self.level_mask, self.slot_bits, l.bucket);
        if l.bucket == self.next_bucket.get() { self.stale.set(true); }
    }

    pub(crate) fn arm(&mut self, links: &mut impl TimerLinks, id: u32, deadline: u64) {
        let bucket = links.timer(id).bucket;
        if bucket != NONE && self.expiry_units(bucket) <= deadline {
            if bucket == self.due_list() { self.due_min = self.due_min.min(deadline); }
            return;
        }
        let (to, expiry) = self.place(deadline);
        if bucket == to { return; }
        if bucket != NONE { self.unlink(links, id); }
        self.link(links, id, to, deadline, expiry);
    }

    pub(crate) fn cancel(&mut self, links: &mut impl TimerLinks, id: u32) {
        if links.timer(id).linked() { self.unlink(links, id); }
    }

    fn earliest(&self, level: u32) -> Option<(u64, u32)> {
        let words = 1usize << (self.slot_bits - 6);
        let (base, shift) = (level as usize * words, LEVEL_SHIFT * level);
        let c = self.clk >> shift;
        let start = (c.wrapping_add(1) & self.mask()) as usize;
        let (first, bit) = (start / 64, start % 64);
        for i in 0..=words {
            let word = (first + i) % words;
            let mut bits = self.occupied[base + word];
            if i == 0 { bits &= !0 << bit; } else if i == words { bits &= (1u64 << bit).wrapping_sub(1); }
            if bits != 0 {
                let pos = (word * 64 + bits.trailing_zeros() as usize) as u64;
                let ahead = pos.wrapping_sub(start as u64) & self.mask();
                return Some((sat_shl(c.saturating_add(1).saturating_add(ahead), shift), (level << self.slot_bits) | pos as u32));
            }
        }
        None
    }

    #[inline]
    fn first_bucket(&self) -> Option<(u64, u32)> {
        if self.stale.get() {
            let (mut found, mut mask) = (None::<(u64, u32)>, self.level_mask);
            while mask != 0 {
                let level = mask.trailing_zeros();
                mask &= mask - 1;
                if let Some(cand) = self.earliest(level) && found.is_none_or(|best| cand.0 < best.0) {
                    found = Some(cand);
                }
            }
            let (expiry, bucket) = found.unwrap_or((u64::MAX, NONE));
            self.next.set(expiry);
            self.next_bucket.set(bucket);
            self.stale.set(false);
        }
        (self.next_bucket.get() != NONE).then(|| (self.next.get(), self.next_bucket.get()))
    }

    pub(crate) fn next_expiry(&self) -> Option<u64> {
        if self.heads[self.due_list() as usize] != NONE { return Some(self.due_min); }
        self.first_bucket().map(|(expiry, _)| sat_shl(expiry, self.tick_shift))
    }

    pub(crate) fn due(&mut self, now: u64) -> Option<(u32, u64)> {
        let due = self.heads[self.due_list() as usize];
        if due != NONE { return Some((due, self.due_min)); }
        let (expiry, bucket) = self.first_bucket()?;
        if sat_shl(expiry, self.tick_shift) > now { return None; }
        self.clk = self.clk.max(expiry - 1);
        Some((self.heads[bucket as usize], sat_shl(expiry, self.tick_shift)))
    }

    #[inline]
    pub(crate) fn idle(&self, now: u64) -> bool {
        self.heads[self.due_list() as usize] == NONE
            && self.first_bucket().is_none_or(|(expiry, _)| sat_shl(expiry, self.tick_shift) > now)
    }

    #[inline]
    pub(crate) fn finish(&mut self, now: u64) {
        debug_assert!(self.heads[self.due_list() as usize] == NONE);
        debug_assert!(self.first_bucket().is_none_or(|(expiry, _)| sat_shl(expiry, self.tick_shift) > now));
        self.clk = self.clk.max(now >> self.tick_shift);
    }

    pub(crate) fn forward(&mut self, now: u64) {
        let t = now >> self.tick_shift;
        if t > self.clk
            && self.heads[self.due_list() as usize] == NONE
            && self.first_bucket().is_none_or(|(expiry, _)| expiry > t)
        {
            self.clk = t;
        }
    }

    #[cfg(test)]
    pub(crate) fn filed(&self, link: &TimerLink) -> Option<u64> {
        link.linked().then(|| self.expiry_units(link.bucket))
    }

    #[cfg(test)]
    pub(crate) fn clock(&self) -> u64 { sat_shl(self.clk, self.tick_shift) }

    #[cfg(test)]
    pub(crate) fn check(&self, links: &mut impl TimerLinks, ids: impl Iterator<Item = u32>) {
        let mut chained = 0usize;
        for (bucket, &head) in self.heads.iter().enumerate() {
            let (mut previous, mut id) = (NONE, head);
            while id != NONE {
                let link = *links.timer(id);
                assert_eq!((link.bucket as usize, link.previous), (bucket, previous));
                (previous, id, chained) = (id, link.next, chained + 1);
            }
            if bucket < self.due_list() as usize {
                assert_eq!((self.occupied[bucket >> 6] >> (bucket & 63)) & 1 == 1, head != NONE, "bucket {bucket}");
            }
        }
        let mut expected_mask = 0u16;
        let words = 1usize << (self.slot_bits - 6);
        for level in 0..self.levels {
            let base = level as usize * words;
            if self.occupied[base..base + words].iter().any(|&w| w != 0) { expected_mask |= 1u16 << level; }
        }
        assert_eq!(self.level_mask, expected_mask);
        let mut filed = 0usize;
        for id in ids { assert!(links.timer(id).linked(), "timer {id} lost"); filed += 1; }
        assert_eq!(chained, filed);
        let earliest = (0..self.levels).filter_map(|l| self.earliest(l)).map(|(e, _)| e).min();
        assert_eq!(self.first_bucket().map(|(e, _)| e), earliest);
    }
}

#[derive(Clone, Copy)]
struct SocketTimerSlot { deadline: Option<u64>, bucket_start: u64, prev: u32, next: u32, bucket: u32 }
impl SocketTimerSlot {
    const EMPTY: Self = Self { deadline: None, bucket_start: u64::MAX, prev: NONE, next: NONE, bucket: NONE };
}

/// Timers in the order of their deadlines, the lower id first among equals, at most one for each id:
/// a binary heap that knows the place of each.
pub(crate) struct TimerHeap {
    order: Vec<u32>,
    timers: Box<[HeapTimer]>,
    /// The deadline of the first one, `u64::MAX` if there is none.
    first_deadline: u64,
}

#[derive(Clone, Copy)]
struct HeapTimer { deadline: u64, place: u32 }
impl HeapTimer {
    const UNARMED: Self = Self { deadline: u64::MAX, place: NONE };
}

impl TimerHeap {
    pub(crate) fn new(capacity: usize) -> Result<Self, ()> {
        // Filled once, so that no timer is the first to touch a page of it.
        let mut order = try_vec(capacity, NONE)?;
        order.clear();
        Ok(Self { order, timers: try_vec(capacity, HeapTimer::UNARMED)?.into_boxed_slice(), first_deadline: u64::MAX })
    }

    #[inline(always)]
    pub(crate) fn first(&self) -> Option<(u64, u32)> {
        self.order.first().map(|&id| (self.first_deadline, id))
    }

    /// When the first timer fires, `u64::MAX` if there is none: one load, as every drive asks.
    #[inline(always)]
    pub(crate) fn first_deadline(&self) -> u64 { self.first_deadline }

    /// When `id` fires, `u64::MAX` if it is not armed.
    #[inline(always)]
    pub(crate) fn deadline(&self, id: u32) -> u64 { self.timers[id as usize].deadline }

    pub(crate) fn set(&mut self, id: u32, deadline: Option<u64>) {
        let place = self.timers[id as usize].place;
        match deadline {
            Some(deadline) => {
                let at = if place == NONE { self.order.push(id); self.order.len() - 1 } else { place as usize };
                self.settle(id, deadline, at);
            }
            None if place != NONE => {
                self.timers[id as usize] = HeapTimer::UNARMED;
                let last = self.order.pop().unwrap();
                if last != id {
                    self.settle(last, self.timers[last as usize].deadline, place as usize);
                } else if self.order.is_empty() {
                    self.first_deadline = u64::MAX;
                }
            }
            None => {}
        }
    }

    /// Moves the gap at `at` to where `deadline` belongs and puts `id` there.
    fn settle(&mut self, id: u32, deadline: u64, mut at: usize) {
        while at != 0 && (deadline, id) < self.key((at - 1) / 2) {
            self.put(self.order[(at - 1) / 2], at);
            at = (at - 1) / 2;
        }
        loop {
            let mut child = 2 * at + 1;
            if child + 1 < self.order.len() && self.key(child + 1) < self.key(child) { child += 1; }
            if child >= self.order.len() || (deadline, id) < self.key(child) { break; }
            self.put(self.order[child], at);
            at = child;
        }
        self.timers[id as usize].deadline = deadline;
        self.put(id, at);
        self.first_deadline = self.key(0).0;
    }

    #[inline(always)]
    fn key(&self, place: usize) -> (u64, u32) {
        let id = self.order[place];
        (self.timers[id as usize].deadline, id)
    }

    #[inline(always)]
    fn put(&mut self, id: u32, place: usize) {
        self.order[place] = id;
        self.timers[id as usize].place = place as u32;
    }
}

/// Hierarchical bitmap timer wheel for live connection sockets with lazy O(1) re-arm/cancel.
pub(crate) struct SocketWheel {
    tick_shift: u32,
    slot_bits: u32,
    levels: u32,
    clk: u64,
    heads: Vec<u32>,
    occupied: Vec<u64>,
    slots: Vec<SocketTimerSlot>,
    /// The timers whose tick has come, in the order they fire.
    due: TimerHeap,
    armed_count: u32,
    level_mask: u16,
    next: Cell<u64>,
    next_bucket: Cell<u32>,
    stale: Cell<bool>,
    first_valid: Cell<bool>,
    first_deadline: Cell<u64>,
    first_slot: Cell<u32>,
}

impl SocketWheel {
    pub(crate) fn new(capacity: usize, geometry: TimerWheelGeometry) -> Result<Self, ()> {
        let (slot_bits, levels) = (geometry.slots.trailing_zeros(), u32::from(geometry.levels));
        Ok(Self {
            tick_shift: geometry.tick.trailing_zeros(),
            slot_bits,
            levels,
            clk: 0,
            heads: try_vec((levels as usize) << slot_bits, NONE)?,
            occupied: try_vec((levels as usize) << (slot_bits - 6), 0)?,
            slots: try_vec(capacity, SocketTimerSlot::EMPTY)?,
            due: TimerHeap::new(capacity)?,
            armed_count: 0,
            level_mask: 0,
            next: Cell::new(u64::MAX),
            next_bucket: Cell::new(NONE),
            stale: Cell::new(false),
            first_valid: Cell::new(true),
            first_deadline: Cell::new(u64::MAX),
            first_slot: Cell::new(NONE),
        })
    }

    #[inline(always)] fn mask(&self) -> u64 { (1 << self.slot_bits) - 1 }
    #[inline(always)] fn due_list(&self) -> u32 { self.levels << self.slot_bits }

    #[inline(always)]
    fn set_first_cache(&self, deadline: u64, slot: u32) {
        self.first_valid.set(true);
        self.first_deadline.set(deadline);
        self.first_slot.set(slot);
    }

    #[inline(always)]
    fn clear_links(&mut self, id: u32, next: u32) {
        let s = &mut self.slots[id as usize];
        (s.prev, s.next, s.bucket, s.bucket_start) = (NONE, next, NONE, u64::MAX);
    }

    #[inline(always)]
    fn clear_bucket_bit(&mut self, bucket: u32) {
        clear_occupied_bit(&mut self.occupied, &mut self.level_mask, self.slot_bits, bucket);
    }

    #[inline(never)]
    fn update_first_cache(&self, id: u32, deadline: Option<u64>) {
        if self.armed_count == 0 { self.set_first_cache(u64::MAX, NONE); return; }
        if let Some(d) = deadline {
            if self.armed_count == 1 { self.set_first_cache(d, id); return; }
            if self.first_valid.get() {
                let (cur_d, cur_s) = (self.first_deadline.get(), self.first_slot.get());
                if id == cur_s {
                    if d <= cur_d { self.first_deadline.set(d); } else { self.first_valid.set(false); }
                } else if d < cur_d || (d == cur_d && id < cur_s) {
                    self.first_deadline.set(d);
                    self.first_slot.set(id);
                }
            }
        } else if self.first_valid.get() && self.first_slot.get() == id {
            self.first_valid.set(false);
        }
    }

    #[inline(always)]
    pub(crate) fn set(&mut self, index: usize, deadline: Option<u64>) {
        let due_list = self.due_list();
        let slot = &mut self.slots[index];
        let prev = slot.deadline;
        if prev == deadline { return; }
        if prev.is_some()
            && let Some(d) = deadline
            && self.armed_count == 1
            && slot.bucket != NONE
            && slot.bucket != due_list
            && slot.bucket_start <= d
        {
            slot.deadline = Some(d);
            self.set_first_cache(d, index as u32);
            return;
        }
        self.set_changed(index, deadline);
    }

    #[inline(never)]
    fn set_changed(&mut self, index: usize, deadline: Option<u64>) {
        let (due_list, tick_shift, clk) = (self.due_list(), self.tick_shift, self.clk);
        let slot = &mut self.slots[index];
        let (prev, bucket, bucket_start) = (core::mem::replace(&mut slot.deadline, deadline), slot.bucket, slot.bucket_start);
        match (prev.is_some(), deadline.is_some()) {
            (false, true) => self.armed_count += 1,
            (true, false) => self.armed_count -= 1,
            _ => {}
        }
        self.update_first_cache(index as u32, deadline);
        if bucket == due_list {
            match deadline {
                Some(d) if (d >> tick_shift) <= clk => self.due.set(index as u32, Some(d)),
                Some(d) => self.refile_slot(index as u32, d),
                None => self.unlink_slot(index as u32),
            }
            return;
        }
        let Some(d) = deadline else { return };
        if bucket == NONE || d < bucket_start { self.refile_slot(index as u32, d); }
    }

    #[inline]
    pub(crate) fn reclaim(&mut self, index: usize) {
        if self.slots[index].deadline.take().is_some() {
            self.armed_count -= 1;
            self.update_first_cache(index as u32, None);
        }
        if self.slots[index].bucket != NONE { self.unlink_slot(index as u32); }
    }

    #[inline(never)]
    fn refile_slot(&mut self, id: u32, d: u64) {
        if self.slots[id as usize].bucket != NONE { self.unlink_slot(id); }
        self.place_and_link(id, d);
    }

    fn place_and_link(&mut self, id: u32, d: u64) {
        let t = d >> self.tick_shift;
        if t <= self.clk { self.link_due(id, d); return; }
        let level = level_of(t - self.clk, 1 << self.slot_bits, self.levels);
        let shift = LEVEL_SHIFT * level;
        let pos = (t >> shift).min((self.clk >> shift).saturating_add(1 << self.slot_bits));
        let start_tick = sat_shl(pos, shift);
        let start_units = sat_shl(start_tick, self.tick_shift);
        let bucket = (level << self.slot_bits) | (pos & self.mask()) as u32;
        debug_assert!(start_tick > self.clk && start_units <= d);
        self.link_bucket(id, bucket, start_units);
        self.occupied[(bucket >> 6) as usize] |= 1u64 << (bucket & 63);
        self.level_mask |= 1u16 << level;
        if start_tick < self.next.get() {
            self.next.set(start_tick);
            self.next_bucket.set(bucket);
            self.stale.set(false);
        }
    }

    #[inline]
    fn link_due(&mut self, id: u32, d: u64) {
        let due_list = self.due_list();
        let slot = &mut self.slots[id as usize];
        (slot.prev, slot.next, slot.bucket, slot.bucket_start) = (NONE, NONE, due_list, 0);
        self.due.set(id, Some(d));
    }

    #[inline]
    fn link_bucket(&mut self, id: u32, bucket: u32, bucket_start: u64) {
        let head = core::mem::replace(&mut self.heads[bucket as usize], id);
        let slot = &mut self.slots[id as usize];
        (slot.prev, slot.next, slot.bucket, slot.bucket_start) = (NONE, head, bucket, bucket_start);
        if head != NONE { self.slots[head as usize].prev = id; }
    }

    #[inline]
    fn unlink_slot(&mut self, id: u32) {
        let s = self.slots[id as usize];
        let bucket = s.bucket;
        self.clear_links(id, NONE);
        if bucket == self.due_list() { self.due.set(id, None); return; }
        if s.prev == NONE { self.heads[bucket as usize] = s.next; } else { self.slots[s.prev as usize].next = s.next; }
        if s.next != NONE { self.slots[s.next as usize].prev = s.prev; }
        if self.heads[bucket as usize] != NONE { return; }
        self.clear_bucket_bit(bucket);
        if bucket == self.next_bucket.get() { self.stale.set(true); }
    }

    #[inline(always)]
    fn for_each_level_bucket(&self, level: u32, mut f: impl FnMut(u64, u32) -> bool) {
        let words = 1usize << (self.slot_bits - 6);
        let (base, shift) = (level as usize * words, LEVEL_SHIFT * level);
        let c = self.clk >> shift;
        let start = (c.wrapping_add(1) & self.mask()) as usize;
        let (first, bit) = (start / 64, start % 64);
        for i in 0..=words {
            let word = (first + i) % words;
            let mut bits = self.occupied[base + word];
            if i == 0 { bits &= !0 << bit; } else if i == words { bits &= (1u64 << bit).wrapping_sub(1); }
            while bits != 0 {
                let pos = (word * 64 + bits.trailing_zeros() as usize) as u64;
                bits &= bits - 1;
                let ahead = pos.wrapping_sub(start as u64) & self.mask();
                let start_tick = sat_shl(c.saturating_add(1).saturating_add(ahead), shift);
                if f(start_tick, (level << self.slot_bits) | pos as u32) { return; }
            }
        }
    }

    #[inline(always)]
    fn scan_bucket_for_min(&self, bucket: u32, best: &mut Option<(u64, usize)>) {
        let mut id = self.heads[bucket as usize];
        while id != NONE {
            let s = self.slots[id as usize];
            if let Some(d) = s.deadline {
                let cand = (d, id as usize);
                *best = Some(best.map_or(cand, |b| b.min(cand)));
            }
            id = s.next;
        }
    }

    #[inline]
    fn first_bucket(&self) -> Option<(u64, u32)> {
        if self.stale.get() {
            let (mut found, mut mask) = (None::<(u64, u32)>, self.level_mask);
            while mask != 0 {
                let level = mask.trailing_zeros();
                mask &= mask - 1;
                self.for_each_level_bucket(level, |t, b| {
                    if found.is_none_or(|best| t < best.0) { found = Some((t, b)); }
                    true
                });
            }
            let (start_tick, bucket) = found.unwrap_or((u64::MAX, NONE));
            self.next.set(start_tick);
            self.next_bucket.set(bucket);
            self.stale.set(false);
        }
        (self.next_bucket.get() != NONE).then(|| (self.next.get(), self.next_bucket.get()))
    }

    #[inline(always)]
    pub(crate) fn earliest_possible(&self) -> u64 {
        if self.first_valid.get() { return self.first_deadline.get(); }
        let wheel_min = if !self.stale.get() {
            let n = self.next.get();
            if n == u64::MAX { u64::MAX } else { sat_shl(n, self.tick_shift) }
        } else {
            self.first_bucket().map_or(u64::MAX, |(t, _)| sat_shl(t, self.tick_shift))
        };
        self.due.first_deadline().min(wheel_min)
    }

    #[inline]
    pub(crate) fn forward(&mut self, now: u64) {
        let t = now >> self.tick_shift;
        if t > self.clk && self.due.first().is_none()
            && self.first_bucket().is_none_or(|(tick, _)| tick > t)
        {
            self.clk = t;
        }
    }

    #[inline(always)]
    pub(crate) fn first(&self) -> Option<(u64, usize)> {
        if !self.first_valid.get() { self.recompute_first(); }
        let slot = self.first_slot.get();
        (slot != NONE).then(|| (self.first_deadline.get(), slot as usize))
    }

    #[inline(never)]
    fn recompute_first(&self) {
        let mut best = self.due.first().map(|(d, id)| (d, id as usize));
        let mut mask = self.level_mask;
        while mask != 0 {
            let level = mask.trailing_zeros();
            mask &= mask - 1;
            self.for_each_level_bucket(level, |start_tick, bucket| {
                if best.is_some_and(|(bd, _)| sat_shl(start_tick, self.tick_shift) > bd) { return true; }
                self.scan_bucket_for_min(bucket, &mut best);
                false
            });
        }
        match best {
            Some((d, slot)) => self.set_first_cache(d, slot as u32),
            None => self.set_first_cache(u64::MAX, NONE),
        }
    }

    pub(crate) fn due_by(&mut self, now: u64) -> Option<(u64, usize)> {
        if now < self.earliest_possible() { return None; }
        let mut refile_head = NONE;
        while let Some((start_tick, bucket)) = self.first_bucket() {
            if sat_shl(start_tick, self.tick_shift) > now { break; }
            let mut id = core::mem::replace(&mut self.heads[bucket as usize], NONE);
            self.clear_bucket_bit(bucket);
            self.stale.set(true);
            while id != NONE {
                let next = self.slots[id as usize].next;
                match self.slots[id as usize].deadline {
                    None => self.clear_links(id, NONE),
                    Some(d) if d <= now => self.link_due(id, d),
                    Some(_) => { self.clear_links(id, refile_head); refile_head = id; }
                }
                id = next;
            }
        }
        self.clk = self.clk.max(now >> self.tick_shift);
        while refile_head != NONE {
            let id = refile_head;
            refile_head = self.slots[id as usize].next;
            let d = self.slots[id as usize].deadline.unwrap();
            self.place_and_link(id, d);
        }
        let due = self.due.first().filter(|&(d, _)| d <= now).map(|(d, id)| (d, id as usize));
        if let Some((d, slot)) = due { self.set_first_cache(d, slot as u32); }
        else if self.stale.get() { let _ = self.first_bucket(); }
        due
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{collections::BTreeMap, vec, vec::Vec};

    struct Links(Vec<TimerLink>);
    impl TimerLinks for Links {
        fn timer(&mut self, id: u32) -> &mut TimerLink { &mut self.0[id as usize] }
    }

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            let mut x = self.0;
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            self.0 = x;
            x % n.max(1)
        }
    }

    fn geometries() -> [TimerWheelGeometry; 4] {
        [
            TimerWheel::Custom { tick_ns: 1_000, slots: 256, levels: 12 }.geometry(1_000_000).unwrap(),
            TimerWheel::Internet.geometry(1_000_000).unwrap(),
            TimerWheel::Internet.geometry(1_000_000_000).unwrap(),
            TimerWheel::Custom { tick_ns: 4_000, slots: 128, levels: 4 }.geometry(1_000_000).unwrap(),
        ]
    }

    fn oracle_min(oracle: &[Option<u64>], max_t: u64) -> Option<(u64, usize)> {
        oracle.iter().enumerate().filter_map(|(i, &o)| o.filter(|&t| t <= max_t).map(|t| (t, i))).min()
    }

    #[test]
    fn presets_resolve_to_the_documented_geometry() {
        let int = TimerWheel::Internet.geometry(1_000_000).unwrap();
        assert_eq!((int.tick, int.slots, int.levels, int.coverage), (1, 64, 13, 63 << 36));
        assert_eq!(TimerWheel::Datacenter.geometry(1_000_000).unwrap(), int);
        let ns = TimerWheel::Internet.geometry(1_000_000_000).unwrap();
        assert_eq!((ns.tick, ns.coverage), (1024, (63 << 36) * 1024));
        let twelve = TimerWheel::Custom { tick_ns: 1_000, slots: 64, levels: 12 }.geometry(1_000_000).unwrap();
        assert!(int.coverage >= i32::MAX as u64 * 1_000 && twelve.coverage < i32::MAX as u64 * 1_000);
        assert_eq!((int.lateness_bound(40_000), int.lateness_bound(200_000)), (4_096, 4_096));
        for (tick_ns, slots, levels) in [(0, 64, 4), (1000, 32, 4), (1000, 96, 4), (1000, 64, 0), (1000, 64, 17), (1000, 8192, 4)] {
            assert!(TimerWheel::Custom { tick_ns, slots, levels }.geometry(1_000_000).is_err());
        }
    }

    #[test]
    fn wheel_each_level_keeps_its_bound_and_matches_oracle() {
        for g in geometries() {
            let mut wheel = Wheel::new(g).unwrap();
            let mut links = Links(vec![TimerLink::UNLINKED; 1]);
            let now = 12_345 * g.tick;
            wheel.forward(now);
            for level in 0..u32::from(g.levels) {
                let start = if level == 0 { 1 } else { u64::from(g.slots - 1) << (3 * (level - 1)) };
                let end = (u64::from(g.slots - 1) << (3 * level)) - 1;
                for delay in [start, start + 1, (start + end) / 2, end] {
                    for offset in [0, 1, g.tick - 1] {
                        let deadline = now + delay * g.tick - offset.min(delay * g.tick - 1);
                        wheel.arm(&mut links, 0, deadline);
                        let filed = wheel.filed(&links.0[0]).unwrap();
                        let bound = g.lateness_bound(deadline - now);
                        assert!(filed >= deadline && filed - deadline < bound && bound <= sat_shl(g.tick, 3 * level));
                        wheel.cancel(&mut links, 0);
                    }
                }
            }

            for seed in 1..=8u64 {
                let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
                let ids = 64 + 64 * (seed % 3) as usize;
                let mut wheel = Wheel::new(g).unwrap();
                let mut links = Links(vec![TimerLink::UNLINKED; ids]);
                let mut armed: BTreeMap<u32, (u64, u64, u64)> = BTreeMap::new();
                let mut now = rng.below(1 << 40);
                wheel.forward(now);
                let span = [g.tick * 60, g.tick * 3000, g.tick << 20, g.coverage / 4][seed as usize % 4];
                let mut fired = 0u64;
                for _ in 0..1000 {
                    for _ in 0..rng.below(4) {
                        let id = rng.below(ids as u64) as u32;
                        match rng.below(8) {
                            0 => { wheel.cancel(&mut links, id); armed.remove(&id); }
                            roll => {
                                let deadline = match (roll, armed.get(&id)) {
                                    (1, Some(&(exact, ..))) => exact,
                                    (2, Some(&(exact, ..))) => exact + rng.below(span),
                                    _ => now + 1 + rng.below(span),
                                };
                                let before = wheel.filed(&links.0[id as usize]);
                                wheel.arm(&mut links, id, deadline);
                                let after = wheel.filed(&links.0[id as usize]).unwrap();
                                let (filed, since) = match before {
                                    Some(b) if b <= deadline => {
                                        assert_eq!(after, b);
                                        let a = armed[&id];
                                        (a.1, a.2)
                                    }
                                    _ => {
                                        if deadline.saturating_sub(wheel.clock()) + g.tick <= g.coverage {
                                            assert!(after >= deadline);
                                        }
                                        (deadline, wheel.clock())
                                    }
                                };
                                armed.insert(id, (deadline, filed, since));
                            }
                        }
                    }
                    wheel.check(&mut links, armed.keys().copied());
                    let wake = wheel.next_expiry();
                    let earliest = armed.keys().map(|&id| wheel.filed(&links.0[id as usize]).unwrap()).min();
                    assert_eq!(wake.is_some(), earliest.is_some());
                    if let (Some(w), Some(e)) = (wake, earliest) { assert!(w <= e); }
                    now += rng.below((span / 16).max(g.tick * 2));
                    let mut refiled = Vec::new();
                    while let Some((id, expiry)) = wheel.due(now) {
                        let (exact, filed, since) = armed[&id];
                        if exact > now {
                            assert!(!refiled.contains(&id), "filed twice in one run");
                            let clock = wheel.clock();
                            wheel.cancel(&mut links, id);
                            wheel.arm(&mut links, id, exact);
                            if wheel.filed(&links.0[id as usize]).unwrap() > now { refiled.push(id); }
                            else { assert!(exact - clock + g.tick > g.coverage); }
                            armed.insert(id, (exact, exact, clock));
                            continue;
                        }
                        assert!(now >= exact);
                        if filed > since && filed - since + g.tick <= g.coverage {
                            assert!(expiry >= filed && expiry - filed < g.lateness_bound(filed - since));
                        }
                        wheel.cancel(&mut links, id);
                        armed.remove(&id);
                        fired += 1;
                    }
                    wheel.finish(now);
                }
                while !armed.is_empty() {
                    now = wheel.next_expiry().unwrap().max(now);
                    while let Some((id, _)) = wheel.due(now) {
                        let exact = armed[&id].0;
                        wheel.cancel(&mut links, id);
                        if exact > now { wheel.arm(&mut links, id, exact); } else { armed.remove(&id); }
                    }
                    wheel.finish(now);
                }
                assert!(wheel.next_expiry().is_none() && fired > 0);
            }
        }
    }

    #[test]
    fn wheel_beyond_coverage_and_u64_max_saturate() {
        let g = TimerWheel::Custom { tick_ns: 1_000, slots: 64, levels: 2 }.geometry(1_000_000).unwrap();
        let (mut wheel, mut links, deadline, mut runs) = (Wheel::new(g).unwrap(), Links(vec![TimerLink::UNLINKED; 1]), g.coverage * 5 + 3, 0);
        let now = {
            wheel.arm(&mut links, 0, deadline);
            loop {
                let now = wheel.next_expiry().unwrap();
                let (id, _) = wheel.due(now).unwrap();
                wheel.cancel(&mut links, id);
                runs += 1;
                if deadline <= now { break now; }
                wheel.arm(&mut links, id, deadline);
                assert!(wheel.due(now).is_none());
                wheel.finish(now);
            }
        };
        assert!(now >= deadline && now - deadline < g.lateness_bound(g.coverage) && runs >= 5);

        for g in geometries() {
            let (mut wheel, mut links) = (Wheel::new(g).unwrap(), Links(vec![TimerLink::UNLINKED; 2]));
            let now = u64::MAX - 1000;
            wheel.forward(now);
            wheel.arm(&mut links, 0, u64::MAX);
            wheel.arm(&mut links, 1, now + 500);
            assert!(wheel.next_expiry().is_some());
            let mut ran = 0;
            while let Some((id, _)) = wheel.due(u64::MAX) { wheel.cancel(&mut links, id); ran += 1; }
            assert_eq!((ran, wheel.next_expiry()), (2, None));
        }
    }

    #[test]
    fn socket_wheel_matches_oracle_across_geometries_lazy_rearm_and_u64_max() {
        for g in geometries() {
            let (cap, mut wheel, mut oracle, mut rng, mut now) = (64usize, SocketWheel::new(64, g).unwrap(), vec![None; 64], 0x517c_c1b7_2722_0a95u64, 1_000u64);
            let mut next = || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng };
            wheel.forward(now);
            for step in 0..4_000 {
                let op = next() % 10;
                if op < 6 {
                    let slot = (next() as usize) % cap;
                    let dl = match next() % 8 {
                        0 => None,
                        1 => Some(u64::MAX),
                        2 => Some(now),
                        3 => Some(now.saturating_add(1 + next() % 32)),
                        4 => Some(now.saturating_add(1 + next() % 500_000)),
                        5 => Some(now.saturating_add(1 + next() % 100_000_000)),
                        6 => Some(now.saturating_add(g.coverage.min(u64::MAX / 2))),
                        _ => Some(now.saturating_sub(next() % 100)),
                    };
                    wheel.set(slot, dl);
                    oracle[slot] = dl;
                } else if op == 6 {
                    let slot = (next() as usize) % cap;
                    wheel.reclaim(slot);
                    oracle[slot] = None;
                } else {
                    now = now.saturating_add(1 + next() % 10_000);
                    while let Some((d, slot)) = wheel.due_by(now) {
                        assert_eq!(Some((d, slot)), oracle_min(&oracle, now), "step={step} now={now}");
                        let rearm = (next() % 2 != 0).then(|| now.saturating_add(1 + next() % 100_000));
                        wheel.set(slot, rearm);
                        oracle[slot] = rearm;
                    }
                    assert!(oracle_min(&oracle, now).is_none() && wheel.earliest_possible() > now);
                }
                let exp_first = oracle_min(&oracle, u64::MAX);
                assert_eq!((wheel.armed_count, wheel.first()), (oracle.iter().filter(|o| o.is_some()).count() as u32, exp_first));
                assert!(wheel.earliest_possible() <= exp_first.map_or(u64::MAX, |(d, _)| d));
            }
            wheel.set(3, Some(u64::MAX));
            oracle[3] = Some(u64::MAX);
            assert_eq!(wheel.first(), oracle_min(&oracle, u64::MAX));
            while let Some((d, slot)) = wheel.due_by(u64::MAX) {
                assert_eq!(oracle[slot], Some(d));
                wheel.reclaim(slot);
                oracle[slot] = None;
            }
            assert_eq!((wheel.first(), wheel.armed_count, wheel.level_mask, wheel.earliest_possible()), (None, 0, 0, u64::MAX));
        }
    }

    /// While timers are due, others and they themselves are moved, also within the current tick, and
    /// time jumps. None fires before its deadline, late, twice or out of order.
    #[test]
    fn socket_wheel_matches_oracle_when_timers_change_during_a_drain() {
        for g in geometries() {
            for seed in 1..9u64 {
                let cap = [1usize, 2, 7, 100][seed as usize % 4];
                let (mut wheel, mut oracle) = (SocketWheel::new(cap, g).unwrap(), vec![None; cap]);
                let mut rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
                let mut next = move || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng >> 7 };
                let mut now = next() % 5_000;
                wheel.forward(now);
                for step in 0..800 {
                    let mut change = |wheel: &mut SocketWheel, oracle: &mut Vec<Option<u64>>, slot: usize| {
                        let dl = match next() % 8 {
                            0 | 1 => None,
                            2 => Some(now),
                            3 => Some(now / g.tick * g.tick + next() % g.tick),
                            4 => Some(now.saturating_sub(next() % (3 * g.tick))),
                            5 => Some(now.saturating_add(next() % (3 * g.tick))),
                            6 => Some(now.saturating_add(next() >> (next() % 50))),
                            _ => Some(u64::MAX - next() % 3),
                        };
                        wheel.set(slot, dl);
                        oracle[slot] = dl;
                        next()
                    };
                    let mut r = change(&mut wheel, &mut oracle, step % cap);
                    for _ in 0..r % 6 { r = change(&mut wheel, &mut oracle, r as usize % cap); }
                    if r % 3 == 0 { wheel.forward(now); }
                    for left in (0..3 * cap).rev() {
                        let due = wheel.due_by(now);
                        assert_eq!(due, oracle_min(&oracle, now), "seed {seed} step {step} now {now}");
                        let Some((_, slot)) = due else { break };
                        if r % 3 == 0 { r = change(&mut wheel, &mut oracle, r as usize % cap); }
                        if left > cap { r = change(&mut wheel, &mut oracle, slot); } else { wheel.set(slot, None); oracle[slot] = None; }
                    }
                    let first = oracle_min(&oracle, u64::MAX);
                    assert_eq!((wheel.first(), wheel.armed_count as usize), (first, oracle.iter().flatten().count()));
                    assert!(wheel.earliest_possible() <= first.map_or(u64::MAX, |(d, _)| d));
                    now = now.saturating_add(match r % 8 { 0 => 0, 1 => 1, 2 => g.tick, 3 => g.tick << (r % 30), 4 => first.map_or(0, |(d, _)| d.saturating_sub(now).min(1 << 50)), _ => r % (g.tick * 70) });
                }
            }
        }
    }

    #[test]
    fn timer_heap_keeps_the_order_while_timers_come_move_and_go() {
        const IDS: u64 = 200;
        let (mut heap, mut oracle, mut rng) = (TimerHeap::new(IDS as usize).unwrap(), BTreeMap::new(), Rng(0x9e37_79b9_7f4a_7c15));
        for _ in 0..20_000 {
            // Few different deadlines, so that many are equal.
            let (id, roll, at) = (rng.below(IDS) as u32, rng.below(8), rng.below(64));
            let deadline = match roll { 0 | 1 => None, 2 => Some(u64::MAX), _ => Some(at) };
            heap.set(id, deadline);
            if let Some(at) = deadline { oracle.insert(id, at); } else { oracle.remove(&id); }
            assert_eq!(heap.first(), oracle.iter().map(|(&id, &at)| (at, id)).min());
        }
        let mut rest: Vec<(u64, u32)> = oracle.into_iter().map(|(id, at)| (at, id)).collect();
        rest.sort_unstable();
        for timer in rest {
            assert_eq!(heap.first(), Some(timer));
            heap.set(timer.1, None);
        }
        assert!(heap.first().is_none());
    }

    /// So few timers that the heap is often empty: then no deadline may be left behind.
    #[test]
    fn a_timer_heap_knows_its_first_deadline_and_that_it_has_none() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        for ids in 1..=6 {
            let (mut heap, mut oracle, mut empty) = (TimerHeap::new(ids as usize).unwrap(), BTreeMap::new(), 0);
            assert_eq!(heap.first_deadline(), u64::MAX);
            for _ in 0..2_000 {
                let (id, deadline) = (rng.below(ids) as u32, (rng.below(2) == 0).then(|| rng.below(16)));
                heap.set(id, deadline);
                if let Some(at) = deadline { oracle.insert(id, at); } else { oracle.remove(&id); }
                assert_eq!(heap.first_deadline(), oracle.values().copied().min().unwrap_or(u64::MAX));
                empty += usize::from(oracle.is_empty());
            }
            assert!(empty > 10, "{ids}: empty {empty} times");
        }
    }

    #[test]
    fn socket_timers_due_together_fire_once_each_and_in_order() {
        const TIMERS: usize = 1_000;
        for g in geometries() {
            let (start, now) = (1_000 * g.tick, 50_000 * g.tick);
            let (mut wheel, mut rng) = (SocketWheel::new(TIMERS, g).unwrap(), Rng(0x2545_f491_4f6c_dd1d));
            wheel.forward(start);
            // Many of them have the same deadline.
            let mut oracle: Vec<Option<u64>> = (0..TIMERS).map(|_| Some(start + rng.below(49) * 1_000 * g.tick)).collect();
            for (slot, &at) in oracle.iter().enumerate() { wheel.set(slot, at); }
            let mut expected: Vec<(u64, usize)> = oracle.iter().enumerate().map(|(slot, at)| (at.unwrap(), slot)).collect();
            expected.sort_unstable();
            for timer in expected {
                assert_eq!(wheel.due_by(now), Some(timer));
                wheel.set(timer.1, None);
            }
            assert_eq!((wheel.due_by(now), wheel.first(), wheel.armed_count), (None, None, 0));

            // And while timers that are due move or go, and every other one that fired is armed again.
            for (slot, &at) in oracle.iter().enumerate() { wheel.set(slot, at); }
            let mut fired = 0;
            while let Some(timer) = wheel.due_by(now) {
                assert_eq!(Some(timer), oracle_min(&oracle, now));
                fired += 1;
                let later = now + 1 + rng.below(1_000_000) * g.tick;
                oracle[timer.1] = (fired % 2 == 0).then_some(later);
                wheel.set(timer.1, oracle[timer.1]);
                let other = rng.below(TIMERS as u64) as usize;
                if oracle[other].is_some_and(|at| at <= now) {
                    match rng.below(6) {
                        0 => oracle[other] = None,
                        1 => oracle[other] = Some(start),
                        2 => oracle[other] = Some(now),
                        3 => oracle[other] = Some(later),
                        _ => {}
                    }
                    wheel.set(other, oracle[other]);
                }
            }
            assert!(fired > TIMERS / 2 && wheel.earliest_possible() > now);
            assert_eq!(wheel.first(), oracle_min(&oracle, u64::MAX));
        }
    }

    #[test]
    fn socket_wheel_cache_and_minimum_capacity_rearm() {
        let g = TimerWheel::Internet.geometry(1_000_000).unwrap();
        let mut min_w = SocketWheel::new(1, g).unwrap();
        for _ in 0..5 { min_w.set(0, Some(1_001)); assert_eq!((min_w.first(), min_w.armed_count), (Some((1_001, 0)), 1)); }
        assert_eq!((min_w.due_by(1_000), min_w.due_by(1_001)), (None, Some((1_001, 0))));
        min_w.set(0, None);
        assert_eq!((min_w.due_by(1_001), min_w.first(), min_w.armed_count), (None, None, 0));

        let mut w = SocketWheel::new(16, g).unwrap();
        assert!(w.first_valid.get() && w.first().is_none());
        for step in 1..=256u64 {
            w.set(0, Some(step * 1_000));
            assert!(w.first_valid.get() && w.first() == Some((step * 1_000, 0)) && w.earliest_possible() == step * 1_000);
        }
        for (slot, dl, exp) in [(1, Some(500_000), (256_000, 0)), (2, Some(256_000), (256_000, 0)), (1, Some(100_000), (100_000, 1)), (2, None, (100_000, 1))] {
            w.set(slot, dl);
            assert!(w.first_valid.get() && w.first() == Some(exp));
        }
        w.set(1, Some(300_000));
        assert!(!w.first_valid.get() && w.first() == Some((256_000, 0)) && w.first_valid.get());
        w.reclaim(0);
        assert!(!w.first_valid.get() && w.first() == Some((300_000, 1)));
        w.set(1, None);
        assert!(w.first_valid.get() && w.first().is_none() && w.armed_count == 0);
    }

    #[test]
    fn socket_wheel_never_fires_early_across_all_13_levels_and_boundaries() {
        for ups in [1_000_000u64, 1_000_000_000] {
            let g = TimerWheel::Internet.geometry(ups).unwrap();
            assert_eq!((g.levels, g.slots), (13, 64));
            let base = 10_000 * g.tick;
            for level in 0..u32::from(g.levels) {
                let mut w = SocketWheel::new(16, g).unwrap();
                w.forward(base);
                let granule = g.tick << (LEVEL_SHIFT * level);
                let delta = if level == 0 { 37 } else { (63 << (LEVEL_SHIFT * (level - 1))) + (3 << (LEVEL_SHIFT * level)) };
                let d = base.saturating_add(delta * g.tick).saturating_add(granule - 1);
                let slot = level as usize;
                w.set(slot, Some(d));
                assert_eq!((w.first(), w.due_by(d - 1), w.due_by(d)), (Some((d, slot)), None, Some((d, slot))));
                w.reclaim(slot);
                assert_eq!(w.first(), None);
            }
            let mut w = SocketWheel::new(16, g).unwrap();
            w.forward(base);
            w.set(0, Some(u64::MAX));
            assert_eq!((w.first(), w.due_by(u64::MAX - 1), w.due_by(u64::MAX)), (Some((u64::MAX, 0)), None, Some((u64::MAX, 0))));
            w.reclaim(0);
            assert_eq!(w.first(), None);
        }
    }
}
