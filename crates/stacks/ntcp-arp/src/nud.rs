//! Shared RFC 4861 Neighbor Unreachability Detection (NUD) state machine used by IPv4 ARP and IPv6 Neighbor Discovery.
use alloc::vec::Vec;
use crate::Error;

/// Reachability state of a neighbor entry (RFC 4861 §7.3.2 plus configured Permanent).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NudState {
    Incomplete,
    Reachable,
    Stale,
    Delay,
    Probe,
    Permanent,
}

/// Disposition of one output attempt for a next hop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolution {
    Ready([u8; 6]),
    Held,
}

/// Held output attempt whose resolution ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wake<T> {
    Retry(T),
    Unreachable(T),
}

/// Backend submission outcome for a neighbor control packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlOutcome {
    Submitted,
    Uncertain,
    Blocked,
    Failed,
}

/// Caller-unit NUD timer parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NudTimers {
    pub base_reachable: u64,
    pub retrans: u64,
    pub delay_first_probe: u64,
    pub mcast_solicit: u8,
    pub ucast_solicit: u8,
}

/// One entry in a generic NUD cache.
#[derive(Clone, Copy)]
pub struct NudEntry<L, A> {
    pub id: u64,
    pub link: L,
    pub address: A,
    pub state: NudState,
    pub mac: Option<[u8; 6]>,
    pub mapped_at: u64,
    pub used_at: u64,
    pub deadline: u64,
    pub confirm_after: u64,
    pub sent: u8,
    pub router: bool,
}

#[derive(Clone, Copy)]
struct Pending<T> {
    entry: u64,
    failed: bool,
    tag: T,
}

/// Fixed-capacity ascending set of occupied table slots.
pub struct Slots(Vec<usize>);
impl Slots {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(capacity).map_err(|_| Error::Allocation)?;
        Ok(Self(slots))
    }
    pub fn set(&mut self, slot: usize, occupied: bool) {
        match (self.0.binary_search(&slot), occupied) {
            (Err(at), true) => self.0.insert(at, slot),
            (Ok(at), false) => { self.0.remove(at); }
            _ => {}
        }
    }
    pub fn next(&self, from: usize) -> Option<usize> {
        self.0.get(self.0.partition_point(|&s| s < from)).copied()
    }
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().copied()
    }
    pub fn as_slice(&self) -> &[usize] { &self.0 }
}

pub fn table<V: Clone>(count: usize, value: V) -> Result<Vec<V>, Error> {
    count
        .checked_mul(core::mem::size_of::<V>())
        .filter(|n| *n <= isize::MAX as usize)
        .ok_or(Error::Capacity)?;
    let mut out = Vec::new();
    out.try_reserve_exact(count).map_err(|_| Error::Allocation)?;
    out.resize(count, value);
    Ok(out)
}

/// Uniform draw in [0.5, 1.5) * `base` (RFC 4861 §6.3.2).
pub fn reachable_time(base: u64, random: &mut dyn FnMut() -> Option<u32>) -> Result<u64, Error> {
    let r = u128::from(random().ok_or(Error::Entropy)?);
    Ok(base / 2 + ((u128::from(base) * r) >> 32) as u64)
}

/// Draw ReachableTime and compute `(deadline, confirm_after)`.
pub fn confirmation_times(
    base: u64,
    delay: u64,
    now: u64,
    random: &mut dyn FnMut() -> Option<u32>,
) -> Result<(u64, u64), Error> {
    let reachable = reachable_time(base, random)?;
    let deadline = now.saturating_add(reachable);
    let confirm_after = deadline.saturating_sub((reachable / 2).max(delay));
    Ok((deadline, confirm_after))
}

fn connected_mac<L, A>(entry: &Option<NudEntry<L, A>>) -> Option<[u8; 6]> {
    entry
        .as_ref()
        .filter(|e| matches!(e.state, NudState::Reachable | NudState::Permanent))
        .and_then(|e| e.mac)
}

/// Generic fixed-capacity NUD neighbor cache and held-attempt table.
pub struct NudTable<L, A, T> {
    pub timers: NudTimers,
    next_id: u64,
    epoch: u64,
    generation: u64,
    entries: Vec<Option<NudEntry<L, A>>>,
    occupied: Slots,
    pending: Vec<Option<Pending<T>>>,
    holding: Slots,
}

impl<L: Copy + Eq, A: Copy + Eq, T: Copy + PartialEq> NudTable<L, A, T> {
    pub fn new(entries: usize, held: usize, timers: NudTimers) -> Result<Self, Error> {
        Ok(Self {
            timers,
            next_id: 0,
            epoch: 0,
            generation: 0,
            entries: table(entries, None)?,
            occupied: Slots::new(entries)?,
            pending: table(held, None)?,
            holding: Slots::new(held)?,
        })
    }

    pub fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }
    pub fn epoch(&self) -> u64 { self.epoch }
    pub fn generation(&self) -> u64 { self.generation }
    pub fn bump_epoch(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
    }
    pub fn remapped(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn find(&self, link: L, address: A) -> Option<usize> {
        self.occupied
            .iter()
            .find(|&s| self.entries[s].is_some_and(|e| e.link == link && e.address == address))
    }
    pub fn get(&self, slot: usize) -> Option<NudEntry<L, A>> { self.entries[slot] }
    pub fn occupied(&self) -> &[usize] { self.occupied.as_slice() }
    pub fn next_occupied(&self, from: usize) -> Option<usize> { self.occupied.next(from) }

    fn changed(&mut self, slot: usize, next: &Option<NudEntry<L, A>>) {
        let old = &self.entries[slot];
        if connected_mac(old).is_some()
            && (connected_mac(next) != connected_mac(old)
                || next.map(|e| e.id) != old.map(|e| e.id))
        {
            self.generation = self.generation.wrapping_add(1);
        }
    }

    pub fn update(&mut self, slot: usize, entry: NudEntry<L, A>) {
        self.changed(slot, &Some(entry));
        self.entries[slot] = Some(entry);
    }

    pub fn set_entry(&mut self, slot: usize, entry: Option<NudEntry<L, A>>) {
        self.changed(slot, &entry);
        self.occupied.set(slot, entry.is_some());
        self.entries[slot] = entry;
    }

    pub fn occupy(&mut self, slot: usize, entry: NudEntry<L, A>) {
        if self.entries[slot].is_some_and(|e| e.mac.is_some()) {
            self.bump_epoch();
        }
        self.set_entry(slot, Some(entry));
    }

    pub fn connected(&self, link: L, address: A) -> Option<[u8; 6]> {
        connected_mac(&self.entries[self.find(link, address)?])
    }

    pub fn connected_confirm_after(&self, link: L, address: A) -> Option<([u8; 6], u64)> {
        let e = self.entries[self.find(link, address)?]?;
        let mac = e.mac?;
        match e.state {
            NudState::Permanent => Some((mac, u64::MAX)),
            NudState::Reachable => Some((mac, e.confirm_after)),
            _ => None,
        }
    }

    pub fn vacancy(&self, by_deadline: bool) -> Option<usize> {
        if let Some(slot) = self.entries.iter().position(Option::is_none) {
            return Some(slot);
        }
        let held = |id| self.holding.iter().any(|s| self.pending[s].is_some_and(|p| p.entry == id));
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(s, e)| Some((s, (*e)?)))
            .filter(|(_, e)| e.state == NudState::Stale && !held(e.id))
            .min_by_key(|(_, e)| if by_deadline { e.deadline } else { e.used_at })
            .map(|(s, _)| s)
    }

    pub fn fail(&mut self, slot: usize) {
        let e = self.entries[slot].unwrap();
        if e.mac.is_some() {
            self.bump_epoch();
        }
        let id = e.id;
        self.set_entry(slot, None);
        for s in self.holding.as_slice().iter().copied() {
            if let Some(p) = &mut self.pending[s]
                && p.entry == id
            {
                p.failed = true;
            }
        }
    }

    pub fn remove_link(&mut self, link: L) {
        let mut next = 0;
        while let Some(slot) = self.occupied.next(next) {
            next = slot + 1;
            if self.entries[slot].is_some_and(|e| e.link == link) {
                self.fail(slot);
            }
        }
    }

    /// Upper-layer confirmation: returns `(confirmed, rearmed_confirm_after)`.
    //= https://www.rfc-editor.org/rfc/rfc4861#section-7.3.1
    //# Positive confirmation can be gathered in two ways: hints from upper-layer
    //# protocols that indicate a connection is making "forward progress", or
    //# receipt of a Neighbor Advertisement message that is a response to a
    //# Neighbor Solicitation message.
    pub fn confirm(
        &mut self,
        link: L,
        address: A,
        carried_at: u64,
        now: u64,
        random: &mut dyn FnMut() -> Option<u32>,
    ) -> Result<(bool, Option<u64>), Error> {
        let Some(slot) = self.find(link, address) else {
            return Ok((false, None));
        };
        let mut e = self.entries[slot].unwrap();
        if matches!(e.state, NudState::Incomplete | NudState::Permanent) || e.mapped_at > carried_at {
            return Ok((false, None));
        }
        if e.state == NudState::Reachable && now < e.confirm_after {
            return Ok((true, None));
        }
        let (deadline, confirm_after) =
            confirmation_times(self.timers.base_reachable, self.timers.delay_first_probe, now, random)?;
        e.state = NudState::Reachable;
        e.deadline = deadline;
        e.confirm_after = confirm_after;
        e.sent = 0;
        self.update(slot, e);
        Ok((true, Some(confirm_after)))
    }

    pub fn resolve(
        &mut self,
        link: L,
        address: A,
        now: u64,
        tag: T,
        by_deadline: bool,
        can_create: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Resolution, Error> {
        let found = self.find(link, address);
        if let Some(slot) = found {
            let mut e = self.entries[slot].unwrap();
            if let Some(mac) = e.mac.filter(|_| e.state != NudState::Incomplete) {
                if e.state == NudState::Stale {
                    e.state = NudState::Delay;
                    e.deadline = now.saturating_add(self.timers.delay_first_probe);
                }
                e.used_at = now;
                self.update(slot, e);
                return Ok(Resolution::Ready(mac));
            }
        }
        if self.holding.iter().any(|s| self.pending[s].is_some_and(|p| p.tag == tag && !p.failed)) {
            return Ok(Resolution::Held);
        }
        let held = self.pending.iter().position(Option::is_none).ok_or(Error::Capacity)?;
        let entry = match found {
            Some(slot) => self.entries[slot].unwrap().id,
            None => {
                can_create()?;
                let slot = self.vacancy(by_deadline).ok_or(Error::Capacity)?;
                let id = self.id();
                self.occupy(
                    slot,
                    NudEntry {
                        id,
                        link,
                        address,
                        state: NudState::Incomplete,
                        mac: None,
                        mapped_at: now,
                        used_at: now,
                        deadline: now,
                        confirm_after: 0,
                        sent: 0,
                        router: false,
                    },
                );
                id
            }
        };
        self.pending[held] = Some(Pending { entry, failed: false, tag });
        self.holding.set(held, true);
        Ok(Resolution::Held)
    }

    fn ended_wake(&self, p: Pending<T>) -> Option<Wake<T>> {
        if p.failed {
            return Some(Wake::Unreachable(p.tag));
        }
        match self.occupied.iter().filter_map(|s| self.entries[s]).find(|e| e.id == p.entry) {
            None => Some(Wake::Unreachable(p.tag)),
            Some(e) if e.state != NudState::Incomplete => Some(Wake::Retry(p.tag)),
            Some(_) => None,
        }
    }

    pub fn next_wake(&mut self, filter: impl Fn(&T) -> bool) -> Option<Wake<T>> {
        let mut next = 0;
        while let Some(slot) = self.holding.next(next) {
            next = slot + 1;
            let Some(p) = self.pending[slot].filter(|p| filter(&p.tag)) else { continue };
            if let Some(wake) = self.ended_wake(p) {
                self.release_slot(slot);
                return Some(wake);
            }
        }
        None
    }

    pub fn ended(&self, mut visit: impl FnMut(&T)) {
        for slot in self.holding.iter() {
            let p = self.pending[slot].unwrap();
            if self.ended_wake(p).is_some() {
                visit(&p.tag);
            }
        }
    }

    pub fn pending_slots(&self) -> usize { self.pending.len() }

    pub fn pending_at(&self, slot: usize) -> Option<(T, Option<Option<[u8; 6]>>)> {
        let p = self.pending.get(slot).copied().flatten()?;
        if p.failed {
            return Some((p.tag, Some(None)));
        }
        let ended = match self.occupied.iter().filter_map(|s| self.entries[s]).find(|e| e.id == p.entry) {
            None => Some(None),
            Some(e) if e.state != NudState::Incomplete => Some(e.mac),
            Some(_) => None,
        };
        Some((p.tag, ended))
    }

    pub fn next_pending(&self, filter: impl Fn(T) -> bool) -> Option<(usize, T, Option<[u8; 6]>)> {
        self.holding.iter().find_map(|slot| {
            let (tag, ended) = self.pending_at(slot)?;
            Some((slot, tag, ended.filter(|_| filter(tag))?))
        })
    }

    pub fn release_slot(&mut self, slot: usize) {
        if self.pending[slot].take().is_some() {
            self.holding.set(slot, false);
        }
    }

    pub fn release_matching(&mut self, filter: impl Fn(&T) -> bool) -> usize {
        let (mut found, mut next) = (0, 0);
        while let Some(slot) = self.holding.next(next) {
            next = slot + 1;
            if self.pending[slot].is_some_and(|p| filter(&p.tag)) {
                self.release_slot(slot);
                found += 1;
            }
        }
        found
    }

    pub fn has_held(&self) -> bool {
        !self.holding.as_slice().is_empty()
    }

    pub fn has_held_where(&self, filter: impl Fn(&T) -> bool) -> bool {
        self.holding
            .iter()
            .any(|slot| self.pending[slot].is_some_and(|p| filter(&p.tag)))
    }

    /// Release held outputs matching `filter`; if an `Incomplete` neighbor entry
    /// loses its last held output, remove it so no further solicitations or
    /// `Unreachable` notifications fire and entry capacity is immediately freed.
    pub fn cancel_held_where(&mut self, filter: impl Fn(&T) -> bool) -> usize {
        if self.holding.as_slice().is_empty() {
            return 0;
        }
        let (mut found, mut next) = (0, 0);
        while let Some(slot) = self.holding.next(next) {
            next = slot + 1;
            let Some(p) = self.pending[slot].filter(|p| filter(&p.tag)) else {
                continue;
            };
            self.release_slot(slot);
            found += 1;
            let still_held = self
                .holding
                .iter()
                .any(|s| self.pending[s].is_some_and(|q| q.entry == p.entry));
            if !still_held {
                let entry_slot = self.occupied.iter().find(|&s| {
                    self.entries[s]
                        .is_some_and(|e| e.id == p.entry && e.state == NudState::Incomplete)
                });
                if let Some(entry_slot) = entry_slot {
                    self.set_entry(entry_slot, None);
                    self.bump_epoch();
                }
            }
        }
        found
    }

    pub fn next_solicit(&self, link: L, now: u64) -> Option<(usize, NudEntry<L, A>)> {
        for slot in self.occupied.iter() {
            let Some(e) = self.entries[slot].filter(|e| e.link == link) else { continue };
            let limit = match (e.state, e.mac) {
                (NudState::Incomplete, _) => self.timers.mcast_solicit,
                (NudState::Probe, Some(_)) => self.timers.ucast_solicit,
                _ => continue,
            };
            if e.sent < limit && e.deadline <= now {
                return Some((slot, e));
            }
        }
        None
    }

    pub fn complete_entry(
        &mut self,
        slot: usize,
        id: u64,
        sent: u8,
        outcome: ControlOutcome,
        now: u64,
    ) -> bool {
        if matches!(outcome, ControlOutcome::Blocked | ControlOutcome::Failed) {
            return false;
        }
        let Some(mut e) = self.entries[slot].filter(|e| e.id == id && e.sent == sent) else {
            return false;
        };
        if !matches!(e.state, NudState::Incomplete | NudState::Probe) {
            return false;
        }
        e.sent = sent + 1;
        e.deadline = now.saturating_add(self.timers.retrans);
        self.update(slot, e);
        true
    }

    pub fn service(
        &mut self,
        now: u64,
        has_source: impl Fn(L) -> bool,
        mut on_unreachable: impl FnMut(L, A),
    ) {
        let mut next = 0;
        while let Some(slot) = self.occupied.next(next) {
            next = slot + 1;
            let Some(mut e) = self.entries[slot] else { continue };
            if e.deadline > now {
                continue;
            }
            match e.state {
                NudState::Reachable => e.state = NudState::Stale,
                NudState::Incomplete | NudState::Delay | NudState::Probe if !has_source(e.link) => {
                    self.fail(slot);
                    on_unreachable(e.link, e.address);
                    continue;
                }
                NudState::Delay => {
                    e.state = NudState::Probe;
                    e.sent = 0;
                    e.deadline = now;
                }
                NudState::Incomplete if e.sent >= self.timers.mcast_solicit => {
                    self.fail(slot);
                    on_unreachable(e.link, e.address);
                    continue;
                }
                NudState::Probe if e.sent >= self.timers.ucast_solicit => {
                    self.fail(slot);
                    on_unreachable(e.link, e.address);
                    continue;
                }
                _ => continue,
            }
            self.update(slot, e);
        }
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.occupied
            .iter()
            .filter_map(|s| match self.entries[s]? {
                e if matches!(e.state, NudState::Stale | NudState::Permanent) => None,
                e => Some(e.deadline),
            })
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_at_matches_ended_wake_when_entry_missing() {
        let timers = NudTimers { base_reachable: 30_000, retrans: 1_000, delay_first_probe: 5_000, mcast_solicit: 3, ucast_solicit: 3 };
        let mut t = NudTable::<u8, u32, u32>::new(2, 2, timers).unwrap();
        assert_eq!(t.resolve(0, 1, 0, 42, false, || Ok(())), Ok(Resolution::Held));
        // Remove the entry directly without marking pending.failed: both pending_at and next_wake report Unreachable.
        let slot = t.find(0, 1).unwrap();
        t.set_entry(slot, None);
        assert_eq!(t.pending_at(0), Some((42, Some(None))));
        assert_eq!(t.next_pending(|_| true), Some((0, 42, None)));
        assert_eq!(t.next_wake(|_| true), Some(Wake::Unreachable(42)));
    }

    #[test]
    fn cancel_held_where_drops_orphan_incomplete_entry_and_preserves_shared_or_resolved() {
        let timers = NudTimers {
            base_reachable: 30_000,
            retrans: 1_000,
            delay_first_probe: 5_000,
            mcast_solicit: 3,
            ucast_solicit: 3,
        };
        // 1. Single held output on Incomplete entry -> cancelling drops both held slot and entry.
        let mut t = NudTable::<u8, u32, u32>::new(1, 1, timers).unwrap();
        assert!(!t.has_held());
        assert_eq!(t.resolve(0, 1, 0, 10, false, || Ok(())), Ok(Resolution::Held));
        assert!(t.has_held() && t.has_held_where(|&tag| tag == 10));
        let (slot, entry) = t.next_solicit(0, 0).unwrap();
        let epoch_before = t.epoch();
        let gen_before = t.generation();
        assert_eq!(t.cancel_held_where(|&tag| tag == 10), 1);
        assert!(!t.has_held());
        assert!(t.find(0, 1).is_none());
        assert!(t.next_solicit(0, 0).is_none());
        assert!(t.next_deadline().is_none());
        assert_ne!(t.epoch(), epoch_before);
        assert_eq!(t.generation(), gen_before);
        // Stale ControlOutcome completion for the removed entry is ignored.
        assert!(!t.complete_entry(slot, entry.id, entry.sent, ControlOutcome::Submitted, 100));
        let mut unreach = 0;
        t.service(10_000, |_| true, |_, _| unreach += 1);
        assert_eq!(unreach, 0);
        assert_eq!(t.next_wake(|_| true), None);
        // Capacity is immediately free for a new peer.
        assert_eq!(t.resolve(0, 2, 100, 20, false, || Ok(())), Ok(Resolution::Held));

        // 2. Two held outputs on the same Incomplete entry -> cancelling one keeps entry alive.
        let mut t = NudTable::<u8, u32, u32>::new(1, 2, timers).unwrap();
        assert_eq!(t.resolve(0, 1, 0, 11, false, || Ok(())), Ok(Resolution::Held));
        assert_eq!(t.resolve(0, 1, 0, 12, false, || Ok(())), Ok(Resolution::Held));
        assert_eq!(t.cancel_held_where(|&tag| tag == 11), 1);
        assert!(t.has_held() && t.find(0, 1).is_some() && t.next_solicit(0, 0).is_some());
        assert_eq!(t.cancel_held_where(|&tag| tag == 12), 1);
        assert!(!t.has_held() && t.find(0, 1).is_none() && t.next_solicit(0, 0).is_none());

        // 3. Resolved entry is preserved when its pending wake is cancelled.
        let mut t = NudTable::<u8, u32, u32>::new(1, 1, timers).unwrap();
        assert_eq!(t.resolve(0, 1, 0, 30, false, || Ok(())), Ok(Resolution::Held));
        let s = t.find(0, 1).unwrap();
        let mut e = t.get(s).unwrap();
        e.state = NudState::Reachable;
        e.mac = Some([2, 0, 0, 0, 0, 9]);
        t.update(s, e);
        assert_eq!(t.cancel_held_where(|&tag| tag == 30), 1);
        assert!(!t.has_held());
        assert_eq!(t.connected(0, 1), Some([2, 0, 0, 0, 0, 9]));
        assert_eq!(t.next_wake(|_| true), None);
    }
}
