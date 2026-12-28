// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::timestamping::*;
use ntcp::{
    TxTimestampClock as Clock, TxTimestampOutcome as Outcome, TxTimestampSource as Source,
    TxTimestampStage as Stage,
};
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

pub(super) const PHASES: usize = 128;
const RECORD: usize = 256;
const PACKET_HANDLE: usize = 2 * std::mem::size_of::<usize>() + std::mem::size_of::<Packet>();
pub(super) const RUNTIME_BYTES: usize = 32 * 1024 * 1024;

/// What all packets kept for the error queue hold, for the limit of buffer memory.
#[derive(Debug, Default)]
pub(super) struct KeptPackets {
    bytes: Arc<AtomicUsize>,
    /// What the endpoint has been told of them. It hears in `events` of a packet that has gone.
    charged: usize,
}
impl KeptPackets {
    fn none(&self) -> PacketPayload {
        PacketPayload(Some(Arc::new(Packet { bytes: Vec::new(), kept: self.bytes.clone() })))
    }
    pub(super) fn unsettled(&self) -> bool { self.bytes.load(Ordering::Relaxed) != self.charged }
    pub(super) fn settle(&mut self, endpoint: &mut Endpoint, taken: ntcp::Taken) {
        self.charged = self.bytes.load(Ordering::Relaxed);
        endpoint.settle_embedding(taken, self.charged);
    }
}
#[derive(Debug)]
struct Packet { bytes: Vec<u8>, kept: Arc<AtomicUsize> }
impl Drop for Packet {
    fn drop(&mut self) { self.kept.fetch_sub(self.bytes.capacity(), Ordering::Relaxed); }
}
impl PartialEq for Packet {
    fn eq(&self, other: &Self) -> bool { self.bytes == other.bytes }
}
impl Eq for Packet {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct PacketPayload(Option<Arc<Packet>>);
impl PacketPayload {
    fn charge(&self) -> usize {
        self.0.as_ref().map_or(0, |p| PACKET_HANDLE + p.bytes.capacity())
    }
}
impl std::ops::Deref for PacketPayload {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.0.as_deref().map_or(&[], |p| &p.bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Completion {
    ZeroCopy(u32, u32),
    SharedZeroCopy(u32, u32, bool),
    Timestamp { stamp: [u8; 48], error: [u8; 32], payload: PacketPayload },
}
impl Completion {
    pub(super) fn range(&self) -> Option<(u32, u32)> {
        match *self { Self::ZeroCopy(a, b) => Some((a, b)), _ => None }
    }
    pub(super) fn charge(&self) -> usize {
        match self { Self::Timestamp { payload, .. } => RECORD + payload.charge(), _ => 0 }
    }
}
pub(super) type Observation = (ntcp::TxTimestampEvent, ClockPair, Options, u32);

struct Pending {
    cookie: u64,
    target: u64,
    sequence: u32,
    phases: usize,
    software: bool,
    hardware: bool,
    payload: PacketPayload,
    observed: Option<Vec<Observation>>,
}
impl Pending {
    fn charge(&self) -> usize {
        self.phases * RECORD + self.payload.charge()
            + self.observed.as_ref().map_or(0, |v| v.capacity() * std::mem::size_of::<Observation>())
    }
}

#[derive(Default)]
pub(super) struct TimestampState {
    pub(super) options: Options,
    pub(super) base: u32,
    pending: Vec<Pending>,
    pending_charge: usize,
}
impl TimestampState {
    fn push(&mut self, p: Pending) {
        self.pending_charge += p.charge();
        self.pending.push(p);
    }
    fn update<T>(&mut self, i: usize, f: impl FnOnce(&mut Pending) -> T) -> T {
        let p = &mut self.pending[i];
        let before = p.charge();
        let out = f(p);
        self.pending_charge = self.pending_charge - before + p.charge();
        out
    }
    fn remove(&mut self, i: usize) {
        self.pending_charge -= self.pending.swap_remove(i).charge();
    }
    pub(super) fn reserved(&self) -> usize {
        self.pending.iter().map(|p| p.phases).sum()
    }
    fn charge(&self) -> usize {
        self.pending.capacity() * std::mem::size_of::<Pending>() + self.pending_charge
    }
}

impl Socket {
    fn rcvbuf(&self) -> usize {
        buffer_memory_from_size(SO_RCVBUF, self.receive_capacity)
    }
    fn timestamp_charge(&self) -> usize {
        self.timestamps.charge()
            + self.zc_leases.capacity() * std::mem::size_of::<crate::zerocopy::Pending>()
            + self.zc_leases.len() * std::mem::size_of::<crate::zerocopy::LeaseState>()
            + self.completions.capacity() * std::mem::size_of::<Completion>()
            + self.completion_charge
    }
    pub(super) fn settle_timestamp_charge(&mut self, total: &mut usize) {
        let charge = self.timestamp_charge();
        *total = *total - self.timestamp_charged + charge;
        self.timestamp_charged = charge;
    }
    pub(super) fn push_completion(&mut self, c: Completion) {
        self.completion_charge += c.charge();
        self.completions.push_back(c);
    }
    pub(super) fn pop_completion(&mut self) {
        if let Some(c) = self.completions.pop_front() {
            self.completion_charge -= c.charge();
        }
    }
}

pub(super) fn realtime() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

#[derive(Clone, Copy)]
pub(super) struct ClockPair {
    ticks: u64,
    realtime: u64,
}
impl ClockPair {
    pub(super) fn sample(owner: &mut Owner) -> Result<Self> {
        let before = owner.clock()?;
        let realtime = owner.realtime_ns();
        let after = owner.clock()?;
        Ok(Self { ticks: before + (after - before) / 2, realtime })
    }
    fn convert(self, value: u64, clock: Clock) -> Option<u64> {
        match clock {
            Clock::RealtimeNanoseconds => Some(value),
            Clock::CallerTicks(tb) if tb.units_per_second == 1_000_000 => {
                u64::try_from(i128::from(self.realtime) + (i128::from(value) - i128::from(self.ticks)) * 1000).ok()
            }
            Clock::DeviceTicks { units_per_second: Some(1_000_000_000), .. } => Some(value),
            _ => None,
        }
    }
}

fn check_swhw(flags: u32) -> Result<()> {
    if flags & (TX_SOFTWARE | TX_HARDWARE) == TX_SOFTWARE | TX_HARDWARE && flags & OPT_TX_SWHW == 0 {
        return Err(libc::EOPNOTSUPP);
    }
    Ok(())
}

impl Owner {
    pub(super) fn software_rx_enabled(&self) -> bool {
        self.rx_software != 0 || self.rx_software_children != 0
    }
    pub(super) fn backend_sources(&self, token: ntcp::TxTimestampToken) -> (bool, bool) {
        let range = token.stream_range();
        self.connection_socket(token.connection())
            .map(|id| &self.sockets[&id])
            .into_iter()
            .flat_map(|s| &s.timestamps.pending)
            .filter(|p| (range.start..range.end).contains(&p.target))
            .fold((false, false), |(sw, hw), p| (sw || p.software, hw || p.hardware))
    }
    pub(super) fn timestamp_charge(&self) -> usize {
        self.timestamp_total
    }
    pub(super) fn settle_timestamp_charge(&mut self, id: u64) {
        if let Some(s) = self.sockets.get_mut(&id) {
            s.settle_timestamp_charge(&mut self.timestamp_total);
        }
    }
    pub(super) fn remove_socket(&mut self, id: u64) -> Option<Socket> {
        self.leased.remove(&id);
        self.stamping.remove(&id);
        let s = self.sockets.remove(&id)?;
        self.rx_software -= usize::from(s.timestamps.options.flags & RX_SOFTWARE != 0);
        if let Some(local) = s.local {
            self.port_sockets.remove(&(local.port(), id));
        }
        self.hold(id, s.handle, false);
        self.timestamp_total -= s.timestamp_charged;
        Some(s)
    }
    /// The count of what kept packets hold, what the endpoint was told, and what the sockets hold, each packet once.
    #[cfg(test)]
    pub(super) fn recount_kept_packets(&self) -> (usize, usize, usize) {
        let mut seen = HashMap::new();
        for s in self.sockets.values() {
            let completed = s.completions.iter().filter_map(|c| match c { Completion::Timestamp { payload, .. } => Some(payload), _ => None });
            for p in s.timestamps.pending.iter().map(|p| &p.payload).chain(completed) {
                if let Some(p) = &p.0 { seen.insert(Arc::as_ptr(p) as usize, p.bytes.capacity()); }
            }
        }
        (self.kept_packets.bytes.load(Ordering::Relaxed), self.kept_packets.charged, seen.values().sum())
    }
    #[cfg(test)]
    pub(super) fn recount_timestamp_charge(&mut self, id: u64) {
        let s = self.sockets.get_mut(&id).unwrap();
        s.timestamps.pending_charge = s.timestamps.pending.iter().map(Pending::charge).sum();
        s.completion_charge = s.completions.iter().map(Completion::charge).sum();
        s.settle_timestamp_charge(&mut self.timestamp_total);
        self.touch(id);
    }
    pub(super) fn timestamp_options(&mut self, id: u64, name: i32, flags: u32) -> Result<()> {
        let s = self.sockets.get(&id).ok_or(EBADF)?;
        let cid = match s.handle { Handle::Connection(cid) => Some(cid), _ => None };
        let listener = match s.handle { Handle::Listener(l) => Some(l), _ => None };
        let active = cid.is_some_and(|c| !matches!(self.endpoint.state(c), Ok(State::Closed) | Err(_)));
        let next = s.timestamps.options.updated(name, flags, active)?;
        check_swhw(flags)?;
        let mut base = s.timestamps.base;
        if s.timestamps.options.resets_id(next) {
            let p = self.endpoint.send_progress(cid.ok_or(libc::EINVAL)?).map_err(engine)?;
            base = if flags & OPT_ID_TCP != 0 { p.next_write_sequence } else { p.unacknowledged_sequence };
        }
        if let Some(c) = cid {
            let before = self.endpoint.buffer_bytes();
            self.endpoint.set_tx_timestamp_capacity(c, PHASES).map_err(engine)?;
            if let Err(e) = self.endpoint.set_rx_timestamp_capacity(c, PHASES) {
                if self.endpoint.buffer_bytes() != before {
                    let _ = self.endpoint.set_tx_timestamp_capacity(c, 0);
                }
                return Err(engine(e));
            }
        }
        if let Some(l) = listener {
            self.endpoint.set_listener_rx_timestamp_capacity(l, PHASES).map_err(engine)?;
        }
        let s = self.sockets.get_mut(&id).unwrap();
        self.rx_software = self.rx_software + usize::from(next.flags & RX_SOFTWARE != 0)
            - usize::from(s.timestamps.options.flags & RX_SOFTWARE != 0);
        (s.timestamps.options, s.timestamps.base) = (next, base);
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn reserve_completion(&mut self, id: u64, nonempty: bool, flags: i32, override_flags: Option<u32>) -> Result<bool> {
        let s = self.sockets.get(&id).ok_or(EBADF)?;
        let bits = override_flags.map(|f| s.timestamps.options.per_send(f)).transpose()?.unwrap_or(s.timestamps.options.flags);
        self.reserve_send_completion(id, nonempty, s.zerocopy && flags & MSG_ZEROCOPY != 0, bits, false)
    }
    pub(super) fn reserve_send_completion(&mut self, id: u64, nonempty: bool, completion: bool, bits: u32, deferred: bool) -> Result<bool> {
        let s = self.sockets.get(&id).ok_or(EBADF)?;
        check_swhw(bits)?;
        let phases = (bits & TX_RECORD).count_ones() as usize;
        if !nonempty || (phases == 0 && !completion) {
            return Ok(false);
        }
        let new_zc = usize::from(completion && (deferred || !s.completions.back().and_then(Completion::range).is_some_and(|p| extends_completion(p, s.zc_next))));
        let additional = s.timestamps.reserved() + phases + new_zc + s.zc_reserved;
        let total = s.completions.len() + additional;
        let pending_bytes = if phases == 0 {
            0
        } else {
            (s.timestamps.pending.len() + 1) * 2 * std::mem::size_of::<Pending>()
                + PACKET_HANDLE
                + usize::from(deferred) * 4 * std::mem::size_of::<Observation>()
        };
        let extra = phases * RECORD + pending_bytes + total * 2 * std::mem::size_of::<Completion>();
        if (phases != 0 && (self.timestamp_cookie == u64::MAX || s.timestamps.pending.len() >= PHASES))
            || ((phases != 0 || s.timestamps.reserved() != 0) && total > PHASES)
            || (new_zc != 0 && total > self.request_limit())
            || (phases != 0 && s.timestamp_charge() + extra > s.rcvbuf())
            || self.timestamp_charge() + extra > RUNTIME_BYTES
        {
            return Err(ENOBUFS);
        }
        let s = self.sockets.get_mut(&id).unwrap();
        let res = if phases != 0 { s.timestamps.pending.try_reserve_exact(1) } else { Ok(()) }
            .and_then(|()| s.completions.try_reserve_exact(additional));
        s.settle_timestamp_charge(&mut self.timestamp_total);
        res.map_err(|_| ENOBUFS)?;
        Ok(completion)
    }
    #[cfg(test)]
    pub(super) fn timestamp_write(&mut self, id: u64, cid: ConnectionId, bytes: &[u8], flags: i32, override_flags: Option<u32>) -> Result<usize> {
        let opts = self.sockets[&id].timestamps.options;
        let bits = override_flags.map(|f| opts.per_send(f)).transpose()?.unwrap_or(opts.flags);
        self.timestamp_write_bits(id, cid, bytes, flags, bits)
    }
    pub(super) fn timestamp_write_bits(&mut self, id: u64, cid: ConnectionId, bytes: &[u8], flags: i32, bits: u32) -> Result<usize> {
        self.timestamp_write_from(id, cid, bytes.len(), flags, bits, |room| Ok(&bytes[..room]))
    }
    pub(super) fn timestamp_write_from<B: AsRef<[u8]>>(
        &mut self,
        id: u64,
        cid: ConnectionId,
        capacity: usize,
        flags: i32,
        bits: u32,
        produce: impl FnOnce(usize) -> Result<B>,
    ) -> Result<usize> {
        check_swhw(bits)?;
        let req = ntcp::TxTimestampRequest {
            cookie: self.timestamp_cookie,
            scheduled: bits & TX_SCHED != 0,
            software_transmit: bits & TX_SOFTWARE != 0,
            hardware_transmit: bits & TX_HARDWARE != 0,
            acknowledged: bits & TX_ACK != 0,
        };
        let phases = (bits & TX_RECORD).count_ones() as usize;
        let payload = (phases != 0).then(|| self.kept_packets.none());
        if phases != 0 {
            self.endpoint.set_tx_timestamp_capacity(cid, PHASES).map_err(engine)?;
        }
        let progress = self.endpoint.send_progress(cid).map_err(engine)?;
        let goal = send::batch_goal(&self.endpoint.transport_info(cid).map_err(engine)?);
        let (batch_room, batch_start) = self.send_batch_admission(id, cid)?;
        let room = if capacity == 0 {
            0
        } else {
            let room = self.endpoint.check_write_admission(cid, None, req).map_err(engine)?.min(batch_room);
            if room == 0 { return Err(EAGAIN); }
            self.endpoint.prepare_write_admission(cid, capacity.min(room), None, req).map_err(engine)?
        };
        let produced = produce(capacity.min(room))?;
        let bytes = produced.as_ref();
        assert!(bytes.len() <= capacity.min(room));
        let (more, eor) = (flags & MSG_MORE != 0, flags & MSG_EOR != 0);
        let n = if phases != 0 {
            self.endpoint.write_with_timestamp(cid, bytes, more, eor, None, req).map_err(engine)?
        } else {
            self.endpoint.write_with_options_and_notsent_lowat(cid, bytes, more, eor, None).map_err(engine)?
        };
        assert!(n <= bytes.len());
        if n == 0 && !bytes.is_empty() {
            return Err(EAGAIN);
        }
        if n != 0 {
            self.update_send_batch(id, cid, progress.queued_end, n, goal, batch_start, flags);
            if phases != 0 {
                let s = self.sockets.get_mut(&id).unwrap();
                s.timestamps.push(Pending {
                    cookie: self.timestamp_cookie,
                    target: progress.queued_end + n as u64 - 1,
                    sequence: progress.next_write_sequence.wrapping_add(n as u32 - 1),
                    phases,
                    software: req.software_transmit,
                    hardware: req.hardware_transmit,
                    payload: payload.unwrap(),
                    observed: None,
                });
                s.settle_timestamp_charge(&mut self.timestamp_total);
                self.stamping.insert(id);
                self.timestamp_cookie += 1;
            }
        }
        Ok(n)
    }
    pub(super) fn timestamp_packet(&mut self, token: Option<ntcp::TxTimestampToken>, bytes: &[u8]) {
        let Some(token) = token else { return };
        let range = token.stream_range();
        let (mut retained, mut global): (Option<PacketPayload>, usize) = (None, self.timestamp_charge());
        if let Some(s) = self.connection_socket(token.connection()).and_then(|id| self.sockets.get_mut(&id)) {
            let mut charge = s.timestamp_charge();
            for i in 0..s.timestamps.pending.len() {
                let p = &s.timestamps.pending[i];
                if !p.payload.is_empty() || !(range.start..range.end).contains(&p.target) { continue; }
                if charge + bytes.len() <= s.rcvbuf() && global + bytes.len() <= RUNTIME_BYTES {
                    let stored = s.timestamps.update(i, |p| {
                        if let Some(pkt) = &retained {
                            p.payload = pkt.clone();
                        } else {
                            // Without room this timestamp is lost, as with a full SO_RCVBUF.
                            let Some(taken) = self.endpoint.take(bytes.len()) else { return false };
                            let packet = Arc::get_mut(p.payload.0.as_mut().unwrap()).unwrap();
                            let reserved = packet.bytes.try_reserve_exact(bytes.len()).is_ok();
                            packet.kept.fetch_add(packet.bytes.capacity(), Ordering::Relaxed);
                            self.kept_packets.settle(&mut self.endpoint, taken);
                            if !reserved { return false; }
                            packet.bytes.extend_from_slice(bytes);
                            retained = Some(p.payload.clone());
                        }
                        true
                    });
                    if stored {
                        charge += bytes.len();
                        global += bytes.len();
                    }
                }
            }
            s.settle_timestamp_charge(&mut self.timestamp_total);
        }
    }
    pub(super) fn drain_timestamps_if_active(&mut self) -> Result<()> {
        if !self.stamping.is_empty() {
            let pair = ClockPair::sample(self)?;
            self.drain_timestamps(pair);
        }
        Ok(())
    }
    pub(super) fn drain_timestamps(&mut self, pair: ClockPair) {
        if self.stamping.is_empty() { return; }
        let mut global = self.timestamp_charge();
        let Self { endpoint, sockets, stamping, changed, timestamp_total, .. } = self;
        stamping.retain(|&id| {
            let Some(s) = sockets.get_mut(&id) else { return false };
            let (mut drained, mut exhausted) = (false, true);
            if let Handle::Connection(cid) = s.handle {
                exhausted = false;
                for _ in 0..PHASES {
                    let Ok(Some(ev)) = endpoint.next_tx_timestamp(cid) else { exhausted = true; break; };
                    Self::timestamp_event(s, ev, pair, None, &mut global);
                    drained = true;
                }
            }
            if drained {
                s.settle_timestamp_charge(timestamp_total);
                if !s.in_changed {
                    s.in_changed = true;
                    changed.push(id);
                }
            }
            !(exhausted && s.timestamps.pending.is_empty())
        });
    }
    fn timestamp_event(s: &mut Socket, event: ntcp::TxTimestampEvent, pair: ClockPair, options: Option<(Options, u32)>, global: &mut usize) {
        let Some(index) = Self::pending_index(s, event.cookie) else { return };
        let current = (s.timestamps.options, s.timestamps.base);
        let deferred = s.timestamps.update(index, |p| {
            if event.stage == Stage::Transmit {
                match event.source { Source::Software => p.software = false, Source::Hardware => p.hardware = false }
            }
            let Some(obs) = &mut p.observed else { return false };
            debug_assert!(obs.len() < 4);
            obs.push((event, pair, current.0, current.1));
            true
        });
        if deferred { return; }
        let (options, base) = options.unwrap_or((s.timestamps.options, s.timestamps.base));
        let tsonly = options.flags & OPT_TSONLY != 0;
        let pending = &s.timestamps.pending[index];
        let payload_charge = if tsonly { 0 } else { pending.payload.charge() };
        let value = match event.outcome {
            Outcome::Recorded { value, clock } => pair.convert(value, clock),
            Outcome::Cancelled => None,
        };
        if let Some(value) = value.filter(|_| tsonly || !pending.payload.is_empty())
            && s.timestamp_charge() + payload_charge <= s.rcvbuf()
            && *global + payload_charge <= RUNTIME_BYTES
        {
            let (sw, hw) = match event.source { Source::Software => (Some(value), None), Source::Hardware => (None, Some(value)) };
            let stage = match event.stage { Stage::Scheduled => 1, Stage::Transmit => 0, Stage::Acknowledged => 2 };
            s.push_completion(Completion::Timestamp {
                stamp: timestamps(sw, hw),
                error: extended_error(stage, options.completion_id(pending.sequence, base)),
                payload: if tsonly { PacketPayload::default() } else { pending.payload.clone() },
            });
            *global += payload_charge;
            s.readiness_generations[2] = s.readiness_generations[2].wrapping_add(1);
        } else {
            *global = global.saturating_sub(RECORD);
        }
        if s.timestamps.update(index, |p| { p.phases -= 1; p.phases == 0 }) {
            *global = global.saturating_sub(s.timestamps.pending[index].payload.charge());
            s.timestamps.remove(index);
        }
    }
    fn pending_index(s: &Socket, cookie: u64) -> Option<usize> {
        s.timestamps.pending.iter().position(|p| p.cookie == cookie)
    }
    pub(super) fn defer_timestamp(&mut self, id: u64, cookie: u64, observed: Vec<Observation>) {
        if let Some(s) = self.sockets.get_mut(&id)
            && let Some(i) = Self::pending_index(s, cookie)
        {
            s.timestamps.update(i, |p| p.observed = Some(observed));
            s.settle_timestamp_charge(&mut self.timestamp_total);
        }
    }
    pub(super) fn discard_timestamp(&mut self, id: u64, cid: ConnectionId, cookie: u64) {
        let _ = self.endpoint.discard_tx_timestamp_request(cid, cookie);
        if let Some(s) = self.sockets.get_mut(&id) {
            let st = &mut s.timestamps;
            st.pending.retain(|p| { let keep = p.cookie != cookie; if !keep { st.pending_charge -= p.charge(); } keep });
            s.settle_timestamp_charge(&mut self.timestamp_total);
        }
    }
    pub(super) fn finish_timestamp(&mut self, id: u64, cookie: u64) {
        let mut global = self.timestamp_charge();
        let Some(s) = self.sockets.get_mut(&id) else { return };
        let Some(i) = Self::pending_index(s, cookie) else { return };
        for (ev, pair, opts, base) in s.timestamps.update(i, |p| p.observed.take()).unwrap_or_default() {
            Self::timestamp_event(s, ev, pair, Some((opts, base)), &mut global);
        }
        s.settle_timestamp_charge(&mut self.timestamp_total);
        self.touch(id);
    }
    pub(super) fn software_transmitted(&mut self, token: Option<ntcp::TxTimestampToken>, value: u64) {
        if let Some(t) = token {
            let _ = self.endpoint.report_tx_timestamp(t, Source::Software, value, Clock::RealtimeNanoseconds);
        }
        let _ = self.drain_timestamps_if_active();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clock_pairs_convert_caller_and_known_device_ticks() {
        let old = ClockPair { ticks: 100, realtime: 1_000_000 };
        let jumped = ClockPair { ticks: 200, realtime: 9_000_000 };
        let clock = Clock::CallerTicks(ntcp::CallerTimebase::default());
        assert_eq!((old.convert(90, clock), jumped.convert(190, clock)), (Some(990_000), Some(8_990_000)));
        assert_eq!(old.convert(77, Clock::DeviceTicks { identity: 1, units_per_second: None }), None);
        assert_eq!(old.convert(77, Clock::DeviceTicks { identity: 1, units_per_second: Some(1000) }), None);
        assert_eq!(old.convert(77, Clock::DeviceTicks { identity: 1, units_per_second: Some(1_000_000_000) }), Some(77));
    }

    #[test]
    fn so_timestamping_rx_enomem_rolls_back_tx_capacity() {
        let (mut owner, _peer, client, _, _) = crate::runtime::tests::pair();
        let Handle::Connection(cid) = owner.sockets[&client].handle else { panic!() };
        let initial_bytes = owner.endpoint.buffer_bytes();
        // Probe how many bytes tx_timestamp_capacity(PHASES) needs, then cap max_buffer_bytes
        // so tx succeeds while rx fails with ENOMEM.
        owner.endpoint.set_tx_timestamp_capacity(cid, PHASES).unwrap();
        let tx_only_bytes = owner.endpoint.buffer_bytes();
        assert!(tx_only_bytes > initial_bytes);
        owner.endpoint.set_tx_timestamp_capacity(cid, 0).unwrap();
        assert_eq!(owner.endpoint.buffer_bytes(), initial_bytes);

        let local = Ipv4Addr::new(10, 73, 0, 2);
        let mut cfg = EndpointConfig {
            max_buffer_bytes: tx_only_bytes + owner.endpoint.reserve_bytes(),
            ..EndpointConfig::default()
        };
        cfg.connection.send_capacity = 65536;
        cfg.connection.receive_capacity = 65536;
        let mut tight = Owner::with_config(local, (local, 24), [1; 32], None, cfg).unwrap();
        let s = tight.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
        assert_eq!(tight.execute(s, Op::Connect("10.73.0.3:80".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let before = tight.endpoint.buffer_bytes();
        let err = tight.execute(s, Op::Set(SOL_SOCKET, 37, (SOFTWARE | RX_SOFTWARE | TX_SOFTWARE) as i32)).unwrap_err();
        assert_eq!(err, ENOMEM);
        assert_eq!(tight.endpoint.buffer_bytes(), before);
        assert_eq!(tight.sockets[&s].timestamps.options.flags, 0);
    }
}
