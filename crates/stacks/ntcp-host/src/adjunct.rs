//! Connectionless sizing and ICMP Echo adjunct prober (RFC 4821 §10.3).

use alloc::vec::Vec;
use ntcp::{AdministrativeClip, AdministrativeDeferral, AdministrativeSearch, Instant, IpMetadata, NetworkError};
use ntcp_icmp::EchoKind;
use ntcp_path::{DeliveryConfirmation, Dscp, EstimateChange, LinkId, PathId, PathSnapshot, PathStatus};

use crate::{BackendOutcome, Error, Host, IngressPacket, UdpEgress, emitter::{DatagramError, Plan}};

const NONCE: usize = 16;
pub const MIN_RESTART_SECONDS: u64 = 300;
pub const DEFAULT_RESTART_SECONDS: u64 = 600;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdjunctLimits {
    pub paths: usize,
    pub reply_timeout_ms: u32,
    pub restart_seconds: u64,
}
impl Default for AdjunctLimits {
    fn default() -> Self { Self { paths: 0, reply_timeout_ms: 3_000, restart_seconds: DEFAULT_RESTART_SECONDS } }
}
impl AdjunctLimits {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.paths != 0 && (self.reply_timeout_ms == 0 || self.restart_seconds < MIN_RESTART_SECONDS) {
            Err(Error::Capacity)
        } else { Ok(()) }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdjunctCounters {
    pub probes: u64,
    pub confirmed: u64,
    pub lost: u64,
    pub too_big: u64,
    pub unmatched_replies: u64,
    pub converged: u64,
    pub demand_dropped: u64,
    pub not_sent: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeOutcome {
    Confirmed { size: u32, published: Option<DeliveryConfirmation> },
    TooBig { size: u32, mtu: Option<u32>, published: Option<EstimateChange> },
    Failed { size: u32, error: NetworkError },
    Unmatched,
}

#[derive(Clone, Copy, Debug)]
enum Search {
    Pending,
    Active { low: u32, high: u32 },
    Converged(Instant),
}

#[derive(Clone, Copy, Debug)]
struct Probe {
    size: u32,
    header: u32,
    identifier: u16,
    sequence: u16,
    nonce: [u8; NONCE],
    sent_at: Instant,
    definite: bool,
    negative_revision: u64,
    eligible: bool,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    path: PathId,
    zone: Option<LinkId>,
    ip: IpMetadata,
    dscp: u8,
    flow_label: u32,
    confirmed: u32,
    confirmed_neg_rev: u64,
    demand: u32,
    demand_at: Instant,
    used_at: Instant,
    search: Search,
    probe: Option<Probe>,
    not_before: Instant,
    negative: Option<u32>,
    admin: Option<u32>,
    admin_target: Option<u32>,
    admin_search: Option<AdministrativeSearch>,
    disabled: bool,
}

impl Entry {
    fn ceiling(&self, first_hop: u32) -> u32 { first_hop.min(self.admin.unwrap_or(self.demand)) }

    fn observe(&mut self, snap: PathSnapshot) {
        self.disabled = snap.discovery_disabled();
        if self.disabled && let Some(p) = &mut self.probe { p.eligible = false; }
        if snap.negative_revision() != self.confirmed_neg_rev {
            let budget = snap.ip_packet_budget().unwrap_or(0);
            if budget < self.confirmed {
                self.confirmed = 0;
                if let Search::Active { high, .. } = self.search {
                    self.search = Search::Active { low: 0, high: high.min(budget) };
                }
            }
            self.confirmed_neg_rev = snap.negative_revision();
        }
        let val = snap.administrative_estimate();
        if val == self.admin { return; }
        (self.admin, self.admin_target) = (val, val);
        self.admin_search = val.map(|target| AdministrativeSearch::Pending { target, deferred: None });
        if let Search::Active { low, .. } = self.search {
            self.search = Search::Active { low, high: self.ceiling(snap.first_hop_mtu()).min(self.negative.unwrap_or(u32::MAX)) };
        }
    }

    fn defer(&mut self, reason: AdministrativeDeferral) {
        if self.admin_target.is_some()
            && let Some(AdministrativeSearch::Pending { deferred, .. }) = &mut self.admin_search
        {
            *deferred = Some(reason);
        }
    }

    fn attempted(&mut self, size: u32, low: u32, high: u32) {
        let Some(target) = self.admin_target.take() else { return };
        let clipped = if size >= target { None }
            else if target <= low || high >= target { Some(AdministrativeClip::SearchLow) }
            else { Some(AdministrativeClip::SearchHigh) };
        self.admin_search = Some(AdministrativeSearch::Attempted { target, size, clipped });
    }
}

pub(crate) struct Adjunct {
    limits: AdjunctLimits,
    entries: Vec<Option<Entry>>,
    timeout: u64,
    restart: u64,
    counters: AdjunctCounters,
}

impl Adjunct {
    pub fn new(limits: AdjunctLimits, units_per_second: u64) -> Result<Self, Error> {
        limits.validate()?;
        let timeout = u64::from(limits.reply_timeout_ms).checked_mul(units_per_second / 1000).ok_or(Error::Capacity)?;
        let restart = limits.restart_seconds.checked_mul(units_per_second).ok_or(Error::Capacity)?;
        Ok(Self { limits, entries: crate::table(limits.paths, None)?, timeout, restart, counters: AdjunctCounters::default() })
    }
    pub fn enabled(&self) -> bool { self.limits.paths != 0 }
    pub fn confirmed(&self, path: PathId, flow_label: u32, negative_revision: u64) -> u32 {
        self.entries
            .iter()
            .flatten()
            .find(|e| e.path == path && e.flow_label == flow_label && e.confirmed_neg_rev == negative_revision)
            .map_or(0, |e| e.confirmed)
    }
    pub fn administrative_searches(
        &self,
        path: PathId,
    ) -> impl Iterator<Item = (u32, Option<AdministrativeSearch>)> + '_ {
        self.entries
            .iter()
            .flatten()
            .filter(move |e| e.path == path)
            .map(|e| (e.flow_label, e.admin_search))
    }
    fn deadline(&self, p: &Probe) -> Instant { p.sent_at.saturating_add(self.timeout) }
    fn deferral(&self, e: &Entry, snap: PathSnapshot, now: Instant) -> Option<AdministrativeDeferral> {
        if e.disabled { return Some(AdministrativeDeferral::DiscoveryDisabled); }
        if e.probe.is_some() { return Some(AdministrativeDeferral::Cooldown); }
        if now < snap.retry_not_before() { return Some(AdministrativeDeferral::Hold); }
        match e.search {
            Search::Converged(at) if e.demand_at <= at => Some(AdministrativeDeferral::DataOrWindow),
            Search::Converged(at) if now < at.saturating_add(self.restart) => Some(AdministrativeDeferral::Cooldown),
            _ => (now < e.not_before).then_some(AdministrativeDeferral::Cooldown),
        }
    }
    fn ready_at(&self, e: &Entry) -> Option<Instant> {
        if let Some(p) = &e.probe { return Some(self.deadline(p)); }
        if e.disabled { return None; }
        match e.search {
            Search::Pending | Search::Active { .. } => Some(e.not_before),
            Search::Converged(at) => (e.demand_at > at).then(|| at.saturating_add(self.restart).max(e.not_before)),
        }
    }
}

impl Host {
    pub fn adjunct_counters(&self) -> AdjunctCounters { self.adjunct.counters }

    pub(crate) fn connectionless_size(&self, snap: PathSnapshot) -> Result<u32, Error> {
        self.connectionless_size_for(snap, Some(0))
    }

    /// Effective connectionless fragmentation size for a sender carrying `flow_label`.
    ///
    /// On IPv6, RFC 8201 §5.2 / RFC 6437 ECMP hashes on Flow Label, so positive
    /// adjunct PLPMTUD confirmations are isolated per `(PathId, flow_label)` and
    /// never shared across different Flow Labels (including unlabeled `0` vs
    /// labeled non-zero UDP flows). Negative PTB decreases remain shared through
    /// `snap.ip_packet_budget()` and invalidate prior confirmations above the
    /// reduced budget via `snap.negative_revision()`.
    pub(crate) fn connectionless_size_for(&self, snap: PathSnapshot, flow_label: Option<u32>) -> Result<u32, Error> {
        let confirmed = flow_label.map_or(0, |fl| {
            let fl = if snap.key().destination().address().is_ipv4() { 0 } else { fl };
            self.adjunct.confirmed(snap.path(), fl, snap.negative_revision())
        });
        Ok(snap.ip_packet_budget()?.min(self.connectionless_initial(snap).max(confirmed)))
    }

    pub(crate) fn connectionless_unconfirmed_size(&self, snap: PathSnapshot) -> Result<u32, Error> {
        Ok(snap.ip_packet_budget()?.min(self.connectionless_initial(snap)))
    }

    fn connectionless_initial(&self, snap: PathSnapshot) -> u32 {
        if snap.key().destination().address().is_ipv4() { self.datagram_limits.connectionless.ipv4 }
        else { self.datagram_limits.connectionless.ipv6 }
    }

    pub(crate) fn adjunct_demand(&mut self, now: Instant, snap: PathSnapshot, ip: IpMetadata, dscp: u8, flow_label: u32, ip_len: u32) {
        if !self.adjunct.enabled() { return; }
        let path = snap.path();
        let zone = snap.key().destination().zone().or(snap.key().source_address().zone());
        let flow_label = if ip.source.is_ipv4() { 0 } else { flow_label };
        let adj = &mut self.adjunct;
        let index = match adj.entries.iter().position(|e| e.is_some_and(|e| e.path == path && e.flow_label == flow_label)) {
            Some(i) => i,
            None => {
                let Some(slot) = adj.entries.iter().position(Option::is_none).or_else(|| {
                    adj.entries.iter().enumerate()
                        .filter(|(_, e)| e.is_some_and(|e| e.probe.is_none()))
                        .min_by_key(|(_, e)| e.map_or(0, |e| e.used_at))
                        .map(|(i, _)| i)
                }) else { adj.counters.demand_dropped += 1; return; };
                adj.entries[slot] = Some(Entry {
                    path, zone, ip, dscp, flow_label, confirmed: 0, confirmed_neg_rev: snap.negative_revision(),
                    demand: 0, demand_at: now, used_at: now,
                    search: Search::Pending, probe: None, not_before: now, negative: None,
                    admin: None, admin_target: None, admin_search: None, disabled: false,
                });
                slot
            }
        };
        let e = adj.entries[index].as_mut().unwrap();
        e.observe(snap);
        e.demand = e.demand.max(ip_len);
        e.demand_at = e.demand_at.max(now);
        e.used_at = e.used_at.max(now);
    }

    pub fn adjunct_due(&self, now: Instant) -> bool {
        self.adjunct.entries.iter().flatten().any(|e| {
            self.adjunct.ready_at(e).is_some_and(|at| at <= now)
                && self.paths.path_snapshot(e.path).map_or(true, |s| e.probe.is_some() || s.retry_not_before() <= now)
        })
    }

    pub fn next_adjunct_deadline(&self) -> Option<Instant> {
        self.adjunct.entries.iter().flatten().filter_map(|e| {
            let at = self.adjunct.ready_at(e)?;
            Some(match (&e.probe, self.paths.path_snapshot(e.path)) {
                (None, Ok(s)) => at.max(s.retry_not_before()),
                _ => at,
            })
        }).min()
    }

    pub(crate) fn adjunct_observe(&mut self) {
        for i in 0..self.adjunct.entries.len() {
            if let Some(mut e) = self.adjunct.entries[i]
                && let Ok(s) = self.paths.path_snapshot(e.path)
                && s.status() == PathStatus::Valid
            {
                e.observe(s);
                self.adjunct.entries[i] = Some(e);
            }
        }
    }

    pub(crate) fn service_adjunct(&mut self, now: Instant) {
        for i in 0..self.adjunct.entries.len() {
            let Some(mut e) = self.adjunct.entries[i] else { continue };
            let Some(snap) = self.paths.path_snapshot(e.path).ok().filter(|s| s.status() == PathStatus::Valid) else {
                self.adjunct.entries[i] = None;
                continue;
            };
            e.observe(snap);
            if let Some(p) = e.probe && now >= self.adjunct.deadline(&p) {
                if p.eligible { self.adjunct.counters.lost += 1; lower(&mut e, p.size); }
                (e.probe, e.not_before) = (None, now);
            }
            if let Some(r) = self.adjunct.deferral(&e, snap, now) { e.defer(r); }
            self.adjunct.entries[i] = Some(e);
        }
    }

    pub(crate) fn adjunct_probe(
        &mut self,
        now: Instant,
        packet: &mut [u8],
        mut submit: impl FnMut(UdpEgress, &[u8]) -> BackendOutcome,
    ) -> Result<Option<BackendOutcome>, Error> {
        if !self.adjunct.enabled() { return Ok(None); }
        self.service_adjunct(now);
        for _ in 0..self.adjunct.entries.len() {
            let Some(i) = self.adjunct.entries.iter().enumerate()
                .filter_map(|(i, e)| { let e = e.as_ref()?; let at = self.adjunct.ready_at(e)?; (e.probe.is_none() && at <= now).then_some((i, at)) })
                .min_by_key(|(_, at)| *at).map(|(i, _)| i)
            else { return Ok(None) };
            if let Some(out) = self.probe_entry(now, i, packet, &mut submit)? { return Ok(Some(out)); }
        }
        Ok(None)
    }

    fn probe_entry(
        &mut self,
        now: Instant,
        index: usize,
        packet: &mut [u8],
        submit: &mut impl FnMut(UdpEgress, &[u8]) -> BackendOutcome,
    ) -> Result<Option<BackendOutcome>, Error> {
        let mut e = self.adjunct.entries[index].unwrap();
        let Some(snap) = self.probe_path(&e).ok().filter(|s| s.path() == e.path) else {
            self.adjunct.entries[index] = None;
            return Ok(None);
        };
        e.observe(snap);
        if now < snap.retry_not_before() {
            e.not_before = snap.retry_not_before();
            e.defer(AdministrativeDeferral::Hold);
            self.adjunct.entries[index] = Some(e);
            return Ok(None);
        }
        let ipv4 = e.ip.source.is_ipv4();
        let effective = self.connectionless_size_for(snap, Some(e.flow_label))?;
        let ceiling = e.ceiling(snap.first_hop_mtu());
        let (low, high) = match e.search {
            Search::Pending => { e.negative = None; (effective, ceiling) }
            Search::Converged(at) if e.demand_at > at && now >= at.saturating_add(self.adjunct.restart) => { e.negative = None; (effective, ceiling) }
            Search::Converged(at) => {
                e.defer(if e.demand_at > at { AdministrativeDeferral::Cooldown } else { AdministrativeDeferral::DataOrWindow });
                e.not_before = now;
                self.adjunct.entries[index] = Some(e);
                return Ok(None);
            }
            Search::Active { low, high } => (low.max(effective), high.min(snap.first_hop_mtu()).min(e.admin.unwrap_or(u32::MAX))),
        };
        if high < low.saturating_add(8) {
            (e.search, e.not_before) = (Search::Converged(now), now);
            e.attempted(low, low, high);
            self.adjunct.counters.converged += 1;
            self.adjunct.entries[index] = Some(e);
            return Ok(None);
        }
        let size = e.admin_target.map_or_else(|| low + (high - low).div_ceil(2), |t| t.min(high));
        e.search = Search::Active { low, high };
        let header = self.header_plan(snap.key())?.len;
        let Some(data_len) = (size as usize).checked_sub(header + 8).filter(|&d| d >= NONCE) else {
            self.adjunct.counters.not_sent += 1;
            e.not_before = now.saturating_add(self.adjunct.timeout);
            self.adjunct.entries[index] = Some(e);
            return Err(Error::Unsupported);
        };
        let link_layer = match self.host_output_neighbor(snap.key(), now, crate::discovery::HeldOutput::Probe(e.path)) {
            Ok(None) => None,
            Ok(Some(crate::NeighborHop::Resolved(mac))) => Some(mac),
            Ok(Some(crate::NeighborHop::Held)) => { e.not_before = Instant::MAX; self.adjunct.entries[index] = Some(e); return Ok(None); }
            Err(err) => { self.adjunct.counters.not_sent += 1; e.not_before = now.saturating_add(self.adjunct.timeout); self.adjunct.entries[index] = Some(e); return Err(err); }
        };
        let mut raw = [0u8; NONCE + 4];
        if !self.entropy.as_mut().is_some_and(|f| f(&mut raw).is_ok()) {
            self.adjunct.counters.not_sent += 1;
            e.not_before = now.saturating_add(self.adjunct.timeout);
            self.adjunct.entries[index] = Some(e);
            return Ok(Some(BackendOutcome::NotSubmitted));
        }
        let (identifier, sequence) = (u16::from_be_bytes([raw[0], raw[1]]), u16::from_be_bytes([raw[2], raw[3]]));
        let nonce: [u8; NONCE] = raw[4..].try_into().unwrap();
        let len = size as usize;
        let Some(packet) = packet.get_mut(..len) else { self.adjunct.entries[index] = Some(e); return Err(Error::Capacity); };
        for (i, b) in packet[header + 8..].iter_mut().enumerate() { *b = nonce[i % NONCE]; }
        let msg = ntcp_icmp::encode_echo(e.ip, EchoKind::Request, identifier, sequence, &mut packet[header..], data_len)?;
        let (hop_limit, protocol) = (self.icmp_output.hop_limit(), if ipv4 { 1 } else { 58 });
        let encoded = if ipv4 {
            ntcp_ip::encode_datagram(packet, ntcp_ip::Header { ip: e.ip, hop_limit, dscp: e.dscp, ecn: 0, ipv4_options: Default::default() }, protocol, msg, 0)?
        } else {
            ntcp_ip6::encode_routed(packet, ntcp_ip6::Header { ip: e.ip, hop_limit, dscp: e.dscp, ecn: 0, flow_label: e.flow_label }, self.header_plan(snap.key())?.segments, protocol, msg)?
        };
        if encoded != len { return Err(Error::Obsolete); }
        let plan = Plan { ip: e.ip, protocol, dscp: e.dscp, hop_limit, flow_label: e.flow_label, data_len: msg, fragment_size: None, snapshot: snap, client: None, options: None };
        let mut resolved = |eg: UdpEgress, b: &[u8]| submit(UdpEgress { link_layer, ..eg }, b);
        let outcome = match self.transmit(now, plan, packet, |_, _| None, None, None, &mut resolved) {
            Ok(rep) => {
                self.adjunct.counters.probes += 1;
                e.probe = Some(Probe { size, header: header as u32, identifier, sequence, nonce, sent_at: now, definite: rep.submitted == 1, negative_revision: snap.negative_revision(), eligible: true });
                e.attempted(size, low, high);
                rep.terminal.unwrap_or(BackendOutcome::Submitted)
            }
            Err(DatagramError::NotSubmitted(out)) => {
                if out != BackendOutcome::WouldBlock { self.adjunct.counters.not_sent += 1; e.not_before = now.saturating_add(self.adjunct.timeout); }
                out
            }
            Err(err) => {
                self.adjunct.counters.not_sent += 1;
                e.not_before = now.saturating_add(self.adjunct.timeout);
                self.adjunct.entries[index] = Some(e);
                return Err(match err { DatagramError::Host(h) => h, _ => Error::Capacity });
            }
        };
        e.used_at = now;
        self.adjunct.entries[index] = Some(e);
        Ok(Some(outcome))
    }

    pub(crate) fn adjunct_settle(&mut self, path: PathId, resolved: Option<bool>, now: Instant) -> bool {
        let timeout = self.adjunct.timeout;
        let mut found = false;
        for e in self.adjunct.entries.iter_mut().flatten().filter(|e| e.path == path && e.not_before == Instant::MAX) {
            found = true;
            match resolved {
                None => {}
                Some(true) => e.not_before = now,
                Some(false) => { e.not_before = now.saturating_add(timeout); self.adjunct.counters.not_sent += 1; }
            }
        }
        found
    }

    fn probe_path(&mut self, e: &Entry) -> Result<PathSnapshot, Error> {
        let req = self.request(e.ip.source, e.ip.destination, e.zone, Dscp::new(e.dscp)?)?;
        let via = crate::scoped(e.ip.destination, e.zone)?;
        let res = self.paths.resolve_via(req, via)?;
        self.forwarding_resolved(res.key())?;
        let (client, snap) = self.paths.acquire_resolved(req, via, res)?;
        self.paths.release(client)?;
        if snap.status() != PathStatus::Valid { return Err(Error::Obsolete); }
        Ok(snap)
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-10.3
    //= reason=IP fragmentation is a packetization layer under unmodified applications here (Host UDP Fragment mode, Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes)), and it relies on Path MTU sharing plus an adjunct: fragments are cut to E, bounded by the shared PathService ordinary budget, which correlated PTBs about fragments and probes lower for every client; the Host-owned ICMP Echo adjunct (crates/stacks/ntcp-host/src/adjunct.rs) probes each path with fragmentation demand using unfragmented Echo Requests (DF on IPv4) carrying an unpredictable identifier, sequence and data nonce, sized by an RFC 4821 section 7.3 search between E (exclusive) and min(first-hop MTU, largest fragmented datagram). Only an exact, timely Echo Reply to a definitely submitted probe raises the path's confirmed lower bound and, under a learned ceiling below it, is offered to PathService::confirm_delivery (NotLarger on an unlearned path); silence and other errors lower only the search's upper bound, and a correlated PTB for a probe is an ordinary trusted decrease. Echo is used despite the preference for forward-only methods because every host implements the responder, the Host verifies its own nonce, and an exact reply proves forward delivery of the unfragmented request; a reply reassembled from fragments proves the same, so the return path limits the result only where the responder cannot deliver its reply at all (the search then stops lower, which is safe). Host tests cover the converging search, silence, forged, stale, mismatched and reassembled replies, a PTB for a probe and publication only under PathService rules; the integration/rfc_host fragment case raises IPv4 E only after a real Echo Reply and draws a real router PTB for a probe above 1280, and adjunct-silence shows that unanswered probes lower nothing.
    //# To support IP fragmentation as a Packetization Layer under an unmodified application, an implementation SHOULD rely on the Path MTU sharing described in Section 5.2 plus an adjunct protocol to probe the Path MTU. There are a number of protocols that might be used for the purpose, such as ICMP ECHO and ECHO REPLY, or "traceroute" style UDP datagrams that trigger ICMP messages. Use of ICMP ECHO and ECHO REPLY will probe both forward and return paths, so the sender will only be able to take advantage of the minimum of the two. Other methods that probe only the forward path are preferred if available.
    pub(crate) fn adjunct_reply(&mut self, now: Instant, arrival: LinkId, packet: &IngressPacket) -> Result<ProbeOutcome, Error> {
        let reply = ntcp_icmp::decode_echo(packet.ip, packet.payload)?;
        if reply.kind != EchoKind::Reply { return Err(ntcp_ip::Error::Invalid.into()); }
        let zone = link_local_zone(packet.ip, arrival);
        let Some(index) = self.adjunct.entries.iter().position(|e| {
            e.and_then(|e| e.probe.map(|p| (e, p))).is_some_and(|(e, p)| {
                e.zone == zone
                    && e.ip.source == packet.ip.destination && e.ip.destination == packet.ip.source
                    && p.identifier == reply.identifier && p.sequence == reply.sequence
            })
        }) else {
            self.adjunct.counters.unmatched_replies += 1;
            return Ok(ProbeOutcome::Unmatched);
        };
        let mut e = self.adjunct.entries[index].unwrap();
        let p = e.probe.unwrap();
        let exact = p.header + 8 + reply.data.len() as u32 == p.size
            && reply.data.len() >= NONCE
            && reply.data.iter().enumerate().all(|(i, b)| *b == p.nonce[i % NONCE]);
        if !exact || !p.definite || now >= self.adjunct.deadline(&p) {
            self.adjunct.counters.unmatched_replies += 1;
            return Ok(ProbeOutcome::Unmatched);
        }
        if !p.eligible {
            (e.probe, e.not_before) = (None, now);
            self.adjunct.entries[index] = Some(e);
            self.adjunct.counters.unmatched_replies += 1;
            return Ok(ProbeOutcome::Unmatched);
        }
        let Some(snap) = self.paths.path_snapshot(e.path).ok().filter(|s| s.status() == PathStatus::Valid) else {
            self.adjunct.entries[index] = None;
            self.adjunct.counters.unmatched_replies += 1;
            return Ok(ProbeOutcome::Unmatched);
        };
        e.observe(snap);
        self.adjunct.counters.confirmed += 1;
        let confirmed = if snap.negative_revision() == p.negative_revision {
            p.size
        } else {
            0
        };
        e.confirmed = e.confirmed.max(confirmed);
        if let Search::Active { low, high } = e.search { e.search = Search::Active { low: low.max(confirmed), high }; }
        (e.probe, e.not_before, e.used_at) = (None, now, now);
        self.adjunct.entries[index] = Some(e);
        let published = match self.paths.confirm_delivery(e.path, p.size, p.negative_revision, p.sent_at, now) {
            Ok(out) => Some(out),
            Err(ntcp_path::Error::Invalidated | ntcp_path::Error::StaleHandle | ntcp_path::Error::NoRoute | ntcp_path::Error::SelectionChanged) => None,
            Err(err) => return Err(err.into()),
        };
        if published == Some(DeliveryConfirmation::Raised) { self.invalidate_fast_path_egress(); }
        Ok(ProbeOutcome::Confirmed { size: p.size, published })
    }

    pub(crate) fn adjunct_error(
        &mut self,
        now: Instant,
        arrival: LinkId,
        message: &[u8],
        feedback: &ntcp_icmp::Feedback<ntcp_icmp::Quote>,
    ) -> Result<Option<ProbeOutcome>, Error> {
        let q = feedback.quoted;
        let ipv4 = q.ip.source.is_ipv4();
        if !self.adjunct.enabled() || q.fragment.is_some() || q.protocol != if ipv4 { 1 } else { 58 } {
            return Ok(None);
        }
        let Some(echo) = message.get(8 + usize::from(q.ip_header_len)..).and_then(|b| b.get(..8)) else { return Ok(None) };
        if echo[0] != if ipv4 { 8 } else { 128 } { return Ok(None); }
        let (id, seq) = (u16::from_be_bytes([echo[4], echo[5]]), u16::from_be_bytes([echo[6], echo[7]]));
        let ptb = feedback.kind == ntcp_icmp::FeedbackKind::PacketTooBig;
        let hdr = u32::from(q.ip_header_len);
        let zone = link_local_zone(q.ip, arrival);
        let Some(index) = self.adjunct.entries.iter().position(|e| {
            e.and_then(|e| e.probe.map(|p| (e, p))).is_some_and(|(e, p)| {
                e.zone == zone
                    && e.ip == q.ip && self.quote_authorized(e.path, message) && p.identifier == id && p.sequence == seq
                    && (q.ip_packet_len == p.size || (ptb && ipv4 && feedback.candidate_mtu.is_none() && q.ip_packet_len.checked_sub(hdr) == Some(p.size)))
            })
        }) else { return Ok(None) };
        let mut e = self.adjunct.entries[index].unwrap();
        let p = e.probe.unwrap();
        let mtu = crate::report_mtu(ipv4, p.size, feedback.candidate_mtu);
        if ptb && mtu.is_none() { return Ok(Some(ProbeOutcome::Unmatched)); }
        (e.probe, e.not_before) = (None, now);
        let outcome = if let Some(mtu) = mtu.filter(|_| ptb) {
            self.adjunct.counters.too_big += 1;
            let est = self.host_estimate(e.path, ipv4, (q.ip_packet_len, hdr), p.size, feedback.candidate_mtu);
            if p.eligible { lower(&mut e, est.map_or(p.size, |v| v.saturating_add(1))); }
            self.adjunct.entries[index] = Some(e);
            let published = self.publish(now, e.path, ipv4, (q.ip_packet_len, hdr), p.size, feedback.candidate_mtu, None)?;
            ProbeOutcome::TooBig { size: p.size, mtu, published }
        } else {
            let error = feedback.ipv4_network_error().or_else(|| feedback.ipv6_network_error()).unwrap_or(NetworkError::ParameterProblem);
            if p.eligible { self.adjunct.counters.lost += 1; lower(&mut e, p.size); }
            self.adjunct.entries[index] = Some(e);
            ProbeOutcome::Failed { size: p.size, error }
        };
        Ok(Some(outcome))
    }

    #[cfg(test)]
    pub(crate) fn adjunct_confirmed(&self, path: PathId) -> u32 {
        let Ok(snap) = self.paths.path_snapshot(path) else { return 0 };
        self.adjunct.entries.iter().flatten()
            .filter(|e| e.path == path && e.confirmed_neg_rev == snap.negative_revision())
            .map(|e| e.confirmed)
            .max()
            .unwrap_or(0)
    }
    #[cfg(test)]
    pub(crate) fn adjunct_confirmed_for(&self, path: PathId, flow_label: u32) -> u32 {
        let Ok(snap) = self.paths.path_snapshot(path) else { return 0 };
        self.adjunct.confirmed(path, flow_label, snap.negative_revision())
    }
    #[cfg(test)]
    pub(crate) fn adjunct_outstanding(&self) -> usize { self.adjunct.entries.iter().flatten().filter(|e| e.probe.is_some()).count() }
    #[cfg(test)]
    pub(crate) fn adjunct_paths(&self) -> usize { self.adjunct.entries.iter().flatten().count() }
}

fn link_local_zone(ip: IpMetadata, arrival: LinkId) -> Option<LinkId> {
    let scoped = matches!(ip.source, core::net::IpAddr::V6(v) if v.is_unicast_link_local())
        || matches!(ip.destination, core::net::IpAddr::V6(v) if v.is_unicast_link_local());
    scoped.then_some(arrival)
}

fn lower(e: &mut Entry, size: u32) {
    if let Search::Active { low, high } = e.search {
        let b = size.saturating_sub(1);
        e.negative = Some(e.negative.map_or(b, |n| n.min(b)));
        e.search = Search::Active { low, high: high.min(b) };
    }
}
