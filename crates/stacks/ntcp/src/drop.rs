// SPDX-License-Identifier: MIT
use core::net::{IpAddr, SocketAddr};

use crate::Instant;

macro_rules! drop_reasons {
    ($($variant:ident = $name:literal,)*) => {
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
        #[repr(u8)]
        pub enum DropReason {
            $($variant,)*
        }

        impl DropReason {
            pub const ALL: [DropReason; DropReason::COUNT] = [$(DropReason::$variant,)*];

            pub const fn name(self) -> &'static str {
                match self {
                    $(DropReason::$variant => $name,)*
                }
            }
        }
    };
}

drop_reasons! {
    NotSpecified = "NOT_SPECIFIED",
    DevHdr = "DEV_HDR",
    OtherHost = "OTHERHOST",
    UnhandledProto = "UNHANDLED_PROTO",
    PktTooSmall = "PKT_TOO_SMALL",
    PktTooBig = "PKT_TOO_BIG",
    CpuBacklog = "CPU_BACKLOG",
    SocketBacklog = "SOCKET_BACKLOG",
    RedirectTableFull = "REDIRECT_TABLE_FULL",
    ArpInvalid = "ARP_INVALID",
    IpCsum = "IP_CSUM",
    IpInhdr = "IP_INHDR",
    IpInaddrerrors = "IP_INADDRERRORS",
    IpInvalidSource = "IP_INVALID_SOURCE",
    IpInvalidDest = "IP_INVALID_DEST",
    IpNoproto = "IP_NOPROTO",
    Ipv6Disabled = "IPV6DISABLED",
    Ipv6BadExthdr = "IPV6_BAD_EXTHDR",
    IpSourceRouteRefused = "IP_SOURCE_ROUTE_REFUSED",
    AddressPolicy = "ADDRESS_POLICY",
    FragReasmTimeout = "FRAG_REASM_TIMEOUT",
    DupFrag = "DUP_FRAG",
    FragInvalid = "FRAG_INVALID",
    FragReasmCapacity = "FRAG_REASM_CAPACITY",
    FragUnsupported = "FRAG_UNSUPPORTED",
    IcmpCsum = "ICMP_CSUM",
    IcmpInvalid = "ICMP_INVALID",
    Ipv6NdiscIgnored = "IPV6_NDISC_IGNORED",
    IcmpSourceQuench = "ICMP_SOURCE_QUENCH",
    IcmpNoSocket = "ICMP_NO_SOCKET",
    IcmpOutOfWindow = "ICMP_OUT_OF_WINDOW",
    IcmpOutputDropped = "ICMP_OUTPUT_DROPPED",
    UdpCsum = "UDP_CSUM",
    SocketRcvbuff = "SOCKET_RCVBUFF",
    TcpCsum = "TCP_CSUM",
    NoSocket = "NO_SOCKET",
    TcpInvalidOption = "TCP_INVALID_OPTION",
    TcpFlags = "TCP_FLAGS",
    TcpClose = "TCP_CLOSE",
    TcpReset = "TCP_RESET",
    TcpInvalidSyn = "TCP_INVALID_SYN",
    TcpOldSequence = "TCP_OLD_SEQUENCE",
    TcpInvalidSequence = "TCP_INVALID_SEQUENCE",
    TcpInvalidAckSequence = "TCP_INVALID_ACK_SEQUENCE",
    TcpTooOldAck = "TCP_TOO_OLD_ACK",
    TcpAckUnsentData = "TCP_ACK_UNSENT_DATA",
    TcpRfc7323Paws = "TCP_RFC7323_PAWS",
    TcpRfc7323TwPaws = "TCP_RFC7323_TW_PAWS",
    TcpMissingTimestamp = "TCP_MISSING_TIMESTAMP",
    TcpListenOverflow = "TCP_LISTEN_OVERFLOW",
    TcpSynQueueOverflow = "TCP_SYN_QUEUE_OVERFLOW",
    TcpConnectionLimit = "TCP_CONNECTION_LIMIT",
    MemoryRefused = "MEMORY_REFUSED",
    TcpZeroWindow = "TCP_ZEROWINDOW",
    TcpOverWindow = "TCP_OVERWINDOW",
    TcpOldData = "TCP_OLD_DATA",
    TcpOfoMerge = "TCP_OFOMERGE",
    ProtoMem = "PROTO_MEM",
    TcpOfoQueuePrune = "TCP_OFO_QUEUE_PRUNE",
    TcpAbortOnData = "TCP_ABORT_ON_DATA",
    InvalidMetadata = "INVALID_METADATA",
    FastPathSyncPending = "FAST_PATH_SYNC_PENDING",
    FastPathRxRewind = "FAST_PATH_RX_REWIND",
    FastPathFlightMismatch = "FAST_PATH_FLIGHT_MISMATCH",
    IpOutnoroutes = "IP_OUTNOROUTES",
    BackendRefused = "BACKEND_REFUSED",
    NeighFailed = "NEIGH_FAILED",
    NeighQueueFull = "NEIGH_QUEUEFULL",
    StaleEgress = "STALE_EGRESS",
    SocketClose = "SOCKET_CLOSE",
}

impl DropReason {
    pub const COUNT: usize = DropReason::SocketClose as usize + 1;
}

impl core::fmt::Display for DropReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DropCounts([u64; DropReason::COUNT]);

impl Default for DropCounts {
    fn default() -> Self {
        Self([0; DropReason::COUNT])
    }
}

impl DropCounts {
    pub const fn get(&self, reason: DropReason) -> u64 {
        self.0[reason as usize]
    }
    pub fn total(&self) -> u64 {
        self.0.iter().sum()
    }
    pub fn iter(&self) -> impl Iterator<Item = (DropReason, u64)> + '_ {
        DropReason::ALL.iter().map(|&r| (r, self.get(r)))
    }
}

impl core::ops::Index<DropReason> for DropCounts {
    type Output = u64;
    fn index(&self, reason: DropReason) -> &u64 {
        &self.0[reason as usize]
    }
}

impl core::ops::Add for DropCounts {
    type Output = Self;
    fn add(mut self, other: Self) -> Self {
        self += other;
        self
    }
}

impl core::ops::AddAssign for DropCounts {
    fn add_assign(&mut self, other: Self) {
        for (count, add) in self.0.iter_mut().zip(other.0) {
            *count += add;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DropSubject {
    Unknown,
    Link { ethertype: u16 },
    Ip { source: IpAddr, destination: IpAddr, protocol: u8 },
    Transport { protocol: u8, source: SocketAddr, destination: SocketAddr },
}

impl DropSubject {
    pub fn of_ip_packet(packet: &[u8]) -> Self {
        let (source, destination, protocol, header): (IpAddr, IpAddr, u8, usize) =
            match packet.first().map(|b| b >> 4) {
                Some(4) if packet.len() >= 20 => {
                    let s: [u8; 4] = packet[12..16].try_into().unwrap();
                    let d: [u8; 4] = packet[16..20].try_into().unwrap();
                    let frag = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
                    let hdr = if frag == 0 { usize::from(packet[0] & 15) * 4 } else { usize::MAX };
                    (s.into(), d.into(), packet[9], hdr)
                }
                Some(6) if packet.len() >= 40 => {
                    let s: [u8; 16] = packet[8..24].try_into().unwrap();
                    let d: [u8; 16] = packet[24..40].try_into().unwrap();
                    (s.into(), d.into(), packet[6], 40)
                }
                _ => return Self::Unknown,
            };
        match (protocol, packet.get(header..header.saturating_add(4))) {
            (6 | 17, Some(p)) => Self::Transport {
                protocol,
                source: SocketAddr::new(source, u16::from_be_bytes([p[0], p[1]])),
                destination: SocketAddr::new(destination, u16::from_be_bytes([p[2], p[3]])),
            },
            _ => Self::Ip { source, destination, protocol },
        }
    }

    pub fn of_ethernet_frame(frame: &[u8]) -> Self {
        match frame.get(12..14).map(|t| u16::from_be_bytes([t[0], t[1]])) {
            Some(0x0800 | 0x86dd) => Self::of_ip_packet(&frame[14..]),
            Some(ethertype) => Self::Link { ethertype },
            None => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DropEvent {
    pub reason: DropReason,
    pub at: Instant,
    pub subject: DropSubject,
    pub len: usize,
}

#[derive(Debug)]
struct DropFeed {
    events: alloc::collections::VecDeque<DropEvent>,
    capacity: usize,
    lost: u64,
}

#[derive(Debug, Default)]
pub struct DropRecorder {
    counts: DropCounts,
    total: u64,
    feed: Option<alloc::boxed::Box<DropFeed>>,
    error_recorded: bool,
}

impl DropRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn record(
        &mut self,
        reason: DropReason,
        at: Instant,
        len: usize,
        subject: impl FnOnce() -> DropSubject,
    ) {
        self.counts.0[reason as usize] += 1;
        self.total += 1;
        if let Some(feed) = &mut self.feed {
            feed.push(DropEvent { reason, at, subject: subject(), len });
        }
    }

    pub fn record_error(
        &mut self,
        reason: DropReason,
        at: Instant,
        len: usize,
        subject: impl FnOnce() -> DropSubject,
    ) {
        self.record(reason, at, len, subject);
        self.error_recorded = true;
    }

    pub fn take_error_recorded(&mut self) -> bool {
        core::mem::take(&mut self.error_recorded)
    }

    pub fn counts(&self) -> DropCounts {
        self.counts
    }

    pub fn total(&self) -> u64 {
        debug_assert_eq!(self.total, self.counts.total());
        self.total
    }

    pub fn set_feed(&mut self, capacity: usize) -> Result<(), crate::Error> {
        self.feed = None;
        if capacity == 0 {
            return Ok(());
        }
        let mut events = alloc::collections::VecDeque::new();
        events.try_reserve_exact(capacity).map_err(|_| crate::Error::NoMemory)?;
        self.feed = Some(alloc::boxed::Box::new(DropFeed { events, capacity, lost: 0 }));
        Ok(())
    }

    pub fn feed_capacity(&self) -> usize {
        self.feed.as_ref().map_or(0, |f| f.capacity)
    }

    pub fn feed_lost(&self) -> u64 {
        self.feed.as_ref().map_or(0, |f| f.lost)
    }

    pub fn next_event_at(&self) -> Option<Instant> {
        self.feed.as_ref()?.events.front().map(|e| e.at)
    }

    pub fn take_event(&mut self) -> Option<DropEvent> {
        self.feed.as_mut()?.events.pop_front()
    }
}

impl DropFeed {
    #[cold]
    fn push(&mut self, event: DropEvent) {
        if self.events.len() < self.capacity {
            self.events.push_back(event);
        } else {
            self.lost += 1;
        }
    }
}

pub fn drain_drop_events(recorders: &mut [&mut DropRecorder], mut f: impl FnMut(DropEvent)) {
    while let Some((idx, _)) = recorders
        .iter()
        .enumerate()
        .filter_map(|(i, r)| Some((i, r.next_event_at()?)))
        .min_by_key(|&(i, at)| (at, i))
    {
        f(recorders[idx].take_event().unwrap());
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn rec(r: &mut DropRecorder, reason: DropReason, at: Instant) {
        r.record(reason, at, 40, || DropSubject::Unknown);
    }

    #[test]
    fn reasons_counts_feed_and_drain() {
        for (i, r) in DropReason::ALL.iter().enumerate() {
            assert_eq!(*r as usize, i);
        }
        let mut names: Vec<_> = DropReason::ALL.iter().map(|r| r.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), DropReason::COUNT);

        let mut r = DropRecorder::new();
        let mut evaluated = false;
        r.record(DropReason::TcpCsum, 1, 40, || {
            evaluated = true;
            DropSubject::Unknown
        });
        rec(&mut r, DropReason::TcpCsum, 2);
        rec(&mut r, DropReason::NoSocket, 3);
        assert!(!evaluated && r.take_event().is_none());
        assert_eq!((r.feed_capacity(), r.feed_lost(), r.total()), (0, 0, 3));
        let c = r.counts();
        assert_eq!((c[DropReason::TcpCsum], c[DropReason::NoSocket], c.total()), (2, 1, 3));
        assert_eq!((c.iter().map(|(_, n)| n).sum::<u64>(), (c + c).total()), (3, 6));

        r.set_feed(2).unwrap();
        assert_eq!(r.feed_capacity(), 2);
        for at in 0..5 {
            rec(&mut r, DropReason::DupFrag, at);
        }
        assert_eq!((r.feed_lost(), r.take_event().map(|e| e.at)), (3, Some(0)));
        rec(&mut r, DropReason::PktTooSmall, 9);
        assert_eq!(r.take_event().map(|e| e.at), Some(1));
        let last = r.take_event().unwrap();
        assert_eq!((last.reason, last.at, last.len, r.take_event()), (DropReason::PktTooSmall, 9, 40, None));
        r.set_feed(0).unwrap();
        rec(&mut r, DropReason::DupFrag, 10);
        assert_eq!((r.take_event(), r.feed_capacity(), r.feed_lost()), (None, 0, 0));

        let (mut a, mut b) = (DropRecorder::new(), DropRecorder::new());
        a.set_feed(4).unwrap();
        b.set_feed(4).unwrap();
        for &(at, is_a) in &[(1, true), (0, false), (3, true), (3, false)] {
            if is_a { rec(&mut a, DropReason::NoSocket, at) } else { rec(&mut b, DropReason::OtherHost, at) }
        }
        let mut order = Vec::new();
        drain_drop_events(&mut [&mut a, &mut b], |e| order.push((e.at, e.reason)));
        assert_eq!(order, [(0, DropReason::OtherHost), (1, DropReason::NoSocket), (3, DropReason::NoSocket), (3, DropReason::OtherHost)]);
    }

    #[test]
    fn subjects_name_what_the_headers_hold() {
        let mut ipv4 = [0u8; 24];
        ipv4[0] = 0x45;
        ipv4[9] = 6;
        ipv4[12..24].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2, 0x9c, 0x40, 0, 80]);
        assert_eq!(
            DropSubject::of_ip_packet(&ipv4),
            DropSubject::Transport {
                protocol: 6,
                source: "192.0.2.1:40000".parse().unwrap(),
                destination: "192.0.2.2:80".parse().unwrap(),
            }
        );
        ipv4[7] = 1;
        assert!(matches!(DropSubject::of_ip_packet(&ipv4), DropSubject::Ip { protocol: 6, .. }));
        assert_eq!(DropSubject::of_ip_packet(&ipv4[..10]), DropSubject::Unknown);
        let mut frame = [0u8; 60];
        frame[12..14].copy_from_slice(&[0x08, 0x06]);
        assert_eq!(DropSubject::of_ethernet_frame(&frame), DropSubject::Link { ethertype: 0x0806 });
    }
}
