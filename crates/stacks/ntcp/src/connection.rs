extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use core::{mem::MaybeUninit, net::SocketAddr, num::NonZeroU8};

use crate::{
    DropReason, RxPacketTimestamps, RxReadTimestamps, SendProgress, TxStreamRange,
    TxTimestampClock, TxTimestampRequest, TxTimestampSource, TxTimestampStage,
    buffer::SendBuffer,
    output_reservation::Departure,
    pacing::Pacer,
    pmtud_config::min_mtu,
    rack::{ENTRY_BYTES, Rack, SPARE, SplitBound},
    recovery::{
        Congestion, CongestionAlgorithm, InitialWindow, Prr, RecoveryAlgorithm, RttEstimator,
    },
    rx_queue::{RX_ENTRY_TRUESIZE, RxPayload, RxQueue},
    rx_timestamp::RxTimestamps,
    sack::Scoreboard,
    seq::Seq,
    tx_pool::{TxPartsBuf, TxPool},
    tx_timestamp::TxTimestamps,
    wire::{self, ACK, CWR, ECE, FIN, Header, IpMetadata, PSH, RST, SYN, Segment, URG},
};

#[path = "connection_local_repair.rs"]
mod local_repair;
use local_repair::{ControlUndo, RepairUndo, ReservationUndo};
#[path = "connection_ptb.rs"]
mod ptb;
use ptb::PtbRepair;

// Linux's SOCK_MIN_RCVBUF (include/net/sock.h): the least receive memory a
// socket has, whatever its SO_RCVBUF.
const SOCK_MIN_RCVBUF: usize = 2048 + 256;

// Caller-owned ticks in CallerTimebase units; deadlines use the same unit.
// The caller supplies monotonic, consistent-rate time in its real or simulated
// time domain, with precision at least as fine as the wire timestamp tick and
// finer than min_RTT/4 when using RACK.
// Violations leave protocol timing guarantees unspecified, never Rust undefined
// behavior or memory-safety violations. Nondecreasing input and resource bounds are checked.
// No wall/system clock is sampled.
pub type Instant = u64;

// Linux 22430ae5d90ab288b0ee2ad99ae941f4a666b694, include/net/tcp.h:
// TCP_PAWS_WRAP = INT_MAX / USEC_PER_SEC; tcp_paws_check expires at >=2147s.
// Peer units are unknown: support clocks <=1MHz, independent of local ticks.
// 2147s exceeds the configured MSL maximum (255s) and precedes sign-bit wrap.
// Linux compares floor-seconds (up to <1s earlier); we use exact elapsed us,
// retaining the same conservative bound, not identical quantized deadlines.
pub(crate) const PAWS_RECENT_EXPIRY_US: u64 = 2_147_000_000;
// RFC 7323 section 5.5: a peer invalidates TS.Recent only once idle for more
// than 24 days, whatever shorter limit this receiver applies to itself.
pub(crate) const PEER_TS_RECENT_IDLE_US: u64 = 24 * 86_400 * 1_000_000;

// Adaptive ACK timeout floor (Linux TCP_ATO_MIN); a shorter delayed_ack_us lowers it.
const ACK_TIMEOUT_FLOOR_US: u64 = 40_000;
const SWS_OVERRIDE_US: u64 = 500_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerTimebase {
    // Supported caller units: 1_000_000 (microseconds, default) or
    // 1_000_000_000 (nanoseconds). This is a unit, not a resolution declaration.
    pub units_per_second: u64,
    pub max_segment_lifetime_us: u64,
}
impl Default for CallerTimebase {
    fn default() -> Self {
        Self {
            units_per_second: 1_000_000,
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.2
            //# For this specification the MSL is taken to be 2 minutes.
            max_segment_lifetime_us: 120_000_000,
        }
    }
}
impl CallerTimebase {
    // Config durations are microseconds; internal elapsed times retain caller ticks.
    // The two supported units convert by constant factors, so neither
    // direction divides at run time; any other unit keeps the division.
    pub(crate) fn ticks_from_us(self, us: u64) -> u64 {
        match self.units_per_second {
            1_000_000 => us,
            1_000_000_000 => us.saturating_mul(1_000),
            units => us.saturating_mul(units / 1_000_000),
        }
    }

    pub(crate) fn us_from_ticks(self, ticks: u64) -> u64 {
        match self.units_per_second {
            1_000_000 => ticks,
            1_000_000_000 => ticks / 1_000,
            units => Self::other_us_from_ticks(ticks, units),
        }
    }

    // Keeping the general conversion out of line leaves constant divisors
    // in the validated microsecond and nanosecond paths.
    #[cold]
    fn other_us_from_ticks(ticks: u64, units: u64) -> u64 {
        ticks / (units / 1_000_000)
    }

    pub(crate) fn valid(self) -> bool {
        matches!(self.units_per_second, 1_000_000 | 1_000_000_000)
            && (1..=255_000_000).contains(&self.max_segment_lifetime_us)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TimestampGranularity {
    #[default]
    Milliseconds,
    // Explicit policy exception to RFC7323's chosen 1ms..1s range, like Linux
    // tcp_usec_ts. External legacy 24-day PAWS peers may reject after ~35.8min
    // idle; ntcp receivers expire independently at 2147s in either local mode.
    Microseconds,
}

impl TimestampGranularity {
    pub(crate) const fn tick_us(self) -> u64 {
        match self {
            Self::Milliseconds => 1_000,
            Self::Microseconds => 1,
        }
    }

    pub(crate) fn tick_in(self, now: Instant, timebase: CallerTimebase) -> u64 {
        match (timebase.units_per_second, self) {
            (1_000_000, Self::Microseconds) => now,
            (1_000_000_000, Self::Milliseconds) => now / 1_000_000,
            (1_000_000, Self::Milliseconds) | (1_000_000_000, Self::Microseconds) => now / 1_000,
            (_, granularity) => timebase.us_from_ticks(now) / granularity.tick_us(),
        }
    }

    #[cfg(test)]
    pub(crate) fn tick(self, now: Instant) -> u64 {
        self.tick_in(now, CallerTimebase::default())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacingConfig {
    // Percentage of cwnd/SRTT (estimator RTO before the first RTT sample).
    pub rate_gain_percent: u16,
    // Stream bytes, including retransmissions, per second; excludes headers.
    pub max_bytes_per_second: Option<u64>,
    // Maximum rate-paced burst after startup, in effective sender MSS units. Nonzero;
    // the product with configured MSS must fit u32. Probes may exceed it.
    pub max_burst_segments: u32,
    // One initial flight may bypass rate spacing, bounded by its selected IW.
    // Explicit byte-rate caps and pre-data loss keep ordinary pacing instead.
    pub initial_window_burst: bool,
}

impl Default for PacingConfig {
    fn default() -> Self {
        Self {
            rate_gain_percent: 125,
            max_bytes_per_second: None,
            max_burst_segments: 2,
            initial_window_burst: true,
        }
    }
}

// What a connection reads on every segment first (`Connection`'s layout).
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ConnectionConfig {
    // The initial send limit and receive window, Linux's tcp_wmem[1] and
    // tcp_rmem[1].
    //
    // Receive sizes are window bytes (n0bw D2): `receive_capacity`, like
    // the window DRS or `Endpoint::set_receive_buffer` sets, is Linux's
    // window_clamp. Received data is charged by its memory, as Linux's
    // sk_rmem_alloc: each held frame's truesize (its allocation) plus
    // RX_ENTRY_TRUESIZE (192 B, the queue entry, as SKB_TRUESIZE adds the
    // sk_buff). The memory limit, Linux's sk_rcvbuf, is the window at the
    // ratio of payload to truesize that the first full-size in-order
    // segment measures (tcp_measure_rcv_mss), twice the window until then
    // (Linux's 50% start), and never below SOCK_MIN_RCVBUF (2304 B). Past
    // it the receive queue is collapsed into 4 KiB copies, then
    // out-of-order data is pruned, then segments are dropped
    // (`MemoryCounters`, DropReason::ProtoMem and TcpOfoQueuePrune).
    // The window offered is the window less what the held frames take at
    // the ratio (tcp_space), within rcv_ssthresh on a tuned direction; the
    // ratio starts at 1:1, so the configured window is offered in full.
    // Besides reads and DRS, four rules of Linux's move it: out-of-order
    // frames count against it; a small segment costs its entry overhead as
    // well as its payload; a partly read frame keeps its whole truesize
    // until its last byte is read; and on a tuned direction a segment
    // whose truesize the window would not back raises rcv_ssthresh by
    // 2 * rcv_mss or nothing (__tcp_grow_window), not 2 * advmss. The edge
    // offered never moves left.
    pub send_capacity: usize,
    pub receive_capacity: usize,
    pub timebase: CallerTimebase,
    // Peer delayed-ACK budget, independent of our receive ACK policy. Default
    // covers RFC 9293's <500ms bound; tune only with knowledge of the peer.
    pub peer_max_ack_delay_us: u64,
    pub delayed_ack_us: u64,
    pub user_timeout_us: u64,
    // Successful sequence-space bytes (including copies and SYN/FIN) per local timestamp tick; <2^31.
    pub timestamp_bytes_per_tick: u32,
    // Maximum TCP segment bytes after IP headers/extensions are subtracted from
    // the transmission bound; must fit SYN with MSS/WS: 28 bytes, 32 with
    // SACK alone, or 40 with timestamps (with or without SACK).
    pub send_ip_payload_limit: u16,
    pub nagle: bool,
    //= https://www.rfc-editor.org/rfc/rfc6928#section-1
    //= reason=Settable Rfc5681/Iw10 selection with default-disabled IW10; deployment monitoring/application interactions remain enabling-actor obligations explicitly excluded from this implementation audit, not satisfied. No evidence for IW>10 is claimed.
    //# We recommend that all TCP implementations have a settable TCP IW parameter, as long as there is a reasonable effort to monitor for possible interactions with other Internet applications and services as described in Section 12. Furthermore, Section 10 details why 10 segments may be an appropriate value, and while that value may continue to rise in the future, this document does not include any supporting evidence for values of IW larger than 10.
    pub initial_window: InitialWindow,
    pub timestamp_granularity: TimestampGranularity,
    // Opt-in RFC 8985 time-based loss detection (requires negotiated SACK).
    // Physical clock precision is a caller precondition, not a runtime gate.
    pub rack: bool,
    // Opt-in PRR byte-credit control for SACK or non-SACK loss recovery.
    pub prr: bool,
    // RFC9937 data pacing, effective only with prr=true.
    // With pacing=None, false is a nonpaced override for equation tests or
    // caller-managed pacing; it does not implement RFC9937 section 6.4.
    // Ignored by the independent Some(PacingConfig) policy.
    pub prr_pacing: bool,
    // Opt-in RFC 8985 tail loss probes; requires rack and sack configuration
    // and negotiated SACK. At most one probe per outstanding flight.
    pub tlp: bool,
    // Opt-in receive-spacing policy; delayed_ack_us is its positive maximum.
    pub adaptive_ack: bool,
    // Default Linux-style standalone read updates: double the remaining
    // receive window. Ordinary ACKs and zero/sub-scale reopening retain
    // receiver SWS selection. False opts into eager one-MSS read updates.
    // Boolean policy has no invalid values; existing capacity/MSS validation applies.
    pub coalesce_read_window_updates: bool,
    // The embedding hands every TCP segment to a device that computes its
    // checksum, as Linux leaves a CHECKSUM_PARTIAL skb to a device with
    // NETIF_F_IP_CSUM or NETIF_F_IPV6_CSUM: segments leave with the
    // pseudo-header sum in their checksum field, for the device to
    // complete, and their bytes are not summed. ntcp-native sets it from
    // its backend (`PacketIo::tcp_checksum_offload`); a segment sent any
    // other way leaves with a wrong checksum.
    pub tcp_checksum_offload: bool,
    pub keepalive: Option<KeepaliveConfig>,
    // None preserves legacy PRR-only pacing, including its one-tick minimum.
    // Some enables fractional bounded-burst pacing independently of PRR/CC.
    pub pacing: Option<PacingConfig>,
    // Cold: read at setup, by PMTUD, autotuning, or by timers that do not
    // run on an established in-order exchange.
    pub pmtud: Option<crate::PmtudConfig>,
    // Each direction's floor and ceiling, Linux's tcp_wmem[0]/tcp_wmem[2]
    // and tcp_rmem[0]/tcp_rmem[2] (`send_buffer`, `receive_buffer`). A
    // direction is tuned while its max exceeds its initial size and no
    // setter locked it (`Endpoint::set_send_buffer`, SOCK_SNDBUF_LOCK, and
    // `set_receive_buffer`, SOCK_RCVBUF_LOCK): autotuning grows it up to
    // max, and memory pressure refuses its growth and moderates its send
    // limit, down to min. As Linux's tcp_wmem and tcp_rmem sysctls, which
    // check no order, a min above the initial size acts as the initial size
    // and a max below it leaves the direction fixed at it; only
    // `set_send_buffer` and `set_receive_buffer` require the order. By
    // default min is 4096 and max 0, so neither direction is tuned whatever
    // its initial size.
    pub send_capacity_min: usize,
    pub send_capacity_max: usize,
    pub receive_capacity_min: usize,
    pub receive_capacity_max: usize,
    // Extra scheduling/granularity allowance for sampled multi-packet PTOs.
    // Default 2ms reduces spurious probes on very low-RTT paths; 0 selects
    // the RFC8985 section7.2 baseline. Always capped by the existing RTO.
    // Single-packet peer ACK budgets and the no-SRTT fallback are independent.
    pub tlp_timer_margin_us: u64,
    // RTT-derived RTO floor, 1..=60_000_000 us. Values below one second are an
    // explicit deviation from RFC 6298 section 2.4's SHOULD floor. Initial
    // RTO remains one second; the post-SYN-timeout three-second guard remains.
    pub rto_min_us: u64,
    pub challenge_ack_interval_us: u64,
    // TIME-WAIT duration after an active close, and the tuple reservation
    // after a locally generated reset. The 120 s default lingers 2xMSL only
    // for a 60 s MSL, not RFC 9293's 2 minutes; Linux fixes 60 s
    // (TCP_TIMEWAIT_LEN), which ntcp-native's Linux defaults and the
    // packetdrill upstream profile configure. Any positive value the
    // owner's timer wheel reaches may be configured (`EndpointConfig::
    // timer_wheel`), a shorter one for example for benchmarks. RFC 6191
    // timestamp-based reuse applies within whatever duration is configured.
    pub time_wait_us: u64,
    // Per-connection fixed-window challenge budget, in microseconds.
    // ponytail: permits boundary bursts; use sliding windows if a rolling cap is needed.
    pub challenge_ack_limit: u32,
    // Application maximum segment size; independent of path MTU and storage ceiling.
    pub user_mss: Option<u16>,
    // Receive-only MSS offer cap. Does not constrain outgoing data/probes or
    // reduce actual receive/storage capacity. None retains the normal offer.
    pub advertised_mss: Option<u16>,
    pub mss: u16,
    // Maximum TCP segment bytes after IP headers/extensions are subtracted from
    // the reassembly bound; use the smallest bound if it varies.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.3
    //# As a result, when the effective MTU of an interface varies packet-to-
    //# packet, TCP implementations SHOULD use the smallest effective MTU of
    //# the interface to calculate the value to advertise in the MSS Option
    //# (SHLD-6).
    pub receive_ip_payload_limit: u16,
    pub ecn: bool,
    // With ecn: an active open sends an ECN-setup SYN. False only answers a
    // peer's ECN-setup SYN, as Linux does by default (tcp_ecn=2); without
    // ecn nothing is negotiated either way.
    pub ecn_initiate: bool,
    pub recovery_algorithm: RecoveryAlgorithm,
    // Optional growth/backoff policy; does not select loss recovery or PRR.
    pub congestion_algorithm: CongestionAlgorithm,
    // RFC 9406 initial startup for CUBIC; false selects standard Reno slow start.
    // Ignored when congestion_algorithm is Reno.
    pub cubic_hystart: bool,
    // Disable for a known single-flow path without competing traffic (RFC 9438).
    pub cubic_fast_convergence: bool,
    // Opt-in RST|ACK for local abort after a completed, synchronized handshake.
    // Default retains the bare RST illustrated by RFC 9293 section 3.10.5.
    // Linux tcp_send_active_reset uses RST|ACK; only the flag policy is matched:
    // https://github.com/torvalds/linux/blob/22430ae5d90ab288b0ee2ad99ae941f4a666b694/net/ipv4/tcp_output.c
    pub abort_with_ack: bool,
    // Opt-in authenticated passive response packets after a committed SYN-ACK.
    // Default withholding avoids pre-handshake reflection (RFC 7413 section 5.2).
    pub fast_open_early_response: bool,
    // Optional flush hint on the terminal physical segment of an admitted GSO
    // group covered by pending application PUSH. Group size follows actual
    // backend/queue/window limits and a 1ms window/RTT work target (minimum
    // useful aggregation: two full segments), capped to half the effective cwnd. The hint
    // is transient: it never creates an application PUSH mark for retries.
    // Default false preserves exact scalar/GSO wire-equivalence for callers
    // that use segmentation solely as an encoding optimization.
    pub output_group_flush: bool,
    pub timestamps: bool,
    pub sack: bool,
    pub retransmit_beyond_window: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KeepaliveConfig {
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
    //# This interval MUST be configurable (MUST-27) and MUST default to no less than
    //# two hours (MUST-28).
    pub idle_us: u64,
    pub interval_us: u64,
    pub probes: u32,
    pub send_garbage: bool,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
            //# This interval MUST be configurable (MUST-27) and MUST default to no less
            //# than two hours (MUST-28).
            idle_us: 7_200_000_000,
            interval_us: 75_000_000,
            probes: 9,
            send_garbage: false,
        }
    }
}

impl ConnectionConfig {
    /// The send sizes in force, Linux's tcp_wmem: a min above
    /// `send_capacity` is `send_capacity`, and so is a max below it.
    pub fn send_buffer(&self) -> crate::BufferSizes {
        crate::BufferSizes {
            min: self.send_capacity_min.min(self.send_capacity),
            initial: self.send_capacity,
            max: self.send_capacity_max.max(self.send_capacity),
        }
    }

    /// The receive sizes in force, Linux's tcp_rmem, resolved as
    /// `send_buffer`.
    pub fn receive_buffer(&self) -> crate::BufferSizes {
        crate::BufferSizes {
            min: self.receive_capacity_min.min(self.receive_capacity),
            initial: self.receive_capacity,
            max: self.receive_capacity_max.max(self.receive_capacity),
        }
    }

    /// Sets the send sizes: 1 ≤ min ≤ initial ≤ max < 2^30.
    pub fn set_send_buffer(&mut self, sizes: crate::BufferSizes) -> Result<(), Error> {
        sizes.validate((1 << 30) - 1)?;
        self.send_capacity_min = sizes.min;
        self.send_capacity = sizes.initial;
        self.send_capacity_max = sizes.max;
        Ok(())
    }

    /// Sets the receive sizes: 1 ≤ min ≤ initial ≤ max ≤ 65535·2^14, the
    /// largest window scaling reaches.
    pub fn set_receive_buffer(&mut self, sizes: crate::BufferSizes) -> Result<(), Error> {
        sizes.validate(65535 << 14)?;
        self.receive_capacity_min = sizes.min;
        self.receive_capacity = sizes.initial;
        self.receive_capacity_max = sizes.max;
        Ok(())
    }

    // The longest delay any timer of a connection under this configuration
    // is armed for, in microseconds: what the owner's timer wheel must reach
    // (`TimerWheelGeometry::coverage`). The retransmission timer, zero-window
    // probes and the ECN pause back off to 60 s at most; the handshake keeps
    // the user timeout at 180 s at least; the PLPMTUD search holds 600 s.
    pub(crate) fn longest_timer_us(&self) -> u64 {
        let pmtud = self.pmtud.map_or(0, |p| match p.policy.search_aging {
            crate::SearchAging::Seconds(seconds) => {
                seconds.saturating_mul(1_000_000).max(600_000_000)
            }
            crate::SearchAging::Infinity => 600_000_000,
        });
        [
            crate::recovery::MAX_RTO,
            self.user_timeout_us.max(180_000_000),
            self.time_wait_us,
            self.keepalive.map_or(0, |k| k.idle_us.max(k.interval_us)),
            pmtud,
        ]
        .into_iter()
        .max()
        .unwrap()
    }

    pub fn validate(&self, ipv4: bool) -> Result<(), Error> {
        if let Some(p) = self.pmtud {
            p.policy
                .search_aging
                .ticks(self.timebase.units_per_second)?;
            p.initial_values(
                self.initial_path_bound(p.first_hop_mtu, ipv4, self.send_ip_payload_limit),
                ipv4,
            )?;
            if !ipv4
                && [
                    p.route_mtu,
                    p.initial_mtu,
                    p.initial_search_low,
                    p.initial_search_high,
                ]
                .into_iter()
                .flatten()
                .any(|mtu| mtu < self.packetization_mtu_floor(false))
            {
                return Err(Error::InvalidArgument);
            }
        }
        if !self.valid_timestamp_timebase()
            || !self.valid_pacing()
            || self.timestamp_bytes_per_tick == 0
            || self.timestamp_bytes_per_tick >= 1 << 31
            || (self.tlp && (!self.rack || !self.sack))
            || !(1..=60_000_000).contains(&self.rto_min_us)
            || self.send_capacity == 0
            || self.send_capacity >= 1 << 30
            || self.send_capacity_min == 0
            || self.send_capacity_max >= 1 << 30
            || self.receive_capacity == 0
            || self.receive_capacity > (65535usize << 14)
            || self.receive_capacity_min == 0
            || self.receive_capacity_max > (65535usize << 14)
            || self.receive_ip_payload_limit < 21
            || self.send_ip_payload_limit < self.minimum_send_budget()
            || self.user_mss == Some(0)
            || self.advertised_mss == Some(0)
            || self.mss == 0
            || self.mss > if ipv4 { 65495 } else { 65515 }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.3
            //= reason=Configuration rejects delays of 500 ms or more; the driver must service deadlines.
            //# A TCP endpoint SHOULD implement a delayed ACK (SHLD-18), but an ACK
            //# should not be excessively delayed; in particular, the delay MUST be less
            //# than 0.5 seconds (MUST-40).
            || self.delayed_ack_us >= 500_000
            || (self.adaptive_ack && self.delayed_ack_us == 0)
            || self.challenge_ack_limit == 0
            || self.challenge_ack_interval_us == 0
            || self.user_timeout_us == 0
            // A zero TIME-WAIT would expire at the instant it begins, where
            // time_wait_valid already fails, and a timer serviced at that
            // instant before output would drop the ACK of the peer's FIN.
            // Any positive duration outlives that instant; the endpoint
            // refuses one its timer wheel does not reach.
            || self.time_wait_us == 0
            || self
                .keepalive
                .is_some_and(|k| k.idle_us == 0 || k.interval_us == 0 || k.probes < 2)
        {
            return Err(Error::InvalidArgument);
        }
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3.1
    //= reason=The receive offer is captured without routing-locality input: a managed connection's from its Host's per-family receive capability, a raw Endpoint's from configured receive ceilings, both intersected with user/advertised caps. Public Endpoint tests use authoritative single-address policies and equivalent /24 local/routed topologies, compare actual codec SYN/SYNACK offers above536 under four identical configurations, and retain receive capability after validated lower send-PMTU feedback in both directions. The continuation's host receive sizing and the connected-network note are covered separately at1191-024/025.
    //# Moreover, doing this prevents PMTU Discovery from discovering PMTUs larger than 576, so hosts SHOULD no longer lower the value they send

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3.1
    //= reason=Managed connections send the MSS this paragraph describes. T13 supplies the host capacity: Host::reassembly_capacity states, per family and per Host context, EMTU_R (RFC 1122 section 3.3.2: the largest complete IP datagram, header included, that the configured, storage-backed reassembly engine accepts) and MMS_R (EMTU_R - 20 for IPv4, EMTU_R - 40 for IPv6). This paragraph calls the largest reassemblable datagram MMS_R, so its host MMS_R-40 is EMTU_R - 40, that is RFC 1122's MMS_R less TCP's 20-octet header for IPv4; the TCP payload unit (MSS) differs from both EMTU_R and MMS_R. T16 derives the managed receive MSS inside every Host factory transaction (active, Fast Open, passive child and TIME-WAIT replacement): Host::receive_ip_capability takes the least of EMTU_R (no term while reassembly is disabled), the largest live link enabled for the family at the smaller of its current MTU and physical receive capacity (the permitted maximum connected-link choice: a multi-homed Host counts its largest link, not the selected route's) and the family wire limit, less the IP and TCP base headers, so 65495 is offered exactly when an actual 65535-octet IPv4 link and matching reassembly support it; only user and advertised caps reduce it, a discovered send PMTU never does, and the offer is frozen once committed in its SYN or SYN-ACK. Host factory tests (ntcp-host src/tests/receive_capability.rs) cover both families, unequal links with per-link family enablement, link addition, removal and MTU change, new listener children after a topology change, separate contexts and source replacement, reassembly below and above the links and disabled, physical capacity below a link MTU, the 65535-octet IPv4 link and rejection without a capability. The supplied managed embeddings keep no static receive sizing: native SYN and SYN-ACK offers follow the Host's link (ntcp-socket packet_tests.rs) and tun_echo's equal Host::receive_ip_capability (tun_echo_pmtu_tests.rs). On the wire, the integration/rfc_host mss case's production-factory driver (src/bin/two_link.rs) owns two TUNs of unequal MTU with genuine reassembly and routes over the smaller: in both families the captured SYN-ACK and SYN offers over the smaller link equal the larger link's derivation, also for connections opened after real downstream PTBs lowered the send PMTU. Raw Endpoints keep their documented caller-supplied receive limits as an explicit legacy contract, on which this closure does not rest. The optional link-derived choice is not itself a required feature.
    //# in the MSS option. The MSS option should be 40 octets less than the size of the largest datagram the host is able to reassemble (MMS_R, as defined in [1]); in many cases, this will be the architectural limit of 65495 (65535 - 40) octets. A host MAY send an MSS value derived from the MTU of its connected network (the maximum MTU over its connected networks, for a multi-homed host); this should not cause problems for PMTU Discovery, and may dissuade a broken peer from sending enormous datagrams.
    fn ack_timeout_floor(&self) -> u64 {
        self.timebase
            .ticks_from_us(self.delayed_ack_us.min(ACK_TIMEOUT_FLOOR_US))
    }

    fn initial_path_bound(&self, mtu: u32, ipv4: bool, send_ip_payload_limit: u16) -> u32 {
        let header = if ipv4 { 20 } else { 40 };
        let floor = min_mtu(ipv4);
        mtu.min((u32::from(send_ip_payload_limit) + header).max(floor))
            .min((u32::from(self.mss) + header + 20).max(floor))
    }

    pub(crate) fn valid_pacing(&self) -> bool {
        self.pacing.is_none_or(|p| {
            p.rate_gain_percent != 0
                && p.max_bytes_per_second != Some(0)
                && p.max_burst_segments != 0
                && p.max_burst_segments.checked_mul(self.mss as u32).is_some()
        })
    }

    pub(crate) fn valid_timestamp_timebase(&self) -> bool {
        self.timebase.valid()
    }

    pub(crate) fn packetization_mtu_floor(&self, ipv4: bool) -> u32 {
        if ipv4 {
            68
        } else {
            // Administrative limits must still fit the IPv6 header, enabled
            // TCP options and the same minimum data budget as normal output.
            40 + 20 + u32::from(self.timestamps) * 12 + u32::from(self.sack) * 12 + 8
        }
    }

    pub(crate) fn minimum_send_budget(&self) -> u16 {
        if self.timestamps && self.sack {
            44
        } else if self.timestamps {
            40
        } else if self.sack {
            32
        } else {
            28
        }
    }
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            send_capacity: 65536,
            receive_capacity: 65536,
            // Linux's tcp_wmem[0] and tcp_rmem[0], PAGE_SIZE.
            send_capacity_min: 4096,
            receive_capacity_min: 4096,
            // Below any initial size: each direction stays fixed at the
            // initial size a configuration chooses, so that one which sets
            // only `send_capacity` or `receive_capacity` is not tuned.
            send_capacity_max: 0,
            receive_capacity_max: 0,
            mss: 1460,
            user_mss: None,
            advertised_mss: None,
            pmtud: None,
            receive_ip_payload_limit: u16::MAX,
            send_ip_payload_limit: u16::MAX,
            nagle: true,
            ecn: true,
            ecn_initiate: true,
            recovery_algorithm: RecoveryAlgorithm::default(),
            congestion_algorithm: CongestionAlgorithm::default(),
            cubic_hystart: true,
            cubic_fast_convergence: true,
            initial_window: InitialWindow::default(),
            abort_with_ack: false,
            fast_open_early_response: false,
            output_group_flush: false,
            timestamps: false,
            timestamp_granularity: TimestampGranularity::default(),
            timebase: CallerTimebase::default(),
            timestamp_bytes_per_tick: (1 << 30) - 1,
            sack: false,
            rack: false,
            prr: false,
            prr_pacing: true,
            pacing: None,
            tlp: false,
            tlp_timer_margin_us: 2_000,
            peer_max_ack_delay_us: 499_999,
            rto_min_us: 1_000_000,
            retransmit_beyond_window: false,
            delayed_ack_us: 200_000,
            adaptive_ack: false,
            coalesce_read_window_updates: true,
            challenge_ack_limit: 100,
            challenge_ack_interval_us: 1_000_000,
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
            //= reason=Default R2; applications may override the per-connection timeout.
            //# The value of R2 SHOULD correspond to at least 100 seconds (SHLD-11).
            user_timeout_us: 300_000_000,
            time_wait_us: 120_000_000,
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
            //# If keep-alives are included, the application MUST be able to turn them
            //# on or off for each TCP connection (MUST-24), and they MUST default to
            //# off (MUST-25).
            keepalive: None,
            tcp_checksum_offload: false,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Tuple {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

/// A canonical tuple with the link that scopes it. The zone is present
/// exactly when either address is IPv6 link-local, whose identity is only
/// meaningful on one link (RFC 4007 section 6), so identical link-local
/// address and port pairs on two links are two connections. Unscoped tuples
/// carry no zone and keep their exact identity.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ScopedTuple {
    pub(crate) tuple: Tuple,
    pub(crate) zone: Option<ntcp_path::LinkId>,
}
impl ScopedTuple {
    /// `None` unless `zone` is present exactly when an address of `tuple`
    /// is IPv6 link-local.
    pub fn new(tuple: Tuple, zone: Option<ntcp_path::LinkId>) -> Option<Self> {
        (needs_zone(tuple) == zone.is_some()).then_some(Self { tuple, zone })
    }
    pub const fn tuple(self) -> Tuple {
        self.tuple
    }
    pub const fn zone(self) -> Option<ntcp_path::LinkId> {
        self.zone
    }
    // The identity of a raw (unmanaged) tuple, whose addresses have no link
    // authority: never scoped.
    pub(crate) const fn unscoped(tuple: Tuple) -> Self {
        Self { tuple, zone: None }
    }
}

pub(crate) fn link_local(address: core::net::IpAddr) -> bool {
    matches!(address, core::net::IpAddr::V6(ip) if ip.is_unicast_link_local())
}

pub(crate) fn needs_zone(tuple: Tuple) -> bool {
    link_local(tuple.local.ip()) || link_local(tuple.remote.ip())
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum LossTimer {
    Rack,
    Pto,
    Rto,
    Zwp,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum State {
    Closed,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

// Core diagnostics, not a platform TCP_INFO ABI. Windows and queues use bytes;
// times use microseconds. Counts identify original successful data segments:
// split intervals retain their identity. SACK counts require complete delivery;
// loss/retransmission counts include outstanding fragments. SACKed data remains
// unacked until cumulative ACK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportInfo {
    pub state: State,
    pub recovery: bool,
    // Active ECN congestion-response epoch, not negotiation or pending CWR output.
    pub ecn_response: bool,
    pub loss: bool,
    // False only after explicit diagnostic abandonment; capacity-backed production flights retain every byte interval.
    pub ledger_valid: bool,
    pub timestamps_negotiated: bool,
    pub sack_negotiated: bool,
    pub window_scaling_negotiated: bool,
    // Effective peer/local shifts, zero when window scaling was not negotiated.
    pub send_window_scale: u8,
    pub receive_window_scale: u8,
    // Bilateral setup permitting ECN sending, independent of the CWR epoch.
    pub ecn_negotiated: bool,
    // Initial handshake acknowledged a positive prefix actually sent in SYN.
    pub syn_data_acked: bool,
    // Active: initial handshake ACK covers the entire original SYN payload.
    // Passive: authenticated early data has been acknowledged on the wire.
    // Linux TCPI_OPT_SYN_DATA excludes partial active-open progress.
    pub syn_data_fully_acked: bool,
    // Saturating one-shot ACK/SACK delivery of queued packetization units,
    // including SYN/standalone FIN, not bytes or every physical retry copy.
    // Resegmentation updates unit boundaries; repeated SACK/ACK cannot renew credit.
    pub delivered_segments: u64,
    // False only after diagnostic ledger/inference abandonment. Partial
    // retransmission and mixed prior SACK credit keep exact delivery units.
    // Recovery's ledger_valid is independent and can remain true.
    pub delivered_segments_valid: bool,
    pub unacked: u32,
    pub sacked: u32,
    // Original loss attribution persists through retransmission until delivery.
    pub lost: u32,
    // Outstanding, non-lost retransmissions, excluding SACKed retransmissions.
    pub retransmitted: u32,
    // Cumulative over the connection's life: segments sent carrying
    // retransmitted sequence space, as LossCounters::retransmitted_segments
    // counts them: Linux's tcpi_total_retrans.
    pub total_retrans: u64,
    pub reordering: u32,
    // Saturating observed reordering detections for never-retransmitted
    // original data. SACK and cumulative hole filling each count once per
    // ACK; interval splits and repeated advice add no events. Separate DSACK
    // adaptation and non-SACK duplicate-ACK heuristics are not counted.
    pub reordering_events: u64,
    // Local resource timer attempts, independent of wire transmission and RTO.
    pub resource_probes: u32,
    pub rto_backoff: u32,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub mss: u32,
    // Current observed incoming full-segment payload estimate, not the peer MSS offer.
    pub received_mss: u32,
    // Receive MSS offer, without TCP option overhead or the peer's send limit.
    pub advertised_mss: u32,
    // Largest accepted peer window, in bytes; useful for bounded host batching.
    pub max_send_window: u32,
    pub rtt_us: Option<u64>,
    // Windowed minimum of accepted RTT samples, in microseconds. None means
    // no sample; a measured zero remains Some(0). Sampling, not querying,
    // ages the minimum as in the RACK estimator.
    pub min_rtt_us: Option<u64>,
    pub rttvar_us: u64,
    pub rto_us: u64,
    // Queued payload not yet first-transmitted; SYN/FIN and retransmissions excluded.
    pub notsent_bytes: usize,
    // Elapsed caller-clock milliseconds since establishment or last newly accepted
    // payload (including out-of-order bytes); ACKs, FINs and duplicates do not reset it.
    pub last_data_recv_ms: u32,
    // Pending payload/FIN time, including the mutually exclusive limited intervals.
    pub busy_time_us: u64,
    pub rwnd_limited_us: u64,
    // Actual byte-buffer backpressure, not Linux skb memory accounting.
    pub sndbuf_limited_us: u64,
    // Send usage, what writes are admitted against: the queued payload plus
    // a ledger entry's bytes for each entry it takes beyond
    // ceil(queued / MSS), the full-size segments it needs (short segments
    // and splits). Equal to the queued payload for full-size traffic.
    pub send_used: usize,
    pub send_capacity: usize,
    // Ceiling on unacknowledged plus queued payload: send_capacity rounded
    // down to whole segments for a managed connection. send_used may exceed
    // it after it shrinks; those bytes stay queued.
    pub send_space: usize,
    pub receive_used: usize,
    pub receive_capacity: usize,
    // This connection's share of Endpoint::buffer_bytes: what its buffers
    // and records hold allocated now, and the receive memory it keeps
    // charged for its next data (at most RECEIVE_FORWARD).
    pub buffer_charge: usize,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CloseReason {
    Normal,
    Reset,
    Aborted,
    TimedOut,
    NetworkError,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NetworkError {
    SoftUnreachable,
    HardUnreachable,
    TimeExceeded,
    ParameterProblem,
    SourceQuench,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    WouldBlock,
    InvalidState,
    InvalidArgument,
    NoMemory,
    OutputTooSmall,
    TimeWentBackwards,
    AmbiguousTimeJump,
    TimestampBudgetExceeded,
    Wire(wire::WireError),
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct ConnectionEvents {
    pub connected: bool,
    pub readable: bool,
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.3
    //# A TCP receiver MAY pass a received PSH bit to the application layer
    //# via the PUSH flag in the interface (MAY-17), but it is not required
    //# (this was clarified in RFC 1122, Section 4.2.2.2).
    pub pushed: bool,
    pub writable: bool,
    pub acknowledged: Option<u64>,
    pub half_closed: bool,
    pub closed: Option<CloseReason>,
    pub urgent: Option<u64>,
    pub retransmission_warning: bool,
    pub network_error: Option<NetworkError>,
    // One notification per connection, coalesced in the existing bounded event queue.
    pub invalid_window_scale: Option<u8>,
    // A TX timestamp observation became ready to take with next_tx_timestamp.
    pub tx_timestamps: bool,
}

use crate::connection_events::{PendingEvents, Signal};

#[cfg(test)]
impl ConnectionEvents {
    pub(crate) fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

#[inline]
fn first_timer(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        _ => a.or(b),
    }
}

fn due(deadline: Option<Instant>, now: Instant) -> bool {
    deadline.is_some_and(|deadline| now >= deadline)
}

// RFC 1191 section 6.4: the greatest multiple of the segment size in use
// not above the sender's buffer space, so no partial segment is left over.
// A legal buffer below one segment keeps its whole capacity: the literal
// multiple, zero, would deadlock it, and the peer and congestion windows
// still bound what is outstanding.
// The smallest window scale shift whose largest window holds `space` bytes,
// at most 14 (RFC 7323 section 2.3).
fn window_scale(space: usize) -> u8 {
    (0..=14)
        .find(|&shift| space <= (65535usize << shift))
        .unwrap_or(14)
}

// Ledger storage a drained connection keeps: one page, as Linux's
// sk_mem_reclaim leaves a socket less than PAGE_SIZE of sk_forward_alloc.
// The first write's ledgers (2 * 10 + SPARE entries, 2.2 KB) fit in it.
pub(crate) const LEDGER_RESERVE: usize = 4096;

// The least send ring storage a write allocates, and what a drained
// connection keeps: one page, as Linux charges send memory in whole pages
// (__sk_mem_schedule, sk_mem_pages) and sk_mem_reclaim leaves a socket
// less than a page of sk_forward_alloc. The ring holds a payload byte and
// a mark byte per queued byte, so this is 2048 queued bytes: a
// request/response connection's 600-byte responses reallocate nothing.
pub(crate) const SEND_RING_RESERVE: usize = 4096;

// The most receive memory a connection keeps charged beyond its receive
// queue's storage (`settle_receive_charge`): Linux's SK_MEM_QUANTUM, one
// page. It holds the next request's frame of a request/response stream.
pub(crate) const RECEIVE_FORWARD: usize = 4096;

// Minimum number of segments used when sizing a send ledger.
const LEDGER_INITIAL_SEGMENTS: usize = 10;

fn rounded_send_space(capacity: usize, quantum: usize) -> usize {
    if capacity < quantum {
        capacity
    } else {
        capacity / quantum * quantum
    }
}

// One initial/restart burst, not a duplicate original-transmission ledger.
#[derive(Clone, Copy, Debug)]
struct IwEpoch {
    start: Seq,
    end: Seq,
    // Probe ACKs cannot validate the ordinary restart flight. Its first byte
    // is recorded separately from the complete (possibly probe-led) range.
    fresh_start: Option<Seq>,
    bytes: u32,
    open: bool,
    lost: bool,
}

#[derive(Copy, Clone, Debug)]
struct LocalResource {
    retry_at: Option<Instant>,
    epoch: Option<Instant>,
}

#[derive(Copy, Clone, Debug)]
struct SackRecovery {
    // All sequence markers are exclusive, unlike the RFC's inclusive octets.
    recovery_point: Seq,
    high_rxt: Seq,
    rescue_rxt: Option<Seq>,
    entry_pending: bool,
    pipe: u32,
}

struct DeferredSyn {
    received_at: Instant,
    urgent: Option<u64>,
}

// Sentinel for an unpopulated `rcv_memory_limit` cache. Valid receive
// capacities are bounded by `65535 << 14`, so `usize::MAX` never matches.
const RCV_MEMORY_LIMIT_UNSET: (usize, usize) = (usize::MAX, 0);

// A fresh scalar packet offered with its owner exclusively borrowed. RACK
// and the PTO timer learn of the selection together when the device returns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SelectedOutput {
    pub total_len: usize,
    pub written_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub keepalive_garbage: bool,
}

#[derive(Clone, Copy)]
struct OutputMode {
    stream: bool,
    offered: bool,
    ack_only: bool,
}

enum PlanSource {
    General,
    // The entire nonempty unsent tail fits the path and contains a PUSH mark.
    SinglePushedTail,
}

// One output as selection planned it, before it is encoded: the segment's
// sequence, payload and flags, its options and timestamp credit, and the
// output obligations and recovery choices its commit settles.
#[derive(Clone, Copy, Debug, PartialEq)]
struct OutputPlan {
    segmentation: Option<crate::TransmitSegmentation>,
    keepalive_garbage: bool,
    idle_before_send: bool,
    startup_room: u32,
    reset: Option<(Seq, bool)>,
    challenge: bool,
    syn: bool,
    retransmit: bool,
    probe: bool,
    urgent_probe: bool,
    tlp: bool,
    keepalive: bool,
    tick: u64,
    options: wire::Options,
    option_len: usize,
    sack_offer: bool,
    timestamp: Option<(u32, u32)>,
    response_syn: bool,
    fast_open_option: Option<wire::FastOpenCookie>,
    sack_option_len: usize,
    sack_first: Option<(u32, u32)>,
    sack_limited: bool,
    tick_bytes: u32,
    timestamp_credit: u32,
    wire_mss: usize,
    repair_packet_mss: usize,
    burst_push: bool,
    sack_segment: Option<(Seq, Seq, bool, bool)>,
    seq: Seq,
    flags: u8,
    count: usize,
    pmtu_probe: Option<(u32, usize, usize)>,
    new_fin: bool,
    retransmitted: bool,
    ptb_repair: bool,
}

pub(crate) struct StreamRecord {
    start: Seq,
    end: Seq,
    // Queued bytes past this selection, while the offer holds its owner.
    unsent: u32,
    data_ack: bool,
    window: u16,
    received_syn_data_acked: bool,
}

pub(crate) enum FreshGroupPlanOutcome {
    Unavailable,
    Empty,
    Ready(FreshGroupPlan),
}

pub(crate) struct FreshGroupPlan {
    pub(crate) start: Seq,
    pub(crate) end: Seq,
    pub(crate) offset: usize,
    pub(crate) payload_len: usize,
    pub(crate) wire_mss: usize,
    pub(crate) segments: usize,
    pub(crate) header_len: usize,
    pub(crate) header: wire::Header,
    pub(crate) unsent: usize,
    pub(crate) tick: u64,
    pub(crate) tick_bytes: u32,
    pub(crate) timestamp: bool,
    pub(crate) idle_before_send: bool,
    pub(crate) initial_burst: bool,
    pub(crate) pacing_interval: Option<u128>,
    pub(crate) data_ack: bool,
    pub(crate) received_syn_data_acked: bool,
    pub(crate) push_at_end: bool,
    pub(crate) ecn: u8,
    pub(crate) flags: u8,
    pub(crate) window: u16,
}

impl StreamRecord {
    pub(crate) fn has_data(&self) -> bool {
        self.start != self.end
    }

    // A device refusal needs the complete selected departure for the usual
    // reservation and retry. An original has no retransmission, probe,
    // partial GSO, or control-packet state to save before the offer.
    // Each consumer uses the departure fields its kind of submission needs.
    #[inline(always)]
    fn departure(&self, owner: &Connection, now: Instant) -> Departure {
        let data = self.has_data();
        Departure {
            fresh_data: data,
            stream: data,
            tlp: data,
            start: self.start.0,
            payload: self.end.distance_from(self.start) as usize,
            selected_at: now,
            data_ack: self.data_ack,
            received_syn_data_acked: self.received_syn_data_acked,
            syn_timestamp: owner.timestamps.then(|| owner.timestamp_value(now)),
            rto: data && owner.rto_deadline.is_none(),
            rto_head: self.start == owner.snd_una,
            prior_rto_deadline: owner.prior_rto_deadline(self.start),
            timeout_recovery: owner.sack_post_rto.is_some() || owner.consecutive_timeouts != 0,
            ..Departure::default()
        }
    }
}

// Window information from before the ACK changed flight or sender state.
struct AckWindow {
    prior: u32,
    offered: u32,
    update: bool,
    was_blocked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendWriteKind {
    Copy,
    Shared { new_entries: usize },
}

struct SharedConfigInner {
    refs: core::sync::atomic::AtomicUsize,
    value: ConnectionConfig,
}

// Fallibly allocated reference-counted immutable configuration shared across
// all connections on an Endpoint that use the same ConnectionConfig.
pub(crate) struct SharedConfig {
    ptr: core::ptr::NonNull<SharedConfigInner>,
}

// SAFETY: `ConnectionConfig` is `Send + Sync` and refcounts use atomic ops.
unsafe impl Send for SharedConfig {}
// SAFETY: `ConnectionConfig` is `Send + Sync` and refcounts use atomic ops.
unsafe impl Sync for SharedConfig {}

impl SharedConfig {
    pub(crate) fn try_new(value: ConnectionConfig) -> Result<Self, Error> {
        let layout = core::alloc::Layout::new::<SharedConfigInner>();
        // SAFETY: `SharedConfigInner` is non-zero sized.
        let raw = unsafe { alloc::alloc::alloc(layout) }.cast::<SharedConfigInner>();
        let Some(ptr) = core::ptr::NonNull::new(raw) else {
            return Err(Error::NoMemory);
        };
        // SAFETY: `ptr` is freshly allocated and properly aligned for `SharedConfigInner`.
        unsafe {
            ptr.as_ptr().write(SharedConfigInner {
                refs: core::sync::atomic::AtomicUsize::new(1),
                value,
            });
        }
        Ok(Self { ptr })
    }
}

impl Clone for SharedConfig {
    #[inline]
    fn clone(&self) -> Self {
        // SAFETY: `self.ptr` stays alive while `self` exists.
        unsafe {
            self.ptr
                .as_ref()
                .refs
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        Self { ptr: self.ptr }
    }
}

impl Drop for SharedConfig {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `alloc` for `SharedConfigInner`.
        unsafe {
            if self
                .ptr
                .as_ref()
                .refs
                .fetch_sub(1, core::sync::atomic::Ordering::Release)
                == 1
            {
                core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
                core::ptr::drop_in_place(self.ptr.as_ptr());
                alloc::alloc::dealloc(
                    self.ptr.as_ptr().cast::<u8>(),
                    core::alloc::Layout::new::<SharedConfigInner>(),
                );
            }
        }
    }
}

impl core::ops::Deref for SharedConfig {
    type Target = ConnectionConfig;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        // SAFETY: `self.ptr` stays valid and immutable while shared.
        unsafe { &self.ptr.as_ref().value }
    }
}

#[cfg(test)]
impl core::ops::DerefMut for SharedConfig {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: if refs > 1 we clone into a unique inner before returning `&mut`.
        unsafe {
            if self
                .ptr
                .as_ref()
                .refs
                .load(core::sync::atomic::Ordering::Acquire)
                != 1
            {
                let unique = Self::try_new(self.ptr.as_ref().value.clone())
                    .expect("test config clone allocation failed");
                *self = unique;
            }
            &mut self.ptr.as_mut().value
        }
    }
}

#[cfg(test)]
impl From<SharedConfig> for ConnectionConfig {
    fn from(shared: SharedConfig) -> Self {
        (*shared).clone()
    }
}

impl core::fmt::Debug for SharedConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        (**self).fmt(f)
    }
}

// Cold connection state allocated once fallibly beside the hot `Connection`.
// Kept off the established in-order RX/TX/ACK cache lines.
pub(crate) struct ConnectionCold {
    repair_undo: Option<ReservationUndo>,
    pub(crate) managed_path: Option<crate::PreparedPath>,
    pub(crate) managed_results: crate::endpoint::ManagedResults,
    pub(crate) last_departure: Option<Departure>,
    ptb: PtbRepair,
    pmtud: Option<crate::pmtud::Pmtud>,
    pub(crate) tx_timestamps: TxTimestamps,
    pub(crate) rx_timestamps: RxTimestamps,
    input_timestamps: RxPacketTimestamps,
    tuple: Tuple,
    zone: Option<ntcp_path::LinkId>,
    pacer: Pacer,
    pacing_deadline: Option<Instant>,
    fast_open: Option<wire::FastOpenCookie>,
    // A crossing SYN's locally issued response never replaces our peer cookie.
    fast_open_response: Option<wire::FastOpenCookie>,
    pub(crate) fast_open_learned: Option<(Option<wire::FastOpenCookie>, Option<u16>)>,
    fast_open_initial: usize,
    fast_open_client_policy: crate::FastOpenClientPolicy,
    fast_open_response_committed: bool,
    // Physical option provenance is independent of early-send authorization.
    fast_open_option_sent: bool,
    pub(crate) fast_open_early: bool,
    pub(crate) fast_open_peer_reset: bool,
    fast_open_write_pending: bool,
    deferred_tfo_push: bool,
    deferred_syn: Option<DeferredSyn>,
    // First actually stored authenticated SYN byte, independent of reads and
    // active/passive open role. Its exclusive ACK is sufficient departure proof.
    received_syn_data_start: Option<Seq>,
    // Physical SYN acceptance, separate from attempted/queued Fast Open data.
    syn_payload_sent: usize,
    // When the SYN last left: the departure its acknowledgment delivers,
    // which RACK, tracking payload only, does not record.
    syn_sent_at: Option<Instant>,
    // Inclusive wire TSval bounds from accepted active-open SYNs, not selection.
    syn_timestamp_range: Option<(u32, u32)>,
    syn_retransmissions: u32,
    committed_syn_retransmissions: u8,
    handshake_retransmission_limit: Option<NonZeroU8>,
    syn_window: u16,
    peer_mss: u16,
    // Managed only: the MSS of the Host's receive capability derived when
    // this connection was constructed, kept so that a user MSS set before
    // the SYN commits composes with it.
    receive_capability: Option<u16>,
    send_mss_limit: u16,
    iss: Seq,
    irs: Option<Seq>,
    passive_open: bool,
    syn_data_acked: bool,
    syn_data_fully_acked: bool,
    syn_delivered: bool,
    syn_committed: bool,
    syn_loss_detected: bool,
    invalid_scale_reported: bool,
    fin_sequence: Option<Seq>,
    fin_sent_at: Option<Instant>,
    fin_delivered: bool,
    // Distinguish standalone FIN from data+FIN even at the same caller instant.
    fin_standalone: bool,
    fin_needs_separate_credit: bool,
    time_wait_deadline: Option<Instant>,
    reset_echo: Option<u32>,
    reset_reply: bool,
    sack_fallback: Option<Seq>,
    sack_data_turn: bool,
    // Retain a retransmitted probe at equality until DSACK/duplicate ACK or
    // an ACK beyond its end resolves the RFC 8985 section 7.4.2 ambiguity.
    tlp_end: Option<(Seq, Seq, bool)>,
    tlp_flight: Option<Seq>,
    iw_epoch: Option<IwEpoch>,
    iw_started: bool,
    iw_fallback: bool,
    iw_setup_loss: bool,
    retransmit_burst: Option<(Seq, u32)>,
    // Earlier no-SACK delivery estimates, consumed only by real data ACKs.
    // Independent of Limited Transmit grants and recovery's PRR counters.
    growth_dupack_bytes: u32,
    // Independent of RTT sampling and loss RTO backoff: (flight end, interval).
    ecn_backoff: Option<(Seq, u64)>,
    ecn_ce_end: Option<Seq>,
    shrink_unanswered_since: Option<Instant>,
    keepalive_probes: u32,
    keepalive: Option<KeepaliveConfig>,
    challenge_ack_start: Option<Instant>,
    challenge_ack_sent: u32,
    rcv_up: Option<u64>,
    local_resource: Option<LocalResource>,
    last_pmtu_output: Option<(Seq, Seq)>,
    // The intent of the PLPMTUD probe `last_departure` sends, if it is one.
    pub(crate) last_discovery: Option<crate::DiscoveryIntent>,
    // Optional timing evidence, separate from the retained output obligation.
    reserved_ledger: Option<crate::rack::DepartureSelection>,
    reserved_retransmit_counts: Option<crate::rack::Counts>,
    user_mss: Option<u16>,
    config_mss: u16,
    receive_ip_payload_limit: u16,
    initial_window: InitialWindow,
    pmtud_policy: Option<crate::PmtudPolicy>,
    route_advice_pending: bool,
    send_ptb_charged: usize,
    // Loss events the endpoint has not yet taken into its LossCounters, at
    // the connection's refresh or reclaim.
    pub(crate) loss_events: crate::LossCounters,
    // Segments sent carrying retransmitted sequence space, over the
    // connection's life (`TransportInfo::total_retrans`).
    total_retrans: u64,
    // What the receive memory rules did, for the Endpoint to take.
    pub(crate) receive_events: crate::memory::ReceiveMemoryEvents,
    send_min: usize,
    // The ceiling autotuning raises the send limit to.
    send_max: usize,
    // Linux's tcp_rmem[0]: receive memory always granted under pressure.
    receive_min: usize,
    receive_max: usize,
    // Dynamic right-sizing, Linux's rcvq_space: the most the application
    // read in one receiver RTT, and where (in bytes read) the current measure began.
    rcvq_space: usize,
    rcvq_seq: u64,
}

// Laid out as Linux groups tcp_sock into cache-line groups: the hot fields an
// established connection reads on every in-order RX, TX, ACK, read, and write
// come first, followed by the hot engines (`RttEstimator`, `SendBuffer`,
// `RxQueue`, `Rack`, `Congestion`), while all cold/exceptional state lives
// behind `cold: Box<ConnectionCold>` and immutable config is shared via
// `config: SharedConfig`.
#[repr(C, align(64))]
pub(crate) struct Connection {
    // --- Hot core state (leading cache lines) ---
    config: SharedConfig,
    pub(crate) cold: Box<ConnectionCold>,
    now: Instant,
    // Cumulative ACK retirement updates these with the send-buffer head.
    acknowledged: u64,
    send_base: Seq,
    snd_una: Seq,
    snd_nxt: Seq,
    // End of the last new-data segment sent shorter than the MSS (Linux's
    // snd_sml), for Minshall's Nagle test.
    snd_sml: Seq,
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= reason=Send windows use u32; receive_window derives u32 width from Seq-backed advertised_edge.
    //# It is RECOMMENDED that implementations will reserve 32-bit fields for the send
    //# and receive window sizes in the connection record and do all window computations
    //# with 32 bits (REC- 1).
    snd_wnd: u32,
    max_snd_wnd: u32,
    wl1: Seq,
    wl2: Seq,
    last_ack_sent: Seq,
    advertised_edge: Seq,
    // Above this remaining promise a read cannot trigger a coalesced update.
    read_window_cutoff: u32,
    // Linux's rcv_ssthresh: the most window a tuned receive direction
    // offers from RCV.NXT while it learns what the connection needs. It
    // starts at the initial size and rises with the data received
    // (`grow_window`) toward window_clamp, the limit DRS raises: here
    // `receive_capacity`. u32::MAX for a fixed or locked direction.
    rcv_ssthresh: u32,
    mss: usize,
    // The usable space rounds the send limit down to a whole send quantum.
    // Both can change independently (autotuning, negotiation and path MTU).
    send_space: usize,
    send_capacity: usize,
    receive_capacity: usize,
    received_read: u64,
    received_total: u64,
    receive_used: usize,
    // Set by the Endpoint for each input with text: MAX if the entire
    // frame fits the budget, otherwise the exact room for a trimmed frame
    // and any prune. Only the current input may schedule against it.
    pub(crate) receive_room: usize,
    send_entries_charged: usize,
    // Queue storage at the last settlement. Admission can run while the
    // current queue still holds an unsettled frame.
    receive_settled_storage: usize,
    // Total receive charge in the Endpoint's budget. The excess over
    // receive_settled_storage is the queue's prepaid forward allocation.
    receive_charged: usize,
    // Source and destination are fixed for the life of the connection.
    pub(crate) ip: IpMetadata,
    pseudo_header: wire::PseudoHeader,
    wire_ports: u32,
    // The managed path's packet budget after its complete IP header.
    managed_ip_payload_budget: u32,
    send_ip_payload_limit: u16,
    ip_header_len: u16,
    input_segment_size: Option<core::num::NonZeroU16>,
    ts_recent: u32,
    ts_latest: u32,
    timestamp_offset: u32,
    timestamp_bytes: u32,
    ts_recent_at: Instant, // Last R3/handshake refresh; pending ACKs do not extend PAWS age.
    timestamp_tick: u64,
    last_timestamp_sent_at: Option<Instant>,
    last_received: Instant,
    last_data_received: Instant,
    // Successful data output only; ACKs and keepalives do not restart data-idle time.
    last_sent: Instant,
    progress_at: Instant,
    // Immutable peer delayed-ACK budget in caller ticks, beside the clock PTO reads.
    peer_max_ack_delay_ticks: u64,
    user_timeout_us: u64,
    // Caller ticks retain sub-microsecond fractions across state transitions.
    // Busy ticks start at zero and count disjoint intervals through `self.now`.
    // Thus adding `next - self.now` to the busy total yields at most `next`.
    transport_ticks: [u64; 3],
    ack_ato: u64,
    // Validated, immutable delayed-ACK bounds in the socket's caller clock.
    // Both are below half a second, even in nanosecond units.
    ack_floor: u32,
    ack_max: u32,
    unacked_bytes: u32,
    ack_deadline: Option<Instant>,
    // The boolean distinguishes the establishment seed from the first data sample.
    ack_receive: Option<(Instant, bool)>,
    // Unarmed RFC 6298 reference expiration, retained for PTO cap/fallback.
    rto_deadline: Option<Instant>,
    tlp_deadline: Option<Instant>,
    loss_timer: Option<(LossTimer, Instant)>,
    // Exact minimum of the selected loss, SWS and transport user timers
    // after stream timer arming. None requests the general calculation.
    send_deadline: Option<Option<Instant>>,
    sample: Option<(Seq, Instant)>,
    // Earliest eligible departure. Zero admits every local send instant.
    rtt_sample_after: Instant,
    // First clock instant at which an RTT or timestamp sample can have
    // aged by a serial half-range. New samples can only move it later.
    sample_review: Instant,
    rcv_rtt_time: Option<Instant>,
    // The receiver's RTT estimate, Linux's rcv_rtt_est: eight times the
    // smoothed microseconds, 0 before the first sample; the sequence that
    // ends the window being timed and when its timing began
    // (`rcv_rtt_time`); the last TSecr seen (rcv_rtt_last_tsecr).
    rcv_rtt_us8: u32,
    rcv_rtt_seq: Seq,
    rcv_rtt_last_tsecr: u32,
    // Linux's scaling_ratio, as an exact ratio (payload, truesize) of the
    // last in-order segment that changed the receive MSS estimate
    // (tcp_measure_rcv_mss): how much window the receive memory backs.
    // 1:1 until then (Linux starts at 1:2, TCP_DEFAULT_SCALING_RATIO: n0bw
    // decision Q2, as buffer sizes are configured in window bytes, D2).
    rcv_scaling: (u32, u32),
    // The ratio that turns window_clamp into the receive memory limit
    // (Linux's sk_rcvbuf, `receive_limit`): Linux's 1:2 until the same
    // measurement sets it to `rcv_scaling` (n0bw decision Q2), so the
    // frames of a window offered before then have room for their overhead.
    rcv_limit_scaling: (u32, u32),
    // Window clamp and corresponding byte limit at the measured scaling.
    rcv_memory_limit: core::cell::Cell<(usize, usize)>,
    received_mss: crate::receive_metadata::ReceiveMss,
    pub(crate) last_output_range: Option<TxStreamRange>,
    events: PendingEvents,
    state: State,
    // Why the segment input last took was discarded, for the Endpoint to
    // take and record: Linux's tcp_rcv_state_process returns its reason.
    pub(crate) dropped: Option<crate::DropReason>,
    reason: Option<CloseReason>,
    local_scale: u8,
    peer_scale: u8,
    ack_quick: u8,
    duplicate_acks: u8,
    last_output_ecn: u8,
    unacked_segments: u8,
    // --- Hot status & cold-gate booleans (packed contiguously) ---
    scaling: bool,
    timestamps: bool,
    sack_send: bool,
    sack_receive: bool,
    handshake_complete: bool,
    send_issued: bool,
    shutdown: bool,
    read_closed: bool,
    // Set where any connection state that keeps an ACK off process_ack's
    // in-order path can begin (`in_order_state`: our FIN, SACK ranges,
    // recovery, PRR, ECN response, a loss probe); cleared only by the
    // in-order gate once none holds. While clear, the gate tests only the
    // segment's own terms and the RACK ledger.
    slow_path: bool,
    // Set wherever this connection leaves work for Endpoint::refresh to
    // take: the flags and counters `refresh_work_held` reads. The refresh
    // that takes them settles it, so the refresh of a connection with
    // nothing pending skips the walk over them.
    refresh_work: bool,
    // An abort, reset, timeout or hard error left the send queue and
    // ledgers for Endpoint::refresh to free (`purge_send_queue`), which
    // needs the owner's TxPool.
    send_purge_pending: bool,
    // Storage grows only on admission. An ordinary refresh needs to
    // inspect a drained queue for reclamation only above its reserve.
    large_send_ring: bool,
    large_ledgers: bool,
    send_backpressured: bool,
    // Whether a write's storage growth was refused by the buffer budget or
    // the allocator, as Linux's tcp_sendmsg finds sk_wmem_schedule fail and
    // waits in sk_stream_wait_memory. Until memory comes back
    // (`memory_released`) or a later write's growth succeeds, writes take
    // only what the allocated storage holds. Writability ignores it, as
    // tcp_poll does (`stream_writable`).
    send_memory_waiting: bool,
    // Whether memory pressure applies to the send direction
    // (`ConnectionConfig::send_capacity_max`), and the floor it moderates
    // the send limit to (`send_min`).
    send_tuned: bool,
    // An ACK that freed send space for a blocked writer, whose limit
    // (`send_max`) the endpoint may now raise (Linux's tcp_check_space
    // with SOCK_NOSPACE set).
    send_expand_pending: bool,
    // The receive direction's limits, as the send direction's: whether it
    // is tuned and the window_clamp DRS may raise it to (tcp_rmem[2],
    // `receive_max`).
    receive_tuned: bool,
    // Set by the Endpoint for each input: whether its memory is in
    // pressure (tcp_under_memory_pressure), which stops rcv_ssthresh growth.
    pub(crate) memory_pressure: bool,
    pub(crate) receive_memory_low: bool,
    // Flags that select a control packet instead of ordinary stream output.
    syn_pending: bool,
    challenge_ack_pending: bool,
    retx_pending: bool,
    probe_pending: bool,
    keepalive_pending: bool,
    tlp_pending: bool,
    ack_pending: bool,
    // A waiting Fast Open writer can initialize ATO without stream receive history.
    ack_engine_initialized: bool,
    ack_interactive: bool,
    // A segment refused for memory: the next segment sent advertises a zero
    // window, which moves no edge (Linux's ICSK_ACK_NOMEM, tcp_select_window).
    ack_nomem: bool,
    limited_pending: bool,
    ecn_sent_setup: bool,
    ecn_sent_plain: bool,
    ecn_peer_setup: bool,
    ecn_peer_plain: bool,
    ecn_echo: bool,
    ecn_cwr_pending: bool,
    pub(crate) accepted_metadata: bool,
    // Set by the Endpoint for the input of an unaccepted passive child whose
    // listener's accept queue is full: the ACK that would complete the
    // handshake is dropped (TcpListenOverflow), and the child stays in
    // SYN-RECEIVED to retransmit its SYN-ACK.
    pub(crate) hold_establishment: bool,
    // `Endpoint::set_local_transmit_refusals`: fresh selections keep what a
    // synchronous refusal must undo.
    pub(crate) local_refusals: bool,
    tlp_fresh_rtt: bool,
    // A retransmission voided the pending samples (Karn) and no RTT sample
    // has been taken since; with timestamps, an advancing ACK times its echo.
    karn_pending: bool,
    // A substantiated suspend left the next TSval older than what the peer
    // may hold: no further output, and the next timeout service ends this.
    timestamp_ambiguous: bool,
    sws_override: bool,
    cork: bool,
    more: bool,
    nagle: bool,
    // Inline fast-path guards so steady-state RX/TX/ACK/read/write skip `cold`.
    pub(crate) has_tx_timestamps: bool,
    pub(crate) has_rx_timestamps: bool,
    has_syn_data: bool,
    iw_open: bool,
    cold_tx_dirty: bool,
    pub(crate) has_receive_events: bool,
    pub(crate) has_pmtud: bool,
    has_keepalive: bool,
    has_managed_path: bool,
    has_local_resource: bool,
    pub(super) ptb_active: bool,
    initial_pacing_open: bool,
    syn_timed_out: bool,
    sack_omit: bool,
    // Set when any timer outside loss/ACK/SWS/user becomes eligible,
    // including clock-derived pacing and exhausted timestamp credit.
    // Only a deadline calculation that checks them all may clear it.
    rare_timers: core::cell::Cell<bool>,
    receive_mss_offer: u16,
    consecutive_timeouts: u32,
    resource_probes: u32,
    limited_sent: u32,
    // Hot timestamps/deadlines & rare-option fields checked on steady-state
    // RX/ACK/read/write/TX/refresh (kept inline so normal path never derefs `cold`).
    application_progress_at: Instant,
    rcvq_time: Instant,
    persist_interval: u64,
    sws_deadline: Option<Instant>,
    cork_deadline: Option<Instant>,
    keepalive_deadline: Option<Instant>,
    persist_deadline: Option<Instant>,
    persist_unanswered_since: Option<Instant>,
    ecn_pause: Option<Instant>,
    sample_departure: Option<Instant>,
    application_timeout_us: Option<u64>,
    cork_flush: Option<Seq>,
    snd_up: Option<Seq>,
    advertised_snd_up: Option<Seq>,
    limited_end: Option<Seq>,
    sack_guard: Option<Seq>,
    fast_open_retry: Option<(Seq, Seq)>,
    sack_post_rto: Option<(Seq, Seq)>,
    pending_rst: Option<(Seq, bool)>,
    prr: Option<Prr>,
    sack_recovery: Option<SackRecovery>,
    // --- Hot engines ---
    rtt: RttEstimator,
    send: SendBuffer,
    receive: RxQueue,
    rack: Rack,
    scoreboard: Scoreboard,
    congestion: Congestion,
    #[cfg(test)]
    local_tx: Option<TxPool>,
    // Sends every offered stream segment through the general planner, so a
    // test can compare a twin connection that takes the single-segment one.
    #[cfg(test)]
    general_plan_only: bool,
}

#[cfg(test)]
impl core::ops::Deref for Connection {
    type Target = ConnectionCold;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.cold
    }
}

#[cfg(test)]
impl core::ops::DerefMut for Connection {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.cold
    }
}

// The production owner allocates an aligned Connection box per flow.
// Cold state (repair_undo, PTB, PMTUD, timestamps, TFO, handshake,
// managed path, local resource) lives in ConnectionCold while every field
// touched on steady-state normal RX/ACK/read/write/TX stays inline on
// Connection so the ordinary hot path touches zero cold cache lines.
#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    target_os = "linux",
    not(test)
))]
const _: () = {
    use core::mem::{align_of, size_of};
    assert!(align_of::<Connection>() == 64);
    assert!(size_of::<Connection>() == 2752);
};

#[cfg(test)]
impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(mut pool) = self.local_tx.take() {
            self.send.clear_chunks(&mut pool);
            pool.release_tail();
            debug_assert_eq!(pool.live(), 0, "standalone Connection leaked ChunkRefs");
        } else {
            debug_assert!(
                self.send.has_no_chunks(),
                "Endpoint Connection dropped with live ChunkRefs"
            );
        }
    }
}

impl Connection {
    #[cfg(test)]
    pub(crate) fn with_local_tx<R>(&mut self, f: impl FnOnce(&mut Self, &mut TxPool) -> R) -> R {
        extern crate std;
        let mut pool = self
            .local_tx
            .take()
            .expect("standalone Connection method requires local_tx");
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(self, &mut pool)));
        self.local_tx = Some(pool);
        match outcome {
            Ok(value) => value,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    #[cfg(test)]
    pub(crate) fn active(
        tuple: Tuple,
        config: impl Into<ConnectionConfig>,
        iss: u32,
        now: Instant,
    ) -> Result<Self, Error> {
        Self::active_with_path(tuple, config.into(), iss, now, None, None, None)
            .map(|connection| *connection)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn active_in_endpoint(
        tuple: Tuple,
        config: SharedConfig,
        iss: u32,
        now: Instant,
        managed_path: Option<crate::PreparedPath>,
        receive_capability: Option<crate::ReceiveIpCapability>,
        initial_ip_header_len: Option<u16>,
    ) -> Result<Box<Self>, Error> {
        Self::active_with_path_inner(
            tuple,
            config,
            None,
            iss,
            now,
            managed_path,
            receive_capability,
            initial_ip_header_len,
            false,
        )
    }

    //= https://www.rfc-editor.org/rfc/rfc8201#section-1
    //= reason=Shared active/passive construction caps only the disabled IPv6 send IP-payload budget at the minimum link MTU minus the supported base header, preserving smaller caller limits, receive capability and configured storage. Actual codec/peer tests cover boundary-sized scalar, reserved, shared and coalesced output, options, RTO repair, Fast Open, live MSS updates and TIME-WAIT reopening; enabled discovery retains larger packets and validated growth. Smaller packets can cost throughput; discovery defaults are unchanged.
    //# Nodes not implementing Path MTU Discovery must use the IPv6 minimum link MTU
    //# defined in [RFC8200] as the maximum packet size. In most cases, this will result
    //# in the use of smaller packets than necessary, because most paths have a PMTU
    //# greater than the IPv6 minimum link MTU. A node sending packets much smaller than
    //# the Path MTU allows is wasting network resources and probably getting
    //# suboptimal throughput.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-4
    //= reason=Constructor rejects TLP unless both RACK and SACK are configured; runtime additionally requires negotiated SACK.
    //# TLP requires RACK.
    #[cfg(test)]
    pub(crate) fn active_with_path(
        tuple: Tuple,
        config: ConnectionConfig,
        iss: u32,
        now: Instant,
        managed_path: Option<crate::PreparedPath>,
        receive_capability: Option<crate::ReceiveIpCapability>,
        initial_ip_header_len: Option<u16>,
    ) -> Result<Box<Self>, Error> {
        let shared = SharedConfig::try_new(config)?;
        Self::active_with_path_inner(
            tuple,
            shared,
            None,
            iss,
            now,
            managed_path,
            receive_capability,
            initial_ip_header_len,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn active_with_path_inner(
        tuple: Tuple,
        config: SharedConfig,
        initial_window_override: Option<InitialWindow>,
        iss: u32,
        now: Instant,
        managed_path: Option<crate::PreparedPath>,
        receive_capability: Option<crate::ReceiveIpCapability>,
        initial_ip_header_len: Option<u16>,
        #[allow(unused_variables)] with_local_tx: bool,
    ) -> Result<Box<Self>, Error> {
        config.validate(tuple.local.is_ipv4())?;
        if tuple.local.is_ipv4() != tuple.remote.is_ipv4() {
            return Err(Error::InvalidArgument);
        }
        // A managed connection receives under its Host's derived capability
        // for this family; a raw one under its configured legacy limits.
        if managed_path.is_some() != receive_capability.is_some()
            || receive_capability.is_some_and(|c| c.ipv6() == tuple.local.is_ipv4())
        {
            return Err(Error::InvalidState);
        }
        let receive_capability = receive_capability.map(crate::ReceiveIpCapability::mss);
        // Non-jumbo family limits include the TCP header, not the IP header.
        let family_limit = if tuple.local.is_ipv4() { 65515 } else { 65535 };
        let receive_ip_payload_limit = config.receive_ip_payload_limit.min(family_limit);
        let mut send_ip_payload_limit = config.send_ip_payload_limit.min(family_limit);
        if !tuple.local.is_ipv4() && config.pmtud.is_none() {
            // Without discovery, a legal minimum-MTU path must carry every
            // packet. This send budget includes TCP options, but excludes the
            // supported base IPv6 header; receive offers and storage stay independent.
            send_ip_payload_limit = send_ip_payload_limit.min((min_mtu(false) - 40) as u16);
        }
        let initial_window = initial_window_override.unwrap_or(config.initial_window);
        let send_capacity = config.send_capacity;
        let receive_capacity = config.receive_capacity;
        let send = SendBuffer::unallocated(send_capacity);
        let (send_sizes, receive_sizes) = (config.send_buffer(), config.receive_buffer());
        let send_tuned = send_sizes.max > send_sizes.initial;
        let receive_tuned = receive_sizes.max > receive_sizes.initial;
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.1
        //= reason=The exponent comes from the largest receive buffer the connection may grow to, receive_capacity_max (Linux's tcp_rmem[2] in tcp_select_initial_window), or from the size a setter locked; it is frozen after the first successful SYN output, and the negotiated true window stays bounded by the allocated ring.
        //# The maximum receive window, and therefore the scale factor, is
        //# determined by the maximum receive buffer space.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
        //= reason=R is the shift the receive maximum needs; an untuned connection's maximum is its receive_capacity, so its R is as before.
        //# o  The Window Scale option MUST be sent with shift.cnt = R, where R
        //# is the value that the TCP would like to use for its receive
        //# window.
        let local_scale = window_scale(receive_sizes.max);
        let syn_window = receive_capacity.min(65535) as u16;
        let ip_header_len = initial_ip_header_len.unwrap_or(if tuple.local.is_ipv4() { 20 } else { 40 });
        let pmtud_policy = config.pmtud.map(|p| p.policy);
        let pmtud = config
            .pmtud
            .map(|mut p| {
                p.policy.ipv4_plateaus = p.policy.ipv4_plateaus.for_path(managed_path);
                crate::pmtud::Pmtud::new(
                    p,
                    config.initial_path_bound(p.first_hop_mtu, tuple.local.is_ipv4(), send_ip_payload_limit),
                    tuple.local.is_ipv4(),
                    config.timebase.ticks_from_us(600_000_000),
                )
                .map(|mut pmtud| {
                    // The binding delivers the path's administrative policy.
                    if let Some(path) = managed_path {
                        pmtud.set_policy_revision(path.snapshot.discovery_revision());
                        pmtud.set_discovery_disabled(path.snapshot.discovery_disabled());
                        pmtud.set_administrative(path.snapshot.administrative_estimate());
                        pmtud.set_shared_estimate(path.snapshot.pmtu_estimate().ok());
                    }
                    pmtud
                })
            })
            .transpose()?;
        let mss = config
            .mss
            .min(config.user_mss.unwrap_or(u16::MAX))
            .min(send_ip_payload_limit - 20) as usize;
        let mss = if managed_path.is_some() {
            mss.saturating_sub(usize::from(ip_header_len) - if tuple.local.is_ipv4() { 20 } else { 40 }).max(1)
        } else { mss };
        let mss = pmtud.as_ref().map_or(mss, |p| {
            mss.min(
                p.info
                    .current_mtu
                    .saturating_sub(u32::from(ip_header_len) + 20)
                    .max(1) as usize,
            )
        });
        let mss = managed_path.map_or(mss, |path| {
            mss.min(path.snapshot.ip_packet_budget().unwrap()
                .saturating_sub(u32::from(ip_header_len) + 20).max(1) as usize)
        });
        let congestion = Congestion::new(
            mss as u32,
            config.recovery_algorithm,
            initial_window,
            Seq(iss),
        )
        .with_congestion(config.congestion_algorithm, config.timebase)
        .with_cubic_hystart(config.cubic_hystart)
        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.7
        //= reason=Shared active/passive construction forwards caller-selected fast convergence. Known isolated-single-flow policy is supplied by caller; no topology inference.
        //# In network environments with only a single CUBIC flow
        //# and without any other traffic, fast convergence SHOULD be disabled.
        .with_cubic_fast_convergence(config.cubic_fast_convergence);
        //= https://www.rfc-editor.org/rfc/rfc6928#section-2
        //= reason=All initial-window choices share RFC6298 estimator and connection timer/sampling implementation. Default/configured >=1s floors retain the recommended floor; explicit subsecond Linux compatibility is a scoped departure, not universal inherited conformance.
        //# Implementations must also follow RFC 6298 [RFC6298] in order to avoid spurious RTO as described in Section 9.
        let rtt = RttEstimator::with_timebase(config.rto_min_us, config.timebase);
        let rack = Rack::with_timebase(SPARE, config.timebase).map_err(|_| Error::NoMemory)?;
        let scoreboard = Scoreboard::with_capacity(0).map_err(|_| Error::NoMemory)?;
        let storage = Self::storage()?;
        let cold_storage = Self::cold_storage()?;
        let timestamp_tick = config.timestamp_granularity.tick_in(now, config.timebase);
        let ack_ato = config.ack_timeout_floor();
        let ack_max = config.timebase.ticks_from_us(config.delayed_ack_us) as u32;
        let large_ledgers = rack.allocation_bytes() + scoreboard.storage_bytes() > LEDGER_RESERVE;
        let ip = IpMetadata {
            source: tuple.local.ip(),
            destination: tuple.remote.ip(),
        };
        let pseudo_header = wire::PseudoHeader::new(ip).map_err(Error::Wire)?;
        let managed_results = crate::endpoint::ManagedResults::new(pmtud.is_some())?;
        let receive_mss_offer = Self::compute_receive_mss_offer(
            &config,
            config.mss,
            receive_ip_payload_limit,
            config.user_mss,
            receive_capability,
        );
        let has_pmtud = pmtud.is_some();
        let nagle = config.nagle;
        let user_timeout_us = config.user_timeout_us;
        let sample_review = Self::sample_expiration(&config, now);
        let peer_max_ack_delay_ticks = config.timebase.ticks_from_us(config.peer_max_ack_delay_us);
        let rare_timers = core::cell::Cell::new(has_pmtud || config.pacing.is_some());
        let has_keepalive = config.keepalive.is_some();
        let has_managed_path = managed_path.is_some();
        let cold = Box::write(
            cold_storage,
            ConnectionCold {
                repair_undo: None,
                managed_path,
                managed_results,
                last_departure: None,
                ptb: PtbRepair::default(),
                pmtud,
                tx_timestamps: TxTimestamps::default(),
                rx_timestamps: RxTimestamps::default(),
                input_timestamps: RxPacketTimestamps::default(),
                tuple,
                zone: None,
                pacer: Pacer::default(),
                pacing_deadline: None,
                fast_open: None,
                fast_open_response: None,
                fast_open_learned: None,
                fast_open_initial: 0,
                fast_open_client_policy: crate::FastOpenClientPolicy::RequireCookie,
                fast_open_response_committed: false,
                fast_open_option_sent: false,
                fast_open_early: false,
                fast_open_peer_reset: false,
                fast_open_write_pending: false,
                deferred_tfo_push: false,
                deferred_syn: None,
                received_syn_data_start: None,
                syn_payload_sent: 0,
                syn_sent_at: None,
                syn_timestamp_range: None,
                syn_retransmissions: 0,
                committed_syn_retransmissions: 0,
                handshake_retransmission_limit: None,
                syn_window,
                peer_mss: config.mss,
                receive_capability,
                send_mss_limit: config.mss,
                iss: Seq(iss),
                irs: None,
                passive_open: false,
                syn_data_acked: false,
                syn_data_fully_acked: false,
                syn_delivered: false,
                syn_committed: false,
                syn_loss_detected: false,
                invalid_scale_reported: false,
                fin_sequence: None,
                fin_sent_at: None,
                fin_delivered: false,
                fin_standalone: false,
                fin_needs_separate_credit: false,
                time_wait_deadline: None,
                reset_echo: None,
                reset_reply: false,
                sack_fallback: None,
                sack_data_turn: false,
                tlp_end: None,
                tlp_flight: None,
                iw_epoch: None,
                iw_started: false,
                iw_fallback: false,
                iw_setup_loss: false,
                retransmit_burst: None,
                growth_dupack_bytes: 0,
                ecn_backoff: None,
                ecn_ce_end: None,
                shrink_unanswered_since: None,
                keepalive_probes: 0,
                keepalive: config.keepalive,
                challenge_ack_start: None,
                challenge_ack_sent: 0,
                rcv_up: None,
                local_resource: None,
                last_pmtu_output: None,
                last_discovery: None,
                reserved_ledger: None,
                reserved_retransmit_counts: None,
                user_mss: config.user_mss,
                config_mss: config.mss,
                receive_ip_payload_limit,
                initial_window,
                pmtud_policy,
                route_advice_pending: false,
                send_ptb_charged: 0,
                loss_events: crate::LossCounters::default(),
                total_retrans: 0,
                receive_events: crate::memory::ReceiveMemoryEvents::default(),
                send_min: send_sizes.min,
                send_max: send_sizes.max,
                receive_min: receive_sizes.min,
                receive_max: receive_sizes.max,
                rcvq_space: 0,
                rcvq_seq: 0,
            },
        );
        let connection = Self {
            config,
            cold,
            now,
            acknowledged: 0,
            send_base: Seq(iss).wrapping_add(1),
            snd_una: Seq(iss),
            snd_nxt: Seq(iss),
            snd_sml: Seq(iss),
            snd_wnd: 0,
            max_snd_wnd: 0,
            wl1: Seq(0),
            wl2: Seq(0),
            last_ack_sent: Seq(0),
            advertised_edge: Seq(0),
            read_window_cutoff: u32::MAX,
            rcv_ssthresh: if receive_tuned {
                receive_sizes.initial as u32
            } else {
                u32::MAX
            },
            mss,
            send_space: send_capacity,
            send_capacity,
            receive_capacity,
            received_read: 0,
            received_total: 0,
            receive_used: 0,
            receive_room: usize::MAX,
            send_entries_charged: 0,
            receive_settled_storage: 0,
            receive_charged: 0,
            ip,
            pseudo_header,
            wire_ports: (u32::from(tuple.local.port()) << 16) | u32::from(tuple.remote.port()),
            managed_ip_payload_budget: u32::MAX,
            send_ip_payload_limit,
            ip_header_len,
            input_segment_size: None,
            ts_recent: 0,
            ts_latest: 0,
            timestamp_offset: 0,
            timestamp_bytes: 0,
            ts_recent_at: now,
            timestamp_tick,
            last_timestamp_sent_at: None,
            last_received: now,
            last_data_received: now,
            last_sent: now,
            progress_at: now,
            peer_max_ack_delay_ticks,
            user_timeout_us,
            transport_ticks: [0; 3],
            ack_ato,
            ack_floor: ack_ato as u32,
            ack_max,
            unacked_bytes: 0,
            ack_deadline: None,
            ack_receive: None,
            rto_deadline: None,
            tlp_deadline: None,
            loss_timer: None,
            send_deadline: None,
            sample: None,
            rtt_sample_after: 0,
            sample_review,
            rcv_rtt_time: None,
            rcv_rtt_us8: 0,
            rcv_rtt_seq: Seq(0),
            rcv_rtt_last_tsecr: 0,
            rcv_scaling: (1, 1),
            rcv_limit_scaling: (1, 2),
            rcv_memory_limit: core::cell::Cell::new(RCV_MEMORY_LIMIT_UNSET),
            received_mss: crate::receive_metadata::ReceiveMss::new(receive_mss_offer),
            last_output_range: None,
            events: PendingEvents::default(),
            state: State::SynSent,
            dropped: None,
            reason: None,
            local_scale,
            peer_scale: 0,
            ack_quick: 0,
            duplicate_acks: 0,
            last_output_ecn: 0,
            unacked_segments: 0,
            scaling: false,
            timestamps: false,
            sack_send: false,
            sack_receive: false,
            handshake_complete: false,
            send_issued: false,
            shutdown: false,
            read_closed: false,
            slow_path: true,
            refresh_work: false,
            send_purge_pending: false,
            large_send_ring: false,
            large_ledgers,
            send_backpressured: false,
            send_memory_waiting: false,
            send_tuned,
            send_expand_pending: false,
            receive_tuned,
            memory_pressure: false,
            receive_memory_low: true,
            syn_pending: true,
            challenge_ack_pending: false,
            retx_pending: false,
            probe_pending: false,
            keepalive_pending: false,
            tlp_pending: false,
            ack_pending: false,
            ack_engine_initialized: false,
            ack_interactive: false,
            ack_nomem: false,
            limited_pending: false,
            ecn_sent_setup: false,
            ecn_sent_plain: false,
            ecn_peer_setup: false,
            ecn_peer_plain: false,
            ecn_echo: false,
            ecn_cwr_pending: false,
            accepted_metadata: false,
            hold_establishment: false,
            local_refusals: false,
            tlp_fresh_rtt: false,
            karn_pending: false,
            timestamp_ambiguous: false,
            sws_override: false,
            cork: false,
            more: false,
            nagle,
            has_tx_timestamps: false,
            has_rx_timestamps: false,
            has_syn_data: false,
            iw_open: initial_window == InitialWindow::Iw10,
            cold_tx_dirty: false,
            has_receive_events: false,
            has_pmtud,
            has_keepalive,
            has_managed_path,
            has_local_resource: false,
            ptb_active: false,
            initial_pacing_open: true,
            syn_timed_out: false,
            sack_omit: false,
            rare_timers,
            receive_mss_offer,
            consecutive_timeouts: 0,
            resource_probes: 0,
            limited_sent: 0,
            application_progress_at: now,
            rcvq_time: now,
            persist_interval: 0,
            sws_deadline: None,
            cork_deadline: None,
            keepalive_deadline: None,
            persist_deadline: None,
            persist_unanswered_since: None,
            ecn_pause: None,
            sample_departure: None,
            application_timeout_us: None,
            cork_flush: None,
            snd_up: None,
            advertised_snd_up: None,
            limited_end: None,
            sack_guard: None,
            fast_open_retry: None,
            sack_post_rto: None,
            pending_rst: None,
            prr: None,
            sack_recovery: None,
            rtt,
            send,
            receive: RxQueue::new(Seq(0)),
            rack,
            scoreboard,
            congestion,
            #[cfg(test)]
            local_tx: with_local_tx.then(TxPool::heap_default),
            #[cfg(test)]
            general_plan_only: false,
        };
        let mut connection = Box::write(storage, connection);
        connection.refresh_managed_ip_payload_budget();
        connection.refresh_send_space();
        connection.refresh_read_window_cutoff();
        Ok(connection)
    }

    fn compute_receive_mss_offer(
        config: &ConnectionConfig,
        config_mss: u16,
        receive_ip_payload_limit: u16,
        user_mss: Option<u16>,
        receive_capability: Option<u16>,
    ) -> u16 {
        receive_capability
            .unwrap_or_else(|| config_mss.min(receive_ip_payload_limit - 20))
            .min(user_mss.unwrap_or(u16::MAX))
            .min(config.advertised_mss.unwrap_or(u16::MAX))
    }

    // A connection's heap home. The value is copied into it once, and
    // from then on only the pointer moves: through the endpoint's
    // constructors into its slot and out at reclaim. Fallible, as every
    // other allocation of a connection is: Box::new aborts when memory runs
    // out.
    fn storage() -> Result<Box<MaybeUninit<Self>>, Error> {
        let layout = core::alloc::Layout::new::<Self>();
        // SAFETY: a Connection is not zero-sized.
        let pointer = unsafe { alloc::alloc::alloc(layout) }.cast::<MaybeUninit<Self>>();
        if pointer.is_null() {
            return Err(Error::NoMemory);
        }
        // SAFETY: allocated by the global allocator with the layout Box uses
        // for this type; a MaybeUninit needs no initialization.
        Ok(unsafe { Box::from_raw(pointer) })
    }

    fn cold_storage() -> Result<Box<MaybeUninit<ConnectionCold>>, Error> {
        let layout = core::alloc::Layout::new::<ConnectionCold>();
        // SAFETY: ConnectionCold is not zero-sized.
        let pointer = unsafe { alloc::alloc::alloc(layout) }.cast::<MaybeUninit<ConnectionCold>>();
        if pointer.is_null() {
            return Err(Error::NoMemory);
        }
        // SAFETY: allocated by the global allocator with the layout Box uses
        // for this type; a MaybeUninit needs no initialization.
        Ok(unsafe { Box::from_raw(pointer) })
    }

    #[cfg(test)]
    pub(crate) fn passive(
        tuple: Tuple,
        config: impl Into<ConnectionConfig>,
        iss: u32,
        now: Instant,
        syn: &Segment<'_>,
    ) -> Result<Self, Error> {
        Self::passive_with_receive(
            tuple,
            config.into(),
            iss,
            now,
            syn,
            false,
            RxTimestamps::default(),
            RxPacketTimestamps::default(),
        )
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //= reason=Passive state is SYN-RECEIVED; transmit commits ISS+1 only after SYN-ACK encoding succeeds.
    //# SND.NXT is set to ISS+1 and SND.UNA to ISS. The connection state should be changed to
    //# SYN-RECEIVED.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //= reason=Authorized passive children and explicitly selected active receive contexts select Rfc5681 before controller construction and negotiated effective-MSS recalculation, independently of ordinary IW10 and growth/recovery selection. Controller, public Endpoint and native Egress tests assert piecewise boundaries, physical output limits, authorization, transactional output and complete streams.
    //# If the FastOpened flag is set, the server MUST follow [RFC5681] (based on [RFC3390]) to set the initial congestion window for sending more data packets.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn passive_with_receive(
        tuple: Tuple,
        config: ConnectionConfig,
        iss: u32,
        now: Instant,
        syn: &Segment<'_>,
        early_authorized: bool,
        rx_timestamps: RxTimestamps,
        timestamps: RxPacketTimestamps,
    ) -> Result<Self, Error> {
        Self::passive_with_path(
            tuple,
            config,
            iss,
            now,
            syn,
            early_authorized,
            rx_timestamps,
            timestamps,
            None,
            None,
            None,
        )
        .map(|connection| *connection)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn passive_in_endpoint(
        tuple: Tuple,
        config: SharedConfig,
        iss: u32,
        now: Instant,
        syn: &Segment<'_>,
        early_authorized: bool,
        rx_timestamps: RxTimestamps,
        timestamps: RxPacketTimestamps,
        managed_path: Option<crate::PreparedPath>,
        receive_capability: Option<crate::ReceiveIpCapability>,
        initial_ip_header_len: Option<u16>,
    ) -> Result<Box<Self>, Error> {
        Self::passive_with_path_inner(
            tuple,
            config,
            iss,
            now,
            syn,
            early_authorized,
            rx_timestamps,
            timestamps,
            managed_path,
            receive_capability,
            initial_ip_header_len,
            false,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn passive_with_path(
        tuple: Tuple,
        config: ConnectionConfig,
        iss: u32,
        now: Instant,
        syn: &Segment<'_>,
        early_authorized: bool,
        rx_timestamps: RxTimestamps,
        timestamps: RxPacketTimestamps,
        managed_path: Option<crate::PreparedPath>,
        receive_capability: Option<crate::ReceiveIpCapability>,
        initial_ip_header_len: Option<u16>,
    ) -> Result<Box<Self>, Error> {
        let shared = SharedConfig::try_new(config)?;
        Self::passive_with_path_inner(
            tuple,
            shared,
            iss,
            now,
            syn,
            early_authorized,
            rx_timestamps,
            timestamps,
            managed_path,
            receive_capability,
            initial_ip_header_len,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn passive_with_path_inner(
        tuple: Tuple,
        config: SharedConfig,
        iss: u32,
        now: Instant,
        syn: &Segment<'_>,
        early_authorized: bool,
        rx_timestamps: RxTimestamps,
        timestamps: RxPacketTimestamps,
        managed_path: Option<crate::PreparedPath>,
        receive_capability: Option<crate::ReceiveIpCapability>,
        initial_ip_header_len: Option<u16>,
        with_local_tx: bool,
    ) -> Result<Box<Self>, Error> {
        if syn.header.flags & (SYN | ACK | RST) != SYN {
            return Err(Error::InvalidArgument);
        }
        timestamps.validate(config.timebase)?;
        // Before handshake validation, authorized early responses use the
        // conservative RFC5681 startup profile even if ordinary opens opt in
        // to IW10. Select it before constructing the actual controller so MSS
        // negotiation, pacing and every output path share the same authority.
        let initial_window_override = early_authorized.then_some(InitialWindow::Rfc5681);
        let mut connection = Self::active_with_path_inner(
            tuple,
            config,
            initial_window_override,
            iss,
            now,
            managed_path,
            receive_capability,
            initial_ip_header_len,
            with_local_tx,
        )?;
        connection.has_rx_timestamps = rx_timestamps.enabled();
        connection.cold.rx_timestamps = rx_timestamps;
        connection.cold.input_timestamps = timestamps;
        connection.cold.passive_open = true;
        // Listener policy authorizes an early child even for a server-first
        // exchange. Payload presence separately controls readable data.
        connection.cold.fast_open_early = early_authorized;
        if connection.learn_syn(syn, early_authorized) {
            return Err(Error::NoMemory);
        }
        connection.cold.input_timestamps = RxPacketTimestamps::default();
        connection.state = State::SynReceived;
        // SYN data the queue holds is charged from the open.
        connection.receive_settled_storage = connection.receive.storage();
        connection.receive_charged = connection.receive_settled_storage;
        Ok(connection)
    }

    pub(crate) fn validate_buffer_capacities(send: usize, receive: usize) -> Result<(), Error> {
        if send == 0 || send >= 1 << 30 || receive == 0 || receive > (65535usize << 14) {
            return Err(Error::InvalidArgument);
        }
        Ok(())
    }

    // What a connection allocates at open, its charge until the first write:
    // the sender ledgers' initial entries (the RACK ledger's SPARE entries,
    // the scoreboard's four spare ranges). The send queue entries and the
    // ledgers' growth are allocated, and charged, at write; received data is
    // charged as it is held (`settle_receive_charge`), as Linux charges skbs
    // to sk_rmem_alloc when they are queued.
    pub(crate) fn open_bytes(_mss: usize) -> Option<usize> {
        Rack::storage_bytes(SPARE)?.checked_add(Scoreboard::allocation_bytes(0)?)
    }

    // What the connection's buffers and records hold allocated, as last
    // settled with the Endpoint: its share of the endpoint's
    // max_buffer_bytes.
    #[inline(always)]
    pub(crate) fn pmtud_active(&self) -> bool {
        #[cfg(not(test))]
        {
            self.has_pmtud
        }
        #[cfg(test)]
        {
            self.cold.pmtud.is_some()
        }
    }

    #[inline(always)]
    fn keepalive_active(&self) -> bool {
        #[cfg(not(test))]
        {
            self.has_keepalive
        }
        #[cfg(test)]
        {
            self.cold.keepalive.is_some()
        }
    }

    #[inline(always)]
    fn managed_path_active(&self) -> bool {
        #[cfg(not(test))]
        {
            self.has_managed_path
        }
        #[cfg(test)]
        {
            self.cold.managed_path.is_some()
        }
    }

    #[inline(always)]
    fn local_resource_active(&self) -> bool {
        #[cfg(not(test))]
        {
            self.has_local_resource
        }
        #[cfg(test)]
        {
            self.cold.local_resource.is_some()
        }
    }

    #[inline(always)]
    fn ptb_is_active(&self) -> bool {
        #[cfg(not(test))]
        {
            self.ptb_active
        }
        #[cfg(test)]
        {
            self.ptb_active
                || self.cold.send_ptb_charged != 0
                || self.cold.ptb.pending != 0
                || self.cold.ptb.copies != 0
                || self.cold.ptb.fin_pending
                || self.cold.ptb.rto_flight_end.is_some()
        }
    }

    #[inline(always)]
    fn tx_timestamps_active(&self) -> bool {
        #[cfg(not(test))]
        {
            self.has_tx_timestamps
        }
        #[cfg(test)]
        {
            self.has_tx_timestamps
                || !self.cold.tx_timestamps.is_empty()
                || self.cold.tx_timestamps.signalled()
        }
    }

    pub(crate) fn buffer_charge(&self) -> usize {
        self.send_entries_charged
            + if self.ptb_is_active() {
                self.cold.send_ptb_charged
            } else {
                0
            }
            + self.receive_charged
            + self.scoreboard.storage_bytes()
            + self.rack.allocation_bytes()
            + if self.tx_timestamps_active() {
                self.cold.tx_timestamps.storage_bytes()
            } else {
                0
            }
            + if self.has_rx_timestamps {
                self.cold.rx_timestamps.storage_bytes()
            } else {
                0
            }
    }

    #[inline]
    pub(crate) fn settle_send_entries_charge(&mut self) -> Option<(usize, usize)> {
        let storage = self.send.entries_storage_bytes();
        if storage == self.send_entries_charged {
            return None;
        }
        self.large_send_ring = storage > SEND_RING_RESERVE;
        let old = core::mem::replace(&mut self.send_entries_charged, storage);
        Some((old, storage))
    }

    #[inline]
    pub(crate) fn settle_send_ptb_charge(&mut self) -> Option<(usize, usize)> {
        let storage = self.send.ptb_storage_bytes();
        if !self.ptb_active && storage == 0 {
            debug_assert_eq!(self.cold.send_ptb_charged, 0);
            return None;
        }
        if storage == self.cold.send_ptb_charged {
            return None;
        }
        if storage != 0 {
            self.ptb_active = true;
        }
        let old = core::mem::replace(&mut self.cold.send_ptb_charged, storage);
        Some((old, storage))
    }

    #[inline]
    pub(crate) fn send_chunk_bytes(&self) -> usize {
        self.send.chunk_bytes()
    }

    pub(crate) fn release_send_chunks(&mut self, pool: &mut TxPool) {
        self.send_deadline = None;
        self.send.clear_chunks(pool);
    }

    #[inline]
    pub(crate) fn front_send_tx_part<'a>(
        &'a self,
        arena: &'a ntcp_buffer::ChunkArena,
        offset: usize,
        count: usize,
    ) -> Option<ntcp_buffer::TxPart<'a>> {
        self.send.front_tx_part(arena, offset, count)
    }

    #[inline]
    pub(crate) fn send_tx_parts<'a>(
        &'a self,
        arena: &'a ntcp_buffer::ChunkArena,
        offset: usize,
        count: usize,
        out: &mut TxPartsBuf<'a>,
    ) -> usize {
        self.send.tx_parts(arena, offset, count, out)
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn encode_stream_multi_parts(
        &self,
        arena: &ntcp_buffer::ChunkArena,
        offset: usize,
        wire_count: usize,
        wire_header: Header,
        timestamps: Option<(u32, u32)>,
        out: &mut [u8],
        partial: bool,
        gather: bool,
    ) -> Result<usize, wire::WireError> {
        let mut parts = TxPartsBuf::new();
        let covered = self.send.tx_parts(arena, offset, wire_count, &mut parts);
        debug_assert_eq!(covered, wire_count);
        wire::encode_stream_parts(
            self.pseudo_header,
            self.wire_ports,
            wire_header,
            timestamps,
            parts.as_slice(),
            wire_count,
            out,
            partial,
            gather,
        )
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn encode_multi_parts(
        &self,
        arena: &ntcp_buffer::ChunkArena,
        offset: usize,
        wire_count: usize,
        wire_header: Header,
        options: &[u8],
        out: &mut [u8],
        partial: bool,
        gather: bool,
    ) -> Result<usize, wire::WireError> {
        let mut parts = TxPartsBuf::new();
        let covered = self.send.tx_parts(arena, offset, wire_count, &mut parts);
        debug_assert_eq!(covered, wire_count);
        wire::encode_parts_with(
            self.ip,
            wire_header,
            options,
            parts.as_slice(),
            wire_count,
            out,
            partial,
            gather,
        )
    }

    #[inline]
    pub(crate) fn dup_send_tx_parts(
        &self,
        pool: &mut TxPool,
        offset: usize,
        count: usize,
        out: &mut Vec<crate::output_reservation::OwnedTxPart>,
    ) -> usize {
        self.send.dup_tx_parts(pool, offset, count, out)
    }

    // The receive queue's storage as charged becomes its storage now. As
    // Linux's sk_mem_charge and sk_mem_uncharge move sk_forward_alloc, the
    // forward allocation takes a growth it covers and keeps what the queue
    // releases: up to RECEIVE_FORWARD, as sk_mem_reclaim keeps less than a
    // page. A closed connection returns all its excess on a settlement
    // without growth, along with its send storage (`purge_send_queue`). The
    // connection's receive charge moves from the first to the second
    // value, and the Endpoint's budget with it: by exactly the growth the
    // forward allocation does not cover, so the budget is charged what it
    // admitted. Input and reads settle at once; any other change of the
    // queue (a clear, SACK output's anchors) leaves refresh work.
    pub(crate) fn settle_receive_charge(&mut self) -> Option<(usize, usize)> {
        self.settle_receive_storage(self.receive.storage())
    }

    #[inline]
    pub(crate) fn settle_receive_storage(&mut self, storage: usize) -> Option<(usize, usize)> {
        let previous_storage = core::mem::replace(&mut self.receive_settled_storage, storage);
        let charged = self.receive_charged;
        let new_charge = if storage > previous_storage {
            if storage <= charged {
                return None;
            }
            storage
        } else {
            let keep = if self.state == State::Closed {
                0
            } else {
                RECEIVE_FORWARD
            };
            if charged - storage <= keep {
                return None;
            }
            storage + keep
        };
        self.receive_charged = new_charge;
        Some((charged, new_charge))
    }

    // General input can consume or clear a frame in several phases. Keep
    // its lender's allocation alive until the last use of the segment.
    pub(crate) fn with_input_lend<R>(
        &mut self,
        backing: Option<&mut Option<crate::RxFrame>>,
        input: impl FnOnce(&mut Self) -> R,
    ) -> R {
        if let Some(slot) = backing
            && let Some(frame) = slot.take()
        {
            self.receive.lend(frame);
            let result = input(self);
            *slot = self.receive.end_lend();
            result
        } else {
            input(self)
        }
    }

    // Whether the receive queue holds a frame whose bytes lie in `bytes`.
    #[cfg(debug_assertions)]
    pub(crate) fn receive_holds(&self, bytes: core::ops::Range<usize>) -> bool {
        self.receive.holds(bytes)
    }

    #[cfg(test)]
    pub(crate) fn receive_queue(&self) -> &RxQueue {
        &self.receive
    }

    #[cfg(debug_assertions)]
    pub(crate) fn receive_charge_settled(&self) -> bool {
        self.receive.debug_check();
        self.receive_settled_storage == self.receive.storage()
            && self.receive_charged >= self.receive_settled_storage
            && self.receive_forward() <= RECEIVE_FORWARD
    }

    pub(crate) fn receive_forward(&self) -> usize {
        self.receive_charged - self.receive_settled_storage
    }

    pub(crate) fn buffer_capacities(&self) -> (usize, usize) {
        (self.send.capacity(), self.receive_capacity)
    }

    // Shorthand for tests: both setters. The charge limit is left from
    // when a larger receive size grew a ring; neither setter allocates.
    #[cfg(test)]
    pub(crate) fn set_buffer_capacities(
        &mut self,
        send: usize,
        receive: usize,
        _max_charge: usize,
    ) -> Result<(), Error> {
        Self::validate_buffer_capacities(send, receive)?;
        self.set_receive_buffer(receive);
        self.set_send_buffer(send);
        Ok(())
    }

    // The send limit, locked as SO_SNDBUF sets SOCK_SNDBUF_LOCK: neither
    // expansion nor pressure changes it. It allocates nothing; the next
    // write grows the send ring.
    pub(crate) fn set_send_buffer(&mut self, send: usize) {
        self.set_send_limit(send);
        self.send_tuned = false;
        self.send_expand_pending = false;
        if self.stream_writable(None) {
            self.send_backpressured = false;
        }
        self.refresh_writable();
    }

    // The receive window, locked as SO_RCVBUF sets SOCK_RCVBUF_LOCK: DRS no
    // longer grows it. A limit, as SO_RCVBUF is: it allocates nothing, and
    // a smaller one never retracts the window already offered.
    pub(crate) fn set_receive_buffer(&mut self, receive: usize) {
        let old_window = self.advertised_window(false);
        self.receive_tuned = false;
        // A locked direction offers its whole window, as a fixed one.
        self.rcv_ssthresh = u32::MAX;
        self.receive_capacity = receive;
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.1
        //= reason=A receive size locked before the SYN reaches the wire sets the window scale from that size, as Linux clamps window_clamp to a locked SO_RCVBUF before tcp_select_initial_window; once the SYN has left, the scale stays as sent.
        //# In a typical modern
        //# implementation, this maximum buffer space is set by default but can
        //# be overridden by a user program before a TCP connection is opened.
        //# This determines the scale factor, and therefore no new user interface
        //# is needed for window scaling.
        if self.handshake_pending() && self.snd_nxt == self.cold.iss {
            // No local SYN has reached the wire, including after failed output.
            self.local_scale = window_scale(receive);
            self.cold.syn_window = if self.receive.eof() {
                0
            } else {
                receive
                    .min(65535)
                    .saturating_sub(if self.cold.deferred_syn.is_some() {
                        0
                    } else {
                        self.receive_used
                    }) as u16
            };
            if self.cold.irs.is_some() {
                self.advertised_edge = self.receive.next().wrapping_add(self.cold.syn_window as u32);
            }
        }
        self.refresh_read_window_cutoff();
        self.refresh_writable();
        if self.synchronized() && self.advertised_window(false) > old_window {
            self.immediate_ack();
        }
    }

    // A setter's writability: an open send direction that is
    // `stream_writable`.
    fn refresh_writable(&mut self) {
        self.events.set(
            Signal::Writable,
            !self.shutdown
                && !self.read_closed
                && matches!(self.state, State::Established | State::CloseWait)
                && self.stream_writable(None),
        );
    }

    pub(crate) fn pseudo_header(&self) -> wire::PseudoHeader {
        self.pseudo_header
    }

    pub(crate) fn tuple(&self) -> Tuple {
        self.cold.tuple
    }
    pub(crate) fn scoped_tuple(&self) -> ScopedTuple {
        ScopedTuple {
            tuple: self.cold.tuple,
            zone: self.cold.zone,
        }
    }
    pub(crate) fn set_zone(&mut self, zone: Option<ntcp_path::LinkId>) {
        self.cold.zone = zone;
    }
    pub(crate) fn state(&self) -> State {
        self.state
    }
    // Set only by validated handshake ACK processing, never inferred from state.
    pub(crate) fn handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    #[cfg(test)]
    pub(crate) fn prepare_fast_open(
        &mut self,
        cached: Option<crate::fast_open::CachedCookie>,
        initial: &[u8],
    ) -> Result<usize, Error> {
        self.with_local_tx(|c, pool| c.prepare_fast_open_with_budget_in(pool, cached, initial, usize::MAX))
    }
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //= reason=Server policy selection does not change the ordinary active-open path: cold client accepts zero initial data and sends a cookie request.
    //# To open a TFO connection, the client MUST have obtained a cookie from the server:
    #[cfg(test)]
    pub(crate) fn prepare_fast_open_with_budget(
        &mut self,
        cached: Option<crate::fast_open::CachedCookie>,
        initial: &[u8],
        max_charge: usize,
    ) -> Result<usize, Error> {
        self.with_local_tx(|c, pool| {
            let max_additional =
                max_charge.saturating_sub(c.buffer_charge().saturating_add(pool.storage_bytes()));
            c.prepare_fast_open_with_budget_in(pool, cached, initial, max_additional)
        })
    }

    pub(crate) fn prepare_fast_open_with_budget_in(
        &mut self,
        pool: &mut TxPool,
        cached: Option<crate::fast_open::CachedCookie>,
        initial: &[u8],
        max_additional: usize,
    ) -> Result<usize, Error> {
        self.cold.fast_open = Some(cached.map_or(wire::FastOpenCookie::request(), |c| c.cookie));
        let Some(cached) = cached else {
            return Ok(0);
        };
        self.prepare_fast_open_with_server_cookie_in(
            pool,
            cached.cookie,
            cached.mss,
            initial,
            max_additional,
        )
    }

    // A supplied cookie is a credential obtained from this server, including
    // an explicitly agreed zero cookie for a protected RFC7413 section7.3 service.
    // It is still serialized as a Fast Open option; no omitted-option bypass.
    pub(crate) fn prepare_fast_open_with_server_cookie_in(
        &mut self,
        pool: &mut TxPool,
        cookie: wire::FastOpenCookie,
        peer_mss: Option<u16>,
        initial: &[u8],
        max_additional: usize,
    ) -> Result<usize, Error> {
        self.cold.fast_open = Some(cookie);
        self.prepare_fast_open_data_in(pool, peer_mss, initial, max_additional)
    }

    #[cfg(test)]
    pub(crate) fn prepare_fast_open_without_cookie(
        &mut self,
        peer_mss: Option<u16>,
        initial: &[u8],
        max_charge: usize,
    ) -> Result<usize, Error> {
        self.with_local_tx(|c, pool| {
            let max_additional =
                max_charge.saturating_sub(c.buffer_charge().saturating_add(pool.storage_bytes()));
            c.prepare_fast_open_without_cookie_in(pool, peer_mss, initial, max_additional)
        })
    }

    pub(crate) fn prepare_fast_open_without_cookie_in(
        &mut self,
        pool: &mut TxPool,
        peer_mss: Option<u16>,
        initial: &[u8],
        max_additional: usize,
    ) -> Result<usize, Error> {
        self.cold.fast_open_client_policy = crate::FastOpenClientPolicy::ApplicationProtected;
        self.prepare_fast_open_data_in(pool, peer_mss, initial, max_additional)
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.3
    //= reason=Deliberate Linux-style deviation (c167): without a cached server MSS, SYN data is sized for the MSS this end offers (Linux's advmss: route/receive limit, user MSS, advertised-MSS cap), bounded by the path, less the whole 40-byte option space, as Linux 6.12 tcp_send_syn_data does (mss_clamp = advmss unless tcp_fastopen_cache_get supplies the cached MSS; space = __tcp_mtu_to_mss(pmtu) - MAX_TCP_OPTION_SPACE). On a 1500-byte path that is 1420 bytes for IPv4 and 1400 for IPv6 (1180 for IPv6 without path MTU discovery), not 496. A SYN-ACK acknowledging only part of the data gets the rest retransmitted after establishment (tcp_rcv_fastopen_synack). A cached server MSS still bounds the data, and the peer MSS defaults 536/1220 still apply to a SYN-ACK without an MSS option.
    //# Without a cached server MSS, the amount of data in the SYN packet is limited to the default MSS of 536 bytes for IPv4 [RFC1122] and 1220 bytes for IPv6 [RFC2460].
    fn prepare_fast_open_data_in(
        &mut self,
        pool: &mut TxPool,
        peer_mss: Option<u16>,
        initial: &[u8],
        max_additional: usize,
    ) -> Result<usize, Error> {
        self.cold.peer_mss = peer_mss.unwrap_or(if self.cold.tuple.remote.is_ipv4() {
            536
        } else {
            1220
        });
        // SYN data fits the cached peer MSS or, without one, the MSS this
        // end offers, as Linux's tcp_send_syn_data clamps it (mss_clamp =
        // advmss unless tcp_fastopen_cache_get has an MSS). The actual peer
        // MSS defaults above stay for a SYN-ACK without the option.
        self.refresh_send_space();
        let admission_mss = peer_mss.unwrap_or(self.receive_mss_offer);
        // Reserve the entire option budget (MAX_TCP_OPTION_SPACE), including
        // cookies up to 16 bytes. A changed path may clip the SYN further;
        // all accepted bytes remain queued.
        let limit = usize::from(
            admission_mss
                .min(self.cold.config_mss)
                .min(self.cold.user_mss.unwrap_or(u16::MAX)),
        )
        .saturating_sub(40)
        .min(self.path_payload_limit().saturating_sub(60))
        .min(usize::from(self.cold.config_mss));
        let count = initial.len().min(limit).min(self.send_space_remaining());
        if count == 0 {
            return Ok(0);
        }
        // Defer the internal automatic PUSH; explicit application marks still
        // apply to SYN data and are never suppressed by the output path.
        // Storage refused for the data leaves a plain SYN, as Linux's
        // tcp_send_syn_data falls back when it cannot allocate syn_data.
        if self.prepare_send_metadata_in(pool, count, None, max_additional, None)? {
            self.send_memory_waiting = false;
            self.send_backpressured = false;
            return Ok(0);
        }
        let count = match self.write_with_push_in(pool, &initial[..count], false) {
            Ok(n) => n,
            Err(Error::WouldBlock) => {
                self.send_memory_waiting = false;
                self.send_backpressured = false;
                return Ok(0);
            }
            Err(err) => return Err(err),
        };
        self.cold.fast_open_initial = count;
        self.cold.deferred_tfo_push = true;
        Ok(count)
    }

    pub(crate) fn set_fast_open_write_pending(&mut self, pending: bool) -> Result<(), Error> {
        if pending && self.state != State::SynSent {
            return Err(Error::InvalidState);
        }
        self.cold.fast_open_write_pending = pending;
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-2
    //# To enable applications to exchange data in a TCP handshake, TFO removes the constraint and allows
    //# data in SYN packets to be delivered to the application.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2
    //# The server keeps a FastOpened flag per connection to mark if a connection has successfully performed
    //# a TFO.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //# 6. Advance to the SYN-RCVD state.
    pub(crate) fn passive_fast_open(&mut self, cookie: Option<wire::FastOpenCookie>, early: bool) {
        self.cold.fast_open = cookie;
        self.cold.fast_open_early = early;
        if early {
            let readable = self.receive.readable() != 0;
            self.events.set(Signal::Readable, readable);
            if readable {
                self.cold.received_syn_data_start = self.cold.irs.map(|irs| irs.wrapping_add(1));
                self.has_syn_data = self.cold.received_syn_data_start.is_some();
            }
        }
    }

    pub(crate) fn reset_pending(&self) -> bool {
        self.state == State::Closed && self.pending_rst.is_some()
    }

    fn handshake_pending(&self) -> bool {
        !self.handshake_complete
            && matches!(
                self.state,
                State::SynSent | State::SynReceived | State::FinWait1
            )
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-3
    //# If the server accepts the data in the SYN packet, it may send the response data before the handshake
    //# finishes.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-5.2
    //= reason=Selected default withholding defense; explicit early-response opt-in accepts the described security tradeoff. Rejected erratum 6239 is not applied.
    //# The best defense is for the server not to respond with data until the handshake finishes.
    fn early_response_eligible(&self) -> bool {
        self.cold.passive_open
            && self.cold.fast_open_early
            && self.handshake_pending()
            && self.config.fast_open_early_response
            && self.cold.syn_committed
    }

    pub(crate) fn time_wait_valid(&self, now: Instant) -> bool {
        self.state == State::TimeWait && self.cold.time_wait_deadline.is_some_and(|end| now < end)
    }

    //= https://www.rfc-editor.org/rfc/rfc6191#section-2
    //# In the above explanation, the phrase "TCP Timestamps would be enabled
    //# for the new incarnation for the connection" means that the incoming SYN
    //# segment contains a TCP Timestamps option (i.e., the client has enabled
    //# TCP Timestamps), and that the SYN/ACK segment that would be sent in
    //# response to it would also contain a Timestamps option (i.e., the server
    //# has enabled TCP Timestamps). In such a scenario, TCP Timestamps would be
    //# enabled for the new incarnation of the connection.
    //= https://www.rfc-editor.org/rfc/rfc6191#section-2
    //= reason=The receive frontier acknowledges FIN+1; strict serial comparison is against FIN itself, preserving undefined half-space rejection.
    //# The "last sequence number seen on the previous incarnation of the
    //# connection (for the same direction of the data transfer)" refers to the
    //# last sequence number used by the previous incarnation of the connection
    //# (for the same direction of the data transfer), and not to the last
    //# value seen in the Sequence Number field of the corresponding segments.
    //# That is, it refers to the sequence number corresponding to the FIN flag
    //# of the previous incarnation of the connection, for that direction of
    //# the data transfer.
    //= https://www.rfc-editor.org/rfc/rfc6191#section-2
    //# * If TCP Timestamps would be enabled for the new incarnation of the
    //# connection, the timestamp contained in the incoming SYN segment is equal
    //# to the last timestamp seen on the previous incarnation of the connection
    //# (for that direction of the data transfer), and the Sequence Number of
    //# the incoming SYN segment is greater than the last sequence number seen
    //# on the previous incarnation of the connection (for that direction of the
    //# data transfer), honor the connection request (creating a connection in
    //# the SYN-RECEIVED state).
    //= https://www.rfc-editor.org/rfc/rfc6191#section-2
    //# * If TCP Timestamps would not be enabled for the new incarnation of the
    //# connection, but the Sequence Number of the incoming SYN segment is
    //# greater than the last sequence number seen on the previous incarnation
    //# of the connection (for the same direction of the data transfer), honor
    //# the connection request (creating a connection in the SYN-RECEIVED
    //# state).
    //= https://www.rfc-editor.org/rfc/rfc6191#section-2
    //# * If TCP Timestamps would not be enabled for the new incarnation of the
    //# connection, but the Sequence Number of the incoming SYN segment is
    //# greater than the last sequence number seen on the previous incarnation
    //# of the connection (for the same direction of the data transfer), honor
    //# the incoming connection request (creating a connection in the
    //# SYN-RECEIVED state).
    //= https://www.rfc-editor.org/rfc/rfc6191#section-2
    //= reason=Only a SYN without ACK or RST to a TIME-WAIT connection reaches reopen_time_wait, whose reuse_syn freshness uses both the incoming sequence number and its Timestamps option when present. Reuse enabled versus disabled leaves results, state, resources, deadlines and emitted bytes identical in CLOSED, LISTEN, SYN-SENT, SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1/2, CLOSE-WAIT, LAST-ACK and CLOSING across flag, checksum, timestamp and sequence variants.
    //# The following paragraphs summarize the processing of SYN segments
    //# received for connections in the TIME-WAIT state. The processing of SYN
    //# segments received for connections in all other states is unchanged. Both
    //# the ISN (Initial Sequence Number) and the Timestamps option (if present)
    //# of the incoming SYN segment are included in the heuristics performed for
    //# allowing a high connection-establishment rate.
    pub(crate) fn reuse_syn(&self, now: Instant, syn: &Segment<'_>, timestamps: bool) -> bool {
        self.time_wait_valid(now)
            && crate::time_wait::fresh_syn(
                self.timestamps,
                self.ts_latest,
                self.receive.next(),
                syn,
                timestamps,
            )
    }

    // What TIME-WAIT keeps once this connection is gone; None before it is
    // in TIME-WAIT with nothing left to send.
    pub(crate) fn time_wait_record(
        &self,
        hop_limit: u8,
        dscp: u8,
        mark: u32,
        reuse_address: bool,
        ipv4_options: crate::OutgoingIpv4Options,
    ) -> Option<crate::time_wait::Record> {
        if self.state != State::TimeWait || !self.output_idle() {
            return None;
        }
        // The ACK of the peer's FIN has gone out. The record answers with
        // the window that ACK offered, as Linux's tcp_time_wait keeps
        // tw_rcv_wnd = tcp_receive_window(tp) and tcp_v4_timewait_ack /
        // tcp_v6_timewait_ack send tw_rcv_wnd >> tw_rcv_wscale.
        debug_assert_eq!(self.last_ack_sent, self.receive.next());
        Some(crate::time_wait::Record {
            tuple: self.scoped_tuple(),
            snd_nxt: self.snd_nxt,
            rcv_nxt: self.receive.next(),
            window: self.time_wait_window(),
            ack_floor: self
                .snd_una
                .wrapping_add(0u32.wrapping_sub(self.max_snd_wnd)),
            timestamps: self.timestamps,
            timestamp_offset: self.timestamp_offset,
            ts_recent: self.ts_recent,
            ts_latest: self.ts_latest,
            ts_recent_at: self.ts_recent_at,
            last_timestamp_sent_at: self.last_timestamp_sent_at,
            deadline: self.cold.time_wait_deadline?,
            challenge_start: self.cold.challenge_ack_start,
            challenge_sent: self.cold.challenge_ack_sent,
            ack_pending: false,
            challenge_pending: false,
            hop_limit,
            dscp,
            mark,
            reuse_address,
            ipv4_options,
            reply_header: None,
        })
    }

    pub(crate) fn reuse_iss(&self, candidate: u32) -> u32 {
        crate::time_wait::reincarnation_iss(self.snd_nxt, candidate)
    }

    // TIME-WAIT ends: at its timer, or when a reopening SYN gave the tuple
    // to a new connection.
    pub(crate) fn end_time_wait(&mut self) {
        debug_assert_eq!(self.state, State::TimeWait);
        self.state = State::Closed;
        self.cold.pacing_deadline = None;
        self.cold.pacer = Pacer::default();
        self.cold.time_wait_deadline = None;
        self.ack_pending = false;
    }

    #[cfg(test)]
    pub(crate) fn transport_info(&self) -> TransportInfo {
        self.transport_info_at(self.now)
    }

    // Read-only sampling also covers dormant connections whose clock lags Endpoint.
    pub(crate) fn transport_info_at(&self, now: Instant) -> TransportInfo {
        let counts = self
            .cold.reserved_retransmit_counts
            .unwrap_or_else(|| self.rack.diagnostic_packet_counts());
        let ticks = self.transport_ticks_at(now);
        TransportInfo {
            state: self.state,
            recovery: self.congestion.in_recovery(),
            ecn_response: self.congestion.in_ecn_response(self.snd_una),
            loss: self.sack_post_rto.is_some() || self.consecutive_timeouts != 0,
            ledger_valid: self.rack.valid(),
            timestamps_negotiated: self.timestamps,
            sack_negotiated: self.sack_send,
            window_scaling_negotiated: self.scaling,
            send_window_scale: if self.scaling { self.peer_scale } else { 0 },
            receive_window_scale: if self.scaling { self.local_scale } else { 0 },
            ecn_negotiated: self.ecn_send(),
            syn_data_acked: self.cold.syn_data_acked,
            syn_data_fully_acked: self.cold.syn_data_fully_acked,
            delivered_segments: self
                .rack
                .delivered_segments
                .saturating_add(u64::from(self.cold.syn_delivered) + u64::from(self.cold.fin_delivered)),
            delivered_segments_valid: self.rack.delivered_segments_valid,
            unacked: counts.unacked,
            sacked: counts.sacked,
            lost: counts.lost,
            retransmitted: counts.retransmitted,
            total_retrans: self.cold.total_retrans,
            reordering: self.rack.reordering,
            reordering_events: self.rack.reordering_events,
            resource_probes: self.resource_probes,
            rto_backoff: self.consecutive_timeouts,
            cwnd: self.congestion.cwnd(),
            ssthresh: self.congestion.ssthresh(),
            mss: self.mss as u32,
            received_mss: u32::from(self.received_mss.value(self.receive_mss())),
            advertised_mss: u32::from(self.receive_mss()),
            max_send_window: self.max_snd_wnd,
            rtt_us: self
                .rtt
                .srtt()
                .map(|ticks| self.config.timebase.us_from_ticks(ticks)),
            min_rtt_us: self
                .rack
                .min_rtt()
                .map(|ticks| self.config.timebase.us_from_ticks(ticks)),
            rttvar_us: self.config.timebase.us_from_ticks(self.rtt.variance()),
            rto_us: self.config.timebase.us_from_ticks(self.rto()),
            notsent_bytes: self.notsent_bytes(),
            last_data_recv_ms: (self
                .config
                .timebase
                .us_from_ticks(now.saturating_sub(self.last_data_received))
                / 1000)
                .min(u32::MAX as u64) as u32,
            busy_time_us: self.config.timebase.us_from_ticks(ticks[0]),
            rwnd_limited_us: self.config.timebase.us_from_ticks(ticks[1]),
            sndbuf_limited_us: self.config.timebase.us_from_ticks(ticks[2]),
            send_used: self.send_usage(),
            send_capacity: self.send_capacity,
            send_space: self.send_space(),
            receive_used: self.receive_used,
            receive_capacity: self.receive_capacity,
            buffer_charge: self.buffer_charge(),
        }
    }

    fn notsent_bytes(&self) -> usize {
        let sent = if !self.snd_nxt.at_or_after(self.send_base) {
            0
        } else {
            (self.snd_nxt.distance_from(self.send_base) as usize).min(self.send.len())
        };
        self.send.len() - sent
    }

    fn transport_ticks_at(&self, now: Instant) -> [u64; 3] {
        let mut ticks = self.transport_ticks;
        if self.transport_busy() {
            let elapsed = now.saturating_sub(self.now);
            ticks[0] += elapsed;
            if let Some(index) = self.limited_chronograph() {
                ticks[index] = ticks[index].saturating_add(elapsed);
            }
        }
        ticks
    }

    fn transport_busy(&self) -> bool {
        !matches!(self.state, State::Closed | State::TimeWait)
            && (self.send.len() != 0
                || self.shutdown && self.cold.fin_sequence.is_none_or(|fin| !self.snd_una.after(fin)))
    }

    #[inline]
    fn limited_chronograph(&self) -> Option<usize> {
        let flight = self.flight();
        let room = self.snd_wnd.saturating_sub(flight);
        // A full segment of peer credit also covers a standalone FIN.
        if !self.send_backpressured && room >= self.mss as u32 && room != 0 {
            return None;
        }
        self.window_or_buffer_limited(flight, room)
    }

    fn window_or_buffer_limited(&self, flight: u32, room: u32) -> Option<usize> {
        let unsent = self.notsent_bytes();
        // Linux chronographs prioritize sndbuf over rwnd. Here NOSPACE means
        // an actual short/blocked core write, and ends at core writable credit.
        if self.send_backpressured
            && self.send_space_remaining() == 0
            && unsent == 0
            && matches!(self.state, State::Established | State::CloseWait)
            && flight < self.congestion.cwnd()
        {
            return Some(2);
        }
        let next_payload = unsent.min(self.mss) as u32;
        // Standalone FIN needs one peer-window sequence unit, but no
        // payload cwnd credit. Match transmit's PRR/recovery admission.
        let standalone_fin = unsent == 0
            && self.shutdown
            && self.cold.fin_sequence.is_none()
            && matches!(self.state, State::Established | State::CloseWait)
            && self.prr.is_none_or(|prr| {
                self.sack_recovery.map_or_else(
                    || prr.credit() != 0,
                    |recovery| {
                        !recovery.entry_pending
                            && self.recovery_credit(recovery) >= self.mss as u32
                    },
                )
            });
        let rwnd = self.synchronized()
            && (next_payload != 0
                && self.congestion.cwnd().saturating_sub(flight) >= next_payload
                && room < next_payload
                || standalone_fin && room == 0);
        rwnd.then_some(1)
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-1
    //= reason=Opt-in alternative to DupAck inference only with bidirectional negotiated SACK and a valid ledger.
    //# This document presents RACK-TLP, a TCP loss detection algorithm that
    //# improves upon the widely implemented duplicate acknowledgment
    //# (DupAck) counting approach described in [RFC5681] and [RFC6675]; it
    //# is RECOMMENDED as an alternative to that earlier approach.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-4
    //= reason=Requires negotiated SACK in both directions; connection owns its scoreboard.
    //# The connection MUST use selective acknowledgment (SACK) options
    //# [RFC2018], and the sender MUST keep SACK scoreboard information
    //# on a per-connection basis ("SACK scoreboard" has the same meaning
    //# here as in [RFC6675], Section 3).
    fn rack_enabled(&self) -> bool {
        self.config.rack & self.sack_receive & self.sack_send
            && self.cold.sack_fallback.is_none()
            && self.rack.valid()
    }

    fn tlp_arm_packets<const STREAM: bool>(&self) -> Option<u32> {
        // Plain state tests first, the flight before all (an ACK of every
        // byte arms nothing, as tcp_set_xmit_timer tests packets_out
        // first); the composite rack_enabled and synchronized last.
        if !(self.config.tlp
            && (STREAM || self.flight() != 0 && self.snd_wnd != 0)
            && self.consecutive_timeouts == 0
            && (STREAM || !self.retx_pending)
            && self.rack.deadline.is_none()
            // A clear slow_path leaves only the ledger's validity of these.
            && (!self.slow_path && self.rack.valid()
                || (STREAM || self.sack_post_rto.is_none())
                    && !self.congestion.in_recovery()
                    && self.ecn_pause.is_none_or(|deadline| self.now >= deadline)
                    && self.rack_enabled())
            // A loss probe must not bypass the PTB Restart allowance or
            // ordinary admission of known-dropped ranges.
            && (STREAM || self.ptb_idle())
            && (STREAM || self.synchronized()))
        {
            return None;
        }
        // Reuse the ledger's original data packet count if this event arms a PTO.
        let counts = self.rack.packet_counts();
        (counts.sacked == 0).then_some(counts.unacked)
    }

    fn tlp_eligible(&self) -> bool {
        self.tlp_arm_packets::<false>().is_some()
    }

    // Only this value is armed. The protocol-specific deadlines are candidate
    // expirations, not independent timers; RTO remains an unarmed reference.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-8
    //# The RACK reordering timer, the TLP PTO timer, the RTO, and Zero
    //# Window Probe (ZWP) timer [RFC793] are mutually exclusive and are used
    //# in different scenarios.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-8
    //# When arming a RACK reordering timer or TLP
    //# PTO timer, the sender SHOULD cancel any other pending timers.
    #[cfg(debug_assertions)]
    fn selected_loss_timer(&self) -> Option<(LossTimer, Instant)> {
        if let Some(deadline) = self.rack.deadline {
            Some((LossTimer::Rack, deadline))
        } else if let Some(deadline) = self.tlp_deadline {
            Some((LossTimer::Pto, deadline))
        } else if let Some(deadline) = self.persist_deadline {
            Some((LossTimer::Zwp, deadline))
        } else {
            self.rto_deadline.map(|deadline| (LossTimer::Rto, deadline))
        }
    }

    fn select_loss_timer(&mut self) {
        self.send_deadline = None;
        self.loss_timer = if let Some(deadline) = self.rack.deadline {
            self.tlp_deadline = None;
            Some((LossTimer::Rack, deadline))
        } else if let Some(deadline) = self.tlp_deadline {
            Some((LossTimer::Pto, deadline))
        } else if let Some(deadline) = self.persist_deadline {
            Some((LossTimer::Zwp, deadline))
        } else {
            self.rto_deadline.map(|deadline| (LossTimer::Rto, deadline))
        };
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
    //= reason=New-data and advancing cumulative ACK events arm PTO outside recovery/SACKed flights. Expiry gates do not constrain arming; closing data and absent-SRTT flights are covered.
    //# The sender SHOULD start or
    //# restart a loss probe PTO timer after transmitting new data (that was
    //# not itself a loss probe) or upon receiving an ACK that cumulatively
    //# acknowledges new data unless it is already in fast recovery, RTO
    //# recovery, or segments have been SACKed (i.e., RACK.segs_sacked is not
    //# zero).
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
    //= reason=Absent SRTT arms a one-second PTO capped by the unarmed RTO reference; expiry skips unsampled probes and restores RTO.
    //# Second, when there is no SRTT estimate available, the PTO SHOULD be 1
    //# second.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
    //= reason=Single original outstanding packet adds explicit peer_max_ack_delay_us, default499999us for RFC9293 delayed ACK bound, independently of our receiver ACK policy.
    //# Third, when the FlightSize is one segment, the sender MAY inflate the
    //# PTO by TLP.max_ack_delay to accommodate a potentially delayed
    //# acknowledgment and reduce the risk of spurious retransmissions.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
    //= reason=One second without SRTT; sampled single-packet flight adds the peer ACK budget, multi-packet flight adds the configurable scheduling margin (default2ms). This is a documented conservative SHOULD departure to reduce low-RTT spurious probes; bounded by the original RTO. pto_margin_ack_loss_and_rto_cap_wire tests default/zero/nonzero margins and real wire feedback.
    //# Summarizing these considerations in pseudocode form, a sender SHOULD
    //# use the following logic to select the duration of a PTO:
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
    //= reason=RTO cap, no-SRTT fallback and peer ACK budget are retained. The configurable multi-packet scheduling margin is scoped to the 2*SRTT line by duvet/rfc8985-additions.toml; it does not waive expiry gating, probe bounds or accounting. Short-packet flights retain their section9.4 peer-delay floor.
    //# TLP_calc_PTO():
    //# If SRTT is available:
    //# PTO = 2 * SRTT
    //# If FlightSize is one segment:
    //# PTO += TLP.max_ack_delay
    //# Else:
    //# PTO = 1 sec
    //#
    //# If Now() + PTO > TCP_RTO_expiration():
    //# PTO = TCP_RTO_expiration() - Now()
    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.4
    //= reason=Peer-delay inflation plus a short-packet-flight floor cover delayed and stretched short-packet ACKs; PTO is still capped by the unarmed RTO reference.
    //# To mitigate this
    //# complication, before sending a TLP loss probe retransmission, the
    //# sender should attempt to wait long enough that the receiver has sent
    //# any delayed ACKs that it is withholding.
    #[cfg(test)]
    fn schedule_tlp(&mut self) {
        self.arm_tlp(self.tlp_arm_packets::<false>());
        self.select_loss_timer();
    }

    fn single_tlp_interval(&self, packets: u32) -> Option<u64> {
        if packets != 1 {
            return None;
        }
        let srtt = self.rtt.srtt()?;
        Some(
            srtt.saturating_mul(2)
                .saturating_add(self.peer_max_ack_delay_ticks)
                .max(1),
        )
    }

    fn tlp_fallback_interval(
        config: &ConnectionConfig,
        peer_delay: u64,
        srtt: Option<u64>,
        packets: u32,
        has_short: impl FnOnce() -> bool,
    ) -> u64 {
        let Some(srtt) = srtt else {
            return config.timebase.ticks_from_us(1_000_000);
        };
        let mut pto = srtt.saturating_mul(2);
        if packets > 1 {
            pto = pto.saturating_add(config.timebase.ticks_from_us(config.tlp_timer_margin_us));
        }
        // Short originals retain their peer-delay floor even when ledger
        // splits leave no whole outstanding packet.
        if has_short() {
            pto = pto.max(srtt.saturating_add(peer_delay));
        }
        pto.max(1)
    }

    fn tlp_flight_packets(&self, data_packets: u32) -> u32 {
        // A standalone FIN, or the FIN left after its data was acknowledged,
        // counts as one more packet than the data ledger reports.
        let fin_packet = self.cold.fin_sequence.is_some_and(|fin| {
            fin.at_or_after(self.snd_una) && (self.cold.fin_standalone || fin == self.snd_una)
        });
        data_packets + u32::from(fin_packet)
    }

    // Keep the timebase, MSS and ledger reads off the sampled single-packet path.
    #[inline(never)]
    fn other_tlp_interval(&mut self, packets: u32) -> u64 {
        Self::tlp_fallback_interval(
            &self.config,
            self.peer_max_ack_delay_ticks,
            self.rtt.srtt(),
            packets,
            || self.rack.has_short_transmission(self.mss as u32),
        )
    }

    fn capped_tlp_deadline(&mut self, packets: u32, rto: Instant) -> Instant {
        let pto = self
            .single_tlp_interval(packets)
            .unwrap_or_else(|| self.other_tlp_interval(packets));
        self.now.saturating_add(pto).min(rto)
    }

    #[cfg(debug_assertions)]
    fn expected_tlp_deadline(&self, data_packets: u32) -> Option<Instant> {
        let rto = self.rto_deadline?;
        let packets = self.tlp_flight_packets(data_packets);
        let pto = self.single_tlp_interval(packets).unwrap_or_else(|| {
            Self::tlp_fallback_interval(
                &self.config,
                self.peer_max_ack_delay_ticks,
                self.rtt.srtt(),
                packets,
                || self.rack.has_short_transmission_ref(self.mss as u32),
            )
        });
        Some(self.now.saturating_add(pto).min(rto))
    }

    // The PTO deadline for `packets`, tlp_arm_packets() as the caller has
    // just computed it (a loss timer selection must follow). Linux likewise
    // recomputes the probe timeout on each arm and only resets its timer
    // (tcp_schedule_loss_probe).
    fn arm_tlp(&mut self, packets: Option<u32>) {
        debug_assert_eq!(packets, self.tlp_arm_packets::<false>());
        if let Some(data_packets) = packets {
            self.tlp_deadline = self.rto_deadline.map(|rto| {
                let packets = self.tlp_flight_packets(data_packets);
                self.capped_tlp_deadline(packets, rto)
            });
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.1
    //= reason=Constructor starts unset; fast/RTO recovery call reset_tlp to clear probe history/pending timers without inventing freshness.
    //# Reset TLP.is_retrans and TLP.end_seq when initiating a connection,
    //# fast recovery, or RTO recovery.
    fn reset_tlp(&mut self) {
        self.tlp_deadline = None;
        self.tlp_pending = false;
        self.cold.tlp_end = None;
        self.cold.tlp_flight = None;
        // Do not manufacture the fresh RTT sample required since the last probe.
    }

    // Called only for validated ACKs, before advancing SND.UNA.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
    //= reason=Without matching DSACK or bare duplicate ACK, ACK strictly beyond probe end reports repaired loss; equality keeps ambiguity pending.
    //# If the TLP
    //# sender does not receive such an indication, then it MUST assume that
    //# the original data segment, the TLP retransmission, or a corresponding
    //# ACK was lost for congestion control purposes.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
    //= reason=New-data, matching DSACK, ACK beyond and bare DupACK branches clear episode; only retransmitted beyond-end loss reports congestion.
    //# TLP_process_ack(ACK):
    //# If TLP.end_seq is not None AND ACK's ack. number >= TLP.end_seq:
    //# If not TLP.is_retrans:
    //# TLP.end_seq = None    /* TLP of new data delivered */
    //# Else if ACK has a DSACK option matching TLP.end_seq:
    //# TLP.end_seq = None    /* Case 1, above */
    //# Else If ACK's ack. number > TLP.end_seq:
    //# TLP.end_seq = None    /* Repaired the single loss */
    //# (Invoke congestion control to react to
    //# the loss event the probe has repaired)
    //# Else If ACK is a DupAck without any SACK option:
    //# TLP.end_seq = None     /* Case 2, above */
    fn tlp_ack(
        &mut self,
        ack: Seq,
        advancing: bool,
        dsack: bool,
        blocks: &[Option<(u32, u32)>; 4],
        duplicate: bool,
    ) -> bool {
        if self.cold.tlp_flight.is_some_and(|end| ack.at_or_after(end)) {
            self.cold.tlp_flight = None;
        }
        let Some((start, end, retransmit)) = self.cold.tlp_end else {
            return false;
        };
        if !ack.at_or_after(end) {
            return false;
        }
        let matching_dsack = dsack
            && blocks[0]
                .is_some_and(|(left, right)| start.at_or_after(Seq(left)) && Seq(right) == end);
        let repaired = retransmit && !matching_dsack && ack.after(end);
        if !retransmit
            || matching_dsack
            || repaired
            || (!advancing && duplicate && blocks.iter().all(Option::is_none))
        {
            self.cold.tlp_end = None;
        }
        repaired
    }

    //= https://www.rfc-editor.org/rfc/rfc6582#section-1
    //= reason=Directional SACK permission is retained; ACK processing selects SACK recovery from actual retained scoreboard evidence, or ordinary fallback without it. Opt-in RACK still requires peer SACK negotiation; Rfc9937 PRR also supports non-SACK recovery.
    //# This document applies to TCP connections that are unable to use the TCP Selective
    //# Acknowledgment (SACK) option, either because the option is not locally supported or
    //# because the TCP peer did not indicate a willingness to use SACK.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-1
    //= reason=Local receive-SACK permission is directional. Actual ACK scoreboard evidence selects RFC6675; absent evidence ordinary NewReno repairs two holes, for local sack=true/peer sack=false with RACK/PRR on or off. Limited Transmit still requires new SACK if permitted; existing first-flight directional SACK tests remain intact.
    //# This document applies to TCP connections that are unable to use the TCP Selective
    //# Acknowledgment (SACK) option, either because the option is not locally supported or because the
    //# TCP peer did not indicate a willingness to use SACK.
    fn sack_recovery_enabled(&self) -> bool {
        self.sack_receive && (!(self.config.rack || self.config.prr) || self.sack_send)
    }

    //= https://www.rfc-editor.org/rfc/rfc9937#section-5
    //= reason=Selected RFC6675 SACK, RACK and non-SACK NewReno compositions are covered separately by strict_prr_rack_pipe_reordered_originals_and_lost_retransmissions and rfc9937_no_sack_wire_delivery_cap_zero_ack_and_completion; no FACK claim.
    //# Thus, PRR MAY be used in
    //# conjunction with the loss detection algorithms specified or described
    //# in the following documents: Reno [RFC5681], NewReno [RFC6582], SACK
    //# [RFC6675], Forward Acknowledgment (FACK) [FACK], and Recent
    //# Acknowledgment Tail Loss Probe (RACK-TLP) [RFC8985].
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= reason=rack=false, negotiated SACK and valid byte ledger: literal Scoreboard::pipe values and successful committed HighRxt are asserted, independently of the RACK estimator.
    //# To
    //# calculate inflight, connections with SACK enabled and using [RFC6675]
    //# loss detection MAY use the "pipe" algorithm as specified in
    //# [RFC6675].
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= reason=Uses selected estimator, not raw cumulative flight: RACK excludes lost and SACKed bytes and restores committed copies. RFC6675/non-SACK estimators have separate exact tests.
    //# inflight = (estimated volume of in-flight data)
    fn recovery_pipe(&self, high_rxt: Seq) -> u32 {
        if self.rack_enabled() {
            self.rack.pipe()
        } else {
            // Outstanding PTB copies committed above HighRxt are in transit
            // too, though SetPipe's HighRxt term does not see them.
            self.scoreboard
                .pipe(self.snd_una, self.data_high(), high_rxt, self.mss as u32)
                + self.ptb_copy_pipe()
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9937#section-3
    //= reason=Normal output subtracts flight from cwnd; recovery_credit bounds selected recovery by pipe or strict PRR packet credit (whole packets of up to SMSS), with PRR setting cwnd=inflight+SndCnt in packets. RFC9937 section5 recommends RACK-TLP composition: its sole congestion-control exception is one accounted outstanding probe (RFC8985 sections7.3/9.3), not unrestricted recovery. RFC3042 section2 Limited Transmit is separately bounded to two SMSS without changing cwnd. ordinary_output_policy_matrix, selected_recovery_output_policy_matrix and probe_and_shrink_output_policy_matrix assert these distinct policies.
    //# At any given time, a connection MUST
    //# NOT send data if inflight (see below) matches or exceeds cwnd.
    fn recovery_credit(&self, recovery: SackRecovery) -> u32 {
        self.prr.map_or_else(
            || self.congestion.cwnd().saturating_sub(recovery.pipe),
            |prr| self.prr_bytes(prr),
        )
    }

    // PRR admits whole packets: Linux's tcp_cwnd_reduction sets cwnd in
    // packets, and tcp_xmit_retransmit_queue and tcp_write_xmit send whole
    // skbs within it. A packet carries up to one SMSS, so a credit of n
    // admits n segments of any size, never a segment cut to a byte remainder.
    fn prr_bytes(&self, prr: Prr) -> u32 {
        prr.credit().saturating_mul(self.mss as u32)
    }

    // PRR's packets are RACK's transmission units, Linux's skbs: an
    // original packet, or each piece a repair cut it into, as
    // tcp_retransmit_skb's tcp_fragment splits an skb. A unit counts as
    // delivered once all of it is cumulatively acknowledged or SACKed.
    // Those neither (Linux packets_out - sacked_out) are PRR's RecoverFS,
    // and the drop in them is an ACK's DeliveredData (tcp_newly_delivered).
    fn prr_unsacked(&self) -> u32 {
        let c = self.rack.diagnostic_packet_counts();
        c.unacked.saturating_sub(c.sacked)
    }

    // PRR's inflight in packets, Linux's tcp_packets_in_flight:
    // packets_out - (sacked_out + lost_out) + retrans_out.
    fn prr_in_flight(&self) -> u32 {
        let c = self.rack.diagnostic_packet_counts();
        c.unacked
            .saturating_sub(c.sacked + c.lost)
            .saturating_add(c.retransmitted)
    }

    // PRR's ssthresh in packets, as Linux keeps snd_ssthresh: the packets
    // that hold the byte target, rounded up. A partly acknowledged or short
    // packet leaves the byte target a fraction of SMSS above a whole count;
    // Linux's packet ssthresh still counts that packet, and rounding down
    // would leave the headroom byte PRR had, but no packet to use it.
    fn prr_target(&self) -> u32 {
        self.congestion.recovery_target().div_ceil(self.mss as u32)
    }

    // cwnd = inflight + SndCnt, in packets (Linux tcp_snd_cwnd_set), as bytes.
    fn set_prr_window(&mut self, pipe: u32, prr: Prr) {
        self.congestion.prr_window(
            pipe.saturating_add(prr.credit())
                .saturating_mul(self.mss as u32),
        );
    }

    //= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Congestion controller halves eligible flight, excludes limited bytes and avoids duplicate ECN reductions. This cites integration, not all congestion-control recommendations.
    //# However, the congestion control algorithms present in the de facto standard
    //# TCP implementations MUST be preserved [Stevens94].
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Entry records fixed data_high boundary; cumulative ACK at exclusive boundary ends recovery.
    //# (4.1) RecoveryPoint = HighData When the TCP sender receives a cumulative ACK
    //# for this data octet, the loss recovery phase is terminated.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Congestion on_sack_recovery sets cwnd=ssthresh=half eligible flight with RFC5681 minimum; outstanding limited bytes excluded even after partial ACK. ECN epoch guards prevent second reduction.
    //# (4.2) ssthresh = cwnd = (FlightSize / 2) The congestion window (cwnd) and
    //# slow start threshold (ssthresh) are reduced to half of FlightSize per
    //# [RFC5681]. Additionally, note that [RFC5681] requires that any segments sent
    //# as part of the Limited Transmit mechanism not be counted in FlightSize for
    //# the purpose of the above equation.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Entry initializes pipe from scoreboard and successful entry retransmission recomputes SetPipe with committed HighRxt, including when advisory SACK covers the head.
    //# (4.4) Run SetPipe () Set a "pipe" variable to the number of outstanding
    //# octets currently "in the pipe"; this is the data which has been sent by the
    //# TCP sender but for which no cumulative or selective acknowledgment has been
    //# received and the data has not been determined to have been dropped in the
    //# network. It is assumed that the data is still traversing the network path.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
    //= reason=Configurable PRR initialized on valid SACK recovery; default PRR is off.
    //# The Proportional Rate
    //# Reduction (PRR) algorithm [RFC6937] is RECOMMENDED for the specific
    //# congestion control actions taken upon the losses detected by RACK-
    //# TLP.
    //= https://www.rfc-editor.org/rfc/rfc9937#section-5
    //= reason=PRR uses the ssthresh target; strict_ack covers loss and cubic_ecn_prr covers eligible ECN and SafeACK credit. Optional ECN PRR is omitted/cancelled if the post-MSS logical target differs from ssthresh, preserving direct CUBIC below the threshold floor.
    //# PRR MAY be used in conjunction with any congestion control algorithm
    //# that intends to make a multiplicative decrease in its sending rate
    //# over approximately the time scale of one round-trip time, as long as
    //# the current volume of in-flight data is limited by a congestion
    //# window (cwnd) and the target volume of in-flight data during that
    //# reduction is a fixed value given by ssthresh.
    fn start_sack_recovery(&mut self) -> bool {
        let probe = self.cold.pmtud.as_ref().and_then(|p| p.eligible_probe_loss());
        if self.sack_guard.is_some()
            || self.sack_recovery.is_some()
            || !self.data_high().after(self.snd_una)
            || !self.congestion.on_sack_recovery_with_probe(
                self.snd_una,
                self.data_flight().saturating_sub(self.limited_sent),
                self.data_high(),
                probe,
            )
        {
            return false;
        }
        self.slow_path = true;
        self.cold.loss_events.sack_recoveries += 1;
        self.refresh_work = true;
        self.note_iw_loss(self.snd_una);
        self.reset_tlp();
        self.sack_recovery = Some(SackRecovery {
            recovery_point: self.data_high(),
            high_rxt: self.snd_una,
            rescue_rxt: None,
            entry_pending: true,
            pipe: self.recovery_pipe(self.snd_una),
        });
        if self.config.prr && self.sack_send && self.rack.valid() {
            self.prr = Some(Prr::new(self.prr_unsacked()));
        }
        self.retx_pending = false;
        self.limited_pending = false;
        self.ecn_cwr_pending |= self.ecn_feedback();
        true
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.2
    //= reason=Lost retransmissions remain eligible for revised RACK recovery selection; an additional congestion response is required only without active PRR.
    //# Therefore, the algorithm [RFC6675]
    //# MUST NOT be used with RACK-TLP; instead, a modified recovery
    //# algorithm that carefully addresses such a case is needed.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
    //= reason=Without active PRR, lost retransmissions receive one extra congestion response per committed-copy window; configured PRR alone does not imply an active episode.
    //# In the absence of PRR [RFC6937], when RACK-TLP detects a lost
    //# retransmission, the congestion control MUST trigger an additional
    //# congestion response per the aforementioned principle in [RFC5681].
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=RACK recovery entry depends on time-based losses; ACK path gates DupAck/scoreboard loss entry behind !rack_enabled().
    //# Otherwise, if some reordering has been observed, then RACK does not
    //# trigger fast recovery based on DupThresh.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=ACK and timer paths call shared detector and update recovery pipe; zero-window/invalid-ledger profile suppresses detection.
    //# When an ACK
    //# is received or the RACK reordering timer expires, call
    //# RACK_detect_loss_and_arm_timer().
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.1
    //= reason=All validated ACK feedback, including tail-probe ACK, goes through RACK detector and loss-triggered recovery.
    //# More specifically, RACK_detect_loss() (Step 5) would mark those
    //# earlier segments as lost.  Then the sender would trigger a fast
    //# recovery to recover those losses.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
    //= reason=Original losses share recovery entry; Rack snapshots committed retransmission copies to group losses across ACKs, while successful replacements can trigger a later response.
    //# If multiple original transmissions or retransmissions were lost in a
    //# window, the congestion control specified in [RFC5681] only reacts
    //# once per window.
    //= https://www.rfc-editor.org/rfc/rfc9937#section-5
    //= reason=Opt-in prr=true/rack=true composes PRR with modified RACK loss recovery; lost-copy ACK and timer detection preserve the active episode and target. Default prr=false is not evidence of enabling PRR by default.
    //# Because of the
    //# performance properties of RACK-TLP, including resilience to tail
    //# loss, reordering, and lost retransmissions, it is RECOMMENDED that
    //# PRR is implemented together with RACK-TLP loss recovery [RFC8985].
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
    //= reason=Lost-copy ACK/timer detection alone does not initiate a congestion response or end active PRR; boundary ACK traces separately assert completion and unchanged ending counters.
    //# A PRR episode ends upon either completing fast recovery or before
    //# initiating a new PRR episode due to a new congestion control response
    //# episode.
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
    //= reason=Active PRR keeps its flight snapshot and counters on retransmission loss; RACK still updates pipe and the ACK path accounts only current delivery without reinitialization.
    //# Upon entering fast
    //# recovery, PRR initializes RecoverFS, and RecoverFS remains constant
    //# during a given fast recovery episode.
    fn detect_rack(&mut self) -> (bool, bool) {
        if !self.rack_enabled() || self.snd_wnd == 0 {
            self.rack.deadline = None;
            return (false, false);
        }
        let old_pipe = self.rack.pipe();
        let retransmission_lost = self.rack.detect(
            self.now,
            self.sack_recovery.is_some() || self.sack_post_rto.is_some(),
            self.rtt.srtt(),
        );
        // RFC 8985 section 9.3 requires an additional response in the absence
        // of PRR, not merely when PRR is disabled in configuration. Active PRR
        // handles fresh loss through pipe and SafeACK (RFC 9937 section 6.2).
        let new_response = retransmission_lost && self.prr.is_none();
        if retransmission_lost {
            self.note_probe_loss(self.snd_una, true);
        }
        if new_response {
            self.congestion.retransmission_lost(self.data_flight());
        }
        let further_loss = self.rack.pipe() < old_pipe;
        if let Some((start, _)) = self.rack.lowest_lost(self.mss as u32) {
            self.note_probe_loss(start, self.rack.packet_counts().lost > 1);
            self.note_iw_loss(start);
            self.start_sack_recovery();
        }
        if let Some(mut recovery) = self.sack_recovery {
            recovery.pipe = self.rack.pipe();
            self.sack_recovery = Some(recovery);
        }
        (new_response, further_loss)
    }

    // Holds the new part of `payload`, the stream from `sequence`, within
    // `limit`, the right edge of the window offered.
    fn receive_payload<const IN_ORDER: bool>(
        &mut self,
        sequence: Seq,
        payload: RxPayload<'_>,
        fin: bool,
        push: bool,
        limit: Seq,
    ) -> crate::rx_queue::ReceiveOutcome {
        if !self.has_rx_timestamps || self.cold.input_timestamps == RxPacketTimestamps::default() {
            return self
                .receive
                .insert_segment::<IN_ORDER>(sequence, payload, fin, push, limit, |_, _| {});
        }
        let base = self.received_read;
        let timestamps = self.cold.input_timestamps;
        let metadata = &mut self.cold.rx_timestamps;
        self.receive
            .insert_segment::<IN_ORDER>(sequence, payload, fin, push, limit, |start, end| {
                if let (Some(start), Some(end)) =
                    (base.checked_add(start as u64), base.checked_add(end as u64))
                {
                    metadata.insert(start, end, timestamps);
                } else {
                    metadata.lost((end - start) as u64);
                }
            })
    }

    pub(crate) fn send_capacity(&self) -> usize {
        self.send_capacity
    }

    pub(crate) fn queued_end(&self) -> u64 {
        self.acknowledged + self.send.len() as u64
    }

    pub(crate) fn send_progress(&self) -> SendProgress {
        SendProgress {
            acknowledged: self.acknowledged,
            queued_end: self.queued_end(),
            unacknowledged_sequence: self.snd_una.0,
            next_write_sequence: self.send_base.wrapping_add(self.send.len() as u32).0,
        }
    }

    pub(crate) fn peek_rx_timestamps(
        &self,
        count: usize,
    ) -> Result<Option<RxReadTimestamps>, Error> {
        let mut timestamps = None;
        self.peek_rx_timestamps_into(count, &mut timestamps)?;
        Ok(timestamps)
    }

    // Keep the validation result independent of the stamps. A count-only
    // reader can discard the lookup while still checking the byte range.
    #[inline(always)]
    pub(crate) fn peek_rx_timestamps_into(
        &self,
        count: usize,
        out: &mut Option<RxReadTimestamps>,
    ) -> Result<(), Error> {
        if count == 0 {
            *out = None;
            return Ok(());
        }
        if count > self.readable_bytes().max(self.terminal_readable_bytes()) {
            return Err(Error::InvalidArgument);
        }
        let end = self
            .received_read
            .checked_add(count as u64)
            .ok_or(Error::InvalidArgument)?;
        *out = Some(RxReadTimestamps {
            start: self.received_read,
            end,
            timestamps: if self.has_rx_timestamps {
                self.cold.rx_timestamps.at(end - 1)
            } else {
                RxPacketTimestamps::default()
            },
        });
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn input_with_timestamps(
        &mut self,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
        timestamps: RxPacketTimestamps,
    ) -> Result<(), Error> {
        self.input_with_metadata(
            now,
            traffic_class,
            segment,
            crate::RxPacketMetadata {
                timestamps,
                ..Default::default()
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn input_with_metadata(
        &mut self,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
        metadata: crate::RxPacketMetadata,
    ) -> Result<(), Error> {
        metadata.timestamps.validate(self.config.timebase)?;
        metadata.validate_segment(segment)?;
        self.with_local_tx(|c, pool| {
            c.input_validated_in(pool, now, traffic_class, segment, &metadata, None)
        })
        .map(|_| ())
    }

    pub(crate) fn input_validated_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
        metadata: &crate::RxPacketMetadata,
        authorization: Option<crate::endpoint::CrossingSynAuthorization>,
    ) -> Result<bool, Error> {
        debug_assert!(metadata.timestamps.validate(self.config.timebase).is_ok());
        debug_assert!(metadata.validate_segment(segment).is_ok());
        if authorization.is_none()
            && metadata.tcp_segment_size.is_none()
            && metadata.timestamps.software.is_none()
            && metadata.timestamps.hardware.is_none()
        {
            debug_assert_eq!(self.cold.input_timestamps, RxPacketTimestamps::default());
            debug_assert!(self.input_segment_size.is_none());
            return self
                .input_with_traffic_class_in(pool, now, traffic_class, segment)
                .map(|()| false);
        }
        self.cold.input_timestamps = metadata.timestamps;
        self.input_segment_size = metadata.tcp_segment_size;
        let was_early = self.cold.fast_open_early;
        let authorized = authorization.is_some();
        let result = if authorized {
            self.input_authorized(pool, now, traffic_class, segment, authorization, None)
        } else {
            self.input_with_traffic_class_in(pool, now, traffic_class, segment)
        };
        self.cold.input_timestamps = RxPacketTimestamps::default();
        self.input_segment_size = None;
        result.map(|()| authorized && !was_early && self.cold.fast_open_early)
    }

    pub(crate) fn acknowledged(&self) -> u64 {
        self.acknowledged
    }
    pub(crate) fn close_reason(&self) -> Option<CloseReason> {
        self.reason
    }
    pub(crate) fn unacknowledged(&self) -> u32 {
        self.snd_una.0
    }
    pub(crate) fn events_pending(&self) -> bool {
        !self.events.is_empty()
            || (self.tx_timestamps_active() && self.cold.tx_timestamps.signalled())
    }
    #[cfg(test)]
    pub(crate) fn take_events(&mut self) -> ConnectionEvents {
        self.take_reported_events(true).unwrap_or_default()
    }

    #[inline]
    pub(crate) fn take_reported_events(&mut self, errors: bool) -> Option<ConnectionEvents> {
        let tx_signal = self.tx_timestamps_active() && self.cold.tx_timestamps.take_signal();
        self.events.take(self.acknowledged, tx_signal, errors)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
    //# The TCP implementation MUST (MUST-33) provide a way for the application to learn
    //# how much urgent data remains to be read from the connection, or at least to
    //# determine whether more urgent data remains to be read [19].
    pub(crate) fn urgent_remaining(&self) -> u64 {
        if self.handshake_pending() && !self.cold.fast_open_early
            || self.state == State::Closed && self.reason != Some(CloseReason::Normal)
        {
            return 0;
        }
        self.cold.rcv_up.unwrap_or(0).saturating_sub(self.received_read)
    }

    pub(crate) fn readable_bytes(&self) -> usize {
        if self.state == State::Closed
            && (self.reason != Some(CloseReason::Normal) || !self.receive.eof())
        {
            0
        } else {
            self.open_readable_bytes()
        }
    }

    pub(crate) fn open_readable_bytes(&self) -> usize {
        if self.read_closed || self.handshake_pending() && !self.cold.fast_open_early {
            0
        } else {
            self.receive.readable()
        }
    }

    pub(crate) fn terminal_readable_bytes(&self) -> usize {
        if self.state == State::Closed
            && (self.handshake_complete || self.cold.fast_open_early)
            && !self.read_closed
        {
            self.receive.readable()
        } else {
            0
        }
    }

    pub(crate) fn peek_terminal(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.state != State::Closed {
            return Err(Error::InvalidState);
        }
        Ok(if self.terminal_readable_bytes() != 0 {
            self.receive.peek(out)
        } else {
            0
        })
    }

    pub(crate) fn read_terminal(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        if self.state != State::Closed {
            return Err(Error::InvalidState);
        }
        let count = if self.terminal_readable_bytes() != 0 {
            self.receive.read(out)
        } else {
            0
        };
        self.receive_used -= count;
        self.received_read = self.received_read.saturating_add(count as u64);
        if self.has_rx_timestamps {
            self.cold.rx_timestamps.consumed(self.received_read);
        }
        // Terminal draining never schedules ACKs or window updates.
        Ok(count)
    }

    pub(crate) fn read_frames_terminal(
        &mut self,
        out: &mut [Option<crate::RxFrame>],
    ) -> Result<(usize, usize), Error> {
        if self.state != State::Closed {
            return Err(Error::InvalidState);
        }
        let (frames, count) = if self.terminal_readable_bytes() != 0 {
            let (frames, count, _storage) = self.receive.read_frames_with_storage(out);
            (frames, count)
        } else {
            (0, 0)
        };
        self.receive_used -= count;
        self.received_read = self.received_read.saturating_add(count as u64);
        if self.has_rx_timestamps {
            self.cold.rx_timestamps.consumed(self.received_read);
        }
        Ok((frames, count))
    }

    #[cfg(debug_assertions)]
    pub(crate) fn route_advice_pending(&self) -> bool {
        self.cold.route_advice_pending
    }

    pub(crate) fn take_route_advice(&mut self) -> bool {
        core::mem::take(&mut self.cold.route_advice_pending)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
    //# Implementers MAY include "keep-alives" in their TCP implementations (MAY-5),
    //# although this practice is not universally accepted.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
    //# If keep-alives are included, the application MUST be able to turn them on or off
    //# for each TCP connection (MUST-24),
    pub(crate) fn set_keepalive(
        &mut self,
        keepalive: Option<KeepaliveConfig>,
    ) -> Result<(), Error> {
        if keepalive.is_some_and(|k| k.idle_us == 0 || k.interval_us == 0 || k.probes < 2) {
            return Err(Error::InvalidArgument);
        }
        self.cold.keepalive = keepalive;
        self.has_keepalive = keepalive.is_some();
        self.cold.keepalive_probes = 0;
        self.keepalive_pending = false;
        self.keepalive_deadline =
            if self.state == State::Established && self.send.len() == 0 && self.flight() == 0 {
                keepalive.map(|k| {
                    self.now
                        .saturating_add(self.config.timebase.ticks_from_us(k.idle_us))
                })
            } else {
                None
            };
        self.rare_timers.set(true);
        self.arm_work();
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
    //# (d) An application MUST (MUST-21) be able to set the value for R2 for a
    //# particular connection.
    pub(crate) fn set_user_timeout(&mut self, timeout_us: u64) -> Result<(), Error> {
        if timeout_us == 0 {
            return Err(Error::InvalidArgument);
        }
        self.send_deadline = None;
        self.user_timeout_us = timeout_us;
        Ok(())
    }

    pub(crate) fn set_application_timeout(&mut self, timeout_us: Option<u64>) -> Result<(), Error> {
        if timeout_us == Some(0) {
            return Err(Error::InvalidArgument);
        }
        self.application_timeout_us = timeout_us;
        if timeout_us.is_some() {
            self.rare_timers.set(true);
        } else if self.rare_timers.get() {
            self.recheck_rare_timers();
        }
        Ok(())
    }

    pub(crate) fn application_timeout(&self) -> Option<u64> {
        self.application_timeout_us
    }

    pub(crate) fn set_handshake_retransmission_limit(&mut self, limit: Option<NonZeroU8>) {
        self.cold.handshake_retransmission_limit = limit;
    }

    pub(crate) fn handshake_retransmission_limit(&self) -> Option<NonZeroU8> {
        self.cold.handshake_retransmission_limit
    }

    fn record_syn_departure(&mut self, timestamp: Option<u32>) {
        if !self.cold.passive_open
            && let Some(value) = timestamp
        {
            let first = self.cold.syn_timestamp_range.map_or(value, |(first, _)| first);
            self.cold.syn_timestamp_range = Some((first, value));
        }
        if self.cold.syn_committed {
            self.cold.committed_syn_retransmissions =
                self.cold.committed_syn_retransmissions.saturating_add(1);
        }
        self.cold.syn_committed = true;
    }

    //= https://www.rfc-editor.org/rfc/rfc5927#section-5.2
    //= reason=Selected connection-local policy: network_error mutates only the matched Connection and PMTU feedback has no cross-connection cache. The existing validation test checks live-sequence rejection and error processing on that instance.
    //# Additionally, they do not extrapolate ICMP errors across TCP connections. This
    //# policy is based on the premise that TCP should be as robust as possible. Aborting
    //# the connection would be to ignore the valuable feature of the Internet -- that for
    //# many internal failures, it reconstructs its function without any disruption of the
    //# endpoints [RFC0816].

    pub(crate) fn network_error(
        &mut self,
        now: Instant,
        quoted_sequence: u32,
        error: NetworkError,
    ) -> Result<bool, Error> {
        self.update_time(now)?;
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
        //# Source Quench
        //# TCP implementations MUST silently discard any received ICMP Source
        //# Quench messages (MUST-55).
        if error == NetworkError::SourceQuench
            || matches!(self.state, State::Closed | State::TimeWait)
            || !self.quote_in_window(Seq(quoted_sequence))
        {
            return Ok(false);
        }
        self.apply_network_error(error);
        Ok(true)
    }

    /// The advice about this connection's own reserved attempt, withdrawn
    /// unsubmitted (`Endpoint::discard_unsubmitted`): the local Host's
    /// authority stands in for the quoted-sequence check, which exists to
    /// reject reports about sequence space never sent.
    pub(crate) fn unsubmitted_network_error(
        &mut self,
        now: Instant,
        error: NetworkError,
    ) -> Result<bool, Error> {
        self.update_time(now)?;
        if error == NetworkError::SourceQuench || matches!(self.state, State::Closed | State::TimeWait)
        {
            return Ok(false);
        }
        self.apply_network_error(error);
        Ok(true)
    }

    fn apply_network_error(&mut self, error: NetworkError) {
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
        //= reason=Acts on adapter-classified errors only; soft errors remain nonterminal.
        //# Since these Unreachable messages indicate soft error conditions, a
        //# TCP implementation MUST NOT abort the connection (MUST-56), and it
        //# SHOULD make the information available to the application (SHLD-25).
        self.events.network_error(error);
        if let Some(p) = &mut self.cold.pmtud {
            p.network_error();
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
        //# These are hard error conditions, so TCP implementations SHOULD abort the
        //# connection (SHLD-26).
        if error == NetworkError::HardUnreachable {
            self.terminal(CloseReason::NetworkError);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3.1
    //= reason=Peer MSS is stored separately from receive capability; missing IPv4 MSS defaults536 and emitted packets remain <=576 even with local MTU9000.
    //# A host doing PMTU Discovery must obey the rule that it not send IP datagrams larger
    //# than 576 octets unless it has permission from the receiver. For TCP connections,
    //# this means that a host must not send datagrams larger than 40 octets plus the
    //# Maximum Segment Size (MSS) sent by its peer.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3.1
    //= reason=Peer MSS is stored separately from receive capability; missing IPv4 MSS defaults536 and emitted packets remain <=576 even with local MTU9000.
    //# Note: The TCP MSS is defined to be the relevant IP datagram size minus 40 [9]. The
    //# default of 576 octets for the maximum IP datagram size yields a default of 536
    //# octets for the TCP MSS.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
    //= reason=Peer MSS is stored separately from receive capability; missing IPv4 MSS defaults536 and emitted packets remain <=576 even with local MTU9000.
    //# A TCP implementation must also store the MSS value received from its peer (which
    //# defaults to 536), and not send any segment larger than this MSS, regardless of the
    //# PMTU. In 4.xBSD-derived implementations, this requires adding an additional field to
    //# the TCP state record.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.2
    //= reason=Initial/search bound intersects supplied interface, peer, administrative and allocation limits. Administrative ceilings survive validated growth without changing receive MSS.
    //# The initial value for search_high SHOULD be the largest possible packet that might
    //# be supported by the flow. This may be limited by the local interface MTU, by an
    //# explicit protocol mechanism such as the TCP MSS option, or by an intrinsic limit
    //# such as the size of a protocol length field. In addition, the initial value for
    //# search_high MAY be limited by a configuration option to prevent probing above some
    //# maximum size. Search_high is likely to be the same as the initial Path MTU as
    //# computed by the classical Path MTU Discovery algorithm.

    fn path_bound(&self, link: u32) -> u32 {
        let base = if self.cold.tuple.local.is_ipv4() { 20 } else { 40 };
        let floor = min_mtu(self.cold.tuple.local.is_ipv4());
        // A tiny peer/allocation ceiling limits packetization, not the IP
        // family's minimum legal path estimate. Such flows cannot size-probe.
        link.min(
            (u32::from(self.send_ip_payload_limit) + u32::from(self.ip_header_len))
                .max(floor),
        )
        .min((u32::from(self.cold.peer_mss.min(self.cold.send_mss_limit)) + base + 20).max(floor))
        .min((u32::from(self.cold.config_mss) + base + 20).max(floor))
    }

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
    //= reason=Dynamic send path MSS never mutates the receive offer (Host-derived when managed, configured when raw); family-floor wire test asserts unchanged receive capability.
    //# PMTU Discovery does not affect the value sent in the TCP MSS option, because that
    //# value is used by the other end of the connection, which may be using an unrelated
    //# PMTU value.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
    //= reason=IPv6 core stores peer MSS separately, defaults1220, caps transmit size independently of local link and retains receive MSS1460.
    //# A TCP implementation must also store the Maximum Segment Size (MSS) value received
    //# from its peer, which represents the EMTU_R, the largest packet that can be
    //# reassembled by the receiver, and must not send any segment larger than this MSS,
    //# regardless of the PMTU.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
    //= reason=IPv6 core stores peer MSS separately, defaults1220, caps transmit size independently of local link and retains receive MSS1460.
    //# The value sent in the TCP MSS option is independent of the PMTU; it is determined by
    //# the receiver reassembly limit EMTU_R. This MSS option value is used by the other end
    //# of the connection, which may be using an unrelated PMTU value. See Section 5,
    //# "Packet Size Issues", and Section 8.3, "Maximum Upper-Layer Payload Size", of
    //# [RFC8200] for information on selecting a value for the TCP MSS option.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
    //= reason=Connection caches PMTU-derived MSS and bounds packetization by it; family-floor wire tests assert repaired packets within the updated PMTU. GET_MAXSIZES polling is an example, not a required API. Probe behavior is the selected RFC4821 extension.
    //# The TCP layer must track the PMTU for the destination of a connection; it should
    //# not send datagrams that would be larger than this. A simple implementation could
    //# ask the IP layer for this value (using the GET_MAXSIZES interface described in
    //# [1]) each time it created a new segment, but this could be inefficient.
    //# Moreover, TCP implementations that follow the "slow-start" congestion-avoidance
    //# algorithm [4] typically calculate and cache several other values derived from
    //# the PMTU. It may be simpler to receive asynchronous notification when the PMTU
    //# changes, so that these variables may be updated.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.1
    //= reason=Enabled TCP limits complete IPv6 packets to the path budget rather than invoking source fragmentation; the family-floor test parses base-header packets and checks resized retry length with timestamp options. Extension headers and shared caches are not prerequisites of this avoidance recommendation.
    //# However, packetization layers are encouraged to avoid sending messages that will
    //# require source fragmentation (for the case against fragmentation, see [FRAG]).

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
    //= reason=Connection uses the PMTU-derived budget for ordinary data/retries and a distinct bounded real-data probe size. Dual-family wire tests check the exact larger probe and unchanged effective PMTU before ACK; base-header IPv6 packets are unfragmented. IP-service polling is an optional implementation example.
    //# A packetization layer (e.g., TCP) must use the PMTU for the path(s) in use by a
    //# connection; it should not send segments that would result in packets larger than
    //# the PMTU, except to probe during PMTU Discovery (this probe packet must not be
    //# fragmented to the PMTU). A simple implementation could ask the IP layer for this
    //# value each time it created a new segment, but this could be inefficient. An
    //# implementation typically caches other values derived from the PMTU. It may be
    //# simpler to receive asynchronous notification when the PMTU changes, so that
    //# these variables may be also updated.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.5
    //= reason=TCP packetizes ordinary data to the path budget and provides real-data discovery probes. The dual-family test checks complete probe length and ACK-confirmed increase; this is the transport duty, not an NFS conformance claim.
    //# In this case, the transport is responsible for ensuring that transmitted
    //# segments (except probes) conform to the Path MTU, including supporting PMTU
    //# Discovery probe transmissions as needed.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
    //= reason=Implemented operative behavior: a PTB indicating a lost PMTU probe is not a congestion notification. Probe attribution invalidates the probe size for Unchanged, Deferred, Decreased and older-incarnation reports alike while finite isolated-probe proof survives, a congestion-loss response is suppressed only after receiver delivery and recovery exit, and neither the PTB nor its exact-range repair reduces cwnd or ssthresh, enters or extends recovery or starts PRR. Accepted lower PMTU still calls refresh_path_mss and Congestion::set_mss, rescaling the byte congestion window when MSS decreases; the dual-family receiver matrix asserts that ratio. Remaining (T23, AC-27): only the standards decision whether that RFC 5681/RFC 4821 MSS-decrease rescaling conflicts with "the congestion window may not change"; required MSS rescaling is preserved.
    //# A loss caused by a PMTU probe indicated by the reception of a Packet Too Big message must not be considered as a congestion notification, and hence the congestion window may not change.
    fn refresh_path_mss(&mut self) {
        self.refresh_path_mss_with(true);
    }

    // `repair` selects whether an MSS decrease schedules the generic head
    // retry (non-PTB causes) or only updates the packet budget.
    fn refresh_path_mss_with(&mut self, repair: bool) {
        let Some(link) = self.cold.pmtud.as_ref().map(|p| p.info.first_hop_mtu) else {
            if self.cold.managed_path.is_some() {
                let base = if self.cold.tuple.local.is_ipv4() { 20 } else { 40 };
                let options = usize::from(self.ip_header_len - base) + if self.timestamps { 12 } else { 0 };
                let effective = usize::from(self.cold.peer_mss.min(self.cold.send_mss_limit)
                    .min(self.cold.user_mss.unwrap_or(u16::MAX)))
                    .min(usize::from(self.cold.config_mss)).saturating_sub(options).max(1)
                    .min(self.path_payload_limit().saturating_sub(20 + if self.timestamps { 12 } else { 0 }).max(1));
                self.update_path_mss(effective, repair);
            }
            return;
        };
        let bound = self.path_bound(link);
        let p = self.cold.pmtud.as_mut().unwrap();
        if self.cold.managed_path.is_some() {
            p.constrain_network(bound);
        } else {
            p.constrain(bound);
        }
        let mss = p
            .info
            .current_mtu
            .saturating_sub(
                u32::from(self.ip_header_len) + 20 + if self.timestamps { 12 } else { 0 },
            )
            .max(1) as usize;
        let base = if self.cold.tuple.local.is_ipv4() { 20 } else { 40 };
        let options = usize::from(self.ip_header_len - base) + if self.timestamps { 12 } else { 0 };
        let ceiling = usize::from(
            self.cold.peer_mss
                .min(self.cold.send_mss_limit)
                .min(self.cold.user_mss.unwrap_or(u16::MAX)),
        )
        .min(usize::from(self.cold.config_mss))
        .saturating_sub(options)
        .max(1);
        let budget = (self.send_ip_payload_limit as usize)
            .saturating_sub(20 + if self.timestamps { 12 } else { 0 })
            .max(1);
        self.update_path_mss(
            mss.min(ceiling).min(budget).min(self.managed_payload_mss()),
            repair,
        );
        self.resolve_probe_response();
    }

    pub(crate) fn reserved_pacing_deadline(&self, now: Instant, d: &Departure) -> Option<Instant> {
        if d.bypass || d.initial_burst || !d.stream {
            return None;
        }
        if d.interval.is_some() {
            self.general_pacing_deadline(now)
        } else if d.legacy_rate.is_some() {
            self.cold.pacing_deadline.filter(|&deadline| now < deadline)
        } else {
            None
        }
    }

    pub(crate) fn validate_reserved_output(
        &self,
        now: Instant,
        d: &Departure,
        offset: usize,
        count: usize,
    ) -> Result<(), Error> {
        self.check_time(now)?;
        if now < d.selected_at {
            return Err(Error::TimeWentBackwards);
        }
        if offset > d.payload || count > d.payload - offset {
            return Err(Error::InvalidArgument);
        }
        if d.stream
            && count != 0
            && let Some(selection) = self.cold.reserved_ledger
        {
            let start = Seq(d.start).wrapping_add(u32::from(d.syn) + offset as u32);
            if !self.rack.validate_departure(
                selection,
                start,
                start.wrapping_add(count as u32),
                now,
            ) {
                return Err(Error::InvalidArgument);
            }
        }
        Ok(())
    }

    /// `validate_reserved_output` of the segments of a GSO reservation that
    /// cover `bytes` from `offset`, each accepted at `now` in turn: once this
    /// holds, none of those acceptances can fail part way through a group.
    pub(crate) fn validate_reserved_group(
        &self,
        now: Instant,
        d: &Departure,
        offset: usize,
        bytes: usize,
    ) -> Result<(), Error> {
        let s = d.segmentation.ok_or(Error::InvalidArgument)?;
        self.validate_reserved_output(now, d, offset, bytes)?;
        if let Some(selection) = self.cold.reserved_ledger
            && !self.rack.validate_departure_group(
                selection,
                Seq(d.start).wrapping_add(offset as u32),
                s.segment_payload_len as u32,
                bytes,
                now,
            )
        {
            return Err(Error::InvalidArgument);
        }
        Ok(())
    }

    fn record_fin_departure(&mut self, start: Seq, payload: usize) {
        self.cold.fin_needs_separate_credit = payload == 0
            || self
                .rack
                .record_fin_payload(start, start.wrapping_add(payload as u32));
    }

    /// Returns whether the reservation ends at this fragment although its
    /// suffix was not emitted: a PTB repair split during Restart, whose
    /// never-charged suffix stays pending repair work.
    #[cfg(test)]
    pub(crate) fn accept_reserved_output(
        &mut self,
        now: Instant,
        d: &mut Departure,
        offset: usize,
        count: usize,
        finished: bool,
    ) -> Result<bool, Error> {
        self.validate_reserved_output(now, d, offset, count)?;
        Ok(self.with_local_tx(|c, pool| {
            c.accept_validated_output_in(pool, now, d, offset, count, finished)
        }))
    }

    /// `accept_reserved_output` once `validate_reserved_output` held for
    /// the same arguments, with the connection unchanged since (a held
    /// reservation freezes it). Structurally infallible after validation.
    pub(crate) fn accept_validated_output_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        d: &mut Departure,
        offset: usize,
        count: usize,
        finished: bool,
    ) -> bool {
        self.commit_selected_checked(pool, now, d, offset, count, finished, false)
    }

    // Called immediately after selecting this scalar packet, before releasing
    // the owner. A new data packet with a ledger selection just appended
    // exactly one interval. A control-only packet has no interval to check.
    pub(crate) fn can_submit_immediate(&self, now: Instant) -> Option<Departure> {
        let d = self.cold.last_departure?;
        if d.segmentation.is_some() {
            return None;
        }
        if d.fresh_data || !d.stream {
            debug_assert!(self.validate_reserved_output(now, &d, 0, d.payload).is_ok());
            Some(d)
        } else {
            self.validate_reserved_output(now, &d, 0, d.payload)
                .is_ok()
                .then_some(d)
        }
    }

    // Structurally infallible synchronous departure commit for a stream record
    // selected at `now` with the owner held exclusively.
    #[cfg(test)]
    pub(crate) fn submit_immediate_stream(&mut self, now: Instant, r: StreamRecord) {
        self.submit_immediate_stream_in(now, r);
    }

    // Linux's tcp_event_new_data_sent for the original selection just
    // encoded at `now` and taken by the backend: what the offer's staged
    // commit left to submission, in one pass. The owner was held
    // exclusively since selection, which left the RTO, the head, the undo
    // records and the RACK ledger untouched.
    // Returns whether the submitted stream exhausted both queued data and ACK work.
    pub(crate) fn submit_immediate_stream_in(&mut self, now: Instant, r: StreamRecord) -> bool {
        debug_assert!(self.now == now && self.cold.pmtud.is_none());
        if !r.has_data() {
            // Selection settled the advertised window and idle timers.
            // This ACK consumes no send sequence space or RACK entry.
            self.ack_departed(r.data_ack, false, r.received_syn_data_acked);
            return !self.ack_pending;
        }
        debug_assert!(self.cold.repair_undo.is_none() && self.cold.reserved_retransmit_counts.is_none());
        // The backend already owns this packet. No reservation can
        // present its token to validate or commit it a second time.
        debug_assert!(self.cold.reserved_ledger.is_none());
        if self.rto_deadline.is_none() {
            // A non-head departure keeps the oldest outstanding packet's
            // timer (`prior_rto_deadline`).
            let rto = self.rto();
            let head = if r.start == self.snd_una {
                None
            } else {
                self.rack.head_transmission(self.snd_una)
            };
            self.rto_deadline = Some(head.map_or(now, |(_, sent)| sent).saturating_add(rto));
        }
        self.commit_ack_window(r.window, false, false);
        self.account_data_flight(true, now, r.unsent as usize);
        self.congestion.on_startup_sent(self.snd_nxt, false);
        self.rack
            .record_submitted_original(r.start, r.end, now, true);
        if self.has_local_resource {
            if let Some(resource) = self.cold.local_resource.take() {
                self.application_progress_at = resource.epoch.unwrap_or(now);
            }
            self.has_local_resource = false;
        }
        self.ack_departed(r.data_ack, true, r.received_syn_data_acked);
        // The submitted original is sampled by its RACK interval.
        if self.sample.is_some_and(|(edge, _)| edge == r.end) {
            self.sample = None;
        }
        self.last_sent = now;
        self.arm_submitted_stream(r.unsent);
        r.unsent == 0 && !self.ack_pending
    }

    // Structurally infallible synchronous departure commit for a preflighted
    // scalar selection at `now` (proven by `can_submit_immediate(now)`).
    #[cfg(test)]
    pub(crate) fn submit_immediate_departure(
        &mut self,
        now: Instant,
        d: Departure,
        receipt: crate::PhysicalReceipt,
    ) {
        self.with_local_tx(|c, pool| c.submit_immediate_departure_in(pool, now, d, receipt));
    }

    pub(crate) fn submit_immediate_departure_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        mut d: Departure,
        receipt: crate::PhysicalReceipt,
    ) {
        let count = d.payload;
        debug_assert_eq!(d.selected_at, now);
        let withdrawn = self.commit_selected_checked(pool, now, &mut d, 0, count, true, true);
        debug_assert!(!withdrawn);
        self.certify_submission(&d, 0, count, receipt);
    }

    fn commit_selected_checked(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        d: &mut Departure,
        offset: usize,
        count: usize,
        finished: bool,
        immediate: bool,
    ) -> bool {
        debug_assert!(self.validate_reserved_output(now, d, offset, count).is_ok());
        let whole_packet = if d.stream
            && count != 0
            && let Some(selection) = self.cold.reserved_ledger
        {
            let start = Seq(d.start).wrapping_add(u32::from(d.syn) + offset as u32);
            // Validated; nothing since changed the intervals.
            if immediate && d.fresh_data {
                self.rack.commit_new_packet(selection)
            } else {
                self.rack.commit_validated_departure(
                    selection,
                    start,
                    start.wrapping_add(count as u32),
                    now,
                )
            }
        } else {
            false
        };
        self.accept_departed_output_checked(
            pool,
            now,
            d,
            offset,
            count,
            finished,
            whole_packet && now == d.selected_at && d.tlp && !d.syn && !d.fin,
        )
    }

    /// `accept_reserved_output` of each segment of a GSO reservation that
    /// covers `bytes` from `offset`, in turn at `now`, after
    /// `validate_reserved_group` held. RACK records the whole group at once:
    /// what the rest of each acceptance reads of it (packet counts, short
    /// transmissions, its timer) is overwritten by the last segment's, which
    /// sees every segment committed either way. Fresh data only; SYN,
    /// retransmission and PTB repair acceptances, which record more in RACK,
    /// take each segment alone.
    pub(crate) fn accept_reserved_group_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        d: &mut Departure,
        offset: usize,
        bytes: usize,
        finished: bool,
    ) {
        let s = d.segmentation.unwrap();
        let size = s.segment_payload_len;
        let segments = bytes.div_ceil(size);
        let whole = !(d.syn || d.retransmission || d.ptb_repair);
        debug_assert!(self.validate_reserved_group(now, d, offset, bytes).is_ok());
        if whole
            && d.stream
            && let Some(selection) = self.cold.reserved_ledger
        {
            self.rack.commit_validated_group(
                selection,
                Seq(d.start).wrapping_add(offset as u32),
                size as u32,
                bytes,
                now,
            );
        }
        // Collapse O(N) per-segment departure updates into one O(1) pass for
        // fresh stream GSO groups (same `now`, additive pacer/PRR, RACK already
        // committed above).
        if whole
            && d.stream
            && bytes != 0
            && !d.keepalive
            && !d.persist
            && !d.shrink
            && !d.loss_probe
            && d.legacy_rate.is_none()
        {
            self.cold.repair_undo = None;
            if self.local_resource_active() {
                if let Some(resource) = self.cold.local_resource.take() {
                    self.application_progress_at = resource.epoch.unwrap_or(now);
                }
                self.has_local_resource = false;
            }
            self.cold.reserved_retransmit_counts = None;
            if finished && d.defer_push {
                self.send.collapse_push(
                    pool,
                    Seq(d.start).distance_from(self.send_base) as usize,
                    d.payload,
                );
                self.large_send_ring = self.send.entries_storage_bytes() > SEND_RING_RESERVE;
                d.defer_push = false;
            }
            if let Some(p) = &mut self.cold.pmtud {
                for n in 0..segments {
                    let (at, count) = (offset + n * size, size.min(bytes - n * size));
                    let start = Seq(d.start).wrapping_add(at as u32);
                    p.sent(
                        start,
                        start.wrapping_add(count as u32),
                        (count + s.tcp_header_len) as u32 + u32::from(self.ip_header_len),
                        self.ip_header_len,
                        false,
                    );
                    if self.cold.managed_path.is_some() {
                        p.defer_proof_latest();
                    }
                }
            }
            if d.deferred_fresh && !finished {
                self.cold.reserved_retransmit_counts = Some(self.rack.diagnostic_packet_counts());
                self.cold_tx_dirty = true;
            }
            debug_assert!(self.check_time(now).is_ok());
            self.commit_checked_time(now);
            if let Some(prr) = &mut self.prr
                && prr.timer_repair()
            {
                prr.sent(segments as u32);
                if finished {
                    prr.finish_timer_repair();
                }
            }
            self.ack_departed(d.data_ack, d.fresh_data, d.received_syn_data_acked);
            d.data_ack = false;
            let end = Seq(d.start).wrapping_add(d.payload as u32 + u32::from(d.fin));
            if d.payload != 0 && self.sample.is_some_and(|(edge, _)| edge == end) {
                self.sample = None;
            }
            self.last_sent = now;
            if let Some(interval) = d.interval {
                if d.initial_burst {
                    let burst = self.config.pacing.unwrap().max_burst_segments * self.mss as u32;
                    self.cold.pacer.startup_sent(now, bytes, interval, burst);
                } else {
                    self.cold.pacer.sent(now, bytes, interval);
                }
                self.cold.pacing_deadline = self.general_pacing_deadline(now);
                self.rare_timers.set(true);
            }
            if d.fin && finished {
                let last_offset = offset + (segments - 1) * size;
                let last_count = bytes - (segments - 1) * size;
                self.record_fin_departure(
                    Seq(d.start).wrapping_add(last_offset as u32),
                    last_count,
                );
                self.cold.fin_sent_at = Some(now);
            }
            if d.rto {
                self.rto_deadline = if d.rto_head {
                    Some(now.saturating_add(self.rto()))
                } else {
                    Some(
                        d.prior_rto_deadline
                            .unwrap_or(d.selected_at.saturating_add(self.rto())),
                    )
                };
                d.rto = false;
            }
            if d.tlp {
                if self.rto_deadline.is_some_and(|deadline| deadline <= now) {
                    self.tlp_deadline = None;
                } else {
                    self.arm_tlp(self.tlp_arm_packets::<false>());
                }
            }
            self.select_loss_timer();
            return;
        }
        for n in 0..segments {
            let (at, count) = (offset + n * size, size.min(bytes - n * size));
            let last = finished && n + 1 == segments;
            // The group preflight covers every segment, and nothing else
            // runs between these acceptances.
            let withdrawn = if whole {
                self.accept_departed_output_checked(pool, now, d, at, count, last, false)
            } else {
                self.accept_validated_output_in(pool, now, d, at, count, last)
            };
            // Only PTB repairs withdraw a suffix; GSO selects fresh data.
            debug_assert!(!withdrawn);
        }
    }

    /// O(1) synchronous commit for a freshly offered multi-segment GSO group
    /// (`Endpoint::offer_fresh_transmit_group`). Returns whether the owner is
    /// now completely drained (`unsent == 0 && !ack_pending`).
    #[inline(never)]
    pub(crate) fn submit_immediate_group_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        plan: FreshGroupPlan,
        _receipt: crate::PhysicalReceipt,
    ) -> bool {
        if self.cold_tx_dirty {
            self.clear_cold_tx_state();
        }
        debug_assert!(self.cold.pmtud.is_none());
        debug_assert!(self.cold.repair_undo.is_none() && self.cold.reserved_retransmit_counts.is_none());
        debug_assert!(self.cold.reserved_ledger.is_none());
        if plan.idle_before_send {
            self.congestion.restart_after_idle(self.restart_window());
        }
        if self.rto_deadline.is_none() {
            let rto = self.rto();
            let head = if plan.start == self.snd_una {
                None
            } else {
                self.rack.head_transmission(self.snd_una)
            };
            self.rto_deadline = Some(head.map_or(now, |(_, sent)| sent).saturating_add(rto));
        }
        self.commit_ack_window(plan.window, false, false);
        let start_pos = self.acknowledged + plan.offset as u64;
        let range = TxStreamRange {
            start: start_pos,
            end: start_pos + plan.payload_len as u64,
        };
        if self.tx_timestamps_active() && !self.cold.tx_timestamps.is_empty() {
            self.cold.tx_timestamps.observe(
                range,
                TxTimestampStage::Scheduled,
                TxTimestampSource::Software,
                now,
                TxTimestampClock::CallerTicks(self.config.timebase),
            );
        }
        self.last_output_range = Some(range);
        if self.iw_open {
            if !self.cold.iw_started {
                self.cold.iw_epoch = Some(IwEpoch {
                    start: plan.start,
                    end: plan.start,
                    fresh_start: None,
                    bytes: 0,
                    open: true,
                    lost: false,
                });
                self.cold.iw_started = true;
            }
            if let Some(epoch) = &mut self.cold.iw_epoch
                && epoch.open
            {
                epoch.end = plan.end;
                epoch.bytes = epoch.bytes.saturating_add(plan.payload_len as u32);
                epoch.fresh_start.get_or_insert(plan.start);
                if epoch.lost && epoch.bytes > 4_096 {
                    self.cold.iw_fallback = true;
                }
            } else {
                self.iw_open = false;
            }
        }
        if plan.timestamp {
            self.timestamp_tick = plan.tick;
            self.set_timestamp_bytes(plan.tick_bytes + plan.payload_len as u32);
            self.last_timestamp_sent_at = Some(now);
        }
        if !plan.push_at_end {
            self.send.collapse_push(pool, plan.offset, plan.payload_len);
            self.large_send_ring = self.send.entries_storage_bytes() > SEND_RING_RESERVE;
        }
        self.commit_checked_time(now);
        self.last_output_ecn = plan.ecn;
        if plan.flags & CWR != 0 {
            self.ecn_cwr_pending = false;
        }
        self.refresh_work |= self.receive.commit_report();
        self.syn_pending = false;
        if plan.end.after(self.snd_nxt) {
            self.send_deadline = None;
            self.snd_nxt = plan.end;
        }
        let last_len = plan.payload_len - (plan.segments - 1) * plan.wire_mss;
        if last_len < plan.wire_mss {
            self.snd_sml = plan.end;
        }
        self.send_deadline = None;
        self.sws_deadline = None;
        self.sws_override = false;
        self.account_data_flight(true, now, plan.unsent);
        self.congestion.on_startup_sent(
            self.snd_nxt,
            plan.pacing_interval.is_some() && !plan.initial_burst,
        );
        self.rack
            .record_submitted_group(plan.start, plan.end, plan.wire_mss as u32, now, true);
        if !self.rack.valid() {
            self.congestion.end_ecn_prr();
            self.prr = None;
        }
        if let Some(interval) = plan.pacing_interval {
            if plan.initial_burst {
                let burst = self.config.pacing.unwrap().max_burst_segments * self.mss as u32;
                self.cold
                    .pacer
                    .startup_sent(now, plan.payload_len, interval, burst);
            } else {
                self.cold.pacer.sent(now, plan.payload_len, interval);
            }
            self.cold.pacing_deadline = self.general_pacing_deadline(now);
            self.rare_timers.set(true);
        }
        if self.has_local_resource {
            if let Some(resource) = self.cold.local_resource.take() {
                self.application_progress_at = resource.epoch.unwrap_or(now);
            }
            self.has_local_resource = false;
        }
        self.ack_departed(plan.data_ack, true, plan.received_syn_data_acked);
        if self.sample.is_some_and(|(edge, _)| edge == plan.end) {
            self.sample = None;
        }
        self.last_sent = now;
        self.arm_submitted_stream(plan.unsent as u32);
        plan.unsent == 0 && !self.ack_pending
    }

    // The rest of `accept_reserved_output`, once RACK has the departure and
    // `check_time(now)` has already been proven. Structurally infallible.
    fn accept_departed_output_checked(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        d: &mut Departure,
        offset: usize,
        count: usize,
        finished: bool,
        same_probe: bool,
    ) -> bool {
        let data = count != 0;
        let syn = d.syn;
        let fin = d.fin;
        let selected_rto = self.rto_deadline;
        if data || matches!(self.cold.repair_undo, Some(ReservationUndo::Control(_))) {
            self.cold.repair_undo = None;
        }
        if data {
            if self.local_resource_active() {
                if let Some(resource) = self.cold.local_resource.take() {
                    self.application_progress_at = resource.epoch.unwrap_or(now);
                }
                self.has_local_resource = false;
            }
            self.cold.reserved_retransmit_counts = None;
        }
        if finished && d.defer_push {
            self.send.collapse_push(
                pool,
                Seq(d.start).distance_from(self.send_base) as usize,
                d.payload,
            );
            self.large_send_ring = self.send.entries_storage_bytes() > SEND_RING_RESERVE;
            d.defer_push = false;
        }
        if data
            && (d.segmentation.is_some() || d.deferred_fresh)
            && let Some(p) = &mut self.cold.pmtud
        {
            // An aggregate is not a physical packet or PMTU observation. Record
            // only the actual accepted segment, including any reduced-MTU split.
            let start = Seq(d.start).wrapping_add(u32::from(syn) + offset as u32);
            p.sent(
                start,
                start.wrapping_add(count as u32),
                (count
                    + d.segmentation
                        .map_or(if self.timestamps { 32 } else { 20 }, |s| s.tcp_header_len))
                    as u32
                    + u32::from(self.ip_header_len),
                self.ip_header_len,
                false,
            );
            if self.cold.managed_path.is_some() {
                p.defer_proof_latest();
            }
        }
        if d.deferred_fresh && data && !finished {
            // The unsubmitted suffix is reserved sequence space, not another
            // physical packet. Keep partial-acceptance diagnostics truthful.
            self.cold.reserved_retransmit_counts = Some(self.rack.diagnostic_packet_counts());
            self.cold_tx_dirty = true;
        }
        debug_assert!(self.check_time(now).is_ok());
        self.commit_checked_time(now);
        if d.stream
            && !d.ptb_repair
            && let Some(prr) = &mut self.prr
            && prr.timer_repair()
        {
            prr.sent(u32::from(data)); // One accepted fragment.
            if finished {
                prr.finish_timer_repair();
            }
        }
        self.ack_departed(
            d.data_ack,
            d.fresh_data && data && !syn,
            d.received_syn_data_acked,
        );
        d.data_ack = false; // One logical ACK, including SACK-only repair fragments.
        // Payload has accepted-departure evidence in RACK. SYN (including
        // SYN+data) and standalone FIN retain their Karn-eligible sample, but
        // measure from acceptance, never from the encoded TSval's selection.
        // A retransmission already invalidated sample during selection; an
        // earlier flight's sample must not acquire this output's departure.
        let end = Seq(d.start).wrapping_add(if syn {
            1
        } else {
            d.payload as u32 + u32::from(fin)
        });
        if syn {
            if finished {
                self.cold.fast_open_option_sent |= d.fast_open_option;
                self.cold.fast_open_response_committed |= d.simultaneous_response;
                self.record_syn_departure(d.syn_timestamp);
                self.cold.syn_sent_at = Some(now);
            }
            self.cold.syn_payload_sent = self.cold.syn_payload_sent.max(count);
            self.rack.record_syn_payload(
                Seq(d.start).wrapping_add(1),
                Seq(d.start).wrapping_add(1 + count as u32),
            );
        }
        if (d.payload != 0 || syn || fin)
            && self.sample.is_some_and(|(edge, _)| edge == end)
        {
            if d.payload != 0 && !syn {
                self.sample = None;
            } else if syn || (fin && finished) {
                self.sample_departure = Some(now);
                self.cold_tx_dirty = true;
            }
        }
        let sequence = data || syn || (fin && finished);
        if d.stream && data {
            self.last_sent = now;
            if let Some(interval) = d.interval {
                if d.initial_burst {
                    let burst = self.config.pacing.unwrap().max_burst_segments * self.mss as u32;
                    self.cold.pacer.startup_sent(now, count, interval, burst);
                } else {
                    self.cold.pacer.sent(now, count, interval);
                }
                self.cold.pacing_deadline = self.general_pacing_deadline(now);
                self.rare_timers.set(true);
            } else if let Some((rtt, cwnd)) = d.legacy_rate {
                let spacing = (count as u128 * rtt as u128)
                    .div_ceil(cwnd as u128)
                    .clamp(1, u64::MAX as u128) as u64;
                // Bypass probes cannot erase debt belonging to earlier output.
                self.cold.pacing_deadline = Some(
                    self.cold.pacing_deadline
                        .unwrap_or(now)
                        .max(now)
                        .saturating_add(spacing),
                );
                self.rare_timers.set(true);
            }
        }
        if fin && finished {
            self.record_fin_departure(Seq(d.start).wrapping_add(offset as u32), count);
            self.cold.fin_sent_at = Some(now);
        }
        // Accepted PTB repair coverage consumes the Restart allowance. In
        // Restart a split repair ends at its first accepted fragment.
        let mut withdrawn = false;
        if d.ptb_repair && (data || fin && finished) {
            withdrawn = !finished && self.ptb_in_restart();
            self.ptb_repair_committed();
        }
        // Only this accepted coverage became a (possibly) submitted copy.
        if d.retransmission {
            self.record_retransmission(
                Seq(d.start).wrapping_add(u32::from(syn) + offset as u32),
                if d.stream { count } else { 0 },
                fin && finished && d.fin_retransmission,
                d.ptb_repair,
            );
            if sequence {
                self.count_retransmitted_segment(d.timeout_recovery);
            }
        }
        // The probe's first accepted sequence-bearing segment sends it.
        if sequence && d.loss_probe {
            self.cold.loss_events.loss_probes += 1;
            self.refresh_work = true;
            d.loss_probe = false;
        }
        if d.ptb_repair {
            self.commit_ptb_copy(
                now,
                d.selected_at,
                Seq(d.start).wrapping_add(offset as u32),
                count,
                fin && finished,
                finished || withdrawn,
            );
        }
        if sequence && d.rto {
            // A non-head retry cannot replace an ACK-restarted timer with
            // head.sent + RTO (nor defer an already overdue older flight).
            self.rto_deadline = if d.rto_head {
                Some(now.saturating_add(self.rto()))
            } else {
                Some(
                    d.prior_rto_deadline
                        .unwrap_or(d.selected_at.saturating_add(self.rto())),
                )
            };
            // The first accepted sequence-bearing fragment owns this restart;
            // later siblings must not defer that prefix's RTO.
            d.rto = false;
        }
        if sequence && d.shrink {
            self.cold.shrink_unanswered_since = Some(now);
            d.shrink = false;
        }
        if d.persist && (sequence || finished) {
            if self.snd_wnd == 0 {
                if d.unanswered {
                    self.persist_unanswered_since = Some(now);
                }
                if self.flight() != 0 {
                    self.rto_deadline = Some(now.saturating_add(self.persist_interval));
                } else {
                    self.persist_deadline = Some(now.saturating_add(self.persist_interval));
                }
            } else if sequence && self.flight() != 0 {
                // A real data retry accepted after reopening rejoins normal
                // RTO management. An empty control cannot create that timer.
                self.rto_deadline = Some(now.saturating_add(self.rto()));
            }
            d.unanswered = false;
            d.persist = false;
        }
        if d.keepalive {
            self.keepalive_deadline = self
                .cold
                .keepalive
                .map(|k| now.saturating_add(self.config.timebase.ticks_from_us(k.interval_us)));
            self.rare_timers.set(true);
            d.keepalive = false;
        }
        if sequence && d.tlp {
            if self.rto_deadline.is_some_and(|deadline| deadline <= now) {
                // Local waiting cannot insert a new PTO ahead of an already
                // expired older flight's RTO (PTO wins capped ties otherwise).
                self.tlp_deadline = None;
            } else if !same_probe || self.rto_deadline != selected_rto {
                self.arm_tlp(self.tlp_arm_packets::<false>());
            } else {
                #[cfg(debug_assertions)]
                if let Some(unacked_packets) = self.tlp_arm_packets::<false>() {
                    debug_assert_eq!(
                        self.tlp_deadline,
                        self.expected_tlp_deadline(unacked_packets)
                    );
                }
            }
        }
        if withdrawn || syn && finished && self.early_response_eligible() {
            self.arm_work();
        } else {
            self.select_loss_timer();
        }
        withdrawn
    }

    // One accepted segment carried retransmitted sequence space.
    fn count_retransmitted_segment(&mut self, timeout_recovery: bool) {
        self.cold.total_retrans += 1;
        self.cold.loss_events.retransmitted_segments += 1;
        self.cold.loss_events.timeout_retransmitted_segments += u64::from(timeout_recovery);
        self.refresh_work = true;
    }

    pub(crate) fn abandon_reserved_output(&mut self) {
        self.reject_reserved_output();
        self.pending_rst = None;
        self.cold.reset_echo = None;
        self.cold.reset_reply = false;
        self.cold.repair_undo = None;
        self.cold.reserved_retransmit_counts = None;
        self.terminal(CloseReason::Aborted);
    }

    pub(crate) fn reject_reserved_output(&mut self) {
        if let Some((start, end)) = self.cold.last_pmtu_output.take()
            && let Some(p) = &mut self.cold.pmtud
        {
            p.reject_latest(start, end);
        }
        self.resolve_probe_response();
    }

    fn configured_path_payload_limit(&self) -> usize {
        self.managed_ip_payload_budget.min(u32::from(self.send_ip_payload_limit)) as usize
    }

    pub(crate) fn path_payload_limit(&self) -> usize {
        let limit = self.configured_path_payload_limit();
        self.cold.pmtud.as_ref().map_or(limit, |p| {
            limit.min(p.info.current_mtu.saturating_sub(u32::from(self.ip_header_len)) as usize)
        })
    }

    fn managed_payload_mss(&self) -> usize {
        self.cold.managed_path.as_ref().map_or(usize::MAX, |_| {
            self.managed_ip_payload_budget
                .saturating_sub(20 + if self.timestamps { 12 } else { 0 })
                .max(1) as usize
        })
    }

    fn refresh_managed_ip_payload_budget(&mut self) {
        self.managed_ip_payload_budget = self.cold.managed_path.as_ref().map_or(u32::MAX, |path| {
            let mut budget = path.snapshot.ip_packet_budget().unwrap_or(0);
            // With discovery off the IPv6 minimum includes any Segment Routing Header.
            if self.cold.pmtud.is_none() && !self.cold.tuple.local.is_ipv4() {
                budget = budget.min(min_mtu(false));
            }
            budget.saturating_sub(u32::from(self.ip_header_len))
        });
    }

    // The complete IP header this connection's packets carry on `path`: its
    // IPv4 header with options, or the path's IPv6 header (the base header
    // and an SR route's Segment Routing Header).
    fn path_ip_header_len(&self, path: &crate::PreparedPath) -> u16 {
        if self.cold.tuple.local.is_ipv4() {
            self.ip_header_len
        } else {
            path.snapshot.ip_header_len() as u16
        }
    }

    /// Whether the packet budget of `path` still carries this connection's
    /// complete IP header on it (options and extension headers included),
    /// its TCP header with every option it sends and one payload octet.
    pub(crate) fn represents_budget(&self, path: &crate::PreparedPath) -> bool {
        path.snapshot.ip_packet_budget().is_ok_and(|budget| {
            budget
                >= u32::from(self.path_ip_header_len(path)) + 20 + if self.timestamps { 12 } else { 0 } + 1
        })
    }

    /// Read-only check that `apply_managed_budget(path)` succeeds (the same
    /// binding authority).
    pub(crate) fn check_managed_budget(&self, path: &crate::PreparedPath) -> Result<(), Error> {
        let old = self.cold.managed_path.as_ref().ok_or(Error::InvalidState)?;
        if path.snapshot.status() != ntcp_path::PathStatus::Valid
            || old.snapshot.key().context() != path.snapshot.key().context()
            || old.snapshot.key().source_address() != path.snapshot.key().source_address()
            || old.snapshot.key().destination() != path.snapshot.key().destination()
            || (old.client == path.client && path.snapshot.version() < old.snapshot.version())
        {
            return Err(Error::InvalidArgument);
        }
        Ok(())
    }

    /// Network authority changes packetization, never loss/retry classification.
    /// Safe while a reservation is held: its immutable bytes are checked again
    /// by the serialized submission barrier and split only after nonsubmission.
    /// Returns whether anything changed: false for the binding already applied.
    pub(crate) fn apply_managed_budget(
        &mut self,
        path: crate::PreparedPath,
    ) -> Result<bool, Error> {
        self.check_managed_budget(&path)?;
        let old = self.cold.managed_path.as_ref().unwrap();
        if *old == path {
            return Ok(false);
        }
        let replaced = old.snapshot.path() != path.snapshot.path();
        let rebound = old.client != path.client;
        let negative = old.snapshot.negative_revision() != path.snapshot.negative_revision();
        let bound = self.path_bound(path.snapshot.first_hop_mtu());
        if let Some(p) = &mut self.cold.pmtud {
            p.set_plateaus(
                self.cold
                    .pmtud_policy
                    .unwrap()
                    .ipv4_plateaus
                    .for_path(Some(path)),
            );
            p.network_link_bound(path.snapshot.first_hop_mtu(), bound);
            if replaced {
                p.replace_network_authority();
            } else if negative {
                p.invalidate_probe_size_result();
            }
            // Owner policy delivered with the snapshot: stale-policy size
            // results lose eligibility; the administrative value caps the
            // search and arms its targeted attempt; a working baseline at or
            // above it is lowered to a smaller shared network estimate (not
            // the discovery-policy sending limit, which is no estimate).
            p.set_policy_revision(path.snapshot.discovery_revision());
            p.set_discovery_disabled(path.snapshot.discovery_disabled());
            p.set_administrative(path.snapshot.administrative_estimate());
            p.set_shared_estimate(path.snapshot.pmtu_estimate().ok());
            if let Ok(budget) = path.snapshot.pmtu_estimate() {
                p.lower_baseline(budget);
            }
        }
        if replaced || rebound {
            // Results and provenance describe only the binding they arose on.
            self.cold.managed_results.clear();
        } else if negative {
            // Newer negative evidence makes earlier delivery proof stale. An
            // applied decrease stays: the Host discards it once subsumed.
            self.cold.managed_results.clear_probe();
        }
        self.cold.managed_path = Some(path);
        self.has_managed_path = true;
        // A replacement route may add, change or drop a Segment Routing
        // Header: every later packet is sized for the new path's header.
        self.ip_header_len = self.path_ip_header_len(&path);
        self.refresh_managed_ip_payload_budget();
        self.refresh_send_space();
        let base = if self.cold.tuple.local.is_ipv4() { 20 } else { 40 };
        let options = usize::from(self.ip_header_len - base) + if self.timestamps { 12 } else { 0 };
        let local = self.cold.pmtud.as_ref().map_or(usize::MAX, |p| {
            p.info.current_mtu.saturating_sub(u32::from(self.ip_header_len) + 20
                + if self.timestamps { 12 } else { 0 }).max(1) as usize
        });
        let effective = usize::from(self.cold.peer_mss.min(self.cold.send_mss_limit)
            .min(self.cold.user_mss.unwrap_or(u16::MAX)))
            .min(usize::from(self.cold.config_mss)).saturating_sub(options).max(1)
            .min(self.send_ip_payload_limit as usize - 20 - if self.timestamps { 12 } else { 0 })
            .min(local).min(self.managed_payload_mss());
        self.set_path_mss_budget(effective);
        Ok(true)
    }

    pub(crate) fn ip_header_len(&self) -> u16 { self.ip_header_len }

    /// Convert exactly identified Pmtud events into unpublished results and
    /// drop provenance or receipts whose report or probe no longer exists.
    fn observe_pmtud_results(&mut self) {
        let Some(p) = &mut self.cold.pmtud else {
            return;
        };
        let Some(results) = self.cold.managed_results.active_mut() else {
            return;
        };
        if let Some((id, mtu)) = p.take_applied_pending()
            && let Some((pending, mut result)) = results.pending.take()
            && pending == id
        {
            result.applied_mtu = mtu;
            let shared = |r: crate::PendingPmtuApplied| r.host_estimate.max(r.applied_mtu);
            // One slot: an unpublished smaller decrease is never lost.
            if results.applied.is_none_or(|old| shared(result) < shared(old)) {
                results.applied = Some(result);
            }
        }
        if results.pending.is_some_and(|(id, _)| p.pending_id() != Some(id)) {
            results.pending = None;
        }
        if let Some(success) = p.take_probe_success()
            && let Some((probe, intent, receipt)) = results.receipt.take()
            && probe == success
        {
            results.confirmed = Some(crate::ConfirmedProbe { intent, receipt });
        }
        if results
            .receipt
            .is_some_and(|(probe, ..)| p.provable_probe() != Some(probe))
        {
            results.receipt = None;
        }
    }

    /// Final-byte provenance for the physical packet of reserved output that
    /// was definitely submitted as `receipt` (accepted at `offset`, `count`
    /// payload octets): an unfragmentable packet becomes size evidence; a
    /// DF-clear IPv4 packet stays ineligible.
    pub(crate) fn certify_submission(
        &mut self,
        departure: &Departure,
        offset: usize,
        count: usize,
        receipt: crate::PhysicalReceipt,
    ) {
        if let Some(p) = &mut self.cold.pmtud {
            let (start, end) = departure.submitted_range(offset, count);
            let unfragmented = receipt.dont_fragment || !self.cold.tuple.local.is_ipv4();
            p.certify(start, end, receipt.ip_packet_len, unfragmented);
        }
    }

    /// Retain a definitely-submitted receipt with the active probe it proves.
    pub(crate) fn retain_probe_receipt(
        &mut self,
        start: Seq,
        intent: crate::DiscoveryIntent,
        receipt: crate::PhysicalReceipt,
    ) {
        let (Some(p), Some(binding)) = (&self.cold.pmtud, self.cold.managed_path) else {
            return;
        };
        let selected = intent.binding.snapshot;
        if let Some(probe) = p.provable_probe()
            && probe.0 == start
            && probe.2 == intent.ip_packet_len
            && receipt.ip_packet_len == intent.ip_packet_len
            && (receipt.dont_fragment || !self.cold.tuple.local.is_ipv4())
            && intent.binding.client == binding.client
            && selected.path() == binding.snapshot.path()
            && selected.negative_revision() == binding.snapshot.negative_revision()
            && intent.selected_at >= binding.snapshot.retry_not_before()
        {
            self.cold.managed_results.set_receipt((probe, intent, receipt));
        }
    }

    pub(crate) fn set_ip_header_len(&mut self, len: u16) {
        if self.ip_header_len != len {
            self.ip_header_len = len;
            self.refresh_managed_ip_payload_budget();
            self.refresh_send_space();
            self.refresh_path_mss();
        }
    }

    pub(crate) fn administrative_search(&self) -> Option<crate::AdministrativeSearch> {
        self.cold.pmtud.as_ref().and_then(|p| p.administrative_search())
    }

    pub(crate) fn path_mtu_info(&self) -> Option<crate::PathMtuInfo> {
        self.cold.pmtud.as_ref().map(|p| p.info)
    }

    pub(crate) fn validate_pmtud_policy(
        &self,
        now: Instant,
        policy: crate::PmtudPolicy,
    ) -> Result<(), Error> {
        self.check_time(now)?;
        if self.cold.pmtud.is_none() {
            return Err(Error::InvalidArgument);
        }
        policy
            .search_aging
            .ticks(self.config.timebase.units_per_second)?;
        Ok(())
    }

    /// The connection's creation (or last set) PLPMTUD policy, if enabled.
    pub(crate) fn pmtud_policy(&self) -> Option<crate::PmtudPolicy> {
        self.cold.pmtud_policy
    }

    pub(crate) fn set_pmtud_policy(
        &mut self,
        now: Instant,
        policy: crate::PmtudPolicy,
    ) -> Result<(), Error> {
        self.validate_pmtud_policy(now, policy)?;
        let aging = policy
            .search_aging
            .ticks(self.config.timebase.units_per_second)?;
        self.update_time(now)?;
        let mut effective = policy;
        effective.ipv4_plateaus = policy.ipv4_plateaus.for_path(self.cold.managed_path);
        self.cold.pmtud.as_mut().unwrap().set_policy(now, effective, aging);
        self.cold.pmtud_policy = Some(policy);
        self.arm_work();
        Ok(())
    }

    pub(crate) fn validate_route_mtu(&self, now: Instant, mtu: Option<u32>) -> Result<(), Error> {
        self.check_time(now)?;
        let ipv4 = self.cold.tuple.local.is_ipv4();
        let range = self.config.packetization_mtu_floor(ipv4)..=if ipv4 { 65535 } else { 65575 };
        if self.cold.pmtud.is_none() || mtu.is_some_and(|mtu| !range.contains(&mtu)) {
            return Err(Error::InvalidArgument);
        }
        Ok(())
    }

    pub(crate) fn set_route_mtu(&mut self, now: Instant, mtu: Option<u32>) -> Result<(), Error> {
        self.validate_route_mtu(now, mtu)?;
        self.update_time(now)?;
        self.cold.pmtud.as_mut().unwrap().set_route_mtu(mtu);
        self.refresh_path_mss();
        self.arm_work();
        Ok(())
    }

    pub(crate) fn validate_first_hop_mtu(&self, now: Instant, mtu: u32) -> Result<(), Error> {
        self.check_time(now)?;
        let range = if self.cold.tuple.local.is_ipv4() {
            68..=65535
        } else {
            1280..=65575
        };
        if !range.contains(&mtu) || self.cold.pmtud.is_none() {
            return Err(Error::InvalidArgument);
        }
        Ok(())
    }

    pub(crate) fn set_reserved_first_hop_mtu(
        &mut self,
        now: Instant,
        mtu: u32,
    ) -> Result<(), Error> {
        // Local repair owns this output. An MSS change must not schedule an
        // additional SYN/head retransmission for the same unsubmitted bytes.
        let pending = (self.syn_pending, self.retx_pending);
        self.set_first_hop_mtu(now, mtu)?;
        (self.syn_pending, self.retx_pending) = pending;
        self.arm_work();
        Ok(())
    }

    pub(crate) fn set_first_hop_mtu(&mut self, now: Instant, mtu: u32) -> Result<(), Error> {
        self.validate_first_hop_mtu(now, mtu)?;
        let bound = self.path_bound(mtu);
        self.update_time(now)?;
        self.cold.pmtud.as_mut().unwrap().link(mtu, bound, now);
        self.refresh_path_mss();
        self.arm_work();
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc5927#section-4.1
    //= reason=Informational mitigation selected as policy, as Linux's tcp_v4_err and tcp_v6_err apply it: every TCP entry (Host arrival, network errors, legacy and correlated PTB) accepts a quoted sequence only within SND.UNA =< SEG.SEQ =< SND.NXT in serial arithmetic (Linux's between() also accepts SND.NXT, a quoted pure ACK, which this text excludes), the legacy PTB also needs its exact recent packet; a refused quote is discarded (ICMP_OUT_OF_WINDOW at the Host). Stale/idle, wrapped and boundary quotes tested, not authentication.
    //# Many TCP implementations have incorporated a validation check such that they react
    //# only to those ICMP error messages that appear to relate to segments currently "in
    //# flight" to the destination system. These implementations check that the TCP sequence
    //# number contained in the payload of the ICMP error message is within the range
    //# SND.UNA =< SEG.SEQ < SND.NXT. This means that they require that the sequence number
    //# be within the range of the data already sent but not yet acknowledged. If an ICMP
    //# error message does not pass this check, it is discarded.

    //= https://www.rfc-editor.org/rfc/rfc5927#section-7.4
    //= reason=Informational serial-arithmetic guidance: Seq::in_window and wrapping comparisons, exercised across u32 wrap; exact-match sent evidence is an additional policy gate.
    //# Notes: All comparisons between sequence numbers must be performed using sequence
    //# number arithmetic.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.2
    //= reason=Enabled core implements validated PTB, real-data ACK-confirmed probes, bounded search and R1 black-hole fallback. Native IPv4 TUN/AF_PACKET ingress and real MTU startup integrate it. This closes the implementation recommendation, not all external RFC clauses: RFC1191/8201/4821 inventories retain exact gaps; native IPv6 sockets remain unsupported.
    //# Instead, implementation of Path MTU Discovery (PMTUD) and Packetization Layer Path
    //# MTU Discovery (PLPMTUD) is strongly recommended in order for TCP to improve
    //# segmentation decisions.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
    //= reason=Accepted feedback repairs only the matched Connection's quoted range at once; the family-floor test verifies the repair's sequence/payload and complete packet size within the new PMTU. Cross-connection dispatch is additionally exercised by native tuple validation; exact dropped-range notification and burst non-amplification are audited in 1191-061, 1191-064 and 1191-080.
    //# Alternatively, the retransmission could be done in immediate response to a
    //# notification that the Path MTU has changed, but only for the specific connection
    //# specified by the Datagram Too Big message. The datagram size used in the
    //# retransmission should, of course, be no larger than the new PMTU.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-3
    //= reason=Enabled IPv6 core consumes validated PTB, reduces the estimate and emits a smaller unfragmented retry. The dual-family floor test checks complete packet length and retry payload; no native IPv6 socket claim.
    //# Upon receipt of such a message, the source node reduces its assumed PMTU for the
    //# path based on the MTU of the constricting hop as reported in the Packet Too Big
    //# message. The decreased PMTU causes the source to send smaller packets or change
    //# EMTU_S to cause the upper layer to reduce the size of IP packets it sends.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-4
    //= reason=Validated initial IPv6 PTB reduces packet size; the dual-family floor test asserts a complete retry no larger than 1280. Smaller successive legal reports decrease it the same way; no source fragmentation is used.
    //# After receiving a Packet Too Big message, a node must attempt to avoid eliciting
    //# more such messages in the near future. The node must reduce the size of the
    //# packets it is sending along the path. Using a PMTU estimate larger than the IPv6
    //# minimum link MTU may continue to elicit Packet Too Big messages. Because each of
    //# these messages (and

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
    //= reason=Validated feedback for the matched Connection immediately repairs its quoted range no larger than the new IPv6 PMTU; the dual-family floor test checks sequence, payload and full packet length. Notification of the dropped data is audited in 8201-064.
    //# Alternatively, the retransmission could be done in immediate response to a
    //# notification that the Path MTU was decreased, but only for the specific
    //# connection specified by the Packet Too Big message. The packet size used in the
    //# retransmission should be no larger than the new PMTU.

    pub(crate) fn pmtu_feedback(
        &mut self,
        now: Instant,
        seq: u32,
        size: u32,
        header: u16,
        mtu: u32,
    ) -> Result<bool, Error> {
        self.update_time(now)?;
        if matches!(self.state, State::Closed | State::TimeWait) {
            return Ok(false);
        }
        if !self.quote_in_window(Seq(seq)) {
            return Ok(false);
        }
        let Some(span) = self
            .cold.pmtud
            .as_ref()
            .and_then(|p| p.quoted_span(Seq(seq), size, header, mtu))
        else {
            return Ok(false);
        };
        let outcome = self
            .cold.pmtud
            .as_mut()
            .unwrap()
            .legacy_report(now, Seq(seq), size, header, mtu);
        // `true` means accepted as a drop notification of that recorded
        // transmission, whether or not the estimate decreased.
        Ok(self.accept_pmtu_report(outcome.feedback, span))
    }

    /// Managed counterpart of `pmtu_feedback`: the Host already proved the
    /// physical submission (span and sizes), so only TCP policy runs here.
    /// Every accepted class is a drop notification for the quoted span's
    /// outstanding bytes; Deferred and Decreased keep their estimate effects.
    pub(crate) fn correlated_pmtu_feedback(
        &mut self,
        now: Instant,
        report: crate::CorrelatedPmtu,
        host_estimate: Option<u32>,
    ) -> Result<crate::PmtuReport, Error> {
        // A current-path report is corrected against the Host's shared
        // estimate (RFC 1191 section 5); without one it is malformed input.
        if report.current_path && report.path_estimate.is_none() {
            return Err(Error::InvalidArgument);
        }
        self.update_time(now)?;
        let segment = report.segment;
        let (start, end) = (Seq(segment.start), Seq(segment.end));
        let rejected = crate::PmtuReport {
            feedback: crate::PmtuFeedback::Rejected,
            derived_mtu: None,
        };
        // The Host accepted the quote at arrival by `quote_in_window`; a
        // replayed report is judged again by the same rule. Repair work is
        // then the span's outstanding part, none for a pure ACK/RST quote.
        if matches!(self.state, State::Closed | State::TimeWait) || !self.quote_in_window(start) {
            return Ok(rejected);
        }
        let Some(p) = &mut self.cold.pmtud else {
            return Ok(rejected);
        };
        let outcome = p.correlated_feedback(
            now,
            start,
            end,
            segment.ip_packet_len,
            segment.ip_header_len,
            report.quoted_packet_len,
            report.candidate_mtu,
            report.current_path,
            report.path_estimate,
        );
        let id = p.pending_id();
        if id != self.cold.managed_results.pending.map(|(id, _)| id) {
            // This report replaced the pending one (or none is pending): only
            // its own provenance, never the replaced report's, may describe it.
            self.cold.managed_results.set_pending(
                match (outcome.feedback, id, host_estimate, self.cold.managed_path) {
                    (
                        crate::PmtuFeedback::Deferred,
                        Some(id),
                        Some(host_estimate),
                        Some(binding),
                    ) => Some((
                        id,
                        crate::PendingPmtuApplied {
                            binding,
                            report,
                            host_estimate,
                            applied_mtu: 0,
                        },
                    )),
                    _ => None,
                },
            );
        }
        self.accept_pmtu_report(outcome.feedback, (start, end));
        Ok(outcome)
    }

    // Local consequences of one report: the drop notification is separate
    // from the estimate policy. Returns whether the report was accepted.
    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
    //= reason=Every accepted correlated report is a drop notification separate from the estimate policy (Connection::accept_pmtu_report): Host-correlated Unchanged reports about the current or an older path incarnation, Deferred and Decreased reports, and a ring-matched legacy pmtu_feedback report below the recorded submitted size whether or not the estimate falls, all add the quoted span's eligible outstanding, unSACKed, never-retransmitted bytes as exact repair work, which TCP retransmits at the currently authorized size; a Deferred report's suspicious size waits for authorization, its dropped range does not. The dual-family real-receiver scheduler test repairs the ranges of four successively smaller PTBs that, below proven delivery, leave the estimate unchanged; Host tests repair a deferred report replayed after ledger eviction and, as advice only, after path replacement; the isolated namespace tcp-burst case repairs every range named by real router PTBs, including those that left the estimate unchanged. A Host UDP flow receives the same advice as UdpEvent::PacketTooBig.
    //# Also, the instance that sent the datagram that elicited the Datagram Too Big message should be notified that its datagram has been dropped, even if the PMTU estimate has not changed, so that it may retransmit the dropped datagram.
    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
    //= reason=Every accepted correlated report is a drop notification separate from the estimate policy (Connection::accept_pmtu_report): Host-correlated Unchanged reports (at or above the IPv6 minimum and below the packet size) about the current or an older path incarnation, Deferred and Decreased reports, and a ring-matched legacy pmtu_feedback report below the recorded submitted size whether or not the estimate falls, all add the quoted span's eligible outstanding, unSACKed, never-retransmitted bytes as exact repair work, which TCP retransmits at the currently authorized size; a Deferred report's suspicious size waits for authorization, its dropped data does not. The dual-family real-receiver scheduler test repairs the ranges of four successively smaller PTBs that, below proven delivery, leave the estimate unchanged; Host tests repair a deferred report replayed after ledger eviction and, as advice only, after path replacement; the isolated namespace tcp-burst case repairs every range named by real router PTBs, including those that left the estimate unchanged. A Host UDP flow receives the same advice as UdpEvent::PacketTooBig.
    //# Also, the instance that sent the packet that elicited the Packet Too Big message should be notified that its packet has been dropped, even if the PMTU estimate has not changed, so that it may retransmit the dropped data.
    fn accept_pmtu_report(&mut self, feedback: crate::PmtuFeedback, span: (Seq, Seq)) -> bool {
        match feedback {
            crate::PmtuFeedback::Rejected => return false,
            crate::PmtuFeedback::Unchanged => {
                // Probe attribution may have changed the loss classification.
                self.resolve_probe_response();
            }
            crate::PmtuFeedback::Deferred | crate::PmtuFeedback::Decreased { .. } => {
                // Budget only: the exact quoted range below is the repair,
                // not a head retry from SND.UNA.
                self.refresh_path_mss_with(false);
            }
        }
        // SYN is a control position: whatever the estimate did, a dropped
        // outstanding SYN (with any Fast Open data) is repaired by the
        // existing handshake retry, which falls back to a regular SYN. As for
        // stream bytes, only a never-retransmitted SYN is eligible: a minimal
        // quote cannot name the copy, so duplicates never amplify retries.
        if self.quote_covers_syn(span.0, span.1) && self.cold.committed_syn_retransmissions == 0 {
            self.syn_pending = true;
        }
        self.note_ptb_drop(span.0, span.1);
        self.arm_work();
        true
    }

    fn note_probe_loss(&mut self, start: Seq, multiple: bool) {
        if let Some(p) = &mut self.cold.pmtud {
            p.loss(start, multiple);
            if self.congestion.pending_probe_response().is_some()
                && self.congestion.pending_probe_response() != p.eligible_probe_loss()
            {
                self.congestion.commit_probe_response();
            }
        }
    }

    // Resolve after recovery/PRR's ending-ACK bookkeeping, not at the earlier
    // PMTU ACK hook: exit deflation must apply only to repair admission.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-4
    //= reason=Finite original-probe proof survives exact matching PTB while its size result is invalidated. Receiver-driven IPv4/IPv6 traces cover PTB before/after loss, decreasing quotes, wrap, split repairs and finite extended-tail delivery followed by recovery/PRR exit. Normal repair admission, MSS rescaling and PRR remain active; additional original loss, ECE, repair-copy loss, timeout and non-probe PTB commit normal congestion response. Replenishment resumes ACK growth; encoding failure and reservation rejection preserve conservative state.
    //# Normal congestion control algorithms MUST remain in effect under all conditions
    //# except when only an isolated probe packet is detected as lost. In this case
    //# alone, the normal congestion (window or data rate) reduction SHOULD be
    //# suppressed. If any other data loss is detected, standard congestion control MUST
    //# take place.

    fn resolve_probe_response(&mut self) {
        if !self.pmtud_active() {
            return;
        }
        if let Some(p) = &mut self.cold.pmtud {
            if !self.congestion.in_recovery()
                && self.sack_recovery.is_none()
                && self.prr.is_none()
                && let Some(outcome) = p.take_probe_outcome(self.snd_una)
            {
                if outcome.isolated {
                    self.congestion.suppress_probe_response(outcome.start);
                } else {
                    self.congestion.commit_probe_response();
                }
            }
            if self.congestion.pending_probe_response().is_some()
                && self.congestion.pending_probe_response() != p.eligible_probe_loss()
            {
                self.congestion.commit_probe_response();
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-4
    //= reason=Reviewed 76800de plus a4b9a0c: isolated suppression waits for finite cumulative proof and recovery exit; pmtu_cooldown uses the unsuppressed logical window, not transient PRR admission, with one RTT per packet plus a strict extra interval/tick and an RTO floor. Real receiver matrix checks no target before the deadline and a target at it; dedicated arithmetic test distinguishes logical14600 from admission1000. Mandatory failure cooldown is independent of configurable periodic aging.
    //# Suppressed congestion control MUST be rate limited such that it occurs less
    //# frequently than the worst-case loss rate for TCP congestion control at a
    //# comparable data rate over the same path (i.e., less than the "TCP-friendly" loss
    //# rate [tcp-friendly]). This SHOULD be enforced by requiring a minimum headway
    //# between a suppressed congestion adjustment (due to a failed probe) and the next
    //# attempted probe, which is equal to one round-trip time for each packet permitted
    //# by the congestion window. This is discussed further in Section 7.6.2.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.2
    //= reason=Isolated suppression with or without matching PTB waits for finite cumulative proof and recovery/PRR exit. pmtu_cooldown uses the unsuppressed logical window with one RTT per packet, a strict extra interval/tick and an RTO floor; the arithmetic test distinguishes logical14600 from admission1000. Receiver matrices assert exclusion before the deadline and admission at expiry. Matching PTB additionally retains its mandatory600-second hold through original, split-repair and trailing ACKs; periodic aging cannot disable failure headway.
    //# A probe failure event is the one situation under which the Packetization Layer
    //# SHOULD ignore loss as a congestion signal. Because there is some small risk that
    //# suppressing congestion control might have unanticipated consequences (even for
    //# one isolated loss), it is REQUIRED that probe failure events be less frequent
    //# than the normal period for losses under standard congestion control.
    //# Specifically, after a probe failure event and suppressed congestion control,
    //# PLPMTUD MUST NOT probe again until an interval that is larger than the expected
    //# interval between congestion control events. See Section 4 for details. The
    //# simplest estimate of the interval to the next congestion event is the same
    //# number of round trips as the current congestion window in packets.

    fn pmtu_cooldown(&self) -> u64 {
        (u64::from(self.congestion.unsuppressed_cwnd()) / self.mss.max(1) as u64 + 1)
            .saturating_mul(self.rtt.srtt().unwrap_or(1).max(1))
            .max(self.rto())
            .saturating_add(1)
    }

    pub(crate) fn user_mss(&self) -> Option<u16> {
        self.cold.user_mss
    }

    pub(crate) fn transport_ceilings(&self) -> crate::TransportCeilings {
        crate::TransportCeilings {
            peer_mss: self.cold.peer_mss,
            user_mss: self.cold.user_mss,
            local_mss: self.cold.send_mss_limit,
            allocation: usize::from(self.cold.config_mss),
            send_ip_payload_limit: self.send_ip_payload_limit,
            destination_mtu: self.cold.pmtud.as_ref().and_then(|p| p.info.route_mtu),
            effective_mss: self.mss,
        }
    }

    pub(crate) fn set_user_mss(&mut self, mss: Option<u16>) -> Result<(), Error> {
        if mss == Some(0) {
            return Err(Error::InvalidArgument);
        }
        if self.cold.user_mss == mss {
            return Ok(());
        }
        self.cold.user_mss = mss;
        // An application can limit future sends after establishment, but cannot
        // retroactively change the receive capability advertised in its SYN.
        if !self.cold.syn_committed {
            self.receive_mss_offer = Self::compute_receive_mss_offer(
                &self.config,
                self.cold.config_mss,
                self.cold.receive_ip_payload_limit,
                self.cold.user_mss,
                self.cold.receive_capability,
            );
        }
        if self.cold.pmtud.is_some() {
            self.refresh_path_mss();
        } else {
            let effective = self
                .cold.peer_mss
                .min(self.cold.send_mss_limit)
                .min(mss.unwrap_or(u16::MAX))
                .saturating_sub(if self.timestamps { 12 } else { 0 })
                .max(1)
                .min(self.send_ip_payload_limit - 20 - if self.timestamps { 12 } else { 0 });
            self.set_path_mss(usize::from(effective));
        }
        Ok(())
    }

    pub(crate) fn lower_mss(&mut self, mss: u16) -> Result<(), Error> {
        if self.cold.pmtud.is_some() {
            // Administrative reductions are independent of the transient path MSS.
            if mss == 0 || mss > self.cold.send_mss_limit {
                return Err(Error::InvalidArgument);
            }
            self.cold.send_mss_limit = self.cold.send_mss_limit.min(mss);
            self.refresh_path_mss();
            return Ok(());
        }
        let effective = mss
            .saturating_sub(if self.timestamps { 12 } else { 0 })
            .max(1);
        if mss == 0 || effective as usize > self.mss {
            return Err(Error::InvalidArgument);
        }
        if effective as usize == self.mss {
            return Ok(());
        }
        // Legacy explicit MSS override retains its original SYN behavior.
        self.cold.config_mss = self.cold.config_mss.min(mss);
        self.cold.receive_capability = self.cold.receive_capability.map(|c| c.min(mss));
        self.receive_mss_offer = self.receive_mss_offer.min(mss);
        self.cold.send_mss_limit = self.cold.send_mss_limit.min(mss);
        self.set_path_mss(effective as usize);
        Ok(())
    }

    // MSS changes or a new congestion event can separate CUBIC's direct ECN
    // window from ssthresh. Drop only optional PRR admission/credit, never
    // complete it by raising the logical window to the threshold floor.
    fn cancel_divergent_ecn_prr(&mut self) {
        if self.congestion.ecn_prr_end().is_some()
            && self.congestion.unsuppressed_cwnd() != self.congestion.ssthresh()
        {
            self.congestion.end_ecn_prr();
            self.prr = None;
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.3
    //= reason=Connection::set_path_mss creates retx_pending/SYN retry work only on decreases; growth leaves legitimate pending work and timers intact. Tests from 742e320 exercise MSS-only growth with remaining flight and no output, actual RTO retry preservation, SYN work, and real upward-probe ACKs followed by new data rather than trailing-byte retransmission (both families and wrap).
    //# An upper layer MUST not retransmit datagrams in response to an increase in the
    //# PMTU estimate, since this increase never comes in response to an indication of a
    //# dropped datagram.

    fn set_path_mss(&mut self, effective: usize) {
        self.update_path_mss(effective, true);
    }

    fn set_path_mss_budget(&mut self, effective: usize) {
        self.update_path_mss(effective, false);
    }

    fn update_path_mss(&mut self, effective: usize, repair: bool) {
        let effective = effective.min(self.managed_payload_mss());
        if effective == self.mss {
            return;
        }
        let decreased = effective < self.mss;
        let blocked = !self.stream_writable(None);
        self.mss = effective;
        self.refresh_send_space();
        // A new segment size moves C; reopened room is writable as after an ACK.
        if blocked && self.stream_writable(None) {
            self.send_backpressured = false;
            self.events.raise_if(
                Signal::Writable,
                !self.shutdown && matches!(self.state, State::Established | State::CloseWait),
            );
        }
        if self.cold.pmtud.is_some() || self.cold.managed_path.is_some() {
            self.congestion.set_path_mss(effective as u32);
        } else {
            self.congestion.set_mss(effective as u32);
        }
        self.cancel_divergent_ecn_prr();
        if let Some(mut recovery) = self.sack_recovery {
            recovery.pipe = self.recovery_pipe(recovery.high_rxt);
            self.sack_recovery = Some(recovery);
        }
        // An increase is not evidence of loss. Leave existing retry work alone;
        // only a decrease may require repacketizing outstanding bytes.
        // PTB-caused decreases pass repair=false: their drop notification
        // schedules exact-range repair instead of this head retry.
        if repair && decreased && self.flight() != 0 {
            if self.handshake_pending() {
                self.syn_pending = true;
            } else if self.synchronized() && self.snd_wnd != 0 && self.sack_recovery.is_none() {
                self.retx_pending = true;
            }
        }
        self.arm_work();
    }

    #[inline]
    pub(crate) fn update_time(&mut self, now: Instant) -> Result<(), Error> {
        self.check_time(now)?;
        self.commit_checked_time(now);
        Ok(())
    }

    #[inline]
    fn commit_checked_time(&mut self, now: Instant) {
        // The instant is processed once, as tcp_mstamp_refresh takes the
        // clock once: at the same instant no chronograph advances, and
        // nothing has been sampled since that predates it, so the stale
        // rule below has nothing new to find.
        if now == self.now {
            debug_assert!(!self.timestamps_stale(now));
        } else {
            self.advance_checked_time(now);
        }
    }

    #[inline(never)]
    fn advance_checked_time(&mut self, now: Instant) {
        if now >= self.sample_review {
            return self.advance_checked_time_slow(now);
        }
        if self.transport_busy() {
            let flight = self.flight();
            // With a full segment of peer credit and no backpressure,
            // limited_chronograph can only return None.
            if self.send_backpressured
                || self.snd_wnd <= flight
                || self.snd_wnd - flight < self.mss as u32
            {
                return self.advance_checked_time_slow(now);
            }
            self.transport_ticks[0] += now - self.now;
        }
        debug_assert!(!self.timestamps_stale(now));
        self.now = now;
    }

    #[cold]
    #[inline(never)]
    fn advance_checked_time_slow(&mut self, now: Instant) {
        // Only a running chronograph has a counter to update. Both move
        // across the state transition using the same pre-transition time.
        if self.transport_busy() {
            let elapsed = now - self.now;
            self.transport_ticks[0] += elapsed;
            if let Some(index) = self.limited_chronograph() {
                self.transport_ticks[index] = self.transport_ticks[index].saturating_add(elapsed);
            }
        }
        if now >= self.sample_review {
            self.review_timestamp_samples(now);
        } else {
            debug_assert!(!self.timestamps_stale(now));
        }
        self.now = now;
    }

    fn sample_granularity(config: &ConnectionConfig) -> TimestampGranularity {
        if config.timestamps {
            config.timestamp_granularity
        } else {
            TimestampGranularity::Milliseconds
        }
    }

    // First instant in the tick half a sequence space after `sample`.
    fn sample_expiration(config: &ConnectionConfig, sample: Instant) -> Instant {
        let granularity = Self::sample_granularity(config);
        granularity
            .tick_in(sample, config.timebase)
            .saturating_add(1 << 31)
            .saturating_mul(config.timebase.ticks_from_us(granularity.tick_us()))
    }

    #[cold]
    fn review_timestamp_samples(&mut self, now: Instant) {
        if self.timestamps_stale(now) {
            self.sample = None;
            self.last_timestamp_sent_at = None;
            self.tlp_fresh_rtt = false;
            // Discard stale transmission history, not queued bytes or
            // cleanup/retransmission deadlines; ordinary loss recovery remains.
            if self.flight() != 0 {
                self.rack.abandon(self.data_high());
                // The exact reserved bytes/timers survive, but acceptance must
                // not require or recreate this discarded timestamp evidence.
                self.cold.reserved_ledger = None;
                self.congestion.end_ecn_prr();
                self.prr = None;
            }
        }
        let oldest = self
            .sample
            .map_or(now, |(_, sent)| sent)
            .min(self.last_timestamp_sent_at.unwrap_or(now));
        self.sample_review = Self::sample_expiration(&self.config, oldest);
    }

    // Whether the RTT sample or the last timestamp sent is too old at `now`
    // for its timestamp to compare in serial order.
    fn timestamps_stale(&self, now: Instant) -> bool {
        // Endpoint validates caller clock gaps. A dormant connection may lag
        // that serviced clock by more than the timestamp serial half-range.
        let granularity = Self::sample_granularity(&self.config);
        // Ticks of one period differ by less than 2^31 while fewer than
        // 2^31 - 1 periods separate the samples, so only an older sample
        // needs its ticks divided out.
        let period = self.config.timebase.ticks_from_us(granularity.tick_us());
        let stale = |sent: Instant| {
            now.saturating_sub(sent) >= ((1 << 31) - 1u64).saturating_mul(period)
                && granularity
                    .tick_in(now, self.config.timebase)
                    .saturating_sub(granularity.tick_in(sent, self.config.timebase))
                    >= 1 << 31
        };
        self.sample.is_some_and(|(_, sent)| stale(sent))
            || self.last_timestamp_sent_at.is_some_and(stale)
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
    //= reason=Native and tun_echo time is the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples and measures suspend; other embedders owe physically monotonic, consistent-rate time with sufficient precision for protocol timing; violation leaves timing guarantees unspecified, never Rust UB or memory-safety violations. CallerTimebase accepts microsecond/nanosecond units and MSL <=255s, independently of wire ms/us periods. Nondecreasing input, endpoint timestamp half-range gaps and resource bounds are checked; physical rate/drift/precision and actual network MSL cannot be established here. Peer PAWS expires independently at2147s. Fixed wire cadence and opt-in microsecond frequency remain scoped policy exceptions, not literal conformance.
    //# Values of this
    //# clock MUST be at least approximately proportional to real time, in
    //# order to measure actual RTT.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
    //= reason=Every input/transmit checks nondecreasing Instant, TSval derived by fixed selected local tick scaling (default milliseconds) modulo2^32; repeated Instant intentionally repeats TSval. Physical rate/precision remain caller obligations; endpoint timestamp half-range gap checks are separate.
    //# The PAWS mechanism also puts a strong monotonicity requirement on the
    //# sender's timestamp clock.
    // `now` carries a suspend the clock provider measured. Nothing measured
    // across it is a path RTT, so in-flight transmissions stop sampling. RFC
    // 7323 section 5.5: beyond 24 days idle the peer must have invalidated
    // TS.Recent and ours has expired by elapsed time; within them, the
    // returned ambiguity ends the connection.
    pub(crate) fn suspended(&mut self, now: Instant) -> Result<bool, Error> {
        self.check_time(now)?;
        self.timestamp_ambiguous |= self.next_timestamp_appears_older(now);
        if self.timestamp_ambiguous {
            self.rare_timers.set(true);
        }
        self.update_time(now)?;
        self.sample = None;
        self.rtt_sample_after = now;
        self.rack.discard_samples_before(now);
        Ok(self.timestamp_ambiguous)
    }

    fn next_timestamp_appears_older(&self, now: Instant) -> bool {
        let Some(sent) = self.last_timestamp_sent_at.filter(|_| self.timestamps) else {
            return false;
        };
        let tick = |at| {
            self.config
                .timestamp_granularity
                .tick_in(at, self.config.timebase)
        };
        (tick(now) - tick(sent)) as u32 >= 1 << 31
            && now - sent <= self.config.timebase.ticks_from_us(PEER_TS_RECENT_IDLE_US)
    }

    pub(crate) fn check_time(&self, now: Instant) -> Result<(), Error> {
        if now < self.now {
            Err(Error::TimeWentBackwards)
        } else {
            Ok(())
        }
    }

    pub(crate) fn timestamp_offset(&self) -> u32 {
        self.timestamp_offset
    }

    pub(crate) fn set_timestamp_offset(&mut self, offset: u32) {
        self.timestamp_offset = offset;
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
    //= reason=Successful TS-bearing sequence-space bytes (including retransmitted copies and SYN/FIN) are transactionally limited by configured nonzero timestamp_bytes_per_tick <2^31. Exhaustion returns TimestampBudgetExceeded with caller time and protocol state unchanged; next tick resets credit. Boundary/wrap/output rollback tests verify the gate. Physical clock truth remains separately external.
    //# It MUST tick at least once for each 2^31 bytes sent.
    pub(crate) fn timestamp_value(&self, now: Instant) -> u32 {
        self.timestamp_value_at(
            self.config
                .timestamp_granularity
                .tick_in(now, self.config.timebase),
        )
    }

    fn set_timestamp_bytes(&mut self, bytes: u32) {
        self.timestamp_bytes = bytes;
        if bytes >= self.config.timestamp_bytes_per_tick {
            self.rare_timers.set(true);
        }
    }

    // TSval at timestamp clock tick `tick`.
    fn timestamp_value_at(&self, tick: u64) -> u32 {
        (tick as u32).wrapping_add(self.timestamp_offset)
    }

    // Held output `d`, built again at `now` with this tick's TSval, as Linux's
    // tcp_transmit_skb stamps every transmission. What its selection keyed on
    // the selection's TSval follows: this tick's TS-bearing byte credit, which
    // the selection's whole cost is charged to once (within a fresh tick's
    // credit: the reserved connection selects nothing else), and the pending
    // RTT sample, which matches the peer's echo against its send time.
    pub(crate) fn restamp_reserved(&mut self, now: Instant, d: &Departure) {
        let tick = self
            .config
            .timestamp_granularity
            .tick_in(now, self.config.timebase);
        if tick != self.timestamp_tick {
            self.timestamp_tick = tick;
            self.set_timestamp_bytes(d.payload as u32 + u32::from(d.syn) + u32::from(d.fin));
        }
        let end = Seq(d.start).wrapping_add(if d.syn {
            1
        } else {
            d.payload as u32 + u32::from(d.fin)
        });
        if let Some((edge, sent)) = &mut self.sample
            && *edge == end
        {
            *sent = now;
        }
    }

    // Classic RFC 3168 only: setup offers remain binding for receive feedback even
    // after a local fallback forbids sending ECT data.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
    //# A TCP endpoint SHOULD implement ECN as described in RFC 3168 (SHLD-
    //# 8).
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.1
    //= reason=Optional timeout fallback selected; asserts plain setup after timeout and ECT suppression, retaining earlier receive commitment. No RST-triggered retry claim.
    //# A host that receives no reply to an ECN-setup SYN within the normal
    //# SYN retransmission timeout interval MAY resend the SYN and any
    //# subsequent SYN retransmissions with CWR and ECE cleared.
    // Actor/condition: TCP setup initiator/responder; no setup reply before SYN retransmission timeout.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
    //= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
    //# * If a host has received an ECN-setup SYN packet, then it MAY send
    //# an ECN-setup SYN-ACK packet.
    // Actor/condition: TCP setup responder; received ECN-setup SYN.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
    //= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
    //# Otherwise, it MUST NOT send an
    //# ECN-setup SYN-ACK packet.
    // Actor/condition: TCP setup responder; no received ECN-setup SYN.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
    //= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
    //# * A host MUST NOT set ECT on data packets unless it has sent at
    //# least one ECN-setup SYN or ECN-setup SYN-ACK packet, and has
    //# received at least one ECN-setup SYN or ECN-setup SYN-ACK packet,
    //# and has sent no non-ECN-setup SYN or non-ECN-setup SYN-ACK
    //# packet.
    // Actor/condition: TCP sender; ECT eligibility after bilateral setup with no local plain setup.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
    //= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
    //# If a host has received at least one non-ECN-setup SYN
    //# or non-ECN-setup SYN-ACK packet, then it SHOULD NOT set ECT on
    //# data packets.
    // Actor/condition: TCP sender; received any plain setup packet.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
    //= reason=Negotiated receive commitment gates CE handling after sequence/control/ACK validation, including exact-sequence zero-window probes without receive credit. Tests cover normal CE, repeated feedback, fallback commitment, invalid packets and ECN-off receive.
    //# * If a host has sent at least one ECN-setup SYN or ECN-setup SYN-
    //# ACK packet, and has received no non-ECN-setup SYN or non-ECN-
    //# setup SYN-ACK packet, then if that host receives TCP data
    //# packets with ECT and CE codepoints set in the IP header, then
    //# that host MUST process these packets as specified for an ECN-
    //# capable connection.
    // Actor/condition: TCP receiver; sent setup and received no plain setup; ECN data received.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
    //= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
    //# * A host that is not willing to use ECN on a TCP connection SHOULD
    //# clear both the ECE and CWR flags in all non-ECN-setup SYN and/or
    //# SYN-ACK packets that it sends to indicate this unwillingness.
    // Actor/condition: TCP setup sender; unwilling to use ECN.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
    //= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
    //# Receivers MUST correctly handle all forms of the non-ECN-setup
    //# SYN and SYN-ACK packets.
    // Actor/condition: TCP setup receiver; any non-ECN-setup SYN/SYN-ACK flag combination.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
    //= reason=Explicit receive commitment assertion after delayed setup SYN-ACK and local plain-SYN fallback; sender no longer sets ECT, receiver still latches CE.
    //# However, the commitment to respond appropriately to incoming packets with the CE codepoint set remains even if the TCP sender in a later transmission, within this TCP connection, sends a SYN packet without ECE and CWR set.
    // Actor/condition: TCP endpoint; ECN setup followed by local plain-SYN fallback.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.1
    //= reason=Setup flags alone establish ECN capability; explicit ECN-off receive tests inject CE and ECT without enabling ECN or ECE, then assert outgoing data remains Not-ECT.
    //# a host is forbidden from using the reception of ECT data packets as an implicit signal that the other host is ECN- capable.
    // Actor/condition: TCP endpoint; ECT packet without bilateral setup.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.2
    //= reason=Exact flag-combination assertion enables ECN only for ECE-only SYN-ACK, rejecting reflected ECE|CWR.
    //# the sending TCP correctly interprets a receiver's reflection of its own flags in the Reserved field as an indication that the receiver is not ECN-capable.
    // Actor/condition: TCP endpoint; SYN-ACK reflects both ECE/CWR.
    fn learn_ecn(&mut self, flags: u8) {
        let setup = flags & (ECE | CWR) == if flags & ACK != 0 { ECE } else { ECE | CWR };
        self.ecn_peer_setup |= setup;
        self.ecn_peer_plain |= !setup;
    }

    fn ecn_feedback(&self) -> bool {
        self.ecn_sent_setup && self.ecn_peer_setup && !self.ecn_peer_plain
    }

    fn ecn_send(&self) -> bool {
        self.ecn_feedback() && !self.ecn_sent_plain
    }

    fn learn_fast_open_response(&mut self, segment: &Segment<'_>) {
        if self.cold.fast_open_option_sent
            || self.cold.fast_open_client_policy == crate::FastOpenClientPolicy::ApplicationProtected
                && self.cold.syn_payload_sent != 0
        {
            let cookie = self
                .cold.fast_open_option_sent
                .then_some(segment.options.fast_open)
                .flatten()
                .filter(|cookie| !cookie.as_bytes().is_empty());
            // A family default is not an observed MSS. Pure crossing SYNs
            // never reach this path: their credential was issued locally.
            self.cold.fast_open_learned = Some((cookie, segment.options.mss));
            self.refresh_work = true;
        }
    }

    pub(crate) fn last_output_ecn(&self) -> u8 {
        self.last_output_ecn
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //= reason=Passive constructor consumes SYN sequence, learns peer, and schedules SYN-ACK. SYN text buffering/delivery scope separately cited.
    //# Set RCV.NXT to SEG.SEQ+1, IRS is set to SEG.SEQ, and any other control or text should be
    //# queued for processing later. ISS should be selected and a SYN segment sent of the form:
    //# <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>
    //= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
    //= reason=Active always offers WS; passive enables only after peer offer. Missing peer WS disables effective shifts in both directions, not necessarily the stored capacity-derived exponent.
    //# This option is an offer, not a promise; both sides MUST send Window
    //# Scale options in their <SYN> segments to enable window scaling in
    //# either direction.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
    //= reason=Effective incoming/outgoing shifts use negotiated scaling; absent peer WS means zero effective shifts even though local_scale retains its configured value.
    //# o  Upon receiving a <SYN> segment with a Window Scale option
    //# containing shift.cnt = S, a TCP MUST set Snd.Wind.Shift to S and
    //# MUST set Rcv.Wind.Shift to R; otherwise, it MUST set both
    //# Snd.Wind.Shift and Rcv.Wind.Shift to zero.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
    //= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
    //# The TCP SHOULD remember
    //# this state by setting a flag, referred to as Snd.TS.OK, to one.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
    //= reason=learn_syn copies offered TSval into TS.Recent and ts_latest on both active/passive negotiation.
    //# TSval timestamps sent on <SYN> and <SYN,ACK> segments are used to
    //# initialize PAWS.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
    //= reason=Invalid SYN Window Scale is clamped to 14 and emits at most one invalid_window_scale event per connection; the existing coalesced bounded endpoint event queue carries the diagnostic. Values 15/255 and repeated negotiation are covered without unbounded logging.
    //# If a
    //# Window Scale option is received with a shift.cnt value larger than
    //# 14, the TCP SHOULD log the error but MUST use 14 instead of the
    //# specified value.
    // Whether the allocator refused the memory to hold the SYN's text,
    // which is then not taken.
    fn learn_syn(&mut self, syn: &Segment<'_>, early_authorized: bool) -> bool {
        self.learn_ecn(syn.header.flags);
        self.sack_send |= self.config.sack && syn.options.sack_permitted;
        self.timestamps = self.config.timestamps && syn.options.timestamps.is_some();
        if self.timestamps {
            self.ts_recent = syn.options.timestamps.unwrap().0;
            self.ts_latest = self.ts_recent;
            self.ts_recent_at = self.now;
        }
        self.cold.irs = Some(Seq(syn.header.sequence));
        let start = Seq(syn.header.sequence).wrapping_add(1);
        self.receive
            .reset_start(start)
            .expect("handshake receive buffer is empty");
        self.advertised_edge = start.wrapping_add(self.cold.syn_window as u32);
        self.last_ack_sent = start;
        self.scaling = syn.options.window_scale.is_some();
        self.refresh_read_window_cutoff();
        self.peer_scale = syn.options.window_scale.unwrap_or(0);
        if let Some(scale) = syn.options.invalid_window_scale
            && !self.cold.invalid_scale_reported
        {
            self.events.invalid_scale(scale);
            self.cold.invalid_scale_reported = true;
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
        //# If an MSS Option is not received at connection setup, TCP implementations
        //# MUST assume a default send MSS of 536 (576 - 40) for IPv4 or 1220 (1280 -
        //# 60) for IPv6 (MUST-15).
        let default_mss = if self.cold.tuple.remote.is_ipv4() {
            536
        } else {
            1220
        };
        // The configured MSS remains the scratch/buffer ceiling, independently of
        // the receive offer. IP has already subtracted its actual header overhead.
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
        //# The maximum size of a segment that a TCP endpoint really sends, the
        //# "effective send MSS", MUST be the smaller (MUST-16) of the send MSS
        //# (that reflects the available reassembly buffer size at the remote
        //# host, the EMTU_R [19]) and the largest transmission size permitted by
        //# the IP layer (EMTU_S [19]):
        self.cold.peer_mss = syn.options.mss.unwrap_or(default_mss).max(1);
        self.mss = syn
            .options
            .mss
            .unwrap_or(default_mss)
            .max(1)
            .min(self.cold.config_mss)
            .min(self.cold.user_mss.unwrap_or(u16::MAX))
            .saturating_sub(if self.timestamps { 12 } else { 0 })
            .max(1)
            .min(self.send_ip_payload_limit - 20 - if self.timestamps { 12 } else { 0 })
            as usize;
        self.refresh_send_space();
        self.refresh_path_mss();
        self.congestion
            .set_initial_mss(self.mss as u32, self.cold.syn_loss_detected);
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
        //# The window size MUST be treated as an unsigned number, or else large window
        //# sizes will appear like negative windows and TCP will not work (MUST-1).
        self.snd_wnd = syn.header.window as u32;
        self.max_snd_wnd = self.snd_wnd;
        self.wl1 = Seq(syn.header.sequence);
        self.wl2 = Seq(syn.header.acknowledgment);
        let count = syn.payload.len().min(self.cold.syn_window as usize);
        let fin = syn.header.flags & FIN != 0 && syn.payload.len() < self.cold.syn_window as usize;
        let urgent = (syn.header.flags & URG != 0 && syn.header.urgent_pointer > 1)
            .then(|| (syn.header.urgent_pointer - 1) as u64);
        if !early_authorized {
            if count == 0 && !fin && urgent.is_none() {
                return false;
            }
            let Ok(frame) = self.receive.frame_of(&syn.payload[..count]) else {
                return true;
            };
            // Conservative RFC 9293 reference ordering: retain ordinary SYN
            // text, but do not process it until validated establishment. The
            // staged prefix occupies the same window slots, not extra credit.
            if self
                .receive
                .defer_syn(
                    frame,
                    fin,
                    syn.header.flags & PSH != 0 && count == syn.payload.len(),
                )
                .is_err()
            {
                return true;
            }
            // Keep first-arrival metadata in its existing bounded store. It is
            // unreadable until promotion, but still constrains metadata resize.
            if count != 0 {
                self.cold.rx_timestamps
                    .insert(0, count as u64, self.cold.input_timestamps);
            }
            self.cold.deferred_syn = Some(DeferredSyn {
                received_at: self.now,
                urgent,
            });
            self.receive_used = count;
            return false;
        }
        let outcome = self.receive_payload::<false>(
            start,
            RxPayload::Borrowed(&syn.payload[..count]),
            fin,
            syn.header.flags & PSH != 0 && count == syn.payload.len(),
            start.wrapping_add(u32::from(self.cold.syn_window)),
        );
        if outcome.refused {
            return true;
        }
        self.received_total = count as u64;
        self.receive_used += outcome.new_bytes;
        if outcome.new_bytes != 0 {
            self.last_data_received = self.now;
        }
        if outcome.fin {
            self.cold.syn_window = 0;
        } else {
            self.cold.syn_window -= count as u16;
        }
        self.cold.rcv_up = urgent;
        false
    }

    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=After SYN acknowledgment, syn_timed_out imposes >=3s until fresh data sample; synack_timeout_roles_first_data_and_fresh_sample_guard asserts passive/simultaneous timeout deadlines and release, active role covered by tlp_small_rto_floor_preserves_initial_and_syn_timeout_guard.
    //# (5.7) If the timer expires awaiting the ACK of a SYN segment and the TCP
    //# implementation is using an RTO less than 3 seconds, the RTO MUST be re-initialized to
    //# 3 seconds when data transmission begins (i.e., after the three-way handshake
    //# completes).
    fn rto(&self) -> u64 {
        self.rtt
            .rto()
            .max(if self.syn_timed_out && self.cold.syn_delivered {
                self.config.timebase.ticks_from_us(3_000_000)
            } else {
                0
            })
    }

    // A non-head departure preserves the oldest outstanding packet's timer.
    fn prior_rto_deadline(&self, start: Seq) -> Option<Instant> {
        self.rto_deadline.or_else(|| {
            if start == self.snd_una {
                None
            } else {
                self.rack
                    .head_transmission(self.snd_una)
                    .map(|(_, sent)| sent.saturating_add(self.rto()))
            }
        })
    }

    // FlightSize counts payload, not SYN/FIN sequence-space consumption.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-2
    //= reason=Separate payload FlightSize from transport sequence-space flight: SYN0/FIN0 payload accounting, SACK-only preservation, divided cumulative release and unchanged cwnd on FIN-only ACK are directly asserted through wrap. RFC9937 PRR snapshots unsacked payload and includes the triggering ACK delivery.
    //# FLIGHT SIZE: The amount of data that has been sent but not yet cumulatively acknowledged.
    fn data_flight(&self) -> u32 {
        if self.data_high().after(self.send_base) {
            self.data_high()
                .distance_from(self.send_base)
                .min(self.send.len() as u32)
        } else {
            0
        }
    }

    fn flight(&self) -> u32 {
        self.snd_nxt.distance_from(self.snd_una)
    }

    // Endpoint::should_autocork's test of this connection.
    pub(crate) fn should_autocork(&self, gso_max_bytes: usize, gso_max_segments: usize) -> bool {
        let unsent = self.notsent_bytes();
        unsent != 0
            && self.flight() != 0
            && !self.shutdown
            && !self.send.ends_record()
            && unsent < self.size_goal(gso_max_bytes, gso_max_segments)
    }

    // Linux's tcp_xmit_size_goal: the device's largest aggregate, bounded
    // to half the largest window the peer offered (tcp_bound_to_half_wnd),
    // in whole segments of the current MSS (tcp_current_mss, net of
    // timestamps), at least one.
    fn size_goal(&self, gso_max_bytes: usize, gso_max_segments: usize) -> usize {
        let mss = self
            .mss
            .saturating_sub(if self.timestamps { 12 } else { 0 })
            .max(1);
        let window = self.max_snd_wnd as usize;
        let cutoff = if window > 536 { window / 2 } else { window };
        let goal = if cutoff != 0 {
            gso_max_bytes.min(cutoff)
        } else {
            gso_max_bytes
        };
        ((goal / mss).min(gso_max_segments) * mss).max(mss)
    }

    // Linux tcp_minshall_check: a short segment sent is not yet wholly
    // acknowledged. It implies data in flight (tcp_nagle_check's
    // packets_out), and SND.UNA never passes SND.NXT.
    fn minshall_check(&self) -> bool {
        self.snd_sml.after(self.snd_una) && !self.snd_sml.after(self.snd_nxt)
    }

    fn synchronized(&self) -> bool {
        !self.handshake_pending()
            && !matches!(
                self.state,
                State::Closed | State::SynSent | State::SynReceived | State::TimeWait
            )
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=Coalesces ACK requests; input never transmits inline.
    //# o In general, the processing of received segments MUST be implemented to
    //# aggregate ACK segments whenever possible (MUST-58).
    fn immediate_ack(&mut self) {
        self.ack_pending = true;
        self.ack_deadline = None;
    }

    // RFC 5961 section 7; held erratum 4772 warns against global counters.
    // Count successful output, not coalesced requests or failed encodes.
    //= https://www.rfc-editor.org/rfc/rfc5961#section-7
    //= reason=Validated nonzero per-connection count/interval tunables; caller-clock fixed windows, bounded successful-output counters, coalescing and transactional encode. No shared challenge counter; held erratum 4772 is considered, not treated as verified normative text.
    //# 2) The values for both the time and number of ACKs SHOULD be tunable
    //# by the system administrator to accommodate different perceived
    //# levels of threat and/or system resources.
    //= https://www.rfc-editor.org/rfc/rfc5961#section-7
    //= reason=Validated nonzero per-connection count/interval tunables; caller-clock fixed windows, bounded successful-output counters, coalescing and transactional encode. No shared challenge counter; held erratum 4772 is considered, not treated as verified normative text.
    //# An implementation SHOULD include an ACK throttling mechanism to be
    //# conservative.
    //= https://www.rfc-editor.org/rfc/rfc5961#section-7
    //= reason=Validated nonzero per-connection count/interval tunables; caller-clock fixed windows, bounded successful-output counters, coalescing and transactional encode. No shared challenge counter; held erratum 4772 is considered, not treated as verified normative text.
    //# The time limit SHOULD be tunable to help timeout brute force attacks
    //# faster than a potential legitimate flood of RSTs.
    //= https://www.rfc-editor.org/rfc/rfc5961#section-7
    //= reason=Validated nonzero per-connection count/interval tunables; caller-clock fixed windows, bounded successful-output counters, coalescing and transactional encode. No shared challenge counter; held erratum 4772 is considered, not treated as verified normative text.
    //# 1) The system administrator can configure the number of challenge ACKs that can be sent out in a given interval. For example, in any 5 second window, no more than 10 challenge ACKs should be sent.
    fn refresh_challenge_budget(&mut self, now: Instant) {
        if self.cold.challenge_ack_start.is_none_or(|start| {
            now.saturating_sub(start)
                >= self
                    .config
                    .timebase
                    .ticks_from_us(self.config.challenge_ack_interval_us)
        }) {
            self.cold.challenge_ack_start = Some(now);
            self.cold.challenge_ack_sent = 0;
        }
    }

    fn challenge_ack(&mut self) {
        self.refresh_challenge_budget(self.now);
        if self.cold.challenge_ack_sent < self.config.challenge_ack_limit {
            self.challenge_ack_pending = true;
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-3
    //= reason=Small rejected/partial SYN payloads are repaired in the first ACK. public_first_ack_capacity_conflicts_and_receiver_driven_completion validates 400 SYN bytes against newly learned MSS64/cwnd256, a 32-byte offered window, partial acceptance128 with zero window, and an IPv4 effective path MSS28/cwnd112; first ACK payloads are 64/32/0/28 and real receiver ACK/window progress completes each stream once. Native PacketIo/Egress independently emits 88 bytes first and 352 before ACK for 400 rejected SYN bytes with MSS88. Existing wrap/scalar/reserved evidence remains. Literal all-data-in-first-ACK wording remains TODO pending explicit AC27/T23 user disposition; no interpretation or standards deviation is approved.
    //# 4. The client sends an ACK acknowledging the SYN and the server data. If the client's data is not
    //# acknowledged, the client retransmits the data in the ACK packet.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //= reason=Small rejected/partial SYN payloads are repaired in the first ACK. public_first_ack_capacity_conflicts_and_receiver_driven_completion validates 400 SYN bytes against newly learned MSS64/cwnd256, a 32-byte offered window, partial acceptance128 with zero window, and an IPv4 effective path MSS28/cwnd112; first ACK payloads are 64/32/0/28 and real receiver ACK/window progress completes each stream once. Native PacketIo/Egress independently emits 88 bytes first and 352 before ACK for 400 rejected SYN bytes with MSS88. Existing wrap/scalar/reserved evidence remains. Literal all-data-in-first-ACK wording remains TODO pending explicit AC27/T23 user disposition; no interpretation or standards deviation is approved.
    //# The client SHOULD retransmit any unacknowledged data in the first ACK packet in step 2.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //# 2. Send an ACK packet. Set acknowledgment number to RCV.NXT and include the data after SND.UNA if
    //# data is available.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //# 3. Advance to the ESTABLISHED state.
    fn establish(&mut self, pool: &mut TxPool) {
        // Linux's tcp_init_buffer_space sizes an unlocked send buffer for
        // the initial window as the connection is established.
        if self.send_tuned {
            self.sndbuf_expand();
        }
        // It also starts the first DRS measure, from the initial window,
        // at most ten segments (rcvq_space.space).
        self.rcvq_time = self.now;
        self.cold.rcvq_seq = self.received_read;
        self.cold.rcvq_space = self
            .receive_capacity
            .min(10 * usize::from(self.advertised_payload_mss()));
        if self.cold.deferred_tfo_push {
            self.cold.deferred_tfo_push = false;
            let end = self.cold.iss.wrapping_add(1 + self.cold.fast_open_initial as u32);
            let remaining = end.distance_from(self.send_base) as usize;
            // ACK processing has already reclaimed accepted SYN data. Promote
            // only its still-buffered original endpoint, not later queued data.
            if end.after(self.send_base) && remaining <= self.send.len() {
                self.send.finish_send(pool, remaining - 1, true, false);
            }
        }
        if self.cold.fast_open_initial != 0 && self.snd_nxt.after(self.snd_una) {
            self.fast_open_retry = Some((self.snd_una, self.snd_nxt));
        }
        self.handshake_complete = true;
        self.ack_engine_initialized = core::mem::take(&mut self.cold.fast_open_write_pending);
        if self.config.adaptive_ack {
            self.ack_receive = Some((self.now, false));
            if self.ack_engine_initialized {
                self.ack_ato = u64::from(self.ack_floor);
                self.ack_quick = self.adaptive_quick_budget();
            }
        }
        self.last_data_received = self.now;
        if let Some(deferred) = self.cold.deferred_syn.take() {
            let count = self.receive.promote_syn().expect("staged SYN prefix");
            self.received_total = count as u64;
            self.cold.rcv_up = deferred.urgent;
            if count != 0 {
                self.last_data_received = deferred.received_at;
            }
            if count != 0 || self.receive.eof() {
                self.immediate_ack();
            }
        }
        if self.state == State::SynSent || self.state == State::SynReceived {
            self.state = State::Established;
        }
        self.syn_pending = false;
        self.events.raise(Signal::Connected);
        self.events.set(
            Signal::Writable,
            !self.shutdown && self.stream_writable(None),
        );
        self.events.set(
            Signal::Readable,
            !self.read_closed && (self.receive.readable() != 0 || self.receive.eof()),
        );
        self.events
            .raise_if(Signal::Pushed, self.receive.take_push());
        // An admitted active opener already published its urgent endpoint with
        // the early receive prefix. Establishment must not notify it again.
        if self.cold.passive_open || !self.cold.fast_open_early {
            self.events
                .urgent(if self.read_closed { None } else { self.cold.rcv_up });
        }
        if self.receive.eof() {
            self.events.raise(Signal::HalfClosed);
            if self.state == State::Established {
                self.state = State::CloseWait;
            } else if self.state == State::FinWait1 {
                self.state = State::Closing;
            } else if self.state == State::FinWait2 {
                // Linux's tcp_fin: tcp_send_ack, then tcp_time_wait.
                self.time_wait();
                self.immediate_ack();
            }
        }
        self.arm_work();
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
    //= reason=Reset produces a terminal reason; receive_text reports FIN through half_closed.
    //# If the local TCP connection is closed by the remote side due to a FIN or RST
    //# received from the remote side, then the local application MUST be informed
    //# whether it closed normally or was aborted (MUST-12).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=Exact-sequence inbound reset terminates, cancels all protocol output/deadlines, reports Reset and frees the send queue; received data and the terminal handle go at explicit release.
    //# If the RST bit is set, then any outstanding RECEIVEs and SEND should receive "reset"
    //# responses. All segment queues should be flushed. Users should also receive an
    //# unsolicited general "connection reset" signal. Enter the CLOSED state, delete the TCB,
    //# and return.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
    //= reason=Terminal entry disables receive/send ECN commitment and clears echo/CWR; TIME-WAIT/CLOSED tests assert ignored negotiation and fresh same-tuple connections require new setup.
    //# When a TCP host enters TIME-WAIT or CLOSED state, it should ignore any previous state about the negotiation of ECN for that connection.
    fn terminal(&mut self, reason: CloseReason) {
        if self.cold.deferred_syn.take().is_some() {
            let next = self.receive.next();
            self.receive.clear();
            self.cold.rx_timestamps.clear();
            self.receive
                .reset_start(next)
                .expect("cleared receive buffer");
            self.receive_used = 0;
            // The SYN data's charge goes back at the next refresh.
            self.refresh_work = true;
        }
        self.state = State::Closed;
        if self.local_resource_active() {
            self.cold.local_resource = None;
            self.has_local_resource = false;
        }
        self.cold.repair_undo = None;
        if self.ptb_is_active() {
            self.abandon_ptb();
        }
        self.congestion.commit_probe_response();
        if self.pmtud_active()
            && let Some(p) = &mut self.cold.pmtud
        {
            p.terminal();
        }
        self.cold.tx_timestamps.cancel_from(0);
        self.cold.pacing_deadline = None;
        self.cold.pacer = Pacer::default();
        self.reset_tlp();
        self.rack.deadline = None;
        self.congestion.end_ecn_prr();
        self.prr = None;
        self.sack_recovery = None;
        self.sack_guard = None;
        self.sack_post_rto = None;
        self.cold.sack_fallback = None;
        self.scoreboard.clear();
        self.cold.growth_dupack_bytes = 0;
        self.ecn_echo = false;
        self.ecn_cwr_pending = false;
        self.ecn_pause = None;
        self.cold.ecn_backoff = None;
        self.ecn_sent_setup = false;
        self.fast_open_retry = None;
        self.cold.deferred_tfo_push = false;
        self.reason = Some(reason);
        self.send.release_shared();
        self.events.closed(reason);
        if reason != CloseReason::Aborted {
            self.pending_rst = None;
        }
        // Only a normal close keeps its send queue until release, as
        // Linux's tcp_done and tcp_close do; the queue is empty there but
        // after a close in SYN-SENT. Every other end purges it at once:
        // tcp_disconnect at an abort, tcp_done_with_error at a reset
        // (tcp_reset), a timeout (tcp_write_err) and a hard error
        // (tcp_v4_err).
        if reason != CloseReason::Normal {
            self.send_purge_pending = true;
        }
        self.syn_pending = false;
        self.ack_pending = false;
        self.ack_receive = None;
        self.ack_engine_initialized = false;
        self.cold.fast_open_write_pending = false;
        self.ack_interactive = false;
        self.ack_quick = 0;
        self.ack_ato = u64::from(self.ack_floor);
        self.challenge_ack_pending = false;
        self.retx_pending = false;
        self.probe_pending = false;
        self.keepalive_pending = false;
        self.rto_deadline = None;
        self.send_deadline = Some(None);
        self.loss_timer = None;
        self.ack_deadline = None;
        self.persist_deadline = None;
        self.cold.shrink_unanswered_since = None;
        self.sws_deadline = None;
        self.cork_deadline = None;
        self.cork_flush = None;
        self.cold.time_wait_deadline = None;
        self.keepalive_deadline = None;
    }

    // Lingers for the configured time_wait_us rather than RFC 9293's 2xMSL
    // (section 3.6.1 MUST-13, recorded as an exception): 120 s by default,
    // and any positive duration when configured.
    fn time_wait(&mut self) {
        self.terminal(CloseReason::Normal);
        self.state = State::TimeWait;
        self.cold.time_wait_deadline = Some(
            self.now
                .saturating_add(self.config.timebase.ticks_from_us(self.config.time_wait_us)),
        );
        self.rare_timers.set(true);
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
    //# In particular, R2 for a SYN segment MUST be set large enough to provide
    //# retransmission of the segment for at least 3 minutes (MUST-23).
    fn user_timeout(&self) -> u64 {
        self.config
            .timebase
            .ticks_from_us(if self.handshake_pending() {
                self.user_timeout_us.max(180_000_000)
            } else {
                self.user_timeout_us
            })
    }

    fn user_timer_needed(&self) -> bool {
        self.handshake_pending()
            || self.state == State::FinWait2
            || (self.synchronized()
                && (self.send.len() != 0
                    || self.flight() != 0
                    || self.shutdown && self.cold.fin_sequence.is_none()))
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
    //# As long as the receiving TCP peer continues to send acknowledgments in response
    //# to the probe segments, the sending TCP peer MUST allow the connection to stay
    //# open (MUST-37).
    // Nonzero shrink keeps normal in-window RTO retransmission. Like persist,
    // intentional backoff is not peer failure: only a committed, unanswered
    // retransmission starts the liveness clock. Current ACK/window feedback
    // clears it; reopening starts a fresh ordinary progress timeout.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
    //# but SHOULD NOT
    //# time out the connection if data beyond the right window edge is not
    //# acknowledged (SHLD-17).
    //= https://www.rfc-editor.org/rfc/rfc6429#section-1
    //# As long as the receiving TCP continues to send acknowledgments in
    //# response to the probe segments, the sending TCP MUST allow the
    //# connection to stay open.
    //= https://www.rfc-editor.org/rfc/rfc6429#section-2
    //# Per [RFC1122], as long as the ACKs are being received for window probes,
    //# a connection can continue to stay in the persist condition.
    //= https://www.rfc-editor.org/rfc/rfc6429#section-2
    //# Although this may result in a prolonged ZWP state, it would be premature
    //# for TCP to take action on its own and close the printer connection
    //# merely due to its lack of progress. Once the printer's paper tray is
    //# reloaded (which may be minutes, hours, or days later), the print job
    //# needs to be able to continue uninterrupted over the same TCP connection.
    //= https://www.rfc-editor.org/rfc/rfc6429#section-4
    //# As stated in [RFC1122], a TCP implementation MUST NOT close a connection
    //# merely because it seems to be stuck in the ZWP or persist condition.
    fn user_deadline(&self) -> Option<Instant> {
        let since = if self.handshake_pending() {
            self.progress_at
        } else {
            if !self.synchronized() {
                return None;
            }
            let pending = self.send.len() != 0
                || self.flight() != 0
                || self.shutdown && self.cold.fin_sequence.is_none();
            if !pending && self.state != State::FinWait2 {
                return None;
            }
            if self.snd_wnd == 0 && pending {
                // Persist backoff is not evidence of peer failure. Only start the
                // liveness timeout once a probe has actually gone unanswered.
                self.persist_unanswered_since?
            } else if self.flight() > self.snd_wnd {
                self.cold.shrink_unanswered_since?
            } else {
                self.progress_at
            }
        };
        Some(since.saturating_add(self.user_timeout()))
    }

    // Explicit application resource policy is separate from transport R2 liveness
    // (RFC 6429 section 4). Responsive probes do not constitute output progress.
    fn application_timer_needed(&self) -> bool {
        self.handshake_pending()
            || (self.synchronized()
                && (self.send.len() != 0
                    || self.flight() != 0
                    || self.shutdown && self.cold.fin_sequence.is_none()))
    }

    pub(crate) fn application_deadline(&self) -> Option<Instant> {
        self.application_timeout_us
            .filter(|_| self.application_timer_needed())
            .and_then(|timeout| {
                self.cold.local_resource
                    .map_or(Some(self.application_progress_at), |r| r.epoch)
                    .map(|epoch| epoch.saturating_add(self.config.timebase.ticks_from_us(timeout)))
            })
    }

    pub(crate) fn expire_reserved_application(&mut self, now: Instant) -> Result<bool, Error> {
        self.check_time(now)?;
        if !due(self.application_deadline(), now) {
            return Ok(false);
        }
        self.update_time(now)?;
        self.terminal(CloseReason::TimedOut);
        Ok(true)
    }

    //= https://www.rfc-editor.org/rfc/rfc6429#section-1
    //# Therefore, zero window probing needs to be supported to prevent a
    //# connection from hanging forever if ACK segments that re-open the window
    //# are lost.
    // Returns tlp_arm_packets(), unchanged by the rest of this work, for a
    // caller that arms the PTO next.
    fn arm_work(&mut self) {
        self.arm_work_with_probe(false);
    }

    fn arm_work_with_probe(&mut self, restart_probe: bool) {
        self.resolve_probe_response();
        let flight = self.flight();
        let queued = self.send.len();
        let idle = queued == 0 && flight == 0 && self.state == State::Established;
        if idle && !self.shutdown {
            self.tlp_deadline = None;
            self.tlp_pending = false;
            self.clear_persist();
            self.update_cork_flush();
            self.cork_deadline = None;
            self.sws_deadline = None;
            self.sws_override = false;
            self.arm_idle_keepalive();
            self.select_loss_timer();
            // No send queue, flight or FIN. User and SWS are disarmed;
            // select_loss_timer still owns the RFC 8985 arbitration.
            self.send_deadline = Some(self.loss_timer.map(|(_, at)| at));
            return;
        }
        let early_response = self.early_response_eligible();
        if !self.synchronized() && !early_response {
            self.select_loss_timer();
            return;
        }
        // With no probe armed or pending and no request to start one,
        // eligibility cannot change this pass's timers.
        let probe_packets = if restart_probe || self.tlp_deadline.is_some() || self.tlp_pending {
            self.tlp_arm_packets::<false>()
        } else {
            None
        };
        if probe_packets.is_none() {
            self.tlp_deadline = None;
            self.tlp_pending = false;
        }
        let pending = queued != 0
            || flight != 0
            || self.shutdown && self.cold.fin_sequence.is_none();
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
        //# If the window shrinks to zero, the TCP implementation MUST probe it in the
        //# standard way (described below) (MUST-35).
        // Early response coalescing is live, but loss/persist timing stays SYN-owned.
        if !early_response && self.snd_wnd == 0 && pending {
            if self.prr.is_some() {
                // Complete the PRR episode before zero-window probes.
                self.congestion.complete_prr();
                self.sack_guard = self.sack_recovery.map(|r| r.recovery_point);
                self.sack_recovery = None;
                self.congestion.end_ecn_prr();
                self.prr = None;
                self.congestion.cancel_prr_recovery();
                self.reset_limited_transmit();
            }
            self.rack.deadline = None;
            if self.persist_interval == 0 {
                self.persist_interval = self.rto();
            }
            if flight == 0 {
                if self.persist_deadline.is_none() && !self.probe_pending {
                    self.persist_deadline = Some(self.now.saturating_add(self.persist_interval));
                }
                self.rto_deadline = None;
            } else {
                // Outstanding bytes use RTO, including the required post-PTO
                // fallback. Unsent-only work uses ZWP; both expirations probe
                // a closed window with the same exponential backoff.
                self.persist_deadline = None;
                if self.rto_deadline.is_none() && !self.probe_pending {
                    self.rto_deadline = Some(self.now.saturating_add(self.persist_interval));
                }
            }
        } else if !early_response {
            self.clear_persist();
            if flight != 0 && self.rto_deadline.is_none() && !self.retx_pending {
                self.rto_deadline = Some(self.now.saturating_add(self.rto()));
            }
        }
        self.arm_send_queue(queued > self.snd_nxt.distance_from(self.send_base) as usize);
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
        //# Keep-alive packets MUST only be sent when no sent data is outstanding, and
        //# no data or acknowledgment packets have been received for the connection
        //# within an interval (MUST-26).
        if idle {
            self.arm_idle_keepalive();
        } else {
            self.keepalive_deadline = None;
            self.keepalive_pending = false;
        }
        if restart_probe {
            self.arm_tlp(probe_packets);
        }
        self.select_loss_timer();
        if self.state == State::Established && pending && self.snd_wnd != 0 {
            self.send_deadline = Some(self.active_send_deadline());
        }
    }

    fn arm_send_queue(&mut self, unsent: bool) {
        self.update_cork_flush();
        if unsent
            && (self.cork || self.more)
            && !self.shutdown
            && self
                .cork_flush
                .is_none_or(|end| self.send_base.wrapping_add(self.send.len() as u32).after(end))
        {
            // Linux tcp(7): corking has a 200ms ceiling. Like all timers this
            // is caller-clock time, and does not override transport admission.
            if self.cork_deadline.is_none() {
                self.cork_deadline = Some(
                    self.now
                        .saturating_add(self.config.timebase.ticks_from_us(200_000)),
                );
                self.rare_timers.set(true);
            }
        } else {
            self.cork_deadline = None;
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
        //= reason=SWS override, retransmission and user deadlines require driver servicing.
        //# MUST NOT buffer data indefinitely (MUST-60),
        if unsent && self.snd_wnd != 0 {
            if self.sws_deadline.is_none() && !self.sws_override {
                self.sws_deadline = Some(
                    self.now
                        .saturating_add(self.config.timebase.ticks_from_us(SWS_OVERRIDE_US)),
                );
            }
        } else {
            self.sws_deadline = None;
            self.sws_override = false;
        }
    }

    // Selection advanced SND.NXT into an open window and installed the
    // RTO. With the device and socket held together, no timer can fire
    // between selection and submission. Arm the PTO against the final RTO
    // and the actual wire packet count, once, after the physical departure.
    fn arm_submitted_stream(&mut self, unsent: u32) {
        debug_assert_eq!(self.state, State::Established);
        debug_assert!(self.flight() != 0 && self.snd_wnd != 0 && self.rto_deadline.is_some());
        debug_assert!(self.stream_output_only() && self.cold.pmtud.is_none());
        self.clear_persist();
        let sws = if unsent == 0 {
            // Selection already cleared SWS. Only the cork flush boundary
            // and its timer need settling when the last queued byte leaves.
            self.update_cork_flush();
            self.cork_deadline = None;
            None
        } else {
            self.arm_send_queue(true);
            self.sws_deadline
        };
        self.keepalive_deadline = None;
        if let Some(rto) = self.rto_deadline
            && rto > self.now
            && let Some(packets) = self.tlp_arm_packets::<true>()
        {
            // Established stream output has no FIN. Eligibility excludes a
            // RACK timer, so this PTO wins even when capped at the RTO.
            let at = self.capped_tlp_deadline(packets, rto);
            self.tlp_deadline = Some(at);
            self.loss_timer = Some((LossTimer::Pto, at));
        } else {
            self.tlp_deadline = None;
            self.select_loss_timer();
        }
        // The selected range ends inside the peer window. Its outstanding
        // bytes use the progress deadline even when the queue is exhausted.
        let send = first_timer(self.loss_timer.map(|(_, at)| at), sws);
        self.send_deadline = Some(first_timer(send, Some(self.progress_deadline())));
        #[cfg(debug_assertions)]
        self.assert_arm_submitted_stream_invariants();
    }

    // Pure `&self` verification that `arm_work_with_probe(true)` (followed by
    // clearing TLP when RTO is already overdue) leaves the exact same timer state.
    #[cfg(debug_assertions)]
    fn assert_arm_submitted_stream_invariants(&self) {
        debug_assert!(!self.early_response_eligible() && self.synchronized());
        debug_assert!(!self.keepalive_pending && self.keepalive_deadline.is_none());
        debug_assert!(!self.tlp_pending);
        debug_assert!(
            !self.probe_pending
                && self.persist_interval == 0
                && self.persist_unanswered_since.is_none()
                && self.persist_deadline.is_none(),
            "submitted stream left stale persist state"
        );
        let expected_packets = self.tlp_arm_packets::<false>();
        let overdue = self.rto_deadline.is_some_and(|at| at <= self.now);
        let expected_tlp = if overdue || self.rack.deadline.is_some() {
            None
        } else {
            expected_packets.and_then(|packets| self.expected_tlp_deadline(packets))
        };
        debug_assert_eq!(self.tlp_deadline, expected_tlp);
        debug_assert_eq!(self.loss_timer, self.selected_loss_timer());
    }

    // Appending bytes changes the unsent queue and ends keepalive idleness.
    // In an established socket with an open window, it does not change
    // flight, RACK delivery, PTO eligibility or an armed retransmission.
    fn arm_after_write(&mut self, was_idle: bool) {
        if self.state != State::Established
            || self.snd_wnd == 0
            || self.cold.pmtud.is_some()
            || self.persist_interval != 0
            || self.flight() != 0 && self.rto_deadline.is_none()
        {
            self.arm_work();
            return;
        }
        // Appending a nonempty prefix to this open stream leaves its
        // last byte beyond SND.NXT.
        debug_assert!(self.send.len() > self.snd_nxt.distance_from(self.send_base) as usize);
        self.arm_send_queue(true);
        // An append only adds SWS to this open window. Its first byte
        // also starts user timeout from this write's progress epoch.
        // No armed loss timer is restarted by the append.
        let send = if was_idle {
            // SWS was armed no later than now + SWS_OVERRIDE_US. The
            // user epoch just began, so only a shorter timeout can win.
            let queue = match self.sws_deadline {
                Some(at) if self.user_timeout_us >= SWS_OVERRIDE_US => Some(at),
                sws => first_timer(sws, Some(self.progress_deadline())),
            };
            first_timer(self.loss_timer.map(|(_, at)| at), queue)
        } else if let Some(old) = self.send_deadline {
            first_timer(old, self.sws_deadline)
        } else {
            self.active_send_deadline()
        };
        self.send_deadline = Some(send);
        self.keepalive_deadline = None;
        self.keepalive_pending = false;
        #[cfg(debug_assertions)]
        self.assert_arm_after_write_invariants();
    }

    // Established data is pending and the advertised window is nonzero.
    // Shrink liveness starts only on an unanswered retransmission.
    fn active_send_deadline(&self) -> Option<Instant> {
        let user = if self.flight() <= self.snd_wnd {
            Some(self.progress_deadline())
        } else {
            self.cold.shrink_unanswered_since.map(|epoch| {
                epoch.saturating_add(self.config.timebase.ticks_from_us(self.user_timeout_us))
            })
        };
        first_timer(
            first_timer(self.loss_timer.map(|(_, at)| at), self.sws_deadline),
            user,
        )
    }

    fn progress_deadline(&self) -> Instant {
        self.progress_at
            .saturating_add(self.config.timebase.ticks_from_us(self.user_timeout_us))
    }

    // Pure `&self` verification that `arm_work()` would make no further state
    // change on the `arm_after_write` fast path.
    #[cfg(debug_assertions)]
    fn assert_arm_after_write_invariants(&self) {
        debug_assert!(!self.early_response_eligible() && self.synchronized());
        debug_assert!(
            !(self.tlp_deadline.is_some() || self.tlp_pending)
                || self.tlp_arm_packets::<false>().is_some(),
            "write invalidated active TLP state"
        );
        debug_assert!(
            !self.probe_pending
                && self.persist_interval == 0
                && self.persist_unanswered_since.is_none()
                && self.persist_deadline.is_none(),
            "write left stale persist state"
        );
        debug_assert!(
            self.flight() == 0 || self.rto_deadline.is_some(),
            "write left unarmed RTO for in-flight data"
        );
        debug_assert!(
            !(self.rack.deadline.is_some() && self.tlp_deadline.is_some()),
            "write left both RACK and TLP armed"
        );
        debug_assert_eq!(
            self.loss_timer,
            self.selected_loss_timer(),
            "write changed the active loss timer"
        );
    }

    fn clear_persist(&mut self) {
        self.probe_pending = false;
        self.persist_interval = 0;
        self.persist_unanswered_since = None;
        self.persist_deadline = None;
    }

    fn update_cork_flush(&mut self) {
        if self.cork_flush.is_some_and(|end| !end.after(self.snd_nxt)) {
            self.cork_flush = None;
        }
    }

    fn arm_idle_keepalive(&mut self) {
        if !self.keepalive_active() {
            return;
        }
        if let Some(keepalive) = self.cold.keepalive
            && self.keepalive_deadline.is_none()
            && !self.keepalive_pending
        {
            self.keepalive_deadline = Some(
                self.last_received
                    .saturating_add(self.config.timebase.ticks_from_us(keepalive.idle_us)),
            );
            self.rare_timers.set(true);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
    //# Queue the data for transmission after entering ESTABLISHED state.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
    //# Return "error: connection closing" and do not service request.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
    //= reason=Explicit PUSH is supported by write_with_push; write supplies automatic PUSH, with arm_work deadlines requiring driver servicing.
    //# If
    //# PUSH flags are not implemented, then the sending TCP peer: (1) MUST
    //# NOT buffer data indefinitely (MUST-60), and (2) MUST set the PSH bit
    //# in the last buffered segment (i.e., when there is no more queued data
    //# to be sent) (MUST-61).
    #[cfg(test)]
    pub(crate) fn write(&mut self, data: &[u8]) -> Result<usize, Error> {
        self.write_with_push(data, true)
    }

    #[cfg(test)]
    pub(crate) fn write_with_push(&mut self, data: &[u8], push: bool) -> Result<usize, Error> {
        self.with_local_tx(|c, pool| c.queue_write_in(pool, data, push, false, false, None))
    }

    pub(crate) fn write_with_push_in(
        &mut self,
        pool: &mut TxPool,
        data: &[u8],
        push: bool,
    ) -> Result<usize, Error> {
        self.queue_write_in(pool, data, push, false, false, None)
    }

    #[cfg(test)]
    pub(crate) fn write_with_options(
        &mut self,
        data: &[u8],
        more: bool,
        end_of_record: bool,
    ) -> Result<usize, Error> {
        self.write_with_options_and_notsent_lowat(data, more, end_of_record, None)
    }

    #[cfg(test)]
    pub(crate) fn write_with_options_and_notsent_lowat(
        &mut self,
        data: &[u8],
        more: bool,
        end_of_record: bool,
        lowat: Option<u32>,
    ) -> Result<usize, Error> {
        self.with_local_tx(|c, pool| {
            c.queue_write_in(pool, data, !more && !data.is_empty(), more, end_of_record, lowat)
        })
    }

    #[cfg(test)]
    pub(crate) fn write_with_timestamp(
        &mut self,
        data: &[u8],
        more: bool,
        end_of_record: bool,
        lowat: Option<u32>,
        request: TxTimestampRequest,
    ) -> Result<usize, Error> {
        if !data.is_empty() {
            // No fallible operation follows write acceptance: these slots are
            // already allocated, and this exclusive borrow reserves admission.
            self.cold.tx_timestamps.admit(request)?;
        }
        let count = self.write_with_options_and_notsent_lowat(data, more, end_of_record, lowat)?;
        if count != 0 {
            let target = self.acknowledged + self.send.len() as u64 - 1;
            self.cold.tx_timestamps.insert(request, target);
            self.has_tx_timestamps = true;
        }
        Ok(count)
    }

    pub(crate) fn check_write_admission(
        &self,
        lowat: Option<u32>,
        request: TxTimestampRequest,
    ) -> Result<usize, Error> {
        self.check_admission(lowat, request, self.send_space_remaining())
    }

    fn check_admission(
        &self,
        lowat: Option<u32>,
        request: TxTimestampRequest,
        space: usize,
    ) -> Result<usize, Error> {
        if self.shutdown
            || !matches!(
                self.state,
                State::SynSent | State::SynReceived | State::Established | State::CloseWait
            )
        {
            return Err(Error::InvalidState);
        }
        self.cold.tx_timestamps.admit(request)?;
        let room = self.admission_room(lowat, space);
        if room == 0 {
            Err(Error::WouldBlock)
        } else {
            Ok(room)
        }
    }

    // What a write takes now: the admission room, and while its storage
    // growth stays refused (`send_memory_waiting`) no more than the
    // allocated storage holds, as tcp_sendmsg copies into what
    // sk_wmem_schedule granted and then waits for memory.
    #[cfg(test)]
    pub(crate) fn send_admission_room(&self, lowat: Option<u32>) -> usize {
        self.send_admission_room_in(
            self.local_tx
                .as_ref()
                .expect("standalone Connection method requires local_tx"),
            lowat,
        )
    }

    pub(crate) fn send_admission_room_in(&self, pool: &TxPool, lowat: Option<u32>) -> usize {
        self.send_admission_room_for(pool, lowat, SendWriteKind::Copy)
    }

    fn send_admission_room_for(
        &self,
        pool: &TxPool,
        lowat: Option<u32>,
        kind: SendWriteKind,
    ) -> usize {
        let room = self.admission_room(lowat, self.send_space_remaining());
        if self.send_memory_waiting {
            room.min(self.allocated_send_room_for(pool, kind))
        } else {
            room
        }
    }

    // The admission room with `space` of send space left.
    fn admission_room(&self, lowat: Option<u32>, space: usize) -> usize {
        // Keep the u64 TCP-stream position representable, including output's
        // exclusive end. Never wrap offsets or admit bytes we cannot identify.
        let cursor_room = u64::MAX - self.acknowledged - self.send.len() as u64;
        // Send space includes the queued bytes and their excess ledger
        // charge; it already fits within the logical ring capacity.
        debug_assert!(space <= self.send.remaining());
        let room = space.min(usize::try_from(cursor_room).unwrap_or(usize::MAX));
        if lowat.is_some() {
            room.min(self.send.admission_room(self.notsent_bytes(), lowat))
        } else {
            room
        }
    }

    // Whether the ledgers hold more than LEDGER_RESERVE while nothing is
    // queued or in flight. Linux frees an emptied retransmission queue's
    // skbs at ACK (tcp_clean_rtx_queue, sk_wmem_free_skb) and sk_mem_reclaim
    // returns the memory above less than a page of reserve; the ledgers
    // likewise free what they grew past a page once drained, and a
    // connection whose writes never needed more (a request/response one)
    // reallocates nothing per exchange.
    pub(crate) fn ledgers_reclaimable(&self) -> bool {
        debug_assert_eq!(
            self.large_ledgers,
            self.rack.allocation_bytes() + self.scoreboard.storage_bytes() > LEDGER_RESERVE
        );
        self.large_ledgers && self.send.len() == 0 && self.rack.len() == 0 && self.scoreboard.is_empty()
    }

    // Whether the send ring holds more than SEND_RING_RESERVE with nothing
    // queued, so nothing in flight. Linux frees an emptied write queue's
    // skbs at ACK (tcp_clean_rtx_queue, sk_wmem_free_skb) and sk_mem_reclaim
    // returns the memory above less than a page; the ring likewise frees
    // what it grew past a page once drained. A ring within the page (the
    // first growth step, send_ring_target) stays, so request/response
    // traffic reallocates nothing per exchange.
    pub(crate) fn send_ring_reclaimable(&self) -> bool {
        debug_assert_eq!(
            self.large_send_ring,
            self.send.entries_storage_bytes() > SEND_RING_RESERVE
        );
        self.large_send_ring && self.send.len() == 0
    }

    // Frees the drained send entries (`send_ring_reclaimable`); nothing
    // allocates, the send limit stays, and the next write grows the entries
    // again.
    pub(crate) fn reclaim_send_ring(&mut self) {
        self.send.release();
        self.send_entries_charged = 0;
        self.large_send_ring = false;
    }

    #[cfg(test)]
    pub(crate) fn send_ring_bytes(&self) -> usize {
        self.send.storage_bytes()
    }

    #[cfg(test)]
    pub(crate) fn ledger_bytes(&self) -> usize {
        self.rack.allocation_bytes() + self.scoreboard.storage_bytes()
    }

    // Whether a terminal other than a normal close left the send queue and
    // ledgers to free.
    pub(crate) fn send_purge_pending(&self) -> bool {
        self.send_purge_pending
    }

    // Linux's tcp_write_queue_purge at an abort (tcp_disconnect), a reset
    // (tcp_reset), a timeout (tcp_write_err) or a hard error (tcp_v4_err):
    // the queued and unacknowledged bytes, their send ring and both ledgers
    // go now, not when the slot is reclaimed. A reset `abort` scheduled
    // keeps only its sequence and the tuple. A chunk a device still
    // transmits from stays alive through the device's own reference
    // (`TxChunkVtable`), as at an ACK that frees its entry.
    pub(crate) fn purge_send_queue(&mut self, pool: &mut TxPool) {
        debug_assert!(self.send_purge_pending && self.state == State::Closed);
        self.send_purge_pending = false;
        self.send.clear_chunks(pool);
        self.send.release();
        self.rack.purge();
        self.scoreboard.release();
        self.large_ledgers = false;
    }

    // Frees both ledgers' storage (`ledgers_reclaimable`); nothing
    // allocates, and the next write grows them again.
    pub(crate) fn reclaim_ledgers(&mut self) {
        self.rack.release();
        self.scoreboard.release();
        self.large_ledgers = false;
    }

    // What an ACK's SACK splits are held to: the queued payload and
    // ENTRY_BYTES per RACK entry (Linux's sk_wmem_queued, skb truesize)
    // against the send limit (tcp_fragment).
    fn split_bound(&self) -> SplitBound {
        SplitBound {
            queued: self.send.len(),
            limit: self.send_capacity,
        }
    }

    // SACK splits the ledger refused since the last call
    // (MemoryCounters::ledger_split_refusals).
    // Whether Endpoint::refresh has work to take from this connection:
    // anything `refresh_work_held` reads, or a drained send ring or ledger
    // set above its reserve. Both reclaims need an empty send queue, which
    // a connection with data queued tests in one load. Or a drained
    // receive deque the connection no longer keeps.
    pub(crate) fn refresh_work(&self) -> bool {
        debug_assert!(self.refresh_work || !self.refresh_work_held());
        self.refresh_work
            || self.send.entries_storage_bytes() != self.send_entries_charged
            || (self.large_send_ring | self.large_ledgers)
                && (self.send_ring_reclaimable() || self.ledgers_reclaimable())
            || self.receive_spare_reclaimable()
    }

    // A write accepted bytes, so neither send allocation can be reclaimed.
    pub(crate) fn refresh_after_write(&self) -> bool {
        debug_assert!(self.send.len() != 0);
        let work = self.refresh_work
            || self.send.entries_storage_bytes() != self.send_entries_charged
            || self.receive_spare_reclaimable();
        debug_assert_eq!(work, self.refresh_work());
        work
    }

    // The drained in-order receive deque stays allocated (charged as held)
    // while the connection is active, so that request/response traffic
    // does not free and reallocate it per exchange: while data it sent is
    // unacknowledged, or data it received is not yet acknowledged, either
    // of which a later input or output ends. The refresh that finds
    // neither frees it, so an idle connection holds none.
    pub(crate) fn receive_spare_reclaimable(&self) -> bool {
        self.receive.spare() && self.flight() == 0 && self.last_ack_sent == self.receive.next()
    }

    pub(crate) fn reclaim_receive_spare(&mut self) {
        self.receive.release_spare();
    }

    // After Endpoint::refresh took what it could: work stays pending only
    // while something is left, such as advice a reserved connection keeps
    // for a later refresh, or a setup loss, which every refresh records.
    pub(crate) fn settle_refresh_work(&mut self) {
        self.refresh_work = self.refresh_work_held();
    }

    fn refresh_work_held(&self) -> bool {
        self.send_expand_pending
            || self.cold.loss_events != crate::LossCounters::default()
            || self.rack.split_refusals != 0
            || self.cold.fast_open_learned.is_some()
            || self.cold.fast_open_peer_reset
            || self.cold.iw_setup_loss
            || self.cold.route_advice_pending
    }

    pub(crate) fn take_split_refusals(&mut self) -> u64 {
        core::mem::take(&mut self.rack.split_refusals)
    }

    pub(crate) fn split_refusals(&self) -> u64 {
        self.rack.split_refusals
    }

    // Bytes the pool tail, send entry deque, and both sender ledgers hold
    // allocated beyond those queued without requiring any new allocation.
    pub(crate) fn allocated_send_room_in(&self, pool: &TxPool) -> usize {
        self.allocated_send_room_for(pool, SendWriteKind::Copy)
    }

    fn allocated_send_room_for(&self, pool: &TxPool, kind: SendWriteKind) -> usize {
        match kind {
            SendWriteKind::Copy => {
                let tail = pool.tail_remaining();
                let entry_ok = if tail == 0 {
                    false
                } else if self.send.can_extend_tail(pool) {
                    self.send.has_entry_room(0)
                } else {
                    self.send.has_entry_room(1)
                };
                if entry_ok {
                    tail.min(self.ledger_room())
                } else {
                    0
                }
            }
            SendWriteKind::Shared { new_entries } => {
                if self.send.has_entry_room(new_entries) {
                    self.ledger_room()
                } else {
                    0
                }
            }
        }
    }

    // Entries both ledgers hold allocated: the RACK ledger's, as far as the
    // scoreboard has a range for every two.
    fn ledger_capacity(&self) -> usize {
        self.rack.capacity().min(self.scoreboard.admitted_entries())
    }

    // Entries the RACK ledger holds once `live` queued bytes have all been
    // sent in segments of the current MSS: those it holds now and one per
    // segment of what is not yet sent.
    fn ledger_entries(&self, live: usize) -> usize {
        let sent = self.send.len() - self.notsent_bytes();
        self.rack
            .len()
            .saturating_add(live.saturating_sub(sent).div_ceil(self.mss.max(1)))
    }

    // Bytes beyond those queued that the allocated ledger entries admit:
    // an entry for each segment of the unsent bytes, beside SPARE.
    fn ledger_room(&self) -> usize {
        self.ledger_capacity()
            .saturating_sub(self.rack.len().saturating_add(SPARE))
            .saturating_mul(self.mss.max(1))
            .saturating_sub(self.notsent_bytes())
    }

    // Ledger entries for `live` queued bytes: (wanted, target). A write
    // needs every entry the ledger holds once those bytes are sent, plus
    // SPARE. It grows a ledger holding fewer than wanted, twice as many
    // (room for an ACK, SACK or retransmission split of each, and for
    // segments shorter than the MSS: record ends, window and credit
    // clipping), and no fewer than twice the initial window's ten segments,
    // as Linux's tcp_sndbuf_expand sizes sk_sndbuf for 2 * max(cwnd, 10)
    // skbs. It grows to target, the next power of two, so that a stream of
    // writes reallocates geometrically. Neither passes the entries at which
    // SplitBound starts refusing SACK splits, where peer-forced splits stop:
    // past them fresh output waits for ACKs to free entries
    // (fresh_entry_room), and the bytes queued meanwhile leave coalesced.
    fn ledger_growth(&self, live: usize) -> (usize, usize) {
        let entries = self.ledger_entries(live);
        let needed = entries.saturating_add(SPARE);
        let ceiling = SplitBound::entries(self.send_capacity).saturating_add(SPARE);
        let doubled = entries.max(LEDGER_INITIAL_SEGMENTS).saturating_mul(2).saturating_add(SPARE);
        let wanted = doubled.max(needed).min(ceiling);
        let target = doubled
            .checked_next_power_of_two()
            .unwrap_or(doubled)
            .max(needed)
            .min(ceiling);
        (wanted, target)
    }

    pub(crate) fn send_memory_throttled(&self) -> bool {
        self.send_memory_waiting
    }

    // Memory came back to the buffer budget: the next write may grow the
    // storage again, and the connection is writable if `stream_writable`
    // holds (sk_stream_write_space).
    pub(crate) fn memory_released(&mut self) {
        if core::mem::take(&mut self.send_memory_waiting) && self.stream_writable(None) {
            self.send_backpressured = false;
            self.events.raise_if(
                Signal::Writable,
                !self.shutdown && matches!(self.state, State::Established | State::CloseWait),
            );
        }
    }

    pub(crate) fn send_tuned(&self) -> bool {
        self.send_tuned
    }

    // Queued payload below the send floor: as Linux lets a socket whose
    // sk_wmem_queued is below tcp_wmem[0] allocate under pressure
    // (__sk_mem_raise_allocated), so that RFC 7323 still works.
    pub(crate) fn send_below_min(&self) -> bool {
        self.send.len() < self.cold.send_min
    }

    // A tuned send limit falls to what is queued, but not below its floor:
    // Linux's sk_stream_moderate_sndbuf, applied where an allocation was
    // suppressed. The write being refused still takes what the storage
    // already allocated holds, as Linux then forces the allocation in
    // flight through for a socket at its new sndbuf, so the limit keeps
    // those bytes too. It allocates and frees nothing; the next ACKs that
    // free room let writes in within it.
    pub(crate) fn moderate_send_in(&mut self, pool: &TxPool, approved: usize) {
        if !self.send_tuned {
            return;
        }
        let limit = (self.send.len() + self.allocated_send_room_in(pool).max(approved))
            .max(self.cold.send_min);
        if limit < self.send_capacity {
            self.set_send_limit(limit);
        }
    }

    // Linux's tcp_sndbuf_expand: room for twice the congestion window
    // (Cubic's 1.7 factor, rounded up for an application slow to refill),
    // and for no fewer than the initial window or the reordering degree
    // plus one segments, up to send_capacity_max. Linux counts each
    // segment's skb truesize; this limit counts payload, so a segment is
    // its MSS. Raising the limit allocates nothing: the next write grows
    // the ring, within the budget. It never lowers the limit.
    fn sndbuf_expand(&mut self) {
        let mss = self.mss.max(1);
        let segments = (self.congestion.cwnd() as usize / mss)
            .max(10)
            .max(self.rack.reordering as usize + 1);
        let limit = segments.saturating_mul(2 * mss).min(self.cold.send_max);
        if limit > self.send_capacity {
            self.set_send_limit(limit);
        }
    }

    pub(crate) fn send_expand_pending(&self) -> bool {
        self.send_expand_pending
    }

    // Whether the flight leaves part of the congestion window unused once
    // what is queued has been sent as both windows allow, in segments:
    // Linux's tcp_should_expand_sndbuf asks this after tcp_data_snd_check
    // has pushed the pending frames, and does not expand a buffer whose
    // flight already fills cwnd.
    fn cwnd_unfilled(&self) -> bool {
        let mss = self.mss.max(1) as u64;
        let cwnd = u64::from(self.congestion.cwnd());
        let flight = u64::from(self.flight());
        let room = cwnd.min(u64::from(self.snd_wnd)).saturating_sub(flight);
        let pushed = flight + (self.notsent_bytes() as u64).min(room);
        pushed.div_ceil(mss) < cwnd / mss
    }

    // After an ACK freed send space for a blocked writer
    // (`send_expand_pending`): Linux's tcp_new_space, which expands the
    // send limit unless `allowed` is false (the endpoint is under memory
    // pressure, or charged at least tcp_mem[0]) or the flight fills the
    // congestion window, and lets the writer in if it now has room.
    pub(crate) fn expand_send(&mut self, allowed: bool) {
        self.send_expand_pending = false;
        if !allowed || !self.cwnd_unfilled() {
            return;
        }
        self.sndbuf_expand();
        if self.stream_writable(None) {
            self.send_backpressured = false;
            self.events.raise_if(
                Signal::Writable,
                !self.shutdown && matches!(self.state, State::Established | State::CloseWait),
            );
        }
    }

    // A write found its storage growth refused.
    pub(crate) fn throttle_send(&mut self) {
        self.send_memory_waiting = true;
        self.send_backpressured = true;
    }

    // The ordinary effective data-segment size Q under the current PMTU:
    // `mss` already carries the fixed IP and TCP headers, negotiated
    // timestamps and the user, local and path ceilings. Fast Open installs
    // a cached or default peer MSS before the SYN-ACK updates `mss`.
    fn set_send_limit(&mut self, limit: usize) {
        self.send_capacity = limit;
        self.send.set_limit(limit);
        self.refresh_send_space();
    }

    fn send_quantum(&self) -> usize {
        let base = if self.cold.tuple.local.is_ipv4() { 20 } else { 40 };
        let options = usize::from(self.ip_header_len - base) + if self.timestamps { 12 } else { 0 };
        self.mss
            .min(usize::from(self.cold.peer_mss).saturating_sub(options).max(1))
    }

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
    //= reason=Managed connections bound unacknowledged plus queued payload by a send-space ceiling C: the logical send-buffer capacity B rounded down to the greatest multiple of Q, the segment size in use under the current PMTU. User disposition (decision A, 2026-11-04, recorded): Q, the ordinary effective data payload segments actually carry (the PMTU less the fixed IP and TCP headers and negotiated timestamps, within the peer, user and local send ceilings), is this paragraph's segment size (PMTU - 40), because the literal PMTU - 40 would reintroduce the partial segment the rule avoids; the two agree only for option-free IPv4 without a lower transport ceiling (IPv4 PMTU 1500 with timestamps: Q = 1448 and B = 20000 give C = 18824, the literal formula 18980). User disposition (decision A, 2026-11-04, recorded): for a legal buffer below one segment C = B, because the literal greatest multiple, zero, would deadlock it; the peer and congestion windows still bound what is outstanding, so no credit is invented. C is derived on demand, so every PMTU decrease and increase, MSS negotiation, user-cap, header and buffer change applies before the next admission or output. Write admission and readiness use C, and every fresh-output branch (ordinary, Limited Transmit, PRR, RFC 6675 recovery, TLP, Fast Open and early-response data, reserved, shared and GSO totals, PLPMTUD probes) sends at most C less the unacknowledged payload, repairing instead when none is left; retransmission, exact-range repair, FIN, persist and keepalive take none of it, data admitted above a smaller C drains through ACKs, snd_wnd, max_snd_wnd and cwnd are unchanged and reported capacity stays B. Core tests (connection_send_space_tests.rs) cover B = 1, Q-1, Q, Q+1, 2Q-1 and multiples through receiver completion and the largest legal capacity arithmetically, peer windows 0, 1, Q-1, Q and Q+1, cwnd below and above C, PMTU and buffer changes below the flight, partial ACK, SACK and sequence wrap; native tests re-round SO_SNDBUF on PTB feedback with truthful getsockopt and writable edges, tun_echo admits whole segments across a PMTU change, and the integration/rfc_host mss send-space case captures distinct outstanding bytes reaching exactly C for a non-multiple B below the peer window and cwnd before any ACK advancement, then complete delivery verified by length and hash. Raw Endpoints keep B as their legacy contract.
    //# TCP performance can be reduced if the sender's maximum window size is not an exact
    //# multiple of the segment size in use (this is not the congestion window size, which
    //# is always a multiple of the segment size). In many system (such as those derived
    //# from 4.2BSD), the segment size is often set to 1024 octets, and the maximum window
    //# size (the "send space") is usually a multiple of 1024 octets, so the proper
    //# relationship holds by default. If PMTU Discovery is used, however, the segment size
    //# may not be a submultiple of the send space, and it may change during a connection;
    //# this means that the TCP layer may need to change the transmission window size when
    //# PMTU Discovery changes the PMTU value. The maximum window size should be set to the
    //# greatest multiple of the segment size (PMTU - 40) that is less than or equal to the
    //# sender's buffer space size.
    // The send-space ceiling C bounding unacknowledged plus queued payload.
    // A managed connection rounds its logical capacity B to whole segments;
    // a raw Endpoint keeps B. Derived on demand, so every PMTU, MSS, header
    // and capacity change applies before the next admission.
    pub(crate) fn send_space(&self) -> usize {
        debug_assert_eq!(self.send_space, self.calculate_send_space());
        self.send_space
    }

    // Only a buffer resize, MSS negotiation or a change of IP path can
    // alter the usable space. Reads of it in write admission, poll and
    // output selection all use this same configured limit.
    fn refresh_send_space(&mut self) {
        self.send_space = self.calculate_send_space();
    }

    fn calculate_send_space(&self) -> usize {
        if self.cold.managed_path.is_some() {
            rounded_send_space(self.send_capacity, self.send_quantum())
        } else {
            self.send_capacity
        }
    }

    // Send usage, what writes are admitted against and what
    // TransportInfo::send_used reports: the queued (unacknowledged and
    // unsent) payload plus ENTRY_BYTES for each ledger entry beyond the
    // ceil(queued / MSS) that full-size segments need. The entries counted
    // are those covering queued payload: every RACK entry held now (a sent
    // segment, or a piece an ACK, SACK or retransmission split off) and one
    // per MSS of the unsent bytes, which fresh output will take
    // (ledger_entries). Linux charges each skb's truesize to sk_wmem_queued
    // (tcp_sendmsg, sk_wmem_queued_add) and sk_stream_memory_free stops
    // writes at sk_sndbuf, which tcp_sndbuf_expand inflates to cover the
    // per-skb overhead of full-size segments; this counts only the excess
    // entries short segments and splits take, so that full-size traffic is
    // admitted on payload alone while one-byte segments stop at about
    // limit / (1 + ENTRY_BYTES) entries. An abandoned ledger holds no
    // entries, and entries larger than the MSS (after it fell) charge none.
    fn send_usage(&self) -> usize {
        let queued = self.send.len();
        let entries = self.rack.len();
        // Nothing sent: the unsent bytes need no more entries than full-size
        // segments of everything queued.
        if entries == 0 {
            return queued;
        }
        let unsent = self.notsent_bytes();
        let sent = queued - unsent;
        let mss = self.mss.max(1);
        // No division where there is no excess: the sent entries are all
        // full-size, or everything is sent in no more than ceil(sent / MSS)
        // entries (a request/response connection's short segment).
        if entries.saturating_mul(mss) <= sent
            || unsent == 0 && (entries - 1).saturating_mul(mss) < sent
        {
            return queued;
        }
        let excess = entries
            .saturating_add(unsent.div_ceil(mss))
            .saturating_sub(queued.div_ceil(mss));
        queued.saturating_add(excess.saturating_mul(ENTRY_BYTES))
    }

    // Bytes admitted above a smaller new C stay queued; room reopens only
    // once ordinary ACK progress drains below it. Room is what Linux's
    // sk_stream_memory_free asks for (sk_wmem_queued < sk_sndbuf): it does
    // not ask whether memory to store more is there.
    #[inline]
    fn send_space_remaining(&self) -> usize {
        self.send_space().saturating_sub(self.send_usage())
    }

    // Linux's __sk_stream_is_writeable(sk, 1), which tcp_poll reports as
    // EPOLLOUT and sk_stream_write_space wakes a writer on, with send usage
    // as sk_wmem_queued and the send space C as sk_sndbuf: free space of at
    // least half the usage (sk_stream_wspace >= sk_stream_min_wspace),
    // usage below C, and with a notsent low-water mark `lowat`, fewer than
    // half of it unsent (__sk_stream_memory_free, tcp_stream_memory_free
    // with wake = 1; u32::MAX is none, Linux's default). Memory is not
    // asked: a write whose storage growth is refused finds WouldBlock and
    // waits for memory to come back (`memory_released`).
    #[inline]
    pub(crate) fn stream_writable(&self, lowat: Option<u32>) -> bool {
        self.writable_with(lowat, self.send_usage(), self.send_space())
    }

    // `stream_writable` with send usage `usage` and send space `space`.
    #[inline]
    fn writable_with(&self, lowat: Option<u32>, usage: usize, space: usize) -> bool {
        // Send usage includes every queued byte. An empty queue clears
        // any positive NOTSENT_LOWAT and the stream's space threshold.
        if usage == 0 {
            debug_assert_eq!(self.send.len(), 0);
            return space != 0 && lowat != Some(0);
        }
        usage < space
            && space - usage >= usage / 2
            && lowat
                .filter(|&lowat| lowat != u32::MAX)
                .is_none_or(|lowat| (self.notsent_bytes() as u64) << 1 < u64::from(lowat))
    }

    // Whether a write with `request` is admitted at least one octet
    // (`check_write_admission`) and the connection is writable
    // (`stream_writable`), the send usage and space computed once.
    pub(crate) fn writable(&self, lowat: Option<u32>, request: TxTimestampRequest) -> bool {
        // The poll thresholds imply positive send room and satisfy the
        // write's NOTSENT_LOWAT test. Check the other admission bounds
        // directly, without computing the size of a possible write.
        !self.shutdown
            && matches!(
                self.state,
                State::SynSent | State::SynReceived | State::Established | State::CloseWait
            )
            && self.stream_writable(lowat)
            && self.acknowledged < u64::MAX - self.send.len() as u64
            && self.cold.tx_timestamps.admit(request).is_ok()
    }

    // Fresh payload a managed connection may newly transmit: C less the
    // unacknowledged payload. Retransmissions, SYN/FIN sequence units and
    // persist/keepalive probes take none of it. After C falls below the
    // flight, no new payload leaves until ACK progress reopens it. A raw
    // Endpoint keeps its legacy output, bounded by its windows alone.
    fn fresh_send_allowance(&self) -> usize {
        if self.cold.managed_path.is_none() {
            return usize::MAX;
        }
        self.send_space()
            .saturating_sub(self.data_flight() as usize)
    }

    // Fresh payload the RACK ledger has an entry for: none once fresh
    // output has taken every entry the writes allocated beyond SPARE, as
    // Linux's tcp_write_xmit stops when tso_fragment cannot allocate the skb
    // it splits off. ACKs free entries; the next write allocates more.
    fn fresh_entry_room(&self) -> usize {
        if self.rack.fresh_room() == 0 {
            0
        } else {
            usize::MAX
        }
    }

    // Allocate the send ring and stage both sender ledgers before accepting
    // any bytes, within `max_charge` for the whole connection. Both follow
    // admitted live bytes, with geometric growth (send_ring_target,
    // ledger_growth). Nothing allocates
    // from ACK, output, SACK or timeout processing. A ring that grew before
    // the other failed keeps its storage, which buffer_charge counts.
    //
    // Growth the budget or the allocator refuses fails no write: as Linux's
    // tcp_sendmsg copies what fits and then waits for memory
    // (sk_wmem_schedule, sk_stream_wait_memory), the write takes what the
    // allocated storage holds, as a partial write or WouldBlock, and later
    // writes take no more than that until memory comes back or their own
    // growth succeeds. Writability does not change (`stream_writable`).
    // Returns whether growth was refused.
    #[cfg(test)]
    pub(crate) fn prepare_send_metadata(
        &mut self,
        bytes: usize,
        lowat: Option<u32>,
        max_charge: usize,
        timestamp: Option<TxTimestampRequest>,
    ) -> Result<bool, Error> {
        self.with_local_tx(|c, pool| {
            let max_additional =
                max_charge.saturating_sub(c.buffer_charge().saturating_add(pool.storage_bytes()));
            let (approved, refused) =
                c.prepare_send_storage_in(pool, bytes, lowat, max_additional, timestamp)?;
            if approved > 0 && !pool.ensure_tail_for(approved) {
                c.throttle_send();
                return Ok(true);
            }
            Ok(refused.is_some())
        })
    }

    pub(crate) fn prepare_send_metadata_in(
        &mut self,
        pool: &TxPool,
        bytes: usize,
        lowat: Option<u32>,
        max_additional: usize,
        timestamp: Option<TxTimestampRequest>,
    ) -> Result<bool, Error> {
        self.prepare_send_storage_in(pool, bytes, lowat, max_additional, timestamp)
            .map(|(_, refused)| refused.is_some())
    }

    // As prepare_send_metadata; a refused growth gives the bytes the whole
    // write's growth would have charged, along with the approved prefix length.
    pub(crate) fn prepare_send_storage_in(
        &mut self,
        pool: &TxPool,
        bytes: usize,
        lowat: Option<u32>,
        max_additional: usize,
        timestamp: Option<TxTimestampRequest>,
    ) -> Result<(usize, Option<usize>), Error> {
        let accepted = self.write_prefix(bytes, lowat, timestamp)?;
        Ok(self.grow_send_prefix_in(pool, accepted, SendWriteKind::Copy, max_additional))
    }

    pub(crate) fn write_prefix(
        &self,
        bytes: usize,
        lowat: Option<u32>,
        timestamp: Option<TxTimestampRequest>,
    ) -> Result<usize, Error> {
        if self.shutdown
            || !matches!(
                self.state,
                State::SynSent | State::SynReceived | State::Established | State::CloseWait
            )
        {
            return Err(Error::InvalidState);
        }
        if bytes == 0 {
            return Ok(0);
        }
        if let Some(request) = timestamp {
            self.cold.tx_timestamps.admit(request)?;
        }
        // What the write would take with memory to grow: a refused write
        // tries again.
        Ok(bytes.min(self.admission_room(lowat, self.send_space_remaining())))
    }

    #[cfg(test)]
    pub(crate) fn send_storage_fits(&self, accepted: usize) -> bool {
        self.send_storage_fits_in(
            self.local_tx
                .as_ref()
                .expect("standalone Connection method requires local_tx"),
            accepted,
            SendWriteKind::Copy,
        )
    }

    pub(crate) fn send_storage_fits_in(
        &self,
        pool: &TxPool,
        accepted: usize,
        kind: SendWriteKind,
    ) -> bool {
        match kind {
            SendWriteKind::Copy => {
                if accepted > pool.tail_remaining() {
                    return false;
                }
                if accepted > 0
                    && !self.send.has_entry_room(1)
                    && (!self.send.can_extend_tail(pool) || !self.send.has_entry_room(0))
                {
                    return false;
                }
            }
            SendWriteKind::Shared { new_entries } => {
                if !self.send.has_entry_room(new_entries) {
                    return false;
                }
            }
        }
        let live = self.send.len() + accepted;
        let held = self.rack.len();
        const INITIAL_WANTED: usize = 2 * LEDGER_INITIAL_SEGMENTS + SPARE;
        // At most one new segment beside the held entries still fits in the
        // initial window. Test each ledger against its fixed reserve directly.
        let fits = if live <= self.mss
            && held < LEDGER_INITIAL_SEGMENTS
            && self.rack.capacity() >= INITIAL_WANTED
            && self.scoreboard.admits_entries(INITIAL_WANTED)
        {
            true
        } else {
            // Growth asks for twice the needed entries plus the split reserve,
            // bounded by the configured ceiling. Work backwards from the held
            // entries. If even all live bytes fit, no send cursor is needed.
            let capacity = self.ledger_capacity();
            let entries = capacity.saturating_sub(SPARE) / 2;
            entries >= LEDGER_INITIAL_SEGMENTS && entries >= held && {
                let free = entries - held;
                // One free entry takes a full MSS without counting a send cursor
                // or converting the whole ledger's capacity to bytes.
                free != 0 && live <= self.mss || {
                    let bytes = free.saturating_mul(self.mss.max(1));
                    live <= bytes || self.notsent_bytes().saturating_add(accepted) <= bytes
                }
            } || capacity >= SplitBound::entries(self.send_capacity).saturating_add(SPARE)
        };
        debug_assert_eq!(fits, self.ledger_growth(live).0 <= self.ledger_capacity());
        fits
    }

    pub(crate) fn grow_send_prefix_in(
        &mut self,
        pool: &TxPool,
        accepted: usize,
        kind: SendWriteKind,
        max_additional: usize,
    ) -> (usize, Option<usize>) {
        if accepted == 0 {
            return (0, None);
        }
        let Err(wanted) = self.grow_send_storage_in(pool, accepted, kind, max_additional) else {
            // A writer waiting for memory found it before any wake: its
            // wait ends as with one, and the room beyond the allocated
            // storage it was held to is writable.
            self.memory_released();
            return (accepted, None);
        };
        // As tcp_sendmsg copies skb by skb until sk_wmem_schedule refuses,
        // grow for the longest prefix the budget takes (binary-searching costs
        // only, then allocating once); the write takes that. With no byte
        // spare in the storage the smallest prefix checked is 1 byte, matching
        // the growth a wake asks to fit (`send_next_growth_in`).
        let held = self.allocated_send_room_for(pool, kind);
        let mut lo = held.min(accepted);
        let mut hi = accepted;
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            if self
                .send_growth_cost_in(pool, mid, kind)
                .is_some_and(|cost| cost <= max_additional)
            {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let mut approved = held.min(accepted);
        let mut candidate = lo;
        while candidate > held {
            if self
                .grow_send_storage_in(pool, candidate, kind, max_additional)
                .is_ok()
            {
                approved = candidate;
                break;
            }
            candidate = held + (candidate - held) / 2;
        }
        self.throttle_send();
        (approved, Some(wanted))
    }

    // What the next write needs added to the charge to take any byte: none
    // while the allocated storage holds one beyond those queued, and
    // otherwise the growth to hold one byte more, the last a refused write
    // tries (`prepare_send_storage`); None if it overflows. Derived from
    // the storage as it is now, so chunks, entries, or ledgers freed since
    // the refusal change it at once.
    pub(crate) fn send_next_growth_in(&self, pool: &TxPool) -> Option<usize> {
        if self.allocated_send_room_in(pool) != 0 {
            return Some(0);
        }
        self.send_growth_cost_in(pool, 1, SendWriteKind::Copy)
    }

    // The peak bytes growing the pool chunks, send entries, and both ledgers
    // to hold `bytes` additional queued bytes adds to the charge, or None if
    // it overflows.
    fn send_growth_cost_in(
        &self,
        pool: &TxPool,
        bytes: usize,
        kind: SendWriteKind,
    ) -> Option<usize> {
        let live = self.send.len().checked_add(bytes)?;
        let (chunk_cost, needed_entries) = match kind {
            SendWriteKind::Copy => (
                pool.growth_bytes(bytes),
                self.send.needed_entries_for_copy(pool, bytes),
            ),
            SendWriteKind::Shared { new_entries } => (0, new_entries),
        };
        let entries = self.send.entry_growth_bytes(needed_entries)?;
        let (wanted, target) = self.ledger_growth(live);
        let rack = if self.rack.capacity() >= wanted {
            0
        } else {
            self.rack.growth_bytes(target)?
        };
        let scoreboard = if self.scoreboard.admits_entries(wanted) {
            0
        } else {
            Scoreboard::allocation_bytes(target)?
        };
        chunk_cost
            .checked_add(entries)?
            .checked_add(rack)?
            .checked_add(scoreboard)
    }

    // Grow the send entries and the ledgers to hold `bytes` additional queued
    // bytes (and verify `pool.growth_bytes(bytes)` fits in `max_additional`),
    // or leave them as they were and give the bytes the growth needed. The
    // ledgers' headroom beyond the entries those bytes need is taken only
    // if the budget and the allocator grant it.
    fn grow_send_storage_in(
        &mut self,
        pool: &TxPool,
        bytes: usize,
        kind: SendWriteKind,
        max_additional: usize,
    ) -> Result<(), usize> {
        match self.grow_send_storage_to(pool, bytes, kind, max_additional) {
            Err(_) if bytes <= self.allocated_send_room_for(pool, kind) => Ok(()),
            result => result,
        }
    }

    fn grow_send_storage_to(
        &mut self,
        pool: &TxPool,
        bytes: usize,
        kind: SendWriteKind,
        max_additional: usize,
    ) -> Result<(), usize> {
        let live = self.send.len().saturating_add(bytes);
        let (wanted, target) = self.ledger_growth(live);
        let (chunk_cost, needed_entries) = match kind {
            SendWriteKind::Copy => (
                pool.growth_bytes(bytes),
                self.send.needed_entries_for_copy(pool, bytes),
            ),
            SendWriteKind::Shared { new_entries } => (0, new_entries),
        };
        let grow_entries = !self.send.has_entry_room(needed_entries);
        let grow_rack = self.rack.capacity() < wanted;
        let grow_scoreboard = !self.scoreboard.admits_entries(wanted);
        if chunk_cost == 0 && !grow_entries && !grow_rack && !grow_scoreboard {
            return Ok(());
        }
        let staged = self
            .send_growth_cost_in(pool, bytes, kind)
            .ok_or(usize::MAX)?;
        if staged > max_additional {
            return Err(staged);
        }
        let rack = if grow_rack {
            Some(self.rack.prepare_growth(target).map_err(|_| staged)?)
        } else {
            None
        };
        let scoreboard = if grow_scoreboard {
            Some(self.scoreboard.grown(target).map_err(|_| staged)?)
        } else {
            None
        };
        let entries_cost = if grow_entries {
            self.send
                .entry_growth_bytes(needed_entries)
                .ok_or(usize::MAX)?
        } else {
            0
        };
        let actual = rack
            .as_ref()
            .map_or(0, |growth| growth.allocation_bytes())
            .saturating_add(scoreboard.as_ref().map_or(0, Scoreboard::storage_bytes))
            .saturating_add(entries_cost)
            .saturating_add(chunk_cost);
        if actual > max_additional {
            return Err(actual);
        }
        if grow_entries {
            let result = self.send.reserve_entries(needed_entries);
            self.send_entries_charged = self.send.entries_storage_bytes();
            self.large_send_ring = self.send_entries_charged > SEND_RING_RESERVE;
            result.map_err(|_| staged)?;
        }
        if let Some(rack) = rack {
            self.rack.commit_growth(rack, target);
        }
        if let Some(scoreboard) = scoreboard {
            self.scoreboard = scoreboard;
        }
        self.large_ledgers =
            self.rack.allocation_bytes() + self.scoreboard.storage_bytes() > LEDGER_RESERVE;
        Ok(())
    }

    pub(crate) fn admits_shared(&self, payload: &crate::Payload, max_spans: usize) -> bool {
        self.send.shared_room(payload, max_spans)
    }

    pub(crate) fn needed_entries_for_shared(&self, payload: &crate::Payload) -> usize {
        self.send.needed_entries_for_shared(payload)
    }

    #[cfg(test)]
    pub(crate) fn prepare_shared_storage(
        &mut self,
        payload: &crate::Payload,
        max_spans: usize,
        peak_room: usize,
    ) -> Result<(), Error> {
        if !self.send.shared_room(payload, max_spans) {
            return Err(Error::InvalidArgument);
        }
        self.send
            .prepare_shared(payload, peak_room)
            .map_err(|_| Error::NoMemory)?;
        self.send_entries_charged = self.send.entries_storage_bytes();
        self.large_send_ring = self.send_entries_charged > SEND_RING_RESERVE;
        Ok(())
    }

    pub(crate) fn write_shared_prepared(
        &mut self,
        payload: crate::Payload,
        more: bool,
        end_of_record: bool,
        room: usize,
    ) -> Result<usize, Error> {
        if payload.is_empty() {
            self.send_issued = true;
            if !more {
                self.send.mark_push();
            }
            return Ok(0);
        }
        let input_len = payload.len();
        let count = input_len.min(room);
        self.send_backpressured |= count < input_len;
        if count == 0 {
            return Err(Error::WouldBlock);
        }
        let application_idle = !self.application_timer_needed();
        debug_assert_ne!(self.state, State::FinWait2);
        debug_assert_eq!(application_idle, !self.user_timer_needed());
        let accepted = self.send.write_shared(payload.slice(0..count).unwrap());
        debug_assert_eq!(count, accepted);
        self.send_issued = true;
        self.more = more;
        self.send.finish_append(!more, end_of_record);
        if application_idle {
            self.progress_at = self.now;
            self.application_progress_at = self.now;
        }
        self.arm_after_write(application_idle);
        Ok(accepted)
    }

    #[cfg(test)]
    pub(crate) fn write_shared(
        &mut self,
        payload: crate::Payload,
        more: bool,
        end_of_record: bool,
        lowat: Option<u32>,
    ) -> Result<usize, Error> {
        self.with_local_tx(|c, pool| {
            c.queue_write_input_in(pool, &[], Some(payload), !more, more, end_of_record, lowat)
        })
    }

    fn queue_write_in(
        &mut self,
        pool: &mut TxPool,
        data: &[u8],
        push: bool,
        more: bool,
        end_of_record: bool,
        lowat: Option<u32>,
    ) -> Result<usize, Error> {
        self.queue_write_input_in(pool, data, None, push, more, end_of_record, lowat)
    }

    fn queue_write_input_in(
        &mut self,
        pool: &mut TxPool,
        data: &[u8],
        shared: Option<crate::Payload>,
        push: bool,
        more: bool,
        end_of_record: bool,
        lowat: Option<u32>,
    ) -> Result<usize, Error> {
        let input_len = shared.as_ref().map_or(data.len(), crate::Payload::len);
        if self.shutdown
            || !matches!(
                self.state,
                State::SynSent | State::SynReceived | State::Established | State::CloseWait
            )
        {
            return Err(Error::InvalidState);
        }
        if input_len == 0 {
            self.send_issued = true;
            if push {
                self.send.mark_push();
            }
            return Ok(0);
        }
        let kind = match shared.as_ref() {
            Some(payload) => SendWriteKind::Shared {
                new_entries: self.send.needed_entries_for_shared(payload),
            },
            None => SendWriteKind::Copy,
        };
        // A write the endpoint found short of memory takes what the storage
        // holds; it grows nothing here.
        let room = if !self.send_memory_waiting {
            let accepted = self.write_prefix(input_len, lowat, None)?;
            let (approved, _) = self.grow_send_prefix_in(pool, accepted, kind, usize::MAX);
            approved
        } else {
            self.send_admission_room_for(pool, lowat, kind)
        };
        self.enqueue_prepared_in(pool, data, shared, push, more, end_of_record, room)
    }

    // The endpoint has already checked the connection state, timestamp
    // capacity and storage growth against its memory budget.
    pub(crate) fn write_prepared_in(
        &mut self,
        pool: &mut TxPool,
        data: &[u8],
        push: bool,
        more: bool,
        end_of_record: bool,
        room: usize,
        request: Option<TxTimestampRequest>,
    ) -> Result<usize, Error> {
        if data.is_empty() {
            self.send_issued = true;
            if push {
                self.send.mark_push();
            }
            return Ok(0);
        }
        let count = self.enqueue_prepared_in(pool, data, None, push, more, end_of_record, room)?;
        if let Some(request) = request {
            let target = self.acknowledged + self.send.len() as u64 - 1;
            self.cold.tx_timestamps.insert(request, target);
            self.has_tx_timestamps = true;
        }
        Ok(count)
    }

    fn enqueue_prepared_in(
        &mut self,
        pool: &mut TxPool,
        data: &[u8],
        shared: Option<crate::Payload>,
        push: bool,
        more: bool,
        end_of_record: bool,
        room: usize,
    ) -> Result<usize, Error> {
        let input_len = shared.as_ref().map_or(data.len(), crate::Payload::len);
        let count = input_len.min(room);
        self.send_backpressured |= count < input_len;
        if count == 0 {
            return Err(Error::WouldBlock);
        }
        let application_idle = !self.application_timer_needed();
        // The user timer additionally covers FIN-WAIT-2, which cannot
        // accept a stream write.
        debug_assert_ne!(self.state, State::FinWait2);
        debug_assert_eq!(application_idle, !self.user_timer_needed());
        let accepted = if let Some(payload) = shared {
            let accepted = self.send.write_shared(payload.slice(0..count).unwrap());
            debug_assert_eq!(count, accepted);
            accepted
        } else {
            let accepted = self.send.append(pool, &data[..count]);
            if accepted < count {
                self.throttle_send();
                if accepted == 0 {
                    return Err(Error::WouldBlock);
                }
            }
            accepted
        };
        self.send_issued = true;
        self.more = more;
        self.send.finish_append(push, end_of_record);
        if application_idle {
            self.progress_at = self.now;
            self.application_progress_at = self.now;
        }
        self.arm_after_write(application_idle);
        Ok(accepted)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
    //# However, TCP implementations MUST still include support for the urgent mechanism
    //# (MUST-30).
    #[cfg(test)]
    pub(crate) fn write_urgent(&mut self, data: &[u8]) -> Result<usize, Error> {
        self.with_local_tx(|c, pool| c.write_urgent_in(pool, data))
    }

    pub(crate) fn write_urgent_prepared_in(
        &mut self,
        pool: &mut TxPool,
        data: &[u8],
        room: usize,
    ) -> Result<usize, Error> {
        let count = self.write_prepared_in(pool, data, true, false, false, room, None)?;
        if count != 0 {
            self.snd_up = Some(self.send_base.wrapping_add(self.send.len() as u32));
        }
        Ok(count)
    }

    #[cfg(test)]
    pub(crate) fn write_urgent_in(
        &mut self,
        pool: &mut TxPool,
        data: &[u8],
    ) -> Result<usize, Error> {
        let count = self.write_with_push_in(pool, data, true)?;
        if count != 0 {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
            //# The urgent pointer MUST point to the sequence number of the octet
            //# following the urgent data (MUST-62).
            self.snd_up = Some(self.send_base.wrapping_add(self.send.len() as u32));
        }
        Ok(count)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.7
    //# The FLUSH call MAY be implemented (MAY-14).
    #[cfg(test)]
    pub(crate) fn flush(&mut self) -> Result<usize, Error> {
        self.with_local_tx(|c, pool| c.flush_in(pool))
    }

    pub(crate) fn flush_in(&mut self, pool: &mut TxPool) -> Result<usize, Error> {
        // FIN and SYN occupy sequence space, not buffer slots.
        if self.shutdown
            || !matches!(
                self.state,
                State::SynSent | State::SynReceived | State::Established | State::CloseWait
            )
        {
            return Err(Error::InvalidState);
        }
        let sent = if !self.snd_nxt.at_or_after(self.send_base) {
            0
        } else {
            (self.snd_nxt.distance_from(self.send_base) as usize).min(self.send.len())
        };
        // An on-wire urgent endpoint cannot be retracted: retain even unsent
        // bytes covered by it beyond the offered window.
        let advertised = self
            .advertised_snd_up
            .map_or(0, |end| end.distance_from(self.send_base) as usize);
        // FLUSH discards only to the right of the offered send window, not
        // all unsent data (which may merely be waiting for congestion control).
        let edge = self.snd_una.wrapping_add(self.snd_wnd);
        let window_prefix = if edge.after(self.send_base) {
            (edge.distance_from(self.send_base) as usize).min(self.send.len())
        } else {
            0
        };
        let retained = sent.max(advertised).max(window_prefix).min(self.send.len());
        let discarded = self.send.len() - retained;
        if self.cold.deferred_tfo_push {
            let end = self.cold.iss.wrapping_add(1 + self.cold.fast_open_initial as u32);
            let remaining = end.distance_from(self.send_base) as usize;
            // Discarding the original mark must not let replacement bytes at
            // the same sequence numbers inherit the deferred PUSH.
            if end.after(self.send_base) && remaining > retained && remaining <= self.send.len() {
                self.cold.deferred_tfo_push = false;
            }
        }
        self.cold.tx_timestamps
            .cancel_from(self.acknowledged + retained as u64);
        self.send.truncate(pool, retained);
        let end = self.send_base.wrapping_add(retained as u32);
        if self.cork_flush.is_some_and(|flush| flush.after(end)) {
            self.cork_flush = Some(end);
        }
        if self.snd_up.is_some_and(|up| up.after(end)) {
            self.snd_up = (retained != 0).then_some(end);
        }
        if discarded != 0 && self.stream_writable(None) {
            self.send_backpressured = false;
            self.events.raise(Signal::Writable);
        }
        self.arm_work();
        Ok(discarded)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
    //# A host MAY implement a "half-duplex" TCP close sequence, so that an
    //# application that has called CLOSE cannot continue to read data from
    //# the connection (MAY-1).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
    //# If such a host issues a CLOSE call while received data is still pending in
    //# the TCP connection, or if new data is received after CLOSE is called, its
    //# TCP implementation SHOULD send a RST to show that data was lost (SHLD-3).
    pub(crate) fn close(&mut self) -> Result<(), Error> {
        if self.read_closed {
            return if self.state == State::Closed && self.reason != Some(CloseReason::Normal) {
                Err(Error::InvalidState)
            } else {
                Ok(())
            };
        }
        if !(matches!(
            self.state,
            State::SynSent | State::SynReceived | State::Established | State::CloseWait
        ) || self.shutdown
            && matches!(
                self.state,
                State::FinWait1 | State::FinWait2 | State::Closing | State::LastAck
            ))
        {
            return Err(Error::InvalidState);
        }
        // Closing the reader after write shutdown must not send a second FIN;
        // unread accepted bytes still take the existing data-loss abort path.
        self.read_closed = true;
        self.events.set(Signal::Readable, false);
        self.events.set(Signal::Pushed, false);
        self.events.urgent(None);
        self.events.set(Signal::Writable, false);
        if self.receive.has_data() {
            self.abort();
            Ok(())
        } else {
            self.shutdown()
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
    //= reason=CLOSE-WAIT drains accepted bytes then returns EOF (0), the nonblocking API equivalent of closing notification.
    //# Since the remote side has already sent FIN, RECEIVEs must be satisfied by data already
    //# on hand, but not yet delivered to the user. If no text is awaiting delivery, the RECEIVE
    //# will get an "error: connection closing" response. Otherwise, any remaining data can be
    //# used to satisfy the RECEIVE.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5
    //= reason=SYN data is buffered internally, not readable nor notified to application before handshake completes.
    //# so long as the receiving TCP endpoint doesn't deliver the data to the user until it is
    //# clear the data is valid (e.g., the data is buffered at the receiver until the connection
    //# reaches the ESTABLISHED state, given that the three-way handshake reduces the
    //# possibility of false connections).
    pub(crate) fn peek(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.read_closed
            || self.state == State::Closed
                && (self.reason != Some(CloseReason::Normal) || !self.receive.eof())
        {
            return Err(Error::InvalidState);
        }
        if out.is_empty() {
            return Err(Error::InvalidArgument);
        }
        if self.handshake_pending() && !self.cold.fast_open_early {
            return Err(Error::WouldBlock);
        }
        let count = self.receive.peek(out);
        if count == 0 && !self.receive.eof() {
            return Err(Error::WouldBlock);
        }
        Ok(count)
    }

    #[cfg(test)]
    pub(crate) fn read(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        self.read_stream(out).map(|(count, _, _)| count)
    }

    pub(crate) fn at_time(&self, now: Instant) -> bool {
        self.now == now
    }

    // Advancing to `now` changes only the chronographs and the clock: no
    // timestamp review runs, and no deadline is relative to the clock.
    pub(crate) fn quiet_advance(&self, now: Instant) -> bool {
        now < self.sample_review && !self.deadline_uses_clock()
    }

    pub(crate) fn would_wait_after_read(&self, available: usize, capacity: usize) -> bool {
        available <= capacity
            && self.state == State::Established
            && !self.read_closed
            && !self.receive.eof()
    }

    // The second result records a new immediate window update. Draining
    // receive data at the current clock otherwise leaves the timers alone.
    // The third result is the storage to settle with the endpoint.
    #[inline(always)]
    pub(crate) fn read_stream(&mut self, out: &mut [u8]) -> Result<(usize, bool, usize), Error> {
        if self.read_closed {
            return Err(Error::InvalidState);
        }
        if out.is_empty() {
            return Err(Error::InvalidArgument);
        }
        if self.state == State::Closed
            && (self.reason != Some(CloseReason::Normal) || !self.receive.eof())
        {
            return Err(Error::InvalidState);
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
        //# If there are other controls or text in the segment, queue them for
        //# processing after the ESTABLISHED state has been reached, return.
        if self.handshake_pending() && !self.cold.fast_open_early {
            return Err(Error::WouldBlock);
        }
        if self.receive.readable() == 0 && !self.receive.eof() {
            return Err(Error::WouldBlock);
        }
        Ok(self.consume_stream(out))
    }

    // An open connection with a positive min(open_readable_bytes, out.len())
    // has already passed the stream checks above.
    #[inline(always)]
    pub(crate) fn consume_stream(&mut self, out: &mut [u8]) -> (usize, bool, usize) {
        let (count, storage) = self.receive.read_with_storage(out);
        self.receive_used -= count;
        self.received_read = self.received_read.saturating_add(count as u64);
        if self.has_rx_timestamps {
            self.cold.rx_timestamps.consumed(self.received_read);
        }
        let update = count != 0 && self.read_window_update();
        (count, update, storage)
    }

    pub(crate) fn peek_frames_bytes(&self, max_frames: usize) -> usize {
        self.receive.peek_frames_bytes(max_frames)
    }

    #[inline(always)]
    pub(crate) fn read_frames_stream(
        &mut self,
        out: &mut [Option<crate::RxFrame>],
    ) -> Result<(usize, usize, bool, usize), Error> {
        if self.read_closed {
            return Err(Error::InvalidState);
        }
        if out.is_empty() {
            return Err(Error::InvalidArgument);
        }
        if self.state == State::Closed
            && (self.reason != Some(CloseReason::Normal) || !self.receive.eof())
        {
            return Err(Error::InvalidState);
        }
        if self.handshake_pending() && !self.cold.fast_open_early {
            return Err(Error::WouldBlock);
        }
        if self.receive.readable() == 0 && !self.receive.eof() {
            return Err(Error::WouldBlock);
        }
        Ok(self.consume_frames_stream(out))
    }

    #[inline(always)]
    pub(crate) fn consume_frames_stream(
        &mut self,
        out: &mut [Option<crate::RxFrame>],
    ) -> (usize, usize, bool, usize) {
        let (frames, count, storage) = self.receive.read_frames_with_storage(out);
        self.receive_used -= count;
        self.received_read = self.received_read.saturating_add(count as u64);
        if self.has_rx_timestamps {
            self.cold.rx_timestamps.consumed(self.received_read);
        }
        let update = count != 0 && self.read_window_update();
        (frames, count, update, storage)
    }

    // A read made room: ACK now if the window it opens is worth an update.
    fn read_window_update(&mut self) -> bool {
        if self.receive.eof() || self.ack_pending && self.ack_deadline.is_none() {
            return false;
        }
        // Only credit that an ordinary ACK can actually offer is useful: the
        // free space may exceed the wire cap, or be below a scale unit.
        let old = self.receive_window();
        if old > self.read_window_cutoff {
            return false;
        }
        let threshold = self.read_window_threshold(old);
        // Even a fully drained queue cannot open more than the clamp and
        // receive slow-start threshold allow. Most reads replace only a
        // small part of the last advertised window.
        if self.read_window_ceiling().saturating_sub(old) < threshold {
            return false;
        }
        let shift = if self.scaling { self.local_scale } else { 0 };
        let field = self.select_receive_window(old, shift);
        let credit = (u32::from(field) << shift).saturating_sub(old);
        if credit >= threshold {
            self.immediate_ack();
            return true;
        }
        false
    }

    #[cfg(test)]
    pub(crate) fn receive_rtt_us(&self) -> u32 {
        self.rcv_rtt_us8 >> 3
    }

    #[cfg(test)]
    pub(crate) fn receive_space(&self) -> usize {
        self.cold.rcvq_space
    }

    // Linux's tcp_rcv_rtt_update: a sample of `sample` microseconds. A
    // smaller one replaces the estimate. A larger one is ignored when it
    // timed a whole window (`whole_window`), which an application stalled
    // by other work inflates, or while unread data waits; otherwise it is
    // smoothed in by 1/8.
    fn rcv_rtt_update(&mut self, sample: u32, whole_window: bool) {
        let old = self.rcv_rtt_us8;
        let scaled = sample.saturating_mul(8);
        self.rcv_rtt_us8 = if old == 0 || scaled < old {
            scaled
        } else if whole_window || self.receive.readable() != 0 {
            return;
        } else {
            (old - (old >> 3)).saturating_add(sample)
        };
    }

    // Linux's tcp_rcv_rtt_measure, for in-sequence data: the time it took
    // the peer to send the window advertised when the last timing began, a
    // receiver's RTT without timestamps (DRS).
    #[inline]
    fn rcv_rtt_measure(&mut self) {
        let next = self.receive.next();
        if self.rcv_rtt_time.is_none() || !self.rcv_rtt_seq.after(next) {
            self.start_rcv_rtt_measure(next);
        }
    }

    #[inline(never)]
    fn start_rcv_rtt_measure(&mut self, next: Seq) {
        if let Some(time) = self.rcv_rtt_time {
            let delta = self.config.timebase.us_from_ticks(self.now - time);
            self.rcv_rtt_update(delta.clamp(1, u64::from(u32::MAX)) as u32, true);
        }
        self.rcv_rtt_seq = next.wrapping_add(self.receive_window());
        self.rcv_rtt_time = Some(self.now);
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
    //= reason=The receiver also times its RTT from the TSecr of each new echo carried by a segment of at least the estimated peer MSS (Linux's tcp_rcv_rtt_measure_ts); the estimate sizes the receive buffer only (DRS), never the RTO.
    //# These TSval values are echoed in TSecr values in the reverse
    //# direction.  The difference between a received TSecr value and the
    //# current timestamp clock value provides an RTT measurement.
    #[inline(never)]
    fn rcv_rtt_measure_ts(&mut self, echo: u32, payload: usize) {
        self.rcv_rtt_last_tsecr = echo;
        if payload < usize::from(self.received_mss.value(self.receive_mss())) {
            return;
        }
        let delta = self.timestamp_value(self.now).wrapping_sub(echo);
        // tcp_rtt_tsopt_us: a zero delta in milliseconds is no sample.
        let us = match self.config.timestamp_granularity {
            TimestampGranularity::Milliseconds if delta < i32::MAX as u32 / 1000 => delta * 1000,
            TimestampGranularity::Microseconds if delta <= i32::MAX as u32 => delta,
            _ => 0,
        };
        if us != 0 {
            self.rcv_rtt_update(us, false);
        }
    }

    #[inline(always)]
    pub(crate) fn adjust_receive_space_if_due(&mut self) {
        if self.receive_space_adjust_due() {
            self.receive_space_adjust();
        }
    }

    #[inline(always)]
    fn receive_space_adjust_due(&self) -> bool {
        if !self.receive_tuned || self.rcv_rtt_us8 == 0 {
            return false;
        }
        // Connections validate the clock unit at open. Even the largest
        // whole-microsecond RTT (u32::MAX >> 3) fits in u64 nanoseconds.
        let rtt_us = u64::from(self.rcv_rtt_us8 >> 3);
        let rtt_ticks = if self.config.timebase.units_per_second == 1_000_000_000 {
            rtt_us * 1_000
        } else {
            rtt_us
        };
        self.now.saturating_sub(self.rcvq_time) >= rtt_ticks
    }

    // Linux's tcp_rcv_space_adjust, after a read: once a receiver RTT has
    // passed since the measure began, the bytes read in it, less those
    // still unread, and if they exceed the most read in one RTT so far the
    // window_clamp DRS asks for (`rcvbuf_grow`), when larger than the
    // current one. Reads the connection's clock as of its last event, as
    // Linux reads the cached tcp_mstamp.
    #[inline(never)]
    fn receive_space_adjust(&mut self) {
        let copied = (self.received_read - self.cold.rcvq_seq) as i64 - self.receive.readable() as i64;
        let target = if copied > self.cold.rcvq_space as i64 {
            self.rcvbuf_grow(copied as usize)
        } else {
            None
        };
        self.cold.rcvq_seq = self.received_read;
        self.rcvq_time = self.now;
        if let Some(target) = target {
            self.raise_receive_clamp(target);
        }
    }

    // Linux's tcp_rcvbuf_grow for `copied` bytes read in one RTT: a window
    // of twice them (DRS lags an RTT), plus room for the sender to double
    // its rate as in slow start, in proportion to the growth since the last
    // measure; below 1 ms (tcp_rcvbuf_low_rtt) only rtt/1 ms of the window
    // more, so short paths do not inflate the buffer; plus the span of the
    // data held beyond a gap. At most receive_capacity_max. It is the
    // window_clamp, a limit in window bytes, where Linux's rcvbuf counts
    // skb truesize (tcp_space_from_win).
    fn rcvbuf_grow(&mut self, copied: usize) -> Option<usize> {
        let old = self.cold.rcvq_space.max(1) as u64;
        self.cold.rcvq_space = copied;
        let copied = copied as u64;
        let mut window = 2 * copied;
        let rtt = u64::from(self.rcv_rtt_us8 >> 3);
        window += if rtt < 1000 {
            window * rtt / 1000
        } else {
            2 * window * copied.saturating_sub(old) / old
        };
        if let Some(end) = self.receive.out_of_order_end() {
            window += u64::from(end.distance_from(self.receive.next()));
        }
        let target = window.min(self.cold.receive_max as u64) as usize;
        (target > self.receive_capacity).then_some(target)
    }

    // Raises window_clamp to the `target` DRS asked for, as Linux's
    // tcp_rcvbuf_grow raises sk_rcvbuf and window_clamp: a limit, which
    // allocates nothing. The window offered stays within rcv_ssthresh,
    // which only the data received raises (`grow_window`).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
    //= reason=Autotuning only raises window_clamp (receive_capacity) and rcv_ssthresh; it never lowers either, so no right edge already offered moves left.
    //# A TCP receiver SHOULD NOT shrink the window, i.e., move the right window
    //# edge to the left (SHLD-14).
    fn raise_receive_clamp(&mut self, target: usize) {
        self.receive_capacity = target;
        self.refresh_read_window_cutoff();
    }

    // Linux's tcp_win_from_space: the window `space` bytes of receive
    // memory back at the scaling ratio (floor). Exact: a stream of uniform
    // segments is offered window_clamp less exactly its unread bytes.
    fn win_from_space(&self, space: usize) -> usize {
        let (len, truesize) = self.rcv_scaling;
        if len == truesize || space == 0 {
            space
        } else {
            (space as u64 * u64::from(len) / u64::from(truesize)) as usize
        }
    }

    // Linux's tcp_space: the window the receive memory not yet used backs,
    // window_clamp less what the held frames (in order or beyond a gap,
    // each with its RX_ENTRY_TRUESIZE) take at the scaling ratio. The
    // window_clamp is configured in window bytes (n0bw D2), so this is
    // win_from_space(sk_rcvbuf - sk_rmem_alloc) without double rounding.
    fn receive_free(&self) -> usize {
        self.receive_capacity
            .saturating_sub(self.win_from_space(self.receive.rmem()))
    }

    // Linux's tcp_measure_rcv_mss scaling_ratio update, for an in-order
    // segment of `size` bytes (the GSO size of an aggregate) whose `len`
    // accepted bytes were held in a frame of `truesize`: when the segment is
    // at least the receive MSS estimate and differs from it, the ratio
    // becomes this segment's, for the window and the limit alike. The
    // window_clamp stays (D2); the limit moves.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-7
    //= reason=The window the receive memory backs follows the measured payload-to-truesize ratio of full-size in-order segments, as Linux's scaling_ratio, so a window offered is a window the memory can hold. Deliberate deviation from Linux (n0bw Q2): Linux derives both the window and the memory limit (sk_rcvbuf) from scaling_ratio, which starts at 50% (TCP_DEFAULT_SCALING_RATIO = 128/256), so it offers half its buffer until the first measurement. ntcp configures receive sizes in window bytes (n0bw D2): its window ratio starts at 1:1, so the configured window is offered in full, while its memory limit starts at Linux's 50% (twice the window), so the frames of that window, each counting RX_ENTRY_TRUESIZE, have room for their overhead; the first full-size in-order segment sets both to the measured ratio.
    //# Hence, implementers should take care to not open the TCP window
    //# drastically beyond the requirements of the connection.
    fn measure_receive_scaling(&mut self, size: usize, len: usize, truesize: usize) {
        let rcv_mss = usize::from(self.received_mss.value(self.receive_mss()));
        if size > rcv_mss && len != 0 && truesize != 0 {
            let ratio = (len as u32, (truesize + RX_ENTRY_TRUESIZE) as u32);
            if self.rcv_limit_scaling != ratio {
                self.rcv_memory_limit.set(RCV_MEMORY_LIMIT_UNSET);
            }
            self.rcv_scaling = ratio;
            self.rcv_limit_scaling = ratio;
        }
    }

    // Linux's tcp_grow_window, for a tuned receive direction, after `len`
    // new bytes were taken in a frame of `truesize`: in order
    // (tcp_event_data_recv, from 128 bytes) or, with SACK, beyond a gap
    // (tcp_data_queue_ofo). Outside memory pressure (check #1), a segment
    // whose truesize the window would back (check #2: win_from_space of its
    // truesize at most its payload) raises rcv_ssthresh by twice the
    // payload of a full-size segment (advmss); one with more overhead by
    // __tcp_grow_window's 2 * rcv_mss, or nothing; twice `len` if more; at
    // most to min(window_clamp, free space). Under D2 Linux's
    // tcp_win_from_space(tcp_rmem[2]) is receive_max. Linux's
    // truesize_adjust (a GRO head's share) has no counterpart: a frame has
    // no head/frag split. Under pressure Linux also lowers rcv_ssthresh to
    // 4 * advmss (tcp_adjust_rcv_ssthresh); here pressure only stops the
    // growth. Linux also grants one quick ACK (icsk_ack.quick |= 1), which
    // ntcp's ACK policy does not have; the ACK is sent as it would be.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-7
    //= reason=A tuned receive window opens past its initial size only as full-size data arrives (rcv_ssthresh), and only for segments whose memory the window would back (Linux's check #2), up to the limit DRS set from what the application reads per RTT.
    //# Hence, implementers should take care to not open the TCP window
    //# drastically beyond the requirements of the connection.
    #[inline(never)]
    fn grow_window(&mut self, len: usize, truesize: usize) {
        let space = self.receive_free().min(u32::MAX as usize) as u32;
        let room = space.saturating_sub(self.rcv_ssthresh);
        if room == 0 || self.memory_pressure {
            return;
        }
        let truesize = truesize + RX_ENTRY_TRUESIZE;
        let increment = if self.win_from_space(truesize) <= len {
            2 * u32::from(self.advertised_payload_mss())
        } else {
            self.grow_window_slow(len, truesize)
        };
        if increment != 0 {
            self.rcv_ssthresh += room.min(increment.max(2 * len as u32));
            self.refresh_read_window_cutoff();
        }
    }

    // Linux's __tcp_grow_window: halve the segment's window cost and the
    // largest window together while rcv_ssthresh is within that window; a
    // segment whose halved cost fits its payload earns 2 * rcv_mss.
    fn grow_window_slow(&self, len: usize, truesize: usize) -> u32 {
        let mut truesize = self.win_from_space(truesize) >> 1;
        let mut window = (self.cold.receive_max.min(u32::MAX as usize) as u32) >> 1;
        while self.rcv_ssthresh <= window {
            if truesize <= len {
                return 2 * u32::from(self.received_mss.value(self.receive_mss()));
            }
            truesize >>= 1;
            window >>= 1;
        }
        0
    }

    // Linux's sk_rcvbuf under n0bw D2: the receive memory window_clamp
    // needs at the limit's scaling ratio (tcp_space_from_win; twice the
    // clamp until the first measurement, as Linux's initial sk_rcvbuf is
    // twice its window), and never below SOCK_MIN_RCVBUF, the truesize of
    // one 2 KiB skb (TCP_SKB_MIN_TRUESIZE, 2048 + 256 on x86_64), to which
    // Linux clamps every SO_RCVBUF.
    pub(crate) fn receive_limit(&self) -> usize {
        let capacity = self.receive_capacity;
        let (clamp, limit) = self.rcv_memory_limit.get();
        if clamp == capacity {
            return limit;
        }
        let (len, truesize) = self.rcv_limit_scaling;
        let limit = ((capacity as u64 * u64::from(truesize) / u64::from(len)) as usize)
            .max(SOCK_MIN_RCVBUF);
        self.rcv_memory_limit.set((capacity, limit));
        limit
    }

    // Whether receive memory below tcp_rmem[0] (always granted under
    // pressure, as __sk_mem_raise_allocated guarantees SK_MEM_RECV).
    pub(crate) fn receive_below_min(&self) -> bool {
        self.receive.rmem() < self.cold.receive_min
    }

    // Linux's tcp_try_rmem_schedule for the accepted `count` bytes at
    // `seq`: if the queue is past its limit or the budget has no room for
    // the frame and its entry, prune, then drop out-of-order data until the
    // budget has room. False if the segment cannot be taken.
    fn try_rmem_schedule(
        &mut self,
        seq: Seq,
        count: usize,
        backing: Option<&crate::RxFrame>,
    ) -> bool {
        let queue_fits = self.receive_queue_within_limit();
        // The whole segment already fits the budget, including any prefix
        // the sequence/window checks trimmed. Pruning still checks the queue.
        // A u32 backend truesize plus its entry always fits usize on 64-bit
        // hosts, as does a copy (bounded by the maximum slice length). On
        // 32-bit hosts even MAX room must check the actual frame below.
        if usize::BITS > 32 && self.receive_room == usize::MAX && queue_fits {
            return true;
        }
        let frame_size = backing.map_or_else(
            || self.receive.incoming_truesize(count),
            crate::RxFrame::truesize,
        );
        (queue_fits && Self::receive_frame_fits(self.receive_room, frame_size))
            || self.prune_for_receive(seq, frame_size)
    }

    // Equivalent to frame + RX_ENTRY_TRUESIZE <= room, including when
    // that sum would exceed usize::MAX. The entry has positive size.
    pub(crate) fn receive_frame_fits(room: usize, frame: usize) -> bool {
        room.saturating_sub(frame) >= RX_ENTRY_TRUESIZE
    }

    pub(crate) fn receive_queue_within_limit(&self) -> bool {
        let queued = self.receive.rmem();
        queued == 0 || queued <= self.receive_limit()
    }

    #[cold]
    fn prune_for_receive(&mut self, seq: Seq, frame_size: usize) -> bool {
        let storage = self.receive.storage();
        // The Endpoint's room for this input, plus what pruning freed.
        let room = |c: &Self| {
            c.receive_room
                .saturating_add(storage.saturating_sub(c.receive.storage()))
        };
        if !self.prune_queue(seq) {
            return false;
        }
        while !Self::receive_frame_fits(room(self), frame_size) {
            if !self.prune_ofo(seq) {
                return false;
            }
        }
        true
    }

    // Linux's tcp_prune_ofo_queue, counted (OfoPruned, the frames dropped).
    fn prune_ofo(&mut self, seq: Seq) -> bool {
        let pruned = self
            .receive
            .prune_ofo(seq, self.receive_limit(), self.memory_pressure);
        if pruned.frames == 0 {
            return false;
        }
        self.cold.receive_events.ofo_pruned += 1;
        self.cold.receive_events.pruned_frames += u64::from(pruned.frames);
        self.cold.receive_events.pruned_bytes += pruned.bytes as u64;
        self.refresh_work = true;
        true
    }

    // Linux's tcp_prune_queue: past the limit, clamp the window
    // (tcp_clamp_window); else under pressure lower rcv_ssthresh to 4
    // advmss (tcp_adjust_rcv_ssthresh). Then, while still past the limit:
    // collapse the out-of-order runs and the in-order frames, then drop
    // out-of-order data. False if none of it brought the queue within its
    // limit (RcvPruned). rcv_ssthresh is lowered only on a tuned
    // direction: a fixed or locked one keeps offering its whole window, as
    // nothing would raise it again (grow_window runs on tuned ones only).
    fn prune_queue(&mut self, seq: Seq) -> bool {
        self.cold.receive_events.prune_called += 1;
        self.has_receive_events = true;
        let advmss = u32::from(self.advertised_payload_mss());
        if self.receive.rmem() >= self.receive_limit() {
            self.clamp_window();
        } else if self.memory_pressure && self.receive_tuned {
            self.rcv_ssthresh = self.rcv_ssthresh.min(4 * advmss);
            self.refresh_read_window_cutoff();
        }
        if self.receive.rmem() <= self.receive_limit() {
            return true;
        }
        let limit = self.receive_limit();
        let (len, truesize) = self.rcv_scaling;
        let win = |space: usize| (space as u64 * u64::from(len) / u64::from(truesize)) as usize;
        let mut collapsed = self.receive.collapse_ofo(limit, win);
        if self.receive.readable() != 0 {
            collapsed += self.receive.collapse_inorder(win);
        }
        self.cold.receive_events.rcv_collapsed += u64::from(collapsed);
        if self.receive.rmem() <= self.receive_limit() {
            return true;
        }
        self.prune_ofo(seq);
        if self.receive.rmem() <= self.receive_limit() {
            return true;
        }
        self.cold.receive_events.rcv_pruned += 1;
        false
    }

    // The receive queue's backend frames copied into heap frames
    // (`RxQueue::collapse_device`): how many went back to the backend.
    pub(crate) fn collapse_device_frames(&mut self) -> u32 {
        self.receive.collapse_device()
    }

    // Linux's tcp_clamp_window, the queue at or past its limit: a tuned
    // direction outside pressure, with the budget below its low threshold,
    // raises window_clamp to the window whose limit is the memory held
    // (Linux raises sk_rcvbuf to sk_rmem_alloc), at most receive_max; if
    // the queue is still past the limit, rcv_ssthresh drops to 2 advmss.
    fn clamp_window(&mut self) {
        if self.receive_tuned
            && !self.memory_pressure
            && self.receive_memory_low
            && self.receive_capacity < self.cold.receive_max
        {
            let (len, truesize) = self.rcv_limit_scaling;
            let held = ((self.receive.rmem() as u64 * u64::from(len) / u64::from(truesize))
                as usize)
                .min(self.cold.receive_max);
            self.receive_capacity = self.receive_capacity.max(held);
        }
        if self.receive_tuned && self.receive.rmem() > self.receive_limit() {
            self.rcv_ssthresh = (self.receive_capacity.min(u32::MAX as usize) as u32)
                .min(2 * u32::from(self.advertised_payload_mss()));
        }
        self.refresh_read_window_cutoff();
    }

    // What the receive window model (receive_window_model_tests) reads:
    // the state the Linux formulas take as input, never their result.
    #[cfg(test)]
    pub(crate) fn receive_model_view(&self) -> ReceiveModelView {
        ReceiveModelView {
            next: self.receive.next(),
            occupied: self.receive.occupied(),
            window: self.receive_window(),
            rcv_mss: usize::from(self.received_mss.value(self.receive_mss())),
            advmss: u32::from(self.advertised_payload_mss()),
            clamp: self.receive_capacity,
            receive_max: self.cold.receive_max,
            rcv_ssthresh: self.rcv_ssthresh,
            tuned: self.receive_tuned,
            pressure: self.memory_pressure,
            sack: self.sack_send,
            shift: if self.scaling { self.local_scale } else { 0 },
            threshold: self.window_threshold(),
            held: self.receive.held_frames(),
            ofo_held: self.receive.out_of_order_end().is_some(),
            state: self.state,
        }
    }

    #[cfg(test)]
    pub(crate) fn receive_ssthresh(&self) -> u32 {
        self.rcv_ssthresh
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
    //# The user who CLOSEs may continue to RECEIVE until the TCP receiver is told that
    //# the remote peer has CLOSED also.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
    //= reason=Unpushed writes flush before FIN; read half remains available.
    //# Close also implies push function.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
    //= reason=Repeated shutdown is idempotent and never creates a second FIN.
    //# An "ok" response would be acceptable, too, as long as a second FIN is not emitted (the
    //# first FIN may be retransmitted, though).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
    //= reason=CLOSE-WAIT sends final reply data with FIN and enters LAST-ACK only on committed output.
    //# Queue this request until all preceding SENDs have been segmentized; then send a FIN
    //# segment, enter LAST-ACK state.
    pub(crate) fn shutdown(&mut self) -> Result<(), Error> {
        if self.shutdown
            && (self.state != State::Closed || self.reason == Some(CloseReason::Normal))
        {
            return Ok(());
        }
        if !matches!(
            self.state,
            State::SynSent | State::SynReceived | State::Established | State::CloseWait
        ) {
            return Err(Error::InvalidState);
        }
        if !self.user_timer_needed() {
            self.progress_at = self.now;
        }
        if !self.application_timer_needed() {
            self.application_progress_at = self.now;
        }
        self.shutdown = true;
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
        //= reason=Cancels protocol work locally; terminal handle storage remains until release.
        //# Delete the TCB and return "error: closing" responses to any queued
        //# SENDs, or RECEIVEs.
        if self.state == State::SynSent {
            self.terminal(CloseReason::Normal);
        } else {
            self.arm_work();
        }
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
    //= reason=Only SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1/2 and CLOSE-WAIT emit reset; default is the illustrated bare RST. Explicit abort_with_ack adds ACK=RCV.NXT only after a completed synchronized handshake; section 3.10 permits detail differences and section 3.5.3 validates synchronized resets by SEQ. Release is endpoint-owned.
    //# Send a reset segment:
    //# <SEQ=SND.NXT><CTL=RST>
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
    //= reason=Terminal state cancels queued work; the send queue is freed at the abort, and only the reset's sequence and tuple wait for its output.
    //# All queued SENDs and RECEIVEs should be given "connection reset"
    //# notification; all segments queued for transmission (except for the
    //# RST formed above) or retransmission should be flushed. Delete the
    //# TCB, enter CLOSED state, and return.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
    //= reason=CLOSING, LAST-ACK and TIME-WAIT terminate without scheduling a reset.
    //# Respond with "ok" and delete the TCB, enter CLOSED state, and return.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
    //= reason=Aborted closes the connection and invalidates reads/writes; queued sends are freed at the abort, received data at Endpoint release, which reclaims the slot after reset output drains.
    //# All queued SENDs and RECEIVEs should be given "connection reset"
    //# notification.  Delete the TCB, enter CLOSED state, and return.
    pub(crate) fn abort(&mut self) {
        if self.state != State::Closed {
            self.pending_rst = matches!(
                self.state,
                State::SynReceived
                    | State::Established
                    | State::FinWait1
                    | State::FinWait2
                    | State::CloseWait
            )
            .then_some((
                self.snd_nxt,
                // An early-accepted peer can still be SYN-SENT: its reset
                // validation requires an ACK covering the original SYN.
                self.cold.fast_open_early && self.handshake_pending()
                    || self.config.abort_with_ack && self.handshake_complete && self.synchronized(),
            ));
            // This replaces any reactive reset; its TSval=0 echo override
            // must not escape on the newly scheduled local-abort reset.
            self.cold.reset_echo = None;
            self.cold.reset_reply = false;
            self.terminal(CloseReason::Aborted);
        }
    }

    // Frees the receive queues of a CLOSED connection its application
    // released, as Linux's tcp_close frees unread data: no terminal read
    // can follow. RCV.NXT stays for a reset still owed.
    pub(crate) fn discard_receive(&mut self) {
        debug_assert_eq!(self.state, State::Closed);
        let next = self.receive.next();
        self.receive.clear();
        self.receive
            .reset_start(next)
            .expect("cleared receive buffer");
        self.receive_used = 0;
    }

    pub(crate) fn unsubmitted_active_open(&self) -> bool {
        self.state == State::SynSent && !self.cold.syn_committed
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
    //# However, there MUST be a way for an application to disable the Nagle algorithm
    //# on an individual connection (MUST-17).
    pub(crate) fn set_nagle(&mut self, enabled: bool) {
        self.nagle = enabled;
        // Linux tcp(7): explicitly setting NODELAY flushes currently queued
        // output even under CORK; CORK still applies to subsequent writes.
        if !enabled {
            self.release_corked();
        }
        self.arm_work();
    }

    pub(crate) fn set_cork(&mut self, enabled: bool) {
        self.cork = enabled;
        if !enabled {
            self.release_corked();
        }
        self.arm_work();
    }

    pub(crate) fn record_send_backpressure(&mut self) {
        self.send_backpressured |= self.send_space_remaining() == 0;
    }

    #[cfg(test)]
    pub(crate) fn finish_send(&mut self, end: u64, more: bool, end_of_record: bool, force: bool) {
        self.with_local_tx(|c, pool| c.finish_send_in(pool, end, more, end_of_record, force));
    }

    pub(crate) fn finish_send_in(
        &mut self,
        pool: &mut TxPool,
        end: u64,
        more: bool,
        end_of_record: bool,
        force: bool,
    ) {
        if let Some(offset) = end
            .checked_sub(self.acknowledged)
            .and_then(|n| n.checked_sub(1))
            && let Ok(offset) = usize::try_from(offset)
        {
            self.send.finish_send(pool, offset, !more, end_of_record);
            self.large_send_ring = self.send.entries_storage_bytes() > SEND_RING_RESERVE;
        }
        if end == self.acknowledged + self.send.len() as u64 {
            self.more = more;
        }
        if force {
            self.record_send_backpressure();
            self.release_corked();
        }
        self.arm_work();
    }

    fn release_corked(&mut self) {
        if self.send.len() > self.snd_nxt.distance_from(self.send_base) as usize {
            self.cork_flush = Some(self.send_base.wrapping_add(self.send.len() as u32));
        }
        self.cork_deadline = None;
    }

    #[cfg(test)]
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Negotiated SACK (non-RACK/non-PRR test profile): empty/repeated SACK grants no Limited Transmit output; new SACK including duplex data grants one packet. No assertion that bare non-SACK DupACKs are SACK delivery.
    //# Note that a sender using SACK [RFC2018] MUST NOT send new data unless the incoming
    //# duplicate acknowledgment contains new SACK information.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Non-SACK third DupACK threshold uses flight minus limited_sent; wire assertion flight=24, limited=8, ssthresh=8 at MSS4. Negotiated SACK partial advancing ACK trace additionally retains unacknowledged Limited Transmit exclusion. ECN reduction epoch sharing is separately scoped.
    //# When the third duplicate ACK is received, a TCP MUST set ssthresh to no more than the
    //# value given in equation (4).
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Non-SACK third DupACK threshold uses flight minus limited_sent; wire assertion flight=24, limited=8, ssthresh=8 at MSS4. Negotiated SACK partial advancing ACK trace additionally retains unacknowledged Limited Transmit exclusion. ECN reduction epoch sharing is separately scoped.
    //# When [RFC3042] is in use, additional data sent in limited transmit MUST NOT be included
    //# in this calculation.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-2
    //= reason=Negotiated SACK fresh byte evidence defines duplicate ACK, including duplex input; repeated/no SACK cannot grant new credit. Non-SACK five-predicate definition remains TODO.
    //# Alternatively, a TCP that utilizes selective acknowledgments (SACKs) [RFC2018, RFC2883]
    //# can leverage the SACK information to determine when an incoming ACK is a "duplicate"
    //# (e.g., if the ACK contains previously unknown SACK information).
    pub(crate) fn input(&mut self, now: Instant, segment: &Segment<'_>) -> Result<(), Error> {
        self.input_with_traffic_class(now, 0, segment)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=Core separates input and transmit; driver-owned batches must be fed before polling output.
    //# For example, if the TCP endpoint is processing a series of queued segments, it
    //# MUST process them all before sending any ACK segments (MUST-59).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
    //= reason=SYN-SENT validates ACK before RST; no response to unacceptable RST. Erratum 8167 remains separate.
    //# If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless the RST bit is set, if so
    //# drop the segment and return) <SEQ=SEG.ACK><CTL=RST>
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
    //= reason=SYN-SENT reset acceptance uses ACK of SYN, not RCV.NXT; terminal reason distinguishes reset.
    //# If the ACK was acceptable, then signal to the user "error: connection reset", drop the
    //# segment, enter CLOSED state, delete TCB, and return. Otherwise (no ACK), drop the
    //# segment and return.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
    //= reason=ACK-only/text without SYN cannot establish a SYN-SENT connection.
    //# Fifth, if neither of the SYN or RST bits is set, then drop the segment and return.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=Rejected input leaves receive state unchanged and replies with current ACK; invalid RST is silent.
    //# If an incoming segment is not acceptable, an acknowledgment should be sent in reply
    //# (unless the RST bit is set, if so drop the segment and return):
    //# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK> o After sending the acknowledgment, drop the
    //# unacceptable segment and return.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
    //= reason=Receiver replies to persist probes with current next sequence/window; responsive sender survives.
    //# When the receiving TCP peer has a zero window and a segment arrives, it must still send
    //# an acknowledgment showing its next expected sequence number and current window (zero).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
    //= reason=SYN-ACK establishes active side and schedules ACK, which may carry queued data; no inline output.
    //# If SND.UNA > ISS (our SYN has been ACKed), change the connection state to ESTABLISHED,
    //# form an ACK segment <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=RST in passive child silently releases it while listener survives; active simultaneous opener terminates and reports Reset (refusal equivalent).
    //# If this connection was initiated with a passive OPEN (i.e., came from the LISTEN state),
    //# then return this connection to LISTEN state and return. The user need not be informed.
    //# If this connection was initiated with an active OPEN (i.e., came from SYN-SENT state),
    //# then the connection was refused; signal the user "connection refused". In either case,
    //# the retransmission queue should be flushed. And in the active OPEN case, enter the
    //# CLOSED state and delete the TCB, and return.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Fresh post-RTO SACKs update scoreboard and select missing offset 256 without fast-recovery reentry.
    //# Further, a SACK TCP sender SHOULD utilize all SACK information made
    //# available during the loss recovery following an RTO.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Fresh post-RTO SACKs update scoreboard and select missing offset 256 without fast-recovery reentry.
    //# As described in Sections 4 and 5, Update () SHOULD continue to be used
    //# appropriately upon receipt of ACKs.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Fresh post-RTO SACKs update scoreboard and select missing offset 256 without fast-recovery reentry.
    //# In this case, a TCP sender SHOULD use this SACK information when determining
    //# what data should be sent in each segment following an RTO.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Validated negotiated ACKs, including reordered ACKs, update live in-flight ranges; malformed/future/DSACK-only blocks cannot count as fresh delivery.
    //# Upon the receipt of any ACK containing SACK information, the scoreboard MUST
    //# be updated via the Update () routine.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. New SACK evidence increments once even on duplex/window-changing ACK; repeated blocks do not earn new credit.
    //# If the incoming ACK is a duplicate acknowledgment per the definition in
    //# Section 2 (regardless of its status as a cumulative acknowledgment), and the
    //# TCP is not currently in loss recovery, the TCP MUST increase DupAcks by one
    //# and take the following steps:
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Recovery ACK processing updates scoreboard/pipe and exits on boundary; partial cumulative ACK keeps recovery active without cwnd growth.
    //# Once a TCP is in the loss recovery phase, the following procedure MUST be
    //# used for each arriving ACK:
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Exclusive recovery boundary is cumulatively ACKed; recovery terminates, send storage releases and cwnd is deflated.
    //# (A) An incoming cumulative ACK for a sequence number greater than
    //# RecoveryPoint signals the end of loss recovery, and the loss recovery phase
    //# MUST be terminated.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Exit does not clear scoreboard; Update trims only cumulatively ACKed ranges. sack_recovery_exit_retains_new_data_advice_for_later_recovery checks retained new-data suffix, recomputed pipe and later IsLost entry across wrap.
    //# Any information contained in the scoreboard for sequence numbers greater
    //# than the new value of HighACK SHOULD NOT be cleared when leaving the loss
    //# recovery phase.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. ACK below recovery boundary updates scoreboard and recomputes recovery.pipe; partial ACK remains in recovery.
    //# (B) Upon receipt of an ACK that does not cover RecoveryPoint, the following
    //# actions MUST be taken:
    //= https://www.rfc-editor.org/rfc/rfc6675#section-2
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. snd_una is the exclusive cumulative edge, equivalent to HighACK+1.
    //# "HighACK" is the sequence number of the highest byte of data that has been
    //# cumulatively ACKed at a given point.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-2
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. duplicate_acks resets on cumulative ACK and increments on new delivery evidence.
    //# "DupAcks" is the number of duplicate acknowledgments received since the last
    //# cumulative acknowledgment.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-2
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. New in-flight SACK bytes qualify even when ACK carries duplex data or changes window; advancing-ACK test separately checks reset then increment.
    //# For the purposes of this specification, we define a "duplicate
    //# acknowledgment" as a segment that arrives carrying a SACK block that
    //# identifies previously unacknowledged and un-SACKed octets between HighACK
    //# and HighData. Note that an ACK which carries new SACK data is counted as a
    //# duplicate acknowledgment under this definition even if it carries new data,
    //# changes the advertised window, or moves the cumulative acknowledgment point,
    //# which is different from the definition of duplicate acknowledgment in
    //# [RFC5681].
    //= https://www.rfc-editor.org/rfc/rfc6675#section-2
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Threshold is three fresh-evidence ACKs; recovery starts on third, not repeated SACK blocks.
    //# Per [RFC5681], this threshold is defined to be 3 duplicate acknowledgments.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Three fresh evidence ACKs start recovery; repeated evidence is not counted.
    //# (1) If DupAcks >= DupThresh, go to step (4).
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. A single ACK carrying three one-byte discontiguous SACK ranges starts recovery immediately and emits one SMSS starting at snd_una regardless of advisory SACK edges.
    //# (2) If DupAcks < DupThresh but IsLost (HighACK + 1) returns true --
    //# indicating at least three segments have arrived above the current cumulative
    //# acknowledgment point, which is taken to indicate loss -- go to step (4).
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Event input returns; output is poll-driven and repeated evidence gives no extra credit.
    //# (3.4) Terminate processing of this ACK.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Every valid recovery ACK records SACK union before cumulative ACK and recovery state processing.
    //# (B.1) Use Update () to record the new SACK information conveyed by the
    //# incoming ACK.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. ACK below recovery boundary recomputes pipe; test gains credit after partial ACK then sends new data.
    //# (B.2) Use SetPipe () to re-calculate the number of octets still in the
    //# network.
    #[cfg(test)]
    pub(crate) fn input_with_traffic_class(
        &mut self,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
    ) -> Result<(), Error> {
        self.with_local_tx(|c, pool| c.input_with_traffic_class_in(pool, now, traffic_class, segment))
    }

    pub(crate) fn input_with_traffic_class_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
    ) -> Result<(), Error> {
        self.input_authorized(pool, now, traffic_class, segment, None, None)
    }

    #[cfg(test)]
    pub(crate) fn input_backed_no_metadata(
        &mut self,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
        backing: Option<&mut Option<crate::RxFrame>>,
    ) -> Result<(), Error> {
        self.with_local_tx(|c, pool| {
            c.input_backed_no_metadata_in(pool, now, traffic_class, segment, backing)
        })
    }

    pub(crate) fn input_backed_no_metadata_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
        backing: Option<&mut Option<crate::RxFrame>>,
    ) -> Result<(), Error> {
        self.input_authorized(pool, now, traffic_class, segment, None, backing)
    }

    /// Direct zero-copy backed ingress preserving HW LRO/GRO `tcp_segment_size`
    /// without going through `with_input_lend` (hits `RxQueue::append_backed`).
    pub(crate) fn input_backed_gro_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
        tcp_segment_size: Option<core::num::NonZeroU16>,
        backing: Option<&mut Option<crate::RxFrame>>,
    ) -> Result<(), Error> {
        self.input_segment_size = tcp_segment_size;
        let result = self.input_authorized(pool, now, traffic_class, segment, None, backing);
        self.input_segment_size = None;
        result
    }

    /// Whether consecutive in-order pure ACKs for this connection can be
    /// compressed in `Endpoint::input_batch`. Disabled during slow start /
    /// active HyStart++ (RFC 9406 §4.3 / RFC 3465 ABC), loss recovery,
    /// zero-window, TX timestamps, or PMTUD probing.
    #[inline]
    pub(crate) fn batch_pure_ack_eligible(&self) -> bool {
        self.state == State::Established
            && !self.slow_path
            && !self.karn_pending
            && !self.congestion.in_recovery()
            && !self.congestion.hystart_active()
            && self.congestion.in_congestion_avoidance()
            && !self.tx_timestamps_active()
            && !self.pmtud_active()
            && self.snd_wnd != 0
            && self.rack.valid()
            && self.scoreboard.is_empty()
            && self.receive.can_append()
    }

    /// Whether the first ACK of a compressed pure-ACK run could still pass the
    /// causal-round `rtt_sample_after` gate and supply a distinct `RttEstimator`
    /// sample from an earlier in-flight departure timestamp.
    #[inline]
    pub(crate) fn batch_pure_ack_may_sample_rtt(&self) -> bool {
        self.last_sent >= self.rtt_sample_after
    }

    /// Maximum SW TCP GRO coalescing run length for an in-order data burst on
    /// this connection (`0` if ineligible, `2` while `ack_quick` is active in
    /// slow start per RFC 5681 §4.2, otherwise up to `32`).
    #[inline]
    pub(crate) fn batch_gro_max_segments(&self) -> usize {
        if self.state != State::Established
            || self.read_closed
            || self.has_rx_timestamps
            || !self.receive.can_append()
        {
            return 0;
        }
        if self.config.adaptive_ack && self.ack_quick != 0 && !self.ack_interactive {
            2
        } else {
            32
        }
    }

    #[inline]
    pub(crate) fn batch_rcv_nxt(&self) -> Seq {
        self.receive.next()
    }

    #[inline]
    pub(crate) fn batch_snd_edges(&self) -> (Seq, Seq, u32) {
        (self.snd_una, self.snd_nxt, self.max_snd_wnd)
    }

    #[inline]
    pub(crate) fn batch_receive_window(&self) -> u32 {
        self.receive_window()
    }

    #[cfg(test)]
    pub(crate) fn batch_test_snapshot(&self, now: Instant) -> (u32, u32, u32, u32, u32, u32) {
        (
            self.snd_una.0,
            self.snd_nxt.0,
            self.receive.next().0,
            self.ts_recent,
            self.flight(),
            self.timestamp_value(now),
        )
    }

    #[cfg(test)]
    pub(crate) fn batch_test_set_ack_quick(&mut self, value: u8) {
        self.ack_quick = value;
    }

    #[cfg(test)]
    pub(crate) fn batch_test_hystart_active(&self) -> bool {
        self.congestion.hystart_active()
    }

    #[cfg(test)]
    pub(crate) fn batch_test_enter_ca(&mut self) {
        self.congestion.on_loss_test_enter_ca_for_batch();
    }

    #[inline]
    pub(crate) fn batch_timestamps_ok(&self, options: &wire::Options) -> Option<Option<(u32, u32)>> {
        if !self.timestamps {
            return Some(None);
        }
        let (ts, echo) = options.timestamps?;
        (Seq(ts).at_or_after(Seq(self.ts_recent)) && Seq(ts).at_or_after(Seq(self.ts_latest)))
            .then_some(Some((ts, echo)))
    }

    /// Deliver a pre-validated contiguous in-order SW TCP GRO data run in one
    /// TCP state/ACK/timer pass, taking backed `RxFrame`s zero-copy or merging
    /// unbacked slices into one allocation. Returns `Ok(true)` on fast GRO
    /// commit, `Ok(false)` if memory scheduling/allocation refused so the caller
    /// falls back cleanly to per-segment delivery without mutating state.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn input_gro_run_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        first_segment: &Segment<'_>,
        seg_size: usize,
        payloads: &[&[u8]],
        total_bytes: usize,
        ts_first_last: Option<(u32, u32)>,
        last_push: bool,
        mut backed_frames: Option<&mut [Option<crate::RxFrame>]>,
    ) -> Result<bool, Error> {
        let run_segs = payloads.len();
        debug_assert!(run_segs >= 2 && total_bytes != 0);
        let h = first_segment.header;
        let seq = Seq(h.sequence);
        let ack = Seq(h.acknowledgment);
        debug_assert_eq!(self.state, State::Established);
        debug_assert_eq!(seq, self.receive.next());
        debug_assert!(self.receive.can_append() && !self.read_closed);
        self.check_time(now)?;

        // Check memory admission BEFORE mutating any connection state so
        // pressure/OOM falls back cleanly to per-segment delivery.
        let need_charge = if let Some(frames) = backed_frames.as_deref() {
            let mut sum = 0usize;
            for f in frames {
                let Some(frame) = f.as_ref() else {
                    return Ok(false);
                };
                sum = sum.saturating_add(frame.truesize());
            }
            sum.saturating_add(run_segs.saturating_mul(crate::rx_queue::RX_ENTRY_TRUESIZE))
        } else {
            total_bytes.saturating_add(crate::rx_queue::RX_ENTRY_TRUESIZE)
        };
        if self.receive.rmem().saturating_add(need_charge) > self.receive_limit()
            || need_charge > self.receive_room
        {
            return Ok(false);
        }

        // Append frames into RxQueue BEFORE committing ACK/timestamp state so an
        // allocator refusal still leaves the connection untouched.
        let outcome = if let Some(frames) = backed_frames.as_deref_mut() {
            let Some(o) = self.receive.append_gro_backed(frames, payloads, last_push) else {
                return Ok(false);
            };
            if o.refused {
                return Ok(false);
            }
            o
        } else {
            let o = self.receive.append_gro_merged(payloads, total_bytes, last_push);
            if o.refused {
                return Ok(false);
            }
            o
        };
        debug_assert_eq!(outcome.new_bytes, total_bytes);

        let window = self.receive_window();
        self.accepted_metadata = false;
        self.commit_checked_time(now);
        self.receive.clear_dsack();
        self.cold.retransmit_burst = None;
        if let Some((ts_first, ts_last)) = ts_first_last {
            self.ts_latest = ts_last;
            // RFC 7323 §4.3: TS.Recent takes the TSval of the segment covering
            // `last_ack_sent` (the first segment of the run), not later ones.
            if self.last_ack_sent.at_or_after(seq) {
                self.ts_recent = ts_first;
                self.ts_recent_at = now;
            }
        }
        self.accepted_metadata = true;
        self.last_received = now;
        if self.keepalive_active() && self.cold.keepalive.is_some() {
            self.cold.keepalive_probes = 0;
            self.keepalive_pending = false;
            self.keepalive_deadline = None;
        }
        let advancing = ack.after(self.snd_una);
        let _ = self.process_ack::<true>(pool, first_segment, false, false, advancing);

        if self.receive_tuned
            && self.timestamps
            && let Some((_, echo)) = first_segment.options.timestamps
            && echo != self.rcv_rtt_last_tsecr
        {
            self.rcv_rtt_measure_ts(echo, seg_size);
        }

        self.receive_used += outcome.new_bytes;
        if self.receive_tuned {
            self.rcv_rtt_measure();
        }
        self.measure_receive_scaling(seg_size, outcome.new_bytes, outcome.truesize);
        if self.receive_tuned && total_bytes >= 128 {
            self.grow_window(total_bytes, outcome.truesize);
        }
        self.last_data_received = self.now;
        let offer = self.receive_mss();
        self.received_mss.observe(seg_size, false, offer);
        self.received_mss.observe(seg_size, false, offer);
        let last_len = payloads[run_segs - 1].len();
        if last_len < seg_size {
            self.received_mss.observe(last_len, last_push, offer);
        }
        if self.config.adaptive_ack {
            self.adaptive_receive();
            let floor = u64::from(self.ack_floor);
            for _ in 1..run_segs {
                if self.ack_ato == floor {
                    break;
                }
                self.adaptive_receive();
            }
        }
        self.events
            .raise_if(Signal::Pushed, self.receive.take_push());
        self.received_total = self.received_total.saturating_add(outcome.new_bytes as u64);
        self.events.set(Signal::Readable, true);

        self.unacked_bytes = self.unacked_bytes.saturating_add(outcome.new_bytes as u32);
        self.unacked_segments = self
            .unacked_segments
            .saturating_add(run_segs.min(usize::from(u8::MAX)) as u8);
        // At least 2 full/contiguous segments arrived -> schedule ACK now.
        if outcome.new_bytes as u32 >= window
            || self.unacked_segments >= 2
            || self.unacked_bytes >= 2 * u32::from(offer)
            || self.config.delayed_ack_us == 0
            || (self.config.adaptive_ack && self.ack_quick != 0 && !self.ack_interactive)
        {
            self.immediate_ack();
        } else if !self.ack_pending && self.ack_deadline.is_none() {
            self.ack_deadline = Some(self.now.saturating_add(if self.config.adaptive_ack {
                self.ack_ato
            } else {
                u64::from(self.ack_max)
            }));
        }
        if advancing && self.more && !self.cork && (!self.nagle || !self.minshall_check()) {
            self.release_corked();
        }
        self.arm_work_with_probe(advancing);
        Ok(true)
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //= reason=Explicit live local ListenerId selection authorizes only the first acceptable crossing SYN using current finite listener credentials, protected policy and shared pending/reset-debt limits. Active identity, RFC5681 construction, early reads and frozen rejection remain independent of outgoing cookies; local SYN-ACK cookies require actual departure and never train client request provenance. Two actual Endpoint listeners issue asymmetric credentials, and core/native PacketIo and public-fd tests complete both streams through fallback, expiry, wrap, duplicates, loss and reserved output without false connect completion.
    //# A special case is simultaneous open where the SYN receiver is a client in SYN-SENT state. The protocol remains the same because [RFC793] already supports both data in the SYN and simultaneous open.
    fn input_authorized(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
        authorization: Option<crate::endpoint::CrossingSynAuthorization>,
        backing: Option<&mut Option<crate::RxFrame>>,
    ) -> Result<(), Error> {
        self.accepted_metadata = false;
        self.update_time(now)?;
        // Supersede the previous packet's D-SACK even when this checked arrival
        // is later dropped. Endpoint rejects checksum-invalid packets before
        // this boundary; output failure alone must not consume the report.
        self.receive.clear_dsack();
        self.cold.retransmit_burst = None;

        // An ordinary in-order ACK or data segment passes the sequence,
        // state and PAWS checks below. Limit prediction to text that fits
        // the advertised window and arrives on a receive queue without gaps.
        let h = segment.header;
        let seq = Seq(h.sequence);
        let ack = Seq(h.acknowledgment);
        let established = self.state == State::Established && h.flags & !PSH == ACK;
        if let Some(window) =
            (established && seq == self.receive.next()).then(|| self.receive_window())
            && segment.payload.len() <= window as usize
            && self.receive.can_append()
            && self.snd_nxt.at_or_after(ack)
            && ack.at_or_after(self.snd_una.wrapping_add(0u32.wrapping_sub(self.max_snd_wnd)))
            && (!self.timestamps
                || segment.options.timestamps.is_some_and(|(ts, _)| {
                    Seq(ts).at_or_after(Seq(self.ts_recent))
                        && Seq(ts).at_or_after(Seq(self.ts_latest))
                }))
        {
            if self.timestamps {
                let (ts, _) = segment.options.timestamps.unwrap();
                self.ts_latest = ts;
                if self.last_ack_sent.at_or_after(seq) {
                    self.ts_recent = ts;
                    self.ts_recent_at = now;
                }
            }
            if self.read_closed && backing.is_some() {
                self.with_input_lend(backing, |c| {
                    c.input_connected::<true>(pool, now, traffic_class, segment, false, window, None);
                });
            } else {
                self.input_connected::<true>(pool, now, traffic_class, segment, false, window, backing);
            }
            return Ok(());
        }
        self.with_input_lend(backing, |c| {
            c.input_slow(pool, now, traffic_class, segment, authorization)
        })
    }

    fn input_slow(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
        authorization: Option<crate::endpoint::CrossingSynAuthorization>,
    ) -> Result<(), Error> {
        if self.state == State::Closed {
            self.dropped = Some(DropReason::TcpClose);
            return Ok(());
        }
        let h = segment.header;
        let seq = Seq(h.sequence);
        let ack = Seq(h.acknowledgment);
        if self.state == State::SynSent {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
            //# If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless the RST bit
            //# is set, if so drop the segment and return)
            //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
            //= reason=Nonzero forged TSecr on simultaneous SYN and synchronized non-ACK traffic cannot advance ACK state or update RTT; SYN TSval still initializes PAWS and simultaneous SYN deliberately cancels the pending sample.
            //# When the ACK bit is not set, the receiver MUST ignore
            //# the value of the TSecr field.
            //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
            //= reason=SYN-SENT reset validation assertion matrix includes arbitrary peer sequences, invalid/missing ACK silence and valid reset closure.
            //# In all
            //# other cases the receiver MUST silently discard the segment.
            // Actor/condition: TCP endpoint; SYN-SENT reset validation.
            let valid_ack =
                h.flags & ACK != 0 && ack.after(self.cold.iss) && self.snd_nxt.at_or_after(ack);
            if h.flags & ACK != 0 && !valid_ack {
                if h.flags & RST == 0 {
                    self.pending_rst = Some((ack, false));
                    self.cold.reset_echo = segment.options.timestamps.map(|ts| ts.0);
                    self.cold.reset_reply = true;
                }
                self.dropped = Some(DropReason::TcpInvalidAckSequence);
                return Ok(());
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
            //# Otherwise (no ACK), drop the segment and return.
            if h.flags & RST != 0 {
                if valid_ack {
                    // A validated refusal ends this connection, but alone is not
                    // evidence that the service cannot accept Fast Open.
                    self.terminal(CloseReason::Reset);
                } else {
                    self.dropped = Some(DropReason::TcpReset);
                }
                return Ok(());
            }
            if h.flags & SYN == 0 {
                self.dropped = Some(DropReason::TcpFlags);
                return Ok(());
            }
            // Active-open hardening: a nonzero echo must lie within the
            // timestamps we actually sent in SYNs. Reject before learning any
            // peer options or data, while leaving this handshake alive. This
            // supplements ACK validation; it is not the negotiated PAWS test.
            if self.config.timestamps
                && valid_ack
                && let Some((_, echo)) = segment.options.timestamps
                && echo != 0
                && self
                    .cold.syn_timestamp_range
                    .is_none_or(|(first, last)| echo.wrapping_sub(first) > last.wrapping_sub(first))
            {
                self.pending_rst = Some((ack, false));
                self.cold.reset_echo = None;
                self.cold.reset_reply = true;
                self.dropped = Some(DropReason::TcpRfc7323Paws);
                return Ok(());
            }
            self.accepted_metadata = true;
            // RFC 7413 §4.2.2 also governs simultaneous open. An outgoing
            // cookie is not receive authorization; normal SYN-ACK data is allowed.
            let (early, response) = if !valid_ack {
                authorization.map_or((false, None), |grant| grant.consume())
            } else {
                (false, None)
            };
            if !valid_ack && !early && segment.options.fast_open.is_some() {
                let mut header = segment.header;
                header.flags &= !(FIN | PSH | URG);
                header.urgent_pointer = 0;
                self.learn_syn(
                    &Segment {
                        header,
                        options: segment.options,
                        raw_options: segment.raw_options,
                        payload: &[],
                    },
                    false,
                );
            } else if self.learn_syn(segment, early) {
                self.dropped = Some(DropReason::ProtoMem);
            }
            if !valid_ack {
                self.cold.fast_open_response = response;
                self.cold.fast_open_early = early;
                if early {
                    self.events.set(
                        Signal::Readable,
                        self.receive.readable() != 0 || self.receive.eof(),
                    );
                    self.events
                        .raise_if(Signal::Pushed, self.receive.take_push());
                    self.events.set(Signal::HalfClosed, self.receive.eof());
                    self.events
                        .urgent(if self.read_closed { None } else { self.cold.rcv_up });
                    if self.receive.readable() != 0 {
                        self.cold.received_syn_data_start = self.cold.irs.map(|irs| irs.wrapping_add(1));
                self.has_syn_data = self.cold.received_syn_data_start.is_some();
                    }
                }
            }
            self.last_received = now;
            if valid_ack {
                self.accept_ack(
                    pool,
                    ack,
                    false,
                    segment.options.timestamps.map(|ts| ts.1),
                    self.snd_wnd,
                    false,
                    0,
                );
                self.learn_fast_open_response(segment);
                self.establish(pool);
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
                //# Data or controls that were queued for transmission MAY be included.
                // Pending ACKs share the output path with queued stream data.
                self.immediate_ack();
            } else {
                self.state = State::SynReceived;
                self.syn_pending = true;
                self.sample = None;
            }
            self.arm_work();
            return Ok(());
        }

        // RFC 7323 sections 3.2 and 5.2: RST bypasses PAWS, and its
        // timestamps never update connection state. Missing TS data/ACK silently drops.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
        //= reason=Negotiated missing-TS data/ACK silently drops without abort; RST exempt. Only synchronized non-handshake SYN is challenged and dropped under selected RFC5961 MUST, never accepted or used to update TS/ACK/payload/metadata. Handshake paths retain TS checks. Narrow justified departure from silent SHOULD, not a blanket waiver.
        //# non-<RST> segment is received without a TSopt, a TCP SHOULD silently
        //# drop the segment.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
        //= reason=Negotiated missing-TS data/ACK silently drops without abort; RST exempt. Only synchronized non-handshake SYN is challenged and dropped under selected RFC5961 MUST, never accepted or used to update TS/ACK/payload/metadata. Handshake paths retain TS checks. Narrow justified departure from silent SHOULD, not a blanket waiver.
        //# A TCP MUST NOT abort a TCP connection because any
        //# segment lacks an expected TSopt.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
        //= reason=TS-bearing ACK/data on an established unnegotiated fallback connection is processed normally: payload/window and local-clock RTT progress, no late TS negotiation, TS.Recent/age/latest mutation, PAWS dependence or outgoing TS.
        //# If a TSopt is received on a connection where TSopt was not negotiated
        //# in the initial three-way handshake, the TSopt MUST be ignored and the
        //# packet processed normally.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
        //= reason=RST bypasses PAWS and terminates/challenges before TS.Recent/ts_latest updates; no timestamp or stale timestamp cannot veto sequence-valid RST.
        //# When an <RST> segment is
        //# received, it MUST NOT be subjected to the PAWS check by verifying an
        //# acceptable value in SEG.TSval, and information from the Timestamps
        //# option MUST NOT be used to update connection state information.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
        //= reason=Negotiated PAWS/missing TS gate precedes receive-window, RST-exempt, ACK and metadata processing. R1 drop schedules ACK; regular R2/R4/R5 follows for accepted TS.
        //# If the PAWS algorithm is used, the following processing MUST be
        //# performed on all incoming segments for a synchronized connection.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
        //= reason=Negotiated PAWS/missing TS gate precedes receive-window, RST-exempt, ACK and metadata processing. R1 drop schedules ACK; regular R2/R4/R5 follows for accepted TS.
        //# Also, PAWS processing MUST take precedence over the regular TCP
        //# acceptability check (Section 3.3 in [RFC0793]), which is performed
        //# after verification of the received Timestamps option:
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
        //= reason=Older timestamp data queued before a newer hole filler is delivered/read without a second PAWS check; a fresh raw arrival with the same old TS is rejected after the baseline advances.
        //# It is important to note that the timestamp MUST be checked only when
        //# a segment first arrives at the receiver, regardless of whether it is
        //# in sequence or it must be queued for later delivery.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
        //= reason=Stores ts_recent_at on eligible TS.Recent refresh, not pending ACKs; 2147s expiry boundary tests reject at -1us and accept at equality/+1us in both local modes.
        //# To detect how long the connection has been idle, the TCP MAY update a
        //# clock or timestamp value associated with the connection whenever
        //# TS.Recent is updated, for example.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
        //= reason=R1 stale negotiated non-RST schedules immediate ACK and returns without accepting data; missing TS is silent per section 3.2.
        //# Send an acknowledgment in reply as specified in Section 3.9
        //# of [RFC0793], page 69, and drop the segment.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
        //= reason=Tracks last TS.Recent refresh and invalidates at 2147s, before the RFC 24-day maximum; peer clocks <=1MHz are supported independent of local ticks, with TCP validation and R3 refresh retained.
        //# We therefore require that an implementation of PAWS include a
        //# mechanism to "invalidate" the TS.Recent value when a connection is
        //# idle for more than 24 days.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
        //= reason=TS values use same modular serial comparisons as sequence values. Wrap accepted, older values rejected; ambiguous half-space accepted only after baseline expiry.
        //# s < t  if 0 < (t - s) < 2^31,
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
        //= reason=Shared negotiated PAWS gate precedes window and ACK metadata acceptance, with explicit RST and expired-baseline exemptions.
        //# R1)  If there is a Timestamps option in the arriving segment,
        //# SEG.TSval < TS.Recent, TS.Recent is valid (see later
        //# discussion), and if the RST bit is not set, then treat the
        //# arriving segment as not acceptable:
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
        //= reason=PAWS-valid in-sequence text advances receive frontier; later gap fill advances through queued data. Negotiated TS assertion covers this path.
        //# R4)  If an arriving segment is in sequence (i.e., at the left window
        //# edge), then accept it normally.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
        //= reason=Timestamp-validated in-window out-of-sequence data is queued as frames in the out-of-order map, without a range-count admission gate; only the receive memory rules bound it (collapse, prune, PROTO_MEM drop, as Linux). Alternating-window and timestamp fragmentation tests cover more than 64 intervals, gap filling, retained delivery and wrap.
        //# R5)  Otherwise, treat the segment as a normal in-window,
        //# out-of-sequence TCP segment (e.g., queue it for later delivery
        //# to the user).
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
        //= reason=2147s expired baseline does not reject older/half-space value; sequence/ACK validation still gates R3 refresh and receive frontier advance.
        //# If
        //# TS.Recent is found to be invalid, then the segment is accepted,
        //# regardless of the failure of the timestamp check, and rule R3 updates
        //# TS.Recent with the TSval from the new segment.
        let recent_valid = now.saturating_sub(self.ts_recent_at)
            < self.config.timebase.ticks_from_us(PAWS_RECENT_EXPIRY_US);
        if self.timestamps && h.flags & RST == 0 {
            let Some((value, _)) = segment.options.timestamps else {
                // Narrow SHOULD departure: SYN is never accepted; selected RFC5961
                // MUST challenge wins without admitting data or updating TS state.
                // Handshake SYNs and RST handling retain their original paths.
                let challenged = h.flags & SYN != 0 && !self.handshake_pending();
                if challenged {
                    self.challenge_ack();
                }
                self.dropped = Some(if challenged {
                    DropReason::TcpInvalidSyn
                } else {
                    DropReason::TcpMissingTimestamp
                });
                return Ok(());
            };
            if recent_valid && !Seq(value).at_or_after(Seq(self.ts_recent)) {
                if h.flags & SYN != 0 && !self.handshake_pending() {
                    self.challenge_ack();
                    self.dropped = Some(DropReason::TcpInvalidSyn);
                } else {
                    self.immediate_ack();
                    self.dropped = Some(DropReason::TcpRfc7323Paws);
                }
                return Ok(());
            }
        }

        // RFC 7323 5.3 R1 is checked above, including SYN: stale SYN is
        // challenged and dropped without timestamp or stream side effects.
        // Missing-TS non-handshake SYN follows the narrow SHOULD departure
        // above; it is challenged, never accepted. Handshake paths below
        // retain their passive/SYN+ACK simultaneous-open handling.
        //= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
        //= reason=Selected RFC5961 mitigation challenges and drops synchronized non-handshake SYN regardless of TS presence/sequence, under the existing bounded challenge budget. Narrow RFC7323 missing-TS SHOULD departure accepts no data/ACK/metadata/TS updates; valid/stale TS still traverse PAWS and RST remains exempt. Precedence/output rollback matrix covers all three TS cases.
        //# Instead, the handling of the SYN in the synchronized state SHOULD be
        //# performed as follows:
        // Actor/condition: TCP endpoint; selected blind-attack mitigation.
        //= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
        //= reason=Selected RFC5961 mitigation challenges and drops synchronized non-handshake SYN regardless of TS presence/sequence, under the existing bounded challenge budget. Narrow RFC7323 missing-TS SHOULD departure accepts no data/ACK/metadata/TS updates; valid/stale TS still traverse PAWS and RST remains exempt. Precedence/output rollback matrix covers all three TS cases.
        //# 1) If the SYN bit is set, irrespective of the sequence number, TCP
        //# MUST send an ACK (also referred to as challenge ACK) to the remote
        //# peer:
        // Actor/condition: TCP endpoint; selected blind-attack mitigation.
        //= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
        //= reason=Selected RFC5961 mitigation challenges and drops synchronized non-handshake SYN regardless of TS presence/sequence, under the existing bounded challenge budget. Narrow RFC7323 missing-TS SHOULD departure accepts no data/ACK/metadata/TS updates; valid/stale TS still traverse PAWS and RST remains exempt. Precedence/output rollback matrix covers all three TS cases.
        //# After sending the acknowledgment, TCP MUST drop the unacceptable
        //# segment and stop processing further.
        // Actor/condition: TCP endpoint; selected blind-attack mitigation.
        if h.flags & (SYN | RST) == SYN && !self.handshake_pending() {
            self.challenge_ack();
            self.dropped = Some(DropReason::TcpInvalidSyn);
            return Ok(());
        }

        // Match the original handshake SYN before payload/window overlap can
        // classify it as a conflicting SYN. Rejected TFO text stays rejected;
        // a retry only repeats our existing SYN-ACK and receive commitment.
        if self.handshake_pending()
            && self.cold.irs == Some(seq)
            && h.flags & (SYN | ACK | RST) == SYN
            && (h.flags & FIN == 0 || self.cold.deferred_syn.is_some() || self.cold.fast_open_early)
        {
            self.learn_ecn(h.flags);
            self.sack_send |= self.config.sack && segment.options.sack_permitted;
            self.syn_pending = true;
            return Ok(());
        }

        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5
        //# A TCP implementation MUST support simultaneous open attempts (MUST- 10).
        // Simultaneous open: the SYN has already consumed receive sequence
        // space. Only the identical SYN+ACK can finish this handshake here.
        if self.handshake_pending()
            && !self.cold.passive_open
            && self.cold.irs == Some(seq)
            && h.flags & (SYN | ACK | RST | FIN) == (SYN | ACK)
            && (ack == self.cold.iss.wrapping_add(1)
                || self.cold.fast_open_initial != 0 && ack.after(self.cold.iss))
            && self.snd_nxt.at_or_after(ack)
        {
            if self.timestamps
                && let Some((_, echo)) = segment.options.timestamps
                && echo != 0
                && self
                    .cold.syn_timestamp_range
                    .is_none_or(|(first, last)| echo.wrapping_sub(first) > last.wrapping_sub(first))
            {
                self.dropped = Some(DropReason::TcpRfc7323Paws);
                return Ok(());
            }
            self.accepted_metadata = true;
            self.learn_ecn(h.flags);
            self.sack_send |= self.config.sack && segment.options.sack_permitted;
            if self.timestamps
                && let Some((value, _)) = segment.options.timestamps
            {
                self.ts_recent = value;
                self.ts_latest = value;
                self.ts_recent_at = now;
            }
            // The SYN-ACK can acknowledge only a prefix and close the peer's
            // window after early admission. Apply its unscaled SYN window
            // before ACK processing creates repair work; do not relearn the
            // SYN or reset the already readable receive frontier.
            self.snd_wnd = h.window as u32;
            self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
            self.wl1 = seq;
            self.wl2 = ack;
            self.congestion.on_window_update(now, self.snd_wnd);
            self.accept_ack(
                pool,
                ack,
                false,
                segment.options.timestamps.map(|ts| ts.1),
                self.snd_wnd,
                false,
                0,
            );
            self.learn_fast_open_response(segment);
            self.establish(pool);
            self.last_received = now;
            self.immediate_ack();
            self.receive_text::<false>(seq.wrapping_add(1), segment, self.receive_window(), None);
            if self.sack_send && segment.payload.is_empty() {
                // Linux-compatible D-SACK of the repeated SYN sequence only,
                // not rejected Fast Open text. Preserve any payload D-SACK.
                self.receive.record_duplicate(seq, 1);
                self.sack_omit = false;
            }
            self.arm_work();
            return Ok(());
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //= reason=The restarted timeout is the configured TIME-WAIT duration, not 2xMSL; the section 3.6.1 exception records that deviation.
        //# The only thing that can arrive in this state is a retransmission of the
        //# remote FIN. Acknowledge it, and restart the 2 MSL timeout.
        // A duplicate FIN falls just below RCV.NXT after its first receipt.
        if self.state == State::TimeWait
            && h.flags & (FIN | ACK | RST | SYN) == (FIN | ACK)
            && seq
                .wrapping_add(segment.payload.len() as u32)
                .wrapping_add(1)
                == self.receive.next()
        {
            if self.timestamps
                && let Some((value, _)) = segment.options.timestamps
                && (!recent_valid || Seq(value).after(Seq(self.ts_latest)))
            {
                self.ts_latest = value;
            }
            self.immediate_ack();
            self.cold.time_wait_deadline = Some(
                now.saturating_add(self.config.timebase.ticks_from_us(self.config.time_wait_us)),
            );
            self.rare_timers.set(true);
            return Ok(());
        }
        let len = segment.payload.len() as u64
            + u64::from(h.flags & SYN != 0)
            + u64::from(h.flags & FIN != 0);
        let next = self.receive.next();
        // TIME-WAIT accepts RCV.NXT only, whatever window its ACKs offer:
        // Linux's tcp_timewait_state_process takes a bare ACK or RST at
        // rcv_nxt and answers or drops everything else, as the TIME-WAIT
        // record does (`time_wait::Record::input`).
        let window = if self.state == State::TimeWait {
            0
        } else {
            self.receive_window()
        };
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
        //# A TCP receiver MUST process the RST and URG fields of all incoming segments,
        //# even when the receive window is zero (MUST-66).
        let acceptable = if h.flags & RST != 0 {
            //= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
            //= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
            //# The mitigations suggested in this document
            //# SHOULD be implemented in devices that regularly need to maintain TCP
            //# connections of the kind most vulnerable to the attacks described in
            //# this document.
            // Actor/condition: TCP endpoint; selected blind-attack mitigation.
            //= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
            //= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
            //# These mitigations
            //# MAY be implemented in other cases.
            // Actor/condition: TCP endpoint; selected blind-attack mitigation.
            //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
            //= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
            //# Instead, implementations SHOULD implement the following steps in
            //# place of those specified in [RFC0793] (as listed above).
            // Actor/condition: TCP endpoint; selected blind-attack mitigation.
            //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
            //= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
            //# 2) If the RST bit is set and the sequence number exactly matches the
            //# next expected sequence number (RCV.NXT), then TCP MUST reset the
            //# connection.
            // Actor/condition: TCP endpoint; selected blind-attack mitigation.
            //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
            //= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
            //# 3) If the RST bit is set and the sequence number does not exactly
            //# match the next expected sequence value, yet is within the current
            //# receive window (RCV.NXT < SEG.SEQ < RCV.NXT+RCV.WND), TCP MUST
            //# send an acknowledgment (challenge ACK):
            // Actor/condition: TCP endpoint; selected blind-attack mitigation.
            //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
            //= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
            //# After sending the challenge ACK, TCP MUST drop the unacceptable
            //# segment and stop processing the incoming packet further.
            // Actor/condition: TCP endpoint; selected blind-attack mitigation.
            //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
            //= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
            //# In all other cases, where
            //# the SEQ-field does not match and is outside the window, the receiver
            //# MUST silently discard the segment.
            // Actor/condition: TCP endpoint; selected blind-attack mitigation.
            //= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
            //= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
            //# Upon receipt of a valid RST, the local TCP
            //# endpoint MUST terminate its connection.
            // Actor/condition: TCP endpoint; selected blind-attack mitigation.
            //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
            //= reason=This is the operative replacement list, not the preceding historical RFC793 rule. State matrix asserts outside-window RST does not schedule ACK or mutate state; verified erratum 4845 corrects only the historical list inequality.
            //# 1) If the RST bit is set and the sequence number is outside the current receive window, silently drop the segment.
            // Actor/condition: TCP endpoint; replacement RST mitigation, outside window.
            // RST validation uses SEG.SEQ, never the end of accompanying text.
            seq == next || seq.in_window(next, window) == Some(true)
        } else if window == 0 {
            // Even when accompanying text has no receive credit, exact-sequence
            // ACK/RST/URG controls must still be processed (RFC 9293 MUST-66).
            seq == next && (len == 0 || h.flags & (ACK | RST | URG) != 0)
        } else if len == 0 {
            seq.in_window(next, window) == Some(true)
        } else {
            len < 1 << 31
                && window != 0
                && (seq.in_window(next, window) == Some(true)
                    || seq.wrapping_add(len as u32 - 1).in_window(next, window) == Some(true))
        };
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
        //= reason=Ordinary shared acceptability check follows PAWS; outside-window old-data D-SACK path reports evidence without admitting text or metadata.
        //# R2)  If the segment is outside the window, reject it (normal TCP
        //# processing).
        if !acceptable {
            // Old text is not admitted, but a validated duplicate may be
            // reported without accepting its ACK/window/metadata (RFC 2883).
            if self.sack_send
                && self.synchronized()
                && h.flags & (ACK | RST | SYN) == ACK
                && !segment.payload.is_empty()
                && segment.payload.len() < 1usize << 31
                && next.after(seq)
                && next.at_or_after(seq.wrapping_add(segment.payload.len() as u32))
                && self.snd_nxt.at_or_after(ack)
                && ack.at_or_after(
                    self.snd_una
                        .wrapping_add(0u32.wrapping_sub(self.max_snd_wnd)),
                )
            {
                self.receive.record_duplicate(seq, segment.payload.len());
                self.sack_omit = false;
            }
            if h.flags & RST == 0 {
                // A repeated handshake SYN is answered again, not discarded.
                if self.handshake_pending() && h.flags & SYN != 0 && self.cold.irs == Some(seq) {
                    self.syn_pending = true;
                    return Ok(());
                }
                self.immediate_ack();
            }
            self.dropped = Some(if h.flags & RST != 0 {
                DropReason::TcpReset
            } else if window == 0 && seq == next && len != 0 {
                DropReason::TcpZeroWindow
            } else if !segment.payload.is_empty() && seq.wrapping_add(len as u32) == next {
                // A retransmission of text ending at RCV.NXT, which Linux
                // takes in (tcp_sequence checks against rcv_wup) and drops
                // in tcp_data_queue.
                DropReason::TcpOldData
            } else if next.at_or_after(seq.wrapping_add(len as u32)) {
                DropReason::TcpOldSequence
            } else {
                DropReason::TcpInvalidSequence
            });
            return Ok(());
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
        //# TCP implementations SHOULD allow a received RST segment to include data
        //# (SHLD-2).
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# 3) If the RST bit is set and the sequence number does not exactly match the
        //# next expected sequence value, yet is within the current receive window, TCP
        //# endpoints MUST send an acknowledgment (challenge ACK):
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# After sending the challenge ACK, TCP endpoints MUST drop the unacceptable
        //# segment and stop processing the incoming packet further.
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# 2)  If the RST bit is set and the sequence number exactly
        //# matches the next expected sequence number (RCV.NXT), then
        //# TCP endpoints MUST reset the connection in the manner
        //# prescribed below according to the connection state.
        if h.flags & RST != 0 {
            if seq == next {
                self.cold.fast_open_peer_reset = self.handshake_pending() && self.cold.fast_open_early;
                self.refresh_work |= self.cold.fast_open_peer_reset;
                // Preserve earlier path-failure evidence without adding any for RST.
                let passive =
                    self.handshake_pending() && self.cold.passive_open && !self.cold.fast_open_early;
                self.terminal(CloseReason::Reset);
                if passive {
                    self.events.clear();
                }
            } else {
                self.challenge_ack();
                self.dropped = Some(DropReason::TcpReset);
            }
            return Ok(());
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# RFC 5961 recommends that in
        //# these synchronized states, if the SYN bit is set,
        //# irrespective of the sequence number, TCP endpoints MUST send
        //# a "challenge ACK" to the remote peer:
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# o  After sending the acknowledgment, TCP implementations MUST
        //# drop the unacceptable segment and stop processing further.
        if h.flags & SYN != 0 {
            if self.handshake_pending() && self.cold.passive_open {
                // Ordinary unaccepted children close silently; authenticated
                // early children may already be application-owned.
                self.terminal(CloseReason::Reset);
                if !self.cold.fast_open_early {
                    self.events.clear();
                }
            } else {
                self.challenge_ack();
            }
            self.dropped = Some(DropReason::TcpInvalidSyn);
            return Ok(());
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# if the ACK bit is off, drop the segment and return
        if h.flags & ACK == 0 {
            self.dropped = Some(DropReason::TcpFlags);
            return Ok(());
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# o RFC 5961 [9], Section 5 describes a potential blind data injection attack,
        //# and mitigation that implementations MAY choose to include (MAY-12).
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# TCP stacks that implement RFC 5961 MUST add an input check that the ACK
        //# value is acceptable only if it is in the range of ((SND.UNA - MAX.SND.WND)
        //# =< SEG.ACK =< SND.NXT).
        //= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
        //= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
        //# The mitigations suggested in this document
        //# SHOULD be implemented in devices that regularly need to maintain TCP
        //# connections of the kind most vulnerable to the attacks described in
        //# this document.
        // Actor/condition: TCP endpoint; selected blind-attack mitigation.
        //= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
        //= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
        //# These mitigations
        //# MAY be implemented in other cases.
        // Actor/condition: TCP endpoint; selected blind-attack mitigation.
        //= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
        //= reason=Selected DATA/FIN mitigation: inclusive serial ACK bounds, adjacent rejection, challenge fields and no receive/URG/FIN/window/send/timer effects are asserted. RST/SYN state validation remains prior to ordinary ACK/data handling.
        //# All TCP stacks MAY implement the following mitigation.
        // Actor/condition: TCP endpoint; ACK-bearing segments after state/control validation.
        //= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
        //= reason=Selected DATA/FIN mitigation: inclusive serial ACK bounds, adjacent rejection, challenge fields and no receive/URG/FIN/window/send/timer effects are asserted. RST/SYN state validation remains prior to ordinary ACK/data handling.
        //# TCP stacks
        //# that implement this mitigation MUST add an additional input check to
        //# any incoming segment.
        // Actor/condition: TCP endpoint; ACK-bearing segments after state/control validation.
        //= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
        //= reason=Selected DATA/FIN mitigation: inclusive serial ACK bounds, adjacent rejection, challenge fields and no receive/URG/FIN/window/send/timer effects are asserted. RST/SYN state validation remains prior to ordinary ACK/data handling.
        //# All incoming segments whose ACK value doesn't satisfy the
        //# above condition MUST be discarded and an ACK sent back.
        // Actor/condition: TCP endpoint; ACK-bearing segments after state/control validation.
        //= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
        //= reason=Inclusive lower/upper bounds, adjacent invalid values and modular wrap are explicitly asserted.
        //# The ACK value is considered acceptable only if it is in the range of ((SND.UNA - MAX.SND.WND) <= SEG.ACK <= SND.NXT).
        // Actor/condition: TCP endpoint; selected ACK bound mitigation.
        let oldest_ack = self
            .snd_una
            .wrapping_add(0u32.wrapping_sub(self.max_snd_wnd));
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# All incoming segments
        //# whose ACK value doesn't satisfy the above condition MUST be
        //# discarded and an ACK sent back.
        if !self.snd_nxt.at_or_after(ack) || !ack.at_or_after(oldest_ack) {
            self.immediate_ack();
            self.dropped = Some(if self.snd_nxt.at_or_after(ack) {
                DropReason::TcpTooOldAck
            } else {
                DropReason::TcpAckUnsentData
            });
            return Ok(());
        }
        // As Linux's tcp_check_req with tcp_abort_on_overflow off, after the
        // same sequence, PAWS, RST, SYN and ACK checks: the request stays,
        // marked acked, its SYN-ACK retransmits, and the peer's next ACK
        // completes it once accept() made room. Nothing of the segment is
        // taken, neither its timestamp nor its data.
        if self.hold_establishment && self.handshake_pending() && ack.after(self.snd_una) {
            self.dropped = Some(DropReason::TcpListenOverflow);
            return Ok(());
        }
        // TCP sequence and ACK validation must precede timestamp refresh.
        if self.timestamps
            && let Some((value, _)) = segment.options.timestamps
            && (!recent_valid || Seq(value).after(Seq(self.ts_latest)))
        {
            self.ts_latest = value;
        }
        if self.timestamps
            //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
            //= reason=Cross-reference to section 4.3: earliest delayed echo, OOO retained echo and hole-fill replacement use TS.Recent/Last.ACK.sent algorithm.
            //# The exact rules on which TSval MUST be echoed are given in
            //# Section 4.3.
            //= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
            //= reason=TS.Recent updates only for sequence<=Last.ACK.sent and nondecreasing/expired TSval. Existing test asserts delayed earliest echo, unchanged echo across OOO hole, and replacement/frontier advance on hole fill.
            //# Thus,
            //# when delayed ACKs are in use, the receiver SHOULD reply with the
            //# TSval field from the earliest unacknowledged segment.
            //= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
            //= reason=TS.Recent updates only for sequence<=Last.ACK.sent and nondecreasing/expired TSval. Existing test asserts delayed earliest echo, unchanged echo across OOO hole, and replacement/frontier advance on hole fill.
            //# An <ACK> for an out-of-order segment
            //# SHOULD, therefore, contain the timestamp from the most recent
            //# segment that advanced RCV.NXT.
            //= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
            //= reason=TS.Recent updates only for sequence<=Last.ACK.sent and nondecreasing/expired TSval. Existing test asserts delayed earliest echo, unchanged echo across OOO hole, and replacement/frontier advance on hole fill.
            //# Thus, the timestamp from the
            //# latest segment (which filled the hole) MUST be echoed.
            //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
            //= reason=Valid TS.Recent uses modular serial nondecrease; expiry explicitly invalidates old baseline at 2147s; same SYN initializes it.
            //# The choice of incoming timestamps to be saved for this comparison
            //# MUST guarantee a value that is monotonically non-decreasing.
            //= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
            //= reason=Synchronized valid baseline uses serial timestamp comparison and last ACK sequence gate; expired baseline handled by section5.5 exception to stale test.
            //# SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent
            //#
            //# then SEG.TSval is copied to TS.Recent; otherwise, it is ignored.
            //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
            //= reason=Accepted synchronized non-RST traffic uses serial nondecrease and last successful ACK gate; expired baseline is separate section5.5 path.
            //# R3)  If an arriving segment satisfies SEG.TSval >= TS.Recent and
            //# SEG.SEQ <= Last.ACK.sent (see Section 4.3), then record its
            //# timestamp in TS.Recent.
            && self.last_ack_sent.at_or_after(seq)
            && let Some((value, _)) = segment.options.timestamps
            && (!recent_valid || Seq(value).at_or_after(Seq(self.ts_recent)))
        {
            self.ts_recent = value;
            self.ts_recent_at = now;
        }
        let response_handshake = self.handshake_pending()
            && self.cold.passive_open
            && self.cold.fast_open_early
            && self.data_flight() != 0;
        let split_response_ack = response_handshake && ack.after(self.cold.iss.wrapping_add(1));
        if response_handshake {
            // This wire ACK may be processed as SYN then payload internally.
            // Preserve its actual cumulative advance for RFC6582 section4.1.
            self.congestion.observe_ack_advance(self.snd_una, ack);
        }
        if self.handshake_pending() {
            if !ack.after(self.snd_una) {
                self.pending_rst = Some((ack, false));
                self.cold.reset_echo = segment.options.timestamps.map(|ts| ts.0);
                self.cold.reset_reply = true;
                self.dropped = Some(DropReason::TcpInvalidAckSequence);
                return Ok(());
            }
            // Leave response delivery for the normal ACK/SACK/PRR snapshot below.
            self.accept_ack(
                pool,
                if split_response_ack {
                    self.cold.iss.wrapping_add(1)
                } else {
                    ack
                },
                false,
                segment.options.timestamps.map(|ts| ts.1),
                self.snd_wnd,
                split_response_ack,
                0,
            );
            self.establish(pool);
        }
        if self.state == State::TimeWait {
            return Ok(());
        }
        self.input_connected::<false>(
            pool,
            now,
            traffic_class,
            segment,
            response_handshake,
            window,
            None,
        );
        Ok(())
    }

    fn input_connected<const IN_ORDER: bool>(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
        response_handshake: bool,
        window: u32,
        backing: Option<&mut Option<crate::RxFrame>>,
    ) {
        let h = segment.header;
        let seq = Seq(h.sequence);
        let ack = Seq(h.acknowledgment);
        self.accepted_metadata = true;
        self.last_received = now;
        if self.keepalive_active() && self.cold.keepalive.is_some() {
            self.cold.keepalive_probes = 0;
            self.keepalive_pending = false;
            self.keepalive_deadline = None;
        }
        debug_assert!(!IN_ORDER || (!response_handshake && h.flags & !PSH == ACK));
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=Negotiated receive commitment gates CE handling after sequence/control/ACK validation, including exact-sequence zero-window probes without receive credit. Tests cover normal CE, repeated feedback, fallback commitment, invalid packets and ECN-off receive.
        //# * If a host has sent at least one ECN-setup SYN or ECN-setup SYN-
        //# ACK packet, and has received no non-ECN-setup SYN or non-ECN-
        //# setup SYN-ACK packet, then if that host receives TCP data
        //# packets with ECT and CE codepoints set in the IP header, then
        //# that host MUST process these packets as specified for an ECN-
        //# capable connection.
        // Actor/condition: TCP receiver; sent setup and received no plain setup; ECN data received.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
        //= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
        //# This document specifies ECN-capable TCP implementations MUST NOT set
        //# either ECT codepoint (ECT(0) or ECT(1)) in the IP header for
        //# retransmitted data packets, and that the TCP data receiver SHOULD
        //# ignore the ECN field on arriving data packets that are outside of the
        //# receiver's current window.
        // Actor/condition: TCP sender and receiver; retransmitted data output and out-of-window received data.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
        //= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
        //# To prevent such a denial-of-service attack, we
        //# specify that a legitimate TCP data sender MUST NOT set an ECT
        //# codepoint on retransmitted data packets, and that the TCP data
        //# receiver SHOULD ignore the CE codepoint on out-of-window packets.
        // Actor/condition: TCP sender and receiver; retransmitted data output and out-of-window received data.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=Explicit receive commitment assertion after delayed setup SYN-ACK and local plain-SYN fallback; sender no longer sets ECT, receiver still latches CE.
        //# However, the commitment to respond appropriately to incoming packets with the CE codepoint set remains even if the TCP sender in a later transmission, within this TCP connection, sends a SYN packet without ECE and CWR set.
        // Actor/condition: TCP endpoint; ECN setup followed by local plain-SYN fallback.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
        //= reason=Receive CE latch survives to the next ACK; two-packet aggregate tests mark either first or second segment, assert cumulative coverage of both and ECE, and contrast ECN-off. Immediate ACK scheduling on CE is retained.
        //# When TCP receives a CE data packet at the destination end-system, the TCP data receiver sets the ECN-Echo flag in the TCP header of the subsequent ACK packet. If there is any ACK withholding implemented, as in current "delayed-ACK" TCP implementations where the TCP receiver can send an ACK for two arriving data packets, then the ECN-Echo flag in the ACK packet will be set to '1' if the CE codepoint is set in any of the data packets being acknowledged. That is, if any of the received data packets are CE packets, then the returning ACK has the ECN-Echo flag set.
        // Actor/condition: TCP endpoint; CE data including delayed-ACK aggregation.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
        //= reason=Dropped feedback/repeated echo, unmarked CWR clearing, subsequent CE and CE-marked CWR assertions establish latch behavior. Erratum 3639 clarifies CWR-before-CE; reordered older CWR is guarded by CE epoch sequence.
        //# After a TCP receiver sends an ACK packet with the ECN-Echo bit set, that TCP receiver continues to set the ECN-Echo flag in all the ACK packets it sends (whether they acknowledge CE data packets or non-CE data packets) until it receives a CWR packet (a packet with the CWR flag set). After the receipt of the CWR packet, acknowledgments for subsequent non-CE data packets do not have the ECN-Echo flag set.
        // Actor/condition: TCP endpoint; echo persistence until CWR and later CE.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=ECN-off CE/ECT receive tests now prove no implicit enablement or echo; negotiated exact-sequence probes explicitly honor section 6.1.6. Sender Not-ECT outputs are asserted. A receiver cannot recover an overwritten original Not-ECT from CE alone, so universal per-packet ignore applicability is not proven. Rejected errata 3636/3680 do not waive the original text; retain this unresolved interpretation/evidence obligation.
        //# If the TCP connection does not wish to use ECN notification for a particular packet, the sending TCP sets the ECN codepoint to not-ECT, and the TCP receiver ignores the CE codepoint in the received packet.
        // Actor/condition: TCP endpoint; packet not sent as ECN-capable.
        // ECN never bypasses sequence, RST/SYN, or ACK-range validation.
        // Old ACKs cannot signal sender congestion, but their accepted duplex
        // data still carries receive-side CE/CWR (RFC 3168 section 6.1.3).
        let ece = self.ecn_feedback()
            && !IN_ORDER
            && h.flags & ECE != 0
            && ack.at_or_after(self.snd_una);
        if (!IN_ORDER || traffic_class & 3 == 3) && self.ecn_feedback() {
            if !IN_ORDER
                && h.flags & CWR != 0
                && self.cold.ecn_ce_end.is_none_or(|end| seq.at_or_after(end))
            {
                self.ecn_echo = false;
                self.cold.ecn_ce_end = None;
            }
            //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.6
            //= reason=Validated exact-sequence zero-window ACK probes latch CE and return ECE without admitting payload or granting receive credit; boundary tests assert invalid sequence/ACK rejection, ECN-off, failed output and unchanged receive stream. Sender probes remain Not-ECT without CWR.
            //# Therefore, if
            //# a window probe arrives with the CE codepoint set, then the receiver
            //# SHOULD respond to the ECN indications.
            if traffic_class & 3 == 3 && !segment.payload.is_empty() {
                self.ecn_echo = true;
                // Exact-sequence zero-window controls passed validation above;
                // echo CE without accepting the probe's byte or receive credit.
                let end = seq.wrapping_add(if window == 0 {
                    0
                } else {
                    segment.payload.len() as u32
                });
                if self.cold.ecn_ce_end.is_none_or(|old| end.after(old)) {
                    self.cold.ecn_ce_end = Some(end);
                }
                self.immediate_ack();
            }
        }
        let advancing = ack.after(self.snd_una);
        if !self.process_ack::<IN_ORDER>(pool, segment, ece, response_handshake, advancing) {
            return;
        }
        self.receive_text::<IN_ORDER>(seq, segment, window, backing);
        // MSG_MORE is a per-call hint, unlike persistent TCP_CORK. Linux's
        // ACK-driven output uses socket Nagle policy, releasing a MORE tail
        // without inventing PUSH: once Nagle (Minshall) no longer holds it.
        if advancing && self.more && !self.cork && (!self.nagle || !self.minshall_check()) {
            self.release_corked();
        }
        self.arm_work_with_probe(advancing);
    }

    // Returns whether the connection can still receive the segment's text.
    #[inline]
    fn process_ack<const IN_ORDER: bool>(
        &mut self,
        pool: &mut TxPool,
        segment: &Segment<'_>,
        ece: bool,
        response_handshake: bool,
        advancing: bool,
    ) -> bool {
        let h = segment.header;
        let now = self.now;
        let seq = Seq(h.sequence);
        let ack = Seq(h.acknowledgment);
        let high = self.snd_nxt;
        let old_window = self.snd_wnd;
        // Compute the existing WL1/WL2 admission once. CUBIC needs the
        // accepted receive window before cumulative ACK growth; commit it
        // below at the existing transactional window-update boundary.
        let window_update = ack.at_or_after(self.snd_una)
            && (seq.after(self.wl1) || seq == self.wl1 && ack.at_or_after(self.wl2));
        let was_blocked = old_window == 0 || self.flight() > old_window;
        let new_window = u32::from(h.window) << if self.scaling { self.peer_scale } else { 0 };
        let send_window = if window_update { new_window } else { old_window };
        if advancing {
            self.tlp_pending = false;
        }
        // A forward ACK on a flight with neither holes nor congestion
        // feedback only retires data and grants ordinary congestion credit.
        // A nonadvancing ACK carrying data supplies no duplicate-ACK signal.
        let drained = ack == high;
        if (IN_ORDER || self.state == State::Established && !response_handshake && !ece)
            && !segment.carries_sack()
            && (!self.slow_path || self.leave_slow_path())
            && let Some(admitted) = self.rack.in_order_ack(
                self.snd_una,
                ack,
                high,
                advancing,
                !segment.payload.is_empty(),
            )
        {
            // An invalid ledger holds no entry, so in_order_ack refuses it.
            debug_assert!(self.in_order_state());
            self.scoreboard.acknowledge_empty(ack);
            if advancing {
                let echo = segment.options.timestamps.map(|ts| ts.1);
                self.rack.acknowledge_in_order(
                    admitted,
                    ack,
                    high,
                    &mut self.scoreboard,
                    now,
                    echo.map(|ts| ts.wrapping_sub(self.timestamp_offset)),
                    self.timestamps.then_some(self.config.timestamp_granularity),
                    self.mss as u32,
                    false,
                );
                if drained {
                    self.accept_ack_inner::<true>(pool, ack, false, echo, send_window, false, 0);
                } else {
                    self.accept_ack(pool, ack, false, echo, send_window, false, 0);
                }
            } else {
                self.congestion.observe_ack(ack);
                debug_assert_eq!(admitted.count(), 0);
                self.rack.acknowledge_unchanged(ack, &mut self.scoreboard);
                self.reset_limited_transmit();
                self.congestion.reset_duplicate_acks();
            }
            if window_update {
                // Admission proved that ACK is the surviving cumulative edge.
                let blocked = was_blocked || high.distance_from(ack) > new_window;
                self.apply_send_window(seq, ack, new_window, blocked);
            }
            debug_assert!(!drained || self.rack.empty_valid());
            self.rack.deadline = None;
            return true;
        }
        self.congestion.observe_ack(ack);
        self.process_recovery_ack(
            pool,
            segment,
            ece,
            response_handshake,
            advancing,
            AckWindow {
                prior: old_window,
                offered: new_window,
                update: window_update,
                was_blocked,
            },
        )
    }

    // Whether no connection state keeps an ACK off the in-order path. The
    // sack flags only ever turn on; the rest begin only where slow_path
    // is set.
    fn in_order_state(&self) -> bool {
        self.cold.fin_sequence.is_none()
            && self.rack_enabled()
            && self.scoreboard.is_empty()
            && self.sack_recovery.is_none()
            && self.sack_post_rto.is_none()
            && self.prr.is_none()
            && !self.congestion.in_recovery()
            && self.congestion.ecn_prr_end().is_none()
            && self.cold.ecn_backoff.is_none()
            && self.ecn_pause.is_none()
            && self.cold.tlp_flight.is_none()
            && self.cold.tlp_end.is_none()
    }

    // Clears slow_path once in_order_state holds. SACK splits, refused
    // only on the slow path, are counted for the refresh here.
    #[cold]
    #[inline(never)]
    fn leave_slow_path(&mut self) -> bool {
        if !self.in_order_state() {
            return false;
        }
        self.slow_path = false;
        self.refresh_work |= self.rack.split_refusals != 0;
        true
    }

    #[inline(never)]
    fn process_recovery_ack(
        &mut self,
        pool: &mut TxPool,
        segment: &Segment<'_>,
        ece: bool,
        response_handshake: bool,
        advancing: bool,
        window: AckWindow,
    ) -> bool {
        self.slow_path = true;
        let h = segment.header;
        let now = self.now;
        let seq = Seq(h.sequence);
        let ack = Seq(h.acknowledgment);
        let AckWindow {
            prior: old_window,
            offered: new_window,
            update: window_update,
            was_blocked,
        } = window;
        let send_window = if window_update { new_window } else { old_window };
        let prr_window_before = self.prr.map(|_| self.congestion.cwnd());
        let ecn_one = ece
            && self.flight() != 0
            && (if self.congestion.ecn_prr_end().is_some() {
                self.congestion.unsuppressed_cwnd()
            } else {
                self.congestion.cwnd()
            }) <= self.mss as u32
            && self.cold.ecn_backoff.is_none_or(|(end, _)| ack.after(end));
        // A duplicate or reordered no-ECE ACK does not prove congestion ended.
        // Require new cumulative data delivery beyond the last marked flight.
        if advancing
            && !ece
            && self.data_flight() != 0
            && self.cold.ecn_backoff.is_some_and(|(end, _)| ack.after(end))
        {
            self.cold.ecn_backoff = None;
        }
        let ecn_reduced = ece
            && self.flight() != 0
            && self
                .congestion
                .on_ecn(ack, self.data_flight(), self.snd_nxt);
        if ecn_reduced {
            self.ecn_cwr_pending = true;
            self.cold.growth_dupack_bytes = 0;
            self.reset_limited_transmit();
        }
        // Snapshot before ACK removal; start only after old loss recovery exits
        // and this ACK's loss detection runs. ECE never fabricates lost bytes.
        let ecn_prr_entry = (ecn_reduced
            && self.config.congestion_algorithm == CongestionAlgorithm::Cubic
            && self.config.prr
            && self.rack.valid())
        .then(|| {
            (
                self.snd_nxt,
                self.prr_unsacked(),
                self.congestion.unsuppressed_cwnd(),
                self.mss as u32,
            )
        });
        let ecn_prr_was_active = self.congestion.ecn_prr_end().is_some();
        // Snapshot before this ACK: if it enters recovery, its entire current
        // delta belongs to the new epoch. Timer entry has no current ACK.
        let prr_was_active = self.prr.is_some();
        let ordinary_prr = prr_was_active && !ecn_prr_was_active && self.sack_recovery.is_none();
        let mut further_loss = false;
        let unacked_before = self.rack.diagnostic_packet_counts().unacked;
        let unsacked_before = self.prr_unsacked();
        let mut dsack = false;
        let mut reo_grew = false;
        let tlp_flight = self.data_flight();
        let had_sack_advice = !self.scoreboard.is_empty();
        //= https://www.rfc-editor.org/rfc/rfc3042#section-2
        //= reason=Scoreboard update must add previously unknown sent bytes without overflow. Empty/repeated SACK grants no new credit; fresh SACK including duplex ACK is asserted by sack_limited_transmit_requires_new_evidence_including_duplex_ack.
        //# Note: If the connection is using selective acknowledgments [RFC2018], the data sender MUST
        //# NOT send new segments in response to duplicate ACKs that contain no new SACK information,
        //# as a misbehaving receiver can generate such ACKs to trigger inappropriate transmission of
        //# data segments.
        // RFC5961 ACK bounds were checked above. A reordered ACK may carry
        // fresh SACK evidence, but cannot move the cumulative edge backwards.
        let live_ack = if advancing { ack } else { self.snd_una };
        let sack_allowed =
            self.sack_receive && self.cold.sack_fallback.is_none_or(|end| ack.at_or_after(end));
        // Snapshot before SACK/cumulative retirement removes earlier delivery.
        // SYN/FIN sequence space never contributes data growth credit.
        let growth_discount = if advancing {
            self.ack_growth_discount(ack, sack_allowed)
        } else {
            0
        };
        // Per-input ledger sample: SACK fallback may skip acknowledge entirely.
        // Never let a prior ACK's candidate leak into startup or RTO sampling.
        self.rack.ack_sample = None;
        let sack_evidence = if sack_allowed {
            // Only blocks can SACK bytes inside the PTB bounds.
            let ptb_sack = if segment.carries_sack() {
                self.ptb_sack_candidates(&segment.options.sack_blocks)
            } else {
                [None; 4]
            };
            let update = self.scoreboard.update_with_packet_ack(
                live_ack,
                ack,
                self.data_high(),
                &segment.options.sack_blocks,
            );
            dsack = update.dsack;
            self.cold.loss_events.dsack_received += u64::from(update.dsack);
            self.refresh_work |= update.dsack;
            if update.overflow {
                // SACK advice exhaustion disables inference, never timestamp
                // retention: normal RTO still needs each latest wire boundary.
                self.rack.deadline = None;
                self.congestion.end_ecn_prr();
                self.prr = None;
                let boundary = self.data_high();
                self.cold.sack_fallback = Some(boundary);
                self.sack_guard = Some(boundary);
                self.sack_recovery = None;
                self.sack_post_rto = None;
                self.congestion.cancel_sack_recovery();
                self.reset_limited_transmit();
            }
            let bound = self.split_bound();
            self.rack.acknowledge_within(
                live_ack,
                self.data_high(),
                &mut self.scoreboard,
                now,
                segment
                    .options
                    .timestamps
                    .map(|ts| ts.1.wrapping_sub(self.timestamp_offset)),
                self.timestamps.then_some(self.config.timestamp_granularity),
                self.mss as u32,
                update.dsack,
                bound,
            );
            self.refresh_work |= self.rack.split_refusals != 0;
            reo_grew = self.rack.reo_grew;
            if update.newly_sacked != 0 {
                self.ptb_sacked(&ptb_sack);
            }
            // Capacity backing preserves timestamp splits. Advice fallback
            // cannot retain a PRR epoch based on the discarded scoreboard.
            if !self.rack.valid() {
                self.congestion.end_ecn_prr();
                self.prr = None;
            }
            if !self.rack_enabled() {
                further_loss |= self
                    .rack
                    .mark_scoreboard_losses(&self.scoreboard, self.mss as u32);
                if let Some((start, _)) = self.rack.lowest_lost(self.mss as u32) {
                    self.note_probe_loss(start, self.rack.packet_counts().lost > 1);
                }
            }
            if !advancing
                && !response_handshake
                && let Some(sample) = self.rack.ack_sample
            {
                if self.congestion.has_hystart() {
                    self.congestion.observe_startup_ack(
                        live_ack,
                        crate::hystart::StartupAck {
                            rtt: Some(sample),
                            snd_nxt: self.snd_nxt,
                            paced: self.pacing_enabled(),
                        },
                    );
                }
                if self.rack_enabled() {
                    self.update_rtt(sample);
                }
            }
            update.newly_sacked != 0 && !update.overflow
        } else {
            false
        };
        let tlp_loss_start = self.cold.tlp_end.map(|(start, _, _)| start);
        let tlp_repaired = self.tlp_ack(
            ack,
            advancing,
            dsack,
            &segment.options.sack_blocks,
            segment.payload.is_empty()
                && h.flags & FIN == 0
                && ack == self.snd_una
                && old_window == new_window,
        );
        // RFC 8985 section 7.4.2: an ACK beyond a retransmitted probe without
        // duplicate-delivery evidence needs the same loss/ECN epoch guards as
        // fast recovery, but no retransmission (the probe repaired the loss).
        self.cold.loss_events.loss_probe_recoveries += u64::from(tlp_repaired);
        self.refresh_work |= tlp_repaired;
        let tlp_reduced =
            tlp_repaired && self.congestion.on_tlp_repair(ack, tlp_flight, self.snd_nxt);
        if tlp_reduced {
            if let Some(start) = tlp_loss_start {
                self.note_iw_loss(start);
            }
            self.ecn_cwr_pending |= self.ecn_feedback();
        }
        self.cancel_divergent_ecn_prr();
        let was_rto_recovery = self.sack_post_rto.is_some();
        let mut recovery_exited = false;
        if advancing {
            // Do not grow cwnd on the ACK that just triggered a loss reduction.
            self.accept_ack(
                pool,
                ack,
                ece || tlp_reduced,
                segment.options.timestamps.map(|ts| ts.1),
                send_window,
                response_handshake,
                growth_discount,
            );
        }
        if self
            .congestion
            .ecn_prr_end()
            .is_some_and(|end| self.snd_una.at_or_after(end))
        {
            self.congestion.complete_prr();
            self.prr = None;
        }
        if let Some(mut recovery) = self.sack_recovery {
            if self.snd_una.at_or_after(recovery.recovery_point) {
                if self.prr.is_some() {
                    self.congestion.complete_prr();
                }
                self.sack_recovery = None;
                self.congestion.end_ecn_prr();
                self.prr = None;
                recovery_exited = true;
            } else {
                recovery.pipe = self.recovery_pipe(recovery.high_rxt);
                self.sack_recovery = Some(recovery);
            }
        }
        if ordinary_prr && !self.congestion.in_fast_recovery() {
            self.congestion.complete_prr();
            self.congestion.end_ecn_prr();
            self.prr = None;
            recovery_exited = true;
        }
        if recovery_exited || was_rto_recovery && self.sack_post_rto.is_none() {
            self.rack.recovery_exit(reo_grew);
        }
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
        //= reason=One-MSS ECE rate reduction: existing assertion proves no fresh output before RTO-length pause and output at expiry, not merely an MSS cwnd floor.
        //# Therefore, the sending TCP MUST reset the
        //# retransmit timer on receiving the ECN-Echo packet when the congestion
        //# window is one.
        // Actor/condition: TCP sender; accepted ECE at one-MSS cwnd.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
        //= reason=Existing assertion blocks fresh output until RTO-length pause deadline and permits fresh ECT/CWR output at expiry.
        //# The sending TCP will then be able to send a new packet only when the retransmit timer expires.
        // Actor/condition: TCP endpoint; ECE at one-MSS cwnd.
        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
        //= reason=Shared ECN rate control retains an independent interval across RTT samples and pause expiry; serial flight boundaries prevent repeated feedback from doubling or postponing the same pause.
        //# If congestion events indicated by ECN-Echo ACKs persist,
        //# a sender with a _cwnd_ of 1 SMSS MUST reduce its sending rate even
        //# further.
        //= https://www.rfc-editor.org/rfc/rfc9438#section-5.5
        //= reason=Successive distinct marked one-MSS flights double the send interval up to the existing 60-second timer cap in caller units. Only advancing no-ECE delivery beyond the marked flight resets persistence; loss backoff remains independent.
        //# CUBIC also satisfies the "full backoff" requirement as described in
        //# [RFC5033].  After reducing the sending rate to one packet per RTT in
        //# response to congestion events detected by ECN-Echo ACKs, CUBIC then
        //# exponentially increases the transmission timer for each packet
        //# retransmission while congestion persists.
        if ecn_one {
            let interval = self
                .cold.ecn_backoff
                .map_or(self.rto(), |(_, interval)| {
                    interval.saturating_mul(2).max(self.rto())
                })
                .min(self.config.timebase.ticks_from_us(60_000_000));
            self.cold.ecn_backoff = Some((self.snd_nxt, interval));
            self.ecn_pause = Some(now.saturating_add(interval));
            self.rare_timers.set(true);
            // PTO must not clock out another packet during the ECN pause.
            self.reset_tlp();
        }
        // Partial advancing ACKs may restart the ordinary RTO earlier, but
        // cannot shorten the current ECN pause or postpone it on duplicates.
        if let Some(deadline) = self.ecn_pause
            && self.flight() != 0
        {
            self.rto_deadline = Some(self.rto_deadline.map_or(deadline, |rto| rto.max(deadline)));
        }
        if self.state == State::Closed || self.state == State::TimeWait {
            return false;
        }
        if window_update {
            let blocked = was_blocked || self.flight() > new_window;
            self.apply_send_window(seq, ack, new_window, blocked);
        }
        // Permission to receive SACK is directional, not proof that this
        // peer supplies it. Retained advice keeps RFC6675 active across ACKs
        // without a SACK option; absent advice use ordinary loss inference.
        let duplicate = !advancing
            && ack == self.snd_una
            && self.data_flight() != 0
            && segment.payload.is_empty()
            && h.flags & FIN == 0
            && self.snd_wnd == old_window
            && self.snd_wnd != 0;
        if duplicate
            && !self.sack_receive
            && !ece
            && !self.congestion.in_recovery()
            && self.prr.is_none()
            && self.config.congestion_algorithm == CongestionAlgorithm::Cubic
        {
            // Duplicate ACKs are only bounded evidence of delivery. They grant
            // no cwnd growth; their estimates discount later cumulative growth.
            self.cold.growth_dupack_bytes = self
                .cold.growth_dupack_bytes
                .saturating_add(self.mss as u32)
                .min(self.data_flight());
        }
        // SACK evidence first: an ACK with none and no advice held (the
        // common case) tests nothing else.
        if (!self.scoreboard.is_empty()
            || self.sack_recovery.is_some()
            || segment.carries_sack())
            && self.sack_recovery_enabled()
            && !self.congestion.in_fast_recovery()
        {
            if sack_evidence && self.sack_recovery.is_none() {
                if !had_sack_advice {
                    // Fresh SACK starts the RFC6675 evidence counter, not an
                    // accumulation of earlier bare duplicate ACKs.
                    self.duplicate_acks = 0;
                    self.congestion.reset_duplicate_acks();
                }
                self.duplicate_acks = self.duplicate_acks.saturating_add(1);
                self.limited_pending = self.duplicate_acks <= 2 && self.sack_guard.is_none();
                if !self.rack_enabled()
                    && (self.duplicate_acks >= 3
                        || self.scoreboard.is_lost(self.snd_una, self.mss as u32))
                {
                    self.rack
                        .mark_scoreboard_losses(&self.scoreboard, self.mss as u32);
                    self.note_probe_loss(self.snd_una, self.rack.packet_counts().lost > 1);
                    self.start_sack_recovery();
                }
            }
        } else if duplicate {
            self.duplicate_acks = self.duplicate_acks.saturating_add(1);
            //= https://www.rfc-editor.org/rfc/rfc3042#section-2
            //= reason=Non-SACK first two consecutive duplicates grant fresh output; advancing/ineligible ACKs reset the epoch. Wire tests assert fresh sequence, one packet per grant, cwnd invariance, and denial with exhausted window or queue. Negotiated SACK uses RFC6675 SetPipe, not a claim of one output packet per SACK ACK.
            //# When a TCP sender has previously unsent data queued for transmission it SHOULD use the
            //# Limited Transmit algorithm, which calls for a TCP sender to transmit new data upon the
            //# arrival of the first two consecutive duplicate ACKs when the following conditions are
            //# satisfied:
            // RFC 5681 limited transmit: one new segment on each of the first
            // two duplicate ACKs, bounded by cwnd + 2 MSS and the peer window.
            self.limited_pending =
                self.duplicate_acks <= 2 && (!self.sack_receive || sack_evidence);
            if self.duplicate_acks == 3 {
                self.note_probe_loss(self.snd_una, false);
            }
            let probe = self.cold.pmtud.as_ref().and_then(|p| p.eligible_probe_loss());
            if self.congestion.on_duplicate_ack_with_probe(
                ack,
                self.data_flight().saturating_sub(self.limited_sent),
                self.data_high(),
                ece,
                probe,
            ) {
                self.cold.loss_events.reno_recoveries += 1;
                self.refresh_work = true;
                if self.config.prr {
                    let mut prr = Prr::new(self.rack.diagnostic_packet_counts().unacked);
                    if !self.sack_recovery_enabled() {
                        // This ACK's duplicate is its delivery estimate below.
                        prr.include_prior_duplicates(
                            u32::from(self.duplicate_acks).saturating_sub(1),
                        );
                    }
                    self.prr = Some(prr);
                }
                self.note_iw_loss(self.snd_una);
                self.note_probe_loss(self.snd_una, false);
                self.retx_pending = true;
                self.ecn_cwr_pending |= self.ecn_feedback();
                self.limited_pending = false;
            }
        } else if !advancing {
            self.reset_limited_transmit();
            self.congestion.reset_duplicate_acks();
        }
        let (new_response, rack_loss) = self.detect_rack();
        if self.congestion.in_recovery() || self.prr.is_some() || tlp_reduced {
            self.cold.growth_dupack_bytes = 0;
        }
        let ecn_loss_takeover = ecn_prr_was_active
            && self.congestion.ecn_prr_end().is_none()
            && self.congestion.in_recovery();
        let new_response = new_response || ecn_loss_takeover;
        further_loss |= rack_loss;
        let mut started_ecn_prr = false;
        if let Some((end, flight, target, target_mss)) = ecn_prr_entry
            && !self.congestion.in_recovery()
            && self.rack.valid()
            && self.cold.sack_fallback.is_none()
            && self
                .congestion
                .start_ecn_prr(end, self.data_flight(), target, target_mss)
        {
            // The ending ACK is excluded even when it also caused the event.
            if self.snd_una.at_or_after(end) {
                self.congestion.complete_prr();
                self.prr = None;
            } else {
                self.prr = Some(Prr::new(flight));
                started_ecn_prr = true;
            }
        }
        // Outside recovery DeliveredData is deltaUNA, not RACK's detection
        // evidence (which can include SACKs). An ACK entering recovery uses
        // the pre-ACK scoreboard baseline; no earlier ACK is replayed.
        //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
        //= reason=Current entry ACK is processed; ending ACK clears PRR without running its per-ACK steps, before ordinary output. No deferred causative ACK replay; timer/default trace asserts that separately.
        //# On every ACK starting or during fast recovery, excluding the ACK that
        //# concludes a PRR episode, PRR executes the following steps.
        //= https://www.rfc-editor.org/rfc/rfc9937#section-11.2
        //= reason=No PRR outside response; wire matrix asserts ordinary slow start and avoidance. strict_prr_default_timer_entry_and_current_ack_epoch asserts no pre-entry PRR/delivery replay; exit traces assert ordinary reduced-cwnd handoff.
        //# PRR does not modify
        //# the congestion control cwnd increase or decrease mechanisms outside
        //# of congestion control response episodes.
        if let Some(mut prr) = self.prr {
            // Whole packets, as Linux's tcp_newly_delivered: a packet counts
            // once all of it is cumulatively acknowledged or SACKed.
            let sack_accounting = self.sack_recovery_enabled();
            let delivered = if !sack_accounting {
                let cumulative =
                    unacked_before.saturating_sub(self.rack.diagnostic_packet_counts().unacked);
                prr.non_sack_delivery(cumulative, duplicate)
            } else {
                // The drop in unSACKed packets: newly SACKed plus newly
                // cumulatively acknowledged, less those SACKed before.
                unsacked_before.saturating_sub(self.prr_unsacked())
            };
            if sack_accounting && !started_ecn_prr && (!prr_was_active || new_response) {
                prr.include_entry_delivery(delivered);
            }
            if self.sack_recovery.is_none() && self.retx_pending {
                self.rack.mark_head_lost();
            }
            let pipe = if self.sack_recovery.is_none() {
                prr.non_sack_pipe(self.prr_in_flight())
            } else {
                self.prr_in_flight()
            };
            // RFC6675 rescue selection is itself evidence of further loss.
            let rescue_indicated = !self.rack_enabled()
                && self.sack_recovery.is_some_and(|r| {
                    !r.entry_pending
                        && self
                            .next_seg_hole(r.high_rxt, self.mss as u32, false)
                            .is_none()
                        && !(self.send.len() > self.snd_nxt.distance_from(self.send_base) as usize
                            && self.snd_wnd > self.flight()
                            && self.fresh_send_allowance() != 0
                            && self.ecn_pause.is_none_or(|deadline| now >= deadline))
                        && r.rescue_rxt.is_none_or(|end| self.snd_una.after(end))
                        && self
                            .scoreboard
                            .tail_hole(self.snd_una, self.data_high(), self.mss as u32)
                            .is_some()
                });
            //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
            //= reason=In packets, as Linux's tcp_snd_cwnd_set(tp, tcp_packets_in_flight(tp) + sndcnt), kept as bytes of SMSS each; strict_ack independently checks per-ACK window and credit; shrinking nonzero rwnd clips committed output without consuming unsent credit. Normal supported TCP window range is bounded by MAX_WINDOW.
            //# cwnd = inflight + SndCnt
            //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
            //= reason=Advancing ACKs receive the extra packet (Linux FLAG_SND_UNA_ADVANCED && !newly_lost) only when loss detection, pending retransmission and RFC6675 rescue selection indicate no further loss. Real advancing-loss/rescue ACK regressions in connection_output_tests compare the denied bonus against safe advancement and parsed output.
            //# SafeACK = (SND.UNA advances and no further loss indicated)
            let safe_ack = advancing && !further_loss && !self.retx_pending && !rescue_indicated;
            prr.acknowledge(delivered, pipe, self.prr_target(), safe_ack);
            if delivered != 0 {
                self.set_prr_window(pipe, prr);
            } else if !new_response
                && !ecn_reduced
                && let Some(window) = prr_window_before
            {
                // Ordinary Reno/NewReno accounting must not inflate/deflate
                // PRR's window on a zero-delivery ACK (including capped estimates).
                self.congestion.prr_window(window);
            }
            self.prr = Some(prr);
        }
        true
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //# If (SND.WL1 < SEG.SEQ or (SND.WL1 = SEG.SEQ and SND.WL2 =< SEG.ACK)), set
    //# SND.WND <- SEG.WND, set SND.WL1 <- SEG.SEQ, and set SND.WL2 <- SEG.ACK.
    fn apply_send_window(&mut self, seq: Seq, ack: Seq, window: u32, blocked_before_or_after: bool) {
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
        //= reason=Changed WS on established data and ACK is ignored: negotiated shifts and subsequent effective incoming/outgoing windows remain fixed, including zero, nonzero and absent negotiation.
        //# A Window Scale option in a segment
        //# without a SYN bit MUST be ignored.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
        //= reason=Incoming non-SYN SEG.WND is expanded with fixed negotiated peer_scale; raw SYN values stay unscaled.
        //# o  The window field (SEG.WND) in the header of every incoming
        //# segment, with the exception of <SYN> segments, MUST be left-
        //# shifted by Snd.Wind.Shift bits before updating SND.WND:
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
        //= reason=snd_wnd and receive acceptance credit are 32-bit; internal/congestion bytes are not scaled header values.
        //# The scale factor applies only to the window field as transmitted in
        //# the TCP header; each TCP using extended windows will maintain the
        //# window values locally as 32-bit numbers.
        self.send_deadline = None;
        self.snd_wnd = window;
        // Also freeze CUBIC on accepted non-advancing window updates;
        // otherwise a zero-window interval could age the cubic curve.
        self.congestion.on_window_update(self.now, self.snd_wnd);
        //= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
        //= reason=Initial SYN window is unscaled; accepted updates are scaled and monotonically maxed. Scaled growth/shrink/zero history and ACK lower bounds across wrap are asserted.
        //# A new state variable MAX.SND.WND is defined as the largest window that the local sender has ever received from its peer. This window may be scaled to a value larger than 65,535 bytes ([RFC1323]).
        // Actor/condition: TCP endpoint; largest historically received scaled sender window.
        self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
        self.wl1 = seq;
        self.wl2 = ack;
        self.cold.shrink_unanswered_since = None;
        // Only current, acceptable ACK/window feedback proves responsiveness.
        // Old ACKs, stale window updates and rejected controls cannot prolong
        // persist or shrink liveness. Reopening also gets a fresh timeout.
        if blocked_before_or_after {
            self.progress_at = self.now;
            self.persist_unanswered_since = None;
        }
    }

    fn data_high(&self) -> Seq {
        self.cold.fin_sequence.unwrap_or(self.snd_nxt)
    }

    fn ack_growth_discount(&mut self, ack: Seq, sack_allowed: bool) -> u32 {
        let start = self.send_base;
        let end = if ack.after(self.data_high()) {
            self.data_high()
        } else {
            ack
        };
        if !end.after(start) {
            return 0;
        }
        let cumulative = end.distance_from(start);
        let eligible = self.congestion.growth_prefix(start, cumulative);
        if sack_allowed {
            // Only advice inside the actual eligible prefix can discount it.
            // A SACKed tail beyond a historical full flight is irrelevant.
            eligible
                - self
                    .scoreboard
                    .unsacked_bytes(start, start.wrapping_add(eligible))
        } else if !self.sack_receive {
            // Consume estimates by bytes, even on divided ACKs or when growth
            // is disallowed. Unknown delivery positions are treated conservatively.
            let estimated = cumulative.min(self.cold.growth_dupack_bytes);
            self.cold.growth_dupack_bytes -= estimated;
            eligible.min(estimated)
        } else {
            0 // SACK fallback does not invent duplicate-ACK delivery estimates.
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Explicit before-ACK/after-ACK/after-output cwnd invariance for first two ordinary duplicates; sack_limited_transmit_requires_new_evidence_including_duplex_ack asserts SACK invariance and evidence gating separately.
    //# Further, the TCP sender MUST NOT change cwnd to reflect these two segments [RFC3042].
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Actual fourth eligible duplicate grants one fresh SMSS, with sequence and payload assertions; exhausted cwnd and rwnd independently deny further output.
    //# When previously unsent data is available and the new value of cwnd and the receiver's
    //# advertised window allow, a TCP SHOULD send 1*SMSS bytes of previously unsent data.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-2
    //= reason=Integrated outstanding-data, empty-payload, SYN/FIN, cumulative-equality and unchanged/nonzero-window predicate matrix; advancing and data-bearing ACKs reset duplicate count, and the third eligible duplicate repairs current UNA.
    //# DUPLICATE ACKNOWLEDGMENT: An acknowledgment is considered a "duplicate" in the following
    //# algorithms when (a) the receiver of the ACK has outstanding data, (b) the incoming
    //# acknowledgment carries no data, (c) the SYN and FIN bits are both off, (d) the acknowledgment
    //# number is equal to the greatest acknowledgment received on the given connection (TCP.UNA from
    //# [RFC793]) and (e) the advertised window in the incoming acknowledgment equals the advertised
    //# window in the last incoming acknowledgment.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Integrated advancing/ineligible ACK reset trace denies premature retransmission and checks repair sequence at the third eligible duplicate after reset. Initial NewReno guard is separately asserted, not waived as a duplicate-eligibility exception.
    //# The fast retransmit algorithm uses the arrival of 3 duplicate ACKs (as defined in section 2,
    //# without any intervening ACKs which move SND.UNA) as an indication that a segment has been lost.
    //# After receiving 3 duplicate ACKs, TCP performs a retransmission of what appears to be the
    //# missing segment, without waiting for the retransmission timer to expire.
    //= https://www.rfc-editor.org/rfc/rfc3042#section-2
    //= reason=Reset consecutive duplicate/grant state on advancing or ineligible ACKs, ECN/RTO and SACK overflow. duplicate_ack_eligibility_and_intervening_advancement_reset asserts no premature third-ACK repair; outstanding limited_sent retention after partial cumulative ACK is separately RFC5681 evidence.
    //# When a TCP sender has previously unsent data queued for transmission it SHOULD use the
    //# Limited Transmit algorithm, which calls for a TCP sender to transmit new data upon the
    //# arrival of the first two consecutive duplicate ACKs when the following conditions are
    //# satisfied:
    fn reset_limited_transmit(&mut self) {
        self.duplicate_acks = 0;
        self.limited_pending = false;
        self.limited_sent = 0;
        self.limited_end = None;
    }

    // ponytail: one update per causal RTT, not per packet. Fixed RFC6298 weights
    // retain round history even under ACK compression or arbitrarily dense SACKs.
    // RFC6298's many-per-window suggestion trades aliasing for history loss here;
    // use rate-adjusted weights only if per-packet RTO sampling becomes necessary.
    // The ledger keeps in-flight candidates, so output need not rearm a timer.
    fn update_rtt(&mut self, sample: u64) -> bool {
        let sent = self.now.saturating_sub(sample);
        if sent < self.rtt_sample_after {
            return false;
        }
        self.take_rtt(sample);
        true
    }

    fn take_rtt(&mut self, sample: u64) {
        self.rtt.sample(sample);
        self.rtt_sample_after = self.now.saturating_add(u64::from(sample == 0));
        self.tlp_fresh_rtt = true;
        self.karn_pending = false;
    }

    // Linux tcp_rtt_tsopt_us: the RTT that echo `tsecr` stands for, now less
    // the tick of the TSval it echoes, a zero difference counting one tick.
    // The causal-round gate applies at the timestamp clock's granularity: the
    // echoed tick must not precede the last sampling ACK's (before any
    // sample, the clock's first tick). An echo from the future or more than
    // half the TS space back names no transmission.
    #[cold]
    fn tsecr_rtt(&self, tsecr: u32) -> Option<u64> {
        let granularity = self.config.timestamp_granularity;
        let tick = |at| granularity.tick_in(at, self.config.timebase);
        let now = tick(self.now);
        if self.rtt_sample_after > self.now {
            return None;
        }
        let floor = tick(self.rtt_sample_after);
        let elapsed = self.timestamp_value_at(now).wrapping_sub(tsecr);
        if u64::from(elapsed) > (now - floor).min(i32::MAX as u64) {
            return None;
        }
        Some(
            self.config
                .timebase
                .ticks_from_us(u64::from(elapsed.max(1)) * granularity.tick_us()),
        )
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=Partial cumulative ACK removes only covered bytes and reports progress; future ACK rejection additionally in rfc5961_ack_bounds_are_inclusive_and_reject_all_incoming_side_effects.
    //# If SND.UNA < SEG.ACK =< SND.NXT, then set SND.UNA <- SEG.ACK. Any segments on the
    //# retransmission queue that are thereby entirely acknowledged are removed. Users should
    //# receive positive acknowledgments for buffers that have been SENT and fully acknowledged
    //# (i.e., SEND buffer should be returned with "ok" response). If the ACK is a duplicate
    //# (SEG.ACK =< SND.UNA), it can be ignored. If the ACK acks something not yet sent (SEG.ACK
    //# > SND.NXT), then send an ACK, drop the segment, and return.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-8
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Only validated cumulative ACK calls SendBuffer::acknowledge; test asserts 1024 bytes retained across selective recovery and zero only after full ACK.
    //# Since the data receiver may later discard data reported in a SACK option,
    //# the sender MUST NOT discard data before it is acknowledged by the
    //# Acknowledgment Number field in the TCP header.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. SACK updates never release send bytes; cumulative ACK is the release path and is asserted separately.
    //# Note: SACK information is advisory and therefore SACKed data MUST NOT be
    //# removed from the TCP's retransmission buffer until the data is cumulatively
    //# acknowledged [RFC2018].
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Cumulative ACK resets duplicate counter before new SACK evidence increments it; test explicitly observes count one after advancing ACK.
    //# If the incoming ACK is a cumulative acknowledgment, the TCP MUST reset
    //# DupAcks to zero.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Byte buffer is retained across SACKs and released only by cumulative ACK.
    //# A segment will not be dequeued and its buffer freed until the left window
    //# edge is advanced over it.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Validated advancing ACK sample from ordinary estimator also updates Rack::sample; the TSecr sample after a retransmission does not, as Linux RACK times only never-retransmitted data.
    //# Use the RTT measurements obtained via [RFC6298] or [RFC7323] to
    //# update the estimated minimum RTT in RACK.min_RTT.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-1
    //= reason=Default/configured >=1s timing evidence; subsecond compatibility is a scoped departure, not universal MUST conformance. Validated advancing cumulative ACK; updates eligible sample, then disables RTO for zero flight or restarts at now+current RTO. Zero-window arm_work can select persist; SACK/RACK delivery alone is not cumulative ACK progress.
    //# However, a TCP MUST NOT be more aggressive than the following algorithms allow.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=Validated advancing cumulative ACK; updates eligible sample, then disables RTO for zero flight or restarts at now+current RTO. Zero-window arm_work can select persist; SACK/RACK delivery alone is not cumulative ACK progress.
    //# TCP MUST use Karn's algorithm [KP87] for taking RTT samples.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=Validated advancing cumulative ACK; updates eligible sample, then disables RTO for zero flight or restarts at now+current RTO. Zero-window arm_work can select persist; SACK/RACK delivery alone is not cumulative ACK progress.
    //# That is, RTT samples MUST NOT be made using segments that were retransmitted (and thus
    //# for which it is ambiguous whether the reply was for the first instance of the packet
    //# or a later instance).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=Continuous sliding flights use complete unambiguous local ledger candidates even without fresh output; actual update counts cover delayed/stretched ACKs and same-millisecond reuse. All-invalid echo flights with/without RACK assert identical local-clock estimator histories for differing forgeries. RTTM still validates TSecr; independent local timing never uses it, and Karn-ambiguous originals remain excluded.
    //# A TCP implementation MUST take at least one RTT measurement per RTT (unless that is
    //# not possible per Karn's algorithm).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Partial evidence only; TODO remains. Validated advancing cumulative ACK; updates eligible sample, then disables RTO for zero flight or restarts at now+current RTO. Zero-window arm_work can select persist; SACK/RACK delivery alone is not cumulative ACK progress.
    //# An implementation MUST manage the retransmission timer(s) in such a way that a segment
    //# is never retransmitted too early, i.e., less than one RTO after the previous
    //# transmission of that segment.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Partial evidence only; TODO remains. Validated advancing cumulative ACK; updates eligible sample, then disables RTO for zero flight or restarts at now+current RTO. Zero-window arm_work can select persist; SACK/RACK delivery alone is not cumulative ACK progress.
    //# The following is the RECOMMENDED algorithm for managing the retransmission timer:
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Partial evidence only; TODO remains. Validated advancing cumulative ACK; updates eligible sample, then disables RTO for zero flight or restarts at now+current RTO. Zero-window arm_work can select persist; SACK/RACK delivery alone is not cumulative ACK progress.
    //# (5.7) If the timer expires awaiting the ACK of a SYN segment and the TCP
    //# implementation is using an RTO less than 3 seconds, the RTO MUST be re-initialized to
    //# 3 seconds when data transmission begins (i.e., after the three-way handshake
    //# completes).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=Conservative one-per-causal-RTT policy intentionally declines suggested many-per-window samples: RFC7323 section4.2 reports limited RTO benefit and fixed-weight history truncation. Large sliding flights and dense SACK delivery count one actual estimator update per round; rate-adjusted weights would be required before increasing rate.
    //# However, when using the timestamp option, each ACK can be used as an RTT sample. RFC
    //# 1323 [JBB92] suggests that TCP connections utilizing large congestion windows should
    //# take many RTT samples per window of data to avoid aliasing effects in the estimated
    //# RTT.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Validated advancing cumulative ACK; updates eligible sample, then disables RTO for zero flight or restarts at now+current RTO. Zero-window arm_work can select persist; SACK/RACK delivery alone is not cumulative ACK progress.
    //# (5.2) When all outstanding data has been acknowledged, turn off the retransmission
    //# timer.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Partial evidence only; TODO remains. Validated advancing cumulative ACK; updates eligible sample, then disables RTO for zero flight or restarts at now+current RTO. Zero-window arm_work can select persist; SACK/RACK delivery alone is not cumulative ACK progress.
    //# (5.3) When an ACK is received that acknowledges new data, restart the retransmission
    //# timer so that it will expire after RTO seconds (for the current value of RTO).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Validated advancing cumulative ACK; updates eligible sample, then disables RTO for zero flight or restarts at now+current RTO. Zero-window arm_work can select persist; SACK/RACK delivery alone is not cumulative ACK progress.
    //# Note that after retransmitting, once a new RTT measurement is obtained (which can only
    //# happen when new data has been sent and acknowledged), the computations outlined in
    //# Section 2 are performed, including the computation of RTO, which may result in
    //# "collapsing" RTO back down after it has been subject to exponential back off (rule
    //# 5.5).
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=NewReno partial ACK schedules retx_pending; committed output starts at snd_una. newreno_partial_ack_wire_timer_and_exit_boundaries asserts each missing sequence/payload, continued recovery and failed-output rollback, including wrap.
    //# In this case, retransmit the first unacknowledged segment.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Selected RFC6298 restart-on-every-advancing-ACK variant, not RFC3782 first-only variant. newreno_partial_ack_wire_timer_and_exit_boundaries asserts first/later partial deadlines=ACKtime+RTO, duplicate nonrestart and committed retransmission rearm.
    //# For the first partial ACK that arrives during fast recovery, also reset the retransmit
    //# timer.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Both initial-window policies, active and passive handshakes: accept_ack suppresses congestion growth for SYN ACK; test compares unchanged active/passive cwnd after handshake. No claim about IW formula correctness.
    //# As specified in [RFC3390], the SYN/ACK and the acknowledgment of the SYN/ACK MUST NOT
    //# increase the size of the congestion window.
    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= reason=IW10 first data-flight bound and handshake no-growth: negotiation test checks cwnd after active/passive handshake; idle/data-RTO trace emits exactly ten MSS before blocking. IW10 first-retry relaxation and bounded loss fallback are covered separately; no deployment monitoring claim.
    //# This change applies to the initial window of the connection in the first round-trip time
    //# (RTT) of data transmission during or following the TCP three-way handshake. Neither the
    //# SYN/ACK nor its ACK in the three-way handshake should increase the initial window size.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Connection ACK parsing frees only new cumulative payload bytes, with one-byte division and delayed cumulative ACK byte ledger through wrap; data_flight_excludes_control_and_retains_sacked_payload separately excludes FIN ACK growth and SACK-only release.
    //# where N is the number of previously unacknowledged bytes acknowledged in the incoming ACK.
    //= https://www.rfc-editor.org/rfc/rfc6928#section-9
    //= reason=IW10 divided/delayed new ACKs with outstanding flight restart at ACKtime+current RTO after estimator update; duplicate ACK does not restart, last new ACK cancels. RFC6298 universal timing audit remains separate.
    //# To minimize spurious retransmissions, implementations MUST follow RFC 6298 [RFC6298] to restart the retransmission timer with the current value of RTO for each ACK received that acknowledges new data.
    fn accept_ack(
        &mut self,
        pool: &mut TxPool,
        ack: Seq,
        ece: bool,
        echo: Option<u32>,
        send_window: u32,
        response_handshake: bool,
        growth_discount: u32,
    ) {
        self.accept_ack_inner::<false>(
            pool,
            ack,
            ece,
            echo,
            send_window,
            response_handshake,
            growth_discount,
        );
    }

    fn accept_ack_inner<const DRAINED: bool>(
        &mut self,
        pool: &mut TxPool,
        ack: Seq,
        ece: bool,
        echo: Option<u32>,
        send_window: u32,
        response_handshake: bool,
        growth_discount: u32,
    ) {
        debug_assert!(
            !DRAINED
                || (self.state == State::Established
                    && self.snd_nxt == ack
                    && self.cold.fin_sequence.is_none()
                    && self.rack.empty_valid())
        );
        if !response_handshake {
            self.congestion.observe_ack_advance(self.snd_una, ack);
        }
        let syn_ack = !DRAINED && self.snd_una == self.cold.iss && self.handshake_pending();
        // A split handshake ACK owns one PMTU observation, at its actual full ACK.
        if self.pmtud_active() && self.cold.pmtud.is_some() && !(response_handshake && syn_ack) {
            let cooldown = self.pmtu_cooldown();
            let rto = self.rto();
            self.cold.pmtud
                .as_mut()
                .unwrap()
                .ack(ack, self.now, cooldown, rto);
            self.observe_pmtud_results();
            self.refresh_path_mss();
        }
        // When the ledger is available, only its newly delivered complete
        // original qualifies. A scalar RTTM pending across a SACK must not
        // count that same transmission again on its later cumulative ACK.
        let startup_scalar_allowed = !DRAINED && !self.rack.valid();
        if syn_ack {
            self.cold.syn_delivered = true;
            self.cold.syn_data_acked |=
                self.cold.syn_payload_sent != 0 && ack.after(self.cold.iss.wrapping_add(1));
            self.cold.syn_data_fully_acked |= self.cold.syn_payload_sent != 0
                && ack.at_or_after(self.cold.iss.wrapping_add(1 + self.cold.syn_payload_sent as u32));
        }
        if !DRAINED
            && self.cold.fin_needs_separate_credit
            && self.cold.fin_sequence.is_some_and(|fin| ack.after(fin))
        {
            self.cold.fin_delivered = true;
        }
        if !DRAINED && (!self.sack_receive || self.handshake_pending()) {
            let bound = self.split_bound();
            self.rack.acknowledge_within(
                ack,
                self.data_high(),
                &mut self.scoreboard,
                self.now,
                echo.map(|value| value.wrapping_sub(self.timestamp_offset)),
                self.timestamps.then_some(self.config.timestamp_granularity),
                self.mss as u32,
                false,
                bound,
            );
            self.refresh_work |= self.rack.split_refusals != 0;
        }
        // Timestamp storage follows cumulative send-buffer reclamation even
        // while SACK inference is suspended below its fallback boundary.
        if !DRAINED {
            self.rack.trim_cumulative(ack);
        }
        let limited = self
            .limited_end
            .filter(|&end| !DRAINED && self.sack_recovery_enabled() && end.after(ack))
            .map(|end| (end, self.limited_sent.min(end.distance_from(ack))));
        self.reset_limited_transmit();
        if let Some((end, bytes)) = limited {
            self.limited_end = Some(end);
            self.limited_sent = bytes;
        }
        if self.iw_open
            && !syn_ack
            && let Some(epoch) = &mut self.cold.iw_epoch
            && epoch.fresh_start.is_some_and(|start| ack.after(start))
        {
            // Only cumulative progress into ordinary fresh data validates
            // this burst; a probe-only ACK leaves its accounting open.
            epoch.open = false;
            self.iw_open = false;
        }
        let distance = ack.distance_from(self.send_base);
        let bytes = if DRAINED {
            // Established and FIN-free: all newly acknowledged sequence
            // space up to SND.NXT is data in the send buffer.
            debug_assert!(ack.after(self.send_base) && distance as usize <= self.send.len());
            distance
        } else if ack.at_or_after(self.send_base) {
            distance.min(self.send.len() as u32)
        } else {
            0
        };
        if self.ptb_is_active() {
            self.ptb_acknowledged::<DRAINED>(ack, bytes as usize);
        }
        if DRAINED || bytes != 0 {
            if self.initial_pacing_open {
                self.initial_pacing_open = false;
            }
            self.send
                .acknowledge(pool, bytes as usize)
                .expect("ACK is bounded by sent sequence space");
            // As Linux's tcp_check_space calls tcp_new_space once ACKs free
            // space while SOCK_NOSPACE is set: a writer that found no room
            // lets the endpoint raise a tuned limit (`expand_send`).
            self.send_expand_pending |= self.send_tuned && self.send_backpressured;
            self.refresh_work |= self.send_expand_pending;
            self.send_base = if DRAINED {
                ack
            } else {
                self.send_base.wrapping_add(bytes)
            };
            self.acknowledged = self.acknowledged.saturating_add(bytes as u64);
            self.events.raise(Signal::Acknowledged);
            if self.tx_timestamps_active() && !self.cold.tx_timestamps.is_empty() {
                self.cold.tx_timestamps.observe(
                    TxStreamRange {
                        start: 0,
                        end: self.acknowledged,
                    },
                    TxTimestampStage::Acknowledged,
                    TxTimestampSource::Software,
                    self.now,
                    TxTimestampClock::CallerTicks(self.config.timebase),
                );
            }
            // sk_stream_write_space: SOCK_NOSPACE clears, and the writer is
            // told, once the space the ACK freed makes it writable.
            let writable = if DRAINED {
                // Removing the last ledger entry leaves only payload charged.
                self.writable_with(None, self.send.len(), self.send_space())
            } else {
                self.stream_writable(None)
            };
            debug_assert_eq!(writable, self.stream_writable(None));
            if writable {
                self.send_backpressured = false;
                self.events.raise_if(Signal::Writable, !self.shutdown);
            }
        }
        self.send_deadline = None;
        self.snd_una = ack;
        if let Some((start, end)) = self.fast_open_retry {
            self.fast_open_retry = if ack.at_or_after(end) {
                None
            } else {
                Some((if ack.after(start) { ack } else { start }, end))
            };
        }
        if self.sack_guard.is_some_and(|end| ack.at_or_after(end)) {
            self.sack_guard = None;
            self.sack_post_rto = None;
        }
        if !DRAINED
            && !self.sack_recovery_enabled()
            && self
                .sack_post_rto
                .is_some_and(|(_, boundary)| ack.at_or_after(boundary))
        {
            self.sack_post_rto = None;
        }
        if !DRAINED && self.cold.sack_fallback.is_some_and(|end| ack.at_or_after(end)) {
            self.cold.sack_fallback = None;
        }

        if self.snd_up.is_some_and(|end| ack.at_or_after(end)) {
            self.snd_up = None;
        }
        if self
            .advertised_snd_up
            .is_some_and(|end| ack.at_or_after(end))
        {
            self.advertised_snd_up = None;
        }
        self.progress_at = self.now;
        self.application_progress_at = self.now;
        self.resource_probes = 0;
        if self.local_resource_active() {
            self.cold.local_resource = None;
            self.has_local_resource = false;
        }
        self.consecutive_timeouts = 0;
        self.retx_pending = false;
        let mut startup_rtt = None;
        if let Some((end, sent)) = self.sample
            && ack.at_or_after(end)
        {
            // One bounded sample per flight, timed on the local clock from a
            // matching echo. Karn voids it on retransmit; with timestamps the
            // TSecr fallback below then times the repair.
            //= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
            //= reason=Matching TSecr on duplicate and SACK-only ACK cannot consume/update the ordinary pending RTTM sample or advance UNA. Under negotiated TS, original-transmission RACK samples now-minus-local-send-time independently of matching/forged TSecr; only RACK-enabled connections feed that separate sample into RTO. After a retransmission voids those, an advancing ACK's TSecr alone is timed, as Linux tcp_ack_update_rtt.
            //# RTTM Rule: A TSecr value received in a segment MAY be used to update
            //# the averaged RTT measurement only if the segment advances
            //# the left edge of the send window, i.e., SND.UNA is
            //# increased.
            //= https://www.rfc-editor.org/rfc/rfc7323#section-4.2
            //= reason=Ordinary RTTM and local-clock RACK delivery share a causal-round gate: next eligible original must be sent at or after the prior sampling ACK. Continuous sliding, delayed/stretched and same-tick flights count actual updates; dense SACK and mixed cumulative delivery retain exact RFC6298 history. Conservative one-per-RTT sampling avoids fixed-weight history truncation; Appendix G and many-per-window sampling are suggestions, not mandatory formulas.
            //# to update the RTT estimator, an implementation SHOULD try to adhere
            //# to the spirit of the history specified in [RFC6298].
            if (!response_handshake || syn_ack)
                && (!self.timestamps || echo == Some(self.timestamp_value(sent)))
            {
                let sample = self
                    .now
                    .saturating_sub(self.sample_departure.unwrap_or(sent));
                startup_rtt = Some(sample);
                let updated = self.update_rtt(sample);
                self.rack.sample(sample, self.now);
                if updated && !syn_ack && self.syn_timed_out {
                    self.syn_timed_out = false;
                }
            }
            self.sample = None;
        }
        // A covered/mismatched pending RTTM must not starve the remaining flight.
        // The ledger candidate is a complete, never-retransmitted original
        // measured on the local clock, regardless of the loss-recovery algorithm.
        // Unlike RTTM above, it uses no peer echo, valid or otherwise.
        // The SYN scalar owns handshake RTT: payload must not sample twice or
        // bypass a rejected echo/Karn gate when that ACK also covers SYN data.
        // The split passive response ACK retains this rule through its data step.
        if !syn_ack && !response_handshake {
            if let Some(sample) = self.rack.ack_sample
                && self.update_rtt(sample)
            {
                if self.syn_timed_out {
                    self.syn_timed_out = false;
                }
            } else if self.karn_pending
                && let Some(sample) = echo
                    .filter(|&tsecr| tsecr != 0)
                    .and_then(|tsecr| self.tsecr_rtt(tsecr))
            {
                // No sample since a retransmission: the echo is unambiguous where the
                // sequence is not, so time it as Linux tcp_ack_update_rtt does when
                // seq_rtt_us < 0. Otherwise each further lost repair segment waits
                // the backed-off RTO, which only fresh data could collapse. A zero
                // TSecr is taken as unset, as Linux does.
                //= https://www.rfc-editor.org/rfc/rfc6298#section-3
                //= reason=Negotiated timestamps only, after Karn voided the sequence-based samples: an advancing ACK's nonzero TSecr within the causal-round gate is timed at timestamp-clock granularity and collapses the backed-off RTO. Without timestamps Karn's exclusion stands; RACK's ack_sample and min-RTT still exclude retransmissions.
                //# The only case when TCP can safely take RTT samples from retransmitted segments
                //# is when the TCP timestamp option [JBB92] is employed, since the timestamp option
                //# removes the ambiguity regarding which instance of the data segment triggered the
                //# acknowledgment.
                self.take_rtt(sample);
                self.syn_timed_out = false;
            }
        }
        let retransmit = if syn_ack {
            false
        } else {
            // send_base is the cumulative DATA edge (unlike SEG.ACK it excludes
            // an acknowledged FIN), matching the successful-output data marker.
            //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
            //= reason=CUBIC receives freshly updated RFC6298 SRTT in caller ticks; raw HyStart RTT is forwarded separately.
            //# *  _RTT_: Smoothed round-trip time in seconds, calculated as
            //# described in [RFC6298].
            self.congestion.prepare_ack(
                self.now,
                self.rtt.srtt(),
                self.send_base,
                bytes,
                send_window,
            );
            if growth_discount != 0 {
                self.congestion.discount_ack_growth(growth_discount);
            }
            // Consume at most one fresh raw candidate, independent of the
            // causal-round gate used by the fixed-weight RTO estimator. RACK's
            // ledger excludes incomplete/retransmitted/previously delivered
            // originals even when time-based loss detection is disabled.
            //= https://www.rfc-editor.org/rfc/rfc9406#section-4.3
            //= reason=At most one fresh original-delivery RTT per ACK, independent of RTO estimator gating; Karn-safe scalar fallback only without original-send ledger coverage. Retransmitted/incomplete/cached candidates are excluded.
            //# While all TCP implementations are REQUIRED to take at least one RTT
            //# sample each round, implementations of HyStart++ are RECOMMENDED to
            //# take at least N_RTT_SAMPLE RTT samples.
            let startup_ack = self
                .congestion
                .has_hystart()
                .then(|| crate::hystart::StartupAck {
                    rtt: self
                        .rack
                        .ack_sample
                        .or(startup_rtt.filter(|_| startup_scalar_allowed))
                        .filter(|_| !response_handshake),
                    snd_nxt: self.snd_nxt,
                    paced: self.pacing_enabled(),
                });
            if DRAINED && !self.pmtud_active() {
                // The ordinary ACK path already excluded loss and ECN
                // recovery. Without PMTU feedback these have not changed.
                self.congestion.on_drained_ack(ack, bytes, startup_ack)
            } else {
                let flight = if DRAINED { 0 } else { self.data_flight() };
                self.congestion
                    .on_ack_with_ecn(ack, bytes, flight, ece, startup_ack)
            }
        };
        if retransmit {
            self.note_probe_loss(ack, false);
            self.retx_pending = true;
        }
        self.rto_deadline = if DRAINED || self.flight() == 0 {
            if self.snd_wnd == 0 && self.persist_interval != 0 {
                self.persist_deadline = self.rto_deadline;
            }
            None
        } else {
            Some(self.now.saturating_add(self.rto()))
        };
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# if the FIN segment is now acknowledged, then enter FIN- WAIT-2 and continue
        //# processing in that state.
        if !DRAINED && self.cold.fin_sequence.is_some_and(|fin| ack.after(fin)) {
            match self.state {
                State::FinWait1 => self.state = State::FinWait2,
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
                //# if the ACK acknowledges our FIN, then enter the TIME-WAIT state;
                //# otherwise, ignore the segment.
                // No ACK, as Linux's tcp_rcv_state_process (TCP_CLOSING ->
                // tcp_time_wait): a bare in-window ACK restarts the peer's
                // TIME-WAIT timer.
                State::Closing => self.time_wait(),
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
                //= reason=Terminal connection storage is reclaimed by Endpoint release, not by this transition.
                //# If our FIN is now acknowledged, delete the TCB, enter the CLOSED
                //# state, and return.
                State::LastAck => self.terminal(CloseReason::Normal),
                _ => {}
            }
        }
    }

    fn receive_window(&self) -> u32 {
        let width = self.advertised_edge.distance_from(self.receive.next());
        if width < 1 << 31 { width } else { 0 }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=Once the ACK of the peer's FIN has gone out, every TIME-WAIT ACK, the held connection's as its record's, offers the window frozen then, however much the application reads: Linux's tcp_time_wait keeps tw_rcv_wnd = tcp_receive_window(tp) (tcp_minisocks.c:346) and tcp_v4_timewait_ack / tcp_v6_timewait_ack send tw_rcv_wnd >> tw_rcv_wscale (tcp_ipv4.c:1071, tcp_ipv6.c:1205).
    //# The only thing that can arrive in this state is a retransmission of the
    //# remote FIN. Acknowledge it, and restart the 2 MSL timeout.
    // TIME-WAIT's window field: Linux's tw_rcv_wnd >> tw_rcv_wscale. The
    // edge only moves forward on ACKs, so it is fixed from the ACK of the
    // peer's FIN on, as Linux's tw_rcv_wnd.
    fn time_wait_window(&self) -> u16 {
        let shift = if self.scaling { self.local_scale } else { 0 };
        (self.receive_window() >> shift).min(u32::from(u16::MAX)) as u16
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //# This should not occur since a FIN has been received from the remote side. Ignore
    //# the segment text.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=Focused edge test covers duplicate-prefix and out-of-window suffix trimming, wrap and zero-window rejection.
    //# If a segment's contents straddle the boundary between old and new, only the new parts
    //# are processed.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=Closing-state test additionally checks URG after FIN cannot advance the urgent endpoint.
    //# This should not occur since a FIN has been received from the remote side. Ignore the
    //# URG.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=RCV.NXT reflects accepted contiguous bytes and advertised credit; scaled rounding exception scoped in existing SHLD-14 evidence.
    //# Once the TCP endpoint takes responsibility for the data, it advances RCV.NXT over the
    //# data accepted, and adjusts RCV.WND as appropriate to the current buffer availability.
    //# The total of RCV.NXT and RCV.WND should not be reduced.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=FIN advances receive sequence and half_closed event, sends ACK, preserves buffered bytes for subsequent read.
    //# If the FIN bit is set, signal the user "connection closing" and return any pending
    //# RECEIVEs with same message, advance RCV.NXT over the FIN, and send an acknowledgment for
    //# the FIN. Note that FIN implies PUSH for any segment text not yet delivered to the user.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=Unacknowledged local FIN enters CLOSING; fin_half_close_time_wait_and_duplicate_fin_restart covers acknowledged branch and timer cancellation.
    //# If our FIN has been ACKed (perhaps in this segment), then enter TIME-WAIT, start the
    //# time-wait timer, turn off the other timers; otherwise, enter the CLOSING state.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Ordinary reordered arrivals schedule immediate ACKs, output includes retained ranges; tests parse emitted ACKs.
    //# If the data receiver generates SACK options under any circumstance, it
    //# SHOULD generate them under all permitted circumstances.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Ordinary reordered arrivals schedule immediate ACKs, output includes retained ranges; tests parse emitted ACKs.
    //# If sent at all, SACK options SHOULD be included in all ACKs which do not ACK
    //# the highest sequence number in the data receiver's queue.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Ordinary reordered arrivals schedule immediate ACKs, output includes retained ranges; tests parse emitted ACKs.
    //# The receiver SHOULD send an ACK for every valid segment that arrives
    //# containing new data, and each of these "duplicate" ACKs SHOULD bear a SACK
    //# option.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-5
    //= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts immediate ACK pending and no delayed deadline for OOO pure data and hole-fill partial ACKs, with other pure-data holes still outstanding.
    //# [RFC5681] specifies that "Out-of-order data segments SHOULD be acknowledged
    //# immediately, in order to accelerate loss recovery".
    //= https://www.rfc-editor.org/rfc/rfc6582#section-5
    //= reason=newreno_partial_ack_wire_timer_and_exit_boundaries receives pure-data hole fills while another hole remains, asserts ack_pending and ack_deadline=None despite delayed ACK enabled, and immediately emits cumulative partial ACKs.
    //# Echoing [RFC5681], our recommendation is that the data receiver send an immediate
    //# acknowledgment for an out-of-order segment, even when that out-of-order segment fills
    //# a hole in the buffer.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Receiver ACK scheduling applies regardless of sender recovery choice; SACK receive trace polls immediate ACK after reordered data and full gap fill and checks cumulative sequence. Partial-only gap fill is asserted by partial_gap_ack_is_immediate_and_output_is_coalesced.
    //# A TCP receiver SHOULD send an immediate duplicate ACK when an out- of-order segment
    //# arrives.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
    //= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
    //# The delayed ACK algorithm specified in [RFC1122] SHOULD be used by a TCP receiver.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
    //= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
    //# When using delayed ACKs, a TCP receiver MUST NOT excessively delay acknowledgments.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
    //= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
    //# Specifically, an ACK SHOULD be generated for at least every second full-sized segment,
    //# and MUST be generated within 500 ms of the arrival of the first unacknowledged packet.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
    //= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
    //# Finally, we repeat that an ACK MUST NOT be delayed for more than 500 ms waiting on a
    //# second full-sized segment to arrive.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
    //= reason=Receiver scheduling after reorder/full gap fill is directly observed in SACK wire trace, with expected cumulative ACK sequence. Applies regardless of local sender recovery profile; partial-only gap fill is asserted by partial_gap_ack_is_immediate_and_output_is_coalesced.
    //# Out-of-order data segments SHOULD be acknowledged immediately, in order to accelerate
    //# loss recovery.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
    //= reason=Receiver scheduling after reorder/full gap fill is directly observed in SACK wire trace, with expected cumulative ACK sequence. Applies regardless of local sender recovery profile; partial-only gap fill is asserted by partial_gap_ack_is_immediate_and_output_is_coalesced.
    //# To trigger the fast retransmit algorithm, the receiver SHOULD send an immediate
    //# duplicate ACK when it receives a data segment above a gap in the sequence space.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
    //= reason=Actual output counts after delayed data, piggyback reply and deadline/second-packet races; partial_gap_ack_is_immediate_and_output_is_coalesced covers gap and partial-fill immediate feedback. No receive-credit update is counted as a data ACK.
    //# A TCP receiver MUST NOT generate more than one ACK for every incoming segment, other than to
    //# update the offered window as the receiving application consumes new data (see [RFC813] and page
    //# 42 of [RFC793]).
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
    //= reason=Newly received small segments now count toward second-segment feedback regardless of RMSS, without changing PMTU or MSS. Both small-segment tests assert immediate second ACK, transactional failed output, piggyback reset and RMSS-sized feedback; operative delayed timer is separately asserted.
    //# In some cases, the sender and receiver may not agree on what constitutes a full-sized segment.
    //# An implementation is deemed to comply with this requirement if it sends at least one
    //# acknowledgment every time it receives 2*RMSS bytes of new data from the sender, where RMSS is
    //# the Maximum Segment Size specified by the receiver to the sender (or the default value of 536
    //# bytes, per [RFC1122], if the receiver does not specify an MSS option during connection
    //# establishment). The sender may be forced to use a segment size less than RMSS due to the
    //# maximum transmission unit (MTU), the path MTU discovery algorithm or other factors. For
    //# instance, consider the case when the receiver announces an RMSS of X bytes but the sender ends
    //# up using a segment size of Y bytes (Y < X) due to path MTU discovery (or the sender's MTU
    //# size). The receiver will generate stretch ACKs if it waits for 2*X bytes to arrive before an
    //# ACK is sent. Clearly this will take more than 2 segments of size Y bytes. Therefore, while a
    //# specific algorithm is not defined, it is desirable for receivers to attempt to prevent this
    //# situation, for example, by acknowledging at least every second segment, regardless of size.
    //# Finally, we repeat that an ACK MUST NOT be delayed for more than 500 ms waiting on a second
    //# full-sized segment to arrive.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Non-SACK and SACK receivers immediately emit cumulative ACKs after only part of an existing gap is filled, and after full fill; each input produces at most one committed ACK.
    //# In addition, a TCP receiver SHOULD send an immediate ACK when the incoming segment fills in all
    //# or part of a gap in the sequence space.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
    //= reason=Non-SACK and SACK receivers immediately emit cumulative ACKs after only part of an existing gap is filled, and after full fill; each input produces at most one committed ACK.
    //# To provide feedback to senders recovering from losses, the receiver SHOULD send an immediate
    //# ACK when it receives a data segment that fills in all or part of a gap in the sequence space.
    fn receive_text<const IN_ORDER: bool>(
        &mut self,
        seq: Seq,
        segment: &Segment<'_>,
        admitted_window: u32,
        backing: Option<&mut Option<crate::RxFrame>>,
    ) {
        debug_assert!(
            backing.is_none()
                || IN_ORDER
                    && !self.read_closed
                    && self.cold.input_timestamps == RxPacketTimestamps::default()
        );
        let payload = segment.payload;
        let flags = segment.header.flags & !SYN;
        let urgent = segment
            .header
            .urgent_pointer
            .saturating_sub(u16::from(segment.header.flags & SYN != 0));
        debug_assert!(!IN_ORDER || self.state == State::Established);
        if !IN_ORDER
            && !matches!(
                self.state,
                State::Established | State::FinWait1 | State::FinWait2
            )
        {
            // Text after the peer's FIN, or a duplicate of text before it.
            if !payload.is_empty() {
                let next = self.receive.next();
                self.dropped = Some(
                    if next.at_or_after(seq.wrapping_add(payload.len() as u32)) {
                        DropReason::TcpOldData
                    } else {
                        DropReason::TcpOverWindow
                    },
                );
            }
            return;
        }
        // As Linux's tcp_rcv_established, every segment with a new echo,
        // before its text; only a tuned receive direction uses the estimate.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
        //= reason=A TSecr already seen is not sampled again: during one-way data flow it repeats across segments sent before the next local segment, and timing those would add the peer's sending time.
        //# When timestamps are used, every segment that is received will contain
        //# a TSecr value.  However, these values cannot all be used to update
        //# the measured RTT.
        if self.receive_tuned
            && (IN_ORDER || self.state == State::Established)
            && self.timestamps
            && let Some((_, echo)) = segment.options.timestamps
            && echo != self.rcv_rtt_last_tsecr
        {
            self.rcv_rtt_measure_ts(echo, payload.len());
        }
        if payload.is_empty() && (IN_ORDER || flags & (URG | FIN) == 0) {
            self.events
                .raise_if(Signal::Pushed, self.receive.take_push());
            return;
        }
        let next = if IN_ORDER { seq } else { self.receive.next() };
        let window = if IN_ORDER {
            admitted_window
        } else {
            self.receive_window()
        };
        debug_assert!(!IN_ORDER || (next == self.receive.next() && window == self.receive_window()));
        if !IN_ORDER && flags & URG != 0 && !self.read_closed {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
            //# The urgent pointer MUST point to the sequence number of the octet
            //# following the urgent data (MUST-62).
            let end = seq.wrapping_add(urgent as u32);
            let delta = end.distance_from(next);
            // Inline urgent data, not a separate OOB byte. Absolute offsets
            // remain useful after TCP's 32-bit sequence space wraps.
            let absolute = if delta < 1 << 31 {
                Some(self.received_total.saturating_add(delta as u64))
            } else {
                self.received_total
                    .checked_sub(next.distance_from(end) as u64)
            };
            if let Some(end) = absolute
                && end > self.received_read
                && self.cold.rcv_up.is_none_or(|old| end > old)
            {
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
                //# A TCP implementation MUST (MUST-32) inform the application layer
                //# asynchronously whenever it receives an urgent pointer and there was
                //# previously no pending urgent data, or whenever the urgent pointer
                //# advances in the data stream.
                self.cold.rcv_up = Some(end);
                self.events.urgent(Some(end));
            }
        }
        let skip = if !IN_ORDER && next.after(seq) {
            (next.distance_from(seq) as usize).min(payload.len())
        } else {
            0
        };
        let start = seq.wrapping_add(skip as u32);
        debug_assert!(!IN_ORDER || (start == next && payload.len() <= window as usize));
        let offset = if IN_ORDER {
            0
        } else {
            start.distance_from(next)
        };
        let count = if IN_ORDER {
            payload.len()
        } else if offset < window {
            (payload.len() - skip).min((window - offset) as usize)
        } else {
            0
        };
        let fin_position = seq.wrapping_add(payload.len() as u32);
        let fin =
            !IN_ORDER && flags & FIN != 0 && fin_position.in_window(next, window) == Some(true);
        if self.sack_send && (!payload.is_empty() || fin) {
            // A valid FIN-only arrival supersedes the previous duplicate report;
            // FIN itself is not a byte of data for D-SACK.
            if !IN_ORDER {
                self.receive.record_duplicate(seq, payload.len());
            } else {
                debug_assert!(!self.receive.has_sack_blocks());
            }
            self.sack_omit = false;
        }
        // Receive memory, in Linux's order (tcp_data_queue,
        // tcp_data_queue_ofo): schedule, prune, then refuse.
        if count != 0 {
            if !self.try_rmem_schedule(start, count, backing.as_deref().and_then(Option::as_ref)) {
                if offset != 0 {
                    // tcp_data_queue_ofo: TCPOFODrop.
                    self.cold.receive_events.ofo_drops += 1;
                    self.dropped = Some(DropReason::ProtoMem);
                    return;
                }
                // tcp_data_queue: a zero-window ACK now (ICSK_ACK_NOMEM |
                // ICSK_ACK_NOW); the segment is dropped if unread data is
                // queued (TCPRcvQDrop), else taken by force
                // (sk_forced_mem_schedule): an in-order segment into an
                // empty queue is never refused.
                self.ack_nomem = true;
                self.immediate_ack();
                if self.receive.readable() != 0 {
                    self.cold.receive_events.rcv_queue_drops += 1;
                    self.dropped = Some(DropReason::ProtoMem);
                    return;
                }
            }
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# Segments with higher beginning sequence numbers SHOULD be held for later
        //# processing (SHLD-31).
        let text = &payload[skip..skip + count];
        let push = flags & PSH != 0 && skip + count == payload.len();
        let outcome = backing
            .and_then(|slot| self.receive.append_backed(slot, text, push))
            .unwrap_or_else(|| {
                self.receive_payload::<IN_ORDER>(
                    start,
                    RxPayload::Borrowed(text),
                    fin && skip + count == payload.len(),
                    push,
                    next.wrapping_add(window),
                )
            });
        debug_assert!(
            !IN_ORDER
                || (!outcome.fin
                    && !outcome.sack_overflow
                    && !outcome.out_of_order
                    && outcome.advanced == (outcome.new_bytes != 0)
                    && (outcome.refused || outcome.new_bytes == payload.len()))
        );
        self.receive_used += outcome.new_bytes;
        let size = self
            .input_segment_size
            .map_or(payload.len(), |s| usize::from(s.get()));
        // In-sequence data, as Linux's tcp_event_data_recv.
        if self.receive_tuned && offset == 0 && count != 0 && outcome.advanced {
            self.rcv_rtt_measure();
        }
        // In-order data measures the scaling ratio first, as Linux's
        // tcp_event_data_recv runs tcp_measure_rcv_mss before
        // tcp_grow_window.
        if offset == 0 && count != 0 && outcome.advanced {
            self.measure_receive_scaling(size, outcome.new_bytes, outcome.truesize);
        }
        if self.receive_tuned
            && outcome.new_bytes != 0
            && if offset == 0 && outcome.advanced {
                count >= 128
            } else {
                self.sack_send
            }
        {
            self.grow_window(count, outcome.truesize);
        }
        if outcome.new_bytes != 0 {
            self.last_data_received = self.now;
            let offer = self.receive_mss();
            let terminal = flags & (PSH | FIN) != 0 && size == payload.len();
            self.received_mss.observe(size, terminal, offer);
            if self.input_segment_size.is_some() && payload.len() / size >= 2 {
                self.received_mss.observe(size, false, offer);
            }
        }
        if !IN_ORDER && outcome.sack_overflow && self.sack_send {
            self.sack_omit = true;
            self.cold_tx_dirty = true;
            self.receive.clear_dsack();
        }
        if self.read_closed && outcome.new_bytes != 0 {
            self.events.set(Signal::Readable, false);
            self.events.set(Signal::Pushed, false);
            self.events.urgent(None);
            self.events.set(Signal::Writable, false);
            // RFC 9293 3.6.1: new text after half-duplex CLOSE loses data.
            // This is a segment-triggered reset, not the local ABORT of 3.10.5.
            // PAWS, sequence, controls, handshake and ACK bounds were checked
            // before receive_text; use SEG.ACK (3.5.2) rather than SND.NXT so
            // an unacknowledged FIN does not shift the peer's reset sequence.
            self.pending_rst = Some((Seq(segment.header.acknowledgment), false));
            // RFC 7323 5.2: reactive RST uses TSval=0, TSecr=SEG.TSval.
            self.cold.reset_echo = segment.options.timestamps.map(|ts| ts.0);
            self.cold.reset_reply = true;
            self.receive.clear();
            self.cold.rx_timestamps.clear();
            self.receive
                .reset_start(next)
                .expect("cleared receive buffer");
            self.receive_used = 0;
            // Aborted preserves the pending reset until successful output;
            // terminal cancels all ordinary output and timers.
            self.terminal(CloseReason::Aborted);
            self.dropped = Some(DropReason::TcpAbortOnData);
            return;
        }
        if self.config.adaptive_ack && outcome.new_bytes != 0 && outcome.advanced {
            self.adaptive_receive();
        }
        self.events
            .raise_if(Signal::Pushed, self.receive.take_push());
        let advanced_data = if IN_ORDER {
            outcome.new_bytes as u32
        } else {
            self.receive
                .next()
                .distance_from(next)
                .saturating_sub(u32::from(outcome.fin))
        };
        self.received_total = self.received_total.saturating_add(advanced_data as u64);
        if outcome.advanced {
            self.events.set(Signal::Readable, !self.read_closed);
            if !IN_ORDER && self.state == State::FinWait2 {
                self.progress_at = self.now;
            }
        }
        // A FIN that ends the peer's stream in ESTABLISHED leaves the
        // application to answer it, as a server does that closes on EOF, so
        // the adaptive engine turns interactive and delays its ACK for the
        // reply's FIN to carry, as Linux's tcp_fin enters pingpong mode on
        // the move to CLOSE-WAIT. Linux delays it by the delayed-ACK
        // engine's timeout, which stays zero until data first arrives
        // (tcp_event_data_recv), so a FIN on a connection that received none
        // is acknowledged at once, as is one in FIN-WAIT, which nothing
        // local follows (tcp_fin sends that ACK itself).
        let fin_awaits_reply = !IN_ORDER
            && self.config.adaptive_ack
            && self.ack_engine_initialized
            && outcome.fin
            && self.state == State::Established;
        if fin_awaits_reply {
            self.ack_interactive = true;
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.3
        //# A TCP endpoint SHOULD implement a delayed ACK (SHLD-18), but an ACK should
        //# not be excessively delayed; in particular, the delay MUST be less than 0.5
        //# seconds (MUST-40).
        if !payload.is_empty() || flags & FIN != 0 {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.3
            //# An ACK SHOULD be generated for at least every second full-sized segment
            //# or 2*RMSS bytes of new data (where RMSS is the MSS specified by the TCP
            //# endpoint receiving the segments to be acknowledged, or the default value
            //# if not specified) (SHLD-19).
            self.unacked_bytes = self.unacked_bytes.saturating_add(advanced_data);
            let rmss = self.receive_mss();
            if outcome.new_bytes != 0 {
                let segments = self
                    .input_segment_size
                    .filter(|_| {
                        IN_ORDER
                            || skip == 0
                                && count == payload.len()
                                && outcome.new_bytes == payload.len()
                    })
                    .map_or(1, |size| {
                        payload
                            .len()
                            .div_ceil(usize::from(size.get()))
                            .min(usize::from(u8::MAX)) as u8
                    });
                self.unacked_segments = self.unacked_segments.saturating_add(segments);
            } else if !payload.is_empty() {
                // None of the text was taken (Linux's tcp_data_queue drops).
                self.dropped = Some(if IN_ORDER || outcome.refused {
                    DropReason::ProtoMem
                } else if skip == payload.len() {
                    DropReason::TcpOldData
                } else if count == 0 {
                    if window == 0 {
                        DropReason::TcpZeroWindow
                    } else {
                        DropReason::TcpOverWindow
                    }
                } else if self.receive.eof() && !outcome.fin {
                    DropReason::TcpOverWindow
                } else {
                    DropReason::TcpOfoMerge
                });
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
            //# o A TCP implementation MAY send an ACK segment acknowledging RCV.NXT
            //# when a valid segment arrives that is in the window but not at the left
            //# window edge (MAY-13).
            let window_empty = if IN_ORDER {
                advanced_data == window
            } else {
                self.receive_window() == 0
            };
            debug_assert_eq!(window_empty, self.receive_window() == 0);
            if !IN_ORDER
                && (seq != next
                    || outcome.out_of_order
                    || self.receive.has_sack_blocks()
                    || advanced_data as usize > count
                    || flags & FIN != 0 && !fin_awaits_reply)
                || !outcome.advanced
                || window_empty
                || self.unacked_segments >= 2
                || self.unacked_bytes >= 2 * u32::from(rmss)
                || self.config.delayed_ack_us == 0
                || (self.config.adaptive_ack && self.ack_quick != 0 && !self.ack_interactive)
            {
                self.immediate_ack();
            } else if !self.ack_pending && self.ack_deadline.is_none() {
                self.ack_deadline = Some(self.now.saturating_add(if self.config.adaptive_ack {
                    self.ack_ato
                } else {
                    u64::from(self.ack_max)
                }));
            }
        }
        if !IN_ORDER && outcome.fin {
            self.events.raise(Signal::HalfClosed);
            match self.state {
                State::Established => self.state = State::CloseWait,
                State::FinWait1 => self.state = State::Closing,
                // Linux's tcp_fin: tcp_send_ack, then tcp_time_wait.
                State::FinWait2 => {
                    self.time_wait();
                    self.immediate_ack();
                }
                _ => {}
            }
        }
    }

    #[inline]
    fn adaptive_receive(&mut self) {
        let min = u64::from(self.ack_floor);
        let previous = self.ack_receive.replace((self.now, true));
        if let Some((last, initialized)) = previous
            && (initialized || self.ack_engine_initialized)
        {
            debug_assert!(self.ack_engine_initialized);
            let gap = self.now.saturating_sub(last);
            if gap > self.rto() {
                self.ack_quick = self.adaptive_quick_budget();
                self.ack_interactive = false;
            } else if gap <= min / 2 {
                // At its floor the spacing filter has reached a fixed point.
                if self.ack_ato == min {
                    return;
                }
                self.ack_ato = self.ack_ato / 2 + min / 2;
            } else if gap < self.ack_ato {
                self.ack_ato = (self.ack_ato / 2).saturating_add(gap);
            }
        } else {
            self.ack_ato = min;
            self.ack_quick = self.adaptive_quick_budget();
        }
        self.ack_ato = self.ack_ato.clamp(min, u64::from(self.ack_max));
        self.ack_engine_initialized = true;
    }

    fn adaptive_departure(&mut self, data_ack: bool, fresh_data: bool) {
        if !self.config.adaptive_ack || self.reason.is_some() {
            return;
        }
        if data_ack {
            self.ack_quick = self.ack_quick.saturating_sub(1);
        }
        if fresh_data
            && self.ack_receive.is_some_and(|(last, initialized)| {
                (initialized || self.ack_engine_initialized)
                    && self.now.saturating_sub(last) < self.ack_ato
            })
        {
            self.ack_interactive = true;
        }
    }

    #[inline]
    fn ack_departed(&mut self, data_ack: bool, fresh_data: bool, syn_data: bool) {
        self.adaptive_departure(data_ack, fresh_data);
        if syn_data {
            self.cold.syn_data_acked = true;
            self.cold.syn_data_fully_acked = true;
        }
    }

    fn adaptive_quick_budget(&self) -> u8 {
        // Use the remaining local advertised byte window, not the peer's send credit.
        let budget = self.receive_window() / (2 * u32::from(self.receive_mss()));
        if budget == 0 { 2 } else { budget.min(16) as u8 }
    }

    fn receive_mss(&self) -> u16 {
        self.receive_mss_offer
    }

    // Linux's tp->advmss once established: the MSS offered, less the
    // timestamp option every segment then carries (TCPOLEN_TSTAMP_ALIGNED),
    // the payload of a full-size segment from the peer.
    fn advertised_payload_mss(&self) -> u16 {
        self.receive_mss()
            .saturating_sub(if self.timestamps { 12 } else { 0 })
            .max(1)
    }

    fn window_threshold(&self) -> u32 {
        // RFC 9293 section 3.8.6.2.2: min(Fr * RCV.BUFF, Eff.snd.MSS), Fr = 1/2.
        (self.receive_capacity / 2).max(1).min(self.mss) as u32
    }

    fn read_window_ceiling(&self) -> u32 {
        self.receive_capacity.min(self.rcv_ssthresh as usize) as u32
    }

    fn refresh_read_window_cutoff(&mut self) {
        // A coalesced update must double a promise of at least one scale unit.
        // Above half the ceiling even a drained queue cannot do that. Equality
        // can double exactly, and a sub-unit promise follows the SWS rule.
        self.read_window_cutoff = if self.config.coalesce_read_window_updates {
            let shift = if self.scaling { self.local_scale } else { 0 };
            (self.read_window_ceiling() / 2).max((1u32 << shift) - 1)
        } else {
            u32::MAX
        };
    }

    fn read_window_threshold(&self, remaining: u32) -> u32 {
        let shift = if self.scaling { self.local_scale } else { 0 };
        // A retained sub-scale promise can coexist with a zero wire window.
        // Do not make a stalled sender wait for the coalescing threshold.
        if !self.config.coalesce_read_window_updates || remaining < (1u32 << shift) {
            return self.window_threshold();
        }
        // Linux v6.12 __tcp_cleanup_rbuf: new_window >= 2 * rcv_window_now.
        // read() compares encodable new credit with the remaining window,
        // equivalently doubling without multiplication/overflow. Selection
        // still enforces RFC9293 3.8.6.2.2 / RFC1122 4.2.3.3 receiver SWS;
        // this only gates unsolicited read updates, not data/delayed ACKs.
        remaining
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.2
    //= reason=Window selection enforces receiver SWS independently of ACK scheduling; standalone read updates default to remaining-window doubling, with SWS-qualified zero/sub-scale reopening.
    //# A TCP implementation MUST include a SWS avoidance algorithm in the receiver
    //# (MUST-39).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
    //= reason=Receive credit stays occupied until application reads, without a receiver-side reopening timer.
    //# A TCP implementation MAY keep its offered receive window closed indefinitely
    //# (MAY-8).
    //= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
    //= reason=SYN windows are learned raw and advertised_window returns raw syn_window; ordinary ACK scaling is separate.
    //# The window field in a segment where the SYN bit is set (i.e., a <SYN>
    //# or <SYN,ACK>) MUST NOT be scaled.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
    //= reason=Ordinary outgoing receive window divides by scale unit (floor), SYN is raw; window and encoded edge tested through sub-scale advances.
    //# o  The window field (SEG.WND) of every outgoing segment, with the
    //# exception of <SYN> segments, MUST be right-shifted by
    //# Rcv.Wind.Shift bits:
    // Scope: Shrinking windows retain payload; original validity and retry coverage implement scaled first/sub-scale permission with conservative overflow fallback and separate persist.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
    //= reason=Shrinking windows retain payload; capacity-backed original validity and retry coverage implement scaled first/sub-scale retry permission with conservative overflow fallback and separate persist behavior.
    //# Implementations MUST ensure that they handle a shrinking
    //# window, as specified in Section 4.2.2.16 of [RFC1122].
    //= https://www.rfc-editor.org/rfc/rfc7323#section-7
    //= reason=Receive window bounded by the configured receive size (window_clamp) less the window the held frames take at the scaling ratio (tcp_space, in order and beyond a gap), and by rcv_ssthresh, never rounded up; no speculative unlimited window growth.
    //# Hence, implementers should take care to not open the TCP window
    //# drastically beyond the requirements of the connection.
    //= https://www.rfc-editor.org/rfc/rfc6928#section-3
    //= reason=Default storage advertises >=10 local RMSS on initial SYN/SYNACK; explicitly configured slow-link storage advertises <10. No bandwidth autodetection or deployment performance claim.
    //# Some implementations advertise a small initial receive window (Table 2 in [Duk10]), effectively limiting how much window a remote host may use. In order to realize the full benefit of the large initial window, implementations are encouraged to advertise an initial receive window of at least 10 segments, except for the circumstances where a larger initial window is deemed harmful. (See Section 8 below.)
    //= https://www.rfc-editor.org/rfc/rfc6928#section-8
    //= reason=Manual receive_capacity=4000 with local RMSS=1000 advertises four segments on both handshake directions; default capacity advertises >=10. Manual mitigation selected, no low-speed autodetection claim.
    //# The negative impact can be mitigated by hosts directly connected to a low-speed link advertising an initial receive window smaller than 10 segments. This can be achieved either through manual configuration by the users or through the host stack auto-detecting the low- bandwidth links.
    //= https://www.rfc-editor.org/rfc/rfc6429#section-1
    //# A TCP MAY keep its offered receive window closed indefinitely.
    fn advertised_window(&self, syn: bool) -> u16 {
        if syn {
            return self.cold.syn_window;
        }
        let shift = if self.scaling { self.local_scale } else { 0 };
        self.select_receive_window(self.receive_window(), shift)
    }

    fn select_receive_window(&self, old: u32, shift: u8) -> u16 {
        // Reads after the ACK of the peer's FIN open no TIME-WAIT window.
        if self.state == State::TimeWait && self.last_ack_sent == self.receive.next() {
            return self.time_wait_window();
        }
        // The peer's FIN closes no window: Linux's __tcp_select_window has
        // no FIN case and keeps offering the free space.
        let unit = 1u32 << shift;
        // Linux's __tcp_select_window: the free space (tcp_space, counting
        // the truesize of every held frame, beyond a gap too), at most
        // rcv_ssthresh (u32::MAX for a fixed or locked direction).
        let quota = if self.receive.has_held_frames() {
            (self.receive_free().min(u32::MAX as usize) as u32).min(self.rcv_ssthresh)
        } else {
            self.read_window_ceiling()
        };
        // Never retract credit already offered to the peer on shrink.
        let retained = (old >> shift).min(u32::from(u16::MAX));
        // Apply both wire limits before SWS avoidance. If the available
        // field is no larger than the retained field, no new unit can be
        // offered regardless of the SWS threshold.
        let candidate = (quota >> shift).min(u32::from(u16::MAX));
        if candidate <= retained {
            return retained as u16;
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
        //= reason=Retains prior acceptance credit; RFC 7323 rounding can retract the encoded edge by less than one scale unit.
        //# A TCP receiver SHOULD NOT shrink the window, i.e., move the right window
        //# edge to the left (SHLD-14).
        // RFC 7323 section 2.4: sub-scale advances can require retraction
        // on the wire. Never round beyond the free space; retain the old
        // promise separately so in-flight bytes remain acceptable.
        // The retained width is below half the sequence space and shift
        // is at most 14, so rounding it up fits in u32.
        let old_field = (old + (unit - 1)) >> shift;
        debug_assert!(old_field <= candidate);
        if (candidate << shift) - old >= self.window_threshold() {
            candidate as u16
        } else {
            old_field as u16
        }
    }

    fn post_rto_pipe(&self) -> u32 {
        if self.rack_enabled() {
            return self.rack.pipe();
        }
        let Some((high_rxt, boundary)) = self.sack_post_rto else {
            return 0;
        };
        // RFC 6675 §5.1: fill fresh holes under slow start, not SetPipe.
        // Timeout-era originals do not consume the new congestion window.
        // Count the retransmitted prefix once, plus data first sent after RTO.
        let retransmitted_end = if high_rxt.after(boundary) {
            boundary
        } else {
            high_rxt
        };
        let retransmitted = if retransmitted_end.after(self.snd_una) {
            self.scoreboard
                .unsacked_bytes(self.snd_una, retransmitted_end)
        } else {
            0
        };
        let new_start = if boundary.after(self.snd_una) {
            boundary
        } else {
            self.snd_una
        };
        retransmitted + self.scoreboard.unsacked_bytes(new_start, self.data_high())
    }

    // Pure planning shared by cumulative RTO/Reno, SACK/RACK and TLP data.
    // Persist deliberately bypasses this rule and never consumes retry credit.
    //= https://www.rfc-editor.org/rfc/rfc9937#section-3
    //= reason=Fresh ordinary/PRR/TLP output is bounded by the latest rwnd. Reconcile this inherited definition only with RFC9293 section3.8.6 MAY-7 old-data shrink retries and section3.8.6.1 mandatory zero-window probes; scaled retries additionally obey RFC7323 section2.4 items4/5 (originally in-window, first/sub-scale permission, otherwise current window). retry_limit is shared by RTO/Reno/SACK/RACK/TLP; missing scaled metadata cannot authorize beyond-window retries. Persist is separate and active strict PRR is cancelled before probing. Wire/shrink matrices and scaled retry regressions assert these limits, not a general recovery exemption.
    //# At any given time, a connection MUST
    //# NOT send data with a sequence number higher than the sum of
    //# SND.UNA and rwnd.
    fn retry_limit(&self, seq: Seq, proposed: u32) -> u32 {
        let proposed = proposed.min(self.data_high().distance_from(seq));
        // Keep probe repairs within the original gap even after PTB cancels
        // the probe's search result; trailing bytes may already be delivered.
        let proposed = self
            .cold.pmtud
            .as_ref()
            .map_or(proposed, |p| p.repair_limit(seq, proposed));
        let window = self.snd_wnd.saturating_sub(seq.distance_from(self.snd_una));
        if self.snd_wnd == 0 {
            return 0;
        }
        if self.scaling
            && let Some(span) = self
                .rack
                .original_retry_span(seq, seq.wrapping_add(proposed))
        {
            let limit = span.retry_end.distance_from(seq);
            let edge = self.snd_una.wrapping_add(self.snd_wnd);
            // RFC7323 tests the segment's sequence number (SEG.SEQ), not
            // its last byte; permitted retries still stop at original/coverage edges.
            let near_edge = seq.in_window(self.snd_una, self.snd_wnd) == Some(true)
                || seq.distance_from(edge) < (1u32 << self.peer_scale);
            if span.originally_in_window && (span.successful_retries == 0 || near_edge) {
                return limit;
            }
            return limit.min(window);
        }
        // RFC9293 MAY-7 opt-in cannot override RFC7323 scaled retry rules,
        // including when the original-validity/retry ledger is unavailable.
        if !self.scaling && self.config.retransmit_beyond_window {
            proposed
        } else {
            proposed.min(window)
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= reason=Output ACK field is the receive frontier; established reply flags and sequence are explicitly checked.
    //# If the ACK control bit is set, this field contains the value of the next sequence number
    //# the sender of the segment is expecting to receive. Once a connection is established,
    //# this is always sent.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
    //= reason=SYN precedes queued data, FIN follows it; sequence numbers checked across wrap, handshake_queues_sends_until_established checks SYN consumes one.
    //# For sequence number purposes, the SYN is considered to occur before the first actual
    //# data octet of the segment in which it occurs, while the FIN is considered to occur after
    //# the last actual data octet in a segment in which it occurs.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //= reason=ISS/ISS+1 are checked on committed SYN output; active API enqueues SYN and driver polls, rather than emitting inline.
    //# A SYN segment of the form <SEQ=ISS><CTL=SYN> is sent. Set SND.UNA to ISS, SND.NXT to
    //# ISS+1, enter SYN-SENT state, and return.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Enabled receiver emits kind 5 after SYN permission; reordered data yields SACK and gap fill removes it.
    //# If the data receiver has received a SACK-Permitted option on the SYN for
    //# this connection, the data receiver MAY elect to generate SACK options as
    //# described below.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Output gates kind 5 on sack_send, set only from SYN permission and local config.
    //# If the data receiver has not received a SACK-Permitted option for a given
    //# connection, it MUST NOT send SACK options on that connection.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Output uses available TCP/path option budget; tests assert 4 ordinary slots or 3 with timestamps, payload clipping and failed-output rollback.
    //# * The data receiver SHOULD include as many distinct SACK blocks as possible
    //# in the SACK option.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Update/IsLost/SetPipe are byte-range scoreboard functions; NextSeg is in poll-driven output selection, not a literal function. Focused scoreboard reference and priority tests provide behavioral evidence.
    //# For the purposes of the algorithm defined in this document, the scoreboard
    //# SHOULD implement the following functions:
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated non-RACK/non-PRR SACK; full-budget and piggybacked-SACK regressions exercise lost/new/speculative/rescue priority. IsLost uses SMSS independently of output clipping; markers commit only after encoding.
    //# NextSeg () MUST return the sequence number range of the next segment that is
    //# to be transmitted, per the following rules:
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
    //# (1) If there exists a smallest unSACKed sequence number 'S2' that meets the
    //# following three criteria for determining loss, the sequence range of one
    //# segment of up to SMSS octets starting with S2 MUST be returned.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated non-RACK/non-PRR SACK; full-budget and budget-116 tests send fresh data before nonlost holes and keep RecoveryPoint fixed.
    //# (2) If no sequence number 'S2' per rule (1) exists but there exists
    //# available unsent data and the receiver's advertised window allows, the
    //# sequence range of one segment of up to SMSS octets of previously unsent data
    //# starting with sequence number HighData+1 MUST be returned.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. With no new/lost segment, speculative offset 768 is sent before tail rescue, then high_rxt advances.
    //# (3) If the conditions for rules (1) and (2) fail, but there exists an
    //# unSACKed sequence number 'S3' that meets the criteria for detecting loss
    //# given in steps (1.a) and (1.b) above (specifically excluding step (1.c)),
    //# then one segment of up to SMSS octets starting with S3 SHOULD be returned.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Rescue contains the highest outstanding unsacked byte; success sets RescueRxt to fixed recovery boundary, retry does not consume it and a second rescue is denied.
    //# If HighACK is greater than RescueRxt (or RescueRxt is undefined), then one
    //# segment of up to SMSS octets that MUST include the highest outstanding
    //# unSACKed sequence number SHOULD be returned, and RescueRxt set to
    //# RecoveryPoint.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Rescue leaves high_rxt unchanged, explicitly asserted.
    //# HighRxt MUST NOT be updated.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. No remaining permitted candidate yields Ok(None); rescue test separately denies repeated rescue.
    //# (5) If the conditions for each of (1), (2), (3), and (4) are not met, then
    //# NextSeg () MUST indicate failure, and no segment is returned.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated non-RACK/non-PRR SACK; each output poll recomputes SetPipe and sends up to the packet budget while SMSS credit and peer window permit. Integrated tests exhaust two-SMSS credit from one ACK, check window/option limits and failed-output rollback.
    //# (3) The TCP MAY transmit previously unsent data segments as per Limited
    //# Transmit [RFC5681], except that the number of octets which may be sent is
    //# governed by pipe and cwnd as follows:
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated non-RACK/non-PRR SACK; active recovery polls consume pipe/cwnd credit and stop below SMSS; separate limited-transmit regression checks the pre-recovery loop.
    //# (C) If cwnd - pipe >= 1 SMSS, the sender SHOULD transmit one or more
    //# segments as follows:
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Output uses scoreboard lowest/tail-hole selection and fails without a candidate; test checks multiple output ranges then Ok(None).
    //# (C.1) The scoreboard MUST be queried via NextSeg () for the sequence number
    //# range of the next segment to transmit (if any), and the given segment sent.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Successful nonrescue output advances high_rxt; rescue explicitly leaves it unchanged; failed encode does not commit either.
    //# (C.2) If any of the data octets sent in (C.1) are below HighData, HighRxt
    //# MUST be set to the highest sequence number of the retransmitted segment
    //# unless NextSeg () rule (4) was invoked for this retransmission.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-6
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Optional timer variant uses the shared successful-retransmission commit path. sack_multiloss_selective_recovery_and_transactional_entry asserts exact send_time+rto after both retransmissions, failed-output stability and nonadvancing-SACK nonrestart; sack_rto_discards_advice_retransmits_head_and_guards_epoch checks entry and expiry.
    //# Therefore, we give implementers the latitude to use the standard
    //# [RFC6298]-style RTO management or, optionally, a more careful variant that
    //# re-arms the RTO timer on each retransmission that is sent during recovery
    //# MAY be used.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-9
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Section 9 restates rule (3), not a new algorithm; speculative retransmission is selected and asserted before rescue.
    //# Rule (3) of NextSeg() has been changed from MAY to SHOULD, to appropriately
    //# reflect the opinion of the authors and working group that it should be left
    //# in, rather than out, if an implementor does not have a compelling reason to
    //# do otherwise.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Wire ACK remains cumulative across SACK reports and advances to end only after gap fill.
    //# When missing segments are received, the data receiver acknowledges the data
    //# normally by advancing the left window edge in the Acknowledgement Number
    //# Field of the TCP header. The SACK option does not change the meaning of the
    //# Acknowledgement Number field.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Equivalent byte-range strategy skips SACKed intervals in retransmission selection; test sends only missing offsets 0 and 256. RTO intentionally clears advice.
    //# After the SACKed bit is turned on (as the result of processing a received
    //# SACK option), the data sender will skip that segment during any later
    //# retransmission.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-2
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. data_high is the exclusive transmitted data edge; new output advances snd_nxt but excludes FIN.
    //# "HighData" is the highest sequence number transmitted at a given point.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-2
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. high_rxt is exclusive; only successful nonrescue retransmissions advance it.
    //# "HighRxt" is the highest sequence number which has been retransmitted during
    //# the current loss recovery phase.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-2
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. rescue_rxt grants a single tail retransmission and tracks recovery boundary after success.
    //# "RescueRxt" is the highest sequence number which has been optimistically
    //# retransmitted to prevent stalling of the ACK clock when there is loss at the
    //# end of the window and no new data is available for transmission.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-2
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Recovery pipe bounds output; independent scoreboard per-byte oracle checks computation.
    //# "Pipe" is a sender's estimate of the number of bytes outstanding in the
    //# network. This is used during recovery for limiting the sender's sending
    //# rate. The pipe variable allows TCP to use fundamentally different congestion
    //# control than the algorithm specified in [RFC5681]. The congestion control
    //# algorithm using the pipe estimate is often referred to as the "pipe
    //# algorithm".
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
    //# (1.a) S2 is greater than HighRxt.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
    //# (1.b) S2 is less than the highest octet covered by any received SACK.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
    //# (1.c) IsLost (S2) returns true.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Limited-transmit pipe passes snd_una (exclusive HighACK) as high_rxt.
    //# (3.1) Set HighRxt to HighACK.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated non-RACK/non-PRR SACK; each output poll recomputes SetPipe and sends up to the packet budget while SMSS credit and peer window permit. Integrated tests exhaust two-SMSS credit from one ACK, check window/option limits and failed-output rollback.
    //# (3.2) Run SetPipe ().
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated non-RACK/non-PRR SACK; each output poll recomputes SetPipe and sends up to the packet budget while SMSS credit and peer window permit. Integrated tests exhaust two-SMSS credit from one ACK, check window/option limits and failed-output rollback.
    //# (3.3) If (cwnd - pipe) >= 1 SMSS, there exists previously unsent data, and
    //# the receiver's advertised window allows, transmit up to 1 SMSS of data
    //# starting with the octet HighData+1 and update HighData to reflect this
    //# transmission, then return to (3.2).
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. entry_pending retransmits snd_una regardless of advisory SACK, bounded by real data high, output and peer window; sack_entry_retransmits_sacked_head_transactionally checks committed exclusive HighRxt/RescueRxt and SetPipe after success, not failure.
    //# (4.3) Retransmit the first data segment presumed dropped -- the segment
    //# starting with sequence number HighACK + 1. To prevent repeated
    //# retransmission of the same data or a premature rescue retransmission, set
    //# both HighRxt and RescueRxt to the highest sequence number in the
    //# retransmitted segment.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Poll-driven output continues recovery candidates until cwnd credit exhausted.
    //# (4.5) In order to take advantage of potential additional available cwnd,
    //# proceed to step (C) below.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. No candidate returns no segment; multiloss and rescue tests assert Ok(None).
    //# If NextSeg () returns failure (no data to send), return without sending
    //# anything (i.e., terminate steps C.1 -- C.5).
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Successful new data advances exclusive snd_nxt; test checks one-SMSS advance while recovery point remains fixed.
    //# (C.3) If any of the data octets sent in (C.1) are above HighData, HighData
    //# must be updated to reflect the transmission of previously unsent data.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Non-RACK pipe increments by actual successfully encoded bytes; test fills pipe exactly to cwnd and denies next poll.
    //# (C.4) The estimate of the amount of data outstanding in the network must be
    //# updated by incrementing pipe by the number of octets transmitted in (C.1).
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. One segment per output poll; successive polls select ranges until credit less than SMSS, equivalent to loop.
    //# (C.5) If cwnd - pipe >= 1 SMSS, return to (C.1)
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Post-RTO selection fills fresh holes without the normal fast-recovery NextSeg priorities/rescue and stays guarded until old flight is cumulatively covered.
    //# The exact algorithm for this selection is not specified in this document
    //# (specifically NextSeg () is inappropriate during loss recovery after an
    //# RTO).
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
    //= reason=TLP branch prefers lowest unsent data fitting the receive window, even beyond cwnd; commit advances SND.NXT and charges FlightSize.
    //# If both conditions are met, then the sender SHOULD transmit a
    //# previously unsent data segment, if one exists and the receive window
    //# allows, and increment the FlightSize accordingly.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
    //= reason=Output falls back to the tail segment and commits retransmitted probe state only on successful encode.
    //# If such an unsent segment is not available, then the sender SHOULD
    //# retransmit the highest-sequence segment sent so far and set
    //# TLP.is_retrans to true.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
    //= reason=All successfully encoded non-persist/non-keepalive data, including new/retransmitted TLP, calls Rack::transmit with committed boundaries and now.
    //# The sender MUST follow the RACK transmission procedures in the "Upon
    //# Transmitting a Data Segment" section upon sending either a
    //# retransmission or a new data loss probe.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
    //= reason=Probe commit clears PTO and arms now+RTO; failed encode leaves the expiry-armed fallback intact.
    //# After attempting to send a loss probe, regardless of whether a loss
    //# probe was sent, the sender MUST re-arm the RTO timer, not the PTO
    //# timer, if the FlightSize is not zero.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.2
    //= reason=When RACK is enabled, selection uses Rack::lowest_lost and time-based pipe instead of unchanged RFC6675 NextSeg; the disabled/fallback profile retains RFC6675.
    //# Therefore, the algorithm [RFC6675]
    //# MUST NOT be used with RACK-TLP; instead, a modified recovery
    //# algorithm that carefully addresses such a case is needed.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
    //= reason=RACK loss selection is clipped by recovery credit/PRR, then receive-window limits; timer marking alone does not emit bytes.
    //# A segment marked
    //# as lost by RACK-TLP MUST NOT be retransmitted until congestion
    //# control deems this appropriate.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
    //= reason=Requires fresh RTT at selection and clears it only when nonempty probe commits.
    //# Second, the sender has obtained an RTT measurement since the last
    //# loss probe transmission or the start of the connection, whichever
    //# was later.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
    //= reason=TLP may send one packet past cwnd but within receive window; committed new bytes advance SND.NXT, so flight includes overcommit (not limited-transmit credit).
    //# The only exception -- the only way in which RACK-TLP modulates the
    //# congestion control algorithm -- is that one outstanding loss probe
    //# can be sent even if the congestion window is fully used.  However,
    //# this temporary overcommit is accounted for and credited in the in-
    //# flight data tracked for congestion control, so that congestion
    //# control will erase the overcommit upon the next ACK.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-1
    //= reason=Default/configured >=1s timing evidence; subsecond compatibility is a scoped departure, not universal MUST conformance. Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# However, a TCP MUST NOT be more aggressive than the following algorithms allow.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# TCP MUST use Karn's algorithm [KP87] for taking RTT samples.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# That is, RTT samples MUST NOT be made using segments that were retransmitted (and thus
    //# for which it is ambiguous whether the reply was for the first instance of the packet
    //# or a later instance).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=Partial evidence only; TODO remains. Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# A TCP implementation MUST take at least one RTT measurement per RTT (unless that is
    //# not possible per Karn's algorithm).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Partial evidence only; TODO remains. Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# An implementation MUST manage the retransmission timer(s) in such a way that a segment
    //# is never retransmitted too early, i.e., less than one RTO after the previous
    //# transmission of that segment.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Partial evidence only; TODO remains. Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# The following is the RECOMMENDED algorithm for managing the retransmission timer:
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=Partial evidence only; TODO remains. Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# However, when using the timestamp option, each ACK can be used as an RTT sample. RFC
    //# 1323 [JBB92] suggests that TCP connections utilizing large congestion windows should
    //# take many RTT samples per window of data to avoid aliasing effects in the estimated
    //# RTT.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Partial evidence only; TODO remains. Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# (5.1) Every time a packet containing data is sent (including a retransmission), if the
    //# timer is not running, start it running so that it will expire after RTO seconds (for
    //# the current value of RTO).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# (5.4) Retransmit the earliest segment that has not been acknowledged by the TCP
    //# receiver.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# (5.6) Start the retransmission timer, such that it expires after RTO seconds (for the
    //# value of RTO after the doubling operation outlined in 5.5).
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Partial evidence only; TODO remains. Successful encode commit only; ordinary data starts an absent RTO and retransmission re-arms it. SYN/FIN count as sequence space. RACK/TLP loss detection and persist are separate paths, not evidence for literal RTO timing in every profile.
    //# The procedures specified in Section 3.2 of [RFC5681] are followed, with the
    //# modifications listed below.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=NewReno partial ACK schedules retx_pending; committed output starts at snd_una. newreno_partial_ack_wire_timer_and_exit_boundaries asserts each missing sequence/payload, continued recovery and failed-output rollback, including wrap.
    //# In this case, retransmit the first unacknowledged segment.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts no fresh output with flight>=cwnd, one fresh MSS with credit, rwnd/SWS suppression then permission, MSS payload bounds and failed-output rollback.
    //# Send a new segment if permitted by the new value of cwnd.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Selected full-ACK option1 cwnd=min(ssthresh,max(FlightSize,SMSS)+SMSS). Lost-duplicate-ACK wire trace newreno_partial_ack_wire_timer_and_exit_boundaries polls to exhaustion: two fresh MSS at zero flight, one at residual one-MSS flight.
    //# In Section 3.2, step 3 above, it is noted that implementations should take measures to
    //# avoid a possible burst of data when leaving fast recovery, in case the amount of new
    //# data that the sender is eligible to send due to the new value of the congestion window
    //# is large.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Non-SACK Limited Transmit: each of first two duplicate ACKs yields one unsent SMSS; output then stops, total extra flight is two MSS, and third ACK threshold excludes those bytes. SACK fresh-evidence gating is tested separately; not a PRR output claim.
    //# On the first and second duplicate ACKs received at a sender, a TCP SHOULD send a segment
    //# of previously unsent data per [RFC3042] provided that the receiver's advertised window
    //# allows, the total FlightSize would remain less than or equal to cwnd plus 2*SMSS, and
    //# that new data is available for transmission.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-2
    //= reason=Ordinary new data uses min(rwnd,cwnd)-flight; section3.2 Limited Transmit extends cwnd by at most two MSS. Negotiated SACK selects RFC6675 pipe, RFC9937 PRR selects exact byte credit, RACK selects RFC8985 modified pipe, and TLP permits one accounted probe. retry_limit restricts old-data receive-window exceptions; zero-window output is only the prescribed probe. output_policy wire matrix tests these choices, not section4.3 half-flight packet counts.
    //# At any given time, a TCP MUST NOT send data with a sequence number higher than the sum of the highest acknowledged sequence number and the minimum of cwnd and rwnd.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Shared congestion ACK/timeout processing selects slow start or byte-counting avoidance; ordinary output uses their computed cwnd, including reduced-cwnd recovery exit. Selected advanced recovery/probe budgets are tested separately in output_policy.
    //# The slow start and congestion avoidance algorithms MUST be used by a TCP sender to control the amount of outstanding data being injected into the network.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3
    //= reason=Selected algorithm evidence, not a blanket exception: ordinary min windows, controlled Limited Transmit, non-RACK/non-PRR RFC6675 pipe, RFC9937 PRR byte credit, RFC8985 modified RACK recovery and one accounted TLP probe; retry_limit allows only prescribed old-data retry exceptions. output_policy asserts exact output and exhaustion. Section4.3 literal segment-count TODO remains independent.
    //# In some situations, it may be beneficial for a TCP sender to be more conservative than the algorithms allow; however, a TCP MUST NOT be more aggressive than the following algorithms allow (that is, MUST NOT send data when the value of cwnd computed by the following algorithms would not allow the data to be sent).
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= reason=ACK/eligible duplicate ACK/RTO output follows the selected ordinary congestion algorithm or negotiated advanced-recovery budget, with RFC8985 one-probe extension; output_policy and ECN wire traces test those paths. Not whole RFC2581/5681 compliance or a section4.3 half-flight claim.
    //# TCP follows existing algorithms for sending data packets in response to incoming ACKs, multiple duplicate acknowledgments, or retransmit timeouts [RFC2581].
    #[cfg(test)]
    pub(crate) fn transmit(
        &mut self,
        now: Instant,
        out: &mut [u8],
    ) -> Result<Option<usize>, Error> {
        self.with_local_tx(|c, pool| {
            c.transmit_selected_in(pool, now, out, usize::MAX, true, false)
                .map(|opt| opt.map(|s| s.total_len))
        })
    }

    #[cfg(test)]
    pub(crate) fn transmit_selected(
        &mut self,
        now: Instant,
        out: &mut [u8],
        reserve: bool,
    ) -> Result<Option<usize>, Error> {
        self.with_local_tx(|c, pool| {
            c.transmit_selected_in(pool, now, out, usize::MAX, true, reserve)
                .map(|opt| opt.map(|s| s.total_len))
        })
    }

    pub(crate) fn transmit_selected_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        out: &mut [u8],
        packet_limit: usize,
        gather: bool,
        reserve: bool,
    ) -> Result<Option<SelectedOutput>, Error> {
        self.transmit_selected_with_gso_in(pool, now, out, packet_limit, gather, reserve, None)
    }

    #[cfg(test)]
    pub(crate) fn transmit_shared_selected(
        &mut self,
        now: Instant,
        out: &mut [u8],
        payload: &mut Vec<crate::Payload>,
    ) -> Result<Option<usize>, Error> {
        self.with_local_tx(|c, pool| {
            c.transmit_shared_selected_in(pool, now, out, usize::MAX, payload)
                .map(|opt| opt.map(|s| s.total_len))
        })
    }

    pub(crate) fn transmit_shared_selected_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        out: &mut [u8],
        packet_limit: usize,
        payload: &mut Vec<crate::Payload>,
    ) -> Result<Option<SelectedOutput>, Error> {
        payload.clear();
        if payload.capacity() == 0 {
            return Err(Error::InvalidArgument);
        }
        self.send.set_shared_output(Some(payload.capacity()));
        let mut selected = None;
        let result = self.transmit_selected_payload(
            pool,
            now,
            out,
            packet_limit,
            true,
            true,
            None,
            Some(&mut *payload),
            &mut selected,
        );
        self.send.set_shared_output(None);
        if result.is_err() {
            payload.clear();
        }
        result.map(|()| selected)
    }

    #[cfg(test)]
    pub(crate) fn transmit_selected_with_gso(
        &mut self,
        now: Instant,
        out: &mut [u8],
        reserve: bool,
        gso: Option<crate::GsoLimits>,
    ) -> Result<Option<usize>, Error> {
        self.with_local_tx(|c, pool| {
            c.transmit_selected_with_gso_in(pool, now, out, usize::MAX, true, reserve, gso)
                .map(|opt| opt.map(|s| s.total_len))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn transmit_selected_with_gso_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        out: &mut [u8],
        packet_limit: usize,
        gather: bool,
        reserve: bool,
        gso: Option<crate::GsoLimits>,
    ) -> Result<Option<SelectedOutput>, Error> {
        let mut selected = None;
        self.transmit_selected_payload(
            pool,
            now,
            out,
            packet_limit,
            gather,
            reserve,
            gso,
            None,
            &mut selected,
        )?;
        Ok(selected)
    }

    #[cfg(test)]
    pub(crate) fn transmit_offered(
        &mut self,
        now: Instant,
        out: &mut [u8],
        record: &mut Option<StreamRecord>,
    ) -> Result<Option<usize>, Error> {
        self.with_local_tx(|c, pool| {
            let mut selected = None;
            c.transmit_offered_in(pool, now, out, usize::MAX, true, record, &mut selected)?;
            Ok(selected.map(|s| s.total_len))
        })
    }

    // The caller lends an empty destination. A successfully encoded segment
    // fills it in place, including when the general planner supplies the output.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn transmit_offered_in(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        out: &mut [u8],
        packet_limit: usize,
        gather: bool,
        record: &mut Option<StreamRecord>,
        selected: &mut Option<SelectedOutput>,
    ) -> Result<(), Error> {
        // A directly offered packet has a scalar backend buffer. Keep its
        // selection and accounting together while the owner is borrowed.
        if self.selects_stream()
            && !self.pacing_enabled()
            && !self.local_refusals
            // A clock review can discard the RACK head during selection.
            && now < self.sample_review
            && self.rack.valid()
        {
            if self.stream_queue_drained() {
                debug_assert!(self.output_idle());
                return self.check_time(now);
            }
            if self.send.len() == 0 && self.flight() == 0 {
                self.select_output_into::<true, true, true>(
                    pool,
                    now,
                    out,
                    packet_limit,
                    gather,
                    true,
                    None,
                    None,
                    Some(record),
                    selected,
                )
            } else {
                self.select_output_into::<true, true, false>(
                    pool,
                    now,
                    out,
                    packet_limit,
                    gather,
                    true,
                    None,
                    None,
                    Some(record),
                    selected,
                )
            }
        } else {
            self.transmit_selected_payload(
                pool,
                now,
                out,
                packet_limit,
                gather,
                true,
                None,
                None,
                selected,
            )
        }
    }

    fn selects_stream(&self) -> bool {
        self.state == State::Established
            && self.stream_output_only()
            && !self.shutdown
            && !self.limited_pending
            && self.cold.pmtud.is_none()
            && !self.receive.has_sack_blocks()
    }

    pub(crate) fn finish_offered_record(&mut self, record: StreamRecord) {
        let departure = record.departure(self, self.now);
        if !record.has_data() {
            self.cold.last_departure = Some(departure);
        self.cold_tx_dirty = true;
            return;
        }
        if self.sample.is_none() {
            self.sample = Some((record.end, self.now));
        }
        self.settle_offered_stream(&record);
        self.last_sent = self.now;
        self.cold.last_departure = Some(departure);
        self.cold_tx_dirty = true;
        self.rack
            .record_transmission(record.start, record.end, self.now, false, true);
        self.cold.reserved_ledger = self.rack.departure_selection();
        self.arm_work_with_probe(true);
    }

    #[allow(clippy::too_many_arguments)]
    fn transmit_selected_payload(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        out: &mut [u8],
        packet_limit: usize,
        gather: bool,
        reserve: bool,
        gso: Option<crate::GsoLimits>,
        shared: Option<&mut Vec<crate::Payload>>,
        selected: &mut Option<SelectedOutput>,
    ) -> Result<(), Error> {
        // A connection is offered output after every change, and most changes
        // (input, a read, the send that took its last data) leave it nothing
        // to send. The selection below would find that only after building
        // its options and planning every kind of output; see it at once, as
        // Linux tests the send head before tcp_write_xmit.
        if self.output_idle() {
            let idle = self.check_time(now);
            // The selection finds nothing either, and changes nothing doing
            // so.
            #[cfg(debug_assertions)]
            debug_assert_eq!(
                self.select_output::<false, false, false>(
                    pool,
                    now,
                    out,
                    packet_limit,
                    gather,
                    reserve,
                    gso,
                    shared,
                    None
                ),
                idle.map(|()| None),
                "an idle connection selected output"
            );
            return idle;
        }
        if gso.is_none() && shared.is_none() && self.selects_stream() {
            self.select_output_into::<true, false, false>(
                pool,
                now,
                out,
                packet_limit,
                gather,
                reserve,
                None,
                None,
                None,
                selected,
            )
        } else {
            self.select_output_into::<false, false, false>(
                pool,
                now,
                out,
                packet_limit,
                gather,
                reserve,
                gso,
                shared,
                None,
                selected,
            )
        }
    }

    // Whether this connection certainly has nothing to send: no reset,
    // acknowledgment, SYN or probe owed, no retransmission or recovery work,
    // every queued octet and any FIN sent, and no administrative PMTU target
    // whose deferral a selection would record. Each of these is set by a
    // change, never by time alone.
    pub(crate) fn output_idle(&self) -> bool {
        self.stream_queue_drained()
            && self.stream_output_only()
            && !(self.shutdown && self.cold.fin_sequence.is_none())
            && self
                .cold.pmtud
                .as_ref()
                .is_none_or(|p| p.administrative_target().is_none())
    }

    pub(crate) fn stream_queue_drained(&self) -> bool {
        !self.ack_pending && self.send.len() <= self.snd_nxt.distance_from(self.send_base) as usize
    }

    /// Whether this connection's next output poll could form a multi-segment
    /// GSO aggregate (or alter `burst_push` under `output_group_flush`).
    /// Conservatively lower-bounds `wire_mss` for timestamps, SACK options, and
    /// downward PMTU probes so no TSO-eligible connection takes the scalar
    /// `offer_fresh_transmit` path.
    pub(crate) fn may_segment_gso(&self) -> bool {
        // Two segments need more than the smallest of them unsent; that
        // fails most often, so it goes before the output kinds below.
        let offset = self.snd_nxt.distance_from(self.send_base) as usize;
        let unsent = self.send.len().saturating_sub(offset);
        if unsent == 0 {
            return false;
        }
        let has_sack = self.sack_send && !self.sack_omit && self.receive.has_sack_blocks();
        let min_wire_mss = || {
            let ts_len = if self.timestamps { 12 } else { 0 };
            let sack_max = if has_sack {
                let blocks = (40usize - ts_len).saturating_sub(4) / 8;
                4 + blocks * 8
            } else {
                0
            };
            self.gso_min_wire_mss(ts_len, sack_max)
        };
        // A managed MSS already fits the path budget with the option-free or
        // timestamp-only header (select_output asserts it), so without SACK
        // blocks or a PMTU probe the smallest segment is the MSS itself.
        let fits = if !has_sack
            && self.managed_path_active()
            && self.mss > 1
            && (!self.pmtud_active() || self.cold.pmtud.as_ref().is_none_or(|p| p.probe.is_none()))
        {
            debug_assert_eq!(self.mss, min_wire_mss());
            unsent <= self.mss
        } else {
            unsent <= min_wire_mss()
        };
        !(fits
            || self.pending_rst.is_some()
            || self.challenge_ack_pending
            || self.syn_pending
            || self.retx_pending
            || self.tlp_pending
            || self.probe_pending
            || self.limited_pending
            || self.legacy_pacing_only()
            || self.config.pacing.is_some_and(|p| p.max_burst_segments < 2)
            || !self.rack.valid())
    }

    /// Fast O(1) pre-check for `plan_fresh_group`: returns `true` only when
    /// this connection has more than one wire-MSS of unsent fresh payload bytes
    /// ready (so a `<= MSS` write or pure ACK bails in hot-field instructions
    /// with zero `self.cold` dereference on the common path).
    #[inline(always)]
    pub(crate) fn has_multi_segment_fresh(&self) -> bool {
        let offset = self.snd_nxt.distance_from(self.send_base) as usize;
        let unsent = self.send.len().saturating_sub(offset);
        if unsent <= 1 {
            return false;
        }
        let header_len = if self.timestamps { 32 } else { 20 };
        let limit = if self.rare_timers.get() {
            self.path_payload_limit()
        } else {
            self.configured_path_payload_limit()
        };
        let wire_mss = self.mss.min(limit.saturating_sub(header_len));
        wire_mss != 0 && unsent > wire_mss
    }

    /// Pure read-only GSO planner + single-pass zero-checksum TCP TSO header
    /// encoder for synchronous `Endpoint::offer_fresh_transmit_group`.
    /// Mutates ZERO connection state so a callback refusal leaves the
    /// connection untouched without capturing an `OutputReservation`.
    #[inline(never)]
    pub(crate) fn plan_fresh_group(
        &self,
        now: Instant,
        limits: crate::TransmitGroupLimits,
        out: &mut [u8],
    ) -> Result<FreshGroupPlanOutcome, Error> {
        self.check_time(now)?;
        if self.cold.local_resource.is_some_and(|r| r.retry_at.is_some()) || self.timestamp_ambiguous
        {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }
        if !self.selects_stream()
            || self.local_refusals
            || now >= self.sample_review
            || !self.rack.valid()
            || self.legacy_pacing_only()
            || self.snd_up.is_some()
            || self.ecn_pause.is_some_and(|deadline| now < deadline)
        {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }
        if self.stream_queue_drained() {
            return Ok(FreshGroupPlanOutcome::Empty);
        }
        if limits.max_segments < 2 || limits.max_bytes < 2 {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }
        if self.timestamps && !limits.allow_options {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }
        if self.ecn_cwr_pending && !limits.allow_cwr {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }
        if self.config.pacing.is_some() && self.general_pacing_deadline(now).is_some() {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }

        let option_len = if self.timestamps { 12 } else { 0 };
        let header_len = 20 + option_len;
        if out.len() < header_len {
            return Err(Error::OutputTooSmall);
        }
        let wire_mss = self
            .mss
            .min(self.path_payload_limit().saturating_sub(header_len));
        if wire_mss == 0 {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }
        let offset = self.snd_nxt.distance_from(self.send_base) as usize;
        let unsent = self.send.len().saturating_sub(offset);
        if unsent <= wire_mss {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }

        let tick = self
            .config
            .timestamp_granularity
            .tick_in(now, self.config.timebase);
        let tick_bytes = if tick == self.timestamp_tick {
            self.timestamp_bytes
        } else {
            0
        };
        let timestamp_credit = if self.timestamps {
            self.config
                .timestamp_bytes_per_tick
                .saturating_sub(tick_bytes)
        } else {
            u32::MAX
        };
        if (timestamp_credit as usize) <= wire_mss {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }

        let idle_before_send =
            self.flight() == 0 && now.saturating_sub(self.last_sent) >= self.rto();
        let cwnd = if idle_before_send {
            self.congestion.cwnd().min(self.restart_window())
        } else {
            self.congestion.cwnd()
        };
        let mut usable = self.snd_wnd.min(cwnd).saturating_sub(self.flight()) as usize;
        let startup_room = self.initial_pacing_room();
        if startup_room != 0 {
            usable = usable.min(startup_room as usize);
        }
        let allowance = if self.cold.managed_path.is_some() {
            self.send_space().saturating_sub(offset)
        } else {
            self.fresh_send_allowance()
        };
        usable = usable.min(allowance).min(self.fresh_entry_room());
        if usable <= wire_mss {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }

        let position = self.acknowledged + offset as u64;
        let stamp_room = if self.tx_timestamps_active() {
            match self.cold.tx_timestamps.pending_transmit_from(position) {
                Some(target) => {
                    let before = usize::try_from(target - position).unwrap_or(usize::MAX);
                    before / wire_mss * wire_mss
                }
                None => usize::MAX,
            }
        } else {
            usize::MAX
        };
        if stamp_room <= wire_mss {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }

        let mut group_limit = limits.max_segments;
        if let Some(pacing) = self.config.pacing {
            group_limit = group_limit.min(self.paced_gso_segment_cap(pacing, cwnd, wire_mss));
        } else if self.config.output_group_flush {
            let rtt_us = self
                .config
                .timebase
                .us_from_ticks(self.rtt.srtt().unwrap_or(self.rtt.rto()))
                .max(1);
            let gain = if cwnd < self.congestion.ssthresh() {
                200u128
            } else {
                120
            };
            let bytes = u128::from(cwnd.max(self.data_flight())) * gain * 1000
                / (u128::from(rtt_us) * 100);
            let target = usize::try_from(bytes / wire_mss as u128)
                .unwrap_or(usize::MAX)
                .max(2);
            group_limit = group_limit.min(target.min((cwnd as usize / wire_mss / 2).max(1)));
        }
        let limit = self.rack.fresh_group_segments(wire_mss as u32, group_limit);
        if limit < 2 {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }

        let bounded = unsent
            .min(usable)
            .min(timestamp_credit as usize)
            .min(limits.max_bytes)
            .min(stamp_room);
        let record = self.send.record_len_within(offset, bounded);
        let full = (record / wire_mss).min(limit);
        if full == 0 {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }
        let flush_credit = self
            .cork_flush
            .filter(|&end| end.after(self.snd_nxt))
            .map_or(0, |end| end.distance_from(self.snd_nxt) as usize);
        let sent = full * wire_mss;
        let tail_avail = record - sent;
        let flush = flush_credit > sent;
        let tail_sendable = tail_avail != 0
            && (record < bounded
                || record == unsent
                    && !(self.nagle && !flush && self.minshall_check())
                    && (flush || self.sws_override || self.send.pushed(offset + sent, tail_avail))
                    && (!(self.cork || self.more)
                        || flush_credit.saturating_sub(sent) >= tail_avail));
        let tail = if full == record / wire_mss && full < limit && tail_sendable {
            tail_avail
        } else {
            0
        };
        let mut segments = full + usize::from(tail != 0);
        let mut total = sent + tail;

        let startup_flush = !self.congestion.in_recovery()
            && self.congestion.ecn_prr_end().is_none()
            && cwnd < self.congestion.ssthresh();
        let edge = (self.snd_wnd.min(cwnd).saturating_sub(self.flight())) as usize;
        if (!self.config.output_group_flush || startup_flush)
            && edge < total
            && edge >= wire_mss
            && edge.is_multiple_of(wire_mss)
            && self
                .send
                .pushed(offset + edge - wire_mss, unsent - edge + wire_mss)
        {
            segments = edge / wire_mss;
            total = edge;
        }
        if segments >= 2
            && let Some(first) = self.send.first_pushed_segment(offset, wire_mss, segments - 1)
        {
            segments = first + 1;
            total = segments * wire_mss;
        }
        if segments < 2 {
            return Ok(FreshGroupPlanOutcome::Unavailable);
        }

        let application_push = self.send.pushed(offset, total);
        let burst_push = (!self.config.output_group_flush || startup_flush)
            && self.flight().saturating_add(total as u32) == self.snd_wnd.min(cwnd)
            && self.send.push_after(offset);
        let mut flags = ACK;
        if application_push || burst_push {
            if !limits.allow_psh {
                if segments <= 2 {
                    return Ok(FreshGroupPlanOutcome::Unavailable);
                }
                // Drop final pushed segment so PSH stays on a scalar tail.
                segments -= 1;
                total = segments * wire_mss;
                if self.send.pushed(offset, total) {
                    return Ok(FreshGroupPlanOutcome::Unavailable);
                }
            } else {
                flags |= PSH;
            }
        }
        if self.ecn_echo {
            flags |= ECE;
        }
        if self.ecn_cwr_pending {
            flags |= CWR;
        }
        let ecn = if self.ecn_send() { 2 } else { 0 };
        let window = if self.ack_nomem {
            0
        } else {
            self.advertised_window(false)
        };
        let seq = self.snd_nxt;
        let end = seq.wrapping_add(total as u32);
        let ack_num = self.receive.next().0;
        let header = Header {
            source_port: (self.wire_ports >> 16) as u16,
            destination_port: self.wire_ports as u16,
            sequence: seq.0,
            acknowledgment: ack_num,
            flags,
            window,
            urgent_pointer: 0,
        };

        // Single-pass zero-checksum TCP TSO template header encode.
        out[..4].copy_from_slice(&self.wire_ports.to_be_bytes());
        out[4..8].copy_from_slice(&seq.0.to_be_bytes());
        out[8..12].copy_from_slice(&ack_num.to_be_bytes());
        out[12] = ((header_len / 4) as u8) << 4;
        out[13] = flags;
        out[14..16].copy_from_slice(&window.to_be_bytes());
        out[16..18].fill(0);
        out[18..20].fill(0);
        if self.timestamps {
            let ts_val = self.timestamp_value_at(tick);
            out[20..24].copy_from_slice(&[1, 1, 8, 10]);
            out[24..28].copy_from_slice(&ts_val.to_be_bytes());
            out[28..32].copy_from_slice(&self.ts_recent.to_be_bytes());
        }

        let received_syn_data_acked = self.has_syn_data
            && self
                .cold
                .received_syn_data_start
                .is_some_and(|start| Seq(ack_num).after(start));
        let data_ack =
            self.unacked_segments != 0 || (received_syn_data_acked && !self.cold.syn_data_acked);
        let push_at_end = self.send.push_at_end(offset, total);
        let initial_burst = startup_room >= total as u32;
        let pacing_interval = self.config.pacing.map(|pacing| {
            Pacer::interval(
                self.rtt.srtt().unwrap_or(self.rtt.rto()),
                cwnd,
                pacing.rate_gain_percent,
                pacing.max_bytes_per_second,
                self.config.timebase.units_per_second,
            )
        });

        Ok(FreshGroupPlanOutcome::Ready(FreshGroupPlan {
            start: seq,
            end,
            offset,
            payload_len: total,
            wire_mss,
            segments,
            header_len,
            header,
            unsent: unsent - total,
            tick,
            tick_bytes,
            timestamp: self.timestamps,
            idle_before_send,
            initial_burst,
            pacing_interval,
            data_ack,
            received_syn_data_acked,
            push_at_end,
            ecn,
            flags,
            window,
        }))
    }

    // The smallest payload a fresh stream segment can carry: the MSS less
    // the largest SACK option and any downward PMTU probe's lower bound.
    fn gso_min_wire_mss(&self, ts_len: usize, sack_max: usize) -> usize {
        let option_len = ts_len + sack_max;
        let ordinary_mss = if let Some(p) = self.cold.pmtud.as_ref().filter(|p| {
            p.probe
                .is_some_and(|probe| probe.size <= p.info.current_mtu)
        }) {
            self.mss.min(
                p.info
                    .search_low
                    .saturating_sub(u32::from(self.ip_header_len) + 20 + ts_len as u32)
                    .max(1) as usize,
            )
        } else {
            self.mss
        };
        ordinary_mss
            .saturating_sub(sack_max)
            .min(self.path_payload_limit().saturating_sub(20 + option_len))
    }

    // Control packets, probes and repairs all precede ordinary stream output.
    fn stream_output_only(&self) -> bool {
        // Test the six adjacent flag bytes with two scalar comparisons.
        let syn_through_persist = u32::from_ne_bytes([
            self.syn_pending as u8,
            self.challenge_ack_pending as u8,
            self.retx_pending as u8,
            self.probe_pending as u8,
        ]);
        let keepalive_and_tlp =
            u16::from_ne_bytes([self.keepalive_pending as u8, self.tlp_pending as u8]);
        syn_through_persist == 0
            && keepalive_and_tlp == 0
            && self.pending_rst.is_none()
            && self.fast_open_retry.is_none()
            && self.sack_recovery.is_none()
            && self.prr.is_none()
            && self.sack_post_rto.is_none()
            && self.ptb_idle()
    }

    #[cfg(any(test, debug_assertions))]
    #[allow(clippy::too_many_arguments)]
    fn select_output<const STREAM: bool, const OFFERED: bool, const ACK_ONLY: bool>(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        out: &mut [u8],
        packet_limit: usize,
        gather: bool,
        reserve: bool,
        gso: Option<crate::GsoLimits>,
        shared: Option<&mut Vec<crate::Payload>>,
        offered: Option<&mut Option<StreamRecord>>,
    ) -> Result<Option<SelectedOutput>, Error> {
        let mut selected = None;
        self.select_output_into::<STREAM, OFFERED, ACK_ONLY>(
            pool,
            now,
            out,
            packet_limit,
            gather,
            reserve,
            gso,
            shared,
            offered,
            &mut selected,
        )?;
        Ok(selected)
    }

    #[allow(clippy::too_many_arguments)]
    fn select_output_into<const STREAM: bool, const OFFERED: bool, const ACK_ONLY: bool>(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        out: &mut [u8],
        packet_limit: usize,
        gather: bool,
        reserve: bool,
        gso: Option<crate::GsoLimits>,
        shared: Option<&mut Vec<crate::Payload>>,
        offered: Option<&mut Option<StreamRecord>>,
        selected: &mut Option<SelectedOutput>,
    ) -> Result<(), Error> {
        self.check_time(now)?;
        if (self.local_resource_active()
            && self.cold.local_resource.is_some_and(|r| r.retry_at.is_some()))
            || self.timestamp_ambiguous
        {
            return Ok(()); // Owner must service the timer first.
        }
        let mode = OutputMode {
            stream: STREAM,
            offered: OFFERED,
            ack_only: ACK_ONLY,
        };
        if STREAM
            && OFFERED
            && !ACK_ONLY
            && self.single_segment_enabled()
            && let Some(plan) = self.single_segment_plan(now)
        {
            // With STREAM the general planner changes nothing: its PTB
            // repair and PMTU deferral never plan stream output.
            debug_assert_eq!(
                plan,
                self.plan_output(
                    mode,
                    now,
                    out.len(),
                    packet_limit,
                    reserve,
                    gso,
                    shared.is_some(),
                ),
                "the single-segment plan differs from the general one"
            );
            if reserve && shared.is_none() && let Some(offered_slot) = offered {
                return self.commit_single_pushed_tail(
                    pool,
                    now,
                    out,
                    packet_limit,
                    gather,
                    offered_slot,
                    selected,
                    plan,
                );
            }
            return self.commit_output(
                mode,
                pool,
                now,
                out,
                packet_limit,
                gather,
                reserve,
                shared,
                offered,
                selected,
                plan,
                PlanSource::SinglePushedTail,
            );
        }
        self.select_planned_output_into(
            mode, pool, now, out, packet_limit, gather, reserve, gso, shared, offered, selected,
        )
    }

    // Tiny dedicated leaf for the common offered single-segment pushed tail.
    // Keeps the 2,680-line general plan/commit path out of the hot TX icache.
    #[allow(clippy::too_many_arguments)]
    fn commit_single_pushed_tail(
        &mut self,
        pool: &mut TxPool,
        now: Instant,
        out: &mut [u8],
        packet_limit: usize,
        gather: bool,
        offered: &mut Option<StreamRecord>,
        selected: &mut Option<SelectedOutput>,
        plan: OutputPlan,
    ) -> Result<(), Error> {
        let count = plan.count;
        let seq = plan.seq;
        let offset = seq.distance_from(self.send_base) as usize;
        let push_at_end = self.send.push_at_end(offset, count);
        let option_len = plan.option_len;
        let timestamp = plan.timestamp;
        let timestamp_cost = count as u32;
        if timestamp_cost > plan.timestamp_credit {
            return Err(Error::TimestampBudgetExceeded);
        }
        debug_assert!(20 + option_len + count <= self.path_payload_limit());
        let header_len = 20 + option_len;
        let total_len = header_len + count;
        let required_out = if gather { total_len } else { header_len };
        if total_len > packet_limit || out.len() < required_out {
            return Err(Error::OutputTooSmall);
        }

        let mut flags = ACK | PSH;
        let ecn = if self.ecn_send() { 2 } else { 0 };
        if self.ecn_echo {
            flags |= ECE;
        }
        if self.ecn_cwr_pending {
            flags |= CWR;
        }
        let window = if self.ack_nomem {
            0
        } else {
            self.advertised_window(false)
        };
        let header = Header {
            source_port: (self.wire_ports >> 16) as u16,
            destination_port: self.wire_ports as u16,
            sequence: seq.0,
            acknowledgment: self.receive.next().0,
            flags,
            window,
            urgent_pointer: 0,
        };

        let partial = self.config.tcp_checksum_offload;
        let slice = if partial && !gather {
            Some(&[][..])
        } else {
            self.send.single_tx_slice(pool.arena(), offset, count)
        };
        let encoded = if let Some(slice) = slice {
            wire::encode_stream_slice(
                self.pseudo_header,
                self.wire_ports,
                header,
                timestamp,
                slice,
                count,
                out,
                partial,
                gather,
            )
        } else {
            self.encode_stream_multi_parts(
                pool.arena(),
                offset,
                count,
                header,
                timestamp,
                out,
                partial,
                gather,
            )
        };
        let written_len = encoded.map_err(|error| {
            if error == wire::WireError::OutputTooSmall {
                Error::OutputTooSmall
            } else {
                Error::Wire(error)
            }
        })?;
        *selected = Some(SelectedOutput {
            total_len,
            written_len,
            payload_offset: offset,
            payload_len: count,
            keepalive_garbage: false,
        });

        if self.cold_tx_dirty {
            self.clear_cold_tx_state();
        }
        let received_syn_data_acked = self.has_syn_data
            && self
                .cold
                .received_syn_data_start
                .is_some_and(|start| Seq(header.acknowledgment).after(start));
        let data_ack =
            self.unacked_segments != 0 || (received_syn_data_acked && !self.cold.syn_data_acked);
        let end = seq.wrapping_add(count as u32);
        debug_assert!(
            seq.distance_from(self.snd_una) < self.snd_wnd
                && end.distance_from(self.snd_una) <= self.snd_wnd
        );
        debug_assert!(self.rack.fresh_room() != 0);
        *offered = Some(StreamRecord {
            start: seq,
            end,
            unsent: 0,
            data_ack,
            window,
            received_syn_data_acked,
        });
        let start = self.acknowledged + u64::from(seq.distance_from(self.send_base));
        let range = TxStreamRange {
            start,
            end: start + count as u64,
        };
        if self.tx_timestamps_active() && !self.cold.tx_timestamps.is_empty() {
            self.cold.tx_timestamps.observe(
                range,
                TxTimestampStage::Scheduled,
                TxTimestampSource::Software,
                now,
                TxTimestampClock::CallerTicks(self.config.timebase),
            );
        }
        self.last_output_range = Some(range);
        if self.iw_open {
            if !self.cold.iw_started {
                self.cold.iw_epoch = Some(IwEpoch {
                    start: seq,
                    end: seq,
                    fresh_start: None,
                    bytes: 0,
                    open: true,
                    lost: false,
                });
                self.cold.iw_started = true;
            }
            if let Some(epoch) = &mut self.cold.iw_epoch
                && epoch.open
            {
                epoch.end = end;
                epoch.bytes = epoch.bytes.saturating_add(count as u32);
                epoch.fresh_start.get_or_insert(seq);
                if epoch.lost && epoch.bytes > 4_096 {
                    self.cold.iw_fallback = true;
                }
            } else {
                self.iw_open = false;
            }
        }
        if timestamp.is_some() {
            self.timestamp_tick = plan.tick;
            self.set_timestamp_bytes(plan.tick_bytes + timestamp_cost);
            self.last_timestamp_sent_at = Some(now);
        }
        if !push_at_end {
            self.send.collapse_push(pool, offset, count);
            self.large_send_ring = self.send.entries_storage_bytes() > SEND_RING_RESERVE;
        }
        self.commit_checked_time(now);
        self.last_output_ecn = ecn;
        if flags & CWR != 0 {
            self.ecn_cwr_pending = false;
        }
        self.refresh_work |= self.receive.commit_report();
        self.syn_pending = false;
        if end.after(self.snd_nxt) {
            self.send_deadline = None;
            self.snd_nxt = end;
        }
        if count < plan.wire_mss {
            self.snd_sml = end;
        }
        self.send_deadline = None;
        self.sws_deadline = None;
        self.sws_override = false;
        Ok(())
    }

    // Keep the general plan and its commit together as a single non-generic
    // cold slow path outside the single-segment offer.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    fn select_planned_output_into(
        &mut self,
        mode: OutputMode,
        pool: &mut TxPool,
        now: Instant,
        out: &mut [u8],
        packet_limit: usize,
        gather: bool,
        reserve: bool,
        gso: Option<crate::GsoLimits>,
        shared: Option<&mut Vec<crate::Payload>>,
        offered: Option<&mut Option<StreamRecord>>,
        selected: &mut Option<SelectedOutput>,
    ) -> Result<(), Error> {
        let plan = self.plan_output(
            mode,
            now,
            out.len(),
            packet_limit,
            reserve,
            gso,
            shared.is_some(),
        );
        self.commit_output(
            mode,
            pool,
            now,
            out,
            packet_limit,
            gather,
            reserve,
            shared,
            offered,
            selected,
            plan,
            PlanSource::General,
        )
    }

    #[cfg(test)]
    fn single_segment_enabled(&self) -> bool {
        !self.general_plan_only
    }

    #[cfg(not(test))]
    #[inline(always)]
    fn single_segment_enabled(&self) -> bool {
        true
    }

    // The common offered stream segment, as Linux's tcp_write_xmit sends one
    // from tcp_push_one: the established connection's whole unsent tail,
    // one segment long, which both windows, the send space and a RACK entry
    // admit and which no Nagle, CORK, urgent, ECN or record hold keeps back.
    // It is the send head with the timestamp option alone, as plan_output
    // plans it there; anything else is left to plan_output. The offered
    // path already excludes control, repair, probe, recovery, SACK, PMTU,
    // pacing and shutdown work.
    #[inline(always)]
    fn single_segment_plan(&self, now: Instant) -> Option<OutputPlan> {
        let offset = self.snd_nxt.distance_from(self.send_base) as usize;
        let unsent = self.send.len().saturating_sub(offset);
        let flight = self.flight();
        // More than an MSS (bulk output) leaves at once; then Linux's
        // tcp_nagle_test and tcp_cwnd_restart cases, CORK and an urgent or
        // ECN hold; without a PUSH past the head, aggregation.
        if unsent == 0
            || unsent > self.mss
            || self.cork | self.more
            || self.nagle && self.minshall_check()
            || !self.send.push_after(offset)
            || self.snd_up.is_some()
            || self.ecn_pause.is_some_and(|deadline| now < deadline)
            || flight == 0 && now.saturating_sub(self.last_sent) >= self.rto()
        {
            return None;
        }
        let tick = self
            .config
            .timestamp_granularity
            .tick_in(now, self.config.timebase);
        let timestamp = self
            .timestamps
            .then(|| (self.timestamp_value_at(tick), self.ts_recent));
        let option_len = if timestamp.is_some() { 12 } else { 0 };
        let tick_bytes = if tick == self.timestamp_tick {
            self.timestamp_bytes
        } else {
            0
        };
        let timestamp_credit = if timestamp.is_some() {
            self.config
                .timestamp_bytes_per_tick
                .saturating_sub(tick_bytes)
        } else {
            u32::MAX
        };
        let timestamp_limit = if timestamp_credit == 0 {
            usize::MAX
        } else {
            timestamp_credit as usize
        };
        let payload_mss = self
            .mss
            .min(self.configured_path_payload_limit().saturating_sub(20 + option_len));
        let wire_mss = if self.managed_path_active() && self.mss > 1 {
            self.mss
        } else {
            payload_mss
        };
        let window = self.snd_wnd.min(self.congestion.cwnd());
        let allowance = if self.managed_path_active() {
            self.send_space().saturating_sub(offset)
        } else {
            self.fresh_send_allowance()
        };
        let usable = (window.saturating_sub(flight) as usize)
            .min(allowance)
            .min(self.fresh_entry_room());
        // Within the path's payload budget, which a managed MSS need not
        // be: commit_output need not check the fit again.
        if unsent > payload_mss.min(timestamp_limit)
            || unsent > usable
            || self.send.record_len_within(offset, unsent) != unsent
        {
            return None;
        }
        Some(OutputPlan {
            segmentation: None,
            keepalive_garbage: false,
            idle_before_send: false,
            startup_room: 0,
            reset: None,
            challenge: false,
            syn: false,
            retransmit: false,
            probe: false,
            urgent_probe: false,
            tlp: false,
            keepalive: false,
            tick,
            options: wire::Options {
                timestamps: timestamp,
                ..wire::Options::default()
            },
            option_len,
            sack_offer: false,
            timestamp,
            response_syn: false,
            fast_open_option: None,
            sack_option_len: 0,
            sack_first: None,
            sack_limited: false,
            tick_bytes,
            timestamp_credit,
            wire_mss,
            repair_packet_mss: payload_mss.min(timestamp_limit),
            // The segment that fills the window takes PSH.
            burst_push: flight.saturating_add(unsent as u32) == window,
            sack_segment: None,
            seq: self.snd_nxt,
            flags: ACK,
            count: unsent,
            pmtu_probe: None,
            new_fin: false,
            retransmitted: false,
            ptb_repair: false,
        })
    }

    // Chooses everything the next output will be; commit_output encodes it
    // and commits its effects.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    fn clear_cold_tx_state(&mut self) {
        self.cold.repair_undo = None;
        self.cold.reserved_retransmit_counts = None;
        self.cold.reserved_ledger = None;
        self.cold.last_discovery = None;
        self.cold.last_departure = None;
        self.cold.last_pmtu_output = None;
        self.cold.retransmit_burst = None;
        self.cold.sack_data_turn = false;
        self.sack_omit = false;
        if self.sample.is_none() {
            self.sample_departure = None;
        }
        self.cold_tx_dirty = false;
    }

    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    fn plan_output(
        &mut self,
        mode: OutputMode,
        now: Instant,
        out_len: usize,
        packet_limit: usize,
        reserve: bool,
        gso: Option<crate::GsoLimits>,
        shared: bool,
    ) -> OutputPlan {
        #[allow(non_snake_case)]
        let OutputMode {
            stream: STREAM,
            offered: OFFERED,
            ack_only: ACK_ONLY,
        } = mode;
        let mut segmentation = None;
        let mut keepalive_garbage = false;
        let mut idle_before_send = false;
        let mut startup_room = 0;
        // Plan entirely before encode. Even timer/clock/accounting changes
        // are committed only once the adapter has sufficient output space.
        let reset = if STREAM { None } else { self.pending_rst };
        let challenge = !STREAM && reset.is_none() && self.challenge_ack_pending;
        let syn = !STREAM && reset.is_none() && !challenge && self.syn_pending;
        let live = STREAM || self.synchronized() && !challenge;
        let early_response = !STREAM && self.early_response_eligible() && !challenge;
        // Control and due protocol probes bypass pacing: SYN/RST/challenge,
        // pure ACK/FIN, RTO head retry outside PRR, TLP, persist and keepalive.
        // Actual stream data on bypasses still schedules spacing (keepalive's
        // garbage octet is not stream data). Fast recovery retries do not
        // bypass. Selection/admission below remains the sole authority to send.
        let pacing_blocked = if OFFERED {
            debug_assert!(!self.pacing_enabled());
            false
        } else if self.config.pacing.is_some() {
            // A saturated deadline still blocks at Instant::MAX.
            self.general_pacing_deadline(now).is_some()
        } else {
            self.pacing_enabled() && self.cold.pacing_deadline.is_some_and(|deadline| now < deadline)
        };
        let data_live = live && !pacing_blocked;
        let retransmit = !STREAM
            && reset.is_none()
            && !syn
            && live
            && (!pacing_blocked || self.consecutive_timeouts != 0 && self.prr.is_none())
            && self.retx_pending
            && self.flight() != 0;
        let probe = !STREAM && reset.is_none() && !syn && live && self.probe_pending;
        // An old-sequence control elicits a window reply, but cannot deliver
        // a new urgent pointer. First notify URG at the acceptable sequence;
        // the unchanged probe obligation then emits the old-sequence control.
        // Compare the encodable pointer edge so long urgent runs stay bounded.
        let urgent_probe = probe
            && self.flight() == 0
            && self.snd_up.is_some_and(|end| {
                let distance = end.distance_from(self.snd_una);
                let edge = self.snd_una.wrapping_add(distance.min(u16::MAX as u32));
                distance != 0
                    && distance < 1 << 31
                    && self.advertised_snd_up.is_none_or(|old| edge.after(old))
            });
        let tlp = !STREAM
            && reset.is_none()
            && !syn
            && live
            && self.tlp_pending
            && self.tlp_eligible()
            && self.cold.tlp_end.is_none()
            && self.cold.tlp_flight.is_none()
            && self.tlp_fresh_rtt;
        let keepalive = !STREAM && reset.is_none() && !syn && live && self.keepalive_pending;
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
        //= reason=Transmit supplies MSS on SYN; learn_syn consumes the decoded peer MSS.
        //# TCP endpoints MUST implement both sending and receiving the MSS Option
        //# (MUST-14).
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
        //# where MMS_R is the maximum size for a transport-layer message that
        //# can be received (and reassembled at the IP layer) (MUST-67).
        // The timestamp clock's tick at `now`: TSval, this tick's TS-bearing
        // credit and its commit all read it, so it is divided out once.
        let tick = self
            .config
            .timestamp_granularity
            .tick_in(now, self.config.timebase);
        // The option set, sized here as it is chosen and written once, by
        // `wire::write_options`, as every rebuild of the segment writes it.
        let mut options = wire::Options {
            mss: syn.then(|| self.receive_mss()),
            ..wire::Options::default()
        };
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
        //# TCP implementations SHOULD send an MSS Option in every SYN segment when its
        //# receive MSS differs from the default 536 for IPv4 or 1220 for IPv6 (SHLD-5),
        //# and MAY send it always (MAY-3).
        let mut option_len = if syn { 4 } else { 0 };
        //= https://www.rfc-editor.org/rfc/rfc2018#section-2
        //# It MUST NOT be sent on non-SYN segments.
        let sack_offer =
            syn && self.config.sack && (self.state == State::SynSent || self.sack_send);
        //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
        //= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
        //# If
        //# the ACK bit is not set in the outgoing TCP header, the sender of that
        //# segment SHOULD set the TSecr field to zero.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
        //= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
        //# When the ACK bit is set
        //# in an outgoing segment, the sender MUST echo a recently received
        //# TSval sent by the remote TCP in the TSval field of a Timestamps
        //# option.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
        //= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
        //# A TCP MAY send the TSopt in an initial <SYN> segment (i.e., segment
        //# containing a SYN bit and no ACK bit), and MAY send a TSopt in
        //# <SYN,ACK> only if it received a TSopt in the initial <SYN> segment
        //# for the connection.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
        //= reason=Negotiated non-RST output always allocates TS; timestamp-enabled path budget minimum 40 preserves SYN options, ordinary data/ACK/FIN/probe/keepalive and user-abort RST retain TS. Reactive reset limits audited separately in section 5.2.
        //# Once TSopt has been successfully negotiated, that is both <SYN> and
        //# <SYN,ACK> contain TSopt, the TSopt MUST be sent in every non-<RST>
        //# segment for the duration of the connection, and SHOULD be sent in an
        //# <RST> segment (see Section 5.2 for details).
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
        //= reason=Local user abort on negotiated connection emits TS; not a reactive RST requiring TSval=0.
        //# If an <RST> is being generated
        //# because of a user abort, and Snd.TS.OK is set, then a Timestamps
        //# option SHOULD be included in the <RST>.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
        //= reason=Successful TS-bearing sequence-space bytes (including retransmitted copies and SYN/FIN) are transactionally limited by configured nonzero timestamp_bytes_per_tick <2^31. Exhaustion returns TimestampBudgetExceeded with caller time and protocol state unchanged; next tick resets credit. Boundary/wrap/output rollback tests verify the gate. Physical clock truth remains separately external.
        //# It MUST tick at least once for each 2^31 bytes sent.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
        //= reason=Approved fixed-tick SHOULD policy exception: default1ms and opt-in1us clocks preserve network-rate behavior without per-window pacing or synthetic ticks. A1byte/10us path can carry100000B/s instead of the1000B/s imposed by window/1ms pacing. Local Karn-safe RTT sampling preserves estimator cadence independently of TSecr. Separate <2^31-byte per-tick MUST credit remains enforced and tested; this exception does not waive it or physical clock evidence.
        //# In fact,
        //# in order to be useful to the sender for round-trip timing, the
        //# clock SHOULD tick at least once per window's worth of data, and
        //# even with the window extension defined in Section 2.2, 2^31
        //# bytes must be at least two windows.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
        //= reason=Native and tun_echo time is the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples and measures suspend; other embedders owe physically monotonic, consistent-rate time with sufficient precision for protocol timing; violation leaves timing guarantees unspecified, never Rust UB or memory-safety violations. CallerTimebase accepts microsecond/nanosecond units and MSL <=255s, independently of wire ms/us periods. Nondecreasing input, endpoint timestamp half-range gaps and resource bounds are checked; physical rate/drift/precision and actual network MSL cannot be established here. Peer PAWS expires independently at2147s. Fixed wire cadence and opt-in microsecond frequency remain scoped policy exceptions, not literal conformance.
        //# The recycling time of the timestamp clock MUST be greater than
        //# MSL seconds.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-7.1
        //= reason=Endpoint derives offset using HMAC-SHA256 of the secret and the tuple alone in the separate ntcp timestamp offset domain before first output, the ISN's PRF under another domain (section 5.4) with Linux's inputs (secure_tcp_seq_and_ts_off: addresses and ports). Every incarnation of a tuple shares it, so peer PAWS and TIME-WAIT see no random jump; other tuples' offsets stay unpredictable. Modular addition/subtraction covers wire TS and ordinary/RACK RTT validation. TIME-WAIT reuse inherits the old local offset; failed output/candidate rollback retain the old clock. Unrelated tuple/secret, reincarnation, echo/RTT/wrap and reuse rollback tests cover the policy.
        //# It is therefore RECOMMENDED to generate a random, per-
        //# connection offset to be used with the clock source when generating
        //# the Timestamps option value (see Section 5.4).
        //= https://www.rfc-editor.org/rfc/rfc7323#section-7
        //= reason=Endpoint derives offset using HMAC-SHA256 of the secret and the tuple alone in the separate ntcp timestamp offset domain before first output, the ISN's PRF under another domain (section 5.4) with Linux's inputs (secure_tcp_seq_and_ts_off: addresses and ports). Every incarnation of a tuple shares it, so peer PAWS and TIME-WAIT see no random jump; other tuples' offsets stay unpredictable. Modular addition/subtraction covers wire TS and ordinary/RACK RTT validation. TIME-WAIT reuse inherits the old local offset; failed output/candidate rollback retain the old clock. Unrelated tuple/secret, reincarnation, echo/RTT/wrap and reuse rollback tests cover the policy.
        //# It is therefore
        //# RECOMMENDED to generate a random, per-connection offset to be used
        //# with the clock source when generating the Timestamps option value
        //# (see Section 5.4).
        //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
        //= reason=Wire TS fields u32 network-order; TSval uses selected local ticks (default milliseconds) modulo 32 bits. Physical rate guarantees separately TODO.
        //# The Timestamps option carries two four-byte timestamp fields.  The
        //# TSval field contains the current value of the timestamp clock of the
        //# TCP sending the option.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
        //= reason=Negotiated ordinary ACK output echoes single retained TS.Recent; reactive RST overrides follow section 5.2.
        //# (3)  When a TSopt is sent, its TSecr field is set to the current
        //# TS.Recent value.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
        //= reason=Approved timestamp frequency policy exception: default1ms is within the quoted chosen1ms..1s range; explicit opt-in1us is outside it, like Linux tcp_usec_ts at pinned22430ae5d90ab288b0ee2ad99ae941f4a666b694 include/net/tcp.h. No literal range compliance is claimed for microseconds. Independent2147s peer PAWS expiry remains; native monotonicity comes from the characterized CLOCK_BOOTTIME provider; physical rate/precision and actual network MSL are not measured or declared resolution gates, and other embedders' clocks remain caller obligations.
        //# Based upon these considerations, we choose a timestamp clock
        //# frequency in the range 1 ms to 1 sec per tick.
        let timestamp = if reset.is_some() && self.cold.reset_echo.is_some() {
            self.cold.reset_echo.map(|echo| (0, echo))
        } else if self.timestamps || syn && self.state == State::SynSent && self.config.timestamps {
            Some((
                self.timestamp_value_at(tick),
                if reset.map_or(self.state != State::SynSent, |(_, with_ack)| with_ack) {
                    self.ts_recent
                } else {
                    0
                },
            ))
        } else {
            None
        };
        if let Some((value, echo)) =
            timestamp.filter(|_| reset.is_none() || self.path_payload_limit() >= 32)
        {
            // SACK-permitted replaces timestamp padding on SYN, as in Linux.
            options.timestamps = Some((value, echo));
            options.sack_permitted = sack_offer;
            option_len += 12;
        }
        if sack_offer && timestamp.is_none() {
            options.sack_permitted = true;
            option_len += 4;
        }
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
        //= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
        //# The three-byte Window Scale option MAY be sent in a <SYN> segment by
        //# a TCP.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
        //= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
        //# Thus, a TCP that is prepared to scale windows SHOULD send the option,
        //# even if its own scale factor is 1 and the exponent 0.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
        //= reason=Wire tests assert Some(0) on SYN and SYN-ACK for small receive buffers, distinct from absent negotiation; both use unscaled effective windows.
        //# MAY be zero (offering to scale, while applying a scale factor of 1 to
        //# the receive window).
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
        //= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
        //# This option MAY be sent in an initial <SYN> segment (i.e., a segment
        //# with the SYN bit on and the ACK bit off).
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
        //= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
        //# If a Window Scale option
        //# was received in the initial <SYN> segment, then this option MAY be
        //# sent in the <SYN,ACK> segment.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
        //= reason=SYN-only WS output sends capacity-derived local_scale, including passive echo after peer offer; selected R=2 is asserted on wire.
        //# o  If a TCP receives a <SYN> segment containing a Window Scale
        //# option, it SHOULD send its own Window Scale option in the
        //# <SYN,ACK> segment.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
        //= reason=SYN-only WS output sends capacity-derived local_scale, including passive echo after peer offer; selected R=2 is asserted on wire.
        //# o  The Window Scale option MUST be sent with shift.cnt = R, where R
        //# is the value that the TCP would like to use for its receive
        //# window.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.1
        //= reason=Wire tests inject changed WS on established data/ACK, including zero/nonzero/absent negotiation, and assert fixed shifts, unchanged effective window expansion and no outgoing non-SYN WS.
        //# This option is sent only in a <SYN> segment (a
        //# segment with the SYN bit on), hence the window scale is fixed in each
        //# direction when a connection is opened.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
        //= reason=WS wire kind fixed at 3 in SYN layout; independent option parser/clamp assertions use literal kind 3.
        //# Kind: 3
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
        //= reason=WS emits [NOP,3,3,local_scale], parser only accepts option length 3.
        //# Length: 3 bytes
        if syn && (self.state == State::SynSent || self.scaling) {
            options.window_scale = Some(self.local_scale);
            option_len += 4;
        }
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
        //= reason=Supplied cookies use the existing first-SYN-only data/option selection; actual timer retry drops both and preserves service failure evidence.
        //# To deal with network or servers dropping SYN packets with payload or unknown options, when the SYN timer fires, the client SHOULD retransmit a SYN packet without data and Fast Open options.
        // Original Length 0 below is interpreted using verified erratum 4239:
        // the empty request emitted here has Length 2, never Length 0.
        //= https://www.rfc-editor.org/rfc/rfc7413#section-3
        //# 1. The client sends a SYN with a Fast Open option with an empty cookie field to request a cookie.
        //= https://www.rfc-editor.org/rfc/rfc7413#section-3
        //# 1. The client sends a SYN with data and the cookie in the Fast Open option.
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
        //= reason=Verified erratum 4239 corrects the original published Length 0 to Length 2; corrected wire behavior is cited, not literal Length 0.
        //# 1. The client sends a SYN packet with a Fast Open option with a Length field of 0 (empty cookie
        //# field).
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
        //# We RECOMMEND both the client and the server to retransmit SYN and SYN-ACK packets without the cookie
        //# options on timeouts.
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
        //# 1. Send a SYN packet.
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
        //# a. If the SYN packet does not have enough option space for the Fast Open option, abort TFO and fall
        //# back to the regular 3WHS.
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
        //# 2. Advance to SYN-SENT state and update SND.NXT to include the data accordingly.
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
        //# If the SYN-ACK timer fires, the server SHOULD retransmit a SYN-ACK segment with neither data nor
        //# Fast Open options for compatibility reasons.
        //= https://www.rfc-editor.org/rfc/rfc7413#section-7.1
        //# The TFO protocol deals with this problem by falling back to the regular TCP handshake and
        //# retransmitting the SYN without data or cookie options after the initial SYN timeout.
        //= https://www.rfc-editor.org/rfc/rfc7413#section-9
        //# Current and new implementations SHOULD use option (34).
        let response_syn = syn && !self.cold.passive_open && self.state != State::SynSent;
        let candidate_cookie = if response_syn {
            (!self.cold.fast_open_response_committed)
                .then_some(self.cold.fast_open_response)
                .flatten()
        } else if syn && self.snd_nxt == self.cold.iss && !self.syn_timed_out {
            self.cold.fast_open
        } else {
            None
        };
        let fast_open_option = candidate_cookie.filter(|cookie| {
            let padded = (option_len + cookie.as_bytes().len() + 2 + 3) & !3;
            padded <= 40 && 20 + padded <= self.path_payload_limit()
        });
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
        //= reason=Deliberate Linux-style deviation (c167): without a cached server MSS, SYN data is sized for the MSS this end offers (Linux's advmss: route/receive limit, user MSS, advertised-MSS cap), bounded by the path, less the whole 40-byte option space, as Linux 6.12 tcp_send_syn_data does (mss_clamp = advmss unless tcp_fastopen_cache_get supplies the cached MSS; space = __tcp_mtu_to_mss(pmtu) - MAX_TCP_OPTION_SPACE). On a 1500-byte path that is 1420 bytes for IPv4 and 1400 for IPv6 (1180 for IPv6 without path MTU discovery), not 496. A SYN-ACK acknowledging only part of the data gets the rest retransmitted after establishment (tcp_rcv_fastopen_synack). A cached server MSS still bounds the data, and the peer MSS defaults 536/1220 still apply to a SYN-ACK without an MSS option. The Fast Open option with the server cookie is included as the quote says; only the 536-byte default is not followed. Erratum 8015 remains Held for Document Update.
        //# Otherwise, include the Fast Open option with the cookie of the server. Include any data up to the cached server MSS or default 536 bytes.
        if let Some(cookie) = fast_open_option {
            options.fast_open = Some(cookie);
            option_len = (option_len + cookie.as_bytes().len() + 2 + 3) & !3;
        }
        let mut sack_option_len = 0;
        let mut sack_first = None;
        let mut sack_limited = false;
        // With no out-of-order data and no duplicate to report every budget
        // yields no block, so the option is neither sized nor built, as
        // Linux tcp_established_options adds SACK only for eff_sacks != 0.
        if !STREAM
            && reset.is_none()
            && !syn
            && live
            && self.sack_send
            && !self.sack_omit
            && self.receive.has_sack_blocks()
        {
            let control_payload = usize::from(
                probe || keepalive && self.cold.keepalive.is_some_and(|k| k.send_garbage),
            );
            let available = (40 - option_len)
                .min((self.path_payload_limit()).saturating_sub(20 + option_len + control_payload))
                // Pure ACK options are independent of MSS. Once reported, limit
                // piggybacked SACKs to leave room for data on the next poll.
                .min(if self.ack_pending && !self.cold.sack_data_turn {
                    40
                } else {
                    self.mss.saturating_sub(1)
                });
            let full_available =
                (40 - option_len).min((self.path_payload_limit()).saturating_sub(20 + option_len));
            let max_blocks = available.saturating_sub(4) / 8;
            let blocks = self.receive.sack_blocks(max_blocks);
            let n = blocks.iter().flatten().count();
            let full_max_blocks = full_available.saturating_sub(4) / 8;
            // Reuse matching budgets; DSACK can change with the slot count.
            sack_limited = max_blocks != full_max_blocks
                && self
                    .receive
                    .sack_blocks(full_max_blocks)
                    .iter()
                    .flatten()
                    .count()
                    > n;
            if n != 0 {
                sack_first = blocks[0];
                options.sack_blocks = blocks;
                sack_option_len = 4 + n * 8;
                option_len += sack_option_len;
            }
        }
        let tick_bytes = if tick == self.timestamp_tick {
            self.timestamp_bytes
        } else {
            0
        };
        let timestamp_credit = if timestamp.is_some() {
            self.config
                .timestamp_bytes_per_tick
                .saturating_sub(tick_bytes)
        } else {
            u32::MAX
        };
        // New data accompanying an upward probe retains the current MSS.
        // Repair copies use the smaller search floor so a failed large
        // probe can still be delivered and classified.
        let repair_mss = self
            .cold.pmtud
            .as_ref()
            .filter(|p| p.probe.is_some())
            .map_or(self.mss, |p| {
                self.mss.min(
                    p.info
                        .search_low
                        .saturating_sub(
                            u32::from(self.ip_header_len)
                                + 20
                                + (option_len - sack_option_len) as u32,
                        )
                        .max(1) as usize,
                )
            });
        // Shared output writes only headers, but the caller's complete-packet
        // capacity still bounds the selected wire span. No header-only encoder
        // error may silently bypass a backend's packet-size bound.
        let output_limit = if shared {
            out_len.min(packet_limit)
        } else {
            usize::MAX
        };
        let payload_mss = |mss: usize| {
            mss.saturating_sub(sack_option_len).min(
                self.path_payload_limit()
                    .min(output_limit)
                    .saturating_sub(20 + option_len),
            )
        };
        // A probe below the current estimate is validating an uncertain
        // baseline: keep its surrounding packets at the safe lower bound.
        // Larger ordinary packets could otherwise invalidate an isolated
        // probe-loss inference. Upward probes need no such reduction.
        let ordinary_mss = if self.cold.pmtud.as_ref().is_some_and(|p| {
            p.probe
                .is_some_and(|probe| probe.size <= p.info.current_mtu)
        }) {
            repair_mss
        } else {
            self.mss
        };
        // A managed socket intersects its negotiated MSS with the complete
        // path budget at SYN and on every change. The option-free or
        // timestamp-only stream header is the one used for that calculation.
        // A one-byte MSS can also represent a path whose residual budget
        // rounded up to the minimum, so compute its actual available space.
        let wire_mss = if STREAM && self.cold.managed_path.is_some() && self.mss > 1 {
            debug_assert_eq!(self.mss, payload_mss(ordinary_mss));
            self.mss
        } else {
            payload_mss(ordinary_mss)
        };
        // With zero credit, retain a plan so the transactional gate reports
        // exhaustion instead of consuming the pending output obligation.
        let timestamp_limit = if timestamp_credit == 0 {
            usize::MAX
        } else {
            timestamp_credit as usize
        };
        let packet_mss = wire_mss.min(timestamp_limit);
        let repair_packet_mss = payload_mss(repair_mss).min(timestamp_limit);
        let mut burst_push = false;
        //= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
        //= reason=Exact receiver-driven wire observations in half_flight_segment_output_observations: ten originals at SMSS1/13/128; NewReno emits one full-SMSS retry in each of the first two recovery RTTs; non-RACK/non-PRR SACK without duplex SACK output emits five full-SMSS retries. With an out-of-order duplex byte requiring a 12-byte outgoing SACK option, fixed path budget33/SMSS13 emits 53 one-byte retries in one poll burst before any retry RTT completes; budget148/SMSS128 emits nine packets (116-byte prefixes and 12-byte suffixes), while holes remain. RFC6675 section5(C) byte gating (cwnd-pipe>=SMSS) and actual-byte pipe increments prescribe these admissions but do not prove RFC5681 section4.3 literal half-flight packet count. Retain the concrete packetization/algorithm applicability gap: no compliant packet-count limiter is specified by the selected RFC6675 algorithm, and RFC8985 section9.3 does not waive congestion control. Do not infer a strict PRR defect: zero-entry credit and zero-window epoch cancellation are already fixed; historical initial-credit/uncounted-persist compatibility was removed. General small-flight/lost-copy multi-RTT packet-count proof remains unestablished.
        //# Second, until all lost segments in the window of data in question are repaired, the number of segments transmitted in each RTT MUST be no more than half the number of outstanding segments when the loss was detected.
        // Partial evidence: byte credit and packet clipping at recovery admission;
        // the existing wire witness demonstrates the literal packet-count gap.
        let mut sack_segment = None;
        if !STREAM
            && reset.is_none()
            && !syn
            && data_live
            && !retransmit
            && !probe
            && !keepalive
            && let Some(recovery) = self.sack_recovery
        {
            if self.rack_enabled() {
                let credit = if recovery.entry_pending && self.prr.is_none() {
                    self.mss as u32
                } else {
                    self.recovery_credit(recovery)
                };
                if credit != 0 {
                    sack_segment = self
                        .rack
                        .lowest_lost((repair_packet_mss as u32).min(credit))
                        .map(|(left, right)| (left, right, false, recovery.entry_pending));
                }
            } else if recovery.entry_pending {
                // SACK is advisory: RFC 6675 entry starts at HighACK+1.
                // PRR replaces congestion control, not this selection:
                // strict credit can clip the retransmission below SMSS.
                // RACK uses RFC 8985 section 9.2 modified recovery instead.
                let range = self.data_high().after(self.snd_una).then_some((
                    self.snd_una,
                    self.snd_una.wrapping_add(
                        self.data_high()
                            .distance_from(self.snd_una)
                            .min(repair_packet_mss as u32),
                    ),
                ));
                sack_segment = range.map(|(left, right)| (left, right, false, true));
            } else if self.prr.is_some_and(|prr| prr.credit() != 0)
                || self.prr.is_none() && self.recovery_credit(recovery) >= self.mss as u32
            {
                //= https://www.rfc-editor.org/rfc/rfc6675#section-4
                //= reason=Negotiated non-RACK/non-PRR SACK; full-budget and piggybacked-SACK regressions exercise lost/new/speculative/rescue priority. IsLost uses SMSS independently of output clipping; markers commit only after encoding.
                //# NextSeg () MUST return the sequence number range of the next segment that is to be transmitted, per the following rules:
                // RFC 6675 NextSeg: lost hole, new data, speculative hole,
                // then one tail rescue. New data is selected by the live branch.
                let lost = self.next_seg_hole(recovery.high_rxt, self.mss as u32, true);
                let unsent = self.send.len() > self.snd_nxt.distance_from(self.send_base) as usize;
                let new_allowed = unsent
                    && self.snd_wnd > self.flight()
                    && self.fresh_send_allowance() != 0
                    && self.ecn_pause.is_none_or(|deadline| now >= deadline);
                if let Some((left, right)) = lost {
                    sack_segment = Some((left, right, false, false));
                } else if !new_allowed {
                    if let Some((left, right)) =
                        self.next_seg_hole(recovery.high_rxt, repair_packet_mss as u32, false)
                    {
                        sack_segment = Some((left, right, false, false));
                    } else if recovery
                        .rescue_rxt
                        .is_none_or(|end| self.snd_una.after(end))
                    {
                        sack_segment = self
                            .scoreboard
                            .tail_hole(self.snd_una, self.data_high(), repair_packet_mss as u32)
                            .map(|(left, right)| {
                                let offset = self.send.tail_record_offset(
                                    left.distance_from(self.send_base) as usize,
                                    right.distance_from(left) as usize,
                                );
                                (self.send_base.wrapping_add(offset as u32), right)
                            })
                            // A clipped rescue would not contain the highest
                            // outstanding byte but would consume RescueRxt.
                            .filter(|&(left, right)| {
                                self.retry_limit(left, right.distance_from(left))
                                    == right.distance_from(left)
                            })
                            .map(|(left, right)| (left, right, true, false));
                    }
                }
            }
        }
        // No-SACK PRR uses the same byte loss ledger for short-retry suffixes,
        // without enabling SACK's speculative/rescue selection.
        if !STREAM
            && reset.is_none()
            && !syn
            && data_live
            && !retransmit
            && !probe
            && !keepalive
            && self.sack_recovery.is_none()
            && let Some(prr) = self.prr
            && prr.credit() != 0
        {
            sack_segment = self
                .rack
                .lowest_lost(repair_packet_mss as u32)
                .map(|(left, right)| (left, right, false, false));
        }
        // RFC 6675 §5.1 recommends filling the newly reported holes after an
        // RTO, but forbids starting another recovery phase before its boundary
        // is covered. The initial RTO retransmission still ignores all SACKs.
        let post_rto_segment = if !STREAM
            && reset.is_none()
            && !syn
            && data_live
            && !retransmit
            && !probe
            && !keepalive
            && self.cold.sack_fallback.is_none()
            && let Some((high_rxt, boundary)) = self.sack_post_rto
            && self.congestion.cwnd().saturating_sub(self.post_rto_pipe())
                >= (self.mss as u32).min(self.congestion.cwnd())
        {
            // A timeout whose black-hole reset raised the MSS keeps cwnd
            // below one SMSS (limit_loss_window). Then the whole free window
            // is the repair segment: waiting for a full SMSS of credit would
            // leave go-back-N repair to another RTO.
            let credit = self.congestion.cwnd().saturating_sub(self.post_rto_pipe());
            let repair_packet_mss = if self.congestion.cwnd() < self.mss as u32 {
                repair_packet_mss.min(credit as usize)
            } else {
                repair_packet_mss
            };
            if self.rack_enabled() {
                self.rack.lowest_lost(repair_packet_mss as u32)
            } else if !self.sack_recovery_enabled() || self.scoreboard.is_empty() {
                // Without SACKed data above SND.UNA no hole is reported and
                // every byte below the timeout's boundary is unacknowledged:
                // resend it in order under slow start, as without SACK,
                // instead of one segment per backed-off RTO.
                let left = if high_rxt.after(self.snd_una) {
                    high_rxt
                } else {
                    self.snd_una
                };
                boundary.after(left).then(|| {
                    let count = boundary.distance_from(left).min(repair_packet_mss as u32);
                    (left, left.wrapping_add(count))
                })
            } else {
                self.scoreboard.lowest_hole(
                    high_rxt,
                    self.data_high(),
                    repair_packet_mss as u32,
                    false,
                )
            }
        } else {
            None
        };
        // Exact-range PTB repair: ahead of fresh data, behind control work and
        // due ordinary recovery (RTO/NewReno head, SACK/RACK, post-RTO, TFO).
        let ptb_segment = if !STREAM
            && reset.is_none()
            && !syn
            && !challenge
            && data_live
            && !retransmit
            && !probe
            && !keepalive
            && sack_segment.is_none()
            && post_rto_segment.is_none()
            && self.fast_open_retry.is_none()
        {
            self.ptb_segment(repair_packet_mss)
        } else {
            None
        };
        let mut seq = self.snd_nxt;
        let mut flags = ACK;
        let mut count = 0usize;
        let mut pmtu_probe = None;
        let mut new_fin = false;
        let mut retransmitted = false;
        let mut ptb_repair = false;
        if let Some((reset_seq, with_ack)) = reset {
            seq = reset_seq;
            flags = RST | if with_ack { ACK } else { 0 };
        } else if syn {
            seq = self.cold.iss;
            flags = SYN | if self.cold.irs.is_some() { ACK } else { 0 };
            retransmitted = self.snd_nxt != self.cold.iss;
            if self.state == State::SynSent
                && !retransmitted
                && (fast_open_option.is_some()
                    || self.cold.fast_open_client_policy
                        == crate::FastOpenClientPolicy::ApplicationProtected)
            {
                // fast_open_initial already fits the MSS SYN data was
                // admitted for, less the whole option budget.
                let limit = self
                    .cold.fast_open_initial
                    .min(packet_mss)
                    .min(timestamp_credit.saturating_sub(1) as usize)
                    .min(
                        usize::from(
                            self.cold.send_mss_limit
                                .min(self.cold.user_mss.unwrap_or(u16::MAX)),
                        )
                        .saturating_sub(option_len),
                    )
                    .min(self.fresh_send_allowance())
                    .min(self.fresh_entry_room());
                count = self.send.plan_len(0, limit);
            }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
        //# Probing of zero (offered) windows MUST be supported (MUST-36).
        } else if challenge {
            //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
            //= reason=Dedicated challenge output precedes sender work; SEQ=SND.NXT, ACK=RCV.NXT, no payload/FIN/RST/URG. Negotiated TS and ECE feedback remain; successful encode alone consumes the obligation. Missing-TS SYN challenge selection remains a separate TODO.
            //# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
            //= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
            //= reason=Dedicated challenge output precedes sender work; SEQ=SND.NXT, ACK=RCV.NXT, no payload/FIN/RST/URG. Negotiated TS and ECE feedback remain; successful encode alone consumes the obligation. Missing-TS SYN challenge selection remains a separate TODO.
            //# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
            // Pure ACK at SND.NXT, ahead of all stream/recovery/probe work.
        } else if let Some((left, right)) =
            post_rto_segment.or(sack_segment.map(|(left, right, _, _)| (left, right)))
        {
            seq = left;
            let credit = self.retry_limit(seq, right.distance_from(left));
            let credit = self
                .prr
                .map_or(credit, |prr| credit.min(self.prr_bytes(prr)));
            count = self.send.plan_len(
                seq.distance_from(self.send_base) as usize,
                (right.distance_from(left) as usize)
                    .min(repair_packet_mss)
                    .min(credit as usize),
            );
            retransmitted = count != 0;
        } else if let Some((left, payload, fin)) = ptb_segment {
            seq = left;
            count = self
                .send
                .plan_len(left.distance_from(self.send_base) as usize, payload);
            if fin {
                flags |= FIN;
            }
            retransmitted = true;
            ptb_repair = true;
        } else if tlp {
            let offset = self.snd_nxt.distance_from(self.send_base) as usize;
            let unsent = self.send.len().saturating_sub(offset);
            //= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
            //= reason=Fresh-data branch saturates latest-window credit after flight subtraction; no new data after shrinking below flight; retransmit policy never sends unsent tail.
            //# 3)  The initial transmission MUST be within the window announced by
            //# the most recent <ACK>.
            // New data needs fresh send space too; otherwise probe the tail.
            let credit = (self.snd_wnd.saturating_sub(self.flight()) as usize)
                .min(self.fresh_send_allowance())
                .min(self.fresh_entry_room());
            if unsent != 0 && credit >= unsent.min(packet_mss) {
                count = self.send.plan_len(offset, unsent.min(packet_mss));
            } else if let Some(fin) = self.cold.fin_sequence.filter(|&fin| {
                fin.at_or_after(self.snd_una) && (self.cold.fin_standalone || fin == self.snd_una)
            }) {
                // RFC8985 section7.3 selects the highest-sequence *segment*,
                // including a standalone FIN (RFC9293 section3.4). Keep FIN
                // out of the payload ledger and require peer-window room.
                if fin.distance_from(self.snd_una) < self.snd_wnd {
                    seq = fin;
                    flags |= FIN;
                    retransmitted = true;
                }
            } else if let Some((left, right)) = self.rack.tail_segment(repair_packet_mss as u32) {
                seq = left;
                let limit = self.retry_limit(left, right.distance_from(left)) as usize;
                count = self
                    .send
                    .plan_len(seq.distance_from(self.send_base) as usize, limit);
                retransmitted = count != 0;
                if count != 0
                    && self.cold.fin_sequence == Some(seq.wrapping_add(count as u32))
                    && seq.distance_from(self.snd_una).saturating_add(count as u32) < self.snd_wnd
                {
                    flags |= FIN;
                }
            }
        } else if !STREAM && data_live && self.fast_open_retry.is_some() && !retransmit && !probe {
            let (start, end) = self.fast_open_retry.unwrap();
            seq = start;
            let limit = end.distance_from(start) as usize;
            // The SYN flight may exceed the newly negotiated cwnd. Bound the
            // repair cursor relative to UNA, not the entire original flight:
            // subtracting that flight would prevent even the first repair.
            let mut credit = self
                .snd_wnd
                .min(self.congestion.cwnd())
                .saturating_sub(start.distance_from(self.snd_una));
            if let Some(prr) = self.prr {
                credit = credit.min(self.prr_bytes(prr));
            } else if let Some(recovery) = self.sack_recovery {
                credit = credit.min(self.recovery_credit(recovery));
            }
            count = self.send.plan_len(
                start.distance_from(self.send_base) as usize,
                limit.min(repair_packet_mss).min(credit as usize),
            );
            retransmitted = count != 0;
        } else if probe && self.flight() == 0 {
            // Empty-flight window discovery must not create an unacknowledged
            // stream byte. An old-sequence ACK elicits the peer's current ACK
            // and window, without advancing NXT or entering the loss ledger.
            // This selects Linux-style control probing rather than RFC9293
            // section3.8.6.1's data-octet description; ordinary outstanding
            // data below retains its actual retransmission and RTO history.
            seq = if urgent_probe {
                self.snd_una
            } else {
                self.snd_una.wrapping_add(u32::MAX)
            };
        } else if retransmit || probe {
            seq = self.snd_una;
            let offset = seq.distance_from(self.send_base) as usize;
            let limit = if probe {
                1
            } else {
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
                //= reason=Retransmits the in-window flight by default; the new-data branch saturates usable credit at zero after shrink.
                //# If this happens, the sender SHOULD NOT send new data (SHLD-15), but
                //# SHOULD retransmit normally the old unacknowledged data between
                //# SND.UNA and SND.UNA+SND.WND (SHLD-16).
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
                //= reason=Optional retransmission is bounded by flight; user_deadline excludes responsive shrink/backoff from failure time.
                //# The sender MAY also
                //# retransmit old data beyond SND.UNA+SND.WND (MAY-7), but SHOULD NOT
                //# time out the connection if data beyond the right window edge is not
                //# acknowledged (SHLD-17).
                // Scope: Scaled retry limits cannot be overridden by configuration.
                //= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
                //= reason=Subsequent scaled retries clip to the current window unless original-valid sub-scale permission applies. retransmit_beyond_window applies only without scaling; missing scaled metadata falls back to the current window.
                //# 5)  Subsequent retransmissions MAY only be sent if they are within
                //# the window announced by the most recent <ACK>.
                // Scope: Capacity-backed original identity and per-coverage successful retries implement first/sub-scale permission; normal retries share pure planning and post-encode commit, with persist separate.
                //= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
                //= reason=Capacity-backed original identity and per-coverage successful retries implement first/sub-scale permission; all normal retry paths share pure planning and post-encode commit, while zero-window persist is separate.
                //# 4)  On first retransmission, or if the sequence number is out of
                //# window by less than 2^Rcv.Wind.Shift, then do normal
                //# retransmission(s) without regard to the receiver window as long
                //# as the original segment was in window when it was sent.
                let boundary = if self.consecutive_timeouts != 0 {
                    self.rack
                        .head_transmission(seq)
                        .map_or(self.flight(), |(end, _)| end.distance_from(seq))
                } else {
                    self.flight()
                };
                self.retry_limit(seq, (repair_packet_mss as u32).min(boundary)) as usize
            };
            let limit = if probe {
                limit
            } else {
                self.prr
                    .map_or(limit, |prr| limit.min(self.prr_bytes(prr) as usize))
            };
            count = self.send.plan_len(offset, limit);
            retransmitted = seq != self.snd_nxt;
            if self.cold.fin_sequence == Some(seq.wrapping_add(count as u32))
                && !probe
                && (self.consecutive_timeouts == 0
                    || count == 0
                    || self
                        .rack
                        .head_transmission(seq)
                        .is_some_and(|(_, sent)| self.cold.fin_sent_at.is_some_and(|fin| fin <= sent)))
                && self.snd_wnd > count as u32
            {
                flags |= FIN;
            } else if count == 0 {
                seq = self.snd_nxt.wrapping_add(u32::MAX);
            }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
        //= reason=The default has no payload; send_garbage explicitly selects the initialized compatibility octet.
        //# An implementation SHOULD send a keep-alive segment with no data
        //# (SHLD-12); however, it MAY be configurable to send a keep-alive
        //# segment containing one garbage octet (MAY-6), for compatibility with
        //# erroneous TCP implementations.
        } else if keepalive {
            seq = self.snd_nxt.wrapping_add(u32::MAX);
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
            //# it MAY be configurable to send a keep-alive segment containing one
            //# garbage octet (MAY-6), for compatibility with erroneous TCP implementations.
            if self
                .cold
                .keepalive
                .is_some_and(|config| config.send_garbage)
            {
                keepalive_garbage = true;
                count = 1;
            }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
        //= reason=SYN-ACK has output priority; FIN and FIN-WAIT-1 commit only after successful encoding.
        //# If no SENDs have been issued and there is no pending data to send, then form a
        //# FIN segment and send it, and enter FIN-WAIT-1 state; otherwise, queue for
        //# processing after entering ESTABLISHED state.
        } else if !STREAM
            && self.state == State::SynReceived
            && self.shutdown
            && !self.send_issued
            && self.send.len() == 0
            && self.cold.fin_sequence.is_none()
            && self.snd_wnd.min(self.congestion.cwnd()) > self.flight()
        {
            seq = self.cold.iss.wrapping_add(1);
            flags |= FIN;
            new_fin = true;
        } else if !ACK_ONLY
            && (live || early_response)
            && (!STREAM || self.send.len() > self.snd_nxt.distance_from(self.send_base) as usize)
            && (!pacing_blocked
                || self.send.len() <= self.snd_nxt.distance_from(self.send_base) as usize)
            && !(pacing_blocked && self.retx_pending)
        {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
            //= reason=SendBuffer coalesces ordinary writes; explicit EOR constrains local coalescing, not stream framing.
            //# The transmitter SHOULD collapse successive bits when it packetizes data,
            //# to send the largest possible segment (SHLD-27).
            let offset = self.snd_nxt.distance_from(self.send_base) as usize;
            let unsent = self.send.len().saturating_sub(offset);
            idle_before_send =
                self.flight() == 0 && now.saturating_sub(self.last_sent) >= self.rto();
            let cwnd = if idle_before_send {
                self.congestion.cwnd().min(self.restart_window())
            } else {
                self.congestion.cwnd()
            };
            //= https://www.rfc-editor.org/rfc/rfc3042#section-2
            //= reason=Local cwnd_limit extends admission, never stored cwnd; before/after ACK and successful output invariance asserted for ordinary and negotiated-SACK Limited Transmit.
            //# The congestion window (cwnd) MUST NOT be changed when these new segments are transmitted.
            //= https://www.rfc-editor.org/rfc/rfc3042#section-2
            //= reason=Ordinary admission uses cwnd+2*SMSS minus flight. RFC6675 SACK pre-recovery admission recomputes pipe; sack_limited_transmit_repeats_setpipe_on_same_ack checks its two-SMSS original-flight headroom, option clipping and window exhaustion.
            //# The amount of outstanding data would remain less than or equal to the congestion window
            //# plus 2 segments. In other words, the sender can only send two segments beyond the
            //# congestion window (cwnd).
            let cwnd_limit = if self.limited_pending {
                cwnd.saturating_add(2 * self.mss as u32)
            } else {
                cwnd
            };
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
            //# If this happens, the sender SHOULD NOT send new data (SHLD-15),
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
            //# However, a sending TCP peer MUST
            //# be robust against window shrinking, which may cause the "usable
            //# window" (see Section 3.8.6.2.1) to become negative (MUST-34).
            //= https://www.rfc-editor.org/rfc/rfc3042#section-2
            //= reason=All fresh-data branches subtract sequence-space flight from peer window. limited_transmit_window_queue_and_failed_output and sack_limited_transmit_repeats_setpipe_on_same_ack assert exhausted and one-segment headroom.
            //# The receiver's advertised window allows the transmission of the segment.
            //= https://www.rfc-editor.org/rfc/rfc9406#section-3
            //= reason=Ordinary SS/CSS/CA uses min(cwnd,rwnd) minus sequence flight. Separately selected RFC3042/RFC6675/RFC8985/RFC9937 recovery/probe policies retain their own admission rules, not an unconditional sequence-edge claim.
            //# At any given time, a TCP MUST NOT
            //# send data with a sequence number higher than the sum of the
            //# highest acknowledged sequence number and the minimum of the cwnd
            //# and rwnd.
            let usable = if STREAM {
                self.snd_wnd.min(cwnd).saturating_sub(self.flight()) as usize
            } else if early_response {
                // RFC6928 section2 explicitly covers data during the handshake.
                // Honor the endpoint-selected IW policy, including path fallback;
                // current cwnd still bounds loss/retry reductions independently.
                let initial = self.initial_window();
                self.snd_wnd
                    .saturating_sub(self.flight())
                    .min(cwnd.min(initial).saturating_sub(self.data_flight()))
                    as usize
            } else if self.sack_recovery.is_none()
                && let Some(prr) = self.prr
            {
                self.snd_wnd
                    .saturating_sub(self.flight())
                    .min(self.prr_bytes(prr)) as usize
            } else if let Some(recovery) = self.sack_recovery {
                if recovery.entry_pending || self.recovery_credit(recovery) < self.mss as u32 {
                    0
                } else {
                    self.snd_wnd
                        .saturating_sub(self.flight())
                        .min(self.recovery_credit(recovery)) as usize
                }
            } else if self.sack_post_rto.is_some()
                && self.cold.sack_fallback.is_none()
                && self.sack_recovery_enabled()
            {
                let pipe = self.post_rto_pipe();
                if cwnd.saturating_sub(pipe) >= self.mss as u32 {
                    self.snd_wnd
                        .saturating_sub(self.flight())
                        .min(cwnd.saturating_sub(pipe)) as usize
                } else {
                    0
                }
            } else if self.sack_recovery_enabled() && self.limited_pending {
                let pipe = self.recovery_pipe(self.snd_una);
                if cwnd.saturating_sub(pipe) >= self.mss as u32 {
                    self.snd_wnd
                        .saturating_sub(self.flight())
                        .min(cwnd.saturating_sub(pipe)) as usize
                } else {
                    0
                }
            } else {
                self.snd_wnd.min(cwnd_limit).saturating_sub(self.flight()) as usize
            };
            startup_room = if OFFERED {
                0
            } else {
                self.initial_pacing_room()
            };
            let usable = if startup_room != 0 {
                usable.min(startup_room as usize)
            } else {
                usable
            };
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
            //# However, a TCP implementation SHOULD send a maximum-sized segment
            //# whenever possible (SHLD-28) to improve performance (see Section
            //# 3.8.6.2.1).
            // Plan FIN admission before Nagle so an admissible final short
            // payload can close immediately, as in Linux's final-FIN exemption.
            // FIN occupies sequence space, not data space (RFC 9293
            // section 3.4). RFC 5681 section 2 and RFC 9937 section 3
            // constrain data: a standalone FIN need not wait for cwnd.
            // Keep peer-window admission and the existing PRR gate.
            let fin_admissible = !STREAM
                && self.shutdown
                && self.cold.fin_sequence.is_none()
                && self.snd_wnd.saturating_sub(self.flight()) as usize > unsent
                && (usable > unsent || unsent == 0 && self.prr.is_none())
                && matches!(self.state, State::Established | State::CloseWait);
            // FIN consumes no send space; payload, probes and GSO totals do.
            let allowance = if STREAM && self.cold.managed_path.is_some() {
                // All selected sequence space is stream payload. The send
                // head's offset already counts exactly the outstanding bytes.
                debug_assert_eq!(self.data_flight() as usize, offset);
                self.send_space().saturating_sub(offset)
            } else {
                self.fresh_send_allowance()
            };
            let usable = usable.min(allowance).min(self.fresh_entry_room());
            //= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
            //# It has no outstanding probes or losses.
            // Leading/trailing retransmissions are tracked through cumulative
            // delivery, so an isolated loss is never inferred prematurely.
            //= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
            //# Before sending a probe, the flow MUST meet at least the following conditions:
            //= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
            //# o It has no outstanding probes or losses.
            // The administrative target (armed once per administrative value)
            // passes every existing admission condition; when it does not
            // leave, the blocking precondition is recorded.
            let discovery = if STREAM { None } else { self.cold.pmtud.as_ref() };
            let admin_target = discovery.and_then(|p| p.administrative_target());
            let mut admin_deferral = None;
            // A probe needs its payload and three trailing segments. When
            // the queue or window cannot hold the trailing data, only an
            // administrative search has a deferral reason to record.
            let trailing = self.mss.checked_mul(3);
            let probe_room = trailing.is_some_and(|n| usable.min(unsent) > n);
            let discovery = discovery.filter(|_| admin_target.is_some() || probe_room);
            let candidate = discovery.and_then(|p| {
                let target = if let Some(path) = &self.cold.managed_path {
                    if p.discovery_disabled() {
                        admin_deferral = Some(crate::pmtud::AdministrativeDeferral::DiscoveryDisabled);
                        return None;
                    }
                    if now < path.snapshot.retry_not_before() {
                        admin_deferral = Some(crate::pmtud::AdministrativeDeferral::Hold);
                        return None;
                    }
                    p.target_for_network(path.snapshot.ip_packet_budget().ok()?)
                } else {
                    p.target()
                };
                if target.is_none() {
                    admin_deferral = Some(crate::pmtud::AdministrativeDeferral::Cooldown);
                }
                target
            }).filter(|&size| {
                self.cold.managed_path
                    .as_ref()
                    .is_none_or(|path| size <= path.snapshot.first_hop_mtu())
            }).filter(|_| {
                let recovering = self.congestion.in_recovery()
                    || self.sack_recovery.is_some()
                    || self.sack_post_rto.is_some()
                    || self.prr.is_some()
                    || self.consecutive_timeouts != 0
                    || self.rack.counts().lost != 0
                    || self.retx_pending
                    || self.limited_pending;
                if recovering {
                    admin_deferral = Some(crate::pmtud::AdministrativeDeferral::LossRecovery);
                }
                !early_response
                    && self.rtt.srtt().is_some()
                    && !pacing_blocked
                    && !recovering
                    && !self.shutdown
                    && self.ecn_pause.is_none()
                    && !self.cork
                    && !self.more
            });
            // The targeted size is clipped (not dropped) by transport bounds:
            // peer and user MSS, the configured payload limit, allocation.
            let candidate = candidate.and_then(|size| {
                // Pmtud::target yields the armed administrative target first.
                let targeted = admin_target.is_some()
                    && self.cold.pmtud.as_ref().and_then(|p| p.target()) == Some(size);
                if !targeted {
                    return Some(size);
                }
                let base = if self.cold.tuple.local.is_ipv4() { 20 } else { 40 };
                let transport = (u32::from(
                    self.cold.peer_mss
                        .min(self.cold.send_mss_limit)
                        .min(self.cold.user_mss.unwrap_or(u16::MAX)),
                ) + base + 20)
                    .min(u32::from(self.send_ip_payload_limit) + u32::from(self.ip_header_len))
                    .min(u32::from(self.cold.config_mss) + u32::from(self.ip_header_len) + 20 + option_len as u32);
                let low = self.cold.pmtud.as_ref().map_or(0, |p| p.info.search_low);
                if size <= transport {
                    Some(size)
                } else {
                    (transport > low).then_some(transport)
                }
            });
            //= https://www.rfc-editor.org/rfc/rfc4821#section-6.2
            //= reason=TCP probes use real queued stream bytes, respecting record boundary and allocation; no synthetic padding or control-only TCP size probe.
            //# These techniques do not work for TCP, because there is not a separate length
            //# field or other mechanism to differentiate between padding and real payload
            //# data. With TCP the only approach is to send additional payload data in an
            //# over-sized segment. There are at least two variants of this approach,
            //# discussed in Section 10.1.

            //= https://www.rfc-editor.org/rfc/rfc4821#section-10.1
            //= reason=TCP probes use real queued stream bytes, respecting record boundary and allocation; no synthetic padding or control-only TCP size probe.
            //# TCP has no mechanism to distinguish in-band data from padding. Therefore,
            //# TCP must generate probes by appropriately segmenting data. There are two
            //# approaches to segmentation: overlapping and non- overlapping.

            //= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
            //= reason=Admission requires probe payload plus three MSS of queued/window credit, measured RTT and timestamp/pacing credit. This test asserts absent probe for insufficient window/queue/RTT and bounded paced output.
            //# o The available window is greater than the probe size.

            //= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
            //= reason=Admission requires probe payload plus three MSS of queued/window credit, measured RTT and timestamp/pacing credit. This test asserts absent probe for insufficient window/queue/RTT and bounded paced output.
            //# o For a protocol using in-band data for probing, enough data is available to
            //# send the probe.

            //= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
            //= reason=Admission requires probe payload plus three MSS of queued/window credit, measured RTT and timestamp/pacing credit. This test asserts absent probe for insufficient window/queue/RTT and bounded paced output.
            //# In addition, the timely loss detection algorithms in most protocols have
            //# pre-conditions that SHOULD be satisfied before sending a probe. For example,
            //# TCP Fast Retransmit is not robust unless there are sufficient segments
            //# following a probe; that is, the sender SHOULD have enough data queued and
            //# sufficient receiver window to send the probe plus at least Tcprexmtthresh
            //# [RFC2760] additional segments. This restriction may inhibit probing in some
            //# protocol states, such as too close to the end of a connection, or when the
            //# window is too small.

            let candidate = candidate.and_then(|size| {
                let payload = size
                    .checked_sub(u32::from(self.ip_header_len) + 20 + option_len as u32)?
                    as usize;
                let trailing = trailing?;
                let needed = payload.checked_add(trailing)?;
                let paced = self.config.pacing.is_none_or(|p| {
                    let burst = p.max_burst_segments * self.mss as u32;
                    self.cold.pacer
                        .deadline(now, burst, payload.min(burst as usize))
                        .is_none()
                });
                let base = if self.cold.tuple.local.is_ipv4() { 20 } else { 40 };
                let ceiling = u32::from(
                    self.cold.peer_mss
                        .min(self.cold.send_mss_limit)
                        .min(self.cold.user_mss.unwrap_or(u16::MAX)),
                ) + base
                    + 20;
                (size <= ceiling
                    && size
                        <= u32::from(self.send_ip_payload_limit)
                            + u32::from(self.ip_header_len)
                    && payload > 0
                    && payload <= usize::from(self.cold.config_mss)
                    && payload <= output_limit.saturating_sub(20 + option_len)
                    && usable >= needed
                    && paced
                    && unsent >= needed
                    && timestamp_credit as usize >= payload
                    && self.send.selection_len(offset, payload) == payload
                    && self.send.record_len_within(offset, payload) == payload)
                    .then_some((size, payload, trailing))
            });
            let wire_mss = candidate.map_or(wire_mss, |(_, payload, _)| payload);
            let packet_mss = candidate.map_or(packet_mss, |(_, payload, _)| payload);
            let record = self.send.record_len_within(offset, unsent.min(wire_mss));
            count = record.min(packet_mss).min(usable);
            let selected = if STREAM {
                count
            } else {
                self.send.selection_len(offset, count)
            };
            let descriptor_limited = selected < count;
            count = selected;
            pmtu_probe = candidate.filter(|(_, payload, _)| count == *payload);
            if admin_target.is_some()
                && pmtu_probe.is_none()
                && let Some(p) = &mut self.cold.pmtud
            {
                p.defer_administrative(
                    admin_deferral.unwrap_or(crate::pmtud::AdministrativeDeferral::DataOrWindow),
                );
            }
            let flush_credit = self
                .cork_flush
                .filter(|&end| end.after(self.snd_nxt))
                .map_or(0, |end| end.distance_from(self.snd_nxt) as usize);
            // Linux's non-tail EOR buffers can be emitted independently. This
            // local coalescing constraint does not expose TCP record framing.
            let complete_record = record < unsent && count == record;
            let flushing = flush_credit != 0 || complete_record;
            let urgent = self.snd_up.is_some_and(|end| end.after(seq));
            if count < packet_mss && !urgent && self.sack_recovery.is_none() {
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
                //# A TCP implementation SHOULD implement the Nagle algorithm to
                //# coalesce short segments (SHLD-7).
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
                //# Since there can be problematic interactions between the Nagle
                //# algorithm and delayed acknowledgments, some implementations use minor
                //# variations of the Nagle algorithm, such as the one described in
                //# Appendix A.3.
                // Minshall's variant, as Linux's tcp_nagle_check: a short
                // segment waits only while an earlier short one is unacked,
                // so a short tail after full segments leaves at once.
                let final_fin =
                    fin_admissible && count == unsent && (count as u32) < timestamp_credit;
                let nagle = !flushing && !final_fin && self.nagle && self.minshall_check();
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.1
                //# A TCP implementation MUST include a SWS avoidance algorithm in the
                //# sender (MUST-38).
                // A managed C below one segment is the largest payload this
                // connection can ever send: a segment it alone shortens is
                // not held, since waiting cannot enlarge it.
                // A push (flush credit) does not lift it: RFC 9293 sends a
                // pushed short segment early only when it takes all queued
                // data (count == largest) or on the override timeout, and
                // Linux's tcp_snd_wnd_test holds the window-clipped piece of
                // a larger skb whatever the push (TCP_NAGLE_PUSH lifts only
                // Nagle). A blocked write pushes on every wait.
                let sws = !descriptor_limited
                    && !self.sws_override
                    && count < record
                    && (self.cold.managed_path.is_none() || count < self.send_space())
                    && count < (self.max_snd_wnd / 2) as usize;
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
                //# When an application issues a series of SEND calls without setting
                //# the PUSH flag, the TCP implementation MAY aggregate the data
                //# internally without sending it (MAY-16).
                let aggregate = !flushing
                    && !self.shutdown
                    && !self.sws_override
                    && !self.send.push_after(offset);
                if nagle || sws || aggregate {
                    count = 0;
                }
            }
            // Timestamp/credit clipping does not turn a partial frame into
            // a full-MSS exception to CORK.
            if count < wire_mss
                && (self.cork || self.more)
                && !self.shutdown
                && !urgent
                && !complete_record
            {
                count = count.min(flush_credit);
            }
            if self.ecn_pause.is_some_and(|deadline| now < deadline) {
                count = 0;
            }
            // Startup retains the window-exhaustion flush boundary: ACK
            // progress is needed to release the next flight. After congestion
            // reduction, a singleton is not an extra aggregation group; avoid
            // forcing its flush unless the application requested PUSH.
            let startup_flush = self.prr.is_none()
                && !self.congestion.in_recovery()
                && self.congestion.ecn_prr_end().is_none()
                && cwnd < self.congestion.ssthresh();
            // Extend only an already-admissible full-sized fresh segment.
            // Recovery (PRR's packets, RFC 6675 pipe, RACK losses) admits new
            // data from a credit each segment consumes, and sending new data
            // marks no loss for a repair to take first, so a group within the
            // credit is what scalar selection sends: Linux likewise sends TSO
            // skbs within PRR's quota. Repairs retain their separate, immutable
            // reservation/undo policy.
            // Keep protocol scratch/MTU unchanged: only the first segment is
            // encoded here; separately reserved storage retains the whole range.
            // TX timestamp requests stay with their target bytes. Scheduled
            // is recorded at this selection over the whole range, as for its
            // segments selected one by one now, and Acknowledged by the ACK
            // covering the target. A Transmit phase is completed by the
            // backend for the packet whose token names its target, and the
            // aggregate interface carries none (Linux's tcp_gso_tstamp moves
            // the request to the one segment holding the byte instead), so
            // a group ends before that segment, which leaves scalar.
            let position = self.acknowledged + offset as u64;
            let stamp_room = match self.cold.tx_timestamps.pending_transmit_from(position) {
                Some(target) => {
                    let before = usize::try_from(target - position).unwrap_or(usize::MAX);
                    before / wire_mss.max(1) * wire_mss
                }
                None => usize::MAX,
            };
            let group_eligible = !STREAM
                && count == wire_mss
                && count != 0
                && packet_mss == wire_mss
                && reserve
                && !urgent
                && !self.retx_pending
                && !self.tlp_pending
                && !self.probe_pending
                && candidate.is_none()
                && self.rack.valid()
                && !self.limited_pending
                && !self.legacy_pacing_only()
                && self.config.pacing.is_none_or(|p| p.max_burst_segments >= 2)
                && stamp_room != 0
                //= https://www.rfc-editor.org/rfc/rfc2883#section-4
                //# (2) Each duplicate contiguous sequence of data received is reported
                //# in at most one D-SACK block.
                // Every segment of a range repeats its options, as Linux TSO
                // repeats the skb's: ordinary SACK blocks may repeat, a
                // D-SACK block may not.
                && (sack_option_len == 0 || !self.receive.dsack_pending())
                && gso.is_some();
            if group_eligible {
                let limits = gso.unwrap();
                let bounded = unsent
                    .min(usable)
                    .min(timestamp_credit as usize)
                    .min(limits.max_bytes)
                    .min(stamp_room);
                let group_limit = if let Some(pacing) = self.config.pacing {
                    self.paced_gso_segment_cap(pacing, cwnd, wire_mss)
                } else if self.config.output_group_flush {
                    // Aim for at most 1ms of estimated send work per group.
                    // Rate estimation sizes batches even when pacing is off;
                    // it never marks this flight as paced or grants credit.
                    // Two full segments are the minimum useful aggregation,
                    // not an instruction to put PSH on every second packet.
                    let rtt_us = self
                        .config
                        .timebase
                        .us_from_ticks(self.rtt.srtt().unwrap_or(self.rtt.rto()))
                        .max(1);
                    let gain = if cwnd < self.congestion.ssthresh() {
                        200u128
                    } else {
                        120
                    };
                    let bytes = u128::from(cwnd.max(self.data_flight())) * gain * 1000
                        / (u128::from(rtt_us) * 100);
                    let target = usize::try_from(bytes / wire_mss as u128)
                        .unwrap_or(usize::MAX)
                        .max(2);
                    target.min((cwnd as usize / wire_mss / 2).max(1))
                } else {
                    limits.max_segments
                };
                let record = self.send.record_len_within(offset, bounded);
                // Each segment of the group becomes its own ledger entry.
                // PRR's credit is packets: one per segment, whatever SMSS
                // its byte form allows past option space.
                let limit = limits
                    .max_segments
                    .min(group_limit)
                    .min(self.rack.fresh_room())
                    .min(self.prr.map_or(usize::MAX, |prr| prr.credit() as usize));
                let full = (record / wire_mss).min(limit);
                // A short last segment ends the group, as it may end a Linux
                // TSO skb (tcp_mss_split_point), exactly when scalar selection
                // sends it right after the full ones, which it sees in flight:
                // it completes a record, or it ends the queue and neither
                // Nagle, aggregation nor CORK holds it (SWS cannot: it is all
                // there is). A window- or credit-clipped remainder stays.
                // The group's full segments leave Minshall's test as it was,
                // as in Linux's tcp_mss_split_point.
                let tail = record - full * wire_mss;
                let sent = full * wire_mss;
                let flush = flush_credit > sent;
                let tail_fin = fin_admissible && ((sent + tail) as u32) < timestamp_credit;
                // SACK-based recovery admits a segment only with a full
                // SMSS of credit left (RFC 6675 section 5, rule C).
                let credit_left = !(self.sack_recovery.is_some()
                    || self.sack_post_rto.is_some()
                    || self.limited_pending)
                    || usable.saturating_sub(sent) >= self.mss;
                let tail_sendable = credit_left
                    && (record < bounded
                        || record == unsent
                            && !(self.nagle
                                && !flush
                                && !tail_fin
                                && self.minshall_check())
                            && (flush
                                || self.shutdown
                                || self.sws_override
                                || self.send.pushed(offset + sent, tail))
                            && (!(self.cork || self.more)
                                || self.shutdown
                                || flush_credit.saturating_sub(sent) >= tail));
                let tail = if full == record / wire_mss && full < limit && tail_sendable {
                    tail
                } else {
                    0
                };
                let mut segments = full + usize::from(tail != 0);
                let mut total = sent + tail;
                // Scalar selection pushes the segment that fills the window
                // or cwnd (burst_push below). PRR admits by its own credit, so
                // that edge can fall inside the group, which then ends there.
                let edge = (self.snd_wnd.min(cwnd).saturating_sub(self.flight())) as usize;
                if (!self.config.output_group_flush || startup_flush)
                    && edge < total
                    && edge >= wire_mss
                    && edge.is_multiple_of(wire_mss)
                    && self
                        .send
                        .pushed(offset + edge - wire_mss, unsent - edge + wire_mss)
                {
                    segments = edge / wire_mss;
                    total = edge;
                }
                // A PUSH in an intermediate physical segment must not migrate:
                // the group ends with the first segment holding one, which
                // takes PSH as its last segment, where scalar selection puts
                // it (application_push below). The rest are selected after it.
                if segments >= 2
                    && let Some(first) =
                        self.send
                            .first_pushed_segment(offset, wire_mss, segments - 1)
                {
                    segments = first + 1;
                    total = segments * wire_mss;
                }
                if segments >= 2 {
                    debug_assert!(self.may_segment_gso());
                    count = total;
                    segmentation = Some(crate::TransmitSegmentation {
                        payload_len: total,
                        segment_payload_len: wire_mss,
                        tcp_header_len: 20 + option_len,
                        terminal_flags: 0,
                    });
                }
            }
            burst_push = (!self.config.output_group_flush || !group_eligible || startup_flush)
                && count != 0
                && self.flight().saturating_add(count as u32) == self.snd_wnd.min(cwnd)
                && self.send.push_after(offset);
            if segmentation.is_none() {
                count = if STREAM {
                    self.send.record_len(offset, count)
                } else {
                    self.send.plan_len(offset, count)
                };
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
            //# Queue this until all preceding SENDs have been segmentized, then form a
            //# FIN segment and send it.
            if fin_admissible && count == unsent {
                flags |= FIN;
                new_fin = true;
            }
        }
        OutputPlan {
            segmentation,
            keepalive_garbage,
            idle_before_send,
            startup_room,
            reset,
            challenge,
            syn,
            retransmit,
            probe,
            urgent_probe,
            tlp,
            keepalive,
            tick,
            options,
            option_len,
            sack_offer,
            timestamp,
            response_syn,
            fast_open_option,
            sack_option_len,
            sack_first,
            sack_limited,
            tick_bytes,
            timestamp_credit,
            wire_mss,
            repair_packet_mss,
            burst_push,
            sack_segment,
            seq,
            flags,
            count,
            pmtu_probe,
            new_fin,
            retransmitted,
            ptb_repair,
        }
    }

    // Encodes a planned output and, once it is encoded, commits it: the
    // one commit every selection shares.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    fn commit_output(
        &mut self,
        mode: OutputMode,
        pool: &mut TxPool,
        now: Instant,
        out: &mut [u8],
        packet_limit: usize,
        gather: bool,
        reserve: bool,
        mut shared: Option<&mut Vec<crate::Payload>>,
        offered: Option<&mut Option<StreamRecord>>,
        selected: &mut Option<SelectedOutput>,
        plan: OutputPlan,
        source: PlanSource,
    ) -> Result<(), Error> {
        self.cold_tx_dirty = true;
        #[allow(non_snake_case)]
        let OutputMode {
            stream: STREAM,
            offered: OFFERED,
            ack_only: ACK_ONLY,
        } = mode;
        let pushed_tail = matches!(source, PlanSource::SinglePushedTail);
        let OutputPlan {
            mut segmentation,
            keepalive_garbage,
            idle_before_send,
            startup_room,
            reset,
            challenge,
            syn,
            retransmit,
            probe,
            urgent_probe,
            tlp,
            keepalive,
            tick,
            mut options,
            mut option_len,
            sack_offer,
            timestamp,
            response_syn,
            fast_open_option,
            mut sack_option_len,
            mut sack_first,
            mut sack_limited,
            tick_bytes,
            timestamp_credit,
            wire_mss,
            repair_packet_mss,
            mut burst_push,
            sack_segment,
            seq,
            mut flags,
            count,
            pmtu_probe,
            mut new_fin,
            retransmitted,
            ptb_repair,
        } = plan;
        // A data turn blocked by cwnd/window/SWS is still a full-report ACK,
        // never a budget-reduced empty packet that can perpetuate ACK work.
        if count == 0 && sack_limited && self.ack_pending {
            option_len -= sack_option_len;
            let available =
                (40 - option_len).min((self.path_payload_limit()).saturating_sub(20 + option_len));
            let blocks = self.receive.sack_blocks(available.saturating_sub(4) / 8);
            let n = blocks.iter().flatten().count();
            sack_first = blocks[0];
            sack_option_len = if n == 0 { 0 } else { 4 + n * 8 };
            options.sack_blocks = blocks;
            option_len += sack_option_len;
            sack_limited = false;
        }
        // Data can fill the tick without room for FIN. Commit the data now and
        // leave FIN queued (or outstanding on retransmission) for another tick.
        if flags & FIN != 0 && count != 0 && count as u32 >= timestamp_credit {
            flags &= !FIN;
            new_fin = false;
        }
        let retransmit_burst = (retransmitted && count != 0 && !probe && !keepalive).then(|| {
            let previous = self.cold.retransmit_burst.filter(|&(end, _)| end == seq);
            (
                seq.wrapping_add(count as u32),
                previous
                    .map_or(0, |(_, bytes)| bytes)
                    .saturating_add(count as u32),
            )
        });
        if self.sack_receive
            && retransmit_burst.is_some_and(|(_, bytes)| bytes > repair_packet_mss as u32)
        {
            let offset = seq.distance_from(self.send_base) as usize;
            let end = seq.wrapping_add(count as u32);
            let queued_end = self.send_base.wrapping_add(self.send.len() as u32);
            // Flush the final multi-segment recovery burst, analogous to Linux's
            // GSO PUSH policy. Single-segment repairs retain their original marks.
            burst_push = self.scoreboard.unsacked_bytes(end, queued_end) == 0
                && self.send.push_after(offset);
        }
        let offset = seq
            .wrapping_add(u32::from(syn))
            .distance_from(self.send_base) as usize;
        let push_at_end = !keepalive && self.send.push_at_end(offset, count);
        // A mark anywhere in the selected tail sets PSH. Its exact position
        // still determines whether to collapse marks after a successful encode.
        let application_push = pushed_tail
            || push_at_end
            || count != 0 && !keepalive && self.send.pushed(offset, count);
        let group_push = self.config.output_group_flush
            && segmentation.is_some()
            && self.send.push_after(offset);
        if count != 0 && !keepalive && (burst_push || application_push || group_push) {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
            // Scope: write supplies automatic PUSH; explicit no-PUSH SENDs are
            // supported separately. Group hints never suppress the final mark.
            //# MUST set the PSH bit in the last buffered segment (i.e., when there is
            //# no more queued data to be sent) (MUST-61).
            flags |= PSH;
        }
        if reset.is_none()
            && !syn
            && count == 0
            && flags & FIN == 0
            && !probe
            && !keepalive
            && !self.ack_pending
            && !challenge
        {
            return Ok(());
        }
        // Stream output is selected in ESTABLISHED alone.
        if !STREAM && self.state == State::Closed && reset.is_none() {
            return Ok(());
        }
        let mut urgent_pointer = 0;
        // Single-tail selection already excluded an urgent endpoint.
        if !pushed_tail
            && !challenge
            && reset.is_none()
            && !syn
            && let Some(end) = self.snd_up
        {
            let distance = end.distance_from(seq);
            if distance != 0 && distance < 1 << 31 {
                flags |= URG;
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
                //= reason=Long urgent runs use an advancing capped wire pointer; absolute receive offsets track consumption.
                //# A TCP implementation MUST support a sequence of urgent data of any
                //# length (MUST-31) [19].
                //= https://www.rfc-editor.org/rfc/rfc7323#appendix-A
                //= reason=Appendix A suggestion implemented as saturating wire offset; retained full urgent endpoint lets later packets advance receiver urgent pointer without leaving urgent mode.
                //# If it does overflow, than a value of 65535
                //# should be inserted into the Urgent Pointer.
                urgent_pointer = distance.min(65535) as u16;
            }
        }
        let setup = syn
            && self.config.ecn
            && !self.syn_timed_out
            && !self.ecn_sent_plain
            && (self.state == State::SynSent && self.config.ecn_initiate
                || self.ecn_peer_setup && !self.ecn_peer_plain);
        let fresh_data = reset.is_none()
            && !syn
            && !retransmitted
            && !retransmit
            && !probe
            && !keepalive
            && count != 0;
        // Only actual stream output can restart an idle data flight. An
        // empty window probe preserves idle age and deferred ECN feedback.
        let idle_restart = !keepalive
            && count != 0
            && if STREAM {
                idle_before_send
            } else {
                self.flight() == 0 && now.saturating_sub(self.last_sent) >= self.rto()
            };
        let idle_reduction = idle_restart && self.congestion.cwnd() > self.restart_window();
        //= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
        //= reason=Shared fresh-data output predicate excludes setup, pure ACK, reset, FIN-only, keepalive, persist and retransmitted packets. Fresh FIFO bytes (including Limited Transmit, recovery new data, data/FIN and original TLP) advance tracked sequence space and remain subject to loss recovery. Assertions cover special ECT/Not-ECT outputs, original TLP loss RTO and corrupted CE loss congestion response; no router marking claim.
        //# To ensure the reliable delivery of the congestion indication
        //# of the CE codepoint, an ECT codepoint MUST NOT be set in a packet
        //# unless the loss of that packet in the network would be detected by
        //# the end nodes and interpreted as an indication of congestion.
        // Actor/condition: TCP sender and IP adapter; all ECT outputs.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
        //= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
        //# We believe that this aspect is still
        //# the subject of research, so this document specifies that at this
        //# time, "pure" ACK packets MUST NOT indicate ECN-Capability.
        // Actor/condition: TCP sender; pure ACK output.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-5
        //= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
        //# Protocols and senders that only require a single ECT codepoint SHOULD
        //# use ECT(0).
        // Actor/condition: TCP sender; single ECT codepoint policy.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.1
        //= reason=Optional timeout fallback selected; asserts plain setup after timeout and ECT suppression, retaining earlier receive commitment. No RST-triggered retry claim.
        //# A host that receives no reply to an ECN-setup SYN within the normal
        //# SYN retransmission timeout interval MAY resend the SYN and any
        //# subsequent SYN retransmissions with CWR and ECE cleared.
        // Actor/condition: TCP setup initiator/responder; no setup reply before SYN retransmission timeout.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
        //# * If a host has received an ECN-setup SYN packet, then it MAY send
        //# an ECN-setup SYN-ACK packet.
        // Actor/condition: TCP setup responder; received ECN-setup SYN.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
        //# Otherwise, it MUST NOT send an
        //# ECN-setup SYN-ACK packet.
        // Actor/condition: TCP setup responder; no received ECN-setup SYN.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
        //# * A host MUST NOT set ECT on data packets unless it has sent at
        //# least one ECN-setup SYN or ECN-setup SYN-ACK packet, and has
        //# received at least one ECN-setup SYN or ECN-setup SYN-ACK packet,
        //# and has sent no non-ECN-setup SYN or non-ECN-setup SYN-ACK
        //# packet.
        // Actor/condition: TCP sender; ECT eligibility after bilateral setup with no local plain setup.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
        //# If a host has received at least one non-ECN-setup SYN
        //# or non-ECN-setup SYN-ACK packet, then it SHOULD NOT set ECT on
        //# data packets.
        // Actor/condition: TCP sender; received any plain setup packet.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=Shared fresh-data-only CWR predicate and transactional commit preserve signaling through failed outputs, pure ACK, persist, keepalive, FIN-only and retransmissions; tests assert first-fresh CWR and clearing after ECN, RTO, Reno/NewReno, SACK, RACK/PRR, TLP repaired loss and idle reduction.
        //# * If a host ever sets the ECT codepoint on a data packet, then
        //# that host MUST correctly set/clear the CWR TCP bit on all
        //# subsequent packets in the connection.
        // Actor/condition: TCP sender; ever transmitted ECT within this connection.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
        //# * A host that is not willing to use ECN on a TCP connection SHOULD
        //# clear both the ECE and CWR flags in all non-ECN-setup SYN and/or
        //# SYN-ACK packets that it sends to indicate this unwillingness.
        // Actor/condition: TCP setup sender; unwilling to use ECN.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
        //# Receivers MUST correctly handle all forms of the non-ECN-setup
        //# SYN and SYN-ACK packets.
        // Actor/condition: TCP setup receiver; any non-ECN-setup SYN/SYN-ACK flag combination.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
        //# * A host MUST NOT set ECT on SYN or SYN-ACK packets.
        // Actor/condition: TCP sender; SYN/SYN-ACK output.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
        //= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
        //# When only one ECT codepoint
        //# is needed by a sender for all packets sent on a TCP connection,
        //# ECT(0) SHOULD be used.
        // Actor/condition: TCP sender; one ECT codepoint for fresh data.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
        //= reason=First committed fresh-data CWR; lost CWR data retransmits without CWR; next fresh data after subsequent reduction carries CWR. Failed encoding cannot consume pending signaling.
        //# Thus, the
        //# CWR bit in the TCP header SHOULD NOT be set on retransmitted packets.
        // Actor/condition: TCP sender; retransmitted data output.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
        //= reason=First committed fresh-data CWR; lost CWR data retransmits without CWR; next fresh data after subsequent reduction carries CWR. Failed encoding cannot consume pending signaling.
        //# When the TCP data sender is ready to set the CWR bit after reducing
        //# the congestion window, it SHOULD set the CWR bit only on the first
        //# new data packet that it transmits.
        // Actor/condition: TCP sender; first fresh data after reduction.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.4
        //= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
        //# For the current generation of TCP congestion control algorithms, pure
        //# acknowledgement packets (e.g., packets that do not contain any
        //# accompanying data) MUST be sent with the not-ECT codepoint.
        // Actor/condition: TCP sender; pure ACK output.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
        //= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
        //# This document specifies ECN-capable TCP implementations MUST NOT set
        //# either ECT codepoint (ECT(0) or ECT(1)) in the IP header for
        //# retransmitted data packets, and that the TCP data receiver SHOULD
        //# ignore the ECN field on arriving data packets that are outside of the
        //# receiver's current window.
        // Actor/condition: TCP sender and receiver; retransmitted data output and out-of-window received data.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
        //= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
        //# To prevent such a denial-of-service attack, we
        //# specify that a legitimate TCP data sender MUST NOT set an ECT
        //# codepoint on retransmitted data packets, and that the TCP data
        //# receiver SHOULD ignore the CE codepoint on out-of-window packets.
        // Actor/condition: TCP sender and receiver; retransmitted data output and out-of-window received data.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.6
        //= reason=Persist probe output explicitly excludes fresh data; assertions prove Not-ECT, no CWR, pending CWR preserved for later eligible data.
        //# Therefore, the TCP data sender MUST NOT set either an ECT codepoint
        //# or the CWR bit on window probe packets.
        // Actor/condition: TCP sender; zero-window probe output.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
        //= reason=First-fresh CWR tests cover RTO, Reno/NewReno fast retransmit, SACK and RACK/PRR reductions; TLP repaired-loss trace asserts CWR only after actual reduction. ECN and idle tests plus shared successful fresh-data commit cover other causes and failed encoding.
        //# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
        // Actor/condition: TCP endpoint; any reduction cause including timeout, fast retransmit and ECN.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-21
        //= reason=Output defaults to Not-ECT unless eligible fresh data with bilateral ECN; setup, control ACK, retransmission and opted-out data metadata are asserted.
        //# the not-ECT codepoint should be the default.
        // Actor/condition: TCP endpoint; default IP/TCP output ECN policy.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
        //= reason=ECN-off CE/ECT receive tests now prove no implicit enablement or echo; negotiated exact-sequence probes explicitly honor section 6.1.6. Sender Not-ECT outputs are asserted. A receiver cannot recover an overwritten original Not-ECT from CE alone, so universal per-packet ignore applicability is not proven. Rejected errata 3636/3680 do not waive the original text; retain this unresolved interpretation/evidence obligation.
        //# If the TCP connection does not wish to use ECN notification for a particular packet, the sending TCP sets the ECN codepoint to not-ECT, and the TCP receiver ignores the CE codepoint in the received packet.
        // Actor/condition: TCP endpoint; packet not sent as ECN-capable.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
        //= reason=Bilateral setup gates fresh data ECT(0), with endpoint metadata assertions in both directions; no router marking claim.
        //# For a TCP connection using ECN, new data packets are transmitted with an ECT codepoint set in the IP header.
        // Actor/condition: TCP endpoint; negotiated fresh data.
        let ecn = if fresh_data && self.ecn_send() { 2 } else { 0 };
        if setup {
            flags |= ECE | if flags & ACK == 0 { CWR } else { 0 };
        } else if reset.is_none() && !syn {
            if self.ecn_echo {
                flags |= ECE;
            }
            if fresh_data && (self.ecn_cwr_pending || idle_reduction && self.ecn_feedback()) {
                flags |= CWR;
            }
        }
        // Reactive resets carry no receive credit or unused ACK value;
        // local ABORT retains its existing default/opt-in wire format.
        let reset_reply = reset.is_some() && self.cold.reset_reply;
        // After a refusal for memory, one segment offers a zero window,
        // which moves no edge (the edge only moves forward).
        let window = if reset_reply || self.ack_nomem && !syn {
            0
        } else {
            self.advertised_window(syn)
        };
        let header = Header {
            source_port: (self.wire_ports >> 16) as u16,
            destination_port: self.wire_ports as u16,
            sequence: seq.0,
            acknowledgment: if reset_reply {
                0
            } else {
                self.receive.next().0
            },
            flags,
            window,
            urgent_pointer,
        };
        // Include TCP options on every output path, before committing any state.
        //= https://www.rfc-editor.org/rfc/rfc4821#section-10.1
        //= reason=Selected non-overlapping real-data probes; actual receiver-generated ACKs exercise multiple smaller gap repairs and prevent crossing the probe boundary.
        //# In the non-overlapping method, data is segmented such that the probe and any
        //# subsequent segments contain no overlapping data. If the probe is lost, the
        //# "probe gap" will be a full probe size minus headers. Data in the probe gap will
        //# need to be retransmitted with multiple smaller segments.

        //= https://www.rfc-editor.org/rfc/rfc4821#section-10.1
        //= reason=Non-overlapping segmentation is the selected simple TCP method; the real-receiver lifecycle test already demonstrates bounded multiple gap repairs (164). No additional receiver-evidence gap exists in this choice statement.
        //# The choice of which segmentation method to use should be based on what is simplest
        //# and most efficient for a given TCP implementation.

        let pmtu_probe = pmtu_probe.filter(|&(_, payload, _)| count == payload && !retransmitted);
        //= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
        //= reason=Every non-probe output checks final TCP header/options/data against path payload budget before commit; floor68 retry includes timestamps and SACK within budget.
        //# When transmitting non-probes, the Packetization Layer SHOULD create packets of a
        //# size less than or equal to eff_pmtu.

        //= https://www.rfc-editor.org/rfc/rfc4821#section-5.1
        //= reason=Supported non-probe accounting subtracts actual IP header length and TCP options. The IPv4 options test rejects a mismatched quote header and bounds repair including those headers; unsupported IPsec/IPv6 extension headers are not emitted.
        //# The way in which PLPMTUD operates across multiple layers requires a mechanism for
        //# accounting header sizes at all layers between IP and the Packetization Layer
        //# (inclusive). When transmitting non-probe packets, it is sufficient for the
        //# Packetization Layer to ensure an upper bound on final IP packet size, so as not to
        //# exceed the current

        //= https://www.rfc-editor.org/rfc/rfc4821#section-5.1
        //= reason=The selected probe size includes IP and TCP headers. The wire test asserts final IPv4/IPv6 probe length equals the recorded size and failed encoding cannot commit probe state; no unsupported extension-header emission is claimed.
        //# effective Path MTU. All Packetization Layers participating in classical Path MTU
        //# Discovery have this requirement already. When conducting a probe, the
        //# Packetization Layer MUST determine the probe packet's final size including IP
        //# headers. This requirement is specific to PLPMTUD, and satisfying it may require
        //# additional inter- layer communication in existing implementations.

        //= https://www.rfc-editor.org/rfc/rfc4821#section-7.5
        //= reason=Probe is committed only after successful encoding; final IP length equals the selected size in IPv4 and IPv6. Outcome-specific response requirements are separate, not prerequisites for this size/commit clause.
        //# Once a probe size in the appropriate range has been selected, and the above
        //# preconditions have been met, the Packetization Layer MAY conduct a probe. To do
        //# so, it creates a probe packet such that its size, including the outermost IP
        //# headers, is equal to the probe size. After sending the probe it awaits a response,
        //# which will have one of the following results:

        //= https://www.rfc-editor.org/rfc/rfc4821#section-8
        //= reason=TCP avoids fragmentation by respecting the current complete-IP non-probe budget; the floor/options repair test checks the emitted size. For a UDP application that cannot change its message sizes, Host::udp_send_datagram's Fragment mode source-fragments a datagram larger than the connectionless effective size within the peer reassembly guarantee or a stated capability, with DF on every IPv4 fragment outside owner-disabled routes (4821-155, 1191-093); tun_echo's UDP echo replies use it.
        //# Packetization Layers SHOULD avoid sending messages that will require fragmentation
        //# [Kent87] [frag-errors]. However, entirely preventing fragmentation is not always
        //# possible. Some Packetization Layers, such as a UDP application outside the kernel,
        //# may be unable to change the size of messages it sends, resulting in datagram sizes
        //# that exceed the Path MTU.

        let wire_count = segmentation.map_or(count, |s| s.segment_payload_len);
        debug_assert!(!pushed_tail || pmtu_probe.is_none());
        if !pushed_tail {
            let path_limit = pmtu_probe.map_or(self.path_payload_limit(), |(size, _, _)| {
                size.saturating_sub(u32::from(self.ip_header_len)) as usize
            });
            if 20 + option_len + wire_count > path_limit {
                return Err(Error::InvalidArgument);
            }
        }
        debug_assert!(!pushed_tail || 20 + option_len + wire_count <= self.path_payload_limit());
        let timestamp_cost =
            count as u32 + u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
        if timestamp_cost > timestamp_credit {
            return Err(Error::TimestampBudgetExceeded);
        }
        let mut wire_header = header;
        if let Some(s) = &mut segmentation {
            s.terminal_flags = flags;
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
            //# Queue this until all preceding SENDs have been segmentized, then form a
            //# FIN segment and send it.
            // FIN, like PSH, belongs to the range's last segment only.
            wire_header.flags &= !(PSH | FIN);
        }
        let shared_payload = if count != 0 && !keepalive {
            shared
                .as_deref_mut()
                .is_some_and(|parts| self.send.shared_slices(offset, wire_count, parts))
        } else {
            false
        };
        let header_len = 20 + option_len;
        let total_len = header_len + wire_count;
        let required_out = if shared_payload {
            header_len
        } else if gather {
            total_len
        } else {
            header_len + usize::from(keepalive_garbage)
        };
        if total_len > packet_limit || out.len() < required_out {
            return Err(Error::OutputTooSmall);
        }
        let partial = self.config.tcp_checksum_offload;
        let encoded = if STREAM {
            debug_assert!(!shared_payload && !keepalive_garbage && segmentation.is_none());
            debug_assert_eq!(option_len, 12 * usize::from(options.timestamps.is_some()));
            let slice = if wire_count == 0 || (partial && !gather) {
                Some(&[][..])
            } else {
                self.send.single_tx_slice(pool.arena(), offset, wire_count)
            };
            if let Some(slice) = slice {
                wire::encode_stream_slice(
                    self.pseudo_header,
                    self.wire_ports,
                    wire_header,
                    options.timestamps,
                    slice,
                    wire_count,
                    out,
                    partial,
                    gather,
                )
            } else {
                self.encode_stream_multi_parts(
                    pool.arena(),
                    offset,
                    wire_count,
                    wire_header,
                    options.timestamps,
                    out,
                    partial,
                    gather,
                )
            }
        } else {
            let ip = self.ip;
            let mut encoded_options = [0; 40];
            let written = wire::write_options(&options, &mut encoded_options);
            debug_assert_eq!(written, option_len);
            let options = &encoded_options[..written];
            if shared_payload {
                wire::encode_shared_with(
                    ip,
                    wire_header,
                    options,
                    shared.as_deref().unwrap(),
                    out,
                    partial,
                )
            } else if keepalive_garbage {
                wire::encode_with(ip, wire_header, options, &[0u8], out, partial)
            } else if wire_count == 0 || (partial && !gather) {
                wire::encode_slice_with(
                    ip,
                    wire_header,
                    options,
                    &[],
                    wire_count,
                    out,
                    partial,
                    false,
                )
            } else if let Some(slice) = self.send.single_tx_slice(pool.arena(), offset, wire_count)
            {
                wire::encode_slice_with(
                    ip,
                    wire_header,
                    options,
                    slice,
                    wire_count,
                    out,
                    partial,
                    gather,
                )
            } else {
                self.encode_multi_parts(
                    pool.arena(),
                    offset,
                    wire_count,
                    wire_header,
                    options,
                    out,
                    partial,
                    gather,
                )
            }
        };
        let written_len = encoded.map_err(|error| {
            if error == wire::WireError::OutputTooSmall {
                Error::OutputTooSmall
            } else {
                Error::Wire(error)
            }
        })?;
        *selected = Some(SelectedOutput {
            total_len,
            written_len,
            payload_offset: if count == 0 || keepalive_garbage {
                0
            } else {
                offset
            },
            payload_len: if keepalive_garbage { 0 } else { count },
            keepalive_garbage,
        });
        // Only the first timer-entry repair has not charged PRR at selection.
        // Fixed receive-report metadata is journaled along with sender state.
        // FIN/URG outputs retain the existing immutable reservation contract.
        // A reserved PTB repair charges nothing per byte before acceptance.
        // Cleared in place and captured into the field: most outputs keep
        // none, and an empty one built aside would still be copied in whole.
        self.cold.repair_undo = None;
        if reserve
            && retransmitted
            && !ptb_repair
            && !syn
            && !probe
            && !tlp
            && !keepalive
            && flags & (FIN | URG) == 0
            && self.prr.is_some_and(|p| p.timer_repair())
        {
            RepairUndo::capture(self, seq, count);
        } else if !OFFERED
            && self.local_refusals
            && reserve
            && fresh_data
            && !syn
            && !probe
            && !tlp
            && !keepalive
            && flags & (FIN | CWR | URG) == 0
            && pmtu_probe.is_none()
            && sack_option_len == 0
            && self.snd_wnd != 0
        {
            RepairUndo::capture_fresh(self);
        }
        // A sequence-bearing control without payload (SYN, SYN-ACK, FIN)
        // keeps its selection-time state, so a held attempt whose next hop
        // never resolves can be withdrawn without a departure.
        // Cleared in place: most outputs keep none, and an empty one built
        // aside would still be copied in whole.
        if reserve
            && self.cold.repair_undo.is_none()
            && count == 0
            && flags & (SYN | FIN) != 0
            && flags & RST == 0
            && reset.is_none()
            && !challenge
            && !probe
            && !tlp
            && !keepalive
            && pmtu_probe.is_none()
        {
            self.cold.repair_undo = Some(ReservationUndo::Control(ControlUndo::capture(self)));
        }
        let deferred_fresh = self
            .cold.repair_undo
            .as_ref()
            .and_then(ReservationUndo::data)
            .is_some_and(RepairUndo::is_fresh);
        self.cold.reserved_retransmit_counts =
            (reserve && (retransmitted || deferred_fresh) && !syn && !probe && !keepalive)
                .then(|| self.rack.diagnostic_packet_counts());
        let received_syn_data_acked = flags & ACK != 0
            && self
                .cold.received_syn_data_start
                .is_some_and(|start| Seq(header.acknowledgment).after(start));
        let data_ack = flags & ACK != 0
            && (self.unacked_segments != 0 || (received_syn_data_acked && !self.cold.syn_data_acked));
        if !reserve {
            self.cold.syn_data_acked |= received_syn_data_acked;
            self.cold.syn_data_fully_acked |= received_syn_data_acked;
        }
        self.cold.reserved_ledger = None;
        let initial_burst = fresh_data
            && count != 0
            && pmtu_probe.is_none()
            && (if STREAM {
                startup_room
            } else {
                self.initial_pacing_room()
            }) >= count as u32;
        let timeout_recovery = self.sack_post_rto.is_some() || self.consecutive_timeouts != 0;
        let discovery = pmtu_probe.filter(|_| reserve).and_then(|(size, _, _)| {
            self.cold.managed_path.map(|binding| crate::DiscoveryIntent {
                binding,
                ip_packet_len: size,
                selected_at: now,
            })
        });
        let staged = OFFERED && fresh_data;
        debug_assert!(
            !ACK_ONLY
                || OFFERED && STREAM && count == 0 && self.send.len() == 0 && self.flight() == 0
        );
        let offered_ack = ACK_ONLY;
        let compact = staged || offered_ack;
        // A previous full selection can leave its metadata on the owner.
        // Compact offers only need to clear it on the transition to None.
        if !compact || discovery.is_some() || self.cold.last_discovery.is_some() {
            self.cold.last_discovery = discovery;
        }
        let departure = if reserve && (!compact || cfg!(debug_assertions)) {
            Some(Departure {
                initial_burst,
                data_ack,
                defer_push: matches!(self.cold.repair_undo, Some(ReservationUndo::Data(_)))
                    && flags & PSH != 0
                    && (application_push || !group_push),
                fresh_data,
                deferred_fresh,
                received_syn_data_acked,
                segmentation,
                selected_at: now,
                start: seq.0,
                payload: count,
                stream: count != 0 && !keepalive,
                syn,
                syn_timestamp: timestamp.map(|(value, _)| value),
                fast_open_option: syn
                    && !response_syn
                    && fast_open_option.is_some()
                    && !self.cold.passive_open,
                simultaneous_response: response_syn,
                fin: flags & FIN != 0,
                rto: !keepalive
                    && !probe
                    && (count != 0 || syn || flags & FIN != 0)
                    && (self.rto_deadline.is_none() || retransmitted || tlp),
                rto_head: seq == self.snd_una,
                prior_rto_deadline: self.prior_rto_deadline(seq),
                tlp: (fresh_data || new_fin) && !tlp,
                loss_probe: tlp,
                timeout_recovery,
                persist: probe && !urgent_probe,
                keepalive,
                shrink: retransmit
                    && self.cold.shrink_unanswered_since.is_none()
                    && self.snd_wnd != 0
                    && self.flight() > self.snd_wnd,
                unanswered: probe && !urgent_probe && self.persist_unanswered_since.is_none(),
                retransmission: retransmitted && !keepalive,
                fin_retransmission: flags & FIN != 0 && !new_fin,
                ptb_repair,
                bypass: probe
                    || tlp
                    || keepalive
                    || syn
                    || (retransmit && self.consecutive_timeouts != 0 && self.prr.is_none()),
                ..Departure::default()
            })
        } else {
            None
        };
        if compact {
            let end = seq.wrapping_add(count as u32);
            // Fresh stream selection bounds the payload by the peer window
            // less flight. No input can change it during the offered borrow.
            debug_assert!(
                !staged
                    || (seq.distance_from(self.snd_una) < self.snd_wnd
                        && end.distance_from(self.snd_una) <= self.snd_wnd)
            );
            debug_assert!(!sack_limited);
            let record = StreamRecord {
                start: seq,
                end,
                unsent: if pushed_tail || ACK_ONLY {
                    0
                } else {
                    (self.send.len() - offset - count) as u32
                },
                data_ack,
                window,
                received_syn_data_acked,
            };
            debug_assert_eq!(Some(record.departure(self, now)), departure);
            debug_assert!(!staged || self.rack.fresh_room() != 0);
            *offered.unwrap() = Some(record);
            if self.cold.last_departure.is_some() {
                self.cold.last_departure = None;
            }
        } else {
            self.cold.last_departure = departure;
        }
        // Protocol payload/probes must not reopen an ordinary startup epoch.
        if !STREAM
            && count != 0
            && (!fresh_data || pmtu_probe.is_some() || !self.handshake_complete())
        {
            self.initial_pacing_open = false;
        }
        self.cold.last_pmtu_output = None;
        if !STREAM
            && let Some(p) = &mut self.cold.pmtud
        {
            if let Some((size, payload, trailing)) = pmtu_probe {
                p.start_probe(seq, payload as u32, trailing as u32, size);
            }
            let length = count as u32 + u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
            if length != 0 && !keepalive && segmentation.is_none() && !deferred_fresh {
                self.cold.last_pmtu_output = Some((seq, seq.wrapping_add(length)));
                p.sent(
                    seq,
                    seq.wrapping_add(length),
                    total_len as u32 + u32::from(self.ip_header_len),
                    self.ip_header_len,
                    retransmitted,
                );
                // A managed embedding may rewrite reserved bytes (DF) before
                // submission: only the Host's receipt can prove their size.
                if reserve && self.cold.managed_path.is_some() {
                    p.defer_proof_latest();
                }
            }
        }
        if !STREAM {
            self.resolve_probe_response();
        }
        // A retained reservation records its copy only on accepted
        // (Submitted or PossiblySubmitted) coverage; direct output is
        // committed here, after successful encoding.
        if !reserve && retransmitted && !keepalive {
            self.record_retransmission(
                seq.wrapping_add(u32::from(syn)),
                count,
                flags & FIN != 0 && !new_fin,
                ptb_repair,
            );
            if count != 0 || syn || flags & FIN != 0 {
                self.count_retransmitted_segment(timeout_recovery);
            }
        }
        self.last_output_range = if count != 0 && !keepalive {
            let data_seq = seq.wrapping_add(u32::from(syn));
            let start = self.acknowledged + u64::from(data_seq.distance_from(self.send_base));
            let range = TxStreamRange {
                start,
                end: start + count as u64,
            };
            if !self.cold.tx_timestamps.is_empty() {
                self.cold.tx_timestamps.observe(
                    range,
                    TxTimestampStage::Scheduled,
                    TxTimestampSource::Software,
                    now,
                    TxTimestampClock::CallerTicks(self.config.timebase),
                );
            }
            Some(range)
        } else {
            None
        };
        if syn && retransmitted {
            self.cold.syn_retransmissions = self.cold.syn_retransmissions.saturating_add(1);
            if self.cold.initial_window == InitialWindow::Iw10 && self.cold.syn_retransmissions > 1 {
                self.cold.syn_loss_detected = true;
                self.congestion.limit_restart(self.mss as u32);
            }
        }
        if self.cold.initial_window == InitialWindow::Iw10 && fresh_data {
            if !self.cold.iw_started || idle_restart {
                self.cold.iw_epoch = Some(IwEpoch {
                    start: seq,
                    end: seq,
                    fresh_start: None,
                    bytes: 0,
                    open: true,
                    lost: false,
                });
                self.cold.iw_started = true;
                self.iw_open = true;
            }
            if let Some(epoch) = &mut self.cold.iw_epoch
                && epoch.open
            {
                epoch.end = seq.wrapping_add(count as u32);
                // Only unique new stream bytes contribute to the IW epoch.
                epoch.bytes = epoch.bytes.saturating_add(count as u32);
                if fresh_data {
                    epoch.fresh_start.get_or_insert(seq);
                }
                if epoch.lost && epoch.bytes > 4_096 {
                    self.cold.iw_fallback = true;
                }
            }
        }
        if timestamp.is_some() {
            self.timestamp_tick = tick;
            self.set_timestamp_bytes(tick_bytes + timestamp_cost);
        }
        if !challenge {
            self.cold.retransmit_burst = retransmit_burst;
        }
        // Commit only the encoded (possibly clamped) urgent coverage, and only
        // after successful output. Retransmissions must not move it backwards.
        if flags & URG != 0 {
            let end = seq.wrapping_add(urgent_pointer as u32);
            if self.advertised_snd_up.is_none_or(|old| end.after(old)) {
                self.advertised_snd_up = Some(end);
            }
        }
        // Commit the on-wire endpoint only after output succeeds. A partial ACK
        // past an earlier collapsed mark must not lose PSH on retransmission.
        // Opt-in batch-only hints are transient, not application PUSH requests.
        if (!push_at_end || syn)
            && !matches!(self.cold.repair_undo, Some(ReservationUndo::Data(_)))
            && flags & PSH != 0
            && (application_push || !group_push)
        {
            self.send.collapse_push(
                pool,
                seq.distance_from(self.send_base) as usize,
                count,
            );
            self.large_send_ring = self.send.entries_storage_bytes() > SEND_RING_RESERVE;
        }
        // Selection validated the clock before planning any output.
        self.commit_checked_time(now);
        if !reserve {
            self.adaptive_departure(data_ack, fresh_data);
        }
        self.last_output_ecn = ecn;
        if syn {
            self.sack_receive |= sack_offer;
            self.ecn_sent_setup |= setup;
            self.ecn_sent_plain |= !setup;
        }
        if idle_reduction {
            // A probe cannot carry CWR. Retain this successful reduction for
            // the next eligible new-data packet, even if the probe is ACKed.
            self.ecn_cwr_pending |= self.ecn_feedback();
        }
        if fresh_data && flags & CWR != 0 {
            self.ecn_cwr_pending = false;
        }
        if reset.is_some() {
            self.pending_rst = None;
            self.cold.reset_echo = None;
            self.cold.reset_reply = false;
            return Ok(());
        }
        //= https://www.rfc-editor.org/rfc/rfc2883#section-4
        //= reason=Planning/retry does not consume pending report; successful SACK-bearing ACK consumes it once. Second identical report requires fresh duplicate recording.
        //# (2) Each duplicate contiguous sequence of data received is reported
        //# in at most one D-SACK block.  (I.e., the receiver sends two identical
        //# D-SACK blocks in subsequent packets only if the receiver receives two
        //# duplicate segments.)
        if sack_option_len != 0 && flags & ACK != 0 {
            self.receive.commit_sack(sack_first.unwrap());
        }
        if flags & ACK != 0 {
            self.cold.sack_data_turn = count == 0 && sack_option_len >= self.mss;
            if !sack_limited {
                // A report anchor taken frees its map entry: returned at
                // the next refresh.
                self.refresh_work |= self.receive.commit_report();
            }
            self.sack_omit = false;
        }
        // A reserved PTB repair defers its per-coverage charges (PRR, RACK
        // copy, SACK pipe and HighRxt, post-RTO frontier, retransmission
        // marker and RTO restart) to acceptance: a racing decrease that splits
        // it must charge exactly the accepted fragments.
        let deferred_ptb = reserve && ptb_repair;
        if count != 0 && !keepalive {
            let seq = seq.wrapping_add(u32::from(syn));
            // Strict recovery exits before persist; legacy probes retain their
            // separate policy. Record every real emission in the age ledger.
            if !STREAM
                && !probe
                && !deferred_ptb
                && let Some(prr) = &mut self.prr
            {
                // Timer-entry credit belongs to this lost-head repair only.
                // Reservations account actual accepted fragments, not selection.
                if !reserve || !prr.timer_repair() {
                    prr.sent(
                        segmentation
                            .map_or(1, |s| s.payload_len.div_ceil(s.segment_payload_len) as u32),
                    );
                    prr.finish_timer_repair();
                }
            }
            let end = seq.wrapping_add(count as u32);
            if deferred_ptb {
                self.cold.reserved_ledger = None;
            } else {
                let in_window = !retransmitted
                    && !probe
                    && seq.distance_from(self.snd_una) < self.snd_wnd
                    && end.distance_from(self.snd_una) <= self.snd_wnd;
                if !staged {
                    self.rack
                        .record_transmission(seq, end, now, retransmitted, in_window);
                    if retransmitted && !probe {
                        self.rack.commit_retry_span(seq, end);
                    }
                    if reserve {
                        self.cold.reserved_ledger = self.rack.departure_selection();
                    } else if let Some(selection) = self.rack.departure_selection() {
                        if fresh_data {
                            self.rack.commit_new_packet(selection);
                        } else {
                            let committed = self.rack.commit_departure(selection, seq, end, now);
                            debug_assert!(committed);
                        }
                    }
                }
            }
            if !self.rack.valid() {
                self.congestion.end_ecn_prr();
                self.prr = None;
            }
        }
        if !STREAM
            && count != 0
            && !deferred_ptb
            && let Some(mut recovery) = self.sack_recovery
        {
            if let Some((_, _, rescue, entry)) = sack_segment {
                let end = seq.wrapping_add(count as u32);
                if !rescue {
                    self.ptb_high_rxt_crossed(recovery.high_rxt, seq);
                    recovery.high_rxt = end;
                }
                if entry {
                    recovery.entry_pending = false;
                    recovery.rescue_rxt = Some(end);
                } else if rescue {
                    recovery.rescue_rxt = Some(recovery.recovery_point);
                }
            } else if ptb_repair
                && !self.rack_enabled()
                && self.ptb_extends_frontier(recovery.high_rxt, seq)
            {
                // Only a repair contiguous with HighRxt may advance it; an
                // arbitrary non-head repair never skips unretransmitted holes.
                recovery.high_rxt = seq.wrapping_add(count as u32);
            }
            recovery.pipe = if self.rack_enabled() {
                self.rack.pipe()
            } else if sack_segment.is_some_and(|(_, _, _, entry)| entry) {
                self.recovery_pipe(recovery.high_rxt)
            } else {
                recovery.pipe.saturating_add(count as u32)
            };
            self.sack_recovery = Some(recovery);
        }
        if retransmitted
            && !syn
            && !probe
            && count != 0
            && !deferred_ptb
            && let Some((old, boundary)) = self.sack_post_rto
            && (!ptb_repair || self.ptb_extends_frontier(old, seq))
        {
            let end = seq.wrapping_add(count as u32);
            if end.after(old) {
                self.sack_post_rto = Some((end, boundary));
            }
        }
        //= https://www.rfc-editor.org/rfc/rfc5681#section-4.1
        //# Therefore, a TCP SHOULD set cwnd to no more than RW before beginning transmission
        //# if the TCP has not sent data in an interval exceeding the retransmission timeout.
        if idle_restart {
            let window = self.restart_window();
            self.congestion.restart_after_idle(window);
        }
        if !challenge {
            if !staged && count != 0 && !keepalive {
                self.last_sent = now;
            }
            self.syn_pending = false;
        }
        if !staged && flags & ACK != 0 {
            self.commit_ack_window(window, syn, sack_limited);
        }
        if challenge {
            self.refresh_challenge_budget(now);
            self.cold.challenge_ack_sent += 1;
            self.challenge_ack_pending = false;
            if timestamp.is_some() {
                self.last_timestamp_sent_at = Some(now);
            }
            // The ACK satisfies receiver work, but must not re-arm, consume,
            // or otherwise perturb sender work or any protocol timer.
            return Ok(());
        }
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
        //# 2. Advance to SYN-SENT state and update SND.NXT to include the data accordingly.
        let length = count as u32 + u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
        if syn && !reserve {
            self.cold.fast_open_option_sent |=
                !response_syn && fast_open_option.is_some() && !self.cold.passive_open;
            self.cold.fast_open_response_committed |= response_syn;
            self.record_syn_departure(timestamp.map(|(value, _)| value));
            self.cold.syn_payload_sent = self.cold.syn_payload_sent.max(count);
            self.rack
                .record_syn_payload(seq.wrapping_add(1), seq.wrapping_add(1 + count as u32));
        }
        if length != 0 && !keepalive {
            let end = seq.wrapping_add(length);
            if retransmitted {
                if !syn && !probe && !deferred_ptb {
                    self.congestion.on_retransmit(end);
                }
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.1
                //= reason=Sample invalidation here and accept_ack sampling integrate with recovery.rs RTT estimation.
                //# The RTO MUST be computed according to the algorithm in [10],
                //# including Karn's algorithm for taking RTT samples (MUST-18).
                // Karn: invalidate every pending sample when retransmitting.
                // Fresh sequence space sent afterwards may start a new sample;
                // its ACK cannot predate its first transmission. With
                // timestamps the repair's own ACK is timed by its echo.
                self.sample = None;
                self.karn_pending = self.timestamps;
            } else if self.sample.is_none() {
                // A synchronously submitted original is sampled by its RACK
                // interval. Only an offer that becomes a held reservation
                // needs this provisional scalar sample.
                if !staged {
                    self.sample = Some((if syn { seq.wrapping_add(1) } else { end }, now));
                }
                self.sample_departure = None;
            }
            if end.after(self.snd_nxt) {
                self.send_deadline = None;
                self.snd_nxt = end;
            }
            // Linux tcp_minshall_update, for new data only (tcp_write_xmit,
            // TLP included; not retransmissions, persist probes or PMTU
            // probes): a segment shorter than the MSS, or a group whose
            // last segment is (len < tcp_skb_pcount * mss_now).
            if fresh_data
                && pmtu_probe.is_none()
                && segmentation.map_or(count < wire_mss, |s| {
                    !count.is_multiple_of(s.segment_payload_len)
                })
            {
                self.snd_sml = end;
            }
            // A non-head PTB repair cannot postpone an older head's deadline;
            // a head repair keeps RFC 6298's one-RTO protection, measured
            // from acceptance when reserved.
            let restart = retransmitted && !(ptb_repair && (reserve || seq != self.snd_una));
            if !staged && (self.rto_deadline.is_none() || restart) && !probe {
                self.rto_deadline = Some(now.saturating_add(self.rto()));
            }
        }
        if ptb_repair && length != 0 && !reserve {
            self.ptb_repair_committed();
        }
        if tlp && length != 0 {
            if !reserve {
                self.cold.loss_events.loss_probes += 1;
                self.refresh_work = true;
            }
            // A probe is not Limited Transmit: it must neither earn its
            // duplicate-ACK credit nor be excluded from congestion FlightSize.
            self.limited_pending = false;
            self.tlp_pending = false;
            self.slow_path = true;
            self.cold.tlp_end = Some((seq, seq.wrapping_add(length), retransmitted));
            self.cold.tlp_flight = Some(self.snd_nxt);
            self.tlp_fresh_rtt = false;
            self.tlp_deadline = None;
            self.rto_deadline = Some(now.saturating_add(self.rto()));
        }
        if timestamp.is_some() {
            self.last_timestamp_sent_at = Some(now);
        }
        if flags & FIN != 0 {
            if !reserve {
                self.record_fin_departure(seq, count);
            }
            self.cold.fin_sent_at = Some(now);
        }
        if new_fin {
            self.slow_path = true;
            self.cold.fin_standalone = count == 0;
            self.cold.fin_sequence = Some(seq.wrapping_add(count as u32));
            self.state = if self.state == State::CloseWait {
                State::LastAck
            } else {
                State::FinWait1
            };
        }
        if !STREAM
            && !syn
            && count != 0
            && let Some((start, end)) = self.fast_open_retry
            && seq == start
        {
            let next = seq.wrapping_add(count as u32);
            self.fast_open_retry = if next.at_or_after(end) {
                None
            } else {
                Some((next, end))
            };
        }
        if retransmit && length != 0 {
            self.retx_pending = false;
            if self.snd_wnd != 0 && self.flight() > self.snd_wnd {
                // Commit only after encode succeeds; retries cannot postpone
                // the deadline for the oldest still-unanswered retransmission.
                self.cold.shrink_unanswered_since.get_or_insert(now);
            }
        }
        if probe && !urgent_probe {
            self.probe_pending = false;
            if !reserve {
                self.persist_unanswered_since.get_or_insert(now);
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
            //= reason=arm_work starts at the current RTO; each emitted probe doubles the interval up to the timer cap.
            //# The transmitting host SHOULD send the first zero-window probe when a
            //# zero window has existed for the retransmission timeout period (SHLD-
            //# 29) (Section 3.8.1), and SHOULD increase exponentially the interval
            //# between successive probes (SHLD-30).
            self.persist_interval = self
                .persist_interval
                .saturating_mul(2)
                .min(self.config.timebase.ticks_from_us(60_000_000));
            if self.flight() != 0 {
                self.rto_deadline = Some(now.saturating_add(self.persist_interval));
            } else {
                self.persist_deadline = Some(now.saturating_add(self.persist_interval));
            }
        }
        if keepalive {
            self.keepalive_pending = false;
            self.cold.keepalive_probes = self.cold.keepalive_probes.saturating_add(1);
            self.keepalive_deadline = self
                .cold
                .keepalive
                .map(|k| now.saturating_add(self.config.timebase.ticks_from_us(k.interval_us)));
            self.rare_timers.set(true);
        }
        if count != 0 && !keepalive {
            if !STREAM && self.limited_pending && !retransmit && !probe {
                self.limited_sent = self.limited_sent.saturating_add(count as u32);
                self.limited_end = Some(seq.wrapping_add(count as u32));
                // RFC 6675 repeats SetPipe across output polls for this ACK.
                // Reno and the RACK/PRR profiles retain one-packet credit.
                self.limited_pending = self.sack_recovery_enabled()
                    && !self.rack_enabled()
                    && !self.config.prr
                    && self
                        .congestion
                        .cwnd()
                        .saturating_sub(self.recovery_pipe(self.snd_una))
                        >= self.mss as u32
                    && self.send.len() > self.snd_nxt.distance_from(self.send_base) as usize
                    && self.snd_wnd > self.flight();
            }
            self.send_deadline = None;
            self.sws_deadline = None;
            self.sws_override = false;
        }
        if !staged && count != 0 && !syn && !keepalive {
            if !probe {
                let unsent = self
                    .send
                    .len()
                    .saturating_sub(self.snd_nxt.distance_from(self.send_base) as usize);
                self.account_data_flight(STREAM, now, unsent);
            }
            self.congestion.on_startup_sent(
                self.snd_nxt,
                !OFFERED && self.pacing_enabled() && !initial_burst && !probe && !tlp && !retransmit,
            );
        }
        if !staged {
            self.arm_work_with_probe((fresh_data || new_fin) && !tlp);
        }
        if !OFFERED
            && count != 0
            && !syn
            && !keepalive
            && let Some(pacing) = self.config.pacing
        {
            let interval = Pacer::interval(
                self.rtt.srtt().unwrap_or(self.rtt.rto()),
                self.congestion.cwnd(),
                pacing.rate_gain_percent,
                pacing.max_bytes_per_second,
                self.config.timebase.units_per_second,
            );
            if let Some(departure) = &mut self.cold.last_departure {
                departure.interval = Some(interval);
            } else {
                if initial_burst {
                    self.cold.pacer.startup_sent(
                        now,
                        count,
                        interval,
                        pacing.max_burst_segments * self.mss as u32,
                    );
                } else {
                    self.cold.pacer.sent(now, count, interval);
                }
                self.cold.pacing_deadline = self.general_pacing_deadline(now);
                self.rare_timers.set(true);
            }
        } else if !OFFERED && count != 0 && !syn && !keepalive && self.pacing_enabled() {
            // Commit after encode and congestion/idle accounting. Schedule from
            // this output, never from an expired deadline (no catch-up bursts).
            let rtt = self.rtt.srtt().unwrap_or(self.rtt.rto());
            let spacing = (count as u128 * rtt as u128)
                .div_ceil(self.congestion.cwnd().max(1) as u128)
                .clamp(1, u64::MAX as u128) as u64;
            if let Some(departure) = &mut self.cold.last_departure {
                departure.legacy_rate = Some((rtt, self.congestion.cwnd().max(1)));
            } else {
                self.cold.pacing_deadline = Some(now.saturating_add(spacing));
                self.rare_timers.set(true);
            }
        }
        Ok(())
    }

    fn commit_ack_window(&mut self, window: u16, syn: bool, sack_limited: bool) {
        //= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
        //= reason=Retains one pending echo value and last successfully committed ACK; separate ts_latest is TIME-WAIT freshness bookkeeping, not extra unprocessed echo queue.
        //# TS.Recent holds a timestamp to be echoed in TSecr whenever a
        //# segment is sent, and Last.ACK.sent holds the ACK field from the
        //# last segment sent.  Last.ACK.sent will equal RCV.NXT except when
        //# <ACK>s have been delayed.
        self.last_ack_sent = self.receive.next();
        self.ack_nomem = false;
        self.ack_pending = self.sack_send && (sack_limited || self.receive.has_pending_report());
        self.ack_deadline = None;
        self.unacked_segments = 0;
        self.unacked_bytes = 0;
        let shift = if !syn && self.scaling {
            self.local_scale
        } else {
            0
        };
        let edge = self.receive.next().wrapping_add((window as u32) << shift);
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
        //= reason=Previously committed receive promises remain valid across scaled rounding and wrap: acceptance tests the highest edge advertised, never the current free space. The out-of-order map accepts arbitrary fragmentation without an interval-count limit. Holding the data is subject to the receive memory rules, as in Linux (a segment past the limit after collapse and prune is dropped, PROTO_MEM); the limit starts at twice the window (n0bw Q2), so a promise filled with small segments is held. Tests combine delayed promised bytes, batching and complete retained delivery.
        //# 1)  The receiver MUST honor, as in window, any segment that would
        //# have been in window for any <ACK> sent by the receiver.
        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
        //= reason=Tracks maximum successful advertised edge independently of current quantized field; not advanced on failed output.
        //# 2)  When window scaling is in effect, the receiver SHOULD track the
        //# actual maximum window sequence number (which is likely to be
        //# greater than the window announced by the most recent <ACK>, if
        //# more than one segment has arrived since the application consumed
        //# any data in the receive buffer).
        if edge.after(self.advertised_edge) {
            self.advertised_edge = edge;
        }
    }

    fn account_data_flight(&mut self, stream: bool, now: Instant, unsent: usize) {
        // Successful encode only: failed polls cannot start/advance CUBIC's
        // clock or validate an application-limited flight for growth.
        let flight = if stream {
            debug_assert_eq!(self.flight(), self.data_flight());
            self.flight()
        } else {
            self.data_flight()
        };
        // Sender SWS may leave <MSS credit in a fractional CUBIC window.
        // Validate that case only with queued data and rwnd >= cwnd.
        let cwnd_limited = unsent != 0
            && self.snd_wnd >= self.congestion.cwnd()
            && flight.saturating_add(unsent.min(self.mss) as u32) > self.congestion.cwnd();
        self.congestion
            .on_data_sent(now, flight, self.data_high(), cwnd_limited);
    }

    // The offer holds the live socket through encapsulation and submission.
    // These effects depend only on this selection and need to be visible
    // when the offer returns, including when it leaves a held reservation.
    fn settle_offered_stream(&mut self, r: &StreamRecord) {
        if self.rto_deadline.is_none() {
            self.rto_deadline = Some(self.now.saturating_add(self.rto()));
        }
        self.commit_ack_window(r.window, false, false);
        self.account_data_flight(true, self.now, r.unsent as usize);
        self.congestion.on_startup_sent(self.snd_nxt, false);
    }

    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
    //= reason=Legacy pacing=None only: Connection::transmit gates ordinary/startup and recovery selection on one caller-clock deadline, commits ceil(data*SRTT/cwnd) after encoding (initial RTO fallback), and preserves spacing through recovery exit/idle. Connection::next_deadline/timeout expose budgeted Endpoint::on_timeout wakeups. src/connection_output_tests.rs pacing_wire_spacing_units_idle_and_failed_output, pacing_recovery_budget_exit_and_control, pacing_selection_gates_protocol_probes_and_widened_rate, pacing_no_sack_retries_with_default_policy and src/endpoint_tests.rs pacing_endpoint_budget_and_halfclose verify wire behavior. Explicit nonpaced override excluded; protocol-control/probe bypasses scoped at transmit.
    //# It is RECOMMENDED that implementations use pacing to reduce the
    //# burstiness of data traffic.
    fn pacing_enabled(&self) -> bool {
        self.config.pacing.is_some() || (self.config.prr && self.config.prr_pacing)
    }

    fn legacy_pacing_only(&self) -> bool {
        self.config.pacing.is_none() && self.config.prr && self.config.prr_pacing
    }

    // Linux `tcp_tso_autosize`-style paced GSO cap: min(max_burst_segments,
    // cwnd / (2 * wire_mss), ~1 ms pacing quantum).
    fn paced_gso_segment_cap(
        &self,
        pacing: crate::PacingConfig,
        cwnd: u32,
        wire_mss: usize,
    ) -> usize {
        let interval = Pacer::interval(
            self.rtt.srtt().unwrap_or(self.rtt.rto()),
            cwnd,
            pacing.rate_gain_percent,
            pacing.max_bytes_per_second,
            self.config.timebase.units_per_second,
        );
        let ticks_per_ms = u128::from(self.config.timebase.ticks_from_us(1_000).max(1));
        let bytes_per_ms = (ticks_per_ms << 32) / interval.max(1);
        let quantum_segs = usize::try_from(bytes_per_ms / wire_mss.max(1) as u128)
            .unwrap_or(usize::MAX)
            .max(1);
        let half_cwnd = (cwnd as usize / (2 * wire_mss.max(1))).max(1);
        (pacing.max_burst_segments as usize)
            .min(half_cwnd)
            .min(quantum_segs)
    }

    fn initial_pacing_room(&self) -> u32 {
        if !self.initial_pacing_open
            || !self
                .config
                .pacing
                .is_some_and(|p| p.initial_window_burst && p.max_bytes_per_second.is_none())
            || !self.handshake_complete()
            || !matches!(self.state, State::Established | State::CloseWait)
            || self.congestion.in_recovery()
            || self.congestion.in_ecn_response(self.snd_una)
            || self.congestion.ecn_prr_end().is_some()
            || self.prr.is_some()
            || self.sack_recovery.is_some()
            || self.sack_post_rto.is_some()
            || self.limited_pending
            || self.retx_pending
            || self.probe_pending
            || self.tlp_pending
            || self.consecutive_timeouts != 0
            || self.cold.pmtud.as_ref().is_some_and(|p| p.probe.is_some())
        {
            return 0;
        }
        // Before the first data ACK this serial distance is unique initial
        // payload, including any already selected immutable reservation.
        self.initial_window()
            .min(self.congestion.cwnd())
            .saturating_sub(self.snd_nxt.distance_from(self.cold.iss.wrapping_add(1)))
    }

    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
    //= reason=Opt-in PacingConfig gates ordinary/startup and recovery data independently of PRR or Reno/CUBIC. Fractional byte debt bounds ordinary/idle/late-poll bursts to max_burst_segments effective MSS; the one-time configured initial flight is IW/window-bounded and recorded as unpaced; successful output alone consumes bytes. cwnd/SRTT times configured gain (RTO fallback), optional caller-unit-correct byte-rate cap, and retained debt across rate changes drive existing next_deadline/timeout wakeups. Protocol-control/probe exemptions remain scoped at transmit; no future-launch or QUIC compliance is claimed. general_pacing tests cover fractional output, bounds, rates, recovery, rollback and saturation; legacy pacing tests cover None unchanged.
    //# It is RECOMMENDED that implementations use pacing to reduce the
    //# burstiness of data traffic.
    fn general_pacing_deadline(&self, now: Instant) -> Option<Instant> {
        if self.initial_pacing_room() != 0 {
            return None;
        }
        self.config.pacing.and_then(|p| {
            self.cold.pacer
                .deadline(now, p.max_burst_segments * self.mss as u32, self.mss)
        })
    }

    pub(crate) fn iw_setup_loss(&self) -> bool {
        self.cold.iw_setup_loss
    }

    fn note_iw_loss(&mut self, start: Seq) {
        self.initial_pacing_open = false;
        if let Some(epoch) = &mut self.cold.iw_epoch
            && start.at_or_after(epoch.start)
            && epoch.end.after(start)
        {
            epoch.lost = true;
            self.cold.iw_setup_loss = true;
            self.refresh_work = true;
            if epoch.bytes > 4_096 {
                self.cold.iw_fallback = true;
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= reason=Initial/restart epoch retains original byte range and bytes sent before first advancing data ACK. RTO, Reno/SACK/RACK loss and TLP repair latch inferred loss; >4096 bytes selects future RFC3390 restart bound without increasing cwnd. Wrap, initial/restart, fast/RTO, 4096/4097 and actual future burst tests cover fallback.
    //# Furthermore, to limit any negative effect that a larger initial window may have on links with limited bandwidth or buffer space, implementations SHOULD fall back to RFC 3390 for the restart window (RW) if any packet loss is detected during either the initial window or a restart window, and more than 4 KB of data is sent.
    fn restart_window(&self) -> u32 {
        if self.cold.iw_fallback {
            InitialWindow::Rfc5681.bytes(self.mss as u32)
        } else {
            self.initial_window()
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= reason=IW10 retains its initial window after a first potentially spurious SYN timeout; only successfully encoded retransmissions count. More than one committed SYN/SYNACK retry reduces to one MSS; failed output and both endpoint roles tested. This is conservative inference, not physical loss proof.
    //# For this reason, it is RECOMMENDED that implementations refrain from resetting the initial window to 1 segment, unless there have been more than one SYN or SYN/ACK retransmissions or true loss detection has been made.
    fn initial_window(&self) -> u32 {
        self.congestion.initial_window()
    }

    // Most timers store an absolute expiry. Pacing and timestamp credit
    // can instead report a different expiry as the service clock advances.
    pub(crate) fn deadline_uses_clock(&self) -> bool {
        self.config.pacing.is_some()
            || self.timestamp_ambiguous
            || self.timestamp_bytes >= self.config.timestamp_bytes_per_tick
    }

    // The send domain records its own arming result. ACK is independent:
    // arming it can beat the send deadline and cancelling it exposes that
    // deadline, including when the two were tied. Clock-dependent timers
    // keep the rare mark, so errors and interposed queries use the live clock.
    #[inline]
    pub(crate) fn scheduled_deadline(&self) -> Option<Instant> {
        if !self.rare_timers.get()
            && let Some(send) = self.send_deadline
        {
            return first_timer(send, self.ack_deadline);
        }
        self.next_deadline()
    }

    // Without a rare timer, discovery, an application timeout or a timer
    // that moves with the clock, only the loss, ACK, SWS (armed by every
    // write that leaves data unsent) and user timers can be armed.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        if !self.rare_timers.get()
            && !self.pmtud_active()
            && self.application_timeout_us.is_none()
            && !self.deadline_uses_clock()
        {
            let mut earliest = self.loss_timer.map(|(_, at)| at);
            let mut include = |timer| {
                if let Some(at) = timer {
                    earliest = Some(earliest.map_or(at, |first: Instant| first.min(at)));
                }
            };
            include(self.ack_deadline);
            include(self.sws_deadline);
            include(self.user_deadline());
            debug_assert_eq!(earliest, self.every_deadline());
            return earliest;
        }
        self.recheck_rare_timers();
        self.every_deadline()
    }

    fn recheck_rare_timers(&self) {
        if self.cold.pmtud.is_none()
            && self.application_timeout_us.is_none()
            && !self.deadline_uses_clock()
            && self.cold.pacing_deadline.is_none()
            && self.ecn_pause.is_none()
            && self.cork_deadline.is_none()
            && self.cold.time_wait_deadline.is_none()
            && self.keepalive_deadline.is_none()
            && self.cold.local_resource.is_none()
        {
            self.rare_timers.set(false);
        }
    }

    fn every_deadline(&self) -> Option<Instant> {
        // A successfully filled tick can leave stream/control output queued.
        // Derive its wakeup from committed credit: failed encodes do not arm a
        // timer, and timeout advancing to the next tick removes this deadline.
        let timestamp_wakeup = (self.timestamp_bytes >= self.config.timestamp_bytes_per_tick
            && self.timestamp_tick
                == self
                    .config
                    .timestamp_granularity
                    .tick_in(self.now, self.config.timebase)
            && (self.syn_pending
                || self.retx_pending
                || self.fast_open_retry.is_some()
                || self.probe_pending
                || self.keepalive_pending
                || (self.synchronized() || self.early_response_eligible())
                    && (self.send.len() > self.snd_nxt.distance_from(self.send_base) as usize
                        || self.shutdown && self.cold.fin_sequence.is_none())))
        .then(|| {
            self.timestamp_tick.saturating_add(1).saturating_mul(
                self.config
                    .timebase
                    .ticks_from_us(self.config.timestamp_granularity.tick_us()),
            )
        });
        // At most one extra wakeup even if no data remains: timeout consumes
        // eligibility and refresh rechecks admission, so idle cannot busy-loop.
        let mut earliest = self.loss_timer.map(|(_, at)| at);
        let mut include = |timer| {
            if let Some(at) = timer {
                earliest = Some(earliest.map_or(at, |first| first.min(at)));
            }
        };
        include(if self.config.pacing.is_some() {
            // At Instant::MAX debt still blocks admission, but its saturated
            // deadline cannot be serviced; do not rearm an already-due timer.
            self.general_pacing_deadline(self.now)
                .filter(|&deadline| deadline > self.now)
        } else {
            self.cold.pacing_deadline
        });
        include(timestamp_wakeup);
        include(self.timestamp_ambiguous.then_some(self.now));
        // Unlike pacing, tick consumes even a saturated due deadline.
        // Input may advance now before Endpoint services that timer.
        include(self.cold.pmtud.as_ref().and_then(|p| p.next_deadline()));
        include(self.ecn_pause);
        include(self.ack_deadline);
        include(self.sws_deadline);
        include(self.cork_deadline);
        include(self.cold.time_wait_deadline);
        include(self.keepalive_deadline);
        include(self.user_deadline());
        include(self.application_deadline());
        include(self.cold.local_resource.and_then(|r| r.retry_at));
        earliest
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
    //= reason=Default SYN/data R2 terminal behavior; the send queue is freed at the timeout, received data and the terminal handle at release; timer servicing belongs to driver; explicit application stall timeout is separate.
    //# For any state if the user timeout expires, flush all queues, signal the user "error:
    //# connection aborted due to user timeout" in general and for any outstanding calls, delete
    //# the TCB, enter the CLOSED state, and return.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout clears scoreboard and RTO sends left edge before acting on fresh SACKs. Implementation satisfies even the original stronger wording; verified erratum 1610 changes MUST to SHOULD, rejected erratum 6602 is not applied.
    //# Because the data receiver is allowed to discard SACKed data, when a
    //# retransmit timeout occurs the data sender MUST ignore prior SACK information
    //# in determining which data to retransmit.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout clears advisory ranges; test observes full pipe after timeout.
    //# After a retransmit timeout the data sender SHOULD turn off all of the SACKed
    //# bits, since the timeout might indicate that the data receiver has reneged.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. sack_rto_discards_advice_retransmits_head_and_guards_epoch accepts a valid first SACK block covering snd_una through data_high before RTO, then verifies wire head sequence/payload and guard after timeout clears advice.
    //# The data sender MUST retransmit the segment at the left edge of the window
    //# after a retransmit timeout, whether or not the SACKed bit is on for that
    //# segment.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Clears prior advice and sends the head. Erratum 1610 permits a weaker SHOULD but implementation takes conservative clearing path.
    //# As a result, [RFC2018] suggests that a TCP sender SHOULD expunge the SACK
    //# information gathered from a receiver upon a retransmission timeout (RTO)
    //# "since the timeout might indicate that the data receiver has reneged."
    //# Additionally, a TCP sender MUST "ignore prior SACK information in
    //# determining which data to retransmit." However, since the publication of
    //# [RFC2018], this has come to be viewed by some as too strong.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout replaces recovery with sack_guard=data_high; fresh SACKs cannot reenter until cumulative boundary is covered. Exclusive boundary equals RFC highest byte plus one.
    //# If an RTO occurs during loss recovery as specified in this document,
    //# RecoveryPoint MUST be set to HighData.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout replaces recovery with sack_guard=data_high; fresh SACKs cannot reenter until cumulative boundary is covered. Exclusive boundary equals RFC highest byte plus one.
    //# Further, the new value of RecoveryPoint MUST be preserved and the loss
    //# recovery algorithm outlined in this document MUST be terminated.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
    //= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout replaces recovery with sack_guard=data_high; fresh SACKs cannot reenter until cumulative boundary is covered. Exclusive boundary equals RFC highest byte plus one.
    //# In addition, a new recovery phase (as described in Section 5) MUST NOT be
    //# initiated until HighACK is greater than or equal to the new value of
    //# RecoveryPoint.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Services only the selected RACK timer by re-running detect_rack; the retained RTO expiration is an unarmed fallback reference.
    //# For timely loss detection, it is RECOMMENDED that the
    //# sender install a reordering timer.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
    //= reason=Checks no tlp_end, no tlp_flight, and fresh RTT before making a probe pending; output repeats these checks.
    //# When the PTO timer expires, the sender MUST check whether both of the
    //# following conditions are met before sending a loss probe:
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
    //= reason=At PTO expiration failed send eligibility leaves no pending probe and rearms the selected RTO for every outstanding flight, including a zero window.
    //# If either one of these two conditions is not met, then the sender
    //# MUST skip sending a loss probe and MUST proceed to re-arm the RTO
    //# timer, as specified at the end of this section.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
    //= reason=PTO expiry rearms RTO before attempting output whenever flight is nonzero; successful probe commit rearms again. Zero-window RTO expiration probes flow control without a congestion response.
    //# After attempting to send a loss probe, regardless of whether a loss
    //# probe was sent, the sender MUST re-arm the RTO timer, not the PTO
    //# timer, if the FlightSize is not zero.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
    //= reason=Tracks both unresolved TLP recovery episode and original-flight boundary; at most one committed probe until ACK/recovery reset.
    //# First, there is no other previous loss probe still in flight.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-1
    //= reason=Selected RTO enforces latest wire-span boundary and elapsed age before loss/backoff; output failure preserves pending state, and successful commit rearms. Sampling cadence is separately evidenced; approved subsecond compatibility is a scoped departure, not universal MUST conformance.
    //# However, a TCP MUST NOT be more aggressive than the following algorithms allow.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Selected RTO enforces latest wire-span boundary and elapsed age before loss/backoff; output failure preserves pending state, and successful commit rearms. Global sampling/floor profile obligations remain separate.
    //# An implementation MUST manage the retransmission timer(s) in such a way that a segment
    //# is never retransmitted too early, i.e., less than one RTO after the previous
    //# transmission of that segment.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Selected RTO enforces latest wire-span boundary and elapsed age before loss/backoff; output failure preserves pending state, and successful commit rearms. Global sampling/floor profile obligations remain separate.
    //# The following is the RECOMMENDED algorithm for managing the retransmission timer:
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Due RTO clears sample and PRR/SACK recovery, backs off, records exclusive snd_nxt recovery epoch, then sets SYN/head retransmission pending. Output commit re-arms; no emission on timeout alone.
    //# (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Selected RTO enforces latest wire-span boundary and elapsed age before loss/backoff; output failure preserves pending state, and successful commit rearms. Global sampling/floor profile obligations remain separate.
    //# (5.7) If the timer expires awaiting the ACK of a SYN segment and the TCP
    //# implementation is using an RTO less than 3 seconds, the RTO MUST be re-initialized to
    //# 3 seconds when data transmission begins (i.e., after the three-way handshake
    //# completes).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Due RTO clears sample and PRR/SACK recovery, backs off, records exclusive snd_nxt recovery epoch, then sets SYN/head retransmission pending. Output commit re-arms; no emission on timeout alone.
    //# (5.4) Retransmit the earliest segment that has not been acknowledged by the TCP
    //# receiver.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Due RTO clears sample and PRR/SACK recovery, backs off, records exclusive snd_nxt recovery epoch, then sets SYN/head retransmission pending. Output commit re-arms; no emission on timeout alone.
    //# (5.6) Start the retransmission timer, such that it expires after RTO seconds (for the
    //# value of RTO after the doubling operation outlined in 5.5).
    // Due RTO clears sample and PRR/SACK recovery, backs off, records exclusive snd_nxt recovery epoch, then sets SYN/head retransmission pending. Output commit re-arms; no emission on timeout alone.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
    //= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
    //# The NewReno modification applies to the fast recovery procedure that begins when three
    //# duplicate ACKs are received and ends when either a retransmission timeout occurs or an
    //# ACK arrives that acknowledges all of the data up to and including the data that was
    //# outstanding when the fast recovery procedure began.
    // Due RTO clears sample and PRR/SACK recovery, backs off, records exclusive snd_nxt recovery epoch, then sets SYN/head retransmission pending. Output commit re-arms; no emission on timeout alone.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=on_timeout stores exclusive highest_sent and clears recovery; timeout_marker_boundaries_and_wrap directly asserts active flag clear and marker replacement. newreno_partial_ack_wire_timer_and_exit_boundaries asserts active wire RTO at exact expiry.
    //# After a retransmit timeout, record the highest sequence number transmitted in the
    //# variable recover, and exit the fast recovery procedure if applicable.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-4
    //= reason=Due RTO clears sample and PRR/SACK recovery, backs off, records exclusive snd_nxt recovery epoch, then sets SYN/head retransmission pending. Output commit re-arms; no emission on timeout alone.
    //# After each retransmit timeout, the highest sequence number transmitted so far is
    //# recorded in the variable recover.
    pub(crate) fn timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.update_time(now)?;
        if let Some(p) = &mut self.cold.pmtud {
            p.tick(now);
        }
        if due(self.cold.pacing_deadline, now) {
            self.cold.pacing_deadline = None;
        }
        self.cold.retransmit_burst = None;
        let expired_loss = self
            .loss_timer
            .filter(|&(_, deadline)| now >= deadline)
            .map(|(timer, _)| timer);
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
        //= reason=Closes protocol state here; terminal handle storage is reclaimed on release.
        //# If the time-wait timeout expires on a connection, delete the TCB, enter the
        //# CLOSED state, and return.
        if due(self.cold.time_wait_deadline, now) {
            self.end_time_wait();
            return Ok(());
        }
        if core::mem::take(&mut self.timestamp_ambiguous) {
            self.terminal(CloseReason::TimedOut);
            return Ok(());
        }
        let terminal_deadline = self
            .user_deadline()
            .into_iter()
            .chain(self.application_deadline())
            .min();
        if due(terminal_deadline, now) {
            self.terminal(CloseReason::TimedOut);
            return Ok(());
        }
        if let Some(resource) = &mut self.cold.local_resource
            && due(resource.retry_at, now)
        {
            resource.retry_at = None;
            resource.epoch.get_or_insert(now);
            self.resource_probes = self.resource_probes.saturating_add(1);
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
        //= reason=R1 raises route advice at three RTOs; user_deadline implements R2 closure.
        //# The following procedure MUST be used to handle excessive retransmissions of
        //# data segments (MUST-20):
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
        //= reason=Schedules retransmission for transmit; output and deadline servicing are driver-owned.
        //# For any state if the retransmission timeout expires on a segment in the
        //# retransmission queue, send the segment at the front of the retransmission
        //# queue again, reinitialize the retransmission timer, and return.
        if due(self.ecn_pause, now) {
            self.ecn_pause = None;
        }
        if expired_loss == Some(LossTimer::Rack) {
            let fresh_episode = self.prr.is_none() && self.sack_recovery.is_none();
            self.detect_rack();
            let fresh_entry = fresh_episode && self.sack_recovery.is_some_and(|r| r.entry_pending);
            if let Some(mut prr) = self.prr
                && fresh_entry
            {
                prr.admit_timer_repair();
                self.prr = Some(prr);
                // Timer entry has its own first-repair grant. Represent that
                // allowance like ACK-driven PRR, without changing its fixed
                // congestion target or inventing delivery. Later timers keep
                // the active episode's window and accounting intact.
                self.set_prr_window(self.prr_in_flight(), prr);
            }
        }
        // PTO takes precedence at an RTO-capped tie. Attempts do not back off
        // RTO or reduce cwnd; only successfully encoded probes consume state.
        if expired_loss == Some(LossTimer::Pto) {
            self.tlp_deadline = None;
            self.tlp_pending = self.tlp_eligible()
                && self.tlp_fresh_rtt
                && self.cold.tlp_end.is_none()
                && self.cold.tlp_flight.is_none();
            if self.flight() != 0 {
                self.rto_deadline = Some(now.saturating_add(self.rto()));
            }
        }
        let head_sent = self
            .rack
            .head_transmission(self.snd_una)
            .map(|(_, sent)| sent)
            .or_else(|| {
                (self.cold.fin_sequence == Some(self.snd_una))
                    .then_some(self.cold.fin_sent_at)
                    .flatten()
            });
        if expired_loss == Some(LossTimer::Rto) && self.synchronized() && self.snd_wnd == 0 {
            // Unacknowledged flight retains the post-PTO RTO. Its expiration
            // probes the closed window without treating flow control as loss.
            self.rto_deadline = None;
            self.probe_pending = true;
            if self.persist_interval == 0 {
                self.persist_interval = self.rto();
            }
        } else if expired_loss == Some(LossTimer::Rto)
            && head_sent.is_some_and(|sent| now.saturating_sub(sent) < self.rto())
        {
            self.rto_deadline = head_sent.map(|sent| sent.saturating_add(self.rto()));
        } else if expired_loss == Some(LossTimer::Rto) {
            self.cold.loss_events.timeouts += 1;
            self.refresh_work = true;
            self.cold.growth_dupack_bytes = 0;
            self.congestion.disarm_initial_ack_heuristic();
            // Explicit application give-up budget, not the default SYN R2 policy.
            if self.handshake_pending()
                && self
                    .cold.handshake_retransmission_limit
                    .is_some_and(|limit| self.cold.committed_syn_retransmissions >= limit.get())
            {
                self.terminal(CloseReason::TimedOut);
                return Ok(());
            }
            self.reset_tlp();
            self.congestion.end_ecn_prr();
            self.prr = None;
            let early_response = self.early_response_eligible();
            if !early_response {
                self.rack.rto(now, self.snd_una, self.rtt.srtt());
            }
            self.ptb_timeout();
            //= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
            //= reason=Timeout discards advisory ranges and guards a fresh recovery phase until its exclusive data boundary is covered.
            //# RecoveryPoint MUST be set to HighData.
            if !early_response && self.sack_recovery_enabled() {
                self.scoreboard.clear();
                self.sack_recovery = None;
                self.sack_guard = Some(self.data_high());
                self.slow_path = true;
                self.sack_post_rto = Some((self.snd_una, self.data_high()));
                self.congestion.cancel_sack_recovery();
            } else if !early_response && !self.handshake_pending() {
                // Without SACK the timed-out flight is resent in order from
                // SND.UNA under slow start (go-back-N, RFC 6582 section 4):
                // each cumulative ACK frees cwnd for the next segments below
                // the timeout's data boundary instead of waiting for another
                // backed-off RTO. recover = highest sent keeps the resulting
                // duplicate ACKs from starting fast retransmit.
                self.slow_path = true;
                self.sack_post_rto = Some((self.snd_una, self.data_high()));
            }
            self.reset_limited_transmit();
            self.rto_deadline = None;
            self.sample = None;
            self.rtt.backoff();
            self.initial_pacing_open = false;
            self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
            let cooldown = self.pmtu_cooldown();
            // Byte window and segment size before this timeout's path step.
            let (window, mss) = (self.congestion.cwnd(), self.mss);
            if let Some(p) = &mut self.cold.pmtud {
                p.timeout(now, self.snd_una, self.consecutive_timeouts, cooldown);
            }
            self.observe_pmtud_results();
            self.refresh_path_mss();
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
            //# (e) TCP implementations SHOULD inform the application of the delivery
            //# problem (unless such information has been disabled by the application;
            //# see the "Asynchronous Reports" section (Section 3.9.1.8)), when R1 is
            //# reached and before R2 (SHLD-9).
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
            //# The value of R1 SHOULD correspond to at least 3 retransmissions, at the
            //# current RTO (SHLD-10).
            if self.consecutive_timeouts == 3 {
                self.events.raise(Signal::RetransmissionWarning);
                self.cold.route_advice_pending = true;
                self.refresh_work = true;
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
            //= reason=Connection wires timeout/backoff and ACKs into the congestion controller in recovery.rs.
            //# A TCP endpoint MUST implement the basic congestion control algorithms
            //# slow start, congestion avoidance, and exponential backoff of RTO to
            //# avoid creating congestion collapse conditions (MUST-19).
            if self.handshake_pending() {
                // First SYN timeout may be spurious. More than one is the RFC6928
                // conservative trigger, not proof of physical packet loss.
                self.cold.syn_loss_detected = self.cold.initial_window != InitialWindow::Iw10
                    || self.cold.syn_retransmissions > 1;
                if self.cold.syn_loss_detected {
                    self.congestion.on_timeout(self.data_flight(), self.snd_nxt);
                }
            } else {
                self.note_iw_loss(self.snd_una);
                self.congestion.on_timeout(self.data_flight(), self.snd_nxt);
            }
            if self.mss > mss {
                // A black-hole reset raised the MSS: the loss window stays
                // within one SMSS and the byte window held before the raise.
                self.congestion.limit_loss_window(window);
            }
            self.ecn_cwr_pending |= self.ecn_feedback();
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
            //# SYN retransmissions MUST be handled in the general way just described
            //# for data retransmissions, including notification of the application
            //# layer.
            if self.handshake_pending() {
                self.syn_timed_out = true;
                self.syn_pending = true;
            } else {
                self.retx_pending = self.flight() != 0;
            }
        }
        if due(self.ack_deadline, now) {
            if self.config.adaptive_ack {
                self.ack_interactive = false;
                self.ack_quick = self.adaptive_quick_budget();
            }
            self.immediate_ack();
        }
        if expired_loss == Some(LossTimer::Zwp) {
            self.persist_deadline = None;
            self.probe_pending = true;
        }
        if due(self.cork_deadline, now) {
            self.release_corked();
            // Automatic flush supplies PUSH independently of EOR. Explicit
            // NODELAY/uncork leave the application's existing PUSH unchanged.
            self.send.mark_push();
        }
        if due(self.sws_deadline, now) {
            self.sws_deadline = None;
            self.sws_override = true;
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
        //# Consequently, if a keep-alive mechanism is implemented it MUST NOT interpret
        //# failure to respond to any specific probe as a dead connection (MUST-29).
        if due(self.keepalive_deadline, now) {
            self.keepalive_deadline = None;
            if self
                .cold
                .keepalive
                .is_some_and(|k| self.cold.keepalive_probes >= k.probes)
            {
                self.terminal(CloseReason::TimedOut);
            } else {
                self.keepalive_pending = true;
            }
        }
        self.select_loss_timer();
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Tier A/B 1-CL RPC fast-path eligibility and cold-state synchronization
    // -------------------------------------------------------------------------

    /// Fast O(1) hot-only TCP eligibility pre-check for RPC fast-path
    /// graduation (`Endpoint::rpc_fast_candidate_quick`). Runs in a handful of
    /// instructions before route/neighbor/egress preparation so ineligible or
    /// mid-flight cold connections pay zero egress-lookup cost.
    #[inline]
    pub(crate) fn rpc_fast_eligible_quick(&self) -> bool {
        if self.state != State::Established
            || !self.handshake_complete
            || self.shutdown
            || self.read_closed
            || self.ip_header_len != 20
            || !matches!(
                (self.ip.source, self.ip.destination),
                (core::net::IpAddr::V4(_), core::net::IpAddr::V4(_))
            )
        {
            return false;
        }
        if self.send.len() != 0
            || self.snd_una != self.snd_nxt
            || self.send_base != self.snd_una
            || self.receive.has_data()
            || self.receive.has_held_frames()
            || self.receive.eof()
            || self.receive.has_sack_blocks()
            || self.receive.dsack_pending()
            || self.receive.has_pending_report()
            || self.rack.len() != 0
            || !self.rack.valid()
            || !self.scoreboard.is_empty()
            || !self.stream_output_only()
            || self.congestion.in_recovery()
            || self.congestion.hystart_in_round_or_css()
            || self.congestion.ecn_prr_end().is_some()
            || self.ecn_send()
            || self.ecn_feedback()
            || self.ecn_echo
            || self.ecn_cwr_pending
            || self.consecutive_timeouts != 0
            || self.snd_up.is_some()
            || self.advertised_snd_up.is_some()
            || self.pmtud_active()
            || self.config.pacing.is_some()
            || self.keepalive_active()
            || self.cork
            || self.more
            || self.tx_timestamps_active()
            || self.has_rx_timestamps
            || self.timestamp_ambiguous
            || self.ack_nomem
            || self.send_backpressured
            || self.send_memory_waiting
            || self.local_resource_active()
            || self.local_refusals
            || self.memory_pressure
            || self.ack_quick != 0
            || (self.config.adaptive_ack && !self.ack_engine_initialized)
            || self.unacked_segments > 1
            || (self.ack_pending
                && (self.config.delayed_ack_us == 0
                    || self.last_ack_sent == self.receive.next()))
        {
            return false;
        }
        let eff_mss = self.mss.min(usize::from(u16::MAX)) as u32;
        if eff_mss == 0
            || self.snd_wnd < eff_mss
            || self.congestion.cwnd() < eff_mss
            || self.send.capacity() < eff_mss as usize
        {
            return false;
        }
        if self.slow_path
            && (self.cold.fin_sequence.is_some()
                || self.cold.tlp_flight.is_some()
                || self.cold.tlp_end.is_some()
                || self.cold.ecn_backoff.is_some()
                || self.cold.zone.is_some()
                || self.cold.rcv_up.is_some())
        {
            return false;
        }
        true
    }

    /// Evaluate all RPC fast-path eligibility invariants and build a 64-byte
    /// [`crate::HotRpcConn`] snapshot plus cold graduation metadata when eligible.
    pub(crate) fn rpc_fast_candidate(
        &self,
        neigh_id: u16,
        path_mtu_payload: u16,
        now: Instant,
        rto_min_16us: u16,
        ack_floor_quarter_us: u32,
        defer_pending_ack: bool,
    ) -> Option<(crate::HotRpcConn, crate::rpc_fast::RpcCandidateMeta)> {
        use crate::rpc_fast::{
            HotRpcConn, RPC_FAST_OK, RPC_FLAG_ADAPTIVE_ACK, RPC_FLAG_ATO_AT_FLOOR,
            RPC_FLAG_HAS_COLD, RPC_FLAG_HAS_SRTT, RPC_FLAG_HYSTART_ACTIVE, RPC_FLAG_NS_TIMEBASE,
            RPC_FLAG_RCV_GROW_NEEDED, RPC_FLAG_RCV_TUNED, RPC_FLAG_RX_TIME_IN_META,
            RPC_FLAG_SCALING, RPC_FLAG_TIMESTAMPS, RPC_FLAG_TX_CSUM_OFFLOAD,
            RPC_FLAG_WND_THRESH_IS_MSS, RPC_FLAG_ZERO_RTT_BLOCKED, RPC_LOCAL_SCALE_SHIFT,
            RPC_MIN_RTT_COLD, RPC_NONE_U16, RPC_PEER_SCALE_SHIFT, RPC_STATE_SHIFT,
            RpcCandidateMeta,
        };

        if neigh_id == RPC_NONE_U16
            || self.state != State::Established
            || !self.handshake_complete
            || self.shutdown
            || self.read_closed
            || self.ip_header_len != 20
        {
            return None;
        }
        let (core::net::IpAddr::V4(_), core::net::IpAddr::V4(peer_v4)) =
            (self.ip.source, self.ip.destination)
        else {
            return None;
        };
        // Empty send/receive queues, zero flight, and no active recovery, SACK,
        // OOO, URG, ECN, PMTUD, PTB, pacing, keepalive, cork, timestamps,
        // mid-round/CSS HyStart++, DRS rcv_ssthresh ramp, or pending control work.
        if self.send.len() != 0
            || self.snd_una != self.snd_nxt
            || self.send_base != self.snd_una
            || self.receive.has_data()
            || self.receive.has_held_frames()
            || self.receive.eof()
            || self.receive.has_sack_blocks()
            || self.receive.dsack_pending()
            || self.receive.has_pending_report()
            || self.rack.len() != 0
            || !self.rack.valid()
            || !self.scoreboard.is_empty()
            || !self.stream_output_only()
            || self.pending_rst.is_some()
            || self.sack_recovery.is_some()
            || self.sack_post_rto.is_some()
            || self.prr.is_some()
            || self.congestion.in_recovery()
            || self.congestion.hystart_in_round_or_css()
            || self.congestion.ecn_prr_end().is_some()
            || self.ecn_pause.is_some()
            || self.ecn_send()
            || self.ecn_feedback()
            || self.ecn_echo
            || self.ecn_cwr_pending
            || self.consecutive_timeouts != 0
            || self.snd_up.is_some()
            || self.advertised_snd_up.is_some()
            || self.pmtud_active()
            || self.config.pacing.is_some()
            || self.pacing_enabled()
            || self.keepalive_active()
            || self.cork
            || self.more
            || self.tx_timestamps_active()
            || self.has_rx_timestamps
            || self.timestamp_ambiguous
            || self.ack_nomem
            || self.send_backpressured
            || self.send_memory_waiting
            || self.local_resource_active()
            || self.local_refusals
            || self.memory_pressure
            || self.ack_quick != 0
            || (self.config.adaptive_ack && !self.ack_engine_initialized)
            || self.unacked_segments > 1
            || (self.ack_pending
                && (!defer_pending_ack
                    || self.config.delayed_ack_us == 0
                    || self.last_ack_sent == self.receive.next()))
            || self.config.rto_min_us > u64::from(u16::MAX) * 16
        {
            return None;
        }
        if self.slow_path
            && (self.cold.zone.is_some()
                || self.cold.fin_sequence.is_some()
                || self.cold.ecn_backoff.is_some()
                || self.cold.tlp_flight.is_some()
                || self.cold.tlp_end.is_some()
                || self.cold.rcv_up.is_some())
        {
            return None;
        }

        let timebase = self.config.timebase;
        let ns_timebase = match timebase.units_per_second {
            1_000_000 => false,
            1_000_000_000 => true,
            _ => return None,
        };
        let now_us = timebase.us_from_ticks(now);
        let last_sent_us = timebase.us_from_ticks(self.last_sent);
        if now_us.saturating_sub(last_sent_us) >= (1u64 << 31) {
            return None;
        }
        let rto_us = timebase.us_from_ticks(self.rto());
        if rto_us > u64::from(u16::MAX) * 16 {
            return None;
        }
        let (has_srtt, srtt_ticks, rttvar_ticks) = match self.rtt.srtt() {
            Some(srtt_t) => {
                let var_t = self.rtt.variance();
                let max_t = if ns_timebase { 2_000_000_000u64 } else { 60_000_000u64 };
                if srtt_t > max_t || var_t > max_t {
                    return None;
                }
                (true, srtt_t as u32, var_t as u32)
            }
            None => (false, 0, 0),
        };
        let rto_16us = ((rto_us / 16).max(u64::from(rto_min_16us)))
            .min(u64::from(u16::MAX))
            .max(1) as u16;

        let opt_len: u16 = if self.timestamps { 12 } else { 0 };
        let configured_limit = self
            .configured_path_payload_limit()
            .saturating_sub(20 + usize::from(opt_len));
        let path_limit = usize::from(path_mtu_payload.saturating_sub(20 + opt_len));
        let eff_mss = self
            .mss
            .min(configured_limit)
            .min(path_limit)
            .min(usize::from(u16::MAX)) as u16;
        // Under CUBIC/HyStart++, require strictly `cwnd > eff_mss` so single-flight
        // replies are never cwnd-limited (zero cwnd growth divergence vs normal path).
        let min_cwnd = if self.congestion.is_cubic() {
            u32::from(eff_mss).saturating_add(1)
        } else {
            u32::from(eff_mss)
        };
        if eff_mss == 0
            || self.snd_wnd < u32::from(eff_mss)
            || self.congestion.cwnd() < min_cwnd
            || self.send.capacity() < usize::from(eff_mss)
            || (self.timestamps
                && self.config.timestamp_bytes_per_tick < u32::from(eff_mss).saturating_mul(2))
        {
            return None;
        }

        // Exact `select_receive_window` candidate and unopened deficit.
        let local_shift = if self.scaling { self.local_scale } else { 0 };
        let quota = self.read_window_ceiling();
        let candidate = (quota >> local_shift).min(u32::from(u16::MAX)) as u16;
        let candidate_bytes = u32::from(candidate) << local_shift;
        let old_wnd = self.receive_window();
        if old_wnd > candidate_bytes || old_wnd < u32::from(eff_mss) {
            return None;
        }
        let deficit = candidate_bytes - old_wnd;
        let window_threshold = self.window_threshold();

        let peer_shift = if self.scaling { self.peer_scale } else { 0 };
        let peer_wnd_wire = (self.snd_wnd >> peer_shift).min(u32::from(u16::MAX)) as u16;

        // Track only fresh fast-path RTT samples observed in the current fast
        // window (<= 8.39s before rolling into `Rack`'s sliding window), so old
        // cold `rack.min_rtt()` values are never re-injected as fresh samples.
        let min_rtt_us = RPC_MIN_RTT_COLD;

        let eff_local_scale = if self.scaling { self.local_scale } else { 0 };
        let eff_peer_scale = if self.scaling { self.peer_scale } else { 0 };
        let mut hot_flags = RPC_FAST_OK
            | RPC_FLAG_HAS_COLD
            | ((4u32 & 0xF) << RPC_STATE_SHIFT)
            | ((u32::from(eff_local_scale) & 0xF) << RPC_LOCAL_SCALE_SHIFT)
            | ((u32::from(eff_peer_scale) & 0xF) << RPC_PEER_SCALE_SHIFT);
        if self.timestamps {
            hot_flags |= RPC_FLAG_TIMESTAMPS;
        }
        if self.scaling {
            hot_flags |= RPC_FLAG_SCALING;
        }
        if self.config.tcp_checksum_offload {
            hot_flags |= RPC_FLAG_TX_CSUM_OFFLOAD;
        }
        if has_srtt {
            hot_flags |= RPC_FLAG_HAS_SRTT;
        }
        if self.rtt_sample_after > now {
            hot_flags |= RPC_FLAG_ZERO_RTT_BLOCKED;
        }
        if self.receive_tuned {
            hot_flags |= RPC_FLAG_RCV_TUNED;
            if (self.rcv_ssthresh as usize) < self.receive_capacity {
                hot_flags |= RPC_FLAG_RCV_GROW_NEEDED;
            }
        }
        if ns_timebase {
            hot_flags |= RPC_FLAG_NS_TIMEBASE;
        }
        if self.congestion.hystart_active() {
            hot_flags |= RPC_FLAG_HYSTART_ACTIVE;
        }
        if window_threshold == u32::from(eff_mss) {
            hot_flags |= RPC_FLAG_WND_THRESH_IS_MSS;
        }

        let prev_rx_instant = self
            .ack_receive
            .map(|(t, _)| t)
            .unwrap_or(self.last_data_received);
        let init_last_rx_us = timebase.us_from_ticks(prev_rx_instant) as u32;
        if self.config.adaptive_ack {
            hot_flags |= RPC_FLAG_ADAPTIVE_ACK | RPC_FLAG_RX_TIME_IN_META;
            let gap_to_tx = last_sent_us.saturating_sub(timebase.us_from_ticks(prev_rx_instant));
            if self.ack_ato == u64::from(self.ack_floor)
                && gap_to_tx <= u64::from(ack_floor_quarter_us)
            {
                hot_flags |= RPC_FLAG_ATO_AT_FLOOR;
            }
        }

        let has_pending_ack = self.ack_pending
            || self.ack_deadline.is_some()
            || self.last_ack_sent != self.receive.next();
        if has_pending_ack {
            hot_flags |= crate::rpc_fast::RPC_FLAG_ACK_PENDING | RPC_FLAG_RX_TIME_IN_META;
            if self.last_ack_sent != self.receive.next() {
                hot_flags |= crate::rpc_fast::RPC_FLAG_ACK_DELAYED;
            }
        }

        let hot_deficit = if deficit >= u32::from(u16::MAX) {
            u16::MAX
        } else {
            deficit as u16
        };
        let candidate_meta = RpcCandidateMeta {
            window_threshold,
            init_last_rx_us,
            cwnd: self.congestion.cwnd(),
            send_capacity: self.send.capacity().min(u32::MAX as usize) as u32,
            rcv_mss: self.receive_mss(),
            unacked_rx_segs: u16::from(self.unacked_segments),
            unacked_rx_bytes: self.unacked_bytes,
            last_ack_sent: self.last_ack_sent.0,
            rtt_sample_after: self.rtt_sample_after,
            rcv_wnd_deficit_u32: if hot_deficit == u16::MAX { deficit } else { 0 },
        };

        Some((
            HotRpcConn {
                wire_ports: self.wire_ports,
                ipv4_dst: u32::from_ne_bytes(peer_v4.octets()),
                peer_wnd_wire,
                last_rx_delta_us: u16::MAX,
                hot_flags,
                snd_una: self.snd_una.0,
                snd_nxt: self.snd_nxt.0,
                rcv_nxt: self.receive.next().0,
                ts_recent: self.ts_recent,
                ts_offset: self.timestamp_offset,
                last_tx_us: last_sent_us as u32,
                srtt_ticks,
                rttvar_ticks,
                rto_16us,
                min_rtt_us,
                mss: eff_mss,
                rcv_wnd_wire: candidate,
                pseudo_sum: self.pseudo_header.address_protocol_sum(),
                neigh_id,
                tx_slot: RPC_NONE_U16,
                rcv_wnd_deficit: hot_deficit,
            },
            candidate_meta,
        ))
    }

    /// Exact `select_receive_window` calculation when unread fast-path RX
    /// frames are queued in the caller's per-connection fast-RX buffer
    /// (`unread_rmem = unread_rx_truesize + unread_rx_segs * RX_ENTRY_TRUESIZE`).
    #[inline]
    pub(crate) fn rpc_select_window_with_unread(
        &self,
        old: u32,
        shift: u8,
        unread_rmem: usize,
    ) -> u16 {
        let unit = 1u32 << shift;
        let free = self
            .receive_capacity
            .saturating_sub(self.win_from_space(unread_rmem));
        let quota = (free.min(u32::MAX as usize) as u32).min(self.rcv_ssthresh);
        let retained = (old >> shift).min(u32::from(u16::MAX));
        let candidate = (quota >> shift).min(u32::from(u16::MAX));
        if candidate <= retained {
            return retained as u16;
        }
        let old_field = (old + (unit - 1)) >> shift;
        debug_assert!(old_field <= candidate);
        if (candidate << shift) - old >= self.window_threshold() {
            candidate as u16
        } else {
            old_field as u16
        }
    }

    /// Flush prior single-flight fast-path RTT / HyStart++ progress into cold
    /// `Connection` when transitioning from 1-in-flight into multi-in-flight
    /// pipelined mode (`1 -> 2` flights or partial ACK).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rpc_flush_single_flight_cc(
        &mut self,
        old_snd_una: Seq,
        new_snd_una: Seq,
        srtt_var_ticks: Option<(u64, u64)>,
        rtt_sample_after: Option<Instant>,
        last_flight_rtt_ticks: Option<u64>,
        ack_instant: Instant,
    ) -> u32 {
        if let Some((srtt, var)) = srtt_var_ticks {
            self.rtt.sync_from_fast(srtt, var);
            if let Some(after) = rtt_sample_after {
                self.rtt_sample_after = after;
            }
            self.tlp_fresh_rtt = true;
            self.karn_pending = false;
        }
        if old_snd_una != new_snd_una {
            self.congestion.observe_ack_advance(old_snd_una, new_snd_una);
            if let Some(rtt_ticks) = last_flight_rtt_ticks {
                self.congestion.rpc_sync_hystart_single_round(
                    ack_instant,
                    self.rtt.srtt(),
                    new_snd_una,
                    rtt_ticks,
                );
            }
        }
        self.congestion.cwnd()
    }

    /// Mirror `Connection::account_data_flight` + `on_startup_sent` for one
    /// multi-in-flight pipelined fast-path TX segment.
    #[inline]
    pub(crate) fn rpc_on_pipelined_tx(
        &mut self,
        now: Instant,
        flight_after: u32,
        new_snd_nxt: Seq,
        cwnd_limited: bool,
    ) -> u32 {
        self.congestion.on_startup_sent(new_snd_nxt, false);
        self.congestion
            .on_data_sent(now, flight_after, new_snd_nxt, cwnd_limited);
        self.congestion.cwnd()
    }

    /// Mirror `Connection::accept_ack_inner` RTT + CUBIC + HyStart++ state
    /// transitions for one multi-in-flight pipelined fast-path ACK.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub(crate) fn rpc_on_pipelined_ack(
        &mut self,
        now: Instant,
        old_snd_una: Seq,
        ack: Seq,
        acked_bytes: u32,
        snd_nxt: Seq,
        send_window: u32,
        raw_rtt_ticks: Option<u64>,
        srtt_var_ticks: Option<(u64, u64)>,
        rtt_sample_after: Instant,
        rtt_updated: bool,
    ) -> u32 {
        if rtt_updated && let Some((srtt, var)) = srtt_var_ticks {
            self.rtt.sync_from_fast(srtt, var);
            self.rtt_sample_after = rtt_sample_after;
            self.tlp_fresh_rtt = true;
            self.karn_pending = false;
        }
        self.congestion.observe_ack_advance(old_snd_una, ack);
        self.congestion
            .prepare_ack(now, self.rtt.srtt(), ack, acked_bytes, send_window);
        let startup_ack = self
            .congestion
            .has_hystart()
            .then(|| crate::hystart::StartupAck {
                rtt: raw_rtt_ticks,
                snd_nxt,
                paced: false,
            });
        let flight_after = snd_nxt.distance_from(ack);
        if flight_after == 0 {
            let _ = self
                .congestion
                .on_drained_ack(ack, acked_bytes, startup_ack);
        } else {
            let _ = self
                .congestion
                .on_ack_with_ecn(ack, acked_bytes, flight_after, false, startup_ack);
        }
        self.congestion.cwnd()
    }

    /// Notify CUBIC of a peer window update that became receiver-limited
    /// (`send_window < cwnd`) on a non-advancing pipelined fast-path segment.
    #[inline]
    pub(crate) fn rpc_on_pipelined_window_update(&mut self, now: Instant, send_window: u32) {
        self.congestion.on_window_update(now, send_window);
    }

    /// Exact normal-path delayed-ACK duration in caller ticks (`0` when disabled,
    /// current adaptive `ack_ato` when `adaptive_ack` is enabled, else `ack_max`).
    #[inline]
    pub(crate) fn rpc_delayed_ack_delay_ticks(&self) -> u64 {
        if self.config.delayed_ack_us == 0 {
            0
        } else if self.config.adaptive_ack {
            if self.ack_ato != 0 {
                self.ack_ato
            } else {
                u64::from(self.ack_floor)
            }
        } else {
            u64::from(self.ack_max)
        }
    }

    /// Evaluate `Connection::adaptive_receive` against `(prev_rx, now, rto_ticks)`
    /// for a fast-path RX gap exceeding `ack_floor / 4`. Returns
    /// `(needs_immediate_ack, ato_at_floor)`; when `needs_immediate_ack` is true
    /// (`gap > rto`), leaves cold state untouched so `SlowPath` processes it once.
    pub(crate) fn rpc_adaptive_receive_at(
        &mut self,
        prev_rx: Instant,
        at: Instant,
        rto_ticks: u64,
    ) -> (bool, bool) {
        let min = u64::from(self.ack_floor);
        let last = self
            .ack_receive
            .map(|(t, _)| t.max(prev_rx))
            .unwrap_or(prev_rx);
        let gap = at.saturating_sub(last);
        if gap > rto_ticks {
            return (true, false);
        }
        if gap <= min / 2 {
            if self.ack_ato != min {
                self.ack_ato = (self.ack_ato / 2 + min / 2).clamp(min, u64::from(self.ack_max));
            }
        } else if gap < self.ack_ato {
            self.ack_ato = (self.ack_ato / 2)
                .saturating_add(gap)
                .clamp(min, u64::from(self.ack_max));
        }
        self.ack_receive = Some((at, true));
        self.ack_engine_initialized = true;
        (false, self.ack_ato == min)
    }

    /// Record exact adaptive-ACK reply timing when reply departure is separated
    /// from request arrival (`adaptive_departure`).
    pub(crate) fn rpc_note_adaptive_reply(&mut self, rx_at: Instant, tx_at: Instant) {
        self.ack_receive = Some((rx_at, true));
        if self.config.adaptive_ack
            && self.reason.is_none()
            && tx_at.saturating_sub(rx_at) < self.ack_ato
        {
            self.ack_interactive = true;
        }
    }

    /// Periodic DRS receive-autotuning tick on fast-path RX: updates receiver
    /// RTT (`rcv_rtt_measure_ts` / `rcv_rtt_measure`) and runs `rcvbuf_grow` /
    /// `raise_receive_clamp` directly when due (without evicting `RPC_FAST_OK`,
    /// since raising `receive_capacity` leaves `rcv_ssthresh` and
    /// `read_window_ceiling()` unchanged). Returns `(rcv_grow_needed, window_threshold)`.
    pub(crate) fn rpc_check_rcv_autotune(
        &mut self,
        at: Instant,
        new_rcv_nxt: Seq,
        rx_bytes_delta: u64,
        remaining_wnd: u32,
        req_len: usize,
        tsecr: Option<u32>,
    ) -> (bool, u32) {
        if !self.receive_tuned {
            return (false, self.window_threshold());
        }
        let prev_now = self.now;
        self.now = self.now.max(at);
        if self.timestamps
            && let Some(echo) = tsecr
            && echo != self.rcv_rtt_last_tsecr
        {
            self.rcv_rtt_measure_ts(echo, req_len);
        }
        if self.rcv_rtt_time.is_none() || !self.rcv_rtt_seq.after(new_rcv_nxt) {
            if let Some(time) = self.rcv_rtt_time {
                let delta = self
                    .config
                    .timebase
                    .us_from_ticks(self.now.saturating_sub(time));
                self.rcv_rtt_update(delta.clamp(1, u64::from(u32::MAX)) as u32, true);
            }
            self.rcv_rtt_seq = new_rcv_nxt.wrapping_add(remaining_wnd);
            self.rcv_rtt_time = Some(self.now);
        }
        if self.receive_space_adjust_due() {
            let live_read = self.received_read.saturating_add(rx_bytes_delta);
            let copied = live_read.saturating_sub(self.cold.rcvq_seq) as usize;
            let target = if copied > self.cold.rcvq_space {
                self.rcvbuf_grow(copied)
            } else {
                None
            };
            self.cold.rcvq_seq = live_read;
            self.rcvq_time = self.now;
            if let Some(target) = target {
                self.raise_receive_clamp(target);
            }
        }
        self.now = prev_now;
        (
            (self.rcv_ssthresh as usize) < self.receive_capacity,
            self.window_threshold(),
        )
    }

    /// Synchronize 1-CL / pipelined fast-path progress back into cold
    /// `Connection` state.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rpc_sync_from_hot(
        &mut self,
        hot: &crate::HotRpcConn,
        rx_bytes_delta: u64,
        tx_acked_delta: u64,
        last_tx_instant: Instant,
        last_tx_updated: bool,
        last_rx_instant: Instant,
        rtt_sampled: bool,
        last_flight_rtt_ticks: Option<u64>,
        last_rtt_ack_instant: Instant,
        endpoint_now: Instant,
        rcv_wnd_deficit: u32,
        cc_already_synced: bool,
        exact_rtt_sample_after: Option<Instant>,
        unacked_rx_segs: u16,
        unacked_rx_bytes: u32,
        exact_last_ack_sent: Option<u32>,
    ) {
        use crate::rpc_fast::{
            RPC_FLAG_ACK_DELAYED, RPC_FLAG_ACK_PENDING, RPC_FLAG_TIMESTAMPS,
            RPC_FLAG_ZERO_RTT_BLOCKED, RPC_MIN_RTT_COLD,
        };

        let timebase = self.config.timebase;
        let mut active_now = self.now.max(endpoint_now);
        if rx_bytes_delta > 0 {
            active_now = active_now.max(last_rx_instant);
        }
        if last_tx_updated {
            active_now = active_now.max(last_tx_instant);
        }

        self.send_base = Seq(hot.snd_una);
        self.snd_una = Seq(hot.snd_una);
        self.snd_sml = Seq(hot.snd_una);
        if !hot.has_flight() {
            self.snd_nxt = Seq(hot.snd_nxt);
        } else {
            // Advance cold `snd_nxt` up to `hot.snd_una` (the end of any prior
            // fast-path rounds already retired) so `rpc_inject_fast_flight(s)`
            // can append the live unacked span `[snd_una, snd_nxt)` cleanly.
            self.snd_nxt = Seq(hot.snd_una);
        }
        self.rto_deadline = None;
        self.tlp_deadline = None;
        self.sample = None;
        // Advance cold `self.now` to `active_now` while `flight() == 0` so
        // subsequent timer arming (e.g. `rpc_inject_fast_flight(s)`) never
        // anchors TLP/RTO deadlines to a stale pre-graduation timestamp.
        self.commit_checked_time(active_now);

        // Sync RFC 6298 RTT estimator FIRST (matching normal `accept_ack` order,
        // before CUBIC `prepare_ack` / HyStart++) ONLY when a real fast-path RTT
        // sample was taken (so `karn_pending`/`tlp_fresh_rtt` are never falsely
        // cleared on a 0-sample exit).
        if rtt_sampled {
            self.rtt
                .sync_from_fast(u64::from(hot.srtt_ticks), u64::from(hot.rttvar_ticks));
            self.rtt_sample_after = exact_rtt_sample_after.unwrap_or_else(|| {
                let zero_gate = (hot.hot_flags & RPC_FLAG_ZERO_RTT_BLOCKED) != 0;
                last_rtt_ack_instant.saturating_add(u64::from(zero_gate))
            });
            self.tlp_fresh_rtt = true;
            self.karn_pending = false;
        } else if let Some(after) = exact_rtt_sample_after {
            self.rtt_sample_after = after;
        }
        if hot.min_rtt_us != RPC_MIN_RTT_COLD {
            let min_ticks = timebase.ticks_from_us(u64::from(hot.min_rtt_us));
            self.rack.sample(min_ticks, active_now.max(last_tx_instant));
        }
        if let Some(rtt_ticks) = last_flight_rtt_ticks {
            self.rack
                .sample(rtt_ticks, last_rtt_ack_instant.max(active_now));
        }

        self.acknowledged = self.acknowledged.saturating_add(tx_acked_delta);
        if tx_acked_delta > 0 {
            if !cc_already_synced {
                let step = tx_acked_delta.min(u64::from(hot.mss.max(1))) as u32;
                self.congestion
                    .observe_ack_advance(Seq(hot.snd_una.wrapping_sub(step)), Seq(hot.snd_una));
                if let Some(rtt_ticks) = last_flight_rtt_ticks {
                    self.congestion.rpc_sync_hystart_single_round(
                        last_rtt_ack_instant.max(active_now),
                        self.rtt.srtt(),
                        Seq(hot.snd_una),
                        rtt_ticks,
                    );
                }
            }
            self.initial_pacing_open = false;
            self.send_backpressured = false;
            self.consecutive_timeouts = 0;
            if self.iw_open
                && let Some(ep) = &mut self.cold.iw_epoch
            {
                ep.open = false;
                self.iw_open = false;
            }
            self.progress_at = self.progress_at.max(active_now);
            self.application_progress_at = self.application_progress_at.max(active_now);
        }

        // Advance the empty cold receive queue frontier to match fast-path RX
        // and restore exact `advertised_edge` (accounting for SWS deficit).
        let _ = self.receive.reset_start(Seq(hot.rcv_nxt));
        self.received_read = self.received_read.saturating_add(rx_bytes_delta);
        self.received_total = self.received_total.saturating_add(rx_bytes_delta);
        let local_shift = if self.scaling { self.local_scale } else { 0 };
        let remaining_wnd =
            (u32::from(hot.rcv_wnd_wire) << local_shift).saturating_sub(rcv_wnd_deficit);
        let adv_edge = Seq(hot.rcv_nxt).wrapping_add(remaining_wnd);
        if adv_edge.after(self.advertised_edge) {
            self.advertised_edge = adv_edge;
        }

        // RFC 9293 §3.10.7.4: keep WL1 = RCV.NXT, WL2 = SND.UNA and sync the
        // latest in-order peer send window observed on the fast path.
        self.wl1 = Seq(hot.rcv_nxt);
        self.wl2 = Seq(hot.snd_una);
        let peer_shift = if self.scaling { self.peer_scale } else { 0 };
        let synced_wnd = u32::from(hot.peer_wnd_wire) << peer_shift;
        self.snd_wnd = synced_wnd;
        self.max_snd_wnd = self.max_snd_wnd.max(synced_wnd);

        if (hot.hot_flags & RPC_FLAG_TIMESTAMPS) != 0 {
            self.ts_recent = hot.ts_recent;
            self.ts_latest = hot.ts_recent;
        }
        if rx_bytes_delta > 0 || tx_acked_delta > 0 {
            self.last_received = self.last_received.max(active_now);
            self.ts_recent_at = self.ts_recent_at.max(active_now);
        }
        if rx_bytes_delta > 0 {
            self.last_data_received = self.last_data_received.max(last_rx_instant);
            if self.config.adaptive_ack {
                self.ack_receive = Some((last_rx_instant, true));
            }
        }
        if last_tx_updated {
            self.last_sent = last_tx_instant;
            if (hot.hot_flags & RPC_FLAG_TIMESTAMPS) != 0 {
                self.last_timestamp_sent_at = Some(last_tx_instant);
            }
            if self.config.adaptive_ack
                && self.reason.is_none()
                && last_tx_instant.saturating_sub(last_rx_instant) < self.ack_ato
            {
                self.ack_interactive = true;
            }
        }

        // Delayed-ACK parity: anchor deadline to exact `last_rx_instant + exact_ato`
        // (never firing a premature ACK on early promotion/invalidation, and
        // matching `Connection::on_timeout` adaptive-ACK reset on expiry) and
        // immediately ACK when >=2 unacked segments or >=2*RMSS accumulated.
        if (hot.hot_flags & RPC_FLAG_ACK_PENDING) != 0 {
            let eff_segs = unacked_rx_segs.max(1).min(u16::from(u8::MAX)) as u8;
            self.unacked_segments = self.unacked_segments.max(eff_segs);
            self.unacked_bytes = self.unacked_bytes.max(unacked_rx_bytes);
            self.last_ack_sent = if let Some(exact) = exact_last_ack_sent {
                Seq(exact)
            } else if (hot.hot_flags & RPC_FLAG_ACK_DELAYED) != 0 {
                Seq(hot.rcv_nxt.wrapping_sub(1))
            } else {
                Seq(hot.rcv_nxt)
            };
            let delay = self.rpc_delayed_ack_delay_ticks();
            let due_at = last_rx_instant.saturating_add(delay);
            let multi_seg_immediate = self.unacked_segments >= 2
                || self.unacked_bytes >= 2 * u32::from(self.receive_mss());
            if delay == 0
                || multi_seg_immediate
                || active_now >= due_at
                || (self.config.adaptive_ack && self.ack_quick != 0 && !self.ack_interactive)
            {
                if self.config.adaptive_ack && delay != 0 && active_now >= due_at {
                    self.ack_interactive = false;
                    self.ack_quick = self.adaptive_quick_budget();
                }
                self.immediate_ack();
            } else {
                self.ack_pending = false;
                self.ack_deadline = Some(due_at);
            }
        } else {
            self.ack_pending = false;
            self.ack_deadline = None;
            self.unacked_segments = 0;
            self.unacked_bytes = 0;
            self.last_ack_sent = Seq(hot.rcv_nxt);
        }

        self.send_deadline = None;
        self.arm_work();
    }

    /// Phase 1 (fallible, strictly atomic on budget refusal) of cold handoff for
    /// 1..=`RPC_MAX_PIPE_FLIGHT` unacknowledged fast-path replies.
    ///
    /// Pre-checks the combined `BufferMemory` budget (`TxPool` chunks +
    /// `SendBuffer` entries + `Rack` + `Scoreboard` sized for both total bytes
    /// and `flights.len() + SPARE`), allocates ledgers/entries, and copies all
    /// flight payloads into `self.send` BEFORE any cold TCP state (`snd_una`,
    /// `snd_nxt`, `rcv_nxt`, `rtt`, `Rack` entries) is mutated. On error, rolls
    /// back `self.send` to empty and returns `Err((old_charge, current_charge))`
    /// so `Endpoint` keeps buffer accounting exact and leaves cold TCP state
    /// completely clean for a later retry.
    #[cold]
    #[inline(never)]
    pub(crate) fn rpc_stage_fast_flights(
        &mut self,
        pool: &mut TxPool,
        max_additional_budget: usize,
        flights: &[crate::RpcFlightSlice<'_>],
        expect_cold_aligned: bool,
    ) -> Result<(usize, usize), (usize, usize)> {
        let old_charge = self.buffer_charge();
        let Some(first) = flights.first() else {
            return Err((old_charge, old_charge));
        };
        let last = flights.last().unwrap();
        let mut total_bytes = 0usize;
        let mut expect_seq = first.seq_start;
        for f in flights {
            let flen = f.payload.len();
            if flen == 0
                || f.seq_start != expect_seq
                || flen != Seq(f.seq_end).distance_from(Seq(f.seq_start)) as usize
            {
                return Err((old_charge, old_charge));
            }
            expect_seq = f.seq_end;
            let Some(next_total) = total_bytes.checked_add(flen) else {
                return Err((old_charge, old_charge));
            };
            total_bytes = next_total;
        }
        if total_bytes == 0
            || total_bytes > self.send.capacity()
            || total_bytes != Seq(last.seq_end).distance_from(Seq(first.seq_start)) as usize
            || self.send.len() != 0
            || (expect_cold_aligned
                && (self.send_base != Seq(first.seq_start)
                    || self.snd_una != Seq(first.seq_start)
                    || self.snd_nxt != Seq(first.seq_start)))
        {
            return Err((old_charge, old_charge));
        }

        // Combined ledger requirement: cover BOTH byte-based ledger growth AND
        // every individual fast-path flight entry (up to 1024 small replies) + SPARE.
        let (byte_wanted, byte_target) = self.ledger_growth(total_bytes);
        let flight_needed = flights.len().saturating_add(SPARE);
        let wanted_ledgers = byte_wanted.max(flight_needed);
        let target_ledgers = byte_target.max(
            flight_needed
                .checked_next_power_of_two()
                .unwrap_or(flight_needed),
        );
        let chunk_cost = pool.growth_bytes(total_bytes);
        let needed_entries = self.send.needed_entries_for_copy(pool, total_bytes);
        let grow_entries = !self.send.has_entry_room(needed_entries);
        let grow_rack = self.rack.capacity() < wanted_ledgers;
        let grow_scoreboard = !self.scoreboard.admits_entries(wanted_ledgers);

        if chunk_cost != 0 || grow_entries || grow_rack || grow_scoreboard {
            let Some(entries_est) = (if grow_entries {
                self.send.entry_growth_bytes(needed_entries)
            } else {
                Some(0)
            }) else {
                return Err((old_charge, old_charge));
            };
            let Some(rack_est) = (if grow_rack {
                self.rack.growth_bytes(target_ledgers)
            } else {
                Some(0)
            }) else {
                return Err((old_charge, old_charge));
            };
            let Some(sb_est) = (if grow_scoreboard {
                Scoreboard::allocation_bytes(target_ledgers)
            } else {
                Some(0)
            }) else {
                return Err((old_charge, old_charge));
            };
            let Some(staged) = chunk_cost
                .checked_add(entries_est)
                .and_then(|v| v.checked_add(rack_est))
                .and_then(|v| v.checked_add(sb_est))
            else {
                return Err((old_charge, old_charge));
            };
            if staged > max_additional_budget {
                return Err((old_charge, old_charge));
            }
            let rack_growth = if grow_rack {
                let Ok(g) = self.rack.prepare_growth(target_ledgers) else {
                    return Err((old_charge, old_charge));
                };
                Some(g)
            } else {
                None
            };
            let sb_growth = if grow_scoreboard {
                let Ok(sb) = self.scoreboard.grown(target_ledgers) else {
                    return Err((old_charge, old_charge));
                };
                Some(sb)
            } else {
                None
            };
            let actual = rack_growth
                .as_ref()
                .map_or(0, |g| g.allocation_bytes())
                .saturating_add(sb_growth.as_ref().map_or(0, Scoreboard::storage_bytes))
                .saturating_add(entries_est)
                .saturating_add(chunk_cost);
            if actual > max_additional_budget {
                return Err((old_charge, old_charge));
            }
            if grow_entries {
                if self.send.reserve_entries(needed_entries).is_err() {
                    return Err((old_charge, old_charge));
                }
                self.send_entries_charged = self.send.entries_storage_bytes();
                self.large_send_ring = self.send_entries_charged > SEND_RING_RESERVE;
            }
            if let Some(g) = rack_growth {
                self.rack.commit_growth(g, target_ledgers);
            }
            if let Some(sb) = sb_growth {
                self.scoreboard = sb;
            }
            self.large_ledgers =
                self.rack.allocation_bytes() + self.scoreboard.storage_bytes() > LEDGER_RESERVE;
        }

        for f in flights {
            let written = self.send.append(pool, f.payload);
            if written != f.payload.len() {
                self.send.truncate(pool, 0);
                return Err((old_charge, self.buffer_charge()));
            }
        }
        Ok((old_charge, self.buffer_charge()))
    }

    /// Phase 2 (infallible) of cold handoff for fast-path replies previously
    /// staged via [`Connection::rpc_stage_fast_flights`] after hot state has
    /// been synchronized into cold `Connection`.
    #[cold]
    #[inline(never)]
    pub(crate) fn rpc_commit_staged_fast_flights(
        &mut self,
        flights: &[crate::RpcFlightSlice<'_>],
        cc_already_recorded: bool,
    ) {
        let first = flights.first().expect("staged flights non-empty");
        let last = flights.last().expect("staged flights non-empty");
        debug_assert_eq!(self.send_base, Seq(first.seq_start));
        debug_assert_eq!(self.snd_una, Seq(first.seq_start));
        debug_assert_eq!(self.snd_nxt, Seq(first.seq_start));

        self.send.finish_append(true, false);

        let mut running_flight = 0u32;
        for f in flights {
            let flen = f.payload.len() as u32;
            running_flight = running_flight.wrapping_add(flen);
            let in_window = running_flight <= self.snd_wnd;
            self.rack.record_submitted_original(
                Seq(f.seq_start),
                Seq(f.seq_end),
                f.tx_instant,
                in_window,
            );
            if !cc_already_recorded {
                self.congestion
                    .on_startup_sent(Seq(f.seq_end), self.pacing_enabled());
                self.congestion.on_data_sent(
                    f.tx_instant,
                    running_flight,
                    Seq(f.seq_end),
                    running_flight >= self.congestion.cwnd(),
                );
            }
            if f.payload.len() < self.mss {
                self.snd_sml = Seq(f.seq_end);
            }
        }
        self.snd_nxt = Seq(last.seq_end);
        self.last_sent = last.tx_instant;
        self.progress_at = self.progress_at.max(last.tx_instant);
        self.application_progress_at = self.application_progress_at.max(last.tx_instant);
        if self.rack.valid() {
            self.sample = None;
        } else {
            self.sample = Some((Seq(last.seq_end), last.tx_instant));
        }
        let rto = first.tx_instant.saturating_add(self.rto());
        self.rto_deadline = Some(rto);
        self.send_deadline = None;
        self.arm_work_with_probe(true);
        self.rpc_anchor_tlp_to(last.tx_instant, rto);
    }

    /// Rewind `receive` and `received_read` by the total length of `frames`
    /// and append every unread fast-path RX `RxFrame` zero-copy in order into
    /// `Connection::receive`. Atomic on refusal: leaves every `frames[i]`,
    /// `receive`, and `received_read` untouched.
    #[cold]
    #[inline(never)]
    pub(crate) fn rpc_inject_unread_rx_batch(
        &mut self,
        frames: &mut [Option<crate::RxFrame>],
    ) -> Result<(usize, Option<(usize, usize)>), ()> {
        let count = frames.len();
        if count == 0
            || self.state == State::Closed
            || self.read_closed
            || self.receive_used != 0
            || !self.receive.can_append()
            || self.receive.has_data()
            || self.receive.has_held_frames()
            || self.receive.eof()
            || self.cold.deferred_syn.is_some()
        {
            return Err(());
        }
        let mut total_len = 0usize;
        for slot in frames.iter() {
            let Some(f) = slot.as_ref() else {
                return Err(());
            };
            if f.is_empty() {
                return Err(());
            }
            total_len = total_len.checked_add(f.len()).ok_or(())?;
        }
        if total_len == 0
            || total_len > u32::MAX as usize
            || self.received_read < total_len as u64
        {
            return Err(());
        }
        let orig_rcv_nxt = self.receive.next();
        let start = Seq(orig_rcv_nxt.0.wrapping_sub(total_len as u32));
        self.receive.reset_start(start)?;
        let Some(outcome) = self.receive.append_owned_frames(frames, false) else {
            let _ = self.receive.reset_start(orig_rcv_nxt);
            return Err(());
        };
        if outcome.refused {
            let _ = self.receive.reset_start(orig_rcv_nxt);
            return Err(());
        }
        debug_assert_eq!(self.receive.next(), orig_rcv_nxt);
        debug_assert_eq!(outcome.new_bytes, total_len);
        self.receive_used = outcome.new_bytes;
        self.received_read -= outcome.new_bytes as u64;
        if self.cold.rcvq_seq > self.received_read {
            self.cold.rcvq_seq = self.received_read;
        }
        let offer = self.receive_mss();
        for i in 0..count {
            if let Some((len, truesize)) = self.receive.inorder_meta(i) {
                self.measure_receive_scaling(len, len, truesize);
                self.received_mss.observe(len, true, offer);
            }
        }
        self.events.set(Signal::Readable, true);
        Ok((count, self.settle_receive_charge()))
    }

    /// Rewind `receive` and `received_read` by `frame.len()` and append an
    /// already-trimmed unread fast-path RX `RxFrame` zero-copy into
    /// `Connection::receive` so cold `select_receive_window`, `read`, DRS, and
    /// receive-memory accounting match ordinary ingress identically.
    ///
    /// Atomic on refusal: leaves `*frame`, `receive`, and `received_read`
    /// unchanged when rejected.
    #[cold]
    #[inline(never)]
    pub(crate) fn rpc_inject_unread_rx(
        &mut self,
        frame: &mut Option<crate::RxFrame>,
    ) -> Result<Option<(usize, usize)>, ()> {
        let Some(f) = frame.as_ref() else {
            return Err(());
        };
        let len = f.len();
        if len == 0
            || len > u32::MAX as usize
            || self.state == State::Closed
            || self.read_closed
            || self.receive_used != 0
            || self.received_read < len as u64
            || !self.receive.can_append()
            || self.receive.has_data()
            || self.receive.has_held_frames()
            || self.receive.eof()
            || self.cold.deferred_syn.is_some()
        {
            return Err(());
        }
        let orig_rcv_nxt = self.receive.next();
        let start = Seq(orig_rcv_nxt.0.wrapping_sub(len as u32));
        self.receive.reset_start(start)?;
        let Some(outcome) = self.receive.append_owned_frame(frame, false) else {
            let _ = self.receive.reset_start(orig_rcv_nxt);
            return Err(());
        };
        if outcome.refused {
            let _ = self.receive.reset_start(orig_rcv_nxt);
            return Err(());
        }
        debug_assert_eq!(self.receive.next(), orig_rcv_nxt);
        debug_assert_eq!(outcome.new_bytes, len);
        self.receive_used = outcome.new_bytes;
        self.received_read -= outcome.new_bytes as u64;
        if self.cold.rcvq_seq > self.received_read {
            self.cold.rcvq_seq = self.received_read;
        }
        self.measure_receive_scaling(outcome.new_bytes, outcome.new_bytes, outcome.truesize);
        let offer = self.receive_mss();
        self.received_mss.observe(outcome.new_bytes, true, offer);
        self.events.set(Signal::Readable, true);
        Ok(self.settle_receive_charge())
    }

    /// Re-anchor an armed TLP deadline to `sent_at` capped by `rto`, matching
    /// ordinary single-flight departure timing.
    fn rpc_anchor_tlp_to(&mut self, sent_at: Instant, rto: Instant) {
        if self.tlp_deadline.is_some()
            && let Some(data_packets) = self.tlp_arm_packets::<false>()
        {
            let packets = self.tlp_flight_packets(data_packets);
            let pto = self
                .single_tlp_interval(packets)
                .unwrap_or_else(|| self.other_tlp_interval(packets));
            self.tlp_deadline = Some(sent_at.saturating_add(pto).min(rto));
            self.select_loss_timer();
            if self.state == State::Established && self.snd_wnd != 0 {
                self.send_deadline = Some(self.active_send_deadline());
            }
        }
    }

    /// Feed a windowed fast-path RTT minimum directly into `Rack`'s 300-second
    /// sliding `min_rtt` filter (RFC 8985 §6.2).
    pub(crate) fn rpc_sample_min_rtt(&mut self, rtt_ticks: u64, now: Instant) {
        self.rack.sample(rtt_ticks, now);
    }

    /// Arm cold loss/delayed-ACK timers when promoting a fast-path slot to the
    /// general timer wheel.
    pub(crate) fn rpc_arm_timeout_recovery(&mut self, now: Instant) {
        let _ = self.update_time(now);
        if self.flight() != 0 {
            if self.rto_deadline.is_none() && !self.retx_pending {
                self.rto_deadline = Some(self.last_sent.saturating_add(self.rto()));
            }
            let had_tlp = self.tlp_deadline.is_some();
            self.send_deadline = None;
            self.arm_work_with_probe(!had_tlp);
            if !had_tlp && let Some(rto) = self.rto_deadline {
                self.rpc_anchor_tlp_to(self.last_sent, rto);
            }
        } else if self.ack_deadline.is_some_and(|d| self.now >= d) {
            if self.config.adaptive_ack {
                self.ack_interactive = false;
                self.ack_quick = self.adaptive_quick_budget();
            }
            self.immediate_ack();
            self.arm_work();
        } else if self.ack_pending || self.ack_deadline.is_some() {
            if self.ack_deadline.is_none() && self.config.delayed_ack_us != 0 {
                let delay = self.rpc_delayed_ack_delay_ticks();
                let anchor = self.last_data_received.min(self.now);
                let due_at = anchor.saturating_add(delay);
                if self.now >= due_at {
                    if self.config.adaptive_ack {
                        self.ack_interactive = false;
                        self.ack_quick = self.adaptive_quick_budget();
                    }
                    self.immediate_ack();
                } else {
                    self.ack_pending = false;
                    self.ack_deadline = Some(due_at);
                }
            }
            self.arm_work();
        }
    }

    /// Convert a cold pending single-segment data ACK into a delayed-ACK
    /// safety deadline when `HotRpcConn` takes ownership of piggybacking the
    /// ACK on the upcoming fast-path reply.
    pub(crate) fn rpc_defer_pending_ack_to_fast(&mut self, now: Instant) -> bool {
        if !self.ack_pending {
            return false;
        }
        self.ack_pending = false;
        if self.ack_deadline.is_none() && self.config.delayed_ack_us != 0 {
            let delay = self.rpc_delayed_ack_delay_ticks();
            let anchor = if self.last_data_received != 0 {
                self.last_data_received.min(self.now.max(now))
            } else {
                self.now.max(now)
            };
            self.ack_deadline = Some(anchor.saturating_add(delay));
        }
        true
    }

    /// Clear a stale cold delayed-ACK deadline after a fast-path `rpc_tx_reply`
    /// already piggybacked the ACK.
    pub(crate) fn rpc_clear_satisfied_ack_deadline(&mut self) {
        self.ack_deadline = None;
        self.ack_pending = false;
        self.unacked_segments = 0;
        self.unacked_bytes = 0;
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_rtt_state(
        &self,
    ) -> (Option<u64>, u64, u64, u64, Option<u64>, bool) {
        (
            self.rtt.srtt(),
            self.rtt.variance(),
            self.rtt.rto(),
            self.rtt_sample_after,
            self.rack.min_rtt(),
            self.karn_pending,
        )
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_set_karn_pending(&mut self, value: bool) {
        self.karn_pending = value;
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_ack_state(&self) -> (bool, Option<Instant>, u64, u8, bool) {
        (
            self.ack_pending,
            self.ack_deadline,
            self.ack_ato,
            self.ack_quick,
            self.ack_interactive,
        )
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_window_state(&self) -> (u16, Seq, usize, u32) {
        (
            self.advertised_window(false),
            self.advertised_edge,
            self.receive_capacity,
            self.rcv_ssthresh,
        )
    }

    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub(crate) fn rpc_test_hystart_full(
        &self,
    ) -> Option<(
        Option<Seq>,
        Option<Seq>,
        Option<u64>,
        Option<u64>,
        u8,
        Option<u64>,
        u8,
        u8,
    )> {
        self.congestion.test_hystart_full()
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_pipe_state(
        &self,
    ) -> (u32, u32, usize, usize, Option<u64>, Seq, Seq, Seq, u16) {
        (
            self.congestion.cwnd(),
            self.congestion.ssthresh(),
            self.send.len(),
            self.rack.len(),
            self.rack.min_rtt(),
            self.snd_una,
            self.snd_nxt,
            self.receive.next(),
            self.advertised_window(false),
        )
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_flight_timers(&self) -> (Option<Instant>, Option<(Seq, Instant)>) {
        (self.rto_deadline, self.rack.head_transmission(self.snd_una))
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_snd_wnd(&self) -> u32 {
        self.snd_wnd
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_receive_next(&self) -> Seq {
        self.receive.next()
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_received_counts(&self) -> (u64, u64) {
        (self.received_read, self.received_total)
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_loss_deadlines(&self) -> (Option<Instant>, Option<Instant>) {
        (self.tlp_deadline, self.rto_deadline)
    }

    #[cfg(test)]
    pub(crate) fn rpc_test_ack_quick(&self) -> u8 {
        self.ack_quick
    }
}

#[cfg(test)]
#[path = "connection_test_support.rs"]
pub(crate) mod test_support;

#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct ReceiveModelView {
    pub next: Seq,
    pub occupied: usize,
    pub window: u32,
    pub rcv_mss: usize,
    pub advmss: u32,
    pub clamp: usize,
    pub receive_max: usize,
    pub rcv_ssthresh: u32,
    pub tuned: bool,
    pub pressure: bool,
    pub sack: bool,
    pub shift: u8,
    pub threshold: u32,
    pub held: alloc::vec::Vec<(u64, usize, usize)>,
    pub ofo_held: bool,
    pub state: State,
}

#[cfg(test)]
#[path = "connection_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "connection_single_segment_tests.rs"]
mod single_segment_tests;

#[cfg(test)]
mod fast_path_differential_tests {
    use super::*;
    use alloc::{vec, vec::Vec};
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }
        fn usize(&mut self, bound: usize) -> usize {
            (self.next() >> 33) as usize % bound
        }
    }

    fn test_tuple() -> Tuple {
        Tuple {
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 40001),
            remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 80),
        }
    }

    fn peer_ip(tuple: Tuple) -> IpMetadata {
        IpMetadata {
            source: tuple.remote.ip(),
            destination: tuple.local.ip(),
        }
    }

    fn local_ip(tuple: Tuple) -> IpMetadata {
        IpMetadata {
            source: tuple.local.ip(),
            destination: tuple.remote.ip(),
        }
    }

    fn encode_ts_opts(ts: Option<(u32, u32)>, buf: &mut [u8; 12]) -> &[u8] {
        if let Some((val, ecr)) = ts {
            buf[0..4].copy_from_slice(&[1, 1, 8, 10]);
            buf[4..8].copy_from_slice(&val.to_be_bytes());
            buf[8..12].copy_from_slice(&ecr.to_be_bytes());
            &buf[..]
        } else {
            &[]
        }
    }

    fn established_pair(config: ConnectionConfig, iss_a: u32, iss_b: u32) -> (Connection, Connection) {
        let make = || {
            let tuple = test_tuple();
            let mut c = Connection::active(tuple, config.clone(), iss_a, 1_000).unwrap();
            let mut out = [0u8; 256];
            let n = c.transmit(1_000, &mut out).unwrap().unwrap();
            let syn = wire::parse(local_ip(tuple), &out[..n]).unwrap();
            let syn_ack_opts = wire::Options {
                mss: Some(1460),
                window_scale: Some(config.receive_capacity.trailing_zeros().min(7) as u8),
                timestamps: if config.timestamps {
                    Some((50_000, syn.options.timestamps.unwrap().0))
                } else {
                    None
                },
                sack_permitted: config.sack,
                ..wire::Options::default()
            };
            let syn_ack_hdr = Header {
                source_port: tuple.remote.port(),
                destination_port: tuple.local.port(),
                sequence: iss_b,
                acknowledgment: iss_a.wrapping_add(1),
                flags: SYN | ACK | if config.ecn { ECE } else { 0 },
                window: 32_768,
                urgent_pointer: 0,
            };
            let syn_ack = Segment {
                header: syn_ack_hdr,
                options: syn_ack_opts,
                raw_options: &[],
                payload: &[],
            };
            c.input_with_traffic_class(2_000, 0, &syn_ack).unwrap();
            let _ = c.transmit(2_000, &mut out).unwrap();
            let _ = c.take_events();
            c
        };
        (make(), make())
    }

    fn forced_slow_input(
        c: &mut Connection,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
        backing: Option<&mut Option<crate::RxFrame>>,
    ) -> Result<(), Error> {
        c.accepted_metadata = false;
        c.update_time(now)?;
        c.receive.clear_dsack();
        c.retransmit_burst = None;
        c.with_local_tx(|c, pool| {
            c.with_input_lend(backing, |c| c.input_slow(pool, now, traffic_class, segment, None))
        })
    }

    fn forced_slow_ack_input(
        c: &mut Connection,
        now: Instant,
        traffic_class: u8,
        segment: &Segment<'_>,
    ) -> Result<(), Error> {
        c.accepted_metadata = false;
        c.update_time(now)?;
        c.receive.clear_dsack();
        c.retransmit_burst = None;
        let h = segment.header;
        let seq = Seq(h.sequence);
        let ack = Seq(h.acknowledgment);
        let window = c.receive_window();
        if c.timestamps
            && let Some((ts, _)) = segment.options.timestamps
        {
            c.ts_latest = ts;
            if c.last_ack_sent.at_or_after(seq) {
                c.ts_recent = ts;
                c.ts_recent_at = now;
            }
        }
        c.accepted_metadata = true;
        c.last_received = now;
        c.keepalive_probes = 0;
        c.keepalive_pending = false;
        c.keepalive_deadline = None;
        let ece = h.flags & ECE != 0 && c.ecn_feedback() && ack.at_or_after(c.snd_una);
        if c.ecn_feedback() {
            if h.flags & CWR != 0 && c.ecn_ce_end.is_none_or(|end| seq.at_or_after(end)) {
                c.ecn_echo = false;
                c.ecn_ce_end = None;
            }
            if traffic_class & 3 == 3 && !segment.payload.is_empty() {
                c.ecn_echo = true;
                let end = seq.wrapping_add(if window == 0 {
                    0
                } else {
                    segment.payload.len() as u32
                });
                if c.ecn_ce_end.is_none_or(|old| end.after(old)) {
                    c.ecn_ce_end = Some(end);
                }
                c.immediate_ack();
            }
        }
        let advancing = ack.after(c.snd_una);
        c.congestion.observe_ack(ack);
        let old_window = c.snd_wnd;
        let window_update = ack.at_or_after(c.snd_una)
            && (seq.after(c.wl1) || seq == c.wl1 && ack.at_or_after(c.wl2));
        let was_blocked = old_window == 0 || c.flight() > old_window;
        let new_window = u32::from(h.window) << if c.scaling { c.peer_scale } else { 0 };
        if advancing {
            c.tlp_pending = false;
        }
        if !c.with_local_tx(|c, pool| {
            c.process_recovery_ack(
                pool,
                segment,
                ece,
                false,
                advancing,
                AckWindow {
                    prior: old_window,
                    offered: new_window,
                    update: window_update,
                    was_blocked,
                },
            )
        }) {
            return Ok(());
        }
        c.receive_text::<false>(seq, segment, window, None);
        if advancing && c.more && !c.cork && (!c.config.nagle || !c.minshall_check()) {
            c.release_corked();
        }
        c.arm_work_with_probe(advancing);
        Ok(())
    }

    fn assert_connections_equal(a: &mut Connection, b: &mut Connection, now: Instant, step: &str) {
        assert_eq!(a.state, b.state, "state mismatch at {step}");
        assert_eq!(a.reason, b.reason, "reason mismatch at {step}");
        assert_eq!(a.dropped, b.dropped, "drop reason mismatch at {step}");
        assert_eq!(a.take_events(), b.take_events(), "events mismatch at {step}");
        assert_eq!(a.next_deadline(), b.next_deadline(), "next_deadline mismatch at {step}");
        assert_eq!(a.rto_deadline, b.rto_deadline, "rto_deadline mismatch at {step}");
        assert_eq!(a.ack_deadline, b.ack_deadline, "ack_deadline mismatch at {step}");
        assert_eq!(a.loss_timer, b.loss_timer, "loss_timer mismatch at {step}");
        assert_eq!(a.tlp_deadline, b.tlp_deadline, "tlp_deadline mismatch at {step}");
        assert_eq!(a.persist_deadline, b.persist_deadline, "persist_deadline mismatch at {step}");
        assert_eq!(a.snd_una, b.snd_una, "snd_una mismatch at {step}");
        assert_eq!(a.snd_nxt, b.snd_nxt, "snd_nxt mismatch at {step}");
        assert_eq!(a.snd_wnd, b.snd_wnd, "snd_wnd mismatch at {step}");
        assert_eq!(a.max_snd_wnd, b.max_snd_wnd, "max_snd_wnd mismatch at {step}");
        assert_eq!(a.acknowledged, b.acknowledged, "acknowledged mismatch at {step}");
        assert_eq!(a.receive.next(), b.receive.next(), "rcv.nxt mismatch at {step}");
        assert_eq!(a.receive_window(), b.receive_window(), "rcv_wnd mismatch at {step}");
        assert_eq!(
            a.advertised_window(false),
            b.advertised_window(false),
            "advertised_window mismatch at {step}"
        );
        assert_eq!(a.readable_bytes(), b.readable_bytes(), "readable mismatch at {step}");
        assert_eq!(a.receive_used, b.receive_used, "receive_used mismatch at {step}");
        assert_eq!(a.received_total, b.received_total, "received_total mismatch at {step}");
        assert_eq!(a.unacked_segments, b.unacked_segments, "unacked_segments mismatch at {step}");
        assert_eq!(a.unacked_bytes, b.unacked_bytes, "unacked_bytes mismatch at {step}");
        assert_eq!(a.ecn_echo, b.ecn_echo, "ecn_echo mismatch at {step}");
        assert_eq!(a.ecn_ce_end, b.ecn_ce_end, "ecn_ce_end mismatch at {step}");
        assert_eq!(a.ts_recent, b.ts_recent, "ts_recent mismatch at {step}");
        assert_eq!(a.ts_latest, b.ts_latest, "ts_latest mismatch at {step}");
        assert_eq!(a.receive_events, b.receive_events, "receive_events mismatch at {step}");
        assert_eq!(a.loss_events, b.loss_events, "loss_events mismatch at {step}");
        assert_eq!(
            a.growth_dupack_bytes, b.growth_dupack_bytes,
            "growth_dupack_bytes mismatch at {step}"
        );
        assert_eq!(a.rack.len(), b.rack.len(), "rack.len mismatch at {step}");
        assert_eq!(a.rack.pipe(), b.rack.pipe(), "rack.pipe mismatch at {step}");
        assert_eq!(a.rack.valid(), b.rack.valid(), "rack.valid mismatch at {step}");
        assert_eq!(a.rack.deadline, b.rack.deadline, "rack.deadline mismatch at {step}");
        assert_eq!(a.rtt.srtt(), b.rtt.srtt(), "srtt mismatch at {step}");
        assert_eq!(a.rtt.rto(), b.rtt.rto(), "rto mismatch at {step}");
        assert_eq!(a.congestion.cwnd(), b.congestion.cwnd(), "cwnd mismatch at {step}");
        assert_eq!(
            a.congestion.ssthresh(),
            b.congestion.ssthresh(),
            "ssthresh mismatch at {step}"
        );
        assert_eq!(
            a.congestion.in_recovery(),
            b.congestion.in_recovery(),
            "in_recovery mismatch at {step}"
        );
        assert_eq!(
            a.congestion.in_fast_recovery(),
            b.congestion.in_fast_recovery(),
            "in_fast_recovery mismatch at {step}"
        );

        // Drain wire output from both and compare byte-for-byte.
        let mut out_a = [0u8; 2048];
        let mut out_b = [0u8; 2048];
        for pkt in 0..16 {
            let na = a.transmit(now, &mut out_a).unwrap();
            let nb = b.transmit(now, &mut out_b).unwrap();
            assert_eq!(na, nb, "wire len mismatch at {step} pkt={pkt}");
            if let Some(n) = na {
                assert_eq!(&out_a[..n], &out_b[..n], "wire bytes mismatch at {step} pkt={pkt}");
            } else {
                break;
            }
        }
    }

    #[test]
    fn in_order_receive_differential_matches_forced_slow_path() {
        let mut rng = Lcg(0xC0FF_EE07_1234_5678);
        for sack in [false, true] {
            for timestamps in [false, true] {
                for ecn in [false, true] {
                    let mut config = test_support::upstream_config();
                    config.sack = sack;
                    config.rack = sack;
                    config.tlp = sack;
                    config.timestamps = timestamps;
                    config.ecn = ecn;
                    config.receive_capacity = 64 * 1024;
                    let (mut fast, mut slow) = established_pair(config.clone(), 10_000, 20_000);
                    let tuple = test_tuple();
                    let mut now = 5_000u64;
                    let mut peer_ts = 50_010u32;

                    for step in 0..80 {
                        now += 100 + (rng.usize(500) as u64);
                        peer_ts = peer_ts.wrapping_add(1 + rng.usize(5) as u32);
                        let rcv_nxt = fast.receive.next().0;
                        let kind = rng.usize(10);
                        let (seq, flags, payload_len, tc, ts_override) = match kind {
                            // In-order data (most common, exercises fast path)
                            0..=3 => (
                                rcv_nxt,
                                ACK | if rng.usize(2) == 0 { PSH } else { 0 },
                                1 + rng.usize(600),
                                if ecn && rng.usize(4) == 0 { 3 } else { 0 },
                                None,
                            ),
                            // Duplicate segment
                            4 => (
                                rcv_nxt.wrapping_sub((1 + rng.usize(200)) as u32),
                                ACK,
                                1 + rng.usize(200),
                                0,
                                None,
                            ),
                            // Out-of-order segment
                            5 => (
                                rcv_nxt.wrapping_add((100 + rng.usize(400)) as u32),
                                ACK | if rng.usize(2) == 0 { PSH } else { 0 },
                                1 + rng.usize(300),
                                if ecn && rng.usize(3) == 0 { 3 } else { 0 },
                                None,
                            ),
                            // PAWS violation (old TSval)
                            6 if timestamps => (
                                rcv_nxt,
                                ACK,
                                1 + rng.usize(100),
                                0,
                                Some(fast.ts_recent.wrapping_sub(50)),
                            ),
                            // Empty ACK (with optional CWR)
                            7 => (
                                rcv_nxt,
                                ACK | if ecn && rng.usize(2) == 0 { CWR } else { 0 },
                                0,
                                0,
                                None,
                            ),
                            // Fill-in / in-order with PSH
                            8 => (rcv_nxt, ACK | PSH, 1 + rng.usize(400), 0, None),
                            // FIN on final step or in-order data otherwise
                            _ => {
                                if step == 79 {
                                    (rcv_nxt, ACK | FIN, rng.usize(64), 0, None)
                                } else {
                                    (rcv_nxt, ACK, 1 + rng.usize(256), 0, None)
                                }
                            }
                        };

                        let payload: Vec<u8> = (0..payload_len)
                            .map(|i| ((step + i) & 0xff) as u8)
                            .collect();
                        let ts_opt = if timestamps {
                            Some((ts_override.unwrap_or(peer_ts), fast.timestamp_value(now)))
                        } else {
                            None
                        };
                        let mut opt_buf = [0u8; 12];
                        let opt_bytes = encode_ts_opts(ts_opt, &mut opt_buf);
                        let hdr = Header {
                            source_port: tuple.remote.port(),
                            destination_port: tuple.local.port(),
                            sequence: seq,
                            acknowledgment: fast.snd_una.0,
                            flags,
                            window: 32_768,
                            urgent_pointer: 0,
                        };
                        let mut raw = vec![0u8; 64 + payload_len];
                        let n =
                            wire::encode(peer_ip(tuple), hdr, opt_bytes, &payload, &mut raw).unwrap();
                        raw.truncate(n);
                        let mut frame_fast = Some(crate::RxFrame::copy_from_slice(&raw));
                        let mut frame_slow = Some(crate::RxFrame::copy_from_slice(&raw));
                        let slice_fast = unsafe {
                            core::slice::from_raw_parts(
                                frame_fast.as_ref().unwrap().as_ptr(),
                                frame_fast.as_ref().unwrap().len(),
                            )
                        };
                        let slice_slow = unsafe {
                            core::slice::from_raw_parts(
                                frame_slow.as_ref().unwrap().as_ptr(),
                                frame_slow.as_ref().unwrap().len(),
                            )
                        };
                        let seg_fast = wire::parse(peer_ip(tuple), slice_fast).unwrap();
                        let seg_slow = wire::parse(peer_ip(tuple), slice_slow).unwrap();

                        let use_backing = rng.usize(2) == 0 && payload_len > 0;
                        let rf = fast.input_backed_no_metadata(
                            now,
                            tc,
                            &seg_fast,
                            use_backing.then_some(&mut frame_fast),
                        );
                        let rs = forced_slow_input(
                            &mut slow,
                            now,
                            tc,
                            &seg_slow,
                            use_backing.then_some(&mut frame_slow),
                        );
                        assert_eq!(rf, rs);
                        assert_connections_equal(
                            &mut fast,
                            &mut slow,
                            now,
                            &alloc::format!("sack={sack} ts={timestamps} ecn={ecn} step={step}"),
                        );

                        // Periodically read available bytes from both and compare.
                        if rng.usize(3) == 0 && fast.readable_bytes() > 0 {
                            let mut buf_a = vec![0u8; 1 + rng.usize(1024)];
                            let mut buf_b = vec![0u8; buf_a.len()];
                            let ra = fast.read(&mut buf_a);
                            let rb = slow.read(&mut buf_b);
                            assert_eq!(ra, rb);
                            if let Ok(n) = ra {
                                assert_eq!(&buf_a[..n], &buf_b[..n]);
                            }
                            assert_connections_equal(
                                &mut fast,
                                &mut slow,
                                now,
                                &alloc::format!("read sack={sack} ts={timestamps} ecn={ecn} step={step}"),
                            );
                        }
                    }

                    // Dedicated test for read_closed with RxFrame backing on in-order fast path.
                    let (mut fast_rc, mut slow_rc) = established_pair(config, 30_000, 40_000);
                    fast_rc.close().unwrap();
                    slow_rc.close().unwrap();
                    let now_rc = 10_000;
                    let payload = b"data-after-read-close";
                    let ts_opt = if timestamps {
                        Some((60_000, fast_rc.timestamp_value(now_rc)))
                    } else {
                        None
                    };
                    let mut opt_buf = [0u8; 12];
                    let opt_bytes = encode_ts_opts(ts_opt, &mut opt_buf);
                    let hdr = Header {
                        source_port: tuple.remote.port(),
                        destination_port: tuple.local.port(),
                        sequence: fast_rc.receive.next().0,
                        acknowledgment: fast_rc.snd_una.0,
                        flags: ACK | PSH,
                        window: 32_768,
                        urgent_pointer: 0,
                    };
                    let mut raw = [0u8; 128];
                    let n = wire::encode(peer_ip(tuple), hdr, opt_bytes, payload, &mut raw).unwrap();
                    let mut bf = Some(crate::RxFrame::copy_from_slice(&raw[..n]));
                    let mut bs = Some(crate::RxFrame::copy_from_slice(&raw[..n]));
                    let sf = unsafe {
                        core::slice::from_raw_parts(bf.as_ref().unwrap().as_ptr(), bf.as_ref().unwrap().len())
                    };
                    let ss = unsafe {
                        core::slice::from_raw_parts(bs.as_ref().unwrap().as_ptr(), bs.as_ref().unwrap().len())
                    };
                    let seg_f = wire::parse(peer_ip(tuple), sf).unwrap();
                    let seg_s = wire::parse(peer_ip(tuple), ss).unwrap();
                    fast_rc
                        .input_backed_no_metadata(now_rc, 0, &seg_f, Some(&mut bf))
                        .unwrap();
                    forced_slow_input(&mut slow_rc, now_rc, 0, &seg_s, Some(&mut bs)).unwrap();
                    assert!(bf.is_some(), "read_closed must return backing frame");
                    assert_eq!(bf.is_some(), bs.is_some());
                    assert_eq!(fast_rc.dropped, Some(DropReason::TcpAbortOnData));
                    assert_connections_equal(
                        &mut fast_rc,
                        &mut slow_rc,
                        now_rc,
                        &alloc::format!("read_closed sack={sack} ts={timestamps} ecn={ecn}"),
                    );
                }
            }
        }
    }

    #[test]
    fn ack_shortcut_differential_matches_slow_recovery_path() {
        for sack in [true, false] {
            for ecn in [false, true] {
                let mut config = test_support::upstream_config();
                config.sack = sack;
                config.rack = sack;
                config.tlp = sack;
                config.ecn = ecn;
                config.timestamps = true;
                let (mut fast, mut slow) = established_pair(config, 50_000, 60_000);
                let tuple = test_tuple();
                let mut now = 5_000u64;
                let mut peer_ts = 70_000u32;

                // Send 4 segments of data on both connections.
                let data = vec![0xAB; 4 * 1448];
                assert_eq!(fast.write(&data).unwrap(), data.len());
                assert_eq!(slow.write(&data).unwrap(), data.len());
                let mut out_a = [0u8; 2048];
                let mut out_b = [0u8; 2048];
                let mut sent_ends = Vec::new();
                for _ in 0..4 {
                    now += 50;
                    let na = fast.transmit(now, &mut out_a).unwrap().unwrap();
                    let nb = slow.transmit(now, &mut out_b).unwrap().unwrap();
                    assert_eq!(&out_a[..na], &out_b[..nb]);
                    let seg = wire::parse(local_ip(tuple), &out_a[..na]).unwrap();
                    sent_ends.push((
                        seg.header.sequence.wrapping_add(seg.payload.len() as u32),
                        seg.options.timestamps.unwrap().0,
                    ));
                }
                let _ = fast.take_events();
                let _ = slow.take_events();

                // 1. Advancing partial ACK (first segment) -> exercises in_order_ack partial path.
                now += 1_000;
                peer_ts += 10;
                let make_ack = |seq: u32,
                                ack: u32,
                                flags: u8,
                                window: u16,
                                ts: (u32, u32),
                                sack_blocks: [Option<(u32, u32)>; 4],
                                payload: &'static [u8]| {
                    Segment {
                        header: Header {
                            source_port: tuple.remote.port(),
                            destination_port: tuple.local.port(),
                            sequence: seq,
                            acknowledgment: ack,
                            flags,
                            window,
                            urgent_pointer: 0,
                        },
                        options: wire::Options {
                            timestamps: Some(ts),
                            sack_blocks,
                            ..wire::Options::default()
                        },
                        raw_options: &[],
                        payload,
                    }
                };

                let seg1 = make_ack(
                    fast.receive.next().0,
                    sent_ends[0].0,
                    ACK,
                    32_768,
                    (peer_ts, sent_ends[0].1),
                    [None; 4],
                    &[],
                );
                fast.input_with_traffic_class(now, 0, &seg1).unwrap();
                forced_slow_ack_input(&mut slow, now, 0, &seg1).unwrap();
                assert_connections_equal(&mut fast, &mut slow, now, "partial_ack");

                // 2. Duplicate ACK carrying data -> exercises acknowledge_unchanged path!
                now += 200;
                peer_ts += 2;
                let seg2 = make_ack(
                    fast.receive.next().0,
                    sent_ends[0].0,
                    ACK | PSH,
                    32_768,
                    (peer_ts, sent_ends[0].1),
                    [None; 4],
                    b"duplex-data",
                );
                fast.input_with_traffic_class(now, 0, &seg2).unwrap();
                forced_slow_ack_input(&mut slow, now, 0, &seg2).unwrap();
                assert_connections_equal(&mut fast, &mut slow, now, "dup_ack_with_data");

                // 3. Window update ACK (same ack, larger window).
                now += 200;
                peer_ts += 2;
                let seg3 = make_ack(
                    fast.receive.next().0,
                    sent_ends[0].0,
                    ACK,
                    48_000,
                    (peer_ts, sent_ends[0].1),
                    [None; 4],
                    &[],
                );
                fast.input_with_traffic_class(now, 0, &seg3).unwrap();
                forced_slow_ack_input(&mut slow, now, 0, &seg3).unwrap();
                assert_connections_equal(&mut fast, &mut slow, now, "window_update");

                // 4. Drained ACK (acknowledges all remaining segments -> exercises DRAINED + on_drained_ack!).
                now += 1_000;
                peer_ts += 10;
                let seg4 = make_ack(
                    fast.receive.next().0,
                    sent_ends[3].0,
                    ACK,
                    48_000,
                    (peer_ts, sent_ends[3].1),
                    [None; 4],
                    &[],
                );
                fast.input_with_traffic_class(now, 0, &seg4).unwrap();
                forced_slow_ack_input(&mut slow, now, 0, &seg4).unwrap();
                assert_connections_equal(&mut fast, &mut slow, now, "drained_ack");

                // Send 3 more segments to test SACK-carrying ACK, pure duplicate ACK (growth_dupack_bytes), and ECE.
                let data2 = vec![0xCD; 3 * 1448];
                assert_eq!(fast.write(&data2).unwrap(), data2.len());
                assert_eq!(slow.write(&data2).unwrap(), data2.len());
                let mut ends2 = Vec::new();
                for _ in 0..3 {
                    now += 50;
                    let na = fast.transmit(now, &mut out_a).unwrap().unwrap();
                    let nb = slow.transmit(now, &mut out_b).unwrap().unwrap();
                    assert_eq!(&out_a[..na], &out_b[..nb]);
                    let seg = wire::parse(local_ip(tuple), &out_a[..na]).unwrap();
                    ends2.push((
                        seg.header.sequence,
                        seg.header.sequence.wrapping_add(seg.payload.len() as u32),
                        seg.options.timestamps.unwrap().0,
                    ));
                }
                let _ = fast.take_events();
                let _ = slow.take_events();

                // 5. Pure duplicate ACK (tests growth_dupack_bytes when !sack, and recovery path).
                now += 300;
                peer_ts += 3;
                let seg5 = make_ack(
                    fast.receive.next().0,
                    fast.snd_una.0,
                    ACK,
                    48_000,
                    (peer_ts, ends2[0].2),
                    [None; 4],
                    &[],
                );
                fast.input_with_traffic_class(now, 0, &seg5).unwrap();
                forced_slow_ack_input(&mut slow, now, 0, &seg5).unwrap();
                assert_connections_equal(&mut fast, &mut slow, now, "pure_dupack");

                // 6. SACK-carrying ACK (must bypass shortcut into recovery path).
                if sack {
                    now += 300;
                    peer_ts += 3;
                    let seg6 = make_ack(
                        fast.receive.next().0,
                        fast.snd_una.0,
                        ACK,
                        48_000,
                        (peer_ts, ends2[2].2),
                        [Some((ends2[2].0, ends2[2].1)), None, None, None],
                        &[],
                    );
                    fast.input_with_traffic_class(now, 0, &seg6).unwrap();
                    forced_slow_ack_input(&mut slow, now, 0, &seg6).unwrap();
                    assert_connections_equal(&mut fast, &mut slow, now, "sack_ack");
                }

                // 7. ECE-bearing advancing ACK (must bypass shortcut).
                now += 500;
                peer_ts += 5;
                let seg7 = make_ack(
                    fast.receive.next().0,
                    ends2[2].1,
                    ACK | if ecn { ECE } else { 0 },
                    48_000,
                    (peer_ts, ends2[2].2),
                    [None; 4],
                    &[],
                );
                fast.input_with_traffic_class(now, 0, &seg7).unwrap();
                forced_slow_ack_input(&mut slow, now, 0, &seg7).unwrap();
                assert_connections_equal(&mut fast, &mut slow, now, "ece_or_final_ack");
            }
        }
    }

    fn reference_advertised_window(c: &Connection) -> u16 {
        let shift = if c.scaling { c.local_scale } else { 0 };
        let unit = 1u32 << shift;
        let quota = (c.receive_free().min(u32::MAX as usize) as u32).min(c.rcv_ssthresh);
        let old = c.receive_window();
        let available = quota.max(old);
        let candidate = (available / unit).min(u32::from(u16::MAX));
        let old_field = old.div_ceil(unit).min(candidate);
        if candidate.saturating_mul(unit).saturating_sub(old) >= c.window_threshold() {
            candidate as u16
        } else {
            old_field as u16
        }
    }

    fn reference_read_window_update(c: &Connection) -> bool {
        if c.receive.eof() || c.ack_pending && c.ack_deadline.is_none() {
            return false;
        }
        let shift = if c.scaling { c.local_scale } else { 0 };
        let credit = (u32::from(reference_advertised_window(c)) << shift)
            .saturating_sub(c.receive_window());
        credit >= c.read_window_threshold(c.receive_window())
    }

    #[test]
    fn receive_window_and_read_update_match_reference_across_scale_boundaries() {
        for shift in 0u8..=14 {
            let unit = 1u32 << shift;
            let config = ConnectionConfig {
                receive_capacity: (65535usize << shift).clamp(4096, 65535 << 14),
                mss: 1460,
                ..ConnectionConfig::default()
            };
            let (mut c, _) = established_pair(config, 1_000, 2_000);
            c.scaling = true;
            c.local_scale = shift;

            let capacities = [
                1usize,
                unit as usize,
                (unit as usize).saturating_mul(2),
                (unit as usize).saturating_mul(4).min(65535 << 14),
                (65535usize << shift).min(65535 << 14),
            ];
            let ssthresh_vals = [0u32, unit.saturating_sub(1), unit, unit.saturating_mul(2), u32::MAX];
            let k_vals = [0u32, 1, 2, 10, 65534, 65535];

            for &cap in &capacities {
                c.receive_capacity = cap;
                for &ssthresh in &ssthresh_vals {
                    c.rcv_ssthresh = ssthresh;
                    for &k in &k_vals {
                        let base = k.saturating_mul(unit);
                        for delta in [-1i64, 0, 1] {
                            let old_i64 = i64::from(base) + delta;
                            if !(0..(1i64 << 31)).contains(&old_i64) {
                                continue;
                            }
                            let old = old_i64 as u32;
                            c.advertised_edge = c.receive.next().wrapping_add(old);
                            for coalesce in [false, true] {
                                c.config.coalesce_read_window_updates = coalesce;
                                c.refresh_read_window_cutoff();
                                c.ack_pending = false;
                                c.ack_deadline = None;

                                assert_eq!(
                                    c.advertised_window(false),
                                    reference_advertised_window(&c),
                                    "advertised_window mismatch: shift={shift} cap={cap} ssthresh={ssthresh} old={old}"
                                );
                                let expected_update = reference_read_window_update(&c);
                                let actual_update = c.read_window_update();
                                assert_eq!(
                                    actual_update, expected_update,
                                    "read_window_update mismatch: shift={shift} cap={cap} ssthresh={ssthresh} old={old} coalesce={coalesce}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn receive_limit_cache_matches_formula_and_handles_zero_capacity_sentinel() {
        let config = ConnectionConfig {
            receive_capacity: 65536,
            ..ConnectionConfig::default()
        };
        let (mut c, _) = established_pair(config, 1_000, 2_000);

        // R6 regression: before any call to receive_limit(), sentinel must NOT match capacity == 0.
        c.receive_capacity = 0;
        assert_eq!(c.receive_limit(), SOCK_MIN_RCVBUF);

        // And after invalidation via measure_receive_scaling, capacity == 0 still returns SOCK_MIN_RCVBUF.
        c.measure_receive_scaling(2000, 1460, 2048);
        c.receive_capacity = 0;
        assert_eq!(c.receive_limit(), SOCK_MIN_RCVBUF);

        // Randomized parity check over (capacity, len, truesize).
        let mut rng = Lcg(0x5236_CAFE_BABE_0001);
        for _ in 0..500 {
            let cap = if rng.usize(10) == 0 {
                0
            } else {
                1 + rng.usize(16 * 1024 * 1024)
            };
            let len = 1 + rng.usize(65535);
            let truesize = len + rng.usize(4096);
            c.receive_capacity = cap;
            if rng.usize(3) == 0 {
                c.measure_receive_scaling(
                    usize::from(c.received_mss.value(c.receive_mss())) + 1,
                    len,
                    truesize,
                );
            }
            let (rl, rt) = c.rcv_limit_scaling;
            let expected =
                ((cap as u64 * u64::from(rt) / u64::from(rl)) as usize).max(SOCK_MIN_RCVBUF);
            // Call twice to exercise both cache miss and cache hit!
            assert_eq!(c.receive_limit(), expected);
            assert_eq!(c.receive_limit(), expected);
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct TimerFieldsSnapshot {
        tlp_deadline: Option<Instant>,
        tlp_pending: bool,
        probe_pending: bool,
        persist_interval: u64,
        persist_unanswered_since: Option<Instant>,
        persist_deadline: Option<Instant>,
        rto_deadline: Option<Instant>,
        loss_timer: Option<(LossTimer, Instant)>,
        keepalive_deadline: Option<Instant>,
        keepalive_pending: bool,
        cork_flush: Option<Seq>,
        cork_deadline: Option<Instant>,
        sws_deadline: Option<Instant>,
        sws_override: bool,
        next_deadline: Option<Instant>,
    }

    fn snapshot_timer_fields(c: &Connection) -> TimerFieldsSnapshot {
        TimerFieldsSnapshot {
            tlp_deadline: c.tlp_deadline,
            tlp_pending: c.tlp_pending,
            probe_pending: c.probe_pending,
            persist_interval: c.persist_interval,
            persist_unanswered_since: c.persist_unanswered_since,
            persist_deadline: c.persist_deadline,
            rto_deadline: c.rto_deadline,
            loss_timer: c.loss_timer,
            keepalive_deadline: c.keepalive_deadline,
            keepalive_pending: c.keepalive_pending,
            cork_flush: c.cork_flush,
            cork_deadline: c.cork_deadline,
            sws_deadline: c.sws_deadline,
            sws_override: c.sws_override,
            next_deadline: c.next_deadline(),
        }
    }

    #[test]
    fn scheduled_deadline_matches_next_deadline_and_never_panics_without_loss_timer() {
        let config = ConnectionConfig {
            keepalive: Some(crate::KeepaliveConfig {
                idle_us: 30_000_000,
                interval_us: 5_000_000,
                probes: 3,
                ..crate::KeepaliveConfig::default()
            }),
            ..ConnectionConfig::default()
        };
        let (mut c, _) = established_pair(config, 1_000, 2_000);
        assert!(!c.deadline_uses_clock());
        assert!(!c.pacing_enabled());

        // 1) Idle (flight == 0): keepalive, ECN pause, local resource retry, and none.
        assert_eq!(c.flight(), 0);
        assert_eq!(c.scheduled_deadline(), c.next_deadline());
        c.ecn_pause = Some(c.now + 5_000);
        c.rare_timers.set(true);
        assert_eq!(c.scheduled_deadline(), c.next_deadline());
        c.local_resource = Some(LocalResource {
            retry_at: Some(c.now + 2_000),
            epoch: Some(c.now),
        });
        c.rare_timers.set(true);
        assert_eq!(c.scheduled_deadline(), c.next_deadline());
        c.local_resource = None;
        c.ecn_pause = None;
        c.keepalive_deadline = None;
        assert_eq!(c.scheduled_deadline(), None);
        assert_eq!(c.scheduled_deadline(), c.next_deadline());

        // 2) Active flight > 0: send data and verify across ECN pause, SWS, cork,
        // application timeout, and shrunk window.
        c.write(b"hello stream world").unwrap();
        let mut pkt = [0u8; 2048];
        let _len = c.transmit(c.now + 10, &mut pkt).unwrap().unwrap();
        assert!(c.flight() > 0);
        assert!(c.loss_timer.is_some());
        assert_eq!(c.scheduled_deadline(), c.next_deadline());

        // Add queued unsent data to arm SWS + cork deadlines.
        c.set_cork(true);
        c.write(b"more").unwrap();
        assert_eq!(c.scheduled_deadline(), c.next_deadline());

        // Application timeout earlier than loss timer.
        c.set_application_timeout(Some(10_000)).unwrap();
        assert_eq!(c.scheduled_deadline(), c.next_deadline());

        // ECN pause earlier still.
        c.ecn_pause = Some(c.now + 1_000);
        c.rare_timers.set(true);
        assert_eq!(c.scheduled_deadline(), c.next_deadline());
        c.ecn_pause = None;

        // Shrunk window (flight > snd_wnd) with and without shrink_unanswered_since.
        let saved_wnd = c.snd_wnd;
        c.apply_send_window(c.wl1, c.snd_una, 1, c.flight() > 1);
        assert_eq!(c.scheduled_deadline(), c.next_deadline());
        c.shrink_unanswered_since = Some(c.now);
        assert_eq!(c.scheduled_deadline(), c.next_deadline());
        c.apply_send_window(c.wl1, c.snd_una, saved_wnd, true);

        // An unarmed loss timer can still leave a user deadline in flight.
        c.rto_deadline = None;
        c.tlp_deadline = None;
        c.select_loss_timer();
        let fallback = c.scheduled_deadline();
        assert_eq!(fallback, c.next_deadline());

        // Even when every timer is None while flight > 0, returns None cleanly without panicking.
        c.sws_deadline = None;
        c.cork_deadline = None;
        c.set_application_timeout(None).unwrap();
        c.apply_send_window(c.wl1, c.snd_una, 1, c.flight() > 1);
        assert_eq!(c.scheduled_deadline(), None);
        assert_eq!(c.next_deadline(), None);
    }

    #[test]
    fn deadline_uses_clock_and_arm_after_write_match_slow_paths() {
        // 1) deadline_uses_clock covers pacing, timestamp_ambiguous, and timestamp_bytes cap.
        let (mut c, _) = established_pair(ConnectionConfig::default(), 1_000, 2_000);
        assert!(!c.deadline_uses_clock());
        let d0 = c.next_deadline();
        c.update_time(c.now + 50_000).unwrap();
        assert_eq!(c.next_deadline(), d0);

        c.timestamp_ambiguous = true;
        assert!(c.deadline_uses_clock());
        c.timestamp_ambiguous = false;
        assert!(!c.deadline_uses_clock());

        c.timestamp_bytes = c.config.timestamp_bytes_per_tick;
        assert!(c.deadline_uses_clock());
        c.timestamp_bytes = 0;
        assert!(!c.deadline_uses_clock());

        c.config.pacing = Some(crate::PacingConfig::default());
        assert!(c.deadline_uses_clock());

        // 2) arm_after_write vs slow arm_work across idle, keepalive, delayed ACK,
        // cork/more, in-flight, and zero-window/persist states.
        let configs = [
            ConnectionConfig::default(),
            ConnectionConfig {
                keepalive: Some(crate::KeepaliveConfig {
                    idle_us: 10_000_000,
                    interval_us: 1_000_000,
                    probes: 2,
                    ..crate::KeepaliveConfig::default()
                }),
                ..ConnectionConfig::default()
            },
            ConnectionConfig {
                delayed_ack_us: 40_000,
                ..ConnectionConfig::default()
            },
        ];

        for cfg in configs {
            // Scenario A: idle established -> receive data (arms delayed ACK) -> write ->
            // compare arm_after_write vs slow arm_work.
            let (mut fast, mut slow) = established_pair(cfg.clone(), 5_000, 6_000);
            let tuple = test_tuple();
            let incoming = Segment {
                header: Header {
                    source_port: tuple.remote.port(),
                    destination_port: tuple.local.port(),
                    sequence: 6_001,
                    acknowledgment: fast.snd_nxt.0,
                    flags: ACK | PSH,
                    window: 32_768,
                    urgent_pointer: 0,
                },
                options: wire::Options {
                    timestamps: fast
                        .timestamps
                        .then_some((50_010, fast.timestamp_value(fast.now))),
                    ..wire::Options::default()
                },
                raw_options: &[],
                payload: b"ping",
            };
            fast.input(fast.now + 10, &incoming).unwrap();
            slow.input(slow.now + 10, &incoming).unwrap();

            for (cork, more) in [(false, false), (true, false), (false, true)] {
                fast.set_cork(cork);
                slow.set_cork(cork);
                let _ = fast.write_with_options(b"abc", true, more).unwrap();
                let _ = slow.write_with_options(b"abc", true, more).unwrap();
                slow.arm_work();
                assert_eq!(snapshot_timer_fields(&fast), snapshot_timer_fields(&slow));

                // Transmit to put bytes in flight (arming RTO/TLP), then write again.
                let mut out_f = [0u8; 2048];
                let mut out_s = [0u8; 2048];
                let _ = fast.transmit(fast.now + 20, &mut out_f).unwrap();
                let _ = slow.transmit(slow.now + 20, &mut out_s).unwrap();
                let _ = fast.write_with_options(b"defg", true, more).unwrap();
                let _ = slow.write_with_options(b"defg", true, more).unwrap();
                slow.arm_work();
                assert_eq!(snapshot_timer_fields(&fast), snapshot_timer_fields(&slow));
            }

            // Scenario B: zero window / persist fallback in arm_after_write.
            let (mut zw_f, mut zw_s) = established_pair(cfg.clone(), 9_000, 10_000);
            zw_f.snd_wnd = 0;
            zw_s.snd_wnd = 0;
            zw_f.write(b"z").unwrap();
            zw_s.write(b"z").unwrap();
            zw_s.arm_work();
            assert_eq!(snapshot_timer_fields(&zw_f), snapshot_timer_fields(&zw_s));
            assert!(zw_f.persist_deadline.is_some());

            // Scenario C: idle arm_work_with_probe fast path vs expected state on keepalive + cork cleanup.
            let (mut idle_a, _) = established_pair(cfg, 11_000, 12_000);
            idle_a.cork_flush = Some(idle_a.snd_nxt);
            idle_a.cork_deadline = Some(idle_a.now + 100);
            idle_a.sws_deadline = Some(idle_a.now + 200);
            idle_a.sws_override = true;
            idle_a.tlp_deadline = Some(idle_a.now + 300);
            idle_a.tlp_pending = true;
            idle_a.persist_interval = 500;
            idle_a.persist_deadline = Some(idle_a.now + 500);
            idle_a.probe_pending = true;
            idle_a.arm_work_with_probe(false);
            assert!(idle_a.tlp_deadline.is_none());
            assert!(!idle_a.tlp_pending);
            assert_eq!(idle_a.persist_interval, 0);
            assert!(idle_a.persist_deadline.is_none());
            assert!(!idle_a.probe_pending);
            assert!(idle_a.cork_flush.is_none());
            assert!(idle_a.cork_deadline.is_none());
            assert!(idle_a.sws_deadline.is_none());
            assert!(!idle_a.sws_override);
            assert_eq!(
                idle_a.keepalive_deadline.is_some(),
                idle_a.config.keepalive.is_some()
            );
        }
    }

    #[test]
    fn stream_output_fast_path_matches_general_select_output() {
        fn assert_stream_eq(fast: &mut Connection, slow: &mut Connection, now: Instant, reserve: bool, label: &str) {
            assert!(
                fast.selects_stream(),
                "expected selects_stream() == true for case {label}"
            );
            let mut out_f = [0xAAu8; 2048];
            let mut out_s = [0xAAu8; 2048];
            let rf = fast.with_local_tx(|c, pool| {
                c.select_output::<true, false, false>(
                    pool,
                    now,
                    &mut out_f,
                    usize::MAX,
                    true,
                    reserve,
                    None,
                    None,
                    None,
                )
            });
            let rs = slow.with_local_tx(|c, pool| {
                c.select_output::<false, false, false>(
                    pool,
                    now,
                    &mut out_s,
                    usize::MAX,
                    true,
                    reserve,
                    None,
                    None,
                    None,
                )
            });
            assert_eq!(rf, rs, "result mismatch in {label} (reserve={reserve})");
            if let Ok(Some(sel)) = rf {
                assert_eq!(
                    &out_f[..sel.written_len],
                    &out_s[..sel.written_len],
                    "wire bytes mismatch in {label} (reserve={reserve})"
                );
            }
            assert_eq!(
                fast.last_departure, slow.last_departure,
                "Departure mismatch in {label} (reserve={reserve})"
            );
            assert_eq!(
                snapshot_timer_fields(fast),
                snapshot_timer_fields(slow),
                "timers mismatch in {label} (reserve={reserve})"
            );
            assert_eq!(
                fast.next_deadline(),
                slow.next_deadline(),
                "next_deadline mismatch in {label} (reserve={reserve})"
            );
            assert_eq!(
                fast.last_output_ecn(),
                slow.last_output_ecn(),
                "ECN mismatch in {label} (reserve={reserve})"
            );
            assert_eq!(fast.snd_nxt, slow.snd_nxt, "snd_nxt mismatch in {label}");
            assert_eq!(fast.last_sent, slow.last_sent, "last_sent mismatch in {label}");
            assert_eq!(
                fast.rack.has_short_transmission(fast.mss as u32),
                slow.rack.has_short_transmission(slow.mss as u32),
                "rack short transmission mismatch in {label}"
            );
        }

        for (timestamps, ecn, reserve) in [
            (true, false, false),
            (true, true, true),
            (false, false, true),
            (false, true, false),
        ] {
            let base_cfg = ConnectionConfig {
                timestamps,
                ecn,
                ecn_initiate: ecn,
                ..ConnectionConfig::default()
            };

            // 1) Shared spans + non-shared tail + PSH
            let (mut fast, mut slow) = established_pair(base_cfg.clone(), 10_000, 20_000);
            for (byte, more) in [(0x3cu8, true), (0x71u8, false)] {
                let p_f = crate::Payload::from_vec(alloc::vec![byte; 900]);
                let p_s = crate::Payload::from_vec(alloc::vec![byte; 900]);
                fast.prepare_shared_storage(&p_f, 16, 1 << 20).unwrap();
                slow.prepare_shared_storage(&p_s, 16, 1 << 20).unwrap();
                fast.write_shared(p_f, more, false, None).unwrap();
                slow.write_shared(p_s, more, false, None).unwrap();
            }
            assert_stream_eq(&mut fast, &mut slow, 2_100, reserve, "shared_span_full");
            if !reserve {
                assert_stream_eq(&mut fast, &mut slow, 2_100, reserve, "shared_span_tail");
            }

            // 2) SWS hold and SWS override
            let (mut fast, mut slow) = established_pair(base_cfg.clone(), 11_000, 21_000);
            for c in [&mut fast, &mut slow] {
                c.max_snd_wnd = 32_768;
                c.snd_wnd = 200;
                c.write(b"x".repeat(500).as_slice()).unwrap();
            }
            assert_stream_eq(&mut fast, &mut slow, 2_200, reserve, "sws_hold");
            for c in [&mut fast, &mut slow] {
                c.sws_override = true;
            }
            assert_stream_eq(&mut fast, &mut slow, 2_250, reserve, "sws_override");

            // 3) Nagle hold vs TCP_NODELAY
            let (mut fast, mut slow) = established_pair(base_cfg.clone(), 12_000, 22_000);
            for c in [&mut fast, &mut slow] {
                c.set_nagle(true);
                c.write(b"first-small").unwrap();
            }
            assert_stream_eq(&mut fast, &mut slow, 2_300, false, "nagle_first");
            for c in [&mut fast, &mut slow] {
                c.write(b"second-small").unwrap();
            }
            assert_stream_eq(&mut fast, &mut slow, 2_310, reserve, "nagle_suppressed");
            for c in [&mut fast, &mut slow] {
                c.set_nagle(false); // TCP_NODELAY
            }
            assert_stream_eq(&mut fast, &mut slow, 2_320, reserve, "tcp_nodelay_emit");

            // 4) Cork hold and uncork, plus explicit no-PSH write
            let (mut fast, mut slow) = established_pair(base_cfg.clone(), 13_000, 23_000);
            for c in [&mut fast, &mut slow] {
                c.set_cork(true);
                c.write_with_options(b"corked-partial", false, false).unwrap();
            }
            assert_stream_eq(&mut fast, &mut slow, 2_400, reserve, "cork_hold");
            for c in [&mut fast, &mut slow] {
                c.set_cork(false);
            }
            assert_stream_eq(&mut fast, &mut slow, 2_410, reserve, "cork_uncork");

            // 5) Managed send_space cap below MSS (SWS bypass + burst PSH)
            let (mut fast, mut slow) = established_pair(base_cfg.clone(), 14_000, 24_000);
            let managed_path = {
                use core::net::{IpAddr, Ipv4Addr};
                use ntcp_path::{
                    ContextId, Dscp, InterfaceKey, IpPrefix, Limits, NextHop, PathRequest,
                    PathService, Route, ScopedAddress,
                };
                let mut svc = PathService::new(
                    ContextId::new(101),
                    Limits {
                        links: 1,
                        sources: 1,
                        source_owners: 1,
                        routes: 1,
                        paths: 1,
                        clients: 1,
                    },
                    [1; 16],
                )
                .unwrap();
                let link = svc.register_link(InterfaceKey(1), 1500).unwrap();
                let source = svc
                    .register_source(
                        ScopedAddress::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), None).unwrap(),
                        link,
                    )
                    .unwrap();
                svc.add_route(Route {
                    destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
                    source: None,
                    dscp: None,
                    link,
                    next_hop: NextHop::OnLink,
                    metric: 0,
                })
                .unwrap();
                let (client, snapshot) = svc
                    .acquire(PathRequest {
                        source,
                        destination: ScopedAddress::new(
                            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                            None,
                        )
                        .unwrap(),
                        dscp: Dscp::new(0).unwrap(),
                    })
                    .unwrap();
                crate::PreparedPath { client, snapshot }
            };
            for c in [&mut fast, &mut slow] {
                c.managed_path = Some(managed_path);
                c.has_managed_path = true;
                c.refresh_managed_ip_payload_budget();
                c.set_send_buffer(256);
                c.max_snd_wnd = 32_768;
                c.snd_wnd = 256;
                c.write(&[0x55; 256]).unwrap();
            }
            assert_stream_eq(&mut fast, &mut slow, 2_500, reserve, "managed_send_space_cap");

            // 6) ECN flags (ECE + CWR) and idle restart after >= RTO
            let idle_cfg = ConnectionConfig {
                initial_window: InitialWindow::Iw10,
                ..base_cfg.clone()
            };
            let (mut fast, mut slow) = established_pair(idle_cfg, 15_000, 25_000);
            let idle_now = 2_000 + fast.rto() + 500;
            for c in [&mut fast, &mut slow] {
                c.ecn_echo = ecn;
                c.ecn_cwr_pending = ecn;
                // IW10 starts at 10*MSS; setting iw_fallback reduces restart_window to RFC 3390
                // so cwnd > restart_window() triggers idle_reduction on idle restart.
                c.iw_fallback = true;
                assert!(c.congestion.cwnd() > c.restart_window());
                c.write(b"after-idle-restart").unwrap();
            }
            assert_stream_eq(&mut fast, &mut slow, idle_now, reserve, "idle_restart_and_ecn");

            // 7) ACK-only on established stream with empty send queue
            let (mut fast, mut slow) = established_pair(base_cfg.clone(), 16_000, 26_000);
            let tuple = test_tuple();
            let incoming = Segment {
                header: Header {
                    source_port: tuple.remote.port(),
                    destination_port: tuple.local.port(),
                    sequence: 26_001,
                    acknowledgment: fast.snd_nxt.0,
                    flags: ACK | PSH,
                    window: 32_768,
                    urgent_pointer: 0,
                },
                options: wire::Options {
                    timestamps: timestamps.then_some((60_000, fast.timestamp_value(2_000))),
                    ..wire::Options::default()
                },
                raw_options: &[],
                payload: b"ack-me-now",
            };
            for c in [&mut fast, &mut slow] {
                c.input(2_600, &incoming).unwrap();
                c.ack_pending = true;
                c.ecn_echo = ecn;
            }
            assert_stream_eq(&mut fast, &mut slow, 2_600, reserve, "ack_only");
        }
    }

    #[test]
    fn writable_exhaustive_small_domain_matches_reference() {
        fn reference_writable(
            c: &Connection,
            lowat: Option<u32>,
            request: TxTimestampRequest,
        ) -> bool {
            let usage = c.send_usage();
            let space = c.send_space();
            c.check_admission(lowat, request, space.saturating_sub(usage))
                .is_ok_and(|room| room != 0)
                && usage < space
                && space - usage >= usage / 2
                && lowat
                    .filter(|&limit| limit != u32::MAX)
                    .is_none_or(|limit| (c.notsent_bytes() as u64) << 1 < u64::from(limit))
        }

        let states = [
            State::SynSent,
            State::SynReceived,
            State::Established,
            State::CloseWait,
            State::FinWait1,
            State::FinWait2,
            State::Closing,
            State::LastAck,
            State::TimeWait,
            State::Closed,
        ];
        let lowats = [None, Some(0), Some(1), Some(2), Some(4), Some(8), Some(16)];
        let requests = [
            TxTimestampRequest::default(),
            TxTimestampRequest {
                scheduled: true,
                ..TxTimestampRequest::default()
            },
        ];

        for send_cap in [1usize, 4, 8, 12] {
            let cfg = ConnectionConfig {
                send_capacity: send_cap,
                ..ConnectionConfig::default()
            };
            let (mut c, _) = established_pair(cfg, 30_000, 40_000);
            c.set_send_buffer(send_cap);
            for queued in 0..=send_cap {
                let (mut base, _) = established_pair(
                    ConnectionConfig {
                        send_capacity: send_cap,
                        ..ConnectionConfig::default()
                    },
                    30_000,
                    40_000,
                );
                base.set_send_buffer(send_cap);
                if queued != 0 {
                    let wrote = base.write(&alloc::vec![0x42u8; queued]).unwrap();
                    assert_eq!(wrote, queued);
                }
                for sent in 0..=queued {
                    base.snd_nxt = base.send_base.wrapping_add(sent as u32);
                    for acked in [
                        0u64,
                        u64::MAX - base.send.len() as u64 - 1,
                        u64::MAX - base.send.len() as u64,
                    ] {
                        base.acknowledged = acked;
                        for &state in &states {
                            base.state = state;
                            for shutdown in [false, true] {
                                base.shutdown = shutdown;
                                for &lowat in &lowats {
                                    for &req in &requests {
                                        let actual = base.writable(lowat, req);
                                        let expected = reference_writable(&base, lowat, req);
                                        assert_eq!(
                                            actual, expected,
                                            "writable mismatch: cap={send_cap} queued={queued} sent={sent} acked={acked} state={state:?} shutdown={shutdown} lowat={lowat:?} req={req:?}"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Verify send_storage_fits against the direct pool + entry + ledger formula.
            for accepted in [0usize, 1, 64, 512, 1460, 4096] {
                let live = c.send.len() + accepted;
                let pool = c.local_tx.as_ref().unwrap();
                let expected = accepted <= pool.tail_remaining()
                    && c.send
                        .has_entry_room(c.send.needed_entries_for_copy(pool, accepted))
                    && c.ledger_growth(live).0 <= c.ledger_capacity();
                assert_eq!(
                    c.send_storage_fits(accepted),
                    expected,
                    "send_storage_fits mismatch: cap={send_cap} accepted={accepted}"
                );
            }
        }
    }

    #[test]
    fn offered_and_immediate_submission_equivalence_and_cancel_paths() {
        for (timestamps, with_pmtud) in [(true, false), (false, false), (true, true)] {
            let pmtud = with_pmtud.then(|| crate::PmtudConfig::new(1500));
            let cfg = ConnectionConfig {
                timestamps,
                pmtud,
                ..ConnectionConfig::default()
            };

            // 1) Immediate offered submission vs reserved submission + short final segment + RACK short state
            let (mut imm, mut res) = established_pair(cfg.clone(), 50_000, 60_000);
            // Queue one full MSS plus a short final segment so RACK tracks short_transmission.
            let payload_len = imm.mss + 77;
            let data = alloc::vec![0x6au8; payload_len];
            imm.write(&data).unwrap();
            res.write(&data).unwrap();

            for step in 0..2 {
                let now = 2_500 + step * 50;
                let mut buf_imm = [0u8; 2048];
                let mut buf_res = [0u8; 2048];
                let mut record = None;
                let n_imm = imm.transmit_offered(now, &mut buf_imm, &mut record).unwrap().unwrap();
                let n_res = res.transmit_selected(now, &mut buf_res, true).unwrap().unwrap();
                assert_eq!(n_imm, n_res);
                assert_eq!(&buf_imm[..n_imm], &buf_res[..n_res]);

                let receipt = crate::PhysicalReceipt {
                    ip_packet_len: n_imm as u32 + 20,
                    dont_fragment: true,
                };
                if !with_pmtud {
                    let rec = record.expect("pmtud=None should take offered StreamRecord path");
                    assert!(rec.has_data());
                    imm.submit_immediate_stream(now, rec);
                    // Also check scheduled_deadline matches next_deadline.
                    assert_eq!(imm.scheduled_deadline(), imm.next_deadline());
                } else {
                    assert!(record.is_none(), "pmtud=Some must fall back to general path");
                    let d = imm
                        .can_submit_immediate(now)
                        .expect("scalar non-probe departure should allow immediate submit");
                    imm.submit_immediate_departure(now, d, receipt);
                }

                let mut d_res = res.last_departure.unwrap();
                let count = d_res.payload;
                assert!(!res.accept_reserved_output(now, &mut d_res, 0, count, true).unwrap());
                res.certify_submission(&d_res, 0, count, receipt);

                assert_eq!(imm.snd_nxt, res.snd_nxt);
                assert_eq!(imm.last_sent, res.last_sent);
                assert_eq!(snapshot_timer_fields(&imm), snapshot_timer_fields(&res));
                assert_eq!(imm.next_deadline(), res.next_deadline());
                assert_eq!(
                    imm.rack.has_short_transmission(imm.mss as u32),
                    res.rack.has_short_transmission(res.mss as u32)
                );
                if step == 1 {
                    assert!(
                        imm.rack.has_short_transmission(imm.mss as u32),
                        "short final segment must set RACK short transmission state"
                    );
                }
            }

            // 2) Device refusal after offer (`finish_offered_record`) -> later accept vs release/cancel
            if !with_pmtud {
                let (mut refused_accept, mut baseline) = established_pair(cfg.clone(), 51_000, 61_000);
                refused_accept.write(b"deferred-after-offer").unwrap();
                baseline.write(b"deferred-after-offer").unwrap();
                let mut buf_a = [0u8; 2048];
                let mut buf_b = [0u8; 2048];
                let mut rec = None;
                let na = refused_accept
                    .transmit_offered(3_000, &mut buf_a, &mut rec)
                    .unwrap()
                    .unwrap();
                let nb = baseline
                    .transmit_selected(3_000, &mut buf_b, true)
                    .unwrap()
                    .unwrap();
                assert_eq!(&buf_a[..na], &buf_b[..nb]);
                refused_accept.finish_offered_record(rec.unwrap());
                assert_eq!(refused_accept.last_departure, baseline.last_departure);
                assert_eq!(
                    snapshot_timer_fields(&refused_accept),
                    snapshot_timer_fields(&baseline)
                );

                // Cancel helpers after an offered StreamRecord must return false cleanly (no undo captured).
                assert!(!refused_accept.cancel_reserved_repair());
                assert!(!refused_accept.cancel_reserved_resource(3_010).unwrap());

                // Later acceptance at t = 3_050 matches baseline reservation acceptance identically.
                let mut da = refused_accept.last_departure.unwrap();
                let mut db = baseline.last_departure.unwrap();
                let (pa, pb) = (da.payload, db.payload);
                assert!(!refused_accept.accept_reserved_output(3_050, &mut da, 0, pa, true).unwrap());
                assert!(!baseline.accept_reserved_output(3_050, &mut db, 0, pb, true).unwrap());
                assert_eq!(
                    snapshot_timer_fields(&refused_accept),
                    snapshot_timer_fields(&baseline)
                );

                // With local_refusals = true, transmit_offered falls back to transmit_selected and
                // captures fresh undo so cancel_reserved_resource succeeds cleanly!
                let (mut local_ref, _) = established_pair(cfg.clone(), 52_000, 62_000);
                local_ref.local_refusals = true;
                local_ref.write(b"cancel-me").unwrap();
                let mut rec2 = None;
                let n = local_ref
                    .transmit_offered(3_100, &mut buf_a, &mut rec2)
                    .unwrap()
                    .unwrap();
                assert!(n > 0 && rec2.is_none());
                assert!(local_ref.cancel_reserved_resource(3_110).unwrap());
                assert_eq!(local_ref.flight(), 0);

                // Control FIN after shutdown: transmit_offered falls back and captures ControlUndo,
                // allowing cancel_reserved_unsubmitted to withdraw it cleanly.
                let (mut fin_c, _) = established_pair(cfg.clone(), 53_000, 63_000);
                fin_c.shutdown().unwrap();
                let mut rec3 = None;
                let nf = fin_c
                    .transmit_offered(3_200, &mut buf_a, &mut rec3)
                    .unwrap()
                    .unwrap();
                assert!(nf > 0 && rec3.is_none());
                assert_eq!(fin_c.state(), State::FinWait1);
                assert!(fin_c.cancel_reserved_unsubmitted(3_210).unwrap());
                assert_eq!(fin_c.state(), State::Established);
            }
        }
    }
}
