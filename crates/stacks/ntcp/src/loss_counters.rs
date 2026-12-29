/// An endpoint's loss and retransmission events, cumulative from its
/// creation and never reset, after Linux's SNMP counters (/proc/net/snmp
/// `Tcp`, /proc/net/netstat `TcpExt`). Each is kept on its event, as Linux
/// counts its own: a connection counts what it does, and the endpoint takes
/// the counts at the connection's next refresh, or at its reclaim
/// (`Endpoint::loss_counters`). For administrative reporting.
///
/// A segment counts once it is accepted as (possibly) submitted: direct
/// output once it is encoded, a reservation's segment at
/// `Endpoint::accept_transmit`, and each segment of a group at
/// `Endpoint::accept_transmit_group`. Output certainly not submitted counts
/// nothing.
///
/// When F-RTO (RFC 5682) or D-SACK spurious retransmission detection
/// (RFC 3708) is enabled and confirms a spurious timeout or fast
/// retransmission, ntcp performs RFC 4015 congestion control undo and
/// increments `spurious_rto_undos` (Linux's TCPSpuriousRTOs) or
/// `dsack_undos` (Linux's TCPDSACKUndo); `dsack_received` reports every
/// received D-SACK block regardless of whether undo is enabled.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LossCounters {
    /// Segments sent that carry a retransmitted copy of sequence space (a
    /// SYN or SYN-ACK, payload octets or a FIN) sent before: Linux's
    /// RetransSegs (TCP_MIB_RETRANSSEGS), which also counts each segment
    /// once, each of a TSO aggregate's segments included. A zero-window
    /// probe that repeats an octet already sent counts too, as Linux counts
    /// what it retransmits into a closed window; one that carries no new
    /// octet (an old-sequence ACK) does not. Keepalives do not count.
    pub retransmitted_segments: u64,
    /// Of `retransmitted_segments`, those sent while their connection
    /// recovered from a retransmission timeout: from the timeout until an
    /// ACK covers what was outstanding when it expired (the post-RTO
    /// repairs of RFC 6675 section 5.1, or go-back-N), as
    /// `TransportInfo::loss` reports. Linux sends these in its TCP_CA_Loss
    /// state: its TCPSlowStartRetrans, plus the timer's own resends of the
    /// head, which Linux counts in RetransSegs alone.
    pub timeout_retransmitted_segments: u64,
    /// Retransmission timer expiries that time out the flight, a SYN's or
    /// SYN-ACK's included, each backed-off expiry again: Linux's
    /// TCPTimeouts (LINUX_MIB_TCPTIMEOUTS). An expiry that finds the peer's
    /// window closed only probes it, and one that finds the head sent less
    /// than an RTO ago only rearms; neither counts, as Linux counts neither
    /// its zero-window expiry nor a timer not yet due.
    pub timeouts: u64,
    /// Of `timeouts`, those outside any recovery after a duplicate ACK had come for the present
    /// SND.UNA, on a connection without SACK: Linux's TCPRenoFailures
    /// (LINUX_MIB_TCPRENOFAILURES). There may have been three or more: right after a recovery they
    /// start no new one (RFC 6582 section 3.2).
    ///
    /// A timeout counts in at most one of this and the next four. If it counts in none, neither a
    /// duplicate ACK for SND.UNA nor a SACK block had come, or none that counts: with SACK agreed,
    /// a duplicate ACK without a block doesn't, as in Linux, nor does a block that ntcp can't use.
    /// While a connection is parked between fast path and stack, only the second timeout in a row
    /// and later ones are told apart.
    ///
    /// Linux looks at the state only at the first expiry of a series, ntcp at each. And without
    /// SACK, Linux leaves a recovery only once something beyond its end is acknowledged. Until then
    /// it counts TCPLossFailures or TCPRenoRecoveryFail, where ntcp counts here or nowhere.
    pub reno_failures: u64,
    /// Of `timeouts`, those outside any recovery with a SACK block above SND.UNA: Linux's
    /// TCPSackFailures (LINUX_MIB_TCPSACKFAILURES).
    pub sack_failures: u64,
    /// Of `timeouts`, those in a recovery that `reno_recoveries` counts: Linux's TCPRenoRecoveryFail
    /// (LINUX_MIB_TCPRENORECOVERYFAIL).
    pub reno_recovery_failures: u64,
    /// Of `timeouts`, those in a recovery that `sack_recoveries` counts: Linux's TCPSackRecoveryFail
    /// (LINUX_MIB_TCPSACKRECOVERYFAIL).
    pub sack_recovery_failures: u64,
    /// Of `timeouts`, those while the connection still recovered from an earlier one (what
    /// `TransportInfo::loss` reports), each backed-off expiry included: Linux's TCPLossFailures
    /// (LINUX_MIB_TCPLOSSFAILURES).
    pub loss_failures: u64,
    /// Tail loss probes sent (RFC 8985 section 7), of new data or
    /// retransmitting the highest segment: Linux's TCPLossProbes
    /// (LINUX_MIB_TCPLOSSPROBES). A retransmitting probe also counts in
    /// `retransmitted_segments`.
    pub loss_probes: u64,
    /// ACKs showing that a retransmitting loss probe repaired a loss: they
    /// acknowledge beyond the probe without a D-SACK for it (RFC 8985
    /// section 7.4.2): Linux's TCPLossProbeRecovery
    /// (LINUX_MIB_TCPLOSSPROBERECOVERY).
    pub loss_probe_recoveries: u64,
    /// Entries into SACK-based loss recovery (RFC 6675, or RFC 8985 RACK):
    /// Linux's TCPSackRecovery (LINUX_MIB_TCPSACKRECOVERY), which counts
    /// its entries into the Recovery state on a SACK connection.
    pub sack_recoveries: u64,
    /// Entries into fast recovery on the third duplicate ACK without SACK
    /// evidence (RFC 6582 NewReno): Linux's TCPRenoRecovery
    /// (LINUX_MIB_TCPRENORECOVERY). With SACK agreed none counts here, as in
    /// Linux: duplicate ACKs without a SACK block start no recovery.
    pub reno_recoveries: u64,
    /// ACKs on a connection using SACK whose first SACK block reports
    /// duplicate data (a D-SACK, RFC 2883): below the ACK, or within the
    /// second block: Linux's
    /// TCPDSACKRecv plus TCPDSACKOfoRecv (LINUX_MIB_TCPDSACKRECV,
    /// LINUX_MIB_TCPDSACKOFORECV). A D-SACK after a retransmission shows
    /// the retransmission, or its original, spurious.
    pub dsack_received: u64,
    /// Segments without data that were refused for their sequence number and not answered, because
    /// another such answer went out less than 500 ms before: Linux's TCPACKSkippedSeq
    /// (LINUX_MIB_TCPACKSKIPPEDSEQ). Many of them are the sign of an ACK loop. In TIME-WAIT, which
    /// Linux counts apart (TCPACKSkippedTimeWait), also those refused for their ACK.
    pub acks_skipped_seq: u64,
    /// The same for segments refused for an old timestamp (RFC 7323 PAWS): Linux's TCPACKSkippedPAWS
    /// (LINUX_MIB_TCPACKSKIPPEDPAWS).
    pub acks_skipped_paws: u64,
    /// Congestion control undos performed after F-RTO (RFC 5682 §2/§3)
    /// detected a spurious retransmission timeout and RFC 4015 §3 Step 9
    /// restored congestion state: Linux's TCPSpuriousRTOs
    /// (LINUX_MIB_TCPSPURIOUSRTOS).
    pub spurious_rto_undos: u64,
    /// Congestion control undos performed after D-SACK evidence (RFC 3708 §3)
    /// confirmed every retransmission in a recovery window was spurious and
    /// RFC 4015 §3 Step 9 restored congestion state: Linux's TCPDSACKUndo
    /// (LINUX_MIB_TCPDSACKUNDO).
    pub dsack_undos: u64,
}

impl LossCounters {
    /// Whether nothing was counted. What is part of another counter needs no look.
    pub(crate) fn is_empty(&self) -> bool {
        self.retransmitted_segments | self.timeouts | self.loss_probes | self.loss_probe_recoveries
            | self.sack_recoveries | self.reno_recoveries | self.dsack_received | self.acks_skipped_seq
            | self.acks_skipped_paws | self.spurious_rto_undos | self.dsack_undos == 0
    }

    pub(crate) fn add(&mut self, other: LossCounters) {
        self.retransmitted_segments += other.retransmitted_segments;
        self.timeout_retransmitted_segments += other.timeout_retransmitted_segments;
        self.timeouts += other.timeouts;
        self.reno_failures += other.reno_failures;
        self.sack_failures += other.sack_failures;
        self.reno_recovery_failures += other.reno_recovery_failures;
        self.sack_recovery_failures += other.sack_recovery_failures;
        self.loss_failures += other.loss_failures;
        self.loss_probes += other.loss_probes;
        self.loss_probe_recoveries += other.loss_probe_recoveries;
        self.sack_recoveries += other.sack_recoveries;
        self.reno_recoveries += other.reno_recoveries;
        self.dsack_received += other.dsack_received;
        self.acks_skipped_seq += other.acks_skipped_seq;
        self.acks_skipped_paws += other.acks_skipped_paws;
        self.spurious_rto_undos += other.spurious_rto_undos;
        self.dsack_undos += other.dsack_undos;
    }
}
