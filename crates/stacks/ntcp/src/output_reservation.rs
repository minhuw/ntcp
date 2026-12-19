use alloc::vec::Vec;
use ntcp_buffer::{ChunkArena, ChunkRef, ChunkSlice, PayloadSlice, TxPart};

use crate::{
    EndpointError, Error, Instant, Transmit,
    seq::Seq,
    tx_pool::{TxPartsBuf, TxPool},
    wire,
};

pub(crate) const RESERVATION_INITIAL_PARTS: usize = 16;

pub(crate) enum OwnedTxPart {
    Chunk { chunk: ChunkRef, offset: u32, len: u32 },
    Shared(crate::Payload),
}

impl OwnedTxPart {
    #[inline]
    pub(crate) fn len(&self) -> usize {
        match self { Self::Chunk { len, .. } => *len as usize, Self::Shared(p) => p.len() }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Departure {
    pub data_ack: bool,
    pub defer_push: bool,
    pub fresh_data: bool,
    pub deferred_fresh: bool,
    pub segmentation: Option<TransmitSegmentation>,
    pub selected_at: Instant,
    pub start: u32,
    pub payload: usize,
    pub stream: bool,
    pub syn: bool,
    pub syn_timestamp: Option<u32>,
    pub simultaneous_response: bool,
    pub fast_open_option: bool,
    pub received_syn_data_acked: bool,
    pub fin: bool,
    pub rto: bool,
    pub rto_head: bool,
    pub prior_rto_deadline: Option<Instant>,
    pub tlp: bool,
    pub loss_probe: bool,
    pub timeout_recovery: bool,
    pub persist: bool,
    pub keepalive: bool,
    pub shrink: bool,
    pub unanswered: bool,
    pub retransmission: bool,
    pub track_retrans_undo: bool,
    pub track_tlp_undo: bool,
    pub fin_retransmission: bool,
    pub ptb_repair: bool,
    pub repaired_fragment: bool,
    pub fragment_fin: bool,
    pub frto_probe: bool,
    pub tcp_header_len: u8,
    pub bypass: bool,
    pub interval: Option<u128>,
    pub initial_burst: bool,
    pub legacy_rate: Option<(u64, u32)>,
    pub accecn_option: Option<wire::AccEcnOption>,
    pub accecn_third_ack: bool,
    pub accecn_ce_acked: u8,
}

/// Compute the TCP sequence range `[start, end)` for a committed wire segment,
/// shared by both `Pmtud::sent()` recording and `certify_submission()` ACK auth.
#[inline]
pub(crate) fn segment_seq_range(
    fragment_seq: Seq,
    payload_len: usize,
    final_tcp_flags: u8,
) -> (Seq, Seq) {
    let seq_len = payload_len as u32
        + u32::from(final_tcp_flags & wire::SYN != 0)
        + u32::from(final_tcp_flags & wire::FIN != 0);
    (fragment_seq, fragment_seq.wrapping_add(seq_len))
}

impl Departure {
    #[inline]
    pub(crate) fn segment_range(
        &self,
        offset: usize,
        count: usize,
        carries_fin: bool,
    ) -> (Seq, Seq) {
        if self.segmentation.is_some()
            || self.deferred_fresh
            || self.repaired_fragment
            || self.frto_probe
        {
            let carries_syn = self.syn && offset == 0;
            let fragment_seq = if carries_syn {
                Seq(self.start)
            } else {
                Seq(self.start).wrapping_add(u32::from(self.syn) + offset as u32)
            };
            let final_flags = (if carries_syn { wire::SYN } else { 0 })
                | (if carries_fin { wire::FIN } else { 0 });
            segment_seq_range(fragment_seq, count, final_flags)
        } else {
            let final_flags =
                (if self.syn { wire::SYN } else { 0 }) | (if self.fin { wire::FIN } else { 0 });
            segment_seq_range(Seq(self.start), self.payload, final_flags)
        }
    }

    #[inline]
    pub(crate) fn submitted_range(&self, offset: usize, count: usize) -> (Seq, Seq) {
        let carries_fin = if self.repaired_fragment && self.segmentation.is_none() {
            self.fragment_fin
        } else {
            self.fin && offset.saturating_add(count) == self.payload
        };
        self.segment_range(offset, count, carries_fin)
    }
}

/// Opt-in bounds for immutable fresh-data reservations, not wire packet sizes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GsoLimits {
    pub max_bytes: usize,
    pub max_segments: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransmitSegmentation {
    pub payload_len: usize,
    pub segment_payload_len: usize,
    pub tcp_header_len: usize,
    pub terminal_flags: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransmitGroupLimits {
    pub max_bytes: usize,
    pub max_segments: usize,
    pub allow_psh: bool,
    pub allow_cwr: bool,
    pub allow_options: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransmitGroup(pub(crate) TransmitAttempt);

pub struct TransmitGroupView<'a> {
    pub packet: Transmit,
    pub header: wire::Header,
    pub options: &'a [u8],
    pub payload_len: usize,
    pub segment_payload_len: usize,
    pub segment_count: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct PreparedGroup {
    pub token: TransmitGroup,
    pub segments: usize,
    pub bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransmitAttempt {
    pub(crate) ordinal: core::num::NonZeroU64,
    pub(crate) reservation: usize,
}

pub(crate) struct OutputReservation {
    pub index: usize,
    pub packet_bytes: usize,
    pub header: [u8; 64],
    pub header_len: usize,
    pub inline_payload_len: usize,
    pub parts: Vec<OwnedTxPart>,
    pub shared: Vec<crate::Payload>,
    shared_header: Option<wire::Header>,
    shared_option_len: usize,
    pub gso: Option<GsoLimits>,
    pub current: Option<ReservedOutput>,
    pub ordinal: u64,
    pub checksum_partial: bool,
}

pub(crate) struct ReservedOutput {
    pub emitted_packet: Option<Transmit>,
    pub packet: Transmit,
    pub attempt: Option<TransmitAttempt>,
    pub group: Option<PreparedGroup>,
    pub abandon_attempt: TransmitAttempt,
    pub offset: usize,
    pub sacks: usize,
    pub emitted_bytes: usize,
    pub emitted_header_len: usize,
    pub emitted_sacks: usize,
    pub finished: bool,
    pub repaired: bool,
    pub restamped: bool,
    pub departure: Option<Departure>,
    pub probe: bool,
    pub zone: Option<ntcp_path::LinkId>,
    pub undeliverable: bool,
}

impl ReservedOutput {
    fn captured(packet: Transmit, attempt: TransmitAttempt, emitted_bytes: usize, emitted_header_len: usize) -> Self {
        Self {
            emitted_packet: None, packet, attempt: Some(attempt), group: None,
            abandon_attempt: attempt, offset: 0, sacks: 0, emitted_bytes, emitted_header_len,
            emitted_sacks: 0, finished: true, repaired: false, restamped: false,
            departure: None, probe: false, zone: None, undeliverable: false,
        }
    }

    pub(crate) fn emitted(&self) -> &Transmit {
        self.emitted_packet.as_ref().unwrap_or(&self.packet)
    }

    fn finish_fragment(
        &mut self,
        count: usize,
        emitted_header_len: usize,
        emitted_sacks: usize,
        finished: bool,
        total_len: usize,
        tx_timestamp: Option<crate::TxTimestampToken>,
    ) -> Transmit {
        self.emitted_bytes = count;
        self.emitted_header_len = emitted_header_len;
        self.emitted_sacks = emitted_sacks;
        self.finished = finished;
        let packet = Transmit {
            len: total_len, tx_timestamp,
            ecn: if count == 0 { 0 } else { self.packet.ecn },
            ..self.packet
        };
        self.emitted_packet = Some(packet);
        packet
    }
}

fn parts_len(parts: &[OwnedTxPart]) -> usize { parts.iter().map(OwnedTxPart::len).sum() }

fn collect_parts_from<'a>(parts: &'a [OwnedTxPart], arena: &'a ChunkArena, offset: usize, count: usize, out: &mut TxPartsBuf<'a>) {
    if count == 0 { return; }
    let (mut skip, mut rem) = (offset, count);
    for part in parts {
        let len = part.len();
        if skip >= len { skip -= len; continue; }
        let take = (len - skip).min(rem);
        match part {
            OwnedTxPart::Chunk { chunk, offset: coff, .. } => {
                let s = *coff as usize + skip;
                out.push_merged(TxPart::Chunk(ChunkSlice::new(arena.get(chunk), s..s + take).expect("reserved chunk slice")));
            }
            OwnedTxPart::Shared(p) => {
                out.push_merged(TxPart::Shared(PayloadSlice::new(p, skip..skip + take).expect("reserved shared slice")));
            }
        }
        rem -= take;
        skip = 0;
        if rem == 0 { break; }
    }
    debug_assert_eq!(rem, 0);
}

fn is_dsack_first(sacks: &[Option<(u32, u32)>; 4], blocks: usize, ack_num: u32) -> bool {
    if blocks == 0 {
        return false;
    }
    let Some((l, rt)) = sacks[0] else {
        return false;
    };
    if Seq(ack_num).after(Seq(l)) {
        return true;
    }
    if blocks >= 2
        && let Some((ol, or)) = sacks[1]
    {
        let contained =
            l.wrapping_sub(ol) < or.wrapping_sub(ol) && rt.wrapping_sub(ol) <= or.wrapping_sub(ol);
        if contained && l.wrapping_sub(ack_num) < 1 << 31 {
            return true;
        }
    }
    false
}

fn pack_sack_options(
    set: &mut wire::Options,
    options: &mut [u8; 40],
    sacks: &[Option<(u32, u32)>; 4],
    blocks: usize,
    already_sent_sacks: usize,
    option_budget: usize,
    ack_num: u32,
) -> (usize, usize, usize) {
    let remaining_sacks = blocks - already_sent_sacks;
    set.sack_blocks = [None; 4];
    let mut emit = 0usize;
    let mut omit = 0usize;
    let mut first = already_sent_sacks;
    if remaining_sacks != 0 {
        let base_used = wire::write_options(set, options);
        let room = option_budget.saturating_sub(base_used + 4) / 8;
        emit = remaining_sacks.min(room);
        if already_sent_sacks == 0 && blocks >= 2 && emit < 2 {
            let ((l, rt), (ol, or)) = (sacks[0].unwrap(), sacks[1].unwrap());
            let contained = l.wrapping_sub(ol) < or.wrapping_sub(ol)
                && rt.wrapping_sub(ol) <= or.wrapping_sub(ol);
            if contained && l.wrapping_sub(ack_num) < 1 << 31 {
                (omit, first, emit) = (1, 1, (remaining_sacks - 1).min(room));
            }
        }
        set.sack_blocks[..emit].copy_from_slice(&sacks[first..first + emit]);
    }
    (wire::write_options(set, options), emit, omit)
}

fn adjust_fragment_header(
    header: &mut wire::Header,
    offset: usize,
    count: usize,
    finished: bool,
    preserve_cwr: bool,
) {
    header.sequence = header.sequence.wrapping_add(offset as u32);
    if !finished { header.flags &= !(wire::FIN | wire::PSH); }
    if !preserve_cwr && ((count == 0 && header.flags & wire::SYN == 0) || offset != 0) {
        header.flags &= !wire::CWR;
    }
    if header.flags & wire::URG != 0 {
        header.urgent_pointer = header.urgent_pointer.saturating_sub(offset.min(u16::MAX as usize) as u16);
        if header.urgent_pointer == 0 { header.flags &= !wire::URG; }
    }
}

impl OutputReservation {
    pub fn new() -> Self {
        Self {
            index: 0, packet_bytes: usize::MAX, header: [0; 64], header_len: 0, inline_payload_len: 0,
            parts: Vec::new(), shared: Vec::new(), shared_header: None, shared_option_len: 0,
            gso: None, current: None, ordinal: 0, checksum_partial: false,
        }
    }

    pub fn next_ordinal(&self) -> Result<core::num::NonZeroU64, Error> {
        self.ordinal.checked_add(1).and_then(core::num::NonZeroU64::new).ok_or(Error::InvalidArgument)
    }

    pub fn token(&mut self) -> Result<TransmitAttempt, Error> {
        let next = self.next_ordinal()?;
        self.ordinal = next.get();
        Ok(TransmitAttempt { ordinal: next, reservation: self.index })
    }

    pub fn clear(&mut self, pool: &mut TxPool) {
        for part in self.parts.drain(..) {
            if let OwnedTxPart::Chunk { chunk, .. } = part { pool.release(chunk); }
        }
        (self.header_len, self.inline_payload_len, self.current, self.shared_header) = (0, 0, None, None);
        self.shared.clear();
    }

    pub fn is_shared(&self) -> bool { self.shared_header.is_some() }
    pub fn parts_len(&self) -> usize { parts_len(&self.parts) }

    pub fn collect_parts<'a>(&'a self, arena: &'a ChunkArena, offset: usize, count: usize, out: &mut TxPartsBuf<'a>) {
        collect_parts_from(&self.parts, arena, offset, count, out);
    }

    pub fn capture_shared(
        &mut self,
        pool: &mut TxPool,
        packet: &Transmit,
        header: &[u8],
        payload: &[crate::Payload],
        attempt: TransmitAttempt,
    ) -> Result<(), EndpointError> {
        let length = payload.iter().try_fold(0usize, |n, p| n.checked_add(p.len())).ok_or(Error::InvalidArgument)?;
        let n = packet.len.checked_sub(length).ok_or(Error::InvalidArgument)?;
        if !(20..=60).contains(&n) || n > header.len() || payload.len() > self.shared.capacity() {
            return Err(Error::InvalidArgument.into());
        }
        self.clear(pool);
        self.header[..n].copy_from_slice(&header[..n]);
        self.header_len = n;
        self.shared.extend(payload.iter().cloned());
        let word = |at| u16::from_be_bytes(header[at..at + 2].try_into().unwrap());
        let seq = |at| u32::from_be_bytes(header[at..at + 4].try_into().unwrap());
        self.shared_header = Some(wire::Header {
            source_port: word(0), destination_port: word(2), sequence: seq(4), acknowledgment: seq(8),
            flags: header[13], ae: (header[12] & wire::AE_BIT) != 0, window: word(14), urgent_pointer: word(18),
        });
        self.shared_option_len = n - 20;
        self.current = Some(ReservedOutput::captured(*packet, attempt, length, n));
        Ok(())
    }

    pub fn fragment_shared(
        &mut self,
        limit: usize,
        out: &mut [u8],
        payload: &mut Vec<crate::Payload>,
        tsval: u32,
        preserve_cwr: bool,
    ) -> Result<Transmit, EndpointError> {
        payload.clear();
        let r = self.current.as_mut().ok_or(Error::InvalidState)?;
        let mut header = self.shared_header.ok_or(Error::InvalidState)?;
        let limit = limit.min(out.len());
        if limit < 21 || payload.capacity() == 0 {
            return Err(EndpointError::ReservationMtuTooSmall);
        }
        let orig_header_len = 20 + self.shared_option_len;
        let mut set = wire::parse_unchecked(r.packet.ip, &self.header[..orig_header_len])
            .map_err(Error::Wire)?
            .options;
        restamp(r, header.flags, &mut set, tsval);
        if r.offset != 0 || r.sacks != 0 {
            set.accecn = None;
        }
        let sacks = core::mem::take(&mut set.sack_blocks);
        let blocks = sacks.iter().map_while(|b| *b).count();
        // Repeat normal template SACK blocks on every shared fragment that has room;
        // omit only a leading one-shot D-SACK block after the first fragment (RFC 2883 §3).
        let start_sack = usize::from(r.offset != 0 && is_dsack_first(&sacks, blocks, header.acknowledgment));
        let remaining_sacks = blocks - start_sack;
        let payload_option_budget = limit.saturating_sub(21).min(40) & !3;
        let mut options = [0; 40];
        let (mut used, mut emitted_sacks, _) = pack_sack_options(
            &mut set,
            &mut options,
            &sacks,
            blocks,
            start_sack,
            payload_option_budget,
            header.acknowledgment,
        );
        // AccECN option is optional (RFC 9768 §3.2.3.3): drop it first under MTU
        // shrink so SACK blocks and payload fit instead of aborting.
        if set.accecn.is_some()
            && (used > payload_option_budget
                || (remaining_sacks != 0 && emitted_sacks < remaining_sacks.min(2)))
        {
            set.accecn = None;
            (used, emitted_sacks, _) = pack_sack_options(
                &mut set,
                &mut options,
                &sacks,
                blocks,
                start_sack,
                payload_option_budget,
                header.acknowledgment,
            );
        }
        let _ = emitted_sacks;
        let header_len = 20 + used;
        if limit <= header_len || out.len() < header_len {
            return Err(EndpointError::ReservationMtuTooSmall);
        }
        if let Some(d) = &mut r.departure {
            if r.offset == 0 && r.sacks == 0 {
                d.accecn_option = set.accecn;
            }
            d.tcp_header_len = header_len as u8;
            d.repaired_fragment = true;
        }
        let (total, max, mut count, mut skip) = (
            self.shared.iter().map(crate::Payload::len).sum::<usize>(),
            limit - header_len,
            0,
            r.offset,
        );
        for part in &self.shared {
            if skip >= part.len() { skip -= part.len(); continue; }
            let n = (part.len() - skip).min(max - count);
            payload.push(part.slice(skip..skip + n).unwrap());
            count += n;
            skip = 0;
            if count == max || payload.len() == payload.capacity() { break; }
        }
        let finished = r.offset + count == total;
        if let Some(d) = &mut r.departure {
            d.fragment_fin = d.fin && finished;
        }
        adjust_fragment_header(&mut header, r.offset, count, finished, preserve_cwr);
        let n = wire::encode_shared_with(r.packet.ip, header, &options[..used], payload, out, self.checksum_partial)
            .map_err(Error::Wire)?;
        Ok(r.finish_fragment(count, n, 0, finished, n + count, None))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn capture_parts(
        &mut self,
        pool: &mut TxPool,
        packet: &Transmit,
        header: &[u8],
        inline_payload: &[u8],
        payload_len: usize,
        attempt: TransmitAttempt,
        fill_parts: impl FnOnce(&mut TxPool, &mut Vec<OwnedTxPart>),
    ) {
        debug_assert!(header.len() + inline_payload.len() <= self.header.len() && inline_payload.len() <= 1);
        self.clear(pool);
        self.header[..header.len()].copy_from_slice(header);
        self.header_len = header.len();
        if !inline_payload.is_empty() {
            self.header[header.len()..header.len() + inline_payload.len()].copy_from_slice(inline_payload);
            self.inline_payload_len = inline_payload.len();
        }
        fill_parts(pool, &mut self.parts);
        debug_assert_eq!(if self.inline_payload_len != 0 { self.inline_payload_len } else { self.parts_len() }, payload_len);
        self.current = Some(ReservedOutput::captured(*packet, attempt, payload_len, header.len() + inline_payload.len()));
    }

    #[cfg(test)]
    pub(crate) fn capture_bytes_for_test(&mut self, pool: &mut TxPool, packet: &Transmit, bytes: &[u8], attempt: TransmitAttempt) {
        let hdr_len = usize::from(bytes[12] >> 4) * 4;
        let payload = &bytes[hdr_len..packet.len];
        self.capture_parts(pool, packet, &bytes[..hdr_len], &[], payload.len(), attempt, |_, parts| {
            if !payload.is_empty() { parts.push(OwnedTxPart::Shared(crate::Payload::new(payload.to_vec()))); }
        });
    }

    #[cfg(test)]
    pub fn fragment(
        &mut self,
        arena: &ChunkArena,
        limit: usize,
        out: &mut [u8],
        gather: bool,
        tsval: u32,
    ) -> Result<Transmit, EndpointError> {
        self.fragment_with(arena, limit, out, gather, tsval, false)
    }

    pub fn fragment_with(
        &mut self,
        arena: &ChunkArena,
        limit: usize,
        out: &mut [u8],
        gather: bool,
        tsval: u32,
        preserve_cwr: bool,
    ) -> Result<Transmit, EndpointError> {
        if self.is_shared() { return Err(Error::InvalidArgument.into()); }
        let limit = limit.min(self.packet_bytes);
        if limit < 20 { return Err(EndpointError::ReservationMtuTooSmall); }
        let r = self.current.as_mut().unwrap();
        let original = wire::parse_unchecked(r.packet.ip, &self.header[..self.header_len]).map_err(Error::Wire)?;
        let segmentation = r.departure.and_then(|d| d.segmentation);
        let total_payload = if self.inline_payload_len != 0 { self.inline_payload_len } else { parts_len(&self.parts) };
        if original.header.flags & wire::SYN != 0
            && r.packet.len > limit
            && (total_payload != 0
                || (original.options.accecn.is_none() && original.options.fast_open.is_none()))
        {
            return Err(EndpointError::ReservationMtuTooSmall);
        }
        let mut header = original.header;
        if let Some(s) = segmentation { header.flags = s.terminal_flags; }
        let (option_budget, mut options) = (limit.saturating_sub(20).min(40) & !3, [0; 40]);
        let (mut emitted_sacks, mut omitted_sacks, mut remaining_sacks, mut rewritten) = (0, 0, 0, false);
        let mut restamped_template = [0u8; 40];
        let mut restamped_template_len = 0usize;
        let used = if segmentation.is_some() {
            let needs_payload = r.offset < total_payload;
            let orig_len = original.raw_options.len();
            let orig_fits = orig_len <= option_budget && (!needs_payload || limit > 20 + orig_len);
            if orig_fits && (r.offset == 0 || original.options.accecn.is_none()) {
                if r.offset == 0 {
                    let mut set = original.options;
                    rewritten = restamp(r, header.flags, &mut set, tsval);
                    let u = wire::write_options(&set, &mut options);
                    debug_assert_eq!(u, orig_len);
                    if rewritten {
                        restamped_template[..u].copy_from_slice(&options[..u]);
                        restamped_template_len = u;
                    }
                    if let Some(d) = &mut r.departure {
                        d.accecn_option = set.accecn;
                    }
                    u
                } else {
                    options[..orig_len].copy_from_slice(original.raw_options);
                    orig_len
                }
            } else {
                // GSO MTU-shrink repair: drop optional AccECN first, then trim SACK blocks
                // so payload always makes progress instead of returning ReservationMtuTooSmall.
                let mut set = original.options;
                if r.offset == 0 {
                    rewritten = restamp(r, header.flags, &mut set, tsval);
                    if rewritten {
                        // Persist updated TSval into the full template options (before
                        // trimming AccECN/SACK) so every subsequent GSO segment carries
                        // the exact monotonic TSval and valid template length.
                        restamped_template_len = wire::write_options(&set, &mut restamped_template);
                        debug_assert_eq!(restamped_template_len, orig_len);
                    }
                }
                if r.offset != 0 || !orig_fits {
                    set.accecn = None;
                }
                let sacks = core::mem::take(&mut set.sack_blocks);
                let blocks = sacks.iter().map_while(|b| *b).count();
                let gso_opt_budget = if needs_payload {
                    limit.saturating_sub(21).min(40) & !3
                } else {
                    option_budget
                };
                let (u, _, _) = pack_sack_options(
                    &mut set,
                    &mut options,
                    &sacks,
                    blocks,
                    0,
                    gso_opt_budget,
                    header.acknowledgment,
                );
                if r.offset == 0
                    && let Some(d) = &mut r.departure
                {
                    d.accecn_option = set.accecn;
                }
                if u > option_budget {
                    return Err(EndpointError::ReservationMtuTooSmall);
                }
                u
            }
        } else {
            let mut set = original.options;
            restamp(r, header.flags, &mut set, tsval);
            if r.offset != 0 || r.sacks != 0 {
                set.accecn = None;
            }
            let sacks = core::mem::take(&mut set.sack_blocks);
            let blocks = sacks.iter().map_while(|b| *b).count();
            remaining_sacks = blocks - r.sacks;
            let (mut u, mut emit, mut omit) = pack_sack_options(
                &mut set,
                &mut options,
                &sacks,
                blocks,
                r.sacks,
                option_budget,
                header.acknowledgment,
            );
            // AccECN option is optional (RFC 9768 §3.2.3.3): drop it first under MTU
            // shrink so SACK blocks and minimum payload fit instead of aborting.
            let needs_payload = r.offset < total_payload;
            if set.accecn.is_some()
                && (u > option_budget
                    || (remaining_sacks != 0 && emit < remaining_sacks.min(2))
                    || (needs_payload && limit.saturating_sub(20 + u) == 0))
            {
                set.accecn = None;
                (u, emit, omit) = pack_sack_options(
                    &mut set,
                    &mut options,
                    &sacks,
                    blocks,
                    r.sacks,
                    option_budget,
                    header.acknowledgment,
                );
            }
            if u > option_budget
                && original.header.flags & wire::SYN != 0
                && total_payload == 0
                && set.fast_open.is_some()
            {
                set.fast_open = None;
                (u, emit, omit) = pack_sack_options(
                    &mut set,
                    &mut options,
                    &sacks,
                    blocks,
                    r.sacks,
                    option_budget,
                    header.acknowledgment,
                );
            }
            if r.offset == 0 && r.sacks == 0
                && let Some(d) = &mut r.departure
            {
                d.accecn_option = set.accecn;
            }
            emitted_sacks = emit;
            omitted_sacks = omit;
            if u > option_budget || (remaining_sacks != omitted_sacks && emitted_sacks == 0) {
                return Err(EndpointError::ReservationMtuTooSmall);
            }
            u
        };
        let count = total_payload.saturating_sub(r.offset)
            .min(limit.saturating_sub(20 + used))
            .min(segmentation.map_or(usize::MAX, |s| s.segment_payload_len));
        if count == 0 && r.offset < total_payload && emitted_sacks == 0 {
            return Err(EndpointError::ReservationMtuTooSmall);
        }
        let finished = r.offset + count == total_payload && omitted_sacks + emitted_sacks == remaining_sacks;
        adjust_fragment_header(&mut header, r.offset, count, finished, preserve_cwr);
        let header_len = 20 + used;
        let written = if self.inline_payload_len != 0 {
            let inline = &self.header[self.header_len + r.offset..self.header_len + r.offset + count];
            wire::encode_with(r.packet.ip, header, &options[..used], inline, out, self.checksum_partial)
                .map_err(Error::Wire)?
        } else {
            let mut parts = TxPartsBuf::new();
            if count != 0 && (!self.checksum_partial || gather) {
                collect_parts_from(&self.parts, arena, r.offset, count, &mut parts);
            }
            wire::encode_parts_with(r.packet.ip, header, &options[..used], parts.as_slice(), count, out, self.checksum_partial, gather)
                .map_err(Error::Wire)?
        };
        debug_assert_eq!(written, if gather || self.inline_payload_len != 0 { header_len + count } else { header_len });
        if rewritten {
            self.header[20..20 + restamped_template_len]
                .copy_from_slice(&restamped_template[..restamped_template_len]);
        }
        if let Some(d) = &mut r.departure {
            d.tcp_header_len = header_len as u8;
            d.repaired_fragment = true;
            d.fragment_fin = d.fin && finished;
        }
        let ts = segmentation.and(r.packet.tx_timestamp).map(|t| t.part(r.offset, count));
        let eh = header_len + if self.inline_payload_len != 0 { count } else { 0 };
        Ok(r.finish_fragment(count, eh, omitted_sacks + emitted_sacks, finished, header_len + count, ts))
    }
}

fn restamp(r: &mut ReservedOutput, flags: u8, options: &mut wire::Options, tsval: u32) -> bool {
    if flags & wire::RST == 0 && let Some((value, _)) = &mut options.timestamps && *value != tsval {
        *value = tsval;
        if let Some(d) = &mut r.departure { d.syn_timestamp = Some(tsval); }
        r.restamped = true;
        return true;
    }
    false
}
