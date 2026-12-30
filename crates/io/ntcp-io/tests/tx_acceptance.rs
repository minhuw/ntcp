use ntcp_io::*;
use std::{io, num::NonZeroU16};

const FLAGS: FastPathTxFlags = FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: false };

#[test]
fn data_preserves_the_core_key_and_checks_both_widths() {
    let absolute_start = (7_u64 << 32) + 90;
    assert_eq!(
        TxToken::data(65_536, u64::MAX, absolute_start, 65_535),
        TxToken::Data { core_index: 65_536, core_generation: u64::MAX, absolute_start, payload_len: NonZeroU16::MAX }
    );
    assert_eq!(TxToken::data(1, 2, 3, 0), TxToken::Invalid);
    assert_eq!(TxToken::data(1, 2, 3, 65_536), TxToken::Invalid);
    #[cfg(target_pointer_width = "64")]
    assert_eq!(TxToken::data(1 << 32, 2, 3, 1), TxToken::Invalid);
}

#[test]
fn exclusive_end_can_equal_u64_max_but_cannot_wrap() {
    let direct = |absolute_start| TxToken::Data {
        core_index: 1,
        core_generation: 2,
        absolute_start,
        payload_len: NonZeroU16::new(6).unwrap(),
    };
    let last = u64::MAX - 6;
    assert_eq!(TxToken::data(1, 2, last, 6), direct(last));
    assert!(!direct(last).invalidates_recording());
    assert_eq!(TxToken::data(1, 2, last + 1, 6), TxToken::Invalid);
    assert!(direct(last + 1).invalidates_recording());
}

struct Plain;

impl PacketIo for Plain {
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ethernet
    }
    fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        unreachable!()
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        assert_eq!(packet, b"raw");
        Ok(TxOutcome::WouldBlock)
    }
    fn transmit_packet(&mut self, packet: &TxPacket<'_>, request: TransmitRequest) -> Result<TxOutcome, TransmitError> {
        assert_eq!(packet.header, b"header");
        assert_eq!(request, tso());
        Err(TransmitError::InvalidInput)
    }
    fn transmit_fast_path_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
    ) -> Result<TxOutcome, TransmitError> {
        assert_eq!((header, payload, flags), (&b"h"[..], &b"abc"[..], FLAGS));
        Ok(TxOutcome::Rejected)
    }
    fn transmit_fast_path_in_place_staged(
        &mut self,
        len: usize,
        flags: FastPathTxFlags,
        write: impl FnOnce(&mut [u8]),
    ) -> Result<TxOutcome, TransmitError> {
        assert_eq!((len, flags), (4, FLAGS));
        let mut frame = [0; 4];
        write(&mut frame);
        assert_eq!(&frame, b"habc");
        Ok(TxOutcome::Submitted)
    }
}

fn tso() -> TransmitRequest {
    TransmitRequest { segmentation: Some(TcpSegmentationRequest { segment_payload_len: 2 }), ..Default::default() }
}

#[test]
fn unsupported_recorder_preserves_each_backend_method_and_result() {
    let mut io = Plain;
    let token = TxToken::data(5, 6, 7, 3);
    let packet = TxPacket { header: b"header", payload: &[] };
    let backend: &mut dyn PacketIo = &mut io;
    assert_eq!(backend.tx_acceptance_position(), None);
    assert_eq!(backend.transmit_tagged(b"raw", TxToken::Control).unwrap(), TxOutcome::WouldBlock);
    assert!(matches!(backend.transmit_packet_tagged(&packet, tso(), token), Err(TransmitError::InvalidInput)));
    assert_eq!(backend.transmit_fast_path_copy_staged_tagged(b"h", b"abc", FLAGS, token).unwrap(), TxOutcome::Rejected);
    assert_eq!(
        io.transmit_fast_path_in_place_staged_tagged(4, FLAGS, token, |out| out.copy_from_slice(b"habc")).unwrap(),
        TxOutcome::Submitted
    );
}

#[derive(Default)]
struct Stage {
    blocked: bool,
    packet_calls: Vec<(TransmitRequest, TxToken)>,
    staged: Vec<TxToken>,
    budget: usize,
    accepted: Vec<TxToken>,
    lost: bool,
}

impl Stage {
    fn append(&mut self, token: TxToken) -> TxOutcome {
        if self.blocked {
            return TxOutcome::WouldBlock;
        }
        self.lost |= token.invalidates_recording();
        self.staged.push(token);
        TxOutcome::Submitted
    }
}

impl PacketIo for Stage {
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ethernet
    }
    fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        unreachable!()
    }
    fn tx_acceptance_position(&self) -> Option<u64> {
        Some(self.accepted.len() as u64)
    }
    fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> {
        Ok(self.append(TxToken::Missing))
    }
    fn transmit_tagged(&mut self, packet: &[u8], token: TxToken) -> io::Result<TxOutcome> {
        assert_eq!(packet, b"raw");
        Ok(self.append(token))
    }
    fn transmit_packet_tagged(
        &mut self,
        packet: &TxPacket<'_>,
        request: TransmitRequest,
        token: TxToken,
    ) -> Result<TxOutcome, TransmitError> {
        self.packet_calls.push((request, token));
        assert_eq!(packet.header, b"header");
        assert_eq!(packet.payload.len(), 1);
        assert_eq!(packet.payload[0].bytes(), b"abcdef");
        Ok(self.append(token))
    }
    fn transmit_fast_path_copy_staged_tagged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
        token: TxToken,
    ) -> Result<TxOutcome, TransmitError> {
        assert_eq!((header, payload, flags), (&b"h"[..], &b"abc"[..], FLAGS));
        Ok(self.append(token))
    }
    fn transmit_fast_path_in_place_staged_tagged(
        &mut self,
        len: usize,
        flags: FastPathTxFlags,
        token: TxToken,
        write: impl FnOnce(&mut [u8]),
    ) -> Result<TxOutcome, TransmitError> {
        assert_eq!((len, flags), (4, FLAGS));
        if self.blocked {
            return Err(TransmitError::Unsupported);
        }
        let mut frame = [0; 4];
        write(&mut frame);
        assert_eq!(&frame, b"hxyz");
        Ok(self.append(token))
    }
    fn flush_transmit(&mut self) -> io::Result<usize> {
        let sent = self.budget.min(self.staged.len());
        self.accepted.extend(self.staged.drain(..sent));
        Ok(self.staged.len())
    }
}

// The same macro arm as the DPDK HostedQueue.
#[derive(Default)]
struct HostedQueue {
    io: Stage,
}
ntcp_io::delegate_packet_io! {
    impl PacketIo for HostedQueue => io;
    device_counters: {}
    flow_marks: {}
}

#[test]
fn wrapper_keeps_the_token_with_each_append_and_each_retry() {
    let mut queue = HostedQueue::default();
    let payload = Payload::from_vec(b"abcdef".to_vec());
    let parts = [TxPart::Shared(PayloadSlice::new(&payload, 0..6).unwrap())];
    let packet = TxPacket { header: b"header", payload: &parts };
    let request = TransmitRequest { tcp_checksum_offload: true, ..Default::default() };
    let start = (4_u64 << 32) - 1;
    let scalar = TxToken::data(65_536, 1 << 40, start, 6);
    let aggregate = TxToken::data(65_536, 1 << 40, start + 6, 6);
    let copy = TxToken::data(7, 11, 12, 3);
    let direct = TxToken::data(7, 12, 15, 3);
    queue.io.blocked = true;
    assert_eq!(queue.transmit_packet_tagged(&packet, request, scalar).unwrap(), TxOutcome::WouldBlock);
    assert!(matches!(
        queue.transmit_fast_path_in_place_staged_tagged(4, FLAGS, copy, |_| unreachable!()),
        Err(TransmitError::Unsupported)
    ));
    queue.io.blocked = false;
    assert_eq!(queue.transmit_tagged(b"raw", TxToken::Control).unwrap(), TxOutcome::Submitted);
    assert_eq!(queue.transmit_fast_path_copy_staged_tagged(b"h", b"abc", FLAGS, copy).unwrap(), TxOutcome::Submitted);
    assert_eq!(queue.transmit_packet_tagged(&packet, request, scalar).unwrap(), TxOutcome::Submitted);
    assert_eq!(queue.transmit_packet_tagged(&packet, tso(), aggregate).unwrap(), TxOutcome::Submitted);
    assert_eq!(queue.io.packet_calls, [(request, scalar), (request, scalar), (tso(), aggregate)]);
    assert_eq!(
        queue.transmit_fast_path_in_place_staged_tagged(4, FLAGS, direct, |out| out.copy_from_slice(b"hxyz")).unwrap(),
        TxOutcome::Submitted
    );
    assert_eq!(queue.flush_transmit().unwrap(), 5);
    assert_eq!(queue.tx_acceptance_position(), Some(0));
    queue.io.budget = 3;
    assert_eq!(queue.flush_fast_path_staged().unwrap(), 2);
    assert_eq!(queue.tx_acceptance_position(), Some(3));
    assert_eq!(queue.io.accepted, [TxToken::Control, copy, scalar]);
    assert_eq!(queue.flush_transmit().unwrap(), 0);
    assert_eq!(queue.tx_acceptance_position(), Some(5));
    assert_eq!(queue.io.accepted, [TxToken::Control, copy, scalar, aggregate, direct]);
    assert!(!queue.io.lost);
}

#[test]
fn delayed_retry_keeps_its_original_interval_after_two_sequence_wraps() {
    let mut queue = HostedQueue::default();
    let payload = Payload::from_vec(b"abcdef".to_vec());
    let parts = [TxPart::Shared(PayloadSlice::new(&payload, 0..6).unwrap())];
    let packet = TxPacket { header: b"header", payload: &parts };
    let request = TransmitRequest::default();
    let old = TxToken::data(7, 11, 90, 6);
    let new = TxToken::data(7, 11, (2_u64 << 32) + 90, 6);
    assert_ne!(old, new);
    queue.io.blocked = true;
    assert_eq!(queue.transmit_packet_tagged(&packet, request, old).unwrap(), TxOutcome::WouldBlock);
    queue.io.blocked = false;
    queue.io.budget = 1;
    assert_eq!(queue.transmit_packet_tagged(&packet, request, new).unwrap(), TxOutcome::Submitted);
    assert_eq!(queue.flush_transmit().unwrap(), 0);
    assert_eq!(queue.transmit_packet_tagged(&packet, request, old).unwrap(), TxOutcome::Submitted);
    assert_eq!(queue.flush_transmit().unwrap(), 0);
    assert_eq!(queue.io.accepted, [new, old]);
    assert!(!queue.io.lost);
}

#[test]
fn only_an_append_with_bad_or_missing_metadata_latches_loss() {
    let invalid = TxToken::data(8, 1, 0, 65_536);
    let overflow =
        TxToken::Data { core_index: 8, core_generation: 1, absolute_start: u64::MAX, payload_len: NonZeroU16::MIN };
    for bad in [invalid, TxToken::Missing, overflow] {
        let mut queue = HostedQueue::default();
        queue.io.blocked = true;
        assert_eq!(queue.transmit_tagged(b"raw", bad).unwrap(), TxOutcome::WouldBlock);
        queue.io.blocked = false;
        assert_eq!(queue.transmit_tagged(b"raw", TxToken::Control).unwrap(), TxOutcome::Submitted);
        assert!(!queue.io.lost);
        let result = if bad == TxToken::Missing { queue.transmit(b"raw") } else { queue.transmit_tagged(b"raw", bad) };
        assert_eq!(result.unwrap(), TxOutcome::Submitted);
        let data = TxToken::data(8, 1, 0, 3);
        assert_eq!(queue.transmit_tagged(b"raw", data).unwrap(), TxOutcome::Submitted);
        queue.io.budget = 3;
        assert_eq!(queue.flush_transmit().unwrap(), 0);
        assert_eq!(queue.tx_acceptance_position(), Some(3));
        assert_eq!(queue.io.accepted, [TxToken::Control, bad, data]);
        assert!(queue.io.lost);
    }
}
