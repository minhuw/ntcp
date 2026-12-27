// Bounded MPSC packet inbox (Vyukov lap-sequenced ring) supporting both
// copied byte packets and moved zero-copy `RxFrame`s.
use crate::{Error, Result};
use ntcp::RxFrame;
use std::{
    hint,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering, fence},
    },
};

pub(crate) struct Inbox<M> {
    slots: Vec<Slot<M>>,
    lap: usize,
    packet_bytes: usize,
    tail: Line<AtomicUsize>,
    head: Line<AtomicUsize>,
    // Consumer-only scratch buffer for `Handed::Bytes` so the front ring slot is
    // released BEFORE invoking the consumer callback (zero per-packet heap allocation).
    scratch: Mutex<Vec<u8>>,
}

// Separate producer tail from consumer head by two cache lines (x86 pair prefetch).
#[repr(align(128))]
struct Line<T>(T);

#[repr(align(128))]
struct Slot<M> {
    stamp: AtomicUsize,
    packet: Mutex<Packet<M>>,
}

struct Packet<M> {
    bytes: Vec<u8>,
    frame: Option<RxFrame>,
    meta: Option<M>,
}

/// Item yielded to the consumer: borrowed copied bytes or a moved zero-copy frame.
pub(crate) enum Handed<'a> {
    Bytes(&'a [u8]),
    Frame(RxFrame),
}

impl<M: Copy + Send> Inbox<M> {
    pub(crate) fn new(packets: usize, packet_bytes: usize) -> Result<Self> {
        if packets == 0 {
            return Err(Error::InvalidConfig("an inbox holds at least one packet"));
        }
        let lap = packets.checked_add(1).and_then(usize::checked_next_power_of_two).ok_or(Error::Capacity)?;
        let mut slots = Vec::new();
        slots.try_reserve_exact(packets).map_err(|_| Error::Capacity)?;
        for index in 0..packets {
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(packet_bytes).map_err(|_| Error::Capacity)?;
            slots.push(Slot {
                stamp: AtomicUsize::new(index),
                packet: Mutex::new(Packet { bytes, frame: None, meta: None }),
            });
        }
        let mut scratch = Vec::new();
        scratch.try_reserve_exact(packet_bytes).map_err(|_| Error::Capacity)?;
        Ok(Self {
            slots,
            lap,
            packet_bytes,
            tail: Line(AtomicUsize::new(0)),
            head: Line(AtomicUsize::new(0)),
            scratch: Mutex::new(scratch),
        })
    }
    #[inline]
    pub(crate) fn push(&self, packet: &[u8], meta: M) -> bool {
        let mut own = None;
        if packet.len() > self.packet_bytes {
            let mut bytes = Vec::new();
            if bytes.try_reserve_exact(packet.len()).is_err() {
                return false;
            }
            own = Some(bytes);
        }
        let Some(tail) = self.claim() else {
            return false;
        };
        self.publish(tail, meta, |held| {
            if let Some(bytes) = own {
                held.bytes = bytes;
            }
            held.bytes.clear();
            held.bytes.extend_from_slice(packet);
        });
        true
    }
    #[inline]
    pub(crate) fn push_frame(&self, frame: RxFrame, meta: M) -> core::result::Result<(), RxFrame> {
        let Some(tail) = self.claim() else {
            return Err(frame);
        };
        self.publish(tail, meta, |held| held.frame = Some(frame));
        Ok(())
    }
    #[inline]
    fn publish(&self, tail: usize, meta: M, fill: impl FnOnce(&mut Packet<M>)) {
        let slot = self.slot(tail);
        let mut held = slot.packet.lock().unwrap_or_else(PoisonError::into_inner);
        fill(&mut held);
        held.meta = Some(meta);
        drop(held);
        slot.stamp.store(tail + 1, Ordering::Release);
    }
    #[inline]
    fn claim(&self) -> Option<usize> {
        let mut tail = self.tail.0.load(Ordering::Relaxed);
        loop {
            if self.slot(tail).stamp.load(Ordering::Acquire) == tail {
                match self.tail.0.compare_exchange_weak(
                    tail,
                    self.next(tail),
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return Some(tail),
                    Err(current) => tail = current,
                }
            } else {
                fence(Ordering::SeqCst);
                if self.head.0.load(Ordering::Relaxed).wrapping_add(self.lap) == tail {
                    return None;
                }
                tail = self.tail.0.load(Ordering::Relaxed);
            }
            hint::spin_loop();
        }
    }
    #[cfg(test)]
    pub(crate) fn drain(&self, budget: usize, mut f: impl FnMut(&[u8], M)) -> usize {
        self.drain_handed(budget, |handed, meta| match handed {
            Handed::Bytes(bytes) => f(bytes, meta),
            Handed::Frame(frame) => f(&frame, meta),
        })
    }
    #[inline]
    pub(crate) fn drain_handed(&self, budget: usize, mut f: impl FnMut(Handed<'_>, M)) -> usize {
        let mut handed = 0;
        while handed < budget {
            let head = self.head.0.load(Ordering::Relaxed);
            let slot = self.slot(head);
            if slot.stamp.load(Ordering::Acquire) != head + 1 {
                break;
            }
            let free = Free { inbox: self, head };
            let mut held = slot.packet.lock().unwrap_or_else(PoisonError::into_inner);
            let meta = held.meta.take();
            let frame = held.frame.take();
            if let Some(meta) = meta {
                if let Some(frame) = frame {
                    if held.bytes.capacity() > self.packet_bytes {
                        held.bytes.clear();
                        held.bytes.shrink_to(self.packet_bytes);
                    }
                    // Release the ring slot BEFORE running the callback so re-entrant
                    // self-requeue (`PendingDecision::RequeueSelf`) succeeds even on a
                    // full inbox.
                    drop(held);
                    drop(free);
                    f(Handed::Frame(frame), meta);
                } else {
                    let mut scratch = ScratchGuard {
                        buf: self.scratch.lock().unwrap_or_else(PoisonError::into_inner),
                        limit: self.packet_bytes,
                    };
                    // Zero-copy swap of the pre-allocated slot buffer with the consumer's
                    // scratch buffer so the ring slot is released BEFORE running the callback
                    // with zero per-packet copy and zero per-packet heap allocation.
                    core::mem::swap(&mut held.bytes, &mut *scratch.buf);
                    held.bytes.clear();
                    if held.bytes.capacity() > self.packet_bytes {
                        held.bytes.shrink_to(self.packet_bytes);
                    }
                    drop(held);
                    drop(free);
                    f(Handed::Bytes(&scratch.buf), meta);
                }
                handed += 1;
            } else {
                if held.bytes.capacity() > self.packet_bytes {
                    held.bytes.clear();
                    held.bytes.shrink_to(self.packet_bytes);
                }
                drop(held);
                drop(free);
            }
        }
        handed
    }
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.tail.0.load(Ordering::Acquire) == self.head.0.load(Ordering::Relaxed)
    }
    /// Adds up `f` over all that waits here. Exact only while nobody pushes or drains.
    pub(crate) fn sum(&self, f: impl Fn(&M) -> usize) -> usize {
        let (mut at, tail, mut sum) = (self.head.0.load(Ordering::Acquire), self.tail.0.load(Ordering::Acquire), 0);
        while at != tail {
            sum += self.slot(at).packet.lock().unwrap_or_else(PoisonError::into_inner).meta.as_ref().map_or(0, &f);
            at = self.next(at);
        }
        sum
    }
    #[cfg(test)]
    pub(crate) fn snapshot_items(&self) -> Vec<(Vec<u8>, M)> {
        let head = self.head.0.load(Ordering::Acquire);
        let tail = self.tail.0.load(Ordering::Acquire);
        let mut out = Vec::new();
        let mut pos = head;
        while pos != tail {
            let slot = self.slot(pos);
            if slot.stamp.load(Ordering::Acquire) != pos + 1 {
                break;
            }
            let held = slot.packet.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(meta) = held.meta {
                let bytes = match &held.frame {
                    Some(frame) => frame.to_vec(),
                    None => held.bytes.clone(),
                };
                out.push((bytes, meta));
            }
            pos = self.next(pos);
        }
        out
    }
}

impl<M> Inbox<M> {
    #[inline]
    fn slot(&self, position: usize) -> &Slot<M> {
        &self.slots[position & (self.lap - 1)]
    }
    #[inline]
    fn next(&self, position: usize) -> usize {
        if (position & (self.lap - 1)) + 1 < self.slots.len() {
            position + 1
        } else {
            (position & !(self.lap - 1)).wrapping_add(self.lap)
        }
    }
}

// Frees the consumed slot even if the callback unwinds.
struct Free<'a, M> {
    inbox: &'a Inbox<M>,
    head: usize,
}

impl<M> Drop for Free<'_, M> {
    fn drop(&mut self) {
        let inbox = self.inbox;
        inbox.slot(self.head).stamp.store(self.head.wrapping_add(inbox.lap), Ordering::Release);
        inbox.head.0.store(inbox.next(self.head), Ordering::Release);
    }
}

struct ScratchGuard<'a> {
    buf: std::sync::MutexGuard<'a, Vec<u8>>,
    limit: usize,
}

impl Drop for ScratchGuard<'_> {
    fn drop(&mut self) {
        self.buf.clear();
        if self.buf.capacity() > self.limit {
            self.buf.shrink_to(self.limit);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        panic::{self, AssertUnwindSafe},
        sync::{Arc, atomic::AtomicBool},
        thread,
    };

    fn drained<M: Copy + Send>(inbox: &Inbox<M>, budget: usize) -> Vec<(Vec<u8>, M)> {
        let mut packets = Vec::new();
        assert_eq!(inbox.drain(budget, |b, m| packets.push((b.to_vec(), m))), packets.len());
        packets
    }
    fn capacities<M>(inbox: &Inbox<M>) -> Vec<(usize, *const u8)> {
        inbox.slots.iter().map(|s| { let h = s.packet.lock().unwrap(); (h.bytes.capacity(), h.bytes.as_ptr()) }).collect()
    }

    #[test]
    fn inbox_basics_order_emptiness_and_metadata() {
        fn shared<T: Send + Sync>() {}
        shared::<Inbox<ntcp::RxPacketMetadata>>();
        shared::<Inbox<(u32, u64)>>();
        assert!(matches!(Inbox::<u32>::new(0, 64), Err(Error::InvalidConfig(_))));

        let inbox = Inbox::new(8, 64).unwrap();
        assert!(inbox.is_empty());
        for i in 0..5u32 {
            assert!(inbox.push(&[i as u8; 3], i));
        }
        assert!(!inbox.is_empty() && inbox.drain(0, |_, _| panic!("no budget")) == 0);
        assert_eq!(drained(&inbox, 2), [(vec![0; 3], 0), (vec![1; 3], 1)]);
        assert_eq!(drained(&inbox, 10).iter().map(|(_, m)| *m).collect::<Vec<_>>(), [2, 3, 4]);
        assert!(inbox.is_empty() && drained(&inbox, 10).is_empty());

        let meta_box = Inbox::new(2, 64).unwrap();
        let late = ntcp::RxPacketMetadata { tcp_segment_size: std::num::NonZeroU16::new(1448), ..Default::default() };
        assert!(meta_box.push(b"a", ntcp::RxPacketMetadata::default()) && meta_box.push(b"b", late) && !meta_box.push(b"c", late));
        assert_eq!(drained(&meta_box, 1)[0].1, ntcp::RxPacketMetadata::default());
        assert!(!meta_box.is_empty());
        assert_eq!(drained(&meta_box, 5), [(b"b".to_vec(), late)]);
        assert!(meta_box.is_empty() && meta_box.drain(5, |_, _| {}) == 0);
    }

    #[test]
    fn inbox_refuses_when_full_and_recovers() {
        let inbox = Inbox::new(3, 16).unwrap();
        let (mut next, mut expected) = (0u32, Vec::new());
        for _ in 0..50 {
            while inbox.push(&next.to_be_bytes(), next) {
                expected.push(next);
                next += 1;
            }
            assert!(!inbox.push(&[0xff], u32::MAX));
            let budget = 1 + next as usize % 3;
            let packets = drained(&inbox, budget);
            assert_eq!(packets.len(), budget);
            for (bytes, meta) in packets {
                assert_eq!((meta, bytes.as_slice()), (expected.remove(0), meta.to_be_bytes().as_slice()));
            }
        }
        assert_eq!(drained(&inbox, usize::MAX).into_iter().map(|(_, m)| m).collect::<Vec<_>>(), expected);
        assert!(inbox.is_empty());
    }

    fn all_buffers<M>(inbox: &Inbox<M>) -> Vec<(usize, *const u8)> {
        let mut out: Vec<_> = inbox
            .slots
            .iter()
            .map(|s| {
                let h = s.packet.lock().unwrap();
                (h.bytes.capacity(), h.bytes.as_ptr())
            })
            .collect();
        let scratch = inbox.scratch.lock().unwrap();
        out.push((scratch.capacity(), scratch.as_ptr()));
        out.sort_unstable();
        out
    }

    #[test]
    fn inbox_buffers_reuse_and_shrink_oversized_packets() {
        let inbox = Inbox::new(4, 1500).unwrap();
        let before = capacities(&inbox);
        let long: Vec<u8> = (0..65535u32).map(|i| (i % 251) as u8).collect();
        assert!(inbox.push(&[], 0u8) && inbox.push(&long, 1) && inbox.push(&long[..1500], 2));
        let slot1_ptr = inbox.slots[1].packet.lock().unwrap().bytes.as_ptr();
        let mut seen = Vec::new();
        let mut saw_slot1_ptr = false;
        assert_eq!(
            inbox.drain(usize::MAX, |b, m| {
                if m == 1 {
                    saw_slot1_ptr = b.as_ptr() == slot1_ptr;
                }
                seen.push((b.to_vec(), m));
            }),
            3
        );
        assert!(saw_slot1_ptr, "drain_handed must swap Vec<u8> with zero copy");
        assert_eq!(seen, [(Vec::new(), 0), (long.clone(), 1), (long[..1500].to_vec(), 2)]);
        let after = capacities(&inbox);
        assert!(after.iter().all(|&(c, _)| c == 1500) && after[3] == before[3]);
        assert_eq!(inbox.scratch.lock().unwrap().capacity(), 1500);

        let reuse = Inbox::new(8, 256).unwrap();
        let packet = [7u8; 256];
        let round = |count: usize| {
            for i in 0..count {
                assert!(reuse.push(&packet[..i * 37 % 257], i));
            }
            assert_eq!(reuse.drain(usize::MAX, |_, _| {}), count);
        };
        for count in 1..=8 {
            round(count);
        }
        let warm = all_buffers(&reuse);
        assert!(warm.iter().all(|&(c, _)| c == 256));
        for count in (1..=8).cycle().take(200) {
            round(count);
        }
        assert_eq!(all_buffers(&reuse), warm);
    }

    #[test]
    fn inbox_moves_frames_and_handles_reentrant_or_panicking_callbacks() {
        let inbox = Inbox::new(2, 64).unwrap();
        let frame = RxFrame::copy_from_slice(b"frame");
        let at = frame.as_ptr();
        assert!(inbox.push(b"bytes", 1) && inbox.push_frame(frame, 2).is_ok());
        assert_eq!(&inbox.push_frame(RxFrame::copy_from_slice(b"late"), 3).unwrap_err()[..], b"late");
        let mut handed = Vec::new();
        inbox.drain_handed(usize::MAX, |pkt, meta| match pkt {
            Handed::Bytes(b) => handed.push((b.to_vec(), meta, false)),
            Handed::Frame(f) => { assert_eq!(f.as_ptr(), at); handed.push((f.to_vec(), meta, true)); }
        });
        assert_eq!(handed, [(b"bytes".to_vec(), 1, false), (b"frame".to_vec(), 2, true)]);
        assert!(inbox.push_frame(RxFrame::copy_from_slice(b"kept"), 4).is_ok());
        drop(inbox);

        // Full 2-slot inbox releases the front slot BEFORE invoking the callback so
        // re-entrant self-requeue (`RequeueSelf`) succeeds on the very first item (`m == 1`).
        let (inbox, other) = (Inbox::new(2, 64).unwrap(), Inbox::new(2, 64).unwrap());
        assert!(inbox.push(b"a", 1) && inbox.push(b"b", 2));
        assert_eq!(
            inbox.drain(2, |b, m| {
                assert!(other.push(b, m));
                assert!(inbox.push(if m == 1 { b"c" } else { b"d" }, m + 2));
            }),
            2
        );
        assert_eq!(drained(&other, usize::MAX).len(), 2);
        assert_eq!(drained(&inbox, usize::MAX), [(b"c".to_vec(), 3), (b"d".to_vec(), 4)]);

        // Same full-inbox slot-release-before-callback invariant for zero-copy `Handed::Frame`.
        assert!(
            inbox.push_frame(RxFrame::copy_from_slice(b"f1"), 1).is_ok()
                && inbox.push_frame(RxFrame::copy_from_slice(b"f2"), 2).is_ok()
        );
        let mut requeued = 0usize;
        assert_eq!(
            inbox.drain_handed(1, |pkt, m| {
                if let Handed::Frame(f) = pkt {
                    assert!(inbox.push_frame(f, m + 10).is_ok());
                    requeued += 1;
                }
            }),
            1
        );
        assert_eq!(requeued, 1);
        assert_eq!(drained(&inbox, usize::MAX), [(b"f2".to_vec(), 2), (b"f1".to_vec(), 11)]);

        assert!(inbox.push(b"a", 1) && inbox.push(b"b", 2));
        assert!(panic::catch_unwind(AssertUnwindSafe(|| inbox.drain(usize::MAX, |_, _| panic!("cb")))).is_err());
        assert_eq!(drained(&inbox, usize::MAX), [(b"b".to_vec(), 2)]);
        assert!(inbox.push(b"c", 3) && inbox.push(b"d", 4) && drained(&inbox, usize::MAX).len() == 2);
    }

    #[test]
    fn inbox_takes_packets_from_many_threads() {
        const PRODUCERS: usize = 4;
        const PACKETS: u64 = 100_000;
        let (inbox, start) = (Arc::new(Inbox::new(64, 128).unwrap()), Arc::new(AtomicBool::new(false)));
        let producers: Vec<_> = (0..PRODUCERS)
            .map(|p| {
                let (inbox, start) = (Arc::clone(&inbox), Arc::clone(&start));
                thread::spawn(move || {
                    while !start.load(Ordering::Acquire) { hint::spin_loop(); }
                    let (mut refused, mut pkt) = (0u64, [0u8; 300]);
                    for seq in 0..PACKETS {
                        let len = if seq % 997 == 0 { 300 } else { 8 + (seq % 120) as usize };
                        pkt[..8].copy_from_slice(&seq.to_be_bytes());
                        pkt[8..len].fill(p as u8);
                        if !inbox.push(&pkt[..len], (p, seq)) { refused += 1; }
                    }
                    refused
                })
            })
            .collect();
        start.store(true, Ordering::Release);
        let (mut next, mut received) = ([0u64; PRODUCERS], [0u64; PRODUCERS]);
        let mut check = |bytes: &[u8], (p, seq): (usize, u64)| {
            assert!(seq >= next[p] && bytes[..8] == seq.to_be_bytes() && bytes[8..].iter().all(|&b| b == p as u8));
            next[p] = seq + 1;
            received[p] += 1;
        };
        while !producers.iter().all(|p| p.is_finished()) { inbox.drain(32, &mut check); }
        let refused: Vec<u64> = producers.into_iter().map(|p| p.join().unwrap()).collect();
        inbox.drain(usize::MAX, &mut check);
        assert!(inbox.is_empty());
        for p in 0..PRODUCERS { assert_eq!(received[p] + refused[p], PACKETS); }
        assert!(capacities(&inbox).iter().all(|&(c, _)| c == 128));
    }
}
