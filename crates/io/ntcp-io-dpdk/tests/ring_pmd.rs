mod common;

use common::ReceiveWhole;
use ntcp_io::{
    ClockDescriptor, ClockDomain, DeviceCounters, Measurement, PacketIo, PacketLayer, PacketTimestamp,
    PacketTimestamps, TimestampCapabilities, TimestampPoint, TimestampSource, TimestampUnit,
    TxOutcome, TxTimestampRequest,
};
use ntcp_io_dpdk::{Dpdk, MAX_PACKET_LEN};
use std::{borrow::Cow, ffi::c_void};

const QUEUE_RX_MISSED: Measurement = Measurement::Unmeasured(Cow::Borrowed("a DPDK queue alone does not read its port's imissed"));

unsafe extern "C" {
    fn ntcp_test_mtu(port: u16) -> i32;
    fn ntcp_test_emsgsize() -> i32;
    fn ntcp_test_init() -> i32;
    fn ntcp_test_pool() -> *mut c_void;
    fn ntcp_test_available() -> u32;
    fn ntcp_test_loopback() -> u32;
    fn ntcp_test_corrupt();
    fn ntcp_test_corrupt_bounds();
    fn ntcp_test_corrupt_next();
    fn ntcp_test_shared_ref(fill: u8, length: u32);
    fn ntcp_test_release_shared_ref() -> u32;
    fn ntcp_test_other_pool(fill: u8, length: u32);
    fn ntcp_test_other_pool_available() -> u32;
    fn ntcp_test_inject(frame: *const u8, length: u32) -> i32;
    fn ntcp_test_register_timestamp();
    fn ntcp_test_timestamp(value: u64, valid: i32, corrupt: i32);
    fn ntcp_test_tx_count() -> u32;
    fn ntcp_test_rx_count() -> u32;
    fn ntcp_test_transformed(kind: u32);
    fn ntcp_test_hold(leave: u32);
    fn ntcp_test_release();
    fn ntcp_test_finish();
    fn ntcp_test_external(length: u32);
    fn ntcp_test_external_freed() -> u32;
    fn ntcp_test_element() -> u32;
    fn ntcp_test_fill_fast_path_slots_matrix();
}

const TEST_CLOCK: ClockDescriptor = ClockDescriptor {
    domain: ClockDomain::Device(17),
    unit: TimestampUnit::RawTicks { identity: 23 },
};

fn make_pattern_packet(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_mul(31).wrapping_add(i as u8)).collect()
}

unsafe fn send_loopback(io: &mut Dpdk, pkt: &[u8]) -> u32 {
    assert_eq!(io.transmit(pkt).unwrap(), TxOutcome::Submitted);
    io.flush_transmit().unwrap();
    unsafe { ntcp_test_loopback() }
}

unsafe fn inject(pkt: &[u8]) {
    assert_eq!(unsafe { ntcp_test_inject(pkt.as_ptr(), pkt.len() as u32) }, 0);
}

#[test]
fn real_ring_pmd_copy_and_ownership() {
    unsafe {
        let port = ntcp_test_init();
        assert!(port >= 0, "ring PMD host setup failed: {port}");
        struct Host;
        impl Drop for Host { fn drop(&mut self) { unsafe { ntcp_test_finish() } } }
        let _host = Host;
        let (port, pool) = (port as u16, ntcp_test_pool());
        assert!(Dpdk::from_borrowed(port, 0, 0, std::ptr::null_mut()).is_err());
        assert!(Dpdk::from_borrowed(u16::MAX, 0, 0, pool).is_err());
        let mut out = vec![0xa5; MAX_PACKET_LEN];
        {
            let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
            let mtu = ntcp_test_mtu(port);
            assert!(mtu > 0 && mtu as usize != MAX_PACKET_LEN);
            assert_eq!((io.layer(), io.max_packet_len(), io.local_ip_mtu().unwrap(), io.receive(&mut out).unwrap()),
                (PacketLayer::Ethernet, Some(MAX_PACKET_LEN), Some(mtu as u32), None));
            assert!(io.transmit(&[]).is_err());
            assert_eq!(io.transmit(&vec![0; MAX_PACKET_LEN + 1]).unwrap_err().raw_os_error(), Some(ntcp_test_emsgsize()));
            assert_eq!((ntcp_test_tx_count(), ntcp_test_available()), (0, 1023));

            let status = io.rx_timestamp_status().unwrap();
            assert!(!status.supported && status.queue_enabled.is_none());
            assert_eq!(io.timestamp_capabilities(), TimestampCapabilities::default());
            assert!(io.enable_rx_timestamps(TEST_CLOCK).is_err());
            ntcp_test_register_timestamp();
            ntcp_test_timestamp(99, 1, 0);
            assert_eq!(io.receive_with_metadata(&mut out).unwrap().unwrap().timestamps, PacketTimestamps::default());
            for bad in [
                ClockDescriptor { unit: TimestampUnit::Nanoseconds, ..TEST_CLOCK },
                ClockDescriptor { domain: ClockDomain::Realtime, ..TEST_CLOCK },
            ] {
                assert_eq!(io.enable_rx_timestamps(bad).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
            }
            io.enable_rx_timestamps(TEST_CLOCK).unwrap();
            io.enable_rx_timestamps(TEST_CLOCK).unwrap();
            assert_eq!(io.timestamp_capabilities(), TimestampCapabilities { rx_hardware: true, ..Default::default() });
            assert_eq!(io.rx_timestamp_status().unwrap(), status);

            for value in [0, 123456789, u64::MAX] {
                ntcp_test_timestamp(value, 1, 0);
                let pkt = io.receive_with_metadata(&mut out).unwrap().unwrap();
                assert_eq!((pkt.len, &out[..64], pkt.timestamps.software, ntcp_test_available()), (64, &[0x42; 64][..], None, 1023));
                assert_eq!(pkt.timestamps.hardware, Some(PacketTimestamp {
                    value, source: TimestampSource::Hardware, point: TimestampPoint::DeviceReceive, clock: TEST_CLOCK,
                }));
                ntcp_test_timestamp(value, 0, 0);
                assert_eq!(io.receive_with_metadata(&mut out).unwrap().unwrap().timestamps, PacketTimestamps::default());
                assert_eq!(io.receive_with_metadata(&mut out).unwrap(), None);
            }
            for corrupt in [0, 1] {
                ntcp_test_timestamp(123, 1, corrupt);
                out.fill(0xa5);
                let cap = if corrupt == 0 { 63 } else { out.len() };
                assert!(io.receive_with_metadata(&mut out[..cap]).is_err() && out.iter().all(|&b| b == 0xa5));
                assert_eq!((ntcp_test_available(), io.receive_with_metadata(&mut out).unwrap()), (1023, None));
            }
            for (software, hardware) in [(true, false), (false, true), (true, true)] {
                assert_eq!(io.transmit_with_timestamp(&[7; 64], TxTimestampRequest { cookie: 42, software, hardware }).unwrap_err().kind(), std::io::ErrorKind::Unsupported);
            }
            assert_eq!((io.poll_tx_timestamp().unwrap_err().kind(), io.cancel_tx_timestamp(42).unwrap_err().kind(), ntcp_test_tx_count(), ntcp_test_available()),
                (std::io::ErrorKind::Unsupported, std::io::ErrorKind::Unsupported, 0, 1023));

            for length in [64, 128, 129, 4096, MAX_PACKET_LEN] {
                let mut pkt: Vec<_> = (0..length).map(|i| (i % 251) as u8).collect();
                let exp = pkt.clone();
                assert_eq!(io.transmit(&pkt).unwrap(), TxOutcome::Submitted);
                pkt.fill(0);
                assert!(ntcp_test_available() < 1023);
                io.flush_transmit().unwrap();
                assert_eq!(ntcp_test_loopback() as usize, length.div_ceil(128));
                assert_eq!((io.receive(&mut out).unwrap(), &out[..length], ntcp_test_available()), (Some(length), exp.as_slice(), 1023));
            }

            for kind in 0..3 {
                ntcp_test_transformed(kind);
                out.fill(0xa5);
                assert_eq!(io.receive(&mut out).unwrap_err().kind(), std::io::ErrorKind::Unsupported);
                assert!(out.iter().all(|&b| b == 0xa5) && ntcp_test_available() == 1023 && io.receive(&mut out).unwrap().is_none());
            }
            for tags in [&[0x81, 0x00, 0x00, 42][..], &[0x88, 0xa8, 0x00, 43, 0x81, 0x00, 0x00, 42][..]] {
                let mut pkt = vec![0x11; 12];
                pkt.extend_from_slice(tags);
                pkt.extend_from_slice(&[0x08, 0x00]);
                pkt.resize(64, 0x22);
                send_loopback(&mut io, &pkt);
                assert_eq!((io.receive(&mut out).unwrap(), &out[..pkt.len()], ntcp_test_available()), (Some(pkt.len()), pkt.as_slice(), 1023));
            }

            send_loopback(&mut io, &[7; 129]);
            let mut short = [0xa5; 128];
            assert!(io.receive(&mut short).is_err() && short == [0xa5; 128] && ntcp_test_available() == 1023);
            ntcp_test_corrupt();
            assert!(io.receive(&mut out).is_err() && ntcp_test_available() == 1023);

            // TX staging, ring full backpressure, and burst histogram accounting.
            let before = io.tx_queue_stats().clone();
            let (bursts, packets) = (before.bursts, before.packets);
            for _ in 0..7 { assert_eq!(io.transmit(&[8; 64]).unwrap(), TxOutcome::Submitted); }
            assert_eq!((ntcp_test_tx_count(), io.tx_staged(), io.flush_transmit().unwrap(), ntcp_test_tx_count(), io.tx_staged()), (0, 7, 0, 7, 0));
            assert_eq!((io.tx_bursts(), io.tx_burst_packets(), io.flush_transmit().unwrap(), io.tx_bursts()), (bursts + 1, packets + 7, 0, bursts + 1));
            for i in 0..32 { assert_eq!(io.transmit(&[10 + i; 64]).unwrap(), TxOutcome::Submitted); }
            assert_eq!((io.flush_transmit().unwrap(), io.tx_burst_packets()), (32, packets + 7));
            let avail = ntcp_test_available();
            assert_eq!((io.transmit(&[9; 129]).unwrap(), ntcp_test_available()), (TxOutcome::WouldBlock, avail));
            let s = io.tx_queue_stats();
            assert_eq!((s.empty_flushes - before.empty_flushes, s.nonempty_flushes - before.nonempty_flushes, s.accepted_per_burst[7] - before.accepted_per_burst[7]), (1, 2, 1));
            assert_eq!((s.bursts - bursts, s.accepted_per_burst[0] - before.accepted_per_burst[0], s.unaccepted_packets - before.unaccepted_packets, s.partial_bursts), (4, 3, 96, before.partial_bursts));
            assert_eq!(io.device_counters().unwrap(), DeviceCounters { rx_missed: QUEUE_RX_MISSED, ..Default::default() });
            for _ in 0..7 {
                io.flush_transmit().unwrap();
                ntcp_test_loopback();
                assert_eq!((io.receive(&mut out).unwrap(), &out[..64]), (Some(64), &[8; 64][..]));
            }
            let s = io.tx_queue_stats();
            assert_eq!((s.partial_bursts - before.partial_bursts, s.accepted_per_burst[1] - before.accepted_per_burst[1]), (6, 6));
            for (sent, left) in [(0, 25), (7, 18), (14, 11), (21, 4), (28, 0)] {
                assert_eq!(io.flush_transmit().unwrap(), left);
                for i in sent..32 - left {
                    io.flush_transmit().unwrap();
                    ntcp_test_loopback();
                    assert_eq!((io.receive(&mut out).unwrap(), &out[..64]), (Some(64), &[10 + i as u8; 64][..]));
                }
            }
            let bins = &io.tx_queue_stats().accepted_per_burst;
            assert_eq!((io.tx_burst_packets(), bins.iter().sum::<u64>(), bins.iter().enumerate().map(|(n, c)| n as u64 * c).sum::<u64>(), ntcp_test_available()),
                (packets + 39, io.tx_bursts(), io.tx_burst_packets(), 1023));
            for leave in [0, 1] {
                ntcp_test_hold(leave);
                assert_eq!((io.transmit(&[9; 129]).unwrap(), ntcp_test_available()), (TxOutcome::WouldBlock, leave));
                ntcp_test_release();
            }
            assert_eq!(io.device_counters().unwrap(), DeviceCounters { rx_missed: QUEUE_RX_MISSED, tx_nombuf: 2, ..Default::default() });
        }

        #[cfg(feature = "rx-poll-window")]
        {
            let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
            assert_eq!(io.take_rx_poll_window().unwrap(), Default::default());
            assert_eq!((io.receive(&mut out).unwrap(), io.take_rx_poll_window().unwrap().max_gap_ns), (None, None));
            assert_eq!((io.receive(&mut out).unwrap(), io.receive(&mut out).unwrap()), (None, None));
            assert!(io.take_rx_poll_window().unwrap().max_gap_ns.unwrap() > 0);
            for _ in 0..32 { inject(&[0u8; 64]); }
            for _ in 0..32 { assert_eq!(io.receive(&mut out).unwrap(), Some(64)); }
            let win = io.take_rx_poll_window().unwrap();
            assert_eq!((win.max_gap_ns, win.full_bursts, io.take_rx_poll_window().unwrap()), (None, 1, win));
        }

        buffered_receive_ownership(port, pool);
        frames_by_reference(port, pool);
        rx_views_equivalence(port, pool);
        rx_views_toggles_with_leftovers(port, pool);
        drop_with_leftovers_and_outstanding_frames(port, pool);
        rx_views_fault_injected_mbufs(port, pool);
        transmit_rewrite_and_midchain_nombuf(port, pool);
        #[cfg(feature = "tx-acceptance")]
        acceptance::run(port, pool);
        ntcp_test_fill_fast_path_slots_matrix();
        assert_eq!(ntcp_test_available(), 1023);

        let mut again = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
        send_loopback(&mut again, &[1; 64]);
        assert_eq!(again.receive(&mut out).unwrap(), Some(64));
    }
}

unsafe fn buffered_receive_ownership(port: u16, pool: *mut c_void) {
    unsafe {
        let mut out = [0xa5; 256];
        {
            let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
            for seq in 0..12u8 { send_loopback(&mut io, &[seq; 64]); }
            assert_eq!((ntcp_test_available(), io.receive(&mut out).unwrap(), &out[..64]), (1023 - 12, Some(64), &[0; 64][..]));
            assert!(ntcp_test_rx_count() < 11 && ntcp_test_available() == 1023 - 11);
            send_loopback(&mut io, &[12; 64]);
            for seq in 1..=12u8 {
                assert_eq!((io.receive(&mut out).unwrap(), &out[..64]), (Some(64), &[seq; 64][..]));
            }
            assert_eq!((io.receive(&mut out).unwrap(), ntcp_test_available()), (None, 1023));

            io.enable_rx_timestamps(TEST_CLOCK).unwrap();
            for (v, ok) in [(11, 1), (22, 0), (33, 1)] { ntcp_test_timestamp(v, ok, 0); }
            for (value, ok) in [(11, true), (22, false), (33, true)] {
                let pkt = io.receive_with_metadata(&mut out).unwrap().unwrap();
                assert_eq!((pkt.len, &out[..64]), (64, &[0x42; 64][..]));
                assert_eq!(pkt.timestamps.hardware, ok.then_some(PacketTimestamp {
                    value, source: TimestampSource::Hardware, point: TimestampPoint::DeviceReceive, clock: TEST_CLOCK,
                }));
            }
            assert_eq!(ntcp_test_available(), 1023);

            send_loopback(&mut io, &[0x11; 64]);
            ntcp_test_transformed(0);
            ntcp_test_corrupt();
            for (v, len) in [(0x22, 64), (0x44, 129), (0x33, 64)] { send_loopback(&mut io, &vec![v; len]); }
            assert_eq!((io.receive(&mut out).unwrap(), &out[..64], ntcp_test_rx_count()), (Some(64), &[0x11; 64][..], 0));
            out.fill(0xa5);
            assert_eq!(io.receive(&mut out).unwrap_err().kind(), std::io::ErrorKind::Unsupported);
            assert!(out == [0xa5; 256] && io.receive(&mut out).is_err() && out == [0xa5; 256]);
            assert_eq!((io.receive(&mut out).unwrap(), &out[..64]), (Some(64), &[0x22; 64][..]));
            let mut short = [0xa5; 128];
            assert!(io.receive(&mut short).is_err() && short == [0xa5; 128]);
            assert_eq!((io.receive(&mut out).unwrap(), &out[..64]), (Some(64), &[0x33; 64][..]));
            assert_eq!((io.receive(&mut out).unwrap(), ntcp_test_available()), (None, 1023));
        }

        // Drop releases unread chains before host destroys port/pool.
        {
            let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
            for v in 0..3u8 { assert_eq!(send_loopback(&mut io, &[v; 129]), 2); }
            assert_eq!((io.receive(&mut out).unwrap(), ntcp_test_rx_count(), ntcp_test_available()), (Some(129), 0, 1023 - 4));
        }
        assert_eq!(ntcp_test_available(), 1023);

        // Destruction frees only prefetched packets, leaving un-prefetched ring packets for next adapter.
        let queued;
        {
            let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
            for seq in 0..40u8 { send_loopback(&mut io, &[seq; 64]); }
            assert_eq!((io.receive(&mut out).unwrap(), &out[..64]), (Some(64), &[0; 64][..]));
            queued = ntcp_test_rx_count();
            assert!(queued > 0 && queued < 39);
        }
        assert_eq!((ntcp_test_rx_count(), ntcp_test_available()), (queued, 1023 - queued));
        let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
        for seq in (40 - queued) as u8..40 {
            assert_eq!((io.receive(&mut out).unwrap(), &out[..64]), (Some(64), &[seq; 64][..]));
        }
        assert_eq!((io.receive(&mut out).unwrap(), ntcp_test_available()), (None, 1023));
    }
}

unsafe fn frames_by_reference(port: u16, pool: *mut c_void) {
    unsafe {
        let (mut scratch, mut out, element) = (vec![0xa5; MAX_PACKET_LEN], [0; 256], ntcp_test_element() as usize);
        let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
        assert!(io.receive_whole(&mut scratch).unwrap().is_none());
        assert_eq!((io.rx_frame_budget(), io.rx_frames_outstanding()), (None, None));
        io.set_rx_frame_budget(Some(100));
        assert_eq!(io.rx_frames_outstanding(), Some(0));

        let pkt: Vec<u8> = (0..100u8).collect();
        for _ in 0..2 { send_loopback(&mut io, &pkt); }
        let copied = io.receive_with_metadata(&mut out).unwrap().unwrap();
        let held = io.receive_whole(&mut scratch).unwrap().unwrap();
        assert_eq!((held.frame.as_slice(), held.metadata, held.frame.is_heap(), held.frame.truesize(), scratch[0]),
            (&out[..copied.len], copied, false, element, 0xa5));
        assert_eq!((ntcp_test_available(), io.rx_frames_outstanding()), (1022, Some(1)));
        drop(held);
        assert_eq!((ntcp_test_available(), io.rx_frames_outstanding()), (1023, Some(0)));

        io.enable_rx_timestamps(TEST_CLOCK).unwrap();
        ntcp_test_timestamp(77, 1, 0);
        let held = io.receive_whole(&mut scratch).unwrap().unwrap();
        assert_eq!((held.frame.as_slice(), held.metadata.timestamps.hardware.unwrap().value), (&[0x42; 64][..], 77));
        drop(held);

        let mut frames = Vec::new();
        for v in 0..4u8 {
            send_loopback(&mut io, &[v; 64]);
            frames.push(io.receive_whole(&mut scratch).unwrap().unwrap().frame);
        }
        assert_eq!((io.rx_frames_outstanding(), ntcp_test_available()), (Some(4), 1019));
        let last = frames.pop().unwrap();
        std::thread::spawn(move || {
            for (v, f) in frames.into_iter().enumerate() { assert_eq!(f.as_slice(), &[v as u8; 64]); }
        }).join().unwrap();
        assert_eq!((io.rx_frames_outstanding(), ntcp_test_available()), (Some(1), 1022));

        assert_eq!(send_loopback(&mut io, &[0x33; 129]), 2);
        let chain = io.receive_whole(&mut scratch).unwrap().unwrap();
        assert!(chain.frame.is_heap() && chain.frame.as_slice() == &[0x33; 129] && (chain.metadata.len, chain.frame.truesize()) == (129, 129));
        ntcp_test_external(200);
        let ext = io.receive_whole(&mut scratch).unwrap().unwrap();
        assert!(ext.frame.is_heap() && ext.frame.as_slice() == &[0x5a; 200]);
        assert_eq!((ntcp_test_external_freed(), ntcp_test_available(), io.rx_frames_outstanding()), (1, 1022, Some(1)));
        drop((chain, ext, io));
        assert_eq!((ntcp_test_available(), last.as_slice()), (1022, &[3; 64][..]));
        drop(last);
        assert_eq!(ntcp_test_available(), 1023);
    }
}

unsafe fn rx_views_equivalence(port: u16, pool: *mut c_void) {
    #[derive(Clone, Copy)]
    enum Mode { Views, FrameMeta, Copy }
    type Wave<'a> = (&'a [Vec<u8>], usize);

    unsafe fn run(port: u16, pool: *mut c_void, mode: Mode, waves: &[Wave<'_>]) -> Vec<(Vec<u8>, ntcp_io::ReceivedPacket)> {
        unsafe {
            let element = ntcp_test_element() as usize;
            let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
            io.set_rx_frame_budget(matches!(mode, Mode::Views).then_some(100));
            let (mut scratch, mut out, mut res, mut held) = (vec![0xa5; MAX_PACKET_LEN], vec![0xa5; MAX_PACKET_LEN], Vec::new(), Vec::new());
            for &(pkts, reads) in waves {
                for p in pkts { inject(p); }
                for _ in 0..reads {
                    match mode {
                        Mode::Views | Mode::FrameMeta => {
                            scratch.fill(0xa5);
                            let rec = io.receive_whole(&mut scratch).unwrap().unwrap();
                            let bytes = rec.frame.as_slice().to_vec();
                            if bytes.len() <= 128 {
                                assert!(!rec.frame.is_heap() && rec.frame.truesize() == element && scratch.iter().all(|&b| b == 0xa5));
                            } else {
                                assert!(rec.frame.is_heap() && rec.frame.truesize() == bytes.len());
                            }
                            res.push((bytes, rec.metadata));
                            held.push(rec.frame);
                        }
                        Mode::Copy => {
                            let meta = io.receive_with_metadata(&mut out).unwrap().unwrap();
                            res.push((out[..meta.len].to_vec(), meta));
                        }
                    }
                }
            }
            assert!(io.receive_whole(&mut scratch).unwrap().is_none());
            drop(held);
            if matches!(mode, Mode::Views) { assert_eq!(io.rx_frames_outstanding(), Some(0)); }
            drop(io);
            assert_eq!(ntcp_test_available(), 1023);
            res
        }
    }

    unsafe {
        let full: Vec<_> = [1, 14, 60, 64, 96, 126, 127, 128].into_iter().cycle().take(32).enumerate().map(|(i, l)| make_pattern_packet(i as u8 + 1, l)).collect();
        let multi: Vec<_> = (0..40usize).map(|i| make_pattern_packet((i as u8).wrapping_add(40), [64, 128, 129, 256, 77][i % 5])).collect();
        let s1: Vec<_> = (0..5usize).map(|i| make_pattern_packet(80 + i as u8, 60 + i * 16)).collect();
        let s2: Vec<_> = (0..6usize).map(|i| make_pattern_packet(90 + i as u8, if i == 2 { 140 } else { 64 + i * 8 })).collect();
        for waves in [&[(&full[..], 32)][..], &[(&multi[..], 40)], &[(&s1[..], 2), (&s2[..], 9)]] {
            let v = run(port, pool, Mode::Views, waves);
            assert_eq!(v, run(port, pool, Mode::FrameMeta, waves));
            assert_eq!(v, run(port, pool, Mode::Copy, waves));
        }
    }
}

unsafe fn rx_views_toggles_with_leftovers(port: u16, pool: *mut c_void) {
    unsafe {
        let mut scratch = vec![0xa5; MAX_PACKET_LEN];
        {
            let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
            io.set_rx_frame_budget(Some(100));
            for i in 0..5u64 { ntcp_test_timestamp(100 + i, 1, 0); }
            let first = io.receive_whole(&mut scratch).unwrap().unwrap();
            assert_eq!((first.frame.as_slice(), first.metadata.timestamps.hardware, ntcp_test_rx_count()), (&[0x42; 64][..], None, 0));
            io.enable_rx_timestamps(TEST_CLOCK).unwrap();
            for ts in 101..105u64 {
                let next = io.receive_whole(&mut scratch).unwrap().unwrap();
                assert!(!next.frame.is_heap() && next.frame.as_slice() == &[0x42; 64] && next.metadata.timestamps.hardware.unwrap().value == ts);
            }
            assert!(io.receive_whole(&mut scratch).unwrap().is_none());
            io.set_rx_frame_budget(Some(120));
            ntcp_test_timestamp(200, 1, 0);
            let after = io.receive_whole(&mut scratch).unwrap().unwrap();
            assert_eq!(after.metadata.timestamps.hardware.unwrap().value, 200);
            drop((first, after));
            assert_eq!(io.rx_frames_outstanding(), Some(0));
        }
        assert_eq!(ntcp_test_available(), 1023);

        {
            let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
            io.set_rx_frame_budget(Some(100));
            let pkts: Vec<_> = (0..6u8).map(|i| make_pattern_packet(10 + i, 64 + usize::from(i) * 4)).collect();
            for p in &pkts { inject(p); }
            let f0 = io.receive_whole(&mut scratch).unwrap().unwrap();
            assert_eq!((f0.frame.as_slice(), ntcp_test_rx_count()), (pkts[0].as_slice(), 0));
            io.set_rx_frame_budget(None);
            let f1 = io.receive_whole(&mut scratch).unwrap().unwrap();
            assert!(!f1.frame.is_heap() && f1.frame.as_slice() == pkts[1].as_slice());
            let mut copy = [0u8; 256];
            let m2 = io.receive_with_metadata(&mut copy).unwrap().unwrap();
            assert_eq!(&copy[..m2.len], pkts[2].as_slice());
            io.set_rx_frame_budget(Some(100));
            for exp in &pkts[3..6] {
                let next = io.receive_whole(&mut scratch).unwrap().unwrap();
                assert!(!next.frame.is_heap() && next.frame.as_slice() == exp.as_slice());
            }
            assert!(io.receive_whole(&mut scratch).unwrap().is_none());
            let next_pkt = make_pattern_packet(77, 90);
            inject(&next_pkt);
            scratch.fill(0xa5);
            let fresh = io.receive_whole(&mut scratch).unwrap().unwrap();
            assert!(!fresh.frame.is_heap() && fresh.frame.as_slice() == next_pkt.as_slice() && scratch.iter().all(|&b| b == 0xa5));
            drop((f0, f1, fresh));
            assert_eq!(io.rx_frames_outstanding(), Some(0));
        }
        assert_eq!(ntcp_test_available(), 1023);
    }
}

unsafe fn drop_with_leftovers_and_outstanding_frames(port: u16, pool: *mut c_void) {
    unsafe {
        let mut scratch = vec![0xa5; MAX_PACKET_LEN];
        let pkts: Vec<_> = (0..36u8).map(|i| make_pattern_packet(20 + i, if i == 4 || i == 6 { 129 } else { 64 })).collect();
        let mut held = Vec::new();
        {
            let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
            io.set_rx_frame_budget(Some(100));
            for p in &pkts { inject(p); }
            assert_eq!(ntcp_test_available(), 1023 - 38);
            for p in &pkts[..3] {
                let rec = io.receive_whole(&mut scratch).unwrap().unwrap();
                assert!(!rec.frame.is_heap() && rec.frame.as_slice() == p.as_slice());
                held.push(rec.frame);
            }
            assert_eq!((ntcp_test_rx_count(), io.rx_frames_outstanding(), ntcp_test_available()), (4, Some(3), 1023 - 38));
        }
        assert_eq!((ntcp_test_rx_count(), ntcp_test_available()), (4, 1023 - 7));
        assert_eq!(held.remove(0).as_slice(), pkts[0].as_slice());
        assert_eq!(ntcp_test_available(), 1023 - 6);
        let (e1, e2) = (pkts[1].clone(), pkts[2].clone());
        std::thread::spawn(move || {
            assert_eq!((held[0].as_slice(), held[1].as_slice()), (e1.as_slice(), e2.as_slice()));
        }).join().unwrap();
        assert_eq!(ntcp_test_available(), 1023 - 4);

        let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
        io.set_rx_frame_budget(Some(100));
        for p in &pkts[32..36] { assert_eq!(io.receive_whole(&mut scratch).unwrap().unwrap().frame.as_slice(), p.as_slice()); }
        assert!(io.receive_whole(&mut scratch).unwrap().is_none());
        drop(io);
        assert_eq!(ntcp_test_available(), 1023);
    }
}

unsafe fn rx_views_fault_injected_mbufs(port: u16, pool: *mut c_void) {
    unsafe {
        let mut scratch = vec![0xa5; MAX_PACKET_LEN];
        let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
        io.set_rx_frame_budget(Some(100));

        let (da, ch, db, ext0) = (make_pattern_packet(1, 64), make_pattern_packet(2, 129), make_pattern_packet(3, 80), ntcp_test_external_freed());
        inject(&da);
        inject(&ch);
        ntcp_test_external(200);
        ntcp_test_shared_ref(0x77, 64);
        ntcp_test_other_pool(0x88, 64);
        assert_eq!(ntcp_test_other_pool_available(), 62);
        inject(&db);

        let mut take_check = |exp: &[u8], heap: bool| {
            scratch.fill(0xa5);
            let rec = io.receive_whole(&mut scratch).unwrap().unwrap();
            assert_eq!((rec.frame.as_slice(), rec.frame.is_heap()), (exp, heap));
            if !heap { assert!(scratch.iter().all(|&b| b == 0xa5)); }
            rec.frame
        };
        let f0 = take_check(&da, false);
        let f1 = take_check(&ch, true);
        let f2 = take_check(&[0x5a; 200], true);
        assert_eq!(ntcp_test_external_freed(), ext0 + 1);
        let f3 = take_check(&[0x77; 64], true);
        assert_eq!(ntcp_test_release_shared_ref(), 1);
        let f4 = take_check(&[0x88; 64], true);
        assert_eq!(ntcp_test_other_pool_available(), 63);
        let f5 = take_check(&db, false);
        assert_eq!((io.receive_whole(&mut scratch).unwrap().map(|_| ()), io.rx_frames_outstanding()), (None, Some(2)));
        drop((f0, f1, f2, f3, f4, f5));
        assert_eq!((io.rx_frames_outstanding(), ntcp_test_available()), (Some(0), 1023));

        // Burst 2: transformed + corrupt bracketed by valid direct packets.
        let (before, after) = (make_pattern_packet(4, 64), make_pattern_packet(5, 64));
        inject(&before);
        for k in 0..3 { ntcp_test_transformed(k); }
        ntcp_test_corrupt();
        ntcp_test_corrupt_bounds();
        ntcp_test_corrupt_next();
        inject(&after);

        let r0 = io.receive_whole(&mut scratch).unwrap().unwrap();
        assert!(!r0.frame.is_heap() && r0.frame.as_slice() == before.as_slice());
        drop(r0);
        for (count, check_eio) in [(3, false), (3, true)] {
            for _ in 0..count {
                let mut frame = None;
                scratch.fill(0xa5);
                let err = io.receive_frame(&mut scratch, &mut frame).unwrap_err();
                if check_eio { assert_eq!(err.raw_os_error(), Some(libc::EIO)); } else { assert_eq!(err.kind(), std::io::ErrorKind::Unsupported); }
                assert!(frame.is_none() && scratch.iter().all(|&b| b == 0xa5));
            }
        }
        let r1 = io.receive_whole(&mut scratch).unwrap().unwrap();
        assert!(!r1.frame.is_heap() && r1.frame.as_slice() == after.as_slice());
        drop(r1);
        assert!(io.receive_whole(&mut scratch).unwrap().is_none());
        drop(io);
        assert_eq!(ntcp_test_available(), 1023);
    }
}

unsafe fn transmit_rewrite_and_midchain_nombuf(port: u16, pool: *mut c_void) {
    unsafe {
        let mut io = Dpdk::from_borrowed(port, 0, 0, pool).unwrap();
        let mut out = vec![0u8; MAX_PACKET_LEN];

        let err = io.transmit(&[]).unwrap_err();
        assert_eq!((err.kind(), err.raw_os_error(), ntcp_test_tx_count(), ntcp_test_available()),
            (std::io::ErrorKind::InvalidInput, Some(libc::EINVAL), 0, 1023));

        for len in [1usize, 64, 127, 128, 129, 255, 256, 257, 384, 385] {
            let pkt = make_pattern_packet((len % 251) as u8, len);
            assert_eq!(send_loopback(&mut io, &pkt) as usize, len.div_ceil(128));
            assert_eq!((io.receive(&mut out).unwrap(), &out[..len], ntcp_test_available()), (Some(len), pkt.as_slice(), 1023));
        }

        let three_seg = make_pattern_packet(0x3c, 257);
        for (attempt, leave) in [0u32, 1, 2].into_iter().enumerate() {
            ntcp_test_hold(leave);
            assert_eq!((io.transmit(&three_seg).unwrap(), ntcp_test_tx_count(), ntcp_test_available()), (TxOutcome::WouldBlock, 0, leave));
            assert_eq!((io.tx_nombuf(), io.device_counters().unwrap().tx_nombuf), ((attempt + 1) as u64, (attempt + 1) as u64));
            ntcp_test_release();
            assert_eq!(ntcp_test_available(), 1023);
        }

        ntcp_test_hold(3);
        assert_eq!((io.transmit(&three_seg).unwrap(), ntcp_test_available()), (TxOutcome::Submitted, 0));
        io.flush_transmit().unwrap();
        assert_eq!((ntcp_test_loopback(), io.receive(&mut out).unwrap(), &out[..257], ntcp_test_available()), (3, Some(257), three_seg.as_slice(), 3));
        ntcp_test_release();
        assert_eq!(ntcp_test_available(), 1023);
    }
}

#[cfg(feature = "tx-acceptance")]
mod acceptance {
    use super::*;
    use common::send_tagged;
    use ntcp_io::{FastPathTxFlags, TxToken};
    use ntcp_io_dpdk::TxAcceptedData;

    unsafe extern "C" {
        fn ntcp_test_take(out: *mut u8, cap: u32, mss: *mut u32) -> u32;
    }

    pub(super) unsafe fn run(port: u16, pool: *mut c_void) {
        // The caller owns the isolated ring and keeps it alive through every drop.
        let queue = || unsafe { Dpdk::from_borrowed(port, 0, 0, pool).unwrap() };
        setup_and_loss(queue);
        overflow_and_recovery(queue());
        for last in 0..4 {
            inline_and_retry(queue(), last);
            assert_eq!(unsafe { ntcp_test_available() }, 1023);
        }
        for initial in [0, 4, 7] {
            final_flush(queue(), initial);
            assert_eq!(unsafe { ntcp_test_available() }, 1023);
        }
    }

    fn take(io: &mut Dpdk, marker: u8) {
        let mut out = [0; 64];
        assert_eq!(unsafe { ntcp_test_loopback() }, 1);
        assert_eq!(io.receive(&mut out).unwrap(), Some(64));
        assert_eq!(out, [marker; 64]);
    }

    fn setup_and_loss(queue: impl Fn() -> Dpdk) {
        let mut io = queue();
        assert_eq!(io.tx_acceptance_position(), None);
        for i in 0..4 {
            send_tagged(&mut io, i, i as u8, TxToken::Invalid);
        }
        assert!(io.enable_tx_acceptance(8).is_err());
        assert_eq!(io.flush_transmit().unwrap(), 0);
        assert!(io.enable_tx_acceptance(8).is_err());
        for i in 0..4 { take(&mut io, i); }
        drop(io);

        let mut io = queue();
        assert!(io.enable_tx_acceptance(0).is_err());
        let mut reader = io.enable_tx_acceptance(2).unwrap();
        assert!(io.enable_tx_acceptance(2).is_err());
        drop(io);
        assert!(reader.read().is_none() && reader.seal().unwrap().matches(0, 0));

        let overflow = TxToken::Data {
            core_index: 1, core_generation: 2, absolute_start: u64::MAX, payload_len: 1.try_into().unwrap(),
        };
        for token in [TxToken::Missing, TxToken::Invalid, overflow] {
            let mut io = queue();
            let mut reader = io.enable_tx_acceptance(8).unwrap();
            let flags = FastPathTxFlags::default();
            assert!(io.transmit_fast_path_in_place_staged_tagged(129, flags, token, |_| unreachable!()).is_err());
            assert!(io.transmit_tagged(&[], token).is_err());
            assert!(!reader.lost());
            if token == TxToken::Missing {
                assert_eq!(io.transmit(&[1; 64]).unwrap(), TxOutcome::Submitted);
            } else {
                send_tagged(&mut io, 3, 1, token);
            }
            assert!(reader.lost() && reader.read().is_none());
            send_tagged(&mut io, 2, 2, TxToken::data(1, 2, 3, 10));
            io.flush_transmit().unwrap();
            take(&mut io, 1);
            take(&mut io, 2);
            drop(io);
            let batch = reader.read().unwrap();
            assert_eq!((batch.count, batch.data_mask, batch.data[0].absolute_start), (2, 2, 3));
            assert!(reader.seal().unwrap().lost);
        }
    }

    fn overflow_and_recovery(mut io: Dpdk) {
        let mut reader = io.enable_tx_acceptance(2).unwrap();
        let token = TxToken::data(0, 23, 90, 6);
        // One slot is free when the second burst needs two. It cannot
        // publish even a header, but the accepted position still advances.
        send_tagged(&mut io, 0, 1, TxToken::Control);
        io.flush_transmit().unwrap();
        send_tagged(&mut io, 1, 2, token);
        io.flush_transmit().unwrap();
        assert_eq!(io.tx_acceptance_position(), Some(2));
        assert!(reader.lost());
        assert_eq!(reader.read().unwrap().first_position, 0);
        assert!(reader.read().is_none());
        send_tagged(&mut io, 3, 3, token);
        io.flush_transmit().unwrap();
        for marker in 1..=3 { take(&mut io, marker); }
        drop(io);
        let seal = reader.seal().unwrap();
        assert_eq!((seal.appended, seal.accepted, seal.discarded, seal.positive_bursts), (3, 3, 0, 3));
        assert!(seal.lost && !seal.matches(3, 3));
        assert_eq!(reader.read().unwrap().first_position, 2);
        assert!(reader.read().is_none());
    }

    fn inline_and_retry(mut io: Dpdk, last: usize) {
        let mut reader = io.enable_tx_acceptance(64).unwrap();
        let send = |io: &mut Dpdk, i: u8| {
            let token = if i % 5 == 0 { TxToken::Control } else { TxToken::data(65_536, 1 << 40, u64::from(i) << 33, 10) };
            send_tagged(io, (usize::from(i) + last + 1) % 4, i, token);
        };
        for i in 0..31 { send(&mut io, i); }
        assert_eq!(io.tx_acceptance_position(), Some(0));
        send(&mut io, 31); // Each append site gets a turn filling the stage.
        assert_eq!((io.tx_acceptance_position(), io.tx_staged()), (Some(7), 25));
        for i in 32..39 { send(&mut io, i); }
        assert_eq!(io.flush_transmit().unwrap(), 32);
        assert_eq!(io.transmit_fast_path_in_place_staged_tagged(64, Default::default(), TxToken::Invalid,
            |_| unreachable!()).unwrap(), TxOutcome::WouldBlock);
        assert_eq!(io.tx_acceptance_position(), Some(7));
        take(&mut io, 0);
        take(&mut io, 1);
        // Making room accepts two older frames. The proposed one runs out of
        // mbufs, so its invalid tag must have no effect on any later append.
        unsafe { ntcp_test_hold(0) };
        assert_eq!(io.transmit_tagged(&[99; 64], TxToken::Invalid).unwrap(), TxOutcome::WouldBlock);
        unsafe { ntcp_test_release() };
        assert_eq!((io.tx_acceptance_position(), io.tx_staged()), (Some(9), 30));
        send(&mut io, 39);
        send(&mut io, 40);
        for i in 2..41 {
            if unsafe { ntcp_test_tx_count() } == 0 { io.flush_transmit().unwrap(); }
            take(&mut io, i);
        }
        assert_eq!((io.tx_acceptance_position(), io.tx_staged()), (Some(41), 0));
        assert!(!reader.lost() && reader.seal().is_none());
        drop(io);
        let mut first = 0;
        for count in [7, 2, 7, 7, 7, 7, 4] {
            let batch = reader.read().unwrap();
            assert_eq!((batch.first_position, batch.count), (first, count));
            let mut data = batch.data.iter();
            for bit in 0..count {
                let i = first + u64::from(bit);
                assert_eq!(batch.data_mask & (1 << bit) != 0, i % 5 != 0);
                if i % 5 != 0 {
                    assert_eq!(*data.next().unwrap(), TxAcceptedData {
                        core_index: 65_536, core_generation: 1 << 40, absolute_start: i << 33, payload_len: 10,
                    });
                }
            }
            assert!(data.next().is_none());
            first += u64::from(count);
        }
        assert!(reader.read().is_none() && reader.seal().unwrap().matches(41, 7));
    }

    fn final_flush(mut io: Dpdk, initial: u16) {
        // The PMD takes all, some, or none at drop. Only the first positive
        // batch fits in the recorder. The allocation cache is never a discard.
        let mut reader = io.enable_tx_acceptance(1).unwrap();
        for i in 0..initial { send_tagged(&mut io, 3, i as u8, TxToken::Control); }
        assert_eq!(io.flush_transmit().unwrap(), 0);
        for i in initial..initial + 5 { send_tagged(&mut io, 3, i as u8, TxToken::Control); }
        assert!(reader.seal().is_none() && !reader.lost());
        drop(io);
        let seal = reader.seal().unwrap();
        let accepted = (initial + 5).min(7);
        let bursts = if initial == 4 { 2 } else { 1 };
        assert_eq!((seal.appended, seal.accepted, seal.discarded),
            ((initial + 5).into(), accepted.into(), (initial + 5 - accepted).into()));
        assert_eq!((seal.stats_packets, seal.stats_positive_bursts, seal.positive_bursts), (accepted.into(), bursts, bursts));
        assert_eq!(seal.lost, initial != 0);
        let batch = reader.read().unwrap();
        assert_eq!((batch.count, batch.data_mask), (if initial == 0 { 5 } else { initial }, 0));
        assert!(reader.read().is_none());
        for i in 0..accepted {
            let mut wire = [0; 64];
            let mut mss = 0;
            assert_eq!(unsafe { ntcp_test_take(wire.as_mut_ptr(), 64, &mut mss) }, 64);
            assert_eq!(wire, [i as u8; 64]);
        }
    }
}
