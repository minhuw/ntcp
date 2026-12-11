mod common;

use common::*;
use ntcp_native::*;
use std::io::IoSlice;

struct TsoPair {
    pair: Pair,
    id: ConnId,
    peer: ConnId,
}

impl TsoPair {
    fn new() -> Self {
        let mut pair = Pair::build(
            false,
            false,
            |_| {},
            |_| {},
            |w| w.with_max_packet_len(65535),
            |w| w.with_tso(Some(tso_mlx5())).with_record_tso(),
        );
        pair.budget = BUDGET64;
        let peer = pair.client.connect(pair.server_addr).unwrap();
        let id = pair.accept();
        pair.client.drive(pair.now, BUDGET64).unwrap();
        pair.server.set_nodelay(id, true).unwrap();
        pair.server_ctrl.clear_tso_logs();
        Self { pair, id, peer }
    }

    fn flush(&mut self) -> Vec<SentKind> {
        self.pair.now += 10;
        self.pair.server.drive(self.pair.now, FLUSH).unwrap();
        self.pair.server_ctrl.take_tso_sent()
    }

    fn push(&mut self) -> Vec<SentKind> {
        self.pair.now += 10;
        let report = self.pair.server.push(self.id, self.pair.now).unwrap();
        assert!(!report.more && !report.tx_blocked);
        self.pair.server_ctrl.take_tso_sent()
    }

    fn read(&mut self) -> Vec<u8> {
        self.pair.now += 10;
        self.pair.client.drive(self.pair.now, BUDGET64).unwrap();
        read_all(&mut self.pair.client, self.peer)
    }
}

#[test]
fn pushed_writes_leave_whole_in_their_flush_drive() {
    let mut p = TsoPair::new();
    for len in [24, 4096] {
        let w = p.pair.server.try_write(p.id, &vec![9; len], WriteOptions::default());
        assert_eq!(w.unwrap().accepted, len);
    }
    assert_eq!(
        p.flush(),
        [SentKind::Scalar(1448, true), SentKind::Aggregate(2, 2672, true)]
    );
    assert_eq!(p.pair.server.transport_info(p.id).unwrap().notsent_bytes, 0);
    assert_eq!(p.read().len(), 4120);
}

#[test]
fn pushed_writes_leave_whole_in_their_push() {
    let mut p = TsoPair::new();
    for len in [24, 4096] {
        let w = p.pair.server.try_write(p.id, &vec![9; len], WriteOptions::default());
        assert_eq!(w.unwrap().accepted, len);
    }
    assert_eq!(
        p.push(),
        [SentKind::Scalar(1448, true), SentKind::Aggregate(2, 2672, true)]
    );
    assert_eq!(p.push(), []);
    assert_eq!(p.pair.server.transport_info(p.id).unwrap().notsent_bytes, 0);
    assert_eq!(p.read().len(), 4120);
}

#[test]
fn a_vectored_write_pushes_only_its_end() {
    let mut p = TsoPair::new();
    let (header, data) = (vec![1; 24], vec![2; 4096]);
    let start = p.pair.server.send_progress(p.id).unwrap().queued_end;
    let r = p
        .pair
        .server
        .try_write_vectored(p.id, &[IoSlice::new(&header), IoSlice::new(&data)])
        .unwrap();
    assert_eq!((r.accepted, r.range.start, r.range.end), (4120, start, start + 4120));
    assert_eq!(p.flush(), [SentKind::Aggregate(3, 4120, true)]);
    assert_eq!(
        p.pair.server_ctrl.data_segments(),
        [(1448, false), (1448, false), (1224, true)]
    );
    assert_eq!(p.read(), [header, data].concat());
}

#[test]
fn a_vectored_write_takes_a_prefix_and_pushes_its_last_byte() {
    let mut p = TsoPair::new();
    p.pair.server.set_send_buffer(p.id, 4096).unwrap();
    let slices: Vec<Vec<u8>> = (1..=6).map(|n| vec![n; 1000]).collect();
    let bufs: Vec<IoSlice<'_>> = slices.iter().map(|s| IoSlice::new(s)).collect();
    let r = p.pair.server.try_write_vectored(p.id, &bufs).unwrap();
    let taken = r.accepted;
    assert!(taken > 1000 && taken < 6000 && !taken.is_multiple_of(1000), "{taken}");
    assert_eq!(r.range.end - r.range.start, taken as u64);
    p.flush();
    let segs = p.pair.server_ctrl.data_segments();
    assert_eq!(segs.iter().map(|s| s.0).sum::<usize>(), taken);
    assert!(segs.last().unwrap().1);
    assert!(segs[..segs.len() - 1].iter().all(|s| !s.1));
    assert_eq!(p.read(), slices.concat()[..taken]);
    assert!(matches!(
        p.pair.server.try_write_vectored(p.id, &bufs),
        Err(Error::WouldBlock(BlockReason::SendBuffer))
    ));
}

#[test]
fn a_vectored_write_taking_a_prefix_raises_writable_when_room_returns() {
    let mut p = TsoPair::new();
    p.pair.server.set_send_buffer(p.id, 4096).unwrap();
    let slices: Vec<Vec<u8>> = (1..=6).map(|n| vec![n; 1000]).collect();
    let bufs: Vec<IoSlice<'_>> = slices.iter().map(|s| IoSlice::new(s)).collect();
    let taken = p.pair.server.try_write_vectored(p.id, &bufs).unwrap().accepted;
    assert!(taken > 0 && taken < 6000, "{taken}");
    p.flush();
    assert_eq!(p.read().len(), taken);
    let mut writable = false;
    for _ in 0..100 {
        p.pair.now += MS;
        p.pair.server.drive(p.pair.now, BUDGET64).unwrap();
        writable |= drain_events(&mut p.pair.server).contains(&Event::Writable(p.id));
        if writable {
            break;
        }
        p.read();
    }
    assert!(writable, "no Writable after the ACK");
    assert!(p.pair.server.try_write_vectored(p.id, &bufs).unwrap().accepted > 0);
}

#[test]
fn an_empty_vectored_write_takes_nothing() {
    let mut p = TsoPair::new();
    let start = p.pair.server.send_progress(p.id).unwrap().queued_end;
    for bufs in [&[][..], &[IoSlice::new(&[]), IoSlice::new(&[])][..]] {
        let r = p.pair.server.try_write_vectored(p.id, bufs).unwrap();
        assert_eq!((r.accepted, r.range.start, r.range.end), (0, start, start));
    }
    assert_eq!(p.flush(), []);
    let r = p
        .pair
        .server
        .try_write_vectored(
            p.id,
            &[IoSlice::new(&[]), IoSlice::new(&[5; 100]), IoSlice::new(&[])],
        )
        .unwrap();
    assert_eq!(r.accepted, 100);
    assert_eq!(p.flush(), [SentKind::Scalar(100, true)]);
}
