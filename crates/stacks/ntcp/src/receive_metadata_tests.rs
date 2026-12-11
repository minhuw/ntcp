use crate::test_support::{addresses, ip_meta, make_endpoint, seg_hdr};
use crate::*;
use alloc::{vec, vec::Vec};
use core::num::NonZeroU16;

struct Receiver {
    e: Endpoint,
    id: ConnectionId,
    ip: IpMetadata,
    ack: u32,
    seq: u32,
    now: u64,
}

impl Receiver {
    fn new(ipv4: bool) -> Self {
        let (remote, local) = addresses(!ipv4, 40000);
        let mut e = make_endpoint(
            EndpointConfig {
                connection: ConnectionConfig {
                    timestamps: false, sack: false, receive_capacity: 65536, mss: 1460,
                    delayed_ack_us: 200_000, adaptive_ack: false, ..Default::default()
                },
                ..Default::default()
            },
            9,
            0,
        );
        let listener = e.listen(local, 1).unwrap();
        let ip = ip_meta(remote.ip(), local.ip());
        let mut b = [0; 128];
        let n = wire::encode(ip, seg_hdr(40000, 8080, 0, 0, wire::SYN, 32000), &[2, 4, 4, 76], &[], &mut b).unwrap();
        e.input(1, ip, &b[..n]).unwrap();
        let p = e.poll_transmit(1, &mut b, 64).unwrap().packet.unwrap();
        let ack = wire::parse(p.ip, &b[..p.len]).unwrap().header.sequence.wrapping_add(1);
        let n = wire::encode(ip, seg_hdr(40000, 8080, 1, ack, wire::ACK, 32000), &[], &[], &mut b).unwrap();
        e.input(2, ip, &b[..n]).unwrap();
        let id = e.accept(listener).unwrap();
        Self { e, id, ip, ack, seq: 1, now: 2 }
    }

    fn packet(&self, len: usize, flags: u8, seq: u32) -> Vec<u8> {
        let mut b = vec![0; len + 20];
        wire::encode(self.ip, seg_hdr(40000, 8080, seq, self.ack, flags, 32000), &[], &vec![0x53; len], &mut b).unwrap();
        b
    }

    fn meta(size: Option<u16>) -> RxPacketMetadata {
        RxPacketMetadata { tcp_segment_size: size.and_then(NonZeroU16::new), ..Default::default() }
    }

    fn feed(&mut self, len: usize, size: Option<u16>, push: bool) {
        self.now += 1;
        let b = self.packet(len, wire::ACK | if push { wire::PSH } else { 0 }, self.seq);
        assert_eq!(self.e.input_with_metadata(self.now, self.ip, 0, Ipv4Options::default(), &b, Self::meta(size)).unwrap(), InputDisposition::Processed);
        self.seq = self.seq.wrapping_add(len as u32);
    }

    fn estimate(&self) -> u32 { self.e.transport_info(self.id).unwrap().received_mss }
}

#[test]
fn receive_segment_estimate_distinguishes_raw_gro_and_direction_in_both_families() {
    for ipv4 in [true, false] {
        for (len, size, expected) in [(1000, None, 1000), (10000, Some(1000), 1000), (10037, Some(1000), 1000), (10000, None, 1460)] {
            let mut r = Receiver::new(ipv4);
            assert_eq!((r.estimate(), r.e.transport_info(r.id).unwrap().mss), (536, 1100));
            r.feed(len, size, false);
            assert_eq!((r.estimate(), r.e.transport_info(r.id).unwrap().advertised_mss), (expected, 1460));
            let mut b = vec![0; len];
            assert_eq!(r.e.read(r.id, &mut b).unwrap(), len);
            assert!(b.iter().all(|&x| x == 0x53));
            if len >= 2920 {
                let mut b = [0; 128];
                let p = r.e.poll_transmit(r.now, &mut b, 64).unwrap().packet.unwrap();
                assert_eq!(wire::parse(p.ip, &b[..p.len]).unwrap().header.acknowledgment, r.seq);
                assert!(r.e.poll_transmit(r.now, &mut b, 64).unwrap().packet.is_none());
            }
        }
    }
}

#[test]
fn measured_size_adaptation_delayed_ack_and_invalid_metadata() {
    let mut r = Receiver::new(true);
    r.feed(1000, None, false);
    assert_eq!(r.estimate(), 1000);
    r.feed(64, None, true);
    r.feed(64, None, true);
    assert_eq!(r.estimate(), 1000);
    r.feed(600, None, false);
    assert_eq!(r.estimate(), 1000);
    r.feed(600, None, false);
    assert_eq!(r.estimate(), 600);
    r.feed(1100, None, false);
    assert_eq!(r.estimate(), 1100);
    r.feed(2500, Some(500), true);
    assert_eq!(r.estimate(), 500);

    for size in [None, Some(100)] {
        let mut r = Receiver::new(true);
        r.feed(200, size, false);
        let mut b = [0; 128];
        let p = r.e.poll_transmit(r.now, &mut b, 64).unwrap().packet;
        assert_eq!(p.is_some(), size.is_some());
        if let Some(p) = p {
            assert_eq!(wire::parse(p.ip, &b[..p.len]).unwrap().header.acknowledgment, 201);
        }
    }

    let mut r = Receiver::new(true);
    let original = r.e.transport_info(r.id).unwrap();
    for (len, size, flags) in [
        (100, 101, wire::ACK), (0, 1, wire::ACK), (100, 100, wire::SYN | wire::ACK),
        (100, 100, wire::RST | wire::ACK), (100, 100, wire::URG | wire::ACK), (100, 100, 0),
    ] {
        let b = r.packet(len, flags, r.seq);
        assert_eq!(
            r.e.input_with_metadata(10000, r.ip, 0, Ipv4Options::default(), &b, Receiver::meta(Some(size))),
            Err(EndpointError::Connection(Error::InvalidArgument))
        );
        assert_eq!(r.e.transport_info(r.id).unwrap(), original);
    }
    let mut b = r.packet(1000, wire::ACK, r.seq);
    b[20] ^= 1;
    assert_eq!(r.e.input_with_metadata(10000, r.ip, 0, Ipv4Options::default(), &b, Receiver::meta(Some(1000))).unwrap(), InputDisposition::Dropped);
    r.feed(1000, None, false);
    assert_eq!(r.estimate(), 1000);
    let b = r.packet(1400, wire::ACK, r.seq.wrapping_add(1_000_000));
    r.e.input(r.now + 1, r.ip, &b).unwrap();
    assert_eq!(r.estimate(), 1000);
}
