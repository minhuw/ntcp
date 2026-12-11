use ntcp::{
    ConnectionConfig, ConnectionId, Endpoint, EndpointConfig, GsoLimits, InitialWindow, Payload,
    TransmitAttempt, TransmitSegmentation,
    wire::{self, FIN},
};
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Output {
    Scalar,
    Reserved,
    Shared,
    Gso,
    SharedGso,
}

impl Output {
    fn enable(self, e: &mut Endpoint) {
        match self {
            Self::Scalar => return,
            Self::Gso | Self::SharedGso => e
                .enable_output_reservations_with_gso(
                    1,
                    GsoLimits { max_bytes: 16000, max_segments: 8 },
                )
                .unwrap(),
            _ => e.enable_output_reservations().unwrap(),
        }
        if matches!(self, Self::Shared | Self::SharedGso) {
            e.enable_shared_output(8).unwrap();
        }
    }
    fn shared(self) -> bool {
        matches!(self, Self::Shared | Self::SharedGso)
    }
}

struct Frame {
    bytes: Vec<u8>,
    token: Option<TransmitAttempt>,
    segmentation: Option<TransmitSegmentation>,
}
impl Frame {
    fn tcp(&self) -> wire::Segment<'_> {
        let p = ntcp_ip6::parse(&self.bytes).unwrap();
        assert_eq!(wire::checksum(p.ip, p.payload).unwrap(), 0);
        wire::parse(p.ip, p.payload).unwrap()
    }
    fn deliver(&self, peer: &mut Endpoint, now: u64) {
        let p = ntcp_ip6::parse(&self.bytes).unwrap();
        self.tcp();
        peer.input(now, p.ip, p.payload).unwrap();
    }
    fn accept(&self, e: &mut Endpoint, now: u64) {
        if let Some(token) = self.token {
            assert!(e.accept_transmit(now, token).unwrap());
            assert!(!e.accept_transmit(now, token).unwrap());
        }
    }
}

fn poll(e: &mut Endpoint, id: ConnectionId, now: u64, mode: Output, bound: usize) -> Option<Frame> {
    let mut tcp = vec![0xa5; 16384];
    let mut payload = Vec::with_capacity(8);
    let (out, token) = match mode {
        Output::Scalar => (e.poll_transmit(now, &mut tcp, 64).unwrap(), None),
        _ if mode.shared() => e.poll_reserved_transmit_shared_for(now, id, &mut tcp, &mut payload, 64).unwrap(),
        _ => e.poll_reserved_transmit_for(now, id, &mut tcp, 64).unwrap(),
    };
    let tx = out.packet?;
    let segmentation = token.and_then(|t| e.transmit_segmentation(t));
    let external = payload.iter().map(Payload::len).sum::<usize>();
    let resident = tx.len - external;
    let mut bytes = vec![0; 40 + tx.len];
    bytes[40..40 + resident].copy_from_slice(&tcp[..resident]);
    if external != 0 {
        assert!(tcp[resident..].iter().all(|&b| b == 0xa5));
        assert_eq!(ntcp_ip6::encode_shared_header(&mut bytes[..40 + resident], tx, resident).unwrap(), 40 + resident);
        let mut cursor = 40 + resident;
        for p in &payload {
            bytes[cursor..cursor + p.len()].copy_from_slice(p.as_slice());
            cursor += p.len();
        }
    } else {
        assert_eq!(ntcp_ip6::encode(&mut bytes, tx).unwrap(), bytes.len());
    }
    assert!(bytes.len() <= bound, "{mode:?}: {} > {bound}", bytes.len());
    let frame = Frame { bytes, token, segmentation };
    frame.tcp();
    Some(frame)
}

fn take(e: &mut Endpoint, id: ConnectionId, now: u64, mode: Output, bound: usize) -> Frame {
    let f = poll(e, id, now, mode, bound).expect("packet");
    f.accept(e, now);
    f
}

fn pump(a: &mut Endpoint, b: &mut Endpoint, ids: (ConnectionId, ConnectionId), now: u64, mode: Output, bound: usize) -> Vec<Frame> {
    let mut frames = Vec::new();
    for _ in 0..200 {
        let mut progress = false;
        let mut outbound = [Vec::new(), Vec::new()];
        for dir in 0..2 {
            let (src, id) = if dir == 0 { (&mut *a, ids.0) } else { (&mut *b, ids.1) };
            loop {
                if let Some(f) = poll(src, id, now, mode, bound) {
                    f.accept(src, now);
                    outbound[dir].push(f);
                    progress = true;
                }
                if !src.is_output_reserved(id) {
                    break;
                }
            }
        }
        for (dir, batch) in outbound.into_iter().enumerate() {
            for f in batch {
                f.deliver(if dir == 0 { &mut *b } else { &mut *a }, now);
                frames.push(f);
            }
        }
        if !progress {
            return frames;
        }
    }
    panic!("output did not drain");
}

fn pair(timestamps: bool, send_limit: u16, mode: Output) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let c = ConnectionConfig {
        mss: 4096,
        send_capacity: 65536,
        receive_capacity: 32768,
        receive_ip_payload_limit: 6020,
        send_ip_payload_limit: send_limit,
        timestamps,
        sack: true,
        nagle: false,
        delayed_ack_us: 0,
        initial_window: InitialWindow::Iw10,
        ..Default::default()
    };
    let mk = |s| {
        Endpoint::new(
            EndpointConfig { max_connections: 16, max_listeners: 2, connection: c.clone(), ..Default::default() },
            [s; 32],
            0,
            |_| true,
        )
        .unwrap()
    };
    let (mut a, mut b) = (mk(1), mk(2));
    mode.enable(&mut a);
    mode.enable(&mut b);
    let local: SocketAddr = "[2001:db8::1]:40000".parse().unwrap();
    let remote: SocketAddr = "[2001:db8::2]:8080".parse().unwrap();
    let listener = b.listen(remote, 8).unwrap();
    b.set_listener_user_mss(listener, Some(5000)).unwrap();
    let id = a.connect(0, local, remote).unwrap();
    let syn = take(&mut a, id, 1, mode, 1280);
    assert_eq!(syn.tcp().options.mss, Some(4096));
    syn.deliver(&mut b, 1);
    let peer = b.connection_id(ntcp::Tuple { local: remote, remote: local }).unwrap();
    let synack = take(&mut b, peer, 2, mode, 1280);
    assert_eq!(synack.tcp().options.mss, Some(4096));
    synack.deliver(&mut a, 2);
    take(&mut a, id, 3, mode, 1280).deliver(&mut b, 3);
    assert_eq!(b.accept(listener).unwrap(), peer);
    assert_eq!((a.path_mtu_info(id).unwrap(), b.path_mtu_info(peer).unwrap()), (None, None));
    (a, b, id, peer)
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-1
//= type=test
//= reason=Shared active/passive construction caps only the disabled IPv6 send IP-payload budget at the minimum link MTU minus the supported base header, preserving smaller caller limits, receive capability and configured storage. Actual codec/peer tests cover boundary-sized scalar, reserved, shared and coalesced output, options, RTO repair, Fast Open, live MSS updates and TIME-WAIT reopening; enabled discovery retains larger packets and validated growth. Smaller packets can cost throughput; discovery defaults are unchanged.
//# Nodes not implementing Path MTU Discovery must use the IPv6 minimum link MTU
//# defined in [RFC8200] as the maximum packet size. In most cases, this will result
//# in the use of smaller packets than necessary, because most paths have a PMTU
//# greater than the IPv6 minimum link MTU. A node sending packets much smaller than
//# the Path MTU allows is wasting network resources and probably getting
//# suboptimal throughput.
#[test]
fn disabled_ipv6_codec_peer_boundaries_options_loss_and_output_modes() {
    for (mode, timestamps, limit) in [
        (Output::Scalar, false, u16::MAX),
        (Output::Scalar, true, 1000),
        (Output::Reserved, true, u16::MAX),
        (Output::Shared, true, u16::MAX),
        (Output::Gso, true, u16::MAX),
        (Output::SharedGso, false, 1000),
    ] {
        let bound = 40 + usize::from(limit.min(1240));
        let (mut a, mut b, id, peer) = pair(timestamps, limit, mode);
        let data: Vec<_> = (0..20000).map(|n| n as u8).collect();
        if mode.shared() {
            assert_eq!(a.write_shared(id, Payload::from_vec(data.clone()), false, false, None).unwrap(), data.len());
        } else {
            assert_eq!(a.write(id, &data).unwrap(), data.len());
        }
        let lost = take(&mut a, id, 10, mode, bound);
        assert_eq!((lost.bytes.len(), lost.tcp().options.timestamps.is_some()), (bound, timestamps));
        if mode == Output::SharedGso {
            assert!(lost.segmentation.is_none());
        }
        if mode == Output::Gso {
            let group = lost.segmentation.expect("coalesced reservation");
            assert!(group.payload_len > group.segment_payload_len && group.payload_len + group.tcp_header_len + 40 > bound);
            let short = poll(&mut a, id, 10, mode, bound).unwrap();
            assert!(a.reject_unsubmitted(short.token.unwrap()).unwrap());
            let retry = take(&mut a, id, 10, mode, bound);
            assert_eq!((retry.tcp().header.sequence, retry.tcp().payload), (short.tcp().header.sequence, short.tcp().payload));
            while a.is_output_reserved(id) {
                take(&mut a, id, 10, mode, bound);
            }
        }
        let deadline = 10 + a.transport_info(id).unwrap().rto_us;
        a.on_timeout(deadline, 64).unwrap();
        let repair = take(&mut a, id, deadline, mode, bound);
        assert_eq!((repair.bytes.len(), repair.tcp().header.sequence, repair.tcp().payload), (bound, lost.tcp().header.sequence, lost.tcp().payload));
        repair.deliver(&mut b, deadline);
        let frames = pump(&mut a, &mut b, (id, peer), deadline, mode, bound);
        assert!(frames.iter().any(|f| f.bytes.len() == bound));
        let mut received = vec![0; data.len()];
        assert_eq!(b.read(peer, &mut received).unwrap(), data.len());
        assert_eq!(received, data);
        a.shutdown(id).unwrap();
        b.shutdown(peer).unwrap();
        let closing = pump(&mut a, &mut b, (id, peer), deadline + 1, mode, bound);
        assert!(closing.iter().any(|f| f.tcp().header.flags & FIN != 0));
    }
}
