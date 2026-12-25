use alloc::{vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::connection::Connection;
use crate::seq::Seq;
use crate::wire::{self, ACK, FIN, Header, IpMetadata, PSH, RST, SYN, URG};
use crate::{
    AddressValidation, CloseReason, ConnectionConfig, ConnectionId, DropReason, Endpoint,
    EndpointConfig, EndpointError, Error, Event, Instant, ListenerId, State, Tuple,
};

const LOCAL_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 40000);
const REMOTE_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 8080);
const LOCAL_V6: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
    40000,
);
const REMOTE_V6: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2)),
    8080,
);

fn cli_tuple() -> Tuple {
    Tuple {
        local: LOCAL_V4,
        remote: REMOTE_V4,
    }
}

fn srv_tuple() -> Tuple {
    Tuple {
        local: REMOTE_V4,
        remote: LOCAL_V4,
    }
}

fn ip_for(t: Tuple) -> IpMetadata {
    IpMetadata {
        source: t.local.ip(),
        destination: t.remote.ip(),
    }
}

fn reverse(t: Tuple) -> Tuple {
    Tuple {
        local: t.remote,
        remote: t.local,
    }
}

fn base_conn_cfg(cap: usize, mss: u16) -> ConnectionConfig {
    ConnectionConfig {
        send_capacity: cap,
        receive_capacity: cap,
        mss,
        nagle: false,
        ecn: false,
        ecn_initiate: false,
        timestamps: false,
        sack: false,
        rack: false,
        tlp: false,
        ..ConnectionConfig::default()
    }
}

struct WirePkt {
    h: Header,
    p: Vec<u8>,
}

fn flight(c: &Connection) -> u32 {
    let (_, snd_una, snd_nxt, _, _, _, _, _) = c.fast_path_test_seq_state();
    snd_nxt.distance_from(snd_una)
}

fn encode_raw(ip: IpMetadata, header: Header, opts: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 64 + opts.len() + payload.len()];
    let len = wire::encode(ip, header, opts, payload, &mut buf).unwrap();
    buf.truncate(len);
    buf
}

fn make_peer_seg(
    target_tuple: Tuple,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    urgent_pointer: u16,
    opts: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let peer = reverse(target_tuple);
    let hdr = Header {
        source_port: peer.local.port(),
        destination_port: peer.remote.port(),
        sequence: seq,
        acknowledgment: ack,
        flags,
        ae: false,
        window,
        urgent_pointer,
    };
    encode_raw(ip_for(peer), hdr, opts, payload)
}

fn inject_peer_seg(
    c: &mut Connection,
    now: Instant,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    urgent_pointer: u16,
    opts: &[u8],
    payload: &[u8],
) {
    let peer = reverse(c.tuple());
    let raw = make_peer_seg(
        c.tuple(),
        seq,
        ack,
        flags,
        window,
        urgent_pointer,
        opts,
        payload,
    );
    let seg = wire::parse(ip_for(peer), &raw).unwrap();
    c.dropped = None;
    c.input(now, &seg).unwrap();
}

fn tx_opt(c: &mut Connection, now: Instant) -> Option<WirePkt> {
    let mut buf = vec![0u8; 65535];
    let len = c.transmit(now, &mut buf).unwrap()?;
    buf.truncate(len);
    let parsed = wire::parse(ip_for(c.tuple()), &buf).unwrap();
    Some(WirePkt {
        h: parsed.header,
        p: parsed.payload.to_vec(),
    })
}

fn tx_one(c: &mut Connection, now: Instant) -> WirePkt {
    tx_opt(c, now).expect("expected outgoing TCP segment")
}

fn drain_conn_tx(c: &mut Connection, now: Instant) -> Vec<WirePkt> {
    let mut out = Vec::new();
    while let Some(pkt) = tx_opt(c, now) {
        out.push(pkt);
    }
    out
}

fn establish_active_with_peer(
    cfg: ConnectionConfig,
    iss: u32,
    irs: u32,
    peer_window: u16,
    now: Instant,
) -> Connection {
    let mut c = Connection::active(cli_tuple(), cfg, iss, now).unwrap();
    let syn = tx_one(&mut c, now);
    assert_eq!(syn.h.flags & SYN, SYN);
    assert_eq!(syn.h.sequence, iss);
    inject_peer_seg(
        &mut c,
        now,
        irs,
        iss.wrapping_add(1),
        SYN | ACK,
        peer_window,
        0,
        &[],
        &[],
    );
    assert_eq!(c.state(), State::Established);
    let ack = tx_one(&mut c, now);
    assert_eq!(ack.h.flags & ACK, ACK);
    assert_eq!(ack.h.acknowledgment, irs.wrapping_add(1));
    let _ = c.take_events();
    c
}

fn read_all_available(c: &mut Connection) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 64];
    loop {
        match c.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(Error::WouldBlock) => break,
            Err(other) => panic!("unexpected read error: {other:?}"),
        }
    }
    out
}

fn test_policy(req: AddressValidation) -> bool {
    let ok = |a: IpAddr| match a {
        IpAddr::V4(ip) => ip.octets()[..3] == [192, 0, 2],
        IpAddr::V6(ip) => ip.segments()[..2] == [0x2001, 0x0db8],
    };
    match req {
        AddressValidation::Bind { local } => local.is_unspecified() || ok(local),
        AddressValidation::Open { local, remote } => ok(local) && ok(remote),
        AddressValidation::Incoming {
            source,
            destination,
        } => ok(source) && ok(destination),
        AddressValidation::Route {
            source,
            destination,
            hop,
        } => ok(source) && ok(destination) && ok(hop),
    }
}

fn ep_cfg(conn: ConnectionConfig) -> EndpointConfig {
    EndpointConfig {
        max_connections: 8,
        max_listeners: 2,
        connection: conn,
        ..EndpointConfig::default()
    }
}

fn make_ep(cfg: EndpointConfig, seed: u8) -> Endpoint {
    Endpoint::new(cfg, [seed; 32], 0, test_policy).unwrap()
}

fn ep_packets(ep: &mut Endpoint, now: Instant) -> Vec<(IpMetadata, Vec<u8>)> {
    let mut res = Vec::new();
    let mut buf = [0u8; 2048];
    for _ in 0..256 {
        let out = ep.poll_transmit(now, &mut buf, 16).unwrap();
        if let Some(pkt) = out.packet {
            assert!(wire::parse(pkt.ip, &buf[..pkt.len]).is_ok());
            res.push((pkt.ip, buf[..pkt.len].to_vec()));
        }
        if !out.more_work {
            return res;
        }
    }
    panic!("endpoint failed to quiesce");
}

fn ep_deliver(ep: &mut Endpoint, now: Instant, pkts: Vec<(IpMetadata, Vec<u8>)>) {
    for (ip, b) in pkts {
        ep.input(now, ip, &b).unwrap();
    }
}

fn ep_pump(a: &mut Endpoint, b: &mut Endpoint, now: Instant) {
    for _ in 0..128 {
        let ab = ep_packets(a, now);
        let ba = ep_packets(b, now);
        if ab.is_empty() && ba.is_empty() {
            return;
        }
        ep_deliver(b, now, ab);
        ep_deliver(a, now, ba);
    }
    panic!("unexpected infinite endpoint exchange");
}

fn establish_ep_pair(
    cfg: EndpointConfig,
) -> (Endpoint, Endpoint, ListenerId, ConnectionId, ConnectionId) {
    let mut a = make_ep(cfg.clone(), 1);
    let mut b = make_ep(cfg, 2);
    let listener = b.listen(REMOTE_V4, 4).unwrap();
    let client = a.connect(0, LOCAL_V4, REMOTE_V4).unwrap();
    ep_pump(&mut a, &mut b, 0);
    let server = b.accept(listener).unwrap();
    assert_eq!(a.state(client), Ok(State::Established));
    assert_eq!(b.state(server), Ok(State::Established));
    while a.next_event().is_some() {}
    while b.next_event().is_some() {}
    (a, b, listener, client, server)
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# This field is only to be interpreted in segments
//# with the URG control bit set.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# The absence of this flag indicates that there is
//# no urgent data outstanding.
#[test]
fn urgent_pointer_ignored_when_urg_flag_clear() {
    // 1. Passive SYN carrying URG=0 and non-zero urgent_pointer must NOT set urgent state.
    let syn_raw = make_peer_seg(srv_tuple(), 5000, 0, SYN, 1024, 0x1234, &[], b"hi");
    let syn_seg = wire::parse(ip_for(cli_tuple()), &syn_raw).unwrap();
    let mut srv = Connection::passive(srv_tuple(), base_conn_cfg(256, 64), 9000, 0, &syn_seg)
        .unwrap();
    let synack = tx_one(&mut srv, 0);
    assert_eq!(synack.h.flags & (SYN | ACK | URG), SYN | ACK);
    assert_eq!(synack.h.urgent_pointer, 0);
    inject_peer_seg(&mut srv, 1, 5003, 9001, ACK, 1024, 0x0042, &[], &[]);
    assert_eq!(srv.state(), State::Established);
    let ev = srv.take_events();
    assert_eq!(ev.urgent, None);
    assert_eq!(srv.urgent_remaining(), 0);
    assert_eq!(read_all_available(&mut srv), b"hi");

    // 2. Active SYN-SENT receiving SYN|ACK with URG=0 and non-zero urgent_pointer.
    let mut cli = Connection::active(cli_tuple(), base_conn_cfg(256, 64), 1000, 0).unwrap();
    let _syn = tx_one(&mut cli, 0);
    inject_peer_seg(
        &mut cli,
        1,
        2000,
        1001,
        SYN | ACK,
        1024,
        0x0005,
        &[],
        b"abcd",
    );
    assert_eq!(cli.state(), State::Established);
    let ev = cli.take_events();
    assert!(ev.connected);
    assert_eq!(ev.urgent, None);
    assert_eq!(cli.urgent_remaining(), 0);
    assert_eq!(read_all_available(&mut cli), b"abcd");
    let ack = tx_one(&mut cli, 1);
    assert_eq!(ack.h.flags & URG, 0);
    assert_eq!(ack.h.urgent_pointer, 0);

    // 3. Established RX: fast-path ACK, ACK|PSH, empty ACK, and slow-path out-of-order ACK
    // all carrying non-zero urgent_pointer with URG clear must leave urgent state untouched.
    let mut rcv = cli.fast_path_test_receive_next().0;
    inject_peer_seg(&mut cli, 2, rcv, 1001, ACK, 1024, 5, &[], b"hello");
    assert_eq!(cli.take_events().urgent, None);
    assert_eq!(cli.urgent_remaining(), 0);
    rcv = rcv.wrapping_add(5);

    inject_peer_seg(&mut cli, 3, rcv, 1001, ACK | PSH, 1024, 3, &[], b"xyz");
    assert_eq!(cli.take_events().urgent, None);
    assert_eq!(cli.urgent_remaining(), 0);
    rcv = rcv.wrapping_add(3);

    // Out-of-order segment (slow path) with URG=0 and urgent_pointer != 0.
    inject_peer_seg(
        &mut cli,
        4,
        rcv.wrapping_add(2),
        1001,
        ACK,
        1024,
        7,
        &[],
        b"oo",
    );
    assert_eq!(cli.take_events().urgent, None);
    assert_eq!(cli.urgent_remaining(), 0);

    // Fill gap with URG=0 and urgent_pointer != 0.
    inject_peer_seg(&mut cli, 5, rcv, 1001, ACK, 1024, 10, &[], b"gg");
    assert_eq!(cli.take_events().urgent, None);
    assert_eq!(cli.urgent_remaining(), 0);
    rcv = rcv.wrapping_add(4);

    // Empty ACK with URG=0 and urgent_pointer != 0.
    inject_peer_seg(&mut cli, 6, rcv, 1001, ACK, 1024, 99, &[], &[]);
    assert_eq!(cli.take_events().urgent, None);
    assert_eq!(cli.urgent_remaining(), 0);
    assert_eq!(read_all_available(&mut cli), b"helloxyzggoo");

    // 4. TX when no urgent data is outstanding must emit URG=0 and urgent_pointer=0.
    assert_eq!(cli.write(b"normal"), Ok(6));
    let out = tx_one(&mut cli, 7);
    assert_eq!(out.h.flags & URG, 0);
    assert_eq!(out.h.urgent_pointer, 0);
    assert_eq!(out.p, b"normal");

    // 5. Positive control: setting URG=1 on the very next segment DOES raise urgent mode.
    inject_peer_seg(&mut cli, 8, rcv, 1001, ACK | URG, 1024, 2, &[], b"UU");
    assert_eq!(cli.take_events().urgent, Some(18));
    assert_eq!(cli.urgent_remaining(), 2);
}

// What a peer sends again carries its latest ACK and window, but a lower sequence number than the
// ACKs it sent in between. The sender must not go on with the window from before.
#[test]
fn a_new_ack_brings_its_window_on_an_older_segment() {
    for (iss, irs) in [(1000u32, 5000u32), (u32::MAX - 150, u32::MAX - 10)] {
        let mut c = establish_active_with_peer(base_conn_cfg(4096, 100), iss, irs, 300, 0);
        let (next, una) = (c.fast_path_test_receive_next(), c.fast_path_test_seq_state().1);
        assert_eq!(c.write(&[7; 1000]), Ok(1000));
        while tx_opt(&mut c, 1).is_some() {}
        assert_eq!(flight(&c), 300);

        // 40 octets of the peer are lost. The ACK it sends after them offers nothing new.
        inject_peer_seg(&mut c, 2, next.wrapping_add(40).0, una.wrapping_add(100).0, ACK, 200, 0, &[], &[]);
        assert!(tx_opt(&mut c, 2).is_none());

        // With the 40 octets it acknowledges the rest, and offers one segment more.
        inject_peer_seg(&mut c, 3, next.0, una.wrapping_add(300).0, ACK, 100, 0, &[], &[b'x'; 40]);
        let sent = tx_one(&mut c, 3);
        assert_eq!((sent.h.sequence, sent.p.len()), (una.wrapping_add(300).0, 100));
        assert!(tx_opt(&mut c, 3).is_none(), "sent past what the peer offered");

        // Its next ACK counts again by its sequence number.
        inject_peer_seg(&mut c, 4, next.wrapping_add(40).0, una.wrapping_add(300).0, ACK, 300, 0, &[], &[]);
        assert_eq!((tx_one(&mut c, 4).p.len(), tx_one(&mut c, 4).p.len(), flight(&c)), (100, 100, 300));
    }
}

// A peer that has filled the window sends its ACKs from the right edge. With a segment of its own
// missing at RCV.NXT, this side must still use them, or it resends for good what has arrived.
#[test]
fn an_ack_from_the_right_window_edge_is_used() {
    for (iss, irs) in [(1000u32, 5000u32), (u32::MAX - 3, u32::MAX - 10)] {
        let mut c = establish_active_with_peer(base_conn_cfg(64, 32), iss, irs, 1024, 0);
        let (next, una) = (c.fast_path_test_receive_next(), c.fast_path_test_seq_state().1);
        let edge = next.wrapping_add(c.receive_window());
        inject_peer_seg(&mut c, 1, next.wrapping_add(10).0, una.0, ACK, 1024, 0, &[], &[b'x'; 54]);
        assert_eq!(tx_one(&mut c, 1).h.acknowledgment, next.0);
        assert_eq!(next.wrapping_add(c.receive_window()), edge);
        assert_eq!(c.write(b"0123456789"), Ok(10));
        assert_eq!(tx_one(&mut c, 2).p, b"0123456789");

        // Only an ACK without data is used there: data and an RST at the edge stay outside.
        inject_peer_seg(&mut c, 3, edge.0, una.wrapping_add(4).0, ACK, 1024, 0, &[], b"past");
        assert_eq!((c.dropped.take(), c.acknowledged()), (Some(DropReason::TcpInvalidSequence), 0));
        assert_eq!(tx_one(&mut c, 3).h.acknowledgment, next.0);
        inject_peer_seg(&mut c, 3, edge.0, una.wrapping_add(4).0, RST | ACK, 0, 0, &[], &[]);
        assert_eq!((c.dropped.take(), c.state()), (Some(DropReason::TcpReset), State::Established));
        assert!(tx_opt(&mut c, 3).is_none());

        inject_peer_seg(&mut c, 4, edge.0, una.wrapping_add(10).0, ACK, 1024, 0, &[], &[]);
        assert_eq!((c.dropped, c.acknowledged(), flight(&c)), (None, 10, 0));
        assert!(tx_opt(&mut c, 4).is_none());

        inject_peer_seg(&mut c, 5, next.0, una.wrapping_add(10).0, ACK, 1024, 0, &[], &[b'y'; 10]);
        assert_eq!(read_all_available(&mut c), [&[b'y'; 10][..], &[b'x'; 54]].concat());
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//# +=========+=========+======================================+
//# | Segment | Receive | Test                                 |
//# | Length  | Window  |                                      |
//# +=========+=========+======================================+
//# | 0       | 0       | SEG.SEQ = RCV.NXT                    |
//# +---------+---------+--------------------------------------+
//# | 0       | >0      | RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND |
//# +---------+---------+--------------------------------------+
//# | >0      | 0       | not acceptable                       |
//# +---------+---------+--------------------------------------+
//# | >0      | >0      | RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND |
//# |         |         |                                      |
//# |         |         | or                                   |
//# |         |         |                                      |
//# |         |         | RCV.NXT =< SEG.SEQ+SEG.LEN-1 <       |
//# |         |         | RCV.NXT+RCV.WND                      |
//# +---------+---------+--------------------------------------+
//#
//# Table 5: Segment Acceptability Tests
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# There are four cases for the acceptability test for an
//# incoming segment:
//#
//# +=========+=========+======================================+
//# | Segment | Receive | Test                                 |
//# | Length  | Window  |                                      |
//# +=========+=========+======================================+
//# | 0       | 0       | SEG.SEQ = RCV.NXT                    |
//# +---------+---------+--------------------------------------+
//# | 0       | >0      | RCV.NXT =< SEG.SEQ <                 |
//# |         |         | RCV.NXT+RCV.WND                      |
//# +---------+---------+--------------------------------------+
//# | >0      | 0       | not acceptable                       |
//# +---------+---------+--------------------------------------+
//# | >0      | >0      | RCV.NXT =< SEG.SEQ <                 |
//# |         |         | RCV.NXT+RCV.WND                      |
//# |         |         |                                      |
//# |         |         | or                                   |
//# |         |         |                                      |
//# |         |         | RCV.NXT =< SEG.SEQ+SEG.LEN-1         |
//# |         |         | < RCV.NXT+RCV.WND                    |
//# +---------+---------+--------------------------------------+
//#
//# Table 6: Segment Acceptability Tests
#[test]
fn table5_and_table6_zero_len_positive_window_acceptability_across_wrap() {
    // Exercise both ordinary sequence space and 32-bit wrap across RCV.NXT and RCV.NXT + RCV.WND.
    for &(iss, irs) in &[(1000u32, 5000u32), (u32::MAX - 3, u32::MAX - 10)] {
        let mut c = establish_active_with_peer(base_conn_cfg(64, 32), iss, irs, 1024, 0);
        let rcv_nxt = c.fast_path_test_receive_next();
        let rcv_wnd = c.receive_window();
        assert_eq!(rcv_wnd, 64);

        // Send 10 bytes in flight so acceptable zero-len ACKs prove acceptance by advancing SND.UNA
        // and updating SND.WND, while rejected segments must NOT advance SND.UNA or SND.WND.
        assert_eq!(c.write(b"0123456789"), Ok(10));
        let sent = tx_one(&mut c, 1);
        assert_eq!(sent.p, b"0123456789");
        let base_una = c.fast_path_test_seq_state().1;
        assert_eq!(c.acknowledged(), 0);
        assert_eq!(c.fast_path_test_snd_wnd(), 1024);

        // Table 5/6 Case 2 (SEG.LEN == 0, RCV.WND > 0):
        // (a) SEG.SEQ == RCV.NXT - 1: unacceptable -> rejected, no ACK/window advance, emits ACK.
        inject_peer_seg(
            &mut c,
            2,
            rcv_nxt.wrapping_add(u32::MAX).0,
            base_una.wrapping_add(2).0,
            ACK,
            700,
            0,
            &[],
            &[],
        );
        assert!(c.dropped.is_some());
        assert_eq!(c.acknowledged(), 0);
        assert_eq!(c.fast_path_test_snd_wnd(), 1024);
        let dup_ack = tx_one(&mut c, 2);
        assert_eq!(dup_ack.h.flags & ACK, ACK);
        assert_eq!(dup_ack.h.acknowledgment, rcv_nxt.0);
        assert!(dup_ack.p.is_empty());

        // (b) SEG.SEQ == RCV.NXT (lower inclusive edge): acceptable -> advances ACK + updates WND.
        inject_peer_seg(
            &mut c,
            3,
            rcv_nxt.0,
            base_una.wrapping_add(2).0,
            ACK,
            700,
            0,
            &[],
            &[],
        );
        assert_eq!(c.dropped, None);
        assert_eq!(c.acknowledged(), 2);
        assert_eq!(c.fast_path_test_snd_wnd(), 700);
        assert!(tx_opt(&mut c, 3).is_none());

        // (c) SEG.SEQ == RCV.NXT + RCV.WND - 1 (upper inclusive edge): acceptable across wrap!
        let upper_in = rcv_nxt.wrapping_add(rcv_wnd - 1);
        inject_peer_seg(
            &mut c,
            4,
            upper_in.0,
            base_una.wrapping_add(5).0,
            ACK,
            800,
            0,
            &[],
            &[],
        );
        assert_eq!(c.dropped, None);
        assert_eq!(c.acknowledged(), 5);
        assert_eq!(c.fast_path_test_snd_wnd(), 800);
        assert!(tx_opt(&mut c, 4).is_none());

        // (d) SEG.SEQ == RCV.NXT + RCV.WND: outside the table's window, but accepted as in Linux ->
        // updates WND. The table's answer, rejected + ACK, starts one further right.
        let upper_out = rcv_nxt.wrapping_add(rcv_wnd);
        inject_peer_seg(
            &mut c,
            5,
            upper_out.0,
            base_una.wrapping_add(5).0,
            ACK,
            900,
            0,
            &[],
            &[],
        );
        assert_eq!(c.dropped, None);
        assert_eq!(c.fast_path_test_snd_wnd(), 900);
        assert!(tx_opt(&mut c, 5).is_none());
        inject_peer_seg(
            &mut c,
            5,
            upper_out.wrapping_add(1).0,
            base_una.wrapping_add(8).0,
            ACK,
            700,
            0,
            &[],
            &[],
        );
        assert!(c.dropped.is_some());
        assert_eq!(c.acknowledged(), 5);
        assert_eq!(c.fast_path_test_snd_wnd(), 900);
        let dup_ack2 = tx_one(&mut c, 5);
        assert_eq!(dup_ack2.h.flags & ACK, ACK);
        assert_eq!(dup_ack2.h.acknowledgment, rcv_nxt.0);
        assert!(dup_ack2.p.is_empty());

        // Table 5/6 Case 4 (SEG.LEN > 0, RCV.WND > 0) wrap boundaries:
        // Segment ending at RCV.NXT - 1 is rejected; segment starting at RCV.NXT + RCV.WND is rejected;
        // segment overlapping left edge (SEG.SEQ = RCV.NXT - 2, len = 4) trims and accepts 2 bytes.
        inject_peer_seg(
            &mut c,
            6,
            rcv_nxt.wrapping_add(u32::MAX - 3).0,
            base_una.wrapping_add(5).0,
            ACK,
            800,
            0,
            &[],
            b"old!",
        );
        assert!(c.dropped.is_some());
        let _ = drain_conn_tx(&mut c, 6);

        inject_peer_seg(
            &mut c,
            7,
            upper_out.0,
            base_una.wrapping_add(5).0,
            ACK,
            800,
            0,
            &[],
            b"past",
        );
        assert!(c.dropped.is_some());
        let _ = drain_conn_tx(&mut c, 7);

        inject_peer_seg(
            &mut c,
            8,
            rcv_nxt.wrapping_add(u32::MAX - 1).0,
            base_una.wrapping_add(5).0,
            ACK,
            800,
            0,
            &[],
            b"xxOK",
        );
        assert_eq!(c.dropped, None);
        assert_eq!(c.fast_path_test_receive_next(), rcv_nxt.wrapping_add(2));
        assert_eq!(read_all_available(&mut c), b"OK");

        // Table 5/6 Cases 1 & 3 (RCV.WND == 0): fill entire 64-byte receive window and advertise 0.
        let rcv_now = c.fast_path_test_receive_next();
        let fill = vec![b'z'; 64];
        inject_peer_seg(
            &mut c,
            9,
            rcv_now.0,
            base_una.wrapping_add(5).0,
            ACK,
            800,
            0,
            &[],
            &fill,
        );
        let zack = tx_one(&mut c, 9);
        assert_eq!(zack.h.window, 0);
        assert_eq!(c.receive_window(), 0);
        let zero_nxt = c.fast_path_test_receive_next();

        // Case 3 (SEG.LEN > 0, RCV.WND == 0): data segment rejected even at SEG.SEQ == RCV.NXT.
        inject_peer_seg(
            &mut c,
            10,
            zero_nxt.0,
            base_una.wrapping_add(5).0,
            ACK,
            800,
            0,
            &[],
            b"nope",
        );
        assert_eq!(c.dropped, Some(DropReason::TcpZeroWindow));
        assert_eq!(c.fast_path_test_receive_next(), zero_nxt);
        let _ = drain_conn_tx(&mut c, 10);

        // Case 1 (SEG.LEN == 0, RCV.WND == 0): SEG.SEQ == RCV.NXT accepted; SEG.SEQ != RCV.NXT rejected.
        inject_peer_seg(
            &mut c,
            11,
            zero_nxt.wrapping_add(1).0,
            base_una.wrapping_add(10).0,
            ACK,
            950,
            0,
            &[],
            &[],
        );
        assert!(c.dropped.is_some());
        assert_eq!(c.acknowledged(), 5);
        let _ = drain_conn_tx(&mut c, 11);

        inject_peer_seg(
            &mut c,
            12,
            zero_nxt.0,
            base_una.wrapping_add(10).0,
            ACK,
            950,
            0,
            &[],
            &[],
        );
        assert_eq!(c.dropped, None);
        assert_eq!(c.acknowledged(), 10);
        assert_eq!(c.fast_path_test_snd_wnd(), 950);
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//# Note that when the receive window is zero no segments should be
//# acceptable except ACK segments.  Thus, it is possible for a TCP
//# implementation to maintain a zero receive window while transmitting
//# data and receiving ACKs.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# If the RCV.WND is zero, no segments will be acceptable, but
//# special allowance should be made to accept valid ACKs, URGs,
//# and RSTs.
#[test]
fn zero_receive_window_sends_data_and_processes_advancing_acks_and_window_updates() {
    for &(iss, irs) in &[(2000u32, 8000u32), (u32::MAX - 4, u32::MAX - 20)] {
        let mut c = establish_active_with_peer(base_conn_cfg(64, 32), iss, irs, 128, 0);
        let rcv_start = c.fast_path_test_receive_next();

        // Fill receive buffer completely (do not read) so RCV.WND drops to 0.
        let fill = vec![b'r'; 64];
        inject_peer_seg(
            &mut c,
            1,
            rcv_start.0,
            iss.wrapping_add(1),
            ACK,
            128,
            0,
            &[],
            &fill,
        );
        let zack = tx_one(&mut c, 1);
        assert_eq!(zack.h.window, 0);
        assert_eq!(c.receive_window(), 0);
        let rcv_nxt = c.fast_path_test_receive_next();
        assert_eq!(rcv_nxt, rcv_start.wrapping_add(64));

        // Incoming data while RCV.WND == 0 is unacceptable.
        inject_peer_seg(
            &mut c,
            2,
            rcv_nxt.0,
            iss.wrapping_add(1),
            ACK,
            128,
            0,
            &[],
            b"drop",
        );
        assert_eq!(c.dropped, Some(DropReason::TcpZeroWindow));
        assert_eq!(c.fast_path_test_receive_next(), rcv_nxt);
        let _ = drain_conn_tx(&mut c, 2);

        // Transmit outbound data while maintaining RCV.WND == 0.
        assert_eq!(c.write(b"outbound-under-zwnd!"), Ok(20));
        let tx1 = tx_one(&mut c, 3);
        assert_eq!(tx1.p, b"outbound-under-zwnd!");
        assert_eq!(tx1.h.window, 0);
        assert_eq!(c.receive_window(), 0);
        assert_eq!(flight(&c), 20);
        let una0 = c.fast_path_test_seq_state().1;
        assert_eq!(c.unacknowledged(), una0.0);

        // Peer sends partial advancing ACK + send-window update at SEG.SEQ == RCV.NXT while RCV.WND == 0.
        inject_peer_seg(
            &mut c,
            4,
            rcv_nxt.0,
            una0.wrapping_add(10).0,
            ACK,
            256,
            0,
            &[],
            &[],
        );
        assert_eq!(c.dropped, None);
        assert_eq!(c.receive_window(), 0);
        assert_eq!(c.acknowledged(), 10);
        assert_eq!(flight(&c), 10);
        assert_eq!(c.unacknowledged(), una0.wrapping_add(10).0);
        assert_eq!(c.fast_path_test_seq_state().1, una0.wrapping_add(10));
        assert_eq!(c.fast_path_test_snd_wnd(), 256);

        // Non-RCV.NXT ACK while RCV.WND == 0 must be rejected and leave SND.UNA/SND.WND untouched.
        inject_peer_seg(
            &mut c,
            5,
            rcv_nxt.wrapping_add(1).0,
            una0.wrapping_add(20).0,
            ACK,
            512,
            0,
            &[],
            &[],
        );
        assert!(c.dropped.is_some());
        assert_eq!(c.acknowledged(), 10);
        assert_eq!(c.fast_path_test_snd_wnd(), 256);
        let _ = drain_conn_tx(&mut c, 5);

        // Peer sends cumulative advancing ACK + larger window at SEG.SEQ == RCV.NXT.
        inject_peer_seg(
            &mut c,
            6,
            rcv_nxt.0,
            una0.wrapping_add(20).0,
            ACK,
            512,
            0,
            &[],
            &[],
        );
        assert_eq!(c.dropped, None);
        assert_eq!(c.receive_window(), 0);
        assert_eq!(c.acknowledged(), 20);
        assert_eq!(flight(&c), 0);
        assert_eq!(c.unacknowledged(), una0.wrapping_add(20).0);
        assert_eq!(c.fast_path_test_snd_wnd(), 512);

        // Second outbound transmission + ACK continues working with RCV.WND still 0.
        assert_eq!(c.write(b"second-wave"), Ok(11));
        let tx2 = tx_one(&mut c, 7);
        assert_eq!(tx2.p, b"second-wave");
        assert_eq!(tx2.h.window, 0);
        inject_peer_seg(
            &mut c,
            8,
            rcv_nxt.0,
            una0.wrapping_add(31).0,
            ACK,
            600,
            0,
            &[],
            &[],
        );
        assert_eq!(c.dropped, None);
        assert_eq!(c.receive_window(), 0);
        assert_eq!(c.acknowledged(), 31);
        assert_eq!(c.fast_path_test_snd_wnd(), 600);
        assert_eq!(c.readable_bytes(), 64);

        // Special allowance for URG while RCV.WND == 0:
        // (a) Off-RCV.NXT URG is rejected and does NOT advance RCV.UP or signal urgent.
        let _ = c.take_events();
        inject_peer_seg(
            &mut c,
            9,
            rcv_nxt.wrapping_add(1).0,
            una0.wrapping_add(31).0,
            ACK | URG,
            600,
            5,
            &[],
            &[],
        );
        assert!(c.dropped.is_some());
        assert_eq!(c.take_events().urgent, None);
        assert_eq!(c.urgent_remaining(), 0);
        let _ = drain_conn_tx(&mut c, 9);

        // (b) Exact-RCV.NXT URG (zero-len and data-carrying) is accepted to advance RCV.UP
        //     and raise ev.urgent while RCV.WND remains 0 and payload is still rejected.
        inject_peer_seg(
            &mut c,
            10,
            rcv_nxt.0,
            una0.wrapping_add(31).0,
            ACK | URG,
            600,
            5,
            &[],
            &[],
        );
        assert_eq!(c.dropped, None);
        assert_eq!(c.receive_window(), 0);
        assert_eq!(c.take_events().urgent, Some(69));
        assert_eq!(c.urgent_remaining(), 69);

        inject_peer_seg(
            &mut c,
            11,
            rcv_nxt.0,
            una0.wrapping_add(31).0,
            ACK | URG,
            600,
            8,
            &[],
            b"uu",
        );
        assert_eq!(c.receive_window(), 0);
        assert_eq!(c.fast_path_test_receive_next(), rcv_nxt);
        assert_eq!(c.take_events().urgent, Some(72));
        assert_eq!(c.urgent_remaining(), 72);
        let _ = drain_conn_tx(&mut c, 11);

        // Special allowance for RST while RCV.WND == 0:
        // (a) Off-RCV.NXT RST is silently rejected (remains Established, no reply).
        inject_peer_seg(
            &mut c,
            12,
            rcv_nxt.wrapping_add(1).0,
            una0.wrapping_add(31).0,
            RST,
            0,
            0,
            &[],
            &[],
        );
        assert_eq!(c.dropped, Some(DropReason::TcpReset));
        assert_eq!(c.state(), State::Established);
        assert!(tx_opt(&mut c, 12).is_none());

        // (b) Exact-RCV.NXT RST is accepted under RCV.WND == 0 and resets to Closed(Reset).
        inject_peer_seg(
            &mut c,
            13,
            rcv_nxt.0,
            una0.wrapping_add(31).0,
            RST,
            0,
            0,
            &[],
            &[],
        );
        assert_eq!(c.dropped, None);
        assert_eq!(c.state(), State::Closed);
        assert_eq!(c.close_reason(), Some(CloseReason::Reset));
        assert_eq!(c.take_events().closed, Some(CloseReason::Reset));
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
//= type=test
//# If an ACK is
//# not forthcoming, after the user timeout the connection is aborted
//# and the user is told.
#[test]
fn last_ack_unacked_fin_expires_at_user_timeout() {
    let mut cfg = base_conn_cfg(256, 64);
    cfg.user_timeout_us = 10_000_000;
    let mut c = establish_active_with_peer(cfg, 3000, 7000, 1024, 0);

    // Peer initiates close with unsolicited FIN -> local enters CLOSE-WAIT and ACKs FIN.
    inject_peer_seg(&mut c, 100_000, 7001, 3001, FIN | ACK, 1024, 0, &[], &[]);
    assert_eq!(c.state(), State::CloseWait);
    let ev = c.take_events();
    assert!(ev.half_closed);
    let ack = tx_one(&mut c, 100_000);
    assert_eq!(ack.h.acknowledgment, 7002);

    // Local closes at t = 1_000_000 -> emits FIN and enters LAST-ACK; peer never ACKs our FIN.
    c.timeout(1_000_000).unwrap();
    c.shutdown().unwrap();
    let fin = tx_one(&mut c, 1_000_000);
    assert_eq!(fin.h.flags & (FIN | ACK), FIN | ACK);
    assert_eq!(c.state(), State::LastAck);

    let deadline = 1_000_000 + 10_000_000;
    let mut fin_retransmissions = 0usize;
    loop {
        let next = c.next_deadline().expect("timer must stay armed in LAST-ACK");
        if next >= deadline {
            break;
        }
        c.timeout(next).unwrap();
        assert_eq!(c.state(), State::LastAck);
        for pkt in drain_conn_tx(&mut c, next) {
            if pkt.h.flags & FIN != 0 {
                fin_retransmissions += 1;
            }
        }
    }
    assert!(
        fin_retransmissions >= 2,
        "expected FIN retransmissions before user timeout, got {fin_retransmissions}"
    );

    // One microsecond before user timeout: still in LAST-ACK.
    c.timeout(deadline - 1).unwrap();
    assert_eq!(c.state(), State::LastAck);
    assert_eq!(c.close_reason(), None);

    // At exact user timeout: connection aborts to CLOSED and notifies the user with TimedOut.
    c.timeout(deadline).unwrap();
    assert_eq!(c.state(), State::Closed);
    assert_eq!(c.close_reason(), Some(CloseReason::TimedOut));
    assert_eq!(c.take_events().closed, Some(CloseReason::TimedOut));
    assert_eq!(c.next_deadline(), None);
    assert!(tx_opt(&mut c, deadline).is_none());
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# To send an urgent indication, the user must also send at least one
//# data octet.
#[test]
fn write_urgent_empty_slice_does_not_set_urgent_or_emit_urg() {
    // 1. Direct Connection::write_urgent(&[]).
    let mut c = establish_active_with_peer(base_conn_cfg(256, 64), 4000, 8000, 1024, 0);
    assert_eq!(c.write_urgent(&[]), Ok(0));
    assert!(tx_opt(&mut c, 1).is_none());

    // Subsequent ordinary write must NOT carry URG.
    assert_eq!(c.write(b"plain"), Ok(5));
    let p1 = tx_one(&mut c, 2);
    assert_eq!(p1.h.flags & URG, 0);
    assert_eq!(p1.h.urgent_pointer, 0);
    assert_eq!(p1.p, b"plain");

    // Empty write_urgent after queued normal bytes must NOT retroactively mark them urgent.
    assert_eq!(c.write(b"queued"), Ok(6));
    assert_eq!(c.write_urgent(&[]), Ok(0));
    let p2 = tx_one(&mut c, 3);
    assert_eq!(p2.h.flags & URG, 0);
    assert_eq!(p2.h.urgent_pointer, 0);
    assert_eq!(p2.p, b"queued");

    // Positive control: sending at least one octet DOES set URG and urgent_pointer.
    assert_eq!(c.write_urgent(b"U"), Ok(1));
    let p3 = tx_one(&mut c, 4);
    assert_eq!(p3.h.flags & URG, URG);
    assert_eq!(p3.h.urgent_pointer, 1);
    assert_eq!(p3.p, b"U");

    // 2. Endpoint::write_urgent(id, &[]).
    let (mut a, mut b, _, client, server) = establish_ep_pair(ep_cfg(base_conn_cfg(256, 64)));
    assert_eq!(a.write_urgent(client, &[]), Ok(0));
    assert!(ep_packets(&mut a, 1).is_empty());

    assert_eq!(a.write(client, b"ep-normal"), Ok(9));
    assert_eq!(a.write_urgent(client, &[]), Ok(0));
    let pkts = ep_packets(&mut a, 2);
    assert_eq!(pkts.len(), 1);
    let seg = wire::parse(pkts[0].0, &pkts[0].1).unwrap();
    assert_eq!(seg.header.flags & URG, 0);
    assert_eq!(seg.header.urgent_pointer, 0);
    ep_deliver(&mut b, 2, pkts);
    assert_eq!(b.urgent_remaining(server), Ok(0));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# Note that because changes in the urgent pointer correspond
//# to data being written by a sending application, the urgent pointer
//# cannot "recede" in the sequence space, but a TCP receiver should be
//# robust to invalid urgent pointer values.
#[test]
fn urgent_pointer_rejects_receding_stale_and_pre_stream_wrapped_values() {
    for &(iss, irs) in &[(1000u32, 5000u32), (u32::MAX - 5, u32::MAX - 2)] {
        // Case A: Receding urgent pointer must not lower RCV.UP or re-signal.
        let mut c = establish_active_with_peer(base_conn_cfg(256, 64), iss, irs, 1024, 0);
        let start = c.fast_path_test_receive_next();
        inject_peer_seg(
            &mut c,
            1,
            start.0,
            iss.wrapping_add(1),
            ACK,
            1024,
            0,
            &[],
            b"0123456789",
        );
        let _ = c.take_events();
        let nxt = c.fast_path_test_receive_next();
        assert_eq!(nxt, start.wrapping_add(10));

        // Advance RCV.UP to stream offset 30 (nxt + 20).
        inject_peer_seg(
            &mut c,
            2,
            nxt.0,
            iss.wrapping_add(1),
            ACK | URG,
            1024,
            20,
            &[],
            &[],
        );
        assert_eq!(c.take_events().urgent, Some(30));
        assert_eq!(c.urgent_remaining(), 30);

        // Receding urgent pointer (nxt + 15 -> offset 25 < 30): must NOT recede or signal.
        inject_peer_seg(
            &mut c,
            3,
            nxt.0,
            iss.wrapping_add(1),
            ACK | URG,
            1024,
            15,
            &[],
            &[],
        );
        assert_eq!(c.take_events().urgent, None);
        assert_eq!(c.urgent_remaining(), 30);

        // Equal urgent pointer (nxt + 20 -> offset 30 == 30): no duplicate signal.
        inject_peer_seg(
            &mut c,
            4,
            nxt.0,
            iss.wrapping_add(1),
            ACK | URG,
            1024,
            20,
            &[],
            &[],
        );
        assert_eq!(c.take_events().urgent, None);
        assert_eq!(c.urgent_remaining(), 30);

        // Data-carrying segment with receding urgent pointer (nxt + 2 -> offset 12 < 30):
        // data is accepted, but RCV.UP remains at 30.
        inject_peer_seg(
            &mut c,
            5,
            nxt.0,
            iss.wrapping_add(1),
            ACK | URG,
            1024,
            2,
            &[],
            b"abcd",
        );
        assert_eq!(c.take_events().urgent, None);
        assert_eq!(c.urgent_remaining(), 30);
        assert_eq!(c.fast_path_test_receive_next(), start.wrapping_add(14));

        // Case B: Stale urgent pointer behind received_read.
        let mut stale = establish_active_with_peer(base_conn_cfg(256, 64), iss, irs, 1024, 0);
        let s0 = stale.fast_path_test_receive_next();
        inject_peer_seg(
            &mut stale,
            1,
            s0.0,
            iss.wrapping_add(1),
            ACK,
            1024,
            0,
            &[],
            b"0123456789",
        );
        assert_eq!(read_all_available(&mut stale), b"0123456789");
        let _ = stale.take_events();
        assert_eq!(stale.fast_path_test_received_counts(), (10, 10));

        // Pointing right at received_read (offset 10).
        inject_peer_seg(
            &mut stale,
            2,
            s0.wrapping_add(10).0,
            iss.wrapping_add(1),
            ACK | URG,
            1024,
            0,
            &[],
            &[],
        );
        assert_eq!(stale.take_events().urgent, None);
        assert_eq!(stale.urgent_remaining(), 0);

        // Overlapping segment whose urgent pointer lands behind received_read (offset 9 < 10).
        inject_peer_seg(
            &mut stale,
            3,
            s0.wrapping_add(8).0,
            iss.wrapping_add(1),
            ACK | URG,
            1024,
            1,
            &[],
            b"89ab",
        );
        assert_eq!(stale.take_events().urgent, None);
        assert_eq!(stale.urgent_remaining(), 0);
        assert_eq!(read_all_available(&mut stale), b"ab");

        // Case C: Invalid pre-stream wrapped urgent pointer (before stream start, checked_sub == None).
        // Stream has received 4 bytes (received_total == 4, RCV.NXT == p0 + 4).
        // Overlapping acceptable segment starts at p0 - 6 with 12 bytes (ending at RCV.NXT + 2)
        // and urgent_pointer == 2 -> SEG.UP == p0 - 4 (4 bytes BEFORE stream start!).
        let mut pre = establish_active_with_peer(base_conn_cfg(256, 64), iss, irs, 1024, 0);
        let p0 = pre.fast_path_test_receive_next();
        inject_peer_seg(
            &mut pre,
            1,
            p0.0,
            iss.wrapping_add(1),
            ACK,
            1024,
            0,
            &[],
            b"init",
        );
        let _ = pre.take_events();
        assert_eq!(pre.fast_path_test_received_counts(), (0, 4));
        inject_peer_seg(
            &mut pre,
            2,
            p0.wrapping_add(u32::MAX - 5).0,
            iss.wrapping_add(1),
            ACK | URG,
            1024,
            2,
            &[],
            b"0123456789XY",
        );
        assert_eq!(pre.take_events().urgent, None);
        assert_eq!(pre.urgent_remaining(), 0);
        assert_eq!(pre.fast_path_test_receive_next(), p0.wrapping_add(6));
        assert_eq!(read_all_available(&mut pre), b"initXY");
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.1
//= type=test
//# (3)  or if at least a fraction Fs of the maximum window can be sent,
//# i.e., if:
//#
//# [SND.NXT = SND.UNA and]
//#
//# min(D,U) >= Fs * Max(SND.WND);
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.1
//= type=test
//# Here Fs is a fraction whose recommended value is 1/2.
#[test]
fn sender_sws_rule3_exact_half_max_window_boundary() {
    // Configure Eff.snd.MSS = 64 and initial max_snd_wnd = 80 (< 2 * MSS = 128),
    // so Fs * Max(SND.WND) = 80 / 2 = 40 < Eff.snd.MSS.
    let mut c = establish_active_with_peer(base_conn_cfg(512, 64), 10_000, 20_000, 80, 0);
    let rcv_nxt = c.fast_path_test_receive_next().0;
    let una0 = c.fast_path_test_seq_state().1;

    // Shrink peer window to 39 (max_snd_wnd / 2 - 1), while Max(SND.WND) stays 80.
    inject_peer_seg(&mut c, 1, rcv_nxt, una0.0, ACK, 39, 0, &[], &[]);
    assert_eq!(c.fast_path_test_snd_wnd(), 39);

    // Queue D = 60 bytes (> U = 39, and < MSS = 64 so Rules 1 & 2 do NOT apply).
    // With SND.NXT == SND.UNA and min(D, U) = 39 < 80 / 2 = 40, SWS Rule (3) must HOLD.
    assert_eq!(c.write(&[b'a'; 60]), Ok(60));
    assert!(
        tx_opt(&mut c, 2).is_none(),
        "must hold at max_snd_wnd/2 - 1 (39 < 40) when below Eff.snd.MSS with D > U"
    );

    // Open peer window by 1 byte to U = 40 == Max(SND.WND) / 2 (still < MSS = 64 and D = 60 > U).
    // SWS Rule (3) with Fs = 1/2 must now allow immediate transmission of 40 bytes!
    inject_peer_seg(&mut c, 3, rcv_nxt, una0.0, ACK, 40, 0, &[], &[]);
    let seg = tx_one(&mut c, 3);
    assert_eq!(seg.p.len(), 40);
    assert_eq!(seg.p, vec![b'a'; 40]);
    assert!(tx_opt(&mut c, 3).is_none());

    // Acknowledge the 40 bytes and raise Max(SND.WND) to 100 (still < 2 * MSS = 128),
    // verifying the Fs = 1/2 threshold tracks the new Max(SND.WND) / 2 = 50!
    let una1 = una0.wrapping_add(40);
    inject_peer_seg(&mut c, 4, rcv_nxt, una1.0, ACK, 100, 0, &[], &[]);
    // Flush the remaining 20 bytes and acknowledge them so SND.NXT == SND.UNA again.
    let tail = tx_one(&mut c, 4);
    assert_eq!(tail.p.len(), 20);
    let una2 = una1.wrapping_add(20);
    inject_peer_seg(&mut c, 5, rcv_nxt, una2.0, ACK, 49, 0, &[], &[]);
    assert_eq!(c.fast_path_test_snd_wnd(), 49);

    // Queue D = 60 bytes (> U = 49 < 100 / 2 = 50): must hold at 49.
    assert_eq!(c.write(&[b'b'; 60]), Ok(60));
    assert!(
        tx_opt(&mut c, 6).is_none(),
        "must hold at updated max_snd_wnd/2 - 1 (49 < 50)"
    );

    // Open U to exact 50 == 100 / 2 (still < MSS = 64 and D = 60 > U): sends immediately!
    inject_peer_seg(&mut c, 7, rcv_nxt, una2.0, ACK, 50, 0, &[], &[]);
    let seg2 = tx_one(&mut c, 7);
    assert_eq!(seg2.p.len(), 50);
    assert_eq!(seg2.p, vec![b'b'; 50]);
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//# The timeout, if present, permits the caller to set up a timeout for
//# all data submitted to TCP.  If data is not successfully delivered to
//# the destination within the timeout period, the TCP endpoint will
//# abort the connection.  The present global default is five minutes.
#[test]
fn open_default_user_timeout_is_five_minutes_and_aborts_undelivered_data() {
    // 1. Assert exact 5-minute (300,000,000 us) global default on both configs.
    let default_cfg = ConnectionConfig::default();
    assert_eq!(default_cfg.user_timeout_us, 300_000_000);
    assert_eq!(EndpointConfig::default().connection.user_timeout_us, 300_000_000);

    // 2. Establish using the untouched default user_timeout_us and verify undelivered data
    // stays open before 5 minutes and aborts with TimedOut at exact +300 s.
    let mut c = establish_active_with_peer(default_cfg, 12_000, 24_000, 4096, 0);
    let submit_at = 1_000_000u64;
    c.timeout(submit_at).unwrap();
    assert_eq!(c.write(b"undelivered-default-5min"), Ok(24));
    let _initial = tx_one(&mut c, submit_at);

    let default_deadline = submit_at + 300_000_000;
    loop {
        let next = c.next_deadline().expect("retransmission timer must be armed");
        if next >= default_deadline {
            break;
        }
        c.timeout(next).unwrap();
        assert_eq!(c.state(), State::Established);
        let _ = drain_conn_tx(&mut c, next);
    }

    c.timeout(default_deadline - 1).unwrap();
    assert_eq!(c.state(), State::Established);
    assert_eq!(c.close_reason(), None);

    c.timeout(default_deadline).unwrap();
    assert_eq!(c.state(), State::Closed);
    assert_eq!(c.close_reason(), Some(CloseReason::TimedOut));
    assert_eq!(c.take_events().closed, Some(CloseReason::TimedOut));

    // 3. Explicit per-OPEN timeout override aborts at the configured interval instead of 5 min.
    let mut custom_cfg = base_conn_cfg(256, 64);
    custom_cfg.user_timeout_us = 15_000_000;
    let mut c2 = establish_active_with_peer(custom_cfg, 13_000, 25_000, 4096, 0);
    c2.timeout(500_000).unwrap();
    assert_eq!(c2.write(b"custom-timeout"), Ok(14));
    let _ = tx_one(&mut c2, 500_000);
    let custom_deadline = 500_000 + 15_000_000;
    loop {
        let next = c2.next_deadline().unwrap();
        if next >= custom_deadline {
            break;
        }
        c2.timeout(next).unwrap();
        assert_eq!(c2.state(), State::Established);
        let _ = drain_conn_tx(&mut c2, next);
    }
    c2.timeout(custom_deadline - 1).unwrap();
    assert_eq!(c2.state(), State::Established);
    c2.timeout(custom_deadline).unwrap();
    assert_eq!(c2.state(), State::Closed);
    assert_eq!(c2.close_reason(), Some(CloseReason::TimedOut));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# If the URGENT flag is set, segments sent to the destination TCP peer
//# will have the urgent pointer set.  The receiving TCP peer will signal
//# the urgent condition to the receiving process if the urgent pointer
//# indicates that data preceding the urgent pointer has not been
//# consumed by the receiving process.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# If the URG bit is set, RCV.UP <- max(RCV.UP,SEG.UP), and
//# signal the user that the remote side has urgent data if the
//# urgent pointer (RCV.UP) is in advance of the data consumed.
//# If the user has already been signaled (or is still in the
//# "urgent mode") for this continuous sequence of urgent data,
//# do not signal the user again.
#[test]
fn urgent_reception_in_fin_wait2_and_suppressed_signal_when_already_consumed() {
    // Part 1: Sender write_urgent sets URG + urgent_pointer; receiver signals when unconsumed,
    // and suppresses urgent notification when SEG.UP <= received_read.
    let mut a = establish_active_with_peer(base_conn_cfg(256, 64), 1000, 5000, 1024, 0);
    assert_eq!(a.write_urgent(b"urg"), Ok(3));
    let out = tx_one(&mut a, 1);
    assert_eq!(out.h.flags & URG, URG);
    assert_eq!(out.h.urgent_pointer, 3);
    assert_eq!(out.p, b"urg");
    // Acknowledge our urgent write.
    inject_peer_seg(&mut a, 2, 5001, 1004, ACK, 1024, 0, &[], &[]);
    let _ = a.take_events();

    // Receive 3 urgent bytes + 5 normal bytes and consume all 8 bytes (received_read == 8).
    inject_peer_seg(&mut a, 3, 5001, 1004, ACK | URG, 1024, 3, &[], b"urg");
    assert_eq!(a.take_events().urgent, Some(3));
    assert_eq!(a.urgent_remaining(), 3);
    assert_eq!(read_all_available(&mut a), b"urg");
    assert_eq!(a.urgent_remaining(), 0);

    inject_peer_seg(&mut a, 4, 5004, 1004, ACK, 1024, 0, &[], b"12345");
    assert_eq!(read_all_available(&mut a), b"12345");
    let _ = a.take_events();
    assert_eq!(a.fast_path_test_received_counts(), (8, 8));

    // Incoming URG with SEG.UP == received_read (offset 8) must NOT raise urgent signal.
    inject_peer_seg(&mut a, 5, 5009, 1004, ACK | URG, 1024, 0, &[], &[]);
    assert_eq!(a.take_events().urgent, None);
    assert_eq!(a.urgent_remaining(), 0);

    // Incoming overlapping acceptable URG with SEG.UP < received_read (offset 6 < 8)
    // must NOT raise urgent signal while delivering the new bytes "ab".
    inject_peer_seg(&mut a, 6, 5005, 1004, ACK | URG, 1024, 2, &[], b"2345ab");
    assert_eq!(a.take_events().urgent, None);
    assert_eq!(a.urgent_remaining(), 0);
    assert_eq!(read_all_available(&mut a), b"ab");
    assert_eq!(a.fast_path_test_received_counts(), (10, 10));

    // Part 2: Transition to FIN-WAIT-2 and verify URG reception, max(RCV.UP, SEG.UP),
    // duplicate-signal suppression while in urgent mode, and suppression when SEG.UP <= received_read.
    a.shutdown().unwrap();
    let fin = tx_one(&mut a, 7);
    assert_eq!(fin.h.flags & FIN, FIN);
    assert_eq!(a.state(), State::FinWait1);
    inject_peer_seg(&mut a, 8, 5011, 1005, ACK, 1024, 0, &[], &[]);
    assert_eq!(a.state(), State::FinWait2);
    let _ = a.take_events();

    // Unconsumed urgent data arrives in FIN-WAIT-2 (offsets 10..14 -> SEG.UP = 14).
    inject_peer_seg(&mut a, 9, 5011, 1005, ACK | URG, 1024, 4, &[], b"fw2u");
    assert_eq!(a.state(), State::FinWait2);
    assert_eq!(a.take_events().urgent, Some(14));
    assert_eq!(a.urgent_remaining(), 4);

    // Duplicate URG pointing to the same continuous urgent boundary (offset 14) while still in
    // urgent mode in FIN-WAIT-2 must NOT signal again.
    inject_peer_seg(&mut a, 10, 5015, 1005, ACK | URG, 1024, 0, &[], &[]);
    assert_eq!(a.state(), State::FinWait2);
    assert_eq!(a.take_events().urgent, None);
    assert_eq!(a.urgent_remaining(), 4);

    // Receding URG (offset 12 < 14) in FIN-WAIT-2 keeps max(RCV.UP, SEG.UP) = 14 and does not signal.
    inject_peer_seg(&mut a, 11, 5012, 1005, ACK | URG, 1024, 0, &[], b"w2u!");
    assert_eq!(a.state(), State::FinWait2);
    assert_eq!(a.take_events().urgent, None);
    assert_eq!(a.urgent_remaining(), 4);

    // Advancing URG (seq 5016 + urgent_pointer 1 -> seq 5017 = stream offset 16 > 14)
    // in FIN-WAIT-2 advances RCV.UP to 16 and signals.
    inject_peer_seg(&mut a, 12, 5016, 1005, ACK | URG, 1024, 1, &[], &[]);
    assert_eq!(a.state(), State::FinWait2);
    assert_eq!(a.take_events().urgent, Some(16));
    assert_eq!(a.urgent_remaining(), 6);

    // Consume all 6 bytes ("fw2u!" = 5 bytes at offsets 10..15 + "Z" at offset 15 -> offset 16).
    inject_peer_seg(&mut a, 13, 5016, 1005, ACK, 1024, 0, &[], b"Z");
    assert_eq!(read_all_available(&mut a), b"fw2u!Z");
    assert_eq!(a.urgent_remaining(), 0);
    let _ = a.take_events();
    assert_eq!(a.fast_path_test_received_counts(), (16, 16));

    // Now SEG.UP <= received_read in FIN-WAIT-2 must NOT raise urgent signal.
    inject_peer_seg(&mut a, 14, 5017, 1005, ACK | URG, 1024, 0, &[], &[]);
    assert_eq!(a.state(), State::FinWait2);
    assert_eq!(a.take_events().urgent, None);
    assert_eq!(a.urgent_remaining(), 0);
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
//= type=test
//# This command causes the connection specified to be closed.  If the
//# connection is not open or the calling process is not authorized to
//# use this connection, an error is returned.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//# Otherwise, return "error: connection does not exist".
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
//= type=test
//# Otherwise, return "error: connection does not exist".
#[test]
fn close_shutdown_and_abort_reject_nonexistent_released_and_closed_handles() {
    // 1. Endpoint::shutdown / close / abort on released (nonexistent) and stale-generation handles.
    let (mut a, mut b, listener, client, server) = establish_ep_pair(ep_cfg(base_conn_cfg(256, 64)));
    a.abort(client).unwrap();
    ep_pump(&mut a, &mut b, 1);
    assert_eq!(a.state(client), Ok(State::Closed));
    assert_eq!(b.state(server), Ok(State::Closed));

    // Before release, connection is in State::Closed (reset/aborted): shutdown and close fail with InvalidState.
    assert_eq!(a.shutdown(client), Err(Error::InvalidState.into()));
    assert_eq!(a.close(client), Err(Error::InvalidState.into()));
    assert_eq!(b.shutdown(server), Err(Error::InvalidState.into()));
    assert_eq!(b.close(server), Err(Error::InvalidState.into()));

    // Release handles so TCBs no longer exist: shutdown, close, and abort all return InvalidHandle.
    a.release(client).unwrap();
    b.release(server).unwrap();
    assert_eq!(a.shutdown(client), Err(EndpointError::InvalidHandle));
    assert_eq!(a.close(client), Err(EndpointError::InvalidHandle));
    assert_eq!(a.abort(client), Err(EndpointError::InvalidHandle));
    assert_eq!(b.shutdown(server), Err(EndpointError::InvalidHandle));
    assert_eq!(b.close(server), Err(EndpointError::InvalidHandle));
    assert_eq!(b.abort(server), Err(EndpointError::InvalidHandle));

    // Reopen a new live connection reusing the freed slot: stale handle MUST still return InvalidHandle
    // and must NOT disturb the new live connection.
    let fresh_client = a.connect(2, LOCAL_V4, REMOTE_V4).unwrap();
    assert_ne!(fresh_client, client);
    ep_pump(&mut a, &mut b, 2);
    let fresh_server = b.accept(listener).unwrap();
    assert_eq!(a.shutdown(client), Err(EndpointError::InvalidHandle));
    assert_eq!(a.close(client), Err(EndpointError::InvalidHandle));
    assert_eq!(a.abort(client), Err(EndpointError::InvalidHandle));
    assert_eq!(a.state(fresh_client), Ok(State::Established));
    assert_eq!(b.state(fresh_server), Ok(State::Established));

    // 2. Direct Connection::shutdown / close on State::Closed (reset and aborted) and TIME-WAIT.
    let mut reset_conn = establish_active_with_peer(base_conn_cfg(256, 64), 5000, 9000, 1024, 0);
    inject_peer_seg(&mut reset_conn, 1, 9001, 5001, RST, 0, 0, &[], &[]);
    assert_eq!(reset_conn.state(), State::Closed);
    assert_eq!(reset_conn.shutdown(), Err(Error::InvalidState));
    assert_eq!(reset_conn.close(), Err(Error::InvalidState));

    let mut aborted_conn = establish_active_with_peer(base_conn_cfg(256, 64), 6000, 9500, 1024, 0);
    aborted_conn.abort();
    assert_eq!(aborted_conn.state(), State::Closed);
    assert_eq!(aborted_conn.shutdown(), Err(Error::InvalidState));
    assert_eq!(aborted_conn.close(), Err(Error::InvalidState));

    // Entering TimeWait via shutdown() leaves read_closed == false, so close() returns InvalidState.
    let mut tw = establish_active_with_peer(base_conn_cfg(256, 64), 7000, 9800, 1024, 0);
    tw.shutdown().unwrap();
    let _fin = tx_one(&mut tw, 1);
    inject_peer_seg(&mut tw, 2, 9801, 7002, FIN | ACK, 1024, 0, &[], &[]);
    assert_eq!(tw.state(), State::TimeWait);
    assert_eq!(tw.close(), Err(Error::InvalidState));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
//= type=test
//# It may happen (if the user-level protocol is not
//# well thought out) that the closing side is unable to get rid of all
//# its data before timing out.  In this event, CLOSE turns into ABORT,
//# and the closing TCP peer gives up.
#[test]
fn close_with_undelivered_queued_data_aborts_at_user_timeout_and_purges_send_state() {
    // 1. Direct Connection: queued in-flight + unsent data followed by shutdown() times out and purges.
    let mut cfg = base_conn_cfg(256, 16);
    cfg.user_timeout_us = 12_000_000;
    let mut c = establish_active_with_peer(cfg.clone(), 8000, 4000, 32, 0);

    // Queue 96 bytes (> peer window 32) so part is in-flight and part stays unsent behind shutdown.
    c.timeout(100_000).unwrap();
    assert_eq!(c.write(&vec![b'q'; 96]), Ok(96));
    let mut sent_bytes = 0usize;
    for pkt in drain_conn_tx(&mut c, 100_000) {
        sent_bytes += pkt.p.len();
    }
    assert_eq!(sent_bytes, 32);
    c.shutdown().unwrap();
    // Further sends are forbidden while closing, and queued data remains unacknowledged.
    assert_eq!(c.write(b"more"), Err(Error::InvalidState));
    assert_eq!(flight(&c), 32);

    // Peer never ACKs; drive retransmissions up to user_timeout.
    let deadline = 100_000 + 12_000_000;
    let mut retx_count = 0usize;
    loop {
        let next = c.next_deadline().expect("retransmission timer must be armed");
        if next >= deadline {
            break;
        }
        c.timeout(next).unwrap();
        assert_ne!(c.state(), State::Closed);
        retx_count += drain_conn_tx(&mut c, next).len();
    }
    assert!(retx_count >= 2, "expected data retransmissions before abort");

    c.timeout(deadline - 1).unwrap();
    assert_ne!(c.state(), State::Closed);

    // At user timeout, CLOSE turns into ABORT (Closed + TimedOut + send purge pending).
    c.timeout(deadline).unwrap();
    assert_eq!(c.state(), State::Closed);
    assert_eq!(c.close_reason(), Some(CloseReason::TimedOut));
    assert_eq!(c.take_events().closed, Some(CloseReason::TimedOut));
    assert!(c.send_purge_pending());
    assert_eq!(c.next_deadline(), None);
    assert!(tx_opt(&mut c, deadline).is_none());

    // 2. Endpoint end-to-end: verify send queue is actually purged on timeout before release.
    let mut ecfg = ep_cfg(cfg);
    ecfg.connection.send_capacity = 512;
    let (mut a, _b, _, client, _) = establish_ep_pair(ecfg);
    a.on_timeout(100_000, 16).unwrap();
    assert_eq!(a.write(client, &vec![b'd'; 256]), Ok(256));
    a.shutdown(client).unwrap();
    let _dropped = ep_packets(&mut a, 100_000);
    let charged_while_closing = a.buffer_bytes();
    assert!(charged_while_closing > 0);

    let ep_deadline = 100_000 + 12_000_000;
    loop {
        let next = a.next_deadline().expect("endpoint deadline armed");
        if next >= ep_deadline {
            break;
        }
        a.on_timeout(next, 16).unwrap();
        assert_ne!(a.state(client), Ok(State::Closed));
        let _ = ep_packets(&mut a, next);
    }
    a.on_timeout(ep_deadline, 16).unwrap();
    assert_eq!(a.state(client), Ok(State::Closed));
    assert_eq!(a.close_reason(client), Ok(Some(CloseReason::TimedOut)));
    assert!(
        core::iter::from_fn(|| a.next_event())
            .any(|ev| matches!(ev, Event::Connection(id, e) if id == client && e.closed == Some(CloseReason::TimedOut)))
    );
    assert!(
        a.buffer_bytes() < charged_while_closing,
        "send queue must be purged on close-timeout abort (before={charged_while_closing}, after={})",
        a.buffer_bytes()
    );
    assert_eq!(a.next_deadline(), None);
    assert!(ep_packets(&mut a, ep_deadline).is_empty());
    a.release(client).unwrap();
    assert_eq!(a.buffer_bytes(), 0);
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
//= type=test
//# Because closing a connection requires communication with the remote
//# TCP peer, connections may remain in the closing state for a short
//# time.  Attempts to reopen the connection before the TCP peer replies
//# to the CLOSE command will result in error responses.
#[test]
fn reopen_same_tuple_rejected_across_all_closing_states() {
    // 1. FIN-WAIT-1 and FIN-WAIT-2: local initiates close.
    {
        let (mut a, mut b, _, client, server) = establish_ep_pair(ep_cfg(base_conn_cfg(256, 64)));
        a.shutdown(client).unwrap();
        let a_fin = ep_packets(&mut a, 1);
        assert_eq!(a.state(client), Ok(State::FinWait1));
        assert_eq!(
            a.connect(1, LOCAL_V4, REMOTE_V4),
            Err(EndpointError::AddressInUse)
        );
        assert_eq!(a.state(client), Ok(State::FinWait1));

        // Deliver FIN to peer; peer ACKs into CLOSE-WAIT -> local enters FIN-WAIT-2.
        ep_deliver(&mut b, 2, a_fin);
        let b_ack = ep_packets(&mut b, 2);
        assert_eq!(b.state(server), Ok(State::CloseWait));
        ep_deliver(&mut a, 2, b_ack);
        assert_eq!(a.state(client), Ok(State::FinWait2));
        assert_eq!(
            a.connect(2, LOCAL_V4, REMOTE_V4),
            Err(EndpointError::AddressInUse)
        );
        assert_eq!(a.state(client), Ok(State::FinWait2));
    }

    // 2. CLOSING: simultaneous close (both FINs cross before ACKs arrive).
    {
        let (mut a, mut b, _, client, server) = establish_ep_pair(ep_cfg(base_conn_cfg(256, 64)));
        a.shutdown(client).unwrap();
        b.shutdown(server).unwrap();
        let a_fin = ep_packets(&mut a, 1);
        let b_fin = ep_packets(&mut b, 1);
        assert_eq!(a.state(client), Ok(State::FinWait1));
        assert_eq!(b.state(server), Ok(State::FinWait1));

        ep_deliver(&mut a, 2, b_fin);
        ep_deliver(&mut b, 2, a_fin);
        assert_eq!(a.state(client), Ok(State::Closing));
        assert_eq!(b.state(server), Ok(State::Closing));
        assert_eq!(
            a.connect(2, LOCAL_V4, REMOTE_V4),
            Err(EndpointError::AddressInUse)
        );
        assert_eq!(a.state(client), Ok(State::Closing));
    }

    // 3. LAST-ACK: peer closes first -> local enters CLOSE-WAIT -> local shuts down -> LAST-ACK.
    {
        let (mut a, mut b, _, client, server) = establish_ep_pair(ep_cfg(base_conn_cfg(256, 64)));
        b.shutdown(server).unwrap();
        ep_pump(&mut a, &mut b, 1);
        assert_eq!(a.state(client), Ok(State::CloseWait));

        a.shutdown(client).unwrap();
        let a_fin = ep_packets(&mut a, 2);
        assert_eq!(a.state(client), Ok(State::LastAck));
        assert_eq!(
            a.connect(2, LOCAL_V4, REMOTE_V4),
            Err(EndpointError::AddressInUse)
        );
        assert_eq!(a.state(client), Ok(State::LastAck));

        // Once peer replies with ACK of local FIN and handle is released, reopen succeeds.
        ep_deliver(&mut b, 3, a_fin);
        let b_ack = ep_packets(&mut b, 3);
        ep_deliver(&mut a, 3, b_ack);
        assert_eq!(a.state(client), Ok(State::Closed));
        a.release(client).unwrap();
        assert!(a.connect(4, LOCAL_V4, REMOTE_V4).is_ok());
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
//= type=test
//# If active and the remote socket is unspecified, return
//# "error: remote socket unspecified";
#[test]
fn active_connect_rejects_unspecified_remote_port_zero_and_ip() {
    let mut e = make_ep(ep_cfg(base_conn_cfg(256, 64)), 7);
    let invalid_pairs = [
        (LOCAL_V4, SocketAddr::new(REMOTE_V4.ip(), 0)),
        (LOCAL_V4, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080)),
        (LOCAL_V4, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
        (LOCAL_V6, SocketAddr::new(REMOTE_V6.ip(), 0)),
        (LOCAL_V6, SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8080)),
        (LOCAL_V6, SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)),
    ];
    for (local, remote) in invalid_pairs {
        assert_eq!(
            e.connect(0, local, remote),
            Err(EndpointError::InvalidAddress),
            "connect({local}, {remote}) must reject unspecified remote socket"
        );
        assert_eq!(
            e.connect_with_source(0, Some(local), remote, |_| Ok(local)),
            Err(EndpointError::InvalidAddress),
            "connect_with_source({local}, {remote}) must reject unspecified remote socket"
        );
    }
    // No TCB or queued SYN may be allocated on rejected opens.
    assert_eq!(e.buffer_bytes(), 0);
    assert_eq!(e.next_deadline(), None);
    assert!(ep_packets(&mut e, 0).is_empty());

    // Valid specified IPv4 and IPv6 remote sockets succeed cleanly.
    assert!(e.connect(0, LOCAL_V4, REMOTE_V4).is_ok());
    assert!(e.connect(0, LOCAL_V6, REMOTE_V6).is_ok());
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# If there are other controls or text
//# in the segment, then continue processing at the sixth step
//# under Section 3.10.7.4 where the URG bit is checked; otherwise,
//# return.
#[test]
fn syn_sent_valid_syn_ack_processes_embedded_urg_and_fin() {
    // 1. Valid SYN|ACK carrying URG and payload text ("hello", urgent_pointer=4 -> 3 urgent bytes "hel").
    {
        let mut c = Connection::active(cli_tuple(), base_conn_cfg(256, 64), 1000, 0).unwrap();
        let _syn = tx_one(&mut c, 0);
        inject_peer_seg(
            &mut c,
            1,
            5000,
            1001,
            SYN | ACK | URG,
            1024,
            4,
            &[],
            b"hello",
        );
        assert_eq!(c.state(), State::Established);
        let ev = c.take_events();
        assert!(ev.connected);
        assert!(ev.readable);
        assert!(!ev.half_closed);
        assert_eq!(ev.urgent, Some(3));
        assert_eq!(c.urgent_remaining(), 3);
        assert_eq!(c.readable_bytes(), 5);
        assert_eq!(read_all_available(&mut c), b"hello");
        assert_eq!(c.urgent_remaining(), 0);
        let ack = tx_one(&mut c, 1);
        assert_eq!(ack.h.flags & ACK, ACK);
        assert_eq!(ack.h.acknowledgment, 5006); // SYN (1) + 5 data bytes
    }

    // 2. Valid SYN|ACK carrying URG with empty payload (urgent_pointer=5 -> stream offset 4 ahead of data).
    {
        let mut c = Connection::active(cli_tuple(), base_conn_cfg(256, 64), 1100, 0).unwrap();
        let _syn = tx_one(&mut c, 0);
        inject_peer_seg(&mut c, 1, 5100, 1101, SYN | ACK | URG, 1024, 5, &[], &[]);
        assert_eq!(c.state(), State::Established);
        let ev = c.take_events();
        assert!(ev.connected);
        assert_eq!(ev.urgent, Some(4));
        assert_eq!(c.urgent_remaining(), 4);
        let ack = tx_one(&mut c, 1);
        assert_eq!(ack.h.acknowledgment, 5101);
    }

    // 3. Valid SYN|ACK carrying FIN and payload text ("bye").
    {
        let mut c = Connection::active(cli_tuple(), base_conn_cfg(256, 64), 1200, 0).unwrap();
        let _syn = tx_one(&mut c, 0);
        inject_peer_seg(
            &mut c,
            1,
            5200,
            1201,
            SYN | ACK | FIN,
            1024,
            0,
            &[],
            b"bye",
        );
        assert_eq!(c.state(), State::CloseWait);
        let ev = c.take_events();
        assert!(ev.connected);
        assert!(ev.readable);
        assert!(ev.half_closed);
        assert_eq!(ev.urgent, None);
        assert_eq!(read_all_available(&mut c), b"bye");
        assert_eq!(c.read(&mut [0u8; 8]), Ok(0));
        let ack = tx_one(&mut c, 1);
        assert_eq!(ack.h.acknowledgment, 5205); // SYN (1) + 3 bytes + FIN (1)
    }

    // 4. Valid SYN|ACK carrying FIN with empty payload.
    {
        let mut c = Connection::active(cli_tuple(), base_conn_cfg(256, 64), 1300, 0).unwrap();
        let _syn = tx_one(&mut c, 0);
        inject_peer_seg(&mut c, 1, 5300, 1301, SYN | ACK | FIN, 1024, 0, &[], &[]);
        assert_eq!(c.state(), State::CloseWait);
        let ev = c.take_events();
        assert!(ev.connected);
        assert!(ev.half_closed);
        assert_eq!(c.read(&mut [0u8; 8]), Ok(0));
        let ack = tx_one(&mut c, 1);
        assert_eq!(ack.h.acknowledgment, 5302); // SYN (1) + FIN (1)
    }

    // 5. Valid SYN|ACK carrying URG + FIN + payload ("xy", urgent_pointer=3 -> stream offset 2).
    {
        let mut c = Connection::active(cli_tuple(), base_conn_cfg(256, 64), 1400, 0).unwrap();
        let _syn = tx_one(&mut c, 0);
        inject_peer_seg(
            &mut c,
            1,
            5400,
            1401,
            SYN | ACK | URG | FIN,
            1024,
            3,
            &[],
            b"xy",
        );
        assert_eq!(c.state(), State::CloseWait);
        let ev = c.take_events();
        assert!(ev.connected);
        assert!(ev.half_closed);
        assert_eq!(ev.urgent, Some(2));
        assert_eq!(c.urgent_remaining(), 2);
        assert_eq!(read_all_available(&mut c), b"xy");
        assert_eq!(c.urgent_remaining(), 0);
        assert_eq!(c.read(&mut [0u8; 8]), Ok(0));
        let ack = tx_one(&mut c, 1);
        assert_eq!(ack.h.acknowledgment, 5404); // SYN (1) + 2 bytes + FIN (1)
    }

    // 6. Control: plain SYN|ACK without extra controls/text establishes cleanly without URG/FIN.
    {
        let mut c = Connection::active(cli_tuple(), base_conn_cfg(256, 64), 1500, 0).unwrap();
        let _syn = tx_one(&mut c, 0);
        inject_peer_seg(&mut c, 1, 5500, 1501, SYN | ACK, 1024, 0, &[], &[]);
        assert_eq!(c.state(), State::Established);
        let ev = c.take_events();
        assert!(ev.connected);
        assert!(!ev.half_closed);
        assert_eq!(ev.urgent, None);
        assert_eq!(c.readable_bytes(), 0);
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# Set the variables:
//#
//# SND.WND <- SEG.WND
//#
//# SND.WL1 <- SEG.SEQ
//#
//# SND.WL2 <- SEG.ACK
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# SND.WND <- SEG.WND
//#
//# SND.WL1 <- SEG.SEQ
//#
//# SND.WL2 <- SEG.ACK
#[test]
fn handshake_transitions_initialize_snd_wnd_wl1_and_wl2() {
    for &(iss, peer_isn) in &[(1000u32, 5000u32), (u32::MAX, u32::MAX)] {
        // 1. Simultaneous open: SYN-SENT -> SYN-RECEIVED (Section 3.10.7.3)
        //    and SYN-RECEIVED -> ESTABLISHED on crossing SYN,ACK (Section 3.10.7.4).
        let mut sim = Connection::active(cli_tuple(), base_conn_cfg(256, 64), iss, 0).unwrap();
        let _syn = tx_one(&mut sim, 0);
        assert_eq!(sim.state(), State::SynSent);

        // Crossing SYN (no ACK) with distinct SEG.ACK sentinel and SEG.WND = 4321.
        let sentinel_ack = 0x1234_5678u32;
        inject_peer_seg(&mut sim, 1, peer_isn, sentinel_ack, SYN, 4321, 0, &[], &[]);
        assert_eq!(sim.state(), State::SynReceived);
        let (_, _, _, _, wl1, wl2, _, _) = sim.fast_path_test_seq_state();
        assert_eq!(sim.fast_path_test_snd_wnd(), 4321);
        assert_eq!(wl1, Seq(peer_isn));
        assert_eq!(wl2, Seq(sentinel_ack));

        let synack = tx_one(&mut sim, 1);
        assert_eq!(synack.h.flags & (SYN | ACK), SYN | ACK);

        // Crossing SYN|ACK completes simultaneous open -> ESTABLISHED.
        inject_peer_seg(
            &mut sim,
            2,
            peer_isn,
            iss.wrapping_add(1),
            SYN | ACK,
            5678,
            0,
            &[],
            &[],
        );
        assert_eq!(sim.state(), State::Established);
        let (_, _, _, _, wl1_est, wl2_est, _, _) = sim.fast_path_test_seq_state();
        assert_eq!(sim.fast_path_test_snd_wnd(), 5678);
        assert_eq!(wl1_est, Seq(peer_isn));
        assert_eq!(wl2_est, Seq(iss.wrapping_add(1)));

        // 2. Passive open: LISTEN -> SYN-RECEIVED -> ESTABLISHED via 3rd-leg ACK (Section 3.10.7.4).
        let syn_raw = make_peer_seg(srv_tuple(), peer_isn, 0, SYN, 1000, 0, &[], &[]);
        let syn_seg = wire::parse(ip_for(cli_tuple()), &syn_raw).unwrap();
        let mut srv = Connection::passive(srv_tuple(), base_conn_cfg(256, 64), iss, 0, &syn_seg)
            .unwrap();
        assert_eq!(srv.state(), State::SynReceived);
        let _srv_synack = tx_one(&mut srv, 0);

        let third_seq = peer_isn.wrapping_add(1);
        let third_ack = iss.wrapping_add(1);
        inject_peer_seg(&mut srv, 1, third_seq, third_ack, ACK, 2468, 0, &[], &[]);
        assert_eq!(srv.state(), State::Established);
        let (_, _, _, _, srv_wl1, srv_wl2, _, _) = srv.fast_path_test_seq_state();
        assert_eq!(srv.fast_path_test_snd_wnd(), 2468);
        assert_eq!(srv_wl1, Seq(third_seq));
        assert_eq!(srv_wl2, Seq(third_ack));

        // Behavioral verification of wl1/wl2 window-update gating after establishment:
        // send 4 bytes, receive ACK advancing wl2 -> stale ACK with SEG.SEQ == wl1 and SEG.ACK < wl2
        // must NOT overwrite SND.WND.
        assert_eq!(srv.write(b"test"), Ok(4));
        let _data = tx_one(&mut srv, 2);
        let ack4 = third_ack.wrapping_add(4);
        inject_peer_seg(&mut srv, 3, third_seq, ack4, ACK, 3000, 0, &[], &[]);
        assert_eq!(srv.fast_path_test_snd_wnd(), 3000);
        let (_, _, _, _, wl1_after, wl2_after, _, _) = srv.fast_path_test_seq_state();
        assert_eq!((wl1_after, wl2_after), (Seq(third_seq), Seq(ack4)));

        // Stale ACK (same SEG.SEQ == wl1, older SEG.ACK < wl2) carries window 111: ignored!
        inject_peer_seg(&mut srv, 4, third_seq, third_ack, ACK, 111, 0, &[], &[]);
        assert_eq!(srv.fast_path_test_snd_wnd(), 3000);
        let (_, _, _, _, wl1_stale, wl2_stale, _, _) = srv.fast_path_test_seq_state();
        assert_eq!((wl1_stale, wl2_stale), (Seq(third_seq), Seq(ack4)));
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Do the same processing as for the ESTABLISHED state.
#[test]
fn close_wait_sends_data_and_advances_snd_una_and_snd_wnd_like_established() {
    for &(iss, irs) in &[(2000u32, 6000u32), (u32::MAX - 5, u32::MAX - 2)] {
        let mut c = establish_active_with_peer(base_conn_cfg(256, 64), iss, irs, 128, 0);
        let peer_fin_seq = c.fast_path_test_receive_next();

        // Peer sends FIN -> local enters CLOSE-WAIT and ACKs peer FIN.
        inject_peer_seg(
            &mut c,
            1,
            peer_fin_seq.0,
            iss.wrapping_add(1),
            FIN | ACK,
            128,
            0,
            &[],
            &[],
        );
        assert_eq!(c.state(), State::CloseWait);
        let ack = tx_one(&mut c, 1);
        assert_eq!(ack.h.acknowledgment, peer_fin_seq.wrapping_add(1).0);
        let rcv_nxt = c.fast_path_test_receive_next();
        assert_eq!(rcv_nxt, peer_fin_seq.wrapping_add(1));

        // Remain in CLOSE-WAIT (do NOT shutdown), send outbound data, and process advancing ACKs
        // and send-window updates identically to ESTABLISHED.
        assert_eq!(c.write(b"close-wait-payload-1234"), Ok(23));
        let seg = tx_one(&mut c, 2);
        assert_eq!(seg.h.flags & (ACK | FIN), ACK);
        assert_eq!(seg.p, b"close-wait-payload-1234");
        let una0 = c.fast_path_test_seq_state().1;
        assert_eq!(flight(&c), 23);
        assert_eq!(c.unacknowledged(), una0.0);

        // Partial ACK (10 bytes) + window update 128 -> 300 in CLOSE-WAIT.
        let partial_ack = una0.wrapping_add(10);
        inject_peer_seg(&mut c, 3, rcv_nxt.0, partial_ack.0, ACK, 300, 0, &[], &[]);
        assert_eq!(c.state(), State::CloseWait);
        let (_, una1, _, _, wl1_1, wl2_1, _, acked1) = c.fast_path_test_seq_state();
        assert_eq!(una1, partial_ack);
        assert_eq!(acked1, 10);
        assert_eq!(flight(&c), 13);
        assert_eq!(c.unacknowledged(), partial_ack.0);
        assert_eq!(c.fast_path_test_snd_wnd(), 300);
        assert_eq!((wl1_1, wl2_1), (rcv_nxt, partial_ack));

        // Cumulative ACK (all 23 bytes) + window update 300 -> 777 in CLOSE-WAIT.
        let full_ack = una0.wrapping_add(23);
        inject_peer_seg(&mut c, 4, rcv_nxt.0, full_ack.0, ACK, 777, 0, &[], &[]);
        assert_eq!(c.state(), State::CloseWait);
        let (_, una2, nxt2, _, wl1_2, wl2_2, _, acked2) = c.fast_path_test_seq_state();
        assert_eq!(una2, full_ack);
        assert_eq!(una2, nxt2);
        assert_eq!(acked2, 23);
        assert_eq!(flight(&c), 0);
        assert_eq!(c.unacknowledged(), full_ack.0);
        assert_eq!(c.fast_path_test_snd_wnd(), 777);
        assert_eq!((wl1_2, wl2_2), (rcv_nxt, full_ack));

        // Stale ACK (older SEG.ACK < wl2) in CLOSE-WAIT must NOT shrink SND.WND.
        inject_peer_seg(&mut c, 5, rcv_nxt.0, partial_ack.0, ACK, 50, 0, &[], &[]);
        assert_eq!(c.state(), State::CloseWait);
        assert_eq!(c.fast_path_test_snd_wnd(), 777);

        // Subsequent send in CLOSE-WAIT still succeeds and advances SND.UNA on ACK.
        assert_eq!(c.write(b"more-cw"), Ok(7));
        let seg2 = tx_one(&mut c, 6);
        assert_eq!(seg2.p, b"more-cw");
        inject_peer_seg(
            &mut c,
            7,
            rcv_nxt.0,
            full_ack.wrapping_add(7).0,
            ACK,
            800,
            0,
            &[],
            &[],
        );
        assert_eq!(c.state(), State::CloseWait);
        assert_eq!(c.acknowledged(), 30);
        assert_eq!(c.fast_path_test_snd_wnd(), 800);
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Do not process the FIN if the state is CLOSED, LISTEN, or SYN-
//# SENT since the SEG.SEQ cannot be validated; drop the segment
//# and return.
#[test]
fn syn_sent_drops_non_syn_fin_segment() {
    let mut c = Connection::active(cli_tuple(), base_conn_cfg(256, 64), 4000, 0).unwrap();
    let syn = tx_one(&mut c, 0);
    assert_eq!(syn.h.flags & SYN, SYN);
    assert_eq!(c.state(), State::SynSent);
    let _ = c.take_events();

    // 1. Bare non-SYN FIN (no ACK, no SYN) with and without payload -> silently dropped, stays SYN-SENT.
    for payload in [&b""[..], b"stray"] {
        inject_peer_seg(&mut c, 1, 9000, 0, FIN, 1024, 0, &[], payload);
        assert_eq!(c.state(), State::SynSent);
        assert_eq!(c.dropped, Some(DropReason::TcpFlags));
        let ev = c.take_events();
        assert!(!ev.half_closed);
        assert!(!ev.readable);
        assert_eq!(c.fast_path_test_receive_fin_state(), (false, false));
        assert!(tx_opt(&mut c, 1).is_none());
    }

    // 2. Non-SYN FIN|ACK with valid ACK=ISS+1 (still no SYN!) -> dropped, stays SYN-SENT, no output.
    inject_peer_seg(&mut c, 2, 9001, 4001, FIN | ACK, 1024, 0, &[], b"finack");
    assert_eq!(c.state(), State::SynSent);
    assert_eq!(c.dropped, Some(DropReason::TcpFlags));
    let ev = c.take_events();
    assert!(!ev.half_closed);
    assert!(!ev.readable);
    assert_eq!(c.fast_path_test_receive_fin_state(), (false, false));
    assert!(tx_opt(&mut c, 2).is_none());

    // 3. Non-SYN FIN|ACK with unacceptable ACK=ISS -> emits RST for invalid ACK, still does NOT process FIN.
    inject_peer_seg(&mut c, 3, 9002, 4000, FIN | ACK, 1024, 0, &[], &[]);
    assert_eq!(c.state(), State::SynSent);
    assert!(!c.take_events().half_closed);
    assert_eq!(c.fast_path_test_receive_fin_state(), (false, false));
    let rst = tx_one(&mut c, 3);
    assert_eq!(rst.h.flags & RST, RST);
    assert_eq!(rst.h.sequence, 4000);

    // 4. Subsequent legitimate SYN|ACK still establishes cleanly with no corrupted FIN state.
    inject_peer_seg(&mut c, 4, 7000, 4001, SYN | ACK, 1024, 0, &[], &[]);
    assert_eq!(c.state(), State::Established);
    assert_eq!(c.fast_path_test_receive_fin_state(), (false, false));
    assert_eq!(c.fast_path_test_receive_next(), Seq(7001));

    // 5. CLOSED state (no matching TCB or listener): non-SYN FIN creates no TCB/event and does
    //    not process FIN (emits RFC 9293 §3.10.7.1 CLOSED reset instead).
    let mut closed_ep = make_ep(ep_cfg(base_conn_cfg(256, 64)), 9);
    let bare_fin = make_peer_seg(srv_tuple(), 1000, 0, FIN, 1024, 0, &[], &[]);
    closed_ep.input(0, ip_for(cli_tuple()), &bare_fin).unwrap();
    assert_eq!(closed_ep.buffer_bytes(), 0);
    assert_eq!(closed_ep.next_event(), None);
    let closed_rst1 = ep_packets(&mut closed_ep, 0);
    assert_eq!(closed_rst1.len(), 1);
    let seg1 = wire::parse(closed_rst1[0].0, &closed_rst1[0].1).unwrap();
    assert_eq!(seg1.header.flags & (RST | ACK | FIN), RST | ACK);
    assert_eq!((seg1.header.sequence, seg1.header.acknowledgment), (0, 1001));

    let fin_ack = make_peer_seg(srv_tuple(), 1000, 2000, FIN | ACK, 1024, 0, &[], b"x");
    closed_ep.input(1, ip_for(cli_tuple()), &fin_ack).unwrap();
    assert_eq!(closed_ep.buffer_bytes(), 0);
    assert_eq!(closed_ep.next_event(), None);
    let closed_rst2 = ep_packets(&mut closed_ep, 1);
    assert_eq!(closed_rst2.len(), 1);
    let seg2 = wire::parse(closed_rst2[0].0, &closed_rst2[0].1).unwrap();
    assert_eq!(seg2.header.flags & (RST | FIN), RST);
    assert_eq!(seg2.header.sequence, 2000);

    // 6. LISTEN state: non-SYN FIN (bare FIN or FIN|ACK) creates no child TCB and never processes FIN;
    //    listener remains operational for a subsequent valid SYN.
    let mut listen_ep = make_ep(ep_cfg(base_conn_cfg(256, 64)), 10);
    let listener = listen_ep.listen(REMOTE_V4, 4).unwrap();
    listen_ep.input(0, ip_for(cli_tuple()), &bare_fin).unwrap();
    assert_eq!(listen_ep.buffer_bytes(), 0);
    assert_eq!(listen_ep.accept(listener), Err(Error::WouldBlock.into()));
    assert!(ep_packets(&mut listen_ep, 0).is_empty());

    listen_ep.input(1, ip_for(cli_tuple()), &fin_ack).unwrap();
    assert_eq!(listen_ep.buffer_bytes(), 0);
    assert_eq!(listen_ep.accept(listener), Err(Error::WouldBlock.into()));
    let listen_rst = ep_packets(&mut listen_ep, 1);
    assert_eq!(listen_rst.len(), 1);
    let lseg = wire::parse(listen_rst[0].0, &listen_rst[0].1).unwrap();
    assert_eq!(lseg.header.flags & (RST | FIN), RST);
    assert_eq!(lseg.header.sequence, 2000);

    // Listener still accepts a legitimate SYN handshake cleanly after dropping non-SYN FINs.
    let mut client_ep = make_ep(ep_cfg(base_conn_cfg(256, 64)), 11);
    let client = client_ep.connect(2, LOCAL_V4, REMOTE_V4).unwrap();
    ep_pump(&mut client_ep, &mut listen_ep, 2);
    let server = listen_ep.accept(listener).unwrap();
    assert_eq!(client_ep.state(client), Ok(State::Established));
    assert_eq!(listen_ep.state(server), Ok(State::Established));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Remain in the CLOSE-WAIT state.
#[test]
fn duplicate_fin_remains_in_close_wait() {
    let mut c = establish_active_with_peer(base_conn_cfg(256, 64), 5000, 8000, 1024, 0);
    // Deliver 3 bytes then FIN.
    inject_peer_seg(&mut c, 1, 8001, 5001, ACK, 1024, 0, &[], b"abc");
    let _ = drain_conn_tx(&mut c, 1);
    let peer_fin_seq = 8004u32;
    inject_peer_seg(&mut c, 2, peer_fin_seq, 5001, FIN | ACK, 1024, 0, &[], &[]);
    assert_eq!(c.state(), State::CloseWait);
    let first_ack = tx_one(&mut c, 2);
    assert_eq!(first_ack.h.acknowledgment, peer_fin_seq + 1);
    let _ = c.take_events();

    // 1. Retransmitted original FIN at peer_fin_seq (behind RCV.NXT): remain in CLOSE-WAIT + ACK.
    inject_peer_seg(&mut c, 3, peer_fin_seq, 5001, FIN | ACK, 1024, 0, &[], &[]);
    assert_eq!(c.state(), State::CloseWait);
    assert_eq!(c.fast_path_test_receive_next(), Seq(peer_fin_seq + 1));
    let ack1 = tx_one(&mut c, 3);
    assert_eq!(ack1.h.flags & (ACK | FIN | RST), ACK);
    assert_eq!(ack1.h.acknowledgment, peer_fin_seq + 1);

    // 2. Retransmitted data+FIN segment spanning [8001..8005): remain in CLOSE-WAIT + ACK.
    inject_peer_seg(&mut c, 4, 8001, 5001, FIN | ACK, 1024, 0, &[], b"abc");
    assert_eq!(c.state(), State::CloseWait);
    assert_eq!(c.fast_path_test_receive_next(), Seq(peer_fin_seq + 1));
    let ack2 = tx_one(&mut c, 4);
    assert_eq!(ack2.h.flags & (ACK | FIN | RST), ACK);
    assert_eq!(ack2.h.acknowledgment, peer_fin_seq + 1);

    // 3. Spurious post-EOF FIN at RCV.NXT (peer_fin_seq + 1): ignored in receive_text,
    // remains in CLOSE-WAIT, does not double-advance RCV.NXT or re-signal HalfClosed.
    inject_peer_seg(
        &mut c,
        5,
        peer_fin_seq + 1,
        5001,
        FIN | ACK,
        1024,
        0,
        &[],
        &[],
    );
    assert_eq!(c.state(), State::CloseWait);
    assert_eq!(c.fast_path_test_receive_next(), Seq(peer_fin_seq + 1));
    assert!(!c.take_events().half_closed);
    assert!(tx_opt(&mut c, 5).is_none());
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Remain in the CLOSING state.
#[test]
fn duplicate_fin_remains_in_closing() {
    let mut c = establish_active_with_peer(base_conn_cfg(256, 64), 6000, 9000, 1024, 0);
    c.shutdown().unwrap();
    let local_fin = tx_one(&mut c, 1);
    assert_eq!(local_fin.h.flags & FIN, FIN);
    assert_eq!(c.state(), State::FinWait1);
    let una_before_fin_ack = 6001u32;

    // Peer's simultaneous FIN arrives without acknowledging local FIN -> enter CLOSING.
    let peer_fin_seq = 9001u32;
    inject_peer_seg(
        &mut c,
        2,
        peer_fin_seq,
        una_before_fin_ack,
        FIN | ACK,
        1024,
        0,
        &[],
        &[],
    );
    assert_eq!(c.state(), State::Closing);
    let first_ack = tx_one(&mut c, 2);
    assert_eq!(first_ack.h.acknowledgment, peer_fin_seq + 1);
    let _ = c.take_events();

    // 1. Retransmitted peer FIN at peer_fin_seq (still not ACKing local FIN): remain in CLOSING + ACK.
    inject_peer_seg(
        &mut c,
        3,
        peer_fin_seq,
        una_before_fin_ack,
        FIN | ACK,
        1024,
        0,
        &[],
        &[],
    );
    assert_eq!(c.state(), State::Closing);
    assert_eq!(c.fast_path_test_receive_next(), Seq(peer_fin_seq + 1));
    assert!(!c.take_events().half_closed);
    let ack1 = tx_one(&mut c, 3);
    assert_eq!(ack1.h.flags & (ACK | RST), ACK);
    assert_eq!(ack1.h.acknowledgment, peer_fin_seq + 1);

    // 2. Spurious post-EOF FIN at RCV.NXT (peer_fin_seq + 1, still not ACKing local FIN):
    // ignored in receive_text, remains in CLOSING, RCV.NXT unchanged.
    inject_peer_seg(
        &mut c,
        4,
        peer_fin_seq + 1,
        una_before_fin_ack,
        FIN | ACK,
        1024,
        0,
        &[],
        &[],
    );
    assert_eq!(c.state(), State::Closing);
    assert_eq!(c.fast_path_test_receive_next(), Seq(peer_fin_seq + 1));
    assert!(!c.take_events().half_closed);
    assert!(tx_opt(&mut c, 4).is_none());

    // 3. Subsequent ACK for our FIN still transitions CLOSING -> TIME-WAIT cleanly.
    inject_peer_seg(
        &mut c,
        5,
        peer_fin_seq + 1,
        una_before_fin_ack + 1,
        ACK,
        1024,
        0,
        &[],
        &[],
    );
    assert_eq!(c.state(), State::TimeWait);
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Remain in the LAST-ACK state.
#[test]
fn duplicate_fin_remains_in_last_ack() {
    let mut c = establish_active_with_peer(base_conn_cfg(256, 64), 7000, 10_000, 1024, 0);
    let peer_fin_seq = 10_001u32;
    let una_before_fin_ack = 7001u32;

    // Peer closes first -> CLOSE-WAIT -> local shuts down and emits FIN -> LAST-ACK.
    inject_peer_seg(
        &mut c,
        1,
        peer_fin_seq,
        una_before_fin_ack,
        FIN | ACK,
        1024,
        0,
        &[],
        &[],
    );
    assert_eq!(c.state(), State::CloseWait);
    let _ack = tx_one(&mut c, 1);

    c.shutdown().unwrap();
    let local_fin = tx_one(&mut c, 2);
    assert_eq!(local_fin.h.flags & FIN, FIN);
    assert_eq!(c.state(), State::LastAck);
    let _ = c.take_events();

    // 1. Retransmitted peer FIN at peer_fin_seq (without ACKing local FIN): remain in LAST-ACK + ACK.
    inject_peer_seg(
        &mut c,
        3,
        peer_fin_seq,
        una_before_fin_ack,
        FIN | ACK,
        1024,
        0,
        &[],
        &[],
    );
    assert_eq!(c.state(), State::LastAck);
    assert_eq!(c.fast_path_test_receive_next(), Seq(peer_fin_seq + 1));
    assert!(!c.take_events().half_closed);
    let ack1 = tx_one(&mut c, 3);
    assert_eq!(ack1.h.flags & (ACK | RST), ACK);
    assert_eq!(ack1.h.acknowledgment, peer_fin_seq + 1);

    // 2. Spurious post-EOF FIN at RCV.NXT (peer_fin_seq + 1, without ACKing local FIN):
    // ignored in receive_text, remains in LAST-ACK, RCV.NXT unchanged.
    inject_peer_seg(
        &mut c,
        4,
        peer_fin_seq + 1,
        una_before_fin_ack,
        FIN | ACK,
        1024,
        0,
        &[],
        &[],
    );
    assert_eq!(c.state(), State::LastAck);
    assert_eq!(c.fast_path_test_receive_next(), Seq(peer_fin_seq + 1));
    assert!(!c.take_events().half_closed);
    assert!(tx_opt(&mut c, 4).is_none());

    // 3. Subsequent ACK for our FIN still transitions LAST-ACK -> CLOSED (Normal) cleanly.
    inject_peer_seg(
        &mut c,
        5,
        peer_fin_seq + 1,
        una_before_fin_ack + 1,
        ACK,
        1024,
        0,
        &[],
        &[],
    );
    assert_eq!(c.state(), State::Closed);
    assert_eq!(c.close_reason(), Some(CloseReason::Normal));
}
