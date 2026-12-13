use super::*;
use ntcp_host::{UdpEvent, UdpFlowId, UdpOptions, UdpSend, UdpSendError, UdpSendMode, UdpSent};

const OPTIONS: UdpOptions = UdpOptions { dscp: 0, hop_limit: 64 };

fn udp_frame(host: &mut TunHost, ep: &Endpoint, time: u64, flow: UdpFlowId, payload: &[u8]) -> Vec<u8> {
    let (mut pkt, mut sent) = ([0; MTU], Vec::new());
    let res = host.host.udp_send(ep, time, flow, None, payload, &mut pkt, |_, f| { sent = f.to_vec(); BackendOutcome::Submitted }).unwrap();
    assert_eq!(res, UdpSent::Submitted(sent.len()));
    if sent[0] >> 4 == 4 { assert_eq!(u16::from_be_bytes([sent[6], sent[7]]), 0x4000); }
    sent
}

fn drive_udp_echo(net: &mut TunHost, ep: &Endpoint, time: u64, flow: UdpFlowId, backend: &mut Backend) -> bool {
    let mut progress = false;
    while net.host.udp_event(flow).unwrap().is_some() { progress = true; }
    let _ = net.host.udp_path_change(flow).unwrap();
    let (mut reply, mut pkt) = ([0; MTU], [0; MTU]);
    while let Some((peer, len)) = net.host.udp_receive(flow, &mut reply).unwrap() {
        progress = true;
        if net.host.udp_path_limits(ep, flow, Some(peer.ip())).is_ok_and(|l| len > l.max_payload) { continue; }
        let _ = net.host.udp_send(ep, time, flow, Some(peer), &reply[..len], &mut pkt, |_, f| tun_transmit(backend, f, &mut None));
    }
    progress
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=The Host dispatcher notifies the specific correlated sender while processing the report: TCP consumes PmtuFeedback drop advice and a Host UDP flow receives UdpEvent::PacketTooBig, whether or not the estimate changes. Path-level change notification is separate: a shared decrease marks the path's clients dirty, and Host::service_changes then brings every other user to the new budget (TCP budget application, the UDP flow change slot) on the next service pass. Dual-family TUN tests consume the UDP event immediately and observe the TCP flow adopt the shared decrease after the next service pass.
//# It is important to understand that the notification of the packetization
//# layer instances using the path about the change in the PMTU is distinct from
//# the notification of a specific instance that a packet has been dropped. The
//# latter should be done as soon as practical (i.e., asynchronously from the
//# point of view of the packetization layer instance), while the former may be
//# delayed until a packetization layer instance wants to create a packet.
#[test]
fn udp_quoted_router_ptb_reaches_echo_and_shrinks_tcp_on_the_same_path() {
    for v6 in [false, true] {
        let mut p = Pair::new(v6, true);
        let flow = p.ahost.host.udp_open_scoped(&p.a, p.local, None, zone(p.local.ip(), p.ahost.ingress.link()), OPTIONS).unwrap();
        p.ahost.host.udp_set_send(flow, UdpSend { mode: UdpSendMode::Refuse, peer_capability: None }).unwrap();
        let client = p.bhost.host.udp_open(&p.b, p.remote, Some(p.local), OPTIONS).unwrap();
        let (hdr, mut pkt, mut backend, mtu) = (if v6 { IPV6_HEADER } else { IP_HEADER }, [0; MTU], Backend::default(), if v6 { 1280 } else { 1006 });
        assert_eq!(p.ahost.host.udp_send(&p.a, p.time, flow, Some(p.remote), &[0; MTU], &mut pkt, |_, _| panic!()), Err(UdpSendError::TooBig { max_payload: MTU - hdr - 8 }));
        let req = udp_frame(&mut p.bhost, &p.b, p.time, client, &[0x42; 1400]);
        feed(&mut p.ahost, &mut p.a, p.time, &req, p.local.ip());
        drive_udp_echo(&mut p.ahost, &p.a, p.time, flow, &mut backend);
        let (reply, path) = (backend.frames.pop().unwrap(), p.ahost.host.binding(p.aid).unwrap().snapshot.path());
        assert!(reply.len() > mtu && p.ahost.host.paths().path_snapshot(path).unwrap().learned_mtu().is_none() && p.a.managed_path(p.aid).unwrap().ordinary_ip_budget == MTU as u32);
        let report = ptb(&reply, mtu as u32);
        assert_ne!(ntcp_icmp::decode_icmp_quote(&report).unwrap().outer.source, p.remote.ip());
        feed(&mut p.ahost, &mut p.a, p.time, &report, p.local.ip());
        assert_eq!(p.ahost.host.paths().path_snapshot(path).unwrap().learned_mtu(), Some(mtu as u32));
        assert_eq!(p.ahost.host.udp_event(flow).unwrap(), Some(UdpEvent::PacketTooBig { remote: p.remote, mtu: Some(mtu as u32), dropped_len: reply.len() as u32 }));
        assert_eq!(p.ahost.host.udp_event(flow).unwrap(), None);
        feed(&mut p.ahost, &mut p.a, p.time, &report, p.local.ip());
        assert!(drive_udp_echo(&mut p.ahost, &mut p.a, p.time, flow, &mut backend) && p.ahost.host.udp_event(flow).unwrap().is_none());
        let max_payload = mtu - hdr - 8;
        assert_eq!(p.ahost.host.udp_send(&p.a, p.time, flow, Some(p.remote), &[0; 1400], &mut pkt, |_, _| panic!()), Err(UdpSendError::TooBig { max_payload }));
        let req = udp_frame(&mut p.bhost, &p.b, p.time, client, &[0x43; 1400]);
        feed(&mut p.ahost, &mut p.a, p.time, &req, p.local.ip());
        drive_udp_echo(&mut p.ahost, &mut p.a, p.time, flow, &mut backend);
        assert!(backend.frames.is_empty());
        let req = udp_frame(&mut p.bhost, &p.b, p.time, client, &vec![0x44; max_payload]);
        feed(&mut p.ahost, &mut p.a, p.time, &req, p.local.ip());
        drive_udp_echo(&mut p.ahost, &mut p.a, p.time, flow, &mut backend);
        let reply = backend.frames.pop().unwrap();
        assert_eq!(reply.len(), mtu);
        feed(&mut p.bhost, &mut p.b, p.time, &reply, p.remote.ip());
        assert_eq!(p.bhost.host.udp_receive(client, &mut pkt).unwrap(), Some((p.local, max_payload)));
        let stream: Vec<u8> = (0..12000).map(|n| (n % 241) as u8).collect();
        p.a.write(p.aid, &stream).unwrap();
        let (drops, frames) = p.progress(mtu, &stream);
        assert!(drops == 0 && frames.iter().all(|f| f.len() <= mtu) && frames.iter().any(|f| f.len() == mtu) && p.a.managed_path(p.aid).unwrap().ordinary_ip_budget == mtu as u32);
    }
}
