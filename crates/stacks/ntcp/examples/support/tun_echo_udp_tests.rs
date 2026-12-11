// UDP echo PTB evidence through TunHost, input_frame, and Host submission.
use super::*;
use ntcp_host::UdpOptions;

const OPTIONS: UdpOptions = UdpOptions { dscp: 0, hop_limit: 64 };

fn config(local: IpAddr) -> EndpointConfig {
    runtime_config(&Backend::default(), local, true, true, false).unwrap()
}

fn ip_header(v6: bool) -> usize {
    if v6 { IPV6_HEADER } else { IP_HEADER }
}

fn udp_frame(
    host: &mut TunHost,
    endpoint: &Endpoint,
    time: u64,
    flow: UdpFlowId,
    payload: &[u8],
) -> Vec<u8> {
    let mut packet = [0; MTU];
    let mut sent = Vec::new();
    let result = host
        .host
        .udp_send(endpoint, time, flow, None, payload, &mut packet, |_, frame| {
            sent = frame.to_vec();
            BackendOutcome::Submitted
        })
        .unwrap();
    assert_eq!(result, UdpSent::Submitted(sent.len()));
    if sent[0] >> 4 == 4 {
        assert_eq!(u16::from_be_bytes([sent[6], sent[7]]), 0x4000, "DF, unfragmented");
    }
    sent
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
        let service = SocketAddr::new(p.local.ip(), p.local.port());
        let mut echo = UdpEcho::open(&mut p.ahost, &p.a, service, &config(p.local.ip()), &refuse_settings()).unwrap();
        let client = p.bhost.host.udp_open(&p.b, p.remote, Some(service), OPTIONS).unwrap();
        let header = ip_header(v6);
        let mut packet = [0; MTU];
        assert_eq!(
            p.ahost.host.udp_send(&p.a, p.time, echo.flow, Some(p.remote), &[0; MTU], &mut packet, |_, _| panic!("no backend call")),
            Err(UdpSendError::TooBig { max_payload: MTU - header - 8 })
        );
        let mut backend = Backend::default();
        let request = udp_frame(&mut p.bhost, &p.b, p.time, client, &[0x42; 1400]);
        input_frame(&mut p.ahost, &mut p.a, p.time, &request, p.local.ip(), false, &mut Sample(0)).unwrap();
        echo.drive(&mut p.ahost, &p.a, p.time, &mut backend).unwrap();
        let reply = backend.frames.pop().unwrap();
        let mtu = if v6 { 1280 } else { 1006 };
        assert!(reply.len() > mtu);
        let path = p.ahost.host.binding(p.aid).unwrap().snapshot.path();
        assert_eq!(p.ahost.host.paths().path_snapshot(path).unwrap().learned_mtu(), None);
        assert_eq!(p.a.managed_path(p.aid).unwrap().ordinary_ip_budget, MTU as u32);
        let report = ptb(&reply, mtu as u32);
        assert_ne!(ntcp_icmp::decode_icmp_quote(&report).unwrap().outer.source, p.remote.ip());
        input_frame(&mut p.ahost, &mut p.a, p.time, &report, p.local.ip(), false, &mut Sample(0)).unwrap();
        assert_eq!(p.ahost.host.paths().path_snapshot(path).unwrap().learned_mtu(), Some(mtu as u32));
        assert_eq!(
            p.ahost.host.udp_event(echo.flow).unwrap(),
            Some(UdpEvent::PacketTooBig { remote: p.remote, mtu: Some(mtu as u32), dropped_len: reply.len() as u32 })
        );
        assert_eq!(p.ahost.host.udp_event(echo.flow).unwrap(), None);
        input_frame(&mut p.ahost, &mut p.a, p.time, &report, p.local.ip(), false, &mut Sample(0)).unwrap();
        assert!(echo.drive(&mut p.ahost, &p.a, p.time, &mut backend).unwrap());
        assert_eq!(p.ahost.host.udp_event(echo.flow).unwrap(), None);
        let max_payload = mtu - header - 8;
        assert_eq!(
            p.ahost.host.udp_send(&p.a, p.time, echo.flow, Some(p.remote), &[0; 1400], &mut packet, |_, _| panic!("no backend call")),
            Err(UdpSendError::TooBig { max_payload })
        );
        let request = udp_frame(&mut p.bhost, &p.b, p.time, client, &[0x43; 1400]);
        input_frame(&mut p.ahost, &mut p.a, p.time, &request, p.local.ip(), false, &mut Sample(0)).unwrap();
        echo.drive(&mut p.ahost, &p.a, p.time, &mut backend).unwrap();
        assert!(backend.frames.is_empty() && echo.held.is_none());
        let payload = vec![0x44; max_payload];
        let request = udp_frame(&mut p.bhost, &p.b, p.time, client, &payload);
        input_frame(&mut p.ahost, &mut p.a, p.time, &request, p.local.ip(), false, &mut Sample(0)).unwrap();
        echo.drive(&mut p.ahost, &p.a, p.time, &mut backend).unwrap();
        let reply = backend.frames.pop().unwrap();
        assert_eq!(reply.len(), mtu);
        input_frame(&mut p.bhost, &mut p.b, p.time, &reply, p.remote.ip(), false, &mut Sample(0)).unwrap();
        let mut bytes = [0; MTU];
        assert_eq!(p.bhost.host.udp_receive(client, &mut bytes).unwrap(), Some((service, max_payload)));
        let stream: Vec<u8> = (0..12000).map(|n| (n % 241) as u8).collect();
        p.a.write(p.aid, &stream).unwrap();
        let (drops, frames) = p.progress(mtu, &stream);
        assert_eq!(drops, 0);
        assert!(frames.iter().all(|f| f.len() <= mtu) && frames.iter().any(|f| f.len() == mtu));
        assert_eq!(p.a.managed_path(p.aid).unwrap().ordinary_ip_budget, mtu as u32);
    }
}
