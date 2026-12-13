use super::*;
use crate::test_support::make_seg;
use crate::{EndpointConfig, PmtudConfig};

fn settings() -> ConnectionConfig { ConnectionConfig { nagle: false, timestamps: false, delayed_ack_us: 0, ..config(65_536, 1460) } }
fn open_pair(t: Tuple, a_cfg: ConnectionConfig, b_cfg: ConnectionConfig) -> (Connection, Connection, Option<u16>, Option<u16>) {
    let mut a = Connection::active(t, a_cfg, 10, 0).unwrap(); let syn_raw = packet(&mut a, 0); let syn = wire::parse(ip(t), &syn_raw).unwrap();
    let mut b = Connection::passive(reverse(t), b_cfg, 900, 10, &syn).unwrap();
    let sa_mss = wire::parse(ip(reverse(t)), &deliver(&mut b, &mut a, 20)).unwrap().options.mss; deliver(&mut a, &mut b, 30); (a, b, syn.options.mss, sa_mss)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//= reason=Explicit receive-only cap bounds SYN/SYNACK MSS by actual receive budget and user cap, preserves outbound peer-MSS packetization and full receiving capacity; IPv4/IPv6 active/passive roles exercised without a route-cache equivalence claim.
//# The MSS value to be sent in an MSS Option must be less than or equal to:
//# MMS_R - 20
fn receive_offer_validation_controls_and_send_independence() {
    assert_eq!(ConnectionConfig::default().advertised_mss, None);
    for ipv4 in [true, false] {
        let t = if ipv4 { tuple() } else { Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() } };
        let (rx_limit, send_mss, mut c) = (if ipv4 { 65515 } else { 65535 }, if ipv4 { 1460 } else { 1220 }, settings());
        c.advertised_mss = Some(0);
        assert!(c.validate(ipv4) == Err(Error::InvalidArgument) && EndpointConfig { connection: c.clone(), ..Default::default() }.validate().is_err());
        for cap in [1, 600, 1460, u16::MAX] {
            c.advertised_mss = Some(cap); assert!(c.validate(ipv4).is_ok());
            let a = Connection::active(t, c.clone(), 10, 0).unwrap(); assert_eq!((a.transport_info().advertised_mss, a.config.mss), (u32::from(cap.min(1460)), 1460));
        }
        (c.receive_ip_payload_limit, c.advertised_mss) = (620, Some(700));
        let mut a = Connection::active(t, c, 10, 0).unwrap(); assert_eq!(a.transport_info().advertised_mss, 600);
        a.set_user_mss(Some(500)).unwrap(); assert_eq!(a.transport_info().advertised_mss, 500);
        a.set_user_mss(None).unwrap(); assert_eq!(a.transport_info().advertised_mss, 600);
        let mut a = Connection::active(t, ConnectionConfig { advertised_mss: Some(600), ..settings() }, u32::MAX - 5, 0).unwrap();
        a.set_user_mss(Some(500)).unwrap(); assert_eq!(a.transmit(0, &mut [0; 19]), Err(Error::OutputTooSmall));
        a.set_user_mss(None).unwrap(); assert_eq!(wire::parse(ip(t), &packet(&mut a, 0)).unwrap().options.mss, Some(600));
        a.set_user_mss(Some(400)).unwrap(); assert_eq!((a.transport_info().advertised_mss, a.mss), (600, 400));
        a.set_user_mss(None).unwrap(); let d = a.rto_deadline.unwrap(); a.timeout(d).unwrap();
        assert_eq!(wire::parse(ip(t), &packet(&mut a, d)).unwrap().options.mss, Some(600));
        let mut cache = crate::fast_open::FastOpen::new().unwrap();
        cache.learn(0, t.local.ip(), t.remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(1460));
        let mut a = Connection::active(t, ConnectionConfig { advertised_mss: Some(600), ..settings() }, 10, 0).unwrap();
        assert_eq!(a.prepare_fast_open(cache.get(0, 100, t.local.ip(), t.remote.ip()), &[9; 1000]).unwrap(), 1000);
        let raw = packet(&mut a, 0); let syn = wire::parse(ip(t), &raw).unwrap();
        assert!(syn.options.mss == Some(600) && syn.payload == [9; 1000] && syn.options.fast_open.unwrap().as_bytes() == [7; 8]);
        for ac in [true, false] {
            let (mut a, mut b, sm, sam) = open_pair(t, ConnectionConfig { advertised_mss: ac.then_some(600), ..settings() }, ConnectionConfig { advertised_mss: (!ac).then_some(600), ..settings() });
            assert_eq!((sm, sam), if ac { (Some(600), Some(1460)) } else { (Some(1460), Some(600)) });
            let (cap, peer) = if ac { (&mut a, &mut b) } else { (&mut b, &mut a) };
            assert_eq!((cap.transport_info().advertised_mss, cap.mss, peer.mss, cap.config.receive_capacity, cap.receive_ip_payload_limit), (600, send_mss, 600, 65_536, rx_limit));
            cap.write(&[7; 1460]).unwrap(); assert_eq!(wire::parse(ip(cap.tuple()), &packet(cap, 40)).unwrap().payload.len(), send_mss);
            cap.input(50, &make_seg(cap.tuple.remote.port(), cap.tuple.local.port(), cap.receive.next().0, cap.snd_una.0, ACK, 65535, wire::Options::default(), &[9; 1000])).unwrap();
            let mut r = [0; 1000]; assert!(cap.read(&mut r).unwrap() == 1000 && r == [9; 1000]);
        }
        let mut p = PmtudConfig::new(1500); (p.initial_mtu, p.initial_search_low) = (Some(if ipv4 { 640 } else { 1280 }), Some(if ipv4 { 552 } else { 1280 }));
        let (mut a, mut b, _, _) = open_pair(t, ConnectionConfig { advertised_mss: Some(600), initial_window: InitialWindow::Iw10, pmtud: Some(p), ..settings() }, settings());
        let (old, payload) = (a.path_mtu_info().unwrap(), if ipv4 { 986 } else { 1330 }); a.write(&[7; 20_000]).unwrap();
        let raw = packet(&mut a, 40); let probe = wire::parse(ip(t), &raw).unwrap();
        assert!(probe.payload.len() == payload && payload > 600 && a.path_mtu_info().unwrap() == old);
        b.input(41, &probe).unwrap(); deliver(&mut b, &mut a, 42);
        assert_eq!((a.path_mtu_info().unwrap().current_mtu, a.mss, a.transport_info().advertised_mss, a.receive_ip_payload_limit, a.config.mss), (if ipv4 { 1026 } else { 1390 }, payload, 600, rx_limit, 1460));
    }
}
