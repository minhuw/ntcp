use super::*;
use crate::test_support::make_seg;
use crate::{EndpointConfig, PmtudConfig};

fn address_pair(ipv4: bool) -> Tuple {
    if ipv4 {
        tuple()
    } else {
        Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() }
    }
}

fn settings() -> ConnectionConfig {
    ConnectionConfig { nagle: false, timestamps: false, delayed_ack_us: 0, ..config(65_536, 1460) }
}

#[test]
fn receive_offer_validation_user_mss_retry_and_fast_open() {
    assert_eq!(ConnectionConfig::default().advertised_mss, None);
    for ipv4 in [true, false] {
        let t = address_pair(ipv4);
        let mut c = settings();
        c.advertised_mss = Some(0);
        assert!(c.validate(ipv4) == Err(Error::InvalidArgument) && EndpointConfig { connection: c.clone(), ..Default::default() }.validate().is_err());
        for cap in [1, 600, 1460, u16::MAX] {
            c.advertised_mss = Some(cap);
            assert!(c.validate(ipv4).is_ok());
            let a = Connection::active(t, c.clone(), 10, 0).unwrap();
            assert_eq!((a.transport_info().advertised_mss, a.config.mss), (u32::from(cap.min(1460)), 1460));
        }
        c.receive_ip_payload_limit = 620;
        c.advertised_mss = Some(700);
        let mut a = Connection::active(t, c, 10, 0).unwrap();
        assert_eq!(a.transport_info().advertised_mss, 600);
        a.set_user_mss(Some(500)).unwrap(); assert_eq!(a.transport_info().advertised_mss, 500);
        a.set_user_mss(None).unwrap(); assert_eq!(a.transport_info().advertised_mss, 600);

        // Offer survives user-MSS toggles, failed encode, and SYN retry.
        let mut a = Connection::active(t, ConnectionConfig { advertised_mss: Some(600), ..settings() }, u32::MAX - 5, 0).unwrap();
        a.set_user_mss(Some(500)).unwrap();
        assert_eq!(a.transmit(0, &mut [0; 19]), Err(Error::OutputTooSmall));
        a.set_user_mss(None).unwrap();
        assert_eq!(wire::parse(ip(t), &packet(&mut a, 0)).unwrap().options.mss, Some(600));
        a.set_user_mss(Some(400)).unwrap();
        assert_eq!((a.transport_info().advertised_mss, a.mss), (600, 400));
        a.set_user_mss(None).unwrap();
        let d = a.rto_deadline.unwrap();
        a.timeout(d).unwrap();
        assert_eq!(wire::parse(ip(t), &packet(&mut a, d)).unwrap().options.mss, Some(600));

        // Does not truncate Fast Open request payload.
        let mut cache = crate::fast_open::FastOpen::new().unwrap();
        cache.learn(0, t.local.ip(), t.remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(1460));
        let mut a = Connection::active(t, ConnectionConfig { advertised_mss: Some(600), ..settings() }, 10, 0).unwrap();
        assert_eq!(a.prepare_fast_open(cache.get(0, 100, t.local.ip(), t.remote.ip()), &[9; 1000]).unwrap(), 1000);
        let syn_raw = packet(&mut a, 0);
        let syn = wire::parse(ip(t), &syn_raw).unwrap();
        assert!(syn.options.mss == Some(600) && syn.payload == [9; 1000] && syn.options.fast_open.unwrap().as_bytes() == [7; 8]);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//= reason=Explicit receive-only cap bounds SYN/SYNACK MSS by actual receive budget and user cap, preserves outbound peer-MSS packetization and full receiving capacity; IPv4/IPv6 active/passive roles exercised without a route-cache equivalence claim.
//# The MSS value to be sent in an MSS Option must be less than or equal to:
//# MMS_R - 20
fn receive_offer_does_not_cap_own_sends_reassembly_or_upward_probe() {
    for ipv4 in [true, false] {
        let (t, rx_limit) = (address_pair(ipv4), if ipv4 { 65515 } else { 65535 });
        for active_capped in [true, false] {
            let mut a = Connection::active(t, ConnectionConfig { advertised_mss: active_capped.then_some(600), ..settings() }, 10, 0).unwrap();
            let syn_raw = packet(&mut a, 0);
            let syn = wire::parse(ip(t), &syn_raw).unwrap();
            assert_eq!(syn.options.mss, Some(if active_capped { 600 } else { 1460 }));
            let mut b = Connection::passive(reverse(t), ConnectionConfig { advertised_mss: (!active_capped).then_some(600), ..settings() }, 900, 10, &syn).unwrap();
            assert_eq!(wire::parse(ip(reverse(t)), &deliver(&mut b, &mut a, 20)).unwrap().options.mss, Some(if active_capped { 1460 } else { 600 }));
            deliver(&mut a, &mut b, 30);
            let (capped, peer) = if active_capped { (&mut a, &mut b) } else { (&mut b, &mut a) };
            let send_mss = if ipv4 { 1460 } else { 1220 };
            assert_eq!((capped.transport_info().advertised_mss, capped.mss, peer.mss, capped.config.receive_capacity, capped.receive_ip_payload_limit),
                (600, send_mss, 600, 65_536, rx_limit));
            capped.write(&[7; 1460]).unwrap();
            assert_eq!(wire::parse(ip(capped.tuple()), &packet(capped, 40)).unwrap().payload.len(), send_mss);
            let incoming = make_seg(capped.tuple.remote.port(), capped.tuple.local.port(), capped.receive.next().0, capped.snd_una.0, ACK, 65535, wire::Options::default(), &[9; 1000]);
            capped.input(50, &incoming).unwrap();
            let mut read = [0; 1000];
            assert!(capped.read(&mut read).unwrap() == 1000 && read == [9; 1000]);
        }

        // Upward PLPMTUD probe confirmed by real ACK raises outbound MSS while preserving advertised_mss.
        let mut p = PmtudConfig::new(1500);
        (p.initial_mtu, p.initial_search_low) = (Some(if ipv4 { 640 } else { 1280 }), Some(if ipv4 { 552 } else { 1280 }));
        let mut a = Connection::active(t, ConnectionConfig { advertised_mss: Some(600), initial_window: InitialWindow::Iw10, pmtud: Some(p), ..settings() }, 10, 0).unwrap();
        let syn_raw = packet(&mut a, 0);
        let syn = wire::parse(ip(t), &syn_raw).unwrap();
        let mut b = Connection::passive(reverse(t), settings(), 900, 10, &syn).unwrap();
        deliver(&mut b, &mut a, 20);
        deliver(&mut a, &mut b, 30);
        let old = a.path_mtu_info().unwrap();
        a.write(&[7; 20_000]).unwrap();
        let probe_raw = packet(&mut a, 40);
        let probe = wire::parse(ip(t), &probe_raw).unwrap();
        let payload = if ipv4 { 986 } else { 1330 };
        assert!(probe.payload.len() == payload && payload > 600 && a.path_mtu_info().unwrap() == old);
        b.input(41, &probe).unwrap();
        deliver(&mut b, &mut a, 42);
        assert_eq!((a.path_mtu_info().unwrap().current_mtu, a.mss, a.transport_info().advertised_mss, a.receive_ip_payload_limit, a.config.mss),
            (if ipv4 { 1026 } else { 1390 }, payload, 600, rx_limit, 1460));
    }
}
