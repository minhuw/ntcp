mod common;
use common::{ip_pair as ip, reseal_icmp, v4_header, v6_header};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use ntcp::IpMetadata;
use ntcp_icmp::*;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xb];

fn datagram(meta: IpMetadata, payload_len: usize) -> Vec<u8> {
    let mut b = vec![0; 128];
    let n = match meta.source {
        IpAddr::V6(_) => ntcp_ip6::encode_udp(&mut b, v6_header(meta), 4000, 53, payload_len).unwrap(),
        IpAddr::V4(_) => ntcp_ip::encode_udp(&mut b, v4_header(meta, Default::default()), 4000, 53, payload_len, 0).unwrap(),
    };
    b.truncate(n);
    b
}
fn ipv4_redirect(code: u8, gateway: Ipv4Addr, quoted: &[u8]) -> Vec<u8> {
    let mut m = vec![5, code, 0, 0];
    m.extend_from_slice(&gateway.octets());
    m.extend_from_slice(quoted);
    reseal_icmp(false, ip("192.0.2.1", "192.0.2.10"), &mut m);
    m
}
fn ipv6_redirect(meta: IpMetadata, target: Ipv6Addr, destination: Ipv6Addr, options: &[u8]) -> Vec<u8> {
    let mut m = vec![137, 0, 0, 0, 0, 0, 0, 0];
    m.extend_from_slice(&target.octets());
    m.extend_from_slice(&destination.octets());
    m.extend_from_slice(options);
    reseal_icmp(true, meta, &mut m);
    m
}
fn tllao(mac: [u8; 6]) -> Vec<u8> { [[2, 1].as_slice(), &mac].concat() }
fn redirected(packet: &[u8]) -> Vec<u8> {
    let len = packet.len() / 8 * 8;
    let mut o = vec![4, (1 + len / 8) as u8, 0, 0, 0, 0, 0, 0];
    o.extend_from_slice(&packet[..len]);
    o
}

#[cfg(feature = "ipv4")]
#[test]
fn ipv4_redirect_codes_gateway_and_quote() {
    let outer = ip("192.0.2.1", "192.0.2.10");
    let quoted = datagram(ip("192.0.2.10", "198.51.100.7"), 16);
    let gateway = Ipv4Addr::new(192, 0, 2, 2);
    for (code, expected) in [(0, RedirectCode::Network), (1, RedirectCode::Host), (2, RedirectCode::NetworkAndTos), (3, RedirectCode::HostAndTos)] {
        let r = decode_ipv4_redirect(outer, &ipv4_redirect(code, gateway, &quoted)).unwrap();
        assert_eq!((r.code, r.gateway, r.code.type_of_service(), r.quoted.ip), (expected, gateway, code >= 2, ip("192.0.2.10", "198.51.100.7")));
    }
    assert_eq!(decode_ipv4_redirect(outer, &ipv4_redirect(4, gateway, &quoted)), Err(Error::Invalid));
    let mut bad = ipv4_redirect(1, gateway, &quoted);
    bad[9] ^= 1;
    assert_eq!(decode_ipv4_redirect(outer, &bad), Err(Error::Checksum));
    assert_eq!(decode_ipv4_redirect(outer, &[5, 1, 0]), Err(Error::Truncated));
    let mut unreach = ipv4_redirect(1, gateway, &quoted);
    unreach[0] = 3;
    reseal_icmp(false, outer, &mut unreach);
    assert_eq!(decode_ipv4_redirect(outer, &unreach), Err(Error::ProtocolUnsupported));
    let other = datagram(ip("192.0.2.11", "198.51.100.7"), 16);
    assert_eq!(decode_ipv4_redirect(outer, &ipv4_redirect(1, gateway, &other)), Err(Error::Quote));
    assert!(decode_ipv4_redirect(outer, &ipv4_redirect(1, gateway, &quoted[..24])).is_err());
}

#[cfg(feature = "ipv6")]
#[test]
fn ipv6_redirect_options_padding_and_validity() {
    let outer = ip("fe80::1", "2001:db8::10");
    let (destination, router): (Ipv6Addr, Ipv6Addr) = ("2001:db8:1::7".parse().unwrap(), "fe80::2".parse().unwrap());
    let packet = datagram(ip("2001:db8::10", "2001:db8:1::7"), 16);
    let mut options = tllao(MAC);
    options.extend_from_slice(&[200, 1, 0, 0, 0, 0, 0, 0]);
    options.extend_from_slice(&redirected(&packet));
    let redir1 = ipv6_redirect(outer, router, destination, &options);
    let r = decode_ipv6_redirect(outer, 255, &redir1).unwrap();
    assert_eq!((r.target, r.destination, r.target_link_layer), (router, destination, Some(MAC)));
    let (quote, opt) = r.redirected.unwrap();
    assert_eq!((quote.ip, &opt[8..]), (ip("2001:db8::10", "2001:db8:1::7"), &packet[..packet.len() / 8 * 8]));
    let redir2 = ipv6_redirect(outer, destination, destination, &[]);
    let r_onlink = decode_ipv6_redirect(outer, 255, &redir2).unwrap();
    assert_eq!((r_onlink.target, r_onlink.target_link_layer, r_onlink.redirected), (destination, None, None));
    let foreign = datagram(ip("2001:db8::11", "2001:db8:1::7"), 16);
    assert_eq!(decode_ipv6_redirect(outer, 255, &ipv6_redirect(outer, router, destination, &redirected(&foreign))).unwrap().redirected, None);

    let odd = datagram(ip("2001:db8::10", "2001:db8:1::7"), 13);
    assert_eq!(odd.len(), 61);
    let pad_opt = |pad: usize| {
        let mut o = vec![4, ((8 + odd.len() + pad) / 8) as u8, 0, 0, 0, 0, 0, 0];
        o.extend_from_slice(&odd);
        o.resize(o.len() + pad, 0);
        o
    };
    let redir3 = ipv6_redirect(outer, router, destination, &pad_opt(3));
    let (q, o) = decode_ipv6_redirect(outer, 255, &redir3).unwrap().redirected.unwrap();
    assert_eq!((q.ip, q.ip_packet_len, &o[8..]), (ip("2001:db8::10", "2001:db8:1::7"), 61, &odd[..]));
    assert_eq!(decode_ipv6_redirect(outer, 255, &ipv6_redirect(outer, router, destination, &pad_opt(11))).unwrap().redirected, None);

    let msg = ipv6_redirect(outer, router, destination, &tllao(MAC));
    assert_eq!(decode_ipv6_redirect(outer, 254, &msg), Err(Error::Invalid));
    let mut coded = msg.clone();
    coded[1] = 1;
    reseal_icmp(true, outer, &mut coded);
    assert_eq!(decode_ipv6_redirect(outer, 255, &coded), Err(Error::Invalid));
    let mut bad = msg.clone();
    bad[20] ^= 1;
    assert_eq!(decode_ipv6_redirect(outer, 255, &bad), Err(Error::Checksum));
    let mut short = msg[..39].to_vec();
    reseal_icmp(true, outer, &mut short);
    assert_eq!(decode_ipv6_redirect(outer, 255, &short), Err(Error::Truncated));
    let global = ip("2001:db8::1", "2001:db8::10");
    assert_eq!(decode_ipv6_redirect(global, 255, &ipv6_redirect(global, router, destination, &[])), Err(Error::Invalid));
    assert_eq!(decode_ipv6_redirect(outer, 255, &ipv6_redirect(outer, router, "ff02::1".parse().unwrap(), &[])), Err(Error::Invalid));
    assert_eq!(decode_ipv6_redirect(outer, 255, &ipv6_redirect(outer, "2001:db8::2".parse().unwrap(), destination, &[])), Err(Error::Invalid));
    for opts in [
        vec![2, 0, 0, 0, 0, 0, 0, 0],
        vec![200, 2, 0, 0, 0, 0, 0, 0],
        vec![2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [tllao(MAC), tllao(MAC)].concat(),
        [redirected(&[0; 8]), redirected(&[0; 8])].concat(),
        vec![2],
    ] {
        assert_eq!(decode_ipv6_redirect(outer, 255, &ipv6_redirect(outer, router, destination, &opts)), Err(Error::Options));
    }
    let mut other = ipv6_redirect(outer, router, destination, &[]);
    other[0] = 136;
    reseal_icmp(true, outer, &mut other);
    assert_eq!(decode_ipv6_redirect(outer, 255, &other), Err(Error::ProtocolUnsupported));
}
