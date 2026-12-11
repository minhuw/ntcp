mod common;
use common::{ip_pair as ip, reseal_icmp};
use core::net::Ipv6Addr;
use ntcp::IpMetadata;
use ntcp_icmp::*;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xb];
fn target() -> Ipv6Addr { "fe80::a".parse().unwrap() }
fn resolution() -> IpMetadata { ip("fe80::b", "ff02::1:ff00:a") }
fn solicitation(source_link_layer: Option<[u8; 6]>) -> NeighborSolicitation {
    NeighborSolicitation { target: target(), source_link_layer }
}
fn advertisement(solicited: bool) -> NeighborAdvertisement {
    NeighborAdvertisement { router: true, solicited, override_: true, target: target(), target_link_layer: Some(MAC) }
}
fn reseal(meta: IpMetadata, msg: &mut [u8]) { reseal_icmp(true, meta, msg); }

#[test]
fn solicitation_and_advertisement_round_trip() {
    let mut out = [0; 64];
    let len = encode_solicitation(resolution(), solicitation(Some(MAC)), &mut out).unwrap();
    assert_eq!((len, out[0], out[1], out[24], out[25]), (32, 135, 0, 1, 1));
    assert_eq!(decode_neighbor(resolution(), 255, &out[..len]), Ok(NeighborMessage::Solicitation(solicitation(Some(MAC)))));
    let unicast = ip("fe80::a", "fe80::b");
    let len = encode_advertisement(unicast, advertisement(true), &mut out).unwrap();
    assert_eq!((out[0], out[4], out[24]), (136, 0xe0, 2));
    assert_eq!(decode_neighbor(unicast, 255, &out[..len]), Ok(NeighborMessage::Advertisement(advertisement(true))));
    let dad = ip("::", "ff02::1:ff00:a");
    let len = encode_solicitation(dad, solicitation(None), &mut out).unwrap();
    assert_eq!((len, decode_neighbor(dad, 255, &out[..len])), (24, Ok(NeighborMessage::Solicitation(solicitation(None)))));
}

#[test]
fn validation_options_and_rfc4861_rules() {
    let mut out = [0; 64];
    let len = encode_solicitation(resolution(), solicitation(Some(MAC)), &mut out).unwrap();
    assert_eq!(decode_neighbor(resolution(), 254, &out[..len]), Err(Error::Invalid));
    let mut bad = out;
    bad[3] ^= 1;
    assert_eq!(decode_neighbor(resolution(), 255, &bad[..len]), Err(Error::Checksum));
    let mut coded = out;
    coded[1] = 1;
    reseal(resolution(), &mut coded[..len]);
    assert_eq!(decode_neighbor(resolution(), 255, &coded[..len]), Err(Error::Invalid));
    let mut short = out;
    reseal(resolution(), &mut short[..23]);
    assert_eq!(decode_neighbor(resolution(), 255, &short[..23]), Err(Error::Truncated));
    let mut echo = out;
    echo[0] = 128;
    assert_eq!(decode_neighbor(resolution(), 255, &echo[..len]), Err(Error::ProtocolUnsupported));
    assert_eq!(decode_neighbor(ip("192.0.2.1", "192.0.2.2"), 255, &out[..len]), Err(Error::Version));

    let mut mc = out;
    mc[8] = 0xff;
    reseal(resolution(), &mut mc[..len]);
    assert_eq!(decode_neighbor(resolution(), 255, &mc[..len]), Err(Error::Invalid));
    assert_eq!(encode_solicitation(resolution(), NeighborSolicitation { target: "ff02::1".parse().unwrap(), source_link_layer: None }, &mut out), Err(Error::Invalid));
    for opt_len in [0, 2] {
        let mut opt = out;
        opt[25] = opt_len;
        reseal(resolution(), &mut opt[..len]);
        assert_eq!(decode_neighbor(resolution(), 255, &opt[..len]), Err(Error::Options));
    }
    let mut tail = out;
    reseal(resolution(), &mut tail[..25]);
    assert_eq!(decode_neighbor(resolution(), 255, &tail[..25]), Err(Error::Options));
    let mut long = [0; 64];
    long[..len].copy_from_slice(&out[..len]);
    long[25] = 2;
    reseal(resolution(), &mut long[..40]);
    assert_eq!(decode_neighbor(resolution(), 255, &long[..40]), Err(Error::Options));
    let mut twice = [0; 64];
    twice[..len].copy_from_slice(&out[..len]);
    twice[len..len + 8].copy_from_slice(&out[24..32]);
    reseal(resolution(), &mut twice[..40]);
    assert_eq!(decode_neighbor(resolution(), 255, &twice[..40]), Err(Error::Options));
    let mut other = [0; 64];
    other[..len].copy_from_slice(&out[..len]);
    other[len..len + 16].copy_from_slice(&[2, 2, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]);
    reseal(resolution(), &mut other[..48]);
    assert_eq!(decode_neighbor(resolution(), 255, &other[..48]), Ok(NeighborMessage::Solicitation(solicitation(Some(MAC)))));
    let mut res = out;
    res[4..8].fill(0xff);
    reseal(resolution(), &mut res[..len]);
    assert!(decode_neighbor(resolution(), 255, &res[..len]).is_ok());

    let dad = ip("::", "ff02::1:ff00:a");
    reseal(dad, &mut out[..len]);
    assert_eq!(decode_neighbor(dad, 255, &out[..len]), Err(Error::Invalid));
    assert_eq!(encode_solicitation(dad, solicitation(Some(MAC)), &mut out), Err(Error::Invalid));
    let unicast_dad = ip("::", "fe80::a");
    let len = encode_solicitation(resolution(), solicitation(None), &mut out).unwrap();
    reseal(unicast_dad, &mut out[..len]);
    assert_eq!(decode_neighbor(unicast_dad, 255, &out[..len]), Err(Error::Invalid));
    let all_nodes = ip("fe80::a", "ff02::1");
    let len = encode_advertisement(ip("fe80::a", "fe80::b"), advertisement(true), &mut out).unwrap();
    reseal(all_nodes, &mut out[..len]);
    assert_eq!(decode_neighbor(all_nodes, 255, &out[..len]), Err(Error::Invalid));
    assert_eq!(encode_advertisement(all_nodes, advertisement(true), &mut out), Err(Error::Invalid));
    let len = encode_advertisement(all_nodes, advertisement(false), &mut out).unwrap();
    out[24] = 1;
    reseal(all_nodes, &mut out[..len]);
    assert_eq!(decode_neighbor(all_nodes, 255, &out[..len]), Ok(NeighborMessage::Advertisement(NeighborAdvertisement { target_link_layer: None, ..advertisement(false) })));
}
