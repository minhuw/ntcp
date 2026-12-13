use core::net::Ipv4Addr;
use ntcp_arp::*;

const HOST: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const ROUTER: [u8; 6] = [0x52, 0x54, 0x00, 0xab, 0xcd, 0xef];
const LINUX_REQUEST: [u8; 42] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x08, 0x06, 0x00, 0x01,
    0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0xc0, 0xa8, 0x01, 0x0a,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
];
const LINUX_REPLY: [u8; 42] = [
    0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x52, 0x54, 0x00, 0xab, 0xcd, 0xef, 0x08, 0x06, 0x00, 0x01,
    0x08, 0x00, 0x06, 0x04, 0x00, 0x02, 0x52, 0x54, 0x00, 0xab, 0xcd, 0xef, 0xc0, 0xa8, 0x01, 0x01,
    0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0xc0, 0xa8, 0x01, 0x0a,
];

//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# Ethernet packet data:
//# 16.bit: (ar$hrd) Hardware address space (e.g., Ethernet,
//# Packet Radio Net.)
//# 16.bit: (ar$pro) Protocol address space.  For Ethernet
//# hardware, this is from the set of type
//# fields ether_typ$<protocol>.
//# 8.bit: (ar$hln) byte length of each hardware address
//# 8.bit: (ar$pln) byte length of each protocol address
//# 16.bit: (ar$op)  opcode (ares_op$REQUEST | ares_op$REPLY)
//# nbytes: (ar$sha) Hardware address of sender of this
//# packet, n from the ar$hln field.
//# mbytes: (ar$spa) Protocol address of sender of this
//# packet, m from the ar$pln field.
//# nbytes: (ar$tha) Hardware address of target of this
//# packet (if known).
//# mbytes: (ar$tpa) Protocol address of target.
//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# ares_op$REQUEST (= 1, high byte transmitted first) and
//# ares_op$REPLY   (= 2),
//# and
//# ares_hrd$Ethernet (= 1).
//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# There are no padding bytes between addresses.  The packet data
//# should be viewed as a byte stream in which only 3 byte pairs are
//# defined to be words (ar$hrd, ar$pro and ar$op) which are sent
//# most significant byte first (Ethernet/PDP-10 byte style).
//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# ?Do I have the hardware type in ar$hrd?
//# Yes: (almost definitely)
//# [optionally check the hardware length ar$hln]
//# ?Do I speak the protocol in ar$pro?
//# Yes:
//# [optionally check the protocol length ar$pln]
#[test]
fn rfc826_codec_vectors_padding_and_rejections() {
    let arp = Arp {
        operation: Operation::Reply,
        sender_mac: [1, 2, 3, 4, 5, 6],
        sender_ip: Ipv4Addr::new(7, 8, 9, 10),
        target_mac: [11, 12, 13, 14, 15, 16],
        target_ip: Ipv4Addr::new(17, 18, 19, 20),
    };
    let mut out = [0xee; 32];
    assert_eq!(encode(&mut out, &arp), Ok(ARP_LEN));
    assert_eq!(out[..28], [0, 1, 8, 0, 6, 4, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]);
    assert_eq!((&out[28..], parse(&out[..28]), Operation::Request.code(), Operation::Reply.code()), (&[0xee; 4][..], Ok(arp), 1, 2));
    assert_eq!(encode(&mut out[..27], &arp), Err(Error::Truncated));

    let req = Arp { operation: Operation::Request, sender_mac: HOST, sender_ip: Ipv4Addr::new(192, 168, 1, 10), target_mac: [0; 6], target_ip: Ipv4Addr::new(192, 168, 1, 1) };
    let rep = Arp { operation: Operation::Reply, sender_mac: ROUTER, sender_ip: Ipv4Addr::new(192, 168, 1, 1), target_mac: HOST, target_ip: Ipv4Addr::new(192, 168, 1, 10) };
    for (frame, msg, dst, src) in [(LINUX_REQUEST, req, [0xff; 6], HOST), (LINUX_REPLY, rep, HOST, ROUTER)] {
        let mut body = [0; ARP_LEN];
        encode(&mut body, &msg).unwrap();
        assert_eq!((parse(&frame[14..]), &body[..]), (Ok(msg), &frame[14..]));
        let mut buf = [0x5a; 64];
        assert_eq!(encode_frame(&mut buf, src, dst, &msg), Ok(60));
        assert_eq!((&buf[..42], &buf[42..60], parse_frame(&buf[..60]), parse_frame(&frame)), (&frame[..], &[0; 18][..], Ok((dst, src, msg)), Ok((dst, src, msg))));
        assert_eq!(encode_frame(&mut buf[..59], src, dst, &msg), Err(Error::Truncated));
    }
    let mut padded = [0xa5; 46];
    padded[..28].copy_from_slice(&LINUX_REQUEST[14..]);
    assert_eq!((parse(&padded), parse(&LINUX_REQUEST[14..41]), parse(&[])), (Ok(req), Err(Error::Truncated), Err(Error::Truncated)));

    let body: [u8; 28] = LINUX_REPLY[14..].try_into().unwrap();
    for (at, bytes, err) in [
        (0, &[0u8, 6][..], Error::HardwareType), (0, &[0, 0], Error::HardwareType), (2, &[0x86, 0xdd], Error::ProtocolType),
        (4, &[8], Error::HardwareLength), (4, &[0], Error::HardwareLength), (5, &[16], Error::ProtocolLength),
        (6, &[0, 0], Error::Operation), (6, &[0, 3], Error::Operation), (6, &[1, 1], Error::Operation),
    ] {
        let mut bad = body;
        bad[at..at + bytes.len()].copy_from_slice(bytes);
        assert_eq!(parse(&bad), Err(err));
    }
    let mut frame = LINUX_REPLY;
    for et in [[0x81, 0x00], [0x08, 0x00]] {
        frame[12..14].copy_from_slice(&et);
        assert_eq!(parse_frame(&frame), Err(Error::EtherType));
    }
    assert_eq!(parse_frame(&frame[..10]), Err(Error::Truncated));
}
