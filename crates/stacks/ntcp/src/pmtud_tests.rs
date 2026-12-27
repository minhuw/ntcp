use super::*;
use crate::{Endpoint, EndpointConfig, OutgoingIpv4Options, PmtudConfig};

fn cfg(mtu: u32) -> ConnectionConfig { ConnectionConfig { pmtud: Some(PmtudConfig::new(mtu)), initial_window: InitialWindow::Iw10, nagle: false, timestamps: true, sack: true, ..config(65_536, 1460) } }
pub(super) fn base_cfg(mtu: Option<u32>, timestamps: bool, sack: bool) -> ConnectionConfig { ConnectionConfig { pmtud: mtu.map(PmtudConfig::new), initial_window: InitialWindow::Iw10, nagle: false, timestamps, sack, delayed_ack_us: 0, ..config(65_536, 1460) } }
pub(super) fn v6_tuple() -> Tuple { Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() } }
pub(super) fn family_tuple(ipv4: bool) -> Tuple { if ipv4 { tuple() } else { v6_tuple() } }
fn make_pair(mut cfg: ConnectionConfig, ipv4: bool, iss: u32, scaled: bool) -> (Connection, Connection) {
    let t = family_tuple(ipv4);
    let mut a = Connection::active(t, cfg.clone(), iss, 0).unwrap();
    let bytes = packet(&mut a, 0);
    let mut syn = wire::parse(ip(t), &bytes).unwrap();
    if scaled { assert_eq!(syn.options.mss, Some(1460)); } else { syn.options.window_scale = None; }
    cfg.pmtud = None;
    let mut b = Connection::passive(reverse(t), cfg, 900, 10, &syn).unwrap();
    deliver(&mut b, &mut a, 20); deliver(&mut a, &mut b, 30);
    (a, b)
}
pub(super) fn family_pair(cfg: ConnectionConfig, ipv4: bool, iss: u32) -> (Connection, Connection) { make_pair(cfg, ipv4, iss, true) }
pub(super) fn unscaled_pair(cfg: ConnectionConfig, ipv4: bool, iss: u32) -> (Connection, Connection) { make_pair(cfg, ipv4, iss, false) }
pub(super) fn warmup_pair(cfg: ConnectionConfig, ipv4: bool, iss: u32) -> (Connection, Connection) {
    let (mut a, mut b) = family_pair(cfg, ipv4, iss);
    a.write(b"x").unwrap(); deliver(&mut a, &mut b, 32); deliver(&mut b, &mut a, 33); (a, b)
}
pub(super) fn ep_pair(cfg: ConnectionConfig, ipv4: bool, iss: u32) -> (Connection, Endpoint, crate::ListenerId) {
    let t = family_tuple(ipv4);
    let a = Connection::active(t, cfg.clone(), iss, 0).unwrap();
    let mut b = Endpoint::new(EndpointConfig { max_connections: 1, max_listeners: 1, connection: ConnectionConfig { pmtud: None, ..cfg }, ..Default::default() }, [2; 32], 0, |_| true).unwrap();
    let listener = b.listen(t.remote, 1).unwrap(); (a, b, listener)
}
pub(super) fn read_ep(b: &mut Endpoint, child: crate::ConnectionId, dst: &mut Vec<u8>) {
    let mut read = vec![0; 65_536];
    while let Ok(n) = b.read(child, &mut read) { if n == 0 { break; } dst.extend_from_slice(&read[..n]); }
}
pub(super) fn pmtud_state(ipv4: bool) -> crate::pmtud::Pmtud { crate::pmtud::Pmtud::new(PmtudConfig::new(1500), 1500, ipv4, 600_000_000).unwrap() }
fn wp(a: &mut Connection, now: u64) -> Vec<u8> { wire_packet(a, now, OutgoingIpv4Options::default()) }
fn wire_packet(a: &mut Connection, now: u64, options: OutgoingIpv4Options) -> Vec<u8> {
    let (tcp, mut out) = (packet(a, now), vec![0; 65_575]);
    let h = match (a.tuple.local.ip(), a.tuple.remote.ip()) {
        (core::net::IpAddr::V4(src), core::net::IpAddr::V4(dst)) => {
            let h = 20 + options.encode(src, dst, 0, &mut out[20..60]).unwrap().1;
            (out[0], out[6], out[8], out[9]) = (0x40 | (h / 4) as u8, 0x40, 64, 6);
            out[2..4].copy_from_slice(&((h + tcp.len()) as u16).to_be_bytes());
            out[12..16].copy_from_slice(&src.octets()); out[16..20].copy_from_slice(&dst.octets());
            let csum = ntcp_ip_common::checksum(&out[..h]);
            out[10..12].copy_from_slice(&csum.to_be_bytes()); h
        }
        (core::net::IpAddr::V6(src), core::net::IpAddr::V6(dst)) => {
            (out[0], out[6], out[7]) = (0x60, 6, 64);
            out[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
            out[8..24].copy_from_slice(&src.octets()); out[24..40].copy_from_slice(&dst.octets()); 40
        }
        _ => unreachable!(),
    };
    out[h..h + tcp.len()].copy_from_slice(&tcp); out.truncate(h + tcp.len());
    wire::parse(ip(a.tuple), parse_ip_test(&out, true).unwrap().payload).unwrap(); out
}
fn wire_seg(frame: &[u8]) -> wire::Segment<'_> { let p = parse_ip_test(frame, false).unwrap(); wire::parse(IpMetadata { source: p.ip.source, destination: p.ip.destination }, p.payload).unwrap() }
fn ack(a: &mut Connection, now: u64, end: Seq) {
    let (t, mut out, mut ts) = (reverse(a.tuple), [0; 64], [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0]);
    let opts: &[u8] = if a.timestamps { ts[4..8].copy_from_slice(&(now as u32).to_be_bytes()); ts[8..12].copy_from_slice(&a.timestamp_value(a.last_sent).to_be_bytes()); &ts } else { &[] };
    let n = wire::encode(ip(t), Header { source_port: t.local.port(), destination_port: t.remote.port(), sequence: a.receive.next().0, acknowledgment: end.0, flags: ACK, ae: false, window: (65_535u32 >> a.peer_scale) as u16, urgent_pointer: 0 }, opts, &[], &mut out).unwrap();
    a.input(now, &wire::parse(ip(t), &out[..n]).unwrap()).unwrap();
}
fn inject_ooo_sack(a: &mut Connection, b: &mut Connection, now: u64) {
    b.write(b"x").unwrap(); let (bytes, ip_b, mut buf) = (packet(b, now), ip(b.tuple), [0; 128]);
    let seg = wire::parse(ip_b, &bytes).unwrap();
    let mut hdr = seg.header; hdr.sequence = hdr.sequence.wrapping_add(10);
    let n = wire::encode(ip_b, hdr, seg.raw_options, seg.payload, &mut buf).unwrap();
    a.input(now + 1, &wire::parse(ip_b, &buf[..n]).unwrap()).unwrap();
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//# A host MUST never reduce its estimate of the Path MTU below 68
//# octets.
//= https://www.rfc-editor.org/rfc/rfc8201#section-4
//= type=test
//# If a node receives a Packet Too Big message reporting a next-hop MTU
//# that is less than the IPv6 minimum link MTU, it must discard it.
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//= reason=Dynamic send path MSS never mutates the receive offer (Host-derived when managed, configured when raw); family-floor wire test asserts unchanged receive capability.
//# PMTU Discovery does not affect the value sent in the TCP MSS option, because that value
//# is used by the other end of the connection, which may be using an unrelated PMTU value.

//= https://www.rfc-editor.org/rfc/rfc8201#section-4
//= type=test
//= reason=IPv6 core rejects1279 without changing1500 estimate and accepts1280; native IPv6 socket transport is not claimed.
//# If a node receives a Packet Too Big message reporting a next-hop MTU that is less than
//# the IPv6 minimum link MTU, it must discard it. A node must not reduce its estimate of
//# the Path MTU below the IPv6 minimum link MTU on receipt of a Packet Too Big message.

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//= reason=Connection caches PMTU-derived MSS and bounds packetization by it; family-floor wire tests assert repaired packets within the updated PMTU. GET_MAXSIZES polling is an example, not a required API. Probe behavior is the selected RFC4821 extension.
//# The TCP layer must track the PMTU for the destination of a connection; it should not
//# send datagrams that would be larger than this. A simple implementation could ask the
//# IP layer for this value (using the GET_MAXSIZES interface described in [1]) each
//# time it created a new segment, but this could be inefficient. Moreover, TCP
//# implementations that follow the "slow-start" congestion-avoidance algorithm [4]
//# typically calculate and cache several other values derived from the PMTU. It may be
//# simpler to receive asynchronous notification when the PMTU changes, so that these
//# variables may be updated.

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//= reason=Accepted feedback repairs only the matched Connection's quoted range at once; the family-floor test verifies the repair's sequence/payload and complete packet size within the new PMTU. Cross-connection dispatch is additionally exercised by native tuple validation; exact dropped-range notification and burst non-amplification are audited in 1191-061, 1191-064 and 1191-080.
//# Alternatively, the retransmission could be done in immediate response to a
//# notification that the Path MTU has changed, but only for the specific connection
//# specified by the Datagram Too Big message. The datagram size used in the
//# retransmission should, of course, be no larger than the new PMTU.

//= https://www.rfc-editor.org/rfc/rfc1191#section-8
//= type=test
//= reason=The IPv4 estimate retains the legal 68-byte floor; the core wire test demonstrates bounded payload repair at that floor. This repeats the floor invariant, not a guarantee against an on-path ICMP blocker.
//# In the first attack, the false message indicates a PMTU much smaller than reality.
//# This should not entirely stop data flow, since the victim host should never set its
//# PMTU estimate below the absolute minimum, but at 8 octets of IP data per datagram,
//# progress could be slow.

//= https://www.rfc-editor.org/rfc/rfc8201#section-3
//= type=test
//= reason=Enabled IPv6 state starts at the caller first-hop bound (subject to peer/allocation caps); family-floor test asserts the initial 1500-byte estimate before rejecting subminimum feedback.
//# The basic idea is that a source node initially assumes that the PMTU of a path is
//# the (known) MTU of the first hop in the path.

//= https://www.rfc-editor.org/rfc/rfc8201#section-3
//= type=test
//= reason=Enabled IPv6 core consumes validated PTB, reduces the estimate and emits a smaller unfragmented retry. The dual-family floor test checks complete packet length and retry payload; no native IPv6 socket claim.
//# Upon receipt of such a message, the source node reduces its assumed PMTU for the
//# path based on the MTU of the constricting hop as reported in the Packet Too Big
//# message. The decreased PMTU causes the source to send smaller packets or change
//# EMTU_S to cause the upper layer to reduce the size of IP packets it sends.

//= https://www.rfc-editor.org/rfc/rfc8201#section-3
//= type=test
//= reason=Enabled IPv6 core reduces its estimate from validated PTB; the dual-family floor test checks the new estimate and bounded retry.
//# Reductions of the PMTU are detected by Packet Too Big messages.

//= https://www.rfc-editor.org/rfc/rfc8201#section-4
//= type=test
//= reason=Enabled IPv6 core applies a validated initial PTB decrease; the floor test checks 1500 to 1280 and repacketized retry. Later reports below proven delivery follow the selected deferred security policy, not unconditional trust of every ICMP packet.
//# When a node receives a Packet Too Big message, it must reduce its estimate of the
//# PMTU for the relevant path, based on the value of the MTU field in the message. The
//# precise behavior of a node in this circumstance is not specified, since different
//# applications may have different requirements, and since different implementation
//# architectures may favor different strategies.

//= https://www.rfc-editor.org/rfc/rfc8201#section-4
//= type=test
//= reason=Validated initial IPv6 PTB reduces packet size; the dual-family floor test asserts a complete retry no larger than 1280. Smaller successive legal reports decrease it the same way; no source fragmentation is used.
//# After receiving a Packet Too Big message, a node must attempt to avoid eliciting
//# more such messages in the near future. The node must reduce the size of the packets
//# it is sending along the path. Using a PMTU estimate larger than the IPv6 minimum
//# link MTU may continue to elicit Packet Too Big messages. Because each of these
//# messages (and

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.1
//= type=test
//= reason=Enabled TCP limits complete IPv6 packets to the path budget rather than invoking source fragmentation; the family-floor test parses base-header packets and checks resized retry length with timestamp options. Extension headers and shared caches are not prerequisites of this avoidance recommendation.
//# However, packetization layers are encouraged to avoid sending messages that will
//# require source fragmentation (for the case against fragmentation, see [FRAG]).

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=Enabled IPv6 PMTU starts at the supplied first-hop bound, with separate allocation/peer ceilings. The dual-family floor test asserts 1500 initially; the small-allocation test covers independent limiting.
//# Initially, the PMTU value for a path is assumed to be the (known) MTU of the
//# first-hop link.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
//= type=test
//= reason=Validated feedback for the matched Connection immediately repairs its quoted range no larger than the new IPv6 PMTU; the dual-family floor test checks sequence, payload and full packet length. Notification of the dropped data is audited in 8201-064.
//# Alternatively, the retransmission could be done in immediate response to a
//# notification that the Path MTU was decreased, but only for the specific connection
//# specified by the Packet Too Big message. The packet size used in the retransmission
//# should be no larger than the new PMTU.

//= https://www.rfc-editor.org/rfc/rfc8201#section-6
//= type=test
//= reason=Same enabled-core floor invariant as 8201-034: sub1280 feedback is discarded and a legal 1280 report is accepted. The dual-family wire test asserts both outcomes; no native IPv6 socket or complete threat-model claim.
//# In the first attack, the false message indicates a PMTU much smaller than reality.
//# In response, the victim node should never set its PMTU estimate below the IPv6
//# minimum link MTU. A sender that falsely reduces to this MTU would observe suboptimal
//# performance.

fn pmtud_wire_family_floors_options_wrap_and_receive_offer() {
    for (ipv4, iss) in [(true, 0), (true, u32::MAX - 100), (false, 0), (false, u32::MAX - 100)] {
        let (mut a, _) = family_pair(cfg(1500), ipv4, iss);
        let (advertised, orig_cwnd, orig_mss) = (a.config.mss, a.congestion.cwnd(), a.mss);
        a.write(&[7; 1460]).unwrap();
        let frame = wp(&mut a, 40);
        let seg = wire_seg(&frame);
        let (seq, h, floor) = (seg.header.sequence, if ipv4 { 20 } else { 40 }, if ipv4 { 68 } else { 1280 });
        if !ipv4 { assert!(!a.pmtu_feedback(41, seq, frame.len() as u32, h, 1279).unwrap() && a.path_mtu_info().unwrap().current_mtu == 1500); }
        assert!(a.pmtu_feedback(42, seq, frame.len() as u32, h, floor).unwrap()
            && (a.path_mtu_info().unwrap().current_mtu, a.config.mss, a.congestion.cwnd()) == (floor, advertised, (u64::from(orig_cwnd) * a.mss as u64 / orig_mss as u64) as u32));
        let rf = wp(&mut a, 43); let retry = wire_seg(&rf);
        assert!(rf.len() <= floor as usize && retry.header.sequence == seq && retry.options.timestamps.is_some() && retry.payload == &seg.payload[..retry.payload.len()]);
    }
    assert!(Connection::active(tuple(), cfg(67), 0, 0).is_err());
    let mut a = Connection::active(tuple(), cfg(68), 0, 0).unwrap();
    let syn = wp(&mut a, 0);
    assert!(syn.len() <= 68 && wire_seg(&syn).options.mss == Some(1460));
    for scale in [1, 1000] {
        let mut c = cfg(1500); c.timebase.units_per_second *= scale;
        let (mut a, _) = family_pair(c, true, 0);
        a.write(&[1; 1448]).unwrap(); packet(&mut a, 40);
        assert!(a.pmtu_feedback(41, a.snd_una.0, 1500, 20, 1006).unwrap() && a.pmtud.as_ref().unwrap().deadline == Some(41 + 600_000_000 * scale));
    }
    let mut a = Connection::active(tuple(), cfg(68), 0, 0).unwrap();
    a.set_ip_header_len(60);
    assert_eq!((a.transmit(0, &mut [0; 200]), a.snd_nxt), (Err(Error::InvalidArgument), a.iss));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//= reason=Enabled IPv4 PMTUD: exact sent evidence and legal floor; only a candidate below the current estimate reduces it, and repeated/nondecreasing accepted reports are drop notifications that neither raise the estimate nor rearm the hold. Security-selected deferred updates are tested separately from immediate initial discovery.
//# When a host receives a Datagram Too Big message, it MUST reduce its estimate of the PMTU
//# for the relevant path, based on the value of the Next-Hop MTU field in the message (see
//# section 4). We do not specify the precise behavior of a host in this circumstance, since
//# different applications may have different requirements, and since different
//# implementation architectures may favor different strategies.

//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//= reason=Enabled IPv4 PMTUD: exact sent evidence and legal floor; only a candidate below the current estimate reduces it, and repeated/nondecreasing accepted reports are drop notifications that neither raise the estimate nor rearm the hold. Security-selected deferred updates are tested separately from immediate initial discovery.
//# We do require that after receiving a Datagram Too Big message, a host MUST attempt to
//# avoid eliciting more such messages in the near future. The host may either reduce the
//# size of the datagrams it is sending along the path, or cease setting the Don't Fragment
//# bit in the headers of those datagrams. Clearly, the former strategy may continue to
//# elicit Datagram Too Big messages for a while, but since each of these messages (and the
//# dropped datagrams they respond to) consume Internet resources, the host MUST force the
//# PMTU Discovery process to converge.

//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//= reason=Enabled IPv4 PMTUD: exact sent evidence and legal floor; only a candidate below the current estimate reduces it, and repeated/nondecreasing accepted reports are drop notifications that neither raise the estimate nor rearm the hold. Security-selected deferred updates are tested separately from immediate initial discovery.
//# A host MUST never reduce its estimate of the Path MTU below 68 octets.

//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//= reason=Enabled IPv4 PMTUD: exact sent evidence and legal floor; only a candidate below the current estimate reduces it, and repeated/nondecreasing accepted reports are drop notifications that neither raise the estimate nor rearm the hold. Security-selected deferred updates are tested separately from immediate initial discovery.
//# A host MUST not increase its estimate of the Path MTU in response to the contents of a
//# Datagram Too Big message. A message purporting to announce an increase in the Path MTU
//# might be a stale datagram that has been floating around in the Internet, a false packet
//# injected as part of a denial-of-service attack, or the result of having multiple paths
//# to the destination.

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//= reason=Only a report that decreases the connection's estimate reaches packetization refresh; a nondecreasing report changes no estimate or segment size (it is only a drop notification of the quoted bytes), and stale and impossible exact-size quotes are rejected.
//# This means that the TCP layer must be able to recognize when a Datagram Too Big
//# notification actually decreases the PMTU that it has already used to send a datagram on
//# the given connection, and should ignore any other notifications.

//= https://www.rfc-editor.org/rfc/rfc5927#section-4.1
//= type=test
//= reason=Informational mitigation selected as policy, as Linux's tcp_v4_err and tcp_v6_err apply it: every TCP entry (Host arrival, network errors, legacy and correlated PTB) accepts a quoted sequence only within SND.UNA =< SEG.SEQ =< SND.NXT in serial arithmetic (Linux's between() also accepts SND.NXT, a quoted pure ACK, which this text excludes), the legacy PTB also needs its exact recent packet; a refused quote is discarded (ICMP_OUT_OF_WINDOW at the Host). Stale/idle, wrapped and boundary quotes tested, not authentication.
//# Many TCP implementations have incorporated a validation check such that they react only
//# to those ICMP error messages that appear to relate to segments currently "in flight" to
//# the destination system. These implementations check that the TCP sequence number
//# contained in the payload of the ICMP error message is within the range SND.UNA =<
//# SEG.SEQ < SND.NXT. This means that they require that the sequence number be within the
//# range of the data already sent but not yet acknowledged. If an ICMP error message does
//# not pass this check, it is discarded.

//= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
//= type=test
//= reason=Selected plausibility gate rejects a candidate larger than max_sent and also requires it to be smaller than the exact recently sent packet. The security test rejects equal/larger reported sizes; this does not authenticate ICMP.
//# Upon receipt of an ICMP "Packet Too Big" error message, the Next-Hop MTU claimed by the
//# ICMP message (henceforth "claimedmtu") is compared with maxsizesent. If claimedmtu is
//# larger than maxsizesent, then the ICMP error message is silently discarded. The
//# rationale for this is that the ICMP error message cannot be legitimate if it claims to
//# have been triggered by a packet larger than the largest packet we have so far sent for
//# this connection.

//= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
//= type=test
//= reason=Selected below-proven-size update policy records a pending report without lowering PMTU; the wire test asserts PMTU remains 1500 until matching-head timeout.
//# On the other hand, if claimedmtu is smaller than maxsizeacked, TCP is supposed to be in
//# the Path-MTU Update stage. At this stage, these implementations are more cautious with
//# the errors being reported by the network, and therefore just record the received error
//# message, and delay the update of the assumed Path-MTU.

//= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
//= type=test
//= reason=Selected policy clears pending once cumulative ACK passes the quoted packet's data; the security test proves a later timeout then does not apply the report. A partial ACK into the quoted packet deliberately does not clear it (its surviving bytes were still dropped) and that data's own timeout applies it, as the same test shows; this is a deliberate deviation, not literal algorithm equivalence.
//# If, while there is a pending ICMP "Packet Too Big" error message, the TCP SEQ claimed by
//# the pending message is acknowledged (i.e., an ACK that acknowledges that sequence number
//# is received), then the "pending error" condition is cleared.

//= https://www.rfc-editor.org/rfc/rfc5927#section-7.4
//= type=test
//= reason=Informational serial-arithmetic guidance: Seq::in_window and wrapping comparisons, exercised across u32 wrap; exact-match sent evidence is an additional policy gate.
//# Notes: All comparisons between sequence numbers must be performed using sequence number
//# arithmetic.

//= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
//= type=test
//= reason=Selected cautious-update behavior defers a candidate below proven delivery; existing wire test contrasts progress clearing with quoted-head timeout. Historical variable resets are not claimed.
//# The Path-MTU Update stage is when TCP tries to send segments that are equal to or
//# smaller than the ones that have already been sent and acknowledged for this
//# connection. During the Path-MTU Update stage, TCP already has knowledge of the
//# estimated Path-MTU for the given connection. Thus, in this case, these
//# implementations are more cautious with the errors being reported by the network.

//= https://www.rfc-editor.org/rfc/rfc5927#section-7.4
//= type=test
//= reason=Selected gate rejects a candidate not smaller than the exact quoted sent size (hence never above max_sent). A candidate >=current_mtu updates nothing but is deliberately kept as a drop notification of the quoted bytes, not dropped. The security wire test rejects equal and larger reports and shows nondecreasing ones never change the estimate.
//# else { if (claimedmtu > maxsizesent || claimedmtu >= current_mtu) drop_message();

//= https://www.rfc-editor.org/rfc/rfc1191#section-2
//= type=test
//= reason=Enabled core applies validated initial PTB decreases and repacketizes to the new budget; feedback below previously proven delivery is deliberately deferred until the quoted head times out. Immediate and deferred cases are separate from upward probing.
//# Upon receipt of such a message (henceforth called a "Datagram Too Big" message), the
//# source host reduces its assumed PMTU for the path.

//= https://www.rfc-editor.org/rfc/rfc1191#section-2
//= type=test
//= reason=Enabled IPv4 PMTUD retains DF in the codec and reacts to validated lower-MTU feedback; zero-MTU and family-floor tests exercise decrease and bounded repair. This is not a claim about arbitrary external embeddings.
//# Normally, the host continues to set DF in all datagrams, so that if the route
//# changes and the new PMTU is lower, it will be discovered.

//= https://www.rfc-editor.org/rfc/rfc1191#section-2
//= type=test
//= reason=Enabled core applies validated initial PTB decreases and repacketizes to the new budget; feedback below previously proven delivery is deliberately deferred until the quoted head times out. Immediate and deferred cases are separate from upward probing.
//# Reductions of the PMTU are detected by Datagram Too Big messages, except on paths
//# for which the host has stopped setting the DF bit.

//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//= reason=Enabled core applies validated initial PTB decreases and repacketizes to the new budget; feedback below previously proven delivery is deliberately deferred until the quoted head times out. Immediate and deferred cases are separate from upward probing.
//# Hosts using PMTU Discovery MUST detect decreases in Path MTU as fast as possible.

//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//= reason=IPv4 zero Next-Hop MTU selects the next lower plateau using exact sent length and legacy header correction. Connection, direct-state and native socket tests cover zero-MTU processing; the following section5 cross-reference is context, not a missing feature.
//# Hosts MUST be able to deal with Datagram Too Big messages that do not include the
//# next-hop MTU, since it is not feasible to upgrade all the routers in the Internet in
//# any finite time. A Datagram Too Big message from an unmodified router can be
//# recognized by the presence of a zero in the (newly-defined) Next-Hop MTU field.

//= https://www.rfc-editor.org/rfc/rfc1191#section-8
//= type=test
//= reason=IPv4 feedback rejects candidates no smaller than the quoted packet and impossible ones, and an accepted nondecreasing report is only a drop notification; exact-quote tests show none of these raise the estimate. The hypothetical attack narrative is not a separate router round-trip or on-path-blocker obligation.
//# In the other attack, the false message indicates a PMTU greater than reality. If
//# believed, this could cause temporary blockage as the victim sends datagrams that
//# will be dropped by some router. Within one round-trip time, the host would discover
//# its mistake (receiving Datagram Too Big messages from that router), but frequent
//# repetition of this attack could cause lots of datagrams to be dropped. A host,
//# however, should never raise its estimate of the PMTU based on a Datagram Too Big
//# message, so should not be vulnerable to this attack.

fn pmtud_quote_security_zero_plateaus_and_progress_deferred_candidate() {
    for iss in [0, u32::MAX - 100] {
        let (mut a, _) = family_pair(cfg(1500), true, iss);
        a.write(&[1; 1448]).unwrap(); assert_eq!(wp(&mut a, 40).len(), 1500);
        let seq = a.snd_una;
        for (q, n, h, mtu) in [(seq.0 + 1, 1500, 20, 1000), (seq.0, 1499, 20, 1000), (seq.0, 1500, 24, 1000), (seq.0, 1500, 20, 1500), (seq.0, 1500, 20, 2000)] {
            assert!(!a.pmtu_feedback(41, q, n, h, mtu).unwrap());
        }
        assert!(a.pmtu_feedback(42, seq.0, 1500, 20, 0).unwrap() && a.path_mtu_info().unwrap().current_mtu == 1006);
        let end = a.snd_nxt; ack(&mut a, 43, end);
        assert!(!a.pmtu_feedback(44, seq.0, 1500, 20, 68).unwrap());
        for mode in 0..3 {
            let (mut a, _) = family_pair(cfg(1500), true, iss);
            a.write(&[2; 1448]).unwrap(); packet(&mut a, 40); let end = a.snd_nxt; ack(&mut a, 50, end);
            a.write(&[3; 1448]).unwrap(); packet(&mut a, 60); let seq = a.snd_una;
            assert!(a.pmtu_feedback(61, seq.0, 1500, 20, 68).unwrap() && a.path_mtu_info().unwrap().current_mtu == 1500);
            match mode {
                0 => { let e = a.snd_nxt; ack(&mut a, 62, e); a.write(&[4; 1448]).unwrap(); packet(&mut a, 63); }
                1 => { ack(&mut a, 62, seq.wrapping_add(1)); assert_eq!(a.path_mtu_info().unwrap().current_mtu, 1500); }
                _ => {}
            }
            let expiry = a.loss_timer.unwrap().1; a.timeout(expiry).unwrap();
            assert_eq!(a.path_mtu_info().unwrap().current_mtu, if mode == 0 { 1500 } else { 68 });
            if mode == 2 { assert!(wp(&mut a, expiry).len() <= 68); }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-5.1
//= type=test
//= reason=Supported non-probe accounting subtracts actual IP header length and TCP options. The IPv4 options test rejects a mismatched quote header and bounds repair including those headers; unsupported IPsec/IPv6 extension headers are not emitted.
//# The way in which PLPMTUD operates across multiple layers requires a mechanism for
//# accounting header sizes at all layers between IP and the Packetization Layer
//# (inclusive). When transmitting non-probe packets, it is sufficient for the
//# Packetization Layer to ensure an upper bound on final IP packet size, so as not to
//# exceed the current

fn pmtud_ipv4_header_options_exact_quote_and_retransmit_budget() {
    let (mut a, _) = family_pair(cfg(1500), true, 0);
    let options = OutgoingIpv4Options { source_route: Some(crate::SourceRoute::new(&[], false).unwrap()), record_route_slots: Some(2), timestamp: None };
    let (_, n) = options.encode("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap(), 0, &mut [0; 40]).unwrap();
    assert!(n > 0);
    a.set_ip_header_len(20 + n as u16);
    a.write(&[1; 1448]).unwrap();
    assert_eq!(wire_packet(&mut a, 40, options).len(), 1500);
    let seq = a.snd_una.0;
    assert!(!a.pmtu_feedback(41, seq, 1500, 20, 508).unwrap() && a.pmtu_feedback(42, seq, 1500, 20 + n as u16, 508).unwrap());
    assert!(wire_packet(&mut a, 43, options).len() <= 508);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.5
//= type=test
//# To do so, it creates a probe packet such that its
//# size, including the outermost IP headers, is equal to the probe size.
//= https://www.rfc-editor.org/rfc/rfc8201#section-4
//= type=test
//= reason=Both families retain ten-minute PTB hold through ACK progress and local link growth; only subsequent ACK-confirmed PLPMTUD can raise effective PMTU.
//# Nodes may detect increases in PMTU, but because doing so requires sending packets larger
//# than the current estimated PMTU, and because the likelihood is that the PMTU will not
//# have increased, this must be done at infrequent intervals. An attempt to detect an
//# increase (by sending a packet larger than the current estimate) must not be done less
//# than 5 minutes after a Packet Too Big message has been received for the given path. The
//# recommended setting for this timer is twice its minimum value (10 minutes).

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
//= type=test
//= reason=Binary target is strictly above search_low and <=search_high; actual IP probe size checked for IPv4/IPv6 and constrained by peer/allocation ceilings.
//# When transmitting probes, the Packetization Layer MUST select a probe size that is
//# larger than search_low and smaller than or equal to search_high.

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.1
//= type=test
//= reason=Unambiguous explicit-probe cumulative ACK raises low and effective MTU; failed encoding cannot create a probe or advance flight.
//# When the probe is delivered, it is an indication that the Path MTU is at least as large
//# as the probe size. Set search_low to the probe size. If the probe size is larger than
//# the eff_pmtu, raise eff_pmtu to the probe size. The probe size might be smaller than the
//# eff_pmtu if the flow has not been using the full MTU of the path because it is subject
//# to some other limitation, such as available data in an interactive session.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.2
//= type=test
//= reason=Enabled core implements validated PTB, real-data ACK-confirmed probes, bounded search and R1 black-hole fallback. Native IPv4 TUN/AF_PACKET ingress and real MTU startup integrate it. This closes the implementation recommendation, not all external RFC clauses: RFC1191/8201/4821 inventories retain exact gaps; native IPv6 sockets remain unsupported.
//# Instead, implementation of Path MTU Discovery (PMTUD) and Packetization Layer Path MTU
//# Discovery (PLPMTUD) is strongly recommended in order for TCP to improve segmentation
//# decisions.
//= https://www.rfc-editor.org/rfc/rfc4821#section-2
//= type=test
//= reason=Explicit probe ACK raises effective PMTU and search_low; the wire test checks both families and the next larger probe.
//# The general strategy is for the Packetization Layer to find an appropriate Path
//# MTU by probing the path with progressively larger packets. If a probe packet is
//# successfully delivered, then the effective Path MTU is raised to the probe size.

//= https://www.rfc-editor.org/rfc/rfc4821#section-5.1
//= type=test
//= reason=The selected probe size includes IP and TCP headers. The wire test asserts final IPv4/IPv6 probe length equals the recorded size and failed encoding cannot commit probe state; no unsupported extension-header emission is claimed.
//# effective Path MTU. All Packetization Layers participating in classical Path MTU
//# Discovery have this requirement already. When conducting a probe, the
//# Packetization Layer MUST determine the probe packet's final size including IP
//# headers. This requirement is specific to PLPMTUD, and satisfying it may require
//# additional inter- layer communication in existing implementations.

//= https://www.rfc-editor.org/rfc/rfc4821#section-5.2
//= type=test
//= reason=Pmtud is stored on the individual Connection, not indexed by remote network or subnet number. A paired connection test leaves the peer PMTUD-disabled while updating only the sender; no route-mask representation is used.
//# Network or subnet numbers MUST NOT be used as representations of a path, because
//# there is not a general mechanism to determine the network mask at the remote host.

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.5
//= type=test
//= reason=Probe is committed only after successful encoding; final IP length equals the selected size in IPv4 and IPv6. Outcome-specific response requirements are separate, not prerequisites for this size/commit clause.
//# Once a probe size in the appropriate range has been selected, and the above
//# preconditions have been met, the Packetization Layer MAY conduct a probe. To do
//# so, it creates a probe packet such that its size, including the outermost IP
//# headers, is equal to the probe size. After sending the probe it awaits a response,
//# which will have one of the following results:

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
//= type=test
//= reason=State relationship is retained as operative: upward probe success sets low and effective PMTU together; the wire test checks both values and the next upward probe. Initial eff>low is permitted and does not imply an implicit-ACK update here; that distinct SHOULD is separately covered at 4821-111.
//# When probing upward, eff_pmtu always equals search_low. In other states, such as
//# initial conditions, after ICMP PTB message processing or following PLPMTUD on
//# another flow sharing the same path representation, eff_pmtu may be different from
//# search_low. Normally, eff_pmtu will be greater than or equal to search_low and
//# less than search_high. It is generally expected but not required that probe size
//# will be greater than eff_pmtu.

//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//= reason=Accepted PTB inhibits upward probing for 600 seconds, including after ACK progress and local link growth. The core test checks the deadline and subsequent real probe for both IP families.
//# An attempt to detect an increase (by sending a datagram larger than the current
//# estimate) MUST NOT be done less than 5 minutes after a Datagram Too Big message has
//# been received for the given destination,

//= https://www.rfc-editor.org/rfc/rfc8201#section-1
//= type=test
//= reason=Enabled IPv6 core implements PTB decrease, full packet budgets and ACK-confirmed upward discovery; the dual-family test performs a real probe after PTB holdoff. Optional minimal implementations are not required to omit discovery. No native IPv6 socket claim.
//# IPv6 nodes should implement Path MTU Discovery in order to discover and take
//# advantage of paths with PMTU greater than the IPv6 minimum link MTU [RFC8200]. A
//# minimal IPv6 implementation (e.g., in a boot ROM) may choose to omit implementation
//# of Path MTU Discovery.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.3
//= type=test
//= reason=Enabled IPv6 core holds PTB for 600 seconds and defaults converged-search aging to 600 seconds, reopens the upper search bound on expiry, and emits an ACK-confirmed larger probe. The dual-family real-probe test exercises periodic retry; configurable periodic aging is separately covered at 8201-069.
//# If the stale PMTU value is too large, this will be discovered almost immediately
//# once a large enough packet is sent on the path. No such mechanism exists for
//# realizing that a stale PMTU value is too small, so an implementation should "age"
//# cached values. When a PMTU value has not been decreased for a while (on the order of
//# 10 minutes), it should probe to find if a larger PMTU is supported.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
//= type=test
//= reason=Connection uses the PMTU-derived budget for ordinary data/retries and a distinct bounded real-data probe size. Dual-family wire tests check the exact larger probe and unchanged effective PMTU before ACK; base-header IPv6 packets are unfragmented. IP-service polling is an optional implementation example.
//# A packetization layer (e.g., TCP) must use the PMTU for the path(s) in use by a
//# connection; it should not send segments that would result in packets larger than the
//# PMTU, except to probe during PMTU Discovery (this probe packet must not be
//# fragmented to the PMTU). A simple implementation could ask the IP layer for this
//# value each time it created a new segment, but this could be inefficient. An
//# implementation typically caches other values derived from the PMTU. It may be
//# simpler to receive asynchronous notification when the PMTU changes, so that these
//# variables may be also updated.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.5
//= type=test
//= reason=TCP packetizes ordinary data to the path budget and provides real-data discovery probes. The dual-family test checks complete probe length and ACK-confirmed increase; this is the transport duty, not an NFS conformance claim.
//# In this case, the transport is responsible for ensuring that transmitted segments
//# (except probes) conform to the Path MTU, including supporting PMTU Discovery probe
//# transmissions as needed.

//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//= reason=Exact PTB half of the two-timer recommendation in parent 1191-013: accepted PTB holds upward probing for the recommended 600 seconds. The separate 2-minute post-success half is unselected, not covered by this evidence.
//# 10 minutes

fn pmtud_real_probe_ack_restore_failed_encode_and_periodic_retry() {
    for ipv4 in [true, false] {
        let ((mut a, _), reduced) = (family_pair(cfg(1500), ipv4, u32::MAX - 4000), if ipv4 { 1006 } else { 1280 });
        a.write(&vec![1; a.mss]).unwrap();
        let frame = wp(&mut a, 40);
        assert!(a.pmtu_feedback(41, a.snd_una.0, frame.len() as u32, if ipv4 { 20 } else { 40 }, reduced).unwrap());
        let end = a.snd_nxt; ack(&mut a, 50, end); a.set_first_hop_mtu(51, 2000).unwrap();
        let dl = a.pmtud.as_ref().unwrap().deadline.unwrap();
        assert!(a.path_mtu_info().unwrap().current_mtu == reduced && dl >= 600_000_041);
        a.timeout(dl).unwrap(); a.write(&[5; 20_000]).unwrap();
        let (before, flight) = (a.path_mtu_info(), a.flight());
        assert!(a.transmit(dl, &mut [0; 20]) == Err(Error::OutputTooSmall) && a.path_mtu_info() == before && a.flight() == flight && a.pmtud.as_ref().unwrap().probe.is_none());
        let (frame, probe) = (wp(&mut a, dl), a.pmtud.as_ref().unwrap().probe.unwrap());
        assert!(frame.len() == probe.size as usize && probe.size > reduced && probe.size <= if ipv4 { 1500 } else { 1520 }
            && a.path_mtu_info().unwrap().current_mtu == reduced && a.flight() <= a.congestion.cwnd().min(a.snd_wnd));
        ack(&mut a, dl + 100, probe.end);
        let info = a.path_mtu_info().unwrap();
        assert!((info.current_mtu, info.search_low) == (probe.size, probe.size) && a.pmtud.as_ref().unwrap().probe.is_none() && a.pmtud.as_ref().unwrap().deadline.is_none());
        assert!(wp(&mut a, dl + 101).len() > probe.size as usize);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
//= type=test
//# Upon additional
//# successive timeouts, search_low and eff_pmtu SHOULD be halved, with a
//# lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6.
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
//= type=test
//= reason=R1 uses third consecutive data RTO; earlier RTOs preserve PMTU, later ones halve to family floor while cwnd follows normal timeout response. User decision 2026-12-27: After the peer announces a window of 0, only the timeouts since then count for the black hole. This deviates from the RECOMMENDED action in this one case: a window of 0 shows that the peer is there and answers. A black hole is found at the third timeout in a row without another window of 0.
//# Under all conditions, a full-stop timeout (also known as a "persistent timeout" in other
//# documents) SHOULD be taken as an indication of some significantly disruptive event in
//# the network, such as a router failure or a routing change to a path with a smaller MTU.
//# For TCP, this occurs when the R1 timeout threshold described by [RFC1122] expires.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.2
//= type=test
//= reason=Enabled core implements validated PTB, real-data ACK-confirmed probes, bounded search and R1 black-hole fallback. Native IPv4 TUN/AF_PACKET ingress and real MTU startup integrate it. This closes the implementation recommendation, not all external RFC clauses: RFC1191/8201/4821 inventories retain exact gaps; native IPv6 sockets remain unsupported.
//# Instead, implementation of Path MTU Discovery (PMTUD) and Packetization Layer Path MTU
//# Discovery (PLPMTUD) is strongly recommended in order for TCP to improve segmentation
//# decisions.
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
//= type=test
//= reason=By default Pmtud::new initializes search_low to min(bound,1024) for IPv4 or min(bound,1280) for IPv6. The full-stop test checks both family starting lows through the first fallback; independent creation-time configurability is covered at 113.
//# For initial conditions when there is no information about the path, eff_pmtu may
//# be greater than search_low. The initial value of search_low SHOULD be
//# conservatively low, but performance may be better if eff_pmtu starts at a higher,
//# less conservative, value. See Section 7.2.

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
//= type=test
//# If there is a full-stop timeout and there was not an ICMP message indicating a reason (PTB, Net unreachable, etc., or the ICMP message was ignored for some reason), the RECOMMENDED first recovery action is to treat this as a detected ICMP black hole as defined in [RFC2923].
fn pmtud_full_stop_r1_halving_and_normal_congestion_response() {
    for ipv4 in [true, false] {
        for feedback in 0..4 {
            let (mut a, _) = family_pair(cfg(1500), ipv4, 0);
            a.write(&[7; 1400]).unwrap();
            let orig = wp(&mut a, 40);
            assert!(!a.network_error(41, a.snd_nxt.0.wrapping_add(1), NetworkError::SoftUnreachable).unwrap());
            let known_mtu = match feedback {
                1 => { assert!(a.network_error(42, a.snd_una.0, NetworkError::SoftUnreachable).unwrap() && a.take_events().network_error == Some(NetworkError::SoftUnreachable)); Some(1500) }
                2 => { assert!(!a.network_error(42, a.snd_una.0, NetworkError::SourceQuench).unwrap() && a.take_events().network_error.is_none()); None }
                3 => { let m = if ipv4 { 1006 } else { 1280 }; assert!(a.pmtu_feedback(42, a.snd_una.0, orig.len() as u32, if ipv4 { 20 } else { 40 }, m).unwrap()); Some(m) }
                _ => None,
            };
            for count in 1..=8 {
                let expiry = a.loss_timer.unwrap().1;
                a.timeout(expiry).unwrap();
                let exp = known_mtu.unwrap_or_else(|| if count < 3 { 1500 } else if !ipv4 { 1280 } else { (1024u32 >> (count - 3)).max(68) });
                assert_eq!((a.consecutive_timeouts, a.path_mtu_info().unwrap().current_mtu, a.congestion.cwnd(), a.state()), (count, exp, a.mss as u32, State::Established));
                assert!(wp(&mut a, expiry).len() <= exp as usize);
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.4
//= type=test
//# In this case, the state variables eff_pmtu, search_low,
//# and search_high SHOULD NOT be updated, and the same-sized probe
//# SHOULD be attempted again as soon as the probing preconditions are
//# met (i.e., once the packetization layer has no outstanding
//# unrecovered losses).
fn pmtud_probe_isolated_and_multiple_loss_wait_for_trailing_ack() {
    for multiple in [false, true] {
        // Non-SACK NewReno connection: block-less duplicate ACKs infer fast
        // retransmit and a partial recovery ACK exposes a second trailing hole
        // (with SACK negotiated, block-less dup ACKs stay in Open per RFC 6675 §2).
        let (mut a, _) = family_pair(ConnectionConfig { sack: false, ..cfg(1500) }, true, 0);
        a.write(b"x").unwrap(); packet(&mut a, 32); let end = a.snd_nxt; ack(&mut a, 33, end);
        a.write(&[9; 20_000]).unwrap();
        let (frame, probe, before) = (wp(&mut a, 40), a.pmtud.as_ref().unwrap().probe.unwrap(), a.path_mtu_info().unwrap());
        assert_eq!(frame.len(), probe.size as usize);
        while a.snd_nxt.distance_from(probe.start) < probe.trailing_end.distance_from(probe.start) { packet(&mut a, 41); }
        let trailing_end = a.snd_nxt;
        for _ in 0..4 { ack(&mut a, 42, probe.start); }
        let cwnd = a.congestion.cwnd();
        assert!(wp(&mut a, 43).len() <= before.search_low as usize && a.path_mtu_info().unwrap().search_high == before.search_high && a.congestion.cwnd() <= cwnd);
        if multiple { ack(&mut a, 44, probe.end); assert_eq!(wire_seg(&wp(&mut a, 44)).header.sequence, probe.end.0); }
        ack(&mut a, 45, trailing_end);
        let info = a.path_mtu_info().unwrap();
        if multiple { assert_eq!((info.search_high, info.current_mtu), (before.search_high, before.current_mtu)); }
        else {
            let dl = a.pmtud.as_ref().unwrap().deadline.unwrap();
            assert!(info.search_high == probe.size - 1 && info.current_mtu == before.search_low && dl >= 45 + a.rto());
            a.timeout(dl).unwrap(); assert_eq!(a.path_mtu_info().unwrap().search_high, probe.size - 1);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
//= type=test
//= reason=Admission requires probe payload plus three MSS of queued/window credit, measured RTT and timestamp/pacing credit. This test asserts absent probe for insufficient window/queue/RTT and bounded paced output.
//# o The available window is greater than the probe size.

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
//= type=test
//= reason=Admission requires probe payload plus three MSS of queued/window credit, measured RTT and timestamp/pacing credit. This test asserts absent probe for insufficient window/queue/RTT and bounded paced output.
//# o For a protocol using in-band data for probing, enough data is available to send the
//# probe.

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
//= type=test
//= reason=Admission requires probe payload plus three MSS of queued/window credit, measured RTT and timestamp/pacing credit. This test asserts absent probe for insufficient window/queue/RTT and bounded paced output.
//# In addition, the timely loss detection algorithms in most protocols have pre-conditions
//# that SHOULD be satisfied before sending a probe. For example, TCP Fast Retransmit is not
//# robust unless there are sufficient segments following a probe; that is, the sender
//# SHOULD have enough data queued and sufficient receiver window to send the probe plus at
//# least Tcprexmtthresh [RFC2760] additional segments. This restriction may inhibit probing
//# in some protocol states, such as too close to the end of a connection, or when the
//# window is too small.

fn pmtud_probe_rwnd_queue_eor_timestamp_and_pacing_gates() {
    for gate in 0..5 {
        let mut c = cfg(1500);
        if gate == 4 { c.pacing = Some(crate::PacingConfig { max_bytes_per_second: Some(1000), max_burst_segments: 1, ..Default::default() }); }
        let (mut a, _) = family_pair(c, true, 0); a.write(&[1; 20_000]).unwrap();
        match gate {
            0 => a.snd_wnd = 1500,
            1 => { a.with_local_tx(|a, pool| a.send.clear_chunks(pool)); a.send = SendBuffer::new(65_536).unwrap(); a.write(&[1; 1500]).unwrap(); }
            2 => a.config.timestamp_bytes_per_tick = 10,
            3 => a.rtt = RttEstimator::new(1_000_000),
            _ => {}
        }
        packet(&mut a, 40);
        if gate < 4 { assert!(a.pmtud.as_ref().unwrap().probe.is_none()); }
        else { let f = a.flight(); assert!(a.transmit(40, &mut [0; 2000]) == Ok(None) && a.flight() == f && a.next_deadline().unwrap() > 40); }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-3.1
//= type=test
//= reason=Peer MSS is stored separately from receive capability; missing IPv4 MSS defaults536 and emitted packets remain <=576 even with local MTU9000.
//# A host doing PMTU Discovery must obey the rule that it not send IP datagrams larger than
//# 576 octets unless it has permission from the receiver. For TCP connections, this means
//# that a host must not send datagrams larger than 40 octets plus the Maximum Segment Size
//# (MSS) sent by its peer.

//= https://www.rfc-editor.org/rfc/rfc1191#section-3.1
//= type=test
//= reason=Peer MSS is stored separately from receive capability; missing IPv4 MSS defaults536 and emitted packets remain <=576 even with local MTU9000.
//# Note: The TCP MSS is defined to be the relevant IP datagram size minus 40 [9]. The
//# default of 576 octets for the maximum IP datagram size yields a default of 536 octets
//# for the TCP MSS.

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//= reason=Peer MSS is stored separately from receive capability; missing IPv4 MSS defaults536 and emitted packets remain <=576 even with local MTU9000.
//# A TCP implementation must also store the MSS value received from its peer (which
//# defaults to 536), and not send any segment larger than this MSS, regardless of the PMTU.
//# In 4.xBSD-derived implementations, this requires adding an additional field to the TCP
//# state record.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
//= type=test
//= reason=IPv6 core stores peer MSS separately, defaults1220, caps transmit size independently of local link and retains receive MSS1460.
//# A TCP implementation must also store the Maximum Segment Size (MSS) value received from
//# its peer, which represents the EMTU_R, the largest packet that can be reassembled by the
//# receiver, and must not send any segment larger than this MSS, regardless of the PMTU.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
//= type=test
//= reason=IPv6 core stores peer MSS separately, defaults1220, caps transmit size independently of local link and retains receive MSS1460.
//# The value sent in the TCP MSS option is independent of the PMTU; it is determined by the
//# receiver reassembly limit EMTU_R. This MSS option value is used by the other end of the
//# connection, which may be using an unrelated PMTU value. See Section 5, "Packet Size
//# Issues", and Section 8.3, "Maximum Upper-Layer Payload Size", of [RFC8200] for
//# information on selecting a value for the TCP MSS option.

fn pmtud_missing_peer_mss_and_small_allocation_remain_independent() {
    for ipv4 in [true, false] {
        let t = family_tuple(ipv4);
        let mut a = Connection::active(t, cfg(9000), 0, 0).unwrap();
        packet(&mut a, 0);
        let mut bytes = [0; 64];
        let n = wire::encode(ip(reverse(t)), Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 100, acknowledgment: 1, flags: SYN | ACK, ae: false, window: 65_535, urgent_pointer: 0,
        }, &[], &[], &mut bytes).unwrap();
        a.input(10, &wire::parse(ip(reverse(t)), &bytes[..n]).unwrap()).unwrap();
        let def = if ipv4 { 536 } else { 1220 };
        assert_eq!((a.peer_mss, a.mss, a.config.mss), (def, usize::from(def), 1460));
        a.write(&[0; 1000]).unwrap();
        assert!(wp(&mut a, 20).len() <= if ipv4 { 576 } else { 1280 });
    }
    let a = Connection::active(v6_tuple(), ConnectionConfig { mss: 64, ..cfg(1500) }, 0, 0).unwrap();
    assert_eq!((a.path_mtu_info().unwrap().current_mtu, a.mss), (1280, 64));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-6.2
//= type=test
//= reason=TCP probes use real queued stream bytes, respecting record boundary and allocation; no synthetic padding or control-only TCP size probe.
//# These techniques do not work for TCP, because there is not a separate length field or
//# other mechanism to differentiate between padding and real payload data. With TCP the
//# only approach is to send additional payload data in an over-sized segment. There are at
//# least two variants of this approach, discussed in Section 10.1.

//= https://www.rfc-editor.org/rfc/rfc4821#section-10.1
//= type=test
//= reason=TCP probes use real queued stream bytes, respecting record boundary and allocation; no synthetic padding or control-only TCP size probe.
//# TCP has no mechanism to distinguish in-band data from padding. Therefore, TCP must
//# generate probes by appropriately segmenting data. There are two approaches to
//# segmentation: overlapping and non- overlapping.

fn pmtud_eor_and_allocation_free_probe_feedback_retry() {
    let (mut a, _) = family_pair(cfg(1500), true, 0);
    a.write_with_options(&[3; 100], false, true).unwrap();
    a.write(&[4; 20_000]).unwrap();
    assert_eq!(wire::parse(ip(a.tuple), &packet(&mut a, 40)).unwrap().payload.len(), 100);
    assert!(a.pmtud.as_ref().unwrap().probe.is_none());
    let mut out = [0; 2000];
    let n = crate::allocation_tests::fail_after(0, || a.transmit(41, &mut out)).unwrap().unwrap();
    let probe = a.pmtud.as_ref().unwrap().probe.unwrap();
    assert_eq!(n + 20, probe.size as usize);
    assert!(crate::allocation_tests::fail_after(0, || a.pmtu_feedback(42, probe.start.0, probe.size, 20, 1006)).unwrap());
    assert!(crate::allocation_tests::fail_after(0, || a.transmit(43, &mut out)).unwrap().unwrap() + 20 <= 1006);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
//= type=test
//= reason=Every non-probe output checks final TCP header/options/data against path payload budget before commit; floor68 retry includes timestamps and SACK within budget.
//# When transmitting non-probes, the Packetization Layer SHOULD create packets of a size
//# less than or equal to eff_pmtu.

//= https://www.rfc-editor.org/rfc/rfc4821#section-8
//= type=test
//= reason=TCP avoids fragmentation by respecting the current complete-IP non-probe budget; the floor/options repair test checks the emitted size. For a UDP application that cannot change its message sizes, Host::udp_send_datagram's Fragment mode source-fragments a datagram larger than the connectionless effective size within the peer reassembly guarantee or a stated capability, with DF on every IPv4 fragment outside owner-disabled routes (4821-155, 1191-093); tun_echo's UDP echo replies use it.
//# Packetization Layers SHOULD avoid sending messages that will require fragmentation
//# [Kent87] [frag-errors]. However, entirely preventing fragmentation is not always
//# possible. Some Packetization Layers, such as a UDP application outside the kernel,
//# may be unable to change the size of messages it sends, resulting in datagram sizes
//# that exceed the Path MTU.

fn pmtud_floor_clips_timestamp_and_sack_options_on_retry_and_ack() {
    let (mut a, mut b) = family_pair(cfg(1500), true, 0);
    a.write(&[1; 1448]).unwrap(); packet(&mut a, 40); let seq = a.snd_una.0;
    assert!(a.pmtu_feedback(41, seq, 1500, 20, 68).unwrap());
    inject_ooo_sack(&mut a, &mut b, 42);
    let bytes = wp(&mut a, 44); let seg = wire_seg(&bytes);
    assert!(bytes.len() <= 68 && seg.options.timestamps.is_some() && seg.options.sack_blocks[0].is_some() && seg.header.sequence == seq && seg.payload.len() <= 4);
    let (mut a, mut b) = family_pair(cfg(1500), true, 0);
    a.write(&[1; 20_000]).unwrap(); packet(&mut a, 40);
    let low = a.path_mtu_info().unwrap().search_low;
    assert!(a.pmtud.as_ref().unwrap().probe.is_some());
    inject_ooo_sack(&mut a, &mut b, 41);
    let expiry = a.loss_timer.unwrap().1; a.timeout(expiry).unwrap();
    let frame = wp(&mut a, expiry);
    assert!(frame.len() == low as usize && wire_seg(&frame).options.sack_blocks[0].is_some());
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=PMTU decrease rescales cwnd by new/old MSS for Reno and CUBIC without changing allocation or existing pacing debt; tested with PRR enabled.
//# Whenever the MTU is reduced (e.g., when processing ICMP PTB messages), the congestion
//# state variable SHOULD be rescaled so as not to raise the window size in packets.

fn pmtud_cubic_prr_and_rate_cap_keep_original_allocation_and_pacing_debt() {
    for algorithm in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        let c = ConnectionConfig {
            congestion_algorithm: algorithm, prr: true,
            pacing: Some(PacingConfig { max_bytes_per_second: Some(1000), max_burst_segments: 1, ..Default::default() }),
            ..cfg(1500)
        };
        let (mut a, _) = family_pair(c, true, 0);
        a.write(&[1; 1448]).unwrap(); packet(&mut a, 40);
        let (old_cwnd, old_mss, debt, seq) = (a.congestion.cwnd(), a.mss, a.pacer, a.snd_una.0);
        assert!(a.pmtu_feedback(41, seq, 1500, 20, 508).unwrap());
        assert_eq!(a.congestion.cwnd(), (u64::from(old_cwnd) * a.mss as u64 / old_mss as u64) as u32);
        assert_eq!((a.pacer, a.transport_info().mss, a.transmit(41, &mut [0; 2000])), (debt, 456, Ok(None)));
        let pacing = a.general_pacing_deadline(41).unwrap();
        assert!(pacing >= 1_448_040);
        a.timeout(pacing).unwrap();
        assert!(wp(&mut a, pacing).len() <= 508);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.2
//= type=test
//= reason=Initial/search bound intersects supplied interface, peer, administrative and allocation limits. Administrative ceilings survive validated growth without changing receive MSS.
//# The initial value for search_high SHOULD be the largest possible packet that might be
//# supported by the flow. This may be limited by the local interface MTU, by an explicit
//# protocol mechanism such as the TCP MSS option, or by an intrinsic limit such as the size
//# of a protocol length field. In addition, the initial value for search_high MAY be
//# limited by a configuration option to prevent probing above some maximum size.
//# Search_high is likely to be the same as the initial Path MTU as computed by the
//# classical Path MTU Discovery algorithm.

fn pmtud_lower_mss_persists_administrative_ceiling_across_validated_growth() {
    for ceiling in [468u16, 1000] {
        let (mut a, _) = family_pair(ConnectionConfig { timestamps: false, ..cfg(1500) }, true, 0);
        assert_eq!(a.mss, 1460); a.write(&[1; 1460]).unwrap(); let frame = wp(&mut a, 40);
        assert!(a.pmtu_feedback(41, a.snd_una.0, frame.len() as u32, 20, 508).unwrap() && a.mss == 468);
        a.lower_mss(ceiling).unwrap(); let before = a.path_mtu_info();
        assert_eq!((a.send_mss_limit, a.mss, a.config.mss, a.lower_mss(0), a.lower_mss(ceiling + 1), a.path_mtu_info()),
            (ceiling, 468, 1460, Err(Error::InvalidArgument), Err(Error::InvalidArgument), before));
        a.lower_mss(ceiling).unwrap(); let end = a.snd_nxt; ack(&mut a, 50, end);
        if ceiling == 468 { a.set_first_hop_mtu(51, 296).unwrap(); }
        let reduced = a.path_mtu_info().unwrap().current_mtu;
        a.set_first_hop_mtu(52, 2000).unwrap();
        let dl = a.pmtud.as_ref().unwrap().deadline.unwrap();
        assert_eq!(a.path_mtu_info().unwrap().current_mtu, reduced);
        a.timeout(dl).unwrap(); assert_eq!(a.path_mtu_info().unwrap().search_high, u32::from(ceiling) + 40);
        a.write(&[5; 20_000]).unwrap();
        for step in 0..16 {
            let (now, frame) = (dl + step * 1000, wp(&mut a, dl + step * 1000));
            let probe = a.pmtud.as_ref().unwrap().probe.unwrap();
            assert!(frame.len() == probe.size as usize && probe.size > a.path_mtu_info().unwrap().current_mtu && frame.len() <= usize::from(ceiling) + 40);
            ack(&mut a, now + 100, probe.end);
            assert!(a.path_mtu_info().unwrap().current_mtu == probe.size && a.mss <= usize::from(ceiling));
            if a.mss == usize::from(ceiling) { break; }
        }
        assert_eq!((a.mss, a.lower_mss(ceiling + 1)), (usize::from(ceiling), Err(Error::InvalidArgument)));
    }
}
fn parse_ip_test(bytes: &[u8], source_routes: bool) -> Result<ntcp_ip::Packet<'_>, ntcp_ip_common::Error> {
    if bytes.first().ok_or(ntcp_ip_common::Error::Truncated)? >> 4 == 6 {
        let p = ntcp_ip6::parse(bytes)?;
        Ok(ntcp_ip::Packet { ip: p.ip, traffic_class: p.traffic_class, hop_limit: p.hop_limit, protocol: p.protocol, ipv4_options: Default::default(), payload: p.payload })
    } else { ntcp_ip::parse(bytes, source_routes) }
}
#[path = "pmtud_ipv6_evidence_tests.rs"]
mod ipv6_evidence;
fn drain_lossless(a: &mut Connection, b: &mut Connection, mut now: u64, received: &mut Vec<u8>) -> u64 {
    let (mut out, mut read) = (vec![0; 65_575], vec![0; 65_536]);
    for _ in 0..10_000 {
        let mut moved = false;
        while let Some(n) = a.transmit(now, &mut out).unwrap() { b.input(now, &wire::parse(ip(a.tuple), &out[..n]).unwrap()).unwrap(); moved = true; }
        while let Some(n) = b.transmit(now, &mut out).unwrap() { a.input(now, &wire::parse(ip(b.tuple), &out[..n]).unwrap()).unwrap(); moved = true; }
        if let Ok(n) = b.read(&mut read) { received.extend_from_slice(&read[..n]); moved |= n != 0; }
        if a.flight() == 0 && a.send.len() == 0 { return now; }
        if !moved {
            now = [a.next_deadline(), b.next_deadline()].into_iter().flatten().min().unwrap().max(now + 1);
            assert!(a.rto_deadline.is_none_or(|d| d > now), "recovery waited for an RTO");
            a.timeout(now).unwrap(); b.timeout(now).unwrap(); assert_eq!(a.consecutive_timeouts, 0);
        }
    }
    panic!("stream did not drain");
}
fn send_and_drop(a: &mut Connection, now: u64) { let mut out = vec![0; 65_575]; while a.transmit(now, &mut out).unwrap().is_some() {} }

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
//= type=test
//= reason=User disposition (decision A, 2026-11-06, recorded): the reset is read as bounded by independently validated path ceilings, and the MAY of even lower bounds is not selected. Pmtud::timeout takes the black-hole action at R1, the third successive data RTO without cumulative progress or an explaining ICMP message since progress, with discovery enabled: if eff_pmtu is larger than search_low it sets eff_pmtu to search_low; otherwise it sets both eff_pmtu and search_low to the initial search_low, which may raise packet size above a loss-inferred estimate, bounded by reset_ceiling (first-hop, transport and configured search maximum, route policy and initial_search_high, administrative value, negative search evidence, accepted Packet Too Big authority and the managed shared estimate), never by the connection's current eff_pmtu. Each further successive timeout halves both, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6 (also bounded by the reset ceiling), clears probe and verification state and applies the fivefold cooldown. Accepted Packet Too Big authority outlives its hold and is released only by authorized path replacement or a larger acknowledged probe. A timeout whose reset raises the MSS keeps the byte cwnd held before the raise and its ssthresh (RFC 4821 section 4, RFC 5681 section 3.1); its retransmission and go-back-N repair leave within that window and the stream completes without another RTO; a later decrease takes the one-SMSS response. A loss-only fallback never publishes to or lowers the shared estimate. Real receiver traces in both families, SACK and non-SACK, across sequence wrap: IPv4 1500 to 1024 at RTO 3 and 512 at RTO 4, delivered recovery, then a renewed full stop resets to 1024 and halves to 512; IPv6 with initial search_low 1400: 1500 to 1400 to 1280, recovery, reset to 1400 then 1280. Route policy, first-hop, administrative, Packet Too Big and shared-estimate bounds clip the reset; with discovery disabled no fallback is taken, and re-enabling it during a run takes the run's first action (ntcp pmtud_reset_trace_tests.rs and pmtud_tests.rs, ntcp-host tests/black_hole_reset.rs).
//# The response to a detected black hole depends on the current values for search_low
//# and eff_pmtu. If eff_pmtu is larger than search_low, set eff_pmtu to search_low.
//# Otherwise, set both eff_pmtu and search_low to the initial value for search_low.
//# Upon additional successive timeouts, search_low and eff_pmtu SHOULD be halved, with
//# a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6. Even lower lower bounds
//# MAY be permitted to support limited operation over links with MTUs that are smaller
//# than permitted by the IP specifications.
fn renewed_full_stop_resets_without_raising_the_byte_window() {
    for halve in [false, true] {
        let (mut a, mut b) = family_pair(ConnectionConfig { delayed_ack_us: 0, sack: false, ..cfg(1500) }, true, 0);
        let (data, mut received): (Vec<u8>, Vec<u8>) = ((0..12_000u32).map(|i| (i % 251) as u8).collect(), Vec::new());
        a.write(&data[..4_000]).unwrap(); send_and_drop(&mut a, 40);
        let mut expiry = 0;
        for count in 1..=4 { expiry = a.loss_timer.unwrap().1; a.timeout(expiry).unwrap(); assert_eq!(a.consecutive_timeouts, count); if count < 4 { send_and_drop(&mut a, expiry); } }
        let info = a.path_mtu_info().unwrap(); assert_eq!((info.current_mtu, info.search_low), (512, 512));
        let now = drain_lossless(&mut a, &mut b, expiry, &mut received);
        assert_eq!((a.consecutive_timeouts, a.path_mtu_info().unwrap().current_mtu), (0, 512));
        a.write(&data[4_000..]).unwrap(); send_and_drop(&mut a, now + 1);
        for _ in 1..=2 { let ex = a.loss_timer.unwrap().1; a.timeout(ex).unwrap(); send_and_drop(&mut a, ex); assert_eq!(a.path_mtu_info().unwrap().current_mtu, 512); }
        let (window, ssthresh, mss) = (a.congestion.cwnd(), a.congestion.ssthresh(), a.mss);
        assert_eq!(window, mss as u32);
        let mut now = a.loss_timer.unwrap().1; a.timeout(now).unwrap();
        let info = a.path_mtu_info().unwrap();
        assert!(a.mss > mss && (info.current_mtu, info.search_low, a.congestion.cwnd(), a.congestion.ssthresh()) == (1024, 1024, window, ssthresh));
        if halve {
            send_and_drop(&mut a, now); now = a.loss_timer.unwrap().1; a.timeout(now).unwrap();
            let info = a.path_mtu_info().unwrap();
            assert_eq!((info.current_mtu, info.search_low, a.congestion.cwnd(), a.congestion.ssthresh()), (512, 512, a.mss as u32, ssthresh));
        }
        let (una, retry) = (a.snd_una, wp(&mut a, now)); let seg = wire_seg(&retry);
        assert!(seg.header.sequence == una.0 && retry.len() <= a.path_mtu_info().unwrap().current_mtu as usize);
        b.input(now, &seg).unwrap(); deliver(&mut b, &mut a, now); assert!(a.snd_una.after(una));
        if !halve {
            let (cwnd, una, repair) = (a.congestion.cwnd(), a.snd_una, packet(&mut a, now));
            let seg = wire::parse(ip(a.tuple), &repair).unwrap();
            assert!(cwnd < a.mss as u32 && seg.header.sequence == una.0 && !seg.payload.is_empty() && seg.payload.len() as u32 <= cwnd);
            b.input(now, &seg).unwrap();
        }
        drain_lossless(&mut a, &mut b, now, &mut received); assert_eq!(received, data);
    }
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//= reason=Non-zero sub-68 IPv4 Next-Hop MTUs (1, 40, 67) clamp to 68 in both legacy and correlated Connection PTB paths, repair within 68 octets, and reject when the quoted packet is already 68 octets.
//# A host MUST never reduce its estimate of the Path MTU below 68 octets.

//= https://www.rfc-editor.org/rfc/rfc1191#section-8
//= type=test
//= reason=False sub-68 IPv4 Next-Hop MTU PTBs (1, 40, 67) clamp to the 68-octet minimum link MTU floor and still make forward data progress.
//# In the first attack, the false message indicates a PMTU much smaller than reality.
//# This should not entirely stop data flow, since the victim host should never set its
//# PMTU estimate below the absolute minimum, but at 8 octets of IP data per datagram,
//# progress could be slow.

#[test]
fn ipv4_sub_68_nonzero_next_hop_mtu_clamps_to_68_and_repairs() {
    for sub in [1u32, 40, 67] {
        // Legacy Connection::pmtu_feedback path.
        let (mut a, mut b) = family_pair(ConnectionConfig { delayed_ack_us: 0, timestamps: false, sack: false, ..cfg(1500) }, true, 0);
        a.write(&[0x5a; 1460]).unwrap();
        let orig = wp(&mut a, 40);
        assert_eq!(orig.len(), 1500);
        let seq = a.snd_una;
        assert!(a.pmtu_feedback(41, seq.0, 1500, 20, sub).unwrap());
        assert_eq!(a.path_mtu_info().unwrap().current_mtu, 68);
        let repair = wp(&mut a, 42);
        assert!(repair.len() <= 68 && repair.len() > 40);
        b.input(43, &wire_seg(&repair)).unwrap();
        deliver(&mut b, &mut a, 44);
        assert!(a.snd_una.after(seq));
        // Correlated Connection::correlated_pmtu_feedback path clamps sub-68 to 68 and rejects when sent_size == 68.
        let (mut c, _d) = family_pair(ConnectionConfig { delayed_ack_us: 0, timestamps: false, sack: false, ..cfg(1500) }, true, 100);
        c.write(&[0x7b; 1460]).unwrap();
        let frame = wp(&mut c, 40);
        let seg = wire_seg(&frame);
        let report = crate::CorrelatedPmtu {
            segment: crate::CorrelatedSegment {
                start: seg.header.sequence,
                end: seg.header.sequence.wrapping_add(seg.payload.len() as u32),
                ip_packet_len: 1500,
                ip_header_len: 20,
            },
            quoted_packet_len: 1500,
            candidate_mtu: sub,
            current_path: true,
            path_estimate: Some(1500),
        };
        let out = c.correlated_pmtu_feedback(41, report, Some(68)).unwrap();
        assert_eq!(out, crate::PmtuReport { feedback: crate::PmtuFeedback::Decreased { mtu: 68 }, derived_mtu: Some(68) });
        assert_eq!(c.path_mtu_info().unwrap().current_mtu, 68);
        let small = wp(&mut c, 42);
        assert_eq!(small.len(), 68);
        let sseg = wire_seg(&small);
        let at_floor = crate::CorrelatedPmtu {
            segment: crate::CorrelatedSegment {
                start: sseg.header.sequence,
                end: sseg.header.sequence.wrapping_add(sseg.payload.len() as u32),
                ip_packet_len: 68,
                ip_header_len: 20,
            },
            quoted_packet_len: 68,
            candidate_mtu: sub,
            current_path: true,
            path_estimate: Some(68),
        };
        assert_eq!(c.correlated_pmtu_feedback(43, at_floor, Some(68)).unwrap().feedback, crate::PmtuFeedback::Rejected);
    }
}

//= https://www.rfc-editor.org/rfc/rfc4821#section-5.1
//= type=test
//= reason=IPv6 extension headers (ip_header_len - 40) are subtracted from send_ip_payload_limit in refresh_path_mss, configured_path_payload_limit, and apply_managed_budget (saturating without underflow panic), keeping complete non-probe IPv6 packets within 40 + send_ip_payload_limit.
//# The way in which PLPMTUD operates across multiple layers requires a mechanism for
//# accounting header sizes at all layers between IP and the Packetization Layer
//# (inclusive). When transmitting non-probe packets, it is sufficient for the
//# Packetization Layer to ensure an upper bound on final IP packet size, so as not to
//# exceed the current

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.2
//= type=test
//= reason=Connection::path_bound and PLPMTUD probe ceilings add base 40 (not full ip_header_len) to IPv6 send_ip_payload_limit so extension headers are never double-counted in search_high or probe sizes.
//# The initial value for search_high SHOULD be the largest possible packet that might
//# be supported by the flow. This may be limited by the local interface MTU, by an
//# explicit protocol mechanism such as the TCP MSS option, or by an intrinsic limit
//# such as the size of a protocol length field. In addition, the initial value for
//# search_high MAY be limited by a configuration option to prevent probing above some
//# maximum size. Search_high is likely to be the same as the initial Path MTU as
//# computed by the classical Path MTU Discovery algorithm.

#[test]
fn ipv6_extension_header_send_ip_payload_limit_and_probe_ceilings() {
    // IPv6 SRH ip_header_len = 104 (40 base + 64B ext header) with binding
    // send_ip_payload_limit = 1360 -> complete IP packet ceiling is 40 + 1360 = 1400,
    // and TCP segment ceiling is 1360 - 64 = 1296 (not 1360!).
    let mut c = ConnectionConfig {
        pmtud: Some(crate::PmtudConfig { initial_search_low: Some(1280), ..crate::PmtudConfig::new(1500) }),
        delayed_ack_us: 0,
        timestamps: false,
        sack: false,
        initial_window: InitialWindow::Iw10,
        ..cfg(1500)
    };
    c.send_ip_payload_limit = 1360;
    let (mut a, mut b) = family_pair(c, false, 0);
    a.set_ip_header_len(104);
    assert_eq!(a.path_bound(1500), 1400);
    // Initial eff_pmtu is capped at path_bound (1400) -> 1400 - 104 = 1296 (64B SRH subtracted from 1360!).
    assert_eq!(a.path_payload_limit(), 1296);
    a.set_first_hop_mtu(40, 1500).unwrap();
    assert_eq!(a.path_mtu_info().unwrap().search_high, 1400);
    // Lower current_mtu to 1280 via PTB and reopen search after hold so an actual upward PLPMTUD probe fires,
    // verifying the probe ceiling stays <= 40 + send_ip_payload_limit = 1400 (no SRH double-counting).
    a.write(&[0x22; 1276]).unwrap();
    let mut out = vec![0; 2048];
    let first_n = a.transmit(45, &mut out).unwrap().unwrap();
    assert_eq!(first_n + 104, 1400);
    let first_seq = wire::parse(ip(a.tuple), &out[..first_n]).unwrap().header.sequence;
    assert!(a.pmtu_feedback(46, first_seq, 1400, 104, 1280).unwrap());
    assert_eq!(a.path_payload_limit(), 1176);
    let mut t_rep = 47u64;
    while let Some(rep_n) = a.transmit(t_rep, &mut out).unwrap() {
        assert!(rep_n + 104 <= 1280);
        b.input(t_rep + 1, &wire::parse(ip(a.tuple), &out[..rep_n]).unwrap()).unwrap();
        deliver(&mut b, &mut a, t_rep + 2);
        t_rep += 3;
    }
    assert_eq!(a.flight(), 0);
    // Reopen search after the 600s hold and drive upward probing with queued stream data.
    let dl = a.next_deadline().unwrap();
    a.timeout(dl).unwrap();
    assert_eq!(a.path_mtu_info().unwrap().search_high, 1400);
    a.write(&[0x33; 20_000]).unwrap();
    let probe_len = a.transmit(dl + 1, &mut out).unwrap().unwrap();
    let total_ip = probe_len + 104;
    assert!(total_ip > 1280 && total_ip <= 1400, "IPv6 SRH probe total {total_ip} must be in (1280, 1400]");
    let mut now = dl + 2;
    let mut max_total = total_ip;
    b.input(now, &wire::parse(ip(a.tuple), &out[..probe_len]).unwrap()).unwrap();
    deliver(&mut b, &mut a, now + 1);
    now += 2;
    for _ in 0..32 {
        if let Some(n) = a.transmit(now, &mut out).unwrap() {
            max_total = max_total.max(n + 104);
            assert!(n + 104 <= 1400, "segment {} + 104 = {} > 1400", n, n + 104);
            b.input(now, &wire::parse(ip(a.tuple), &out[..n]).unwrap()).unwrap();
            deliver(&mut b, &mut a, now + 1);
            now += 2;
        } else {
            break;
        }
    }
    assert!(max_total <= 1400 && a.path_mtu_info().unwrap().current_mtu <= 1400 && a.path_payload_limit() <= 1296);

    // Non-PMTUD IPv6 connection with SRH 104 and binding send_ip_payload_limit = 1360:
    // configured_path_payload_limit must subtract 64B ext header (-> 1296, capped at 1280-104=1176).
    let mut no_pmtud = ConnectionConfig { pmtud: None, timestamps: false, sack: false, ..cfg(1500) };
    no_pmtud.send_ip_payload_limit = 1360;
    let (mut np, _) = family_pair(no_pmtud, false, 10);
    np.set_ip_header_len(104);
    assert_eq!(np.path_payload_limit(), 1176);

    // Tiny send_ip_payload_limit < ipv6_ext_len must saturate safely without underflow panic!
    let mut tiny = ConnectionConfig { pmtud: Some(crate::PmtudConfig::new(1500)), timestamps: false, sack: false, ..cfg(1500) };
    tiny.send_ip_payload_limit = 50;
    let (mut tp, _) = family_pair(tiny, false, 20);
    tp.set_ip_header_len(104);
    assert!(tp.path_payload_limit() <= 1280);
    assert_eq!(tp.path_bound(1500), 1280);
}

fn ack_wnd(a: &mut Connection, now: u64, end: Seq, window: u16) {
    let (t, mut out, mut ts) = (reverse(a.tuple), [0; 64], [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0]);
    let opts: &[u8] = if a.timestamps { ts[4..8].copy_from_slice(&(now as u32).to_be_bytes()); ts[8..12].copy_from_slice(&a.timestamp_value(a.last_sent).to_be_bytes()); &ts } else { &[] };
    let n = wire::encode(ip(t), Header { source_port: t.local.port(), destination_port: t.remote.port(), sequence: a.receive.next().0, acknowledgment: end.0, flags: ACK, ae: false, window, urgent_pointer: 0 }, opts, &[], &mut out).unwrap();
    a.input(now, &wire::parse(ip(t), &out[..n]).unwrap()).unwrap();
}

#[test]
fn pmtud_zero_window_peer_does_not_trigger_black_hole() {
    let (mut a, _) = family_pair(cfg(1500), true, 0);
    let (una, small) = (a.snd_una, (2048u32 >> a.peer_scale).max(1) as u16);
    a.write(&[7; 4096]).unwrap();
    ack_wnd(&mut a, 35, una, small);
    assert_eq!(wp(&mut a, 40).len(), 1500);
    ack_wnd(&mut a, 41, una, 0);
    ack_wnd(&mut a, 42, una, small);
    for count in 1..=6 {
        let expiry = a.loss_timer.unwrap().1;
        a.timeout(expiry).unwrap();
        assert_eq!((a.consecutive_timeouts, a.path_mtu_info().unwrap().current_mtu, a.mss, a.state()), (count, 1500, 1448, State::Established));
        let retry = wp(&mut a, expiry);
        assert_eq!((wire_seg(&retry).header.sequence, retry.len()), (una.0, 1500));
        ack_wnd(&mut a, expiry + 1, una, 0);
        ack_wnd(&mut a, expiry + 2, una, small);
    }
}

#[test]
fn pmtud_black_hole_after_zero_window_still_falls_back() {
    for prior in [0u32, 2] {
        let (mut a, _) = family_pair(cfg(1500), true, 0);
        let (una, open) = (a.snd_una, (65_535u32 >> a.peer_scale) as u16);
        a.write(&[7; 4096]).unwrap();
        assert_eq!(wp(&mut a, 40).len(), 1500);
        let mut now = 40;
        for count in 1..=prior {
            now = a.loss_timer.unwrap().1;
            a.timeout(now).unwrap();
            assert_eq!((a.consecutive_timeouts, a.path_mtu_info().unwrap().current_mtu), (count, 1500));
            assert_eq!(wp(&mut a, now).len(), 1500);
        }
        ack_wnd(&mut a, now + 1, una, 0);
        ack_wnd(&mut a, now + 2, una, open);
        for since_zero in 1..=4 {
            now = a.loss_timer.unwrap().1;
            a.timeout(now).unwrap();
            let exp = match since_zero { 1 | 2 => 1500, 3 => 1024, _ => 512 };
            assert_eq!((a.consecutive_timeouts, a.path_mtu_info().unwrap().current_mtu, a.state()), (prior + since_zero, exp, State::Established));
            assert!(wp(&mut a, now).len() <= exp as usize);
        }
        // Progress resets both timeout counts, so a later black hole still hits R1 at timeout 3.
        let end = a.snd_nxt;
        ack(&mut a, now + 1, end);
        assert_eq!(a.consecutive_timeouts, 0);
        a.write(&[8; 4096]).unwrap();
        assert!(wp(&mut a, now + 2).len() <= 512);
        for count in 1..=3 {
            now = a.loss_timer.unwrap().1;
            a.timeout(now).unwrap();
            let exp = if count < 3 { 512 } else { 1024 };
            assert_eq!((a.consecutive_timeouts, a.path_mtu_info().unwrap().current_mtu), (count, exp));
            if count < 3 { assert!(wp(&mut a, now).len() <= exp as usize); }
        }
    }
}
