use super::common::{
    MDL, STD_UDP, Side, admin_set_route, apol, make_side_ex, open_udp, p_snap, pair_with,
    pump_with, route_of, std_datagrams, svc, u_path, udp_dgram_sub,
};
use super::*;

fn assert_df_clear(pkt: &[u8]) -> u16 {
    assert_eq!((pkt[0] >> 4, pkt[6] & 0x40, ntcp_ip_common::checksum(&pkt[..usize::from(pkt[0] & 0x0f) * 4])), (4, 0, 0));
    u16::from_be_bytes([pkt[4], pkt[5]])
}
fn udp_side(id: u64) -> Side {
    let mut s = make_side_ex(addresses(false).0, id, config(2), std_datagrams(1280, false, 0), STD_UDP, IcmpOutputLimits::default(), ReassemblyLimits::default(), false);
    s.0.set_entropy(std::boxed::Box::new(|out: &mut [u8]| { out.fill(0x33); Ok(()) }));
    s.0.start_identifiers(Continuity::Fresh).unwrap(); s
}
fn udp_route(a: &mut Side, flow: UdpFlowId) -> path::RouteId { let p = u_path(a, flow); p_snap(a, p).key().route() }
fn udp_whole(a: &mut Side, now: u64, flow: UdpFlowId, pl: &[u8]) -> (Result<UdpSent, UdpSendError>, Vec<Vec<u8>>) {
    let (mut pkt, mut sent) = (vec![0; 8192], Vec::new());
    (a.0.udp_send(&a.1, now, flow, None, pl, &mut pkt, |_, b| { sent.push(b.to_vec()); BackendOutcome::Submitted }), sent)
}

#[test]
fn disabled_ipv4_route_clears_df_and_applies_the_sending_limit_to_tcp() {
    for (est, limit) in [(None, 576), (Some(1400), 1400)] {
        let (cfg, (local, remote), id) = (config(4), addresses(false), 9900 + u64::from(limit));
        let (mut a, mut b, tcp, _, mut now) = pair_with(managed_identified(local, id, cfg.clone()), managed(remote, id + 1, cfg.clone()), &cfg, 0, local, remote);
        let (before, route) = (a.1.path_mtu_info(tcp).unwrap().unwrap(), route_of(&a, tcp));
        if est.is_some() { assert!(before.search_low < limit); }
        now += 10; admin_set_route(&mut a, now, route, apol(true, est));
        assert_eq!((svc(&mut a, now).failed, a.0.binding(tcp).unwrap().snapshot.ip_packet_budget()), (0, Ok(limit)));

        a.1.write(tcp, &[7; 6000]).unwrap(); now += 10;
        let (att, _, frame) = selected(&mut a.1, now).unwrap();
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        let ref_ = a.0.submit(&mut a.1, now, tkt, ctx, &frame, 0, |_| panic!()).err().unwrap();
        assert!(frame[6] & 0x40 != 0 && frame.len() <= limit as usize && a.0.clears_dont_fragment(ctx) && ref_.error == Error::Obsolete && a.1.reject_unsubmitted(att).unwrap());
        a.0.cancel_submission(ref_.ticket);

        let (mut ids, mut largest) = (Vec::new(), 0);
        pump_with(&mut a, &mut b, &mut now, |f| { assert!(f.len() <= limit as usize); largest = largest.max(f.len()); ids.push(assert_df_clear(f)); true });
        let uniq: std::collections::BTreeSet<_> = ids.iter().copied().collect();
        let prog = a.1.send_progress(tcp).unwrap();
        assert!(largest == limit as usize && !ids.contains(&0) && uniq.len() == ids.len() && (prog.acknowledged, a.1.path_mtu_info(tcp).unwrap().unwrap().search_low) == (prog.queued_end, before.search_low));

        let second = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), 1001), remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut first = true;
        pump_with(&mut a, &mut b, &mut now, |f| { if first { first = false; assert_eq!(f[9], 6); } assert_df_clear(f); true });
        a.1.write(second, &[9; 4000]).unwrap();
        pump_with(&mut a, &mut b, &mut now, |f| { assert!(f.len() <= limit as usize); assert_df_clear(f); true });
        let prog = a.1.send_progress(second).unwrap(); assert_eq!(prog.acknowledged, prog.queued_end);

        admin_set_route(&mut a, now, route, apol(false, est)); assert_eq!(svc(&mut a, now).failed, 0);
        a.1.write(tcp, &[3; 3000]).unwrap();
        let mut proven = 0u32;
        pump_with(&mut a, &mut b, &mut now, |f| { assert!(f[6] & 0x40 != 0 && &f[4..6] == &[0, 0]); proven = proven.max(f.len() as u32); true });
        let prog = a.1.send_progress(tcp).unwrap();
        assert!(prog.acknowledged == prog.queued_end && a.1.path_mtu_info(tcp).unwrap().unwrap().search_low <= proven.max(before.search_low));
    }
}

//= https://www.rfc-editor.org/rfc/rfc6864#section-4.3
//= type=test
//# Sources emitting non-atomic datagrams MUST NOT repeat IPv4 ID values
//# within one MDL for a given source address/destination address/protocol
//# tuple.
//= https://www.rfc-editor.org/rfc/rfc6864#section-4.2
//= type=test
//# The IPv4 ID of non-atomic datagrams MUST NOT be reused when sending a
//# copy of an earlier non-atomic datagram.
#[test]
fn df_clear_rewrite_backpressure_and_atomic_restore() {
    let mut a = managed_limited(addresses(false).0, 9950, config(2), false, None, None, |p, mut l| {
        l.datagrams.identifiers = IdentifierLimits { lifetime_seconds: DEFAULT_LIFETIME_SECONDS, ipv4_tuples: 1, ipv6_leases: 1 }; (p, l, 1)
    });
    let mut atomic = vec![0; 40];
    atomic[..20].copy_from_slice(&[0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
    let sum = ntcp_ip_common::checksum(&atomic[..20]); atomic[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut frame = atomic.clone();
    assert_eq!((a.0.lease_df_clear(5, &mut frame), &frame), (Err(IdentifierBackpressure::Unavailable), &atomic));
    a.0.set_entropy(std::boxed::Box::new(|out: &mut [u8]| { out.fill(0); Ok(()) }));
    a.0.start_identifiers(Continuity::Fresh).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let mut copy = atomic.clone();
        match a.0.lease_df_clear(MDL, &mut copy) {
            Ok(id) => assert!(id != 0 && assert_df_clear(&copy) == id && seen.insert(id) && seen.len() < 65536),
            Err(IdentifierBackpressure::Exhausted { .. }) => break, Err(other) => panic!("{other:?}"),
        }
    }
    let mut copy = atomic.clone();
    assert!(seen.len() >= 65536 - 512 && a.0.lease_df_clear(MDL + 1, &mut copy).is_err() && copy == atomic && a.0.lease_df_clear(2 * MDL + 1, &mut copy).is_ok());

    let (mut untouched, mut cleared) = (atomic.clone(), atomic.clone());
    cleared[4..6].copy_from_slice(&12544u16.to_be_bytes()); crate::emitter::clear_dont_fragment(&mut cleared);
    let mut restored = cleared.clone();
    assert!(!Host::restore_atomic_header(&mut untouched) && untouched == atomic && assert_df_clear(&cleared) == 12544 && Host::restore_atomic_header(&mut restored) && restored == atomic);
    for (b, v) in [(6, 0x20), (7, 0x01)] { let mut f = cleared.clone(); f[b] |= v; let bef = f.clone(); assert!(!Host::restore_atomic_header(&mut f) && f == bef); }
    let mut v6 = vec![0x60; 48]; assert!(!Host::restore_atomic_header(&mut v6) && v6 == vec![0x60; 48]);
}

//= https://www.rfc-editor.org/rfc/rfc6864#section-4.3
//= type=test
//# IPv4 datagrams whose DF=1 MUST NOT be fragmented.
#[test]
fn disabled_ipv4_route_clears_df_on_udp_datagrams_and_source_fragments() {
    let (refuse, frag, probe) = (UdpSend { mode: UdpSendMode::Refuse, peer_capability: None }, UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) }, UdpSend { mode: UdpSendMode::Probe, peer_capability: None });
    let (mut a, (local, remote)) = (udp_side(9960), addresses(false));
    let flow = open_udp(&mut a, local, Some(SocketAddr::new(remote.ip(), 7)), 0);
    let route = udp_route(&mut a, flow); admin_set_route(&mut a, 10, route, apol(true, None));
    assert_eq!((a.0.udp_datagram_limits(&a.1, flow, None, Some(refuse)).unwrap().max_payload, a.0.udp_datagram_limits(&a.1, flow, None, Some(frag)).unwrap().effective_size, a.0.udp_datagram_limits(&a.1, flow, None, Some(probe)).unwrap().max_payload), (548, 576, 0));
    assert_eq!((udp_dgram_sub(&mut a, 20, flow, None, Some(probe), &[1; 100]).0.err(), udp_dgram_sub(&mut a, 20, flow, None, Some(refuse), &[1; 549]).0.err()), (Some(DatagramError::DiscoveryDisabled), Some(DatagramError::TooBig { max_payload: 548 })));
    let (rep, sent) = udp_dgram_sub(&mut a, 30, flow, None, Some(refuse), &[2; 548]);
    let whole = assert_df_clear(&sent[0]);
    assert!(sent.len() == 1 && sent[0].len() == 576 && whole != 0 && rep.unwrap().identification == Some(u32::from(whole)) && u16::from_be_bytes([sent[0][6], sent[0][7]]) & 0x3fff == 0);

    let (rep, sent) = udp_dgram_sub(&mut a, 40, flow, None, Some(frag), &[3; 1500]);
    let (rep, mut off) = (rep.unwrap(), 0); assert!(rep.fragments == sent.len() && sent.len() >= 3);
    for (i, p) in sent.iter().enumerate() {
        let (id, fl) = (assert_df_clear(p), u16::from_be_bytes([p[6], p[7]]));
        assert!(p.len() <= 576 && Some(u32::from(id)) == rep.identification && id != whole && (fl & 0x2000 != 0, usize::from(fl & 0x1fff) * 8) == (i + 1 != sent.len(), off));
        off += p.len() - 20;
    }
    admin_set_route(&mut a, 50, route, apol(false, None));
    let ((r1, s1), (r2, s2)) = (udp_dgram_sub(&mut a, 60, flow, None, Some(refuse), &[4; 1000]), udp_dgram_sub(&mut a, 70, flow, None, Some(frag), &[5; 3000]));
    assert!(off == 1508 && r1.unwrap().identification.is_none() && s1[0][6] & 0x40 != 0 && r2.is_ok() && s2.len() > 1 && s2.iter().all(|p| p[6] & 0x40 != 0));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.1
//= type=test
//= reason=T7 PathService stores shared IP estimates, T8 Host binds actual native/TUN TCP factories and T9 Host ICMP dispatch processes correlated Datagram Too Big messages. T10 lets packetization layers respond: TCP connections receive each shared change by budget application in Host::service_changes, and Host UDP flows read their payload limit (Host::udp_path_limits) and change notifications (Host::udp_path_change) to resize. Host::udp_send sends each UDP datagram unfragmented, with DF except on an owner-flagged route (UdpSendError::TooBig reports the allowable payload); T13's Host::udp_send_datagram adds an explicit per-flow default and per-send mode: Fragment source-fragments a datagram larger than the connectionless effective size within the peer reassembly guarantee or a stated capability (every IPv4 fragment keeps DF and carries an Identification from the Host allocator), Refuse keeps udp_send's contract, and Probe sends one unfragmented datagram above the estimate. The integration/rfc_host fragment and fragment-ptb cases show datagram users that do not resize served by intentional source fragmentation on a real path (tun_echo replies and a driven Host UDP flow, refragmented at 1280 after a real router PTB). IPv4 TCP sets DF by default; native sockets configured with IP_MTU_DISCOVER=IP_PMTUDISC_DONT clear it on ordinary output, each such packet carrying an Identification leased from the same allocator, while their PLPMTUD probes keep DF. T12's owner route or path discovery disable (1191-093, the user's recorded decision B) leaves DF clear on every Host::udp_send and Host::udp_send_datagram UDP datagram and source fragment of the flagged IPv4 route, each with a leased Identification, under the RFC 1122 section 3.3.3 sending limit, so a datagram protocol that relies on fragmentation in the network has that DF-clear choice; the owner sets that flag with the ntcp-pathctl utility through the opt-in local control socket of the native runtime or tun_echo (T12 stage 6). The integration/rfc_host admin cases show it on the wire: after the ntcp-pathctl utility disables discovery on tun_echo's IPv4 path to one destination, every packet to it, source fragments of UDP replies included, leaves with DF clear and its own nonzero leased Identification, at most 576 octets through the Forwarder route or at most the owner's administrative value when one is set, while another destination through the same route keeps DF on its packets and fragments. Host::udp_send, the T9 whole-datagram API that tun_echo's Refuse-mode UDP echo replies use, leaves its IPv4 datagrams on such a route DF clear with a leased Identification as well, holding a datagram on identifier backpressure (UdpSendError::Backpressure) and refusing one above the sending limit with its payload limit (ntcp-host test disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams); the integration/rfc_host admin refuse case captures tun_echo's Refuse-mode replies after ntcp-pathctl disables discovery on its IPv4 path: DF clear, distinct nonzero Identifications and at most 576 octets, a larger reply refused locally with the 548-octet payload limit, while the neighbor destination keeps DF and re-enabling restores it. Route isolation of the IPv4 policy is shown in-process: ntcp-host test disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments disables one of two routes sharing a link and next hop, whose fragments leave DF clear while the other route keeps DF on its fragments; on the wire, the integration/rfc_host icmp route-isolation case gives the datagram_drive Host a second route (the same link and Forwarder next hop, selected by DSCP): after the owner disables discovery on its default route, that route's source fragments leave DF clear with one nonzero leased Identification per datagram and at most 576 octets, while the neighboring enabled route keeps DF on its fragments and the peer reassembles both.
//# We therefore believe that the IP layer should store PMTU information and that the ICMP layer should process received Datagram Too Big messages. The packetization layers must still be able to respond to changes in the Path MTU, by changing the size of the datagrams they send, and must also be able to specify that datagrams are sent with the DF bit set. We do not want the IP layer to simply set the DF bit in every packet, since it is possible that a packetization layer, perhaps a UDP application outside the kernel, is unable to change its datagram size. Protocols involving intentional fragmentation, while inelegant, are sometimes successful (NFS being the primary example), and we do not want to break such protocols.
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//= type=test
//= reason=The suggested route flag is set through Host::administration and by the ntcp-pathctl utility. Outside flagged routes IPv4 packets carry DF (the atomic encoder and every source fragment) except the application-requested IP_PMTUDISC_DONT TCP output, each with an Identification leased from the Host allocator. T13 supplies the mechanisms those controls build on: the Host IdentifierAllocator (every non-atomic IPv4 datagram the Host originates, fragmented or DF-clear, carries a leased Identification), the fragmenting datagram emitter and Host UDP Probe mode; it adds no administrative control. The administrative model exists: PathService stores owner policy (discovery disable and an administrative PMTU estimate) per forwarding route and per exact resolved path under compare-and-set generations and keeps a route's administrative restriction (the lowest value its estimate imposed on a path) across idle path eviction and upward sets until the route's estimate is cleared, and its outstanding administrative hold across clears as well, and installs later paths of the route under them, so reacquisition never promotes a deferred upward value; Host::administration issues a Host-instance-bound capability for query (the administrative estimate, the accepted network estimate with its provenance, each client's usable size, TCP transport ceilings, and the TCP and Echo adjunct search diagnostic), read-only candidate validation and apply. Each estimate operation compares with the path's accepted network estimate: a downward value lowers it at once with a fresh negative revision and a hold of max(old, now + 600 seconds), notifies every client of the path in the same administration transaction and caps the search and confirmed growth while set; an equal value is a no-op; an upward value changes no accepted estimate, hold, search lower bound, current size or confirmed bound and defines a search transition: it caps TCP PLPMTUD and the Host Echo adjunct search, and once per value the first probe the existing hold, cooldown, loss-recovery, data/window and adjunct-demand rules allow targets it (clipped by the first-hop, transport and negative-evidence bounds; the deferral or clip is reported), so the accepted estimate grows only through an acknowledged or echoed unfragmented probe and PathService::confirm_delivery, and a failed targeted probe is not reopened by later revisions; clearing removes the cap for live and later paths and keeps every hold, while a live path incarnation keeps the accepted estimate a restriction lowered (no older larger value is restored), which relaxes only through confirmed delivery there. Size proof follows the final submitted bytes: a TCP record raises max_acked or search_low or reaches confirm_delivery only when its submitted packet was unfragmentable (IPv4 DF set, certified from Host::submit's physical receipt for managed output), so DF-clear IP_PMTUDISC_DONT output proves no size. Every change is one serialized Host::admin_apply transaction: it validates read-only every TCP binding on each affected path (complete option-bearing headers plus one payload octet), failing with nothing changed, then stores the policy and applies each binding's new snapshot, each UDP flow's change notification and the Echo adjunct state at once; best-effort output never blocks a change: a held stateless output lease is revalidated by the submission barrier and a queued ICMP message is sized at emission, exactly as after a trusted PTB decrease (one that no longer fits is refused or counted unsent), so a remote peer cannot hold the owner's restriction off; the IPv4 plateau table and RFC 4821 search aging (existing TCP connections at once, future ones before their first output) are administered through the same capability. The discovery-disable flag is enforced on existing and future users: no TCP PLPMTUD probe, Echo adjunct probe or UDP Probe-mode datagram (refused with DiscoveryDisabled) leaves a flagged path and the submission barrier refuses any packet above its ordinary budget; TCP stops size-search changes (probe success, implicit growth, isolated-loss narrowing, verification and black-hole fallback) while loss recovery continues; each change invalidates outstanding TCP and adjunct size results selected under the previous policy; and on IPv6 the path's packet budget is at most 1280 octets, which every physical packet of existing and newly created users obeys (Host tests: TCP output and retransmissions, SYN, SYN-ACK, FIN and RST control segments and stateless resets, each physical software-GSO segment of an aggregate held across the disable and of new aggregates, UDP Refuse and Fragment, and Echo replies). On IPv4 the flag leaves DF clear on the packets of the route or path whatever the upper layer requests (RFC 1191 section 6.6, the user's recorded decision B): TCP segments including control segments and connections created with PLPMTUD, whole UDP datagrams of Host::udp_send and Host::udp_send_datagram and Host source fragments of UDP Fragment mode and Echo replies (MF, offsets and the datagram's one Identification kept, every rewritten header checksum recomputed), each DF-clear datagram carrying an Identification leased from the Host allocator (the RFC 6864 ceiling holds output instead of reusing a value); its sending limit is the RFC 1122 section 3.3.3 EMTU_S: the owner's administrative value when set (never above the accepted estimate), otherwise at most 576 octets through a gateway or forwarder and the accepted estimate within the link MTU on-link, the packet budget existing and future TCP, UDP Refuse and Fragment, Echo replies and udp_datagram_limits use. The TCP submission barrier (Host::submit) refuses a DF-set IPv4 packet on such a path; Host::clears_dont_fragment and Host::lease_df_clear apply the rewrite at each physical submission in the native runtime (a route disable dominates the socket's IP_MTU_DISCOVER) and tun_echo, and DF-clear deliveries prove no size (Host tests in ntcp-host src/tests/ipv4_policy.rs, PathService tests of the on-link, gateway and forwarder limits). A DF-clear datagram is non-atomic, so such a route needs exactly these leased Identifications (RFC 6864). T12 stage 6 adds the system utility: the ntcp-path-control crate's opt-in local control socket (an absolute pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized on the accepted descriptor by its kernel SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with fixed-width fields, frame and page bounds derived from the largest encoded messages, bounded peer slots, per-pass work, frame-completion, reply-drain and idle deadlines, and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing), served from the owner loop of the native runtime (control.socket, control.allow_uids, separate from route.*; native descriptors and direct system calls on the owner thread, before the held-output early continue) and of tun_echo (NTCP_CONTROL_SOCKET), through the Host-bound administration capability, and the ntcp-pathctl utility: paginated route and path queries carrying a listing revision (generations, policy, the cached administrative estimate, the accepted estimate with provenance, the shared packet budget, holds and revisions, and per client the usable size, transport ceilings and deferred growth with its reason), discovery disable and enable and administrative estimate set and clear on a route or an exact path under compare-and-set generations, the IPv4 plateau table and search aging (real utility process round trips in ntcp-path-control tests/control.rs, the native runtime and tun_echo tests). Namespace evidence (integration/rfc_host admin and native-admin cases): after ntcp-pathctl disables discovery on an IPv4 route or path of tun_echo or the native runtime, every captured packet, TCP control segments and UDP source fragments included, has DF clear and its own nonzero leased Identification, at most 576 octets through a Forwarder route or at most the administrative value when one is set, while another destination through the same route keeps DF on its packets and fragments. Host::udp_send, the T9 whole-datagram API that tun_echo's Refuse-mode UDP echo replies use, leaves its IPv4 datagrams on such a route DF clear with a leased Identification as well, holding a datagram on identifier backpressure (UdpSendError::Backpressure) and refusing one above the sending limit with its payload limit (ntcp-host test disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams); the integration/rfc_host admin refuse case captures tun_echo's Refuse-mode replies after ntcp-pathctl disables discovery on its IPv4 path: DF clear, distinct nonzero Identifications and at most 576 octets, a larger reply refused locally with the 548-octet payload limit, while the neighbor destination keeps DF and re-enabling restores it. Route isolation of the IPv4 policy is shown in-process: ntcp-host test disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments disables one of two routes sharing a link and next hop, whose fragments leave DF clear while the other route keeps DF on its fragments; on the wire, the integration/rfc_host icmp route-isolation case gives the datagram_drive Host a second route (the same link and Forwarder next hop, selected by DSCP): after the owner disables discovery on its default route, that route's source fragments leave DF clear with one nonzero leased Identification per datagram and at most 576 octets, while the neighboring enabled route keeps DF on its fragments and the peer reassembles both.
//# The former can be accomplished by associating a flag with the routing entry; when a packet is sent via a route with this flag set, the IP layer leaves the DF bit clear no matter what the upper layer requests.
fn disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams() {
    let (mut a, (local, remote)) = (udp_side(9980), addresses(false));
    let flow = open_udp(&mut a, local, Some(SocketAddr::new(remote.ip(), 7)), 0);
    let route = udp_route(&mut a, flow); let (r0, s0) = udp_whole(&mut a, 5, flow, &[1; 1000]);
    assert!(r0 == Ok(UdpSent::Submitted(1028)) && s0[0][6] & 0x40 != 0 && &s0[0][4..6] == &[0, 0]);
    admin_set_route(&mut a, 10, route, apol(true, None));
    assert_eq!(udp_whole(&mut a, 20, flow, &[2; 549]).0, Err(UdpSendError::TooBig { max_payload: 548 }));
    a.0.set_entropy(std::boxed::Box::new(|_| Err(EntropyError)));
    let (res, sent) = udp_whole(&mut a, 20, flow, &[2; 548]);
    assert_eq!((res, sent.is_empty()), (Err(UdpSendError::Backpressure(IdentifierBackpressure::Entropy)), true));
    a.0.set_entropy(std::boxed::Box::new(|out: &mut [u8]| { out.fill(0x33); Ok(()) }));
    let mut seen = Vec::new();
    for (now, len) in [(MDL, 548), (MDL + 1, 100)] {
        let (res, sent) = udp_whole(&mut a, now, flow, &vec![3; len]);
        let id = assert_df_clear(&sent[0]);
        assert!(res == Ok(UdpSent::Submitted(28 + len)) && sent.len() == 1 && id != 0 && !seen.contains(&id) && u16::from_be_bytes([sent[0][6], sent[0][7]]) & 0x3fff == 0);
        seen.push(id);
    }
    admin_set_route(&mut a, MDL + 2, route, apol(false, None));
    let (r, s) = udp_whole(&mut a, MDL + 3, flow, &[4; 1000]);
    assert!(r == Ok(UdpSent::Submitted(1028)) && s[0][6] & 0x40 != 0 && &s[0][4..6] == &[0, 0]);
}

#[test]
fn disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments() {
    let (frag, mut a, (local, remote)) = (UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) }, udp_side(9980), addresses(false));
    let defaulted = open_udp(&mut a, local, Some(SocketAddr::new(remote.ip(), 7)), 0);
    let default_route = udp_route(&mut a, defaulted);
    let def = a.0.paths().route(default_route).unwrap();
    let nb_route = a.0.add_route(path::Route { destination: path::IpPrefix::new("203.0.113.0".parse().unwrap(), 24).unwrap(), ..def }).unwrap();
    let neighbor = open_udp(&mut a, local, Some(SocketAddr::new("203.0.113.7".parse().unwrap(), 7)), 0);
    assert_eq!(udp_route(&mut a, neighbor), nb_route);
    let mut now = 10;
    for (dis_r, (off, on)) in [(default_route, (defaulted, neighbor)), (nb_route, (neighbor, defaulted))] {
        admin_set_route(&mut a, now, dis_r, apol(true, None));
        let ((r1, s1), (r2, s2)) = (udp_dgram_sub(&mut a, now + 1, off, None, Some(frag), &[6; 1500]), udp_dgram_sub(&mut a, now + 2, on, None, Some(frag), &[7; 3000]));
        let id = r1.unwrap().identification;
        assert!(s1.len() >= 3 && s1.iter().all(|p| p.len() <= 576 && Some(u32::from(assert_df_clear(p))) == id) && r2.unwrap().identification.is_some() && s2.len() > 1 && s2.iter().all(|p| p.len() <= 1280 && p[6] & 0x40 != 0 && ntcp_ip_common::checksum(&p[..20]) == 0));
        admin_set_route(&mut a, now + 3, dis_r, apol(false, None)); now += 10;
    }
}
