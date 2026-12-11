use super::common::{Side, ip_header_len, router_ptb, tcp_report};
use super::fanout::{Held, reserve};
use super::*;

fn cfg() -> EndpointConfig {
    let mut cfg = config(4);
    cfg.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
    cfg.connection.sack = true;
    cfg
}

fn payload(v6: bool, mtu: u32) -> usize { mtu as usize - if v6 { 40 } else { 20 } - 32 }
fn full(v6: bool) -> usize { payload(v6, 1500) }

fn connect(s: &mut Side, cfg: &EndpointConfig, port: u16, now: u64) -> ConnectionId {
    let v6 = s.0.paths().sources().next().is_some_and(|(_, a)| a.address().is_ipv6());
    let (local, remote) = addresses(v6);
    s.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), port), remote, options(cfg, 0), &mut s.0).unwrap()
}

pub(super) fn segment(wire: &[u8]) -> (u16, u32, usize, u8) {
    let t = &wire[ip_header_len(wire)..];
    (u16::from_be_bytes([t[0], t[1]]), u32::from_be_bytes(t[4..8].try_into().unwrap()), t.len() - usize::from(t[12] >> 4) * 4, t[13])
}

fn commit(s: &mut Side, attempt: TransmitAttempt, frame: &[u8], external: usize, now: u64) {
    let ctx = s.0.egress_context(&mut s.1, attempt).unwrap();
    let tkt = s.0.submission_ticket(&mut s.1, ctx).unwrap();
    assert!(s.0.submit(&mut s.1, now, tkt, ctx, frame, external, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
}

fn submit(s: &mut Side, id: ConnectionId, now: u64, mode: Held) -> Option<Vec<u8>> {
    let (attempt, frame, ext, wire) = reserve(s, id, now, mode)?;
    commit(s, attempt, &frame, ext, now);
    Some(wire)
}

fn deliver(to: &mut Side, now: u64, frames: &[Vec<u8>]) {
    for f in frames { input(&mut to.0, &mut to.1, to.2, now, f, 0); }
}

fn drain(s: &mut Side, now: u64) -> Vec<Vec<u8>> { std::iter::from_fn(|| emit(&mut s.0, &mut s.1, now)).collect() }

fn exchange(a: &mut Side, b: &mut Side, now: &mut u64) -> Vec<Vec<u8>> {
    let mut sent = Vec::new();
    for _ in 0..256 {
        *now += 10;
        let out = drain(a, *now);
        deliver(b, *now + 1, &out);
        let back = drain(b, *now + 2);
        deliver(a, *now + 3, &back);
        if out.is_empty() && back.is_empty() { return sent; }
        sent.extend(out);
    }
    panic!("wire exchange did not quiesce");
}

fn read_all(s: &mut Side, id: ConnectionId, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len + 1];
    let n = s.1.read(id, &mut bytes).unwrap();
    bytes.truncate(n);
    bytes
}

fn peer(b: &Side, local: SocketAddr, port: u16) -> ConnectionId {
    b.1.connection_id(Tuple { local: addresses(local.is_ipv6()).1, remote: SocketAddr::new(local.ip(), port) }).unwrap()
}

fn stream(len: usize, salt: u8) -> Vec<u8> { (0..len).map(|i| (i % 251) as u8 ^ salt).collect() }

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=Drop notification is distinct from path-change notification: Host::input_icmp correlates a validated PTB with committed submission evidence and hands it to the quoting connection at once (a report for an owner whose output is reserved is deferred with its normalized evidence and replayed when the reservation ends, without the possibly evicted ledger record), while the PMTU change reaches other users of the path only through Host::service_changes before their next output. Only bytes a PTB names are retransmitted: repair work is the quoted span's intersection with outstanding, unSACKed, never-retransmitted bytes, reclipped at selection, including non-head, partially acknowledged, wrapped and SACK-split ranges, and a PTB-caused MSS decrease no longer schedules a head retry. Dual-family Host tests repair exactly the quoted range of the quoted connection while an unquoted connection on the same path only adopts the budget and never retransmits; the isolated namespace tcp-staged case shows from captured packets that the first PTB-driven retransmission lies inside the quoted non-head range milliseconds after the real router PTB, while the head is unacknowledged.
//# It is important to understand that the notification of the packetization layer instances using the path about the change in the PMTU is distinct from the notification of a specific instance that a packet has been dropped. The latter should be done as soon as practical (i.e., asynchronously from the point of view of the packetization layer instance), while the former may be delayed until a packetization layer instance wants to create a packet. Retransmission should be done for only for those packets that are known to be dropped, as indicated by a Datagram Too Big message.
fn host_ptb_repairs_exact_quoted_range_of_the_quoted_connection_only() {
    for v6 in [false, true] {
        let cfg = cfg();
        let (local, remote) = addresses(v6);
        let (mut a, mut b) = (managed(local, 7000 + u64::from(v6), cfg.clone()), managed(remote, 7100 + u64::from(v6), cfg.clone()));
        b.1.listen(remote, 4).unwrap();
        let (flow_a, flow_b) = (connect(&mut a, &cfg, 1000, 0), connect(&mut a, &cfg, 1001, 0));
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let data = [stream(3 * full(v6), 0), stream(3 * full(v6), 0x5a)];
        a.1.write(flow_a, &data[0]).unwrap();
        a.1.write(flow_b, &data[1]).unwrap();
        now += 10;
        let mut sent = Vec::new();
        for id in [flow_a, flow_b] {
            while let Some(wire) = submit(&mut a, id, now, Held::Scalar) {
                assert_eq!(wire.len(), 1500);
                sent.push(wire);
            }
        }
        assert_eq!(sent.len(), 6);
        let quoted = sent.remove(1);
        let (_, start, len, _) = segment(&quoted);
        deliver(&mut b, now + 1, &sent);
        let held = drain(&mut b, now + 2);
        let mtu = if v6 { 1350 } else { 1100 };
        let (rep, pub_) = tcp_report(a.0.input_icmp(&mut a.1, a.2, now + 3, &router_ptb(&quoted, mtu), None).unwrap());
        assert!(matches!(rep, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })));
        assert_eq!((pub_, a.0.service_changes(&mut a.1, now + 3).unwrap().failed), (Some(path::EstimateChange::Decreased), 0));
        for id in [flow_a, flow_b] { assert_eq!(a.1.managed_path(id).unwrap().ordinary_ip_budget, mtu); }
        assert!(submit(&mut a, flow_b, now + 4, Held::Scalar).is_none());
        let first = submit(&mut a, flow_a, now + 4, Held::Scalar).unwrap();
        let prefix = payload(v6, mtu);
        assert_eq!(segment(&first), (1000, start, prefix, segment(&first).3));
        assert!(submit(&mut a, flow_a, now + 4, Held::Scalar).is_none());
        deliver(&mut b, now + 5, &[first]);
        deliver(&mut a, now + 6, &held);
        let acks = drain(&mut b, now + 7);
        deliver(&mut a, now + 8, &acks);
        let suffix = start.wrapping_add(prefix as u32);
        assert_eq!(a.1.send_progress(flow_a).unwrap().unacknowledged_sequence, suffix);
        let drops = a.0.drop_counts()[ntcp::DropReason::IcmpOutOfWindow];
        let late = a.0.input_icmp(&mut a.1, a.2, now + 9, &router_ptb(&quoted, if v6 { 1280 } else { 1006 }), None);
        assert_eq!(late, Ok(IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::OutOfWindow))));
        assert_eq!((a.0.drop_counts()[ntcp::DropReason::IcmpOutOfWindow], a.1.managed_path(flow_a).unwrap().ordinary_ip_budget), (drops + 1, mtu));
        let rest = submit(&mut a, flow_a, now + 10, Held::Scalar).unwrap();
        assert_eq!(segment(&rest), (1000, suffix, len - prefix, segment(&rest).3));
        assert!(submit(&mut a, flow_a, now + 10, Held::Scalar).is_none() && submit(&mut a, flow_b, now + 10, Held::Scalar).is_none());
        deliver(&mut b, now + 11, &[rest]);
        now += 20;
        assert!(exchange(&mut a, &mut b, &mut now).iter().all(|f| segment(f).2 == 0));
        for (port, (id, d)) in [(1000, (flow_a, &data[0])), (1001, (flow_b, &data[1]))] {
            let child = peer(&b, local, port);
            assert_eq!((&read_all(&mut b, child, d.len()), a.1.acknowledged(id).unwrap()), (d, d.len() as u64));
        }
        let info = a.1.transport_info(flow_b).unwrap();
        assert_eq!((info.lost, info.retransmitted, info.recovery), (0, 0, false));
    }
}

#[test]
fn deferred_report_replays_after_path_change_or_ack_rejection() {
    for v6 in [false, true] {
        let cfg = cfg();
        let (local, remote) = addresses(v6);
        let mtu = if v6 { 1350 } else { 1100 };
        for replace in [false, true] {
            let id_base = 7200 + u64::from(v6) * 2 + u64::from(replace);
            let (mut a, mut b) = (managed(local, id_base, cfg.clone()), managed(remote, id_base + 100, cfg.clone()));
            b.1.listen(remote, 4).unwrap();
            let id = connect(&mut a, &cfg, 1000, 0);
            let mut now = 0;
            pump(&mut a, &mut b, &mut now);
            let data = stream(4 * full(v6), 3);
            a.1.write(id, &data).unwrap();
            now += 10;
            let quoted = submit(&mut a, id, now, Held::Scalar).unwrap();
            let (_, start, len, _) = segment(&quoted);
            let (attempt, frame, ext, second) = reserve(&mut a, id, now, Held::Scalar).unwrap();
            let IcmpDispatch::Deferred(def) = a.0.input_icmp(&mut a.1, a.2, now + 1, &router_ptb(&quoted, mtu), None).unwrap() else { panic!("defer") };
            commit(&mut a, attempt, &frame, ext, now + 1);
            let mut rest = vec![second];
            while let Some(w) = submit(&mut a, id, now + 1, Held::Scalar) { rest.push(w); }
            assert_eq!(rest.len(), 3);
            let old = a.0.binding(id).unwrap().snapshot.path();
            if replace {
                a.0.rebind_dscp(&mut a.1, id, 8).unwrap();
                assert_ne!(a.0.binding(id).unwrap().snapshot.path(), old);
            }
            let (out, pub_) = tcp_report(a.0.replay_icmp(&mut a.1, def, now + 3).unwrap());
            let cur = a.1.path_mtu_info(id).unwrap().unwrap().current_mtu;
            let budget = if replace {
                assert_eq!((out, pub_, cur), (TcpReport::PacketTooBig(PmtuFeedback::Unchanged), None, 1500));
                if let Ok(s) = a.0.paths().path_snapshot(old) { assert_eq!(s.learned_mtu(), None); }
                1500
            } else {
                assert!(matches!(out, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && (pub_, cur) == (Some(path::EstimateChange::Decreased), mtu));
                mtu
            };
            let repair = submit(&mut a, id, now + 4, Held::Scalar).unwrap();
            let first = payload(v6, budget).min(len);
            assert_eq!(segment(&repair), (1000, start, first, segment(&repair).3));
            assert!(submit(&mut a, id, now + 4, Held::Scalar).is_none());
            deliver(&mut b, now + 5, &rest);
            deliver(&mut b, now + 5, &[repair]);
            let acks = drain(&mut b, now + 6);
            deliver(&mut a, now + 7, &acks);
            now += 10;
            assert_eq!(exchange(&mut a, &mut b, &mut now).iter().map(|f| segment(f).2).sum::<usize>(), len - first);
            let child = peer(&b, local, 1000);
            assert_eq!(read_all(&mut b, child, data.len()), data);
        }

        // Deferred report about data acknowledged meanwhile is rejected on replay.
        let (mut a, mut b) = (managed(local, 7300 + u64::from(v6), cfg.clone()), managed(remote, 7350 + u64::from(v6), cfg.clone()));
        b.1.listen(remote, 4).unwrap();
        let id = connect(&mut a, &cfg, 1000, 0);
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        a.1.write(id, &stream(2 * full(v6), 5)).unwrap();
        now += 10;
        let quoted = submit(&mut a, id, now, Held::Scalar).unwrap();
        let (attempt, frame, ext, second) = reserve(&mut a, id, now, Held::Scalar).unwrap();
        let IcmpDispatch::Deferred(def) = a.0.input_icmp(&mut a.1, a.2, now + 1, &router_ptb(&quoted, mtu), None).unwrap() else { panic!("defer") };
        commit(&mut a, attempt, &frame, ext, now + 1);
        deliver(&mut b, now + 2, &[quoted, second]);
        let acks = drain(&mut b, now + 3);
        deliver(&mut a, now + 4, &acks);
        assert_eq!(a.1.transport_info(id).unwrap().unacked, 0);
        let path = a.0.binding(id).unwrap().snapshot.path();
        assert_eq!(tcp_report(a.0.replay_icmp(&mut a.1, def, now + 5).unwrap()), (TcpReport::PacketTooBig(PmtuFeedback::Rejected), None));
        assert_eq!((a.1.path_mtu_info(id).unwrap().unwrap().current_mtu, a.0.paths().path_snapshot(path).unwrap().learned_mtu(), submit(&mut a, id, now + 5, Held::Scalar).is_none()), (1500, None, true));
    }
}

#[test]
fn host_reserved_ptb_repair_raced_by_decrease_is_one_physical_packet_in_restart() {
    use Held::*;
    for v6 in [false, true] {
        for mode in [Scalar, ZeroCopy, PartialGso] {
            let cfg = cfg();
            let (local, remote) = addresses(v6);
            let id_base = 7400 + u64::from(v6) * 4 + mode as u64;
            let mut a = managed_configured(local, id_base, cfg.clone(), mode == PartialGso, None);
            let mut b = managed(remote, id_base + 100, cfg.clone());
            b.1.listen(remote, 4).unwrap();
            let id = connect(&mut a, &cfg, 1000, 0);
            let mut now = 0;
            pump(&mut a, &mut b, &mut now);
            let data = stream(3 * full(v6), 9);
            if mode == ZeroCopy {
                a.1.enable_shared_output(4).unwrap();
                a.1.write_shared(id, ntcp::Payload::from_vec(data.clone()), false, true, None).unwrap();
            } else {
                a.1.write(id, &data).unwrap();
            }
            now += 10;
            let mut originals = Vec::new();
            while let Some((att, frame, ext, wire)) = reserve(&mut a, id, now, mode) {
                if originals.is_empty() { assert_eq!(a.1.transmit_segmentation(att).is_some(), mode == PartialGso); }
                commit(&mut a, att, &frame, ext, now);
                originals.push(wire);
            }
            assert_eq!(originals.len(), 3);
            let quoted = originals.remove(1);
            let (_, start, len, _) = segment(&quoted);
            deliver(&mut b, now + 1, &originals);
            let held_acks = drain(&mut b, now + 2);
            let mtu = if v6 { 1420 } else { 1300 };
            assert!(matches!(tcp_report(a.0.input_icmp(&mut a.1, a.2, now + 3, &router_ptb(&quoted, mtu), None).unwrap()).0, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })));
            let (held, frame, ext, wire) = reserve(&mut a, id, now + 4, mode).unwrap();
            assert_eq!(segment(&wire), (1000, start, payload(v6, mtu), segment(&wire).3));
            let ctx = a.0.egress_context(&mut a.1, held).unwrap();
            let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
            let link = a.0.binding(id).unwrap().snapshot.key().link();
            let racing = if v6 { 1300 } else { 1000 };
            a.0.set_link_mtu(link, racing).unwrap();
            assert_eq!(a.0.service_changes(&mut a.1, now + 4).unwrap().failed, 0);
            let mut calls = 0;
            let refused = a.0.submit(&mut a.1, now + 4, tkt, ctx, &frame, ext, |_| { calls += 1; BackendOutcome::Submitted }).unwrap_err();
            assert_eq!((refused.error, calls), (Error::Obsolete, 0));
            assert!(a.1.reject_unsubmitted(held).unwrap());
            a.0.cancel_submission(refused.ticket);
            let before = a.1.transport_info(id).unwrap();
            let prefix = submit(&mut a, id, now + 5, mode).unwrap();
            let first = payload(v6, racing);
            assert!(prefix.len() <= racing as usize && segment(&prefix) == (1000, start, first, segment(&prefix).3));
            assert!(!a.1.is_output_reserved(id) && reserve(&mut a, id, now + 5, mode).is_none());
            assert_eq!(a.1.transport_info(id).unwrap().retransmitted, before.retransmitted + 1);
            deliver(&mut b, now + 6, &[prefix]);
            deliver(&mut a, now + 7, &held_acks);
            let acks = drain(&mut b, now + 8);
            deliver(&mut a, now + 9, &acks);
            let suffix = start.wrapping_add(first as u32);
            assert_eq!(a.1.send_progress(id).unwrap().unacknowledged_sequence, suffix);

            let (held, frame, ext, wire) = reserve(&mut a, id, now + 10, mode).unwrap();
            assert_eq!(segment(&wire), (1000, suffix, len - first, segment(&wire).3));
            let ctx = a.0.egress_context(&mut a.1, held).unwrap();
            let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
            let smallest = if v6 { 1280 } else { 400 };
            a.0.set_link_mtu(link, smallest).unwrap();
            assert_eq!(a.0.service_changes(&mut a.1, now + 10).unwrap().failed, 0);
            let end = start.wrapping_add(len as u32);
            let (mut at, mut frags) = (suffix, 0);
            match a.0.submit(&mut a.1, now + 10, tkt, ctx, &frame, ext, |_| BackendOutcome::Submitted) {
                Err(refused) => {
                    assert_eq!(refused.error, Error::Obsolete);
                    assert!(a.1.reject_unsubmitted(held).unwrap());
                    a.0.cancel_submission(refused.ticket);
                }
                Ok(res) => {
                    assert!(v6 && res == Submission::Submitted && !a.1.is_output_reserved(id));
                    deliver(&mut b, now + 12, &[wire]);
                    (at, frags) = (end, 1);
                }
            }
            while at != end {
                let w = submit(&mut a, id, now + 11, mode).unwrap();
                let (_, seq, n, _) = segment(&w);
                assert!(w.len() <= smallest as usize && seq == at);
                at = at.wrapping_add(n as u32);
                frags += 1;
                assert_eq!(a.1.is_output_reserved(id), at != end);
                deliver(&mut b, now + 12, &[w]);
            }
            assert_eq!((frags > 1, reserve(&mut a, id, now + 12, mode).is_none()), (!v6, true));
            now += 20;
            assert!(exchange(&mut a, &mut b, &mut now).iter().all(|f| segment(f).2 == 0));
            let child = peer(&b, local, 1000);
            assert_eq!(read_all(&mut b, child, data.len()), data);
        }
    }
}
