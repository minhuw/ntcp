use super::*;
use crate::test_support::{addresses, ip_meta, make_endpoint, seg_hdr};

fn endpoint(v6: bool, units: u64) -> (Endpoint, ListenerId, Tuple) {
    let mut cfg = EndpointConfig { max_connections: 16, max_listeners: 2, ..Default::default() };
    cfg.connection.timebase.units_per_second = units;
    let (mut e, (remote, local)) = (make_endpoint(cfg, 42, 0), addresses(v6, 40000));
    e.enable_fast_open().unwrap(); let l = e.listen(local, 16).unwrap(); e.set_listener_fast_open(l, 1).unwrap();
    (e, l, Tuple { local, remote })
}
fn input(e: &mut Endpoint, now: u64, t: Tuple, seq: u32, ack: u32, flags: u8, auth: bool) {
    let (ip, mut opts, mut bytes) = (ip_meta(t.remote.ip(), t.local.ip()), [1; 12], [0; 128]);
    opts[..2].copy_from_slice(&[34, 10]);
    opts[2..10].copy_from_slice(crate::fast_open::issue(&[42; 32], t.local.ip(), t.remote.ip(), now / e.fast_open_lifetime()).as_bytes());
    let len = wire::encode(ip, seg_hdr(t.remote.port(), t.local.port(), seq, ack, flags, 8192), if auth { &opts } else { &[] }, if flags == wire::SYN { b"early" } else { b"" }, &mut bytes).unwrap();
    e.input(now, ip, &bytes[..len]).unwrap();
}
fn rst(e: &mut Endpoint, now: u64, t: Tuple, seq: u32) { input(e, now, t, seq, 0, wire::RST, false); }
fn syn(e: &mut Endpoint, now: u64, t: Tuple) -> ConnectionId {
    input(e, now, t, 100, 0, wire::SYN, true);
    e.id(e.slots.iter().position(|s| s.as_ref().is_some_and(|s| s.connection.tuple() == t && s.connection.state() != State::Closed)).unwrap())
}
fn next_t(mut t: Tuple) -> Tuple { t.remote.set_port(t.remote.port() + 1); t }
fn debt(e: &mut Endpoint, l: ListenerId) -> usize { e.listeners[l.slot].as_mut().unwrap().reset_debt(e.now) }
fn is_early(e: &Endpoint, id: ConnectionId) -> bool { e.slots[id.slot].as_ref().unwrap().connection.fast_open_early }
fn syn_early(e: &mut Endpoint, now: u64, t: Tuple) -> bool { let id = syn(e, now, t); is_early(e, id) }
fn has_owner(e: &Endpoint, id: ConnectionId) -> bool { e.slots[id.slot].as_ref().unwrap().fast_open_owner.is_some() }

#[test]
fn recent_reset_fallback_charge_isolation_saturation_and_cookie() {
    for v6 in [false, true] { for units in [1_000_000, 1_000_000_000] { for accept_first in [false, true] {
        let (mut e, l, tuple) = endpoint(v6, units); let (base, child) = (e.buffer_bytes(), syn(&mut e, 0, tuple));
        if accept_first { assert_eq!(e.accept(l).unwrap(), child); }
        rst(&mut e, 10, tuple, 106); assert!(debt(&mut e, l) == 1 && !has_owner(&e, child));
        rst(&mut e, 11, tuple, 106); e.refresh(child.slot); assert_eq!(debt(&mut e, l), 1);
        if !accept_first { assert_eq!(e.accept(l).unwrap(), child); }
        let mut bytes = [0; 8];
        assert!(e.read_terminal(child, &mut bytes).unwrap() == 5 && &bytes[..5] == b"early" && e.read(child, &mut bytes) == Err(Error::InvalidState.into()));
        e.release(child).unwrap(); let expiry = 10 + 60 * units;
        for (now, port) in [(12, 40001), (expiry - 1, 40002), (expiry, 40003)] {
            for limit in [0, 2, 1] { e.set_listener_fast_open(l, limit).unwrap(); }
            let mut t = tuple; t.remote.set_port(port); let id = syn(&mut e, now, t); assert_eq!(is_early(&e, id), now == expiry);
            if now < expiry { assert!(e.accept(l).is_err() && e.readable_bytes(id).unwrap() == 0); }
            else { assert_eq!((e.accept(l).unwrap(), e.readable_bytes(id).unwrap()), (id, 5)); }
        }
        assert!(debt(&mut e, l) == 0 && (base..=e.config.max_buffer_bytes).contains(&e.buffer_bytes()));
    } } }

    for cause in 0..5 {
        let (mut e, l, tuple) = endpoint(false, 1_000_000); e.set_listener_fast_open(l, 2).unwrap();
        let first = syn(&mut e, 0, tuple); rst(&mut e, 1, tuple, 106); assert_eq!(debt(&mut e, l), 1);
        let other = next_t(tuple);
        let second = if cause == 4 { input(&mut e, 2, other, 100, 0, wire::SYN, false); e.id(e.slots.iter().position(|s| s.as_ref().is_some_and(|s| s.connection.tuple() == other)).unwrap()) } else { syn(&mut e, 2, other) };
        match cause {
            0 => { rst(&mut e, 3, other, 107); rst(&mut e, 4, other, 999_999); assert_eq!(e.state(second).unwrap(), State::SynReceived); e.abort(second).unwrap(); }
            1 => e.abort(second).unwrap(),
            2 => { e.close(second).unwrap(); e.abort(second).unwrap(); e.release(second).unwrap(); }
            3 => {
                let mut bytes = [0; 2048];
                let ack = (0..8).find_map(|_| { let tx = e.poll_transmit(2, &mut bytes, 16).unwrap().packet?; (tx.connection == Some(second)).then(|| wire::parse(tx.ip, &bytes[..tx.len]).unwrap().header.sequence.wrapping_add(1)) }).unwrap();
                input(&mut e, 3, other, 106, ack, wire::ACK, false); assert_eq!(e.state(second).unwrap(), State::Established); rst(&mut e, 4, other, 106);
            }
            _ => rst(&mut e, 3, other, 101),
        }
        assert!(debt(&mut e, l) == 1 && !has_owner(&e, first) && syn_early(&mut e, 5, next_t(other)));
    }

    let (mut e, l, tuple) = endpoint(false, 1_000_000); e.set_listener_fast_open(l, 2).unwrap();
    let (first, other) = (syn(&mut e, 0, tuple), next_t(tuple)); assert_eq!(e.accept(l).unwrap(), first); syn(&mut e, 0, other);
    rst(&mut e, 10, tuple, 106); rst(&mut e, 20, other, 106);
    assert_eq!((debt(&mut e, l), e.listeners[l.slot].as_ref().unwrap().reset_debt_expiry), (2, Some(60_000_020)));
    assert!(!syn_early(&mut e, 60_000_010, next_t(other)));

    let mut iso = tuple; iso.local.set_port(8081);
    let sep = e.listen(iso.local, 8).unwrap(); e.set_listener_fast_open(sep, 1).unwrap();
    let old = syn(&mut e, 60_000_011, iso); assert_eq!(e.accept(sep).unwrap(), old); e.close_listener(sep).unwrap(); e.cleanup_one();
    let repl = e.listen(iso.local, 8).unwrap(); assert!(repl.slot == sep.slot && repl.generation != sep.generation);
    e.set_listener_fast_open(repl, 1).unwrap(); rst(&mut e, 60_000_012, iso, 106);
    assert!(debt(&mut e, repl) == 0 && syn_early(&mut e, 60_000_013, next_t(iso)));
    let slot = e.listeners[repl.slot].as_mut().unwrap(); (slot.reset_debt, slot.reset_debt_expiry) = (e.config.max_connections, Some(120_000_000));
    rst(&mut e, 60_000_014, next_t(iso), 106);
    assert!(debt(&mut e, repl) == e.config.max_connections && e.set_listener_fast_open(repl, e.config.max_connections + 1) == Err(Error::InvalidArgument.into()) && debt(&mut e, l) == 2);

    for cause in 0..3 {
        let (mut e, l, tuple) = endpoint(false, 1_000_000); e.enable_output_reservations().unwrap(); let child = syn(&mut e, 0, tuple);
        match cause {
            0 => { e.set_application_timeout(child, Some(100_000)).unwrap(); e.on_timeout(100_000, 64).unwrap(); }
            1 => e.abort(child).unwrap(),
            _ => { let att = e.poll_reserved_transmit(0, &mut [0; 2048], 64).unwrap().1.unwrap(); assert!(e.abandon_transmit(att).unwrap() && !e.abandon_transmit(att).unwrap()); }
        }
        let now = e.now;
        assert!(debt(&mut e, l) == 0 && syn_early(&mut e, now, next_t(tuple)));
    }

    let (mut e, l, tuple) = endpoint(false, 1_000_000); syn(&mut e, 0, tuple); rst(&mut e, 1, tuple, 106);
    let (tuple, mut bytes) = (next_t(tuple), [0; 2048]); let ip = ip_meta(tuple.remote.ip(), tuple.local.ip());
    let len = wire::encode(ip, seg_hdr(tuple.remote.port(), tuple.local.port(), 100, 0, wire::SYN, 8192), &[34, 2, 1, 1], b"early", &mut bytes).unwrap();
    e.input(2, ip, &bytes[..len]).unwrap();
    let resp = (0..8).filter_map(|_| {
        let tx = e.poll_transmit(2, &mut bytes, 16).unwrap().packet?; let pkt = wire::parse(tx.ip, &bytes[..tx.len]).unwrap();
        (pkt.header.destination_port == tuple.remote.port()).then(|| { assert!(pkt.header.acknowledgment == 101 && !pkt.options.fast_open.unwrap().as_bytes().is_empty()); pkt.header.sequence.wrapping_add(1) })
    }).last().unwrap();
    input(&mut e, 3, tuple, 101, resp, wire::ACK, false); let (first, ord) = (e.accept(l).unwrap(), e.accept(l).unwrap());
    assert_eq!((e.state(first).unwrap(), e.state(ord).unwrap(), e.readable_bytes(ord).unwrap(), debt(&mut e, l)), (State::Closed, State::Established, 0, 1));
}
