use super::*;
use crate::test_support::{addresses, ip_meta, make_endpoint, seg_hdr};

fn endpoint(v6: bool, units: u64) -> (Endpoint, ListenerId, Tuple) {
    let mut cfg = EndpointConfig { max_connections: 16, max_listeners: 2, ..EndpointConfig::default() };
    cfg.connection.timebase.units_per_second = units;
    let mut e = make_endpoint(cfg, 42, 0);
    e.enable_fast_open().unwrap();
    let (remote, local) = addresses(v6, 40000);
    let listener = e.listen(local, 16).unwrap();
    e.set_listener_fast_open(listener, 1).unwrap();
    (e, listener, Tuple { local, remote })
}

fn input(e: &mut Endpoint, now: u64, tuple: Tuple, seq: u32, ack: u32, flags: u8, auth: bool) {
    let ip = ip_meta(tuple.remote.ip(), tuple.local.ip());
    let mut opts = [1; 12];
    opts[..2].copy_from_slice(&[34, 10]);
    opts[2..10].copy_from_slice(crate::fast_open::issue(&[42; 32], tuple.local.ip(), tuple.remote.ip(), now / e.fast_open_lifetime()).as_bytes());
    let mut bytes = [0; 128];
    let len = wire::encode(ip, seg_hdr(tuple.remote.port(), tuple.local.port(), seq, ack, flags, 8192), if auth { &opts } else { &[] }, if flags == wire::SYN { b"early" } else { b"" }, &mut bytes).unwrap();
    e.input(now, ip, &bytes[..len]).unwrap();
}

fn syn(e: &mut Endpoint, now: u64, tuple: Tuple) -> ConnectionId {
    input(e, now, tuple, 100, 0, wire::SYN, true);
    e.id(e.slots.iter().position(|s| s.as_ref().is_some_and(|s| s.connection.tuple() == tuple && s.connection.state() != State::Closed)).unwrap())
}

fn next_tuple(mut t: Tuple) -> Tuple { t.remote.set_port(t.remote.port() + 1); t }
fn debt(e: &mut Endpoint, l: ListenerId) -> usize { e.listeners[l.slot].as_mut().unwrap().reset_debt(e.now) }
fn is_early(e: &Endpoint, id: ConnectionId) -> bool { e.slots[id.slot].as_ref().unwrap().connection.fast_open_early }
fn has_owner(e: &Endpoint, id: ConnectionId) -> bool { e.slots[id.slot].as_ref().unwrap().fast_open_owner.is_some() }

#[test]
fn recent_reset_fallback_boundary_and_terminal_ownership() {
    for v6 in [false, true] {
        for units in [1_000_000, 1_000_000_000] {
            for accept_first in [false, true] {
                let (mut e, listener, tuple) = endpoint(v6, units);
                let baseline = e.buffer_bytes();
                let child = syn(&mut e, 0, tuple);
                if accept_first { assert_eq!(e.accept(listener).unwrap(), child); }
                input(&mut e, 10, tuple, 106, 0, wire::RST, false);
                assert!(debt(&mut e, listener) == 1 && !has_owner(&e, child));
                input(&mut e, 11, tuple, 106, 0, wire::RST, false);
                e.refresh(child.slot);
                assert_eq!(debt(&mut e, listener), 1);
                if !accept_first { assert_eq!(e.accept(listener).unwrap(), child); }
                let mut bytes = [0; 8];
                assert!(e.read_terminal(child, &mut bytes).unwrap() == 5 && &bytes[..5] == b"early" && e.read(child, &mut bytes) == Err(Error::InvalidState.into()));
                e.release(child).unwrap();
                let expiry = 10 + 60 * units;
                for (now, port) in [(12, 40001), (expiry - 1, 40002), (expiry, 40003)] {
                    for limit in [0, 2, 1] { e.set_listener_fast_open(listener, limit).unwrap(); }
                    let mut t = tuple; t.remote.set_port(port);
                    let id = syn(&mut e, now, t);
                    assert_eq!(is_early(&e, id), now == expiry);
                    if now < expiry { assert!(e.accept(listener).is_err() && e.readable_bytes(id).unwrap() == 0); }
                    else { assert_eq!((e.accept(listener).unwrap(), e.readable_bytes(id).unwrap()), (id, 5)); }
                }
                assert!(debt(&mut e, listener) == 0 && (baseline..=e.config.max_buffer_bytes).contains(&e.buffer_bytes()));
            }
        }
    }
}

#[test]
fn only_valid_pending_remote_reset_charges_and_batch_isolation_and_cookie() {
    for cause in 0..5 {
        let (mut e, listener, tuple) = endpoint(false, 1_000_000);
        e.set_listener_fast_open(listener, 2).unwrap();
        let first = syn(&mut e, 0, tuple);
        input(&mut e, 1, tuple, 106, 0, wire::RST, false);
        assert_eq!(debt(&mut e, listener), 1);
        let other = next_tuple(tuple);
        let second = if cause == 4 {
            input(&mut e, 2, other, 100, 0, wire::SYN, false);
            e.id(e.slots.iter().position(|s| s.as_ref().is_some_and(|s| s.connection.tuple() == other)).unwrap())
        } else { syn(&mut e, 2, other) };
        match cause {
            0 => {
                input(&mut e, 3, other, 107, 0, wire::RST, false);
                input(&mut e, 4, other, 999_999, 0, wire::RST, false);
                assert_eq!(e.state(second).unwrap(), State::SynReceived);
                e.abort(second).unwrap();
            }
            1 => e.abort(second).unwrap(),
            2 => { e.close(second).unwrap(); e.abort(second).unwrap(); e.release(second).unwrap(); }
            3 => {
                let mut bytes = [0; 2048];
                let ack = (0..8).find_map(|_| {
                    let tx = e.poll_transmit(2, &mut bytes, 16).unwrap().packet?;
                    (tx.connection == Some(second)).then(|| wire::parse(tx.ip, &bytes[..tx.len]).unwrap().header.sequence.wrapping_add(1))
                }).unwrap();
                input(&mut e, 3, other, 106, ack, wire::ACK, false);
                assert_eq!(e.state(second).unwrap(), State::Established);
                input(&mut e, 4, other, 106, 0, wire::RST, false);
            }
            _ => input(&mut e, 3, other, 101, 0, wire::RST, false),
        }
        assert!(debt(&mut e, listener) == 1 && !has_owner(&e, first));
        let third = syn(&mut e, 5, next_tuple(other));
        assert!(is_early(&e, third));
    }

    // Batch extension, isolation, generation reuse, saturation.
    let (mut e, listener, tuple) = endpoint(false, 1_000_000);
    e.set_listener_fast_open(listener, 2).unwrap();
    let first = syn(&mut e, 0, tuple); assert_eq!(e.accept(listener).unwrap(), first);
    let other = next_tuple(tuple); syn(&mut e, 0, other);
    input(&mut e, 10, tuple, 106, 0, wire::RST, false);
    input(&mut e, 20, other, 106, 0, wire::RST, false);
    assert_eq!((debt(&mut e, listener), e.listeners[listener.slot].as_ref().unwrap().reset_debt_expiry), (2, Some(60_000_020)));
    let fb = syn(&mut e, 60_000_010, next_tuple(other));
    assert!(!is_early(&e, fb));

    let mut iso = tuple; iso.local.set_port(8081);
    let sep = e.listen(iso.local, 8).unwrap(); e.set_listener_fast_open(sep, 1).unwrap();
    let old = syn(&mut e, 60_000_011, iso); assert_eq!(e.accept(sep).unwrap(), old);
    e.close_listener(sep).unwrap(); e.cleanup_one();
    let repl = e.listen(iso.local, 8).unwrap();
    assert!(repl.slot == sep.slot && repl.generation != sep.generation);
    e.set_listener_fast_open(repl, 1).unwrap();
    input(&mut e, 60_000_012, iso, 106, 0, wire::RST, false);
    assert_eq!(debt(&mut e, repl), 0);
    let fresh = syn(&mut e, 60_000_013, next_tuple(iso));
    assert!(is_early(&e, fresh));

    let slot = e.listeners[repl.slot].as_mut().unwrap();
    (slot.reset_debt, slot.reset_debt_expiry) = (e.config.max_connections, Some(120_000_000));
    input(&mut e, 60_000_014, next_tuple(iso), 106, 0, wire::RST, false);
    assert!(debt(&mut e, repl) == e.config.max_connections && e.set_listener_fast_open(repl, e.config.max_connections + 1) == Err(Error::InvalidArgument.into()) && debt(&mut e, listener) == 2);

    // Local termination and stale attempt never charge debt.
    for cause in 0..3 {
        let (mut e, listener, tuple) = endpoint(false, 1_000_000);
        e.enable_output_reservations().unwrap();
        let child = syn(&mut e, 0, tuple);
        match cause {
            0 => { e.set_application_timeout(child, Some(100_000)).unwrap(); e.on_timeout(100_000, 64).unwrap(); }
            1 => e.abort(child).unwrap(),
            _ => {
                let att = e.poll_reserved_transmit(0, &mut [0; 2048], 64).unwrap().1.unwrap();
                assert!(e.abandon_transmit(att).unwrap() && !e.abandon_transmit(att).unwrap());
            }
        }
        assert_eq!(debt(&mut e, listener), 0);
        let now = e.now;
        let next = syn(&mut e, now, next_tuple(tuple));
        assert!(is_early(&e, next));
    }

    // Reset debt does not prevent cookie issuance or ordinary handshake.
    let (mut e, listener, tuple) = endpoint(false, 1_000_000);
    syn(&mut e, 0, tuple); input(&mut e, 1, tuple, 106, 0, wire::RST, false);
    let tuple = next_tuple(tuple);
    let ip = ip_meta(tuple.remote.ip(), tuple.local.ip());
    let mut bytes = [0; 2048];
    let len = wire::encode(ip, seg_hdr(tuple.remote.port(), tuple.local.port(), 100, 0, wire::SYN, 8192), &[34, 2, 1, 1], b"early", &mut bytes).unwrap();
    e.input(2, ip, &bytes[..len]).unwrap();
    let resp = (0..8).filter_map(|_| {
        let tx = e.poll_transmit(2, &mut bytes, 16).unwrap().packet?;
        let pkt = wire::parse(tx.ip, &bytes[..tx.len]).unwrap();
        (pkt.header.destination_port == tuple.remote.port()).then(|| {
            assert!(pkt.header.acknowledgment == 101 && !pkt.options.fast_open.unwrap().as_bytes().is_empty());
            pkt.header.sequence.wrapping_add(1)
        })
    }).last().unwrap();
    input(&mut e, 3, tuple, 101, resp, wire::ACK, false);
    let (first, ord) = (e.accept(listener).unwrap(), e.accept(listener).unwrap());
    assert_eq!((e.state(first).unwrap(), e.state(ord).unwrap(), e.readable_bytes(ord).unwrap(), debt(&mut e, listener)), (State::Closed, State::Established, 0, 1));
}
