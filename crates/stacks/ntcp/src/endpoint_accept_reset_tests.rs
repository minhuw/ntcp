// SPDX-License-Identifier: MIT
use super::*;
use crate::test_support::{addresses as ts_addresses, seg_hdr};
use core::net::SocketAddr;

struct Passive { e: Endpoint, l: ListenerId, local: SocketAddr, remote: SocketAddr }

impl Passive {
    fn new(v6: bool, backlog: usize, tfo: bool) -> Self {
        let (remote, local) = ts_addresses(v6, 40000);
        let mut e = ep(cfg_with(|c| { c.connection.timestamps = false; c.connection.delayed_ack_us = 0; }), 2);
        if tfo { e.enable_fast_open().unwrap(); }
        let l = e.listen(local, backlog).unwrap();
        if tfo { e.set_listener_fast_open(l, 1).unwrap(); }
        Self { e, l, local, remote }
    }
    fn tuple(&self, port: u16) -> Tuple { Tuple { local: self.local, remote: port_addr(self.remote, port) } }
    fn input(&mut self, now: u64, port: u16, seq: u32, ack: u32, flags: u8, opts: &[u8], data: &[u8]) -> Result<InputDisposition, EndpointError> {
        let ip = ip_meta(self.remote, self.local);
        self.e.input(now, ip, &enc(ip, seg_hdr(port, self.local.port(), seq, ack, flags, 8192), opts, data))
    }
    fn connect(&mut self, port: u16, now: u64, complete: bool, tfo: bool, data: &[u8]) -> ConnectionId {
        let opts = if tfo { &[34, 10, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 1, 1][..] } else { &[] };
        self.input(now, port, 100, 0, wire::SYN, opts, &[]).unwrap();
        let child = self.e.connection_id(self.tuple(port)).unwrap();
        let reply = packets(&mut self.e, now).iter().find_map(|p| { let h = hdr(p); (h.destination_port == port && h.flags & wire::SYN != 0).then_some(h) }).unwrap();
        assert_eq!((reply.acknowledgment, self.e.state(child).unwrap()), (101, State::SynReceived));
        if complete { self.input(now, port, 101, reply.sequence.wrapping_add(1), wire::ACK, &[], data).unwrap(); assert_eq!(self.e.state(child).unwrap(), State::Established); }
        child
    }
    fn reset(&mut self, port: u16, now: u64, size: usize) { self.input(now, port, 101 + size as u32, 0, wire::RST, &[], &[]).unwrap(); }
}

#[test]
fn accept_takes_the_oldest_whoever_left_before() {
    let half_open = [40002, 40004];
    for leaving in 40000..=40005 {
        let mut p = Passive::new(false, 8, false);
        let mut waiting = Vec::new();
        let mut remaining = Vec::new();
        for port in 40000..=40005 {
            let complete = !half_open.contains(&port);
            let id = p.connect(port, 0, complete, false, &[]);
            if port == leaving { continue; }
            if complete { waiting.push(id); } else { remaining.push(id); }
        }
        let id = p.e.connection_id(p.tuple(leaving)).unwrap();
        p.reset(leaving, 1, 0);
        if !half_open.contains(&leaving) { p.e.release(id).unwrap(); }
        packets(&mut p.e, 1);

        let mut waiting = waiting.into_iter();
        loop {
            // The children's places are 0, 1, 2 and so on: none is missing, none is taken twice.
            let mut places: Vec<_> = p.e.slots.iter().flatten().filter(|slot| slot.listener == Some(p.l)).map(|slot| slot.child_at).collect();
            places.sort_unstable();
            assert!(places.iter().copied().eq(0..(waiting.len() + remaining.len()) as u32));
            let Some(expected) = waiting.next() else { break };
            assert_eq!(p.e.accept(p.l).unwrap(), expected);
        }
        assert_eq!(p.e.accept(p.l), Err(Error::WouldBlock.into()));
    }
}

#[test]
fn accept_queue_reset_preserves_terminal_data_backlog_close_and_reservations() {
    for v6 in [false, true] {
        for tfo in [false, true] { for size in [0, 10] { for accept_first in [false, true] {
            let mut p = Passive::new(v6, 2, tfo); let (base, child) = (p.e.buffer_bytes(), p.connect(40000, 0, true, tfo, &vec![7; size]));
            assert_eq!((p.e.listener_queue_info(p.l).unwrap().0, p.e.next_event()), (1, Some(Event::Acceptable(p.l))));
            if accept_first { assert_eq!(p.e.accept(p.l).unwrap(), child); }
            p.reset(40000, 1, size);
            assert_eq!((p.e.state(child).unwrap(), p.e.close_reason(child).unwrap(), p.e.listener_queue_info(p.l).unwrap().0), (State::Closed, Some(CloseReason::Reset), usize::from(!accept_first)));
            if !accept_first { assert_eq!(p.e.accept(p.l).unwrap(), child); }
            let (info, mut bytes) = (p.e.transport_info(child).unwrap(), [0; 32]);
            assert!(!info.syn_data_acked && !info.syn_data_fully_acked && (p.e.terminal_readable_bytes(child).unwrap(), p.e.read(child, &mut bytes), p.e.read_terminal(child, &mut bytes).unwrap()) == (size, Err(Error::InvalidState.into()), size));
            assert!(&bytes[..size] == &vec![7; size][..] && p.e.read_terminal(child, &mut bytes).unwrap() == 0);
            p.e.release(child).unwrap(); packets(&mut p.e, 2); assert!(!p.e.connection_exists(child) && p.e.buffer_bytes() == base);
        } } }

        let mut p = Passive::new(v6, 1, false);
        let first = p.connect(40000, 0, true, false, &[7; 10]); p.reset(40000, 1, 10);
        let second = p.connect(40001, 2, true, false, &[]); p.reset(40001, 3, 0);
        assert_eq!(p.e.listener_queue_info(p.l).unwrap(), (2, 1)); let retained = p.e.buffer_bytes();
        p.input(4, 40002, 100, 0, wire::SYN, &[], &[]).unwrap();
        assert!(p.e.connection_id(p.tuple(40002)).is_none() && p.e.buffer_bytes() == retained && p.e.accept(p.l).unwrap() == first);
        let repl = p.connect(40000, 5, true, false, &[]);
        assert!(repl != first && (p.e.connection_id(p.tuple(40000)), p.e.state(first).unwrap(), p.e.terminal_readable_bytes(first).unwrap()) == (Some(repl), State::Closed, 10));
        assert_eq!((p.e.accept(p.l).unwrap(), p.e.accept(p.l).unwrap(), p.e.accept(p.l)), (second, repl, Err(Error::WouldBlock.into())));
        for id in [first, second] { p.e.release(id).unwrap(); } packets(&mut p.e, 6);
        assert!(!p.e.connection_exists(first) && !p.e.connection_exists(second) && p.e.state(repl).unwrap() == State::Established);

        let mut p = Passive::new(v6, 2, false); let base = p.e.buffer_bytes();
        let first = p.connect(40000, 0, true, false, &[7; 10]); p.reset(40000, 1, 10);
        let second = p.connect(40001, 2, true, false, &[]); p.reset(40001, 3, 0);
        let old = p.l; p.e.close_listener(old).unwrap(); packets(&mut p.e, 4);
        assert!(!p.e.connection_exists(first) && !p.e.connection_exists(second) && (p.e.buffer_bytes(), p.e.accept(old)) == (base, Err(EndpointError::InvalidHandle)));
        p.l = p.e.listen(p.local, 2).unwrap(); assert_ne!(p.l, old);
        let child = p.connect(40000, 5, true, false, &[]); assert_eq!((p.e.next_event(), p.e.accept(p.l).unwrap()), (Some(Event::Acceptable(p.l)), child));

        for timeout in [false, true] {
            let mut p = Passive::new(v6, 2, false); let (base, child) = (p.e.buffer_bytes(), p.connect(40000, 0, false, false, &[]));
            assert_eq!(p.e.listener_queue_info(p.l).unwrap().0, 0);
            let now = if timeout { p.e.on_timeout(400_000_000, 64).unwrap(); 400_000_000 } else { p.reset(40000, 1, 0); 1 };
            packets(&mut p.e, now); assert!(!p.e.connection_exists(child) && (p.e.accept(p.l), p.e.next_event(), p.e.buffer_bytes()) == (Err(Error::WouldBlock.into()), None, base));
        }

        let mut p = Passive::new(v6, 2, false); p.e.enable_output_reservations().unwrap();
        let (child, mut bytes) = (p.connect(40000, 0, true, false, &[7; 10]), [0; 2048]);
        let (out, att) = p.e.poll_reserved_transmit(1, &mut bytes, 32).unwrap(); let att = att.unwrap();
        assert_eq!((out.packet.unwrap().connection, p.e.accept(p.l).unwrap(), p.input(2, 40000, 111, 0, wire::RST, &[], &[]), p.e.state(child).unwrap()), (Some(child), child, Err(EndpointError::OutputReserved), State::Established));
        assert!(p.e.reject_unsubmitted(att).unwrap());
        let retry = p.e.poll_reserved_transmit_for(3, child, &mut bytes, 32).unwrap().1.unwrap();
        assert!(!p.e.accept_transmit(4, att).unwrap() && p.e.accept_transmit(4, retry).unwrap());
        p.reset(40000, 5, 10); assert_eq!((p.e.state(child).unwrap(), p.e.read_terminal(child, &mut bytes).unwrap()), (State::Closed, 10));
    }
}
