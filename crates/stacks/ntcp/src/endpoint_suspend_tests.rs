extern crate std;
use super::*;
use crate::test_support::{addr4, drain_endpoint, establish_endpoints_on, exchange_endpoints, make_endpoint};
use crate::{CloseReason, TimestampGranularity};

const MS_TICK: u64 = 1_000;
const DAY: u64 = 86_400_000_000;
const START: u64 = 10_000_000;
const WRITE: &[u8] = b"after the suspend";

fn cfg(gran: TimestampGranularity) -> EndpointConfig {
    let mut c = EndpointConfig { max_connections: 8, max_listeners: 2, ..EndpointConfig::default() };
    (c.connection.timestamps, c.connection.timestamp_granularity, c.connection.nagle) = (true, gran, false);
    c
}

struct Pair { a: Endpoint, b: Endpoint, listener: ListenerId, client: ConnectionId, server: ConnectionId }

fn established(gran: TimestampGranularity) -> Pair {
    let c = cfg(gran);
    let (a, b, listener, client, server) = establish_endpoints_on(c.clone(), c, addr4(1, 40000), addr4(2, 8080), START);
    assert_eq!(a.state(client).unwrap(), State::Established);
    Pair { a, b, listener, client, server }
}

impl Pair {
    fn suspend_to(&mut self, now: u64) {
        let s = now - self.a.now;
        self.a.resume(now, s).unwrap();
        self.b.resume(now, s).unwrap();
    }
    fn transfers(&mut self, now: u64) {
        assert_eq!((self.a.write(self.client, WRITE).unwrap(), self.b.write(self.server, WRITE).unwrap()), (WRITE.len(), WRITE.len()));
        exchange_endpoints(&mut self.a, &mut self.b, now);
        let mut out = [0; 64];
        assert_eq!((self.a.read(self.client, &mut out).unwrap(), self.b.read(self.server, &mut out).unwrap(), self.a.state(self.client).unwrap()), (WRITE.len(), WRITE.len(), State::Established));
    }
    fn new_conn(&mut self, now: u64) {
        let c = self.a.connect(now, addr4(1, 40001), addr4(2, 8080)).unwrap();
        exchange_endpoints(&mut self.a, &mut self.b, now);
        assert_eq!(self.a.state(c).unwrap(), State::Established);
        self.b.accept(self.listener).unwrap();
    }
    fn assert_timed_out(&mut self, now: u64) {
        assert_eq!((self.a.state(self.client).unwrap(), self.a.close_reason(self.client)), (State::Closed, Ok(Some(CloseReason::TimedOut))));
        assert!(drain_endpoint(&mut self.a, now).is_empty());
    }
}

#[test]
fn suspend_timestamp_wrap_24_day_and_validation_boundaries() {
    // 2^31 ms (> 24 days), > 24 days us wrap, and 2^32 us wrap all continue.
    for (gran, jump) in [
        (TimestampGranularity::Milliseconds, (1 << 31) * MS_TICK),
        (TimestampGranularity::Microseconds, (((24 * DAY >> 32) + 1) << 32) + (1 << 31)),
        (TimestampGranularity::Microseconds, 1 << 32),
    ] {
        let mut p = established(gran);
        p.suspend_to(START + jump);
        assert_eq!(p.a.close_reason(p.client), Ok(None));
        p.transfers(START + jump);
        p.new_conn(START + jump);
    }

    // 2^31 us (~36 min) silently times out and leaves clock healthy.
    let (jump, mut p) = (1 << 31, established(TimestampGranularity::Microseconds));
    let now = START + jump;
    p.a.resume(now, jump).unwrap();
    p.assert_timed_out(now);
    assert!(matches!(p.a.next_event(), Some(Event::Connection(id, e)) if id == p.client && e.closed == Some(CloseReason::TimedOut)));
    p.a.on_timeout(now + 1, 8).unwrap(); p.b.resume(now, jump).unwrap(); p.b.abort(p.server).unwrap();
    exchange_endpoints(&mut p.a, &mut p.b, now + 1); p.new_conn(now + 1);

    // 24-day limit is inclusive; awake time before short suspend counts towards next TSval.
    let mut held = established(TimestampGranularity::Microseconds);
    held.a.resume(START + 24 * DAY, 24 * DAY).unwrap();
    held.assert_timed_out(START + 24 * DAY);
    let mut exp = established(TimestampGranularity::Microseconds);
    exp.suspend_to(START + 24 * DAY + 1); exp.transfers(START + 24 * DAY + 1);

    let mut p = established(TimestampGranularity::Microseconds);
    let (woke, now) = (START + 1_800_000_000, START + 2_400_000_000);
    p.a.resume(woke, 0).unwrap(); assert_eq!(p.a.state(p.client).unwrap(), State::Established);
    p.a.resume(now, 600_000_000).unwrap(); p.assert_timed_out(now);

    // Without timestamps, half-range jump continues.
    let mut c = cfg(TimestampGranularity::Microseconds); c.connection.timestamps = false;
    let (mut a, _, _, client, _) = establish_endpoints_on(c.clone(), c, addr4(1, 40000), addr4(2, 8080), START);
    a.resume(START + (1 << 31), 1 << 31).unwrap();
    assert_eq!(a.state(client).unwrap(), State::Established);

    // Unsubstantiated and inconsistent resume samples have no effect.
    for (gran, tick) in [(TimestampGranularity::Milliseconds, MS_TICK), (TimestampGranularity::Microseconds, 1)] {
        let (half, mut p) = ((1 << 31) * tick, established(gran));
        let rtt = p.a.transport_info(p.client).unwrap().rtt_us;
        assert_eq!(p.a.resume(START + half, 0), Err(Error::AmbiguousTimeJump.into()));
        assert_eq!(p.a.resume(START + 2 * half, half - tick), Err(Error::AmbiguousTimeJump.into()));
        assert_eq!(p.a.on_timeout(START + half, 8), Err(Error::AmbiguousTimeJump.into()));
        assert_eq!((p.a.now, p.a.state(p.client).unwrap(), p.a.transport_info(p.client).unwrap().rtt_us), (START, State::Established, rtt));
        p.a.resume(START + half, tick).unwrap();
    }
    let mut p = established(TimestampGranularity::Milliseconds);
    assert_eq!(p.a.resume(START - 1, 0), Err(Error::TimeWentBackwards.into()));
    assert_eq!(p.a.resume(START + 5, 6), Err(Error::InvalidArgument.into()));
    assert_eq!(p.a.now, START);
    p.a.resume(START + 5, 5).unwrap(); p.a.resume(START + 5, 0).unwrap();
    assert_eq!(p.a.now, START + 5);
}

#[test]
fn suspend_rtt_suppression_timers_reservations_and_time_wait() {
    let mut p = established(TimestampGranularity::Milliseconds);
    let rtt = |p: &Pair| p.a.transport_info(p.client).unwrap().rtt_us;
    let (measured, sent) = (rtt(&p), START + 1_000);
    p.a.write(p.client, WRITE).unwrap();
    let data = drain_endpoint(&mut p.a, sent);
    let now = sent + 500_000;
    p.suspend_to(now);
    for (tx, b) in data { p.b.input(now, tx.ip, &b).unwrap(); }
    let acked = now + 200_000;
    p.b.on_timeout(acked, 8).unwrap();
    for (tx, b) in drain_endpoint(&mut p.b, acked) { p.a.input(acked, tx.ip, &b).unwrap(); }
    assert_eq!((rtt(&p), p.a.transport_info(p.client).unwrap().unacked), (measured, 0));
    let later = acked + 40_000;
    p.a.write(p.client, WRITE).unwrap();
    for (tx, b) in drain_endpoint(&mut p.a, acked) { p.b.input(later, tx.ip, &b).unwrap(); }
    p.b.on_timeout(later + 200_000, 8).unwrap();
    exchange_endpoints(&mut p.a, &mut p.b, later + 200_000);
    assert!(rtt(&p) != measured && p.b.read(p.server, &mut [0; 64]).unwrap() == 2 * WRITE.len());

    let mut p = established(TimestampGranularity::Milliseconds);
    p.a.write(p.client, WRITE).unwrap(); assert_eq!(drain_endpoint(&mut p.a, START).len(), 1);
    p.a.resume(START + 60_000_000, 60_000_000).unwrap();
    p.a.on_timeout(START + 60_000_000, 8).unwrap();
    assert_eq!(drain_endpoint(&mut p.a, START + 60_000_000).len(), 1);

    // Reserved connection ends once reservation settles.
    let c = cfg(TimestampGranularity::Microseconds);
    let (mut a, mut b) = (make_endpoint(c.clone(), 1, START), make_endpoint(c, 2, START));
    a.enable_output_reservations().unwrap(); b.listen(addr4(2, 8080), 4).unwrap();
    let client = a.connect(START, addr4(1, 40000), addr4(2, 8080)).unwrap();
    let mut bytes = [0; 2048];
    for _ in 0..4 {
        let (out, att) = a.poll_reserved_transmit(START, &mut bytes, 16).unwrap();
        if let Some(pkt) = out.packet { a.accept_transmit(START, att.unwrap()).unwrap(); b.input(START, pkt.ip, &bytes[..pkt.len]).unwrap(); }
        for (tx, r) in drain_endpoint(&mut b, START) { a.input(START, tx.ip, &r).unwrap(); }
    }
    a.write(client, WRITE).unwrap();
    let att = a.poll_reserved_transmit(START, &mut bytes, 16).unwrap().1.unwrap();
    let now = START + (1 << 31);
    a.resume(now, 1 << 31).unwrap(); assert_eq!(a.state(client).unwrap(), State::Established);
    a.accept_transmit(now, att).unwrap();
    assert!(a.poll_reserved_transmit(now, &mut bytes, 16).unwrap().0.packet.is_none() && a.next_deadline().is_some_and(|d| d <= now));
    a.on_timeout(now, 8).unwrap();
    assert_eq!(a.close_reason(client), Ok(Some(CloseReason::TimedOut)));

    // TIME-WAIT expires across suspend without TimedOut close reason.
    let mut p = established(TimestampGranularity::Microseconds);
    p.a.shutdown(p.client).unwrap(); exchange_endpoints(&mut p.a, &mut p.b, START);
    p.b.shutdown(p.server).unwrap(); exchange_endpoints(&mut p.a, &mut p.b, START);
    assert_eq!(p.a.state(p.client).unwrap(), State::TimeWait);
    p.a.resume(START + (1 << 31), 1 << 31).unwrap();
    assert!(p.a.state(p.client).unwrap() == State::Closed && p.a.close_reason(p.client) != Ok(Some(CloseReason::TimedOut)));
}
