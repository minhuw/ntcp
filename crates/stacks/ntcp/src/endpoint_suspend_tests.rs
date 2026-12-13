extern crate std;
use super::*;
use crate::test_support::{addr4, deliver_packets, drain_endpoint, establish_endpoints_on, exchange_endpoints};
use crate::{CloseReason, TimestampGranularity as Tg};

const MS_TICK: u64 = 1_000;
const DAY: u64 = 86_400_000_000;
const START: u64 = 10_000_000;
const WRITE: &[u8] = b"after the suspend";

fn cfg(gran: Tg) -> EndpointConfig {
    let mut c = EndpointConfig { max_connections: 8, max_listeners: 2, ..Default::default() };
    (c.connection.timestamps, c.connection.timestamp_granularity, c.connection.nagle) = (true, gran, false); c
}
struct Pair { a: Endpoint, b: Endpoint, l: ListenerId, client: ConnectionId, server: ConnectionId }
impl Pair {
    fn new(gran: Tg) -> Self {
        let c = cfg(gran);
        let (a, b, l, client, server) = establish_endpoints_on(c.clone(), c, addr4(1, 40000), addr4(2, 8080), START);
        assert_eq!(a.state(client).unwrap(), State::Established); Self { a, b, l, client, server }
    }
    fn suspend_to(&mut self, now: u64) { let s = now - self.a.now; self.a.resume(now, s).unwrap(); self.b.resume(now, s).unwrap(); }
    fn transfers(&mut self, now: u64) {
        assert_eq!((self.a.write(self.client, WRITE).unwrap(), self.b.write(self.server, WRITE).unwrap()), (WRITE.len(), WRITE.len()));
        exchange_endpoints(&mut self.a, &mut self.b, now); let mut out = [0; 64];
        assert_eq!((self.a.read(self.client, &mut out).unwrap(), self.b.read(self.server, &mut out).unwrap(), self.a.state(self.client).unwrap()), (WRITE.len(), WRITE.len(), State::Established));
    }
    fn new_conn(&mut self, now: u64) {
        let c = self.a.connect(now, addr4(1, 40001), addr4(2, 8080)).unwrap(); exchange_endpoints(&mut self.a, &mut self.b, now);
        assert_eq!(self.a.state(c).unwrap(), State::Established); self.b.accept(self.l).unwrap();
    }
    fn assert_timed_out(&mut self, now: u64) {
        assert!(self.a.state(self.client).unwrap() == State::Closed && self.a.close_reason(self.client) == Ok(Some(CloseReason::TimedOut)) && drain_endpoint(&mut self.a, now).is_empty());
    }
}

#[test]
fn suspend_wrap_validation_rtt_timers_reservations_and_time_wait() {
    use Tg::{Microseconds as Us, Milliseconds as Ms};
    for (gran, jump) in [(Ms, (1 << 31) * MS_TICK), (Us, (((24 * DAY >> 32) + 1) << 32) + (1 << 31)), (Us, 1 << 32)] {
        let mut p = Pair::new(gran); p.suspend_to(START + jump);
        assert_eq!(p.a.close_reason(p.client), Ok(None)); p.transfers(START + jump); p.new_conn(START + jump);
    }

    let (jump, mut p) = (1 << 31, Pair::new(Us)); let now = START + jump;
    p.a.resume(now, jump).unwrap(); p.assert_timed_out(now);
    assert!(matches!(p.a.next_event(), Some(Event::Connection(id, e)) if id == p.client && e.closed == Some(CloseReason::TimedOut)));
    p.a.on_timeout(now + 1, 8).unwrap(); p.b.resume(now, jump).unwrap(); p.b.abort(p.server).unwrap();
    exchange_endpoints(&mut p.a, &mut p.b, now + 1); p.new_conn(now + 1);

    let mut held = Pair::new(Us); held.a.resume(START + 24 * DAY, 24 * DAY).unwrap(); held.assert_timed_out(START + 24 * DAY);
    let mut exp = Pair::new(Us); exp.suspend_to(START + 24 * DAY + 1); exp.transfers(START + 24 * DAY + 1);
    let mut p = Pair::new(Us); p.a.resume(START + 1_800_000_000, 0).unwrap(); assert_eq!(p.a.state(p.client).unwrap(), State::Established);
    p.a.resume(START + 2_400_000_000, 600_000_000).unwrap(); p.assert_timed_out(START + 2_400_000_000);

    let mut c = cfg(Us); c.connection.timestamps = false;
    let (mut a, _, _, client, _) = establish_endpoints_on(c.clone(), c, addr4(1, 40000), addr4(2, 8080), START);
    a.resume(START + (1 << 31), 1 << 31).unwrap(); assert_eq!(a.state(client).unwrap(), State::Established);

    for (gran, tick) in [(Ms, MS_TICK), (Us, 1)] {
        let (half, mut p) = ((1 << 31) * tick, Pair::new(gran)); let rtt = p.a.transport_info(p.client).unwrap().rtt_us;
        assert_eq!((p.a.resume(START + half, 0), p.a.resume(START + 2 * half, half - tick), p.a.on_timeout(START + half, 8)), (Err(Error::AmbiguousTimeJump.into()), Err(Error::AmbiguousTimeJump.into()), Err(Error::AmbiguousTimeJump.into())));
        assert_eq!((p.a.now, p.a.state(p.client).unwrap(), p.a.transport_info(p.client).unwrap().rtt_us), (START, State::Established, rtt));
        p.a.resume(START + half, tick).unwrap();
    }
    let mut p = Pair::new(Ms);
    assert_eq!((p.a.resume(START - 1, 0), p.a.resume(START + 5, 6), p.a.now), (Err(Error::TimeWentBackwards.into()), Err(Error::InvalidArgument.into()), START));
    p.a.resume(START + 5, 5).unwrap(); p.a.resume(START + 5, 0).unwrap(); assert_eq!(p.a.now, START + 5);

    let mut p = Pair::new(Ms); let rtt = |p: &Pair| p.a.transport_info(p.client).unwrap().rtt_us;
    let (measured, sent) = (rtt(&p), START + 1_000); p.a.write(p.client, WRITE).unwrap();
    let (data, now) = (drain_endpoint(&mut p.a, sent), sent + 500_000); p.suspend_to(now); deliver_packets(&mut p.b, now, &data);
    let acked = now + 200_000; p.b.on_timeout(acked, 8).unwrap(); deliver_packets(&mut p.a, acked, &drain_endpoint(&mut p.b, acked));
    assert_eq!((rtt(&p), p.a.transport_info(p.client).unwrap().unacked), (measured, 0));
    let later = acked + 40_000; p.a.write(p.client, WRITE).unwrap(); deliver_packets(&mut p.b, later, &drain_endpoint(&mut p.a, acked));
    p.b.on_timeout(later + 200_000, 8).unwrap(); exchange_endpoints(&mut p.a, &mut p.b, later + 200_000);
    assert!(rtt(&p) != measured && p.b.read(p.server, &mut [0; 64]).unwrap() == 2 * WRITE.len());

    let mut p = Pair::new(Ms); p.a.write(p.client, WRITE).unwrap(); assert_eq!(drain_endpoint(&mut p.a, START).len(), 1);
    p.a.resume(START + 60_000_000, 60_000_000).unwrap(); p.a.on_timeout(START + 60_000_000, 8).unwrap();
    assert_eq!(drain_endpoint(&mut p.a, START + 60_000_000).len(), 1);

    let (mut p, mut bytes, now) = (Pair::new(Us), [0; 2048], START + (1 << 31));
    p.a.enable_output_reservations().unwrap(); p.a.write(p.client, WRITE).unwrap();
    let att = p.a.poll_reserved_transmit(START, &mut bytes, 16).unwrap().1.unwrap();
    p.a.resume(now, 1 << 31).unwrap(); assert_eq!(p.a.state(p.client).unwrap(), State::Established);
    p.a.accept_transmit(now, att).unwrap();
    assert!(p.a.poll_reserved_transmit(now, &mut bytes, 16).unwrap().0.packet.is_none() && p.a.next_deadline().is_some_and(|d| d <= now));
    p.a.on_timeout(now, 8).unwrap(); assert_eq!(p.a.close_reason(p.client), Ok(Some(CloseReason::TimedOut)));

    let mut p = Pair::new(Us); p.a.shutdown(p.client).unwrap(); exchange_endpoints(&mut p.a, &mut p.b, START);
    p.b.shutdown(p.server).unwrap(); exchange_endpoints(&mut p.a, &mut p.b, START); assert_eq!(p.a.state(p.client).unwrap(), State::TimeWait);
    p.a.resume(START + (1 << 31), 1 << 31).unwrap();
    assert!(p.a.state(p.client).unwrap() == State::Closed && p.a.close_reason(p.client) != Ok(Some(CloseReason::TimedOut)));
}
