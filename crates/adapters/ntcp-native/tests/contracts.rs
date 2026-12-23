//! What a caller that sleeps between its calls relies on.

mod common;

use common::*;
use ntcp_native::*;

// A pair without a timer armed: its deadlines are only those of work.
fn quiet_pair() -> (Pair, ConnId, ConnId) {
    let mut pair = Pair::with_cfg(|c| c.tcp.connection.tlp = false);
    let (client, server) = pair.connect_drained(true);
    pair.steps(400);
    assert!(pair.client.next_deadline().is_none() && pair.server.next_deadline().is_none());
    (pair, client, server)
}

#[test]
fn a_teardown_request_is_due_until_a_drive_has_looked_at_it() {
    for (abort, flag) in [(false, FIN), (true, RST)] {
        let (mut pair, client, _) = quiet_pair();
        if abort { pair.client.abort(client).unwrap() } else { pair.client.close(client).unwrap() }
        assert_eq!(pair.client.next_deadline(), Some(pair.now), "abort: {abort}");
        let first = pair.client.drive(pair.now, BUDGET).unwrap();
        assert!(pair.to_server.packets().iter().any(|p| tcp_flags(p) & flag != 0), "abort: {abort}");
        assert!(!first.more_work || !pair.client.drive(pair.now, BUDGET).unwrap().more_work);
        assert_ne!(pair.client.next_deadline(), Some(pair.now), "abort: {abort}");
    }

    let (mut pair, ..) = quiet_pair();
    pair.server.close_listener(pair.listener).unwrap();
    assert_eq!(pair.server.next_deadline(), Some(pair.now));
    assert!(!pair.server.drive(pair.now, BUDGET).unwrap().more_work && pair.server.next_deadline().is_none());
    pair.server.listen(PORT, 4).unwrap();
}
