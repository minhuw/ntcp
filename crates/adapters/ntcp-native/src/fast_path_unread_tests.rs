// Connections that stay on the fast path while the application is behind: window updates after
// reads.
use super::*;
use crate::test_support::{BUDGET, FastPathHarness, Stepped, make_pattern, read_all_frames};

/// (ACK number, payload length) of the frames the server sent and the client has not taken.
fn sent_by_server(h: &FastPathHarness) -> Vec<(u32, usize)> {
    h.to_client
        .borrow()
        .iter()
        .map(|f| {
            let tcp = &f[34..];
            let ip_len = usize::from(u16::from_be_bytes([f[16], f[17]]));
            (u32::from_be_bytes(tcp[8..12].try_into().unwrap()), ip_len - 20 - usize::from(tcp[12] >> 4) * 4)
        })
        .collect()
}

fn exits(h: &FastPathHarness) -> u64 { h.server.fast_path_stats().total_exits() }

/// The windows, in octets, of the frames the server sent and the client has not taken.
fn windows_sent_by_server(h: &FastPathHarness) -> Vec<u32> {
    let shift = h.server.transport_info(h.s).unwrap().receive_window_scale;
    let field = |f: &Vec<u8>| u32::from(u16::from_be_bytes([f[34 + 14], f[34 + 15]]));
    h.to_client.borrow().iter().map(|f| field(f) << shift).collect()
}

/// A pair whose client has filled the server's 16 KiB window; the server holds it unread and fast,
/// and has said so. Returns the octets the client has sent so far.
fn pair_with_closed_window(port: u16) -> (FastPathHarness, Vec<u8>) {
    let mut h = FastPathHarness::graduated(
        |_| {},
        |cfg| {
            cfg.tcp.connection.receive_capacity = 16_384;
            cfg.tcp.connection.receive_capacity_max = 0;
        },
        false,
        port,
    );
    let data = make_pattern(40_000, 7, 3);
    assert_eq!(h.client.try_write(h.c, &data, WriteOptions::default()).unwrap().accepted, data.len());
    for _ in 0..40 {
        let now = h.tick(100);
        h.client.push_step(h.c, now);
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
    }
    let now = h.now;
    h.client.drive_step(now, BUDGET);
    assert!(h.server_fast_ok() && h.to_client.borrow().is_empty() && h.to_server.borrow().is_empty());
    assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
    (h, data)
}

#[test]
fn a_read_that_opens_the_window_sends_the_update() {
    for (i, frames) in [false, true].into_iter().enumerate() {
        let (mut h, data) = pair_with_closed_window(7320 + i as u16);
        let exits0 = exits(&h);
        let mut got = if frames { read_all_frames(&mut h.server, h.s) } else { h.read_server_str() };
        assert!(got.len() > 8_000 && got == data[..got.len()]);

        // The peer has data and waits for the window, so the update is due now, once.
        assert_eq!(h.server.next_deadline(), Some(h.now), "frames {frames}: the read opened the window and nobody says so");
        let now = h.now;
        h.server.drive_step(now, BUDGET);
        assert_eq!(windows_sent_by_server(&h), [16_384]);
        h.server.drive_step(now, BUDGET);
        assert_eq!(windows_sent_by_server(&h).len(), 1);
        assert!(h.server_fast_ok() && exits(&h) == exits0);

        // No persist timer is needed for the rest.
        for _ in 0..40 {
            h.step(100);
            got.extend(if frames { read_all_frames(&mut h.server, h.s) } else { h.read_server_str() });
        }
        assert!(got == data, "frames {frames}: {} of {}", got.len(), data.len());
        assert_eq!(exits(&h), exits0);
    }
}

#[test]
fn reads_update_the_window_only_when_they_double_it() {
    let (mut h, data) = pair_with_closed_window(7322);
    let (mut buf, mut got, mut updates) = ([0u8; 500], Vec::new(), Vec::new());
    while let Ok(n) = h.server.try_read_len(h.s, &mut buf) {
        got.extend_from_slice(&buf[..n]);
        let now = h.now;
        h.server.drive_step(now, BUDGET);
        updates.extend(windows_sent_by_server(&h));
        h.to_client.borrow_mut().clear();
    }
    assert!(got == data[..got.len()]);
    // Receiver silly window avoidance (RFC 9293, MUST-39).
    assert!(updates.len() >= 2 && updates[0] >= 1_448, "{updates:?}");
    assert!(updates.windows(2).all(|w| w[1] >= 2 * w[0]), "{updates:?}");
    assert!(updates.last().unwrap() * 2 > 16_384, "{updates:?}");
    assert!(h.server_fast_ok());
}

#[test]
fn a_reply_that_opens_the_window_makes_the_update_unnecessary() {
    let (mut h, _) = pair_with_closed_window(7323);
    h.read_server_str();
    let now = h.now;
    h.server.write_turn(h.s, b"reply", true, || now).unwrap();
    h.server.drive_step(now, BUDGET);
    h.server.drive_step(now, BUDGET);
    assert_eq!(windows_sent_by_server(&h), [16_384]);
    assert_eq!(sent_by_server(&h)[0].1, 5);
    assert!(h.server_fast_ok());
}
