// SPDX-License-Identifier: GPL-2.0-or-later
use crate::runtime::unsupported_option as unsupported;
use crate::*;
use ntcp::State;
const TCP_INFO_SIZE: usize = 280;

#[cfg(test)]
pub(crate) fn transport_option(info: ntcp::TransportInfo, option: i32) -> Result<Vec<u8>> {
    transport_option_prefix(info, option, TCP_INFO_SIZE)
}

pub(crate) fn transport_option_prefix(
    info: ntcp::TransportInfo,
    option: i32,
    requested: usize,
) -> Result<Vec<u8>> {
    if option == 2 {
        return Ok(Vec::new()); // Reno/NewReno have no CC-specific data.
    }
    if option != 1 {
        return Err(unsupported("transport option"));
    }
    if info.send_window_scale > 14 || info.receive_window_scale > 14 || info.mss == 0 {
        return Err(EIO);
    }
    let mut bytes = vec![0; TCP_INFO_SIZE];
    let mut put = |off: usize, val: u64| {
        bytes[off..off + 4].copy_from_slice(&(val.min(u32::MAX as u64) as u32).to_ne_bytes());
    };
    let available = if !info.ledger_valid { 24 } else if !info.delivered_segments_valid { 192 } else { TCP_INFO_SIZE };
    if info.delivered_segments_valid {
        put(192, info.delivered_segments);
    }
    for (off, val) in [
        (8, info.rto_us), (16, info.mss as u64), (20, info.received_mss as u64),
        (24, info.unacked as u64), (28, info.sacked as u64), (32, info.lost as u64),
        (36, info.retransmitted as u64), (52, info.last_data_recv_ms as u64),
        (68, info.rtt_us.unwrap_or(0)), (72, info.rttvar_us),
        (76, (info.ssthresh / info.mss) as u64), (80, (info.cwnd / info.mss) as u64),
        (84, u64::from(info.advertised_mss)), (88, info.reordering as u64),
        (100, info.total_retrans), (144, info.notsent_bytes as u64),
        (148, info.min_rtt_us.unwrap_or(u64::from(u32::MAX))), (220, info.reordering_events),
    ] {
        put(off, val);
    }
    for (off, val) in [(168, info.busy_time_us), (176, info.rwnd_limited_us), (184, info.sndbuf_limited_us)] {
        bytes[off..off + 8].copy_from_slice(&val.to_ne_bytes());
    }
    bytes[3] = info.resource_probes.min(u32::from(u8::MAX)) as u8;
    bytes[4] = info.rto_backoff.min(u32::from(u8::MAX)) as u8;
    bytes[5] = u8::from(info.timestamps_negotiated)
        | (u8::from(info.sack_negotiated) << 1)
        | (u8::from(info.window_scaling_negotiated) << 2)
        | (u8::from(info.ecn_negotiated) << 3)
        | (u8::from(info.syn_data_fully_acked) << 5);
    if info.window_scaling_negotiated {
        bytes[6] = info.send_window_scale | (info.receive_window_scale << 4);
    }
    bytes[0] = match info.state {
        State::Established => 1, State::SynSent => 2, State::SynReceived => 3,
        State::FinWait1 => 4, State::FinWait2 => 5, State::TimeWait => 6,
        State::Closed => 7, State::CloseWait => 8, State::LastAck => 9, State::Closing => 11,
    };
    bytes[1] = if info.loss { 4 } else if info.recovery { 3 } else if info.ecn_response { 2 }
        else if info.ledger_valid && info.sacked > 0 { 1 } else { 0 };
    bytes.truncate(requested.min(available));
    Ok(bytes)
}

pub(crate) fn idle_transport_option(
    listener: Option<(usize, usize)>,
    option: i32,
    requested: usize,
) -> Result<Vec<u8>> {
    if option == 2 {
        return Ok(Vec::new());
    }
    if option != 1 {
        return Err(unsupported("transport option"));
    }
    let mut bytes = vec![0; TCP_INFO_SIZE];
    bytes[0] = if listener.is_some() { 10 } else { 7 };
    if let Some((pending, backlog)) = listener {
        bytes[24..28].copy_from_slice(&(pending.min(u32::MAX as usize) as u32).to_ne_bytes());
        bytes[28..32].copy_from_slice(&(backlog.min(u32::MAX as usize) as u32).to_ne_bytes());
    } else {
        bytes[148..152].copy_from_slice(&u32::MAX.to_ne_bytes());
    }
    bytes.truncate(requested.min(TCP_INFO_SIZE));
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u32_at(b: &[u8], off: usize) -> u32 { u32::from_ne_bytes(b[off..off + 4].try_into().unwrap()) }
    fn u64_at(b: &[u8], off: usize) -> u64 { u64::from_ne_bytes(b[off..off + 8].try_into().unwrap()) }

    #[test]
    fn tcp_info_fields_ca_states_truncation_validation_and_idle() {
        let mut ep = ntcp::Endpoint::new(ntcp::EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        let id = ep.connect(0, "192.0.2.1:40000".parse().unwrap(), "192.0.2.2:8080".parse().unwrap()).unwrap();
        let mut info = ep.transport_info(id).unwrap();
        info.state = State::Established;
        (info.mss, info.received_mss, info.advertised_mss) = (1460, 1440, 1460);
        (info.rto_us, info.rtt_us, info.min_rtt_us, info.rttvar_us) = (250_000, Some(12_000), Some(10_000), 3_000);
        (info.cwnd, info.ssthresh, info.unacked, info.sacked, info.lost) = (10 * 1460, 20 * 1460, 4, 1, 2);
        (info.retransmitted, info.total_retrans, info.reordering, info.reordering_events) = (1, 7, 5, 2);
        (info.last_data_recv_ms, info.notsent_bytes, info.delivered_segments) = (42, 900, 99);
        (info.busy_time_us, info.rwnd_limited_us, info.sndbuf_limited_us) = (111_000, 22_000, 33_000);
        (info.delivered_segments_valid, info.ledger_valid, info.resource_probes, info.rto_backoff) = (true, true, 3, 2);
        (info.timestamps_negotiated, info.sack_negotiated, info.window_scaling_negotiated, info.ecn_negotiated, info.syn_data_fully_acked) =
            (true, true, true, true, true);
        (info.send_window_scale, info.receive_window_scale) = (7, 10);

        let b = transport_option(info, 1).unwrap();
        assert_eq!(b.len(), TCP_INFO_SIZE);
        assert_eq!((b[0], b[1], b[3], b[4], b[5], b[6]), (1, 1, 3, 2, 0b10_1111, 7 | (10 << 4)));
        assert_eq!((u32_at(&b, 8), u32_at(&b, 16), u32_at(&b, 20), u32_at(&b, 84)), (250_000, 1460, 1440, 1460));
        assert_eq!((u32_at(&b, 24), u32_at(&b, 28), u32_at(&b, 32), u32_at(&b, 36)), (4, 1, 2, 1));
        assert_eq!((u32_at(&b, 52), u32_at(&b, 68), u32_at(&b, 72)), (42, 12_000, 3_000));
        assert_eq!((u32_at(&b, 76), u32_at(&b, 80), u32_at(&b, 88), u32_at(&b, 100)), (20, 10, 5, 7));
        assert_eq!((u32_at(&b, 144), u32_at(&b, 148), u32_at(&b, 192), u32_at(&b, 220)), (900, 10_000, 99, 2));
        assert_eq!((u64_at(&b, 168), u64_at(&b, 176), u64_at(&b, 184)), (111_000, 22_000, 33_000));

        let mut ca = info;
        ca.ecn_response = true; assert_eq!(transport_option(ca, 1).unwrap()[1], 2);
        ca.recovery = true; assert_eq!(transport_option(ca, 1).unwrap()[1], 3);
        ca.loss = true; assert_eq!(transport_option(ca, 1).unwrap()[1], 4);

        let mut short = info;
        short.delivered_segments_valid = false; assert_eq!(transport_option(short, 1).unwrap().len(), 192);
        short.ledger_valid = false; assert_eq!(transport_option(short, 1).unwrap().len(), 24);
        let unsupported = if cfg!(feature = "packet-test") { ENOSYS } else { EOPNOTSUPP };
        assert!(transport_option(info, 2).unwrap().is_empty());
        assert_eq!(transport_option(info, 99), Err(unsupported));
        let (mut bad, mut bad_ws) = (info, info);
        (bad.mss, bad_ws.send_window_scale) = (0, 15);
        assert_eq!((transport_option(bad, 1), transport_option(bad_ws, 1)), (Err(EIO), Err(EIO)));

        for listener in [None, Some((0, 16)), Some((usize::MAX, usize::MAX))] {
            let bytes = idle_transport_option(listener, 1, usize::MAX).unwrap();
            assert_eq!((bytes.len(), u32_at(&bytes, 148), u32_at(&bytes, 220)),
                (TCP_INFO_SIZE, if listener.is_some() { 0 } else { u32::MAX }, 0));
            if let Some((pending, backlog)) = listener {
                assert_eq!((u32_at(&bytes, 24), u32_at(&bytes, 28)),
                    (pending.min(u32::MAX as usize) as u32, backlog.min(u32::MAX as usize) as u32));
            }
            assert_eq!(idle_transport_option(listener, 1, 32).unwrap(), bytes[..32]);
        }
        assert!(idle_transport_option(None, 2, 16).unwrap().is_empty());
        assert_eq!(idle_transport_option(None, 3, 16), Err(unsupported));
    }
}
