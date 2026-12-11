// SPDX-License-Identifier: GPL-2.0-or-later
use crate::runtime::unsupported_option as unsupported;
use crate::*;
use ntcp::State;
// Pinned stock _tcp_info is 280 bytes. Only the fields explicitly written
// below are supported; every other field is reserved zero, NOT a metric.
// Embedded-code assertions require the runner's field capability allowlist.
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
        return Ok(Vec::new());
    } // Reno/NewReno have no CC-specific data.
    if option != 1 {
        return Err(unsupported("transport option"));
    }
    let mut bytes = vec![0; TCP_INFO_SIZE];
    let mut put = |offset: usize, value: u64| {
        let value = value.min(u32::MAX as u64) as u32;
        bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    };
    let available = if !info.ledger_valid {
        24 // The first unavailable segment counter is tcpi_unacked.
    } else if !info.delivered_segments_valid {
        192
    } else {
        TCP_INFO_SIZE
    };
    if info.send_window_scale > 14 || info.receive_window_scale > 14 || info.mss == 0 {
        return Err(EIO);
    }
    if info.delivered_segments_valid {
        put(192, info.delivered_segments);
    }
    put(8, info.rto_us);
    put(16, info.mss as u64);
    put(20, info.received_mss as u64);
    put(24, info.unacked as u64);
    put(28, info.sacked as u64);
    put(32, info.lost as u64);
    put(36, info.retransmitted as u64);
    put(52, info.last_data_recv_ms as u64);
    put(144, info.notsent_bytes as u64);
    put(148, info.min_rtt_us.unwrap_or(u64::from(u32::MAX)));
    put(220, info.reordering_events);
    put(68, info.rtt_us.unwrap_or(0));
    put(72, info.rttvar_us);
    put(76, (info.ssthresh / info.mss) as u64);
    put(80, (info.cwnd / info.mss) as u64);
    put(84, u64::from(info.advertised_mss));
    put(88, info.reordering as u64);
    put(100, info.total_retrans);
    for (offset, value) in [
        (168, info.busy_time_us),
        (176, info.rwnd_limited_us),
        (184, info.sndbuf_limited_us),
    ] {
        bytes[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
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
        State::Established => 1,
        State::SynSent => 2,
        State::SynReceived => 3,
        State::FinWait1 => 4,
        State::FinWait2 => 5,
        State::TimeWait => 6,
        State::Closed => 7,
        State::CloseWait => 8,
        State::LastAck => 9,
        State::Closing => 11,
    };
    bytes[1] = if info.loss {
        4
    } else if info.recovery {
        3
    } else if info.ecn_response {
        2 // TCP_CA_CWR; loss/recovery supersede overlapping ECN epochs.
    } else if info.ledger_valid && info.sacked > 0 {
        1
    } else {
        0
    };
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
    bytes[0] = if listener.is_some() { 10 } else { 7 }; // LISTEN/CLOSE.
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

    fn u32_at(b: &[u8], off: usize) -> u32 {
        u32::from_ne_bytes(b[off..off + 4].try_into().unwrap())
    }
    fn u64_at(b: &[u8], off: usize) -> u64 {
        u64::from_ne_bytes(b[off..off + 8].try_into().unwrap())
    }
    fn sample_info() -> ntcp::TransportInfo {
        let mut ep = ntcp::Endpoint::new(ntcp::EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        let id = ep.connect(0, "192.0.2.1:40000".parse().unwrap(), "192.0.2.2:8080".parse().unwrap()).unwrap();
        let mut info = ep.transport_info(id).unwrap();
        info.state = State::Established;
        info.mss = 1460;
        info.received_mss = 1440;
        info.advertised_mss = 1460;
        info.rto_us = 250_000;
        info.rtt_us = Some(12_000);
        info.min_rtt_us = Some(10_000);
        info.rttvar_us = 3_000;
        info.cwnd = 10 * 1460;
        info.ssthresh = 20 * 1460;
        info.unacked = 4;
        info.sacked = 1;
        info.lost = 2;
        info.retransmitted = 1;
        info.total_retrans = 7;
        info.reordering = 5;
        info.reordering_events = 2;
        info.last_data_recv_ms = 42;
        info.notsent_bytes = 900;
        info.busy_time_us = 111_000;
        info.rwnd_limited_us = 22_000;
        info.sndbuf_limited_us = 33_000;
        info.delivered_segments = 99;
        info.delivered_segments_valid = true;
        info.ledger_valid = true;
        info.resource_probes = 3;
        info.rto_backoff = 2;
        info.timestamps_negotiated = true;
        info.sack_negotiated = true;
        info.window_scaling_negotiated = true;
        info.ecn_negotiated = true;
        info.syn_data_fully_acked = true;
        info.send_window_scale = 7;
        info.receive_window_scale = 10;
        info
    }

    #[test]
    fn tcp_info_fields_ca_states_truncation_and_validation() {
        let info = sample_info();
        let b = transport_option(info, 1).unwrap();
        assert_eq!(b.len(), TCP_INFO_SIZE);
        assert_eq!((b[0], b[1], b[3], b[4], b[5], b[6]), (1, 1, 3, 2, 0b10_1111, 7 | (10 << 4)));
        assert_eq!(u32_at(&b, 8), 250_000);
        assert_eq!((u32_at(&b, 16), u32_at(&b, 20), u32_at(&b, 84)), (1460, 1440, 1460));
        assert_eq!((u32_at(&b, 24), u32_at(&b, 28), u32_at(&b, 32), u32_at(&b, 36)), (4, 1, 2, 1));
        assert_eq!((u32_at(&b, 52), u32_at(&b, 68), u32_at(&b, 72)), (42, 12_000, 3_000));
        assert_eq!((u32_at(&b, 76), u32_at(&b, 80), u32_at(&b, 88), u32_at(&b, 100)), (20, 10, 5, 7));
        assert_eq!((u32_at(&b, 144), u32_at(&b, 148), u32_at(&b, 192), u32_at(&b, 220)), (900, 10_000, 99, 2));
        assert_eq!((u64_at(&b, 168), u64_at(&b, 176), u64_at(&b, 184)), (111_000, 22_000, 33_000));

        // CA state precedence: Loss(4) > Recovery(3) > CWR(2) > Disorder(1) > Open(0).
        let mut ca = info;
        ca.ecn_response = true;
        assert_eq!(transport_option(ca, 1).unwrap()[1], 2);
        ca.recovery = true;
        assert_eq!(transport_option(ca, 1).unwrap()[1], 3);
        ca.loss = true;
        assert_eq!(transport_option(ca, 1).unwrap()[1], 4);

        // Prefix truncation for unavailable delivered/ledger fields & option 2/invalid.
        let mut short = info;
        short.delivered_segments_valid = false;
        assert_eq!(transport_option(short, 1).unwrap().len(), 192);
        short.ledger_valid = false;
        assert_eq!(transport_option(short, 1).unwrap().len(), 24);
        let unsupported = if cfg!(feature = "packet-test") { ENOSYS } else { EOPNOTSUPP };
        assert!(transport_option(info, 2).unwrap().is_empty());
        assert_eq!(transport_option(info, 99), Err(unsupported));

        let mut bad = info;
        bad.mss = 0;
        assert_eq!(transport_option(bad, 1), Err(EIO));
        let mut bad_ws = info;
        bad_ws.send_window_scale = 15;
        assert_eq!(transport_option(bad_ws, 1), Err(EIO));
    }

    #[test]
    fn idle_minimum_rtt_distinguishes_unknown_from_listener_zero() {
        for listener in [None, Some((0, 16)), Some((usize::MAX, usize::MAX))] {
            let bytes = idle_transport_option(listener, 1, usize::MAX).unwrap();
            assert_eq!(bytes.len(), TCP_INFO_SIZE);
            assert_eq!(u32_at(&bytes, 148), if listener.is_some() { 0 } else { u32::MAX });
            assert_eq!(u32_at(&bytes, 220), 0);
            if let Some((pending, backlog)) = listener {
                assert_eq!(u32_at(&bytes, 24), pending.min(u32::MAX as usize) as u32);
                assert_eq!(u32_at(&bytes, 28), backlog.min(u32::MAX as usize) as u32);
            }
            assert_eq!(idle_transport_option(listener, 1, 32).unwrap(), bytes[..32]);
        }
        assert!(idle_transport_option(None, 2, 16).unwrap().is_empty());
        let unsupported = if cfg!(feature = "packet-test") { ENOSYS } else { EOPNOTSUPP };
        assert_eq!(idle_transport_option(None, 3, 16), Err(unsupported));
    }
}
