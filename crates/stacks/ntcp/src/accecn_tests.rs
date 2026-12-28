extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::{
    BatchSegment, CongestionAlgorithm, ConnectionConfig, ConnectionId, Endpoint, EndpointConfig,
    Error, FastPathGraduateRejectReason, GsoLimits, InitialWindow, IpMetadata,
    RxPacketMetadata, TransmitGroupLimits, Tuple,
    connection::Connection,
    test_support::receipt_for,
    wire::{self, ACCECN0_KIND, ACCECN1_KIND, ACK, AccEcnOption, AccEcnOrder, CWR, ECE, FIN, Header, Options, SYN},
};

fn tuple() -> Tuple {
    Tuple {
        local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)), 40000),
        remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)), 8080),
    }
}

fn reverse(t: Tuple) -> Tuple {
    Tuple { local: t.remote, remote: t.local }
}

fn ip_of(t: Tuple) -> IpMetadata {
    IpMetadata { source: t.local.ip(), destination: t.remote.ip() }
}

fn accecn_cfg() -> ConnectionConfig {
    ConnectionConfig {
        mss: 1000,
        nagle: false,
        delayed_ack_us: 0,
        ecn: true,
        ecn_initiate: true,
        accecn: true,
        sack: true,
        timestamps: false,
        initial_window: InitialWindow::Iw10,
        ..ConnectionConfig::default()
    }
}

fn tx_conn(c: &mut Connection, now: u64) -> Option<(Vec<u8>, u8)> {
    let mut out = vec![0u8; 2048];
    let n = c.transmit(now, &mut out).unwrap()?;
    out.truncate(n);
    Some((out, c.last_output_ecn()))
}

fn rx_conn(c: &mut Connection, ip: IpMetadata, now: u64, tc: u8, bytes: &[u8]) {
    let seg = wire::parse(ip, bytes).unwrap();
    c.input_with_traffic_class(now, tc, &seg).unwrap();
}

fn raw_seg(ip: IpMetadata, header: Header, opts: &Options, payload: &[u8]) -> Vec<u8> {
    let mut raw_opts = [0u8; 40];
    let olen = wire::write_options(opts, &mut raw_opts);
    let mut out = vec![0u8; 20 + olen + payload.len()];
    let n = wire::encode(ip, header, &raw_opts[..olen], payload, &mut out).unwrap();
    out.truncate(n);
    out
}

fn handshake_conns(
    cli_cfg: ConnectionConfig,
    srv_cfg: ConnectionConfig,
    syn_tc: u8,
    synack_tc: u8,
) -> (Connection, Connection, Vec<u8>, Vec<u8>, Vec<u8>) {
    let t = tuple();
    let mut cli = Connection::active(t, cli_cfg, 1000, 1).unwrap();
    let (syn, syn_ecn) = tx_conn(&mut cli, 1).unwrap();
    assert_eq!(syn_ecn, 0, "SYN must be Not-ECT");
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
    let mut srv = Connection::passive_with_tc(reverse(t), srv_cfg, 5000, 2, &syn_seg, syn_tc).unwrap();
    let (synack, synack_ecn) = tx_conn(&mut srv, 2).unwrap();
    assert_eq!(synack_ecn, 0, "SYN-ACK must be Not-ECT");
    rx_conn(&mut cli, ip_of(reverse(t)), 3, synack_tc, &synack);
    let (ack3, ack3_ecn) = tx_conn(&mut cli, 3).unwrap();
    assert_eq!(ack3_ecn, 0, "3rd-leg pure ACK must be Not-ECT");
    rx_conn(&mut srv, ip_of(t), 4, 0, &ack3);
    (cli, srv, syn, synack, ack3)
}

/// Deliver a post-handshake server pure ACK to `cli` so `cli` confirms the server received its
/// 3rd-leg ACK (`peer_established == true`) and does not need to repeat the handshake AccECN
/// option on its first data segment when a test fixture expects exact MSS-aligned segments.
fn confirm_peer_established(cli: &mut Connection, srv_seq: u32, cli_ack: u32) {
    let t = tuple();
    let mut h = Header {
        source_port: t.remote.port(),
        destination_port: t.local.port(),
        sequence: srv_seq,
        acknowledgment: cli_ack,
        flags: ACK,
        ae: false,
        window: 65_535,
        urgent_pointer: 0,
    };
    h.set_ace(5);
    let pkt = raw_seg(ip_of(reverse(t)), h, &Options::default(), &[]);
    rx_conn(cli, ip_of(reverse(t)), 5, 0, &pkt);
}

fn handshake_conns_confirmed(
    cli_cfg: ConnectionConfig,
    srv_cfg: ConnectionConfig,
    syn_tc: u8,
    synack_tc: u8,
) -> (Connection, Connection, Vec<u8>, Vec<u8>, Vec<u8>) {
    let (mut cli, srv, syn, synack, ack3) = handshake_conns(cli_cfg, srv_cfg, syn_tc, synack_tc);
    confirm_peer_established(&mut cli, 5001, 1001);
    (cli, srv, syn, synack, ack3)
}

#[test]
fn config_validation_rejects_accecn_without_ecn() {
    let mut bad = ConnectionConfig::default();
    bad.ecn = false;
    bad.accecn = true;
    assert_eq!(bad.validate(true), Err(Error::InvalidArgument));
    assert_eq!(bad.validate(false), Err(Error::InvalidArgument));

    let ep_cfg = EndpointConfig { connection: bad, ..EndpointConfig::default() };
    assert!(ep_cfg.validate().is_err());

    // AccECN passive (ecn=true, ecn_initiate=false, accecn=true) and active are both valid.
    for init in [false, true] {
        let ok = ConnectionConfig { ecn: true, ecn_initiate: init, accecn: true, ..ConnectionConfig::default() };
        assert!(ok.validate(true).is_ok());
        assert!(EndpointConfig { connection: ok, ..EndpointConfig::default() }.validate().is_ok());
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
//= type=test
//# During the TCP three-way handshake at the start of a connection, to
//# request more Accurate ECN feedback the TCP Client (host A) MUST set
//# the TCP flags (AE,CWR,ECE) = (1,1,1) in the initial SYN segment.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
//= type=test
//# If a TCP Server (host B) that is AccECN-enabled receives a SYN with
//# the above three flags set, it MUST set both its half-connections into
//# AccECN mode.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
//= type=test
//# Then it MUST set the AE, CWR, and ECE TCP flags on the
//# SYN/ACK to the combination in the top block of Table 2 that feeds
//# back the IP-ECN field that arrived on the SYN.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
//= type=test
//# This applies whether
//# or not the Server itself supports setting the IP-ECN field on a SYN
//# or SYN/ACK (see Section 2.5 for rationale).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
//= type=test
//# The TCP
//# Server MUST NOT set one of these four combinations of flags on the
//# SYN/ACK unless the preceding SYN requested support for AccECN as
//# above.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
//= type=test
//# Once a TCP Client (A) has sent the above SYN to declare that it
//# supports AccECN, and once it has received the above SYN/ACK segment
//# that confirms that the TCP Server supports AccECN, the TCP Client
//# MUST set both its half-connections into AccECN mode.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.2
//= type=test
//# Therefore,
//# as soon as an AccECN-capable TCP Client (A) receives the SYN/ACK
//# shown, it MUST set both its half-connections into the feedback
//# mode shown in the rightmost column.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.2
//= type=test
//# When an AccECN-enabled TCP Server (B) receives a SYN with
//# (AE,CWR,ECE) = (0,1,1), it MUST do one of the following:

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.2
//= type=test
//# When an AccECN-enabled TCP Server (B) receives a SYN with
//# (AE,CWR,ECE) = (0,0,0), it MUST set both its half-connections
//# into the Not ECN feedback mode, return a SYN/ACK with
//# (AE,CWR,ECE) = (0,0,0) as shown, and continue with ECN disabled.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.2
//= type=test
//# Such broken
//# TCP Servers (B) cannot support ECN; so as soon as an AccECN-
//# capable TCP Client (A) receives such a broken SYN/ACK, it MUST
//# fall back to Not ECN mode for both its half-connections and
//# continue with ECN disabled.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.3
//= type=test
//# However, an AccECN Client
//# implementation MUST NOT send a SYN with any combination other than
//# the three listed.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.3
//= type=test
//# If a TCP Client sent a SYN requesting AccECN feedback with
//# (AE,CWR,ECE) = (1,1,1) and then receives a SYN/ACK with the currently
//# reserved combination (AE,CWR,ECE) = (1,0,1) but it does not have
//# logic specific to such a combination, the Client MUST enable AccECN
//# mode as if the SYN/ACK confirmed that the Server supported AccECN and
//# as if it fed back that the IP-ECN field on the SYN had arrived
//# unchanged.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.3
//= type=test
//# However, an AccECN Server implementation MUST NOT send a
//# SYN/ACK with this combination (AE,CWR,ECE) = (1,0,1).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST NOT set ECT if it is in Not ECN feedback mode.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  SHOULD set an ECT codepoint in the IP header of packets to
//# indicate to the network that the transport is capable and
//# willing to participate in ECN for this packet;

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST feed back the information in the IP-ECN field of incoming
//# packets using Accurate ECN feedback, as specified in
//# Section 3.2.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.1
//= type=test
//# When a host first enters AccECN mode, in its role as a Data Receiver, it initializes its counters to r.cep = 5, r.e0b = r.e1b = 1, and r.ceb = 0.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2
//= type=test
//# A host MUST NOT interpret the three flags as a
//# 3-bit ACE field on any segment with SYN=1 (whether ACK is 0 or 1), or
//# if AccECN negotiation is incomplete or has not succeeded.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
//= type=test
//# *  If a TCP Server in AccECN mode receives a CE mark in the IP-ECN
//# field of a SYN (SYN=1, ACK=0), it MUST NOT increment r.cep (it
//# remains at its initial value of 5).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.1
//= type=test
//# Note that, as specified in Section 3.2, any data on the SYN (SYN=1,
//# ACK=0) is not included in any of the byte counters held locally for
//# each ECN marking nor in an AccECN Option on the wire.

//= https://www.rfc-editor.org/rfc/rfc9768#section-4
//= type=test
//# [RFC8311] also strengthened the statement that
//# "ECT(0) SHOULD be used" to a "MUST" (see [RFC8311] for the
//# details).

#[test]
fn table2_syn_synack_negotiation_matrix_and_syn_ce_non_increment() {
    let t = tuple();

    // 1. AccECN Client SYN (0b111) -> AccECN Server replies exact Table 2 IP-ECN feedback.
    for (syn_ip_ecn, expected_synack_ace) in [(0u8, 0b010u8), (1, 0b011), (2, 0b100), (3, 0b110)] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        assert_eq!(syn_seg.header.ace(), 0b111);
        assert_eq!(syn_seg.options.accecn, None, "SYN must NEVER carry AccECN option");

        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, syn_ip_ecn).unwrap();
        let (synack, _) = tx_conn(&mut srv, 2).unwrap();
        let synack_seg = wire::parse(ip_of(reverse(t)), &synack).unwrap();
        assert_eq!(synack_seg.header.ace(), expected_synack_ace, "syn_ip_ecn={syn_ip_ecn}");
        assert!(srv.is_accecn());
        // RFC 9768 §3.2.1: Server receiving CE-marked SYN MUST NOT increment r_cep (stays 5).
        let (r_cep, s_cep, r_bytes, _) = srv.accecn_counters();
        assert_eq!((r_cep, s_cep, r_bytes), (5, 5, (1, 0, 1)), "SYN must not alter counters");
    }

    // 2. Server receiving CE-marked SYN WITH payload (e.g. TFO SYN data) MUST NOT increment r_cep
    //    or add SYN payload octets to byte counters.
    let mut syn_h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 100, acknowledgment: 0, flags: SYN | CWR | ECE, ae: true, window: 32768, urgent_pointer: 0,
    };
    let syn_data_bytes = raw_seg(ip_of(t), syn_h, &Options { mss: Some(1000), ..Options::default() }, b"early-tfo-payload");
    let syn_data_seg = wire::parse(ip_of(t), &syn_data_bytes).unwrap();
    let srv_tfo = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_data_seg, 3).unwrap();
    assert_eq!(srv_tfo.accecn_counters().0, 5, "CE on SYN with payload must not increment r_cep");
    assert_eq!(srv_tfo.accecn_counters().2, (1, 0, 1), "SYN payload must not increment byte counters");

    // 3. Fallback / interop matrix on Client (sent 0b111):
    //    - Server 0b001 -> Classic ECN (RFC 3168)
    //    - Server 0b000 -> Not ECN
    //    - Server 0b111 -> Broken middlebox echo -> Not ECN
    //    - Server 0b101 -> Reserved -> forward-compat AccECN
    for (srv_ace, exp_accecn, exp_ecn_send) in [
        (0b001u8, false, true),  // Classic ECN
        (0b000, false, false),   // Not ECN
        (0b111, false, false),   // Broken middlebox echo -> Not ECN
        (0b101, true, true),     // Reserved -> forward-compat AccECN
    ] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        assert_eq!(wire::parse(ip_of(t), &syn).unwrap().header.ace(), 0b111);

        let mut sa_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 32768, urgent_pointer: 0,
        };
        sa_h.set_ace(srv_ace);
        let sa = raw_seg(ip_of(reverse(t)), sa_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 2, 0, &sa);
        assert_eq!(cli.is_accecn(), exp_accecn, "srv_ace={srv_ace:#05b}");
        assert_eq!(cli.transport_info().ecn_negotiated, exp_ecn_send, "srv_ace={srv_ace:#05b}");

        // Flush 3rd-leg ACK, then send data and verify ECT(0) vs Not-ECT.
        let _ = tx_conn(&mut cli, 3);
        cli.write(b"hello").unwrap();
        let (data, data_ecn) = tx_conn(&mut cli, 4).unwrap();
        assert_eq!(data_ecn, if exp_ecn_send { 2 } else { 0 }, "srv_ace={srv_ace:#05b}");
        let dseg = wire::parse(ip_of(t), &data).unwrap();
        if exp_accecn {
            assert_eq!(dseg.header.ace(), 5, "initial post-handshake ACE=5");
        } else {
            assert!(!dseg.header.ae, "non-AccECN must never set AE");
        }
    }

    // 4. AccECN Server (both active & passive) receiving Classic ECN (0b011) replies 0b001;
    //    receiving Not-ECN (0b000) replies 0b000.
    for ecn_initiate in [false, true] {
        let srv_cfg = ConnectionConfig { ecn_initiate, ..accecn_cfg() };
        for (cli_ace, exp_reply_ace, exp_ecn_negotiated) in [(0b011u8, 0b001u8, true), (0b000, 0b000, false)] {
            syn_h.set_ace(cli_ace);
            let syn_raw = raw_seg(ip_of(t), syn_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
            let syn_seg = wire::parse(ip_of(t), &syn_raw).unwrap();
            let mut srv = Connection::passive_with_tc(reverse(t), srv_cfg.clone(), 5000, 2, &syn_seg, 0).unwrap();
            let (sa, _) = tx_conn(&mut srv, 2).unwrap();
            let sa_seg = wire::parse(ip_of(reverse(t)), &sa).unwrap();
            assert!(!srv.is_accecn());
            assert_eq!(sa_seg.header.ace(), exp_reply_ace, "init={ecn_initiate} cli_ace={cli_ace:#05b}");
            assert_eq!(sa_seg.options.accecn, None);
            assert_eq!(srv.transport_info().ecn_negotiated, exp_ecn_negotiated);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MAY not set ECT on any packet (for instance if it has reason to
//# believe such a packet would be blocked).

#[test]
fn bleaching_and_mangling_detection_disables_ecn_sending() {
    let t = tuple();

    // Case 1: Client sent Not-ECT (0) on SYN, SYN-ACK reports ECT(1) (0b011), ECT(0) (0b100), or CE (0b110)
    // -> mangling detected, ECN sending disabled while AccECN feedback stays active.
    for reported_ace in [0b011u8, 0b100, 0b110] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut cli, 1).unwrap();
        let mut sa_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 32768, urgent_pointer: 0,
        };
        sa_h.set_ace(reported_ace);
        let sa = raw_seg(ip_of(reverse(t)), sa_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 2, 0, &sa);
        assert!(cli.is_accecn() && cli.accecn_bleached());
        assert!(!cli.transport_info().ecn_negotiated, "bleaching must disable ECN sending");
        let _ = tx_conn(&mut cli, 3); // pure 3rd-leg ACK
        cli.write(b"payload").unwrap();
        let (pkt, ecn) = tx_conn(&mut cli, 4).unwrap();
        assert_eq!(ecn, 0, "mangled path must send Not-ECT data (reported_ace={reported_ace:#05b})");
        assert_eq!(wire::parse(ip_of(t), &pkt).unwrap().header.ace(), 5);
    }

    // Case 2: Client sent ECT(0) or ECT(1) on SYN and SYN-ACK reports Not-ECT (0b010) -> bleached.
    for sent_ect in [1u8, 2] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut cli, 1).unwrap();
        cli.accecn_set_syn_sent_ip_ecn_for_test(sent_ect);
        let mut sa_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 32768, urgent_pointer: 0,
        };
        sa_h.set_ace(0b010); // Not-ECT feedback -> bleached!
        let sa = raw_seg(ip_of(reverse(t)), sa_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 2, 0, &sa);
        assert!(cli.is_accecn() && cli.accecn_bleached());
        let _ = tx_conn(&mut cli, 3);
        cli.write(b"payload").unwrap();
        let (_, ecn) = tx_conn(&mut cli, 4).unwrap();
        assert_eq!(ecn, 0, "bleached ECT({sent_ect}) path must disable ECN sending");
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
//= type=test
//# If the TCP Client (A) in AccECN mode uses a pure ACK with no SACK
//# blocks to acknowledge the SYN/ACK, it MUST use the binary encoding in
//# Table 3 when writing the ACE field (which is the same as the encoding
//# used on the SYN/ACK in Table 2).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
//= type=test
//# If an AccECN TCP Client intends to acknowledge the SYN/ACK
//# with a packet that does not satisfy these conditions (e.g., it has
//# data to include on the ACK), it SHOULD first send a pure ACK that
//# does satisfy these conditions (see Section 5.2), so that it can feed
//# back which of the four values of the IP-ECN field arrived on the SYN/
//# ACK.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
//= type=test
//# The TCP Client MUST also use the handshake encoding for the pure ACK
//# of any retransmitted SYN/ACK that confirms that the TCP Server
//# supports AccECN.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
//= type=test
//# +==================+================+=====================+
//# | IP-ECN Codepoint | ACE on Pure    | r.cep of TCP Client |
//# | on SYN/ACK       | ACK of SYN/ACK | in AccECN Mode      |
//# +==================+================+=====================+
//# | Not-ECT          | 0b010          | 5                   |
//# +------------------+----------------+---------------------+
//# | ECT(1)           | 0b011          | 5                   |
//# +------------------+----------------+---------------------+
//# | ECT(0)           | 0b100          | 5                   |
//# +------------------+----------------+---------------------+
//# | CE               | 0b110          | 6                   |
//# +------------------+----------------+---------------------+
//#
//# Table 3: The Encoding of the ACE Field in the ACK of
//# the SYN-ACK to Reflect the SYN-ACK's IP-ECN Field

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
//= type=test
//# When an AccECN Server in SYN-RCVD state receives a pure ACK with
//# SYN=0 and no SACK blocks, it MUST infer the meaning of each possible
//# value of the ACE field from Table 4 instead of treating the ACE field
//# as a counter.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
//= type=test
//# As a result, an AccECN Server MUST set s.cep to the
//# respective value, also shown in Table 4.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
//= type=test
//# *  If a TCP Server in AccECN mode and in SYN-RCVD state receives CE
//# feedback in the TCP flags of a pure ACK with no SACK blocks, it
//# MUST increment s.cep (from 5 to 6).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
//= type=test
//# The TCP Server then triggers
//# the congestion control actions necessary to respond to the CE
//# feedback.

#[test]
fn table3_third_leg_ack_pure_first_retransmitted_synack_and_server_decode() {
    let t = tuple();

    // 1. All 4 IP-ECN values on SYN-ACK -> exact Table 3 3rd-leg ACK encoding & server s_cep decode.
    for (synack_tc, expected_ack3_ace, expected_srv_s_cep) in [
        (0u8, 0b010u8, 5u64),
        (1, 0b011, 5),
        (2, 0b100, 5),
        (3, 0b110, 6),
    ] {
        let (mut cli, mut srv, _, synack, ack3) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, synack_tc);
        let ack3_seg = wire::parse(ip_of(t), &ack3).unwrap();
        assert_eq!((ack3_seg.header.ace(), ack3_seg.payload.is_empty()), (expected_ack3_ace, true));
        assert_eq!(srv.accecn_counters().1, expected_srv_s_cep, "synack_tc={synack_tc}");
        assert_eq!(srv.transport_info().ecn_response, synack_tc == 3, "CE on SYN-ACK must trigger ECN response");
        if synack_tc == 3 {
            assert!(srv.transport_info().cwnd < 10_000, "CE on SYN-ACK must reduce server IW cwnd");
        } else {
            assert_eq!(srv.transport_info().cwnd, 10_000);
        }

        // Next client packet carries normal ACE = r_cep % 8 (6 if SYN-ACK was CE, else 5)
        // -> server computes d_cep = 0 (no double CE reaction).
        cli.write(b"after-hs").unwrap();
        let (data, ecn) = tx_conn(&mut cli, 10).unwrap();
        assert_eq!(ecn, 2);
        let dseg = wire::parse(ip_of(t), &data).unwrap();
        assert_eq!(dseg.header.ace(), (expected_srv_s_cep % 8) as u8);
        rx_conn(&mut srv, ip_of(t), 11, 2, &data);
        assert_eq!(srv.accecn_counters().1, expected_srv_s_cep, "no spurious delta after 3rd-leg ACK");

        // Retransmitted SYN-ACK arriving in Established: client replies with pure ACK carrying
        // Table 3 feedback for that retransmitted SYN-ACK's IP-ECN (here ECT(0) -> 0b100).
        rx_conn(&mut cli, ip_of(reverse(t)), 20, 2, &synack);
        let (re_ack, re_ecn) = tx_conn(&mut cli, 20).unwrap();
        let re_seg = wire::parse(ip_of(t), &re_ack).unwrap();
        assert_eq!((re_ecn, re_seg.payload.is_empty(), re_seg.header.ace()), (0, true, 0b100));
    }

    // 2. Client with data ALREADY queued before SYN-ACK sends pure 3rd-leg ACK FIRST, then data!
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
    let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
    let (synack, _) = tx_conn(&mut srv, 2).unwrap();
    // Queue data on client right after receiving SYN-ACK (before transmitting 3rd-leg ACK).
    rx_conn(&mut cli, ip_of(reverse(t)), 3, 2, &synack); // SYN-ACK arrived ECT(0) -> 0b100
    cli.write(b"queued-client-data").unwrap();
    let (first, first_ecn) = tx_conn(&mut cli, 3).unwrap();
    let first_seg = wire::parse(ip_of(t), &first).unwrap();
    assert_eq!(
        (first_ecn, first_seg.payload.len(), first_seg.header.ace(), first_seg.carries_sack()),
        (0, 0, 0b100, false),
        "client with data queued MUST emit pure 3rd-leg ACK first with Table 3 ACE"
    );
    let (second, second_ecn) = tx_conn(&mut cli, 4).unwrap();
    let second_seg = wire::parse(ip_of(t), &second).unwrap();
    assert_eq!(
        (second_ecn, second_seg.payload, second_seg.header.ace()),
        (2, &b"queued-client-data"[..], 5),
        "queued data follows immediately with ECT(0) and normal post-handshake ACE=5"
    );
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2
//= type=test
//# *  The Data Receiver MUST increment the CE packet counter (r.cep),
//# for every Acceptable packet that it receives with the CE code
//# point in the IP-ECN field, including CE-marked control packets and
//# retransmissions but excluding CE on SYN packets (SYN=1; ACK=0).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2
//= type=test
//# *  A Data Receiver that supports sending of AccECN TCP Options MUST
//# increment the r.ceb, r.e0b, or r.e1b byte counters by the number
//# of TCP payload octets in Acceptable packets marked with the CE,
//# ECT(0), and ECT(1) codepoint in their IP-ECN field, including any
//# payload octets on control packets and retransmissions, but not
//# including any payload octets on SYN packets (SYN=1; ACK=0).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2
//= type=test
//# With one exception (Section 3.2.2.1), a host with both of its half-
//# connections in AccECN mode MUST interpret the AE, CWR, and ECE flags
//# as the 3-bit ACE counter on a segment with the SYN flag cleared
//# (SYN=0).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2
//= type=test
//# On such a packet, a Data Receiver MUST encode the 3 least
//# significant bits of its r.cep counter into the ACE field that it
//# feeds back to the Data Sender.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
//= type=test
//# Whenever the Data Receiver sends an ACK with SYN=0 (with or without
//# data), unless the handshake encoding in Section 3.2.2.1 applies, the
//# Data Receiver MUST encode the least significant 3 bits of its r.cep
//# counter into the ACE field (see Appendix A.2).

//= https://www.rfc-editor.org/rfc/rfc9768#section-4
//= type=test
//# *  Sections 5.2 (Dropped or Corrupted Packets), 6.1.1 (TCP
//# Initialization), 6.1.4 (Congestion on the ACK-path), 6.1.5
//# (Retransmitted TCP packets), and 6.1.6 (TCP Window Probes) of
//# [RFC3168] prohibit use of ECN on TCP control packets and
//# retransmissions.  The present specification does not update that
//# aspect of [RFC3168], but it does say what feedback an AccECN Data
//# Receiver ought to provide if it receives an ECN-capable control
//# packet or retransmission.

#[test]
fn post_handshake_r_cep_mod8_wrap_control_packets_and_no_classic_cwr() {
    let t = tuple();
    let (mut cli, mut srv, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);

    // 1. Send 9 segments from cli -> srv, marking 8 of them CE so srv.r_cep walks full mod-8 cycle:
    //    5 -> 6 -> 7 -> 0 -> 1 -> 2 -> 3 -> 4 -> 5.
    let mut expected_r_cep = 5u64;
    let mut now = 10u64;
    for i in 0..9u64 {
        cli.write(&[0x42; 500]).unwrap();
        let (pkt, ecn) = loop {
            if let Some(res) = tx_conn(&mut cli, now) {
                break res;
            }
            let dl = cli.next_deadline().expect("expected timer for blocked transmit");
            now = now.max(dl);
            cli.timeout(now).unwrap();
        };
        assert_eq!(ecn, 2);
        let tc = if i < 8 { 3 } else { 2 }; // first 8 CE, 9th ECT(0)
        rx_conn(&mut srv, ip_of(t), now + 1, tc, &pkt);
        if tc == 3 {
            expected_r_cep += 1;
        }
        assert_eq!(srv.accecn_counters().0, expected_r_cep);
        let (ack, ack_ecn) = tx_conn(&mut srv, now + 1).unwrap();
        assert_eq!(ack_ecn, 0);
        let ack_seg = wire::parse(ip_of(reverse(t)), &ack).unwrap();
        assert_eq!(ack_seg.header.ace(), (expected_r_cep % 8) as u8, "step {i}");
        // Deliver ACK back to cli: cli.s_cep advances in lockstep.
        rx_conn(&mut cli, ip_of(reverse(t)), now + 2, 0, &ack);
        assert_eq!(cli.accecn_counters().1, expected_r_cep, "cli s_cep step {i}");
        now += 10;
    }
    assert_eq!(expected_r_cep, 13); // 5 + 8 == 13 (ACE wrapped 5->6->7->0->1->2->3->4->5)

    // 2. Pure ACK marked CE increments r_cep (and does NOT add payload bytes or loop ACKs).
    let pure_ack_h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 1001 + 9 * 500, acknowledgment: 5001, flags: ACK, ae: true, window: 32768, urgent_pointer: 0,
    };
    let pure_ack = raw_seg(ip_of(t), pure_ack_h, &Options::default(), &[]);
    let bytes_before = srv.accecn_counters().2;
    rx_conn(&mut srv, ip_of(t), now + 10, 3, &pure_ack);
    assert_eq!(srv.accecn_counters().0, 14, "CE pure ACK must increment r_cep");
    assert_eq!(srv.accecn_counters().2, bytes_before, "pure ACK has 0 payload octets");
    assert!(tx_conn(&mut srv, now + 10).is_none(), "CE pure ACK must not trigger ACK-for-ACK storm");

    // 3. Out-of-window (unacceptable) CE packet MUST NOT increment r_cep or byte counters.
    let bad_h = Header { sequence: 1001 + 9 * 500 + 100_000, ..pure_ack_h };
    let bad_pkt = raw_seg(ip_of(t), bad_h, &Options::default(), &[9u8; 200]);
    rx_conn(&mut srv, ip_of(t), now + 11, 3, &bad_pkt);
    assert_eq!(srv.accecn_counters().0, 14, "out-of-window CE must be ignored");
    assert_eq!(srv.accecn_counters().2, bytes_before);
    let _ = tx_conn(&mut srv, now + 11); // drain RFC-793 immediate ACK for unacceptable seg

    // 4. In-window retransmission (filling a hole) marked CE increments r_cep and r_ceb.
    let ooo_h = Header { sequence: 1001 + 9 * 500 + 100, ..pure_ack_h };
    let ooo_pkt = raw_seg(ip_of(t), ooo_h, &Options::default(), &[1u8; 100]);
    rx_conn(&mut srv, ip_of(t), now + 12, 2, &ooo_pkt); // ECT(0), 100B
    let _ = tx_conn(&mut srv, now + 12);
    let retx_h = Header { sequence: 1001 + 9 * 500, ..pure_ack_h };
    let retx_pkt = raw_seg(ip_of(t), retx_h, &Options::default(), &[2u8; 100]);
    rx_conn(&mut srv, ip_of(t), now + 13, 3, &retx_pkt); // CE retransmission, 100B
    assert_eq!(srv.accecn_counters().0, 15, "CE in-window retransmission must increment r_cep");
    assert_eq!(srv.accecn_counters().2 .1, bytes_before.1 + 100);
    let (ack_retx, _) = tx_conn(&mut srv, now + 13).unwrap();
    assert_eq!(wire::parse(ip_of(reverse(t)), &ack_retx).unwrap().header.ace(), 15 % 8);

    // 5. FIN marked CE increments r_cep.
    let fin_h = Header {
        sequence: 1001 + 9 * 500 + 200, flags: ACK | FIN, ..pure_ack_h
    };
    let fin_pkt = raw_seg(ip_of(t), fin_h, &Options::default(), &[]);
    rx_conn(&mut srv, ip_of(t), now + 14, 3, &fin_pkt);
    assert_eq!(srv.accecn_counters().0, 16, "CE FIN must increment r_cep");
    let (ack_fin, _) = tx_conn(&mut srv, now + 14).unwrap();
    assert_eq!(wire::parse(ip_of(reverse(t)), &ack_fin).unwrap().header.ace(), 16 % 8);

    // 6. Under AccECN, CWR bit is bit 1 of ACE — receiving a packet with CWR=1 NEVER clears ECE!
    //    Check at r_cep = 15 (ACE=7=0b111, CWR=1, ECE=1) or r_cep = 14 (ACE=6=0b110, CWR=1, ECE=0):
    //    cli receiving ACKs with CWR=0/1 never corrupts cli's own outgoing ACE (which reflects cli.r_cep).
    let (mut cli2, mut srv2, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
    // Make cli2.r_cep = 7 (ACE = 0b111 -> AE=1, CWR=1, ECE=1).
    for step in 0..2u64 {
        srv2.write(&[3u8; 100]).unwrap();
        let (p, _) = tx_conn(&mut srv2, 20 + step).unwrap();
        rx_conn(&mut cli2, ip_of(reverse(t)), 21 + step, 3, &p);
        let _ = tx_conn(&mut cli2, 21 + step);
    }
    assert_eq!(cli2.accecn_counters().0, 7);
    // Send a segment from srv2 with CWR=1 (not CE) -> cli2 MUST STILL emit ACE=7 (ECE still 1)!
    let mut cwr_h = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5001 + 200, acknowledgment: 1001, flags: ACK | CWR, ae: false, window: 32768, urgent_pointer: 0,
    };
    cwr_h.set_ace(5); // normal server ACE=5
    cwr_h.flags |= CWR; // force CWR=1 (ACE=7 from server)
    let cwr_pkt = raw_seg(ip_of(reverse(t)), cwr_h, &Options::default(), &[4u8; 50]);
    rx_conn(&mut cli2, ip_of(reverse(t)), 30, 2, &cwr_pkt);
    let (cli_ack, _) = tx_conn(&mut cli2, 30).unwrap();
    assert_eq!(
        wire::parse(ip_of(t), &cli_ack).unwrap().header.ace(),
        7,
        "receiving CWR=1 must NOT clear ECE under AccECN"
    );
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
//= type=test
//# It is RECOMMENDED
//# to implement both sending and receiving of AccECN Options.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
//= type=test
//# Even if a developer does not implement
//# logic to understand received AccECN Options, it is RECOMMENDED that
//# they implement logic to send AccECN Options.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
//= type=test
//# If a Data Receiver intends to send an AccECN Option at any time
//# during the rest of the connection, it is RECOMMENDED to also test
//# path traversal of the AccECN Option as specified in Section 3.2.3.2.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.1
//= type=test
//# Whenever the Data Receiver includes any of the counter fields (ECEB,
//# EE0B, EE1B) in an AccECN Option, it MUST encode the 24 least
//# significant bits of the current value of the associated counter into
//# the field (respectively r.ceb, r.e0b, r.e1b).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
//= type=test
//# *  the TCP Client MAY check that the initial value of the EE0B field
//# or the EE1B field is non-zero on the SYN/ACK.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.5
//= type=test
//# An endpoint using AccECN feedback MUST always
//# reconcile the information provided in the ACE field with that in any
//# AccECN Option, so that the state of the ACE-related packet counter
//# can be relied on if future feedback does not carry an AccECN Option.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
//= type=test
//# Recommended Simple Scheme:  The Data Receiver SHOULD include an
//# AccECN TCP Option on every scheduled ACK if any byte counter has
//# incremented since the last ACK.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
//= type=test
//# Necessary Option Length:  When TCP Option space is limited, an AccECN
//# TCP Option MAY be truncated to omit one or two fields from the end
//# of the option, as indicated by the permitted variants listed in
//# Table 5, provided that the counter(s) that have changed since the
//# previous AccECN TCP Option are not omitted.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
//= type=test
//# Change-Triggered AccECN TCP Options:  If an arriving packet
//# increments a different byte counter to that incremented by the
//# previous packet, the Data Receiver SHOULD feed it back in an
//# AccECN Option on the next scheduled ACK.

#[test]
fn accecn_options_byte_counters_truncation_zeroing_and_wrap_disambiguation() {
    let t = tuple();
    let (mut cli, mut srv, _, synack, ack3) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);

    // 1. Handshake options carry initial byte counters (1, 0, 1) on SYN-ACK and 3rd-leg ACK.
    let sa_opt = wire::parse(ip_of(reverse(t)), &synack).unwrap().options.accecn.unwrap();
    assert_eq!((sa_opt.kind(), sa_opt.wire_len(), sa_opt.ee0b(), sa_opt.eceb(), sa_opt.ee1b()),
        (ACCECN0_KIND, 11, Some(1), Some(0), Some(1)));
    let a3_opt = wire::parse(ip_of(t), &ack3).unwrap().options.accecn.unwrap();
    assert_eq!((a3_opt.kind(), a3_opt.wire_len(), a3_opt.ee0b(), a3_opt.eceb(), a3_opt.ee1b()),
        (ACCECN0_KIND, 11, Some(1), Some(0), Some(1)));

    // 2. Right-truncation when trailing counters unchanged:
    //    - ECT(0) 300B -> Order 0 (Kind 172), len 5 (1 field: EE0B = 301).
    cli.write(&[1u8; 300]).unwrap();
    let (p1, _) = tx_conn(&mut cli, 10).unwrap();
    rx_conn(&mut srv, ip_of(t), 11, 2, &p1);
    let (ack1, _) = tx_conn(&mut srv, 11).unwrap();
    let opt1 = wire::parse(ip_of(reverse(t)), &ack1).unwrap().options.accecn.unwrap();
    assert_eq!((opt1.kind(), opt1.wire_len(), opt1.ee0b(), opt1.eceb(), opt1.ee1b()),
        (ACCECN0_KIND, 5, Some(301), None, None));
    rx_conn(&mut cli, ip_of(reverse(t)), 12, 0, &ack1);
    assert_eq!(cli.accecn_counters().3, (301, 0, 1));

    //    - ECT(1) 200B -> Order 1 (Kind 174), len 5 (1 field: EE1B = 201).
    cli.write(&[2u8; 200]).unwrap();
    let (p2, _) = tx_conn(&mut cli, 13).unwrap();
    rx_conn(&mut srv, ip_of(t), 14, 1, &p2);
    let (ack2, _) = tx_conn(&mut srv, 14).unwrap();
    let opt2 = wire::parse(ip_of(reverse(t)), &ack2).unwrap().options.accecn.unwrap();
    assert_eq!((opt2.kind(), opt2.wire_len(), opt2.ee0b(), opt2.eceb(), opt2.ee1b()),
        (ACCECN1_KIND, 5, None, None, Some(201)));
    rx_conn(&mut cli, ip_of(reverse(t)), 15, 0, &ack2);
    assert_eq!(cli.accecn_counters().3, (301, 0, 201));

    //    - CE 400B (after ECT(1) was last changed) -> Order 1 (Kind 174), len 8 (2 fields: EE1B=201, ECEB=400).
    cli.write(&[3u8; 400]).unwrap();
    let (p3, _) = tx_conn(&mut cli, 16).unwrap();
    rx_conn(&mut srv, ip_of(t), 17, 3, &p3);
    let (ack3_ce, _) = tx_conn(&mut srv, 17).unwrap();
    let opt3 = wire::parse(ip_of(reverse(t)), &ack3_ce).unwrap().options.accecn.unwrap();
    assert_eq!((opt3.kind(), opt3.wire_len(), opt3.ee0b(), opt3.eceb(), opt3.ee1b()),
        (ACCECN1_KIND, 8, None, Some(400), Some(201)));
    rx_conn(&mut cli, ip_of(reverse(t)), 18, 0, &ack3_ce);
    assert_eq!(cli.accecn_counters().3, (301, 400, 201));

    // 3. Tight option space (RFC 9768 §3.2.3.3): Timestamps (12B) + 2 SACK blocks (20B) = 32B used -> 8B left.
    //    (a) When only 2 counters changed (e1b + ceb, e0b unchanged), receiver selects Order 1 (2 fields, len 8)
    //        so ALL changed counters fit in 8B!
    //    (b) When all 3 counters changed (e0b + ceb + e1b) and only 8B remain (< 12B needed),
    //        receiver MUST omit the entire AccECN option rather than dropping a changed counter,
    //        and emits all 3 counters (len 11) once 12B become available.
    let ts_cfg = ConnectionConfig { timestamps: true, delayed_ack_us: 200_000, ..accecn_cfg() };
    let (mut c_ts, mut s_ts, _, _, _) = handshake_conns(ts_cfg.clone(), ts_cfg, 0, 0);
    let base_seq = 1001u32;
    let h_base = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: base_seq, acknowledgment: 5001, flags: ACK, ae: true, window: 32768, urgent_pointer: 0,
    };
    let ts_opts = Options { timestamps: Some((10, 1)), ..Options::default() };
    // (a) 2 disjoint OOO blocks: block 1 at 1101..1201 (ECT(1) 100B), block 2 at 1301..1401 (CE 50B).
    //     Only e1b and ceb changed -> fits in 8B using Order 1 (EE1B, ECEB)!
    let ooo1 = raw_seg(ip_of(t), Header { sequence: base_seq + 100, ..h_base }, &ts_opts, &[1; 100]);
    rx_conn(&mut s_ts, ip_of(t), 20, 1, &ooo1);
    let ooo2 = raw_seg(ip_of(t), Header { sequence: base_seq + 300, ..h_base }, &ts_opts, &[2; 50]);
    rx_conn(&mut s_ts, ip_of(t), 21, 3, &ooo2);
    let (tight_ack, _) = tx_conn(&mut s_ts, 21).unwrap();
    let tight_seg = wire::parse(ip_of(reverse(t)), &tight_ack).unwrap();
    assert!(tight_seg.options.timestamps.is_some());
    assert_eq!(tight_seg.options.sack_blocks.iter().flatten().count(), 2);
    let tight_opt = tight_seg.options.accecn.expect("Order 1 (EE1B, ECEB) fits in 8B");
    assert_eq!(
        (tight_opt.kind(), tight_opt.wire_len(), tight_opt.ee1b(), tight_opt.eceb(), tight_opt.ee0b()),
        (ACCECN1_KIND, 8, Some(101), Some(50), None),
        "tight space must select Order 1 so both changed counters (e1b, ceb) fit in 8B"
    );
    assert_eq!(tight_seg.raw_options.len(), 40);

    // (b) Now change ALL 3 counters (e0b, e1b, ceb) while keeping 2 SACK blocks (avail = 8B < 12B):
    //     MUST omit the entire AccECN option rather than silently dropping a changed counter!
    let ooo3 = raw_seg(ip_of(t), Header { sequence: base_seq + 200, ..h_base }, &ts_opts, &[3; 10]);
    rx_conn(&mut s_ts, ip_of(t), 22, 2, &ooo3); // ECT(0) -> e0b changed
    let ooo4 = raw_seg(ip_of(t), Header { sequence: base_seq + 350, ..h_base }, &ts_opts, &[4; 10]);
    rx_conn(&mut s_ts, ip_of(t), 23, 1, &ooo4); // ECT(1) -> e1b changed
    let ooo5 = raw_seg(ip_of(t), Header { sequence: base_seq + 360, ..h_base }, &ts_opts, &[5; 10]);
    rx_conn(&mut s_ts, ip_of(t), 24, 3, &ooo5); // CE -> ceb changed
    let (omit_ack, _) = tx_conn(&mut s_ts, 24).unwrap();
    let omit_seg = wire::parse(ip_of(reverse(t)), &omit_ack).unwrap();
    assert_eq!(omit_seg.options.sack_blocks.iter().flatten().count(), 2);
    assert_eq!(
        omit_seg.options.accecn, None,
        "RFC 9768 §3.2.3.3: MUST omit entire AccECN option when all 3 changed counters cannot fit in 8B"
    );
    // Filling the first hole (1001..1101) reduces SACK blocks to 1 -> 16B free -> emits all 3 changed counters!
    let fill1 = raw_seg(ip_of(t), Header { sequence: base_seq, ..h_base }, &ts_opts, &[6; 100]);
    rx_conn(&mut s_ts, ip_of(t), 25, 2, &fill1);
    let (full_ack, _) = tx_conn(&mut s_ts, 25).unwrap();
    let full_seg = wire::parse(ip_of(reverse(t)), &full_ack).unwrap();
    let full_opt = full_seg.options.accecn.expect("all 3 changed counters fit once SACK shrinks to 1 block");
    assert_eq!(
        (full_opt.wire_len(), full_opt.ee0b(), full_opt.eceb(), full_opt.ee1b()),
        (11, Some(111), Some(60), Some(111))
    );
    let _ = &mut c_ts;

    // 4. 8-packet AND 9-packet CE wrap disambiguation via AccECN Option ECEB!
    for ce_burst in [8u64, 9u64] {
        let cfg = ConnectionConfig { delayed_ack_us: 200_000, ..accecn_cfg() };
        let (mut sender, mut receiver, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
        // Send `ce_burst` full-MSS segments marked CE, dropping all intermediate ACKs so sender only
        // receives the FINAL ACK after `ce_burst` CE packets arrived!
        sender.write(&vec![0x77; ce_burst as usize * 1000]).unwrap();
        let mut last_ack = Vec::new();
        for k in 0..ce_burst {
            let (seg, ecn) = tx_conn(&mut sender, 100 + k).unwrap();
            assert_eq!(ecn, 2);
            rx_conn(&mut receiver, ip_of(t), 100 + k, 3, &seg);
            if let Some((ack, _)) = tx_conn(&mut receiver, 100 + k) {
                last_ack = ack;
            }
        }
        if let Some(dl) = receiver.next_deadline() {
            receiver.timeout(dl).unwrap();
            if let Some((ack, _)) = tx_conn(&mut receiver, dl) {
                last_ack = ack;
            }
        }
        let cwnd_before = sender.transport_info().cwnd;
        let last_seg = wire::parse(ip_of(reverse(t)), &last_ack).unwrap();
        assert_eq!(last_seg.header.ace(), ((5 + ce_burst) % 8) as u8);
        assert_eq!(last_seg.options.accecn.unwrap().eceb(), Some(ce_burst as u32 * 1000));
        // Deliver ONLY the final ACK (raw 3-bit delta is 0 for 8 pkts, 1 for 9 pkts!).
        rx_conn(&mut sender, ip_of(reverse(t)), 200, 0, &last_ack);
        assert_eq!(
            sender.accecn_counters().1,
            5 + ce_burst,
            "ECEB must disambiguate {ce_burst}-packet wrap"
        );
        assert!(
            sender.transport_info().cwnd < cwnd_before,
            "disambiguated {ce_burst}-packet CE wrap must trigger on_ecn"
        );
    }

    // 5. Middlebox zeroing of initial AccECN option on SYN-ACK disables option safely while ACE works.
    let mut cli_z = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    let _ = tx_conn(&mut cli_z, 1).unwrap();
    let mut sa_h = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 32768, urgent_pointer: 0,
    };
    sa_h.set_ace(0b010);
    let zeroed = AccEcnOption::new(AccEcnOrder::Order0, 3, 0, 0, 0).unwrap();
    let sa_z = raw_seg(ip_of(reverse(t)), sa_h, &Options { mss: Some(1000), accecn: Some(zeroed), ..Options::default() }, &[]);
    rx_conn(&mut cli_z, ip_of(reverse(t)), 2, 0, &sa_z);
    assert!(cli_z.is_accecn());
    let (ack3_z, _) = tx_conn(&mut cli_z, 3).unwrap();
    let a3z_seg = wire::parse(ip_of(t), &ack3_z).unwrap();
    assert_eq!(a3z_seg.options.accecn, None, "middlebox-zeroed option disables emitting AccECN option");
    assert_eq!(a3z_seg.header.ace(), 0b010, "mandatory 3-bit ACE feedback still works");
}

fn ep_pair_accecn(cli_cfg: ConnectionConfig, srv_cfg: ConnectionConfig) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let t = tuple();
    let mk = |c: ConnectionConfig, seed: u8| {
        Endpoint::new(
            EndpointConfig { max_connections: 8, max_listeners: 2, connection: c, ..EndpointConfig::default() },
            [seed; 32],
            0,
            |_| true,
        )
        .unwrap()
    };
    let (mut cli, mut srv) = (mk(cli_cfg, 1), mk(srv_cfg, 2));
    let l = srv.listen(t.remote, 4).unwrap();
    let cid = cli.connect(1, t.local, t.remote).unwrap();
    let mut buf = [0u8; 2048];
    // SYN
    let p = cli.poll_transmit(1, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(2, p.ip, p.ecn, &buf[..p.len]).unwrap();
    // SYN-ACK
    let p = srv.poll_transmit(2, &mut buf, 8).unwrap().packet.unwrap();
    cli.input_with_traffic_class(3, p.ip, p.ecn, &buf[..p.len]).unwrap();
    // 3rd-leg ACK
    let p = cli.poll_transmit(3, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(4, p.ip, p.ecn, &buf[..p.len]).unwrap();
    let sid = srv.accept(l).unwrap();
    (cli, srv, cid, sid)
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.3.4
//= type=test
//# In the transmit direction, with AccECN, all segments created from the
//# same super-segment should retain the same ACE field, which should
//# make TSO straightforward.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.3.4
//= type=test
//# Another way could be to allow TSO only as long as the CWR flag in the TCP header is not set -- at the cost of more processing overhead while the ACE field has this bit set.

#[test]
fn tso_gso_and_batch_gro_safety_under_accecn() {
    let cfg = ConnectionConfig {
        mss: 1000,
        nagle: false,
        delayed_ack_us: 0,
        ecn: true,
        ecn_initiate: true,
        accecn: true,
        sack: true,
        rack: true,
        timestamps: false,
        initial_window: InitialWindow::Iw10,
        ..ConnectionConfig::default()
    };
    let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg.clone());

    // Segment a TSO/GSO TransmitGroupView + payload into actual wire TCP packets following
    // hardware NETIF_F_TSO_ECN splitting rules (advance seq, clear PSH/FIN on non-final
    // segments, clear CWR on segments 1..N, preserve AE/ECE/options, encode with checksum).
    let segment_tso_wire_packets = |view: &crate::TransmitGroupView<'_>, payload: &[u8]| -> Vec<Vec<u8>> {
        assert_eq!(payload.len(), view.payload_len);
        let mut out = Vec::with_capacity(view.segment_count);
        let mut offset = 0usize;
        for seg_idx in 0..view.segment_count {
            let chunk_len = (view.payload_len - offset).min(view.segment_payload_len);
            let is_last = seg_idx + 1 == view.segment_count;
            let mut h = view.header;
            h.sequence = h.sequence.wrapping_add(offset as u32);
            if !is_last {
                h.flags &= !(wire::PSH | FIN);
            }
            if seg_idx > 0 {
                h.flags &= !CWR;
            }
            let mut pkt = vec![0u8; 20 + view.options.len() + chunk_len];
            let written = wire::encode(
                view.packet.ip,
                h,
                view.options,
                &payload[offset..offset + chunk_len],
                &mut pkt,
            )
            .unwrap();
            pkt.truncate(written);
            out.push(pkt);
            offset += chunk_len;
        }
        assert_eq!(offset, view.payload_len);
        out
    };

    // Drain client's 1st data segment (carrying RFC 9768 §3.2.3.2.1 AccECN option) before GSO.
    {
        let mut init_buf = [0u8; 2048];
        cli.write(cid, b"init").unwrap();
        let p0 = cli.poll_transmit(5, &mut init_buf, 8).unwrap().packet.unwrap();
        let s0 = wire::parse(p0.ip, &init_buf[..p0.len]).unwrap();
        assert!(s0.options.accecn.is_some(), "client first data segment must carry AccECN option");
        srv.input_with_traffic_class(6, p0.ip, p0.ecn, &init_buf[..p0.len]).unwrap();
        let mut tmp = [0u8; 32];
        let _ = srv.read(sid, &mut tmp);
        while let Some(pa) = srv.poll_transmit(7, &mut init_buf, 8).unwrap().packet {
            cli.input_with_traffic_class(8, pa.ip, 0, &init_buf[..pa.len]).unwrap();
        }
    }

    // 1. Fresh GSO (`offer_fresh_transmit_group`):
    //    Initially r_cep = 5 -> ACE = 0b101 (AE=1, CWR=0, ECE=1): TSO ALLOWED with allow_cwr=false,
    //    and every segmented wire packet preserves identical ACE = 0b101 (both AE=1 and ECE=1!).
    cli.write(cid, &vec![0xaa; 6000]).unwrap();
    let limits_no_cwr = TransmitGroupLimits {
        max_bytes: 16_384, max_segments: 16, allow_psh: true, allow_cwr: false, allow_options: true,
    };
    let limits_with_cwr = TransmitGroupLimits { allow_cwr: true, ..limits_no_cwr };
    let mut gbuf = [0u8; 256];
    let mut fresh_wire_segs: Vec<(IpMetadata, u8, Vec<u8>)> = Vec::new();
    let _ = cli.offer_fresh_transmit_group(10, cid, limits_no_cwr, &mut gbuf, 0, true, |g| {
        let f = g.header_frame();
        assert_eq!(f[12] & 0x0f, 1, "AE=1 preserved in GSO header template");
        assert_eq!(f[13] & (CWR | ECE), ECE, "CWR=0, ECE=1 (ACE=5)");
        assert_eq!(g.plain_encapsulation().unwrap().0.ecn(), 2, "ECT(0) on GSO group");
        let view = g.view();
        let mut payload = Vec::with_capacity(view.payload_len);
        g.with_tx_parts(|parts| {
            for part in parts {
                payload.extend_from_slice(part.bytes());
            }
        });
        for pkt in segment_tso_wire_packets(&view, &payload) {
            fresh_wire_segs.push((view.packet.ip, view.packet.ecn, pkt));
        }
        Some(receipt_for(20, g.header_len() + g.payload_len(), true))
    });
    assert!(fresh_wire_segs.len() >= 2, "TSO must emit >= 2 wire segments when ACE & 2 == 0");
    let mut fresh_bytes = 0usize;
    for (ip, ecn, pkt) in &fresh_wire_segs {
        let parsed = wire::parse(*ip, pkt).unwrap();
        assert_eq!(
            parsed.header.ace(),
            0b101,
            "every fresh TSO wire segment must preserve identical ACE=0b101 (AE=1, CWR=0, ECE=1)"
        );
        fresh_bytes += parsed.payload.len();
        srv.input_with_traffic_class(11, *ip, *ecn, pkt).unwrap();
    }
    assert!(fresh_bytes >= 2000);
    let mut srv_read = vec![0u8; fresh_bytes];
    assert_eq!(srv.read(sid, &mut srv_read).unwrap(), fresh_bytes);
    assert!(srv_read.iter().all(|&b| b == 0xaa));
    // Feed srv's Not-ECT ACKs back to cli so cli's r_cep stays 5 and srv's queue is clean for step 2.
    let mut buf = [0u8; 2048];
    while let Some(pa) = srv.poll_transmit(11, &mut buf, 8).unwrap().packet {
        cli.input_with_traffic_class(11, pa.ip, 0, &buf[..pa.len]).unwrap();
    }

    // 2. Deliver 1 CE packet from srv -> cli so cli.r_cep becomes 6 (ACE = 0b110: AE=1, CWR=1, ECE=0)!
    srv.write(sid, b"mark-ce-1").unwrap();
    let p = srv.poll_transmit(12, &mut buf, 8).unwrap().packet.unwrap();
    cli.input_with_traffic_class(13, p.ip, 3, &buf[..p.len]).unwrap(); // CE -> cli.r_cep = 6 (CWR bit = 1)
    // Drain the 1 scalar ACK carrying the AccECN option so opt_pending becomes false.
    let p_ack = cli.poll_transmit(13, &mut buf, 8).unwrap().packet.unwrap();
    let ack_seg = wire::parse(p_ack.ip, &buf[..p_ack.len]).unwrap();
    assert_eq!(ack_seg.header.ace(), 6);
    srv.input_with_traffic_class(14, p_ack.ip, p_ack.ecn, &buf[..p_ack.len]).unwrap();

    // Now cli has r_cep = 6 ((r_cep & 2) != 0, CWR bit set in ACE=6) and !opt_pending():
    // Because `allow_cwr = true` means NETIF_F_TSO_ECN (hardware clears CWR on segments 2..N,
    // which would corrupt AccECN ACE=6 into ACE=4!), TSO/GSO MUST be disabled under AccECN
    // whenever `(r_cep & 0b010) != 0` even if `allow_cwr = true`!
    cli.write(cid, &vec![0xbb; 4000]).unwrap();
    let mut ran_no_cwr = false;
    let _ = cli.offer_fresh_transmit_group(15, cid, limits_no_cwr, &mut gbuf, 0, true, |_g| {
        ran_no_cwr = true;
        None
    });
    assert!(!ran_no_cwr, "TSO MUST be disabled when (r_cep & 2) != 0 and !allow_cwr");

    let mut ran_with_cwr = false;
    let _ = cli.offer_fresh_transmit_group(16, cid, limits_with_cwr, &mut gbuf, 0, true, |_g| {
        ran_with_cwr = true;
        None
    });
    assert!(
        !ran_with_cwr,
        "TSO MUST stay disabled under AccECN when (r_cep & 2) != 0 even with allow_cwr = true (NETIF_F_TSO_ECN clears CWR on segs 2..N)"
    );
    // Scalar fallback emits every wire segment with identical ACE=6 (CWR=1 preserved on all segments).
    let mut scalar_segs = 0usize;
    while let Some(sp) = cli.poll_transmit(16, &mut buf, 8).unwrap().packet {
        let s = wire::parse(sp.ip, &buf[..sp.len]).unwrap();
        assert_eq!(s.header.ace(), 6, "scalar fallback MUST preserve ACE=6 on every segment");
        scalar_segs += 1;
    }
    assert!(scalar_segs >= 2);

    // 3. Reserved GSO (`prepare_transmit_group` & `OutputReservation::fragment_with`) under AccECN:
    let (mut cli2, mut srv2, cid2, sid2) = ep_pair_accecn(cfg.clone(), cfg.clone());
    // Drain client's 1st data segment (carrying RFC 9768 §3.2.3.2.1 AccECN option) before reserved GSO.
    cli2.write(cid2, b"init").unwrap();
    let p0 = cli2.poll_transmit(3, &mut buf, 8).unwrap().packet.unwrap();
    srv2.input_with_traffic_class(4, p0.ip, p0.ecn, &buf[..p0.len]).unwrap();
    let mut tmp = [0u8; 32];
    let _ = srv2.read(sid2, &mut tmp);
    while let Some(pa) = srv2.poll_transmit(4, &mut buf, 8).unwrap().packet {
        cli2.input_with_traffic_class(4, pa.ip, 0, &buf[..pa.len]).unwrap();
    }
    cli2.enable_output_reservations_with_gso(2, GsoLimits { max_bytes: 16_384, max_segments: 16 }).unwrap();

    // 3a. At initial r_cep = 5 (ACE = 0b101, AE=1, CWR=0, ECE=1):
    //     Verify BOTH hardware TSO (`prepare_transmit_group`) and software reservation segmentation
    //     (`poll_reserved_transmit_for` -> `fragment_with`) emit actual wire packets carrying
    //     identical ACE=0b101 across every segment and deliver cleanly to srv2!
    cli2.write(cid2, &vec![0x5a; 3000]).unwrap();
    let (_, ace5_att) = cli2.poll_reserved_transmit_for(5, cid2, &mut buf, 8).unwrap();
    let ace5_att = ace5_att.unwrap();
    assert!(cli2.transmit_segmentation(ace5_att).is_some());
    let grp_ace5 = cli2.prepare_transmit_group(ace5_att, limits_no_cwr).unwrap().unwrap();
    let view5 = cli2.transmit_group(grp_ace5).unwrap();
    assert!(view5.segment_count >= 3);
    let mut payload5 = Vec::with_capacity(view5.payload_len);
    cli2.with_transmit_group_parts(grp_ace5, |parts| {
        for part in parts {
            payload5.extend_from_slice(part.bytes());
        }
    })
    .unwrap();
    let wire_segs5 = segment_tso_wire_packets(&view5, &payload5);
    assert_eq!(wire_segs5.len(), view5.segment_count);
    for (seg_idx, pkt) in wire_segs5.iter().enumerate() {
        let parsed = wire::parse(view5.packet.ip, pkt).unwrap();
        assert_eq!(
            parsed.header.ace(),
            0b101,
            "reserved TSO wire segment {seg_idx} must preserve identical ACE=0b101"
        );
        srv2.input_with_traffic_class(6, view5.packet.ip, view5.packet.ecn, pkt).unwrap();
    }
    cli2.accept_transmit_group(5, grp_ace5).unwrap();
    let mut srv2_read = vec![0u8; 3000];
    assert_eq!(srv2.read(sid2, &mut srv2_read).unwrap(), 3000);
    assert!(srv2_read.iter().all(|&b| b == 0x5a));
    while let Some(pa) = srv2.poll_transmit(6, &mut buf, 8).unwrap().packet {
        cli2.input_with_traffic_class(6, pa.ip, 0, &buf[..pa.len]).unwrap();
    }

    // Software segmentation of a GSO reservation (`OutputReservation::fragment_with` without
    // `prepare_transmit_group`) also preserves identical ACE=0b101 on every emitted wire packet.
    cli2.write(cid2, &vec![0x6b; 2000]).unwrap();
    let mut sw_segs = 0usize;
    let mut sw_bytes = 0usize;
    while sw_bytes < 2000 {
        let (poll_sw, att_sw) = cli2.poll_reserved_transmit_for(7, cid2, &mut buf, 8).unwrap();
        let (pkt_sw, att_sw) = (poll_sw.packet.unwrap(), att_sw.unwrap());
        let parsed = wire::parse(pkt_sw.ip, &buf[..pkt_sw.len]).unwrap();
        assert_eq!(
            parsed.header.ace(),
            0b101,
            "software-segmented GSO wire packet {sw_segs} must preserve ACE=0b101"
        );
        srv2.input_with_traffic_class(7, pkt_sw.ip, pkt_sw.ecn, &buf[..pkt_sw.len]).unwrap();
        sw_bytes += parsed.payload.len();
        sw_segs += 1;
        cli2.accept_transmit(7, att_sw).unwrap();
    }
    assert_eq!(sw_segs, 2);
    let mut srv2_read2 = vec![0u8; 2000];
    assert_eq!(srv2.read(sid2, &mut srv2_read2).unwrap(), 2000);
    assert!(srv2_read2.iter().all(|&b| b == 0x6b));
    while let Some(pa) = srv2.poll_transmit(8, &mut buf, 8).unwrap().packet {
        cli2.input_with_traffic_class(8, pa.ip, 0, &buf[..pa.len]).unwrap();
    }

    // 3b. Advance cli2.r_cep from 5 -> 6 (ACE = 0b110, CWR=1) and flush the option-carrying ACK.
    srv2.write(sid2, b"ce").unwrap();
    let p = srv2.poll_transmit(10, &mut buf, 8).unwrap().packet.unwrap();
    cli2.input_with_traffic_class(11, p.ip, 3, &buf[..p.len]).unwrap();
    let (_, pa_att) = cli2.poll_reserved_transmit_for(11, cid2, &mut buf, 8).unwrap();
    cli2.accept_transmit(11, pa_att.unwrap()).unwrap();

    // Queue 4000B -> reserved path MUST NOT build a TSO/GSO group while ACE=6 (CWR=1);
    // scalar segments preserve identical ACE=6 across every emitted wire segment!
    cli2.write(cid2, &vec![0xcc; 4000]).unwrap();
    let mut emitted_ace6 = 0usize;
    let mut total_ace6_bytes = 0usize;
    while total_ace6_bytes < 4000 {
        let (poll_s, att_s) = cli2.poll_reserved_transmit_for(12, cid2, &mut buf, 8).unwrap();
        let (pkt_s, att_s) = (poll_s.packet.unwrap(), att_s.unwrap());
        assert!(
            cli2.transmit_segmentation(att_s).is_none(),
            "reserved GSO MUST be disabled when AccECN CWR bit (r_cep & 2) is set"
        );
        assert!(
            cli2.prepare_transmit_group(att_s, limits_with_cwr).unwrap().is_none(),
            "prepare_transmit_group MUST refuse AccECN CWR=1 even with allow_cwr = true"
        );
        let seg = wire::parse(pkt_s.ip, &buf[..pkt_s.len]).unwrap();
        assert_eq!(seg.header.ace(), 6, "every scalar wire segment MUST carry identical ACE=6");
        srv2.input_with_traffic_class(12, pkt_s.ip, pkt_s.ecn, &buf[..pkt_s.len]).unwrap();
        total_ace6_bytes += seg.payload.len();
        emitted_ace6 += 1;
        cli2.accept_transmit(12, att_s).unwrap();
    }
    assert!(emitted_ace6 >= 4);
    let mut srv2_read3 = vec![0u8; 4000];
    assert_eq!(srv2.read(sid2, &mut srv2_read3).unwrap(), 4000);
    while let Some(pa) = srv2.poll_transmit(13, &mut buf, 8).unwrap().packet {
        cli2.input_with_traffic_class(13, pa.ip, 0, &buf[..pa.len]).unwrap();
    }

    // 4. Advance cli2.r_cep to 8 (ACE = 0b000, CWR=0) -> TSO/GSO succeeds with allow_cwr = true,
    //    and actual segmented wire packets under NETIF_F_TSO_ECN splitting preserve identical ACE=0
    //    on every emitted segment and deliver cleanly to srv2!
    for k in 0..2u64 {
        srv2.write(sid2, b"ce").unwrap();
        let p = srv2.poll_transmit(20 + k, &mut buf, 8).unwrap().packet.unwrap();
        cli2.input_with_traffic_class(20 + k, p.ip, 3, &buf[..p.len]).unwrap();
        let (_, pa_att) = cli2.poll_reserved_transmit_for(20 + k, cid2, &mut buf, 8).unwrap();
        cli2.accept_transmit(20 + k, pa_att.unwrap()).unwrap();
    }
    cli2.write(cid2, &vec![0xdd; 3000]).unwrap();
    let (_, ok_att) = cli2.poll_reserved_transmit_for(25, cid2, &mut buf, 8).unwrap();
    let grp_ok = cli2.prepare_transmit_group(ok_att.unwrap(), limits_with_cwr).unwrap().unwrap();
    let view = cli2.transmit_group(grp_ok).unwrap();
    assert_eq!(view.header.ace(), 0);
    assert!(view.segment_count >= 3);
    let mut payload0 = Vec::with_capacity(view.payload_len);
    cli2.with_transmit_group_parts(grp_ok, |parts| {
        for part in parts {
            payload0.extend_from_slice(part.bytes());
        }
    })
    .unwrap();
    let wire_segs0 = segment_tso_wire_packets(&view, &payload0);
    assert_eq!(wire_segs0.len(), view.segment_count);
    for (seg_idx, pkt) in wire_segs0.iter().enumerate() {
        let parsed = wire::parse(view.packet.ip, pkt).unwrap();
        assert_eq!(parsed.header.ace(), 0, "TSO wire segment {seg_idx} preserves identical ACE=0");
        srv2.input_with_traffic_class(26, view.packet.ip, view.packet.ecn, pkt).unwrap();
    }
    cli2.accept_transmit_group(25, grp_ok).unwrap();
    let mut srv2_read4 = vec![0u8; 3000];
    assert_eq!(srv2.read(sid2, &mut srv2_read4).unwrap(), 3000);
    assert!(srv2_read4.iter().all(|&b| b == 0xdd));

    // 5. Endpoint::input_batch GRO safety:
    //    - AccECN connection NEVER coalesces data segments or compresses pure ACKs.
    let (mut cli3, mut srv3, cid3, sid3) = ep_pair_accecn(cfg.clone(), cfg);
    // Seg 0 carries 12B first-data AccECN option (988B), segs 1..3 carry 1000B each -> 2988B = 3 segments.
    cli3.write(cid3, &vec![0x11; 2988]).unwrap();
    let mut segs_bytes = Vec::new();
    for k in 0..3 {
        let p = cli3.poll_transmit(30 + k, &mut buf, 8).unwrap().packet.unwrap();
        segs_bytes.push((p.ip, p.ecn, buf[..p.len].to_vec()));
    }
    let mut batch: Vec<BatchSegment<'_>> = segs_bytes
        .iter()
        .map(|(ip, ecn, bytes)| BatchSegment {
            ip: *ip,
            traffic_class: *ecn,
            tcp: bytes.as_slice(),
            metadata: RxPacketMetadata::default(),
            backing: None,
            rss_hash: 0,
        })
        .collect();
    let summary = srv3.input_batch(35, &mut batch).unwrap();
    assert_eq!((summary.processed, summary.gro_coalesced, summary.acks_compressed), (3, 0, 0));
    let mut recv = vec![0u8; 2988];
    assert_eq!(srv3.read(sid3, &mut recv).unwrap(), 2988);

    //    - Non-AccECN connection rejects batch GRO when AE bit (tcp[12] & 0x01) is set!
    let plain_cfg = ConnectionConfig {
        mss: 1000, nagle: false, delayed_ack_us: 200_000, ecn: false, ecn_initiate: false,
        accecn: false, sack: true, rack: true, timestamps: false, initial_window: InitialWindow::Iw10,
        ..ConnectionConfig::default()
    };
    let (mut c_plain, mut s_plain, cid_p, _) = ep_pair_accecn(plain_cfg.clone(), plain_cfg);
    c_plain.write(cid_p, &vec![0x22; 2000]).unwrap();
    let mut plain_segs = Vec::new();
    for k in 0..2 {
        let p = c_plain.poll_transmit(40 + k, &mut buf, 8).unwrap().packet.unwrap();
        let mut parsed = wire::parse(p.ip, &buf[..p.len]).unwrap();
        parsed.header.ae = true;
        let mut rewritten = vec![0u8; p.len];
        let n = wire::encode(p.ip, parsed.header, parsed.raw_options, parsed.payload, &mut rewritten).unwrap();
        rewritten.truncate(n);
        plain_segs.push((p.ip, rewritten));
    }
    let mut ae_batch: Vec<BatchSegment<'_>> = plain_segs
        .iter()
        .map(|(ip, bytes)| BatchSegment {
            ip: *ip,
            traffic_class: 0,
            tcp: bytes.as_slice(),
            metadata: RxPacketMetadata::default(),
            backing: None,
            rss_hash: 0,
        })
        .collect();
    let ae_summary = s_plain.input_batch(45, &mut ae_batch).unwrap();
    assert_eq!((ae_summary.processed, ae_summary.gro_coalesced), (2, 0), "AE segments must not GRO-coalesce");
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  is obliged to respond appropriately to AccECN feedback that
//# indicates there were ECN marks on packets it had previously
//# sent, where 'appropriately' is defined in Section 6.1 of
//# [RFC3168] and updated by Sections 2.1 and 4.1 of [RFC8311];

#[test]
fn accecn_with_rfc8511_abe_reno_and_cubic_and_fast_path_rejection() {
    let t = tuple();
    for alg in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        let mut results = [0u32; 2];
        for (idx, abe) in [false, true].into_iter().enumerate() {
            let cfg = ConnectionConfig {
                congestion_algorithm: alg,
                abe,
                cubic_hystart: false,
                ..accecn_cfg()
            };
            let (mut cli, mut srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
            assert_eq!(cli.transport_info().cwnd, 10_000);
            // Send 10 segments (fill IW10), mark the first CE so receiver increments r_cep 5 -> 6.
            cli.write(&vec![0x55; 10_000]).unwrap();
            let mut pkts = Vec::new();
            for k in 0..10 {
                let (p, ecn) = tx_conn(&mut cli, 10 + k).unwrap();
                assert_eq!(ecn, 2);
                pkts.push(p);
            }
            rx_conn(&mut srv, ip_of(t), 20, 3, &pkts[0]); // CE!
            let (ack, _) = tx_conn(&mut srv, 20).unwrap();
            assert_eq!(wire::parse(ip_of(reverse(t)), &ack).unwrap().header.ace(), 6);
            rx_conn(&mut cli, ip_of(reverse(t)), 25, 0, &ack);
            results[idx] = cli.transport_info().cwnd;
        }
        match alg {
            CongestionAlgorithm::Reno => {
                // Standard Reno ECN: 10_000 * 0.5 = 5_000; ABE Reno: 10_000 * 0.8 = 8_000.
                assert_eq!(results, [5_000, 8_000], "Reno AccECN + ABE");
            }
            CongestionAlgorithm::Cubic => {
                // Standard CUBIC ECN: 10_000 * 0.7 = 7_000; ABE CUBIC: 10_000 * 0.85 = 8_500.
                assert_eq!(results, [7_000, 8_500], "CUBIC AccECN + ABE");
            }
        }
    }

    // Verify AccECN connection is rejected from HotFastPathConn graduation (RecoveryOrEcn),
    // preserving exact 64B HotFastPathConn with zero steady-state non-ECN cost.
    let cfg = accecn_cfg();
    let (cli, _, cid, _) = ep_pair_accecn(cfg.clone(), cfg);
    assert_eq!(
        cli.fast_path_diagnose_graduate_reject(cid, 4, 1460, 16_384, false),
        FastPathGraduateRejectReason::RecoveryOrEcn
    );
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.3
//= type=test
//# If a TCP Server that implements AccECN receives a SYN with the three
//# TCP header flags (AE,CWR,ECE) set to any combination other than
//# (0,0,0), (0,1,1), or (1,1,1) and it does not have logic specific to
//# such a combination, the Server MUST negotiate the use of AccECN as if
//# the three flags had been set to (1,1,1).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.4.1
//= type=test
//# If the sender of an AccECN SYN (the TCP Client) times out before
//# receiving the SYN/ACK, it SHOULD attempt to negotiate the use of
//# AccECN at least one more time by continuing to set all three TCP-ECN
//# flags (AE,CWR,ECE) = (1,1,1) on the first retransmitted SYN (using
//# the usual retransmission timeouts).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.4.1
//= type=test
//# If this first retransmission
//# also fails to be acknowledged, in deployment scenarios where AccECN
//# path traversal might be problematic, the TCP Client SHOULD send
//# subsequent retransmissions of the SYN with the three TCP-ECN flags
//# cleared (AE,CWR,ECE) = (0,0,0).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.4.1
//= type=test
//# Such a retransmitted SYN MUST use
//# the same initial sequence number (ISN) as the original SYN.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST NOT send a 'Classic' ECN-setup SYN [RFC3168] with
//# (AE,CWR,ECE) = (0,1,1) and a SYN with (AE,CWR,ECE) = (1,1,1)
//# requesting AccECN feedback within the same connection;

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST NOT send a 'Classic' ECN-setup SYN/ACK [RFC3168] with
//# (AE,CWR,ECE) = (0,0,1) and a SYN/ACK agreeing to use AccECN
//# feedback within the same connection;

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST reset the connection with a RST packet, if it receives a
//# 'Classic' ECN-setup SYN with (AE,CWR,ECE) = (0,1,1) and a SYN
//# requesting AccECN feedback during the same handshake;

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  SHOULD acknowledge a valid SYN arriving with (AE,CWR,ECE) =
//# (0,0,0) by emitting an AccECN SYN/ACK (with the appropriate
//# combination of TCP-ECN flags to feed back the IP-ECN field of
//# this latest SYN);

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  SHOULD respond to any subsequent valid SYN using a SYN/ACK with
//# (AE,CWR,ECE) = (0,0,0), even if the SYN is offering to
//# negotiate Classic ECN or AccECN feedback mode.

#[test]
fn rfc9768_retransmitted_syn_preserves_negotiated_mode_and_delayed_synack() {
    let t = tuple();
    // 1. Client sends AccECN SYN (1,1,1) -> Server enters AccECN and emits SYN-ACK #1 (delayed).
    //    Client times out SYN and retransmits non-ECN SYN (0,0,0) (NEVER Classic 0,1,1!).
    //    Server receives retransmitted (0,0,0) SYN -> MUST stay in AccECN mode (disabling ECT),
    //    and delayed original AccECN SYN-ACK puts Client in AccECN too -> symmetric AccECN!
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    let (syn1, _) = tx_conn(&mut cli, 1).unwrap();
    let syn1_seg = wire::parse(ip_of(t), &syn1).unwrap();
    assert_eq!(syn1_seg.header.ace(), 0b111);

    let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn1_seg, 0).unwrap();
    let (synack1, _) = tx_conn(&mut srv, 2).unwrap();
    assert!(srv.is_accecn());

    // Client SYN RTO #1 -> 1st retransmitted SYN MUST still request AccECN (1,1,1) with same ISN (§3.1.4.1 #1, #3).
    let syn_dl1 = cli.next_deadline().unwrap();
    cli.timeout(syn_dl1).unwrap();
    let (syn1_retx, _) = tx_conn(&mut cli, syn_dl1).unwrap();
    let syn1_retx_seg = wire::parse(ip_of(t), &syn1_retx).unwrap();
    assert_eq!(syn1_retx_seg.header.ace(), 0b111, "RFC 9768 §3.1.4.1: 1st SYN retx MUST keep (1,1,1)");
    assert_eq!(syn1_retx_seg.header.sequence, syn1_seg.header.sequence, "1st SYN retx MUST reuse ISN");

    // Client SYN RTO #2 -> 2nd retransmitted SYN MUST fall back to (0,0,0) with same ISN, never Classic (0,1,1).
    let syn_dl = cli.next_deadline().unwrap();
    cli.timeout(syn_dl).unwrap();
    let (syn2, _) = tx_conn(&mut cli, syn_dl).unwrap();
    let syn2_seg = wire::parse(ip_of(t), &syn2).unwrap();
    assert_eq!(syn2_seg.header.ace(), 0b000, "AccECN SYN fallback MUST use (0,0,0), never Classic");
    assert_eq!(syn2_seg.header.sequence, syn1_seg.header.sequence, "2nd SYN retx MUST reuse ISN");

    // Server receives retransmitted (0,0,0) SYN -> MUST remain in AccECN mode and disable server ECT.
    rx_conn(&mut srv, ip_of(t), syn_dl + 1, 0, &syn2);
    assert!(srv.is_accecn(), "RFC 9768 §3.1.5: server MUST NOT switch out of AccECN on (0,0,0) SYN");
    let (synack2, _) = tx_conn(&mut srv, syn_dl + 1).unwrap();
    let synack2_seg = wire::parse(ip_of(reverse(t)), &synack2).unwrap();
    assert_eq!(synack2_seg.header.ace(), 0b010, "server still replies AccECN SYN-ACK");
    assert_eq!(synack2_seg.options.accecn, None, "§3.2.3.2.2: retried SYN-ACK omits AccECN option");

    // Delayed original SYN-ACK #1 arrives at client -> BOTH ends agree on AccECN mode!
    rx_conn(&mut cli, ip_of(reverse(t)), syn_dl + 2, 0, &synack1);
    assert!(cli.is_accecn());
    let (ack3, _) = tx_conn(&mut cli, syn_dl + 2).unwrap();
    rx_conn(&mut srv, ip_of(t), syn_dl + 3, 0, &ack3);
    assert!(cli.is_accecn() && srv.is_accecn());
    // Server MUST NOT send ECT after receiving (0,0,0) SYN during handshake (§3.1.5).
    srv.write(b"from-server").unwrap();
    let (_, srv_data_ecn) = tx_conn(&mut srv, syn_dl + 10).unwrap();
    assert_eq!(srv_data_ecn, 0, "server MUST NOT set ECT after seeing (0,0,0) SYN");

    // 2. Server already in Not-ECN (first SYN had 0,0,0) receiving delayed (1,1,1) SYN MUST stay Not-ECN.
    let mut srv_no = Connection::passive_with_tc(reverse(t), accecn_cfg(), 6000, 1, &syn2_seg, 0).unwrap();
    assert!(!srv_no.is_accecn());
    let _ = tx_conn(&mut srv_no, 1).unwrap();
    rx_conn(&mut srv_no, ip_of(t), 2, 0, &syn1);
    assert!(!srv_no.is_accecn(), "server in Not-ECN MUST NOT switch to AccECN on delayed SYN");
    let (sa_no, _) = tx_conn(&mut srv_no, 2).unwrap();
    assert_eq!(wire::parse(ip_of(reverse(t)), &sa_no).unwrap().header.ace(), 0b000);

    // 3. Conflicting Classic (0,1,1) SYN after AccECN (1,1,1) SYN during same handshake -> MUST RST (§3.1.5).
    let mut srv_rst = Connection::passive_with_tc(reverse(t), accecn_cfg(), 7000, 1, &syn1_seg, 0).unwrap();
    let _ = tx_conn(&mut srv_rst, 1).unwrap();
    let mut classic_syn_h = syn1_seg.header;
    classic_syn_h.set_ace(0b011);
    let classic_syn = raw_seg(ip_of(t), classic_syn_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
    rx_conn(&mut srv_rst, ip_of(t), 2, 0, &classic_syn);
    let (rst_pkt, _) = tx_conn(&mut srv_rst, 2).expect("conflicting Classic+AccECN SYN must emit RST");
    assert_ne!(wire::parse(ip_of(reverse(t)), &rst_pkt).unwrap().header.flags & wire::RST, 0);

    // 4. Forward compatibility (§3.1.3): non-standard SYN flags (e.g. 0b100) negotiate AccECN.
    let mut fc_syn_h = syn1_seg.header;
    fc_syn_h.set_ace(0b100);
    let fc_syn = raw_seg(ip_of(t), fc_syn_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
    let fc_syn_seg = wire::parse(ip_of(t), &fc_syn).unwrap();
    let srv_fc = Connection::passive_with_tc(reverse(t), accecn_cfg(), 8000, 1, &fc_syn_seg, 0).unwrap();
    assert!(srv_fc.is_accecn(), "RFC 9768 §3.1.3: forward-compat SYN flags must negotiate AccECN");
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
//= type=test
//# +============+==========================+=====================+
//# | ACE on ACK | IP-ECN Codepoint on SYN/ | s.cep of TCP Server |
//# | of SYN/ACK | ACK Inferred by Server   | in AccECN Mode      |
//# +============+==========================+=====================+
//# | 0b000      | {Notes 1, 3}             | Disable s.cep       |
//# +------------+--------------------------+---------------------+
//# | 0b001      | {Notes 2, 3}             | 5                   |
//# +------------+--------------------------+---------------------+
//# | 0b010      | Not-ECT                  | 5                   |
//# +------------+--------------------------+---------------------+
//# | 0b011      | ECT(1)                   | 5                   |
//# +------------+--------------------------+---------------------+
//# | 0b100      | ECT(0)                   | 5                   |
//# +------------+--------------------------+---------------------+
//# | 0b101      | Currently Unused {Note   | 5                   |
//# |            | 2}                       |                     |
//# +------------+--------------------------+---------------------+
//# | 0b110      | CE                       | 6                   |
//# +------------+--------------------------+---------------------+
//# | 0b111      | Currently Unused {Note   | 5                   |
//# |            | 2}                       |                     |
//# +------------+--------------------------+---------------------+
//#
//# Table 4: Meaning of the ACE Field on the ACK of the SYN/ACK

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
//= type=test
//# Note 1:  If the Server is in AccECN mode and in SYN-RCVD state, and
//# if it receives a value of zero on a pure ACK with SYN=0 and
//# no SACK blocks, for the rest of the connection the Server
//# MUST NOT set ECT on outgoing packets and MUST NOT respond to
//# AccECN feedback.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
//= type=test
//# Nonetheless, as a Data Receiver, it MUST
//# NOT disable AccECN feedback.

#[test]
fn rfc9768_table4_third_leg_ace_zero_and_unused_values() {
    let t = tuple();
    // 1. 3rd-leg pure ACK (no SACK) with ACE=0b000:
    //    MUST NOT decode as (0+8-5)%8 = 3 spurious CE marks; MUST disable server ECT and s.cep,
    //    while still feeding back incoming CE marks as Data Receiver (RFC 9768 §3.2.2.1 Table 4 Note 1).
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
    let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
    let _ = tx_conn(&mut srv, 2).unwrap();
    let mut ack0_h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 32768, urgent_pointer: 0,
    };
    ack0_h.set_ace(0b000);
    let ack0 = raw_seg(ip_of(t), ack0_h, &Options::default(), &[]);
    rx_conn(&mut srv, ip_of(t), 4, 0, &ack0);
    assert!(srv.is_accecn() && srv.accecn_bleached());
    assert_eq!(srv.accecn_counters().1, 5, "ACE=000 on 3rd-leg ACK MUST NOT add 3 spurious CE marks");
    assert_eq!(srv.transport_info().cwnd, 10_000, "no spurious ECN cwnd reduction on ACE=000");
    assert!(!srv.transport_info().ecn_response);
    // Server MUST NOT set ECT on outgoing data.
    srv.write(b"server-data").unwrap();
    let (_, srv_ecn) = tx_conn(&mut srv, 10).unwrap();
    assert_eq!(srv_ecn, 0, "Table 4 Note 1: server MUST NOT set ECT after ACE=000");
    // Server MUST ignore future incoming ACE feedback (s.cep disabled), yet still increment r.cep on RX CE!
    let mut ce_from_cli = Header {
        sequence: 1001, acknowledgment: 5001 + 11, flags: ACK, ..ack0_h
    };
    ce_from_cli.set_ace(7);
    let cli_pkt = raw_seg(ip_of(t), ce_from_cli, &Options::default(), b"ce-in");
    rx_conn(&mut srv, ip_of(t), 15, 3, &cli_pkt);
    assert_eq!(srv.accecn_counters().1, 5, "s.cep remains disabled");
    assert_eq!(srv.accecn_counters().0, 6, "server as Data Receiver MUST still feed back RX CE");
    assert_eq!(srv.transport_info().cwnd, 10_011, "server MUST NOT cut cwnd on AccECN feedback when s.cep disabled (grows +11B normally)");

    // 2. Unused Table 4 values (0b001, 0b101, 0b111) on 3rd-leg pure ACK -> forward-compat s.cep = 5, no CE!
    for unused_ace in [0b001u8, 0b101, 0b111] {
        let mut srv_u = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
        let _ = tx_conn(&mut srv_u, 2).unwrap();
        let mut h = ack0_h;
        h.set_ace(unused_ace);
        let pkt = raw_seg(ip_of(t), h, &Options::default(), &[]);
        rx_conn(&mut srv_u, ip_of(t), 4, 0, &pkt);
        assert_eq!(srv_u.accecn_counters().1, 5, "unused ACE={unused_ace:#05b} must set s.cep=5");
        assert_eq!(srv_u.transport_info().cwnd, 10_000, "unused ACE={unused_ace:#05b} must not trigger CE");
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.2
//= type=test
//# If the Data Sender has not received AccECN TCP Options to give it
//# more dependable information, and it detects that the ACE field could
//# have cycled, it SHOULD deem whether it cycled by taking the safest
//# likely case under the prevailing conditions.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.2
//= type=test
//# An implementation MAY use an
//# alternative algorithm as long as it satisfies the requirements in
//# this subsection.

#[test]
fn rfc9768_mod8_wrap_to_zero_without_option_detected_conservatively() {
    let t = tuple();
    let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(accecn_cfg(), accecn_cfg(), 0, 0);
    // Send 8 full-MSS segments (8000B).
    cli.write(&vec![0x5a; 8000]).unwrap();
    for k in 0..8u64 {
        let _ = tx_conn(&mut cli, 10 + k).unwrap();
    }
    let cwnd_before = cli.transport_info().cwnd;
    // Deliver ONE optionless ACK covering all 8000B with ACE=5 (mod-8 wrapped 5 -> 13 -> 5, raw delta 0!).
    let mut ack_h = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5001, acknowledgment: 1001 + 8000, flags: ACK, ae: false, window: 65535, urgent_pointer: 0,
    };
    ack_h.set_ace(5);
    let optless_ack = raw_seg(ip_of(reverse(t)), ack_h, &Options::default(), &[]);
    rx_conn(&mut cli, ip_of(reverse(t)), 50, 0, &optless_ack);
    assert_eq!(
        cli.accecn_counters().1, 13,
        "RFC 9768 §3.2.2.5.2: 8-packet mod-8 wrap without AccECN option MUST decode as +8 CE marks"
    );
    assert!(cli.transport_info().cwnd < cwnd_before, "detected mod-8 wrap must trigger ECN reduction");

    // Contrast: when 8 ECT(0) full-MSS segments are confirmed by 1-field AccECN0(EE0B += 8000)
    // (no ECEB field because r.ceb never changed), s.cep MUST stay 5 (no false positive!).
    let (mut cli2, _srv2, _, _, _) = handshake_conns_confirmed(accecn_cfg(), accecn_cfg(), 0, 0);
    cli2.write(&vec![0x5b; 8000]).unwrap();
    for k in 0..8u64 {
        let _ = tx_conn(&mut cli2, 10 + k).unwrap();
    }
    let cwnd2_before = cli2.transport_info().cwnd;
    let opt_e0 = AccEcnOption::new(AccEcnOrder::Order0, 1, 8001, 0, 1).unwrap();
    let ack_e0 = raw_seg(
        ip_of(reverse(t)),
        ack_h,
        &Options { accecn: Some(opt_e0), ..Options::default() },
        &[],
    );
    rx_conn(&mut cli2, ip_of(reverse(t)), 50, 0, &ack_e0);
    assert_eq!(cli2.accecn_counters().1, 5, "EE0B accounting for all 8000B confirms 0 CE marks");
    assert!(cli2.transport_info().cwnd >= cwnd2_before);
}

#[test]
fn rfc9768_ace_only_followed_by_eceb_no_phantom_plus8() {
    let t = tuple();
    let (mut cli, _srv, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
    cli.write(&vec![0x33; 2000]).unwrap();
    let _ = tx_conn(&mut cli, 10).unwrap();
    let _ = tx_conn(&mut cli, 11).unwrap();

    // ACK #1: ACE-only CE mark (ACE=6, NO AccECN option) for first 1000B -> s.cep advances 5 -> 6.
    let mut h1 = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5001, acknowledgment: 1001 + 1000, flags: ACK, ae: false, window: 65535, urgent_pointer: 0,
    };
    h1.set_ace(6);
    let ack1 = raw_seg(ip_of(reverse(t)), h1, &Options::default(), &[]);
    rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &ack1);
    assert_eq!(cli.accecn_counters().1, 6);
    assert_eq!(cli.accecn_counters().3 .1, 0);

    // Send another segment beyond the ECN window so a spurious second ECN response would cut cwnd again.
    cli.write(&vec![0x44; 1000]).unwrap();
    let _ = tx_conn(&mut cli, 25).unwrap();
    let cwnd_after_first = cli.transport_info().cwnd;

    // ACK #2: ACE still 6 (0 new CE packets!), now carrying AccECN option reporting ECEB=1000
    // for the SAME earlier CE packet -> MUST NOT add a phantom +8 wrap or trigger a 2nd ECN cut!
    let h2 = Header { acknowledgment: 1001 + 2000, ..h1 };
    let opt2 = AccEcnOption::new(AccEcnOrder::Order0, 2, 1001, 1000, 1).unwrap();
    let ack2 = raw_seg(
        ip_of(reverse(t)),
        h2,
        &Options { accecn: Some(opt2), ..Options::default() },
        &[],
    );
    rx_conn(&mut cli, ip_of(reverse(t)), 30, 0, &ack2);
    assert_eq!(cli.accecn_counters().1, 6, "aligned ECEB must NOT add +8 phantom CE marks");
    assert_eq!(cli.accecn_counters().3 .1, 1000);
    assert!(cli.transport_info().cwnd >= cwnd_after_first, "no spurious 2nd ECN reaction");
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2
//= type=test
//# Whenever a Data Receiver feeds back the value of any counter, it MUST
//# report the most recent value, no matter whether it is in a pure ACK,
//# or an ACK piggybacked on a packet used by the other half-connection,
//# whether a new payload data or a retransmission.

#[test]
fn rfc9768_small_mss_retransmission_omits_accecn_option_no_stall() {
    let t = tuple();
    let small_cfg = ConnectionConfig { mss: 8, ..accecn_cfg() };
    let (mut cli, mut srv, _, _, _) = handshake_conns(small_cfg.clone(), small_cfg, 0, 0);
    // Have srv send a CE byte to cli so cli has a pending AccECN option (8-12B > mss=8)!
    srv.write(b"x").unwrap();
    let (srv_p, _) = tx_conn(&mut srv, 10).unwrap();
    rx_conn(&mut cli, ip_of(reverse(t)), 11, 3, &srv_p);

    // Client sends 8 bytes (unsent_now becomes 0), then RTO fires!
    cli.write(b"12345678").unwrap();
    let (orig, _) = tx_conn(&mut cli, 12).unwrap();
    assert_eq!(wire::parse(ip_of(t), &orig).unwrap().payload.len(), 8);
    // Make AccECN option pending again right before RTO retransmission (unsent_now == false!).
    srv.write(b"y").unwrap();
    let (srv_p2, _) = tx_conn(&mut srv, 15).unwrap();
    rx_conn(&mut cli, ip_of(reverse(t)), 16, 3, &srv_p2);

    let rto_dl = cli.next_deadline().unwrap();
    cli.timeout(rto_dl).unwrap();
    let (retx, _) = tx_conn(&mut cli, rto_dl).expect("small-MSS retransmission must not stall");
    let retx_seg = wire::parse(ip_of(t), &retx).unwrap();
    assert_eq!(retx_seg.payload, b"12345678", "retransmission must carry full 8B payload, not 0B stall");
    assert_eq!(retx_seg.options.accecn, None, "optional AccECN option omitted when it leaves <1B payload");
    assert_eq!(retx_seg.header.ace(), 7, "mandatory 3-bit ACE field still reports r_cep=7");
}

#[test]
fn rfc9768_mtu_shrink_drops_accecn_option_preserving_sack_and_payload() {
    let cfg = ConnectionConfig {
        timestamps: true,
        pmtud: Some(crate::PmtudConfig::new(1500)),
        ..accecn_cfg()
    };
    let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg);
    srv.enable_output_reservations().unwrap();
    // Create 1 SACK block + pending AccECN option (ECT(0) + CE) + queued reply data on srv.
    let mut buf = [0u8; 2048];
    cli.write(cid, &vec![0x11; 2000]).unwrap();
    let _lost = cli.poll_transmit(10, &mut buf, 8).unwrap().packet.unwrap();
    let p2 = cli.poll_transmit(11, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(12, p2.ip, 3, &buf[..p2.len]).unwrap(); // OOO CE -> SACK block + AccECN opt!
    srv.write(sid, b"reply-payload").unwrap();
    let (poll, att) = srv.poll_reserved_transmit_for(13, sid, &mut buf, 8).unwrap();
    let pkt = poll.packet.unwrap();
    let att = att.unwrap();
    let orig_seg = wire::parse(pkt.ip, &buf[..pkt.len]).unwrap();
    assert!(orig_seg.options.timestamps.is_some());
    assert_eq!(orig_seg.options.sack_blocks.iter().flatten().count(), 1);
    assert!(orig_seg.options.accecn.is_some());
    assert!(!orig_seg.payload.is_empty());

    // Shrink first-hop IPv4 MTU to 70 bytes (20 IPv4 + 50 TCP):
    // 20 (TCP) + 12 (TS) + 12 (1 SACK) = 44 bytes, leaving 6 bytes for payload — fits ONLY if AccECN option is dropped!
    srv.set_first_hop_mtu(14, sid, 70).unwrap();
    srv.reject_unsubmitted(att).unwrap();
    let (poll2, att2) = srv
        .poll_reserved_transmit_for(14, sid, &mut buf, 8)
        .expect("MTU shrink must drop optional AccECN option instead of ReservationMtuTooSmall");
    let frag = poll2.packet.unwrap();
    let att2 = att2.unwrap();
    let frag_seg = wire::parse(frag.ip, &buf[..frag.len]).unwrap();
    assert!(frag_seg.options.timestamps.is_some());
    assert_eq!(frag_seg.options.sack_blocks.iter().flatten().count(), 1, "SACK must be preserved");
    assert_eq!(frag_seg.options.accecn, None, "optional AccECN option dropped first");
    assert!(!frag_seg.payload.is_empty(), "payload must fit after dropping AccECN option");
    assert_eq!(frag_seg.header.ace(), 6, "mandatory 3-bit ACE field preserved");
    assert!(srv.accept_transmit(14, att2).unwrap());
    assert_eq!(srv.state(sid).unwrap(), crate::State::Established);
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
//= type=test
//# It is RECOMMENDED that the AccECN protocol be implemented alongside
//# Selective Acknowledgement (SACK) [RFC2018].

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
//= type=test
//# Whenever the Data Sender receives an ACK with SYN=0 (with or without
//# data), it first checks whether it has already been superseded
//# (defined in Appendix A.1) by another ACK in which case it ignores the
//# ECN feedback.  If the ACK has not been superseded, and if the special
//# handshake encoding in Section 3.2.2.1 does not apply, the Data Sender
//# decodes the ACE field as follows (see Appendix A.2 for examples).
//#
//# *  It takes the least significant 3 bits of its local s.cep counter
//# and subtracts them from the incoming ACE counter to work out the
//# minimum positive increment it could apply to s.cep (assuming the
//# ACE field only wrapped once at most).
//#
//# *  It then follows the safety procedures in Section 3.2.2.5.2 to
//# calculate or estimate how many packets the ACK could have
//# acknowledged under the prevailing conditions to determine whether
//# the ACE field might have wrapped more than once.

#[test]
fn rfc9768_reordered_sack_acks_same_cum_ack_ignore_stale_ace() {
    let t = tuple();
    let (mut cli, _srv, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
    cli.write(&vec![0xaa; 4000]).unwrap();
    for k in 0..4u64 {
        let _ = tx_conn(&mut cli, 10 + k).unwrap();
    }
    let base = 1001u32;
    let base_h = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5001, acknowledgment: base, flags: ACK, ae: false, window: 65535, urgent_pointer: 0,
    };

    // Newer SACK ACK #2 arrives FIRST: SACK [base+1000..base+3000), ACE=6 (+1 CE mark).
    let mut h2 = base_h;
    h2.set_ace(6);
    let mut opts2 = Options::default();
    opts2.sack_blocks[0] = Some((base + 1000, base + 3000));
    let ack2 = raw_seg(ip_of(reverse(t)), h2, &opts2, &[]);
    rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &ack2);
    assert_eq!(cli.accecn_counters().1, 6);

    // Reordered older SACK ACK #1 arrives SECOND: same cum ACK, narrower SACK [base+1000..base+2000), ACE=5!
    // MUST be detected as superseded and ignored (NOT decoded as (5+8-6)%8 = +7 CE marks!).
    let mut h1 = base_h;
    h1.set_ace(5);
    let mut opts1 = Options::default();
    opts1.sack_blocks[0] = Some((base + 1000, base + 2000));
    let ack1 = raw_seg(ip_of(reverse(t)), h1, &opts1, &[]);
    rx_conn(&mut cli, ip_of(reverse(t)), 21, 0, &ack1);
    assert_eq!(
        cli.accecn_counters().1, 6,
        "reordered older SACK ACK with identical cum ACK MUST NOT decode stale ACE as +7 CE marks"
    );
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
//= type=test
//# Whenever the Data Receiver sends an ACK with SYN=0 (with or without data), unless the handshake encoding in Section 3.2.2.1 applies, the Data Receiver MUST encode the least significant 3 bits of its r.cep counter into the ACE field (see Appendix A.2).

#[test]
fn rfc9768_lro_gro_coalesced_ce_increments_r_cep_by_segment_count() {
    let t = tuple();
    let (mut cli, mut srv, _, _, _) = handshake_conns_confirmed(accecn_cfg(), accecn_cfg(), 0, 0);
    // Deliver a hardware-coalesced LRO/GRO aggregate of 4 x 1000B CE-marked segments.
    let mut h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65535, urgent_pointer: 0,
    };
    h.set_ace(5);
    let agg_bytes = raw_seg(ip_of(t), h, &Options::default(), &vec![0x7e; 4000]);
    let agg_seg = wire::parse(ip_of(t), &agg_bytes).unwrap();
    let meta = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(1000),
        ..RxPacketMetadata::default()
    };
    srv.input_with_metadata(10, 3, &agg_seg, meta).unwrap();
    assert_eq!(srv.accecn_counters().0, 9, "4 coalesced CE segments must increment r_cep by 4 (5->9)");
    assert_eq!(srv.accecn_counters().2 .1, 4000, "r_ceb must add all 4000 coalesced payload bytes");

    let (ack, _) = tx_conn(&mut srv, 10).unwrap();
    let ack_seg = wire::parse(ip_of(reverse(t)), &ack).unwrap();
    assert_eq!(ack_seg.header.ace(), 9 % 8);
    assert_eq!(ack_seg.options.accecn.unwrap().eceb(), Some(4000));
    // Verify sender decodes exact +4 without phantom +8 wrap.
    cli.write(&vec![0x7e; 4000]).unwrap();
    for k in 0..4u64 {
        let _ = tx_conn(&mut cli, 10 + k).unwrap();
    }
    rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &ack);
    assert_eq!(cli.accecn_counters().1, 9);
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.1
//= type=test
//# Increment-Triggered ACKs:  An AccECN receiver of a packet MUST emit
//# an ACK if 'n' CE marks have arrived since the previous ACK.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.1
//= type=test
//# If
//# there is no unacknowledged data at the receiver, 'n' SHOULD be 3
//# and MUST be no less than 3.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.1
//= type=test
//# In either case, 'n' MUST be no
//# greater than 7.

#[test]
fn rfc9768_consecutive_ce_pure_acks_trigger_feedback_every_3() {
    let t = tuple();
    let (_cli, mut srv, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
    let mut pure_ack_h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65535, urgent_pointer: 0,
    };
    pure_ack_h.set_ace(5);
    let pure_ack = raw_seg(ip_of(t), pure_ack_h, &Options::default(), &[]);

    // 1st and 2nd CE pure ACKs (no unacked data): increment r_cep, MUST NOT emit ACK yet (n >= 3).
    rx_conn(&mut srv, ip_of(t), 10, 3, &pure_ack);
    assert_eq!(srv.accecn_counters().0, 6);
    assert!(tx_conn(&mut srv, 10).is_none());

    rx_conn(&mut srv, ip_of(t), 11, 3, &pure_ack);
    assert_eq!(srv.accecn_counters().0, 7);
    assert!(tx_conn(&mut srv, 11).is_none());

    // 3rd consecutive CE pure ACK: RFC 9768 §3.2.2.5.1 MUST emit feedback ACK (no SACK blocks)!
    rx_conn(&mut srv, ip_of(t), 12, 3, &pure_ack);
    assert_eq!(srv.accecn_counters().0, 8);
    let (fb1, fb1_ecn) = tx_conn(&mut srv, 12).expect("3rd CE pure ACK must trigger immediate ACK");
    let fb1_seg = wire::parse(ip_of(reverse(t)), &fb1).unwrap();
    assert_eq!((fb1_ecn, fb1_seg.header.ace(), fb1_seg.carries_sack()), (0, 8 % 8, false));

    // Counter resets on emit: 4th & 5th stay quiet, 6th emits again (damped 1:3, no ACK loop).
    rx_conn(&mut srv, ip_of(t), 13, 3, &pure_ack);
    assert!(tx_conn(&mut srv, 13).is_none());
    rx_conn(&mut srv, ip_of(t), 14, 3, &pure_ack);
    assert!(tx_conn(&mut srv, 14).is_none());
    rx_conn(&mut srv, ip_of(t), 15, 3, &pure_ack);
    let (fb2, _) = tx_conn(&mut srv, 15).expect("6th CE pure ACK must trigger next feedback ACK");
    assert_eq!(wire::parse(ip_of(reverse(t)), &fb2).unwrap().header.ace(), 11 % 8);

    // With 1 unacked non-CE data segment (delayed ACK active), n = 2 CE pure ACKs triggers ACK.
    let delayed_cfg = ConnectionConfig { delayed_ack_us: 200_000, ..accecn_cfg() };
    let (_c2, mut s2, _, _, _) = handshake_conns(delayed_cfg.clone(), delayed_cfg, 0, 0);
    let data1 = raw_seg(ip_of(t), pure_ack_h, &Options::default(), &[1u8; 100]);
    rx_conn(&mut s2, ip_of(t), 20, 2, &data1);
    assert!(tx_conn(&mut s2, 20).is_none(), "delayed ACK holds 1st non-CE data segment");
    let pa2 = raw_seg(ip_of(t), Header { sequence: 1101, ..pure_ack_h }, &Options::default(), &[]);
    rx_conn(&mut s2, ip_of(t), 21, 3, &pa2);
    assert!(tx_conn(&mut s2, 21).is_none(), "1 CE pure ACK < n=2");
    rx_conn(&mut s2, ip_of(t), 22, 3, &pa2);
    let (fb_u, _) = tx_conn(&mut s2, 22).expect("2nd CE pure ACK with unacked data triggers ACK");
    assert_eq!(wire::parse(ip_of(reverse(t)), &fb_u).unwrap().header.ace(), 7);
}

#[test]
fn rfc9768_tfo_partial_accept_zero_rwnd_third_ack_uses_snd_una() {
    let t = tuple();
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    assert_eq!(cli.prepare_fast_open_without_cookie(Some(1000), &[0xab; 100], usize::MAX).unwrap(), 100);
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
    assert_eq!((syn_seg.header.sequence, syn_seg.payload.len(), syn_seg.header.ace()), (1000, 100, 0b111));

    // Server SYN-ACK partially accepts 40 bytes (ACK = 1041) AND advertises rwnd = 0!
    let mut sa_h = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5000, acknowledgment: 1041, flags: SYN | ACK, ae: false, window: 0, urgent_pointer: 0,
    };
    sa_h.set_ace(0b010);
    let sa = raw_seg(ip_of(reverse(t)), sa_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
    rx_conn(&mut cli, ip_of(reverse(t)), 2, 0, &sa);

    // 3rd-leg pure ACK MUST use SEQ = SND.UNA (1041), NOT SND.NXT (1101) outside rwnd=0!
    let (ack3, _) = tx_conn(&mut cli, 3).unwrap();
    let ack3_seg = wire::parse(ip_of(t), &ack3).unwrap();
    assert_eq!(
        (ack3_seg.header.sequence, ack3_seg.payload.len(), ack3_seg.header.ace()),
        (1041, 0, 0b010),
        "3rd-leg pure ACK with TFO partial accept + rwnd=0 MUST use SND.UNA inside peer window"
    );
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.2
//= type=test
//# If a host falls back to not sending AccECN Options, it will continue
//# to process any incoming AccECN Options as normal.

#[test]
fn rfc9768_middlebox_dropping_third_leg_accecn_option_completes_handshake() {
    let t = tuple();
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
    let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
    let (synack1, _) = tx_conn(&mut srv, 2).unwrap();
    rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &synack1);

    // 1. Client emits 3rd-leg ACK #1 carrying AccECN option -> middlebox DROPS it!
    let (ack3_1, _) = tx_conn(&mut cli, 3).unwrap();
    let ack3_1_seg = wire::parse(ip_of(t), &ack3_1).unwrap();
    assert!(ack3_1_seg.options.accecn.is_some());
    assert_eq!(srv.state(), crate::State::SynReceived);

    // 2. Server SYN-ACK RTO -> retransmits SYN-ACK #2 (without AccECN option per §3.2.3.2.2).
    let srv_dl = srv.next_deadline().unwrap();
    srv.timeout(srv_dl).unwrap();
    let (synack2, _) = tx_conn(&mut srv, srv_dl).unwrap();
    let synack2_seg = wire::parse(ip_of(reverse(t)), &synack2).unwrap();
    assert_eq!(synack2_seg.options.accecn, None);

    // 3. Client receives retransmitted SYN-ACK #2 -> omits AccECN option on retried 3rd-leg ACK #2!
    rx_conn(&mut cli, ip_of(reverse(t)), srv_dl + 1, 0, &synack2);
    let (ack3_2, _) = tx_conn(&mut cli, srv_dl + 1).unwrap();
    let ack3_2_seg = wire::parse(ip_of(t), &ack3_2).unwrap();
    assert_eq!(ack3_2_seg.options.accecn, None, "retried 3rd-leg ACK MUST omit AccECN option");
    assert_eq!(ack3_2_seg.header.ace(), 0b010, "retried 3rd-leg ACK still carries Table 3 ACE");

    // 4. Retried 3rd-leg ACK passes middlebox -> server reaches Established cleanly!
    rx_conn(&mut srv, ip_of(t), srv_dl + 2, 0, &ack3_2);
    assert_eq!(srv.state(), crate::State::Established);
    assert!(srv.is_accecn() && cli.is_accecn());

    // 5. Both endpoints disabled outgoing AccECN options after handshake fallback,
    //    while Client STILL decodes incoming AccECN options (§3.2.3.2.2)!
    cli.write(b"post-hs").unwrap();
    let (data_c, _) = tx_conn(&mut cli, srv_dl + 5).unwrap();
    assert_eq!(wire::parse(ip_of(t), &data_c).unwrap().options.accecn, None);
    rx_conn(&mut srv, ip_of(t), srv_dl + 6, 3, &data_c);
    let (srv_ack, _) = tx_conn(&mut srv, srv_dl + 6).unwrap();
    let srv_ack_seg = wire::parse(ip_of(reverse(t)), &srv_ack).unwrap();
    assert_eq!(
        srv_ack_seg.options.accecn, None,
        "server MUST keep outgoing AccECN options disabled after SYN-ACK fallback"
    );
    // Inject an incoming peer ACK carrying an AccECN option to prove Client still decodes it.
    let mut opt_ack_h = srv_ack_seg.header;
    opt_ack_h.set_ace(6);
    let peer_opt = wire::AccEcnOption::new(wire::AccEcnOrder::Order0, 3, 1, 7, 1);
    let opt_ack = raw_seg(
        ip_of(reverse(t)),
        opt_ack_h,
        &Options { accecn: peer_opt, ..Options::default() },
        &[],
    );
    rx_conn(&mut cli, ip_of(reverse(t)), srv_dl + 7, 0, &opt_ack);
    assert_eq!(cli.accecn_counters().1, 6);
    assert_eq!(cli.accecn_counters().3 .1, 7, "client still processes incoming AccECN options");
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
//= type=test
//# *  while the same counter continues to increment, it SHOULD
//# include the counter every n ACKs as consistently as possible,
//# where n can be chosen by the implementer;

#[test]
fn rfc9768_non_sack_ooo_ee0b_gap_fill_no_phantom_8_ce() {
    // Regression [AccECN P1 #1]: Non-SACK OOO segments already reported via EE0B MUST NOT
    // be re-attributed as 8 phantom CE marks when the lost gap fills and cumulative ACK jumps!
    let t = tuple();
    let cfg = ConnectionConfig { sack: false, ..accecn_cfg() };
    let (mut cli, mut srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
    cli.write(&vec![0x5a; 9000]).unwrap();
    let mut segs = Vec::new();
    for k in 0..9u64 {
        segs.push(tx_conn(&mut cli, 10 + k).unwrap());
    }
    // Drop segs[0] ([0..1000)); deliver segs[1..9] (8 OOO segments) with ECT(0) (tc=2).
    // Receiver emits dupACKs carrying EE0B (+1000 each = +8000 total) with ACE = 5.
    for (idx, (pkt, ecn)) in segs.iter().enumerate().skip(1) {
        assert_eq!(*ecn, 2);
        rx_conn(&mut srv, ip_of(t), 30 + idx as u64, 2, pkt);
        let (dup, _) = tx_conn(&mut srv, 30 + idx as u64).unwrap();
        let dup_seg = wire::parse(ip_of(reverse(t)), &dup).unwrap();
        assert_eq!(dup_seg.header.ace(), 5);
        assert!(dup_seg.options.accecn.is_some());
        rx_conn(&mut cli, ip_of(reverse(t)), 40 + idx as u64, 0, &dup);
    }
    assert_eq!(cli.accecn_counters().1, 5, "no CE marks during OOO ECT(0) dupACKs");

    // Retransmit lost segs[0] as Not-ECT (tc=0) -> fills gap, server emits cumulative ACK
    // covering all 9000 bytes with NO byte-counter change (no AccECN option!).
    rx_conn(&mut srv, ip_of(t), 60, 0, &segs[0].0);
    let (cum_ack, _) = tx_conn(&mut srv, 60).unwrap();
    let cum_seg = wire::parse(ip_of(reverse(t)), &cum_ack).unwrap();
    assert_eq!(cum_seg.header.acknowledgment, 1001 + 9000);
    assert_eq!(cum_seg.header.ace(), 5);
    assert_eq!(cum_seg.options.accecn, None, "unchanged byte counters omit option");

    rx_conn(&mut cli, ip_of(reverse(t)), 61, 0, &cum_ack);
    assert_eq!(
        cli.accecn_counters().1, 5,
        "cumulative ACK filling 8 non-SACK OOO segments already reported in EE0B MUST NOT add 8 phantom CE marks"
    );
    assert!(
        !cli.transport_info().ecn_response,
        "no spurious ECN response on cumulative ACK gap fill"
    );
}

#[test]
fn rfc9768_gso_and_shared_mtu_shrink_trims_accecn_and_sack_for_payload() {
    // Regression [AccECN P1 #3]: Both shared output (`fragment_shared`) and GSO (`fragment_with`)
    // MUST drop optional AccECN first and then trim SACK blocks under MTU shrink so payload
    // makes progress instead of returning ReservationMtuTooSmall.
    let cfg = ConnectionConfig {
        timestamps: true,
        pmtud: Some(crate::PmtudConfig::new(1500)),
        ..accecn_cfg()
    };

    // 1. Shared output with TS (12B) + 2 SACK blocks (20B) + AccECN (8B) = 40B options (header 60B).
    let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg.clone());
    srv.enable_output_reservations().unwrap();
    srv.enable_shared_output(4).unwrap();
    let mut buf = [0u8; 2048];
    let mut parts = Vec::with_capacity(4);

    // Send 4 segments from cli; drop #0 and #2 so srv holds 2 SACK blocks + pending AccECN counters.
    cli.write(cid, &vec![0xaa; 4000]).unwrap();
    let mut pkts = Vec::new();
    for k in 0..4u64 {
        let p = cli.poll_transmit(10 + k, &mut buf, 8).unwrap().packet.unwrap();
        pkts.push((p.ip, buf[..p.len].to_vec()));
    }
    srv.input_with_traffic_class(15, pkts[1].0, 3, &pkts[1].1).unwrap();
    srv.input_with_traffic_class(16, pkts[3].0, 2, &pkts[3].1).unwrap();

    srv.write_shared(sid, crate::Payload::from_vec(vec![0x55; 32]), false, false, None).unwrap();
    let (poll1, att1) = srv.poll_reserved_transmit_shared_for(17, sid, &mut buf, &mut parts, 8).unwrap();
    let p1 = poll1.packet.unwrap();
    let att1 = att1.unwrap();
    let p1_hdr_len = p1.len - parts.iter().map(crate::Payload::len).sum::<usize>();
    assert_eq!(
        p1_hdr_len, 60,
        "original shared header has 20 TCP + 12 TS + 20 (2 SACK) + 8 AccECN = 60B"
    );

    // Shrink MTU to 68 (IP payload limit 48 < 52B header!): MUST trim SACK from 2 -> 1 (44B header)
    // leaving 4B payload per fragment, completing all 32B without ReservationMtuTooSmall!
    srv.set_first_hop_mtu(18, sid, 68).unwrap();
    srv.reject_unsubmitted(att1).unwrap();
    let mut total = 0usize;
    let mut saw_trimmed_sack = false;
    while srv.is_output_reserved(sid) {
        let (poll_f, att_f) = srv
            .poll_reserved_transmit_shared_for(18, sid, &mut buf, &mut parts, 8)
            .expect("shared MTU shrink must trim SACK/AccECN instead of ReservationMtuTooSmall");
        let pf = poll_f.packet.unwrap();
        let plen: usize = parts.iter().map(crate::Payload::len).sum();
        assert!(plen > 0 && pf.len <= 48);
        let mut wire_bytes = buf[..pf.len - plen].to_vec();
        for part in &parts {
            wire_bytes.extend_from_slice(part.as_slice());
        }
        let seg = wire::parse(pf.ip, &wire_bytes).unwrap();
        assert_eq!(seg.options.accecn, None);
        if seg.options.sack_blocks.iter().flatten().count() == 1 {
            saw_trimmed_sack = true;
        }
        total += plen;
        srv.accept_transmit(18, att_f.unwrap()).unwrap();
    }
    assert_eq!(total, 32);
    assert!(saw_trimmed_sack);

    // 2. GSO reservation with TS (12B) + 3 SACK blocks (28B) = 40B options (header 60B).
    let (mut cli2, mut srv2, cid2, sid2) = ep_pair_accecn(cfg.clone(), cfg);
    srv2.enable_output_reservations_with_gso(
        2,
        crate::GsoLimits { max_bytes: 16_384, max_segments: 16 },
    )
    .unwrap();
    // Flush srv2's initial opt_emitted so opt_pending() == false and GSO is eligible.
    cli2.write(cid2, &vec![0xbb; 6000]).unwrap();
    let mut pkts2 = Vec::new();
    for k in 0..6u64 {
        let p = cli2.poll_transmit(10 + k, &mut buf, 8).unwrap().packet.unwrap();
        pkts2.push((p.ip, buf[..p.len].to_vec()));
    }
    // Deliver 3 OOO blocks (#1, #3, #5) as Not-ECT so srv2 has 3 SACK blocks and !opt_pending().
    srv2.input_with_traffic_class(20, pkts2[1].0, 0, &pkts2[1].1).unwrap();
    srv2.input_with_traffic_class(21, pkts2[3].0, 0, &pkts2[3].1).unwrap();
    srv2.input_with_traffic_class(22, pkts2[5].0, 0, &pkts2[5].1).unwrap();
    // Drain the initial ACK (emitting initial AccECN option) before queueing GSO data.
    let (_, init_att) = srv2.poll_reserved_transmit_for(23, sid2, &mut buf, 8).unwrap();
    srv2.accept_transmit(23, init_att.unwrap()).unwrap();

    srv2.write(sid2, &vec![0x77; 3000]).unwrap();
    let (gso_poll, gso_att) = srv2.poll_reserved_transmit_for(24, sid2, &mut buf, 8).unwrap();
    let gso_att = gso_att.unwrap();
    assert!(srv2.transmit_segmentation(gso_att).is_some(), "must build GSO reservation");
    let gso_seg = wire::parse(gso_poll.packet.unwrap().ip, &buf[..gso_poll.packet.unwrap().len]).unwrap();
    assert_eq!(gso_seg.raw_options.len(), 40, "GSO carries TS (12B) + 3 SACK blocks (28B) = 40B");

    // Shrink MTU to 80 (IP payload limit 60 == 60B GSO header -> 0 payload unless SACK trimmed!).
    srv2.set_first_hop_mtu(25, sid2, 80).unwrap();
    srv2.reject_unsubmitted(gso_att).unwrap();
    let mut gso_total = 0usize;
    while srv2.is_output_reserved(sid2) {
        let (fp, fa) = srv2
            .poll_reserved_transmit_for(25, sid2, &mut buf, 8)
            .expect("GSO MTU shrink must trim SACK blocks instead of ReservationMtuTooSmall");
        let pkt = fp.packet.unwrap();
        assert!(pkt.len <= 60);
        let seg = wire::parse(pkt.ip, &buf[..pkt.len]).unwrap();
        assert!(!seg.payload.is_empty(), "trimmed GSO fragment must make payload progress");
        assert!(seg.options.sack_blocks.iter().flatten().count() <= 2);
        gso_total += seg.payload.len();
        srv2.accept_transmit(25, fa.unwrap()).unwrap();
    }
    assert_eq!(gso_total, 3000);
}

#[test]
fn rfc9768_mtu_shrink_stripped_accecn_option_retries_on_next_segment() {
    // Regression [AccECN P1 #4]: when MTU shrink strips the AccECN option during
    // reserved-output repair, sent_{e0b,ceb,e1b} MUST NOT advance, so the unsent CE
    // byte feedback is emitted on the next segment once MTU allows it.
    let cfg = ConnectionConfig {
        timestamps: true,
        pmtud: Some(crate::PmtudConfig::new(1500)),
        ..accecn_cfg()
    };
    let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg);
    srv.enable_output_reservations().unwrap();
    let mut buf = [0u8; 2048];

    // Send 2 segments from cli (effective MSS on seg 0 with 12B TS + 12B first-data AccECN option is 976B);
    // hold #0, deliver #1 (500B CE) so srv has BOTH 1 SACK block and r_ceb = 500 pending.
    cli.write(cid, &[0x11; 976]).unwrap();
    let p0 = cli.poll_transmit(10, &mut buf, 8).unwrap().packet.unwrap();
    let p0_bytes = buf[..p0.len].to_vec();
    assert!(wire::parse(p0.ip, &p0_bytes).unwrap().options.accecn.is_some());
    cli.write(cid, &[0x22; 500]).unwrap();
    let p1 = cli.poll_transmit(11, &mut buf, 8).unwrap().packet.unwrap();
    let p1_bytes = buf[..p1.len].to_vec();
    srv.input_with_traffic_class(12, p1.ip, 3, &p1_bytes).unwrap();

    // Queue server data -> initial reservation has TS (12B) + 1 SACK (12B) + AccECN (12B).
    srv.write(sid, &[0x99; 20]).unwrap();
    let (poll1, att1) = srv.poll_reserved_transmit_for(13, sid, &mut buf, 8).unwrap();
    let p1_tx = poll1.packet.unwrap();
    let orig_seg = wire::parse(p1_tx.ip, &buf[..p1_tx.len]).unwrap();
    assert_eq!(orig_seg.options.accecn.unwrap().eceb(), Some(500));

    // Shrink MTU to 70 (IP payload limit 50 -> 20 TCP + 12 TS + 12 SACK = 44B, 6B payload -> strips AccECN!).
    srv.set_first_hop_mtu(14, sid, 70).unwrap();
    srv.reject_unsubmitted(att1.unwrap()).unwrap();
    while srv.is_output_reserved(sid) {
        let (pf, af) = srv.poll_reserved_transmit_for(14, sid, &mut buf, 8).unwrap();
        let pkt = pf.packet.unwrap();
        let seg = wire::parse(pkt.ip, &buf[..pkt.len]).unwrap();
        assert_eq!(seg.options.accecn, None, "repaired fragments stripped AccECN option");
        srv.accept_transmit(14, af.unwrap()).unwrap();
    }

    // Deliver the held #0 segment as Not-ECT (tc=0, so r_ceb stays 500 and SACK clears, freeing
    // option space even at MTU 70!). The next segment MUST STILL carry the unsent ECEB = 500!
    srv.input_with_traffic_class(15, p0.ip, 0, &p0_bytes).unwrap();
    let (poll_next, att_next) = srv.poll_reserved_transmit_for(16, sid, &mut buf, 8).unwrap();
    let p_next = poll_next.packet.unwrap();
    let next_seg = wire::parse(p_next.ip, &buf[..p_next.len]).unwrap();
    assert_eq!(
        next_seg.options.accecn.and_then(|o| o.eceb()),
        Some(500),
        "unsent CE byte feedback (ECEB=500) MUST be sent on next segment after MTU repair stripped it"
    );
    srv.accept_transmit(16, att_next.unwrap()).unwrap();
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.1
//= type=test
//# Whenever the Data Sender receives an ACK carrying an AccECN Option,
//# it first checks whether the ACK has already been superseded by
//# another ACK in which case it ignores the ECN feedback.  If the ACK
//# has not been superseded, the Data Sender normally decodes the fields
//# in the AccECN Option as follows.  For each field, it takes the least
//# significant 24 bits of its associated local counter (s.ceb, s.e0b, or
//# s.e1b) and subtracts them from the counter in the associated field of
//# the incoming AccECN Option (respectively ECEB, EE0B, EE1B), to work
//# out the minimum positive increment it could apply to s.ceb, s.e0b, or
//# s.e1b (assuming the field in the option only wrapped once at most).

#[test]
fn rfc9768_no_sack_no_ts_reordered_ack_with_stale_option_ignored() {
    // Regression [AccECN P2 #5]: with SACK=false and timestamps=false, a reordered older ACK
    // with identical cumulative ACK whose AccECN byte counters are behind (24-bit wrapping)
    // MUST be treated as superseded and NOT decode stale ACE as +7 CE marks!
    let t = tuple();
    let cfg = ConnectionConfig { sack: false, timestamps: false, ..accecn_cfg() };
    let (mut cli, _srv, _, _, _) = handshake_conns(cfg.clone(), cfg, 0, 0);
    let base = 1001u32;
    cli.write(&vec![0xaa; 3000]).unwrap();
    for k in 0..3u64 {
        let _ = tx_conn(&mut cli, 10 + k).unwrap();
    }

    // Newer ACK #2 arrives FIRST: ack = base + 1000, ACE = 6, EE0B = 1001, ECEB = 1000.
    let mut h2 = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5001, acknowledgment: base + 1000, flags: ACK, ae: false, window: 65535, urgent_pointer: 0,
    };
    h2.set_ace(6);
    let opt2 = wire::AccEcnOption::new(wire::AccEcnOrder::Order0, 3, 1001, 1000, 1);
    let ack2 = raw_seg(ip_of(reverse(t)), h2, &Options { accecn: opt2, ..Options::default() }, &[]);
    rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &ack2);
    assert_eq!(cli.accecn_counters().1, 6);
    assert_eq!(cli.accecn_counters().3, (1001, 1000, 1));

    // Reordered older ACK #1 arrives SECOND: same cum ACK, stale ACE = 5, ECEB = 0 (< 1000).
    let mut h1 = h2;
    h1.set_ace(5);
    let opt1 = wire::AccEcnOption::new(wire::AccEcnOrder::Order0, 3, 1001, 0, 1);
    let ack1 = raw_seg(ip_of(reverse(t)), h1, &Options { accecn: opt1, ..Options::default() }, &[]);
    rx_conn(&mut cli, ip_of(reverse(t)), 21, 0, &ack1);
    assert_eq!(
        cli.accecn_counters().1, 6,
        "stale no-SACK no-TS ACK with older ECEB MUST NOT decode ACE=5 as +7 CE marks"
    );
    assert_eq!(cli.accecn_counters().3, (1001, 1000, 1));
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-4
//= type=test
//# |  the TCP data receiver SHOULD ignore the ECN field on arriving
//# |  data packets that are outside of the receiver's current window.

#[test]
fn rfc9768_partial_out_of_window_gro_counts_only_in_window_segments() {
    // Regression [AccECN P2 #6]: partially out-of-window GRO aggregate MUST count r_cep
    // and byte counters ONLY over the in-window accepted payload bytes (0 when completely trimmed).
    let t = tuple();
    let srv_cfg = ConnectionConfig {
        receive_capacity: 2048,
        receive_capacity_min: 2048,
        receive_capacity_max: 2048,
        ..accecn_cfg()
    };
    let (_cli, mut srv, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg, 0, 0);
    // Fill 1048B first so remaining receive_window() is exactly 1000B!
    let mut h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65535, urgent_pointer: 0,
    };
    h.set_ace(5);
    let fill = raw_seg(ip_of(t), h, &Options::default(), &vec![0x11; 1048]);
    rx_conn(&mut srv, ip_of(t), 10, 0, &fill);
    assert_eq!(srv.accecn_counters().0, 5);

    // Deliver CE-marked GRO aggregate of 3 x 1000B = 3000B at RCV.NXT (2049),
    // when only 1000B fits in window -> MUST count ONLY 1 segment (5 -> 6) and 1000B!
    let agg1_bytes = raw_seg(ip_of(t), Header { sequence: 2049, ..h }, &Options::default(), &vec![0x22; 3000]);
    let agg1_seg = wire::parse(ip_of(t), &agg1_bytes).unwrap();
    let meta = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(1000),
        ..RxPacketMetadata::default()
    };
    srv.input_with_metadata(11, 3, &agg1_seg, meta).unwrap();
    assert_eq!(srv.accecn_counters().0, 6, "only 1 in-window constituent segment may increment r_cep");
    assert_eq!(srv.accecn_counters().2 .1, 1000, "only 1000 in-window bytes may increment r_ceb");

    // Window is now 0 -> deliver another CE-marked GRO aggregate of 2 x 1000B at RCV.NXT (3049)
    // (0 bytes accepted / completely trimmed) -> MUST count 0 segments and 0 bytes!
    let agg2_bytes = raw_seg(ip_of(t), Header { sequence: 3049, ..h }, &Options::default(), &vec![0x33; 2000]);
    let agg2_seg = wire::parse(ip_of(t), &agg2_bytes).unwrap();
    srv.input_with_metadata(12, 3, &agg2_seg, meta).unwrap();
    assert_eq!(srv.accecn_counters().0, 6, "completely trimmed GRO aggregate MUST NOT increment r_cep");
    assert_eq!(srv.accecn_counters().2 .1, 1000);
}

#[test]
fn rfc9768_simultaneous_open_plain_synack_disables_ect() {
    // Regression [AccECN P2 #7]: during simultaneous open (passive_open == false), receiving
    // a plain (0,0,0) SYN-ACK MUST disable ECT sending in both AccECN and Classic ECN modes!
    let t = tuple();
    for (peer_syn_ace, exp_accecn) in [(0b111u8, true), (0b011u8, false)] {
        let mut a = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut a, 1).unwrap();
        // Peer crossing SYN arrives -> simultaneous open enters SynReceived.
        let mut syn_b_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 32768, urgent_pointer: 0,
        };
        syn_b_h.set_ace(peer_syn_ace);
        let syn_b = raw_seg(ip_of(reverse(t)), syn_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 2, 0, &syn_b);
        assert_eq!(a.state(), crate::State::SynReceived);
        assert_eq!(a.is_accecn(), exp_accecn);
        let _ = tx_conn(&mut a, 2); // local SYN-ACK

        // Peer sends plain (0,0,0) SYN-ACK -> reaches Established and MUST disable ECT sending!
        let mut sa_b_h = Header {
            sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ..syn_b_h
        };
        sa_b_h.set_ace(0b000);
        let sa_b = raw_seg(ip_of(reverse(t)), sa_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 3, 0, &sa_b);
        assert_eq!(a.state(), crate::State::Established);
        assert_eq!(a.is_accecn(), exp_accecn);
        let _ = tx_conn(&mut a, 3); // ACK
        a.write(b"sim-open-data").unwrap();
        let (_, ecn) = tx_conn(&mut a, 4).unwrap();
        assert_eq!(
            ecn, 0,
            "peer_syn_ace={peer_syn_ace:#05b}: plain (0,0,0) SYN-ACK during simultaneous open MUST disable ECT"
        );
    }
}

#[test]
fn rfc9768_handshake_conflict_resets_carry_no_timestamps() {
    // The conflicting segment draws a reactive RST: no TSopt, though that segment carries one,
    // whether or not timestamps are negotiated.
    let t = tuple();
    for timestamps in [false, true] {
        let cfg = ConnectionConfig { timestamps, ..accecn_cfg() };
        let mk = |ip, h: Header, flags, ack, ace, tsval| {
            let mut h = Header { flags, acknowledgment: ack, ..h };
            h.set_ace(ace);
            raw_seg(ip, h, &Options { mss: Some(1000), timestamps: Some((tsval, 0)), ..Options::default() }, &[])
        };
        let peer_h = |t: Tuple| Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
        };

        // SYN-RECEIVED from LISTEN: AccECN SYN, then a Classic ECN SYN.
        let syn = mk(ip_of(t), peer_h(t), SYN, 0, 0b111, 7);
        let mut srv = Connection::passive_with_tc(reverse(t), cfg.clone(), 1000, 1, &wire::parse(ip_of(t), &syn).unwrap(), 0).unwrap();
        let (sa, _) = tx_conn(&mut srv, 1).unwrap();
        assert_eq!(wire::parse(ip_of(reverse(t)), &sa).unwrap().options.timestamps.is_some(), timestamps);
        rx_conn(&mut srv, ip_of(t), 2, 0, &mk(ip_of(t), peer_h(t), SYN, 0, 0b011, 8));
        let (rst, _) = tx_conn(&mut srv, 2).unwrap();
        let s = wire::parse(ip_of(reverse(t)), &rst).unwrap();
        assert_eq!((s.header.flags, s.header.sequence, s.header.acknowledgment, s.raw_options.len()), (wire::RST | ACK, 1001, 5001, 0));

        // Simultaneous open: AccECN SYN, then a Classic ECN SYN/ACK.
        let mut cli = Connection::active(t, cfg.clone(), 1000, 1).unwrap();
        let _ = tx_conn(&mut cli, 1).unwrap();
        let (r, ip) = (peer_h(reverse(t)), ip_of(reverse(t)));
        rx_conn(&mut cli, ip, 2, 0, &mk(ip, r, SYN, 0, 0b111, 7));
        let _ = tx_conn(&mut cli, 2).unwrap();
        rx_conn(&mut cli, ip, 3, 0, &mk(ip, r, SYN | ACK, 1001, 0b001, 8));
        let (rst, _) = tx_conn(&mut cli, 3).unwrap();
        let s = wire::parse(ip_of(t), &rst).unwrap();
        assert_eq!((s.header.flags, s.header.sequence, s.header.acknowledgment, s.raw_options.len()), (wire::RST, 1001, 0, 0));
    }
}

#[test]
fn rfc9768_handshake_syn_000_111_011_resets_connection() {
    // Regression [AccECN P2 #8]: handshake SYN sequence 000 -> 111 -> 011 (and 000 -> 011 -> 111)
    // MUST still detect the Classic vs AccECN conflict per RFC 9768 §3.1.5 and emit RST!
    let t = tuple();
    for seq_aces in [[0b000u8, 0b111, 0b011], [0b000u8, 0b011, 0b111]] {
        let mk_syn = |ace: u8| {
            let mut h = Header {
                source_port: t.local.port(), destination_port: t.remote.port(),
                sequence: 1000, acknowledgment: 0, flags: SYN, ae: false, window: 32768, urgent_pointer: 0,
            };
            h.set_ace(ace);
            raw_seg(ip_of(t), h, &Options { mss: Some(1000), ..Options::default() }, &[])
        };
        let syn0 = mk_syn(seq_aces[0]);
        let syn0_seg = wire::parse(ip_of(t), &syn0).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 1, &syn0_seg, 0).unwrap();
        let _ = tx_conn(&mut srv, 1).unwrap();
        assert!(!srv.is_accecn());

        let syn1 = mk_syn(seq_aces[1]);
        rx_conn(&mut srv, ip_of(t), 2, 0, &syn1);
        assert_eq!(srv.state(), crate::State::SynReceived);
        let _ = tx_conn(&mut srv, 2);

        let syn2 = mk_syn(seq_aces[2]);
        rx_conn(&mut srv, ip_of(t), 3, 0, &syn2);
        let (rst_pkt, _) = tx_conn(&mut srv, 3)
            .expect("000 -> 111 -> 011 (and reverse) MUST detect Classic-vs-AccECN conflict and emit RST");
        assert_ne!(wire::parse(ip_of(reverse(t)), &rst_pkt).unwrap().header.flags & wire::RST, 0);
        assert_eq!(srv.state(), crate::State::Closed);
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
//= type=test
//# *  If a TCP Client in AccECN mode receives CE feedback in the TCP
//# flags of a SYN/ACK, it MUST NOT increment s.cep (it remains at its
//# initial value of 5) so that it stays in step with r.cep on the
//# Server.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
//= type=test
//# Nonetheless, the TCP Client still triggers the congestion
//# control actions necessary to respond to the CE feedback.

#[test]
fn rfc9768_client_syn_ce_feedback_reduces_initial_cwnd_to_1_smss() {
    // Regression [AccECN P2 #9]: when SYN-ACK reports CE (0b110) on the client's SYN,
    // the client MUST trigger its initial congestion response (cwnd = 1 SMSS) while keeping
    // s.cep = 5 (both when Not-ECT->CE mangling also disables ECT and when ECT(0)->CE is valid).
    let t = tuple();
    for (syn_ip_ecn, exp_bleached, exp_data_ecn) in [(0u8, true, 0u8), (2u8, false, 2u8)] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut cli, 1).unwrap();
        if syn_ip_ecn != 0 {
            cli.accecn_set_syn_sent_ip_ecn_for_test(syn_ip_ecn);
        }
        let mut sa_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 32768, urgent_pointer: 0,
        };
        sa_h.set_ace(0b110); // CE on SYN
        let sa = raw_seg(ip_of(reverse(t)), sa_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 2, 0, &sa);

        assert!(cli.is_accecn());
        assert_eq!(cli.accecn_bleached(), exp_bleached);
        assert_eq!(cli.accecn_counters().1, 5, "RFC 9768 §3.2.2.2: s.cep MUST stay 5 on SYN CE");
        assert_eq!(
            cli.transport_info().cwnd, 1000,
            "syn_ip_ecn={syn_ip_ecn}: SYN-ACK CE feedback MUST reduce initial client cwnd to 1 SMSS"
        );
        assert!(cli.transport_info().ecn_response);
        let _ = tx_conn(&mut cli, 3); // 3rd-leg pure ACK
        cli.write(&[0xab; 2000]).unwrap();
        let (d1, ecn1) = tx_conn(&mut cli, 4).unwrap();
        assert_eq!(ecn1, exp_data_ecn);
        let d1_seg = wire::parse(ip_of(t), &d1).unwrap();
        assert!(d1_seg.options.accecn.is_some(), "client first data segment carries AccECN option");
        assert_eq!(d1_seg.payload.len(), 988);
        assert!(tx_conn(&mut cli, 4).is_none(), "cwnd=1 SMSS caps initial flight to 1 segment");
    }
}

#[test]
fn rfc9768_tfo_early_server_data_ce_on_third_leg_ack_triggers_congestion_response() {
    // Regression [AccECN P2 #10]: when a TFO server sends early server data marked CE
    // before receiving the 3rd-leg ACK, non-zero ECEB on the pure 3rd-leg ACK MUST trigger
    // congestion response instead of being silently absorbed as initial ECEB baseline.
    let t = tuple();
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    assert_eq!(
        cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(),
        7
    );
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
    assert_eq!(syn_seg.header.ace(), 0b111);

    // Server accepts TFO early, emits Not-ECT SYN-ACK (0b010) and 1000B early server data!
    let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_cfg() };
    let mut srv = Connection::passive_with_receive(
        reverse(t),
        srv_cfg,
        5000,
        2,
        &syn_seg,
        true,
        crate::rx_timestamp::RxTimestamps::default(),
        crate::RxPacketTimestamps::default(),
    )
    .unwrap();
    srv.passive_fast_open(None, true);
    let (synack, _) = tx_conn(&mut srv, 2).unwrap();
    srv.write(&[0xee; 1000]).unwrap();
    let (early_data, early_ecn) = tx_conn(&mut srv, 3).unwrap();
    assert_eq!(early_ecn, 2, "TFO early server data sent with ECT(0)");
    let cwnd_before = srv.transport_info().cwnd;

    // Client receives Not-ECT SYN-ACK (tc=0) AND CE-marked early server data (tc=3),
    // then emits pure 3rd-leg ACK (ACE=0b010, ECEB=1000, acknowledging SYN + 1000B).
    rx_conn(&mut cli, ip_of(reverse(t)), 4, 0, &synack);
    rx_conn(&mut cli, ip_of(reverse(t)), 5, 3, &early_data);
    let (ack3, _) = tx_conn(&mut cli, 5).unwrap();
    let ack3_seg = wire::parse(ip_of(t), &ack3).unwrap();
    assert_eq!(ack3_seg.header.ace(), 0b010);
    assert_eq!(ack3_seg.options.accecn.and_then(|o| o.eceb()), Some(1000));

    // Server receives 3rd-leg ACK -> MUST detect ECEB=1000 delta and trigger congestion response!
    rx_conn(&mut srv, ip_of(t), 6, 0, &ack3);
    assert_eq!(srv.state(), crate::State::Established);
    assert_eq!(srv.accecn_counters().3 .1, 1000, "s_ceb must record 1000 CE bytes");
    assert_eq!(srv.accecn_counters().1, 6, "s_cep must synchronize with client r_cep=6");
    assert!(
        srv.transport_info().ecn_response && srv.transport_info().cwnd < cwnd_before,
        "TFO early server data CE reported via ECEB on 3rd-leg ACK MUST trigger congestion response (cwnd {} vs before {})",
        srv.transport_info().cwnd,
        cwnd_before
    );

    // Subsequent non-CE ECT(0) server data ACK carries ACE=6 -> server must NOT double-reduce!
    let cwnd_after_ce = srv.transport_info().cwnd;
    srv.write(&[0xdd; 1000]).unwrap();
    let (post_data, _) = tx_conn(&mut srv, 10).unwrap();
    rx_conn(&mut cli, ip_of(reverse(t)), 11, 2, &post_data);
    let (post_ack, _) = tx_conn(&mut cli, 11).unwrap();
    rx_conn(&mut srv, ip_of(t), 12, 0, &post_ack);
    assert_eq!(srv.accecn_counters().1, 6, "no spurious second CE count on post-handshake ACK");
    assert!(srv.transport_info().cwnd >= cwnd_after_ce, "no double cwnd cut on non-CE data");
}

#[test]
fn rfc9768_pmtu_feedback_matches_deferred_accecn_wire_header_length() {
    // Regression [Astra P1 #7]: deferred-acceptance reserved output carrying an AccECN option
    // MUST record the actual emitted wire TCP header length (including AccECN/SACK/TS options)
    // in pmtud flight tracking so ICMP PTB quoting exact wire IP packet size matches.
    let cfg = ConnectionConfig {
        timestamps: false,
        pmtud: Some(crate::PmtudConfig::new(1500)),
        ..accecn_cfg()
    };
    let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg);
    srv.enable_output_reservations().unwrap();
    let mut buf = [0u8; 2048];

    // Deliver 500B CE-marked packet from cli -> srv so srv has pending ECEB=500 (12B AccECN option).
    cli.write(cid, &[0x11; 500]).unwrap();
    let p_cli = cli.poll_transmit(10, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(11, p_cli.ip, 3, &buf[..p_cli.len]).unwrap();

    // Queue fresh server data (900B) -> reserved deferred-fresh packet carries 12B AccECN option
    // (32B TCP header even with timestamps=false -> 20 IP + 32 TCP + 900 payload = 952B on wire).
    srv.write(sid, &[0x99; 900]).unwrap();
    let (poll, att) = srv.poll_reserved_transmit_for(12, sid, &mut buf, 8).unwrap();
    let pkt = poll.packet.unwrap();
    let seg = wire::parse(pkt.ip, &buf[..pkt.len]).unwrap();
    assert!(seg.options.accecn.is_some(), "reserved packet must carry AccECN option");
    let opt_len = seg.raw_options.len();
    assert!(opt_len >= 8, "AccECN option adds >= 8B to TCP header");
    let wire_ip_len = (20 + pkt.len) as u32;
    let stale_no_opt_ip_len = (20 + 20 + seg.payload.len()) as u32;
    assert_eq!(wire_ip_len, stale_no_opt_ip_len + opt_len as u32);
    srv.accept_transmit(12, att.unwrap()).unwrap();

    // Stale 20B-header length MUST NOT match; exact wire IP length with AccECN option MUST match!
    assert!(
        !srv.pmtu_feedback(15, reverse(tuple()), seg.header.sequence, stale_no_opt_ip_len, 20, 800).unwrap(),
        "stale TCP header length without AccECN option ({stale_no_opt_ip_len}B) MUST NOT match"
    );
    assert!(
        srv.pmtu_feedback(16, reverse(tuple()), seg.header.sequence, wire_ip_len, 20, 800).unwrap(),
        "exact wire IP length ({wire_ip_len}B) including AccECN option MUST match ICMP PTB"
    );
    assert_eq!(srv.path_mtu_info(sid).unwrap().unwrap().current_mtu, 800);
}

#[test]
fn rfc9768_immediate_tx_records_segment_size_history() {
    // Regression [Astra AccECN P1 #14]: immediate / non-reserved TX paths
    // (`offer_fresh_transmit` -> `submit_immediate_stream_in` and `offer_fresh_transmit_group`
    // -> `submit_immediate_group_in`) MUST call `record_tx_segment()` so AccECN segment-size
    // history stays accurate for CE wrap detection.
    let cfg = ConnectionConfig {
        timestamps: false,
        pmtud: None,
        ..accecn_cfg()
    };

    // 1. Immediate single-segment TX (`offer_fresh_transmit` -> `submit_immediate_stream_in`):
    let (mut cli, _srv, cid, _sid) = ep_pair_accecn(cfg.clone(), cfg.clone());
    cli.enable_output_reservations().unwrap();
    // Send 9 short 200B segments via immediate `offer_fresh_transmit`.
    let mut hdr = [0u8; 128];
    let mut base_seq = None;
    for k in 0..9u64 {
        cli.write(cid, &[0xab; 200]).unwrap();
        let mut ran = false;
        let _ = cli
            .offer_fresh_transmit(10 + k, cid, &mut hdr, 0, true, |f| {
                let frame = f.header_frame();
                let seq = u32::from_be_bytes(frame[4..8].try_into().unwrap());
                if base_seq.is_none() {
                    base_seq = Some(seq);
                }
                ran = true;
                Some(receipt_for(20, f.header_len() + f.payload_len(), true))
            })
            .unwrap();
        assert!(ran, "offer_fresh_transmit must take immediate path on seg #{k}");
    }
    // Verify wire wrap detection: 9 x 200B = 1800B all marked CE -> peer ACE = (5 + 9) & 7 = 6,
    // ECEB = 1800. With recorded max_seg = 200, min_pkts = 1800 / 200 = 9 -> detects +8 wrap (s_cep = 14)!
    // (Without `record_tx_segment()`, seg_bound would fall back to MSS=1000 -> 1800.div_ceil(1000) = 2 -> NO wrap!)
    let mut ack_h = Header {
        source_port: tuple().remote.port(),
        destination_port: tuple().local.port(),
        sequence: cli.slots[cid.index()].as_ref().unwrap().connection.batch_test_snapshot(30).2,
        acknowledgment: base_seq.unwrap().wrapping_add(1800),
        flags: ACK,
        ae: false,
        window: 65_535,
        urgent_pointer: 0,
    };
    ack_h.set_ace(6);
    let opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 1800, 1);
    let ack_raw = raw_seg(ip_of(reverse(tuple())), ack_h, &Options { accecn: opt, ..Options::default() }, &[]);
    cli.input_with_traffic_class(30, ip_of(reverse(tuple())), 0, &ack_raw).unwrap();
    assert_eq!(
        cli.slots[cid.index()].as_ref().unwrap().connection.accecn_counters().1,
        14,
        "immediate single TX MUST record 200B segment size so 1800B ECEB detects +8 CE wrap (5+9=14)"
    );

    // 2. Immediate GSO group TX (`offer_fresh_transmit_group` -> `submit_immediate_group_in`):
    let (mut cli2, mut srv2, cid2, sid2) = ep_pair_accecn(cfg.clone(), cfg);
    {
        let mut init_buf = [0u8; 2048];
        cli2.write(cid2, b"init").unwrap();
        let p0 = cli2.poll_transmit(5, &mut init_buf, 8).unwrap().packet.unwrap();
        srv2.input_with_traffic_class(6, p0.ip, p0.ecn, &init_buf[..p0.len]).unwrap();
        let mut tmp = [0u8; 32];
        let _ = srv2.read(sid2, &mut tmp);
        while let Some(pa) = srv2.poll_transmit(7, &mut init_buf, 8).unwrap().packet {
            cli2.input_with_traffic_class(8, pa.ip, 0, &init_buf[..pa.len]).unwrap();
        }
    }
    cli2.write(cid2, &vec![0xcd; 3000]).unwrap();
    let limits = TransmitGroupLimits {
        max_bytes: 16_384, max_segments: 16, allow_psh: true, allow_cwr: false, allow_options: true,
    };
    let mut gbuf = [0u8; 256];
    let mut ran_group = false;
    let _ = cli2
        .offer_fresh_transmit_group(10, cid2, limits, &mut gbuf, 0, true, |g| {
            ran_group = g.segment_count() >= 2;
            Some(receipt_for(20, g.header_len() + g.payload_len(), true))
        })
        .unwrap();
    assert!(ran_group, "offer_fresh_transmit_group must take immediate group path");
    // Verify recorded segment size via direct AccECN state check (non-zero == wire_mss 1000).
    let (mut cli3, mut srv3, cid3, sid3) = ep_pair_accecn(
        ConnectionConfig { mss: 400, timestamps: false, pmtud: None, ..accecn_cfg() },
        ConnectionConfig { mss: 1000, timestamps: false, pmtud: None, ..accecn_cfg() },
    );
    {
        let mut init_buf = [0u8; 2048];
        cli3.write(cid3, b"init").unwrap();
        let p0 = cli3.poll_transmit(5, &mut init_buf, 8).unwrap().packet.unwrap();
        srv3.input_with_traffic_class(6, p0.ip, p0.ecn, &init_buf[..p0.len]).unwrap();
        let mut tmp = [0u8; 32];
        let _ = srv3.read(sid3, &mut tmp);
        while let Some(pa) = srv3.poll_transmit(7, &mut init_buf, 8).unwrap().packet {
            cli3.input_with_traffic_class(8, pa.ip, 0, &init_buf[..pa.len]).unwrap();
        }
    }
    cli3.write(cid3, &vec![0xef; 3600]).unwrap(); // 9 x 400B via immediate GSO group
    let mut base3 = None;
    let mut gsegs3 = 0usize;
    let _ = cli3
        .offer_fresh_transmit_group(10, cid3, limits, &mut gbuf, 0, true, |g| {
            let f = g.header_frame();
            base3 = Some(u32::from_be_bytes(f[4..8].try_into().unwrap()));
            gsegs3 = g.segment_count();
            Some(receipt_for(20, g.header_len() + g.payload_len(), true))
        })
        .unwrap();
    assert_eq!(gsegs3, 9);
    // Acknowledge all 3600B (9 x 400B) marked CE -> ACE = 6, ECEB = 3600:
    // With recorded wire_mss = 400, 3600/400 = 9 -> detects +8 wrap (s_cep = 14)!
    let mut ack3_h = Header {
        source_port: tuple().remote.port(),
        destination_port: tuple().local.port(),
        sequence: cli3.slots[cid3.index()].as_ref().unwrap().connection.batch_test_snapshot(20).2,
        acknowledgment: base3.unwrap().wrapping_add(3600),
        flags: ACK,
        ae: false,
        window: 65_535,
        urgent_pointer: 0,
    };
    ack3_h.set_ace(6);
    let opt3 = AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 3600, 1);
    let ack3_raw = raw_seg(ip_of(reverse(tuple())), ack3_h, &Options { accecn: opt3, ..Options::default() }, &[]);
    cli3.input_with_traffic_class(20, ip_of(reverse(tuple())), 0, &ack3_raw).unwrap();
    assert_eq!(
        cli3.slots[cid3.index()].as_ref().unwrap().connection.accecn_counters().1,
        14,
        "immediate GSO group TX MUST record wire_mss=400 so 3600B ECEB detects +8 CE wrap (5+9=14)"
    );
}

#[test]
fn rfc9768_delayed_ee0b_does_not_mask_new_ce_wrap() {
    // Regression [Astra AccECN P2 #15]: already-acknowledged ECT(0) bytes from an earlier
    // un-optioned ACK reconciled by an intermediate delayed EE0B MUST NOT accumulate excess
    // option credit that masks a real +8 CE wrap on newer packets.
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let base = 1001u32;
    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[])
    };
    let delayed_ee0b = AccEcnOption::new(AccEcnOrder::Order0, 1, 2001, 0, 0);

    // Delayed 1-field EE0B arrives on an intermediate 0-byte ACK before the +8 CE wrap ACK.
    let (mut cli2, _srv2, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
    cli2.write(&vec![0xbb; 10_000]).unwrap();
    for k in 0..10u64 {
        let _ = tx_conn(&mut cli2, 10 + k).unwrap();
    }
    rx_conn(&mut cli2, ip_of(reverse(t)), 20, 0, &mk_ack(base + 2000, 5, None));
    // Intermediate 0-byte ACK carrying delayed EE0B=2001 reconciles old un-optioned 2000B.
    rx_conn(&mut cli2, ip_of(reverse(t)), 25, 0, &mk_ack(base + 2000, 5, delayed_ee0b));
    let cwnd_before2 = cli2.transport_info().cwnd;
    // Next un-optioned ACK covers 8000B (8 x 1000B CE-marked -> ACE=5 wrapped +8).
    rx_conn(&mut cli2, ip_of(reverse(t)), 30, 0, &mk_ack(base + 10_000, 5, None));
    assert_eq!(
        cli2.accecn_counters().1, 13,
        "intermediate delayed EE0B MUST NOT accumulate excess option credit to mask +8 CE wrap"
    );
    assert!(cli2.transport_info().cwnd < cwnd_before2);
}

#[test]
fn rfc9768_left_trimmed_gro_counts_exact_intersecting_segments_and_bytes() {
    // Regression [Astra AccECN P2 #16]: left-trimmed (and both-ends-trimmed) GRO aggregates
    // MUST compute exact intersecting constituent segments from original segment boundaries
    // `[seq + i*seg_size, min(seq + (i+1)*seg_size, end))` and count exact accepted payload bytes.
    let t = tuple();
    let srv_cfg = ConnectionConfig {
        receive_capacity: 1700,
        receive_capacity_min: 1700,
        receive_capacity_max: 1700,
        ..accecn_cfg()
    };
    let (_cli, mut srv, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg, 0, 0);
    let mut h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
    };
    h.set_ace(5);
    // Fill 600B Not-ECT -> RCV.NXT = 1601, remaining window = 1100B ([1601..2701)).
    let first = raw_seg(ip_of(t), h, &Options::default(), &vec![0x11; 600]);
    rx_conn(&mut srv, ip_of(t), 10, 0, &first);
    assert_eq!(srv.accecn_counters().0, 5);

    // 1. Left-trimmed GRO aggregate [1001..2201) with seg_size=1000:
    //    Original segments: seg 0 = [1001..2001) (1000B), seg 1 = [2001..2201) (200B).
    //    RCV.NXT = 1601 -> BOTH seg 0 AND seg 1 intersect [1601..2201) -> MUST count +2 segments
    //    (5 -> 7) and the full payload of both acceptable segments (1000 + 200 = 1200B), matching
    //    per-segment RFC 9768 processing!
    let meta = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(1000),
        ..RxPacketMetadata::default()
    };
    let agg1_bytes = raw_seg(ip_of(t), Header { sequence: 1001, ..h }, &Options::default(), &vec![0x22; 1200]);
    let agg1_seg = wire::parse(ip_of(t), &agg1_bytes).unwrap();
    srv.input_with_metadata(11, 3, &agg1_seg, meta).unwrap();
    assert_eq!(
        srv.accecn_counters().0, 7,
        "left-trimmed GRO [1001..2201) with RCV.NXT=1601 intersects BOTH seg 0 and seg 1 (+2)"
    );
    assert_eq!(srv.accecn_counters().2 .1, 1200, "exact constituent payload bytes = 1000 + 200 = 1200B");

    // 2. Now RCV.NXT = 2201, remaining window = 500B ([2201..2701)).
    //    Deliver a left-trimmed CE GRO aggregate [1501..2701) (1200B, seg_size=1000, ending at
    //    window edge so it satisfies RFC 9293 acceptability):
    //    Original segments: seg 0 = [1501..2501) (1000B), seg 1 = [2501..2701) (200B).
    //    In-window range [2201..2701) intersects seg 0 AND seg 1 -> +2 segments (7 -> 9), +1200B!
    let agg2_bytes = raw_seg(ip_of(t), Header { sequence: 1501, ..h }, &Options::default(), &vec![0x33; 1200]);
    let agg2_seg = wire::parse(ip_of(t), &agg2_bytes).unwrap();
    srv.input_with_metadata(12, 3, &agg2_seg, meta).unwrap();
    assert_eq!(
        srv.accecn_counters().0, 9,
        "left-trimmed GRO [1501..2701) in window [2201..2701) intersects seg 0 and seg 1 (+2)"
    );
    assert_eq!(srv.accecn_counters().2 .1, 2400, "exact cumulative constituent CE bytes = 1200 + 1200 = 2400B");
}

#[test]
fn rfc9768_simultaneous_open_handshake_ack_decoded_via_table4() {
    // Regression [Astra AccECN P2 #17]: during simultaneous open, peer's handshake ACK of our
    // SYN-ACK carries RFC 9768 Table 3/4 handshake ACE encoding (NOT established r_cep delta!).
    let t = tuple();
    for (ack_ace, exp_s_cep, exp_cut) in [(0b010u8, 5u64, false), (0b110u8, 6u64, true)] {
        let mut a = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut a, 1).unwrap(); // local SYN (0b111)
        let mut syn_b_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
        };
        syn_b_h.set_ace(0b111);
        let syn_b = raw_seg(ip_of(reverse(t)), syn_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 2, 0, &syn_b);
        assert_eq!(a.state(), crate::State::SynReceived);
        let _ = tx_conn(&mut a, 2).unwrap(); // local SYN-ACK (Not-ECT)

        // Peer's crossing SYN-ACK (0b010, ack=1001) moves `a` into Established.
        let mut sa_b_h = Header { sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ..syn_b_h };
        sa_b_h.set_ace(0b010);
        let sa_b = raw_seg(ip_of(reverse(t)), sa_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 3, 0, &sa_b);
        assert_eq!(a.state(), crate::State::Established);
        let _ = tx_conn(&mut a, 3); // local ACK of peer SYN-ACK
        let cwnd_before = a.transport_info().cwnd;

        // Peer's pure handshake ACK of our SYN-ACK arrives carrying Table 3/4 ACE (`ack_ace`).
        let mut hs_ack_h = Header { sequence: 5001, acknowledgment: 1001, flags: ACK, ..syn_b_h };
        hs_ack_h.set_ace(ack_ace);
        let hs_ack = raw_seg(ip_of(reverse(t)), hs_ack_h, &Options::default(), &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 4, 0, &hs_ack);

        assert_eq!(
            a.accecn_counters().1, exp_s_cep,
            "ack_ace={ack_ace:#05b}: simultaneous-open handshake ACK must decode via Table 3/4 (not +5 established delta)"
        );
        if exp_cut {
            assert_eq!(
                a.transport_info().cwnd, cwnd_before / 2,
                "CE (0b110) on SYN-ACK must apply initial ECN congestion reduction"
            );
            assert!(a.transport_info().ecn_response);
        } else {
            assert_eq!(a.transport_info().cwnd, cwnd_before, "clean (0b010) handshake ACK must NOT cut cwnd");
            assert!(!a.transport_info().ecn_response);
        }
    }
}

#[test]
fn rfc9768_server_handshake_option_fallback_stays_disabled_on_next_ack() {
    // Regression [Astra AccECN P2 #19]: when a server falls back from an option-carrying SYN-ACK
    // (either on retried SYN #2 or on SYN-ACK RTO timeout), outgoing AccECN options MUST stay
    // latched disabled on subsequent established ACKs rather than re-enabling on the next ACK.
    let t = tuple();
    for via_rto in [false, true] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
        let (sa1, _) = tx_conn(&mut srv, 2).unwrap();
        assert!(
            wire::parse(ip_of(reverse(t)), &sa1).unwrap().options.accecn.is_some(),
            "first SYN-ACK carries AccECN option"
        );

        // Simulate blackholed SYN-ACK #1 -> trigger fallback via retried SYN #2 or SYN-ACK RTO.
        let t_fb = if via_rto {
            let dl = srv.next_deadline().unwrap();
            srv.timeout(dl).unwrap();
            dl
        } else {
            rx_conn(&mut srv, ip_of(t), 100, 0, &syn);
            100
        };
        let (sa2, _) = tx_conn(&mut srv, t_fb).unwrap();
        assert_eq!(
            wire::parse(ip_of(reverse(t)), &sa2).unwrap().options.accecn, None,
            "via_rto={via_rto}: fallback SYN-ACK MUST omit AccECN option"
        );

        // Complete handshake and deliver CE-marked client data -> server ACK carries ACE=6
        // and MUST keep AccECN option latched disabled!
        rx_conn(&mut cli, ip_of(reverse(t)), t_fb + 1, 0, &sa2);
        let (ack3, _) = tx_conn(&mut cli, t_fb + 1).unwrap();
        rx_conn(&mut srv, ip_of(t), t_fb + 2, 0, &ack3);
        assert_eq!(srv.state(), crate::State::Established);

        cli.write(&[0x42; 1000]).unwrap();
        let (data, _) = tx_conn(&mut cli, t_fb + 3).unwrap();
        rx_conn(&mut srv, ip_of(t), t_fb + 4, 3, &data); // CE-marked
        let (srv_ack, _) = tx_conn(&mut srv, t_fb + 4).unwrap();
        let srv_ack_seg = wire::parse(ip_of(reverse(t)), &srv_ack).unwrap();
        assert_eq!(srv_ack_seg.header.ace(), 6, "ACE header counter still reports CE");
        assert_eq!(
            srv_ack_seg.options.accecn, None,
            "via_rto={via_rto}: server handshake option fallback MUST keep outgoing AccECN option disabled on subsequent ACKs"
        );
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.1
//= type=test
//# A host MAY omit an AccECN Option in any of the above three cases
//# because of insufficient option space or because it has cached
//# knowledge that the packet would be likely to be blocked on the path
//# to the other host if it included an AccECN Option.

#[test]
fn rfc9768_reservation_packet_cap_omits_optional_accecn_option_no_output_too_small() {
    // Regression [Astra AccECN P2 #20]: `plan_output` MUST account for the reservation packet
    // cap (`enable_output_reservations_with_packet_bytes`) when sizing optional AccECN options
    // so SYN-ACK and established packets omit the option instead of failing with OutputTooSmall.
    let cfg = ConnectionConfig {
        timestamps: true,
        sack: true,
        ..accecn_cfg()
    };
    let min_budget = usize::from(cfg.minimum_send_budget()); // 44B (20 TCP + 12 TS + 12 SACK / 44B SYN-ACK)
    assert_eq!(min_budget, 44);

    let mut cli = Endpoint::new(
        EndpointConfig { max_connections: 2, connection: cfg.clone(), ..EndpointConfig::default() },
        [1; 32], 0, |_| true,
    ).unwrap();
    let mut srv = Endpoint::new(
        EndpointConfig { max_connections: 2, connection: cfg, ..EndpointConfig::default() },
        [2; 32], 0, |_| true,
    ).unwrap();
    srv.enable_output_reservations_with_packet_bytes(2, min_budget, None).unwrap();

    let l = srv.listen(tuple().remote, 1).unwrap();
    let cid = cli.connect(0, tuple().local, tuple().remote).unwrap();
    let mut buf = [0u8; 2048];
    let syn_p = cli.poll_transmit(0, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(1, syn_p.ip, syn_p.ecn, &buf[..syn_p.len]).unwrap();

    // SYN-ACK must trim/omit optional AccECN option to fit inside packet_bytes=44 (NEVER OutputTooSmall!).
    let (sa_poll, sa_att) = srv
        .poll_reserved_transmit(2, &mut buf, 8)
        .expect("SYN-ACK under minimum reservation packet cap MUST fit instead of OutputTooSmall");
    let sa_p = sa_poll.packet.unwrap();
    assert!(sa_p.len <= min_budget);
    let sa_seg = wire::parse(sa_p.ip, &buf[..sa_p.len]).unwrap();
    // 20 TCP + 20 (MSS+WScale+SACKPerm+TS) = 40B -> only 4B left -> 0-field AccECN (4B) or None (never 12B!).
    assert!(sa_seg.options.accecn.is_none_or(|o| o.fields() == 0));
    cli.input_with_traffic_class(3, sa_p.ip, sa_p.ecn, &buf[..sa_p.len]).unwrap();
    srv.accept_transmit(3, sa_att.unwrap()).unwrap();

    // Also verify zero-headroom minimum budget (timestamps=false, sack=false -> 28B == 20 TCP + 4 MSS + 4 WScale)
    // completely omits optional AccECN option on SYN-ACK without OutputTooSmall!
    let bare_cfg = ConnectionConfig { timestamps: false, sack: false, ..accecn_cfg() };
    let bare_budget = usize::from(bare_cfg.minimum_send_budget());
    assert_eq!(bare_budget, 28);
    let mut cli_b = Endpoint::new(
        EndpointConfig { max_connections: 2, connection: bare_cfg.clone(), ..EndpointConfig::default() },
        [3; 32], 0, |_| true,
    ).unwrap();
    let mut srv_b = Endpoint::new(
        EndpointConfig { max_connections: 2, connection: bare_cfg, ..EndpointConfig::default() },
        [4; 32], 0, |_| true,
    ).unwrap();
    srv_b.enable_output_reservations_with_packet_bytes(2, bare_budget, None).unwrap();
    let _lb = srv_b.listen(tuple().remote, 1).unwrap();
    let _cb = cli_b.connect(0, tuple().local, tuple().remote).unwrap();
    let syn_pb = cli_b.poll_transmit(0, &mut buf, 8).unwrap().packet.unwrap();
    srv_b.input_with_traffic_class(1, syn_pb.ip, syn_pb.ecn, &buf[..syn_pb.len]).unwrap();
    let (sa_pb, sa_attb) = srv_b
        .poll_reserved_transmit(2, &mut buf, 8)
        .expect("SYN-ACK under 28B zero-headroom cap MUST omit AccECN option instead of OutputTooSmall");
    let sa_pb = sa_pb.packet.unwrap();
    assert_eq!(sa_pb.len, bare_budget);
    assert_eq!(wire::parse(sa_pb.ip, &buf[..sa_pb.len]).unwrap().options.accecn, None);
    srv_b.accept_transmit(3, sa_attb.unwrap()).unwrap();

    let ack3_p = cli.poll_transmit(4, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(5, ack3_p.ip, ack3_p.ecn, &buf[..ack3_p.len]).unwrap();
    let sid = srv.accept(l).unwrap();

    // Deliver CE-marked OOO data + queue server data under packet_bytes=44 -> MUST succeed cleanly!
    cli.write(cid, &[0x11; 2000]).unwrap();
    let p0 = cli.poll_transmit(10, &mut buf, 8).unwrap().packet.unwrap();
    let _p0_bytes = buf[..p0.len].to_vec();
    let p1 = cli.poll_transmit(11, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(12, p1.ip, 3, &buf[..p1.len]).unwrap();

    srv.write(sid, &[0x77; 48]).unwrap();
    let mut delivered = 0usize;
    let mut steps = 0usize;
    while delivered < 48 && steps < 32 {
        let (poll, att) = srv
            .poll_reserved_transmit_for(20 + steps as u64, sid, &mut buf, 8)
            .expect("established AccECN packet under tight packet_bytes MUST NOT fail with OutputTooSmall");
        let Some(att) = att else { break; };
        let pkt = poll.packet.unwrap();
        assert!(pkt.len <= min_budget, "wire packet {} exceeds cap {min_budget}", pkt.len);
        let seg = wire::parse(pkt.ip, &buf[..pkt.len]).unwrap();
        delivered += seg.payload.len();
        srv.accept_transmit(20 + steps as u64, att).unwrap();
        steps += 1;
    }
    assert_eq!(delivered, 48);
}

#[test]
fn rfc9768_not_ect_retransmission_does_not_fabricate_ce_wrap_on_clean_ee0b() {
    // Regression [Astra R2 P1 #7]: Not-ECT retransmissions produce neither EE0B/EE1B nor ECEB
    // byte counts; they MUST NOT inflate `s_acked_ect_must_opt` or trigger a spurious +8 CE wrap
    // on subsequent clean EE0B feedback (or on cumulative ACKs after RTO).
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>, sack: Option<(u32, u32)>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        let mut opts = Options { accecn: opt, ..Options::default() };
        opts.sack_blocks[0] = sack;
        raw_seg(ip_of(reverse(t)), h, &opts, &[])
    };

    // Subcase A: 8 full-sized Not-ECT retransmissions (ACKed either without option or with
    // unchanged 1-field EE0B=1), followed by 8 full-sized clean ECT(0) segments acknowledged
    // together with 1-field EE0B -> MUST produce 0 spurious CE marks and NO cwnd reduction!
    for with_unchanged_ee0b in [false, true] {
        let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg.clone(), 0, 0);
        let mut cursor = 1001u32;
        let mut ts = 10u64;
        for _ in 0..8 {
            cli.write(&vec![0xab; 1000]).unwrap();
            let (_, ecn) = tx_conn(&mut cli, ts).unwrap();
            assert_eq!(ecn, 2, "initial fresh segment must be ECT(0)");
            let dl = cli.next_deadline().unwrap();
            cli.timeout(dl).unwrap();
            let (_, retx_ecn) = tx_conn(&mut cli, dl).unwrap();
            assert_eq!(retx_ecn, 0, "RTO retransmit must be Not-ECT");
            cursor = cursor.wrapping_add(1000);
            let opt = with_unchanged_ee0b
                .then(|| AccEcnOption::new(AccEcnOrder::Order0, 1, 1, 0, 0))
                .flatten();
            rx_conn(&mut cli, ip_of(reverse(t)), dl + 1, 0, &mk_ack(cursor, 5, opt, None));
            assert_eq!(cli.accecn_counters().1, 5);
            ts = dl + 5;
        }
        // Open cwnd >= 8*MSS using clean 1-field EE0B ACKs so all 8 clean segments fly together.
        let mut e0b = 1u32;
        while cli.transport_info().cwnd < 8000 {
            cli.write(&vec![0x11; 1000]).unwrap();
            let (_, ecn) = tx_conn(&mut cli, ts).unwrap();
            assert_eq!(ecn, 2);
            cursor = cursor.wrapping_add(1000);
            e0b += 1000;
            let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
            rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &mk_ack(cursor, 5, opt, None));
            assert_eq!(cli.accecn_counters().1, 5);
            ts += 2;
        }
        let cwnd_before = cli.transport_info().cwnd;
        cli.write(&vec![0xcc; 8000]).unwrap();
        for k in 0..8u64 {
            let (_, ecn) = tx_conn(&mut cli, ts + k).unwrap();
            assert_eq!(ecn, 2);
        }
        cursor = cursor.wrapping_add(8000);
        e0b += 8000;
        let clean_ee0b = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 10, 0, &mk_ack(cursor, 5, clean_ee0b, None));
        assert_eq!(
            cli.accecn_counters().1, 5,
            "with_unchanged_ee0b={with_unchanged_ee0b}: Not-ECT retransmits MUST NOT fabricate +8 CE wrap on clean EE0B"
        );
        assert!(
            cli.transport_info().cwnd >= cwnd_before,
            "with_unchanged_ee0b={with_unchanged_ee0b}: clean 8x1000B EE0B MUST NOT reduce cwnd ({} < {})",
            cli.transport_info().cwnd,
            cwnd_before
        );
    }

    // Subcase B: RTO clears SACK scoreboard after 8 clean segments were already SACKed with EE0B;
    // retransmitting the single lost head as Not-ECT and receiving cumulative ACK MUST NOT fabricate +8 CE!
    let (mut cli_rto, _srv_rto, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg.clone(), 0, 0);
    let base = 1001u32;
    cli_rto.write(&vec![0xee; 9000]).unwrap();
    for k in 0..9u64 {
        let (_, ecn) = tx_conn(&mut cli_rto, 10 + k).unwrap();
        assert_eq!(ecn, 2);
    }
    // Peer SACKs [base+1000..base+9000) (8000B clean via EE0B=8001).
    let sack_opt = AccEcnOption::new(AccEcnOrder::Order0, 1, 8001, 0, 0);
    rx_conn(&mut cli_rto, ip_of(reverse(t)), 25, 0, &mk_ack(base, 5, sack_opt, Some((base + 1000, base + 9000))));
    assert_eq!(cli_rto.accecn_counters().1, 5);
    // RTO fires (clears SACK scoreboard) -> retransmits head [base..base+1000) as Not-ECT.
    let dl = cli_rto.next_deadline().unwrap();
    cli_rto.timeout(dl).unwrap();
    let (_, retx_ecn) = tx_conn(&mut cli_rto, dl).unwrap();
    assert_eq!(retx_ecn, 0);
    let cwnd_rto = cli_rto.transport_info().cwnd;
    // Cumulative ACK for all 9000B with unchanged EE0B=8001, ACE=5 -> MUST NOT double-count SACKed 8000B!
    rx_conn(&mut cli_rto, ip_of(reverse(t)), dl + 1, 0, &mk_ack(base + 9000, 5, sack_opt, None));
    assert_eq!(cli_rto.accecn_counters().1, 5, "post-RTO cumulative ACK must not re-count already-SACKed bytes as +8 CE");
    assert!(cli_rto.transport_info().cwnd >= cwnd_rto);

    // Subcase C: spurious Not-ECT retransmit whose original ECT(0) copy later reports delayed EE0B
    // on a 0-byte ACK MUST NOT leak into `s_opt_ahead` to mask a real +8 CE wrap on next 8 segments!
    let (mut cli_sp, _srv_sp, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
    let mut cursor = base;
    let mut ts = 10u64;
    for _ in 0..2 {
        cli_sp.write(&vec![0x33; 1000]).unwrap();
        assert_eq!(tx_conn(&mut cli_sp, ts).unwrap().1, 2);
        let dl = cli_sp.next_deadline().unwrap();
        cli_sp.timeout(dl).unwrap();
        assert_eq!(tx_conn(&mut cli_sp, dl).unwrap().1, 0);
        cursor = cursor.wrapping_add(1000);
        rx_conn(&mut cli_sp, ip_of(reverse(t)), dl + 1, 0, &mk_ack(cursor, 5, None, None));
        ts = dl + 5;
    }
    // Delayed 0-byte ACK reports EE0B=2001 from the original ECT(0) copies (spurious retransmits).
    let delayed = AccEcnOption::new(AccEcnOrder::Order0, 1, 2001, 0, 0);
    rx_conn(&mut cli_sp, ip_of(reverse(t)), ts, 0, &mk_ack(cursor, 5, delayed, None));
    ts += 2;
    let mut e0b = 2001u32;
    while cli_sp.transport_info().cwnd < 8000 {
        cli_sp.write(&vec![0x44; 1000]).unwrap();
        assert_eq!(tx_conn(&mut cli_sp, ts).unwrap().1, 2);
        cursor = cursor.wrapping_add(1000);
        e0b += 1000;
        let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
        rx_conn(&mut cli_sp, ip_of(reverse(t)), ts + 1, 0, &mk_ack(cursor, 5, opt, None));
        ts += 2;
    }
    let cwnd_sp = cli_sp.transport_info().cwnd;
    cli_sp.write(&vec![0x55; 8000]).unwrap();
    for k in 0..8u64 {
        assert_eq!(tx_conn(&mut cli_sp, ts + k).unwrap().1, 2);
    }
    cursor = cursor.wrapping_add(8000);
    // Un-optioned ACK of 8x1000B ALL CE-marked (ACE wrapped 5 -> 13 ≡ 5): MUST detect +8 CE!
    rx_conn(&mut cli_sp, ip_of(reverse(t)), ts + 10, 0, &mk_ack(cursor, 5, None, None));
    assert_eq!(cli_sp.accecn_counters().1, 13, "delayed EE0B from spurious Not-ECT retransmit MUST NOT mask real +8 CE wrap");
    assert!(cli_sp.transport_info().cwnd < cwnd_sp);
}

#[test]
fn rfc9768_reordered_older_sack_ack_with_unseen_option_does_not_fabricate_ace() {
    // Regression [Astra R2 P2 #3]: an older reordered ACK whose SACK coverage is behind
    // (or strictly smaller than) already-observed scoreboard state MUST NOT override SACK
    // ordering and fabricate an ACE delta simply because it carries a previously unseen option.
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, sack: true, ..accecn_cfg() };

    for omit_sack_on_older in [false, true] {
        let (mut cli, _srv, _, _, _) = handshake_conns(cfg.clone(), cfg.clone(), 0, 0);
        cli.write(&vec![0xaa; 4000]).unwrap();
        for k in 0..4u64 {
            let _ = tx_conn(&mut cli, 10 + k).unwrap();
        }
        let base = 1001u32;
        let base_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: base, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };

        // Newer ACK #2 arrives FIRST: SACK [base+1000..base+3000), ACE=6, NO AccECN option.
        let mut h2 = base_h;
        h2.set_ace(6);
        let mut opts2 = Options::default();
        opts2.sack_blocks[0] = Some((base + 1000, base + 3000));
        let ack2 = raw_seg(ip_of(reverse(t)), h2, &opts2, &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &ack2);
        assert_eq!(cli.accecn_counters().1, 6);
        assert_eq!(cli.accecn_counters().3 .0, 1);

        // Older reordered ACK #1 arrives SECOND: same cum ACK, narrower/empty SACK, stale ACE=5,
        // AND a previously unseen EE0B=1001 option!
        let mut h1 = base_h;
        h1.set_ace(5);
        let mut opts1 = Options {
            accecn: AccEcnOption::new(AccEcnOrder::Order0, 1, 1001, 0, 0),
            ..Options::default()
        };
        if !omit_sack_on_older {
            opts1.sack_blocks[0] = Some((base + 1000, base + 2000));
        }
        let ack1 = raw_seg(ip_of(reverse(t)), h1, &opts1, &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 21, 0, &ack1);

        assert_eq!(
            cli.accecn_counters().1, 6,
            "omit_sack_on_older={omit_sack_on_older}: older reordered ACK with unseen EE0B MUST NOT fabricate +7 ACE delta"
        );
        assert_eq!(
            cli.accecn_counters().3 .0, 1,
            "omit_sack_on_older={omit_sack_on_older}: superseded older ACK option must not overwrite newer state"
        );
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.3
//= type=test
//# If the TCP Client has successfully negotiated AccECN but does not
//# receive an AccECN Option on the SYN/ACK (e.g., because is has been
//# stripped by a middlebox or not sent by the Server), the Client
//# switches into a mode that assumes that the AccECN Option is not
//# available for this half-connection.

#[test]
fn rfc9768_local_sack_offer_with_non_sack_peer_does_not_fabricate_ce_wrap() {
    // Regression [Astra R2 P2 #4]: local SACK offer (`sack: true` on client) against a non-SACK
    // peer (`sack: false` on server) does NOT mean the peer has no unreported OOO data.
    // Test BOTH optionless non-SACK peer (`!peer_opt_seen` -> dupACK processed directly) and
    // option-capable non-SACK peer (`peer_opt_seen` -> optionless dupACK safely ignored until
    // cum ACK delivers ECEB): neither may fabricate a spurious +8 CE wrap!
    let t = tuple();
    for strip_synack_opt in [true, false] {
        let cli_cfg = ConnectionConfig { sack: true, timestamps: false, ..accecn_cfg() };
        let srv_cfg = ConnectionConfig { sack: false, timestamps: false, ..accecn_cfg() };
        let mut cli = Connection::active(t, cli_cfg, 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), srv_cfg, 5000, 2, &syn_seg, 0).unwrap();
        let (synack_raw, _) = tx_conn(&mut srv, 2).unwrap();
        let synack_wire = if strip_synack_opt {
            let s = wire::parse(ip_of(reverse(t)), &synack_raw).unwrap();
            let mut opts = s.options;
            opts.accecn = None;
            raw_seg(ip_of(reverse(t)), s.header, &opts, &[])
        } else {
            synack_raw
        };
        rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &synack_wire);
        let (ack3, _) = tx_conn(&mut cli, 3).unwrap();
        rx_conn(&mut srv, ip_of(t), 4, 0, &ack3);
        confirm_peer_established(&mut cli, 5001, 1001);
        assert!(!cli.transport_info().sack_negotiated);

        // Send 2 x 1000B segments: Seg 1 lost initially, Seg 2 arrives CE-marked OOO at non-SACK server.
        cli.write(&vec![0xaa; 2000]).unwrap();
        let (seg1, ecn1) = tx_conn(&mut cli, 10).unwrap();
        let (seg2, ecn2) = tx_conn(&mut cli, 11).unwrap();
        assert_eq!((ecn1, ecn2), (2, 2));

        rx_conn(&mut srv, ip_of(t), 12, 3, &seg2); // CE-marked OOO at non-SACK server
        let (dup_ack_raw, _) = tx_conn(&mut srv, 12).unwrap();
        let dup_seg = wire::parse(ip_of(reverse(t)), &dup_ack_raw).unwrap();
        assert_eq!(dup_seg.header.ace(), 6);
        assert!(!dup_seg.carries_sack());

        // Strip AccECN option on dupACK: accepted when peer has not emitted options, ignored when
        // peer already advertised AccECN options during handshake.
        let dup_no_opt = raw_seg(ip_of(reverse(t)), dup_seg.header, &Options::default(), &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 15, 0, &dup_no_opt);
        assert_eq!(cli.accecn_counters().1, if strip_synack_opt { 6 } else { 5 });
        let cwnd_after_first = cli.transport_info().cwnd;

        // Now Seg 1 arrives clean ECT(0) -> non-SACK server sends cumulative ACK with ACE=6 and
        // 3-field AccECN option carrying EE0B=1001, ECEB=1000: MUST decode exact s_cep == 6!
        rx_conn(&mut srv, ip_of(t), 20, 2, &seg1);
        let (cum_ack_raw, _) = tx_conn(&mut srv, 20).unwrap();
        let cum_seg = wire::parse(ip_of(reverse(t)), &cum_ack_raw).unwrap();
        assert_eq!(cum_seg.header.ace(), 6);
        assert_eq!(srv.accecn_counters().2, (1001, 1000, 1));
        let full_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 1000, 1);
        let cum_ack_with_eceb = raw_seg(
            ip_of(reverse(t)),
            cum_seg.header,
            &Options { accecn: full_opt, ..Options::default() },
            &[],
        );
        rx_conn(&mut cli, ip_of(reverse(t)), 25, 0, &cum_ack_with_eceb);

        assert_eq!(
            cli.accecn_counters().1, 6,
            "strip_synack_opt={strip_synack_opt}: non-SACK peer OOO CE followed by cumulative ECEB=1000 MUST NOT fabricate +8 CE wrap"
        );
        if strip_synack_opt {
            assert!(
                cli.transport_info().cwnd >= cwnd_after_first,
                "no second cwnd reduction on already-counted OOO CE mark"
            );
        }
    }
}

#[test]
fn rfc9768_trimmed_gro_matches_per_segment_ecn_byte_counts() {
    // Regression [Astra R2 P2 #5]: partially overlapping GRO aggregates (left-trim, right-trim,
    // both-ends-trim, and FIN-at-edge) MUST produce identical (r_cep, r_e0b, r_ceb, r_e1b)
    // counters to delivering each constituent segment individually.
    let t = tuple();
    let mk_pair = |rcv_cap: usize| {
        let srv_cfg = ConnectionConfig {
            receive_capacity: rcv_cap,
            receive_capacity_min: rcv_cap,
            receive_capacity_max: rcv_cap,
            ..accecn_cfg()
        };
        let (_, gro_srv, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg.clone(), 0, 0);
        let (_, seg_srv, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg, 0, 0);
        (gro_srv, seg_srv)
    };
    let meta_1000 = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(1000),
        ..RxPacketMetadata::default()
    };
    let deliver_both = |gro_srv: &mut Connection,
                        seg_srv: &mut Connection,
                        now: u64,
                        tc: u8,
                        seq: u32,
                        flags: u8,
                        payload: &[u8]| {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: seq, acknowledgment: 5001, flags, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        let agg_raw = raw_seg(ip_of(t), h, &Options::default(), payload);
        let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
        gro_srv.input_with_metadata(now, tc, &agg_seg, meta_1000).unwrap();

        let mut off = 0usize;
        while off < payload.len() {
            let chunk = 1000.min(payload.len() - off);
            let is_last = off + chunk == payload.len();
            let mut sh = Header {
                sequence: seq.wrapping_add(off as u32),
                flags: if is_last { flags } else { flags & !FIN },
                ..h
            };
            sh.set_ace(5);
            let s_raw = raw_seg(ip_of(t), sh, &Options::default(), &payload[off..off + chunk]);
            rx_conn(seg_srv, ip_of(t), now, tc, &s_raw);
            off += chunk;
        }
    };

    // 1. Left-trimmed: RCV.NXT = 1601, window = 1400 -> GRO [1001..2201) (1000B + 200B, CE).
    {
        let (mut gro, mut seg) = mk_pair(2000);
        let mut fill_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        fill_h.set_ace(5);
        let fill = raw_seg(ip_of(t), fill_h, &Options::default(), &vec![0x11; 600]);
        rx_conn(&mut gro, ip_of(t), 10, 0, &fill);
        rx_conn(&mut seg, ip_of(t), 10, 0, &fill);
        deliver_both(&mut gro, &mut seg, 11, 3, 1001, ACK, &vec![0x22; 1200]);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters(), "left-trimmed GRO must match per-segment");
        assert_eq!(gro.accecn_counters().0, 7);
        assert_eq!(gro.accecn_counters().2 .1, 1200);
    }

    // 2. Right-trimmed: RCV.NXT = 1001, window = 1400 -> GRO [1001..3201) (1000+1000+200, ECT(0)).
    //    Seg 0 and Seg 1 intersect window; Seg 2 is past right edge -> +2000B EE0B!
    {
        let (mut gro, mut seg) = mk_pair(1400);
        deliver_both(&mut gro, &mut seg, 11, 2, 1001, ACK, &vec![0x33; 2200]);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters(), "right-trimmed GRO must match per-segment");
        assert_eq!(gro.accecn_counters().2 .0, 2001);
    }

    // 3. Both-ends trimmed: RCV.NXT = 2301, window = 1100 ([2301..3401)) -> GRO [1001..4501)
    //    (Seg 0 below, Seg 1 [2001..3001) & Seg 2 [3001..4001) intersect, Seg 3 above -> +2 segs, +2000B CE!).
    {
        let (mut gro, mut seg) = mk_pair(2400);
        let mut fill_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        fill_h.set_ace(5);
        let fill = raw_seg(ip_of(t), fill_h, &Options::default(), &vec![0x44; 1300]);
        rx_conn(&mut gro, ip_of(t), 10, 0, &fill);
        rx_conn(&mut seg, ip_of(t), 10, 0, &fill);
        deliver_both(&mut gro, &mut seg, 11, 3, 1001, ACK, &vec![0x55; 3500]);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters(), "both-ends-trimmed GRO must match per-segment");
        assert_eq!(gro.accecn_counters().0, 7);
        assert_eq!(gro.accecn_counters().2 .1, 2000);
    }

    // 4. Left-trimmed FIN-at-edge: RCV.NXT = 2201, window = 1000 -> GRO [1001..2201)+FIN (1000+200+FIN, CE).
    //    Seg 0 completely below window; Seg 1 (200B + FIN) is acceptable -> +1 seg, +200B CE!
    {
        let (mut gro, mut seg) = mk_pair(2200);
        let mut fill_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        fill_h.set_ace(5);
        let fill = raw_seg(ip_of(t), fill_h, &Options::default(), &vec![0x66; 1200]);
        rx_conn(&mut gro, ip_of(t), 10, 0, &fill);
        rx_conn(&mut seg, ip_of(t), 10, 0, &fill);
        deliver_both(&mut gro, &mut seg, 11, 3, 1001, ACK | FIN, &vec![0x77; 1200]);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters(), "left-trimmed FIN GRO must match per-segment");
        assert_eq!(gro.accecn_counters().0, 6);
        assert_eq!(gro.accecn_counters().2 .1, 200);
    }
}

#[test]
fn rfc9768_simultaneous_open_tfo_syn_data_handshake_ack_decoded_via_table4() {
    // Regression [Astra R2 P2 #6]: simultaneous open with TFO SYN data has handshake ACK
    // boundary `ISS + 1 + syn_payload_sent` (NOT `ISS + 1`), so peer's pure handshake ACK
    // acknowledging TFO SYN data MUST decode via Table 3/4 instead of fabricating established CE marks!
    let t = tuple();
    for (ack_ace, exp_s_cep, exp_cut) in [(0b010u8, 5u64, false), (0b110u8, 6u64, true)] {
        let mut a = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        assert_eq!(
            a.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(),
            7
        );
        let (syn_a, _) = tx_conn(&mut a, 1).unwrap();
        assert_eq!(wire::parse(ip_of(t), &syn_a).unwrap().payload, b"tfo-req");

        // Crossing AccECN SYN from peer B arrives -> simultaneous open enters SynReceived.
        let mut syn_b_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
        };
        syn_b_h.set_ace(0b111);
        let syn_b = raw_seg(ip_of(reverse(t)), syn_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 2, 0, &syn_b);
        assert_eq!(a.state(), crate::State::SynReceived);
        let _ = tx_conn(&mut a, 2).unwrap(); // local SYN-ACK

        // Peer B's crossing SYN-ACK acknowledges BOTH SYN and the 7B TFO SYN data (`ack = 1008`)!
        let mut sa_b_h = Header { sequence: 5000, acknowledgment: 1008, flags: SYN | ACK, ..syn_b_h };
        sa_b_h.set_ace(0b010);
        let sa_b = raw_seg(ip_of(reverse(t)), sa_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 3, 0, &sa_b);
        assert_eq!(a.state(), crate::State::Established);
        let _ = tx_conn(&mut a, 3); // local 3rd-leg ACK
        let cwnd_before = a.transport_info().cwnd;

        // Peer B's pure handshake ACK of our SYN-ACK carries `ack = 1008` and Table 3/4 `ack_ace`.
        let mut hs_ack_h = Header { sequence: 5001, acknowledgment: 1008, flags: ACK, ..syn_b_h };
        hs_ack_h.set_ace(ack_ace);
        let hs_ack = raw_seg(ip_of(reverse(t)), hs_ack_h, &Options::default(), &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 4, 0, &hs_ack);

        assert_eq!(
            a.accecn_counters().1, exp_s_cep,
            "ack_ace={ack_ace:#05b}: simultaneous-open TFO handshake ACK at ISS+1+7 MUST decode via Table 3/4"
        );
        if exp_cut {
            assert_eq!(a.transport_info().cwnd, cwnd_before / 2);
            assert!(a.transport_info().ecn_response);
        } else {
            assert_eq!(a.transport_info().cwnd, cwnd_before);
            assert!(!a.transport_info().ecn_response);
        }
    }
}

#[test]
fn rfc9768_tfo_synack_and_early_response_both_ce_reduce_cwnd_once() {
    // Regression [Astra R2 P2 #7]: when BOTH the server's SYN-ACK AND early TFO response data
    // are CE-marked within the initial RTT, `decode_accecn_table4_ack` MUST add early TFO CE
    // packets on top of the SYN-ACK CE mark (not conflate them) so the subsequent clean
    // post-handshake ACK does NOT trigger a second cwnd reduction!
    let t = tuple();
    for with_extra_short_ce in [false, true] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        assert_eq!(
            cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(),
            7
        );
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_cfg() };
        let mut srv = Connection::passive_with_receive(
            reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
            crate::rx_timestamp::RxTimestamps::default(),
            crate::RxPacketTimestamps::default(),
        ).unwrap();
        srv.passive_fast_open(None, true);
        let (synack, _) = tx_conn(&mut srv, 2).unwrap();

        // Client receives CE-marked SYN-ACK (`tc = 3` -> r_cep = 5 + 1 = 6).
        rx_conn(&mut cli, ip_of(reverse(t)), 3, 3, &synack);
        assert_eq!(cli.accecn_counters().0, 6);

        // Server sends early TFO response data (also CE-marked!).
        srv.write(&[0xee; 1000]).unwrap();
        let (early1, early1_ecn) = tx_conn(&mut srv, 3).unwrap();
        assert_eq!(early1_ecn, 2);
        rx_conn(&mut cli, ip_of(reverse(t)), 4, 3, &early1);
        let expected_r_cep = if with_extra_short_ce {
            srv.write(&[0xef; 100]).unwrap();
            let (early2, _) = tx_conn(&mut srv, 4).unwrap();
            rx_conn(&mut cli, ip_of(reverse(t)), 5, 3, &early2);
            8u64 // 5 + 1 (SYN-ACK) + 2 (early TFO data)
        } else {
            7u64 // 5 + 1 (SYN-ACK) + 1 (early TFO data)
        };
        assert_eq!(cli.accecn_counters().0, expected_r_cep);
        let cwnd_before = srv.transport_info().cwnd;

        // Client emits pure 3rd-leg ACK (ACE=0b110 for CE SYN-ACK, ECEB=1000 or 1100).
        let (ack3, _) = tx_conn(&mut cli, 6).unwrap();
        let ack3_seg = wire::parse(ip_of(t), &ack3).unwrap();
        assert_eq!(ack3_seg.header.ace(), 0b110);
        rx_conn(&mut srv, ip_of(t), 7, 0, &ack3);
        let cwnd_after_first = srv.transport_info().cwnd;
        assert!(
            cwnd_after_first < cwnd_before,
            "with_extra_short_ce={with_extra_short_ce}: initial CE must cut cwnd once"
        );

        // Post-handshake CLEAN ECT(0) segment -> client ACKs with established ACE = expected_r_cep & 7.
        // Server MUST NOT cut cwnd a second time!
        srv.write(&[0xdd; 1000]).unwrap();
        let (post_d, _) = tx_conn(&mut srv, 10).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), 11, 2, &post_d);
        let (post_ack, _) = tx_conn(&mut cli, 11).unwrap();
        assert_eq!(
            wire::parse(ip_of(t), &post_ack).unwrap().header.ace(),
            (expected_r_cep & 7) as u8
        );
        rx_conn(&mut srv, ip_of(t), 12, 0, &post_ack);
        assert_eq!(srv.accecn_counters().1, expected_r_cep);
        assert!(
            srv.transport_info().cwnd >= cwnd_after_first,
            "with_extra_short_ce={with_extra_short_ce}: CE on SYN-ACK + early TFO data MUST NOT double-reduce cwnd ({} < {})",
            srv.transport_info().cwnd,
            cwnd_after_first
        );
    }
}

#[test]
fn rfc9768_tfo_early_response_does_not_block_client_option_fallback() {
    // Regression [Astra R2 P2 #8]: early TFO server response data arriving before handshake
    // completion MUST NOT prematurely mark `peer_established = true` and disable client
    // AccECN option fallback when a middlebox drops the client's option-carrying 3rd-leg ACK!
    let t = tuple();
    for early_before_ack3 in [false, true] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        assert_eq!(
            cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(),
            7
        );
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_cfg() };
        let mut srv = Connection::passive_with_receive(
            reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
            crate::rx_timestamp::RxTimestamps::default(),
            crate::RxPacketTimestamps::default(),
        ).unwrap();
        srv.passive_fast_open(None, true);
        let (synack1, _) = tx_conn(&mut srv, 2).unwrap();
        srv.write(b"early-tfo-reply").unwrap();
        let (early_data, _) = tx_conn(&mut srv, 3).unwrap();

        rx_conn(&mut cli, ip_of(reverse(t)), 4, 0, &synack1);
        if early_before_ack3 {
            rx_conn(&mut cli, ip_of(reverse(t)), 5, 2, &early_data);
        }
        // Client emits 3rd-leg ACK carrying AccECN option -> middlebox DROPS it!
        let (ack3_1, _) = tx_conn(&mut cli, 6).unwrap();
        assert!(wire::parse(ip_of(t), &ack3_1).unwrap().options.accecn.is_some());
        if !early_before_ack3 {
            // Early TFO server response (sent while server is still SynReceived) arrives now!
            rx_conn(&mut cli, ip_of(reverse(t)), 7, 2, &early_data);
            // Drain any ACK of early_data (still dropped by middlebox because it carries option).
            let _ = tx_conn(&mut cli, 7);
        }
        assert_eq!(srv.state(), crate::State::SynReceived);

        // Server SYN-ACK RTO -> retransmits SYN-ACK #2 (without AccECN option).
        let srv_dl = srv.next_deadline().unwrap();
        srv.timeout(srv_dl).unwrap();
        let (synack2, _) = tx_conn(&mut srv, srv_dl).unwrap();
        assert_eq!(wire::parse(ip_of(reverse(t)), &synack2).unwrap().options.accecn, None);

        // Client receives retransmitted SYN-ACK #2 -> MUST omit option on retried 3rd-leg ACK
        // AND latch outgoing AccECN options disabled!
        rx_conn(&mut cli, ip_of(reverse(t)), srv_dl + 1, 0, &synack2);
        let (ack3_2, _) = tx_conn(&mut cli, srv_dl + 1).unwrap();
        let ack3_2_seg = wire::parse(ip_of(t), &ack3_2).unwrap();
        assert_eq!(
            ack3_2_seg.options.accecn, None,
            "early_before_ack3={early_before_ack3}: retried 3rd-leg ACK must omit AccECN option"
        );
        rx_conn(&mut srv, ip_of(t), srv_dl + 2, 0, &ack3_2);
        assert_eq!(srv.state(), crate::State::Established);

        // Deliver new CE-marked server data -> client's established ACK MUST keep outgoing
        // AccECN options latched disabled (not re-enabled because early TFO data ran earlier)!
        srv.write(&[0x55; 100]).unwrap();
        let (post_d, _) = tx_conn(&mut srv, srv_dl + 5).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), srv_dl + 6, 3, &post_d);
        let (cli_ack, _) = tx_conn(&mut cli, srv_dl + 6).unwrap();
        let cli_ack_seg = wire::parse(ip_of(t), &cli_ack).unwrap();
        assert_eq!(cli_ack_seg.header.ace(), 6, "ACE still reports CE");
        assert_eq!(
            cli_ack_seg.options.accecn, None,
            "early_before_ack3={early_before_ack3}: early TFO response MUST NOT block client AccECN option fallback"
        );
    }
}

#[test]
fn rfc9768_neighbor_queue_discard_does_not_commit_unsent_accecn_option() {
    // Regression [Astra R2 P2 #9]: discarding a reserved fresh output via `discard_unsubmitted`
    // (neighbor-queue exhaustion synthetic acceptance) MUST NOT commit its AccECN option
    // counters as transmitted; the next packet that actually hits the wire MUST still carry it!
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg);
    srv.enable_output_reservations().unwrap();
    let mut buf = [0u8; 2048];

    // Deliver 500B CE-marked data cli -> srv so srv has pending ECEB=500 AccECN option.
    cli.write(cid, &[0x11; 500]).unwrap();
    let p_cli = cli.poll_transmit(10, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(11, p_cli.ip, 3, &buf[..p_cli.len]).unwrap();

    // Server writes fresh data -> polled reserved packet carries AccECN option (ECEB=500).
    srv.write(sid, &[0xaa; 400]).unwrap();
    let (poll1, att1) = srv.poll_reserved_transmit_for(12, sid, &mut buf, 8).unwrap();
    let pkt1 = poll1.packet.unwrap();
    let seg1 = wire::parse(pkt1.ip, &buf[..pkt1.len]).unwrap();
    assert_eq!(seg1.options.accecn.and_then(|o| o.eceb()), Some(500));

    // Neighbor-queue exhaustion discards pkt1 synthetically (packet NEVER hit the wire!).
    assert!(
        srv.discard_unsubmitted(12, att1.unwrap(), None, crate::DropReason::NeighQueueFull)
            .unwrap()
    );

    // Next packet sent by server MUST still carry the unsent ECEB=500 AccECN option!
    srv.write(sid, &[0xbb; 400]).unwrap();
    let (poll2, att2) = srv.poll_reserved_transmit_for(13, sid, &mut buf, 8).unwrap();
    let pkt2 = poll2.packet.unwrap();
    let seg2 = wire::parse(pkt2.ip, &buf[..pkt2.len]).unwrap();
    assert_eq!(
        seg2.options.accecn.and_then(|o| o.eceb()),
        Some(500),
        "synthetically discarded fresh packet MUST NOT mark AccECN option as transmitted"
    );
    srv.accept_transmit(13, att2.unwrap()).unwrap();

    // Once actually accepted on the wire, the following segment with no new RX changes omits it.
    srv.write(sid, &[0xcc; 400]).unwrap();
    let (poll3, att3) = srv.poll_reserved_transmit_for(14, sid, &mut buf, 8).unwrap();
    let pkt3 = poll3.packet.unwrap();
    let seg3 = wire::parse(pkt3.ip, &buf[..pkt3.len]).unwrap();
    assert_eq!(seg3.options.accecn, None);
    srv.accept_transmit(14, att3.unwrap()).unwrap();
}

#[test]
fn rfc9768_ace6_cwr_bit_allows_local_tx_rejection_rollback() {
    // Regression [Astra R2 P2 #10]: in AccECN mode, `ACE = 6` (`0b110`) sets TCP's `CWR` bit
    // as part of the 3-bit ACE counter (NOT Classic ECN CWR). Local TX rejection rollback
    // (`reject_local_output`) MUST still capture fresh undo state and roll back cleanly!
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg);
    srv.enable_output_reservations().unwrap();
    srv.set_local_transmit_refusals(true);
    let mut buf = [0u8; 2048];

    // Deliver 1 CE-marked packet to server -> server `r_cep` becomes 6 (`ACE = 6`, CWR bit = 1!).
    cli.write(cid, &[0x11; 200]).unwrap();
    let p_cli = cli.poll_transmit(10, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(11, p_cli.ip, 3, &buf[..p_cli.len]).unwrap();
    // Flush server's ACK so flight == 0 and no pending ACK complicates the fresh write.
    let (ack_poll, ack_att) = srv.poll_reserved_transmit_for(12, sid, &mut buf, 8).unwrap();
    let ack_pkt = ack_poll.packet.unwrap();
    assert_eq!(wire::parse(ack_pkt.ip, &buf[..ack_pkt.len]).unwrap().header.ace(), 6);
    srv.accept_transmit(12, ack_att.unwrap()).unwrap();

    // Server writes 300B fresh data -> polled segment has ACE=6 (TCP CWR flag set!).
    srv.write(sid, &[0x77; 300]).unwrap();
    let (poll1, att1) = srv.poll_reserved_transmit_for(20, sid, &mut buf, 8).unwrap();
    let pkt1 = poll1.packet.unwrap();
    let seg1 = wire::parse(pkt1.ip, &buf[..pkt1.len]).unwrap();
    assert_eq!(seg1.header.ace(), 6);
    assert_ne!(seg1.header.flags & CWR, 0, "ACE=6 carries TCP CWR flag bit");
    let orig_seq = seg1.header.sequence;

    // Local TX rejection MUST roll back cleanly (unacked == 0, notsent_bytes == 300)!
    assert!(
        srv.reject_local_output(21, att1.unwrap()).unwrap(),
        "local TX rejection with ACE=6 (CWR bit set) MUST roll back cleanly"
    );
    let info = srv.transport_info(sid).unwrap();
    assert!(!srv.is_output_reserved(sid));
    assert_eq!(srv.drop_counts()[crate::DropReason::BackendRefused], 1);
    assert_eq!(
        (info.unacked, info.notsent_bytes, info.retransmitted, info.rto_backoff),
        (0, 300, 0, 0),
        "fresh AccECN segment with ACE=6 must roll back completely on local refusal"
    );

    // After local-resource retry deadline, server re-emits the exact original segment cleanly.
    let mut now;
    let (pkt2, att2) = loop {
        now = srv.next_deadline().unwrap();
        srv.on_timeout(now, 8).unwrap();
        let (p, a) = srv.poll_reserved_transmit_for(now, sid, &mut buf, 8).unwrap();
        if let (Some(pkt), Some(att)) = (p.packet, a) {
            break (pkt, att);
        }
    };
    let seg2 = wire::parse(pkt2.ip, &buf[..pkt2.len]).unwrap();
    assert_eq!((seg2.header.sequence, seg2.payload.len(), seg2.header.ace()), (orig_seq, 300, 6));
    assert!(srv.accept_transmit(now, att2).unwrap());
    assert_eq!(srv.transport_info(sid).unwrap().total_retrans, 0);
    cli.input_with_traffic_class(now + 1, pkt2.ip, pkt2.ecn, &buf[..pkt2.len]).unwrap();
    let mut received = [0u8; 300];
    assert_eq!(cli.read(cid, &mut received).unwrap(), 300);
    assert_eq!(&received, &[0x77; 300]);
}

#[test]
fn rfc9768_inferred_ce_bytes_deducted_from_unoptioned_credit_no_second_wrap() {
    // Regression [Astra R3 P1 #11]: MSS=1000; intermediate ACKs for 8 CE-marked segments are lost;
    // a cumulative ACK covering 8 CE + 1 clean infers 8 CE & cuts cwnd once. Those attributed
    // 8000 CE bytes MUST NOT linger in pending un-optioned clean credit and fabricate a second
    // +8 CE wrap + 2nd cwnd cut on a subsequent cumulative ACK of 8 clean segments!
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };

    // Subcase A: live two-endpoint flow (peer's intermediate ECEB ACKs dropped; peer naturally
    // emits 1-field EE0B on the 9th clean segment and on the next 8 clean segments).
    {
        let (mut cli, mut srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg.clone(), 0, 0);
        let mut ts = 10u64;
        // Open cwnd >= 18,000 so cwnd after 1st halving stays >= 9,000 (both 9-seg and 8-seg bursts fly cleanly).
        while cli.transport_info().cwnd < 18_000 {
            cli.write(&vec![0x11; 1000]).unwrap();
            let (seg, ecn) = tx_conn(&mut cli, ts).unwrap();
            assert_eq!(ecn, 2);
            rx_conn(&mut srv, ip_of(t), ts, 2, &seg);
            let (ack, _) = tx_conn(&mut srv, ts).unwrap();
            rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &ack);
            ts += 2;
        }
        let cwnd_before = cli.transport_info().cwnd;
        assert!(cwnd_before >= 18_000);
        assert_eq!(cli.accecn_counters().1, 5);

        // Burst 1 (9 segs: 8 CE + 1 clean) + Burst 2 (8 clean segs) are all transmitted in flight
        // together (`flight = 17,000`), so ACK #1 covers Burst 1 -> 8 CE & 1 cwnd cut (to 8,500),
        // and ACK #2 immediately covers Burst 2 (8 clean segments) with ZERO intermediate ACKs!
        cli.write(&vec![0xaa; 17_000]).unwrap();
        let mut all_segs = Vec::new();
        for k in 0..17u64 {
            let (seg, ecn) = tx_conn(&mut cli, ts + k).unwrap();
            assert_eq!(ecn, 2);
            all_segs.push(seg);
        }
        ts += 20;
        let mut last_ack1 = Vec::new();
        for (idx, seg) in all_segs[..9].iter().enumerate() {
            let tc = if idx < 8 { 3 } else { 2 };
            rx_conn(&mut srv, ip_of(t), ts + idx as u64, tc, seg);
            if let Some((ack, _)) = tx_conn(&mut srv, ts + idx as u64) {
                last_ack1 = ack;
            }
        }
        let ack1_seg = wire::parse(ip_of(reverse(t)), &last_ack1).unwrap();
        assert_eq!(ack1_seg.header.ace(), 5, "8 CE marks wrap ACE 5 -> 13 == 5 mod 8");
        assert!(ack1_seg.options.accecn.and_then(|o| o.eceb()).is_none(), "peer emits 1-field EE0B only");
        assert!(ack1_seg.options.accecn.and_then(|o| o.ee0b()).is_some());

        rx_conn(&mut cli, ip_of(reverse(t)), ts + 10, 0, &last_ack1);
        assert_eq!(cli.accecn_counters().1, 13, "cumulative ACK of 8 CE + 1 clean must infer +8 CE");
        let cwnd_after_first = cli.transport_info().cwnd;
        assert!(
            cwnd_after_first < cwnd_before && cwnd_after_first >= 8000,
            "first 8 CE must cut cwnd once (before={cwnd_before}, after={cwnd_after_first})"
        );

        // Burst 2: deliver remaining 8 clean 1000B segments; drop intermediate ACKs, deliver cumulative 1-field EE0B ACK.
        ts += 20;
        let mut last_ack2 = Vec::new();
        for (idx, seg) in all_segs[9..].iter().enumerate() {
            rx_conn(&mut srv, ip_of(t), ts + idx as u64, 2, seg);
            if let Some((ack, _)) = tx_conn(&mut srv, ts + idx as u64) {
                last_ack2 = ack;
            }
        }
        let ack2_seg = wire::parse(ip_of(reverse(t)), &last_ack2).unwrap();
        assert_eq!(ack2_seg.header.ace(), 5);
        assert!(ack2_seg.options.accecn.and_then(|o| o.eceb()).is_none());

        rx_conn(&mut cli, ip_of(reverse(t)), ts + 10, 0, &last_ack2);
        assert_eq!(
            cli.accecn_counters().1, 13,
            "subsequent 8 clean segments ACK MUST produce 0 spurious CE marks"
        );
        assert!(
            cli.transport_info().cwnd >= cwnd_after_first,
            "subsequent 8 clean segments MUST NOT trigger a 2nd cwnd reduction ({} < {})",
            cli.transport_info().cwnd,
            cwnd_after_first
        );
    }

    // Subcase B: un-optioned ACK #1 covering 8 CE + 1 clean (9000B), followed by ACK #2 covering
    // 8 clean segments with 1-field EE0B carrying +9000B (1000B from batch 1 + 8000B from batch 2).
    {
        let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
        let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>| {
            let mut h = Header {
                source_port: t.remote.port(), destination_port: t.local.port(),
                sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
            };
            h.set_ace(ace);
            raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[])
        };
        let mut cursor = 1001u32;
        let mut e0b = 1u32;
        let mut ts = 10u64;
        while cli.transport_info().cwnd < 18_000 {
            cli.write(&vec![0x11; 1000]).unwrap();
            assert_eq!(tx_conn(&mut cli, ts).unwrap().1, 2);
            cursor = cursor.wrapping_add(1000);
            e0b += 1000;
            let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
            rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &mk_ack(cursor, 5, opt));
            ts += 2;
        }
        let cwnd_before = cli.transport_info().cwnd;

        // Fly all 17 segments together: 9 (8 CE + 1 clean) + 8 (clean).
        cli.write(&vec![0xcc; 17_000]).unwrap();
        for k in 0..17u64 {
            assert_eq!(tx_conn(&mut cli, ts + k).unwrap().1, 2);
        }
        cursor = cursor.wrapping_add(9000);
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 20, 0, &mk_ack(cursor, 5, None));
        assert_eq!(cli.accecn_counters().1, 13);
        let cwnd_after_first = cli.transport_info().cwnd;
        assert!(cwnd_after_first < cwnd_before);

        // Batch 2 ACK: covers remaining 8 x 1000B clean, 1-field EE0B advances by +9000B -> 0 spurious CE, no 2nd cut!
        cursor = cursor.wrapping_add(8000);
        e0b += 9000;
        let opt2 = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 30, 0, &mk_ack(cursor, 5, opt2));
        assert_eq!(cli.accecn_counters().1, 13, "un-optioned 8 CE + 1 clean then 8 clean EE0B must not wrap again");
        assert!(cli.transport_info().cwnd >= cwnd_after_first);
    }
}

#[test]
fn rfc9768_mss_shrink_preserves_historical_wire_segment_size_for_delayed_eceb() {
    // Regression [Astra R3 P1 #12]: a 1000B CE segment reported via ACE followed by MSS shrink
    // to 900B and delayed ECEB=1000B MUST preserve the historical 1000B wire segment size instead
    // of clamping to the new 900B MSS (`ceil(1000/900) = 2`) and fabricating a spurious +8 CE wrap!
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[])
    };

    // Subcase A & B: MSS shrinks to 900B either AFTER or BEFORE the ACE-only ACK of the 1000B CE segment.
    for shrink_before_ace_ack in [false, true] {
        let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg.clone(), 0, 0);
        let base = 1001u32;

        cli.write(&vec![0xaa; 1000]).unwrap();
        let (seg, ecn) = tx_conn(&mut cli, 10).unwrap();
        assert_eq!((wire::parse(ip_of(t), &seg).unwrap().payload.len(), ecn), (1000, 2));

        if shrink_before_ace_ack {
            cli.lower_mss(900).unwrap();
        }
        // ACK #1: ACE=6 (+1 CE), NO ECEB.
        rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &mk_ack(base + 1000, 6, None));
        assert_eq!(cli.accecn_counters().1, 6);
        if !shrink_before_ace_ack {
            cli.lower_mss(900).unwrap();
        }
        let cwnd_after_first = cli.transport_info().cwnd;

        // ACK #2: delayed ECEB=1000 arrives reporting the original 1000B segment (ACE still 6).
        let eceb_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 1000, 1);
        rx_conn(&mut cli, ip_of(reverse(t)), 30, 0, &mk_ack(base + 1000, 6, eceb_opt));
        assert_eq!(
            cli.accecn_counters().1, 6,
            "shrink_before_ace_ack={shrink_before_ace_ack}: delayed ECEB=1000 after MSS shrink to 900 MUST NOT fabricate +8 wrap"
        );
        assert!(
            cli.transport_info().cwnd >= cwnd_after_first,
            "shrink_before_ace_ack={shrink_before_ace_ack}: no second cwnd cut on delayed ECEB=1000"
        );
    }

    // Subcase C: 7 x 1000B clean segments transmitted -> MSS shrinks to 800B while in flight ->
    // un-optioned cumulative ACK arrives (7000B < 8 historical 1000B segments, even though 7000/800=8!)
    // -> MUST NOT fabricate a spurious +8 CE wrap!
    {
        let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
        let base = 1001u32;
        cli.write(&vec![0xbb; 7000]).unwrap();
        for k in 0..7u64 {
            assert_eq!(tx_conn(&mut cli, 10 + k).unwrap().1, 2);
        }
        cli.lower_mss(800).unwrap();
        let cwnd_before = cli.transport_info().cwnd;
        rx_conn(&mut cli, ip_of(reverse(t)), 25, 0, &mk_ack(base + 7000, 5, None));
        assert_eq!(
            cli.accecn_counters().1, 5,
            "7 x 1000B segments after MSS shrink to 800B must not wrap as 7000/800=8"
        );
        assert!(cli.transport_info().cwnd >= cwnd_before);
    }
}

#[test]
fn rfc9768_spurious_retrans_delayed_ee0b_does_not_double_count_real_ce() {
    // Regression [Astra R3 P1 #3]: after a spurious Not-ECT retransmission, delayed clean EE0B
    // arriving either on the CE segment's ACK or on a subsequent 0-byte ACK MUST reconcile against
    // the pending spurious-retransmit bytes instead of under-bounding `s_ceb_prior_max` and
    // double-counting the real CE as +8 extra marks when ECEB later arrives!
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[])
    };

    for split_delayed_ee0b in [false, true] {
        let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg.clone(), 0, 0);
        let base = 1001u32;

        // 1. Seg 1 (1000B ECT(0)) -> RTO fires -> spuriously retransmitted as Not-ECT!
        //    Original ECT(0) copy arrived clean at peer; ACK #1 arrives un-optioned (ACE=5).
        cli.write(&vec![0x11; 1000]).unwrap();
        assert_eq!(tx_conn(&mut cli, 10).unwrap().1, 2);
        let dl = cli.next_deadline().unwrap();
        cli.timeout(dl).unwrap();
        assert_eq!(tx_conn(&mut cli, dl).unwrap().1, 0, "RTO retransmit must be Not-ECT");
        rx_conn(&mut cli, ip_of(reverse(t)), dl + 1, 0, &mk_ack(base + 1000, 5, None));
        assert_eq!(cli.accecn_counters().1, 5);

        // 2. Seg 2 (1000B ECT(0)) transmitted and CE-marked at peer (`r_cep=6`, `r_e0b=1001`, `r_ceb=1000`).
        let ts = dl + 10;
        cli.write(&vec![0x22; 1000]).unwrap();
        assert_eq!(tx_conn(&mut cli, ts).unwrap().1, 2);
        let delayed_ee0b = AccEcnOption::new(AccEcnOrder::Order0, 1, 1001, 0, 0);
        if !split_delayed_ee0b {
            // ACK #2 carries ACE=6 (+1 CE) AND delayed 1-field EE0B=1001 (from Seg 1's original ECT(0)).
            rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &mk_ack(base + 2000, 6, delayed_ee0b));
        } else {
            // ACK #2a is un-optioned ACE=6; ACK #2b is a 0-byte ACK carrying delayed 1-field EE0B=1001.
            rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &mk_ack(base + 2000, 6, None));
            rx_conn(&mut cli, ip_of(reverse(t)), ts + 2, 0, &mk_ack(base + 2000, 6, delayed_ee0b));
        }
        assert_eq!(cli.accecn_counters().1, 6, "real CE on Seg 2 must advance s_cep 5 -> 6");
        let cwnd_after_real_ce = cli.transport_info().cwnd;

        // 3. ACK #3 delivers ECEB=1000 for Seg 2 (ACE still 6) -> MUST NOT fabricate +8 extra CE!
        let eceb_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 1000, 1);
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 10, 0, &mk_ack(base + 2000, 6, eceb_opt));
        assert_eq!(
            cli.accecn_counters().1, 6,
            "split_delayed_ee0b={split_delayed_ee0b}: delayed EE0B after spurious retransmit MUST NOT double-count real CE as +8"
        );
        assert!(
            cli.transport_info().cwnd >= cwnd_after_real_ce,
            "split_delayed_ee0b={split_delayed_ee0b}: no second cwnd reduction on ECEB reconciliation"
        );
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
//= type=test
//# A Server MAY implement a test for such a case, but it
//# is not required.

#[test]
fn rfc9768_duplicate_third_leg_handshake_ack_after_established_no_spurious_ce() {
    // Regression [Astra R3 P2 #5]: once a passive AccECN connection is `Established`, a
    // duplicate or retried 3rd-leg pure handshake ACK carrying Table 3 ACE (e.g. `0b010`)
    // MUST NOT be decoded as an established ACE counter delta (which fabricated +5 CE marks).
    let t = tuple();
    for timestamps in [false, true] {
        let cfg = ConnectionConfig { timestamps, ..accecn_cfg() };
        let (_cli, mut srv, _syn, _synack, ack3) = handshake_conns(cfg.clone(), cfg, 0, 0);
        assert_eq!(srv.state(), crate::State::Established);
        assert_eq!(srv.accecn_counters().1, 5);
        assert_eq!(wire::parse(ip_of(t), &ack3).unwrap().header.ace(), 0b010);

        // 1. Exact duplicate 3rd-leg ACK arriving immediately after establishment (flight == 0).
        rx_conn(&mut srv, ip_of(t), 10, 0, &ack3);
        assert_eq!(
            srv.accecn_counters().1, 5,
            "timestamps={timestamps}: duplicate 3rd-leg ACK must not fabricate +5 CE marks"
        );

        // 2. Duplicate 3rd-leg ACK arriving after server puts data in flight (snd_una still iss+1).
        srv.write(&[0xaa; 1000]).unwrap();
        let (_seg, ecn) = tx_conn(&mut srv, 12).unwrap();
        assert_eq!(ecn, 2);
        let cwnd_before = srv.transport_info().cwnd;
        rx_conn(&mut srv, ip_of(t), 13, 0, &ack3);
        assert_eq!(
            srv.accecn_counters().1, 5,
            "timestamps={timestamps}: duplicate 3rd-leg ACK with flight>0 must not fabricate +5 CE"
        );
        assert_eq!(
            srv.transport_info().cwnd, cwnd_before,
            "timestamps={timestamps}: duplicate 3rd-leg ACK must not cut cwnd"
        );
    }

    // 3. Retried 3rd-leg ACK with newer TSval (sent by client upon receiving a retransmitted
    //    SYN-ACK after server had already established from the original 3rd-leg ACK).
    {
        let cfg = ConnectionConfig { timestamps: true, ..accecn_cfg() };
        let mut cli = Connection::active(t, cfg.clone(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), cfg, 5000, 2, &syn_seg, 0).unwrap();
        let (synack1, _) = tx_conn(&mut srv, 2).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &synack1);
        let (ack3_1, _) = tx_conn(&mut cli, 3).unwrap();

        // Server SYN-ACK RTO fires before ack3_1 arrives -> retransmits SYN-ACK #2.
        let dl = srv.next_deadline().unwrap();
        srv.timeout(dl).unwrap();
        let (synack2, _) = tx_conn(&mut srv, dl).unwrap();

        // Original ack3_1 arrives -> server establishes.
        rx_conn(&mut srv, ip_of(t), dl + 1, 0, &ack3_1);
        assert_eq!(srv.state(), crate::State::Established);
        assert_eq!(srv.accecn_counters().1, 5);

        // Client receives retransmitted SYN-ACK #2 at a later timestamp -> emits retried 3rd-leg ACK #2
        // with Table 3 ACE = 0b010 and newer TSval!
        let later = dl + 50_000;
        rx_conn(&mut cli, ip_of(reverse(t)), later, 0, &synack2);
        let (ack3_2, _) = tx_conn(&mut cli, later).unwrap();
        assert_eq!(wire::parse(ip_of(t), &ack3_2).unwrap().header.ace(), 0b010);

        // Server receives retried 3rd-leg ACK #2 -> MUST NOT fabricate +5 CE marks!
        rx_conn(&mut srv, ip_of(t), later + 1, 0, &ack3_2);
        assert_eq!(srv.accecn_counters().1, 5, "retried 3rd-leg ACK with newer TSval must not fabricate +5 CE");
    }
}

#[test]
fn rfc9768_simultaneous_open_plain_crossing_synack_initializes_feedback() {
    // Regression [Astra R3 P2 #6]: simultaneous open receiving a plain `(0,0,0)` crossing SYN-ACK
    // MUST still initialize ALL AccECN handshake feedback fields (`peer_hs_ip_ecn`, CE `r_cep`,
    // `on_handshake_option`, `sim_open_synack_ack_pending`, `phase`, `third_ack_pending`) so our
    // 3rd-leg ACK carries Table 3 feedback and peer's Table 3/4 handshake ACK decodes cleanly!
    let t = tuple();
    for (peer_synack_tc, expected_cli_ack_ace, expected_r_cep) in
        [(0u8, 0b010u8, 5u64), (3u8, 0b110u8, 6u64)]
    {
        let mut a = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut a, 1).unwrap();

        // Crossing AccECN SYN from peer B -> simultaneous open enters SynReceived.
        let mut syn_b_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
        };
        syn_b_h.set_ace(0b111);
        let syn_b = raw_seg(ip_of(reverse(t)), syn_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 2, 0, &syn_b);
        assert_eq!(a.state(), crate::State::SynReceived);
        let _ = tx_conn(&mut a, 2).unwrap(); // local AccECN SYN-ACK

        // Peer B sends a PLAIN (0,0,0) crossing SYN-ACK with IP-ECN `peer_synack_tc` and an option.
        let mut sa_b_h = Header { sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ..syn_b_h };
        sa_b_h.set_ace(0b000);
        let sa_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 0, 1);
        let sa_b = raw_seg(
            ip_of(reverse(t)),
            sa_b_h,
            &Options { mss: Some(1000), accecn: sa_opt, ..Options::default() },
            &[],
        );
        rx_conn(&mut a, ip_of(reverse(t)), 3, peer_synack_tc, &sa_b);
        assert_eq!(a.state(), crate::State::Established);
        assert!(a.is_accecn());
        assert_eq!(a.accecn_counters().0, expected_r_cep, "plain crossing SYN-ACK CE must update r_cep");

        // Host A's 3rd-leg pure ACK MUST carry Table 3 handshake ACE feedback for `peer_synack_tc`.
        let (ack_a, _) = tx_conn(&mut a, 3).unwrap();
        let ack_a_seg = wire::parse(ip_of(t), &ack_a).unwrap();
        assert_eq!(
            ack_a_seg.header.ace(), expected_cli_ack_ace,
            "peer_synack_tc={peer_synack_tc}: outgoing 3rd-leg ACK must carry Table 3 ACE"
        );

        // Peer B's pure handshake ACK of Host A's SYN-ACK arrives carrying Table 3 ACE `0b010` ->
        // MUST decode via Table 4 (`s_cep == 5`, NOT fabricated +5 CE marks!)!
        let cwnd_before = a.transport_info().cwnd;
        let mut hs_ack_h = Header { sequence: 5001, acknowledgment: 1001, flags: ACK, ..syn_b_h };
        hs_ack_h.set_ace(0b010);
        let hs_ack = raw_seg(ip_of(reverse(t)), hs_ack_h, &Options::default(), &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 4, 0, &hs_ack);
        assert_eq!(
            a.accecn_counters().1, 5,
            "peer_synack_tc={peer_synack_tc}: peer's Table 3 handshake ACK must decode cleanly as s_cep=5"
        );
        assert_eq!(a.transport_info().cwnd, cwnd_before);

        // Subsequent outgoing data stays Not-ECT (because peer sent plain SYN-ACK) and subsequent
        // established ACK with ACE=5 decodes with 0 spurious marks.
        a.write(b"hello-sim").unwrap();
        let (_, data_ecn) = tx_conn(&mut a, 5).unwrap();
        assert_eq!(data_ecn, 0);
        let mut est_ack_h = Header { sequence: 5001, acknowledgment: 1010, flags: ACK, ..syn_b_h };
        est_ack_h.set_ace(5);
        let est_ack = raw_seg(ip_of(reverse(t)), est_ack_h, &Options::default(), &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 6, 0, &est_ack);
        assert_eq!(a.accecn_counters().1, 5);
    }
}

#[test]
fn rfc9768_tfo_cookie_only_early_response_preserves_option_fallback() {
    // Regression [Astra R3 P2 #7]: a TFO client sending a cookie with 0 SYN payload (`syn_payload_sent == 0`)
    // can still receive early server response data before the server receives the client's 3rd-leg ACK;
    // that early response MUST NOT prematurely set `peer_established = true` and disable AccECN option fallback!
    let t = tuple();
    let cookie = wire::FastOpenCookie::new(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    for early_before_ack3 in [false, true] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        assert_eq!(
            cli.prepare_fast_open(
                Some(crate::fast_open::CachedCookie { cookie, mss: Some(1000) }),
                &[],
            ).unwrap(),
            0,
            "cookie-only TFO has 0 SYN payload"
        );
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        assert!(syn_seg.payload.is_empty());
        assert_eq!(syn_seg.options.fast_open, Some(cookie));

        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_cfg() };
        let mut srv = Connection::passive_with_receive(
            reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
            crate::rx_timestamp::RxTimestamps::default(),
            crate::RxPacketTimestamps::default(),
        ).unwrap();
        srv.passive_fast_open(None, true);
        let (synack1, _) = tx_conn(&mut srv, 2).unwrap();
        srv.write(b"cookie-only-early-reply").unwrap();
        let (early_data, _) = tx_conn(&mut srv, 3).unwrap();

        rx_conn(&mut cli, ip_of(reverse(t)), 4, 0, &synack1);
        if early_before_ack3 {
            rx_conn(&mut cli, ip_of(reverse(t)), 5, 2, &early_data);
        }
        // Client emits 3rd-leg ACK carrying AccECN option -> middlebox DROPS it!
        let (ack3_1, _) = tx_conn(&mut cli, 6).unwrap();
        assert!(wire::parse(ip_of(t), &ack3_1).unwrap().options.accecn.is_some());
        if !early_before_ack3 {
            // Early TFO response (sent while server is still SynReceived) arrives at client.
            rx_conn(&mut cli, ip_of(reverse(t)), 7, 2, &early_data);
            let _ = tx_conn(&mut cli, 7);
        }
        assert_eq!(srv.state(), crate::State::SynReceived);

        // Server SYN-ACK RTO -> retransmits SYN-ACK #2 (without AccECN option).
        let srv_dl = srv.next_deadline().unwrap();
        srv.timeout(srv_dl).unwrap();
        let (synack2, _) = tx_conn(&mut srv, srv_dl).unwrap();
        assert_eq!(wire::parse(ip_of(reverse(t)), &synack2).unwrap().options.accecn, None);

        // Client receives retransmitted SYN-ACK #2 -> MUST omit AccECN option on retried 3rd-leg ACK
        // AND latch outgoing AccECN options disabled!
        rx_conn(&mut cli, ip_of(reverse(t)), srv_dl + 1, 0, &synack2);
        let (ack3_2, _) = tx_conn(&mut cli, srv_dl + 1).unwrap();
        let ack3_2_seg = wire::parse(ip_of(t), &ack3_2).unwrap();
        assert_eq!(ack3_2_seg.options.accecn, None);
        rx_conn(&mut srv, ip_of(t), srv_dl + 2, 0, &ack3_2);
        assert_eq!(srv.state(), crate::State::Established);

        // Subsequent CE-marked server data -> client's established ACK MUST keep options disabled!
        srv.write(&[0x55; 100]).unwrap();
        let (post_d, _) = tx_conn(&mut srv, srv_dl + 5).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), srv_dl + 6, 3, &post_d);
        let (cli_ack, _) = tx_conn(&mut cli, srv_dl + 6).unwrap();
        let cli_ack_seg = wire::parse(ip_of(t), &cli_ack).unwrap();
        assert_eq!(cli_ack_seg.header.ace(), 6);
        assert_eq!(
            cli_ack_seg.options.accecn, None,
            "early_before_ack3={early_before_ack3}: cookie-only TFO early response MUST NOT break option fallback"
        );
    }
}

#[test]
fn rfc9768_ever_sacked_overflow_never_bridges_unreceived_middle_gaps() {
    // Regression [Astra R3 P2 #8]: exceeding `ever_sacked` discrete interval capacity (16) MUST
    // NOT bridge across unreceived middle gaps; later valid SACK feedback filling a middle gap
    // (including CE marks) MUST NOT be misclassified as stale/superseded!
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, sack: true, ..accecn_cfg() };
    let mk_sack_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>, sack: Option<(u32, u32)>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        let mut opts = Options { accecn: opt, ..Options::default() };
        opts.sack_blocks[0] = sack;
        raw_seg(ip_of(reverse(t)), h, &opts, &[])
    };

    // Subcase A: overflow `ever_sacked` with 17 disjoint odd SACK intervals, then deliver valid
    // CE-marked SACK feedback filling middle gap `S32` between `S31` and `S33`.
    {
        let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg.clone(), 0, 0);
        let mut cursor = 1001u32;
        let mut e0b = 1u32;
        let mut ts = 10u64;
        while cli.transport_info().cwnd < 40_000 {
            cli.write(&vec![0x11; 1000]).unwrap();
            assert_eq!(tx_conn(&mut cli, ts).unwrap().1, 2);
            cursor = cursor.wrapping_add(1000);
            e0b += 1000;
            let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
            rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &mk_sack_ack(cursor, 5, opt, None));
            ts += 2;
        }
        let base = cursor;
        cli.write(&vec![0xaa; 36_000]).unwrap();
        for k in 0..36u64 {
            assert_eq!(tx_conn(&mut cli, ts + k).unwrap().1, 2);
        }
        ts += 40;

        // SACK 17 disjoint odd segments: S1, S3, ..., S33 (capacity of `ever_sacked` is 16!).
        for k in 0..17u32 {
            let seg_idx = 2 * k + 1;
            let l = base.wrapping_add(seg_idx * 1000);
            let r = l.wrapping_add(1000);
            e0b += 1000;
            let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
            rx_conn(&mut cli, ip_of(reverse(t)), ts + u64::from(k), 0, &mk_sack_ack(base, 5, opt, Some((l, r))));
        }
        assert_eq!(cli.accecn_counters().1, 5);

        // Now unreceived middle gap S32 (`[base+32000..base+33000)`) arrives CE-marked at peer ->
        // peer SACKs `[base+31000..base+34000)` with ACE=6, ECEB=1000!
        let gap_ack_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, e0b, 1000, 1);
        rx_conn(
            &mut cli,
            ip_of(reverse(t)),
            ts + 30,
            0,
            &mk_sack_ack(
                base,
                6,
                gap_ack_opt,
                Some((base.wrapping_add(31_000), base.wrapping_add(34_000))),
            ),
        );
        assert_eq!(
            cli.accecn_counters().1, 6,
            "middle gap S32 MUST NOT be bridged into ever_sacked and misclassified as stale"
        );
        assert_eq!(cli.accecn_counters().3 .1, 1000, "valid CE feedback for gap S32 must be decoded");
    }

    // Subcase B: overflow `ever_sacked` by 8 intervals (24 disjoint clean SACKs via EE0B), then
    // RTO clears scoreboard -> cumulative ACK covering all segments MUST NOT fabricate +8 CE wrap!
    {
        let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
        let mut cursor = 1001u32;
        let mut e0b = 1u32;
        let mut ts = 10u64;
        while cli.transport_info().cwnd < 52_000 {
            cli.write(&vec![0x11; 1000]).unwrap();
            assert_eq!(tx_conn(&mut cli, ts).unwrap().1, 2);
            cursor = cursor.wrapping_add(1000);
            e0b += 1000;
            let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
            rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &mk_sack_ack(cursor, 5, opt, None));
            ts += 2;
        }
        let base = cursor;
        cli.write(&vec![0xbb; 48_000]).unwrap();
        for k in 0..48u64 {
            assert_eq!(tx_conn(&mut cli, ts + k).unwrap().1, 2);
        }
        ts += 50;

        // SACK 24 disjoint odd segments (8 exceed `ever_sacked`'s 16-slot capacity), all clean via EE0B.
        for k in 0..24u32 {
            let seg_idx = 2 * k + 1;
            let l = base.wrapping_add(seg_idx * 1000);
            let r = l.wrapping_add(1000);
            e0b += 1000;
            let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
            rx_conn(&mut cli, ip_of(reverse(t)), ts + u64::from(k), 0, &mk_sack_ack(base, 5, opt, Some((l, r))));
        }
        // RTO clears scoreboard and retransmits S0 as Not-ECT.
        let dl = cli.next_deadline().unwrap();
        cli.timeout(dl).unwrap();
        assert_eq!(tx_conn(&mut cli, dl).unwrap().1, 0);

        // Remaining 23 even segments (S2, S4, ..., S46) arrive clean ECT(0), S0 arrived via Not-ECT
        // retransmit -> cumulative ACK covers all 48,000B with EE0B += 23,000B (1-field EE0B, ACE=5).
        e0b += 23_000;
        let cum_opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
        rx_conn(&mut cli, ip_of(reverse(t)), dl + 1, 0, &mk_sack_ack(base.wrapping_add(48_000), 5, cum_opt, None));
        assert_eq!(
            cli.accecn_counters().1, 5,
            "post-RTO cumulative ACK after ever_sacked overflow must not fabricate spurious +8 CE wrap"
        );
    }
}

#[test]
fn rfc9768_gro_overlapping_buffered_ooo_segment_matches_per_segment() {
    // Regression [Astra R3 P2 #9]: when segment 2 is already buffered in the OOO receive queue
    // and a GRO aggregate `[seg1 + seg2]` arrives, GRO MUST skip already-buffered duplicate seg2
    // once seg1 advances RCV.NXT across seg2, matching per-segment RFC 9768 accounting identically!
    let t = tuple();
    let mk_pair = || {
        let (_, gro_srv, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        let (_, seg_srv, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        (gro_srv, seg_srv)
    };
    let meta_1000 = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(1000),
        ..RxPacketMetadata::default()
    };
    let mk_hdr = |seq: u32, flags: u8| {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: seq, acknowledgment: 5001, flags, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        h
    };
    let deliver_both_gro_vs_seg = |gro_srv: &mut Connection,
                                   seg_srv: &mut Connection,
                                   now: u64,
                                   tc: u8,
                                   seq: u32,
                                   flags: u8,
                                   payload: &[u8]| {
        let agg_raw = raw_seg(ip_of(t), mk_hdr(seq, flags), &Options::default(), payload);
        let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
        gro_srv.input_with_metadata(now, tc, &agg_seg, meta_1000).unwrap();

        let mut off = 0usize;
        while off < payload.len() {
            let chunk = 1000.min(payload.len() - off);
            let is_last = off + chunk == payload.len();
            let sh = mk_hdr(seq.wrapping_add(off as u32), if is_last { flags } else { flags & !FIN });
            let s_raw = raw_seg(ip_of(t), sh, &Options::default(), &payload[off..off + chunk]);
            rx_conn(seg_srv, ip_of(t), now, tc, &s_raw);
            off += chunk;
        }
    };

    // 1. Pre-buffer seg2 `[2001..3001)` (ECT(0)), then deliver CE GRO `[seg1 + seg2]` (`[1001..3001)`).
    //    Per-segment: seg1 advances RCV.NXT -> 3001, seg2 dropped as TcpOldData -> +1 CE seg, +1000B!
    {
        let (mut gro, mut seg) = mk_pair();
        let seg2_raw = raw_seg(ip_of(t), mk_hdr(2001, ACK), &Options::default(), &vec![0x22; 1000]);
        rx_conn(&mut gro, ip_of(t), 10, 2, &seg2_raw);
        rx_conn(&mut seg, ip_of(t), 10, 2, &seg2_raw);

        deliver_both_gro_vs_seg(&mut gro, &mut seg, 11, 3, 1001, ACK, &vec![0x33; 2000]);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters(), "GRO [seg1+seg2] after OOO seg2 must match per-segment");
        assert_eq!(gro.accecn_counters().0, 6, "only seg1 counted (+1 CE, NOT +2)");
        assert_eq!(gro.accecn_counters().2 .1, 1000, "only seg1 CE bytes counted (1000B, NOT 2000B)");
    }

    // 2. Pre-buffer seg2 `[2001..3001)`, then deliver CE GRO `[seg1 + seg2 + seg3]` (`[1001..4001)`).
    //    Per-segment: seg1 (+1) jumps RCV.NXT to 3001, seg2 skipped, seg3 (+1) counted -> +2 segs, +2000B!
    {
        let (mut gro, mut seg) = mk_pair();
        let seg2_raw = raw_seg(ip_of(t), mk_hdr(2001, ACK), &Options::default(), &vec![0x22; 1000]);
        rx_conn(&mut gro, ip_of(t), 10, 2, &seg2_raw);
        rx_conn(&mut seg, ip_of(t), 10, 2, &seg2_raw);

        deliver_both_gro_vs_seg(&mut gro, &mut seg, 11, 3, 1001, ACK, &vec![0x44; 3000]);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters(), "GRO [seg1+seg2+seg3] after OOO seg2 must match per-segment");
        assert_eq!(gro.accecn_counters().0, 7);
        assert_eq!(gro.accecn_counters().2 .1, 2000);
    }

    // 3. Partial OOO overlap: `[2501..3001)` buffered -> both seg1 and seg2 acceptable (+2 segs, +2000B);
    //    `[1501..3001)` buffered -> seg1 jumps RCV.NXT to 3001, seg2 skipped (+1 seg, +1000B).
    for (ooo_start, ooo_len, exp_r_cep, exp_r_ceb) in
        [(2501u32, 500usize, 7u64, 2000u32), (1501, 1500, 6, 1000)]
    {
        let (mut gro, mut seg) = mk_pair();
        let ooo_raw = raw_seg(ip_of(t), mk_hdr(ooo_start, ACK), &Options::default(), &vec![0x55; ooo_len]);
        rx_conn(&mut gro, ip_of(t), 10, 2, &ooo_raw);
        rx_conn(&mut seg, ip_of(t), 10, 2, &ooo_raw);

        deliver_both_gro_vs_seg(&mut gro, &mut seg, 11, 3, 1001, ACK, &vec![0x66; 2000]);
        assert_eq!(
            gro.accecn_counters(), seg.accecn_counters(),
            "ooo_start={ooo_start} ooo_len={ooo_len}: GRO must match per-segment"
        );
        assert_eq!(gro.accecn_counters().0, exp_r_cep);
        assert_eq!(gro.accecn_counters().2 .1, exp_r_ceb);
    }

    // 4. More than 4 disjoint OOO runs (so `[2001..3001)` is evicted from `sack_blocks(4)` MRU list!):
    //    GRO `[seg1 + seg2]` MUST STILL detect buffered `[2001..3001)` and match per-segment identically!
    {
        let (mut gro, mut seg) = mk_pair();
        for k in 0..6u32 {
            let s = 2001 + k * 2000;
            let raw = raw_seg(ip_of(t), mk_hdr(s, ACK), &Options::default(), &vec![0x77; 1000]);
            rx_conn(&mut gro, ip_of(t), 10 + u64::from(k), 2, &raw);
            rx_conn(&mut seg, ip_of(t), 10 + u64::from(k), 2, &raw);
        }
        deliver_both_gro_vs_seg(&mut gro, &mut seg, 20, 3, 1001, ACK, &vec![0x88; 2000]);
        assert_eq!(
            gro.accecn_counters(), seg.accecn_counters(),
            "GRO with >4 OOO runs must still skip already-buffered seg2 identically to per-segment"
        );
        assert_eq!(gro.accecn_counters().0, 6);
        assert_eq!(gro.accecn_counters().2 .1, 1000);
    }
}

#[test]
fn rfc9768_uncommitted_ack_preserves_ce_since_ack_for_immediate_feedback() {
    // Regression [Astra R3 P2 #10]: uncommitted reserved ACKs (discarded via neighbor-queue
    // exhaustion or cancelled via local TX refusal) MUST NOT zero `ce_since_ack` and suppress
    // subsequent immediate CE feedback (RFC 9768 §3.2.2.5.1)!
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let t = tuple();
    let mk_pair_and_ce_ack = |c: ConnectionConfig| {
        let mk_ep = |cfg: ConnectionConfig, seed: u8| {
            Endpoint::new(
                EndpointConfig { max_connections: 8, max_listeners: 2, connection: cfg, ..EndpointConfig::default() },
                [seed; 32],
                0,
                |_| true,
            )
            .unwrap()
        };
        let (mut cli, mut srv) = (mk_ep(c.clone(), 1), mk_ep(c, 2));
        let l = srv.listen(t.remote, 4).unwrap();
        let cid = cli.connect(1, t.local, t.remote).unwrap();
        let mut b = [0u8; 2048];
        let p = cli.poll_transmit(1, &mut b, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(2, p.ip, p.ecn, &b[..p.len]).unwrap();
        let p = srv.poll_transmit(2, &mut b, 8).unwrap().packet.unwrap();
        cli.input_with_traffic_class(3, p.ip, p.ecn, &b[..p.len]).unwrap();
        let p = cli.poll_transmit(3, &mut b, 8).unwrap().packet.unwrap();
        let ack3_h = wire::parse(p.ip, &b[..p.len]).unwrap().header;
        srv.input_with_traffic_class(4, p.ip, p.ecn, &b[..p.len]).unwrap();
        let sid = srv.accept(l).unwrap();
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: ack3_h.sequence, acknowledgment: ack3_h.acknowledgment,
            flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        let ce_ack = raw_seg(ip_of(t), h, &Options::default(), &[]);
        (cli, srv, cid, sid, ce_ack)
    };

    // Subcase A & B: 2 CE pure ACKs -> reserved fresh data (carrying ACK) is either synthetically
    // discarded (`NeighQueueFull`) or locally rejected (`reject_local_output`) -> 3rd CE pure ACK
    // arrives -> MUST STILL immediately trigger CE feedback (`ACE = 8 % 8 = 0`)!
    for use_local_reject in [false, true] {
        let (_cli, mut srv, _cid, sid, ce_ack) = mk_pair_and_ce_ack(cfg.clone());
        srv.enable_output_reservations().unwrap();
        if use_local_reject {
            srv.set_local_transmit_refusals(true);
        }
        let mut buf = [0u8; 2048];

        // 1st and 2nd CE pure ACKs (`ce_since_ack == 2 < 3`, no immediate ACK yet).
        srv.input_with_traffic_class(10, ip_of(t), 3, &ce_ack).unwrap();
        srv.input_with_traffic_class(11, ip_of(t), 3, &ce_ack).unwrap();
        assert!(srv.poll_reserved_transmit_for(11, sid, &mut buf, 8).unwrap().0.packet.is_none());

        // Server writes fresh data -> polls reserved packet carrying ACK bit, then fails to commit!
        srv.write(sid, &[0xaa; 400]).unwrap();
        let (poll1, att1) = srv.poll_reserved_transmit_for(12, sid, &mut buf, 8).unwrap();
        assert!(poll1.packet.is_some());
        if use_local_reject {
            assert!(srv.reject_local_output(12, att1.unwrap()).unwrap());
            assert_eq!(
                srv.slots[sid.index()].as_ref().unwrap().connection.accecn_ce_since_ack(),
                2,
                "locally rejected reserved packet MUST NOT zero ce_since_ack"
            );
            // 3rd CE pure ACK arrives -> increments preserved ce_since_ack (2 -> 3) and schedules immediate ACK;
            // once local-resource backoff expires, emitted packet reports r_cep = 8 == 0 mod 8 and clears ce_since_ack.
            srv.input_with_traffic_class(13, ip_of(t), 3, &ce_ack).unwrap();
            assert_eq!(
                srv.slots[sid.index()].as_ref().unwrap().connection.accecn_ce_since_ack(),
                3
            );
            let mut dl = 13u64;
            let (pkt2, att2) = (0..8)
                .find_map(|_| {
                    dl = srv.next_deadline()?;
                    srv.on_timeout(dl, 8).unwrap();
                    let (p, a) = srv.poll_reserved_transmit_for(dl, sid, &mut buf, 8).unwrap();
                    Some((p.packet?, a?))
                })
                .expect("post-backoff packet must report r_cep = 8");
            assert_eq!(wire::parse(pkt2.ip, &buf[..pkt2.len]).unwrap().header.ace(), 0);
            assert!(srv.accept_transmit(dl, att2).unwrap());
            assert_eq!(
                srv.slots[sid.index()].as_ref().unwrap().connection.accecn_ce_since_ack(),
                0,
                "physical TX acceptance must clear ce_since_ack"
            );
        } else {
            assert!(
                srv.discard_unsubmitted(12, att1.unwrap(), None, crate::DropReason::NeighQueueFull)
                    .unwrap()
            );
            assert_eq!(
                srv.slots[sid.index()].as_ref().unwrap().connection.accecn_ce_since_ack(),
                2,
                "synthetically discarded reserved packet MUST NOT zero ce_since_ack"
            );

            // 3rd CE pure ACK arrives -> `ce_since_ack` MUST have been preserved as 2, now 3 >= threshold ->
            // MUST immediately schedule & emit CE feedback ACK (`ACE = 8 % 8 = 0`)!
            srv.input_with_traffic_class(13, ip_of(t), 3, &ce_ack).unwrap();
            let (poll2, att2) = srv.poll_reserved_transmit_for(13, sid, &mut buf, 8).unwrap();
            let pkt2 = poll2.packet.expect("3rd CE pure ACK after uncommitted ACK must trigger immediate CE feedback");
            let seg2 = wire::parse(pkt2.ip, &buf[..pkt2.len]).unwrap();
            assert_eq!(
                seg2.header.ace(), 0,
                "immediate feedback ACK must report r_cep = 8 == 0 mod 8"
            );
            assert!(srv.accept_transmit(13, att2.unwrap()).unwrap());
            assert_eq!(
                srv.slots[sid.index()].as_ref().unwrap().connection.accecn_ce_since_ack(),
                0
            );
        }
    }

    // Subcase C: 3 CE pure ACKs -> reserved pure ACK is discarded (`discard_unsubmitted`) ->
    // 4th CE pure ACK arrives -> MUST immediately trigger CE feedback (`ACE = 9 % 8 = 1`)!
    {
        let (_cli, mut srv, _cid, sid, ce_ack) = mk_pair_and_ce_ack(cfg.clone());
        srv.enable_output_reservations().unwrap();
        let mut buf = [0u8; 2048];

        for ts in 10..13u64 {
            srv.input_with_traffic_class(ts, ip_of(t), 3, &ce_ack).unwrap();
        }
        let (poll1, att1) = srv.poll_reserved_transmit_for(13, sid, &mut buf, 8).unwrap();
        assert!(poll1.packet.is_some());
        assert!(
            srv.discard_unsubmitted(13, att1.unwrap(), None, crate::DropReason::NeighQueueFull)
                .unwrap()
        );

        // Next (4th) CE pure ACK arrives -> `ce_since_ack` was NOT zeroed (now 4 >= 3) -> immediate ACK!
        srv.input_with_traffic_class(14, ip_of(t), 3, &ce_ack).unwrap();
        let (poll2, att2) = srv.poll_reserved_transmit_for(14, sid, &mut buf, 8).unwrap();
        let pkt2 = poll2.packet.expect("4th CE pure ACK after discarded pure ACK must trigger immediate feedback");
        assert_eq!(wire::parse(pkt2.ip, &buf[..pkt2.len]).unwrap().header.ace(), 9 % 8);
        assert!(srv.accept_transmit(14, att2.unwrap()).unwrap());
    }

    // Subcase D: delayed ACK active with 1 unacked non-CE data segment (threshold n = 2):
    // 1st CE pure ACK (`ce_since_ack = 1`) -> uncommitted reserved fresh packet discarded ->
    // 2nd CE pure ACK (`ce_since_ack = 2 >= 2`) MUST STILL trigger immediate CE feedback!
    {
        let delayed_cfg = ConnectionConfig { delayed_ack_us: 200_000, ..cfg };
        let (_cli, mut srv, _cid, sid, ce_ack) = mk_pair_and_ce_ack(delayed_cfg);
        srv.enable_output_reservations().unwrap();
        let mut buf = [0u8; 2048];
        let base_h = wire::parse(ip_of(t), &ce_ack).unwrap().header;

        // Deliver 100B clean ECT(0) data (held by delayed ACK: unacked_segments = 1).
        let data1 = raw_seg(ip_of(t), base_h, &Options::default(), &[0x11; 100]);
        srv.input_with_traffic_class(10, ip_of(t), 2, &data1).unwrap();
        assert!(srv.poll_reserved_transmit_for(10, sid, &mut buf, 8).unwrap().0.packet.is_none());

        // Deliver 1st CE pure ACK (`ce_since_ack = 1 < 2`): still quiet.
        let ce_ack_after_data = raw_seg(
            ip_of(t),
            Header { sequence: base_h.sequence.wrapping_add(100), ..base_h },
            &Options::default(),
            &[],
        );
        srv.input_with_traffic_class(11, ip_of(t), 3, &ce_ack_after_data).unwrap();
        assert!(srv.poll_reserved_transmit_for(11, sid, &mut buf, 8).unwrap().0.packet.is_none());

        // Write & poll reserved fresh data carrying ACK bit, then synthetically discard it!
        srv.write(sid, &[0xbb; 400]).unwrap();
        let (poll1, att1) = srv.poll_reserved_transmit_for(12, sid, &mut buf, 8).unwrap();
        assert!(poll1.packet.is_some());
        assert!(
            srv.discard_unsubmitted(12, att1.unwrap(), None, crate::DropReason::NeighQueueFull)
                .unwrap()
        );
        assert_eq!(
            srv.slots[sid.index()].as_ref().unwrap().connection.accecn_ce_since_ack(),
            1,
            "synthetically discarded packet must preserve ce_since_ack=1"
        );

        // 2nd CE pure ACK (`ce_since_ack = 2 >= threshold = 2` because `unacked_segments == 1`
        // was preserved across synthetic discard!) -> MUST immediately trigger CE feedback on the
        // 2nd CE pure ACK (NOT delayed until a 3rd CE pure ACK)!
        let (ack_pending, ack_deadline, unacked_segs, unacked_bytes) =
            srv.slots[sid.index()].as_ref().unwrap().connection.accecn_delayed_ack_state();
        assert!(
            !ack_pending && ack_deadline.is_some() && unacked_segs == 1 && unacked_bytes == 100,
            "synthetically discarded fresh packet must restore delayed-ACK state (got pending={ack_pending} dl={ack_deadline:?} segs={unacked_segs} bytes={unacked_bytes})"
        );
        srv.input_with_traffic_class(13, ip_of(t), 3, &ce_ack_after_data).unwrap();
        let (poll2, att2) = srv.poll_reserved_transmit_for(13, sid, &mut buf, 8).unwrap();
        let pkt2 = poll2.packet.expect("preserved unacked_segments=1 + ce_since_ack=1 must trigger immediate CE feedback on 2nd CE pure ACK");
        assert_eq!(wire::parse(pkt2.ip, &buf[..pkt2.len]).unwrap().header.ace(), 7 % 8);
        assert!(srv.accept_transmit(13, att2.unwrap()).unwrap());
        assert_eq!(
            srv.slots[sid.index()].as_ref().unwrap().connection.accecn_ce_since_ack(),
            0
        );
    }
}

#[test]
fn rfc9768_mixed_segment_lengths_exact_4ack_reproducer_no_phantom_opt_ahead() {
    // Regression [Astra R4 P1 #3]: mixed segment lengths (e.g. 100B CE + 1000B clean) MUST NOT
    // over-attribute `d_cep * max_seg` and fabricate phantom `s_opt_ahead = 800` when cumulative
    // option feedback equals cumulative delivered ECT bytes, nor crush `s_ceb_prior_max` and
    // miscount 1 CE as 9 (`s_cep` 5 -> 17 instead of 9).
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let (mut cli, _srv, _, _, _) = handshake_conns(cfg.clone(), cfg, 0, 0);
    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[])
    };

    let base = 1001u32;
    // Put all 3,300B (plus 1,000B extra flight so `ect_flight_after >= 1,000` at every ACK!)
    // in flight together as strictly-ECT(0) segments with mixed lengths (100B and 1000B):
    //   ACK 1: 100B CE + 1000B clean = 1,100B
    //   ACK 2: +100B CE              = 1,200B
    //   ACK 3: +1000B CE + 100B clean = 2,300B
    //   ACK 4: +1000B CE             = 3,300B
    //   extra: +1000B clean in flight
    let mut ts = 10u64;
    for len in [100usize, 1000, 100, 1000, 100, 1000, 1000] {
        cli.write(&vec![0xaa; len]).unwrap();
        let (pkt, ecn) = tx_conn(&mut cli, ts).unwrap();
        assert_eq!((wire::parse(ip_of(t), &pkt).unwrap().payload.len(), ecn), (len, 2));
        ts += 1;
    }
    assert_eq!(cli.accecn_counters().1, 5);

    // ACK 1: ACE=6, cum delivered 1,100B, feedback 0B (no option) -> s_cep: 5 -> 6.
    rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &mk_ack(base + 1100, 6, None));
    assert_eq!(cli.accecn_counters().1, 6);

    // ACK 2: ACE=7, cum delivered 1,200B, cum feedback 1,200B (EE0B=1001, ECEB=200) ->
    // s_cep: 6 -> 7.
    let opt2 = AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 200, 1);
    rx_conn(&mut cli, ip_of(reverse(t)), ts + 2, 0, &mk_ack(base + 1200, 7, opt2));
    assert_eq!(cli.accecn_counters().1, 7);

    // ACK 3: ACE=0, cum delivered 2,300B (+1000B CE + 100B clean), cum feedback 1,300B
    // (1-field EE0B=1101, no ECEB) -> s_cep: 7 -> 8.
    let opt3 = AccEcnOption::new(AccEcnOrder::Order0, 1, 1101, 0, 0);
    rx_conn(&mut cli, ip_of(reverse(t)), ts + 3, 0, &mk_ack(base + 2300, 0, opt3));
    assert_eq!(cli.accecn_counters().1, 8);

    // ACK 4: ACE=1, cum delivered 3,300B (+1000B CE), cum feedback 3,300B (EE0B=1101, ECEB=2200) ->
    // s_cep MUST be 9 (NOT 17!).
    let opt4 = AccEcnOption::new(AccEcnOrder::Order0, 3, 1101, 2200, 1);
    rx_conn(&mut cli, ip_of(reverse(t)), ts + 4, 0, &mk_ack(base + 3300, 1, opt4));
    assert_eq!(
        cli.accecn_counters().1, 9,
        "ACK 4 MUST advance s_cep 8 -> 9 (NOT 8 -> 17)"
    );
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.3
//= type=test
//# If a host is in the mode that assumes incoming AccECN Options are not
//# available, but it receives an AccECN Option at any later point during
//# the connection, this clearly indicates that AccECN Options are no
//# longer blocked on the respective path, and the AccECN endpoint MAY
//# switch out of the mode that assumes AccECN Options are not available
//# for this half-connection.

#[test]
fn rfc9768_non_sack_ooo_eceb_preserves_credit_until_cum_ack_fills_gap() {
    // Regression [Astra R4 P2 #2]: in non-SACK OOO delivery, OOO CE bytes already reported via
    // ECEB MUST preserve their `cum_opt_bytes` credit until the cumulative ACK actually covers
    // those OOO bytes, never triggering a spurious second +8 wrap!
    let t = tuple();
    let cfg = ConnectionConfig { sack: false, timestamps: false, ..accecn_cfg() };
    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[])
    };

    // Subcase A: optionless non-SACK peer (`!peer_opt_seen` on handshake) reports 8 OOO CE
    // segments via ACE-only dupACKs (`s_cep` 5 -> 13), then confirms ECEB=8000 BEFORE the lost
    // head fills the gap -> gap-fill cum ACK (no opt) MUST NOT trigger a spurious second +8 wrap!
    {
        let mut cli = Connection::active(t, cfg.clone(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), cfg.clone(), 5000, 2, &syn_seg, 0).unwrap();
        let (synack_raw, _) = tx_conn(&mut srv, 2).unwrap();
        let s = wire::parse(ip_of(reverse(t)), &synack_raw).unwrap();
        let mut opts = s.options;
        opts.accecn = None;
        let synack_no_opt = raw_seg(ip_of(reverse(t)), s.header, &opts, &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &synack_no_opt);
        let (ack3, _) = tx_conn(&mut cli, 3).unwrap();
        rx_conn(&mut srv, ip_of(t), 4, 0, &ack3);

        let base = 1001u32;
        cli.write(&vec![0x5a; 9000]).unwrap();
        for k in 0..9u64 {
            assert_eq!(tx_conn(&mut cli, 10 + k).unwrap().1, 2);
        }
        // 8 ACE-only dupACKs for OOO S1..S8 (all CE-marked).
        for k in 1..=8u64 {
            rx_conn(&mut cli, ip_of(reverse(t)), 20 + k, 0, &mk_ack(base, ((5 + k) & 7) as u8, None));
        }
        assert_eq!(cli.accecn_counters().1, 13);

        // DupACK 9 confirms ECEB=8000 while cumulative ACK is still at `base` (gap unfilled!).
        let ooo_eceb = AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 8000, 1);
        rx_conn(&mut cli, ip_of(reverse(t)), 30, 0, &mk_ack(base, 5, ooo_eceb));
        assert_eq!(cli.accecn_counters().1, 13);

        // RTO retransmits lost S0 as Not-ECT; S0 fills the gap and peer emits un-optioned cum ACK
        // covering all 9,000B (`ACE = 5`, byte counters unchanged).
        let dl = cli.next_deadline().unwrap();
        cli.timeout(dl).unwrap();
        assert_eq!(tx_conn(&mut cli, dl).unwrap().1, 0);
        let cwnd_before = cli.transport_info().cwnd;
        rx_conn(&mut cli, ip_of(reverse(t)), dl + 1, 0, &mk_ack(base + 9000, 5, None));
        assert_eq!(
            cli.accecn_counters().1, 13,
            "gap-fill cumulative ACK covering ECEB-confirmed non-SACK OOO CE MUST NOT wrap +8 again"
        );
        assert!(cli.transport_info().cwnd >= cwnd_before);
    }

    // Subcase B: option-capable non-SACK peer reports split OOO ECEB (4 segs via ECEB=4000, then
    // 4 more via ECEB=8000) followed by an optionless dupACK before gap fill.
    {
        let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
        let base = 1001u32;
        cli.write(&vec![0x5b; 9000]).unwrap();
        for k in 0..9u64 {
            assert_eq!(tx_conn(&mut cli, 10 + k).unwrap().1, 2);
        }
        let opt_4k = AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 4000, 1);
        rx_conn(&mut cli, ip_of(reverse(t)), 25, 0, &mk_ack(base, 1, opt_4k));
        assert_eq!(cli.accecn_counters().1, 9);

        let opt_8k = AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 8000, 1);
        rx_conn(&mut cli, ip_of(reverse(t)), 27, 0, &mk_ack(base, 5, opt_8k));
        assert_eq!(cli.accecn_counters().1, 13);
        rx_conn(&mut cli, ip_of(reverse(t)), 28, 0, &mk_ack(base, 5, None));
        assert_eq!(cli.accecn_counters().1, 13);

        let dl = cli.next_deadline().unwrap();
        cli.timeout(dl).unwrap();
        assert_eq!(tx_conn(&mut cli, dl).unwrap().1, 0);
        rx_conn(&mut cli, ip_of(reverse(t)), dl + 1, 0, &mk_ack(base + 9000, 5, None));
        assert_eq!(cli.accecn_counters().1, 13, "split non-SACK OOO ECEB must not infer second wrap on gap fill");
    }
}

#[test]
fn rfc9768_ever_sacked_overflow_post_rto_rereported_sacks_not_recounted() {
    // Regression [Astra R4 P2 #3]: after `ever_sacked` overflows capacity (16) and RTO clears
    // the scoreboard, post-RTO ACKs re-reporting pre-RTO SACK ranges inside the omitted
    // incomplete bounds MUST NOT re-count them as brand-new strictly-ECT deliveries (which
    // fabricated a spurious +8 CE wrap or poisoned `s_acked_ect_must_opt`).
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, sack: true, ..accecn_cfg() };
    let mk_multi_sack_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>, sacks: &[(u32, u32)]| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        let mut opts = Options { accecn: opt, ..Options::default() };
        for (i, &b) in sacks.iter().take(4).enumerate() {
            opts.sack_blocks[i] = Some(b);
        }
        raw_seg(ip_of(reverse(t)), h, &opts, &[])
    };

    let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
    let mut cursor = 1001u32;
    let mut e0b = 1u32;
    let mut ts = 10u64;
    while cli.transport_info().cwnd < 52_000 {
        cli.write(&vec![0x11; 1000]).unwrap();
        assert_eq!(tx_conn(&mut cli, ts).unwrap().1, 2);
        cursor = cursor.wrapping_add(1000);
        e0b += 1000;
        let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &mk_multi_sack_ack(cursor, 5, opt, &[]));
        ts += 2;
    }
    let base = cursor;
    cli.write(&vec![0xaa; 48_000]).unwrap();
    for k in 0..48u64 {
        assert_eq!(tx_conn(&mut cli, ts + k).unwrap().1, 2);
    }
    ts += 50;

    // SACK 24 disjoint odd segments S1, S3, ..., S47 (S33..S47 = 8 segs overflow `ever_sacked`),
    // all clean via EE0B.
    for k in 0..24u32 {
        let l = base.wrapping_add((2 * k + 1) * 1000);
        let r = l.wrapping_add(1000);
        e0b += 1000;
        let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
        rx_conn(&mut cli, ip_of(reverse(t)), ts + u64::from(k), 0, &mk_multi_sack_ack(base, 5, opt, &[(l, r)]));
    }
    assert_eq!(cli.accecn_counters().1, 5);

    // RTO clears scoreboard and retransmits S0 as Not-ECT.
    let dl = cli.next_deadline().unwrap();
    cli.timeout(dl).unwrap();
    assert_eq!(tx_conn(&mut cli, dl).unwrap().1, 0);

    // Post-RTO dupACKs re-report the 8 overflowed pre-RTO SACK ranges S33..S47 (<=3 blocks per ACK
    // so SACK + AccECN fit in 40B TCP options, unchanged EE0B, ACE=5) — MUST NOT count them as
    // brand-new strictly-ECT deliveries!
    let unchanged_opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
    let mk_sacks = |range: core::ops::Range<u32>| -> Vec<(u32, u32)> {
        range
            .map(|k| {
                let l = base.wrapping_add((2 * k + 1) * 1000);
                (l, l.wrapping_add(1000))
            })
            .collect()
    };
    rx_conn(&mut cli, ip_of(reverse(t)), dl + 1, 0, &mk_multi_sack_ack(base, 5, unchanged_opt, &mk_sacks(16..19)));
    rx_conn(&mut cli, ip_of(reverse(t)), dl + 2, 0, &mk_multi_sack_ack(base, 5, unchanged_opt, &mk_sacks(19..22)));
    rx_conn(&mut cli, ip_of(reverse(t)), dl + 3, 0, &mk_multi_sack_ack(base, 5, unchanged_opt, &mk_sacks(22..24)));
    assert_eq!(
        cli.accecn_counters().1, 5,
        "post-RTO re-reported overflowed SACK blocks MUST NOT fabricate spurious +8 CE"
    );

    // Also test a single post-RTO ACK where the 7 intervening even gaps (S34..S46 = 7000B)
    // arrive clean and merge with the 8 pre-RTO SACKed odd blocks into [33000..48000):
    // EE0B advances by +7000 for the 7 newly received clean gaps -> 0 spurious CE!
    e0b += 7_000;
    let merged_opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
    let merged_pre_rto = (base.wrapping_add(33_000), base.wrapping_add(48_000));
    rx_conn(
        &mut cli,
        ip_of(reverse(t)),
        dl + 4,
        0,
        &mk_multi_sack_ack(base, 5, merged_opt, &[merged_pre_rto]),
    );
    assert_eq!(
        cli.accecn_counters().1, 5,
        "post-RTO merged range over pre-RTO SACKs + 7 clean gaps must not fabricate +8 CE"
    );

    // Genuine NEW CE mark on unreceived gap S32 (`[base+32000..base+33000)`) with ACE=6, ECEB=1000
    // MUST still be decoded accurately!
    let ce_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, e0b, 1000, 1);
    rx_conn(
        &mut cli,
        ip_of(reverse(t)),
        dl + 5,
        0,
        &mk_multi_sack_ack(base, 6, ce_opt, &[(base.wrapping_add(31_000), base.wrapping_add(33_000))]),
    );
    assert_eq!(cli.accecn_counters().1, 6);
    assert_eq!(cli.accecn_counters().3 .1, 1000);
}

#[test]
fn rfc9768_order1_ee1b_eceb_without_ee0b_preserves_pending_clean_bytes() {
    // Regression [Astra R4 P2 #4]: an AccECN option carrying only EE1B and ECEB (Order 1
    // 2-field without EE0B) followed by delayed 1-field EE0B and subsequent ECEB MUST NOT
    // fabricate a spurious +8 CE wrap!
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[])
    };

    // Seg 1 (1000B clean) + Seg 2 (1000B CE) acknowledged with Order 1 2-field
    // (EE1B=1, ECEB=1000, NO EE0B!). Then Seg 3 (1000B CE) acknowledged with ACE=7 + delayed
    // 1-field EE0B=1001 (from Seg 1), followed by ECEB=2000 -> MUST stay s_cep=7 (NOT 15!).
    let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
    let base = 1001u32;
    cli.write(&vec![0x11; 2000]).unwrap();
    assert_eq!(tx_conn(&mut cli, 10).unwrap().1, 2);
    assert_eq!(tx_conn(&mut cli, 11).unwrap().1, 2);

    // ACK 1: Order 1 2-field (EE1B=1, ECEB=1000, ee0b() == None).
    let ord1_opt = AccEcnOption::new(AccEcnOrder::Order1, 2, 0, 1000, 1).unwrap();
    assert!(ord1_opt.ee0b().is_none() && ord1_opt.ee1b() == Some(1) && ord1_opt.eceb() == Some(1000));
    rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &mk_ack(base + 2000, 6, Some(ord1_opt)));
    assert_eq!(cli.accecn_counters().1, 6);

    // Seg 3 (1000B CE) sent -> ACK 2 reports ACE=7 + delayed 1-field EE0B=1001 (Seg 1's clean bytes).
    cli.write(&vec![0x22; 1000]).unwrap();
    assert_eq!(tx_conn(&mut cli, 25).unwrap().1, 2);
    let delayed_ee0b = AccEcnOption::new(AccEcnOrder::Order0, 1, 1001, 0, 0);
    rx_conn(&mut cli, ip_of(reverse(t)), 30, 0, &mk_ack(base + 3000, 7, delayed_ee0b));
    assert_eq!(cli.accecn_counters().1, 7);
    let cwnd_after_seg3 = cli.transport_info().cwnd;

    // ACK 3 reports ECEB=2000 for Seg 3 (ACE still 7) -> MUST NOT fabricate spurious +8 wrap!
    let full_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 2000, 1);
    rx_conn(&mut cli, ip_of(reverse(t)), 35, 0, &mk_ack(base + 3000, 7, full_opt));
    assert_eq!(
        cli.accecn_counters().1, 7,
        "Order 1 EE1B+ECEB without EE0B followed by delayed EE0B and ECEB=2000 MUST NOT fabricate +8 wrap"
    );
    assert!(cli.transport_info().cwnd >= cwnd_after_seg3);
}

#[test]
fn rfc9768_tfo_synack_ce_and_early_data_ce_exact_count_optionless_followup() {
    // When BOTH SYN-ACK and early TFO response data are CE-marked before the 3rd-leg handshake
    // ACK:
    // 1. With 2 CE early segments (`ECEB = 1100`, `ACE = 0b110`), `(5 + 2) & 7 == 7 != 6`, so
    //    `decode_table4_ack` unambiguously counts both (`s_cep = 8`) immediately and even
    //    a subsequent option-less established ACK (`ACE = 0`) triggers ZERO second cwnd cut.
    // 2. With 1 CE early segment (`ECEB = 1000`, `ACE = 0b110`), the wire packet is bit-for-bit
    //    identical to an established ACK after a duplicate clean SYN-ACK + dropped optionless
    //    3rd-leg ACK (see `rfc9768_tfo_dup_synack_3field_order0_est_ack_no_double_charge`); the
    //    server sets `s_cep = 6` with +1 unreconciled budget so a normal option-bearing follow-up
    //    reconciles `s_cep` to 7 with ZERO second cwnd cut.
    let t = tuple();
    for two_early_segs in [true, false] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        assert_eq!(
            cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(),
            7
        );
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_cfg() };
        let mut srv = Connection::passive_with_receive(
            reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
            crate::rx_timestamp::RxTimestamps::default(),
            crate::RxPacketTimestamps::default(),
        ).unwrap();
        srv.passive_fast_open(None, true);
        let (synack, _) = tx_conn(&mut srv, 2).unwrap();

        // Both SYN-ACK (tc=3) and early TFO response(s) (tc=3) arrive CE-marked at client.
        rx_conn(&mut cli, ip_of(reverse(t)), 3, 3, &synack);
        srv.write(&[0xee; 1000]).unwrap();
        let (early1, _) = tx_conn(&mut srv, 3).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), 4, 3, &early1);
        if two_early_segs {
            srv.write(&[0xef; 100]).unwrap();
            let (early2, _) = tx_conn(&mut srv, 4).unwrap();
            rx_conn(&mut cli, ip_of(reverse(t)), 5, 3, &early2);
        }
        let expected_r_cep = if two_early_segs { 8 } else { 7 };
        assert_eq!(cli.accecn_counters().0, expected_r_cep);
        let cwnd_before = srv.transport_info().cwnd;

        // Client emits genuine 3rd-leg handshake ACK (3-field Order 0 option, ACE=0b110).
        let (ack3, _) = tx_conn(&mut cli, 6).unwrap();
        let ack3_seg = wire::parse(ip_of(t), &ack3).unwrap();
        assert_eq!(ack3_seg.header.ace(), 0b110);
        assert_eq!(ack3_seg.options.accecn.unwrap().fields(), 3);
        rx_conn(&mut srv, ip_of(t), 7, 0, &ack3);
        assert_eq!(srv.accecn_counters().1, if two_early_segs { 8 } else { 6 });
        let cwnd_after_first = srv.transport_info().cwnd;
        assert!(cwnd_after_first < cwnd_before);

        // Server sends a clean post-handshake segment.
        srv.write(&[0xdd; 1000]).unwrap();
        let (post_d, _) = tx_conn(&mut srv, 10).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), 11, 2, &post_d);
        let (post_ack_raw, _) = tx_conn(&mut cli, 11).unwrap();
        let post_ack_h = wire::parse(ip_of(t), &post_ack_raw).unwrap().header;
        assert_eq!(post_ack_h.ace(), (expected_r_cep & 7) as u8);
        let followup = if two_early_segs {
            // Unambiguous 2-early-seg case works even with completely option-less follow-up!
            raw_seg(ip_of(t), post_ack_h, &Options::default(), &[])
        } else {
            post_ack_raw
        };
        rx_conn(&mut srv, ip_of(t), 12, 0, &followup);
        assert_eq!(srv.accecn_counters().1, expected_r_cep);
        assert!(
            srv.transport_info().cwnd >= cwnd_after_first,
            "two_early_segs={two_early_segs}: follow-up ACK MUST NOT trigger a second cwnd cut ({} < {})",
            srv.transport_info().cwnd,
            cwnd_after_first
        );
    }
}

#[test]
fn rfc9768_tfo_duplicate_and_retried_third_leg_ack_with_early_data_no_spurious_ce() {
    // Regression [Astra R4 P2 #6]: a TFO 3rd-leg handshake ACK can acknowledge early server
    // response data (`ack > iss + 1 = syn_end`). Duplicate or retried copies of that TFO 3rd-leg
    // handshake ACK arriving after establishment MUST be recognized by recorded `hs_third_ack_num`
    // and ignored instead of decoding Table 3 ACE `0b010` as +5 established CE marks!
    let t = tuple();
    for timestamps in [false, true] {
        let cli_cfg = ConnectionConfig { timestamps, ..accecn_cfg() };
        let srv_cfg = ConnectionConfig { timestamps, fast_open_early_response: true, ..accecn_cfg() };

        let mut cli = Connection::active(t, cli_cfg, 1000, 1).unwrap();
        assert_eq!(
            cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(),
            7
        );
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

        let mut srv = Connection::passive_with_receive(
            reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
            crate::rx_timestamp::RxTimestamps::default(),
            crate::RxPacketTimestamps::default(),
        ).unwrap();
        srv.passive_fast_open(None, true);
        let (synack1, _) = tx_conn(&mut srv, 2).unwrap();

        // Server sends 500B early TFO response (`5001..5501`, 1 segment with or without TS) while still SynReceived.
        srv.write(&[0xaa; 500]).unwrap();
        let (early_resp, _) = tx_conn(&mut srv, 3).unwrap();

        // Client receives SYN-ACK + early response -> emits 3rd-leg handshake ACK acknowledging
        // BOTH SYN-ACK and the 500B early response (`ack = 5501 > syn_end = 5001`, `ACE = 0b010`).
        rx_conn(&mut cli, ip_of(reverse(t)), 4, 0, &synack1);
        rx_conn(&mut cli, ip_of(reverse(t)), 5, 2, &early_resp);
        let (ack3, _) = tx_conn(&mut cli, 5).unwrap();
        let ack3_seg = wire::parse(ip_of(t), &ack3).unwrap();
        assert_eq!((ack3_seg.header.acknowledgment, ack3_seg.header.ace()), (5501, 0b010));

        // Server receives 3rd-leg ACK -> enters Established (`s_cep = 5`).
        rx_conn(&mut srv, ip_of(t), 6, 0, &ack3);
        assert_eq!(srv.state(), crate::State::Established);
        assert_eq!(srv.accecn_counters().1, 5);

        // 1. Exact duplicate TFO 3rd-leg ACK (`ack = 5501 > syn_end`, `ACE = 0b010`) with flight=0.
        rx_conn(&mut srv, ip_of(t), 10, 0, &ack3);
        assert_eq!(
            srv.accecn_counters().1, 5,
            "timestamps={timestamps}: duplicate TFO 3rd-leg ACK (ack=5501) must not fabricate +5 CE"
        );

        // 2. Duplicate TFO 3rd-leg ACK with new server data in flight (snd_una still 5501).
        srv.write(&[0xbb; 500]).unwrap();
        let (_, ecn) = tx_conn(&mut srv, 12).unwrap();
        assert_eq!(ecn, 2);
        let cwnd_before = srv.transport_info().cwnd;
        rx_conn(&mut srv, ip_of(t), 13, 0, &ack3);
        assert_eq!(srv.accecn_counters().1, 5);
        assert_eq!(srv.transport_info().cwnd, cwnd_before);
    }

    // 3. Retried TFO 3rd-leg ACK with newer TSval after server SYN-ACK RTO retransmission.
    {
        let cli_cfg = ConnectionConfig { timestamps: true, ..accecn_cfg() };
        let srv_cfg = ConnectionConfig { timestamps: true, fast_open_early_response: true, ..accecn_cfg() };
        let mut cli = Connection::active(t, cli_cfg, 1000, 1).unwrap();
        cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_receive(
            reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
            crate::rx_timestamp::RxTimestamps::default(),
            crate::RxPacketTimestamps::default(),
        ).unwrap();
        srv.passive_fast_open(None, true);
        let (synack1, _) = tx_conn(&mut srv, 2).unwrap();
        srv.write(&[0xcc; 500]).unwrap();
        let (early_resp, _) = tx_conn(&mut srv, 3).unwrap();

        rx_conn(&mut cli, ip_of(reverse(t)), 4, 0, &synack1);
        rx_conn(&mut cli, ip_of(reverse(t)), 5, 2, &early_resp);
        let (ack3_1, _) = tx_conn(&mut cli, 5).unwrap();
        assert_eq!(wire::parse(ip_of(t), &ack3_1).unwrap().header.acknowledgment, 5501);

        // Server SYN-ACK RTO retransmits SYN-ACK #2 before ack3_1 arrives.
        let dl = srv.next_deadline().unwrap();
        srv.timeout(dl).unwrap();
        let (synack2, _) = tx_conn(&mut srv, dl).unwrap();

        rx_conn(&mut srv, ip_of(t), dl + 1, 0, &ack3_1);
        assert_eq!(srv.state(), crate::State::Established);
        assert_eq!(srv.accecn_counters().1, 5);

        // Client receives retransmitted SYN-ACK #2 later -> emits retried 3rd-leg ACK with
        // `ack = 5501`, `ACE = 0b010`, and newer TSval!
        let later = dl + 50_000;
        rx_conn(&mut cli, ip_of(reverse(t)), later, 0, &synack2);
        let (ack3_2, _) = tx_conn(&mut cli, later).unwrap();
        let ack3_2_seg = wire::parse(ip_of(t), &ack3_2).unwrap();
        assert_eq!((ack3_2_seg.header.acknowledgment, ack3_2_seg.header.ace()), (5501, 0b010));

        rx_conn(&mut srv, ip_of(t), later + 1, 0, &ack3_2);
        assert_eq!(
            srv.accecn_counters().1, 5,
            "retried TFO 3rd-leg ACK (ack=5501) with newer TSval must not fabricate +5 CE"
        );
    }
}

#[test]
fn rfc9768_gro_ooo_evicted_by_rmem_admission_counts_post_admission_segments() {
    // Regression [Astra R4 P2 #7]: when `try_rmem_schedule` evicts/prunes a buffered OOO segment
    // to admit incoming in-order GRO data, GRO constituent AccECN accounting MUST run against
    // the post-admission OOO queue so evicted segments are NOT under-counted as already-buffered!
    let t = tuple();
    let cfg = ConnectionConfig {
        receive_capacity_min: 2048,
        receive_capacity: 2048,
        receive_capacity_max: 2048,
        timestamps: false,
        ..accecn_cfg()
    };
    let (_, mut gro, _, _, _) = handshake_conns(cfg.clone(), cfg.clone(), 0, 0);
    let (_, mut seg, _, _, _) = handshake_conns(cfg.clone(), cfg, 0, 0);

    let mk_hdr = |seq: u32| {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        h
    };

    // Pre-buffer 21 disjoint 1-byte OOO frames inside `[1001..1501)` (`21 * 193 = 4053 <= 4096`)
    // PLUS OOO seg2 `[1501..2001)` (`500 + 192 = 692`, pushing `rmem = 4745 > receive_limit 4096`)
    // so admitting incoming `[1001..2001)` forces `try_rmem_schedule` -> `prune_ofo` to evict
    // `[1501..2001)` from the top of the OOO queue!
    for k in 0..21u32 {
        let raw = raw_seg(ip_of(t), mk_hdr(1003 + k * 2), &Options::default(), &[0x11]);
        rx_conn(&mut gro, ip_of(t), 10 + u64::from(k), 2, &raw);
        rx_conn(&mut seg, ip_of(t), 10 + u64::from(k), 2, &raw);
    }
    let seg2_raw = raw_seg(ip_of(t), mk_hdr(1501), &Options::default(), &vec![0x22; 500]);
    rx_conn(&mut gro, ip_of(t), 40, 2, &seg2_raw);
    rx_conn(&mut seg, ip_of(t), 40, 2, &seg2_raw);
    assert_eq!(gro.accecn_counters(), seg.accecn_counters());

    // Deliver CE GRO `[1001..2001)` (`seg_size = 500`: seg1 `[1001..1501)` + seg2 `[1501..2001)`)
    // vs per-segment delivery of seg1 then seg2.
    let meta_500 = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(500),
        ..RxPacketMetadata::default()
    };
    let agg_raw = raw_seg(ip_of(t), mk_hdr(1001), &Options::default(), &vec![0x33; 1000]);
    let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
    gro.input_with_metadata(50, 3, &agg_seg, meta_500).unwrap();

    let s1_raw = raw_seg(ip_of(t), mk_hdr(1001), &Options::default(), &vec![0x33; 500]);
    let s2_raw = raw_seg(ip_of(t), mk_hdr(1501), &Options::default(), &vec![0x33; 500]);
    rx_conn(&mut seg, ip_of(t), 50, 3, &s1_raw);
    rx_conn(&mut seg, ip_of(t), 50, 3, &s2_raw);

    assert!(
        gro.cold.receive_events.ofo_pruned > 0,
        "test must exercise OOO pruning during memory admission"
    );
    assert_eq!(
        gro.accecn_counters(), seg.accecn_counters(),
        "post-admission GRO accounting after OOO eviction MUST match per-segment delivery"
    );
    assert_eq!(gro.accecn_counters().0, 7, "both seg1 and evicted seg2 must be counted (+2 CE, not +1)");
    assert_eq!(gro.accecn_counters().2 .1, 1000, "both seg1 and evicted seg2 CE bytes must be counted (1000B, not 500B)");
}

#[test]
fn rfc9768_gro_buffered_ooo_fin_advances_simulated_boundary_no_dup_ce() {
    // Regression [Astra R4 P2 #8]: when a buffered OOO segment (or standalone OOO FIN) ends with
    // FIN, GRO's simulated receive boundary MUST consume the FIN sequence number (+1) and stop
    // advancing RCV.NXT upon EOF, preventing duplicate CE counting on trailing FIN/post-FIN segments!
    let t = tuple();
    let meta_1000 = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(1000),
        ..RxPacketMetadata::default()
    };
    let mk_hdr = |seq: u32, flags: u8| {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: seq, acknowledgment: 5001, flags, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        h
    };
    let deliver_both = |gro: &mut Connection, seg: &mut Connection, now: u64, tc: u8, seq: u32, flags: u8, payload: &[u8]| {
        let agg_raw = raw_seg(ip_of(t), mk_hdr(seq, flags), &Options::default(), payload);
        let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
        gro.input_with_metadata(now, tc, &agg_seg, meta_1000).unwrap();

        let mut off = 0usize;
        while off < payload.len() {
            let chunk = 1000.min(payload.len() - off);
            let is_last = off + chunk == payload.len();
            let sh = mk_hdr(seq.wrapping_add(off as u32), if is_last { flags } else { flags & !FIN });
            let s_raw = raw_seg(ip_of(t), sh, &Options::default(), &payload[off..off + chunk]);
            rx_conn(seg, ip_of(t), now, tc, &s_raw);
            off += chunk;
        }
    };

    // Subcase A: buffered OOO `[2001..3001) + FIN` -> CE GRO `[1001..3001) + FIN` MUST advance
    // simulated boundary to 3002 (consuming FIN) and skip duplicate seg2+FIN (`+1` CE, `+1000B`, NOT `+2`)!
    {
        let (_, mut gro, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        let (_, mut seg, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        let ooo_fin = raw_seg(ip_of(t), mk_hdr(2001, ACK | FIN), &Options::default(), &vec![0x22; 1000]);
        rx_conn(&mut gro, ip_of(t), 10, 2, &ooo_fin);
        rx_conn(&mut seg, ip_of(t), 10, 2, &ooo_fin);

        deliver_both(&mut gro, &mut seg, 11, 3, 1001, ACK | FIN, &vec![0x33; 2000]);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters());
        assert_eq!(gro.accecn_counters().0, 6, "buffered OOO FIN must advance boundary to 3002 so seg2+FIN is not double-counted");
        assert_eq!(gro.accecn_counters().2 .1, 1000);
    }

    // Subcase B: standalone buffered OOO FIN at 2001 (0 payload bytes, NO OOO data runs!) ->
    // CE GRO `[1001..2002)` (`seg1=[1001..2001)` + `seg2=[2001..2002)`) MUST advance boundary to
    // 2002 after seg1 so 1-byte seg2 at 2001 is rejected identically to per-segment delivery!
    {
        let (_, mut gro, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        let (_, mut seg, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        let standalone_ooo_fin = raw_seg(ip_of(t), mk_hdr(2001, ACK | FIN), &Options::default(), &[]);
        rx_conn(&mut gro, ip_of(t), 10, 2, &standalone_ooo_fin);
        rx_conn(&mut seg, ip_of(t), 10, 2, &standalone_ooo_fin);

        deliver_both(&mut gro, &mut seg, 11, 3, 1001, ACK, &vec![0x44; 1001]);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters());
        assert_eq!(gro.accecn_counters().0, 6, "standalone OOO FIN at 2001 must advance boundary to 2002");
        assert_eq!(gro.accecn_counters().2 .1, 1000);
    }

    // Subcase C: buffered OOO `[2001..3001) + FIN` -> CE GRO `[1001..4001)` (3 segs) matches
    // per-segment identically (`seg1` + `seg3`, `seg2` skipped, CloseWait entered).
    {
        let (_, mut gro, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        let (_, mut seg, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        let ooo_fin = raw_seg(ip_of(t), mk_hdr(2001, ACK | FIN), &Options::default(), &vec![0x55; 1000]);
        rx_conn(&mut gro, ip_of(t), 10, 2, &ooo_fin);
        rx_conn(&mut seg, ip_of(t), 10, 2, &ooo_fin);

        deliver_both(&mut gro, &mut seg, 11, 3, 1001, ACK, &vec![0x66; 3000]);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters());
        assert_eq!(gro.accecn_counters().0, 7);
        assert_eq!(gro.accecn_counters().2 .1, 2000);
    }
}

#[test]
fn rfc9768_uncommitted_ack_preserves_delayed_ack_state_for_immediate_ce_feedback() {
    // Regression [Astra R4 P2 #9]: uncommitted/discarded ACKs MUST NOT prematurely clear
    // delayed-ACK state (`unacked_segments`, `unacked_bytes`, `ack_deadline`, `ack_pending`)
    // alongside `ce_since_ack`, while MTU-shrink repair + acceptance MUST recommit cleanly!
    let t = tuple();
    let cfg = ConnectionConfig {
        timestamps: false,
        delayed_ack_us: 200_000,
        pmtud: Some(crate::PmtudConfig::new(1500)),
        ..accecn_cfg()
    };
    let mk_pair = || {
        let mk_ep = |c: ConnectionConfig, seed: u8| {
            Endpoint::new(
                EndpointConfig { max_connections: 8, max_listeners: 2, connection: c, ..EndpointConfig::default() },
                [seed; 32],
                0,
                |_| true,
            )
            .unwrap()
        };
        let (mut cli, mut srv) = (mk_ep(cfg.clone(), 1), mk_ep(cfg.clone(), 2));
        let l = srv.listen(t.remote, 4).unwrap();
        let cid = cli.connect(1, t.local, t.remote).unwrap();
        let mut b = [0u8; 2048];
        let p = cli.poll_transmit(1, &mut b, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(2, p.ip, p.ecn, &b[..p.len]).unwrap();
        let p = srv.poll_transmit(2, &mut b, 8).unwrap().packet.unwrap();
        cli.input_with_traffic_class(3, p.ip, p.ecn, &b[..p.len]).unwrap();
        let p = cli.poll_transmit(3, &mut b, 8).unwrap().packet.unwrap();
        let ack3_h = wire::parse(p.ip, &b[..p.len]).unwrap().header;
        srv.input_with_traffic_class(4, p.ip, p.ecn, &b[..p.len]).unwrap();
        let sid = srv.accept(l).unwrap();
        srv.enable_output_reservations().unwrap();
        let mut base_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: ack3_h.sequence, acknowledgment: ack3_h.acknowledgment,
            flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        base_h.set_ace(5);
        (cli, srv, cid, sid, base_h)
    };

    // Subcase A: immediate ACK (`ack_pending == true`, triggered by 2nd CE pure ACK with 1 unacked
    // data segment) piggybacked onto a reserved fresh data packet that is synthetically discarded ->
    // MUST restore `ack_pending == true` so standalone immediate CE feedback ACK fires immediately!
    {
        let (_cli, mut srv, _cid, sid, base_h) = mk_pair();
        let mut buf = [0u8; 2048];
        let data1 = raw_seg(ip_of(t), base_h, &Options::default(), &[0x11; 100]);
        let ce_ack = raw_seg(ip_of(t), Header { sequence: base_h.sequence.wrapping_add(100), ..base_h }, &Options::default(), &[]);
        srv.input_with_traffic_class(10, ip_of(t), 2, &data1).unwrap();
        srv.input_with_traffic_class(11, ip_of(t), 3, &ce_ack).unwrap();
        srv.input_with_traffic_class(12, ip_of(t), 3, &ce_ack).unwrap();
        assert_eq!(srv.slots[sid.index()].as_ref().unwrap().connection.accecn_delayed_ack_state().0, true);

        srv.write(sid, &[0xaa; 400]).unwrap();
        let (poll1, att1) = srv.poll_reserved_transmit_for(12, sid, &mut buf, 8).unwrap();
        assert!(poll1.packet.is_some());
        assert!(srv.discard_unsubmitted(12, att1.unwrap(), None, crate::DropReason::NeighQueueFull).unwrap());

        let (ack_pending, _, unacked_segs, unacked_bytes) =
            srv.slots[sid.index()].as_ref().unwrap().connection.accecn_delayed_ack_state();
        assert!(ack_pending, "synthetically discarded piggybacked immediate ACK must restore ack_pending=true");
        assert_eq!((unacked_segs, unacked_bytes), (1, 100));
        assert_eq!(srv.slots[sid.index()].as_ref().unwrap().connection.accecn_ce_since_ack(), 2);

        let (poll2, att2) = srv.poll_reserved_transmit_for(12, sid, &mut buf, 8).unwrap();
        let pkt2 = poll2.packet.expect("restored ack_pending=true must emit immediate CE feedback ACK without waiting");
        assert_eq!(wire::parse(pkt2.ip, &buf[..pkt2.len]).unwrap().header.ace(), 7 % 8);
        assert!(srv.accept_transmit(12, att2.unwrap()).unwrap());
        assert_eq!(srv.slots[sid.index()].as_ref().unwrap().connection.accecn_delayed_ack_state(), (false, None, 0, 0));
    }

    // Subcase B: pure ACK triggered by delayed-ACK expiry is discarded while `ce_since_ack == 1` ->
    // does NOT infinite-loop `poll_reserved_transmit_for`, yet preserves `unacked_segments == 1` so
    // the 2nd CE pure ACK immediately triggers CE feedback (`n = 2`, NOT delayed to `n = 3`)!
    {
        let (_cli, mut srv, _cid, sid, base_h) = mk_pair();
        let mut buf = [0u8; 2048];
        let data1 = raw_seg(ip_of(t), base_h, &Options::default(), &[0x22; 100]);
        let ce_ack = raw_seg(ip_of(t), Header { sequence: base_h.sequence.wrapping_add(100), ..base_h }, &Options::default(), &[]);
        srv.input_with_traffic_class(10, ip_of(t), 2, &data1).unwrap();
        srv.input_with_traffic_class(11, ip_of(t), 3, &ce_ack).unwrap();

        let dl = srv.next_deadline().unwrap();
        srv.on_timeout(dl, 8).unwrap();
        let (poll1, att1) = srv.poll_reserved_transmit_for(dl, sid, &mut buf, 8).unwrap();
        assert!(poll1.packet.is_some());
        assert!(srv.discard_unsubmitted(dl, att1.unwrap(), None, crate::DropReason::NeighQueueFull).unwrap());
        assert!(
            srv.poll_reserved_transmit_for(dl, sid, &mut buf, 8).unwrap().0.packet.is_none(),
            "discarded pure ACK must not spin in an immediate retry loop"
        );
        let (_, _, unacked_segs, unacked_bytes) =
            srv.slots[sid.index()].as_ref().unwrap().connection.accecn_delayed_ack_state();
        assert_eq!((unacked_segs, unacked_bytes), (1, 100));

        // 2nd CE pure ACK arrives -> preserved `unacked_segments = 1` keeps threshold `n = 2`!
        srv.input_with_traffic_class(dl + 1, ip_of(t), 3, &ce_ack).unwrap();
        let (poll2, att2) = srv.poll_reserved_transmit_for(dl + 1, sid, &mut buf, 8).unwrap();
        let pkt2 = poll2.packet.expect("2nd CE pure ACK after discarded pure ACK must immediately trigger CE feedback");
        assert_eq!(wire::parse(pkt2.ip, &buf[..pkt2.len]).unwrap().header.ace(), 7 % 8);
        assert!(srv.accept_transmit(dl + 1, att2.unwrap()).unwrap());
    }

    // Subcase C: MTU-shrink repair (`reject_unsubmitted` -> `poll_reserved_transmit_for` ->
    // `accept_transmit`) properly recommits and clears delayed-ACK state once physically sent!
    {
        let (_cli, mut srv, _cid, sid, base_h) = mk_pair();
        let mut buf = [0u8; 2048];
        let data1 = raw_seg(ip_of(t), base_h, &Options::default(), &[0x33; 100]);
        srv.input_with_traffic_class(10, ip_of(t), 2, &data1).unwrap();
        srv.write(sid, &[0xbb; 600]).unwrap();
        let (poll1, att1) = srv.poll_reserved_transmit_for(12, sid, &mut buf, 8).unwrap();
        assert!(poll1.packet.is_some());
        srv.set_first_hop_mtu(13, sid, 400).unwrap();
        assert!(srv.reject_unsubmitted(att1.unwrap()).unwrap());

        // Re-poll fragmented repair packets and accept them -> delayed-ACK state must be committed & cleared!
        let mut frags = 0usize;
        while srv.is_output_reserved(sid) {
            let (poll2, att2) = srv.poll_reserved_transmit_for(13, sid, &mut buf, 8).unwrap();
            assert!(poll2.packet.is_some());
            assert!(srv.accept_transmit(13, att2.unwrap()).unwrap());
            frags += 1;
        }
        assert!(frags >= 2, "MTU shrink to 400B must fragment 600B reservation into >=2 packets");
        let (ack_pending, ack_deadline, unacked_segs, unacked_bytes) =
            srv.slots[sid.index()].as_ref().unwrap().connection.accecn_delayed_ack_state();
        assert_eq!(
            (ack_pending, ack_deadline, unacked_segs, unacked_bytes),
            (false, None, 0, 0),
            "accepted MTU-repaired packet must recommit and clear delayed-ACK state"
        );
    }
}

#[test]
fn rfc9768_gro_non_overlapping_ooo_takes_o1_fast_path_zero_per_segment_lookups() {
    // Regression [Astra R4 P2 #10]: when the buffered OOO cache does not overlap an incoming
    // 64-segment GRO aggregate, GRO MUST stay on the O(1) non-OOO fast path with 0 per-segment
    // OOO tree lookups while producing identical AccECN counters to per-segment delivery!
    let t = tuple();
    let cfg = ConnectionConfig {
        receive_capacity_min: 131_072,
        receive_capacity: 131_072,
        receive_capacity_max: 131_072,
        timestamps: false,
        ..accecn_cfg()
    };
    let (_, mut gro, _, _, _) = handshake_conns(cfg.clone(), cfg.clone(), 0, 0);
    let (_, mut seg, _, _, _) = handshake_conns(cfg.clone(), cfg.clone(), 0, 0);

    let meta_500 = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(500),
        ..RxPacketMetadata::default()
    };
    let mk_hdr = |seq: u32| {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        h
    };

    // 1. Buffer a non-overlapping OOO segment `[60001..61001)` inside the initial 65,535B receive
    //    window above a 64-segment GRO aggregate `[1001..33001)` (`seg_size = 500`):
    //    `rx_ooo_min` bounding check takes O(1) fast path with 0 tree lookups!
    let ooo_high = raw_seg(ip_of(t), mk_hdr(60_001), &Options::default(), &vec![0x11; 1000]);
    rx_conn(&mut gro, ip_of(t), 10, 2, &ooo_high);
    rx_conn(&mut seg, ip_of(t), 10, 2, &ooo_high);
    assert_eq!(gro.accecn_rx_ooo_end(), Some(61_001), "ooo_high must be buffered in OOO queue");
    assert_eq!(gro.accecn_gro_ooo_lookups(), 0);

    let payload_64 = vec![0x22; 32_000];
    let agg_raw = raw_seg(ip_of(t), mk_hdr(1001), &Options::default(), &payload_64);
    let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
    gro.input_with_metadata(11, 3, &agg_seg, meta_500).unwrap();
    for k in 0..64u32 {
        let s_raw = raw_seg(
            ip_of(t),
            mk_hdr(1001 + k * 500),
            &Options::default(),
            &payload_64[(k as usize) * 500..((k as usize) + 1) * 500],
        );
        rx_conn(&mut seg, ip_of(t), 11, 3, &s_raw);
    }
    assert_eq!(gro.accecn_counters(), seg.accecn_counters());
    assert_eq!(gro.accecn_counters().0, 5 + 64);
    assert_eq!(gro.accecn_counters().2 .1, 32_000);
    assert_eq!(
        gro.accecn_gro_ooo_lookups(), 0,
        "non-overlapping OOO cache MUST take O(1) fast path with 0 tree lookups"
    );

    // 2. Even after promoting an earlier OOO run so `rx_ooo_min` is invalidated, a 64-segment
    //    non-overlapping GRO aggregate performs EXACTLY 1 bounding lookup (NOT 64!), and a
    //    subsequent 40-segment non-overlapping GRO aggregate performs 0 additional lookups!
    let (_, mut gro2, _, _, _) = handshake_conns(cfg.clone(), cfg.clone(), 0, 0);
    let (_, mut seg2, _, _, _) = handshake_conns(cfg.clone(), cfg, 0, 0);
    let ooo_low = raw_seg(ip_of(t), mk_hdr(1501), &Options::default(), &vec![0x33; 500]);
    rx_conn(&mut gro2, ip_of(t), 10, 2, &ooo_low);
    rx_conn(&mut seg2, ip_of(t), 10, 2, &ooo_low);
    rx_conn(&mut gro2, ip_of(t), 11, 2, &ooo_high);
    rx_conn(&mut seg2, ip_of(t), 11, 2, &ooo_high);
    // Fill `[1001..1501)` -> promotes `[1501..2001)`, RCV.NXT becomes 2001 while `[60001..61001)` remains.
    let fill1 = raw_seg(ip_of(t), mk_hdr(1001), &Options::default(), &vec![0x44; 500]);
    rx_conn(&mut gro2, ip_of(t), 12, 2, &fill1);
    rx_conn(&mut seg2, ip_of(t), 12, 2, &fill1);
    assert_eq!(gro2.accecn_rx_ooo_end(), Some(61_001), "ooo_high must remain buffered after promoting ooo_low");
    assert_eq!(gro2.accecn_gro_ooo_lookups(), 0);

    // 64-segment GRO `[2001..34001)` (no overlap with `[60001..61001)`): EXACTLY 1 bounding lookup!
    let p64 = vec![0x55; 32_000];
    let agg64_raw = raw_seg(ip_of(t), mk_hdr(2001), &Options::default(), &p64);
    let agg64_seg = wire::parse(ip_of(t), &agg64_raw).unwrap();
    gro2.input_with_metadata(13, 3, &agg64_seg, meta_500).unwrap();
    for k in 0..64u32 {
        let s_raw = raw_seg(ip_of(t), mk_hdr(2001 + k * 500), &Options::default(), &p64[..500]);
        rx_conn(&mut seg2, ip_of(t), 13, 3, &s_raw);
    }
    assert_eq!(gro2.accecn_counters(), seg2.accecn_counters());
    assert_eq!(
        gro2.accecn_gro_ooo_lookups(), 1,
        "stale rx_ooo_min refresh must do exactly 1 bounding lookup (not 64 per-segment lookups)"
    );

    // Subsequent 40-segment GRO `[34001..54001)`: refreshed exact `rx_ooo_min == 60001` yields 0 more lookups!
    let p40 = vec![0x66; 20_000];
    let agg40_raw = raw_seg(ip_of(t), mk_hdr(34_001), &Options::default(), &p40);
    let agg40_seg = wire::parse(ip_of(t), &agg40_raw).unwrap();
    gro2.input_with_metadata(14, 3, &agg40_seg, meta_500).unwrap();
    for k in 0..40u32 {
        let s_raw = raw_seg(ip_of(t), mk_hdr(34_001 + k * 500), &Options::default(), &p40[..500]);
        rx_conn(&mut seg2, ip_of(t), 14, 3, &s_raw);
    }
    assert_eq!(gro2.accecn_counters(), seg2.accecn_counters());
    assert_eq!(
        gro2.accecn_gro_ooo_lookups(), 1,
        "refreshed exact rx_ooo_min must give 0 additional lookups across 40 non-overlapping GRO segments"
    );
}

#[test]
fn rfc9768_scenario_a_short_ce_then_8_ce_wrap_ee0b_only() {
    // Regression [Astra R5 P1 #8 Scenario A]: Burst 1 (100B CE + clean) -> ACK (ACE=6, EE0B only),
    // followed by Burst 2 (8x1000B CE + 1000B clean) -> surviving ACK (ACE=6, EE0B only).
    // Must detect the real +8 CE wrap (`s_cep == r_cep == 14`) and halve Reno cwnd (`9000 -> 4500`),
    // both for the standard Burst 1 (100B + 1000B) and the 18,000B Burst 1 variant!
    let t = tuple();
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        timestamps: false,
        ..accecn_cfg()
    };

    for burst1_clean_segs in [1usize, 18usize] {
        let (mut cli, mut srv, _, _, _) = handshake_conns(cfg.clone(), cfg.clone(), 0, 0);
        let mut ts = 10u64;
        // Open cwnd >= 19,000B so Burst 1 + Burst 2 fit in single flights and post-Burst-1
        // cwnd stays >= 9,000B.
        while cli.transport_info().cwnd < 19_000 {
            cli.write(&vec![0x11; 1000]).unwrap();
            let (seg, ecn) = tx_conn(&mut cli, ts).unwrap();
            assert_eq!(ecn, 2);
            rx_conn(&mut srv, ip_of(t), ts, 2, &seg);
            let (ack, _) = tx_conn(&mut srv, ts).unwrap();
            rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &ack);
            ts += 2;
        }
        assert_eq!((cli.accecn_counters().1, srv.accecn_counters().0), (5, 5));

        // Burst 1: 100B CE + `burst1_clean_segs` x 1000B clean in one flight.
        cli.write(&[0xaa; 100]).unwrap();
        let (seg_100, ecn_100) = tx_conn(&mut cli, ts).unwrap();
        assert_eq!(ecn_100, 2);
        ts += 1;
        cli.write(&vec![0xbb; burst1_clean_segs * 1000]).unwrap();
        let mut b1_clean = Vec::with_capacity(burst1_clean_segs);
        for _ in 0..burst1_clean_segs {
            let (seg, ecn) = tx_conn(&mut cli, ts).unwrap();
            assert_eq!(ecn, 2);
            b1_clean.push(seg);
            ts += 1;
        }
        // Deliver 100B CE to srv and drop its ECEB ACK (so srv commits sent_ceb=100).
        rx_conn(&mut srv, ip_of(t), ts, 3, &seg_100);
        let _dropped_ce_ack = tx_conn(&mut srv, ts).unwrap();
        ts += 1;
        // Deliver clean Burst 1 segments; only the last ACK survives (ACE=6, 1-field EE0B only).
        let mut b1_ack = Vec::new();
        for seg in &b1_clean {
            rx_conn(&mut srv, ip_of(t), ts, 2, seg);
            if let Some((ack, _)) = tx_conn(&mut srv, ts) {
                b1_ack = ack;
            }
            ts += 1;
        }
        let b1_ack_seg = wire::parse(ip_of(reverse(t)), &b1_ack).unwrap();
        assert_eq!(b1_ack_seg.header.ace(), 6);
        assert!(b1_ack_seg.options.accecn.and_then(|o| o.ee0b()).is_some());
        assert!(b1_ack_seg.options.accecn.and_then(|o| o.eceb()).is_none());

        rx_conn(&mut cli, ip_of(reverse(t)), ts, 0, &b1_ack);
        assert_eq!(cli.accecn_counters().1, 6);
        assert_eq!(srv.accecn_counters().0, 6);
        let cwnd_after_b1 = cli.transport_info().cwnd;
        if burst1_clean_segs == 1 {
            // Burst 1 FlightSize was 1100B, so Reno cut cwnd to 2000B; grow cwnd back to >= 9000B
            // using clean 1-field EE0B segments (ECEB stays unsent, so the 100B CE stays pending).
            while cli.transport_info().cwnd < 9_000 {
                cli.write(&vec![0x12; 1000]).unwrap();
                let (seg, ecn) = tx_conn(&mut cli, ts).unwrap();
                assert_eq!(ecn, 2);
                rx_conn(&mut srv, ip_of(t), ts, 2, &seg);
                let (ack, _) = tx_conn(&mut srv, ts).unwrap();
                let aseg = wire::parse(ip_of(reverse(t)), &ack).unwrap();
                assert!(aseg.options.accecn.and_then(|o| o.eceb()).is_none());
                rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &ack);
                ts += 2;
            }
        } else {
            assert!(
                cwnd_after_b1 >= 9_000,
                "18,000B Burst 1 variant: post-Burst-1 cwnd ({cwnd_after_b1}) must immediately fit 9-seg Burst 2"
            );
        }
        let cwnd_before_b2 = cli.transport_info().cwnd;

        // Burst 2: 8 x 1000B CE + 1 x 1000B clean in flight.
        ts += 10;
        cli.write(&vec![0xcc; 9_000]).unwrap();
        let mut b2_segs = Vec::with_capacity(9);
        for _ in 0..9 {
            let (seg, ecn) = tx_conn(&mut cli, ts).unwrap();
            assert_eq!(ecn, 2);
            b2_segs.push(seg);
            ts += 1;
        }
        let mut b2_ack = Vec::new();
        for (idx, seg) in b2_segs.iter().enumerate() {
            let tc = if idx < 8 { 3 } else { 2 };
            rx_conn(&mut srv, ip_of(t), ts, tc, seg);
            if let Some((ack, _)) = tx_conn(&mut srv, ts) {
                b2_ack = ack;
            }
            ts += 1;
        }
        let b2_ack_seg = wire::parse(ip_of(reverse(t)), &b2_ack).unwrap();
        assert_eq!(b2_ack_seg.header.ace(), 6, "8 CE marks wrap ACE 6 -> 14 == 6 mod 8");
        assert!(b2_ack_seg.options.accecn.and_then(|o| o.ee0b()).is_some());
        assert!(b2_ack_seg.options.accecn.and_then(|o| o.eceb()).is_none());

        rx_conn(&mut cli, ip_of(reverse(t)), ts, 0, &b2_ack);
        assert_eq!(
            cli.accecn_counters().1,
            srv.accecn_counters().0,
            "burst1_clean_segs={burst1_clean_segs}: Scenario A MUST detect +8 CE wrap (s_cep == r_cep == 14)"
        );
        assert_eq!(cli.accecn_counters().1, 14);
        assert!(
            cli.transport_info().cwnd <= cwnd_before_b2 / 2 + 500,
            "burst1_clean_segs={burst1_clean_segs}: Scenario A +8 CE wrap MUST halve Reno cwnd (before={cwnd_before_b2}, after={})",
            cli.transport_info().cwnd
        );
    }
}

#[test]
fn rfc9768_scenario_c_delayed_eceb_does_not_recount_inferred_wrap() {
    // Regression [Astra R5 P1 #8 Scenario C]: delayed cumulative ECEB reconciles exact CE packet
    // counts (`s_cep == r_cep == 22`, `14`) without double-counting, and a per-ACK inferred +8
    // wrap (`8x1000B` optionless -> `s_cep == 13`) followed by delayed `ECEB=9000` advances only
    // +1 to `14` (never recounting +8!).
    let t = tuple();
    for (cc, abe) in [
        (CongestionAlgorithm::Reno, false),
        (CongestionAlgorithm::Cubic, true),
    ] {
        let cfg = ConnectionConfig {
            congestion_algorithm: cc,
            abe,
            timestamps: false,
            ..accecn_cfg()
        };
        let (mut cli, mut srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
        let mut ts = 10u64;

        // Bursts 1 & 2: two bursts of 8 x 900B CE segments with optionless surviving ACKs 1-2.
        for _burst in 0..2 {
            let mut last_ack = Vec::new();
            for _ in 0..8 {
                cli.write(&[0xaa; 900]).unwrap();
                let (seg, ecn) = tx_conn(&mut cli, ts).unwrap();
                assert_eq!(ecn, 2);
                rx_conn(&mut srv, ip_of(t), ts, 3, &seg);
                if let Some((ack, _)) = tx_conn(&mut srv, ts) {
                    last_ack = ack;
                }
                ts += 1;
            }
            let ack_h = wire::parse(ip_of(reverse(t)), &last_ack).unwrap().header;
            assert_eq!(ack_h.ace(), 5);
            let optless = raw_seg(ip_of(reverse(t)), ack_h, &Options::default(), &[]);
            rx_conn(&mut cli, ip_of(reverse(t)), ts, 0, &optless);
            ts += 5;
        }
        assert_eq!(srv.accecn_counters().0, 21);

        // 1 clean 1000B segment -> srv emits 1-field EE0B ACK 3 (no ECEB; clean ACK adds 0 CE).
        cli.write(&[0xbb; 1000]).unwrap();
        let (clean_seg, ecn) = tx_conn(&mut cli, ts).unwrap();
        assert_eq!(ecn, 2);
        rx_conn(&mut srv, ip_of(t), ts, 2, &clean_seg);
        let (ack3, _) = tx_conn(&mut srv, ts).unwrap();
        let ack3_seg = wire::parse(ip_of(reverse(t)), &ack3).unwrap();
        assert_eq!(ack3_seg.header.ace(), 5);
        assert!(ack3_seg.options.accecn.and_then(|o| o.ee0b()).is_some());
        assert!(ack3_seg.options.accecn.and_then(|o| o.eceb()).is_none());
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &ack3);
        assert_eq!(cli.accecn_counters().1, 5);

        // 1 CE 1000B segment -> srv emits ACK 4 carrying delayed cumulative ECEB=15400, ACE=6.
        ts += 10;
        cli.write(&[0xcc; 1000]).unwrap();
        let (ce_seg, ecn) = tx_conn(&mut cli, ts).unwrap();
        assert_eq!(ecn, 2);
        rx_conn(&mut srv, ip_of(t), ts, 3, &ce_seg);
        let (ack4, _) = tx_conn(&mut srv, ts).unwrap();
        let ack4_seg = wire::parse(ip_of(reverse(t)), &ack4).unwrap();
        assert_eq!(ack4_seg.header.ace(), 6);
        assert_eq!(ack4_seg.options.accecn.and_then(|o| o.eceb()), Some(15_400));
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &ack4);

        assert_eq!(
            cli.accecn_counters().1,
            srv.accecn_counters().0,
            "cc={cc:?} abe={abe}: Scenario C delayed ECEB MUST reconcile cleanly to exact s_cep == r_cep == 22 (not 30)"
        );
        assert_eq!(cli.accecn_counters().1, 22);
    }

    // Per-ACK inferred +8 wrap (`8x1000B` CE on 1 optionless ACK -> `s_cep == 13`), followed by
    // 1x1000B CE with delayed cumulative `ECEB=9000, ACE=6` -> MUST advance +1 to 14 (NOT +9 to 22!).
    {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            timestamps: false,
            ..accecn_cfg()
        };
        let (mut cli, mut srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
        let mut ts = 10u64;
        let mut last_ack = Vec::new();
        for _ in 0..8 {
            cli.write(&[0xdd; 1000]).unwrap();
            let (seg, ecn) = tx_conn(&mut cli, ts).unwrap();
            assert_eq!(ecn, 2);
            rx_conn(&mut srv, ip_of(t), ts, 3, &seg);
            if let Some((ack, _)) = tx_conn(&mut srv, ts) {
                last_ack = ack;
            }
            ts += 1;
        }
        let ack_h = wire::parse(ip_of(reverse(t)), &last_ack).unwrap().header;
        let optless = raw_seg(ip_of(reverse(t)), ack_h, &Options::default(), &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), ts, 0, &optless);
        assert_eq!(cli.accecn_counters().1, 13, "8x1000B optionless ACK must infer +8 wrap (5 -> 13)");

        ts += 10;
        cli.write(&[0xff; 1000]).unwrap();
        let (ce_seg, _) = tx_conn(&mut cli, ts).unwrap();
        rx_conn(&mut srv, ip_of(t), ts, 3, &ce_seg);
        let (ack2, _) = tx_conn(&mut srv, ts).unwrap();
        assert_eq!(wire::parse(ip_of(reverse(t)), &ack2).unwrap().options.accecn.and_then(|o| o.eceb()), Some(9000));
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &ack2);
        assert_eq!(
            cli.accecn_counters().1, 14,
            "per-ACK inferred +8 wrap MUST NOT be double-counted on subsequent ECEB=9000"
        );
    }
}

#[test]
fn rfc9768_tfo_ace_zero_pure_ack_enforces_table4_note1_fallback() {
    // Regression [Astra R5 P1 #9]: TFO server in SYN-RCVD sends 3 x 1000B early data segments;
    // client ACKs 5001 (ACE=2, ECEB=0), 6001 (ACE=6, ECEB=1000), 7001 (ACE=7, ECEB=2000) are lost;
    // pure ACK 8001 (ACE=0, ECEB=3000, no data, no SACK) arrives.
    // RFC 9768 §3.2.2.1 Table 4 Note 1 MUST unconditionally stop setting ECT and stop responding
    // to sender AccECN congestion feedback while keeping receiver AccECN feedback active!
    let t = tuple();
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    assert_eq!(
        cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(),
        7
    );
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

    let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_cfg() };
    let mut srv = Connection::passive_with_receive(
        reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
        crate::rx_timestamp::RxTimestamps::default(),
        crate::RxPacketTimestamps::default(),
    ).unwrap();
    srv.passive_fast_open(None, true);
    let (synack, _) = tx_conn(&mut srv, 2).unwrap();

    // Server sends 3 x 1000B early TFO segments (5001..8001) while still in SYN-RCVD.
    srv.write(&vec![0xaa; 3_000]).unwrap();
    let mut early = Vec::with_capacity(3);
    for k in 0..3u64 {
        let (seg, ecn) = tx_conn(&mut srv, 3 + k).unwrap();
        assert_eq!(ecn, 2);
        early.push(seg);
    }

    // Client receives clean SYN-ACK -> emits ACK 5001 (ACE=2, ECEB=0) -> LOST!
    rx_conn(&mut cli, ip_of(reverse(t)), 10, 0, &synack);
    let (ack_5001, _) = tx_conn(&mut cli, 10).unwrap();
    assert_eq!(
        (
            wire::parse(ip_of(t), &ack_5001).unwrap().header.acknowledgment,
            wire::parse(ip_of(t), &ack_5001).unwrap().header.ace(),
        ),
        (5001, 2)
    );

    // Client receives 3 CE-marked early segments -> ACKs 6001 (ACE=6) & 7001 (ACE=7) LOST;
    // pure ACK 8001 (ACE=0, ECEB=3000, no data, no SACK) survives!
    let mut ack_8001 = Vec::new();
    for (idx, seg) in early.iter().enumerate() {
        rx_conn(&mut cli, ip_of(reverse(t)), 11 + idx as u64, 3, seg);
        let (ack, _) = tx_conn(&mut cli, 11 + idx as u64).unwrap();
        let aseg = wire::parse(ip_of(t), &ack).unwrap();
        assert_eq!(aseg.header.acknowledgment, 5001 + ((idx as u32) + 1) * 1000);
        if idx == 2 {
            assert_eq!(aseg.header.ace(), 0);
            assert_eq!(aseg.options.accecn.and_then(|o| o.eceb()), Some(3000));
            assert!(aseg.payload.is_empty() && !aseg.carries_sack());
            ack_8001 = ack;
        }
    }

    let cwnd_before = srv.transport_info().cwnd;
    rx_conn(&mut srv, ip_of(t), 20, 0, &ack_8001);
    assert_eq!(srv.state(), crate::State::Established);
    assert!(srv.is_accecn(), "AccECN receiver feedback MUST remain active");
    assert!(srv.accecn_bleached(), "Table 4 Note 1 ACE==0 MUST latch bleached");
    assert!(
        !srv.transport_info().ecn_negotiated,
        "Table 4 Note 1 ACE==0 MUST disable outgoing ECT"
    );
    assert_eq!(
        srv.accecn_counters().1, 5,
        "Table 4 Note 1 ACE==0 MUST disable s_cep without applying CE feedback"
    );
    assert!(
        srv.transport_info().cwnd >= cwnd_before,
        "Table 4 Note 1 ACE==0 MUST NOT respond to sender AccECN congestion feedback"
    );

    // Outgoing data MUST be Not-ECT, and subsequent peer ACE increments MUST be ignored by sender.
    srv.write(&vec![0xbb; 1000]).unwrap();
    let (post_d, post_ecn) = tx_conn(&mut srv, 25).unwrap();
    assert_eq!(post_ecn, 0, "Table 4 Note 1 MUST stop setting ECT on outgoing data");
    rx_conn(&mut cli, ip_of(reverse(t)), 26, 3, &post_d);
    let (post_ack, _) = tx_conn(&mut cli, 26).unwrap();
    let cwnd_mid = srv.transport_info().cwnd;
    rx_conn(&mut srv, ip_of(t), 27, 0, &post_ack);
    assert_eq!(srv.accecn_counters().1, 5, "s_cep MUST remain disabled");
    assert!(srv.transport_info().cwnd >= cwnd_mid, "sender MUST ignore further AccECN CE feedback");

    // Receiver AccECN feedback MUST remain active (CE data from client increments server r_cep & r_ceb).
    cli.write(&vec![0xcc; 500]).unwrap();
    let (cli_d, _) = tx_conn(&mut cli, 30).unwrap();
    rx_conn(&mut srv, ip_of(t), 31, 3, &cli_d);
    assert_eq!(srv.accecn_counters().0, 6, "server receiver r_cep MUST still increment on CE");
    assert_eq!(srv.accecn_counters().2 .1, 500, "server receiver r_ceb MUST still count CE bytes");
}

#[test]
fn rfc9768_tfo_dup_synack_3field_order0_est_ack_no_double_charge() {
    // Regression [Astra R5 P1 #10]: deliver a duplicate clean SYN-ACK to client before 3rd-leg ACK,
    // drop the resulting optionless 3rd-leg ACK, then deliver CE 1000B early response.
    // Client (Established, opt_emitted==false) emits `ACE=6, Order=0, fields=3, EE0B=1, ECEB=1000, EE1B=1`.
    // Server MUST count early-data CE once (`s_cep: 5 -> 6`, NOT 7), so next clean ACK stays at
    // `s_cep == 6` (NOT jumping `7 -> 14` with a second cwnd cut!).
    let t = tuple();
    let cli_cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Rfc5681,
        ..accecn_cfg()
    };
    let srv_cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Rfc5681,
        fast_open_early_response: true,
        ..accecn_cfg()
    };

    let mut cli = Connection::active(t, cli_cfg, 1000, 1).unwrap();
    assert_eq!(
        cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(),
        7
    );
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

    let mut srv = Connection::passive_with_receive(
        reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
        crate::rx_timestamp::RxTimestamps::default(),
        crate::RxPacketTimestamps::default(),
    ).unwrap();
    srv.passive_fast_open(None, true);
    let (synack, _) = tx_conn(&mut srv, 2).unwrap();

    // Deliver SYN-ACK AND a duplicate clean SYN-ACK to client before client sends 3rd-leg ACK.
    rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &synack);
    rx_conn(&mut cli, ip_of(reverse(t)), 4, 0, &synack);
    // Client emits optionless 3rd-leg ACK (`third_ack_omit_opt == true`) -> DROPPED!
    let (optless_ack3, _) = tx_conn(&mut cli, 4).unwrap();
    assert!(wire::parse(ip_of(t), &optless_ack3).unwrap().options.accecn.is_none());
    assert_eq!(srv.state(), crate::State::SynReceived);

    // Server sends 1000B early TFO response (ECT(0)), CE-marked in network (tc=3).
    srv.write(&vec![0xee; 1000]).unwrap();
    let (early_resp, early_ecn) = tx_conn(&mut srv, 5).unwrap();
    assert_eq!(early_ecn, 2);
    let cwnd_before = srv.transport_info().cwnd;
    assert_eq!(cwnd_before, 4_000);

    // Client (Established, opt_emitted==false) receives CE 1000B -> emits 3-field Order 0 ACK!
    rx_conn(&mut cli, ip_of(reverse(t)), 6, 3, &early_resp);
    assert_eq!(cli.accecn_counters().0, 6);
    let (est_ack, _) = tx_conn(&mut cli, 6).unwrap();
    let est_seg = wire::parse(ip_of(t), &est_ack).unwrap();
    assert_eq!(est_seg.header.ace(), 6);
    let opt = est_seg.options.accecn.expect("first option after optionless 3rd-leg ACK");
    assert_eq!((opt.order(), opt.fields(), opt.ee0b(), opt.eceb(), opt.ee1b()), (AccEcnOrder::Order0, 3, Some(1), Some(1000), Some(1)));

    // Server receives established 3-field Order 0 ACK -> MUST set s_cep = 6 (NOT 7) and cut cwnd once!
    rx_conn(&mut srv, ip_of(t), 7, 0, &est_ack);
    assert_eq!(srv.state(), crate::State::Established);
    assert_eq!(
        srv.accecn_counters().1, 6,
        "established 3-field Order 0 ACK after duplicate SYN-ACK MUST NOT double-charge SYN-ACK CE (got {})",
        srv.accecn_counters().1
    );
    let cwnd_after_first = srv.transport_info().cwnd;
    assert_eq!(cwnd_after_first, 2_000, "Reno cwnd must cut once 4000 -> 2000");

    // Next clean 1000B segment -> client replies ACE=6, EE0B=1001 -> server MUST stay s_cep=6, no 2nd cut!
    srv.write(&vec![0xdd; 1000]).unwrap();
    let (post_d, post_ecn) = tx_conn(&mut srv, 15).unwrap();
    assert_eq!(post_ecn, 2);
    rx_conn(&mut cli, ip_of(reverse(t)), 16, 2, &post_d);
    let (post_ack, _) = tx_conn(&mut cli, 16).unwrap();
    assert_eq!(wire::parse(ip_of(t), &post_ack).unwrap().header.ace(), 6);
    rx_conn(&mut srv, ip_of(t), 17, 0, &post_ack);
    assert_eq!(srv.accecn_counters().1, 6, "next clean ACK must keep s_cep == 6 (NOT 14)");
    assert!(
        srv.transport_info().cwnd >= cwnd_after_first,
        "next clean ACK MUST NOT trigger a second cwnd cut ({} < {})",
        srv.transport_info().cwnd,
        cwnd_after_first
    );
}

#[test]
fn rfc9768_simultaneous_close_discarded_pure_ack_reemitted_and_releases_time_wait_cleanly() {
    // Regression [Astra R5 P2 #11]: in simultaneous close (`Closing`), discarding the reserved
    // pure ACK of the peer's FIN via `discard_unsubmitted(..., NeighQueueFull)` rolled back
    // `last_ack_sent` with `restore_pending = false`. When the peer's ACK of our local FIN then
    // moved the connection to `TimeWait`, `Endpoint::release()` panicked on
    // `debug_assert_eq!(self.last_ack_sent, self.receive.next())`.
    // Rollback leaving `receive.eof() && last_ack_sent != rcv_nxt` MUST restore `ack_pending = true`
    // so the pure ACK is promptly re-emitted and `Endpoint::release()` succeeds cleanly!
    let t = tuple();
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg);
    srv.enable_output_reservations().unwrap();

    // Both sides initiate simultaneous close (`shutdown()` -> FIN in flight -> FinWait1).
    cli.shutdown(cid).unwrap();
    srv.shutdown(sid).unwrap();
    let mut b1 = [0u8; 2048];
    let mut b2 = [0u8; 2048];
    let p_cli_fin = cli.poll_transmit(10, &mut b1, 8).unwrap().packet.unwrap();
    let (poll_srv_fin, att_srv_fin) = srv.poll_reserved_transmit_for(10, sid, &mut b2, 8).unwrap();
    let p_srv_fin = poll_srv_fin.packet.unwrap();
    assert!(srv.accept_transmit(10, att_srv_fin.unwrap()).unwrap());

    // Cross-receive FINs -> both enter `Closing` with `ack_pending = true` for peer's FIN.
    srv.input_with_traffic_class(11, p_cli_fin.ip, p_cli_fin.ecn, &b1[..p_cli_fin.len]).unwrap();
    cli.input_with_traffic_class(11, p_srv_fin.ip, p_srv_fin.ecn, &b2[..p_srv_fin.len]).unwrap();
    assert_eq!(srv.state(sid), Ok(crate::State::Closing));
    assert_eq!(cli.state(cid), Ok(crate::State::Closing));

    // Client emits its pure ACK of server's FIN (held briefly until after server's discard).
    let mut b_cli_ack = [0u8; 2048];
    let p_cli_ack = cli.poll_transmit(12, &mut b_cli_ack, 8).unwrap().packet.unwrap();

    // Server polls its reserved pure ACK of client's FIN, then discards it (`NeighQueueFull`)!
    let mut b_srv_ack = [0u8; 2048];
    let (poll_ack1, att_ack1) = srv.poll_reserved_transmit_for(12, sid, &mut b_srv_ack, 8).unwrap();
    let p_srv_ack1 = poll_ack1.packet.expect("Closing must emit pure ACK of peer FIN");
    assert_ne!(wire::parse(p_srv_ack1.ip, &b_srv_ack[..p_srv_ack1.len]).unwrap().header.flags & ACK, 0);
    assert!(
        srv.discard_unsubmitted(12, att_ack1.unwrap(), None, crate::DropReason::NeighQueueFull)
            .unwrap()
    );

    // Peer's ACK of server's local FIN arrives BEFORE server re-emits its ACK -> `Closing -> TimeWait`!
    srv.input_with_traffic_class(13, p_cli_ack.ip, p_cli_ack.ecn, &b_cli_ack[..p_cli_ack.len]).unwrap();
    assert_eq!(srv.state(sid), Ok(crate::State::TimeWait));

    // `Endpoint::release()` MUST NOT panic on `debug_assert_eq!(last_ack_sent, receive.next())`!
    srv.release(sid).unwrap();

    // The restored `ack_pending = true` MUST promptly re-emit the pure ACK of client's FIN!
    let (poll_ack2, att_ack2) = srv.poll_reserved_transmit(14, &mut b_srv_ack, 8).unwrap();
    let p_srv_ack2 = poll_ack2
        .packet
        .expect("restored ack_pending=true MUST re-emit pure ACK of peer FIN");
    assert!(srv.accept_transmit(14, att_ack2.unwrap()).unwrap());

    // Deliver re-emitted ACK to client -> client also transitions cleanly to `TimeWait`!
    cli.input_with_traffic_class(15, p_srv_ack2.ip, p_srv_ack2.ecn, &b_srv_ack[..p_srv_ack2.len]).unwrap();
    assert_eq!(cli.state(cid), Ok(crate::State::TimeWait));
    cli.release(cid).unwrap();
    // Server has now acknowledged peer's FIN and compacted cleanly into TIME-WAIT storage.
    assert_eq!(srv.time_wait_connections(), 1);
    let _ = t;
}

#[test]
fn rfc9768_zero_window_reserved_ack_retry_clears_ack_nomem_after_pressure_clears() {
    // Regression [Astra R5 P2 #12]: AccECN under rmem pressure sends a reserved zero-window ACK,
    // rejects and retries it (`reject_unsubmitted` -> `poll_reserved_transmit_for` -> `accept_transmit`),
    // then the app reads all 900B and memory pressure clears. `recommit_reserved_ack()` MUST clear
    // `ack_nomem` so the next ACK advertises window `1500` (not `0`) and the peer transmits immediately!
    let cli_cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let srv_cfg = ConnectionConfig {
        timestamps: false,
        receive_capacity: 1500,
        receive_capacity_min: 1500,
        receive_capacity_max: 1500,
        ..accecn_cfg()
    };
    let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cli_cfg, srv_cfg);
    srv.enable_output_reservations().unwrap();

    // Induce rmem pressure on server (`max_buffer_bytes == current buffer_bytes`).
    srv.config.max_buffer_bytes = srv.buffer_bytes() + srv.reserve_bytes();

    // Client sends 900B -> server admits into empty receive queue while latching `ack_nomem = true`.
    cli.write(cid, &[0x42; 900]).unwrap();
    let mut b = [0u8; 2048];
    let p_data = cli.poll_transmit(10, &mut b, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(11, p_data.ip, p_data.ecn, &b[..p_data.len]).unwrap();
    assert_eq!(srv.readable_bytes(sid), Ok(900));

    // Poll reserved zero-window ACK -> reject (`reject_unsubmitted`) -> retry -> accept (`recommit_reserved_ack`).
    let mut ack_buf = [0u8; 2048];
    let (poll1, att1) = srv.poll_reserved_transmit_for(12, sid, &mut ack_buf, 8).unwrap();
    let p1 = poll1.packet.expect("rmem pressure must schedule immediate zero-window ACK");
    assert_eq!(wire::parse(p1.ip, &ack_buf[..p1.len]).unwrap().header.window, 0);
    assert!(srv.reject_unsubmitted(att1.unwrap()).unwrap());

    let (poll2, att2) = srv.poll_reserved_transmit_for(13, sid, &mut ack_buf, 8).unwrap();
    let p2 = poll2.packet.expect("rejected reserved zero-window ACK must retry");
    assert_eq!(wire::parse(p2.ip, &ack_buf[..p2.len]).unwrap().header.window, 0);
    assert!(srv.accept_transmit(13, att2.unwrap()).unwrap());

    // Deliver the zero-window ACK to client (client's snd_wnd is now 0).
    cli.input_with_traffic_class(14, p2.ip, p2.ecn, &ack_buf[..p2.len]).unwrap();
    cli.write(cid, &[0x99; 500]).unwrap();
    assert!(
        cli.poll_transmit(15, &mut b, 8).unwrap().packet.is_none(),
        "client must wait while advertised window is 0"
    );

    // Clear memory pressure and read all 900B from server -> MUST advertise window == 1500!
    srv.config.max_buffer_bytes = usize::MAX;
    let mut out = [0u8; 900];
    assert_eq!(srv.read(sid, &mut out), Ok(900));
    assert_eq!(&out, &[0x42; 900]);

    let (poll3, att3) = srv.poll_reserved_transmit_for(16, sid, &mut ack_buf, 8).unwrap();
    let p3 = poll3
        .packet
        .expect("reading 900B after pressure clears must emit window-update ACK");
    let win_after = wire::parse(p3.ip, &ack_buf[..p3.len]).unwrap().header.window;
    assert_eq!(
        win_after, 1500,
        "recommit_reserved_ack MUST clear ack_nomem so next ACK advertises window 1500 (not 0)"
    );
    assert!(srv.accept_transmit(16, att3.unwrap()).unwrap());

    // Deliver window-1500 ACK to client -> client MUST transmit its queued 500B immediately!
    cli.input_with_traffic_class(17, p3.ip, p3.ecn, &ack_buf[..p3.len]).unwrap();
    let p_next = cli
        .poll_transmit(18, &mut b, 8)
        .unwrap()
        .packet
        .expect("peer must transmit immediately once window reopens to 1500");
    assert_eq!(wire::parse(p_next.ip, &b[..p_next.len]).unwrap().payload.len(), 500);
}

#[test]
fn rfc9768_gro_window_strictly_inside_single_constituent_rejected_like_per_segment() {
    // Regression [Astra R5 P2 static #1]: when the receive window lies strictly inside a single
    // GRO constituent (start < RCV.NXT and end > RCV.NXT + RCV.WND), every individual constituent
    // is rejected under RFC 9293 acceptability; GRO MUST reject the aggregate too instead of
    // admitting data and incrementing r_cep!
    let t = tuple();
    let meta_1000 = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(1000),
        ..RxPacketMetadata::default()
    };
    let mk_hdr = |seq: u32, flags: u8| {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: seq, acknowledgment: 5001, flags, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        h
    };

    // 1. Window [1401..1601) (200B) strictly inside constituent 0 [1001..2001) of GRO [1001..3001).
    {
        let srv_cfg = ConnectionConfig {
            receive_capacity: 600,
            receive_capacity_min: 600,
            receive_capacity_max: 600,
            ..accecn_cfg()
        };
        let (_, mut gro, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg.clone(), 0, 0);
        let (_, mut seg, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg, 0, 0);

        let fill = raw_seg(ip_of(t), mk_hdr(1001, ACK), &Options::default(), &vec![0x11; 400]);
        rx_conn(&mut gro, ip_of(t), 10, 0, &fill);
        rx_conn(&mut seg, ip_of(t), 10, 0, &fill);
        assert_eq!((gro.receive_next().0, gro.receive_window()), (1401, 200));

        let payload = vec![0x22; 2000];
        let agg_raw = raw_seg(ip_of(t), mk_hdr(1001, ACK), &Options::default(), &payload);
        let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
        gro.input_with_metadata(11, 3, &agg_seg, meta_1000).unwrap();

        for k in 0..2u32 {
            let s_raw = raw_seg(ip_of(t), mk_hdr(1001 + k * 1000, ACK), &Options::default(), &payload[..1000]);
            rx_conn(&mut seg, ip_of(t), 11, 3, &s_raw);
        }
        assert_eq!(gro.accecn_counters(), seg.accecn_counters());
        assert_eq!(gro.accecn_counters().0, 5, "rejected GRO aggregate MUST NOT increment r_cep");
        assert_eq!(gro.receive_next(), seg.receive_next());
        assert_eq!(gro.receive_next().0, 1401, "rejected GRO aggregate MUST NOT advance RCV.NXT");
    }

    // 2. Single constituent [1001..2001)+FIN (last seq 2001) vs window [1401..2001) (600B):
    //    both start (1001) and last seq (2001) lie outside [1401..2001) -> BOTH reject!
    {
        let srv_cfg = ConnectionConfig {
            receive_capacity: 1000,
            receive_capacity_min: 1000,
            receive_capacity_max: 1000,
            ..accecn_cfg()
        };
        let (_, mut gro, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg.clone(), 0, 0);
        let (_, mut seg, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg, 0, 0);
        let fill = raw_seg(ip_of(t), mk_hdr(1001, ACK), &Options::default(), &vec![0x11; 400]);
        rx_conn(&mut gro, ip_of(t), 10, 0, &fill);
        rx_conn(&mut seg, ip_of(t), 10, 0, &fill);
        assert_eq!((gro.receive_next().0, gro.receive_window()), (1401, 600));

        let payload = vec![0x33; 1000];
        let agg_raw = raw_seg(ip_of(t), mk_hdr(1001, ACK | FIN), &Options::default(), &payload);
        let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
        gro.input_with_metadata(11, 3, &agg_seg, meta_1000).unwrap();
        rx_conn(&mut seg, ip_of(t), 11, 3, &agg_raw);

        assert_eq!(gro.accecn_counters(), seg.accecn_counters());
        assert_eq!(gro.accecn_counters().0, 5);
        assert_eq!(gro.receive_next().0, 1401);
    }

    // 3. Adjacent boundary: window [1401..2001) (600B) with non-FIN GRO [1001..3001):
    //    constituent 0's last byte (2000) IS inside [1401..2001) -> BOTH accept constituent 0!
    {
        let srv_cfg = ConnectionConfig {
            receive_capacity: 1000,
            receive_capacity_min: 1000,
            receive_capacity_max: 1000,
            ..accecn_cfg()
        };
        let (_, mut gro, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg.clone(), 0, 0);
        let (_, mut seg, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg, 0, 0);
        let fill = raw_seg(ip_of(t), mk_hdr(1001, ACK), &Options::default(), &vec![0x11; 400]);
        rx_conn(&mut gro, ip_of(t), 10, 0, &fill);
        rx_conn(&mut seg, ip_of(t), 10, 0, &fill);

        let payload = vec![0x44; 2000];
        let agg_raw = raw_seg(ip_of(t), mk_hdr(1001, ACK), &Options::default(), &payload);
        let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
        gro.input_with_metadata(11, 3, &agg_seg, meta_1000).unwrap();
        let s0 = raw_seg(ip_of(t), mk_hdr(1001, ACK), &Options::default(), &payload[..1000]);
        rx_conn(&mut seg, ip_of(t), 11, 3, &s0);

        assert_eq!(gro.accecn_counters(), seg.accecn_counters());
        assert_eq!(gro.accecn_counters().0, 6);
        assert_eq!(gro.receive_next().0, 2001);
    }
}

#[test]
fn rfc9768_gro_window_ending_on_segment_boundary_ignores_unrelated_ooo_overlap() {
    // Regression [Astra R5 P2 static #2]: when the receive window ends right on a segment
    // boundary (`[2049..3049)`, window = 1000B), delivering a 2 x 1000B CE GRO aggregate
    // `[2049..4049)` MUST count the exact same CE segments (+1, 1000B) whether or not an
    // unrelated buffered OOO segment causes `account_accecn_gro_rx` to take the OOO slow path!
    let t = tuple();
    let srv_cfg = ConnectionConfig {
        receive_capacity: 2048,
        receive_capacity_min: 2048,
        receive_capacity_max: 2048,
        ..accecn_cfg()
    };
    let (_, mut gro_fast, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg.clone(), 0, 0);
    let (_, mut gro_ooo, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg, 0, 0);
    let meta_1000 = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(1000),
        ..RxPacketMetadata::default()
    };
    let mk_hdr = |seq: u32| {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        h
    };

    // Fill 1048B on both -> RCV.NXT = 2049, remaining window = 1000B (win_end = 3049).
    let fill = raw_seg(ip_of(t), mk_hdr(1001), &Options::default(), &vec![0x11; 1048]);
    rx_conn(&mut gro_fast, ip_of(t), 10, 0, &fill);
    rx_conn(&mut gro_ooo, ip_of(t), 10, 0, &fill);
    assert_eq!((gro_fast.receive_next().0, gro_fast.receive_window()), (2049, 1000));

    // Buffer an unrelated clean OOO segment `[2549..3049)` inside the window on `gro_ooo`
    // (forcing the OOO slow path in `account_accecn_gro_rx`).
    let ooo_seg = raw_seg(ip_of(t), mk_hdr(2549), &Options::default(), &vec![0x22; 500]);
    rx_conn(&mut gro_ooo, ip_of(t), 11, 0, &ooo_seg);
    assert_eq!(gro_ooo.accecn_counters().0, 5);

    // Deliver identical 2 x 1000B CE GRO aggregate `[2049..4049)` to both.
    let agg_raw = raw_seg(ip_of(t), mk_hdr(2049), &Options::default(), &vec![0x33; 2000]);
    let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
    gro_fast.input_with_metadata(12, 3, &agg_seg, meta_1000).unwrap();
    gro_ooo.input_with_metadata(12, 3, &agg_seg, meta_1000).unwrap();

    assert_eq!(gro_fast.accecn_counters().0, 6);
    assert_eq!(gro_fast.accecn_counters().2 .1, 1000);
    assert_eq!(
        gro_ooo.accecn_counters(),
        gro_fast.accecn_counters(),
        "unrelated buffered OOO overlap at window boundary MUST NOT alter CE count (got {:?} vs {:?})",
        gro_ooo.accecn_counters(),
        gro_fast.accecn_counters()
    );
}

#[test]
fn rfc9768_simultaneous_open_after_plain_syn_retry_preserves_synack_sent() {
    // Regression [Astra R5 P2 static #5]: on simultaneous open after a local plain `(0,0,0)` SYN
    // retry, Host A transmits a `(0,0,0)` fallback SYN-ACK in `ServerSynRcvd` and MUST preserve
    // `synack_sent = true` so receiving peer's crossing SYN-ACK arms `sim_open_synack_ack_pending`
    // and peer's subsequent Table 3/4 handshake ACK decodes accurately (0b010 -> s_cep=5,
    // 0b110 -> s_cep=6 + cut, 0b000 -> Table 4 Note 1 fallback).
    let t = tuple();
    for (peer_ack_ace, expected_s_cep, expected_bleached, expect_cwnd_cut) in [
        (0b010u8, 5u64, false, false),
        (0b110u8, 6u64, true, true),
        (0b000u8, 5u64, true, false),
    ] {
        let mut a = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn1, _) = tx_conn(&mut a, 1).unwrap();
        assert_eq!(wire::parse(ip_of(t), &syn1).unwrap().header.ace(), 0b111);

        // SYN RTO #1 fires -> 1st retransmitted SYN keeps (1,1,1) with same ISN (§3.1.4.1).
        let dl1 = a.next_deadline().unwrap();
        a.timeout(dl1).unwrap();
        let (syn1_retx, _) = tx_conn(&mut a, dl1).unwrap();
        assert_eq!(wire::parse(ip_of(t), &syn1_retx).unwrap().header.ace(), 0b111);

        // SYN RTO #2 fires -> Host A emits plain `(0,0,0)` SYN retry (`ecn_sent_plain = true`).
        let dl = a.next_deadline().unwrap();
        a.timeout(dl).unwrap();
        let (syn2, _) = tx_conn(&mut a, dl).unwrap();
        assert_eq!(wire::parse(ip_of(t), &syn2).unwrap().header.ace(), 0b000);

        // Crossing AccECN SYN from peer B arrives -> simultaneous open enters `SynReceived`.
        let mut syn_b_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
        };
        syn_b_h.set_ace(0b111);
        let syn_b = raw_seg(ip_of(reverse(t)), syn_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), dl + 1, 0, &syn_b);
        assert_eq!(a.state(), crate::State::SynReceived);
        assert!(a.is_accecn());

        // Host A sends its SYN-ACK (`ACE = 0b000` after plain SYN retry) -> MUST record `synack_sent = true`!
        let (sa_a, _) = tx_conn(&mut a, dl + 1).unwrap();
        let sa_a_seg = wire::parse(ip_of(t), &sa_a).unwrap();
        assert_eq!(sa_a_seg.header.flags & (SYN | ACK), SYN | ACK);
        assert_eq!(sa_a_seg.header.ace(), 0b000);

        // Crossing AccECN SYN-ACK from peer B arrives -> Host A enters `Established` and MUST arm
        // `sim_open_synack_ack_pending = true`!
        let mut sa_b_h = Header { sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ..syn_b_h };
        sa_b_h.set_ace(0b010);
        let sa_b = raw_seg(ip_of(reverse(t)), sa_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), dl + 2, 0, &sa_b);
        assert_eq!(a.state(), crate::State::Established);
        let _ack_a = tx_conn(&mut a, dl + 2).unwrap();

        // Peer B's pure handshake ACK of Host A's SYN-ACK arrives carrying `peer_ack_ace`!
        let cwnd_before = a.transport_info().cwnd;
        let mut hs_ack_h = Header { sequence: 5001, acknowledgment: 1001, flags: ACK, ..syn_b_h };
        hs_ack_h.set_ace(peer_ack_ace);
        let hs_ack = raw_seg(ip_of(reverse(t)), hs_ack_h, &Options::default(), &[]);
        rx_conn(&mut a, ip_of(reverse(t)), dl + 3, 0, &hs_ack);

        assert_eq!(
            a.accecn_counters().1, expected_s_cep,
            "peer_ack_ace={peer_ack_ace:#05b}: simultaneous open after plain SYN retry must decode Table 4 accurately"
        );
        assert_eq!(
            a.accecn_bleached(), expected_bleached,
            "peer_ack_ace={peer_ack_ace:#05b}: bleached flag mismatch"
        );
        if !expect_cwnd_cut {
            assert_eq!(a.transport_info().cwnd, cwnd_before);
        }
        // Subsequent established ACK carrying `(expected_s_cep & 7)` MUST produce 0 spurious marks
        // (and for `0b000`, `s_cep` stays disabled at 5 even on non-matching established ACE).
        a.write(b"post-sim").unwrap();
        let (_, post_ecn) = tx_conn(&mut a, dl + 4).unwrap();
        assert_eq!(post_ecn, 0, "after plain SYN retry outgoing data stays Not-ECT");
        let mut est_h = Header { sequence: 5001, acknowledgment: 1009, flags: ACK, ..syn_b_h };
        est_h.set_ace(if peer_ack_ace == 0b000 { 7 } else { (expected_s_cep & 7) as u8 });
        let est_ack = raw_seg(ip_of(reverse(t)), est_h, &Options::default(), &[]);
        rx_conn(&mut a, ip_of(reverse(t)), dl + 5, 0, &est_ack);
        assert_eq!(a.accecn_counters().1, expected_s_cep);
    }
}

#[test]
fn rfc9768_r6_1_clean_optionless_inferred_wrap_settled_by_ee0b_no_cascading_cuts() {
    // Regression [Astra R6 P1 #1]: Reno, IW10, MSS 1000, ABE off, initial s_cep = r_cep = 5.
    // 8 clean full MSS segments lose all ACKs; reverse data carries optionless cum ACK 9001
    // (ACE=5) -> conservative RFC 9768 wrap inference advances s_cep 5 -> 13 (cwnd 10000 -> 4000).
    // Next 4 clean segments return normal EE0B ACKs (9001, 10001, 11001, 12001): cumulative EE0B
    // catches up (`cum_opt_clean >= cum_ect_min`), so s_cep MUST stay 13 and cwnd MUST NOT shrink!
    let t = tuple();
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Iw10,
        abe: false,
        timestamps: false,
        ..accecn_cfg()
    };
    let (mut cli, mut srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
    assert_eq!((cli.accecn_counters().1, srv.accecn_counters().0), (5, 5));
    assert_eq!(cli.transport_info().cwnd, 10_000);

    // Send 8 clean 1000B ECT(0) segments (1001..9001); deliver all 8 clean to srv, drop all ACKs.
    cli.write(&vec![0x11; 8_000]).unwrap();
    let mut ts = 10u64;
    for _ in 0..8 {
        let (seg, ecn) = tx_conn(&mut cli, ts).unwrap();
        assert_eq!(ecn, 2);
        rx_conn(&mut srv, ip_of(t), ts, 2, &seg);
        let _dropped_ack = tx_conn(&mut srv, ts);
        ts += 1;
    }
    assert_eq!(srv.accecn_counters().0, 5);

    // Real reverse data segment from srv carries optionless cum ACK 9001 (ACE=5).
    srv.write(b"rev-payload").unwrap();
    let (rev_pkt, _) = tx_conn(&mut srv, ts).unwrap();
    let rev_seg = wire::parse(ip_of(reverse(t)), &rev_pkt).unwrap();
    assert_eq!((rev_seg.header.acknowledgment, rev_seg.header.ace()), (9001, 5));
    assert!(rev_seg.options.accecn.is_none());
    rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 2, &rev_pkt);
    assert_eq!(cli.accecn_counters().1, 13, "optionless 8-seg cum ACK infers conservative +8 wrap");
    let cwnd_after_inferred = cli.transport_info().cwnd;
    assert_eq!(cwnd_after_inferred, 4_000);

    // Drain client's ACK of server's reverse data so srv stays in sync.
    if let Some((cli_ack, _)) = tx_conn(&mut cli, ts + 2) {
        rx_conn(&mut srv, ip_of(t), ts + 2, 0, &cli_ack);
    }

    // Next 4 clean segments return normal EE0B ACKs: 10001 (EE0B=9001), 11001 (EE0B=10001),
    // 12001 (EE0B=11001), 13001 (EE0B=12001). s_cep MUST stay 13 and cwnd MUST NOT shrink!
    ts += 10;
    for step in 0..4u32 {
        cli.write(&vec![0x22; 1_000]).unwrap();
        let (seg, ecn) = tx_conn(&mut cli, ts).unwrap();
        assert_eq!(ecn, 2);
        rx_conn(&mut srv, ip_of(t), ts, 2, &seg);
        let (ack, _) = tx_conn(&mut srv, ts).unwrap();
        let ack_seg = wire::parse(ip_of(reverse(t)), &ack).unwrap();
        assert_eq!(ack_seg.header.acknowledgment, 10_001 + step * 1_000);
        assert_eq!(ack_seg.header.ace(), 5);
        assert_eq!(
            ack_seg.options.accecn.and_then(|o| o.ee0b()),
            Some(9_001 + step * 1_000)
        );
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &ack);
        assert_eq!(
            cli.accecn_counters().1,
            13,
            "step {step}: cumulative EE0B catchup MUST NOT cascade spurious +8 CE wraps"
        );
        assert!(
            cli.transport_info().cwnd >= cwnd_after_inferred,
            "step {step}: cwnd MUST NOT shrink below {cwnd_after_inferred} (got {})",
            cli.transport_info().cwnd
        );
        ts += 2;
    }
}

#[test]
fn rfc9768_r6_2_not_ect_rto_then_two_clean_ooo_segments_non_sack_no_fake_ce() {
    // Regression [Astra R6 P1 #2]: non-SACK, MSS 1000: 1 original ECT(0) seg lost, delivered via
    // Not-ECT RTO (ACK 2001, ACE=5, no option); then 2 clean 1000B segs sent, seg 2 arrives first
    // (ACK 2001, ACE=5, EE0B=1001), then seg 1 arrives (ACK 4001, ACE=5, EE0B=2001).
    // Must stay s_cep == 5 and cwnd == 2000 (NOT wrap +8 to 13 and cut cwnd to 1000!).
    let t = tuple();
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: false,
        timestamps: false,
        ..accecn_cfg()
    };
    let (mut cli, mut srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);

    // 1. Original 1000B ECT(0) seg lost -> RTO retransmits as Not-ECT -> optionless ACK 2001.
    cli.write(&vec![0x11; 1_000]).unwrap();
    let (_lost, ecn0) = tx_conn(&mut cli, 10).unwrap();
    assert_eq!(ecn0, 2);
    let dl = cli.next_deadline().unwrap();
    cli.timeout(dl).unwrap();
    let (retx0, retx_ecn) = tx_conn(&mut cli, dl).unwrap();
    assert_eq!(retx_ecn, 0, "RTO retransmit must be Not-ECT");
    rx_conn(&mut srv, ip_of(t), dl + 1, 0, &retx0);
    let (ack_rto, _) = tx_conn(&mut srv, dl + 1).unwrap();
    let ack_rto_seg = wire::parse(ip_of(reverse(t)), &ack_rto).unwrap();
    assert_eq!((ack_rto_seg.header.acknowledgment, ack_rto_seg.header.ace()), (2001, 5));
    assert!(ack_rto_seg.options.accecn.is_none());
    rx_conn(&mut cli, ip_of(reverse(t)), dl + 2, 0, &ack_rto);
    assert_eq!(cli.accecn_counters().1, 5);
    assert_eq!(cli.transport_info().cwnd, 2_000);

    // 2. Send 2 clean 1000B ECT(0) segments: seg1 (2001..3001), seg2 (3001..4001).
    let ts = dl + 10;
    cli.write(&vec![0x22; 2_000]).unwrap();
    let (seg1, ecn1) = tx_conn(&mut cli, ts).unwrap();
    let (seg2, ecn2) = tx_conn(&mut cli, ts + 1).unwrap();
    assert_eq!((ecn1, ecn2), (2, 2));

    // Deliver seg2 FIRST (clean OOO) -> ACK 2001 (ACE=5, EE0B=1001).
    rx_conn(&mut srv, ip_of(t), ts + 2, 2, &seg2);
    let (dupack, _) = tx_conn(&mut srv, ts + 2).unwrap();
    let dup_seg = wire::parse(ip_of(reverse(t)), &dupack).unwrap();
    assert_eq!((dup_seg.header.acknowledgment, dup_seg.header.ace()), (2001, 5));
    assert_eq!(dup_seg.options.accecn.and_then(|o| o.ee0b()), Some(1001));
    rx_conn(&mut cli, ip_of(reverse(t)), ts + 3, 0, &dupack);
    assert_eq!(cli.accecn_counters().1, 5);

    // Deliver seg1 NEXT (clean in-order) -> cum ACK 4001 (ACE=5, EE0B=2001).
    rx_conn(&mut srv, ip_of(t), ts + 4, 2, &seg1);
    let (cum_ack, _) = tx_conn(&mut srv, ts + 4).unwrap();
    let cum_seg = wire::parse(ip_of(reverse(t)), &cum_ack).unwrap();
    assert_eq!((cum_seg.header.acknowledgment, cum_seg.header.ace()), (4001, 5));
    assert_eq!(cum_seg.options.accecn.and_then(|o| o.ee0b()), Some(2001));
    rx_conn(&mut cli, ip_of(reverse(t)), ts + 5, 0, &cum_ack);

    assert_eq!(
        cli.accecn_counters().1,
        5,
        "Not-ECT RTO followed by 2 clean OOO segments MUST NOT fabricate +8 CE wrap"
    );
    assert!(
        cli.transport_info().cwnd >= 2_000,
        "clean cum ACK MUST NOT reduce cwnd below 2000 (got {})",
        cli.transport_info().cwnd
    );
}

#[test]
fn rfc9768_r6_4_order1_eceb_900_then_clean_ee0b_no_fake_ce_wrap() {
    // Regression [Astra R6 P2 #4]: Order 1 2-field option (EE1B + ECEB, NO EE0B) reconciling CE
    // bytes followed by a clean 1000B segment (1-field EE0B=1001) MUST NOT fabricate a fake +8
    // CE wrap on either full-MSS (`ECEB=9000` -> `14 -> 14`) or sub-MSS (`ECEB=900` -> `6 -> 6`
    // under RFC 9768 §3.2.2.5.2 SMSS bound)!
    let t = tuple();
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        timestamps: false,
        ..accecn_cfg()
    };
    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[])
    };

    for (seg_len, exp_s_cep) in [(1000usize, 14u64), (100usize, 6u64)] {
        let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg.clone(), 0, 0);
        let mut ts = 10u64;
        let base = 1001u32;

        // 1. 8 x seg_len CE -> optionless cum ACK (ACE=5).
        for _ in 0..8 {
            cli.write(&vec![0x11; seg_len]).unwrap();
            assert_eq!(tx_conn(&mut cli, ts).unwrap().1, 2);
            ts += 1;
        }
        rx_conn(&mut cli, ip_of(reverse(t)), ts, 0, &mk_ack(base + (8 * seg_len) as u32, 5, None));
        assert_eq!(cli.accecn_counters().1, if seg_len == 1000 { 13 } else { 5 });

        // 2. 1 x seg_len CE -> Order 1 2-field option (EE1B=1, ECEB=9*seg_len, NO EE0B, ACE=6).
        ts += 5;
        cli.write(&vec![0x22; seg_len]).unwrap();
        assert_eq!(tx_conn(&mut cli, ts).unwrap().1, 2);
        let total_ceb = (9 * seg_len) as u32;
        let ord1 = AccEcnOption::new(AccEcnOrder::Order1, 2, 0, total_ceb, 1).unwrap();
        assert!(ord1.ee0b().is_none() && ord1.eceb() == Some(total_ceb));
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &mk_ack(base + total_ceb, 6, Some(ord1)));
        assert_eq!(cli.accecn_counters().1, exp_s_cep);
        let cwnd_after_ce = cli.transport_info().cwnd;
        assert!(cwnd_after_ce >= 2_000);

        // 3. 1 x 1000B clean -> 1-field EE0B=1001 (ACE=6) -> MUST stay exp_s_cep and keep cwnd!
        ts += 5;
        cli.write(&vec![0x33; 1_000]).unwrap();
        assert_eq!(tx_conn(&mut cli, ts).unwrap().1, 2);
        let ee0b_opt = AccEcnOption::new(AccEcnOrder::Order0, 1, 1001, 0, 0);
        rx_conn(&mut cli, ip_of(reverse(t)), ts + 1, 0, &mk_ack(base + total_ceb + 1000, 6, ee0b_opt));
        assert_eq!(
            cli.accecn_counters().1,
            exp_s_cep,
            "seg_len={seg_len}: clean EE0B=1001 after Order 1 ECEB MUST NOT fabricate +8 CE"
        );
        assert!(
            cli.transport_info().cwnd >= cwnd_after_ce,
            "seg_len={seg_len}: clean segment after Order 1 ECEB MUST NOT reduce cwnd ({} < {cwnd_after_ce})",
            cli.transport_info().cwnd
        );
    }
}

#[test]
fn rfc9768_r6_5_synack_rto_then_5_ce_segs_last_ack_matching_hs_ace_not_suppressed() {
    // Regression [Astra R6 P1 #5]: SYN-ACK RTO retransmits SYN-ACK; handshake completes;
    // server sends 5 CE-marked segments (ACE: 6, 7, 0, 1, 2); only the 5th cum ACK (ACE=2,
    // matching hs_third_ack_ace 0b010) arrives. Server MUST decode all 5 real CE marks
    // (`s_cep == 10`) and reduce cwnd (NOT skip it because of leftover `synack_retx_pending > 0`)!
    let t = tuple();
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Iw10,
        timestamps: false,
        ..accecn_cfg()
    };

    let mut cli = Connection::active(t, cfg.clone(), 1000, 1).unwrap();
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

    let mut srv = Connection::passive_with_tc(reverse(t), cfg, 5000, 2, &syn_seg, 0).unwrap();
    // Initial SYN-ACK #1 is lost!
    let (_synack1_lost, _) = tx_conn(&mut srv, 2).unwrap();

    // SYN-ACK RTO fires -> server retransmits SYN-ACK #2!
    let dl = srv.next_deadline().unwrap();
    srv.timeout(dl).unwrap();
    let (synack2, _) = tx_conn(&mut srv, dl).unwrap();

    // Client receives SYN-ACK #2 and completes handshake with 3rd-leg ACK (ACE = 0b010).
    rx_conn(&mut cli, ip_of(reverse(t)), dl + 1, 0, &synack2);
    let (ack3, _) = tx_conn(&mut cli, dl + 1).unwrap();
    assert_eq!(wire::parse(ip_of(t), &ack3).unwrap().header.ace(), 0b010);
    rx_conn(&mut srv, ip_of(t), dl + 2, 0, &ack3);
    assert_eq!(srv.state(), crate::State::Established);
    assert_eq!((cli.accecn_counters().0, srv.accecn_counters().1), (5, 5));
    assert_eq!(srv.transport_info().cwnd, 10_000);

    // Server sends 5 x 1000B ECT(0) segments; all 5 arrive CE-marked (r_cep: 5 -> 10, ACE=2);
    // ACKs 1..4 lost, ONLY the 5th optionless cum ACK (ACE=2 == hs_third_ack_ace) arrives!
    let mut ts = dl + 10;
    srv.write(&vec![0xaa; 5_000]).unwrap();
    let mut last_ack = Vec::new();
    for _ in 0..5 {
        let (seg, ecn) = tx_conn(&mut srv, ts).unwrap();
        assert_eq!(ecn, 2);
        rx_conn(&mut cli, ip_of(reverse(t)), ts, 3, &seg);
        if let Some((a, _)) = tx_conn(&mut cli, ts) {
            last_ack = a;
        }
        ts += 1;
    }
    assert_eq!(cli.accecn_counters().0, 10);
    let last_h = wire::parse(ip_of(t), &last_ack).unwrap().header;
    assert_eq!(last_h.ace(), 2);
    let optless_ack5 = raw_seg(ip_of(t), last_h, &Options::default(), &[]);

    rx_conn(&mut srv, ip_of(t), ts + 1, 0, &optless_ack5);
    assert_eq!(
        srv.accecn_counters().1,
        10,
        "SYN-ACK RTO MUST NOT leave synack_retx_pending eating 5 real CE marks"
    );
    assert!(
        srv.transport_info().cwnd < 10_000,
        "5 real CE marks MUST cut cwnd (got {})",
        srv.transport_info().cwnd
    );
}

#[test]
fn rfc9768_r6_6_tfo_4_early_ce_then_1_new_ce_not_suppressed_by_est_ce_impossible() {
    // Regression [Astra R6 P1 #6]: Client receives 4 CE-marked TFO early responses before 3rd-leg
    // ACK; ACK with ECEB=4000 is lost; duplicate SYN-ACK causes optionless handshake ACK; server
    // establishes and sends 1 more CE seg. Total ECT segs sent (4 early + 1 new = 5 >= 5) MUST
    // allow decoding all 5 real CE marks (`s_cep == r_cep == 10`, cwnd cuts)!
    let t = tuple();
    let cli_cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        timestamps: false,
        ..accecn_cfg()
    };
    let srv_cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        fast_open_early_response: true,
        timestamps: false,
        ..accecn_cfg()
    };

    let mut cli = Connection::active(t, cli_cfg, 1000, 1).unwrap();
    cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap();
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

    let mut srv = Connection::passive_with_receive(
        reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
        crate::rx_timestamp::RxTimestamps::default(),
        crate::RxPacketTimestamps::default(),
    ).unwrap();
    srv.passive_fast_open(None, true);
    let (synack, _) = tx_conn(&mut srv, 2).unwrap();

    // Server sends 4 x 1000B early TFO responses (ECT(0)).
    srv.write(&vec![0xbb; 4_000]).unwrap();
    let mut early = Vec::new();
    for k in 0..4u64 {
        let (seg, ecn) = tx_conn(&mut srv, 3 + k).unwrap();
        assert_eq!(ecn, 2);
        early.push(seg);
    }

    // Client receives SYN-ACK and all 4 early TFO responses CE-marked (`r_cep = 9, r_ceb = 4000`),
    // emitting 3rd-leg ACK with ECEB=4000 -> LOST!
    rx_conn(&mut cli, ip_of(reverse(t)), 10, 0, &synack);
    for (k, seg) in early.iter().enumerate() {
        rx_conn(&mut cli, ip_of(reverse(t)), 11 + k as u64, 3, seg);
    }
    let (lost_ack_with_eceb, _) = tx_conn(&mut cli, 15).unwrap();
    assert_eq!(
        wire::parse(ip_of(t), &lost_ack_with_eceb)
            .unwrap()
            .options
            .accecn
            .and_then(|o| o.eceb()),
        Some(4_000)
    );
    assert_eq!(cli.accecn_counters().0, 9);

    // Duplicate SYN-ACK arrives at client -> client emits optionless handshake ACK (ACE=0b010)
    // and disables outgoing options (`tx_opt_disabled = true`).
    rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &synack);
    let (optless_hs_ack, _) = tx_conn(&mut cli, 20).unwrap();
    let hs_seg = wire::parse(ip_of(t), &optless_hs_ack).unwrap();
    assert_eq!((hs_seg.header.acknowledgment, hs_seg.header.ace()), (9001, 0b010));
    assert!(hs_seg.options.accecn.is_none());

    // Server receives optionless handshake ACK -> establishes (s_cep = 5).
    rx_conn(&mut srv, ip_of(t), 21, 0, &optless_hs_ack);
    assert_eq!(srv.state(), crate::State::Established);
    assert_eq!(srv.accecn_counters().1, 5);
    let cwnd_before = srv.transport_info().cwnd;

    // Server sends 1 more 1000B ECT(0) segment -> arrives CE-marked (`r_cep = 10`, ACE = 2, no opt).
    srv.write(&vec![0xcc; 1_000]).unwrap();
    let (seg5, ecn5) = tx_conn(&mut srv, 25).unwrap();
    assert_eq!(ecn5, 2);
    rx_conn(&mut cli, ip_of(reverse(t)), 26, 3, &seg5);
    assert_eq!(cli.accecn_counters().0, 10);
    let (ack5, _) = tx_conn(&mut cli, 26).unwrap();
    let ack5_seg = wire::parse(ip_of(t), &ack5).unwrap();
    assert_eq!((ack5_seg.header.acknowledgment, ack5_seg.header.ace()), (10_001, 2));
    assert!(ack5_seg.options.accecn.is_none());

    rx_conn(&mut srv, ip_of(t), 27, 0, &ack5);
    assert_eq!(
        srv.accecn_counters().1,
        10,
        "4 TFO early + 1 post-HS CE seg MUST be decoded (`s_cep == r_cep == 10`, not suppressed as impossible)"
    );
    assert!(
        srv.transport_info().cwnd < cwnd_before,
        "5 real CE marks MUST reduce cwnd ({} vs {cwnd_before})",
        srv.transport_info().cwnd
    );
}

#[test]
fn rfc9768_r6_8_duplicate_third_leg_ack_preserves_tfo_ce_unreconciled() {
    // Regression [Astra R6 P2 #8]: CE SYN-ACK + CE early TFO response (`r_cep = 7`, server records
    // `s_cep = 6`, `tfo_ce_unreconciled = 1`, `cwnd: 4000 -> 2000`); duplicate identical 3rd-leg
    // ACK arrives -> MUST short-circuit before mutating `tfo_ce_unreconciled`, so the next clean
    // EE0B ACK reconciles `s_cep: 6 -> 7` WITHOUT triggering a 2nd cwnd cut (`4000 -> 2000 -> 2000`)!
    let t = tuple();
    let cli_cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Rfc5681,
        timestamps: false,
        ..accecn_cfg()
    };
    let srv_cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Rfc5681,
        fast_open_early_response: true,
        timestamps: false,
        ..accecn_cfg()
    };

    let mut cli = Connection::active(t, cli_cfg, 1000, 1).unwrap();
    cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap();
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

    let mut srv = Connection::passive_with_receive(
        reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
        crate::rx_timestamp::RxTimestamps::default(),
        crate::RxPacketTimestamps::default(),
    ).unwrap();
    srv.passive_fast_open(None, true);
    let (synack, _) = tx_conn(&mut srv, 2).unwrap();

    srv.write(&vec![0xee; 1_000]).unwrap();
    let (early_resp, early_ecn) = tx_conn(&mut srv, 3).unwrap();
    assert_eq!(early_ecn, 2);
    assert_eq!(srv.transport_info().cwnd, 4_000);

    // Client receives CE SYN-ACK (tc=3 -> r_cep=6) + CE early response (tc=3 -> r_cep=7, r_ceb=1000).
    rx_conn(&mut cli, ip_of(reverse(t)), 4, 3, &synack);
    rx_conn(&mut cli, ip_of(reverse(t)), 5, 3, &early_resp);
    assert_eq!(cli.accecn_counters().0, 7);
    let (ack3, _) = tx_conn(&mut cli, 5).unwrap();
    let ack3_seg = wire::parse(ip_of(t), &ack3).unwrap();
    assert_eq!((ack3_seg.header.acknowledgment, ack3_seg.header.ace()), (6001, 0b110));
    assert_eq!(ack3_seg.options.accecn.and_then(|o| o.eceb()), Some(1_000));

    // Original 3rd-leg ACK arrives -> s_cep = 6, cwnd cuts once 4000 -> 2000.
    rx_conn(&mut srv, ip_of(t), 6, 0, &ack3);
    assert_eq!(srv.state(), crate::State::Established);
    assert_eq!(srv.accecn_counters().1, 6);
    assert_eq!(srv.transport_info().cwnd, 2_000);

    // Duplicate identical 3rd-leg ACK arrives -> MUST NOT consume `tfo_ce_unreconciled`!
    rx_conn(&mut srv, ip_of(t), 7, 0, &ack3);
    assert_eq!(srv.accecn_counters().1, 6);
    assert_eq!(srv.transport_info().cwnd, 2_000);

    // Next clean 1000B segment -> client replies ACE=7, EE0B=1001 -> reconciles without 2nd cut!
    srv.write(&vec![0xdd; 1_000]).unwrap();
    let (post, post_ecn) = tx_conn(&mut srv, 10).unwrap();
    assert_eq!(post_ecn, 2);
    rx_conn(&mut cli, ip_of(reverse(t)), 11, 2, &post);
    let (post_ack, _) = tx_conn(&mut cli, 11).unwrap();
    let post_seg = wire::parse(ip_of(t), &post_ack).unwrap();
    assert_eq!((post_seg.header.acknowledgment, post_seg.header.ace()), (7001, 7));
    assert_eq!(post_seg.options.accecn.and_then(|o| o.ee0b()), Some(1_001));

    rx_conn(&mut srv, ip_of(t), 12, 0, &post_ack);
    assert_eq!(srv.accecn_counters().1, 7);
    assert!(
        srv.transport_info().cwnd >= 2_000,
        "duplicate 3rd-leg ACK MUST NOT cause a 2nd cwnd cut (got {})",
        srv.transport_info().cwnd
    );
}

#[test]
fn rfc9768_r6_18_permanently_discarded_zero_window_ack_clears_ack_nomem_on_read() {
    // Regression [Astra R6 P2 #18]: under rmem pressure, reserved zero-window ACK is permanently
    // discarded (`discard_unsubmitted`), then app clears rmem pressure and reads all 900B.
    // `ack_nomem` MUST NOT stay stuck true: next ACK MUST advertise window == 1500 and peer MUST
    // transmit immediately (not stall until persist probe)!
    let cli_cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };
    let srv_cfg = ConnectionConfig {
        timestamps: false,
        receive_capacity: 1500,
        receive_capacity_min: 1500,
        receive_capacity_max: 1500,
        ..accecn_cfg()
    };
    let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cli_cfg, srv_cfg);
    srv.enable_output_reservations().unwrap();

    // Induce rmem pressure on server.
    srv.config.max_buffer_bytes = srv.buffer_bytes() + srv.reserve_bytes();

    // Client sends 900B -> server admits into empty queue while latching `ack_nomem = true`.
    cli.write(cid, &[0x42; 900]).unwrap();
    let mut b = [0u8; 2048];
    let p_data = cli.poll_transmit(10, &mut b, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(11, p_data.ip, p_data.ecn, &b[..p_data.len]).unwrap();
    assert_eq!(srv.readable_bytes(sid), Ok(900));

    // Poll reserved zero-window ACK, then PERMANENTLY DISCARD it (`discard_unsubmitted`).
    let mut ack_buf = [0u8; 2048];
    let (poll1, att1) = srv.poll_reserved_transmit_for(12, sid, &mut ack_buf, 8).unwrap();
    let p1 = poll1.packet.expect("rmem pressure must schedule zero-window ACK");
    assert_eq!(wire::parse(p1.ip, &ack_buf[..p1.len]).unwrap().header.window, 0);
    assert!(
        srv.discard_unsubmitted(12, att1.unwrap(), None, crate::DropReason::NeighQueueFull)
            .unwrap()
    );

    // Clear memory pressure and read all 900B -> next ACK MUST advertise window == 1500!
    srv.config.max_buffer_bytes = usize::MAX;
    let mut out = [0u8; 900];
    assert_eq!(srv.read(sid, &mut out), Ok(900));
    assert_eq!(&out, &[0x42; 900]);

    let (poll2, att2) = srv.poll_reserved_transmit_for(13, sid, &mut ack_buf, 8).unwrap();
    let p2 = poll2
        .packet
        .expect("reading 900B after pressure clears must emit window-update ACK");
    let win_after = wire::parse(p2.ip, &ack_buf[..p2.len]).unwrap().header.window;
    assert_eq!(
        win_after, 1500,
        "permanently discarded zero-window ACK MUST NOT leave ack_nomem stuck advertising 0"
    );
    assert!(srv.accept_transmit(13, att2.unwrap()).unwrap());

    // Deliver window-1500 ACK to client -> client MUST transmit queued 1000B immediately!
    cli.input_with_traffic_class(14, p2.ip, p2.ecn, &ack_buf[..p2.len]).unwrap();
    cli.write(cid, &[0x99; 1000]).unwrap();
    let p_next = cli
        .poll_transmit(15, &mut b, 8)
        .unwrap()
        .packet
        .expect("peer must transmit immediately once window reopens to 1500");
    assert_eq!(wire::parse(p_next.ip, &b[..p_next.len]).unwrap().payload.len(), 1000);
}

#[test]
fn rfc9768_r6_19_time_wait_final_and_duplicate_acks_preserve_wire_ace() {
    // Regression [Astra R6 P2 #19]: both normal orderly close (before AND after `release()`, plus
    // duplicate FIN in `TimeWait`) AND simultaneous close (`Closing` -> `TimeWait` re-emitted FIN
    // ACK after `release()`) MUST preserve wire `ACE == 5` (NOT clear `ACE` to 0!).
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };

    // Subcase A: normal orderly close — final TimeWait ACK before release(), duplicate FIN ACK in
    // TimeWait before release(), AND final TimeWait ACK emitted after release().
    for release_before_final_ack in [false, true] {
        let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg.clone());
        let mut b = [0u8; 2048];

        // Client initiates active close (FinWait1) -> server receives FIN (CloseWait) & ACKs.
        cli.shutdown(cid).unwrap();
        let p_cfin = cli.poll_transmit(10, &mut b, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(11, p_cfin.ip, p_cfin.ecn, &b[..p_cfin.len]).unwrap();
        let p_sack = srv.poll_transmit(12, &mut b, 8).unwrap().packet.unwrap();
        cli.input_with_traffic_class(13, p_sack.ip, p_sack.ecn, &b[..p_sack.len]).unwrap();
        assert_eq!(cli.state(cid), Ok(crate::State::FinWait2));

        // Server initiates passive close (LastAck) -> client receives FIN -> enters TimeWait!
        srv.shutdown(sid).unwrap();
        let mut fin_buf = [0u8; 2048];
        let p_sfin = srv.poll_transmit(14, &mut fin_buf, 8).unwrap().packet.unwrap();
        cli.input_with_traffic_class(15, p_sfin.ip, p_sfin.ecn, &fin_buf[..p_sfin.len]).unwrap();
        assert_eq!(cli.state(cid), Ok(crate::State::TimeWait));

        if release_before_final_ack {
            cli.release(cid).unwrap();
        }
        let p_tw_ack = cli
            .poll_transmit(16, &mut b, 8)
            .unwrap()
            .packet
            .expect("TimeWait must emit final ACK of peer FIN");
        let tw_seg = wire::parse(p_tw_ack.ip, &b[..p_tw_ack.len]).unwrap();
        assert_eq!(
            tw_seg.header.ace(),
            5,
            "release_before_final_ack={release_before_final_ack}: orderly close TimeWait final ACK must preserve ACE==5"
        );

        if !release_before_final_ack {
            // Retransmitted peer FIN in TimeWait (before release) must also emit ACE == 5!
            cli.input_with_traffic_class(17, p_sfin.ip, p_sfin.ecn, &fin_buf[..p_sfin.len]).unwrap();
            let p_dup_ack = cli
                .poll_transmit(18, &mut b, 8)
                .unwrap()
                .packet
                .expect("duplicate FIN in TimeWait must emit ACK");
            let dup_seg = wire::parse(p_dup_ack.ip, &b[..p_dup_ack.len]).unwrap();
            assert_eq!(dup_seg.header.ace(), 5, "TimeWait duplicate FIN ACK must preserve ACE==5");
            cli.release(cid).unwrap();
        }
        assert_eq!(cli.time_wait_connections(), 1);
    }

    // Subcase B: simultaneous close (`Closing` -> discard FIN ACK -> `TimeWait` -> `release()` ->
    // re-emitted FIN ACK MUST preserve wire `ACE == 5`!).
    {
        let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg);
        srv.enable_output_reservations().unwrap();

        cli.shutdown(cid).unwrap();
        srv.shutdown(sid).unwrap();
        let mut b1 = [0u8; 2048];
        let mut b2 = [0u8; 2048];
        let p_cfin = cli.poll_transmit(10, &mut b1, 8).unwrap().packet.unwrap();
        let (poll_sfin, att_sfin) = srv.poll_reserved_transmit_for(10, sid, &mut b2, 8).unwrap();
        let p_sfin = poll_sfin.packet.unwrap();
        assert!(srv.accept_transmit(10, att_sfin.unwrap()).unwrap());

        srv.input_with_traffic_class(11, p_cfin.ip, p_cfin.ecn, &b1[..p_cfin.len]).unwrap();
        cli.input_with_traffic_class(11, p_sfin.ip, p_sfin.ecn, &b2[..p_sfin.len]).unwrap();
        assert_eq!(srv.state(sid), Ok(crate::State::Closing));

        let mut b_cli_ack = [0u8; 2048];
        let p_cli_ack = cli.poll_transmit(12, &mut b_cli_ack, 8).unwrap().packet.unwrap();

        let mut b_srv_ack = [0u8; 2048];
        let (poll_ack1, att_ack1) = srv.poll_reserved_transmit_for(12, sid, &mut b_srv_ack, 8).unwrap();
        let p_ack1 = poll_ack1.packet.unwrap();
        assert_eq!(wire::parse(p_ack1.ip, &b_srv_ack[..p_ack1.len]).unwrap().header.ace(), 5);
        assert!(
            srv.discard_unsubmitted(12, att_ack1.unwrap(), None, crate::DropReason::NeighQueueFull)
                .unwrap()
        );

        srv.input_with_traffic_class(13, p_cli_ack.ip, p_cli_ack.ecn, &b_cli_ack[..p_cli_ack.len])
            .unwrap();
        assert_eq!(srv.state(sid), Ok(crate::State::TimeWait));
        srv.release(sid).unwrap();

        let (poll_ack2, att_ack2) = srv.poll_reserved_transmit(14, &mut b_srv_ack, 8).unwrap();
        let p_ack2 = poll_ack2.packet.expect("TimeWait must re-emit FIN ACK after release");
        let seg2 = wire::parse(p_ack2.ip, &b_srv_ack[..p_ack2.len]).unwrap();
        assert_eq!(
            seg2.header.ace(),
            5,
            "simultaneous-close re-emitted TimeWait FIN ACK after release() MUST preserve ACE==5"
        );
        assert!(srv.accept_transmit(14, att_ack2.unwrap()).unwrap());
        assert_eq!(srv.time_wait_connections(), 1);
    }
}

#[test]
fn rfc9768_r6_20_gro_and_per_segment_match_at_exact_window_boundary() {
    // Regression [Astra R6 P2 #20]: `rcv_wnd = 1000`, receive two 1000B CE segments ->
    // GRO and per-segment RX MUST produce identical `(ACK, win, ACE, ECEB)` across:
    //   1. partially filled RX queue (`RCV.NXT = 2049, rcv_wnd = 1000`),
    //   2. with pre-buffered OOO overlap `[2549..3049)`,
    //   3. empty RX queue (`receive_capacity = 1000, RCV.NXT = 1001, rcv_wnd = 1000`),
    //   4. with an intervening ACK emitted between Seg 1 and Seg 2.
    let t = tuple();
    let meta_1000 = RxPacketMetadata {
        tcp_segment_size: core::num::NonZeroU16::new(1000),
        ..RxPacketMetadata::default()
    };
    let mk_hdr = |seq: u32| {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        h
    };
    let wire_tuple = |conn: &mut Connection, ts: u64| {
        let (ack, _) = tx_conn(conn, ts).expect("receiver must emit ACK");
        let s = wire::parse(ip_of(reverse(t)), &ack).unwrap();
        (
            s.header.acknowledgment,
            s.header.window,
            s.header.ace(),
            conn.accecn_counters().2 .1,
            s.options.accecn.and_then(|o| o.eceb()),
        )
    };

    // Subcases 1, 2, 4: receive_capacity = 2048, fill 1048B -> RCV.NXT = 2049, rcv_wnd = 1000.
    for (with_ooo_overlap, intervening_ack) in [(false, false), (true, false), (false, true)] {
        let srv_cfg = ConnectionConfig {
            timestamps: false,
            receive_capacity: 2048,
            receive_capacity_min: 2048,
            receive_capacity_max: 2048,
            ..accecn_cfg()
        };
        let (_, mut gro, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg.clone(), 0, 0);
        let (_, mut seg, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg, 0, 0);

        let fill = raw_seg(ip_of(t), mk_hdr(1001), &Options::default(), &vec![0x11; 1048]);
        rx_conn(&mut gro, ip_of(t), 10, 0, &fill);
        rx_conn(&mut seg, ip_of(t), 10, 0, &fill);
        let _ = tx_conn(&mut gro, 10);
        let _ = tx_conn(&mut seg, 10);
        assert_eq!((gro.receive_next().0, gro.receive_window()), (2049, 1000));

        if with_ooo_overlap {
            let ooo = raw_seg(ip_of(t), mk_hdr(2549), &Options::default(), &vec![0x22; 500]);
            rx_conn(&mut gro, ip_of(t), 11, 0, &ooo);
            rx_conn(&mut seg, ip_of(t), 11, 0, &ooo);
            let _ = tx_conn(&mut gro, 11);
            let _ = tx_conn(&mut seg, 11);
        }

        // GRO aggregate [2049..4049) (2 x 1000B CE).
        let agg_raw = raw_seg(ip_of(t), mk_hdr(2049), &Options::default(), &vec![0x33; 2000]);
        let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
        gro.input_with_metadata(12, 3, &agg_seg, meta_1000).unwrap();

        // Per-segment [2049..3049) then [3049..4049) (each 1000B CE).
        let s1 = raw_seg(ip_of(t), mk_hdr(2049), &Options::default(), &vec![0x33; 1000]);
        let s2 = raw_seg(ip_of(t), mk_hdr(3049), &Options::default(), &vec![0x33; 1000]);
        rx_conn(&mut seg, ip_of(t), 12, 3, &s1);
        if intervening_ack {
            let mid = wire_tuple(&mut seg, 12);
            assert_eq!((mid.0, mid.1, mid.2, mid.3, mid.4), (3049, 0, 6, 1000, Some(1000)));
        }
        rx_conn(&mut seg, ip_of(t), 13, 3, &s2);

        let gro_out = wire_tuple(&mut gro, 13);
        let seg_out = wire_tuple(&mut seg, 13);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters());
        assert_eq!(
            (gro_out.0, gro_out.1, gro_out.2, gro_out.3),
            (3049, 0, 6, 1000),
            "ooo={with_ooo_overlap} mid_ack={intervening_ack}: GRO must give (3049, 0, ACE=6, r_ceb=1000)"
        );
        assert_eq!(
            (seg_out.0, seg_out.1, seg_out.2, seg_out.3),
            (gro_out.0, gro_out.1, gro_out.2, gro_out.3),
            "ooo={with_ooo_overlap} mid_ack={intervening_ack}: per-segment must match GRO identically"
        );
        if !intervening_ack {
            assert_eq!(seg_out.4, Some(1000));
            assert_eq!(gro_out.4, Some(1000));
        }
    }

    // Subcase 3: empty RX queue (`receive_capacity = 1000, RCV.NXT = 1001, rcv_wnd = 1000`).
    {
        let srv_cfg = ConnectionConfig {
            timestamps: false,
            receive_capacity: 1000,
            receive_capacity_min: 1000,
            receive_capacity_max: 1000,
            ..accecn_cfg()
        };
        let (_, mut gro, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg.clone(), 0, 0);
        let (_, mut seg, _, _, _) = handshake_conns(accecn_cfg(), srv_cfg, 0, 0);
        assert_eq!((gro.receive_next().0, gro.receive_window()), (1001, 1000));

        let agg_raw = raw_seg(ip_of(t), mk_hdr(1001), &Options::default(), &vec![0x44; 2000]);
        let agg_seg = wire::parse(ip_of(t), &agg_raw).unwrap();
        gro.input_with_metadata(12, 3, &agg_seg, meta_1000).unwrap();

        let s1 = raw_seg(ip_of(t), mk_hdr(1001), &Options::default(), &vec![0x44; 1000]);
        let s2 = raw_seg(ip_of(t), mk_hdr(2001), &Options::default(), &vec![0x44; 1000]);
        rx_conn(&mut seg, ip_of(t), 12, 3, &s1);
        rx_conn(&mut seg, ip_of(t), 12, 3, &s2);

        let gro_out = wire_tuple(&mut gro, 12);
        let seg_out = wire_tuple(&mut seg, 12);
        assert_eq!(gro.accecn_counters(), seg.accecn_counters());
        assert_eq!(gro_out, (2001, 0, 6, 1000, Some(1000)));
        assert_eq!(seg_out, gro_out);
    }
}

#[test]
fn rfc9768_r6_21_discarded_fin_ack_bounded_same_tick_and_recovers_cleanly() {
    // Regression [Astra R6 P2 #21]: permanently discarding a pure FIN ACK via `discard_unsubmitted`
    // under sustained resource exhaustion MUST NOT immediately re-queue and spin on the exact same
    // timestamp, yet MUST re-emit cleanly once the deferred retry deadline fires (and keep
    // `TimeWait` from compacting prematurely on `release()` before the FIN ACK is delivered).
    let cfg = ConnectionConfig { timestamps: false, ..accecn_cfg() };

    for in_time_wait_with_release in [false, true] {
        let (mut cli, mut srv, cid, sid) = ep_pair_accecn(cfg.clone(), cfg.clone());
        srv.enable_output_reservations().unwrap();

        let mut b = [0u8; 2048];
        if in_time_wait_with_release {
            // Orderly close putting srv in TimeWait with pending final FIN ACK.
            srv.shutdown(sid).unwrap();
            let (poll_sfin, att_sfin) = srv.poll_reserved_transmit_for(10, sid, &mut b, 8).unwrap();
            let p_sfin = poll_sfin.packet.unwrap();
            assert!(srv.accept_transmit(10, att_sfin.unwrap()).unwrap());
            cli.input_with_traffic_class(11, p_sfin.ip, p_sfin.ecn, &b[..p_sfin.len]).unwrap();
            let p_cack = cli.poll_transmit(11, &mut b, 8).unwrap().packet.unwrap();
            srv.input_with_traffic_class(11, p_cack.ip, p_cack.ecn, &b[..p_cack.len]).unwrap();
            assert_eq!(srv.state(sid), Ok(crate::State::FinWait2));

            cli.shutdown(cid).unwrap();
            let p_cfin = cli.poll_transmit(12, &mut b, 8).unwrap().packet.unwrap();
            srv.input_with_traffic_class(12, p_cfin.ip, p_cfin.ecn, &b[..p_cfin.len]).unwrap();
            assert_eq!(srv.state(sid), Ok(crate::State::TimeWait));
        } else {
            // Peer closes first -> srv in CloseWait with pending pure FIN ACK.
            cli.shutdown(cid).unwrap();
            let p_cfin = cli.poll_transmit(12, &mut b, 8).unwrap().packet.unwrap();
            srv.input_with_traffic_class(12, p_cfin.ip, p_cfin.ecn, &b[..p_cfin.len]).unwrap();
            assert_eq!(srv.state(sid), Ok(crate::State::CloseWait));
        }

        // Poll pure FIN ACK at t = 12, then permanently discard it (`NeighQueueFull`).
        let mut ack_buf = [0u8; 2048];
        let (poll1, att1) = srv.poll_reserved_transmit_for(12, sid, &mut ack_buf, 8).unwrap();
        assert!(poll1.packet.is_some());
        assert!(
            srv.discard_unsubmitted(12, att1.unwrap(), None, crate::DropReason::NeighQueueFull)
                .unwrap()
        );

        if in_time_wait_with_release {
            // Releasing TimeWait while FIN ACK retry is deferred MUST NOT panic or compact early!
            srv.release(sid).unwrap();
            assert!(
                srv.connection_exists(sid),
                "released TimeWait with deferred FIN ACK must retain full slot until FIN ACK is sent"
            );
            assert_eq!(srv.time_wait_connections(), 1);
        }

        // Sustained exhaustion at exact same timestamp t = 12: polling again MUST return None!
        for _ in 0..8 {
            let (poll_again, _) = srv.poll_reserved_transmit(12, &mut ack_buf, 8).unwrap();
            assert!(
                poll_again.packet.is_none(),
                "tw={in_time_wait_with_release}: discarded FIN ACK MUST NOT spin on the exact same timestamp"
            );
        }

        // Deferred retry deadline MUST be strictly after t = 12 (`dl == 13`).
        let dl1 = srv.next_deadline().expect("deferred FIN ACK retry deadline must be armed");
        assert!(dl1 > 12, "retry deadline {dl1} must advance beyond discard timestamp 12");

        // Still exhausted at t = dl1: emits once, discard again, bounded to 1 poll on dl1!
        srv.on_timeout(dl1, 8).unwrap();
        let (poll2, att2) = srv.poll_reserved_transmit(dl1, &mut ack_buf, 8).unwrap();
        assert!(poll2.packet.is_some());
        assert!(
            srv.discard_unsubmitted(dl1, att2.unwrap(), None, crate::DropReason::NeighQueueFull)
                .unwrap()
        );
        assert!(srv.poll_reserved_transmit(dl1, &mut ack_buf, 8).unwrap().0.packet.is_none());

        // Next tick: resources recover -> FIN ACK emits cleanly with ACE == 5 and delivers to peer!
        let dl2 = srv.next_deadline().unwrap();
        assert!(dl2 > dl1);
        srv.on_timeout(dl2, 8).unwrap();
        let (poll3, att3) = srv.poll_reserved_transmit(dl2, &mut ack_buf, 8).unwrap();
        let p3 = poll3.packet.expect("recovered FIN ACK must be emitted at deferred deadline");
        let seg3 = wire::parse(p3.ip, &ack_buf[..p3.len]).unwrap();
        assert_eq!(seg3.header.ace(), 5);
        assert!(srv.accept_transmit(dl2, att3.unwrap()).unwrap());

        cli.input_with_traffic_class(dl2 + 1, p3.ip, p3.ecn, &ack_buf[..p3.len]).unwrap();
        if in_time_wait_with_release {
            assert_eq!(cli.state(cid), Ok(crate::State::Closed));
            assert!(
                !srv.connection_exists(sid),
                "released TimeWait slot must compact into time-wait record after FIN ACK is accepted"
            );
            assert_eq!(srv.time_wait_connections(), 1);
        } else {
            assert_eq!(cli.state(cid), Ok(crate::State::FinWait2));
        }
    }
}

#[test]
fn rfc9768_r7_8_same_ack_reordered_ee0b_only_feedback_ignored() {
    // Regression [Astra R7 #8]: same-ACK reordered `EE0B`-only feedback (`ACK 8001, ACE 5,
    // EE0B 7001`) arriving AFTER `ACK 8001, ACE 6, EE0B 7001, ECEB 1000` has no byte-counter
    // advancement and no ACK/SACK/window/TS progress. Unified `should_ignore_feedback` MUST
    // ignore it so `s_cep` stays `6` (NOT `13`) and Reno `cwnd` stays `4500`!
    let t = tuple();
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Iw10,
        sack: false,
        timestamps: false,
        ..accecn_cfg()
    };
    let mut cli = Connection::active(t, cfg.clone(), 0, 1).unwrap();
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
    let mut srv = Connection::passive_with_tc(reverse(t), cfg, 5000, 2, &syn_seg, 0).unwrap();
    let (synack, _) = tx_conn(&mut srv, 2).unwrap();
    rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &synack);
    let (ack3, _) = tx_conn(&mut cli, 3).unwrap();
    rx_conn(&mut srv, ip_of(t), 4, 0, &ack3);
    confirm_peer_established(&mut cli, 5001, 1);
    assert_eq!(cli.transport_info().cwnd, 10_000);

    // Send 9 x 1000B ECT(0) segments (`1..9001`, flight = 9000B).
    cli.write(&vec![0xaa; 9_000]).unwrap();
    for k in 0..9u64 {
        assert_eq!(tx_conn(&mut cli, 10 + k).unwrap().1, 2);
    }

    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[])
    };

    // Newer ACK arrives FIRST: `ACK 8001, ACE 6, EE0B 7001, ECEB 1000` -> s_cep = 6, cwnd = 4500.
    let newer_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 7001, 1000, 1);
    rx_conn(&mut cli, ip_of(reverse(t)), 25, 0, &mk_ack(8001, 6, newer_opt));
    assert_eq!(cli.accecn_counters().1, 6);
    assert_eq!(cli.transport_info().cwnd, 4_500);

    // Older reordered ACK arrives SECOND: `ACK 8001, ACE 5, EE0B 7001` (unchanged 1-field EE0B).
    // MUST be ignored: s_cep stays 6 (not +7 -> 13) and cwnd stays 4500!
    let older_opt = AccEcnOption::new(AccEcnOrder::Order0, 1, 7001, 0, 0);
    rx_conn(&mut cli, ip_of(reverse(t)), 26, 0, &mk_ack(8001, 5, older_opt));
    assert_eq!(
        cli.accecn_counters().1, 6,
        "reordered same-ACK EE0B-only feedback with unchanged counters MUST be ignored (not +7 -> 13)"
    );
    assert_eq!(
        cli.transport_info().cwnd, 4_500,
        "ignored reordered same-ACK feedback MUST preserve cwnd == 4500"
    );

    // Subsequent clean ACK beyond recovery (`ACK 9001, ACE 6, EE0B 8001`) MUST stay s_cep == 6
    // with no spurious second cwnd reduction!
    let final_opt = AccEcnOption::new(AccEcnOrder::Order0, 1, 8001, 0, 0);
    rx_conn(&mut cli, ip_of(reverse(t)), 30, 0, &mk_ack(9001, 6, final_opt));
    assert_eq!(cli.accecn_counters().1, 6);
    assert!(cli.transport_info().cwnd >= 4_500);
}

#[test]
fn rfc9768_r7_9_sub_mss_eceb_wrap_deterministic_smss_bound() {
    // Regression [Astra R7 #9]: lean Linux / RFC 9768 §3.2.2.5.2 SMSS bound is 100% deterministic:
    // - Row 1 (`100B CE` no ECEB + `8x100B CE` ECEB=900, MSS=1000, no unrelated clean seg)
    //   and Row 2 (same WITH unrelated 1000B clean seg) MUST behave IDENTICALLY (`s_cep == 6`)
    //   with zero dependence on unrelated in-flight clean segments.
    // - Row 3 (`100B CE` WITH ECEB=100, then `8x100B CE` WITH ECEB=900) MUST detect `+8` wrap
    //   (`s_cep == 14`, cuts `cwnd`) because `interval_cep == 0 < div_ceil(800, 1000) == 1`.
    // - Negative control (`100B CE` no ECEB + `100B clean` with delayed `ECEB=100, EE0B=101`)
    //   MUST stay `s_cep == 6` (zero phantom `+8`).
    let t = tuple();
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        timestamps: false,
        ..accecn_cfg()
    };
    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[])
    };

    // Row 1 (no unrelated clean segment) vs Row 2 (with unrelated 1000B clean segment): IDENTICAL!
    let mut row_results = [0u64; 2];
    for (idx, with_unrelated_clean) in [false, true].into_iter().enumerate() {
        let (mut cli, _srv, _, _, _) = handshake_conns(cfg.clone(), cfg.clone(), 0, 0);
        let base = 1001u32;
        cli.write(&[0x11; 100]).unwrap();
        assert_eq!(tx_conn(&mut cli, 10).unwrap().1, 2);
        let mut ack_edge = base + 100;
        let mut e0b = 1u32;
        if with_unrelated_clean {
            cli.write(&vec![0x22; 1_000]).unwrap();
            assert_eq!(tx_conn(&mut cli, 11).unwrap().1, 2);
            ack_edge += 1_000;
            e0b += 1_000;
        }
        // ACK 1: ACE = 6 (+1 CE), NO ECEB (either optionless for Row 1 or 1-field EE0B for Row 2).
        let ack1_opt = if with_unrelated_clean {
            AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0)
        } else {
            None
        };
        rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &mk_ack(ack_edge, 6, ack1_opt));
        assert_eq!(cli.accecn_counters().1, 6);

        // 8 x 100B CE -> ACK 2 arrives with ACE = 6 (wrapped +8) and first ECEB = 900.
        for k in 0..8u64 {
            cli.write(&[0xee; 100]).unwrap();
            assert_eq!(tx_conn(&mut cli, 30 + k).unwrap().1, 2);
        }
        ack_edge += 800;
        let opt2 = AccEcnOption::new(AccEcnOrder::Order0, 3, e0b, 900, 1);
        rx_conn(&mut cli, ip_of(reverse(t)), 50, 0, &mk_ack(ack_edge, 6, opt2));
        row_results[idx] = cli.accecn_counters().1;
    }
    assert_eq!(row_results[0], 6, "Row 1 follows standard RFC 9768 §3.2.2.5.2 SMSS bound (div_ceil(900, 1000) == 1)");
    assert_eq!(
        row_results[0], row_results[1],
        "Row 1 and Row 2 MUST be 100% deterministic and identical regardless of unrelated clean segments"
    );

    // Row 3: ACK 1 carries ECEB=100 (`s_cep = 6, s_cep_at_ceb = 6`), then 8 x 100B CE carries
    // ECEB=900 (`d_ceb = 800`, `interval_cep = 0 < div_ceil(800, 1000) = 1`) -> MUST detect +8 (`14`)!
    {
        let (mut cli, _srv, _, _, _) = handshake_conns(cfg.clone(), cfg.clone(), 0, 0);
        let base = 1001u32;
        cli.write(&[0x11; 100]).unwrap();
        assert_eq!(tx_conn(&mut cli, 10).unwrap().1, 2);
        let opt1 = AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 100, 1);
        rx_conn(&mut cli, ip_of(reverse(t)), 15, 0, &mk_ack(base + 100, 6, opt1));
        assert_eq!(cli.accecn_counters().1, 6);
        let cwnd_after_first = cli.transport_info().cwnd;

        for k in 0..8u64 {
            cli.write(&[0xee; 100]).unwrap();
            assert_eq!(tx_conn(&mut cli, 25 + k).unwrap().1, 2);
        }
        let opt2 = AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 900, 1);
        rx_conn(&mut cli, ip_of(reverse(t)), 40, 0, &mk_ack(base + 900, 6, opt2));
        assert_eq!(
            cli.accecn_counters().1, 14,
            "Row 3 (ECEB=100 -> ECEB=900 with ACE unchanged) MUST detect +8 CE wrap (6 -> 14)"
        );
        assert!(
            cli.transport_info().cwnd < cwnd_after_first,
            "Row 3 detected +8 CE wrap MUST reduce cwnd ({} vs {cwnd_after_first})",
            cli.transport_info().cwnd
        );
    }

    // Negative control: 100B CE ACE-only (s_cep 5->6) + 100B clean with delayed ECEB=100 -> stays 6.
    {
        let (mut cli, _srv, _, _, _) = handshake_conns(cfg.clone(), cfg, 0, 0);
        let base = 1001u32;
        cli.write(&[0x33; 100]).unwrap();
        let _ = tx_conn(&mut cli, 10).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), 15, 0, &mk_ack(base + 100, 6, None));
        assert_eq!(cli.accecn_counters().1, 6);
        cli.write(&[0x44; 100]).unwrap();
        let _ = tx_conn(&mut cli, 20).unwrap();
        let opt2 = AccEcnOption::new(AccEcnOrder::Order0, 3, 101, 100, 1);
        rx_conn(&mut cli, ip_of(reverse(t)), 25, 0, &mk_ack(base + 200, 6, opt2));
        assert_eq!(cli.accecn_counters().1, 6, "delayed ECEB=100 must NOT add phantom +8");
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
//= type=test
//# If SACK is implemented
//# with AccECN, Duplicate Selective Acknowledgement (D-SACK) [RFC2883]
//# MUST also be implemented.

#[test]
fn rfc9768_r7_10_mis_timeout_not_ect_retx_delayed_eceb_no_phantom_wrap() {
    // Regression [Astra R7 #10]: mis-timeout + Not-ECT retx of S0 (`ACK 2001, ACE 5, no opt`),
    // followed by 1000B CE S1 + 100B clean S2 (`ACK 3101, ACE 6, EE0B 1101` — original ECT(0) S0
    // + S2 clean, no ECEB), followed by 1000B clean S3 + delayed `ECEB=1000` (`ACK 4101, ACE 6,
    // EE0B 2101, ECEB 1000`). MUST stay exact `s_cep == 6` and preserve Reno `cwnd == 2000`
    // (NOT fabricate a phantom +8 CE wrap to 14 and crush cwnd to 1000)!
    let t = tuple();
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Rfc5681,
        timestamps: false,
        ..accecn_cfg()
    };
    let (mut cli, _srv, _, _, _) = handshake_conns(cfg.clone(), cfg, 0, 0);
    assert_eq!(cli.transport_info().cwnd, 4_000);

    // Send S0 [1001..2001) (1000B), S1 [2001..3001) (1000B), S2 [3001..3101) (100B), S3 [3101..4101) (1000B).
    cli.write(&vec![0x11; 1_000]).unwrap();
    assert_eq!(tx_conn(&mut cli, 10).unwrap().1, 2);
    cli.write(&vec![0x22; 1_000]).unwrap();
    assert_eq!(tx_conn(&mut cli, 11).unwrap().1, 2);
    cli.write(&[0x33; 100]).unwrap();
    assert_eq!(tx_conn(&mut cli, 12).unwrap().1, 2);
    cli.write(&vec![0x44; 1_000]).unwrap();
    assert_eq!(tx_conn(&mut cli, 13).unwrap().1, 2);

    // Mis-timeout: RTO fires and retransmits S0 [1001..2001) as Not-ECT (recording tx_not_ect).
    let dl = cli.next_deadline().unwrap();
    cli.timeout(dl).unwrap();
    assert_eq!(tx_conn(&mut cli, dl).unwrap().1, 0, "RTO retransmit must be Not-ECT");

    let mk_ack = |ack: u32, ace: u8, opt: Option<AccEcnOption>, dsack: Option<(u32, u32)>| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(ace);
        let mut opts = Options { accecn: opt, ..Options::default() };
        opts.sack_blocks[0] = dsack;
        raw_seg(ip_of(reverse(t)), h, &opts, &[])
    };

    // ACK 1: `ACK 2001, ACE 5, no opt` (original ECT(0) S0 arrived clean, plus D-SACK for duplicate
    // Not-ECT retx undoes the spurious RTO, restoring cwnd -> 4000).
    rx_conn(&mut cli, ip_of(reverse(t)), dl + 1, 0, &mk_ack(2001, 5, None, Some((1001, 2001))));
    assert_eq!(cli.accecn_counters().1, 5);

    // ACK 2: `ACK 3101, ACE 6, EE0B 1101` (S1 1000B CE + S2 100B clean + original S0 1000B clean -> no ECEB).
    // CE mark cuts Reno cwnd -> 2000!
    let opt2 = AccEcnOption::new(AccEcnOrder::Order0, 1, 1101, 0, 0);
    rx_conn(&mut cli, ip_of(reverse(t)), dl + 10, 0, &mk_ack(3101, 6, opt2, None));
    assert_eq!(cli.accecn_counters().1, 6);
    assert_eq!(cli.transport_info().cwnd, 2_000);

    // ACK 3: `ACK 4101, ACE 6, EE0B 2101, ECEB 1000` (S3 1000B clean + delayed ECEB=1000).
    // `interval_cep = 6 - 5 = 1 >= div_ceil(1000, 1000) = 1` -> d_cep == 0, s_cep stays 6, cwnd stays 2000!
    let opt3 = AccEcnOption::new(AccEcnOrder::Order0, 3, 2101, 1000, 1);
    rx_conn(&mut cli, ip_of(reverse(t)), dl + 20, 0, &mk_ack(4101, 6, opt3, None));
    assert_eq!(
        cli.accecn_counters().1, 6,
        "delayed ECEB=1000 reconciling 1 already-counted CE mark MUST NOT fabricate phantom +8"
    );
    assert_eq!(
        cli.transport_info().cwnd, 2_000,
        "Reno cwnd MUST remain 2000 (not crushed to 1000 by phantom +8 CE)"
    );
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.2
//= type=test
//# If the ACE counter on an ACK seems to imply that the
//# minimum number of newly CE-marked packets is greater than the number
//# of newly acknowledged packets, the Data Sender SHOULD consider the
//# ACE counter to be correct (and its count of control packets to be
//# incomplete), unless it can be sure that it is counting all control
//# packets correctly.

#[test]
fn rfc9768_r7_11_clean_rfc9768_handshake_and_post_handshake_feedback() {
    // Regression [Astra R7 #11]: verify clean Linux / RFC 9768 §3.2.2.1 & §3.2.2.2 behavior across
    // all 4 cases with zero `synack_retx_pending` / `est_ce_impossible` / `s_tfo_ce_unreconciled` hacks:
    let t = tuple();

    // Case #11.1: duplicate/retried non-advancing 3rd-leg handshake ACK after Established ->
    // cleanly ignored by unified `should_ignore_feedback` (`s_cep == 5`, no cwnd cut), both with
    // `flight == 0` AND while post-handshake data is in flight (`peer_opt_seen == true`)!
    for with_inflight_data in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            initial_window: InitialWindow::Rfc5681,
            timestamps: false,
            ..accecn_cfg()
        };
        let (mut cli, mut srv, _, synack, ack3) = handshake_conns(cfg.clone(), cfg, 0, 0);
        assert_eq!(srv.state(), crate::State::Established);
        if with_inflight_data {
            srv.write(&[0xaa; 500]).unwrap();
            assert_eq!(tx_conn(&mut srv, 10).unwrap().1, 2);
        }
        let cwnd_before = srv.transport_info().cwnd;
        // Exact duplicate 3rd-leg ACK (`ACE = 0b010`) arrives -> ignored.
        rx_conn(&mut srv, ip_of(t), 15, 0, &ack3);
        assert_eq!(srv.accecn_counters().1, 5);
        assert_eq!(srv.transport_info().cwnd, cwnd_before);

        // Retried optionless 3rd-leg ACK triggered by duplicate SYN-ACK (`ack == SND.UNA`, `ACE = 0b010`).
        rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &synack);
        let (retried_ack3, _) = tx_conn(&mut cli, 20).unwrap();
        assert_eq!(wire::parse(ip_of(t), &retried_ack3).unwrap().header.ace(), 0b010);
        assert!(wire::parse(ip_of(t), &retried_ack3).unwrap().options.accecn.is_none());
        rx_conn(&mut srv, ip_of(t), 21, 0, &retried_ack3);
        assert_eq!(
            srv.accecn_counters().1, 5,
            "with_inflight_data={with_inflight_data}: non-advancing retried 3rd-leg ACK MUST be ignored"
        );
        assert_eq!(srv.transport_info().cwnd, cwnd_before);
    }

    // Case #11.2: advancing post-handshake ACK after SYN-ACK RTO -> decoded strictly per
    // RFC 9768 §3.2.2.2 (no `synack_retx_pending` or `est_ce_impossible` suppression!).
    {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            initial_window: InitialWindow::Iw10,
            timestamps: false,
            ..accecn_cfg()
        };
        let mut cli = Connection::active(t, cfg.clone(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), cfg, 5000, 2, &syn_seg, 0).unwrap();
        let (_synack1_lost, _) = tx_conn(&mut srv, 2).unwrap();
        let dl = srv.next_deadline().unwrap();
        srv.timeout(dl).unwrap();
        let (synack2, _) = tx_conn(&mut srv, dl).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), dl + 1, 0, &synack2);
        let (ack3, _) = tx_conn(&mut cli, dl + 1).unwrap();
        rx_conn(&mut srv, ip_of(t), dl + 2, 0, &ack3);
        assert_eq!(srv.state(), crate::State::Established);

        // Send 1 clean segment + receive advancing ACK carrying ACE = 2 (+5 CE) -> RFC 9768 §3.2.2.2
        // decodes `d_cep = (2 + 8 - 5) & 7 = 5` without any `synack_retx_pending` / `est_ce_impossible` suppression!
        srv.write(&vec![0xbb; 1_000]).unwrap();
        let _ = tx_conn(&mut srv, dl + 10).unwrap();
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: 6001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(2);
        let adv_ack = raw_seg(ip_of(t), h, &Options::default(), &[]);
        rx_conn(&mut srv, ip_of(t), dl + 15, 0, &adv_ack);
        assert_eq!(
            srv.accecn_counters().1, 10,
            "advancing post-handshake ACK MUST decode per RFC 9768 §3.2.2.2 without suppression hacks"
        );
        assert!(srv.transport_info().cwnd < 10_000);
    }

    // Case #11.3: TFO `SYN-RCVD` pure 3rd-leg ACK follows normative RFC 9768 Table 4 +
    // `on_handshake_option`:
    //   (a) clean SYN-ACK (`0b010`) + 2 x 1000B CE early responses (`ECEB = 2000`) -> exact `s_cep = 7`
    //       immediately, zero 2nd cut on post-handshake clean ACK!
    //   (b) CE SYN-ACK (`0b110`) + 1 x 1000B CE early response (`ECEB = 1000`) -> bit-for-bit
    //       identical to established 3-field Order 0 ACK after duplicate clean SYN-ACK + lost
    //       3rd-leg ACK: sets `s_cep = 6` with +1 reconciliation budget so the next clean ACK
    //       reconciles `s_cep: 6 -> 7` with zero 2nd cut!
    //   (c) `ACE == 0b000` -> unconditional Table 4 Note 1 fallback (`send_ect = false`, `s_cep = 5`).
    // Case #11.4: after (a), a subsequent genuine 8 x 1000B CE wrap is detected (`s_cep: 7 -> 15`)
    // and reduces cwnd cleanly!
    for synack_ce in [false, true] {
        let cli_cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            initial_window: InitialWindow::Iw10,
            timestamps: false,
            ..accecn_cfg()
        };
        let srv_cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            initial_window: InitialWindow::Iw10,
            fast_open_early_response: true,
            timestamps: false,
            ..accecn_cfg()
        };
        let mut cli = Connection::active(t, cli_cfg, 1000, 1).unwrap();
        cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_receive(
            reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
            crate::rx_timestamp::RxTimestamps::default(),
            crate::RxPacketTimestamps::default(),
        ).unwrap();
        srv.passive_fast_open(None, true);
        let (synack, _) = tx_conn(&mut srv, 2).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), 3, if synack_ce { 3 } else { 0 }, &synack);

        let early_count = if synack_ce { 1usize } else { 2usize };
        for k in 0..early_count {
            srv.write(&vec![0xee; 1_000]).unwrap();
            let (seg, ecn) = tx_conn(&mut srv, 3 + k as u64).unwrap();
            assert_eq!(ecn, 2);
            rx_conn(&mut cli, ip_of(reverse(t)), 4 + k as u64, 3, &seg);
        }
        assert_eq!(cli.accecn_counters().0, 7);
        let (ack3, _) = tx_conn(&mut cli, 8).unwrap();
        rx_conn(&mut srv, ip_of(t), 9, 0, &ack3);
        assert_eq!(srv.state(), crate::State::Established);
        assert_eq!(
            srv.accecn_counters().1,
            if synack_ce { 6 } else { 7 },
            "synack_ce={synack_ce}: Table 4 + ECEB decodes initial s_cep cleanly"
        );
        let cwnd_after_hs = srv.transport_info().cwnd;
        assert!(cwnd_after_hs < 10_000);

        if synack_ce {
            // Next clean follow-up ACK reconciles `s_cep: 6 -> 7` with zero 2nd cwnd cut!
            srv.write(&vec![0xaa; 1_000]).unwrap();
            let (d, ecn) = tx_conn(&mut srv, 20).unwrap();
            assert_eq!(ecn, 2);
            rx_conn(&mut cli, ip_of(reverse(t)), 20, 2, &d);
            let (a, _) = tx_conn(&mut cli, 20).unwrap();
            rx_conn(&mut srv, ip_of(t), 21, 0, &a);
            assert_eq!(srv.accecn_counters().1, 7);
            assert!(
                srv.transport_info().cwnd >= cwnd_after_hs,
                "synack_ce=true: reconciliation ACK MUST NOT trigger a 2nd cwnd cut"
            );
        } else {
            let mut ts = 20u64;
            // Grow cwnd back >= 8000 with clean segments so 8x1000B wrap fits in one flight.
            while srv.transport_info().cwnd < 9_000 {
                srv.write(&vec![0xaa; 1_000]).unwrap();
                let (d, ecn) = tx_conn(&mut srv, ts).unwrap();
                assert_eq!(ecn, 2);
                rx_conn(&mut cli, ip_of(reverse(t)), ts, 2, &d);
                let (a, _) = tx_conn(&mut cli, ts).unwrap();
                rx_conn(&mut srv, ip_of(t), ts + 1, 0, &a);
                assert_eq!(srv.accecn_counters().1, 7);
                ts += 2;
            }
            let cwnd_before_wrap = srv.transport_info().cwnd;
            let mut last_ack = Vec::new();
            for _ in 0..8 {
                srv.write(&vec![0xff; 1_000]).unwrap();
                let (d, ecn) = tx_conn(&mut srv, ts).unwrap();
                assert_eq!(ecn, 2);
                rx_conn(&mut cli, ip_of(reverse(t)), ts, 3, &d);
                if let Some((a, _)) = tx_conn(&mut cli, ts) {
                    last_ack = a;
                }
                ts += 1;
            }
            assert_eq!(cli.accecn_counters().0, 15);
            rx_conn(&mut srv, ip_of(t), ts + 1, 0, &last_ack);
            assert_eq!(
                srv.accecn_counters().1, 15,
                "#11.4: genuine 8x1000B post-TFO CE wrap MUST advance s_cep 7 -> 15"
            );
            assert!(
                srv.transport_info().cwnd < cwnd_before_wrap,
                "#11.4: detected +8 wrap MUST reduce cwnd"
            );
        }
    }
}

#[test]
fn rfc9768_tfo_two_short_ce_early_responses_reduce_cwnd_once() {
    // Regression [Astra AccECN P2 #18]: two short TFO early server responses marked CE
    // (both equal-size 2x100B AND mixed 1000B ECT(0) + 2x100B CE) followed by a clean
    // post-handshake ACK MUST reduce cwnd only ONCE (never a second cut on ACE reconciliation).
    let t = tuple();
    for with_initial_1000b_ect0 in [false, true] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        assert_eq!(
            cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(),
            7
        );
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_cfg() };
        let mut srv = Connection::passive_with_receive(
            reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
            crate::rx_timestamp::RxTimestamps::default(),
            crate::RxPacketTimestamps::default(),
        ).unwrap();
        srv.passive_fast_open(None, true);
        let (synack, _) = tx_conn(&mut srv, 2).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &synack);

        if with_initial_1000b_ect0 {
            srv.write(&[0x11; 1000]).unwrap();
            let (d0, _) = tx_conn(&mut srv, 3).unwrap();
            rx_conn(&mut cli, ip_of(reverse(t)), 4, 2, &d0); // clean ECT(0)
        }
        // Two separate short 100B early responses, BOTH marked CE at client (r_cep = 5 + 2 = 7, r_ceb = 200).
        for step in 0..2u64 {
            srv.write(&[0xee; 100]).unwrap();
            let (d, ecn) = tx_conn(&mut srv, 4 + step).unwrap();
            assert_eq!(ecn, 2);
            rx_conn(&mut cli, ip_of(reverse(t)), 5 + step, 3, &d);
        }
        assert_eq!(cli.accecn_counters().0, 7);
        assert_eq!(cli.accecn_counters().2 .1, 200);
        let cwnd_before = srv.transport_info().cwnd;

        // Client emits pure 3rd-leg ACK (ACE=0b010, ECEB=200) -> server cuts cwnd ONCE.
        let (ack3, _) = tx_conn(&mut cli, 7).unwrap();
        let ack3_seg = wire::parse(ip_of(t), &ack3).unwrap();
        assert_eq!(ack3_seg.header.ace(), 0b010);
        assert_eq!(ack3_seg.options.accecn.and_then(|o| o.eceb()), Some(200));
        rx_conn(&mut srv, ip_of(t), 8, 0, &ack3);
        let cwnd_after_first_cut = srv.transport_info().cwnd;
        assert!(
            cwnd_after_first_cut < cwnd_before,
            "with_initial_1000b_ect0={with_initial_1000b_ect0}: TFO CE early responses must cut cwnd once"
        );

        // Post-handshake clean 1000B ECT(0) segment -> client ACKs with established ACE=7, ECEB=200.
        // Server MUST reconcile s_cep=7 WITHOUT cutting cwnd a second time!
        srv.write(&[0xdd; 1000]).unwrap();
        let (post_d, _) = tx_conn(&mut srv, 10).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), 11, 2, &post_d);
        let (post_ack, _) = tx_conn(&mut cli, 11).unwrap();
        assert_eq!(wire::parse(ip_of(t), &post_ack).unwrap().header.ace(), 7);
        rx_conn(&mut srv, ip_of(t), 12, 0, &post_ack);
        assert_eq!(srv.accecn_counters().1, 7);
        assert!(
            srv.transport_info().cwnd >= cwnd_after_first_cut,
            "with_initial_1000b_ect0={with_initial_1000b_ect0}: post-TFO clean ACK MUST NOT cut cwnd a second time ({} < {})",
            srv.transport_info().cwnd,
            cwnd_after_first_cut
        );
    }
}

#[test]
fn rfc9768_tfo_third_ack_loss_ce_early_response_counted_once() {
    // Regression [Astra R3 P2 #4]: after 3rd-leg ACK loss, a CE-marked early TFO server response
    // triggers an established client ACK (`ACE = 6 = 0b110`, `ECEB = 1000`). The server (still in
    // `ServerSynRcvd`) MUST account it once (s_cep = 6, NOT 7) without interpreting it as BOTH
    // SYN-ACK CE and data CE, and MUST NOT cut cwnd a second time on the next normal clean ACK!
    let t = tuple();
    for strip_opt_on_early_ack in [false, true] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        assert_eq!(
            cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(),
            7
        );
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();

        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_cfg() };
        let mut srv = Connection::passive_with_receive(
            reverse(t), srv_cfg, 5000, 2, &syn_seg, true,
            crate::rx_timestamp::RxTimestamps::default(),
            crate::RxPacketTimestamps::default(),
        ).unwrap();
        srv.passive_fast_open(None, true);
        let (synack, _) = tx_conn(&mut srv, 2).unwrap();

        // Client receives CLEAN Not-ECT SYN-ACK (tc=0) and emits 3rd-leg pure ACK -> LOST!
        rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &synack);
        let (ack3_lost, _) = tx_conn(&mut cli, 3).unwrap();
        assert_eq!(wire::parse(ip_of(t), &ack3_lost).unwrap().header.ace(), 0b010);
        assert_eq!(srv.state(), crate::State::SynReceived);

        // Server sends 1000B early TFO response (ECT(0)) -> CE-marked in network (tc=3)!
        srv.write(&[0xee; 1000]).unwrap();
        let (early_resp, early_ecn) = tx_conn(&mut srv, 4).unwrap();
        assert_eq!(early_ecn, 2);
        let cwnd_before = srv.transport_info().cwnd;

        // Client (already Established!) receives CE-marked early TFO response -> r_cep = 6 (ACE = 0b110).
        rx_conn(&mut cli, ip_of(reverse(t)), 5, 3, &early_resp);
        assert_eq!(cli.accecn_counters().0, 6);
        let (ack4_raw, _) = tx_conn(&mut cli, 5).unwrap();
        let ack4_seg = wire::parse(ip_of(t), &ack4_raw).unwrap();
        assert_eq!(ack4_seg.header.ace(), 0b110);
        let ack4_wire = if strip_opt_on_early_ack {
            raw_seg(ip_of(t), ack4_seg.header, &Options::default(), &[])
        } else {
            ack4_raw
        };

        // Server receives established ACK #4 while still in `ServerSynRcvd`:
        // MUST account CE once (`s_cep == 6`, NOT 7), cut cwnd once, and keep `ecn_negotiated == true`!
        rx_conn(&mut srv, ip_of(t), 6, 0, &ack4_wire);
        assert_eq!(srv.state(), crate::State::Established);
        assert_eq!(
            srv.accecn_counters().1, 6,
            "strip_opt={strip_opt_on_early_ack}: CE early TFO response after 3rd-leg ACK loss must set s_cep=6 (not 7)"
        );
        assert!(
            srv.transport_info().ecn_negotiated,
            "strip_opt={strip_opt_on_early_ack}: established ACE=6 for CE early TFO data must not falsely disable ECT"
        );
        let cwnd_after_first = srv.transport_info().cwnd;
        assert!(cwnd_after_first < cwnd_before, "real CE on early TFO response must cut cwnd once");

        // Next normal CLEAN ECT(0) post-handshake segment -> client replies ACE=6 (with full option if needed).
        srv.write(&[0xdd; 1000]).unwrap();
        let (post_d, post_ecn) = tx_conn(&mut srv, 10).unwrap();
        assert_eq!(post_ecn, 2);
        rx_conn(&mut cli, ip_of(reverse(t)), 11, 2, &post_d);
        let (post_ack_raw, _) = tx_conn(&mut cli, 11).unwrap();
        let post_ack_seg = wire::parse(ip_of(t), &post_ack_raw).unwrap();
        assert_eq!(post_ack_seg.header.ace(), 6);
        let post_ack_wire = if strip_opt_on_early_ack {
            let full_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 1000, 1);
            raw_seg(ip_of(t), post_ack_seg.header, &Options { accecn: full_opt, ..Options::default() }, &[])
        } else {
            post_ack_raw
        };
        rx_conn(&mut srv, ip_of(t), 12, 0, &post_ack_wire);
        assert_eq!(
            srv.accecn_counters().1, 6,
            "strip_opt={strip_opt_on_early_ack}: next normal ACK must NOT fabricate extra CE marks"
        );
        assert!(
            srv.transport_info().cwnd >= cwnd_after_first,
            "strip_opt={strip_opt_on_early_ack}: next normal ACK MUST NOT trigger a second cwnd cut ({} < {})",
            srv.transport_info().cwnd,
            cwnd_after_first
        );
    }
}

#[test]
fn rfc9768_r8_14_pure_third_leg_ack_preserves_pending_sack_report_for_immediate_followup() {
    // Regression [Round-8 P2 #14]: when early OOO data `[6001, 7001)` arrives before the pure
    // 3rd-leg AccECN handshake ACK (which MUST omit SACK per RFC 9768 §3.2.2.1), transmitting
    // the 3rd-leg ACK MUST NOT consume the pending SACK report and MUST immediately schedule a
    // follow-up ACK carrying SACK `[6001, 7001)` instead of waiting 1s for server RTO.
    let t = tuple();
    let cli_cfg = accecn_cfg();
    let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_cfg() };

    let mut cli_ep = Endpoint::new(
        EndpointConfig { max_connections: 2, connection: cli_cfg.clone(), ..EndpointConfig::default() },
        [14; 32],
        0,
        |_| true,
    ).unwrap();
    let mut srv_ep = Endpoint::new(
        EndpointConfig { max_connections: 2, max_listeners: 1, connection: srv_cfg, ..EndpointConfig::default() },
        [15; 32],
        0,
        |_| true,
    ).unwrap();
    cli_ep.enable_fast_open().unwrap();
    srv_ep.enable_fast_open().unwrap();
    let listener = srv_ep.listen(t.remote, 2).unwrap();
    srv_ep.set_listener_fast_open(listener, 2).unwrap();
    srv_ep
        .set_listener_fast_open_early_data_policy(
            listener,
            crate::FastOpenEarlyDataPolicy::ApplicationProtected,
        )
        .unwrap();
    let (cid, _) = cli_ep
        .connect_fast_open_with_policy(
            1,
            t.local,
            t.remote,
            b"tfo-req",
            crate::ActiveOpenOptions::from(&cli_cfg),
            crate::FastOpenClientPolicy::ApplicationProtected,
        )
        .unwrap();
    let mut buf = [0u8; 2048];
    let p_syn = cli_ep.poll_transmit(1, &mut buf, 8).unwrap().packet.unwrap();
    srv_ep.input_with_traffic_class(2, p_syn.ip, p_syn.ecn, &buf[..p_syn.len]).unwrap();
    let sid = srv_ep.accept(listener).unwrap();
    let p_sa = srv_ep.poll_transmit(2, &mut buf, 8).unwrap().packet.unwrap();
    let synack_bytes = buf[..p_sa.len].to_vec();
    let synack_ip = p_sa.ip;
    let synack_seq = wire::parse(synack_ip, &synack_bytes).unwrap().header.sequence;

    // Server sends two 1000B early responses; drop the first, deliver the second OOO!
    srv_ep.write(sid, &vec![0xaa; 2000]).unwrap();
    let _p_early1_lost = srv_ep.poll_transmit(3, &mut buf, 8).unwrap().packet.unwrap();
    let p_early2 = srv_ep.poll_transmit(3, &mut buf, 8).unwrap().packet.unwrap();
    let early2_bytes = buf[..p_early2.len].to_vec();
    let early2_ip = p_early2.ip;
    let early2_seg = wire::parse(early2_ip, &early2_bytes).unwrap();
    let expected_sack = (
        early2_seg.header.sequence,
        early2_seg.header.sequence.wrapping_add(1000),
    );
    assert_eq!(expected_sack.0, synack_seq.wrapping_add(1001));

    // Client receives SYN-ACK + early OOO segment 2 before sending its 3rd-leg ACK.
    cli_ep.input_with_traffic_class(4, synack_ip, 0, &synack_bytes).unwrap();
    cli_ep.input_with_traffic_class(5, early2_ip, 2, &early2_bytes).unwrap();

    // 1st TX: pure 3rd-leg handshake ACK (no SACK per RFC 9768 §3.2.2.1).
    let p_ack3 = cli_ep.poll_transmit(5, &mut buf, 8).unwrap().packet.unwrap();
    let ack3_seg = wire::parse(p_ack3.ip, &buf[..p_ack3.len]).unwrap();
    assert_eq!(ack3_seg.header.ace(), 0b010);
    assert!(!ack3_seg.carries_sack());

    // 2nd TX IMMEDIATELY at timestamp 5: follow-up ACK carrying SACK for the early OOO block!
    let p_sack = cli_ep
        .poll_transmit(5, &mut buf, 8)
        .unwrap()
        .packet
        .expect("P2 #14: Endpoint MUST immediately schedule follow-up SACK ACK after pure 3rd-leg ACK");
    let sack_seg = wire::parse(p_sack.ip, &buf[..p_sack.len]).unwrap();
    assert_eq!(
        sack_seg.options.sack_blocks[0],
        Some(expected_sack),
        "P2 #14: follow-up ACK MUST report early OOO block"
    );
    let _ = cid;
}

#[test]
fn rfc9768_r8_16_tfo_third_leg_ack_29b_budget_emits_2field_eceb_option() {
    // Regression [Round-8 P3 #16]: on a TFO 3rd-leg handshake ACK under a 29-byte reservation
    // packet cap (`20 TCP + 9B avail`), when early TFO server data incremented `r_ceb` (or
    // `r_e1b`), `select_option` MUST emit the minimal 8-byte 2-field option (`Order0: EE0B+ECEB`
    // or `Order1: EE1B+ECEB`) instead of falling straight to an empty 4-byte option!
    let t = tuple();
    let cli_cfg = ConnectionConfig { timestamps: false, sack: false, ..accecn_cfg() };
    let srv_cfg = ConnectionConfig {
        timestamps: false,
        sack: false,
        fast_open_early_response: true,
        ..accecn_cfg()
    };
    let mut cli_ep = Endpoint::new(
        EndpointConfig { max_connections: 2, connection: cli_cfg.clone(), ..EndpointConfig::default() },
        [16; 32],
        0,
        |_| true,
    ).unwrap();
    let mut srv_ep = Endpoint::new(
        EndpointConfig { max_connections: 2, max_listeners: 1, connection: srv_cfg, ..EndpointConfig::default() },
        [17; 32],
        0,
        |_| true,
    ).unwrap();
    cli_ep.enable_fast_open().unwrap();
    srv_ep.enable_fast_open().unwrap();
    let listener = srv_ep.listen(t.remote, 2).unwrap();
    srv_ep.set_listener_fast_open(listener, 2).unwrap();
    srv_ep
        .set_listener_fast_open_early_data_policy(
            listener,
            crate::FastOpenEarlyDataPolicy::ApplicationProtected,
        )
        .unwrap();
    let _cid = cli_ep
        .connect_fast_open_with_policy(
            1,
            t.local,
            t.remote,
            b"tfo-req",
            crate::ActiveOpenOptions::from(&cli_cfg),
            crate::FastOpenClientPolicy::ApplicationProtected,
        )
        .unwrap();
    let mut buf = [0u8; 2048];
    let p_syn = cli_ep.poll_transmit(1, &mut buf, 8).unwrap().packet.unwrap();
    srv_ep.input_with_traffic_class(2, p_syn.ip, p_syn.ecn, &buf[..p_syn.len]).unwrap();
    let sid = srv_ep.accept(listener).unwrap();
    let p_sa = srv_ep.poll_transmit(2, &mut buf, 8).unwrap().packet.unwrap();
    let sa_bytes = buf[..p_sa.len].to_vec();
    let sa_ip = p_sa.ip;

    srv_ep.write(sid, &vec![0xee; 1000]).unwrap();
    let p_early = srv_ep.poll_transmit(3, &mut buf, 8).unwrap().packet.unwrap();
    let early_bytes = buf[..p_early.len].to_vec();
    let early_ip = p_early.ip;

    cli_ep.input_with_traffic_class(4, sa_ip, 0, &sa_bytes).unwrap();
    cli_ep.input_with_traffic_class(5, early_ip, 3, &early_bytes).unwrap(); // CE -> r_ceb = 1000!

    // Enable 29-byte output reservation budget (20 TCP + 9B available -> 8B 2-field fits!).
    cli_ep.enable_output_reservations_with_packet_bytes(2, 29, None).unwrap();
    let (poll, att) = cli_ep.poll_reserved_transmit(5, &mut buf, 8).unwrap();
    let pkt = poll.packet.unwrap();
    assert!(pkt.len <= 29);
    let seg = wire::parse(pkt.ip, &buf[..pkt.len]).unwrap();
    let opt = seg
        .options
        .accecn
        .expect("P3 #16: 29B reservation MUST emit 8B 2-field AccECN option when ECEB changed");
    assert_eq!(
        (opt.order(), opt.fields(), opt.ee0b(), opt.eceb(), opt.ee1b()),
        (AccEcnOrder::Order0, 2, Some(1), Some(1000), None)
    );
    cli_ep.accept_transmit(5, att.unwrap()).unwrap();

    // Also unit-check Order1 (`r_e1b` + `r_ceb` changed with `avail = 8`):
    let mut rx1 = crate::accecn::AccEcnState::init_counters();
    rx1.on_rx_acceptable(1, 500, 1); // ECT(1)
    rx1.on_rx_acceptable(3, 500, 1); // CE
    let opt1 = rx1.select_option(true, 8).expect("Order1 2-field fits in 8B");
    assert_eq!(
        (opt1.order(), opt1.fields(), opt1.ee1b(), opt1.eceb(), opt1.ee0b()),
        (AccEcnOrder::Order1, 2, Some(501), Some(500), None)
    );
}

#[test]
fn rfc9768_r8_8_rto_prior_sacked_and_overflow_fallback() {
    // Regression [Round-8 P1 #8]: RTO clearing SACK scoreboard preserves pre-RTO SACKed ranges
    // (including >8 disjoint ranges overflow fallback):
    // 1. 9 disjoint 1000B blocks SACKed before RTO + 8 Not-ECT retransmitted gaps -> cum ACK
    //    adds 0 new ECT bytes (`s_cep == 5`, zero phantom +8 wrap).
    // 2. 9 disjoint 1000B blocks SACKed before RTO + 8 genuine CE gaps -> cum ACK credits ONLY
    //    the 9th overflowed block (1000B), preserving all 8000B of genuine CE gaps so +8 wrap
    //    IS still detected (`s_cep == 13`)!
    for genuine_ce_gaps in [false, true] {
        let mut tx = crate::accecn::AccEcnState::init_counters();
        tx.phase = crate::accecn::AccEcnPhase::Established;
        tx.hs_mode = crate::accecn::AccEcnHandshakeMode::AccEcn;
        let base = 1001u32;
        // 17 segments of 1000B: gaps at even indices 0,2,4,6,8,10,12,14 (8 gaps),
        // SACKed blocks at odd indices 1,3,5,7,9,11,13,15,16? Use 18 segments:
        // 0..17 where odd 1,3,5,7,9,11,13,15 + 17 = 9 disjoint SACKed blocks,
        // and even 0,2,4,6,8,10,12,14 = 8 gaps (plus 16 Not-ECT).
        for i in 0..18u32 {
            let s = base + i * 1000;
            tx.record_tx_segment_u32(s, s + 1000, 1000, true);
        }
        let sb: Vec<(u32, u32)> = [1u32, 3, 5, 7, 9, 11, 13, 15, 17]
            .into_iter()
            .map(|i| (base + i * 1000, base + (i + 1) * 1000))
            .collect();
        // Pre-RTO optionless SACKs count the 9 clean blocks once in `cum_ect_acked`.
        for &(l, r) in &sb {
            let ect = tx.newly_acked_ect_u32(l, r);
            let inp = crate::accecn::AccEcnFeedbackInput {
                wire_ace: 5,
                mss: 1000,
                ack_at_or_after_snd_una: true,
                newly_acked_ect_bytes: ect,
                newly_sacked: 1000,
                carries_sack: true,
                sack_receive: true,
                flight_before: 18_000,
                flight_after: 9_000,
                ..crate::accecn::AccEcnFeedbackInput::default()
            };
            let _ = tx.on_established_ack(&inp);
        }
        assert_eq!(tx.s_cep, 5);
        // RTO clears scoreboard (9 disjoint ranges -> 8 in `rto_prior_sacked` + 1 in overflow).
        tx.on_rto_clear_scoreboard_u32(&sb);
        // Gap 16 is always Not-ECT; gaps 0,2,4,6,8,10,12,14 are Not-ECT in clean case, ECT in CE case.
        tx.record_not_ect_u32(base + 16_000, base + 17_000);
        if !genuine_ce_gaps {
            for g in [0u32, 2, 4, 6, 8, 10, 12, 14] {
                tx.record_not_ect_u32(base + g * 1000, base + (g + 1) * 1000);
            }
        }
        let end = base + 18_000;
        let ect = tx.newly_acked_ect_u32(base, end);
        assert_eq!(ect, if genuine_ce_gaps { 8_000 } else { 0 });
        let cum_inp = crate::accecn::AccEcnFeedbackInput {
            wire_ace: 5,
            mss: 1000,
            ack_at_or_after_snd_una: true,
            advancing_ack: true,
            newly_acked_ect_bytes: ect,
            sack_receive: true,
            scoreboard_empty: true,
            flight_before: 18_000,
            flight_after: 0,
            ..crate::accecn::AccEcnFeedbackInput::default()
        };
        let _ = tx.on_established_ack(&cum_inp);
        assert_eq!(
            tx.s_cep,
            if genuine_ce_gaps { 13 } else { 5 },
            "genuine_ce_gaps={genuine_ce_gaps}"
        );
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST NOT set ECT on any packet for the rest of the connection,
//# if it has received or sent at least one valid SYN or Acceptable
//# SYN/ACK with (AE,CWR,ECE) = (0,0,0) during the handshake.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
//= type=test
//# *  If a TCP Client in AccECN mode receives a CE mark in the IP-ECN
//# field of a SYN/ACK, it MUST increment r.cep, but no more than once
//# no matter how many CE-marked SYN/ACKs it receives (i.e.,
//# incremented from 5 to 6, but no further).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.1
//= type=test
//# The TCP Client MUST NOT include an AccECN TCP Option on the SYN.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.1
//= type=test
//# A TCP Server that confirms its support for AccECN (in response to an
//# AccECN SYN from the Client as described in Section 3.1) SHOULD
//# include an AccECN TCP Option on the SYN/ACK.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.2
//= type=test
//# To expedite connection setup in deployment scenarios
//# where AccECN path traversal might be problematic, the TCP Server
//# SHOULD retransmit the SYN/ACK, but with no AccECN Option.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.2
//= type=test
//# If this
//# retransmission times out, to expedite connection setup, the TCP
//# Server SHOULD retransmit the SYN/ACK with (AE,CWR,ECE) = (0,0,0) and
//# no AccECN Option, but it remains in AccECN feedback mode (per
//# Section 3.1.5).

#[test]
fn rfc9768_server_synack_timeout_fallback_and_client_ce_synack_cap_once() {
    // RFC 9768 §3.2.3.2.2 (#1, #2) & §3.2.2.2 (#4) & §3.1.5 (#15):
    // Server SYN/ACK 1st timeout omits AccECN Option while keeping AccECN flags;
    // 2nd timeout clears (0,0,0) while remaining in AccECN mode and disabling ECT;
    // Client receiving multiple CE-marked SYN/ACKs increments r.cep from 5 to 6 AT MOST ONCE.
    let t = tuple();
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
    assert_eq!(syn_seg.options.accecn, None, "§3.2.3.2.1 #1: SYN MUST NOT include AccECN option");

    let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
    let (sa0, _) = tx_conn(&mut srv, 2).unwrap();
    let sa0_seg = wire::parse(ip_of(reverse(t)), &sa0).unwrap();
    assert_eq!(sa0_seg.header.ace(), 0b010);
    assert!(sa0_seg.options.accecn.is_some(), "§3.2.3.2.1 #3: initial SYN/ACK includes AccECN option");

    // 1st SYN/ACK timeout -> omits AccECN option, retains AccECN ACE flags.
    let dl1 = srv.next_deadline().unwrap();
    srv.timeout(dl1).unwrap();
    let (sa1, _) = tx_conn(&mut srv, dl1).unwrap();
    let sa1_seg = wire::parse(ip_of(reverse(t)), &sa1).unwrap();
    assert_eq!(sa1_seg.header.ace(), 0b010, "§3.2.3.2.2 #1: 1st SYN/ACK retx keeps AccECN flags");
    assert_eq!(sa1_seg.options.accecn, None, "§3.2.3.2.2 #1: 1st SYN/ACK retx omits AccECN option");
    assert!(srv.is_accecn());

    // 2nd SYN/ACK timeout -> clears (0,0,0) and no AccECN option, stays in AccECN mode, disables ECT.
    let dl2 = srv.next_deadline().unwrap();
    srv.timeout(dl2).unwrap();
    let (sa2, _) = tx_conn(&mut srv, dl2).unwrap();
    let sa2_seg = wire::parse(ip_of(reverse(t)), &sa2).unwrap();
    assert_eq!(sa2_seg.header.ace(), 0b000, "§3.2.3.2.2 #2: 2nd SYN/ACK retx clears (0,0,0)");
    assert_eq!(sa2_seg.options.accecn, None);
    assert!(srv.is_accecn(), "§3.2.3.2.2 #2: server remains in AccECN mode");

    // Client receives 3 CE-marked SYN/ACKs (initial + 2 retransmissions) -> r.cep MUST stay 6!
    rx_conn(&mut cli, ip_of(reverse(t)), dl2 + 1, 3, &sa0);
    assert_eq!(cli.accecn_counters().0, 6);
    let (ack3_a, _) = tx_conn(&mut cli, dl2 + 1).unwrap();
    rx_conn(&mut cli, ip_of(reverse(t)), dl2 + 2, 3, &sa1);
    assert_eq!(cli.accecn_counters().0, 6, "§3.2.2.2 #4: 2nd CE SYN/ACK MUST NOT increment r.cep past 6");
    let _ = tx_conn(&mut cli, dl2 + 2);
    rx_conn(&mut cli, ip_of(reverse(t)), dl2 + 3, 3, &sa1);
    assert_eq!(cli.accecn_counters().0, 6, "§3.2.2.2 #4: 3rd CE SYN/ACK MUST NOT increment r.cep past 6");
    let _ = tx_conn(&mut cli, dl2 + 3);

    // Server completes handshake -> MUST NOT send ECT after sending (0,0,0) SYN/ACK (§3.1.5 #15).
    rx_conn(&mut srv, ip_of(t), dl2 + 4, 0, &ack3_a);
    assert!(srv.is_accecn());
    srv.write(b"server-data").unwrap();
    let (_, srv_ecn) = tx_conn(&mut srv, dl2 + 5).unwrap();
    assert_eq!(srv_ecn, 0, "§3.1.5 #15: server MUST NOT set ECT after sending (0,0,0) SYN/ACK");
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.1
//= type=test
//# A TCP Client that has successfully negotiated AccECN SHOULD include
//# an AccECN Option in the first ACK at the end of the three-way
//# handshake.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.1
//= type=test
//# However, this first ACK is not delivered reliably, so the
//# TCP Client SHOULD also include an AccECN Option on the first data
//# segment it sends (if it ever sends one).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.2
//= type=test
//# If the TCP Client detects that the first data segment it sent with an
//# AccECN Option was lost, in deployment scenarios where AccECN path
//# traversal might be problematic, it SHOULD fall back to no AccECN
//# Option on the retransmission.

#[test]
fn rfc9768_client_first_data_accecn_option_and_retx_fallback() {
    // RFC 9768 §3.2.3.2.1 (#5) & §3.2.3.2.2 (#5):
    // Client includes AccECN Option on its 1st data segment (so server still receives it if 3rd-leg
    // ACK was lost); if that 1st data segment is lost, retransmission omits the AccECN Option.
    let t = tuple();
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    let (syn, _) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
    let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
    let (sa, _) = tx_conn(&mut srv, 2).unwrap();
    rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &sa);
    let (ack3, _) = tx_conn(&mut cli, 3).unwrap();
    assert!(wire::parse(ip_of(t), &ack3).unwrap().options.accecn.is_some());

    // 1. Client's first data segment includes an AccECN Option.
    cli.write(b"first-request").unwrap();
    let (d1, ecn1) = tx_conn(&mut cli, 5).unwrap();
    assert_eq!(ecn1, 2);
    let d1_seg = wire::parse(ip_of(t), &d1).unwrap();
    assert!(
        d1_seg.options.accecn.is_some(),
        "§3.2.3.2.1 #5: client SHOULD include AccECN option on its first data segment"
    );

    // 2. Suppose first data segment is lost -> RTO retransmission MUST omit AccECN Option (§3.2.3.2.2 #5).
    let dl = cli.next_deadline().unwrap();
    cli.timeout(dl).unwrap();
    let (retx1, _) = tx_conn(&mut cli, dl).unwrap();
    let retx1_seg = wire::parse(ip_of(t), &retx1).unwrap();
    assert_eq!(retx1_seg.payload, b"first-request");
    assert_eq!(
        retx1_seg.options.accecn, None,
        "§3.2.3.2.2 #5: lost first data segment retransmission SHOULD omit AccECN option"
    );

    // 3. Also verify lost 3rd-leg ACK case: delivering d1 directly delivers AccECN option to server!
    let mut srv2 = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
    let _ = tx_conn(&mut srv2, 2).unwrap();
    rx_conn(&mut srv2, ip_of(t), 6, 2, &d1);
    assert_eq!(srv2.state(), crate::State::Established);
    assert!(srv2.is_accecn());
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST reset the connection with a RST packet, if it receives
//# 'Classic' ECN-setup SYN/ACK with (AE,CWR,ECE) = (0,0,1) and a
//# SYN/ACK agreeing to use AccECN feedback during the same
//# handshake.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.5
//= type=test
//# If either endpoint detects that the s.ceb counter has increased but
//# the s.cep has not (and by testing ACK coverage it is certain how much
//# the ACE field has wrapped), and if there is no explanation other than
//# an invalid protocol transition due to some form of feedback mangling,
//# the Data Sender MUST disable sending ECN-capable packets for the
//# remainder of the half-connection by setting the IP-ECN field in all
//# subsequent packets to Not-ECT.

#[test]
fn rfc9768_handshake_classic_vs_accecn_synack_conflict_resets_and_custom_init_and_mangling() {
    // 1. RFC 9768 §3.1.5 (#6): simultaneous-open host receiving AccECN SYN then Classic SYN/ACK (0,0,1) -> RST.
    let t = tuple();
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    let _ = tx_conn(&mut cli, 1).unwrap();
    let mut syn_b_h = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
    };
    syn_b_h.set_ace(0b111);
    let syn_b = raw_seg(ip_of(reverse(t)), syn_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
    rx_conn(&mut cli, ip_of(reverse(t)), 2, 0, &syn_b);
    let _ = tx_conn(&mut cli, 2).unwrap();
    let mut classic_sa_h = Header { acknowledgment: 1001, flags: SYN | ACK, ..syn_b_h };
    classic_sa_h.set_ace(0b001);
    let classic_sa = raw_seg(ip_of(reverse(t)), classic_sa_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
    rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &classic_sa);
    let (rst, _) = tx_conn(&mut cli, 3).expect("§3.1.5 #6: conflicting Classic+AccECN SYN/ACK MUST emit RST");
    assert_ne!(wire::parse(ip_of(t), &rst).unwrap().header.flags & wire::RST, 0);
    assert_eq!(cli.state(), crate::State::Closed);

    // 2. RFC 9768 §3.2.3.2.4 (#4) & §3.2.3.2.5 (#2):
    // Custom non-zero initial counters (EE0B=42, EE1B=99) accepted without testing specific values;
    // then feedback mangling (s.ceb increases while s.cep does not, with < 8 ECT packets sent)
    // MUST disable sending ECT for the remainder of the half-connection.
    let mut cli2 = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    let _ = tx_conn(&mut cli2, 1).unwrap();
    let mut sa_h = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 32_768, urgent_pointer: 0,
    };
    sa_h.set_ace(0b010);
    let custom_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 42, 0, 99).unwrap();
    let sa = raw_seg(ip_of(reverse(t)), sa_h, &Options { mss: Some(1000), accecn: Some(custom_opt), ..Options::default() }, &[]);
    rx_conn(&mut cli2, ip_of(reverse(t)), 2, 0, &sa);
    let _ = tx_conn(&mut cli2, 2).unwrap(); // 3rd-leg ACK
    assert!(cli2.is_accecn());
    assert!(!cli2.accecn_bleached());
    assert_eq!(cli2.accecn_counters().3, (42, 0, 99));

    cli2.write(&[0xab; 500]).unwrap();
    let (d1, ecn1) = tx_conn(&mut cli2, 10).unwrap();
    assert_eq!(ecn1, 2);
    let d1_len = wire::parse(ip_of(t), &d1).unwrap().payload.len() as u32;

    // Peer ACK increases ECEB by d1_len while leaving ACE at 5 (raw_d_cep == 0, only 1 ECT pkt sent!).
    let mut ack_h = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5001, acknowledgment: 1001 + d1_len, flags: ACK, ae: false, window: 32_768, urgent_pointer: 0,
    };
    ack_h.set_ace(5);
    let mangled_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 42, d1_len, 99).unwrap();
    let mangled_ack = raw_seg(ip_of(reverse(t)), ack_h, &Options { accecn: Some(mangled_opt), ..Options::default() }, &[]);
    rx_conn(&mut cli2, ip_of(reverse(t)), 15, 0, &mangled_ack);
    assert!(cli2.accecn_bleached(), "§3.2.3.2.5 #2: feedback mangling MUST disable ECT");
    assert_eq!(cli2.accecn_counters().1, 5, "MUST NOT fabricate phantom +8 wrap on feedback mangling");

    cli2.write(&[0xcd; 500]).unwrap();
    let (_, ecn2) = tx_conn(&mut cli2, 20).unwrap();
    assert_eq!(ecn2, 0, "§3.2.3.2.5 #2: all subsequent packets MUST be Not-ECT after feedback mangling");
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
//= type=test
//# If SACK has been negotiated [RFC2018], and the smallest
//# recommended AccECN Option would leave insufficient space for two
//# SACK blocks on a particular ACK, the Data Receiver MUST give
//# precedence to the SACK option (total 18 octets), because loss
//# feedback is more critical.

#[test]
fn rfc9768_ack_of_acks_omits_sack_blocks_and_sack_precedence_over_accecn() {
    // 1. RFC 9768 §3.2.2.5.1 (#8): ACK of ACKs (3 CE pure ACKs with no unacked/OOO data) MUST NOT carry SACK blocks.
    let t = tuple();
    let (mut cli, mut srv, _, _, _) = handshake_conns_confirmed(accecn_cfg(), accecn_cfg(), 0, 0);
    let mut pure_h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
    };
    pure_h.set_ace(5);
    let pure_ack = raw_seg(ip_of(t), pure_h, &Options::default(), &[]);
    for k in 0..3u64 {
        rx_conn(&mut srv, ip_of(t), 10 + k, 3, &pure_ack);
    }
    let (aoa, _) = tx_conn(&mut srv, 15).expect("3 CE pure ACKs MUST trigger ACK of ACKs");
    let aoa_seg = wire::parse(ip_of(reverse(t)), &aoa).unwrap();
    assert!(!aoa_seg.carries_sack(), "§3.2.2.5.1 #8: ACK of ACKs MUST NOT contain SACK blocks");
    assert_eq!(aoa_seg.header.ace(), 0); // (5 + 3) & 7 == 0

    // 2. RFC 9768 §3.2.3.3 (#2, #6): With Timestamps (12B) + 2 SACK blocks (20B = 32B used, 8B left),
    // SACK takes precedence over a 3-field (12B) AccECN option, and because all 3 counters changed
    // (d0, dce, d1 -> needs 12B > 8B avail), the entire AccECN option MUST be omitted!
    let ts_cfg = ConnectionConfig { timestamps: true, ..accecn_cfg() };
    let (_c2, mut s2, _, _, _) = handshake_conns_confirmed(ts_cfg.clone(), ts_cfg, 0, 0);
    // Deliver 2 disjoint OOO segments (hole at 1001..2001, OOO1 at 2001..3001 ECT(0), hole at 3001..4001, OOO2 at 4001..5001 ECT(1)):
    let mk_data = |seq: u32| {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        raw_seg(ip_of(t), h, &Options { timestamps: Some((100, 0)), ..Options::default() }, &[0x11; 1000])
    };
    rx_conn(&mut s2, ip_of(t), 20, 2, &mk_data(2001)); // ECT(0) -> r_e0b changed
    rx_conn(&mut s2, ip_of(t), 21, 1, &mk_data(4001)); // ECT(1) -> r_e1b changed -> needs 12B (3 fields)
    let (sack_ack, _) = tx_conn(&mut s2, 22).unwrap();
    let sack_seg = wire::parse(ip_of(reverse(t)), &sack_ack).unwrap();
    let sack_count = sack_seg.options.sack_blocks.iter().flatten().count();
    assert_eq!(sack_count, 2, "§3.2.3.3 #2: 2 SACK blocks MUST take precedence over AccECN option");
    assert_eq!(
        sack_seg.options.accecn, None,
        "§3.2.3.3 #6: entire AccECN option MUST be omitted when changed counters do not fit"
    );
    let _ = &mut cli;
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
//= type=test
//# The TCP Client
//# MUST NOT enter AccECN mode (or any feedback mode) before it has
//# received the first SYN/ACK.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# If for any reason a host is not willing to provide ECN feedback on a
//# particular TCP connection, it SHOULD clear the AE, CWR, and ECE flags
//# in all SYN and/or SYN/ACK packets that it sends.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.1
//= type=test
//# When a host enters AccECN mode, in its role as a Data Sender, it
//# initializes its counters to s.cep = 5, s.e0b = s.e1b = 1, and s.ceb =
//# 0.

#[test]
fn rfc9768_client_no_early_mode_unwilling_clear_flags_and_sender_init() {
    let t = tuple();

    // 1. Client MUST NOT enter AccECN or any ECN feedback mode before receiving the first SYN/ACK.
    let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    assert!(!cli.is_accecn(), "active open must not enter AccECN before SYN/ACK");
    assert!(!cli.transport_info().ecn_negotiated, "must not negotiate ECN before SYN/ACK");
    assert_eq!(cli.accecn_counters(), (0, 0, (0, 0, 0), (0, 0, 0)));

    let (syn, syn_ecn) = tx_conn(&mut cli, 1).unwrap();
    let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
    assert_eq!((syn_ecn, syn_seg.header.ace()), (0, 0b111));
    assert!(!cli.is_accecn(), "sending SYN (1,1,1) must not enter AccECN mode early");
    assert!(!cli.transport_info().ecn_negotiated);
    assert_eq!(cli.accecn_counters(), (0, 0, (0, 0, 0), (0, 0, 0)));

    // After 1st SYN RTO retransmission (still (1,1,1)), Client STILL has not entered any mode.
    let dl1 = cli.next_deadline().unwrap();
    cli.timeout(dl1).unwrap();
    let (syn_retx, _) = tx_conn(&mut cli, dl1).unwrap();
    assert_eq!(wire::parse(ip_of(t), &syn_retx).unwrap().header.ace(), 0b111);
    assert!(!cli.is_accecn());
    assert!(!cli.transport_info().ecn_negotiated);
    assert_eq!(cli.accecn_counters(), (0, 0, (0, 0, 0), (0, 0, 0)));

    // 2. Unwilling hosts clear all three (AE, CWR, ECE) flags on SYN and SYN/ACK.
    let no_ecn_cfg = ConnectionConfig { ecn: false, ecn_initiate: false, accecn: false, ..accecn_cfg() };
    let no_init_cfg = ConnectionConfig { ecn: true, ecn_initiate: false, accecn: true, ..accecn_cfg() };
    for cfg in [no_ecn_cfg.clone(), no_init_cfg] {
        let mut c = Connection::active(t, cfg, 1000, 1).unwrap();
        let (s, _) = tx_conn(&mut c, 1).unwrap();
        let sh = wire::parse(ip_of(t), &s).unwrap().header;
        assert_eq!(sh.ace(), 0, "unwilling active SYN must clear (AE,CWR,ECE)=(0,0,0)");
        assert!(!sh.ae && sh.flags & (CWR | ECE) == 0);
    }
    for peer_syn_ace in [0b111u8, 0b011] {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
        };
        h.set_ace(peer_syn_ace);
        let raw = raw_seg(ip_of(t), h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        let seg = wire::parse(ip_of(t), &raw).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), no_ecn_cfg.clone(), 5000, 2, &seg, 0).unwrap();
        let (sa, _) = tx_conn(&mut srv, 2).unwrap();
        let sah = wire::parse(ip_of(reverse(t)), &sa).unwrap().header;
        assert_eq!(sah.ace(), 0, "unwilling passive SYN/ACK must clear (AE,CWR,ECE)=(0,0,0)");
        assert!(!sah.ae && sah.flags & (CWR | ECE) == 0);
        assert!(!srv.is_accecn() && !srv.transport_info().ecn_negotiated);
    }

    // 3. Data Sender counter initialization (s.cep=5, s.e0b=s.e1b=1, s.ceb=0) upon entering AccECN.
    let srv_init = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
    assert!(srv_init.is_accecn());
    assert_eq!(
        srv_init.accecn_counters(),
        (5, 5, (1, 0, 1), (1, 0, 1)),
        "Server entering AccECN must initialize both r.* and s.* counters to (5, 1, 0, 1)"
    );

    let mut sa_no_opt_h = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 32_768, urgent_pointer: 0,
    };
    sa_no_opt_h.set_ace(0b010);
    let sa_no_opt = raw_seg(ip_of(reverse(t)), sa_no_opt_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
    rx_conn(&mut cli, ip_of(reverse(t)), dl1 + 1, 0, &sa_no_opt);
    assert!(cli.is_accecn());
    assert_eq!(
        cli.accecn_counters(),
        (5, 5, (1, 0, 1), (1, 0, 1)),
        "Client entering AccECN on optionless SYN/ACK must initialize both r.* and s.* to (5, 1, 0, 1)"
    );
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.2
//= type=test
//# Then it MUST comply with [RFC3168].

#[test]
fn rfc9768_server_classic_ecn_fallback_full_rfc3168_data_phase() {
    let t = tuple();
    let classic_cli_cfg = ConnectionConfig { ecn: true, ecn_initiate: true, accecn: false, ..accecn_cfg() };
    let (mut cli, mut srv, syn, synack, _) = handshake_conns(classic_cli_cfg, accecn_cfg(), 0, 0);
    assert_eq!(wire::parse(ip_of(t), &syn).unwrap().header.ace(), 0b011);
    let sa_seg = wire::parse(ip_of(reverse(t)), &synack).unwrap();
    assert_eq!((sa_seg.header.ace(), sa_seg.options.accecn), (0b001, None));
    assert!(!srv.is_accecn() && srv.transport_info().ecn_negotiated);
    assert_eq!(srv.state(), crate::State::Established);

    // 1. Server transmits fresh data with ECT(0) and AE=0.
    srv.write(&vec![0xaa; 4000]).unwrap();
    let mut srv_pkts = Vec::new();
    for k in 0..4u64 {
        let (p, ecn) = tx_conn(&mut srv, 10 + k).unwrap();
        let seg = wire::parse(ip_of(reverse(t)), &p).unwrap();
        assert_eq!(ecn, 2, "Classic ECN fallback server must set ECT(0) on fresh data");
        assert!(!seg.header.ae && seg.header.flags & CWR == 0);
        srv_pkts.push(p);
    }

    // 2. Incoming CE data -> Server echoes ECE with AE=0; incoming CWR clears ECE.
    cli.write(&[0x11; 200]).unwrap();
    let (c1, c1_ecn) = tx_conn(&mut cli, 20).unwrap();
    assert_eq!(c1_ecn, 2);
    rx_conn(&mut srv, ip_of(t), 21, 3, &c1); // CE!
    let (ack_ce, ack_ce_ecn) = tx_conn(&mut srv, 21).unwrap();
    let ack_ce_seg = wire::parse(ip_of(reverse(t)), &ack_ce).unwrap();
    assert_eq!(ack_ce_ecn, 0);
    assert!(!ack_ce_seg.header.ae && ack_ce_seg.header.flags & ECE != 0, "Server must echo ECE on CE");

    let cwr_h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 1201, acknowledgment: 5001, flags: ACK | CWR, ae: false, window: 65_535, urgent_pointer: 0,
    };
    let cwr_seg = raw_seg(ip_of(t), cwr_h, &Options::default(), &[0x22; 100]);
    rx_conn(&mut srv, ip_of(t), 22, 2, &cwr_seg);
    let (ack_cwr, _) = tx_conn(&mut srv, 22).unwrap();
    let ack_cwr_seg = wire::parse(ip_of(reverse(t)), &ack_cwr).unwrap();
    assert!(!ack_cwr_seg.header.ae && ack_cwr_seg.header.flags & ECE == 0, "CWR must clear Server ECE");

    // 3. Incoming ECE ACK while Server has data in flight -> cwnd cuts and next fresh data sets CWR once.
    let cwnd_before = srv.transport_info().cwnd;
    let ece_ack_h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 1301, acknowledgment: 5001 + 3000, flags: ACK | ECE, ae: false, window: 65_535, urgent_pointer: 0,
    };
    let ece_ack = raw_seg(ip_of(t), ece_ack_h, &Options::default(), &[]);
    rx_conn(&mut srv, ip_of(t), 25, 0, &ece_ack);
    assert!(srv.transport_info().cwnd < cwnd_before, "Classic ECN server must reduce cwnd on ECE");

    srv.write(&vec![0xbb; 2000]).unwrap();
    let (fresh1, ecn1) = tx_conn(&mut srv, 26).unwrap();
    let fresh1_seg = wire::parse(ip_of(reverse(t)), &fresh1).unwrap();
    assert_eq!(ecn1, 2);
    assert!(!fresh1_seg.header.ae && fresh1_seg.header.flags & CWR != 0, "first fresh data after ECE must set CWR");
    let ack_f1 = raw_seg(
        ip_of(t),
        Header { acknowledgment: 5001 + 5000, flags: ACK, ..ece_ack_h },
        &Options::default(),
        &[],
    );
    rx_conn(&mut srv, ip_of(t), 27, 0, &ack_f1);
    let (fresh2, ecn2) = tx_conn(&mut srv, 28).unwrap();
    let fresh2_seg = wire::parse(ip_of(reverse(t)), &fresh2).unwrap();
    assert_eq!(ecn2, 2);
    assert!(!fresh2_seg.header.ae && fresh2_seg.header.flags & CWR == 0, "second fresh data clears CWR");
    let _ = srv_pkts;
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.2
//= type=test
//# Host A MUST then enter the same feedback mode as it would have
//# entered had it been a responding host and received the same SYN.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.2
//= type=test
//# Then host A MUST send the same SYN/ACK as it would have sent had
//# it been a responding host.

#[test]
fn rfc9768_simultaneous_open_mode_matrix_and_syn_timeout_synack() {
    let t = tuple();
    let mk_crossing_syn = |ace: u8| {
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
        };
        h.set_ace(ace);
        raw_seg(ip_of(reverse(t)), h, &Options { mss: Some(1000), ..Options::default() }, &[])
    };

    // 1. Simultaneous-open feedback mode & SYN/ACK matrix with 0 prior SYN timeouts:
    //    (1,1,1) across all 4 IP-ECN values, forward-compat (1,0,0), Classic (0,1,1), Not-ECN (0,0,0).
    for (syn_ace, syn_tc, exp_accecn, exp_ecn_neg, exp_sa_ace, exp_opt) in [
        (0b111u8, 0u8, true, true, 0b010u8, true),
        (0b111, 1, true, true, 0b011, true),
        (0b111, 2, true, true, 0b100, true),
        (0b111, 3, true, true, 0b110, true),
        (0b100, 2, true, true, 0b100, true),
        (0b011, 0, false, true, 0b001, false),
        (0b000, 0, false, false, 0b000, false),
    ] {
        let mut a = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut a, 1).unwrap();
        let syn_b = mk_crossing_syn(syn_ace);
        rx_conn(&mut a, ip_of(reverse(t)), 2, syn_tc, &syn_b);
        assert_eq!(a.state(), crate::State::SynReceived);
        assert_eq!(a.is_accecn(), exp_accecn, "syn_ace={syn_ace:#05b} tc={syn_tc}");
        assert_eq!(a.transport_info().ecn_negotiated, exp_ecn_neg, "syn_ace={syn_ace:#05b} tc={syn_tc}");

        let (sa, sa_ecn) = tx_conn(&mut a, 2).unwrap();
        let sa_seg = wire::parse(ip_of(t), &sa).unwrap();
        assert_eq!(sa_ecn, 0);
        assert_eq!(sa_seg.header.flags & (SYN | ACK), SYN | ACK);
        assert_eq!(sa_seg.header.ace(), exp_sa_ace, "syn_ace={syn_ace:#05b} tc={syn_tc}");
        assert_eq!(sa_seg.options.accecn.is_some(), exp_opt, "syn_ace={syn_ace:#05b} tc={syn_tc}");
    }

    // 2. Regression (RFC 9768 §3.1.2): after 1 SYN timeout (SYN #2 still sent with (1,1,1),
    //    ecn_sent_plain == false), Host A's very first simultaneous-open SYN/ACK MUST emit proper
    //    Table 2 AccECN flags + AccECN Option and keep send_ect == true (and (0,0,1) for Classic).
    for (syn_tc, exp_sa_ace) in [(0u8, 0b010u8), (1, 0b011), (2, 0b100), (3, 0b110)] {
        let mut a = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn1, _) = tx_conn(&mut a, 1).unwrap();
        assert_eq!(wire::parse(ip_of(t), &syn1).unwrap().header.ace(), 0b111);

        let dl1 = a.next_deadline().unwrap();
        a.timeout(dl1).unwrap();
        let (syn2, _) = tx_conn(&mut a, dl1).unwrap();
        assert_eq!(wire::parse(ip_of(t), &syn2).unwrap().header.ace(), 0b111);

        let syn_b = mk_crossing_syn(0b111);
        rx_conn(&mut a, ip_of(reverse(t)), dl1 + 1, syn_tc, &syn_b);
        assert_eq!(a.state(), crate::State::SynReceived);
        assert!(a.is_accecn());

        let (sa, _) = tx_conn(&mut a, dl1 + 1).unwrap();
        let sa_seg = wire::parse(ip_of(t), &sa).unwrap();
        assert_eq!(
            sa_seg.header.ace(),
            exp_sa_ace,
            "syn_tc={syn_tc}: 1st sim-open SYN/ACK after 1 (1,1,1) SYN timeout must emit Table 2 ACE"
        );
        assert!(
            sa_seg.options.accecn.is_some(),
            "syn_tc={syn_tc}: 1st sim-open SYN/ACK after 1 (1,1,1) SYN timeout must include AccECN option"
        );

        let mut sa_b_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 32_768, urgent_pointer: 0,
        };
        sa_b_h.set_ace(0b010);
        let sa_b = raw_seg(ip_of(reverse(t)), sa_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), dl1 + 2, 0, &sa_b);
        assert_eq!(a.state(), crate::State::Established);
        let _ = tx_conn(&mut a, dl1 + 2); // 3rd-leg ACK
        assert!(a.transport_info().ecn_negotiated, "send_ect must remain enabled after 1 (1,1,1) SYN timeout");
        a.write(b"sim-ect-ok").unwrap();
        let (_, data_ecn) = tx_conn(&mut a, dl1 + 3).unwrap();
        assert_eq!(data_ecn, 2, "fresh data must still carry ECT(0)");
    }

    // Crossing Classic ECN (0,1,1) SYN after 1 (1,1,1) SYN timeout -> emits Classic (0,0,1) SYN/ACK.
    let mut a_classic = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
    let _ = tx_conn(&mut a_classic, 1).unwrap();
    let dl1 = a_classic.next_deadline().unwrap();
    a_classic.timeout(dl1).unwrap();
    let _ = tx_conn(&mut a_classic, dl1).unwrap();
    let syn_classic = mk_crossing_syn(0b011);
    rx_conn(&mut a_classic, ip_of(reverse(t)), dl1 + 1, 0, &syn_classic);
    assert!(!a_classic.is_accecn() && a_classic.transport_info().ecn_negotiated);
    let (sa_c, _) = tx_conn(&mut a_classic, dl1 + 1).unwrap();
    assert_eq!(wire::parse(ip_of(t), &sa_c).unwrap().header.ace(), 0b001);
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.2
//= type=test
//# When a TCP host enters TIME-WAIT or CLOSED
//# state, it ought to ignore any previous state about the negotiation
//# of AccECN for that connection and renegotiate the feedback mode
//# according to Table 2.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.3
//= type=test
//# |  For the avoidance of doubt, the behaviour described in the
//# |  present specification applies whether or not the three
//# |  remaining reserved TCP header flags are zero.

#[test]
fn rfc9768_time_wait_renegotiates_fresh_table2_and_reserved_flags_ignored() {
    let t = tuple();

    // Helper: set non-zero reserved bits (bytes[12] & 0x0e) and update TCP checksum (RFC 1624).
    let set_reserved_bits = |pkt: &mut [u8], res_bits: u8| {
        let old_word = u16::from_be_bytes([pkt[12], pkt[13]]);
        pkt[12] = (pkt[12] & !0x0e) | (res_bits & 0x0e);
        let new_word = u16::from_be_bytes([pkt[12], pkt[13]]);
        let old_ck = u16::from_be_bytes([pkt[16], pkt[17]]);
        let mut sum = u32::from(!old_ck) + u32::from(!old_word) + u32::from(new_word);
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let new_ck = !(sum as u16);
        pkt[16..18].copy_from_slice(&new_ck.to_be_bytes());
    };

    // 1. TIME-WAIT reopening renegotiates fresh Table 2 mode ((1,1,1), (0,1,1), (0,0,0)),
    //    ignoring prior AccECN state (r.cep = 7).
    let ts_cfg = ConnectionConfig { timestamps: true, ..accecn_cfg() };
    for (reopen_ace, exp_sa_ace, exp_accecn, exp_ecn_neg) in [
        (0b111u8, 0b010u8, true, true),
        (0b011, 0b001, false, true),
        (0b000, 0b000, false, false),
    ] {
        let mut srv = Endpoint::new(
            EndpointConfig {
                max_connections: 8,
                max_listeners: 2,
                reuse_time_wait: true,
                connection: ts_cfg.clone(),
                ..EndpointConfig::default()
            },
            [21; 32],
            0,
            |_| true,
        )
        .unwrap();
        let mut cli = Endpoint::new(
            EndpointConfig {
                max_connections: 8,
                max_listeners: 2,
                connection: ts_cfg.clone(),
                ..EndpointConfig::default()
            },
            [22; 32],
            0,
            |_| true,
        )
        .unwrap();
        let listener = srv.listen(t.remote, 4).unwrap();
        let cid1 = cli.connect(1, t.local, t.remote).unwrap();
        let mut buf = [0u8; 2048];

        // Complete initial AccECN handshake.
        let p = cli.poll_transmit(1, &mut buf, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(2, p.ip, p.ecn, &buf[..p.len]).unwrap();
        let p = srv.poll_transmit(2, &mut buf, 8).unwrap().packet.unwrap();
        cli.input_with_traffic_class(3, p.ip, p.ecn, &buf[..p.len]).unwrap();
        let p = cli.poll_transmit(3, &mut buf, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(4, p.ip, p.ecn, &buf[..p.len]).unwrap();
        let sid1 = srv.accept(listener).unwrap();

        // Advance server r.cep from 5 -> 7 via 2 CE-marked client data packets.
        for step in 0..2u64 {
            cli.write(cid1, &[0x55; 100]).unwrap();
            let dp = cli.poll_transmit(10 + step, &mut buf, 8).unwrap().packet.unwrap();
            srv.input_with_traffic_class(10 + step, dp.ip, 3, &buf[..dp.len]).unwrap();
            let ap = srv.poll_transmit(10 + step, &mut buf, 8).unwrap().packet.unwrap();
            cli.input_with_traffic_class(11 + step, ap.ip, ap.ecn, &buf[..ap.len]).unwrap();
        }
        assert_eq!(srv.slots[sid1.index()].as_ref().unwrap().connection.accecn_counters().0, 7);
        let mut drain = [0u8; 256];
        assert_eq!(srv.read(sid1, &mut drain).unwrap(), 200);

        // Server initiates active close -> enters TIME-WAIT.
        srv.close(sid1).unwrap();
        let sfin = srv.poll_transmit(20, &mut buf, 8).unwrap().packet.unwrap();
        cli.input_with_traffic_class(21, sfin.ip, sfin.ecn, &buf[..sfin.len]).unwrap();
        let cack = cli.poll_transmit(21, &mut buf, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(22, cack.ip, cack.ecn, &buf[..cack.len]).unwrap();
        cli.close(cid1).unwrap();
        let cfin = cli.poll_transmit(23, &mut buf, 8).unwrap().packet.unwrap();
        let cfin_seg = wire::parse(cfin.ip, &buf[..cfin.len]).unwrap();
        let last_cli_seq = cfin_seg.header.sequence.wrapping_add(1);
        let last_cli_ts = cfin_seg.options.timestamps.unwrap().0;
        srv.input_with_traffic_class(24, cfin.ip, cfin.ecn, &buf[..cfin.len]).unwrap();
        let _tw_ack = srv.poll_transmit(24, &mut buf, 8).unwrap().packet.unwrap();
        srv.release(sid1).unwrap();
        assert_eq!(srv.time_wait_connections(), 1);

        // Reopen exact same 4-tuple from TIME-WAIT with fresh SYN carrying `reopen_ace`.
        let mut reopen_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: last_cli_seq.wrapping_add(1000), acknowledgment: 0,
            flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
        };
        reopen_h.set_ace(reopen_ace);
        let reopen_syn = raw_seg(
            ip_of(t),
            reopen_h,
            &Options {
                mss: Some(1000),
                timestamps: Some((last_cli_ts.wrapping_add(100), 0)),
                sack_permitted: true,
                ..Options::default()
            },
            &[],
        );
        srv.input_with_traffic_class(100_000, ip_of(t), 0, &reopen_syn).unwrap();
        assert_eq!(srv.time_wait_connections(), 0, "reopen_ace={reopen_ace:#05b}: must reopen TIME-WAIT");
        let sa_p = srv.poll_transmit(100_000, &mut buf, 8).unwrap().packet.unwrap();
        let sa_seg = wire::parse(sa_p.ip, &buf[..sa_p.len]).unwrap();
        assert_eq!(sa_seg.header.ace(), exp_sa_ace, "reopen_ace={reopen_ace:#05b}: fresh Table 2 reply");
        assert_eq!(sa_seg.options.accecn.is_some(), exp_accecn);

        // Complete 3rd-leg ACK so listener accepts the fresh connection.
        let mut a3_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: reopen_h.sequence.wrapping_add(1),
            acknowledgment: sa_seg.header.sequence.wrapping_add(1),
            flags: ACK, ae: false, window: 32_768, urgent_pointer: 0,
        };
        if exp_accecn {
            a3_h.set_ace(0b010);
        }
        let a3 = raw_seg(
            ip_of(t),
            a3_h,
            &Options {
                timestamps: Some((last_cli_ts.wrapping_add(101), sa_seg.options.timestamps.unwrap().0)),
                accecn: exp_accecn
                    .then(|| AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 0, 1))
                    .flatten(),
                ..Options::default()
            },
            &[],
        );
        srv.input_with_traffic_class(100_001, ip_of(t), 0, &a3).unwrap();
        let sid2 = srv.accept(listener).unwrap();
        let conn2 = &srv.slots[sid2.index()].as_ref().unwrap().connection;
        assert_eq!(conn2.is_accecn(), exp_accecn);
        assert_eq!(conn2.transport_info().ecn_negotiated, exp_ecn_neg);
        if exp_accecn {
            assert_eq!(
                conn2.accecn_counters(),
                (5, 5, (1, 0, 1), (1, 0, 1)),
                "reopened AccECN connection must start fresh at r.cep=5 (ignoring old r.cep=7)"
            );
        }
    }

    // 2. Non-zero reserved TCP header bits (bytes[12] & 0x0e != 0) MUST NOT alter AccECN behavior
    //    on SYN, SYN/ACK, 3rd-leg ACK, post-handshake data/ACK, or Endpoint::input_batch.
    for res_bits in [0x02u8, 0x04, 0x08, 0x0e] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (mut syn, _) = tx_conn(&mut cli, 1).unwrap();
        set_reserved_bits(&mut syn, res_bits);
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        assert_eq!(syn_seg.header.ace(), 0b111);

        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
        assert!(srv.is_accecn());
        let (mut synack, _) = tx_conn(&mut srv, 2).unwrap();
        set_reserved_bits(&mut synack, res_bits);
        rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &synack);
        assert!(cli.is_accecn());
        let (mut ack3, _) = tx_conn(&mut cli, 3).unwrap();
        set_reserved_bits(&mut ack3, res_bits);
        rx_conn(&mut srv, ip_of(t), 4, 0, &ack3);
        assert_eq!((cli.state(), srv.state()), (crate::State::Established, crate::State::Established));

        confirm_peer_established(&mut cli, 5001, 1001);
        cli.write(&[0xab; 1000]).unwrap();
        let (mut data, _) = tx_conn(&mut cli, 10).unwrap();
        set_reserved_bits(&mut data, res_bits);
        rx_conn(&mut srv, ip_of(t), 11, 3, &data); // CE!
        assert_eq!(srv.accecn_counters().0, 6, "res_bits={res_bits:#x}: CE data must increment r_cep");
        let (mut ack, _) = tx_conn(&mut srv, 11).unwrap();
        assert_eq!(wire::parse(ip_of(reverse(t)), &ack).unwrap().header.ace(), 6);
        set_reserved_bits(&mut ack, res_bits);
        let cwnd_before = cli.transport_info().cwnd;
        rx_conn(&mut cli, ip_of(reverse(t)), 12, 0, &ack);
        assert_eq!(cli.accecn_counters().1, 6, "res_bits={res_bits:#x}: ACE must decode identically");
        assert!(cli.transport_info().cwnd < cwnd_before);
    }

    // Batch RX path with non-zero reserved bits diverts safely to scalar slow path with identical AccECN.
    let (mut cli_ep, mut srv_ep, cid_b, sid_b) = ep_pair_accecn(accecn_cfg(), accecn_cfg());
    let mut b = [0u8; 2048];
    cli_ep.write(cid_b, &[0xcd; 500]).unwrap();
    let dp = cli_ep.poll_transmit(10, &mut b, 8).unwrap().packet.unwrap();
    let mut wire_bytes = b[..dp.len].to_vec();
    set_reserved_bits(&mut wire_bytes, 0x0e);
    let mut batch = [BatchSegment {
        ip: dp.ip,
        traffic_class: 3,
        tcp: wire_bytes.as_slice(),
        metadata: RxPacketMetadata::default(),
        backing: None,
        rss_hash: 0,
    }];
    let summary = srv_ep.input_batch(11, &mut batch).unwrap();
    assert_eq!(summary.processed, 1);
    assert_eq!(srv_ep.slots[sid_b.index()].as_ref().unwrap().connection.accecn_counters().0, 6);
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST NOT switch into a different feedback mode from the one it
//# first entered according to Table 2, no matter whether it
//# subsequently receives valid SYNs or Acceptable SYN/ACKs of
//# different types;

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  SHOULD ignore the TCP-ECN flags in SYNs or SYN/ACKs that are
//# received after the implementation reaches the ESTABLISHED
//# state, in line with the general TCP approach [RFC9293];

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST feed back the IP-ECN field on the latest valid SYN or
//# acceptable SYN/ACK to arrive.

#[test]
fn rfc9768_classic_ecn_no_mode_switch_post_established_and_latest_syn_ip_ecn() {
    let t = tuple();

    // 1. Regression (RFC 9768 §3.1.5): AccECN-capable host that entered ClassicEcn receives
    //    (a) a valid retransmitted (0,0,0) SYN (server) or (b) an Acceptable (0,0,0) SYN/ACK
    //    (simultaneous open) -> MUST stay in ClassicEcn (continue ECE echo + ECE cwnd cut)
    //    while suppressing outgoing ECT!
    {
        // (a) Server entered ClassicEcn on (0,1,1) SYN, then receives valid (0,0,0) SYN.
        let mut syn_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
        };
        syn_h.set_ace(0b011);
        let syn_classic = raw_seg(ip_of(t), syn_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        let syn_classic_seg = wire::parse(ip_of(t), &syn_classic).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 1, &syn_classic_seg, 0).unwrap();
        let (sa1, _) = tx_conn(&mut srv, 1).unwrap();
        assert_eq!(wire::parse(ip_of(reverse(t)), &sa1).unwrap().header.ace(), 0b001);

        syn_h.set_ace(0b000);
        let syn_plain = raw_seg(ip_of(t), syn_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut srv, ip_of(t), 2, 0, &syn_plain);
        let _ = tx_conn(&mut srv, 2); // retransmitted SYN/ACK

        let ack3_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        let ack3 = raw_seg(ip_of(t), ack3_h, &Options::default(), &[]);
        rx_conn(&mut srv, ip_of(t), 3, 0, &ack3);
        assert_eq!(srv.state(), crate::State::Established);
        assert!(!srv.is_accecn());

        // Outgoing data MUST be Not-ECT (ecn == 0), preserving RFC 3168 §6.1.1/§6.1.1.1.
        srv.write(&vec![0xaa; 4000]).unwrap();
        for k in 0..4u64 {
            let (_, ecn) = tx_conn(&mut srv, 10 + k).unwrap();
            assert_eq!(ecn, 0, "ClassicEcn server after (0,0,0) SYN must suppress outgoing ECT");
        }
        // Incoming CE data MUST still echo ECE (ClassicEcn feedback mode preserved!).
        let ce_data = raw_seg(ip_of(t), ack3_h, &Options::default(), &[0x11; 100]);
        rx_conn(&mut srv, ip_of(t), 20, 3, &ce_data);
        let (echo_ack, _) = tx_conn(&mut srv, 20).unwrap();
        let echo_seg = wire::parse(ip_of(reverse(t)), &echo_ack).unwrap();
        assert!(!echo_seg.header.ae && echo_seg.header.flags & ECE != 0, "must stay in ClassicEcn and echo ECE");
        // Incoming ECE ACK MUST still trigger ClassicEcn congestion response!
        let cwnd_before = srv.transport_info().cwnd;
        let ece_ack = raw_seg(
            ip_of(t),
            Header { sequence: 1101, acknowledgment: 5001 + 2000, flags: ACK | ECE, ..ack3_h },
            &Options::default(),
            &[],
        );
        rx_conn(&mut srv, ip_of(t), 25, 0, &ece_ack);
        assert!(srv.transport_info().cwnd < cwnd_before, "ClassicEcn server must still react to ECE after (0,0,0) SYN");
    }
    {
        // (b) Simultaneous open: Host A entered ClassicEcn on crossing (0,1,1) SYN, then receives
        //     Acceptable (0,0,0) SYN/ACK -> stays in ClassicEcn while sending Not-ECT!
        let mut a = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut a, 1).unwrap();
        let mut syn_b_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
        };
        syn_b_h.set_ace(0b011);
        let syn_b = raw_seg(ip_of(reverse(t)), syn_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 2, 0, &syn_b);
        let (sa_a, _) = tx_conn(&mut a, 2).unwrap();
        assert_eq!(wire::parse(ip_of(t), &sa_a).unwrap().header.ace(), 0b001);

        let mut sa_b_h = Header { sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ..syn_b_h };
        sa_b_h.set_ace(0b000);
        let sa_b = raw_seg(ip_of(reverse(t)), sa_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut a, ip_of(reverse(t)), 3, 0, &sa_b);
        assert_eq!(a.state(), crate::State::Established);
        let _ = tx_conn(&mut a, 3); // ACK

        a.write(&vec![0xbb; 4000]).unwrap();
        for k in 0..4u64 {
            let (_, ecn) = tx_conn(&mut a, 10 + k).unwrap();
            assert_eq!(ecn, 0, "ClassicEcn sim-open host after (0,0,0) SYN/ACK must send Not-ECT");
        }
        let ce_in = raw_seg(
            ip_of(reverse(t)),
            Header { sequence: 5001, acknowledgment: 1001, flags: ACK, ..syn_b_h },
            &Options::default(),
            &[0x22; 100],
        );
        rx_conn(&mut a, ip_of(reverse(t)), 20, 3, &ce_in);
        let (echo_a, _) = tx_conn(&mut a, 20).unwrap();
        let echo_a_seg = wire::parse(ip_of(t), &echo_a).unwrap();
        assert!(!echo_a_seg.header.ae && echo_a_seg.header.flags & ECE != 0, "sim-open ClassicEcn must echo ECE");

        let cwnd_before = a.transport_info().cwnd;
        let ece_in = raw_seg(
            ip_of(reverse(t)),
            Header { sequence: 5101, acknowledgment: 1001 + 2000, flags: ACK | ECE, ..syn_b_h },
            &Options::default(),
            &[],
        );
        rx_conn(&mut a, ip_of(reverse(t)), 25, 0, &ece_in);
        assert!(a.transport_info().cwnd < cwnd_before, "sim-open ClassicEcn must still react to ECE");
    }

    // 2. Post-ESTABLISHED SYNs and SYN/ACKs with conflicting TCP-ECN flags MUST be ignored
    //    (no RST, no mode switch, no send_ect disable, unchanged AccECN feedback).
    {
        let (mut cli, mut srv, _, _, _) = handshake_conns_confirmed(accecn_cfg(), accecn_cfg(), 0, 0);
        for (flags, ace) in [
            (SYN, 0b011u8),
            (SYN, 0b000),
            (SYN | ACK, 0b001),
            (SYN | ACK, 0b000),
        ] {
            let mut h_to_srv = Header {
                source_port: t.local.port(), destination_port: t.remote.port(),
                sequence: 1000, acknowledgment: if flags & ACK != 0 { 5001 } else { 0 },
                flags, ae: false, window: 32_768, urgent_pointer: 0,
            };
            h_to_srv.set_ace(ace);
            let seg_srv = raw_seg(ip_of(t), h_to_srv, &Options::default(), &[]);
            rx_conn(&mut srv, ip_of(t), 20, 0, &seg_srv);
            if let Some((reply, _)) = tx_conn(&mut srv, 20) {
                assert_eq!(wire::parse(ip_of(reverse(t)), &reply).unwrap().header.flags & wire::RST, 0);
            }
            assert_eq!(srv.state(), crate::State::Established);
            assert!(srv.is_accecn() && srv.transport_info().ecn_negotiated);

            let mut h_to_cli = Header {
                source_port: t.remote.port(), destination_port: t.local.port(),
                sequence: 5000, acknowledgment: if flags & ACK != 0 { 1001 } else { 0 },
                flags, ae: false, window: 32_768, urgent_pointer: 0,
            };
            h_to_cli.set_ace(ace);
            let seg_cli = raw_seg(ip_of(reverse(t)), h_to_cli, &Options::default(), &[]);
            rx_conn(&mut cli, ip_of(reverse(t)), 21, 0, &seg_cli);
            if let Some((reply, _)) = tx_conn(&mut cli, 21) {
                assert_eq!(wire::parse(ip_of(t), &reply).unwrap().header.flags & wire::RST, 0);
            }
            assert_eq!(cli.state(), crate::State::Established);
            assert!(cli.is_accecn() && cli.transport_info().ecn_negotiated);
        }
        // Verify both endpoints still send ECT(0) and encode live AccECN feedback.
        cli.write(b"still-accecn").unwrap();
        let (d, d_ecn) = tx_conn(&mut cli, 30).unwrap();
        assert_eq!(d_ecn, 2);
        rx_conn(&mut srv, ip_of(t), 31, 3, &d);
        let (a, _) = tx_conn(&mut srv, 31).unwrap();
        assert_eq!(wire::parse(ip_of(reverse(t)), &a).unwrap().header.ace(), 6);
    }

    // 3. Server feeds back the IP-ECN codepoint of the LATEST valid SYN to arrive (r.cep stays 5).
    {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
        let (sa1, _) = tx_conn(&mut srv, 2).unwrap();
        assert_eq!(wire::parse(ip_of(reverse(t)), &sa1).unwrap().header.ace(), 0b010);
        assert_eq!(srv.accecn_counters().0, 5);

        for (i, (next_tc, exp_ace)) in [(2u8, 0b100u8), (3, 0b110), (1, 0b011)].into_iter().enumerate() {
            let now = 10 + i as u64;
            rx_conn(&mut srv, ip_of(t), now, next_tc, &syn);
            let (sa_n, _) = tx_conn(&mut srv, now).unwrap();
            assert_eq!(
                wire::parse(ip_of(reverse(t)), &sa_n).unwrap().header.ace(),
                exp_ace,
                "latest retransmitted SYN with tc={next_tc} must update SYN/ACK Table 2 flags"
            );
            assert_eq!(srv.accecn_counters().0, 5, "CE on retransmitted SYN must not increment r.cep");
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  is still obliged to respond appropriately to congestion
//# feedback, even when it is solely sending non-ECN-capable
//# packets (for rationale, some examples and some exceptions see
//# Sections 3.2.2.3 and 3.2.2.4);

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  is still obliged to respond appropriately to congestion
//# feedback, even if it has sent or received a SYN or SYN/ACK
//# packet with (AE,CWR,ECE) = (0,0,0) during the handshake;

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.3
//= type=test
//# However, the TCP Client MUST
//# remain in the AccECN feedback mode and it MUST continue to feed
//# back any ECN markings on arriving packets (in its role as Data
//# Receiver).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.3
//= type=test
//# However, the Server
//# MUST remain in the AccECN feedback mode and it MUST continue to
//# feed back any ECN markings on arriving packets (in its role as
//# Data Receiver).

#[test]
fn rfc9768_mangling_feedback_and_congestion_response_while_not_ect_or_zero_hs() {
    let t = tuple();

    // 1. Mangled Client (SYN Not-ECT -> SYN/ACK reports ECT(0) 0b100):
    //    - sends solely Not-ECT data,
    //    - STILL feeds back incoming ECT(0)/ECT(1)/CE packets (r.cep, ACE, byte counters), AND
    //    - STILL reduces cwnd on post-handshake CE feedback!
    {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut cli, 1).unwrap();
        let mut sa_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        sa_h.set_ace(0b100); // mangled Not-ECT -> ECT(0)
        let sa = raw_seg(ip_of(reverse(t)), sa_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 2, 0, &sa);
        assert!(cli.is_accecn() && cli.accecn_bleached() && !cli.transport_info().ecn_negotiated);
        let _ = tx_conn(&mut cli, 2).unwrap(); // 3rd-leg ACK
        confirm_peer_established(&mut cli, 5001, 1001);

        // Deliver incoming ECT(0) 200B, ECT(1) 150B, and CE 300B -> Client feeds back all of them.
        let mut in_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: 1001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        in_h.set_ace(5);
        for (i, (len, tc)) in [(200usize, 2u8), (150, 1), (300, 3)].into_iter().enumerate() {
            let now = 10 + i as u64;
            let p = raw_seg(ip_of(reverse(t)), in_h, &Options::default(), &vec![0x42; len]);
            rx_conn(&mut cli, ip_of(reverse(t)), now, tc, &p);
            in_h.sequence = in_h.sequence.wrapping_add(len as u32);
            let (ack, _) = tx_conn(&mut cli, now).unwrap();
            let aseg = wire::parse(ip_of(t), &ack).unwrap();
            if tc == 3 {
                assert_eq!(aseg.header.ace(), 6);
                assert_eq!(aseg.options.accecn.and_then(|o| o.eceb()), Some(300));
            }
        }
        assert_eq!(cli.accecn_counters().0, 6);
        assert_eq!(cli.accecn_counters().2, (201, 300, 151));

        // Client sends Not-ECT data and STILL cuts cwnd when post-handshake CE feedback arrives!
        cli.write(&vec![0xaa; 2000]).unwrap();
        let (_, ecn1) = tx_conn(&mut cli, 20).unwrap();
        let (_, ecn2) = tx_conn(&mut cli, 21).unwrap();
        assert_eq!((ecn1, ecn2), (0, 0));
        let cwnd_before = cli.transport_info().cwnd;
        let mut ce_fb_h = Header { acknowledgment: 1001 + 1000, ..in_h };
        ce_fb_h.set_ace(6);
        let ce_fb = raw_seg(ip_of(reverse(t)), ce_fb_h, &Options::default(), &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 25, 0, &ce_fb);
        assert_eq!(cli.accecn_counters().1, 6);
        assert!(cli.transport_info().cwnd < cwnd_before, "Not-ECT AccECN sender must still cut cwnd on CE feedback");
    }

    // 2. Mangled Server (Not-ECT SYN/ACK -> 3rd-leg ACK reports 0b011/0b100/0b110):
    //    disables Server ECT while continuing AccECN receiver feedback on arriving CE/ECT data.
    for mangled_ace in [0b011u8, 0b100, 0b110] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
        let _ = tx_conn(&mut srv, 2).unwrap();
        let mut a3_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        a3_h.set_ace(mangled_ace);
        let a3 = raw_seg(ip_of(t), a3_h, &Options::default(), &[]);
        rx_conn(&mut srv, ip_of(t), 3, 0, &a3);
        assert!(srv.is_accecn() && srv.accecn_bleached() && !srv.transport_info().ecn_negotiated);

        srv.write(b"not-ect-srv").unwrap();
        let (_, srv_ecn) = tx_conn(&mut srv, 4).unwrap();
        assert_eq!(srv_ecn, 0, "mangled_ace={mangled_ace:#05b}: server must send Not-ECT");

        let mut d_h = Header { sequence: 1001, acknowledgment: 5001, ..a3_h };
        d_h.set_ace(if mangled_ace == 0b110 { 6 } else { 5 });
        let d_e0 = raw_seg(ip_of(t), d_h, &Options::default(), &[0x11; 250]);
        rx_conn(&mut srv, ip_of(t), 10, 2, &d_e0);
        let (ack_e0, _) = tx_conn(&mut srv, 10).unwrap();
        assert_eq!(wire::parse(ip_of(reverse(t)), &ack_e0).unwrap().options.accecn.and_then(|o| o.ee0b()), Some(251));

        d_h.sequence = 1251;
        let d_ce = raw_seg(ip_of(t), d_h, &Options::default(), &[0x22; 350]);
        rx_conn(&mut srv, ip_of(t), 11, 3, &d_ce);
        let (ack_ce, _) = tx_conn(&mut srv, 11).unwrap();
        let ack_ce_seg = wire::parse(ip_of(reverse(t)), &ack_ce).unwrap();
        assert_eq!(srv.accecn_counters().0, 6);
        assert_eq!(srv.accecn_counters().2, (251, 350, 1));
        assert_eq!(ack_ce_seg.header.ace(), 6);
        assert_eq!(ack_ce_seg.options.accecn.and_then(|o| o.eceb()), Some(350));
    }

    // 3. Respond to post-handshake CE feedback after sending or receiving (0,0,0) SYN or SYN/ACK.
    // (a) Server received (0,0,0) retransmitted SYN during handshake.
    {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn1, _) = tx_conn(&mut cli, 1).unwrap();
        let syn1_seg = wire::parse(ip_of(t), &syn1).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn1_seg, 0).unwrap();
        let _ = tx_conn(&mut srv, 2).unwrap();
        let mut syn0_h = syn1_seg.header;
        syn0_h.set_ace(0b000);
        let syn0 = raw_seg(ip_of(t), syn0_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
        rx_conn(&mut srv, ip_of(t), 3, 0, &syn0);
        let _ = tx_conn(&mut srv, 3).unwrap();
        let mut a3_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        a3_h.set_ace(0b010);
        rx_conn(&mut srv, ip_of(t), 4, 0, &raw_seg(ip_of(t), a3_h, &Options::default(), &[]));

        srv.write(&vec![0xaa; 2000]).unwrap();
        assert_eq!(tx_conn(&mut srv, 10).unwrap().1, 0);
        assert_eq!(tx_conn(&mut srv, 11).unwrap().1, 0);
        let cwnd_before = srv.transport_info().cwnd;
        assert!(cwnd_before > 1000);
        let mut fb_h = Header { acknowledgment: 6001, ..a3_h };
        fb_h.set_ace(6);
        rx_conn(&mut srv, ip_of(t), 15, 0, &raw_seg(ip_of(t), fb_h, &Options::default(), &[]));
        assert_eq!(srv.accecn_counters().1, 6);
        assert!(srv.transport_info().cwnd < cwnd_before, "Server must respond to CE after (0,0,0) SYN");
    }
    // (b) Server sent (0,0,0) SYN/ACK after 2 SYN/ACK timeouts.
    {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
        let (sa0, _) = tx_conn(&mut srv, 2).unwrap();
        let dl1 = srv.next_deadline().unwrap();
        srv.timeout(dl1).unwrap();
        let _ = tx_conn(&mut srv, dl1).unwrap();
        let dl2 = srv.next_deadline().unwrap();
        srv.timeout(dl2).unwrap();
        let (sa2, _) = tx_conn(&mut srv, dl2).unwrap();
        assert_eq!(wire::parse(ip_of(reverse(t)), &sa2).unwrap().header.ace(), 0b000);
        rx_conn(&mut cli, ip_of(reverse(t)), dl2 + 1, 0, &sa0);
        let (ack3, _) = tx_conn(&mut cli, dl2 + 1).unwrap();
        rx_conn(&mut srv, ip_of(t), dl2 + 2, 0, &ack3);

        // Open cwnd > 1 SMSS using clean Not-ECT segments + ACKs so cwnd reduction is observable.
        let mut seq_ack = 5001u32;
        let mut ts = dl2 + 10;
        while srv.transport_info().cwnd < 4_000 {
            srv.write(&vec![0x11; 1000]).unwrap();
            assert_eq!(tx_conn(&mut srv, ts).unwrap().1, 0);
            seq_ack = seq_ack.wrapping_add(1000);
            let mut h = Header {
                source_port: t.local.port(), destination_port: t.remote.port(),
                sequence: 1001, acknowledgment: seq_ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
            };
            h.set_ace(5);
            rx_conn(&mut srv, ip_of(t), ts + 1, 0, &raw_seg(ip_of(t), h, &Options::default(), &[]));
            ts += 2;
        }
        let cwnd_before = srv.transport_info().cwnd;
        srv.write(&vec![0x22; 2000]).unwrap();
        assert_eq!(tx_conn(&mut srv, ts).unwrap().1, 0);
        assert_eq!(tx_conn(&mut srv, ts + 1).unwrap().1, 0);
        let mut h_ce = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: seq_ack.wrapping_add(1000), flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h_ce.set_ace(6);
        rx_conn(&mut srv, ip_of(t), ts + 5, 0, &raw_seg(ip_of(t), h_ce, &Options::default(), &[]));
        assert_eq!(srv.accecn_counters().1, 6);
        assert!(srv.transport_info().cwnd < cwnd_before, "Server must respond to CE after sending (0,0,0) SYN/ACK");
    }
    // (c) Client received (0,0,0) SYN/ACK during simultaneous open.
    {
        let mut a = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut a, 1).unwrap();
        let mut syn_b_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 65_535, urgent_pointer: 0,
        };
        syn_b_h.set_ace(0b111);
        rx_conn(&mut a, ip_of(reverse(t)), 2, 0, &raw_seg(ip_of(reverse(t)), syn_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]));
        let _ = tx_conn(&mut a, 2).unwrap();
        let mut sa_b_h = Header { acknowledgment: 1001, flags: SYN | ACK, ..syn_b_h };
        sa_b_h.set_ace(0b000);
        rx_conn(&mut a, ip_of(reverse(t)), 3, 0, &raw_seg(ip_of(reverse(t)), sa_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]));
        let _ = tx_conn(&mut a, 3).unwrap();
        let mut hs_ack_h = Header { sequence: 5001, acknowledgment: 1001, flags: ACK, ..syn_b_h };
        hs_ack_h.set_ace(0b010);
        rx_conn(&mut a, ip_of(reverse(t)), 4, 0, &raw_seg(ip_of(reverse(t)), hs_ack_h, &Options::default(), &[]));

        a.write(&vec![0x33; 2000]).unwrap();
        assert_eq!(tx_conn(&mut a, 10).unwrap().1, 0);
        assert_eq!(tx_conn(&mut a, 11).unwrap().1, 0);
        let cwnd_before = a.transport_info().cwnd;
        assert!(cwnd_before > 1000);
        let mut fb_h = Header { acknowledgment: 2001, ..hs_ack_h };
        fb_h.set_ace(6);
        rx_conn(&mut a, ip_of(reverse(t)), 15, 0, &raw_seg(ip_of(reverse(t)), fb_h, &Options::default(), &[]));
        assert_eq!(a.accecn_counters().1, 6);
        assert!(a.transport_info().cwnd < cwnd_before, "Client must respond to CE after (0,0,0) SYN/ACK");
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST NOT set CWR to indicate that it has received and responded
//# to indications of congestion.

//= https://www.rfc-editor.org/rfc/rfc9768#section-4
//= type=test
//# *  In Section 6.1.2 (The TCP Sender) of [RFC3168], all mentions of a
//# congestion response to an ECN-Echo (ECE) ACK packet are updated by
//# Section 3.2 of the present specification to mean an increment to
//# the sender's count of CE-marked packets, s.cep.  And the
//# requirements to set the CWR flag no longer apply, as specified in
//# Section 3.1.5 of the present specification.

#[test]
fn rfc9768_sender_s_cep_congestion_response_and_no_classic_cwr() {
    let t = tuple();
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Iw10,
        ..accecn_cfg()
    };
    let (mut cli, _srv, _, _, _) = handshake_conns_confirmed(cfg.clone(), cfg, 0, 0);
    assert_eq!(cli.accecn_counters().0, 5, "r.cep == 5 (0b101) has CWR bit == 0");

    // 1. ECN congestion response triggered by s.cep increment cuts cwnd AND omits classic CWR on next fresh data.
    cli.write(&vec![0xaa; 6000]).unwrap();
    for k in 0..6u64 {
        let (_, ecn) = tx_conn(&mut cli, 10 + k).unwrap();
        assert_eq!(ecn, 2);
    }
    let cwnd_before = cli.transport_info().cwnd;
    let mut ack_h = Header {
        source_port: t.remote.port(), destination_port: t.local.port(),
        sequence: 5001, acknowledgment: 1001 + 5000, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
    };
    ack_h.set_ace(6); // s.cep 5 -> 6
    rx_conn(&mut cli, ip_of(reverse(t)), 20, 0, &raw_seg(ip_of(reverse(t)), ack_h, &Options::default(), &[]));
    assert_eq!(cli.accecn_counters().1, 6);
    assert!(cli.transport_info().cwnd < cwnd_before, "s.cep increment must cut cwnd");

    cli.write(&vec![0xbb; 1000]).unwrap();
    let (fresh, fresh_ecn) = tx_conn(&mut cli, 21).unwrap();
    let fresh_seg = wire::parse(ip_of(t), &fresh).unwrap();
    assert_eq!(fresh_ecn, 2);
    assert_eq!(fresh_seg.header.flags & CWR, 0, "AccECN sender MUST NOT set classic CWR after ECN cut");
    assert_eq!(fresh_seg.header.ace(), 5, "ACE must remain r.cep & 7 == 5 (not 7)");

    // 2. Idle cwnd reduction also MUST NOT set classic CWR on fresh data under AccECN.
    let cfg_idle = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Rfc5681,
        ..accecn_cfg()
    };
    let (mut cli2, _srv2, _, _, _) = handshake_conns_confirmed(cfg_idle.clone(), cfg_idle, 0, 0);
    assert_eq!(cli2.transport_info().cwnd, 4_000);
    let mut seq_ack = 1001u32;
    let mut e0b = 1u32;
    let mut ts = 10u64;
    for _ in 0..6 {
        cli2.write(&vec![0x11; 1000]).unwrap();
        assert_eq!(tx_conn(&mut cli2, ts).unwrap().1, 2);
        seq_ack = seq_ack.wrapping_add(1000);
        e0b += 1000;
        let mut h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: seq_ack, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0);
        rx_conn(&mut cli2, ip_of(reverse(t)), ts + 1, 0, &raw_seg(ip_of(reverse(t)), h, &Options { accecn: opt, ..Options::default() }, &[]));
        ts += 2;
    }
    let cwnd_before_idle = cli2.transport_info().cwnd;
    assert!(cwnd_before_idle > 4_000);
    let idle_now = ts + 5_000_000;
    cli2.write(&vec![0xcc; 1000]).unwrap();
    let (idle_pkt, idle_ecn) = tx_conn(&mut cli2, idle_now).unwrap();
    let idle_seg = wire::parse(ip_of(t), &idle_pkt).unwrap();
    assert!(cli2.transport_info().cwnd < cwnd_before_idle, "idle restart must reduce cwnd");
    assert_eq!(idle_ecn, 2);
    assert_eq!(idle_seg.header.flags & CWR, 0, "AccECN sender MUST NOT set classic CWR after idle cwnd cut");
    assert_eq!(idle_seg.header.ace(), 5);
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.4
//= type=test
//# Therefore, it is NOT RECOMMENDED for either
//# Data Sender to explicitly test for zeroing/bleaching of the ACE field
//# after the three-way handshake.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.4
//= type=test
//# Further, the Data Sender MUST NOT test whether the arriving counter
//# in the initial ACE field has been initialized to a specific valid
//# value.

#[test]
fn rfc9768_post_handshake_initial_ace_values_and_zero_no_bleach() {
    let t = tuple();
    for init_ace in [0u8, 1, 2, 3, 4, 7] {
        let exp_s_cep = 5 + ((u64::from(init_ace) + 8 - 5) & 7);

        // Client sender: very first post-handshake ACK carries `init_ace` (including 0!).
        let (mut cli, _srv, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        cli.write(&[0xaa; 1000]).unwrap();
        let (c1, c1_ecn) = tx_conn(&mut cli, 10).unwrap();
        assert_eq!(c1_ecn, 2);
        let c1_len = wire::parse(ip_of(t), &c1).unwrap().payload.len() as u32;
        let mut h_cli = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: 1001 + c1_len, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h_cli.set_ace(init_ace);
        rx_conn(&mut cli, ip_of(reverse(t)), 15, 0, &raw_seg(ip_of(reverse(t)), h_cli, &Options::default(), &[]));
        assert!(!cli.accecn_bleached(), "client init_ace={init_ace}: must not mark bleached");
        assert!(cli.transport_info().ecn_negotiated);
        assert_eq!(cli.accecn_counters().1, exp_s_cep, "client init_ace={init_ace}: mod-8 s_cep");
        cli.write(&[0xbb; 500]).unwrap();
        let (_, c2_ecn) = tx_conn(&mut cli, 20).unwrap();
        assert_eq!(c2_ecn, 2, "client init_ace={init_ace}: must keep sending ECT(0)");

        // Server sender: very first post-handshake ACK carries `init_ace` (including 0!).
        let (_cli2, mut srv, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        srv.write(&[0xaa; 1000]).unwrap();
        let (s1, s1_ecn) = tx_conn(&mut srv, 10).unwrap();
        assert_eq!(s1_ecn, 2);
        let s1_len = wire::parse(ip_of(reverse(t)), &s1).unwrap().payload.len() as u32;
        let mut h_srv = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: 5001 + s1_len, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h_srv.set_ace(init_ace);
        rx_conn(&mut srv, ip_of(t), 15, 0, &raw_seg(ip_of(t), h_srv, &Options::default(), &[]));
        assert!(!srv.accecn_bleached(), "server init_ace={init_ace}: must not mark bleached");
        assert!(srv.transport_info().ecn_negotiated);
        assert_eq!(srv.accecn_counters().1, exp_s_cep, "server init_ace={init_ace}: mod-8 s_cep");
        srv.write(&[0xbb; 500]).unwrap();
        let (_, s2_ecn) = tx_conn(&mut srv, 20).unwrap();
        assert_eq!(s2_ecn, 2, "server init_ace={init_ace}: must keep sending ECT(0)");
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.1
//= type=test
//# Change-Triggered ACKs:  An AccECN Data Receiver SHOULD emit an ACK
//# whenever a data packet marked CE arrives after the previous packet
//# was not CE.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.1
//= type=test
//# If
//# there is unacknowledged data at the receiver, 'n' SHOULD be 2.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.1
//= type=test
//# All
//# that is necessary here is to require that these ACKs of ACKs MUST NOT
//# contain any SACK blocks (which would normally not happen anyway).

#[test]
fn rfc9768_delayed_ack_change_triggered_n2_and_ack_of_acks_no_sack() {
    let t = tuple();

    // 1. Delayed-ACK Change-Triggered (non-CE -> CE) vs consecutive CE data n=2 (RFC 9768 §3.2.2.5.1).
    let delayed_cfg = ConnectionConfig { delayed_ack_us: 200_000, ..accecn_cfg() };
    let (_cli, mut srv, _, _, _) = handshake_conns(delayed_cfg.clone(), delayed_cfg, 0, 0);
    let mut seq = 1001u32;
    let mk_seg = |seq: u32, payload: &[u8]| {
        let mut h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        h.set_ace(5);
        raw_seg(ip_of(t), h, &Options::default(), payload)
    };

    // (a) Single non-CE data packet is delayed.
    rx_conn(&mut srv, ip_of(t), 10, 2, &mk_seg(seq, &[0x11; 100]));
    seq += 100;
    assert!(tx_conn(&mut srv, 10).is_none(), "single non-CE data segment must be delayed");
    let dl = srv.next_deadline().unwrap();
    srv.timeout(dl).unwrap();
    let (a0, _) = tx_conn(&mut srv, dl).unwrap();
    assert_eq!(wire::parse(ip_of(reverse(t)), &a0).unwrap().header.acknowledgment, seq);

    // (b) non-CE data -> CE data (unacked_segments 0 -> 1): Change-Triggered ACK fires immediately!
    rx_conn(&mut srv, ip_of(t), dl + 10, 3, &mk_seg(seq, &[0x22; 100]));
    seq += 100;
    let (a1, _) = tx_conn(&mut srv, dl + 10).expect("non-CE -> CE data MUST trigger immediate ACK");
    let a1_seg = wire::parse(ip_of(reverse(t)), &a1).unwrap();
    assert_eq!((a1_seg.header.acknowledgment, a1_seg.header.ace()), (seq, 6));

    // (c) Consecutive CE data packet #1 after CE (ce_since_ack == 1 < n=2): MUST be delayed!
    rx_conn(&mut srv, ip_of(t), dl + 20, 3, &mk_seg(seq, &[0x33; 100]));
    seq += 100;
    assert!(
        tx_conn(&mut srv, dl + 20).is_none(),
        "1st consecutive CE data packet after CE must wait for n=2 (not fire at n=1)"
    );
    assert_eq!((srv.accecn_counters().0, srv.accecn_ce_since_ack()), (7, 1));

    // (d) Consecutive CE data packet #2 (ce_since_ack == 2 >= n=2): fires immediately!
    rx_conn(&mut srv, ip_of(t), dl + 30, 3, &mk_seg(seq, &[0x44; 100]));
    seq += 100;
    let (a2, _) = tx_conn(&mut srv, dl + 30).expect("2nd consecutive CE data packet must trigger n=2 ACK");
    let a2_seg = wire::parse(ip_of(reverse(t)), &a2).unwrap();
    assert_eq!((a2_seg.header.acknowledgment, a2_seg.header.ace()), (seq, 8 % 8));

    // (e) Consecutive CE data packet (held, unacked_segments=1) + CE pure ACK -> n=2 fires with 1 unacked seg!
    rx_conn(&mut srv, ip_of(t), dl + 40, 3, &mk_seg(seq, &[0x55; 100]));
    seq += 100;
    assert!(tx_conn(&mut srv, dl + 40).is_none());
    rx_conn(&mut srv, ip_of(t), dl + 41, 3, &mk_seg(seq, &[]));
    let (a3, _) = tx_conn(&mut srv, dl + 41).expect("CE data + CE pure ACK reaches n=2 with unacked data");
    let a3_seg = wire::parse(ip_of(reverse(t)), &a3).unwrap();
    assert_eq!((a3_seg.header.acknowledgment, a3_seg.header.ace()), (seq, 10 % 8));

    // (f) CE -> non-CE pure ACK -> CE data (unacked_segments 0 -> 1): Change-Triggered ACK fires immediately!
    rx_conn(&mut srv, ip_of(t), dl + 50, 0, &mk_seg(seq, &[])); // non-CE pure ACK clears prev_rx_ce
    assert!(tx_conn(&mut srv, dl + 50).is_none());
    rx_conn(&mut srv, ip_of(t), dl + 51, 3, &mk_seg(seq, &[0x66; 100]));
    seq += 100;
    let (a4, _) = tx_conn(&mut srv, dl + 51).expect("CE data after non-CE pure ACK MUST trigger immediate ACK");
    let a4_seg = wire::parse(ip_of(reverse(t)), &a4).unwrap();
    assert_eq!((a4_seg.header.acknowledgment, a4_seg.header.ace()), (seq, 11 % 8));

    // 2. Regression (RFC 9768 §3.2.2.5.1): ACK-of-ACKs from 3 CE pure ACKs MUST omit SACK blocks
    //    EVEN when a previously-ACKed out-of-order segment is buffered (`has_sack_blocks() == true`)!
    let (_c2, mut s2, _, _, _) = handshake_conns_confirmed(accecn_cfg(), accecn_cfg(), 0, 0);
    // Buffer an OOO segment [2001..3001) and drain its initial SACK ACK.
    rx_conn(&mut s2, ip_of(t), 10, 2, &mk_seg(2001, &[0xaa; 1000]));
    let (init_sack, _) = tx_conn(&mut s2, 10).unwrap();
    assert_eq!(wire::parse(ip_of(reverse(t)), &init_sack).unwrap().options.sack_blocks[0], Some((2001, 3001)));

    // Now deliver 3 consecutive CE-marked pure ACKs (no new data, OOO segment still buffered).
    let ce_pure = mk_seg(1001, &[]);
    rx_conn(&mut s2, ip_of(t), 20, 3, &ce_pure);
    assert!(tx_conn(&mut s2, 20).is_none());
    rx_conn(&mut s2, ip_of(t), 21, 3, &ce_pure);
    assert!(tx_conn(&mut s2, 21).is_none());
    rx_conn(&mut s2, ip_of(t), 22, 3, &ce_pure);
    let (aoa, aoa_ecn) = tx_conn(&mut s2, 22).expect("3rd CE pure ACK must emit ACK-of-ACKs");
    let aoa_seg = wire::parse(ip_of(reverse(t)), &aoa).unwrap();
    assert_eq!((aoa_ecn, aoa_seg.header.ace()), (0, 8 % 8));
    assert!(
        !aoa_seg.carries_sack(),
        "RFC 9768 §3.2.2.5.1: ACK-of-ACKs MUST NOT contain SACK blocks even when OOO segment is buffered"
    );

    // Subsequent real OOO arrival resumes SACK reporting normally.
    rx_conn(&mut s2, ip_of(t), 25, 2, &mk_seg(4001, &[0xbb; 1000]));
    let (next_sack, _) = tx_conn(&mut s2, 25).unwrap();
    assert_eq!(wire::parse(ip_of(reverse(t)), &next_sack).unwrap().options.sack_blocks.iter().flatten().count(), 2);
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.3
//= type=test
//# Similarly, if the TCP Server has successfully negotiated AccECN but
//# does not receive an AccECN Option on the first segment that
//# acknowledges sequence space at least covering the ISN, it switches
//# into a mode that assumes that the AccECN Option is not available for
//# this half-connection.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.3
//= type=test
//# While a host is in this mode that assumes incoming AccECN Options are
//# not available, it MUST adopt the conservative interpretation of the
//# ACE field discussed in Section 3.2.2.5.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.3
//= type=test
//# However, it cannot make any
//# assumption about support of outgoing AccECN Options on the other
//# half-connection, so it SHOULD continue to send AccECN Options itself
//# (unless it has established that sending AccECN Options is causing
//# packets to be blocked as in Section 3.2.3.2.2).

#[test]
fn rfc9768_option_absence_mode_conservative_wrap_and_continue_sending() {
    let t = tuple();

    // 1. Client receives optionless SYN/ACK -> enters absence mode, continues sending AccECN
    //    Options on 3rd-leg ACK & data ACKs, and adopts conservative +8 CE wrap on 8 ECT segments.
    {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
        let (sa_raw, _) = tx_conn(&mut srv, 2).unwrap();
        let sa_parsed = wire::parse(ip_of(reverse(t)), &sa_raw).unwrap();
        let mut sa_opts = sa_parsed.options;
        sa_opts.accecn = None;
        let sa_no_opt = raw_seg(ip_of(reverse(t)), sa_parsed.header, &sa_opts, &[]);

        rx_conn(&mut cli, ip_of(reverse(t)), 3, 0, &sa_no_opt);
        let (ack3, _) = tx_conn(&mut cli, 3).unwrap();
        assert!(
            wire::parse(ip_of(t), &ack3).unwrap().options.accecn.is_some(),
            "Client in option-absence mode SHOULD continue emitting AccECN Option on 3rd-leg ACK"
        );
        confirm_peer_established(&mut cli, 5001, 1001);

        // Post-handshake server ECT(0) data -> Client STILL emits outgoing AccECN Option!
        let mut srv_data_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5001, acknowledgment: 1001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        srv_data_h.set_ace(5);
        rx_conn(&mut cli, ip_of(reverse(t)), 10, 2, &raw_seg(ip_of(reverse(t)), srv_data_h, &Options::default(), &[0x11; 200]));
        let (cli_ack, _) = tx_conn(&mut cli, 10).unwrap();
        assert_eq!(
            wire::parse(ip_of(t), &cli_ack).unwrap().options.accecn.and_then(|o| o.ee0b()),
            Some(201),
            "Client in option-absence mode SHOULD continue emitting AccECN Options on data ACKs"
        );

        // Send 8 x 1000B ECT(0) segments -> optionless cumulative ACK (raw delta 0) => conservative +8 CE!
        cli.write(&vec![0xaa; 8000]).unwrap();
        for k in 0..8u64 {
            assert_eq!(tx_conn(&mut cli, 20 + k).unwrap().1, 2);
        }
        let cwnd_before = cli.transport_info().cwnd;
        let mut cum_h = Header { sequence: 5201, acknowledgment: 1001 + 8000, ..srv_data_h };
        cum_h.set_ace(5);
        rx_conn(&mut cli, ip_of(reverse(t)), 40, 0, &raw_seg(ip_of(reverse(t)), cum_h, &Options::default(), &[]));
        assert_eq!(cli.accecn_counters().1, 13, "Client in absence mode MUST apply conservative +8 wrap");
        assert!(cli.transport_info().cwnd < cwnd_before);
    }

    // 2. Server receives optionless 3rd-leg ACK (BOTH pure AND data-carrying) -> enters absence
    //    mode, continues sending AccECN Options on data ACKs, and adopts conservative +8 CE wrap.
    for data_carrying_ack3 in [false, true] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
        let _ = tx_conn(&mut srv, 2).unwrap();

        let mut a3_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        a3_h.set_ace(if data_carrying_ack3 { 5 } else { 0b010 });
        let payload = if data_carrying_ack3 { &[0x22u8; 50][..] } else { &[] };
        let a3_no_opt = raw_seg(ip_of(t), a3_h, &Options::default(), payload);
        rx_conn(&mut srv, ip_of(t), 4, if data_carrying_ack3 { 2 } else { 0 }, &a3_no_opt);
        assert_eq!(srv.state(), crate::State::Established);
        if data_carrying_ack3 {
            let (first_ack, _) = tx_conn(&mut srv, 4).unwrap();
            assert_eq!(
                wire::parse(ip_of(reverse(t)), &first_ack).unwrap().options.accecn.and_then(|o| o.ee0b()),
                Some(51)
            );
        }

        // Subsequent client ECT(0) data -> Server continues emitting outgoing AccECN Options!
        let next_cli_seq = 1001 + payload.len() as u32;
        let mut d_h = Header { sequence: next_cli_seq, ..a3_h };
        d_h.set_ace(5);
        rx_conn(&mut srv, ip_of(t), 10, 2, &raw_seg(ip_of(t), d_h, &Options::default(), &[0x33; 200]));
        let (srv_ack, _) = tx_conn(&mut srv, 10).unwrap();
        assert_eq!(
            wire::parse(ip_of(reverse(t)), &srv_ack).unwrap().options.accecn.and_then(|o| o.ee0b()),
            Some(1 + payload.len() as u32 + 200),
            "data_carrying={data_carrying_ack3}: Server in absence mode SHOULD keep emitting AccECN Options"
        );

        // Server sends 8 x 1000B ECT(0) segments -> optionless cumulative ACK => conservative +8 CE!
        srv.write(&vec![0xbb; 8000]).unwrap();
        for k in 0..8u64 {
            assert_eq!(tx_conn(&mut srv, 20 + k).unwrap().1, 2);
        }
        let cwnd_before = srv.transport_info().cwnd;
        let mut cum_h = Header { sequence: next_cli_seq + 200, acknowledgment: 5001 + 8000, ..a3_h };
        cum_h.set_ace(5);
        rx_conn(&mut srv, ip_of(t), 40, 0, &raw_seg(ip_of(t), cum_h, &Options::default(), &[]));
        assert_eq!(
            srv.accecn_counters().1, 13,
            "data_carrying={data_carrying_ack3}: Server in absence mode MUST apply conservative +8 wrap"
        );
        assert!(srv.transport_info().cwnd < cwnd_before);
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
//= type=test
//# *  the TCP Server MAY check that the initial value of the EE0B field
//# or the EE1B field is non-zero in the first segment that
//# acknowledges sequence space that at least covers the ISN plus 1.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
//= type=test
//# If it runs a test and either initial value is zero, the Server
//# will switch into a mode that ignores AccECN Options for this half-
//# connection.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
//= type=test
//# If it runs a test
//# and either initial value is zero, the Client will switch into a
//# mode that ignores AccECN Options for this half-connection.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
//= type=test
//# While a host is in the mode that ignores AccECN Options, it MUST
//# adopt the conservative interpretation of the ACE field discussed in
//# Section 3.2.2.5.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
//= type=test
//# |  Note that the Data Sender MUST NOT test whether the arriving
//# |  byte counters in an initial AccECN Option have been initialized
//# |  to specific valid values -- the above checks solely test
//# |  whether these fields have been incorrectly zeroed.

#[test]
fn rfc9768_zeroed_option_ignore_mode_conservative_wrap_and_custom_non_zero_init() {
    let t = tuple();

    // 1. Client receiving zeroed EE0B=0 or EE1B=0 on SYN/ACK switches into option-ignore mode:
    //    ignores subsequent incoming AccECN Options AND adopts conservative +8 CE wrap!
    for zero_ee0b in [true, false] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut cli, 1).unwrap();
        let mut sa_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        sa_h.set_ace(0b010);
        let zopt = if zero_ee0b {
            AccEcnOption::new(AccEcnOrder::Order0, 3, 0, 0, 1).unwrap()
        } else {
            AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 0, 0).unwrap()
        };
        let sa = raw_seg(ip_of(reverse(t)), sa_h, &Options { mss: Some(1000), accecn: Some(zopt), ..Options::default() }, &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 2, 0, &sa);
        let (ack3, _) = tx_conn(&mut cli, 2).unwrap();
        assert_eq!(wire::parse(ip_of(t), &ack3).unwrap().options.accecn, None);
        confirm_peer_established(&mut cli, 5001, 1001);

        // Deliver ACK carrying a non-zero incoming AccECN Option -> MUST be ignored!
        cli.write(&vec![0x11; 1000]).unwrap();
        assert_eq!(tx_conn(&mut cli, 10).unwrap().1, 2);
        let mut ack1_h = Header { sequence: 5001, acknowledgment: 2001, flags: ACK, ..sa_h };
        ack1_h.set_ace(5);
        let peer_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 500, 1).unwrap();
        rx_conn(&mut cli, ip_of(reverse(t)), 15, 0, &raw_seg(ip_of(reverse(t)), ack1_h, &Options { accecn: Some(peer_opt), ..Options::default() }, &[]));
        assert_eq!(cli.accecn_counters().3, (1, 0, 1), "zero_ee0b={zero_ee0b}: Client ignore mode must ignore incoming options");
        assert_eq!(cli.accecn_counters().1, 5);

        // Send 8 x 1000B ECT(0) -> ACK carrying CLEAN AccECN Option + unchanged ACE=5 MUST still wrap +8!
        cli.write(&vec![0x22; 8000]).unwrap();
        for k in 0..8u64 {
            assert_eq!(tx_conn(&mut cli, 20 + k).unwrap().1, 2);
        }
        let cwnd_before = cli.transport_info().cwnd;
        let clean_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 9001, 0, 1).unwrap();
        let mut ack8_h = Header { acknowledgment: 10_001, ..ack1_h };
        ack8_h.set_ace(5);
        rx_conn(&mut cli, ip_of(reverse(t)), 40, 0, &raw_seg(ip_of(reverse(t)), ack8_h, &Options { accecn: Some(clean_opt), ..Options::default() }, &[]));
        assert_eq!(cli.accecn_counters().1, 13, "Client in ignore mode MUST adopt conservative +8 ACE wrap");
        assert_eq!(cli.accecn_counters().3, (1, 0, 1));
        assert!(cli.transport_info().cwnd < cwnd_before);
    }

    // 2. Server receiving zeroed EE0B=0 or EE1B=0 on pure OR data-carrying 3rd-leg ACK:
    //    switches into option-ignore mode, ignores subsequent options, and applies conservative +8 wrap!
    for data_carrying in [false, true] {
        for zero_ee0b in [true, false] {
            let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
            let (syn, _) = tx_conn(&mut cli, 1).unwrap();
            let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
            let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
            let _ = tx_conn(&mut srv, 2).unwrap();

            let zopt = if zero_ee0b {
                AccEcnOption::new(AccEcnOrder::Order0, 3, 0, 0, 1).unwrap()
            } else {
                AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 0, 0).unwrap()
            };
            let mut a3_h = Header {
                source_port: t.local.port(), destination_port: t.remote.port(),
                sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
            };
            a3_h.set_ace(if data_carrying { 5 } else { 0b010 });
            let payload = if data_carrying { &[0x33u8; 40][..] } else { &[] };
            let a3 = raw_seg(ip_of(t), a3_h, &Options { accecn: Some(zopt), ..Options::default() }, payload);
            rx_conn(&mut srv, ip_of(t), 4, if data_carrying { 2 } else { 0 }, &a3);
            assert_eq!(srv.state(), crate::State::Established);
            if let Some((ack_d, _)) = tx_conn(&mut srv, 4) {
                assert_eq!(wire::parse(ip_of(reverse(t)), &ack_d).unwrap().options.accecn, None);
            }
            let cli_seq = 1001 + payload.len() as u32;

            // Server sends 1000B ECT(0) -> ACK with non-zero option MUST be ignored!
            srv.write(&vec![0x44; 1000]).unwrap();
            assert_eq!(tx_conn(&mut srv, 10).unwrap().1, 2);
            let mut ack1_h = Header { sequence: cli_seq, acknowledgment: 6001, ..a3_h };
            ack1_h.set_ace(5);
            let peer_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 500, 1).unwrap();
            rx_conn(&mut srv, ip_of(t), 15, 0, &raw_seg(ip_of(t), ack1_h, &Options { accecn: Some(peer_opt), ..Options::default() }, &[]));
            assert_eq!(
                srv.accecn_counters().3, (1, 0, 1),
                "data={data_carrying} zero_ee0b={zero_ee0b}: Server ignore mode must ignore incoming options"
            );
            assert_eq!(srv.accecn_counters().1, 5);

            // Server sends 8 x 1000B ECT(0) -> ACK with clean option + ACE=5 MUST wrap +8 conservatively!
            srv.write(&vec![0x55; 8000]).unwrap();
            for k in 0..8u64 {
                assert_eq!(tx_conn(&mut srv, 20 + k).unwrap().1, 2);
            }
            let cwnd_before = srv.transport_info().cwnd;
            let clean_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 9001, 0, 1).unwrap();
            let mut ack8_h = Header { acknowledgment: 14_001, ..ack1_h };
            ack8_h.set_ace(5);
            rx_conn(&mut srv, ip_of(t), 40, 0, &raw_seg(ip_of(t), ack8_h, &Options { accecn: Some(clean_opt), ..Options::default() }, &[]));
            assert_eq!(srv.accecn_counters().1, 13, "Server in ignore mode MUST adopt conservative +8 ACE wrap");
            assert_eq!(srv.accecn_counters().3, (1, 0, 1));
            assert!(srv.transport_info().cwnd < cwnd_before);
        }
    }

    // 3. Regression (RFC 9768 §3.2.3.2.4): custom non-zero initial (EE0B=42, ECEB=500, EE1B=99)
    //    adopted cleanly on SYN/ACK, pure 3rd-leg ACK, non-pure (data/SACK) 3rd-leg ACK, AND
    //    simultaneous-open non-pure ACK with ZERO phantom +8 CE wrap and ZERO spurious cwnd cut!
    let custom_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 42, 500, 99).unwrap();

    // (a) Client SYN/ACK
    {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut cli, 1).unwrap();
        let mut sa_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 1001, flags: SYN | ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        sa_h.set_ace(0b010);
        let sa = raw_seg(ip_of(reverse(t)), sa_h, &Options { mss: Some(1000), accecn: Some(custom_opt), ..Options::default() }, &[]);
        rx_conn(&mut cli, ip_of(reverse(t)), 2, 0, &sa);
        assert_eq!(cli.accecn_counters().3, (42, 500, 99));
        assert_eq!((cli.accecn_counters().1, cli.transport_info().cwnd, cli.accecn_bleached()), (5, 10_000, false));
    }

    // (b) Server pure, data-carrying, AND SACK-carrying 3rd-leg ACKs
    for kind in [0u8, 1, 2] {
        let mut cli = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_of(t), &syn).unwrap();
        let mut srv = Connection::passive_with_tc(reverse(t), accecn_cfg(), 5000, 2, &syn_seg, 0).unwrap();
        let _ = tx_conn(&mut srv, 2).unwrap();

        let mut a3_h = Header {
            source_port: t.local.port(), destination_port: t.remote.port(),
            sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        a3_h.set_ace(if kind == 0 { 0b010 } else { 5 });
        let mut opts = Options { accecn: Some(custom_opt), ..Options::default() };
        if kind == 2 {
            opts.sack_blocks[0] = Some((5001, 5101));
        }
        let payload = if kind == 1 { &[0x77u8; 40][..] } else { &[] };
        rx_conn(&mut srv, ip_of(t), 4, if kind == 1 { 2 } else { 0 }, &raw_seg(ip_of(t), a3_h, &opts, payload));
        assert_eq!(srv.state(), crate::State::Established);
        assert_eq!(
            srv.accecn_counters().3, (42, 500, 99),
            "kind={kind}: Server must adopt custom initial (EE0B,ECEB,EE1B)"
        );
        assert_eq!(srv.accecn_counters().1, 5, "kind={kind}: zero phantom +8 CE wrap on custom initial ECEB");
        assert_eq!(srv.transport_info().cwnd, 10_000, "kind={kind}: zero spurious cwnd cut on custom initial ECEB");
        assert!(!srv.accecn_bleached());
        let _ = tx_conn(&mut srv, 4);

        // Verify subsequent 8 x 1000B clean ECT(0) segments acknowledged with EE0B = 42 + 8000 keep s_cep == 5.
        srv.write(&vec![0x88; 8000]).unwrap();
        for k in 0..8u64 {
            assert_eq!(tx_conn(&mut srv, 10 + k).unwrap().1, 2);
        }
        let mut clean_h = Header {
            sequence: 1001 + payload.len() as u32,
            acknowledgment: 5001 + 8000,
            ..a3_h
        };
        clean_h.set_ace(5);
        let clean_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 42 + 8000, 500, 99).unwrap();
        rx_conn(&mut srv, ip_of(t), 30, 0, &raw_seg(ip_of(t), clean_h, &Options { accecn: Some(clean_opt), ..Options::default() }, &[]));
        assert_eq!(srv.accecn_counters().1, 5, "kind={kind}: cum_opt_bytes must remain exact after custom init");
        assert!(srv.transport_info().cwnd >= 10_000);
    }

    // (c) Simultaneous-open non-pure (data-carrying) ACK with custom (42, 500, 99).
    {
        let mut a = Connection::active(t, accecn_cfg(), 1000, 1).unwrap();
        let _ = tx_conn(&mut a, 1).unwrap();
        let mut syn_b_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 65_535, urgent_pointer: 0,
        };
        syn_b_h.set_ace(0b111);
        rx_conn(&mut a, ip_of(reverse(t)), 2, 0, &raw_seg(ip_of(reverse(t)), syn_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]));
        let _ = tx_conn(&mut a, 2).unwrap();
        let mut sa_b_h = Header { acknowledgment: 1001, flags: SYN | ACK, ..syn_b_h };
        sa_b_h.set_ace(0b010);
        rx_conn(&mut a, ip_of(reverse(t)), 3, 0, &raw_seg(ip_of(reverse(t)), sa_b_h, &Options { mss: Some(1000), ..Options::default() }, &[]));
        assert_eq!(a.state(), crate::State::Established);
        let _ = tx_conn(&mut a, 3).unwrap();

        let mut np_ack_h = Header { sequence: 5001, acknowledgment: 1001, flags: ACK, ..syn_b_h };
        np_ack_h.set_ace(5);
        rx_conn(
            &mut a,
            ip_of(reverse(t)),
            4,
            2,
            &raw_seg(ip_of(reverse(t)), np_ack_h, &Options { accecn: Some(custom_opt), ..Options::default() }, &[0x99; 40]),
        );
        assert_eq!(a.accecn_counters().3, (42, 500, 99), "sim-open non-pure ACK must adopt custom initial option");
        assert_eq!(a.accecn_counters().1, 5, "sim-open non-pure ACK must not fabricate +8 CE wrap");
        assert_eq!(a.transport_info().cwnd, 10_000, "sim-open non-pure ACK must not cut cwnd");
        assert!(!a.accecn_bleached());
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
//= type=test
//# Importance of Congestion Control:  AccECN is for congestion control,
//# which implementations SHOULD generally prioritize over other TCP
//# Options when there is insufficient space for all the options in
//# use.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
//= type=test
//# If there is insufficient space to include an AccECN TCP Option
//# containing the counter(s) that have changed since the previous
//# AccECN TCP Option, then the entire AccECN TCP Option MUST be
//# omitted.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
//= type=test
//# *  the Data Receiver SHOULD include a counter that has continued
//# to increment on the next scheduled ACK following a change-
//# triggered AccECN TCP Option;

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
//= type=test
//# *  it SHOULD always include an AccECN Option if the r.ceb counter
//# is incrementing and it MAY include an AccECN Option if r.e0b or
//# r.e1b is incrementing;

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
//= type=test
//# *  it SHOULD include each counter at least once for every 2^22
//# bytes incremented to prevent overflow during continual
//# repetition.

#[test]
fn rfc9768_option_priority_over_3rd_sack_insufficient_space_omit_and_continual_repetition() {
    let t = tuple();

    // 1. Regression (RFC 9768 §3.2.3.3): prioritize pending AccECN Option ahead of 3rd/4th SACK block
    //    while preserving the mandatory 2-SACK-block floor (both with and without Timestamps).
    {
        // (a) Timestamps (12B) + 3 disjoint OOO blocks + pending 8B AccECN Option -> 2 SACK (20B) + 8B AccECN = 40B!
        let ts_cfg = ConnectionConfig { timestamps: true, delayed_ack_us: 200_000, ..accecn_cfg() };
        let (_c, mut s, _, _, _) = handshake_conns(ts_cfg.clone(), ts_cfg, 0, 0);
        let mk_ts = |seq: u32, tsval: u32| {
            let mut h = Header {
                source_port: t.local.port(), destination_port: t.remote.port(),
                sequence: seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
            };
            h.set_ace(5);
            raw_seg(ip_of(t), h, &Options { timestamps: Some((tsval, 1)), ..Options::default() }, &[0x11; 100])
        };
        rx_conn(&mut s, ip_of(t), 10, 2, &mk_ts(1101, 10));
        let _ = tx_conn(&mut s, 10).unwrap();
        rx_conn(&mut s, ip_of(t), 11, 2, &mk_ts(1301, 11));
        let _ = tx_conn(&mut s, 11).unwrap();
        rx_conn(&mut s, ip_of(t), 12, 3, &mk_ts(1501, 12)); // 3rd OOO block, CE -> needs 8B (EE0B+ECEB)
        let (ack_ts, _) = tx_conn(&mut s, 12).unwrap();
        let seg_ts = wire::parse(ip_of(reverse(t)), &ack_ts).unwrap();
        assert!(seg_ts.options.timestamps.is_some());
        assert_eq!(seg_ts.options.sack_blocks.iter().flatten().count(), 2, "SACK capped at 2 blocks to fit 8B AccECN");
        let opt_ts = seg_ts.options.accecn.expect("pending 8B AccECN Option must not be starved by 3rd SACK block");
        assert_eq!(opt_ts.eceb(), Some(100));
        assert_eq!(seg_ts.raw_options.len(), 40);

        // (b) No Timestamps + 4 disjoint OOO blocks + pending 12B AccECN Option -> 2..=3 SACK + 12B AccECN!
        let nots_cfg = ConnectionConfig { timestamps: false, delayed_ack_us: 200_000, ..accecn_cfg() };
        let (_c2, mut s2, _, _, _) = handshake_conns(nots_cfg.clone(), nots_cfg, 0, 0);
        let mk_nots = |seq: u32| {
            let mut h = Header {
                source_port: t.local.port(), destination_port: t.remote.port(),
                sequence: seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
            };
            h.set_ace(5);
            raw_seg(ip_of(t), h, &Options::default(), &[0x22; 100])
        };
        rx_conn(&mut s2, ip_of(t), 10, 2, &mk_nots(1101)); // ECT(0)
        rx_conn(&mut s2, ip_of(t), 11, 1, &mk_nots(1301)); // ECT(1)
        rx_conn(&mut s2, ip_of(t), 12, 3, &mk_nots(1501)); // CE
        rx_conn(&mut s2, ip_of(t), 13, 2, &mk_nots(1701)); // 4th OOO block (all 3 counters changed -> 12B!)
        let (ack_4, _) = tx_conn(&mut s2, 13).unwrap();
        let seg_4 = wire::parse(ip_of(reverse(t)), &ack_4).unwrap();
        let sack_n = seg_4.options.sack_blocks.iter().flatten().count();
        assert!((2..=3).contains(&sack_n), "4 OOO blocks without TS must keep 2..=3 SACK blocks (got {sack_n})");
        let opt_4 = seg_4.options.accecn.expect("pending 12B AccECN Option must not be starved by 4th SACK block");
        assert_eq!((opt_4.wire_len(), opt_4.ee0b(), opt_4.eceb(), opt_4.ee1b()), (11, Some(201), Some(100), Some(101)));
    }

    // 2. Regression (RFC 9768 §3.2.3.3 MUST): when opt_emitted() == true (post-3rd-leg-ACK / TFO
    //    client first data segment) and changed counters do not fit in `4 <= avail < needed_bytes`,
    //    MUST omit the entire AccECN Option (`None`) instead of emitting a Length=2 empty option!
    {
        let mut st = crate::accecn::AccEcnState::init_counters();
        // Before any option emitted and with no changes, avail=4 still permits empty handshake probe.
        assert_eq!(st.select_option(true, 4).map(|o| o.fields()), Some(0));
        // Once 3rd-leg ACK committed an option (`opt_emitted() == true`), changed counters that do
        // not fit in avail MUST return None (NEVER Length=2 empty option!).
        st.commit_option(AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 0, 1).unwrap());
        st.on_rx_acceptable(2, 100, 1); // d0
        assert_eq!(st.select_option(true, 4), None, "d0 changed at avail=4 with opt_emitted MUST return None");
        st.on_rx_acceptable(1, 100, 1); // d0 + d1 -> needs 12B
        assert_eq!(st.select_option(true, 8), None, "d0+d1 changed at avail=8 with opt_emitted MUST return None");
        assert_eq!(st.select_option(true, 4), None, "d0+d1 changed at avail=4 with opt_emitted MUST return None");

        // End-to-end real Connection TFO reproducer: 3rd-leg ACK commits option (`opt_emitted=true`),
        // 2 OOO early server segments change d0+d1 while keeping `client_first_data_opt_pending=true`,
        // then client's first data segment runs `accecn_first_data_opt` with TS (12B) + 2 SACK (20B)
        // leaving avail = 8B < 12B -> MUST emit `options.accecn == None` (NOT Length=2 empty option)!
        let tfo_cfg = ConnectionConfig { timestamps: true, sack: true, ..accecn_cfg() };
        let mut cli = Connection::active(t, tfo_cfg, 1000, 1).unwrap();
        assert_eq!(cli.prepare_fast_open_without_cookie(Some(1000), b"tfo-req", usize::MAX).unwrap(), 7);
        let (syn, _) = tx_conn(&mut cli, 1).unwrap();
        let syn_ts = wire::parse(ip_of(t), &syn).unwrap().options.timestamps.unwrap().0;
        let mut sa_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5000, acknowledgment: 1008, flags: SYN | ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        sa_h.set_ace(0b010);
        let sa = raw_seg(
            ip_of(reverse(t)),
            sa_h,
            &Options {
                mss: Some(1000),
                sack_permitted: true,
                timestamps: Some((50, syn_ts)),
                accecn: AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 0, 1),
                ..Options::default()
            },
            &[],
        );
        rx_conn(&mut cli, ip_of(reverse(t)), 2, 0, &sa);
        let (ack3, _) = tx_conn(&mut cli, 2).unwrap();
        assert!(wire::parse(ip_of(t), &ack3).unwrap().options.accecn.is_some(), "3rd-leg ACK commits opt_emitted=true");

        let mut early_h = Header {
            source_port: t.remote.port(), destination_port: t.local.port(),
            sequence: 5101, acknowledgment: 1008, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
        };
        early_h.set_ace(5);
        let early_opts = Options { timestamps: Some((51, syn_ts)), ..Options::default() };
        rx_conn(&mut cli, ip_of(reverse(t)), 5, 2, &raw_seg(ip_of(reverse(t)), early_h, &early_opts, &[0x11; 100]));
        early_h.sequence = 5301;
        rx_conn(&mut cli, ip_of(reverse(t)), 6, 1, &raw_seg(ip_of(reverse(t)), early_h, &early_opts, &[0x22; 100]));
        // Drain any pure OOO ACK (TS 12B + 2 SACK 20B -> 8B < 12B -> option omitted, d0+d1 still pending).
        if let Some((ooo_ack, _)) = tx_conn(&mut cli, 6) {
            assert_eq!(wire::parse(ip_of(t), &ooo_ack).unwrap().options.accecn, None);
        }
        // Now transmit Client's first data segment (`accecn_first_data_opt == true`, `avail == 8 < 12`).
        cli.write(b"client-first-data").unwrap();
        let (d1, _) = tx_conn(&mut cli, 7).unwrap();
        let d1_seg = wire::parse(ip_of(t), &d1).unwrap();
        assert_eq!(d1_seg.payload, b"client-first-data");
        assert_eq!(d1_seg.options.sack_blocks.iter().flatten().count(), 2);
        assert_eq!(
            d1_seg.options.accecn, None,
            "RFC 9768 §3.2.3.3 MUST: TFO first data segment MUST omit AccECN option rather than emit Length=2 empty"
        );
    }

    // 3. Continual repetition:
    //    (a) Immediate follow-up ACK after change-triggered option (`ECT(0)->CE->CE`, `CE->ECT(1)->ECT(1)`).
    {
        let (_c, mut s, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        let mut seq = 1001u32;
        let send_step = |s: &mut Connection, seq: &mut u32, now: u64, tc: u8, len: usize| -> Option<AccEcnOption> {
            let mut h = Header {
                source_port: t.local.port(), destination_port: t.remote.port(),
                sequence: *seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
            };
            h.set_ace(5);
            rx_conn(s, ip_of(t), now, tc, &raw_seg(ip_of(t), h, &Options::default(), &vec![0xaa; len]));
            *seq += len as u32;
            let (ack, _) = tx_conn(s, now).unwrap();
            wire::parse(ip_of(reverse(t)), &ack).unwrap().options.accecn
        };
        assert_eq!(send_step(&mut s, &mut seq, 10, 2, 200).and_then(|o| o.ee0b()), Some(201));
        assert_eq!(send_step(&mut s, &mut seq, 11, 3, 300).and_then(|o| o.eceb()), Some(300)); // change-triggered CE
        assert_eq!(
            send_step(&mut s, &mut seq, 12, 3, 300).and_then(|o| o.eceb()),
            Some(600),
            "next scheduled ACK immediately after change-triggered CE MUST include continued ECEB"
        );
        assert_eq!(send_step(&mut s, &mut seq, 13, 1, 250).and_then(|o| o.ee1b()), Some(251)); // change-triggered ECT(1)
        assert_eq!(
            send_step(&mut s, &mut seq, 14, 1, 250).and_then(|o| o.ee1b()),
            Some(501),
            "next scheduled ACK immediately after change-triggered ECT(1) MUST include continued EE1B"
        );
    }

    //    (b) Every emitted scheduled ACK across a multi-segment CE burst (immediate & delayed ACK) carries ECEB.
    for delayed_ack_us in [0u64, 200_000] {
        let cfg = ConnectionConfig { delayed_ack_us, ..accecn_cfg() };
        let (_c, mut s, _, _, _) = handshake_conns(cfg.clone(), cfg, 0, 0);
        let mut seq = 1001u32;
        let mut prev_eceb = 0u32;
        let mut ack_count = 0usize;
        for k in 0..6u64 {
            let mut h = Header {
                source_port: t.local.port(), destination_port: t.remote.port(),
                sequence: seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
            };
            h.set_ace(5);
            rx_conn(&mut s, ip_of(t), 10 + k, 3, &raw_seg(ip_of(t), h, &Options::default(), &[0xee; 500]));
            seq += 500;
            if let Some((ack, _)) = tx_conn(&mut s, 10 + k) {
                let eceb = wire::parse(ip_of(reverse(t)), &ack)
                    .unwrap()
                    .options
                    .accecn
                    .and_then(|o| o.eceb())
                    .expect("every scheduled ACK while r.ceb increments MUST carry ECEB");
                assert!(eceb > prev_eceb && eceb == s.accecn_counters().2 .1);
                prev_eceb = eceb;
                ack_count += 1;
            }
        }
        if let Some(dl) = s.next_deadline() {
            s.timeout(dl).unwrap();
            if let Some((ack, _)) = tx_conn(&mut s, dl) {
                let eceb = wire::parse(ip_of(reverse(t)), &ack)
                    .unwrap()
                    .options
                    .accecn
                    .and_then(|o| o.eceb())
                    .expect("final delayed ACK while r.ceb incremented MUST carry ECEB");
                assert!(eceb > prev_eceb && eceb == 3000);
                ack_count += 1;
            }
        }
        assert!(ack_count >= 4, "delayed_ack_us={delayed_ack_us}: expected multiple CE ACKs, got {ack_count}");
    }

    //    (c) Continual repetition includes each incrementing counter (EE0B, ECEB, EE1B) well below 2^22 bytes.
    {
        let (_c, mut s, _, _, _) = handshake_conns(accecn_cfg(), accecn_cfg(), 0, 0);
        let mut seq = 1001u32;
        let mut ts = 10u64;
        let mut sink = [0u8; 2048];
        for (tc, label) in [(2u8, "EE0B"), (3, "ECEB"), (1, "EE1B")] {
            let mut last_reported = match tc {
                2 => 1u32,
                3 => 0u32,
                _ => 1u32,
            };
            for _ in 0..16 {
                let mut h = Header {
                    source_port: t.local.port(), destination_port: t.remote.port(),
                    sequence: seq, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
                };
                h.set_ace(5);
                rx_conn(&mut s, ip_of(t), ts, tc, &raw_seg(ip_of(t), h, &Options::default(), &[0x55; 1000]));
                seq = seq.wrapping_add(1000);
                let _ = s.read(&mut sink);
                let (ack, _) = tx_conn(&mut s, ts).unwrap();
                let opt = wire::parse(ip_of(reverse(t)), &ack).unwrap().options.accecn.unwrap();
                let cur = match tc {
                    2 => opt.ee0b().expect("EE0B must be included"),
                    3 => opt.eceb().expect("ECEB must be included"),
                    _ => opt.ee1b().expect("EE1B must be included"),
                };
                let delta = cur.wrapping_sub(last_reported);
                assert!(
                    delta > 0 && delta < (1 << 22),
                    "{label} cadence delta={delta} must stay strictly below 2^22"
                );
                last_reported = cur;
                ts += 1;
            }
            let expected_final = if tc == 3 { 16_000 } else { 16_001 };
            assert_eq!(last_reported, expected_final, "{label} final reported counter mismatch");
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9768#section-4
//= type=test
//# is updated by more stringent acceptability tests for any packet
//# (not just data packets) in the present specification.
//# Specifically, in the normative specification of AccECN
//# (Section 3), only 'Acceptable' packets contribute to the ECN
//# counters at the AccECN receiver and Section 1.3 defines an
//# Acceptable packet as one that passes acceptability tests
//# equivalent in strength to those in both [RFC9293] and [RFC5961].

#[test]
fn rfc9768_acceptability_rfc5961_ce_rejected_leaves_counters_unchanged() {
    let t = tuple();
    let (_cli, mut srv, _, _, _) = handshake_conns_confirmed(accecn_cfg(), accecn_cfg(), 0, 0);
    // Put 1000B in flight from Server so SND.UNA = 5001, SND.NXT = 6001.
    srv.write(&vec![0xaa; 1000]).unwrap();
    let _ = tx_conn(&mut srv, 10).unwrap();

    let before = srv.accecn_counters();
    let base_h = Header {
        source_port: t.local.port(), destination_port: t.remote.port(),
        sequence: 1001, acknowledgment: 5001, flags: ACK, ae: false, window: 65_535, urgent_pointer: 0,
    };

    // 1. CE segment with SEG.ACK > SND.NXT (RFC 5961 §5.2 upper ACK bound).
    let ack_too_high = raw_seg(ip_of(t), Header { acknowledgment: 6002, ..base_h }, &Options::default(), &[0x11; 100]);
    rx_conn(&mut srv, ip_of(t), 20, 3, &ack_too_high);
    let _ = tx_conn(&mut srv, 20);
    assert_eq!(srv.accecn_counters(), before, "SEG.ACK > SND.NXT CE segment must not mutate AccECN counters");

    // 2. CE segment with SEG.ACK < SND.UNA - MAX.SND.WND (RFC 5961 §5.2 lower ACK bound).
    let ack_too_low = raw_seg(
        ip_of(t),
        Header { acknowledgment: 5001u32.wrapping_sub(200_000), ..base_h },
        &Options::default(),
        &[0x22; 100],
    );
    rx_conn(&mut srv, ip_of(t), 21, 3, &ack_too_low);
    let _ = tx_conn(&mut srv, 21);
    assert_eq!(srv.accecn_counters(), before, "SEG.ACK < SND.UNA - MAX.SND.WND CE must not mutate counters");

    // 3. In-window non-exact CE RST (SEG.SEQ != RCV.NXT, RFC 5961 §3.2).
    let non_exact_rst = raw_seg(
        ip_of(t),
        Header { sequence: 1002, flags: wire::RST | ACK, ..base_h },
        &Options::default(),
        &[0x33; 100],
    );
    rx_conn(&mut srv, ip_of(t), 22, 3, &non_exact_rst);
    let _ = tx_conn(&mut srv, 22);
    assert_eq!(srv.state(), crate::State::Established);
    assert_eq!(srv.accecn_counters(), before, "non-exact in-window CE RST must not mutate AccECN counters");

    // 4. Synchronized CE SYN (both SYN|ACK and bare SYN, RFC 5961 §4.2).
    for syn_flags in [SYN | ACK, SYN] {
        let bad_syn = raw_seg(
            ip_of(t),
            Header { flags: syn_flags, ..base_h },
            &Options::default(),
            &[0x44; 100],
        );
        rx_conn(&mut srv, ip_of(t), 23, 3, &bad_syn);
        let _ = tx_conn(&mut srv, 23);
        assert_eq!(srv.state(), crate::State::Established);
        assert_eq!(srv.accecn_counters(), before, "synchronized CE SYN must not mutate AccECN counters");
    }

    // 5. Immediately following Acceptable CE segment DOES advance r.cep and r.ceb cleanly.
    let good_ce = raw_seg(ip_of(t), base_h, &Options::default(), &[0x55; 100]);
    rx_conn(&mut srv, ip_of(t), 25, 3, &good_ce);
    assert_eq!(srv.accecn_counters().0, before.0 + 1);
    assert_eq!(srv.accecn_counters().2 .1, before.2 .1 + 100);
}
