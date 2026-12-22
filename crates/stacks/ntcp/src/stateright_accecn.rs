//! Formal L4 `stateright` BFS verification suite for ntcp's lean Linux / RFC 9768
//! Accurate ECN (`crate::accecn::AccEcnState` and real `crate::Connection`) state machine.
//!
//! Every `stateright::Model` in this module is an **L4 (implementation-level bounded model
//! checking)** proof running `spawn_bfs()` directly over real production `Connection` instances
//! (Replay-BFS via `AccEcnPairHarness` with canonical `AccEcnConnSnapshot` / `ConnObs` carrying
//! full internal `AccEcnState`, effective MSS, and SACK scoreboard state) or directly over the
//! real `Clone + Eq + Hash` production `AccEcnState` struct, with zero-slack safety/progress
//! invariants and mandatory `Property::sometimes` non-vacuity witnesses for every regime:
//!
//! 1. **L4 BFS (`ModelL4ReorderingAndDelayedEceb` / `stateright_l4_reordering_clean_ooo_rto_tswrap_and_delayed_eceb`)**:
//!    Real paired `Connection` Replay-BFS over mixed-size segments (`1000B`, `1000B`, `100B`),
//!    SACK on/off with real SACK scoreboard, ECT/Not-ECT RTO retransmissions, real `lower_mss`
//!    shrink (`1000 -> 800`), CE marking, OOO delivery, ACK loss & reordering, duplicate ACKs
//!    with real reverse-direction payload & `FIN`, RTO scoreboard clear over 8 already-SACKed
//!    clean/CE segments + pre-RTO reordered SACK re-arrival, idle microsecond `TSval` wrap
//!    (`> 2^31`), `> 2^23` & `> 2^24` optionless stretches on real 60,000B segments, and delayed
//!    full-option `ECEB` reconciliation.
//! 2. **L4 BFS (`ModelL4EightCeWrap` / `stateright_l4_eight_ce_wrap_all_option_modes`)**:
//!    Real paired `Connection` Replay-BFS over full-MSS 8x/9x CE wrap detection across all option
//!    modes (`ECEB`, `EE0B`-only, stripped options), delayed `EE0B` after initial optionless
//!    clean ACK + 8xMSS CE + 1xMSS clean, multi-round conservative optionless `+8` wraps refuted
//!    by clean `EE0B` followed by real 8xMSS CE with `ECEB`, clean 8x/9x contrast, sub-MSS wrap,
//!    and a multi-round explorer across Round-1 histories (`CleanEe0b`, `TwoShortCe500`,
//!    `FiveTinyCe50`, `PartialErrorConservativeWrap`, `DupCleanInFlight`) + real `lower_mss`
//!    (`1000 -> 800 -> 500`) + fresh Round-2 8xCE / 8xClean probes.
//! 3. **L4 BFS (`ModelL4SynRcvdTable4Handshake` / `stateright_l4_syn_rcvd_table4_handshake`)**:
//!    Real passive Server `Connection` in `State::SynReceived` Replay-BFS over RFC 9768 §3.2.2.1
//!    Table 4 pure 3rd-leg ACK decoding across all `synack_sent_ip_ecn` values (`NotEct`, `Ect1`,
//!    `Ect0`, `Ce`), all 8 wire `ACE` values, TFO early CE responses with lost 3rd-leg ACK,
//!    handshake retries with in-flight data / optionless initial 3rd-leg ACK / advancing `TSval`,
//!    two short 100B CE TFO responses, post-handshake CE `FIN`, and inbound CE preservation.
//! 4. **L4 BFS A (`ModelL4A` / `stateright_l4_a_asymmetric_sack_reordered_dsack_reverse_feedback`)**:
//!    Real-`Connection` Replay-BFS across all 4 asymmetric SACK regimes (`TwoWay`,
//!    `OneWayClientSackOnly`, `OneWayServerSackOnly`, `Off`) with free atomic delivery,
//!    OOO, duplicate (D-SACK), reverse-data, CE-control, hold/reorder/drop, and RTO actions.
//! 5. **L4 BFS B (`ModelL4B` / `stateright_l4_b_mixed_sizes_mss_shrink_independent_8x_ce`)**:
//!    Direct L4 `AccEcnState` BFS over mixed segment sizes (`50B`, `500B`, `1000B`),
//!    optionless/`EE0B`-only/`ECEB` feedback, MSS shrink (`1000 -> 500`), and fresh
//!    independent 8x full-MSS CE rounds.
//! 6. **L4 BFS C (`ModelL4C` / `stateright_l4_c_u24_half_and_full_space_optionless_resync`)**:
//!    Direct L4 `AccEcnState` BFS with macro-actions advancing right up to `2^23 - 8*MSS`,
//!    `2^23 + MSS`, and `2^24 - 8*MSS`, then freely exploring clean/CE/SACK/optionless/
//!    `EE0B`-only/`ECEB` transitions across the 24-bit counter boundaries.
//! 7. **L4 BFS D (`ModelL4D` / `stateright_l4_d_tfo_early_response_handshake_and_reconciliation`)**:
//!    Real-`Connection` Replay-BFS over TFO early-response handshakes (`DupSynAck`,
//!    `LoseAck3`, early clean/CE/OOO/duplicate segments, `Natural`/`StripOpt`/`Budget29`
//!    ACK delivery, post-handshake clean/CE/Data+FIN/pure-FIN/lost-CE-ACK probes).
//! 8. **L4 BFS E (`ModelL4E` / `stateright_l4_e_handshake_fallback_first_data_opt_and_mangling`)**:
//!    Real-`Connection` Replay-BFS over handshake retx fallback, conflict RST, CE SYN/ACK cap,
//!    SACK-free ACK-of-ACKs, client first-data option + retx fallback, custom initial counter
//!    baseline, and feedback mangling ECT disable.
//! 9. **Differential / randomized real-`Connection` & `Endpoint` tests**:
//!    `differential_real_connection_adversarial_oracle` and
//!    `differential_gso_batch_commit_equals_per_segment_commit` (honestly labeled as
//!    deterministic/randomized differential tests, not BFS models).

extern crate std;
use std::{eprintln, format, string::String, vec, vec::Vec};

use core::hash::{Hash, Hasher};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::accecn::{
    AccEcnFeedbackInput, AccEcnHandshakeMode, AccEcnPhase, AccEcnState, u24_forward_delta,
};
use crate::connection::stateright_accecn_support::{AccEcnConnSnapshot, AccEcnPairHarness};
use crate::wire::{self, ACK, AccEcnOption, AccEcnOrder, Header, Options};
use crate::{
    CongestionAlgorithm, ConnectionConfig, ConnectionId, Endpoint, EndpointConfig, GsoLimits,
    InitialWindow, IpMetadata, PhysicalReceipt, State, TimestampGranularity, TransmitGroupLimits,
    TransmitGroupView,
};
use stateright::{Checker, Model, Property};

const BASE_SEQ: u32 = 1001;
const INIT_MSS: u16 = 1000;
const SHRUNK_MSS: u16 = 800;

#[inline]
fn seq_after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b).wrapping_sub(1) < (1u32 << 31)
}

#[inline]
fn seq_at_or_after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) < (1u32 << 31)
}

fn init_established_pair() -> (AccEcnState, AccEcnState) {
    let mut tx = AccEcnState::init_counters();
    tx.phase = AccEcnPhase::Established;
    tx.hs_mode = AccEcnHandshakeMode::AccEcn;
    tx.set_peer_opt_seen(true);
    tx.set_opt_emitted(true);

    let mut rx = AccEcnState::init_counters();
    rx.phase = AccEcnPhase::Established;
    rx.hs_mode = AccEcnHandshakeMode::AccEcn;
    rx.set_peer_opt_seen(true);
    rx.set_opt_emitted(true);
    (tx, rx)
}


// =============================================================================
// Model #3d: Real-Connection Adversarial Differential & Randomized Stress Oracle
// =============================================================================

fn accecn_base_cfg() -> ConnectionConfig {
    ConnectionConfig {
        mss: 1000,
        nagle: false,
        delayed_ack_us: 0,
        ecn: true,
        ecn_initiate: true,
        accecn: true,
        sack: true,
        timestamps: false,
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Iw10,
        ..ConnectionConfig::default()
    }
}

fn encode_raw(ip: crate::IpMetadata, h: Header, opts: &Options, payload: &[u8]) -> Vec<u8> {
    AccEcnPairHarness::encode_segment(ip, h, opts, payload)
}

fn strip_accecn_opt(ip: crate::IpMetadata, pkt: &[u8]) -> Vec<u8> {
    AccEcnPairHarness::strip_accecn_option(ip, pkt)
}

fn replace_accecn_opt(ip: crate::IpMetadata, pkt: &[u8], opt: Option<AccEcnOption>) -> Vec<u8> {
    AccEcnPairHarness::replace_accecn_option(ip, pkt, opt)
}

#[derive(Copy, Clone)]
struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn verify_real_conn_all_round8_scenarios() {
    // 1. P1 #8: SACK + RTO scoreboard clear over 8 clean SACKed segments -> NO phantom +8 CE!
    {
        let cfg = ConnectionConfig {
            frto: false,
            tlp: false,
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        // Seg 0 carries RFC 9768 §3.2.3.2.1 first-data 12B AccECN option (988B payload);
        // segs 1..9 carry 1000B each -> 8988B = 9 segments total.
        pair.cli_write(&vec![0xaa; 8988]);
        let mut segs = Vec::new();
        while let Some((pkt, ecn)) = pair.cli_tx(10) {
            assert_eq!(ecn, 2);
            segs.push(pkt);
        }
        assert_eq!(segs.len(), 9);
        assert!(
            wire::parse(pair.cli_ip(), &segs[0]).unwrap().options.accecn.is_some(),
            "RFC 9768 §3.2.3.2.1: client first data segment must carry AccECN option"
        );
        // Drop seg[0]; deliver seg[1..9] clean and strip AccECN option on SACK ACKs.
        for (i, s) in segs.iter().enumerate().skip(1) {
            pair.srv_rx(20 + i as u64, 2, s);
            let (ack, _) = pair.srv_tx(20 + i as u64).unwrap();
            let optless_ack = strip_accecn_opt(pair.srv_ip(), &ack);
            pair.cli_rx(25 + i as u64, 0, &optless_ack);
        }
        assert_eq!(pair.cli_snapshot().s_cep, 5);
        // Fire RTO on client (clears scoreboard!), retransmit seg[0] Not-ECT.
        let rto = pair.cli_next_deadline().unwrap();
        pair.cli_timeout(rto);
        let (retx0, retx_ecn) = pair.cli_tx(rto).unwrap();
        assert_eq!(retx_ecn, 0);
        // Deliver Not-ECT retx0 -> server sends cumulative ACK covering all 9 segments (strip opt).
        pair.srv_rx(rto + 1, 0, &retx0);
        let (cum_ack, _) = pair.srv_tx(rto + 1).unwrap();
        let optless_cum = strip_accecn_opt(pair.srv_ip(), &cum_ack);
        pair.cli_rx(rto + 2, 0, &optless_cum);
        let snap = pair.cli_snapshot();
        assert_eq!(snap.s_cep, 5, "P1 #8: post-RTO cum ACK of 8 clean SACKed segs MUST keep s_cep=5");
        assert!(!snap.ecn_paused, "P1 #8: MUST NOT trigger 2s ECN pause");
        assert!(snap.cwnd >= 2000, "P1 #8: post-RTO clean cum ACK must preserve cwnd >= 2000 (got {})", snap.cwnd);
    }

    // 2. P1 #9: Reordered same-ACK carrying 1B reverse payload MUST be ignored for forward ACE
    //    while still delivering the 1B reverse payload!
    {
        let cfg = ConnectionConfig { sack: false, ..accecn_base_cfg() };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        pair.cli_write(&vec![0x11; 2000]);
        let (d0, _) = pair.cli_tx(10).unwrap();
        let (_d1, _) = pair.cli_tx(10).unwrap();
        // Server gets d0 clean, writes 1B reverse payload -> delayed pkt A (ack=2001, ACE=5, 1B data).
        pair.srv_rx(11, 2, &d0);
        pair.srv_write(b"X");
        let (pkt_a_delayed, _) = pair.srv_tx(11).unwrap();
        assert_eq!(wire::parse(pair.srv_ip(), &pkt_a_delayed).unwrap().payload, b"X");
        // Now server gets d1 CE-marked (or OOO CE) -> pkt B arrives FIRST with ACE=6.
        // Deliver pkt B at same cum ACK 2001 (e.g. CE pure ACK or OOO CE):
        let (cp, sp) = pair.srv_ports();
        let mut h_b = Header {
            source_port: cp,
            destination_port: sp,
            sequence: 5002,
            acknowledgment: 2001,
            flags: ACK,
            ae: false,
            window: 65_535,
            urgent_pointer: 0,
        };
        h_b.set_ace(6);
        let opt_b = AccEcnOption::new(AccEcnOrder::Order0, 2, 1001, 1000, 0);
        let pkt_b = encode_raw(pair.srv_ip(), h_b, &Options { accecn: opt_b, ..Options::default() }, &[]);
        pair.cli_rx(12, 0, &pkt_b);
        assert_eq!(pair.cli_snapshot().s_cep, 6);
        let cwnd_after_b = pair.cli_snapshot().cwnd;
        // Now reordered pkt A (ack=2001, ACE=5, 1B reverse payload "X") arrives SECOND!
        pair.cli_rx(13, 0, &pkt_a_delayed);
        assert_eq!(pair.cli_read_all(), b"X", "P1 #9: 1B reverse payload MUST still be delivered");
        assert_eq!(
            pair.cli_snapshot().s_cep,
            6,
            "P1 #9: reordered same-ACK with 1B reverse payload MUST NOT fabricate +7/+8 CE"
        );
        assert!(pair.cli_snapshot().cwnd >= cwnd_after_b);
    }

    // 3. P1 #10: Idle microsecond TSval wrap (> 2^31 after PAWS expiry) on advancing CE ACK!
    {
        // Client runs ms TSval (so local clock doesn't hit 2^31 half-range ambiguity at 2200s),
        // while server runs us TSval (wrapping > 2^31 ticks across the 2200s idle gap!).
        let cli_cfg = ConnectionConfig {
            timestamps: true,
            timestamp_granularity: TimestampGranularity::Milliseconds,
            ..accecn_base_cfg()
        };
        let srv_cfg = ConnectionConfig {
            timestamps: true,
            timestamp_granularity: TimestampGranularity::Microseconds,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        pair.cli_write(&vec![0x22; 1000]);
        let (d0, _) = pair.cli_tx(10).unwrap();
        pair.srv_rx(11, 2, &d0);
        let (a0, _) = pair.srv_tx(11).unwrap();
        pair.cli_rx(12, 0, &a0);
        assert_eq!(pair.cli_snapshot().s_cep, 5);

        // Idle for 2,200 seconds (> 2147s PAWS expiry; server's microsecond TSval wraps > 2^31!).
        let after_idle = 12 + 2_200_000_000u64;
        pair.cli_write(&vec![0x33; 1000]);
        let (d1, ecn1) = pair.cli_tx(after_idle).unwrap();
        assert_eq!(ecn1, 2);
        pair.srv_rx(after_idle + 1, 3, &d1); // CE-marked!
        let (a1, _) = pair.srv_tx(after_idle + 1).unwrap();
        let cwnd_before = pair.cli_snapshot().cwnd;
        pair.cli_rx(after_idle + 2, 0, &a1);
        assert_eq!(
            pair.cli_snapshot().s_cep,
            6,
            "P1 #10: idle microsecond TSval wrap MUST NOT drop advancing ACK CE feedback"
        );
        assert!(pair.cli_snapshot().cwnd < cwnd_before);
    }

    // 4. P1 #11: Delayed EE0B after initial optionless clean ACK + 8xMSS CE + 1xMSS clean!
    {
        let cfg = ConnectionConfig {
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        pair.cli_write(&vec![0x11; 988]);
        let (d0, _) = pair.cli_tx(10).unwrap();
        pair.srv_rx(11, 2, &d0);
        let (a0, _) = pair.srv_tx(11).unwrap();
        pair.cli_rx(12, 0, &strip_accecn_opt(pair.srv_ip(), &a0));
        assert_eq!(pair.cli_snapshot().s_cep, 5);

        // 8x1000B CE (intermediate ACKs dropped) + 1x1000B clean -> 1-field EE0B=1989!
        pair.cli_write(&vec![0xee; 9000]);
        let mut last_ack = Vec::new();
        for i in 0..9u64 {
            let (d, ecn) = pair.cli_tx(20 + i).unwrap();
            assert_eq!(ecn, 2);
            let tc = if i < 8 { 3 } else { 2 };
            pair.srv_rx(20 + i, tc, &d);
            if let Some((a, _)) = pair.srv_tx(20 + i) {
                last_ack = a;
            }
        }
        let seg = wire::parse(pair.srv_ip(), &last_ack).unwrap();
        assert_eq!(seg.options.accecn.and_then(|o| o.ee0b()), Some(1989));
        assert_eq!(seg.options.accecn.and_then(|o| o.eceb()), None);
        let cwnd_before = pair.cli_snapshot().cwnd;
        pair.cli_rx(40, 0, &last_ack);
        assert_eq!(pair.cli_snapshot().s_cep, 13, "P1 #11: delayed EE0B MUST detect 8xMSS CE wrap");
        assert!(pair.cli_snapshot().cwnd < cwnd_before);
    }

    // 5. P2 #12: Multi-round conservative optionless +8 wrap -> refuted by EE0B -> real 8xMSS CE!
    {
        let cfg = ConnectionConfig {
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        // Drain client's 1st data segment (carrying §3.2.3.2.1 AccECN option) so the next 8 segments are full 1000B.
        pair.cli_write(b"init");
        let (init_d, _) = pair.cli_tx(5).unwrap();
        pair.srv_rx(6, 2, &init_d);
        let (init_a, _) = pair.srv_tx(6).unwrap();
        pair.cli_rx(7, 0, &init_a);
        // Send 8x1000B clean -> optionless ACK triggers conservative +8 wrap (s_cep: 5 -> 13).
        pair.cli_write(&vec![0xaa; 8000]);
        let mut last_ack = Vec::new();
        for i in 0..8u64 {
            let (d, _) = pair.cli_tx(10 + i).unwrap();
            pair.srv_rx(10 + i, 2, &d);
            if let Some((a, _)) = pair.srv_tx(10 + i) {
                last_ack = a;
            }
        }
        pair.cli_rx(20, 0, &strip_accecn_opt(pair.srv_ip(), &last_ack));
        assert_eq!(pair.cli_snapshot().s_cep, 13);
        // Grow cwnd back >= 9000 with clean EE0B-bearing ACKs (refuting the conservative wrap!).
        let mut ts = 30u64;
        while pair.cli_snapshot().cwnd < 9000 {
            pair.cli_write(&vec![0xbb; 1000]);
            let (d, _) = pair.cli_tx(ts).unwrap();
            pair.srv_rx(ts, 2, &d);
            let (a, _) = pair.srv_tx(ts).unwrap();
            pair.cli_rx(ts + 1, 0, &a);
            ts += 2;
        }
        assert_eq!(pair.cli_snapshot().s_cep, 13);
        let cwnd_before = pair.cli_snapshot().cwnd;
        // Now 8x1000B REAL CE with ECEB=8000!
        pair.cli_write(&vec![0xff; 8000]);
        for i in 0..8u64 {
            let (d, ecn) = pair.cli_tx(ts + i).unwrap();
            assert_eq!(ecn, 2);
            pair.srv_rx(ts + i, 3, &d);
            if let Some((a, _)) = pair.srv_tx(ts + i) {
                last_ack = a;
            }
        }
        pair.cli_rx(ts + 20, 0, &last_ack);
        assert_eq!(
            pair.cli_snapshot().s_cep,
            21,
            "P2 #12: refuted conservative wrap MUST NOT absorb subsequent real 8xCE"
        );
        assert!(pair.cli_snapshot().cwnd < cwnd_before);
    }

    // 6. P1 #13: TFO 3rd-leg ACK lost + CE early response -> s_cep=6, ecn_negotiated=true, 1 cut!
    {
        let cli_cfg = accecn_base_cfg();
        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_base_cfg() };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, Some(b"tfo-req"));
        let (synack, _) = pair.srv_tx(2).unwrap();
        pair.cli_rx(3, 0, &synack);
        let (_ack3_lost, _) = pair.cli_tx(3).unwrap();
        pair.srv_write(&vec![0xee; 1000]);
        let (early, _) = pair.srv_tx(4).unwrap();
        let cwnd_before = pair.srv_snapshot().cwnd;
        pair.cli_rx(5, 3, &early);
        let (ack4, _) = pair.cli_tx(5).unwrap();
        pair.srv_rx(6, 0, &ack4);
        assert_eq!(pair.srv_snapshot().s_cep, 6, "P1 #13: lost 3rd-leg ACK + CE early resp -> s_cep=6");
        assert!(pair.srv_snapshot().ecn_negotiated, "P1 #13: must keep ecn_negotiated=true");
        let cwnd_cut1 = pair.srv_snapshot().cwnd;
        assert!(cwnd_cut1 < cwnd_before);
        pair.srv_write(&vec![0xdd; 1000]);
        let (post_d, _) = pair.srv_tx(10).unwrap();
        pair.cli_rx(11, 2, &post_d);
        let (post_a, _) = pair.cli_tx(11).unwrap();
        pair.srv_rx(12, 0, &post_a);
        assert_eq!(pair.srv_snapshot().s_cep, 6);
        assert!(pair.srv_snapshot().cwnd >= cwnd_cut1, "P1 #13: clean follow-up must NOT cut cwnd twice");
    }

    // 7. P2 #14: Pure 3rd-leg handshake ACK suppressing SACK MUST NOT consume pending SACK report
    //    and MUST immediately transmit follow-up ACK with SACK `[6001, 7001)`!
    {
        let cli_cfg = accecn_base_cfg();
        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_base_cfg() };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, Some(b"tfo-req"));
        let (synack, _) = pair.srv_tx(2).unwrap();
        pair.srv_write(&vec![0xaa; 2000]);
        let (_early1_lost, _) = pair.srv_tx(3).unwrap();
        let (early2_ooo, _) = pair.srv_tx(3).unwrap();
        pair.cli_rx(4, 0, &synack);
        pair.cli_rx(5, 2, &early2_ooo); // OOO [6001, 7001) before 3rd-leg ACK!
        assert!(pair.cli_snapshot().has_pending_report);
        // 1st TX: pure 3rd-leg handshake ACK (no SACK per RFC 9768 §3.2.2.1).
        let (ack3, _) = pair.cli_tx(5).unwrap();
        let ack3_seg = wire::parse(pair.cli_ip(), &ack3).unwrap();
        assert_eq!(ack3_seg.header.ace(), 0b010);
        assert!(ack3_seg.options.sack_blocks.iter().all(Option::is_none));
        // 2nd TX IMMEDIATELY at same timestamp: follow-up ACK carrying SACK (6001, 7001)!
        let (sack_ack, _) = pair
            .cli_tx(5)
            .expect("P2 #14: client MUST immediately emit follow-up SACK ACK after pure 3rd-leg ACK");
        let sack_seg = wire::parse(pair.cli_ip(), &sack_ack).unwrap();
        assert_eq!(
            sack_seg.options.sack_blocks[0],
            Some((6001, 7001)),
            "P2 #14: follow-up ACK MUST report early OOO block (6001, 7001)"
        );
    }

    // 8. P2 #15 Rows 1 & 2: handshake retries with in-flight data + advancing TSval + optionless 3rd ACK!
    for (timestamps, strip_init_ack3) in [(true, false), (false, true), (true, true)] {
        let cfg = ConnectionConfig { timestamps, ..accecn_base_cfg() };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        let (synack, _) = pair.srv_tx(2).unwrap();
        pair.cli_rx(3, 0, &synack);
        let (ack3, _) = pair.cli_tx(3).unwrap();
        let ack3_wire = if strip_init_ack3 {
            strip_accecn_opt(pair.cli_ip(), &ack3)
        } else {
            ack3
        };
        pair.srv_rx(4, 0, &ack3_wire);
        assert_eq!(pair.srv_snapshot().state, State::Established);
        // Server puts data in flight (snd_una still == syn_end!).
        pair.srv_write(&vec![0xaa; 1000]);
        let _ = pair.srv_tx(10).unwrap();
        let cwnd_before = pair.srv_snapshot().cwnd;
        // Duplicate SYN-ACK arrives at client at later timestamp -> retried 3rd-leg ACK!
        pair.cli_rx(50_000, 0, &synack);
        let (retried_ack3, _) = pair.cli_tx(50_000).unwrap();
        pair.srv_rx(50_001, 0, &retried_ack3);
        assert_eq!(
            pair.srv_snapshot().s_cep,
            5,
            "P2 #15 (ts={timestamps}, strip_init={strip_init_ack3}): retried 3rd-leg ACK with flight>0 must not fabricate CE"
        );
        assert_eq!(pair.srv_snapshot().cwnd, cwnd_before);
    }

    // 9. P3 #16: 29-byte reservation budget on TFO 3rd-leg ACK emits 8B 2-field ECEB option!
    {
        let cli_cfg = accecn_base_cfg();
        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_base_cfg() };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, Some(b"tfo-req"));
        let (synack, _) = pair.srv_tx(2).unwrap();
        pair.srv_write(&vec![0xee; 1000]);
        let (early, _) = pair.srv_tx(3).unwrap();
        pair.cli_rx(4, 0, &synack);
        pair.cli_rx(5, 3, &early); // Early TFO response marked CE -> r_ceb = 1000!
        // Emit 3rd-leg ACK under 29-byte packet budget (20 TCP + 9B avail -> 8B 2-field fits!).
        let (ack3, _) = pair.cli_tx_cap(5, 29).unwrap();
        assert!(ack3.len() <= 29);
        let seg = wire::parse(pair.cli_ip(), &ack3).unwrap();
        let opt = seg
            .options
            .accecn
            .expect("P3 #16: 29B budget must emit 2-field AccECN option");
        assert_eq!(
            (opt.order(), opt.fields(), opt.ee0b(), opt.eceb()),
            (AccEcnOrder::Order0, 2, Some(1), Some(1000)),
            "P3 #16: 29B budget must emit 8B 2-field (EE0B, ECEB) instead of empty 4B option"
        );
    }
}

fn run_randomized_real_conn_differential_trace(
    seed: u64,
    allow_strip_opt: bool,
) -> Result<(), String> {
    let mut rng = XorShift64(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xfeed_face_cafe_babe);
    let sack = (rng.next_u64() & 1) != 0;
    let timestamps = (rng.next_u64() & 1) != 0;
    let usec_ts = timestamps && (rng.next_u64() & 1) != 0;
    let tfo = (rng.next_u64() & 1) != 0;
    let clean_only = (rng.next_u64() & 3) == 0;
    let alg = if (rng.next_u64() & 1) == 0 {
        CongestionAlgorithm::Reno
    } else {
        CongestionAlgorithm::Cubic
    };

    let cli_cfg = ConnectionConfig {
        sack,
        timestamps,
        timestamp_granularity: TimestampGranularity::Milliseconds,
        congestion_algorithm: alg,
        ..accecn_base_cfg()
    };
    let srv_cfg = ConnectionConfig {
        fast_open_early_response: tfo,
        timestamp_granularity: if usec_ts {
            TimestampGranularity::Microseconds
        } else {
            TimestampGranularity::Milliseconds
        },
        ..cli_cfg.clone()
    };

    let mut pair = AccEcnPairHarness::new(
        cli_cfg,
        srv_cfg,
        10_000 + (seed as u32) * 17,
        50_000 + (seed as u32) * 31,
        100,
        tfo.then_some(b"req"),
    );

    let mut now = 102u64;
    let mut cli_sent_stream = Vec::<u8>::new();
    let mut srv_sent_stream = Vec::<u8>::new();
    let mut cli_rcvd_stream = Vec::<u8>::new();
    let mut srv_rcvd_stream = Vec::<u8>::new();
    if tfo {
        cli_sent_stream.extend_from_slice(b"req");
    }

    // Complete handshake (with optional TFO early server data & early OOO / CE / 29B budget).
    let (synack, _) = pair.srv_tx(now).expect("SYN-ACK");
    if tfo && (rng.next_u64() & 1) != 0 {
        let early = vec![0x42u8; 1000];
        let n = pair.srv_write(&early);
        srv_sent_stream.extend_from_slice(&early[..n]);
    }
    pair.cli_rx(now + 1, 0, &synack);
    if tfo {
        while let Some((epkt, ecn)) = pair.srv_tx(now + 1) {
            let tc = if !clean_only && ecn != 0 && rng.range(4) == 0 { 3 } else { ecn };
            pair.cli_rx(now + 2, tc, &epkt);
        }
    }
    let cap = if !timestamps && rng.range(4) == 0 { 29 } else { 1500 };
    let (ack3, _) = pair.cli_tx_cap(now + 2, cap).expect("3rd-leg ACK");
    assert!(ack3.len() <= cap);
    // Verify P3 #16 wire option invariant on constrained 29B TFO 3rd-leg ACK.
    if cap == 29 && pair.cli_snapshot().r_ceb > 0 {
        let seg = wire::parse(pair.cli_ip(), &ack3).unwrap();
        if seg.options.accecn.and_then(|o| o.eceb()).is_none() {
            return Err(format!(
                "seed={seed}: 29B TFO 3rd-leg ACK with CE early data MUST carry ECEB"
            ));
        }
    }
    pair.srv_rx(now + 3, 0, &ack3);
    now += 10;

    // Network queues: `(bytes, tc)` in flight in each direction.
    let mut c2s: Vec<(Vec<u8>, u8)> = Vec::new();
    let mut s2c: Vec<(Vec<u8>, u8)> = Vec::new();
    let mut prev_cli_s_cep = pair.cli_snapshot().s_cep;
    let mut prev_srv_s_cep = pair.srv_snapshot().s_cep;
    let mut ever_ce_c2s = pair.srv_snapshot().r_cep > 5;
    let mut ever_ce_s2c = pair.cli_snapshot().r_cep > 5;
    let mut stripped_any_opt = false;
    let mut unacked_ce_c2s = 0u64;
    let mut unacked_ce_s2c = 0u64;
    let mut max_unacked_ce_c2s = 0u64;
    let mut max_unacked_ce_s2c = 0u64;

    for step in 0..48u64 {
        now += 500 + (rng.next_u64() % 2_000);
        // Occasionally inject an idle PAWS jump (> 2147s) when microsecond timestamps are on
        // and BOTH connections are genuinely idle (zero unacked flight and no active timers).
        if usec_ts
            && step == 24
            && c2s.is_empty()
            && s2c.is_empty()
            && pair.cli_snapshot().snd_una == pair.cli_snapshot().snd_nxt
            && pair.srv_snapshot().snd_una == pair.srv_snapshot().snd_nxt
            && pair.cli_next_deadline().is_none()
            && pair.srv_next_deadline().is_none()
        {
            now += 2_147_400_000;
            pair.cli_timeout(now);
            pair.srv_timeout(now);
        }
        // Application writes on both directions.
        if rng.range(2) == 0 && cli_sent_stream.len() < 16_000 {
            let sz = [100usize, 500, 1000, 1000][rng.range(4)];
            let data = vec![(step as u8).wrapping_add(1); sz];
            let n = pair.cli_write(&data);
            cli_sent_stream.extend_from_slice(&data[..n]);
        }
        if rng.range(3) == 0 && srv_sent_stream.len() < 8_000 {
            let sz = [1usize, 100, 1000][rng.range(3)];
            let data = vec![(step as u8).wrapping_add(0x80); sz];
            let n = pair.srv_write(&data);
            srv_sent_stream.extend_from_slice(&data[..n]);
        }

        // Drain transmissions into network queues.
        while let Some((pkt, ecn)) = pair.cli_tx(now) {
            let seg = wire::parse(pair.cli_ip(), &pkt).unwrap();
            if let Some(opt) = seg.options.accecn {
                assert!(opt.kind() == wire::ACCECN0_KIND || opt.kind() == wire::ACCECN1_KIND);
                assert!(opt.fields() <= 3);
            }
            let tc = if !clean_only && ecn != 0 && rng.range(5) == 0 {
                ever_ce_c2s = true;
                3
            } else {
                ecn
            };
            c2s.push((pkt, tc));
        }
        while let Some((pkt, ecn)) = pair.srv_tx(now) {
            let seg = wire::parse(pair.srv_ip(), &pkt).unwrap();
            if let Some(opt) = seg.options.accecn {
                assert!(opt.kind() == wire::ACCECN0_KIND || opt.kind() == wire::ACCECN1_KIND);
                assert!(opt.fields() <= 3);
            }
            let tc = if !clean_only && ecn != 0 && rng.range(6) == 0 {
                ever_ce_s2c = true;
                3
            } else {
                ecn
            };
            s2c.push((pkt, tc));
        }

        // Adversarially deliver, reorder, duplicate, or occasionally drop packets.
        if !c2s.is_empty() {
            let idx = if c2s.len() > 1 && rng.range(3) == 0 {
                rng.range(c2s.len())
            } else {
                0
            };
            let (pkt, tc) = c2s.remove(idx);
            let act = rng.range(16);
            if act == 0 && c2s.len() < 8 {
                // Drop packet (forces SACK / RTO recovery).
            } else {
                if act == 1 && c2s.len() < 8 {
                    c2s.push((pkt.clone(), tc));
                }
                let r_before = pair.srv_snapshot().r_cep;
                pair.srv_rx(now + 1, tc, &pkt);
                let r_after = pair.srv_snapshot().r_cep;
                unacked_ce_c2s += r_after.saturating_sub(r_before);
                max_unacked_ce_c2s = max_unacked_ce_c2s.max(unacked_ce_c2s);
                if pair.srv_snapshot().s_cep > prev_srv_s_cep {
                    unacked_ce_s2c = 0;
                }
            }
        }
        if !s2c.is_empty() {
            let idx = if s2c.len() > 1 && rng.range(3) == 0 {
                rng.range(s2c.len())
            } else {
                0
            };
            let (mut pkt, tc) = s2c.remove(idx);
            let act = rng.range(16);
            if act == 0 && s2c.len() < 8 {
                // Drop ACK.
            } else {
                if act == 1 && s2c.len() < 8 {
                    s2c.push((pkt.clone(), tc));
                }
                if allow_strip_opt && !clean_only && act == 2 {
                    pkt = strip_accecn_opt(pair.srv_ip(), &pkt);
                    stripped_any_opt = true;
                }
                let r_before = pair.cli_snapshot().r_cep;
                pair.cli_rx(now + 1, tc, &pkt);
                let r_after = pair.cli_snapshot().r_cep;
                unacked_ce_s2c += r_after.saturating_sub(r_before);
                max_unacked_ce_s2c = max_unacked_ce_s2c.max(unacked_ce_s2c);
                if pair.cli_snapshot().s_cep > prev_cli_s_cep {
                    unacked_ce_c2s = 0;
                }
            }
        }

        // Fire due RTOs when network drops stalled flight.
        now += 2;
        if let Some(dl) = pair.cli_next_deadline()
            && dl <= now
        {
            pair.cli_timeout(now);
        }
        if let Some(dl) = pair.srv_next_deadline()
            && dl <= now
        {
            pair.srv_timeout(now);
        }

        cli_rcvd_stream.extend_from_slice(&pair.cli_read_all());
        srv_rcvd_stream.extend_from_slice(&pair.srv_read_all());

        let cs = pair.cli_snapshot();
        let ss = pair.srv_snapshot();
        if cs.s_cep < prev_cli_s_cep {
            return Err(format!(
                "seed={seed} step={step}: cli s_cep regressed {} -> {}",
                prev_cli_s_cep, cs.s_cep
            ));
        }
        if ss.s_cep < prev_srv_s_cep {
            return Err(format!(
                "seed={seed} step={step}: srv s_cep regressed {} -> {}",
                prev_srv_s_cep, ss.s_cep
            ));
        }
        if cs.s_cep < cs.s_cep_at_ceb || ss.s_cep < ss.s_cep_at_ceb {
            return Err(format!(
                "seed={seed} step={step}: s_cep < s_cep_at_ceb (cli {}/{}, srv {}/{})",
                cs.s_cep, cs.s_cep_at_ceb, ss.s_cep, ss.s_cep_at_ceb
            ));
        }
        if clean_only && !stripped_any_opt && (cs.s_cep != 5 || ss.s_cep != 5) {
            return Err(format!(
                "seed={seed} step={step}: clean trace fabricated s_cep (cli={}, srv={})",
                cs.s_cep, ss.s_cep
            ));
        }
        prev_cli_s_cep = cs.s_cep;
        prev_srv_s_cep = ss.s_cep;
    }

    // Drain remaining packets cleanly so both endpoints converge and deliver 100% of data!
    now += 1000;
    for _ in 0..128 {
        for (pkt, tc) in c2s.drain(..) {
            pair.srv_rx(now, tc, &pkt);
        }
        for (pkt, tc) in s2c.drain(..) {
            pair.cli_rx(now, tc, &pkt);
        }
        let mut moved = false;
        while let Some((pkt, ecn)) = pair.cli_tx(now) {
            c2s.push((pkt, ecn));
            moved = true;
        }
        while let Some((pkt, ecn)) = pair.srv_tx(now) {
            s2c.push((pkt, ecn));
            moved = true;
        }
        cli_rcvd_stream.extend_from_slice(&pair.cli_read_all());
        srv_rcvd_stream.extend_from_slice(&pair.srv_read_all());
        if !moved && c2s.is_empty() && s2c.is_empty() {
            if let Some(dl) = pair.cli_next_deadline().or_else(|| pair.srv_next_deadline()) {
                if dl <= now + 5_000_000 {
                    now = dl.max(now + 1);
                    pair.cli_timeout(now);
                    pair.srv_timeout(now);
                    continue;
                }
            }
            break;
        }
        now += 1000;
    }
    cli_rcvd_stream.extend_from_slice(&pair.cli_read_all());
    srv_rcvd_stream.extend_from_slice(&pair.srv_read_all());

    if srv_rcvd_stream != cli_sent_stream {
        return Err(format!(
            "seed={seed}: server received stream diverged from client sent stream"
        ));
    }
    if cli_rcvd_stream != srv_sent_stream {
        return Err(format!(
            "seed={seed}: client received stream diverged from server sent stream"
        ));
    }
    let cs = pair.cli_snapshot();
    let ss = pair.srv_snapshot();
    if !ever_ce_c2s && !stripped_any_opt && cs.s_cep != 5 {
        return Err(format!("seed={seed}: no CE c2s yet cli s_cep={}", cs.s_cep));
    }
    if !ever_ce_s2c && !stripped_any_opt && ss.s_cep != 5 {
        return Err(format!("seed={seed}: no CE s2c yet srv s_cep={}", ss.s_cep));
    }
    // EXACT ground-truth convergence check (eliminating the blind `& 7` weakness!):
    // Whenever options were never stripped and no >=8-packet unacked CE burst occurred,
    // converged `sender.s_cep` MUST equal `receiver.r_cep` EXACTLY in BOTH directions!
    if !stripped_any_opt && cs.ecn_negotiated && !cs.bleached && max_unacked_ce_c2s < 8 {
        if cs.s_cep != ss.r_cep {
            return Err(format!(
                "seed={seed} (sack={sack} ts={timestamps} tfo={tfo} alg={alg:?}): EXACT cli.s_cep ({}) != srv.r_cep ({})",
                cs.s_cep, ss.r_cep
            ));
        }
    } else if cs.ecn_negotiated && !cs.bleached && ss.r_cep > 5 && (cs.s_cep & 7) != (ss.r_cep & 7) {
        return Err(format!(
            "seed={seed}: converged cli s_cep ({}) mod 8 != srv r_cep ({}) mod 8",
            cs.s_cep, ss.r_cep
        ));
    }
    if !stripped_any_opt && ss.ecn_negotiated && !ss.bleached && max_unacked_ce_s2c < 8 {
        if ss.s_cep != cs.r_cep {
            return Err(format!(
                "seed={seed} (sack={sack} ts={timestamps} tfo={tfo} alg={alg:?}): EXACT srv.s_cep ({}) != cli.r_cep ({})",
                ss.s_cep, cs.r_cep
            ));
        }
    } else if ss.ecn_negotiated && !ss.bleached && cs.r_cep > 5 && (ss.s_cep & 7) != (cs.r_cep & 7) {
        return Err(format!(
            "seed={seed}: converged srv s_cep ({}) mod 8 != cli r_cep ({}) mod 8",
            ss.s_cep, cs.r_cep
        ));
    }
    Ok(())
}

// =============================================================================
// Universal Real-Connection & Real-Endpoint RFC 9768 Invariants (Invariants 1-5)
// =============================================================================

fn make_ep_pair(
    cli_cfg: ConnectionConfig,
    srv_cfg: ConnectionConfig,
) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)), 44000);
    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)), 8090);
    let mut cli = Endpoint::new(
        EndpointConfig {
            max_connections: 8,
            max_listeners: 2,
            connection: cli_cfg,
            ..EndpointConfig::default()
        },
        [0x11; 32],
        0,
        |_| true,
    )
    .unwrap();
    let mut srv = Endpoint::new(
        EndpointConfig {
            max_connections: 8,
            max_listeners: 2,
            connection: srv_cfg,
            ..EndpointConfig::default()
        },
        [0x22; 32],
        0,
        |_| true,
    )
    .unwrap();
    let lid = srv.listen(srv_addr, 8).unwrap();
    let cid = cli.connect(1, cli_addr, srv_addr).unwrap();
    let mut buf = [0u8; 2048];
    let p_syn = cli.poll_transmit(1, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(2, p_syn.ip, p_syn.ecn, &buf[..p_syn.len])
        .unwrap();
    let p_synack = srv.poll_transmit(2, &mut buf, 8).unwrap().packet.unwrap();
    cli.input_with_traffic_class(3, p_synack.ip, p_synack.ecn, &buf[..p_synack.len])
        .unwrap();
    let p_ack3 = cli.poll_transmit(3, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(4, p_ack3.ip, p_ack3.ecn, &buf[..p_ack3.len])
        .unwrap();
    let sid = srv.accept(lid).unwrap();
    (cli, srv, cid, sid)
}

fn ep_tx_one(ep: &mut Endpoint, now: u64) -> Option<(IpMetadata, u8, Vec<u8>)> {
    let mut buf = [0u8; 4096];
    let pkt = ep.poll_transmit(now, &mut buf, 8).unwrap().packet?;
    Some((pkt.ip, pkt.ecn, buf[..pkt.len].to_vec()))
}

fn segment_tso_wire_packets(view: &TransmitGroupView<'_>, payload: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(payload.len(), view.payload_len);
    let mut out = Vec::with_capacity(view.segment_count);
    let mut offset = 0usize;
    for seg_idx in 0..view.segment_count {
        let chunk_len = (view.payload_len - offset).min(view.segment_payload_len);
        let is_last = seg_idx + 1 == view.segment_count;
        let mut h = view.header;
        h.sequence = h.sequence.wrapping_add(offset as u32);
        if !is_last {
            h.flags &= !(wire::PSH | wire::FIN);
        }
        if seg_idx > 0 {
            h.flags &= !wire::CWR;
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
}

fn make_ep_tfo_early_pair(
    cli_cfg: ConnectionConfig,
    srv_cfg: ConnectionConfig,
    srv_gso: bool,
) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, (IpMetadata, Vec<u8>)) {
    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 1, 2)), 8091);
    let prime_cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 1, 1)), 44100);
    let tfo_cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 1, 1)), 44101);
    let mut cli = Endpoint::new(
        EndpointConfig {
            max_connections: 8,
            max_listeners: 2,
            connection: cli_cfg,
            ..EndpointConfig::default()
        },
        [0x33; 32],
        0,
        |_| true,
    )
    .unwrap();
    let mut srv = Endpoint::new(
        EndpointConfig {
            max_connections: 8,
            max_listeners: 2,
            connection: srv_cfg,
            ..EndpointConfig::default()
        },
        [0x44; 32],
        0,
        |_| true,
    )
    .unwrap();
    cli.enable_fast_open().unwrap();
    srv.enable_fast_open().unwrap();
    let lid = srv.listen(srv_addr, 8).unwrap();
    srv.set_listener_fast_open(lid, 4).unwrap();

    // Prime TFO cookie cache.
    let (prime_cid, n0) = cli
        .connect_fast_open(1, prime_cli_addr, srv_addr, b"prime")
        .unwrap();
    assert_eq!(n0, 0);
    let (ip, ecn, pkt) = ep_tx_one(&mut cli, 1).unwrap();
    srv.input_with_traffic_class(2, ip, ecn, &pkt).unwrap();
    let (ip, ecn, pkt) = ep_tx_one(&mut srv, 2).unwrap();
    cli.input_with_traffic_class(3, ip, ecn, &pkt).unwrap();
    let (ip, ecn, pkt) = ep_tx_one(&mut cli, 3).unwrap();
    srv.input_with_traffic_class(4, ip, ecn, &pkt).unwrap();
    let prime_sid = srv.accept(lid).unwrap();
    cli.abort(prime_cid).unwrap();
    let (ip, ecn, pkt) = ep_tx_one(&mut cli, 5).unwrap();
    srv.input_with_traffic_class(6, ip, ecn, &pkt).unwrap();
    cli.release(prime_cid).unwrap();
    srv.release(prime_sid).unwrap();

    if srv_gso {
        srv.enable_output_reservations_with_gso(
            2,
            GsoLimits {
                max_bytes: 16_384,
                max_segments: 16,
            },
        )
        .unwrap();
    } else {
        srv.enable_output_reservations().unwrap();
    }

    // Open real TFO connection #2 using cached cookie.
    let (cid, n1) = cli
        .connect_fast_open(20, tfo_cli_addr, srv_addr, b"tfo-req")
        .unwrap();
    assert_eq!(n1, 7);
    let (ip, ecn, syn_pkt) = ep_tx_one(&mut cli, 20).unwrap();
    srv.input_with_traffic_class(21, ip, ecn, &syn_pkt).unwrap();
    let sid = srv.accept(lid).unwrap();

    // Emit and commit server SYN-ACK via reserved API.
    let mut buf = [0u8; 2048];
    let (sa_poll, sa_att) = srv.poll_reserved_transmit_for(22, sid, &mut buf, 8).unwrap();
    let sa_att = sa_att.unwrap();
    let sa_pkt = sa_poll.packet.unwrap();
    let sa_bytes = buf[..sa_pkt.len].to_vec();
    assert!(srv.accept_transmit(22, sa_att).unwrap());
    (cli, srv, cid, sid, (sa_pkt.ip, sa_bytes))
}

fn report_and_assert_checker_with_summary<M>(
    checker: &impl Checker<M>,
    label: &str,
    summarize: impl Fn(&M::State) -> String,
) where
    M: Model,
    M::Action: Clone + PartialEq + core::fmt::Debug,
    M::State: Clone + PartialEq + core::fmt::Debug,
{
    let discoveries = checker.discoveries();
    let mut failed = Vec::new();
    let mut missing_witnesses = Vec::new();

    for prop in checker.model().properties() {
        match prop.expectation {
            stateright::Expectation::Always => {
                if let Some(path) = discoveries.get(prop.name) {
                    let acts = path.clone().into_actions();
                    let summary = summarize(path.last_state());
                    eprintln!(
                        "[{label}] COUNTEREXAMPLE for `{}` (depth={}): actions={acts:?} | {summary}",
                        prop.name,
                        acts.len()
                    );
                    failed.push(format!(
                        "{} (depth={}, actions={acts:?} | {summary})",
                        prop.name,
                        acts.len()
                    ));
                }
            }
            stateright::Expectation::Sometimes => {
                if let Some(path) = discoveries.get(prop.name) {
                    let acts = path.clone().into_actions();
                    eprintln!(
                        "[{label}] WITNESS `{}` REACHED (depth={})",
                        prop.name,
                        acts.len()
                    );
                } else {
                    eprintln!("[{label}] WITNESS `{}` MISSING (vacuous!)", prop.name);
                    missing_witnesses.push(prop.name);
                }
            }
            stateright::Expectation::Eventually => {}
        }
    }

    assert!(
        failed.is_empty() && missing_witnesses.is_empty(),
        "[{label}] {} universal violation(s), {} missing witness(es):\n  violations:\n    {}\n  missing witnesses: {:?}",
        failed.len(),
        missing_witnesses.len(),
        failed.join("\n    "),
        missing_witnesses
    );
    checker.assert_properties();
}

fn state_tag(state: State) -> u8 {
    match state {
        State::Closed => 0,
        State::SynSent => 1,
        State::SynReceived => 2,
        State::Established => 3,
        State::FinWait1 => 4,
        State::FinWait2 => 5,
        State::CloseWait => 6,
        State::Closing => 7,
        State::LastAck => 8,
        State::TimeWait => 9,
    }
}

/// Complete canonical hashable observation of `AccEcnConnSnapshot` for real-`Connection`
/// Replay-BFS (carries full internal `AccEcnState`, effective MSS, and SACK scoreboard
/// coverage so distinct internal states never alias).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct ConnObs {
    state_tag: u8,
    is_accecn: bool,
    r_cep: u64,
    s_cep: u64,
    s_cep_at_ceb: u64,
    r_e0b: u32,
    r_ceb: u32,
    r_e1b: u32,
    s_e0b: u32,
    s_ceb: u32,
    s_e1b: u32,
    cwnd: u32,
    ssthresh: u32,
    ecn_negotiated: bool,
    ecn_response: bool,
    ecn_paused: bool,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    has_pending_report: bool,
    has_sack_blocks: bool,
    ack_pending: bool,
    third_ack_pending: bool,
    bleached: bool,
    mss: u16,
    sacked_bytes: u32,
    send_ect: bool,
    s_cep_disabled: bool,
    peer_opt_seen: bool,
    rx_opt_disabled: bool,
    tx_opt_disabled: bool,
    synack_sent_ip_ecn: u8,
    accecn: AccEcnState,
}

impl From<AccEcnConnSnapshot> for ConnObs {
    fn from(s: AccEcnConnSnapshot) -> Self {
        Self {
            state_tag: state_tag(s.state),
            is_accecn: s.is_accecn,
            r_cep: s.r_cep,
            s_cep: s.s_cep,
            s_cep_at_ceb: s.s_cep_at_ceb,
            r_e0b: s.r_e0b,
            r_ceb: s.r_ceb,
            r_e1b: s.r_e1b,
            s_e0b: s.s_e0b,
            s_ceb: s.s_ceb,
            s_e1b: s.s_e1b,
            cwnd: s.cwnd,
            ssthresh: s.ssthresh,
            ecn_negotiated: s.ecn_negotiated,
            ecn_response: s.ecn_response,
            ecn_paused: s.ecn_paused,
            snd_una: s.snd_una,
            snd_nxt: s.snd_nxt,
            rcv_nxt: s.rcv_nxt,
            has_pending_report: s.has_pending_report,
            has_sack_blocks: s.has_sack_blocks,
            ack_pending: s.ack_pending,
            third_ack_pending: s.third_ack_pending,
            bleached: s.bleached,
            mss: s.mss,
            sacked_bytes: s.sacked_bytes,
            send_ect: s.send_ect,
            s_cep_disabled: s.s_cep_disabled,
            peer_opt_seen: s.peer_opt_seen,
            rx_opt_disabled: s.rx_opt_disabled,
            tx_opt_disabled: s.tx_opt_disabled,
            synack_sent_ip_ecn: s.synack_sent_ip_ecn,
            accecn: s.accecn,
        }
    }
}

/// Complete hashable wire summary of a real TCP packet (header + AccECN option + SACK blocks).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct WirePktKey {
    seq: u32,
    ack: u32,
    flags: u8,
    ace: u8,
    payload_len: u16,
    opt: Option<(u8, u8, u32, u32, u32)>,
    sack_blocks: [Option<(u32, u32)>; 4],
    r_cep_at_emit: u64,
}

fn wire_pkt_key(ip: IpMetadata, bytes: &[u8], r_cep_at_emit: u64) -> WirePktKey {
    let seg = wire::parse(ip, bytes).unwrap();
    let opt = seg.options.accecn.map(|o| {
        (
            o.order() as u8,
            o.fields(),
            o.ee0b().unwrap_or(0),
            o.eceb().unwrap_or(0),
            o.ee1b().unwrap_or(0),
        )
    });
    WirePktKey {
        seq: seg.header.sequence,
        ack: seg.header.acknowledgment,
        flags: seg.header.flags,
        ace: seg.header.ace(),
        payload_len: seg.payload.len().min(usize::from(u16::MAX)) as u16,
        opt,
        sack_blocks: seg.options.sack_blocks,
        r_cep_at_emit,
    }
}

fn wire_segment_is_dsack(ip: IpMetadata, bytes: &[u8], cli_snd_una: u32) -> bool {
    let seg = wire::parse(ip, bytes).unwrap();
    let ack = seg.header.acknowledgment;
    let live_ack = if seq_after(ack, cli_snd_una) {
        ack
    } else {
        cli_snd_una
    };
    let blocks = seg.options.sack_blocks;
    if let Some((l0, r0)) = blocks[0]
        && seq_after(r0, l0)
    {
        if seq_after(live_ack, l0) {
            return true;
        }
        if let Some((l1, r1)) = blocks[1]
            && seq_after(r1, l1)
            && seq_at_or_after(l0, l1)
            && seq_at_or_after(r1, r0)
        {
            return true;
        }
    }
    false
}

// =============================================================================
// L4 BFS A: Asymmetric SACK & Reordered / Dup / D-SACK / Reverse-Data Feedback
//           (Real-Connection Replay-BFS)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum SackAsymA {
    TwoWay,
    OneWayClientSackOnly,
    OneWayServerSackOnly,
    Off,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum SegMarkA {
    Clean,
    Ce,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum HeldSlotA {
    First,
    Last,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4A {
    /// Deliver the lowest undelivered segment (`in-order`) to the server with `Clean` or `Ce`.
    DeliverSegInOrder(SegMarkA),
    /// Deliver the first undelivered OOO segment after the lowest hole with `Clean` or `Ce`.
    DeliverSegOoo(SegMarkA),
    /// Deliver segments `S1..S8` cleanly behind a delayed `S0` hole and feed resulting ACKs to sender.
    DeliverOooCleanBurst,
    /// Re-deliver the first already-delivered OOO segment cleanly (produces genuine D-SACK!).
    DeliverDupSegClean,
    /// Queue 1B reverse-direction payload on server (piggybacked on next ACK, or emitted immediately).
    SendReverseData,
    /// Deliver 3 CE-marked 0-byte pure ACKs to server (RFC 9768 §3.2.2.5.1 increment-triggered ACK).
    DeliverCePureAckBurst,
    /// Deliver the just-emitted server ACK immediately to the client.
    DeliverPendingAck,
    /// Hold (delay) the just-emitted server ACK in the reorder queue (cap 2).
    HoldAck,
    /// Drop the just-emitted server ACK.
    DropAck,
    /// Deliver a previously held server ACK (`First` or `Last`) to the client.
    DeliverHeldAck(HeldSlotA),
    /// Fire RTO on the client (clears scoreboard, cwnd=1*MSS, retransmits `S0` Not-ECT).
    TriggerRto,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ObsL4A {
    sack_mode: SackAsymA,
    cli: ConnObs,
    srv: ConnObs,
    rx_mask: u16,
    ce_mask: u16,
    ce_ctrl_count: u8,
    dup_ooo_done: bool,
    rto_fired: bool,
    rto_prior_sacked_mask: u16,
    cli_s_cep_at_rto: u64,
    srv_r_cep_at_rto: u64,
    rev_piggyback: bool,
    rev_data_sent: u8,
    pending_ack: Option<WirePktKey>,
    held_acks: Vec<WirePktKey>,
    /// Tracks committed receiver option counters `(sent_e0b, sent_ceb, sent_e1b)` via wire packets.
    srv_sent_opt: (u32, u32, u32),
    cwnd_init: u32,
    /// 0 = none, 1 = D-SACK, 2 = non-D-SACK carrying SACK, 3 = non-SACK ACK.
    last_ack_kind: u8,
    saw_asym_sack_ooo: bool,
    saw_post_rto_dsack: bool,
    saw_reordered_first_seen_ee0b: bool,
    saw_reordered_first_seen_eceb: bool,
    saw_reordered_reverse_data: bool,
}

#[derive(Clone, Debug)]
struct StateL4A {
    obs: ObsL4A,
    trace: Vec<ActionL4A>,
}

impl PartialEq for StateL4A {
    fn eq(&self, other: &Self) -> bool {
        self.obs == other.obs
    }
}

impl Eq for StateL4A {}

impl Hash for StateL4A {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.obs.hash(state);
    }
}

struct ModelL4A {
    max_steps: usize,
}

impl ModelL4A {
    fn replay(sack_mode: SackAsymA, trace: &[ActionL4A]) -> Option<ObsL4A> {
        let cli_sack = matches!(sack_mode, SackAsymA::TwoWay | SackAsymA::OneWayClientSackOnly);
        let srv_sack = matches!(sack_mode, SackAsymA::TwoWay | SackAsymA::OneWayServerSackOnly);
        let cli_cfg = ConnectionConfig {
            sack: cli_sack,
            frto: false,
            tlp: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            congestion_algorithm: CongestionAlgorithm::Reno,
            ..accecn_base_cfg()
        };
        let srv_cfg = ConnectionConfig {
            sack: srv_sack,
            frto: false,
            tlp: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            congestion_algorithm: CongestionAlgorithm::Reno,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        // Seg 0 carries RFC 9768 §3.2.3.2.1 first-data 12B AccECN option (988B payload);
        // segs 1..9 carry 1000B each -> 8988B = 9 segments total.
        let written = pair.cli_write(&[0xaa; 8988]);
        assert_eq!(written, 8988);
        let mut segs = Vec::with_capacity(9);
        while let Some((pkt, ecn)) = pair.cli_tx(10) {
            assert_eq!(ecn, 2);
            segs.push(pkt);
        }
        assert_eq!(segs.len(), 9);

        let cwnd_init = pair.cli_snapshot().cwnd;
        let mut now = 20u64;
        let mut rx_mask = 0u16;
        let mut ce_mask = 0u16;
        let mut ce_ctrl_count = 0u8;
        let mut dup_ooo_done = false;
        let mut rto_fired = false;
        let mut retx0: Option<Vec<u8>> = None;
        let mut rto_prior_sacked_mask = 0u16;
        let mut cli_s_cep_at_rto = 0u64;
        let mut srv_r_cep_at_rto = 0u64;
        let mut rev_piggyback = false;
        let mut rev_data_sent = 0u8;
        let mut pending_ack: Option<(Vec<u8>, u64)> = None;
        let mut held_acks: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut srv_sent_opt = (1u32, 0u32, 1u32);
        let mut last_ack_kind = 0u8;
        let mut saw_asym_sack_ooo = false;
        let mut saw_post_rto_dsack = false;
        let mut saw_reordered_first_seen_ee0b = false;
        let mut saw_reordered_first_seen_eceb = false;
        let mut saw_reordered_reverse_data = false;

        let update_sent_opt = |srv_ip: IpMetadata, pkt: &[u8], sent: &mut (u32, u32, u32)| {
            if let Some(o) = wire::parse(srv_ip, pkt).unwrap().options.accecn {
                if let Some(v) = o.ee0b() {
                    sent.0 = v;
                }
                if let Some(v) = o.eceb() {
                    sent.1 = v;
                }
                if let Some(v) = o.ee1b() {
                    sent.2 = v;
                }
            }
        };

        for &act in trace {
            now += 2;
            match act {
                ActionL4A::DeliverSegInOrder(mark) => {
                    let idx = (0..9usize).find(|&i| (rx_mask & (1u16 << i)) == 0)?;
                    rx_mask |= 1u16 << idx;
                    let (pkt, tc): (&[u8], u8) =
                        if idx == 0 && rto_fired && mark == SegMarkA::Clean && retx0.is_some() {
                            (retx0.as_deref().unwrap(), 0)
                        } else {
                            (&segs[idx], if mark == SegMarkA::Ce { 3 } else { 2 })
                        };
                    if tc == 3 {
                        ce_mask |= 1u16 << idx;
                    }
                    pair.srv_rx(now, tc, pkt);
                    let _ = pair.srv_read_all();
                    if rev_piggyback {
                        let _ = pair.srv_write(b"R");
                        rev_piggyback = false;
                        rev_data_sent = rev_data_sent.saturating_add(1);
                    }
                    if let Some((a, _)) = pair.srv_tx(now) {
                        update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                        pending_ack = Some((a, pair.srv_snapshot().r_cep));
                    }
                }
                ActionL4A::DeliverSegOoo(mark) => {
                    let first_hole = (0..9usize).find(|&i| (rx_mask & (1u16 << i)) == 0)?;
                    let idx = ((first_hole + 1)..9usize).find(|&i| (rx_mask & (1u16 << i)) == 0)?;
                    rx_mask |= 1u16 << idx;
                    let tc = if mark == SegMarkA::Ce { 3 } else { 2 };
                    if tc == 3 {
                        ce_mask |= 1u16 << idx;
                    }
                    if sack_mode == SackAsymA::OneWayClientSackOnly && mark == SegMarkA::Clean {
                        saw_asym_sack_ooo = true;
                    }
                    pair.srv_rx(now, tc, &segs[idx]);
                    if rev_piggyback {
                        let _ = pair.srv_write(b"R");
                        rev_piggyback = false;
                        rev_data_sent = rev_data_sent.saturating_add(1);
                    }
                    if let Some((a, _)) = pair.srv_tx(now) {
                        update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                        pending_ack = Some((a, pair.srv_snapshot().r_cep));
                    }
                }
                ActionL4A::DeliverOooCleanBurst => {
                    if rx_mask != 0 {
                        return None;
                    }
                    for (i, seg) in segs.iter().enumerate().take(9).skip(1) {
                        rx_mask |= 1u16 << i;
                        pair.srv_rx(now, 2, seg);
                        if let Some((a, _)) = pair.srv_tx(now) {
                            update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                            pair.cli_rx(now + 1, 0, &a);
                        }
                        now += 2;
                    }
                    if sack_mode == SackAsymA::OneWayClientSackOnly {
                        saw_asym_sack_ooo = true;
                    }
                }
                ActionL4A::DeliverDupSegClean => {
                    let first_hole = (0..9usize).find(|&i| (rx_mask & (1u16 << i)) == 0)?;
                    let idx = ((first_hole + 1)..9usize).find(|&i| (rx_mask & (1u16 << i)) != 0)?;
                    dup_ooo_done = true;
                    pair.srv_rx(now, 2, &segs[idx]);
                    if rev_piggyback {
                        let _ = pair.srv_write(b"R");
                        rev_piggyback = false;
                        rev_data_sent = rev_data_sent.saturating_add(1);
                    }
                    if let Some((a, _)) = pair.srv_tx(now) {
                        update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                        pending_ack = Some((a, pair.srv_snapshot().r_cep));
                    }
                }
                ActionL4A::SendReverseData => {
                    if rx_mask == 0 {
                        rev_piggyback = true;
                    } else {
                        let _ = pair.srv_write(b"R");
                        rev_data_sent = rev_data_sent.saturating_add(1);
                        if let Some((a, _)) = pair.srv_tx(now) {
                            update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                            pending_ack = Some((a, pair.srv_snapshot().r_cep));
                        }
                    }
                }
                ActionL4A::DeliverCePureAckBurst => {
                    let (cp, sp) = pair.cli_ports();
                    let cs = pair.cli_snapshot();
                    let mut h = Header {
                        source_port: cp,
                        destination_port: sp,
                        sequence: cs.snd_nxt,
                        acknowledgment: cs.rcv_nxt,
                        flags: ACK,
                        ae: true,
                        window: 65_535,
                        urgent_pointer: 0,
                    };
                    h.set_ace((cs.r_cep & 7) as u8);
                    let pure_ack = encode_raw(pair.cli_ip(), h, &Options::default(), &[]);
                    for k in 0..3u64 {
                        pair.srv_rx(now + k, 3, &pure_ack);
                    }
                    now += 3;
                    ce_ctrl_count = ce_ctrl_count.saturating_add(3);
                    if let Some((a, _)) = pair.srv_tx(now) {
                        update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                        pending_ack = Some((a, pair.srv_snapshot().r_cep));
                    }
                }
                ActionL4A::DeliverPendingAck => {
                    let (pkt, _) = pending_ack.take()?;
                    let cs_before = pair.cli_snapshot();
                    let seg = wire::parse(pair.srv_ip(), &pkt).unwrap();
                    let is_dsack = wire_segment_is_dsack(pair.srv_ip(), &pkt, cs_before.snd_una);
                    let carries_sack = seg.options.sack_blocks.iter().any(Option::is_some);
                    last_ack_kind = if is_dsack {
                        1
                    } else if carries_sack {
                        2
                    } else {
                        3
                    };
                    pair.cli_rx(now, 0, &pkt);
                    let _ = pair.cli_read_all();
                }
                ActionL4A::HoldAck => {
                    let p = pending_ack.take()?;
                    held_acks.push(p);
                }
                ActionL4A::DropAck => {
                    let _ = pending_ack.take()?;
                }
                ActionL4A::DeliverHeldAck(slot) => {
                    if held_acks.is_empty() {
                        return None;
                    }
                    let (pkt, r_cep_at_emit) = match slot {
                        HeldSlotA::First => held_acks.remove(0),
                        HeldSlotA::Last => held_acks.pop().unwrap(),
                    };
                    let cs_before = pair.cli_snapshot();
                    let seg = wire::parse(pair.srv_ip(), &pkt).unwrap();
                    let is_dsack = wire_segment_is_dsack(pair.srv_ip(), &pkt, cs_before.snd_una);
                    let carries_sack = seg.options.sack_blocks.iter().any(Option::is_some);
                    last_ack_kind = if is_dsack {
                        1
                    } else if carries_sack {
                        2
                    } else {
                        3
                    };
                    if r_cep_at_emit < cs_before.s_cep {
                        if rto_fired && is_dsack {
                            saw_post_rto_dsack = true;
                        }
                        if !seg.payload.is_empty() {
                            saw_reordered_reverse_data = true;
                        }
                        if seg.options.accecn.and_then(|o| o.eceb()).is_some_and(|v| {
                            u24_forward_delta(v, cs_before.s_ceb).is_some_and(|d| d > 0)
                        }) {
                            saw_reordered_first_seen_eceb = true;
                        } else if seg.options.accecn.and_then(|o| o.ee0b()).is_some_and(|v| {
                            u24_forward_delta(v, cs_before.s_e0b).is_some_and(|d| d > 0)
                        }) {
                            saw_reordered_first_seen_ee0b = true;
                        }
                    }
                    pair.cli_rx(now, 0, &pkt);
                    let _ = pair.cli_read_all();
                }
                ActionL4A::TriggerRto => {
                    let rto = pair.cli_next_deadline()?;
                    now = rto.max(now + 1);
                    rto_prior_sacked_mask = if cli_sack && srv_sack {
                        rx_mask & !1
                    } else {
                        0
                    };
                    cli_s_cep_at_rto = pair.cli_snapshot().s_cep;
                    srv_r_cep_at_rto = pair.srv_snapshot().r_cep;
                    pair.cli_timeout(now);
                    retx0 = pair.cli_tx(now).map(|(p, _)| p);
                    rto_fired = true;
                }
            }
        }

        let srv_ip = pair.srv_ip();
        let pending_key = pending_ack
            .as_ref()
            .map(|(p, r)| wire_pkt_key(srv_ip, p, *r));
        let held_keys = held_acks
            .iter()
            .map(|(p, r)| wire_pkt_key(srv_ip, p, *r))
            .collect();

        Some(ObsL4A {
            sack_mode,
            cli: pair.cli_snapshot().into(),
            srv: pair.srv_snapshot().into(),
            rx_mask,
            ce_mask,
            ce_ctrl_count,
            dup_ooo_done,
            rto_fired,
            rto_prior_sacked_mask,
            cli_s_cep_at_rto,
            srv_r_cep_at_rto,
            rev_piggyback,
            rev_data_sent,
            pending_ack: pending_key,
            held_acks: held_keys,
            srv_sent_opt,
            cwnd_init,
            last_ack_kind,
            saw_asym_sack_ooo,
            saw_post_rto_dsack,
            saw_reordered_first_seen_ee0b,
            saw_reordered_first_seen_eceb,
            saw_reordered_reverse_data,
        })
    }
}

impl Model for ModelL4A {
    type State = StateL4A;
    type Action = ActionL4A;

    fn init_states(&self) -> Vec<Self::State> {
        [
            SackAsymA::TwoWay,
            SackAsymA::OneWayClientSackOnly,
            SackAsymA::OneWayServerSackOnly,
            SackAsymA::Off,
        ]
        .into_iter()
        .map(|mode| StateL4A {
            obs: Self::replay(mode, &[]).unwrap(),
            trace: Vec::new(),
        })
        .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.trace.len() >= self.max_steps {
            return;
        }
        let obs = &state.obs;
        if obs.pending_ack.is_some() {
            actions.push(ActionL4A::DeliverPendingAck);
            if obs.held_acks.len() < 2 {
                actions.push(ActionL4A::HoldAck);
            }
            actions.push(ActionL4A::DropAck);
            return;
        }

        if obs.rx_mask == 0x01fe {
            actions.push(ActionL4A::DeliverSegInOrder(SegMarkA::Clean));
            return;
        }
        if obs.rx_mask == 0x01ff {
            return;
        }

        if obs.rx_mask == 0 && !obs.rev_piggyback {
            actions.push(ActionL4A::DeliverOooCleanBurst);
        }

        let first_hole = (0..9usize).find(|&i| (obs.rx_mask & (1u16 << i)) == 0);
        if let Some(hole) = first_hole {
            let received_count = obs.rx_mask.count_ones();
            // Allow delivering in-order segment (up to 1 in-order segment before gap).
            if received_count == 0 {
                actions.push(ActionL4A::DeliverSegInOrder(SegMarkA::Clean));
                actions.push(ActionL4A::DeliverSegInOrder(SegMarkA::Ce));
            }
            // Allow up to 2 individual OOO segments past the current hole.
            let ooo_above = (obs.rx_mask >> (hole + 1)).count_ones();
            if ooo_above < 2 && hole + 1 < 9 {
                let next_ooo = ((hole + 1)..9usize).find(|&i| (obs.rx_mask & (1u16 << i)) == 0);
                if next_ooo.is_some() {
                    actions.push(ActionL4A::DeliverSegOoo(SegMarkA::Clean));
                    actions.push(ActionL4A::DeliverSegOoo(SegMarkA::Ce));
                }
            }
            // Allow duplicating an already-delivered OOO segment cleanly (produces D-SACK!).
            if !obs.dup_ooo_done && ooo_above > 0 {
                actions.push(ActionL4A::DeliverDupSegClean);
            }
        }

        if obs.rev_data_sent == 0 && !obs.rev_piggyback && obs.rx_mask == 0 {
            actions.push(ActionL4A::SendReverseData);
        }
        if obs.ce_ctrl_count == 0 && obs.rx_mask != 0 && !obs.held_acks.is_empty() {
            actions.push(ActionL4A::DeliverCePureAckBurst);
        }
        if !obs.held_acks.is_empty() {
            actions.push(ActionL4A::DeliverHeldAck(HeldSlotA::First));
            if obs.held_acks.len() >= 2 {
                actions.push(ActionL4A::DeliverHeldAck(HeldSlotA::Last));
            }
        }
        if !obs.rto_fired
            && obs.rx_mask != 0
            && !obs.held_acks.is_empty()
            && obs.cli.snd_una != obs.cli.snd_nxt
        {
            actions.push(ActionL4A::TriggerRto);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = state.trace.clone();
        trace.push(action);
        let obs = Self::replay(state.obs.sack_mode, &trace)?;
        Some(StateL4A { obs, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("no_phantom_ce_on_clean_traffic", |_, st: &StateL4A| {
                let total_ce = st.obs.ce_mask.count_ones() + u32::from(st.obs.ce_ctrl_count);
                let clean_only_ok =
                    total_ce != 0 || (st.obs.cli.s_cep == 5 && !st.obs.cli.ecn_response);
                clean_only_ok && st.obs.cli.s_cep <= st.obs.srv.r_cep
            }),
            Property::always(
                "no_spurious_ecn_pause_on_post_rto_dsack",
                |_, st: &StateL4A| {
                    !(st.obs.rto_fired
                        && st.obs.last_ack_kind == 1
                        && st.obs.cli_s_cep_at_rto == st.obs.srv_r_cep_at_rto
                        && st.obs.srv.r_cep == st.obs.srv_r_cep_at_rto
                        && st.obs.cli.ecn_paused)
                },
            ),
            Property::always(
                "no_spurious_ecn_pause_without_post_rto_ce",
                |_, st: &StateL4A| {
                    !(st.obs.rto_fired
                        && st.obs.cli_s_cep_at_rto == st.obs.srv_r_cep_at_rto
                        && st.obs.srv.r_cep == st.obs.srv_r_cep_at_rto
                        && st.obs.cli.ecn_paused)
                },
            ),
            Property::always("s_cep_never_exceeds_r_cep_on_dsack", |_, st: &StateL4A| {
                !(st.obs.last_ack_kind == 1 && st.obs.cli.s_cep > st.obs.srv.r_cep)
            }),
            Property::always(
                "s_cep_never_exceeds_r_cep_on_sack_ack",
                |_, st: &StateL4A| {
                    !(st.obs.last_ack_kind == 2 && st.obs.cli.s_cep > st.obs.srv.r_cep)
                },
            ),
            Property::always(
                "s_cep_never_exceeds_r_cep_on_non_sack_ack",
                |_, st: &StateL4A| {
                    !(st.obs.last_ack_kind == 3 && st.obs.cli.s_cep > st.obs.srv.r_cep)
                },
            ),
            Property::sometimes("reached_asymmetric_sack_ooo", |_, st: &StateL4A| {
                st.obs.saw_asym_sack_ooo
            }),
            Property::sometimes("reached_post_rto_delayed_dsack", |_, st: &StateL4A| {
                st.obs.saw_post_rto_dsack
            }),
            Property::sometimes("reached_reordered_first_seen_ee0b", |_, st: &StateL4A| {
                st.obs.saw_reordered_first_seen_ee0b
            }),
            Property::sometimes("reached_reordered_first_seen_eceb", |_, st: &StateL4A| {
                st.obs.saw_reordered_first_seen_eceb
            }),
            Property::sometimes("reached_reordered_reverse_data_ack", |_, st: &StateL4A| {
                st.obs.saw_reordered_reverse_data
            }),
        ]
    }
}

/// L4 BFS A (`stateright::Model` Replay-BFS over real `Connection`s):
/// Asymmetric SACK (`TwoWay`, `OneWayClientSackOnly`, `OneWayServerSackOnly`, `Off`),
/// clean/CE OOO delivery, duplicate clean (D-SACK), reverse data, ACK hold/reorder/drop,
/// and post-RTO delayed D-SACK / first-seen `EE0B` & `ECEB` feedback.
#[test]
fn stateright_l4_a_asymmetric_sack_reordered_dsack_reverse_feedback() {
    let checker = ModelL4A { max_steps: 8 }
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS A (Asymmetric SACK / Reordered / D-SACK / Reverse-Data Real-Connection Replay-BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS A", |st| {
        format!(
            "sack={:?} cli.s_cep={} srv.r_cep={} cli.cwnd={}/{} ecn_paused={} rto={}",
            st.obs.sack_mode,
            st.obs.cli.s_cep,
            st.obs.srv.r_cep,
            st.obs.cli.cwnd,
            st.obs.cwnd_init,
            st.obs.cli.ecn_paused,
            st.obs.rto_fired
        )
    });
}

// =============================================================================
// L4 BFS B: Mixed Segment Sizes + MSS Shrink + Independent 8xCE Round
//           (Direct L4 Real `AccEcnState` BFS)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum BurstKindB {
    Small50B,
    FiveSmall50B,
    Half500B,
    FullMss,
    OneCe8Clean,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum MarkB {
    Clean,
    Ce,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum FeedbackB {
    Optionless,
    Ee0bOnly,
    Eceb,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4B {
    SendBurst { kind: BurstKindB, mark: MarkB },
    DeliverFeedback(FeedbackB),
    LowerMss(u16),
    TriggerFresh8xFullMssCe(FeedbackB),
    TriggerFresh8xFullMssCleanEe0b,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StateL4B {
    tx: AccEcnState,
    rx: AccEcnState,
    snd_una: u32,
    snd_nxt: u32,
    mss: u16,
    in_flight_bursts: u8,
    last_rx_opt: Option<(u8, u8, u32, u32, u32)>,
    has_unconfirmed_optless_wrap: bool,
    total_ce_marks: u64,
    prev_s_cep: u64,
    monotone_ok: bool,
    probe_done: bool,
    swallowed_eceb: bool,
    swallowed_ee0b: bool,
    swallowed_optionless: bool,
    clean_contrast_violated: bool,
    // Non-vacuity witness latches for the mixed-size + MSS-shrink regime.
    saw_5x50_ce: bool,
    saw_1000_clean_after_5x50: bool,
    saw_lower500_after_mix: bool,
    saw_target_regime_ee0b: bool,
    saw_target_regime_eceb: bool,
    saw_refuted_wrap_then_8x_ce: bool,
    ever_refuted_optless_wrap: bool,
    steps: u8,
}

struct ModelL4B {
    max_history_steps: u8,
}

impl ModelL4B {
    fn encode_opt(o: AccEcnOption) -> (u8, u8, u32, u32, u32) {
        (
            o.order() as u8,
            o.fields(),
            o.ee0b().unwrap_or(0),
            o.eceb().unwrap_or(0),
            o.ee1b().unwrap_or(0),
        )
    }

    fn decode_opt(t: (u8, u8, u32, u32, u32)) -> Option<AccEcnOption> {
        let order = if t.0 == 0 {
            AccEcnOrder::Order0
        } else {
            AccEcnOrder::Order1
        };
        AccEcnOption::new(order, t.1, t.2, t.3, t.4)
    }

    fn send_one(st: &mut StateL4B, len: u16, tc: u8) -> Option<AccEcnOption> {
        let start = st.snd_nxt;
        let end = start.wrapping_add(u32::from(len));
        st.snd_nxt = end;
        st.tx.record_tx_segment_u32(start, end, usize::from(len), true);
        let ce = st.rx.on_rx_acceptable(tc, usize::from(len), 1);
        st.total_ce_marks += ce;
        let opt = st.rx.select_option(false, 12);
        if let Some(o) = opt {
            st.rx.commit_option(o);
            st.last_rx_opt = Some(Self::encode_opt(o));
        }
        opt
    }

    fn deliver_cum_ack(
        st: &mut StateL4B,
        opt: Option<AccEcnOption>,
    ) -> crate::accecn::AccEcnFeedbackOutcome {
        let ack = st.snd_nxt;
        let advancing = seq_after(ack, st.snd_una);
        let newly_acked_ect = if advancing {
            st.tx.newly_acked_ect_u32(st.snd_una, ack)
        } else {
            0
        };
        let input = AccEcnFeedbackInput {
            wire_ace: (st.rx.r_cep & 7) as u8,
            option: opt,
            mss: usize::from(st.mss),
            ack_at_or_after_snd_una: true,
            advancing_ack: advancing,
            newly_acked_ect_bytes: newly_acked_ect,
            newly_sacked: 0,
            is_dsack: false,
            carries_sack: false,
            sack_receive: false,
            scoreboard_empty: true,
            window_grew: false,
            tsval: None,
            payload_empty: true,
            fin: false,
            flight_before: st.snd_nxt.wrapping_sub(st.snd_una),
            flight_after: 0,
            ..AccEcnFeedbackInput::default()
        };
        let raw_d_cep = (u64::from(input.wire_ace & 7) + 8 - (st.tx.s_cep & 7)) & 7;
        let out = st.tx.on_established_ack(&input);
        if advancing {
            st.tx.prune_not_ect_u32(ack);
            st.snd_una = ack;
        }
        st.in_flight_bursts = 0;
        if opt.is_none() {
            if out.d_cep > raw_d_cep {
                st.has_unconfirmed_optless_wrap = true;
            }
        } else if st.has_unconfirmed_optless_wrap {
            st.has_unconfirmed_optless_wrap = false;
            st.ever_refuted_optless_wrap = true;
        }
        if st.tx.s_cep < st.prev_s_cep || st.tx.s_cep < st.tx.s_cep_at_ceb {
            st.monotone_ok = false;
        }
        st.prev_s_cep = st.tx.s_cep;
        out
    }
}

impl Model for ModelL4B {
    type State = StateL4B;
    type Action = ActionL4B;

    fn init_states(&self) -> Vec<Self::State> {
        let (tx, rx) = init_established_pair();
        vec![StateL4B {
            tx,
            rx,
            snd_una: BASE_SEQ,
            snd_nxt: BASE_SEQ,
            mss: INIT_MSS,
            in_flight_bursts: 0,
            last_rx_opt: None,
            has_unconfirmed_optless_wrap: false,
            total_ce_marks: 0,
            prev_s_cep: 5,
            monotone_ok: true,
            probe_done: false,
            swallowed_eceb: false,
            swallowed_ee0b: false,
            swallowed_optionless: false,
            clean_contrast_violated: false,
            saw_5x50_ce: false,
            saw_1000_clean_after_5x50: false,
            saw_lower500_after_mix: false,
            saw_target_regime_ee0b: false,
            saw_target_regime_eceb: false,
            saw_refuted_wrap_then_8x_ce: false,
            ever_refuted_optless_wrap: false,
            steps: 0,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.probe_done {
            return;
        }
        if state.steps < self.max_history_steps {
            if state.in_flight_bursts < 2 {
                for mark in [MarkB::Clean, MarkB::Ce] {
                    actions.push(ActionL4B::SendBurst {
                        kind: BurstKindB::Small50B,
                        mark,
                    });
                    actions.push(ActionL4B::SendBurst {
                        kind: BurstKindB::FiveSmall50B,
                        mark,
                    });
                    if state.mss > 500 {
                        actions.push(ActionL4B::SendBurst {
                            kind: BurstKindB::Half500B,
                            mark,
                        });
                    }
                    actions.push(ActionL4B::SendBurst {
                        kind: BurstKindB::FullMss,
                        mark,
                    });
                }
                if state.snd_una == state.snd_nxt && state.mss == INIT_MSS && state.steps == 0 {
                    actions.push(ActionL4B::SendBurst {
                        kind: BurstKindB::OneCe8Clean,
                        mark: MarkB::Clean,
                    });
                }
            }
            if state.snd_una != state.snd_nxt {
                actions.push(ActionL4B::DeliverFeedback(FeedbackB::Optionless));
                if let Some(t) = state.last_rx_opt
                    && Self::decode_opt(t)
                        .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none())
                {
                    actions.push(ActionL4B::DeliverFeedback(FeedbackB::Ee0bOnly));
                }
                actions.push(ActionL4B::DeliverFeedback(FeedbackB::Eceb));
            }
            if state.mss == INIT_MSS && state.steps > 0 {
                actions.push(ActionL4B::LowerMss(500));
            }
        }
        if state.snd_una == state.snd_nxt
            && !state.has_unconfirmed_optless_wrap
            && state.steps > 0
        {
            actions.push(ActionL4B::TriggerFresh8xFullMssCe(FeedbackB::Optionless));
            actions.push(ActionL4B::TriggerFresh8xFullMssCe(FeedbackB::Ee0bOnly));
            actions.push(ActionL4B::TriggerFresh8xFullMssCe(FeedbackB::Eceb));
            actions.push(ActionL4B::TriggerFresh8xFullMssCleanEe0b);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        next.steps += 1;
        match action {
            ActionL4B::SendBurst { kind, mark } => {
                let tc = if mark == MarkB::Ce { 3 } else { 2 };
                match kind {
                    BurstKindB::Small50B => {
                        let _ = Self::send_one(&mut next, 50, tc);
                    }
                    BurstKindB::FiveSmall50B => {
                        for _ in 0..5 {
                            let _ = Self::send_one(&mut next, 50, tc);
                        }
                        if mark == MarkB::Ce {
                            next.saw_5x50_ce = true;
                        }
                    }
                    BurstKindB::Half500B => {
                        let _ = Self::send_one(&mut next, 500, tc);
                    }
                    BurstKindB::FullMss => {
                        let m = next.mss;
                        let _ = Self::send_one(&mut next, m, tc);
                        if next.saw_5x50_ce && m == INIT_MSS && mark == MarkB::Clean {
                            next.saw_1000_clean_after_5x50 = true;
                        }
                    }
                    BurstKindB::OneCe8Clean => {
                        let m = next.mss;
                        let _ = Self::send_one(&mut next, m, 3);
                        for _ in 0..8 {
                            let _ = Self::send_one(&mut next, m, 2);
                        }
                    }
                }
                next.in_flight_bursts += 1;
            }
            ActionL4B::DeliverFeedback(fb) => {
                let opt = match fb {
                    FeedbackB::Optionless => None,
                    FeedbackB::Ee0bOnly => Self::decode_opt(next.last_rx_opt?),
                    FeedbackB::Eceb => AccEcnOption::new(
                        AccEcnOrder::Order0,
                        3,
                        next.rx.r_e0b(),
                        next.rx.r_ceb(),
                        next.rx.r_e1b(),
                    ),
                };
                let _ = Self::deliver_cum_ack(&mut next, opt);
            }
            ActionL4B::LowerMss(new_mss) => {
                next.mss = new_mss;
                if next.saw_1000_clean_after_5x50 && new_mss == 500 {
                    next.saw_lower500_after_mix = true;
                }
            }
            ActionL4B::TriggerFresh8xFullMssCe(fb) => {
                next.probe_done = true;
                let s_cep_before = next.tx.s_cep;
                let m = next.mss;
                let mut last_opt = None;
                for _ in 0..8 {
                    last_opt = Self::send_one(&mut next, m, 3);
                }
                let opt = match fb {
                    FeedbackB::Optionless => None,
                    FeedbackB::Ee0bOnly => {
                        let clean_opt = Self::send_one(&mut next, m, 2);
                        assert!(
                            clean_opt.is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none()),
                            "expected natural 1-field EE0B-only after 8xCE + 1xClean"
                        );
                        clean_opt
                    }
                    FeedbackB::Eceb => {
                        assert!(
                            last_opt.is_some_and(|o| o.eceb().is_some()),
                            "expected natural ECEB option after 8xCE"
                        );
                        last_opt
                    }
                };
                let out = Self::deliver_cum_ack(&mut next, opt);
                if next.saw_lower500_after_mix {
                    match fb {
                        FeedbackB::Ee0bOnly => next.saw_target_regime_ee0b = true,
                        FeedbackB::Eceb => next.saw_target_regime_eceb = true,
                        FeedbackB::Optionless => {}
                    }
                }
                if next.ever_refuted_optless_wrap {
                    next.saw_refuted_wrap_then_8x_ce = true;
                }
                if next.tx.s_cep < s_cep_before + 8 || !out.ecn_signal {
                    match fb {
                        FeedbackB::Optionless => next.swallowed_optionless = true,
                        FeedbackB::Ee0bOnly => next.swallowed_ee0b = true,
                        FeedbackB::Eceb => next.swallowed_eceb = true,
                    }
                }
            }
            ActionL4B::TriggerFresh8xFullMssCleanEe0b => {
                next.probe_done = true;
                let s_cep_before = next.tx.s_cep;
                let m = next.mss;
                let mut last_opt = None;
                for _ in 0..8 {
                    last_opt = Self::send_one(&mut next, m, 2);
                }
                let opt = if last_opt.is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none()) {
                    last_opt
                } else {
                    AccEcnOption::new(AccEcnOrder::Order0, 1, next.rx.r_e0b(), 0, 0)
                };
                let out = Self::deliver_cum_ack(&mut next, opt);
                if next.tx.s_cep != s_cep_before || out.ecn_signal {
                    next.clean_contrast_violated = true;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("fresh_8x_ce_never_swallowed_eceb", |_, st: &StateL4B| {
                !st.swallowed_eceb
            }),
            Property::always("fresh_8x_ce_never_swallowed_ee0b_only", |_, st: &StateL4B| {
                !st.swallowed_ee0b
            }),
            Property::always(
                "after_mss_shrink_fresh_8x_ce_never_swallowed_eceb",
                |_, st: &StateL4B| !(st.mss == 500 && st.swallowed_eceb),
            ),
            Property::always(
                "after_mss_shrink_fresh_8x_ce_never_swallowed_ee0b_only",
                |_, st: &StateL4B| !(st.mss == 500 && st.swallowed_ee0b),
            ),
            Property::always(
                "fresh_8x_ce_never_swallowed_optionless",
                |_, st: &StateL4B| !st.swallowed_optionless,
            ),
            Property::always("fresh_8x_clean_ee0b_no_phantom_wrap", |_, st: &StateL4B| {
                !st.clean_contrast_violated
            }),
            Property::always("s_cep_monotone_and_ge_s_cep_at_ceb", |_, st: &StateL4B| {
                st.monotone_ok && st.tx.s_cep >= st.tx.s_cep_at_ceb
            }),
            Property::sometimes(
                "reached_5x50_ce_plus_1000_clean_lower500_8x500_ee0b",
                |_, st: &StateL4B| st.saw_target_regime_ee0b,
            ),
            Property::sometimes(
                "reached_5x50_ce_plus_1000_clean_lower500_8x500_eceb",
                |_, st: &StateL4B| st.saw_target_regime_eceb,
            ),
            Property::sometimes(
                "reached_refuted_conservative_wrap_then_8x_ce",
                |_, st: &StateL4B| st.saw_refuted_wrap_then_8x_ce,
            ),
        ]
    }
}

/// L4 BFS B (`stateright::Model` direct BFS over real `AccEcnState`):
/// Mixed segment sizes (`50B`, `5x50B`, `500B`, `1000B`), optionless/`EE0B`-only/`ECEB`
/// feedback, MSS shrink (`1000 -> 500`), and fresh independent 8x full-MSS CE rounds.
#[test]
fn stateright_l4_b_mixed_sizes_mss_shrink_independent_8x_ce() {
    let checker = ModelL4B {
        max_history_steps: 4,
    }
    .checker()
    .threads(num_threads())
    .spawn_bfs()
    .join();
    eprintln!(
        "L4 BFS B (Mixed Sizes + MSS Shrink + Independent 8xCE Direct AccEcnState BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS B", |st| {
        format!(
            "mss={} s_cep={} s_cep_at_ceb={} r_cep={} s_max_seg_since_ceb={} cum_ect={} cum_opt={}",
            st.mss,
            st.tx.s_cep,
            st.tx.s_cep_at_ceb,
            st.rx.r_cep,
            st.tx.s_max_seg_since_ceb,
            st.tx.cum_ect_acked,
            st.tx.cum_opt_bytes
        )
    });
}

// =============================================================================
// L4 BFS C: Half-Space (2^23) & Full-Space (2^24) Optionless Resync
//           (Direct L4 Real `AccEcnState` BFS with Macro-Action)
// =============================================================================

const U24_TEST_MSS: u16 = 10_000;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[allow(clippy::enum_variant_names)]
enum MacroTargetC {
    /// `8_310_000` clean optionless bytes (right below `2^23`): appending 8xCE + 1xClean yields
    /// net clean delta `8_320_000 < 2^23` while total ECT delta `8_400_000 >= 2^23` (P2 #7!).
    HalfSpaceMinus8Mss,
    /// `8_380_000` clean optionless bytes (1 segment below `2^23`).
    HalfSpaceMinus1Mss,
    /// `8_400_000` clean optionless bytes (just above `2^23`).
    HalfSpacePlus1Mss,
    /// `16_700_000` clean optionless bytes (right below `2^24 - 8*MSS`).
    FullSpaceMinus8Mss,
}

impl MacroTargetC {
    const fn bytes(self) -> u32 {
        match self {
            Self::HalfSpaceMinus8Mss => 8_310_000,
            Self::HalfSpaceMinus1Mss => 8_380_000,
            Self::HalfSpacePlus1Mss => 8_400_000,
            Self::FullSpaceMinus8Mss => 16_700_000,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4C {
    /// Macro-action: advance 100% clean optionless traffic (10_000B/ACK) up to `target`.
    AdvanceCleanOptionlessTo(MacroTargetC),
    /// Append `count` (`1` or `8`) clean full-MSS (10_000B) segments to the active burst.
    AppendCleanSegs(u8),
    /// Append `1` CE-marked full-MSS (10_000B) segment to the active burst.
    Append1xCeSeg,
    /// Append `8` CE-marked full-MSS (10_000B) segments to the active burst.
    Append8xCeSegs,
    /// Deliver cumulative optionless ACK (`opt = None`) for the active burst.
    DeliverOptionlessAck,
    /// Deliver cumulative natural 1-field `EE0B`-only ACK (`ee0b.is_some() && eceb.is_none()`).
    DeliverEe0bAck,
    /// Deliver cumulative `ECEB`-bearing ACK (`Order0(3)` carrying `(r_e0b, r_ceb, r_e1b)`).
    DeliverEcebAck,
    /// Hold `S0` (10_000B), deliver `S1` (10_000B) OOO with CE, deliver non-advancing SACK ACK!
    DeliverOooCeSackAck,
    /// After resync ACK completes, send 1 clean segment + `EE0B` ACK to confirm stability.
    PostResyncCleanFollowup,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StateL4C {
    tx: AccEcnState,
    rx: AccEcnState,
    snd_una: u32,
    snd_nxt: u32,
    macro_target: Option<MacroTargetC>,
    total_clean_bytes: u64,
    total_ect_bytes: u64,
    total_ce_marks: u64,
    burst_actions: u8,
    appended_8x_ce: bool,
    last_rx_opt: Option<(u8, u8, u32, u32, u32)>,
    ack_delivered: bool,
    followup_done: bool,
    used_optless_8seg_clean: bool,
    mixed_half_space_ce_swallowed: bool,
    full_space_ce_swallowed: bool,
    sacked_ce_after_gap_ignored: bool,
    saw_clean_cross_2_23_ee0b: bool,
    saw_clean_cross_2_24_ee0b: bool,
    saw_p2_7_mixed_half_space_ee0b: bool,
    saw_full_space_8x_ce_ee0b: bool,
    saw_ooo_ce_sack_after_gap: bool,
}

struct ModelL4C;

impl ModelL4C {
    fn send_one(st: &mut StateL4C, tc: u8) -> Option<AccEcnOption> {
        let m = u32::from(U24_TEST_MSS);
        let start = st.snd_nxt;
        let end = start.wrapping_add(m);
        st.snd_nxt = end;
        st.tx.record_tx_segment_u32(start, end, usize::from(U24_TEST_MSS), true);
        let ce = st.rx.on_rx_acceptable(tc, usize::from(U24_TEST_MSS), 1);
        st.total_ce_marks += ce;
        st.total_ect_bytes += u64::from(m);
        if tc == 2 {
            st.total_clean_bytes += u64::from(m);
        }
        let opt = st.rx.select_option(false, 12);
        if let Some(o) = opt {
            st.rx.commit_option(o);
            st.last_rx_opt = Some(ModelL4B::encode_opt(o));
        }
        opt
    }

    fn feed_advancing(st: &mut StateL4C, opt: Option<AccEcnOption>) -> crate::accecn::AccEcnFeedbackOutcome {
        let ack = st.snd_nxt;
        let newly_acked_ect = st.tx.newly_acked_ect_u32(st.snd_una, ack);
        let input = AccEcnFeedbackInput {
            wire_ace: (st.rx.r_cep & 7) as u8,
            option: opt,
            mss: usize::from(U24_TEST_MSS),
            ack_at_or_after_snd_una: true,
            advancing_ack: true,
            newly_acked_ect_bytes: newly_acked_ect,
            newly_sacked: 0,
            is_dsack: false,
            carries_sack: false,
            sack_receive: true,
            scoreboard_empty: true,
            window_grew: false,
            tsval: None,
            payload_empty: true,
            fin: false,
            flight_before: st.snd_nxt.wrapping_sub(st.snd_una),
            flight_after: 0,
            ..AccEcnFeedbackInput::default()
        };
        let out = st.tx.on_established_ack(&input);
        st.tx.prune_not_ect_u32(ack);
        st.snd_una = ack;
        out
    }
}

impl Model for ModelL4C {
    type State = StateL4C;
    type Action = ActionL4C;

    fn init_states(&self) -> Vec<Self::State> {
        let (tx, rx) = init_established_pair();
        vec![StateL4C {
            tx,
            rx,
            snd_una: BASE_SEQ,
            snd_nxt: BASE_SEQ,
            macro_target: None,
            total_clean_bytes: 0,
            total_ect_bytes: 0,
            total_ce_marks: 0,
            burst_actions: 0,
            appended_8x_ce: false,
            last_rx_opt: None,
            ack_delivered: false,
            followup_done: false,
            used_optless_8seg_clean: false,
            mixed_half_space_ce_swallowed: false,
            full_space_ce_swallowed: false,
            sacked_ce_after_gap_ignored: false,
            saw_clean_cross_2_23_ee0b: false,
            saw_clean_cross_2_24_ee0b: false,
            saw_p2_7_mixed_half_space_ee0b: false,
            saw_full_space_8x_ce_ee0b: false,
            saw_ooo_ce_sack_after_gap: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.followup_done {
            return;
        }
        if state.ack_delivered {
            if state.snd_una == state.snd_nxt {
                actions.push(ActionL4C::PostResyncCleanFollowup);
            }
            return;
        }
        if state.macro_target.is_none() {
            actions.push(ActionL4C::AdvanceCleanOptionlessTo(
                MacroTargetC::HalfSpaceMinus8Mss,
            ));
            actions.push(ActionL4C::AdvanceCleanOptionlessTo(
                MacroTargetC::HalfSpaceMinus1Mss,
            ));
            actions.push(ActionL4C::AdvanceCleanOptionlessTo(
                MacroTargetC::HalfSpacePlus1Mss,
            ));
            actions.push(ActionL4C::AdvanceCleanOptionlessTo(
                MacroTargetC::FullSpaceMinus8Mss,
            ));
            return;
        }
        if state.burst_actions < 2 {
            actions.push(ActionL4C::AppendCleanSegs(1));
            actions.push(ActionL4C::AppendCleanSegs(8));
            if !state.appended_8x_ce {
                actions.push(ActionL4C::Append1xCeSeg);
                actions.push(ActionL4C::Append8xCeSegs);
            }
        }
        if state.snd_una == state.snd_nxt {
            actions.push(ActionL4C::DeliverOooCeSackAck);
        } else {
            actions.push(ActionL4C::DeliverOptionlessAck);
            if let Some(t) = state.last_rx_opt
                && ModelL4B::decode_opt(t)
                    .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none())
            {
                actions.push(ActionL4C::DeliverEe0bAck);
            }
            actions.push(ActionL4C::DeliverEcebAck);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            ActionL4C::AdvanceCleanOptionlessTo(target) => {
                next.macro_target = Some(target);
                let steps = target.bytes() / u32::from(U24_TEST_MSS);
                for _ in 0..steps {
                    let _ = Self::send_one(&mut next, 2);
                    let _ = Self::feed_advancing(&mut next, None);
                }
            }
            ActionL4C::AppendCleanSegs(count) => {
                for _ in 0..count {
                    let _ = Self::send_one(&mut next, 2);
                }
                next.burst_actions += 1;
            }
            ActionL4C::Append1xCeSeg => {
                let _ = Self::send_one(&mut next, 3);
                next.burst_actions += 1;
            }
            ActionL4C::Append8xCeSegs => {
                for _ in 0..8 {
                    let _ = Self::send_one(&mut next, 3);
                }
                next.appended_8x_ce = true;
                next.burst_actions += 1;
            }
            ActionL4C::DeliverOptionlessAck
            | ActionL4C::DeliverEe0bAck
            | ActionL4C::DeliverEcebAck => {
                next.ack_delivered = true;
                let s_cep_before = next.tx.s_cep;
                let opt = match action {
                    ActionL4C::DeliverOptionlessAck => {
                        if next.total_ce_marks == 0
                            && next.snd_nxt.wrapping_sub(next.snd_una) >= 8 * u32::from(U24_TEST_MSS)
                        {
                            next.used_optless_8seg_clean = true;
                        }
                        None
                    }
                    ActionL4C::DeliverEe0bAck => ModelL4B::decode_opt(next.last_rx_opt?),
                    ActionL4C::DeliverEcebAck => AccEcnOption::new(
                        AccEcnOrder::Order0,
                        3,
                        next.rx.r_e0b(),
                        next.rx.r_ceb(),
                        next.rx.r_e1b(),
                    ),
                    _ => unreachable!(),
                };
                let out = Self::feed_advancing(&mut next, opt);
                if action == ActionL4C::DeliverEe0bAck {
                    if next.total_ce_marks == 0 && next.total_clean_bytes >= (1 << 24) {
                        next.saw_clean_cross_2_24_ee0b = true;
                    } else if next.total_ce_marks == 0 && next.total_clean_bytes >= (1 << 23) {
                        next.saw_clean_cross_2_23_ee0b = true;
                    }
                    if next.appended_8x_ce
                        && next.total_clean_bytes < (1 << 23)
                        && next.total_ect_bytes >= (1 << 23)
                    {
                        next.saw_p2_7_mixed_half_space_ee0b = true;
                    }
                    if next.appended_8x_ce && next.total_ect_bytes >= (1 << 24) {
                        next.saw_full_space_8x_ce_ee0b = true;
                    }
                }
                if next.appended_8x_ce && (next.tx.s_cep < s_cep_before + 8 || !out.ecn_signal) {
                    if next.total_clean_bytes < (1 << 23) && next.total_ect_bytes >= (1 << 23) {
                        next.mixed_half_space_ce_swallowed = true;
                    }
                    if next.total_ect_bytes >= (1 << 24) {
                        next.full_space_ce_swallowed = true;
                    }
                }
            }
            ActionL4C::DeliverOooCeSackAck => {
                next.ack_delivered = true;
                next.saw_ooo_ce_sack_after_gap = true;
                let s_cep_before = next.tx.s_cep;
                let m = u32::from(U24_TEST_MSS);
                // Transmit S0 (held/missing hole) and S1 (delivered OOO with CE!).
                let s0 = next.snd_nxt;
                let s1 = s0.wrapping_add(m);
                let s2 = s1.wrapping_add(m);
                next.tx.record_tx_segment_u32(s0, s1, usize::from(U24_TEST_MSS), true);
                next.tx.record_tx_segment_u32(s1, s2, usize::from(U24_TEST_MSS), true);
                next.snd_nxt = s2;
                let ce = next.rx.on_rx_acceptable(3, usize::from(U24_TEST_MSS), 1);
                next.total_ce_marks += ce;
                let opt = next.rx.select_option(false, 12);
                if let Some(o) = opt {
                    next.rx.commit_option(o);
                }
                let newly_ect = next.tx.newly_acked_ect_u32(s1, s2);
                let input = AccEcnFeedbackInput {
                    wire_ace: (next.rx.r_cep & 7) as u8,
                    option: opt,
                    mss: usize::from(U24_TEST_MSS),
                    ack_at_or_after_snd_una: true,
                    advancing_ack: false,
                    newly_acked_ect_bytes: newly_ect,
                    newly_sacked: m,
                    is_dsack: false,
                    carries_sack: true,
                    sack_receive: true,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: None,
                    payload_empty: true,
                    fin: false,
                    flight_before: 2 * m,
                    flight_after: m,
                    ..AccEcnFeedbackInput::default()
                };
                let out = next.tx.on_established_ack(&input);
                if out.ignored || next.tx.s_cep < s_cep_before + 1 || !out.ecn_signal {
                    next.sacked_ce_after_gap_ignored = true;
                }
            }
            ActionL4C::PostResyncCleanFollowup => {
                next.followup_done = true;
                let opt = Self::send_one(&mut next, 2);
                let _ = Self::feed_advancing(&mut next, opt);
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "clean_stretch_across_u24_no_phantom_ce",
                |_, st: &StateL4C| {
                    st.total_ce_marks != 0 || st.used_optless_8seg_clean || st.tx.s_cep == 5
                },
            ),
            Property::always(
                "mixed_half_space_8x_ce_never_swallowed",
                |_, st: &StateL4C| !st.mixed_half_space_ce_swallowed,
            ),
            Property::always("full_space_8x_ce_never_swallowed", |_, st: &StateL4C| {
                !st.full_space_ce_swallowed
            }),
            Property::always(
                "sacked_ooo_ce_after_optionless_gap_never_ignored",
                |_, st: &StateL4C| !st.sacked_ce_after_gap_ignored,
            ),
            Property::sometimes("reached_clean_cross_2_23_ee0b", |_, st: &StateL4C| {
                st.saw_clean_cross_2_23_ee0b
            }),
            Property::sometimes("reached_clean_cross_2_24_ee0b", |_, st: &StateL4C| {
                st.saw_clean_cross_2_24_ee0b
            }),
            Property::sometimes(
                "reached_p2_7_mixed_half_space_8x_ce_ee0b",
                |_, st: &StateL4C| st.saw_p2_7_mixed_half_space_ee0b,
            ),
            Property::sometimes("reached_full_space_8x_ce_ee0b", |_, st: &StateL4C| {
                st.saw_full_space_8x_ce_ee0b
            }),
            Property::sometimes("reached_ooo_ce_sack_after_gap", |_, st: &StateL4C| {
                st.saw_ooo_ce_sack_after_gap
            }),
        ]
    }
}

/// L4 BFS C (`stateright::Model` direct BFS over real `AccEcnState` with macro-action):
/// Half-space (`2^23`) and full-space (`2^24`) optionless stretches followed by free BFS
/// exploration of clean/CE bursts, optionless/`EE0B`-only/`ECEB` ACKs, and SACK OOO CE ACKs.
#[test]
fn stateright_l4_c_u24_half_and_full_space_optionless_resync() {
    let checker = ModelL4C
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS C (2^23 Half-Space & 2^24 Full-Space Optionless Resync Direct AccEcnState BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS C", |st| {
        format!(
            "target={:?} clean={} ect={} s_cep={} r_cep={} s_e0b={} r_e0b={} cum_ect={} cum_opt={}",
            st.macro_target,
            st.total_clean_bytes,
            st.total_ect_bytes,
            st.tx.s_cep,
            st.rx.r_cep,
            st.tx.s_e0b(),
            st.rx.r_e0b(),
            st.tx.cum_ect_acked,
            st.tx.cum_opt_bytes
        )
    });
}

// =============================================================================
// L4 BFS D: TFO Early-Response Handshake & Post-Handshake CE Reconciliation
//           (Real-Connection Replay-BFS covering Astra R10 Candidates a/b/c/d)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum EarlySegSpecD {
    Clean100,
    Clean1000,
    Ce100,
    Ce1000,
}

impl EarlySegSpecD {
    const fn len(self) -> usize {
        match self {
            Self::Clean100 | Self::Ce100 => 100,
            Self::Clean1000 | Self::Ce1000 => 1000,
        }
    }

    const fn tc(self) -> u8 {
        match self {
            Self::Clean100 | Self::Clean1000 => 2,
            Self::Ce100 | Self::Ce1000 => 3,
        }
    }

    const fn is_ce(self) -> bool {
        matches!(self, Self::Ce100 | Self::Ce1000)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum HsAckModeD {
    Natural,
    StripOpt,
    Budget29,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum PostHsActionD {
    CleanData,
    CleanDataPlusFin,
    NewCeData,
    NewCeDataPlusFin,
    NewCePureFin,
    SendFlightAndLoseOooCeAck,
    DeliverInOrderCleanAfterLostCeAck,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4D {
    /// Transmit an early TFO server segment while in `ServerSynRcvd` (up to 3 segments).
    SendEarly(EarlySegSpecD),
    /// Re-deliver server SYN-ACK to client before client sends `ack3`.
    DupSynAck,
    /// Client emits 3rd-leg ACK and the network drops it (`lost_ack3 = true`).
    LoseAck3,
    /// Deliver the lowest undelivered early segment to the client.
    DeliverEarlyInOrder,
    /// Deliver the highest undelivered OOO early segment (`idx > first_hole`) to the client.
    DeliverEarlyOoo,
    /// Re-deliver an already-delivered OOO clean early segment cleanly (RFC 9293 acceptable dup).
    DeliverDupEarlyClean,
    /// Deliver the handshake-completing ACK (`Natural`, `StripOpt`, or `Budget29`) to the server.
    DeliverHsAck(HsAckModeD),
    /// Execute a post-handshake probe action once the handshake has completed.
    PostHs(PostHsActionD),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ObsL4D {
    sack: bool,
    early_specs: Vec<EarlySegSpecD>,
    delivered_mask: u8,
    dup_synack: bool,
    lost_ack3: bool,
    dup_early_done: bool,
    hs_completed: bool,
    hs_ack_mode: Option<HsAckModeD>,
    is_table4_note1_ace0: bool,
    early_settled_at_hs: bool,
    has_early_ce_delivered: bool,
    cli: ConnObs,
    srv: ConnObs,
    pending_cli_ack: Option<WirePktKey>,
    cwnd_init: u32,
    cwnd_at_hs: u32,
    ecn_cuts_at_hs: u8,
    ecn_cuts_total: u8,
    /// 0 = none, 1 = lost post-hs OOO CE ACK, 2 = post-hs probe finished.
    post_hs_stage: u8,
    post_hs_probe: Option<PostHsActionD>,
    // Violation latches for crisp per-property reporting.
    viol_table4_ace0: bool,
    viol_false_bleach_or_double_count: bool,
    viol_clean_data_double_cut_or_diverge: bool,
    viol_clean_data_plus_fin_double_cut: bool,
    viol_new_ce_swallowed: bool,
    // Non-vacuity witness latches.
    saw_table4_note1_ace0: bool,
    saw_lost_ack3_ooo_early_eceb: bool,
    saw_dup_early_clean_ooo: bool,
    saw_clean_post_hs_data_plus_fin: bool,
    saw_lost_post_hs_ce_ack_then_clean: bool,
    saw_new_post_hs_ce_pure_fin: bool,
    saw_dup_synack_and_budget29: bool,
}

#[derive(Clone, Debug)]
struct StateL4D {
    obs: ObsL4D,
    trace: Vec<ActionL4D>,
}

impl PartialEq for StateL4D {
    fn eq(&self, other: &Self) -> bool {
        self.obs == other.obs
    }
}

impl Eq for StateL4D {}

impl Hash for StateL4D {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.obs.hash(state);
    }
}

struct ModelL4D;

impl ModelL4D {
    fn replay(sack: bool, trace: &[ActionL4D]) -> Option<ObsL4D> {
        let cli_cfg = ConnectionConfig {
            sack,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            ..accecn_base_cfg()
        };
        let srv_cfg = ConnectionConfig {
            fast_open_early_response: true,
            ..cli_cfg.clone()
        };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, Some(b"tfo-req"));
        let (synack, _) = pair.srv_tx(2).unwrap();
        pair.cli_rx(3, 0, &synack);

        let cwnd_init = pair.srv_snapshot().cwnd;
        let mut now = 4u64;
        let mut early_specs: Vec<EarlySegSpecD> = Vec::new();
        let mut early_pkts: Vec<Vec<u8>> = Vec::new();
        let mut delivered_mask = 0u8;
        let mut dup_synack = false;
        let mut lost_ack3 = false;
        let mut dup_early_done = false;
        let mut pending_cli_ack: Option<(Vec<u8>, u64)> = None;
        let mut hs_completed = false;
        let mut hs_ack_mode: Option<HsAckModeD> = None;
        let mut is_table4_note1_ace0 = false;
        let mut early_settled_at_hs = false;
        let mut has_early_ce_delivered = false;
        let mut cwnd_at_hs = cwnd_init;
        let mut ecn_cuts_at_hs = 0u8;
        let mut ecn_cuts_total = 0u8;
        let mut post_hs_stage = 0u8;
        let mut post_hs_probe: Option<PostHsActionD> = None;
        let mut post_hs_flight: Vec<Vec<u8>> = Vec::new();

        let mut viol_table4_ace0 = false;
        let mut viol_false_bleach_or_double_count = false;
        let mut viol_clean_data_double_cut_or_diverge = false;
        let mut viol_clean_data_plus_fin_double_cut = false;
        let mut viol_new_ce_swallowed = false;

        let mut saw_table4_note1_ace0 = false;
        let mut saw_lost_ack3_ooo_early_eceb = false;
        let mut saw_dup_early_clean_ooo = false;
        let mut saw_clean_post_hs_data_plus_fin = false;
        let mut saw_lost_post_hs_ce_ack_then_clean = false;
        let mut saw_new_post_hs_ce_pure_fin = false;
        let mut saw_dup_synack_and_budget29 = false;

        for &act in trace {
            now += 2;
            match act {
                ActionL4D::SendEarly(spec) => {
                    let payload = vec![0x42u8; spec.len()];
                    assert_eq!(pair.srv_write(&payload), payload.len());
                    let (pkt, ecn) = pair.srv_tx(now)?;
                    assert_eq!(ecn, 2);
                    early_specs.push(spec);
                    early_pkts.push(pkt);
                }
                ActionL4D::DupSynAck => {
                    dup_synack = true;
                    pair.cli_rx(now, 0, &synack);
                }
                ActionL4D::LoseAck3 => {
                    lost_ack3 = true;
                    let (_ack3_lost, _) = pair.cli_tx(now)?;
                }
                ActionL4D::DeliverEarlyInOrder => {
                    let idx = (0..early_pkts.len()).find(|&i| (delivered_mask & (1u8 << i)) == 0)?;
                    delivered_mask |= 1u8 << idx;
                    let spec = early_specs[idx];
                    if spec.is_ce() {
                        has_early_ce_delivered = true;
                    }
                    pair.cli_rx(now, spec.tc(), &early_pkts[idx]);
                    if lost_ack3
                        && let Some((a, _)) = pair.cli_tx(now)
                    {
                        pending_cli_ack = Some((a, pair.cli_snapshot().r_cep));
                    }
                }
                ActionL4D::DeliverEarlyOoo => {
                    let first_hole =
                        (0..early_pkts.len()).find(|&i| (delivered_mask & (1u8 << i)) == 0)?;
                    let idx = ((first_hole + 1)..early_pkts.len())
                        .rev()
                        .find(|&i| (delivered_mask & (1u8 << i)) == 0)?;
                    delivered_mask |= 1u8 << idx;
                    let spec = early_specs[idx];
                    if spec.is_ce() {
                        has_early_ce_delivered = true;
                    }
                    pair.cli_rx(now, spec.tc(), &early_pkts[idx]);
                    if lost_ack3
                        && let Some((a, _)) = pair.cli_tx(now)
                    {
                        pending_cli_ack = Some((a, pair.cli_snapshot().r_cep));
                    }
                }
                ActionL4D::DeliverDupEarlyClean => {
                    let first_hole =
                        (0..early_pkts.len()).find(|&i| (delivered_mask & (1u8 << i)) == 0)?;
                    let idx = ((first_hole + 1)..early_pkts.len()).find(|&i| {
                        (delivered_mask & (1u8 << i)) != 0 && !early_specs[i].is_ce()
                    })?;
                    dup_early_done = true;
                    saw_dup_early_clean_ooo = true;
                    pair.cli_rx(now, 2, &early_pkts[idx]);
                    if lost_ack3
                        && let Some((a, _)) = pair.cli_tx(now)
                    {
                        pending_cli_ack = Some((a, pair.cli_snapshot().r_cep));
                    }
                }
                ActionL4D::DeliverHsAck(mode) => {
                    let cap = if mode == HsAckModeD::Budget29 { 29 } else { 1500 };
                    let raw_ack = if lost_ack3 {
                        pending_cli_ack.take()?.0
                    } else {
                        pair.cli_tx_cap(now, cap)?.0
                    };
                    if dup_synack && mode == HsAckModeD::Budget29 {
                        saw_dup_synack_and_budget29 = true;
                    }
                    let wire_ack = if mode == HsAckModeD::StripOpt {
                        strip_accecn_opt(pair.cli_ip(), &raw_ack)
                    } else {
                        raw_ack
                    };
                    let seg = wire::parse(pair.cli_ip(), &wire_ack).unwrap();
                    let is_pure_no_sack =
                        seg.payload.is_empty() && seg.options.sack_blocks.iter().all(Option::is_none);
                    is_table4_note1_ace0 = is_pure_no_sack && seg.header.ace() == 0b000;
                    if lost_ack3
                        && is_pure_no_sack
                        && seg.options.accecn.and_then(|o| o.eceb()).is_some_and(|v| v > 0)
                        && seg.header.acknowledgment == pair.srv_snapshot().snd_una.wrapping_add(1)
                    {
                        saw_lost_ack3_ooo_early_eceb = true;
                    }
                    let prev_cwnd = pair.srv_snapshot().cwnd;
                    pair.srv_rx(now + 1, 0, &wire_ack);
                    hs_completed = true;
                    hs_ack_mode = Some(mode);
                    let ss = pair.srv_snapshot();
                    let cs = pair.cli_snapshot();
                    cwnd_at_hs = ss.cwnd;
                    if ss.cwnd < prev_cwnd {
                        ecn_cuts_at_hs = 1;
                        ecn_cuts_total = 1;
                    }
                    early_settled_at_hs = ss.snd_una == ss.snd_nxt;

                    if is_table4_note1_ace0 {
                        saw_table4_note1_ace0 = true;
                        if !ss.bleached || ss.ecn_negotiated || ss.s_cep != 5 || ecn_cuts_at_hs != 0 {
                            viol_table4_ace0 = true;
                        }
                    } else if ss.bleached || !ss.ecn_negotiated || ss.s_cep > cs.r_cep {
                        viol_false_bleach_or_double_count = true;
                    }
                }
                ActionL4D::PostHs(probe) => {
                    now += 10;
                    post_hs_probe = Some(probe);
                    match probe {
                        PostHsActionD::CleanData => {
                            post_hs_stage = 2;
                            pair.srv_write(&[0x77; 1000]);
                            let (d, _) = pair.srv_tx(now)?;
                            pair.cli_rx(now + 1, 2, &d);
                            let (a, _) = pair.cli_tx(now + 1)?;
                            pair.srv_rx(now + 2, 0, &a);
                            let ss = pair.srv_snapshot();
                            let cs = pair.cli_snapshot();
                            if ss.cwnd < cwnd_at_hs {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            }
                            if has_early_ce_delivered && ecn_cuts_at_hs >= 1 && ss.cwnd < cwnd_at_hs {
                                viol_clean_data_double_cut_or_diverge = true;
                            }
                            if hs_ack_mode == Some(HsAckModeD::Natural) && ss.s_cep != cs.r_cep {
                                viol_clean_data_double_cut_or_diverge = true;
                            }
                        }
                        PostHsActionD::CleanDataPlusFin => {
                            post_hs_stage = 2;
                            saw_clean_post_hs_data_plus_fin = true;
                            pair.srv_write(&[0x55; 500]);
                            pair.srv_shutdown();
                            let (df, _) = pair.srv_tx(now)?;
                            let parsed = wire::parse(pair.srv_ip(), &df).unwrap();
                            assert!(
                                parsed.header.flags & wire::FIN != 0 && parsed.payload.len() == 500,
                                "expected coalesced 500B Data+FIN segment"
                            );
                            pair.cli_rx(now + 1, 2, &df);
                            let (a, _) = pair.cli_tx(now + 1)?;
                            pair.srv_rx(now + 2, 0, &a);
                            let ss = pair.srv_snapshot();
                            if ss.cwnd < cwnd_at_hs {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            }
                            if has_early_ce_delivered && ecn_cuts_at_hs >= 1 && ss.cwnd < cwnd_at_hs {
                                viol_clean_data_plus_fin_double_cut = true;
                            }
                        }
                        PostHsActionD::NewCeData => {
                            post_hs_stage = 2;
                            pair.srv_write(&[0x88; 1000]);
                            let (d, _) = pair.srv_tx(now)?;
                            pair.cli_rx(now + 1, 3, &d);
                            let (a, _) = pair.cli_tx(now + 1)?;
                            pair.srv_rx(now + 2, 0, &a);
                            let ss = pair.srv_snapshot();
                            if ss.cwnd < cwnd_at_hs {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            } else {
                                viol_new_ce_swallowed = true;
                            }
                        }
                        PostHsActionD::NewCeDataPlusFin => {
                            post_hs_stage = 2;
                            pair.srv_write(&[0x89; 500]);
                            pair.srv_shutdown();
                            let (df, _) = pair.srv_tx(now)?;
                            let parsed = wire::parse(pair.srv_ip(), &df).unwrap();
                            assert!(
                                parsed.header.flags & wire::FIN != 0 && parsed.payload.len() == 500,
                                "expected coalesced 500B Data+FIN segment"
                            );
                            pair.cli_rx(now + 1, 3, &df);
                            let (a, _) = pair.cli_tx(now + 1)?;
                            pair.srv_rx(now + 2, 0, &a);
                            let ss = pair.srv_snapshot();
                            if ss.cwnd < cwnd_at_hs {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            } else {
                                viol_new_ce_swallowed = true;
                            }
                        }
                        PostHsActionD::NewCePureFin => {
                            post_hs_stage = 2;
                            saw_new_post_hs_ce_pure_fin = true;
                            pair.srv_write(&[0x99; 1000]);
                            let (d, _) = pair.srv_tx(now)?;
                            pair.srv_shutdown();
                            let (f, _) = pair.srv_tx(now)?;
                            pair.cli_rx(now + 1, 2, &d);
                            pair.cli_rx(now + 2, 3, &f);
                            let (a, _) = pair.cli_tx(now + 2)?;
                            pair.srv_rx(now + 3, 0, &a);
                            let ss = pair.srv_snapshot();
                            if ss.cwnd < cwnd_at_hs {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            } else {
                                viol_new_ce_swallowed = true;
                            }
                        }
                        PostHsActionD::SendFlightAndLoseOooCeAck => {
                            post_hs_stage = 1;
                            // Send 3x500B (= 1500B <= 2*MSS min cwnd after an early CE cut!)
                            // so the 3-segment flight transmits even right after an early cut.
                            post_hs_flight.clear();
                            for fill in [0x66u8, 0x67, 0x68] {
                                assert_eq!(pair.srv_write(&[fill; 500]), 500);
                                let (pkt, _) = pair.srv_tx(now)?;
                                post_hs_flight.push(pkt);
                            }
                            if post_hs_flight.len() != 3 {
                                return None;
                            }
                            // Deliver P2 OOO with genuinely NEW CE and LOSE its CE ACK!
                            pair.cli_rx(now + 1, 3, &post_hs_flight[2]);
                            let _lost_ce_ack = pair.cli_tx(now + 1);
                        }
                        PostHsActionD::DeliverInOrderCleanAfterLostCeAck => {
                            if post_hs_stage != 1 || post_hs_flight.len() != 3 {
                                return None;
                            }
                            post_hs_stage = 2;
                            if has_early_ce_delivered {
                                saw_lost_post_hs_ce_ack_then_clean = true;
                            }
                            let mut any_cut = false;
                            // Deliver P0 clean (advancing ACK with EE0B-only, P1 still a gap!).
                            pair.cli_rx(now + 1, 2, &post_hs_flight[0]);
                            if let Some((a0, _)) = pair.cli_tx(now + 1) {
                                pair.srv_rx(now + 2, 0, &a0);
                                if pair.srv_snapshot().cwnd < cwnd_at_hs {
                                    any_cut = true;
                                }
                            }
                            // Deliver P1 clean (fills gap over P0..P2).
                            pair.cli_rx(now + 3, 2, &post_hs_flight[1]);
                            if let Some((a1, _)) = pair.cli_tx(now + 3) {
                                pair.srv_rx(now + 4, 0, &a1);
                                if pair.srv_snapshot().cwnd < cwnd_at_hs {
                                    any_cut = true;
                                }
                            }
                            if any_cut {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            } else {
                                viol_new_ce_swallowed = true;
                            }
                        }
                    }
                }
            }
        }

        let cli_ip = pair.cli_ip();
        let pending_key = pending_cli_ack
            .as_ref()
            .map(|(p, r)| wire_pkt_key(cli_ip, p, *r));

        Some(ObsL4D {
            sack,
            early_specs,
            delivered_mask,
            dup_synack,
            lost_ack3,
            dup_early_done,
            hs_completed,
            hs_ack_mode,
            is_table4_note1_ace0,
            early_settled_at_hs,
            has_early_ce_delivered,
            cli: pair.cli_snapshot().into(),
            srv: pair.srv_snapshot().into(),
            pending_cli_ack: pending_key,
            cwnd_init,
            cwnd_at_hs,
            ecn_cuts_at_hs,
            ecn_cuts_total,
            post_hs_stage,
            post_hs_probe,
            viol_table4_ace0,
            viol_false_bleach_or_double_count,
            viol_clean_data_double_cut_or_diverge,
            viol_clean_data_plus_fin_double_cut,
            viol_new_ce_swallowed,
            saw_table4_note1_ace0,
            saw_lost_ack3_ooo_early_eceb,
            saw_dup_early_clean_ooo,
            saw_clean_post_hs_data_plus_fin,
            saw_lost_post_hs_ce_ack_then_clean,
            saw_new_post_hs_ce_pure_fin,
            saw_dup_synack_and_budget29,
        })
    }
}

impl Model for ModelL4D {
    type State = StateL4D;
    type Action = ActionL4D;

    fn init_states(&self) -> Vec<Self::State> {
        [false, true]
            .into_iter()
            .map(|sack| StateL4D {
                obs: Self::replay(sack, &[]).unwrap(),
                trace: Vec::new(),
            })
            .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let obs = &state.obs;
        if !obs.hs_completed {
            let n = obs.early_specs.len();
            // Stage 0 (canonical POR): choose early TFO flight (0..=3 segments) before deliveries.
            if obs.delivered_mask == 0 && !obs.dup_synack && !obs.lost_ack3 && n < 3 {
                actions.push(ActionL4D::SendEarly(EarlySegSpecD::Clean100));
                actions.push(ActionL4D::SendEarly(EarlySegSpecD::Clean1000));
                actions.push(ActionL4D::SendEarly(EarlySegSpecD::Ce100));
                actions.push(ActionL4D::SendEarly(EarlySegSpecD::Ce1000));
            }
            if !obs.dup_synack && !obs.lost_ack3 && obs.delivered_mask == 0 && n <= 1 {
                actions.push(ActionL4D::DupSynAck);
            }
            if !obs.lost_ack3 && obs.delivered_mask == 0 && n >= 1 {
                actions.push(ActionL4D::LoseAck3);
            }

            // Deliver early segments in order, out-of-order, or duplicate OOO clean.
            if let Some(first_hole) = (0..n).find(|&i| (obs.delivered_mask & (1u8 << i)) == 0) {
                actions.push(ActionL4D::DeliverEarlyInOrder);
                let has_ooo_undelivered = ((first_hole + 1)..n)
                    .any(|i| (obs.delivered_mask & (1u8 << i)) == 0);
                if has_ooo_undelivered {
                    actions.push(ActionL4D::DeliverEarlyOoo);
                }
                let has_delivered_ooo_clean = ((first_hole + 1)..n)
                    .any(|i| (obs.delivered_mask & (1u8 << i)) != 0 && !obs.early_specs[i].is_ce());
                if !obs.dup_early_done && has_delivered_ooo_clean {
                    actions.push(ActionL4D::DeliverDupEarlyClean);
                }
            }

            // Complete handshake whenever an ACK is available (pure 3rd-leg ACK or post-loss ACK).
            let full_mask = (1u8 << n) - 1;
            let can_hs = !obs.lost_ack3 || obs.pending_cli_ack.is_some();
            if can_hs {
                actions.push(ActionL4D::DeliverHsAck(HsAckModeD::Natural));
                if !obs.dup_early_done && (obs.delivered_mask == full_mask || obs.delivered_mask == 0) {
                    actions.push(ActionL4D::DeliverHsAck(HsAckModeD::StripOpt));
                    if !obs.lost_ack3 {
                        actions.push(ActionL4D::DeliverHsAck(HsAckModeD::Budget29));
                    }
                }
            }
            return;
        }

        // Post-handshake probes (only when not bleached and early flight settled cleanly).
        if obs.srv.bleached || !obs.srv.ecn_negotiated || !obs.early_settled_at_hs {
            return;
        }
        match obs.post_hs_stage {
            0 => {
                actions.push(ActionL4D::PostHs(PostHsActionD::CleanData));
                actions.push(ActionL4D::PostHs(PostHsActionD::CleanDataPlusFin));
                actions.push(ActionL4D::PostHs(PostHsActionD::NewCeData));
                actions.push(ActionL4D::PostHs(PostHsActionD::NewCeDataPlusFin));
                actions.push(ActionL4D::PostHs(PostHsActionD::NewCePureFin));
                actions.push(ActionL4D::PostHs(PostHsActionD::SendFlightAndLoseOooCeAck));
            }
            1 => {
                actions.push(ActionL4D::PostHs(
                    PostHsActionD::DeliverInOrderCleanAfterLostCeAck,
                ));
            }
            _ => {}
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = state.trace.clone();
        trace.push(action);
        let obs = Self::replay(state.obs.sack, &trace)?;
        Some(StateL4D { obs, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("table4_note1_ace0_mandatory_fallback", |_, st: &StateL4D| {
                !st.obs.viol_table4_ace0
            }),
            Property::always(
                "valid_tfo_no_false_bleach_or_s_cep_double_count",
                |_, st: &StateL4D| !st.obs.viol_false_bleach_or_double_count,
            ),
            Property::always(
                "clean_post_hs_data_no_spurious_second_cut",
                |_, st: &StateL4D| !st.obs.viol_clean_data_double_cut_or_diverge,
            ),
            Property::always(
                "clean_post_hs_data_plus_fin_no_spurious_second_cut",
                |_, st: &StateL4D| {
                    !(!st.obs.dup_early_done && st.obs.viol_clean_data_plus_fin_double_cut)
                },
            ),
            Property::always("new_post_hs_ce_never_swallowed", |_, st: &StateL4D| {
                !st.obs.viol_new_ce_swallowed
            }),
            Property::sometimes("reached_table4_note1_ace0_fallback", |_, st: &StateL4D| {
                st.obs.saw_table4_note1_ace0
            }),
            Property::sometimes("reached_lost_ack3_ooo_early_eceb", |_, st: &StateL4D| {
                st.obs.saw_lost_ack3_ooo_early_eceb
            }),
            Property::sometimes("reached_dup_early_clean_ooo", |_, st: &StateL4D| {
                st.obs.saw_dup_early_clean_ooo
            }),
            Property::sometimes("reached_clean_post_hs_data_plus_fin", |_, st: &StateL4D| {
                st.obs.saw_clean_post_hs_data_plus_fin
            }),
            Property::sometimes(
                "reached_lost_post_hs_ce_ack_then_clean",
                |_, st: &StateL4D| st.obs.saw_lost_post_hs_ce_ack_then_clean,
            ),
            Property::sometimes("reached_new_post_hs_ce_pure_fin", |_, st: &StateL4D| {
                st.obs.saw_new_post_hs_ce_pure_fin
            }),
            Property::sometimes("reached_dup_synack_and_budget29", |_, st: &StateL4D| {
                st.obs.saw_dup_synack_and_budget29
            }),
        ]
    }
}

/// L4 BFS D (`stateright::Model` Replay-BFS over real `Connection` TFO handshakes):
/// Explores `DupSynAck`, `LoseAck3`, early clean/CE/OOO/duplicate segments, `Natural`/`StripOpt`/
/// `Budget29` handshake ACK delivery, RFC 9768 Table 4 Note 1 (`ACE == 0b000`), and post-handshake
/// clean, `Data+FIN`, pure-FIN, and lost-CE-ACK reconciliation.
#[test]
fn stateright_l4_d_tfo_early_response_handshake_and_reconciliation() {
    let checker = ModelL4D
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS D (TFO Early-Response Handshake & Reconciliation Real-Connection Replay-BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS D", |st| {
        format!(
            "sack={} early={:?} lost_ack3={} dup_early={} mode={:?} srv.s_cep={} cli.r_cep={} bleached={} ecn_neg={} cwnd={}/{} cuts={}/{}",
            st.obs.sack,
            st.obs.early_specs,
            st.obs.lost_ack3,
            st.obs.dup_early_done,
            st.obs.hs_ack_mode,
            st.obs.srv.s_cep,
            st.obs.cli.r_cep,
            st.obs.srv.bleached,
            st.obs.srv.ecn_negotiated,
            st.obs.srv.cwnd,
            st.obs.cwnd_at_hs,
            st.obs.ecn_cuts_at_hs,
            st.obs.ecn_cuts_total
        )
    });
}

/// Deterministic differential test (`gso_batch_commit_equals_per_segment_commit`):
/// Delivering the EXACT SAME wire segments via public GSO batch commit
/// (`accept_transmit_group` / `offer_fresh_transmit_group`) vs per-segment commit
/// (`accept_transmit` / `poll_transmit`) MUST yield identical `(cwnd, ssthresh, ecn_reductions,
/// ecn_response, wire_ace)`!
#[test]
fn differential_gso_batch_commit_equals_per_segment_commit() {
    let mut violations = Vec::new();
    let limits = TransmitGroupLimits {
        max_bytes: 16_384,
        max_segments: 16,
        allow_psh: true,
        allow_cwr: false,
        allow_options: true,
    };

    // Helper: drain reserved output as ONE GSO batch (`accept_transmit_group`) vs per-segment (`accept_transmit`).
    let drain_reserved = |ep: &mut Endpoint,
                          id: ConnectionId,
                          now: u64,
                          use_group: bool|
     -> Vec<(IpMetadata, u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        let mut gso_used = false;
        while let (poll, Some(att)) = ep.poll_reserved_transmit_for(now, id, &mut buf, 8).unwrap() {
            if use_group
                && ep.transmit_segmentation(att).is_some()
                && let Some(grp) = ep.prepare_transmit_group(att, limits).unwrap()
            {
                let view = ep.transmit_group(grp).unwrap();
                let mut payload = Vec::with_capacity(view.payload_len);
                ep.with_transmit_group_parts(grp, |parts| {
                    for part in parts {
                        payload.extend_from_slice(part.bytes());
                    }
                })
                .unwrap();
                for pkt in segment_tso_wire_packets(&view, &payload) {
                    out.push((view.packet.ip, view.packet.ecn, pkt));
                }
                assert!(ep.accept_transmit_group(now, grp).unwrap());
                gso_used = true;
            } else {
                let pkt = poll.packet.unwrap();
                out.push((pkt.ip, pkt.ecn, buf[..pkt.len].to_vec()));
                assert!(ep.accept_transmit(now, att).unwrap());
            }
        }
        if use_group {
            assert!(gso_used, "expected public GSO batch commit path to fire");
        }
        out
    };

    // 5A. Established bulk GSO (`offer_fresh_transmit_group` vs `poll_transmit`) on 8x1000B CE.
    {
        let cfg = ConnectionConfig {
            mss: 1000,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let (mut cli_g, mut srv_g, cid_g, sid_g) = make_ep_pair(cfg.clone(), cfg.clone());
        let (mut cli_s, mut srv_s, cid_s, sid_s) = make_ep_pair(cfg.clone(), cfg);
        // Drain client's 1st data segment (carrying RFC 9768 §3.2.3.2.1 AccECN option) on both
        // pairs so subsequent writes exercise pure GSO vs scalar equality.
        for (cli, srv, cid, sid) in [
            (&mut cli_g, &mut srv_g, cid_g, sid_g),
            (&mut cli_s, &mut srv_s, cid_s, sid_s),
        ] {
            cli.write(cid, b"init").unwrap();
            let p0 = ep_tx_one(cli, 5).unwrap();
            assert!(wire::parse(p0.0, &p0.2).unwrap().options.accecn.is_some());
            srv.input_with_traffic_class(6, p0.0, p0.1, &p0.2).unwrap();
            let mut tmp = [0u8; 64];
            let _ = srv.read(sid, &mut tmp);
            if let Some(a0) = ep_tx_one(srv, 6) {
                cli.input_with_traffic_class(7, a0.0, a0.1, &a0.2).unwrap();
            }
        }
        cli_g.write(cid_g, &vec![0xaa; 8000]).unwrap();
        cli_s.write(cid_s, &vec![0xaa; 8000]).unwrap();

        let mut gbuf = [0u8; 256];
        let mut segs_g = Vec::new();
        let _ = cli_g
            .offer_fresh_transmit_group(10, cid_g, limits, &mut gbuf, 0, true, |g| {
                let view = g.view();
                let mut payload = Vec::with_capacity(view.payload_len);
                g.with_tx_parts(|parts| {
                    for p in parts {
                        payload.extend_from_slice(p.bytes());
                    }
                });
                for pkt in segment_tso_wire_packets(&view, &payload) {
                    segs_g.push((view.packet.ip, view.packet.ecn, pkt));
                }
                Some(PhysicalReceipt {
                    ip_packet_len: (20 + g.header_len() + g.payload_len()) as u32,
                    dont_fragment: true,
                })
            })
            .unwrap();
        let mut segs_s = Vec::new();
        while let Some(p) = ep_tx_one(&mut cli_s, 10) {
            segs_s.push(p);
        }
        assert_eq!(segs_g.len(), 8);
        assert_eq!(segs_g, segs_s, "5A: GSO and per-segment must produce identical wire packets");

        let mut ack_g = None;
        let mut ack_s = None;
        let mut sink = [0u8; 16_384];
        for i in 0..8 {
            srv_g.input_with_traffic_class(11 + i as u64, segs_g[i].0, 3, &segs_g[i].2).unwrap();
            let _ = srv_g.read(sid_g, &mut sink);
            ack_g = ep_tx_one(&mut srv_g, 11 + i as u64);

            srv_s.input_with_traffic_class(11 + i as u64, segs_s[i].0, 3, &segs_s[i].2).unwrap();
            let _ = srv_s.read(sid_s, &mut sink);
            ack_s = ep_tx_one(&mut srv_s, 11 + i as u64);
        }
        let ag = ack_g.unwrap();
        let as_ = ack_s.unwrap();
        cli_g.input_with_traffic_class(25, ag.0, ag.1, &ag.2).unwrap();
        cli_s.input_with_traffic_class(25, as_.0, as_.1, &as_.2).unwrap();
        let ig = cli_g.transport_info(cid_g).unwrap();
        let is = cli_s.transport_info(cid_s).unwrap();
        if (ig.cwnd, ig.ssthresh, ig.ecn_response) != (is.cwnd, is.ssthresh, is.ecn_response) {
            violations.push(format!(
                "5A-established-8xCE: GSO (cwnd={}, ssthresh={}, ecn_resp={}) != scalar (cwnd={}, ssthresh={}, ecn_resp={})",
                ig.cwnd, ig.ssthresh, ig.ecn_response, is.cwnd, is.ssthresh, is.ecn_response
            ));
        }
    }

    // 5B. TFO `ServerSynRcvd` early response: 2x1000B (1 clean + 1 CE) committed via public
    //     reserved GSO batch (`accept_transmit_group`) vs per-segment (`accept_transmit`),
    //     followed by `ack3` and a post-handshake clean 1000B + CE FIN!
    {
        let cli_cfg = ConnectionConfig {
            mss: 1000,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let srv_cfg = ConnectionConfig {
            fast_open_early_response: true,
            ..cli_cfg.clone()
        };
        let (mut cli_g, mut srv_g, _cid_g, sid_g, sa_g) =
            make_ep_tfo_early_pair(cli_cfg.clone(), srv_cfg.clone(), true);
        let (mut cli_s, mut srv_s, _cid_s, sid_s, sa_s) =
            make_ep_tfo_early_pair(cli_cfg, srv_cfg, false);

        cli_g.input_with_traffic_class(23, sa_g.0, 0, &sa_g.1).unwrap();
        cli_s.input_with_traffic_class(23, sa_s.0, 0, &sa_s.1).unwrap();

        srv_g.write(sid_g, &vec![0x44; 2000]).unwrap();
        srv_s.write(sid_s, &vec![0x44; 2000]).unwrap();
        let batch_g = drain_reserved(&mut srv_g, sid_g, 24, true);
        let batch_s = drain_reserved(&mut srv_s, sid_s, 24, false);
        assert_eq!(batch_g.len(), 2);
        assert_eq!(batch_s.len(), 2);
        for i in 0..2 {
            let pg = wire::parse(batch_g[i].0, &batch_g[i].2).unwrap();
            let ps = wire::parse(batch_s[i].0, &batch_s[i].2).unwrap();
            assert_eq!(pg.payload, ps.payload);
            assert_eq!(batch_g[i].1, batch_s[i].1);
        }
        cli_g.input_with_traffic_class(25, batch_g[0].0, 2, &batch_g[0].2).unwrap();
        cli_g.input_with_traffic_class(26, batch_g[1].0, 3, &batch_g[1].2).unwrap();
        cli_s.input_with_traffic_class(25, batch_s[0].0, 2, &batch_s[0].2).unwrap();
        cli_s.input_with_traffic_class(26, batch_s[1].0, 3, &batch_s[1].2).unwrap();

        let ack3_g = ep_tx_one(&mut cli_g, 27).unwrap();
        let ack3_s = ep_tx_one(&mut cli_s, 27).unwrap();
        let mut cuts_g = 0usize;
        let mut cuts_s = 0usize;
        let prev_g = srv_g.transport_info(sid_g).unwrap().cwnd;
        let prev_s = srv_s.transport_info(sid_s).unwrap().cwnd;
        srv_g.input_with_traffic_class(28, ack3_g.0, 0, &ack3_g.2).unwrap();
        srv_s.input_with_traffic_class(28, ack3_s.0, 0, &ack3_s.2).unwrap();
        let mid_g = srv_g.transport_info(sid_g).unwrap().cwnd;
        let mid_s = srv_s.transport_info(sid_s).unwrap().cwnd;
        if mid_g < prev_g {
            cuts_g += 1;
        }
        if mid_s < prev_s {
            cuts_s += 1;
        }

        // Post-handshake 1000B clean + separate 0B CE FIN delivered back-to-back.
        srv_g.write(sid_g, &vec![0x55; 1000]).unwrap();
        srv_s.write(sid_s, &vec![0x55; 1000]).unwrap();
        let p_g = drain_reserved(&mut srv_g, sid_g, 40, false);
        let p_s = drain_reserved(&mut srv_s, sid_s, 40, false);
        srv_g.shutdown(sid_g).unwrap();
        srv_s.shutdown(sid_s).unwrap();
        let f_g = drain_reserved(&mut srv_g, sid_g, 40, false);
        let f_s = drain_reserved(&mut srv_s, sid_s, 40, false);
        cli_g.input_with_traffic_class(41, p_g[0].0, 2, &p_g[0].2).unwrap();
        cli_g.input_with_traffic_class(42, f_g[0].0, 3, &f_g[0].2).unwrap();
        let ack4_g = ep_tx_one(&mut cli_g, 42).unwrap();
        cli_s.input_with_traffic_class(41, p_s[0].0, 2, &p_s[0].2).unwrap();
        cli_s.input_with_traffic_class(42, f_s[0].0, 3, &f_s[0].2).unwrap();
        let ack4_s = ep_tx_one(&mut cli_s, 42).unwrap();

        srv_g.input_with_traffic_class(43, ack4_g.0, 0, &ack4_g.2).unwrap();
        srv_s.input_with_traffic_class(43, ack4_s.0, 0, &ack4_s.2).unwrap();
        let end_g = srv_g.transport_info(sid_g).unwrap();
        let end_s = srv_s.transport_info(sid_s).unwrap();
        if end_g.cwnd < mid_g {
            cuts_g += 1;
        }
        if end_s.cwnd < mid_s {
            cuts_s += 1;
        }
        if (end_g.cwnd, end_g.ssthresh, cuts_g) != (end_s.cwnd, end_s.ssthresh, cuts_s) {
            violations.push(format!(
                "5B-tfo-early-2x1000-gso-vs-scalar: GSO (cwnd={}, ssthresh={}, cuts={}) != scalar (cwnd={}, ssthresh={}, cuts={})",
                end_g.cwnd, end_g.ssthresh, cuts_g, end_s.cwnd, end_s.ssthresh, cuts_s
            ));
        }
    }

    // 5C. Established reserved GSO (`accept_transmit_group`) vs per-segment (`accept_transmit`)
    //     after clean 1000B + `lower_mss(800)` + 8x800B CE (and 8x1000B clean contrast).
    {
        let cfg = ConnectionConfig {
            mss: 1000,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let (mut cli_g, mut srv_g, cid_g, sid_g) = make_ep_pair(cfg.clone(), cfg.clone());
        let (mut cli_s, mut srv_s, cid_s, sid_s) = make_ep_pair(cfg.clone(), cfg);
        for (cli, srv, cid, sid) in [
            (&mut cli_g, &mut srv_g, cid_g, sid_g),
            (&mut cli_s, &mut srv_s, cid_s, sid_s),
        ] {
            cli.write(cid, b"init").unwrap();
            let p0 = ep_tx_one(cli, 5).unwrap();
            srv.input_with_traffic_class(6, p0.0, p0.1, &p0.2).unwrap();
            let mut tmp = [0u8; 64];
            let _ = srv.read(sid, &mut tmp);
            if let Some(a0) = ep_tx_one(srv, 6) {
                cli.input_with_traffic_class(7, a0.0, a0.1, &a0.2).unwrap();
            }
        }
        cli_g
            .enable_output_reservations_with_gso(
                2,
                GsoLimits {
                    max_bytes: 16_384,
                    max_segments: 16,
                },
            )
            .unwrap();
        cli_s.enable_output_reservations().unwrap();

        cli_g.write(cid_g, &vec![0xab; 8000]).unwrap();
        cli_s.write(cid_s, &vec![0xab; 8000]).unwrap();
        let segs_g = drain_reserved(&mut cli_g, cid_g, 10, true);
        let segs_s = drain_reserved(&mut cli_s, cid_s, 10, false);
        assert_eq!(segs_g.len(), 8);
        assert_eq!(segs_g, segs_s);
        let mut ack_g = None;
        let mut ack_s = None;
        let mut sink = [0u8; 16_384];
        for i in 0..8 {
            srv_g.input_with_traffic_class(11 + i as u64, segs_g[i].0, 3, &segs_g[i].2).unwrap();
            let _ = srv_g.read(sid_g, &mut sink);
            ack_g = ep_tx_one(&mut srv_g, 11 + i as u64);

            srv_s.input_with_traffic_class(11 + i as u64, segs_s[i].0, 3, &segs_s[i].2).unwrap();
            let _ = srv_s.read(sid_s, &mut sink);
            ack_s = ep_tx_one(&mut srv_s, 11 + i as u64);
        }
        let ag = ack_g.unwrap();
        let as_ = ack_s.unwrap();
        cli_g.input_with_traffic_class(25, ag.0, ag.1, &ag.2).unwrap();
        cli_s.input_with_traffic_class(25, as_.0, as_.1, &as_.2).unwrap();
        let ig = cli_g.transport_info(cid_g).unwrap();
        let is = cli_s.transport_info(cid_s).unwrap();
        if (ig.cwnd, ig.ssthresh, ig.ecn_response) != (is.cwnd, is.ssthresh, is.ecn_response) {
            violations.push(format!(
                "5C-established-reserved-gso-vs-scalar: GSO (cwnd={}, ssthresh={}, ecn_resp={}) != scalar (cwnd={}, ssthresh={}, ecn_resp={})",
                ig.cwnd, ig.ssthresh, ig.ecn_response, is.cwnd, is.ssthresh, is.ecn_response
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Invariant 5 (`gso_batch_commit_equals_per_segment_commit`) found {} violation(s):\n  {}",
        violations.len(),
        violations.join("\n  ")
    );
}

// =============================================================================
// L4 BFS 1: Established Reordering, Clean OOO, MSS Shrink, Reverse Data/FIN,
//           SACK+RTO Scoreboard Clear, Idle TSval Wrap, >2^23/>2^24 Optionless
//           Gaps, and Delayed Full-Option ECEB Reconciliation
//           (Real-Connection Replay-BFS)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ModeL4Reord {
    /// Mixed 3-segment (`1000B`, `1000B`, `100B`) OOO / reorder / Not-ECT RTO retx /
    /// real `lower_mss(800)` / reverse payload & FIN / delayed full-option `ECEB` BFS.
    MixedOoo { sack: bool },
    /// Round-8 P1 #8: 9-segment flight (`S0` + 8 SACKed segments) -> real RTO clears
    /// real `Scoreboard` -> optional reordered pre-RTO SACK -> optionless cumulative ACK.
    SackRtoCleanEight,
    /// Round-8 P1 #10 (TSval): ms client + us server, stale dup `TSval` ACK ignored, and
    /// idle microsecond `TSval` wrap (`> 2^31` after 2,200s) on advancing CE ACK.
    IdleTsWrap,
    /// Round-8 P1 #10 (u24 gap): real 60,000B-MSS connection crossing `> 2^23` (9 MB) and
    /// `> 2^24` (16.8 MB) optionless stretches followed by advancing CE ACK & clean 8xMSS `EE0B`.
    U24OptionlessGap,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ReversePiggyReord {
    Data,
    Fin,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum SegMarkReord {
    NotEct,
    Ect0,
    Ce,
}

impl SegMarkReord {
    const fn tc(self) -> u8 {
        match self {
            Self::NotEct => 0,
            Self::Ect0 => 2,
            Self::Ce => 3,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum PendingOptModeReord {
    Natural,
    StripOpt,
    DelayedFullOpt,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4Reord {
    /// Arm server reverse-direction 1B payload (`Data`) or `FIN` (`Fin`) to piggyback on next ACK.
    ArmReverse(ReversePiggyReord),
    /// Fire real RTO on client to retransmit `S0` as Not-ECT (`ecn == 0`, records `tx_not_ect`).
    RetxS0NotEct,
    /// Shrink client MSS mid-flight (`1000 -> 800`) via real `Connection::lower_mss(800)`.
    ShrinkMss,
    /// Deliver segment `idx` (`0..3`) to real server with `ecn`, staging server's emitted ACK.
    DeliverSeg { idx: u8, ecn: SegMarkReord },
    /// Deliver staged server wire ACK to client (`Natural`, `StripOpt`, or `DelayedFullOpt`).
    DeliverPendingAck(PendingOptModeReord),
    /// Hold staged server wire ACK in the network reorder slot.
    QueuePendingAck,
    /// Drop staged server wire ACK.
    DropPendingAck,
    /// Deliver 3 real 0-byte CE pure ACKs to server -> RFC 9768 §3.2.2.5.1 ACK-of-ACKs delivered to client.
    DeliverCeCtrl,
    /// Deliver the held reordered wire ACK to client and remove it from the queue.
    DeliverQueuedAck,
    /// Deliver a duplicate copy of the held wire ACK without removing it.
    DupDeliverQueuedAck,
    /// Emit and deliver a real RFC 9768 §3.2.3.3 full 3-field `(r_e0b, r_ceb, r_e1b)` wire ACK.
    DeliverDelayedFullAck,
    // --- SackRtoCleanEight actions ---
    /// Deliver `S1..S8` SACK ACKs (`with_ce=false`: all clean stripped; `with_ce=true`: `S1..S7` clean
    /// with `S7` queued + `S8` CE with real options) to populate real sender `Scoreboard`.
    SackDeliverEight { with_ce: bool },
    /// Fire real client RTO (clears live `Scoreboard`, saves `rto_prior_sacked`, retx `S0` Not-ECT).
    RtoClearScoreboard,
    /// Re-deliver the held pre-RTO real wire SACK ACK AFTER RTO cleared the live scoreboard.
    PostRtoReorderedSack,
    /// Deliver `S0` (Not-ECT `retx0` or original ECT(0) CE) and deliver stripped cumulative ACK.
    PostRtoCumAck { s0_ce: bool },
    // --- IdleTsWrap actions ---
    /// Establish baseline `last_feedback_tsval` via a clean advancing ACK.
    InitTsBaseline,
    /// Deliver a non-advancing dupACK with older `TSval` -> MUST be ignored!
    StaleDupTsAck,
    /// Idle 2,200s (`> 2^31` us TSval wrap, with or without `timeout()`) + advancing CE ACK.
    IdleTsWrapAdvancingCe { call_timeout: bool },
    // --- U24OptionlessGap actions ---
    /// Advance `150 x 60,000B = 9,000,000B` (`> 2^23`) clean optionless, then advancing CE ACK
    /// carrying wrapped `EE0B` + `ECEB=60,000`, then clean `EE0B` follow-up.
    U24OptionlessGapAdvancingCe,
    /// Advance `gap_segs x 60,000B` (`> 2^23` or `> 2^24`) clean optionless, then 8 clean full-MSS
    /// segments in one flight acknowledged with a single natural 1-field `EE0B`-only ACK.
    U24OptionlessGapCleanEightEe0b { gap_segs: u16 },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ObsL4Reord {
    mode: ModeL4Reord,
    cli: ConnObs,
    srv: ConnObs,
    base_seq: u32,
    rx_mask: u8,
    retx_s0_done: bool,
    rev_piggy: Option<ReversePiggyReord>,
    rev_sent: bool,
    rev_kind: Option<ReversePiggyReord>,
    ce_ctrl_count: u8,
    dup_queued_done: bool,
    delayed_full_done: bool,
    sub_stage: u8,
    pending_ack: Option<WirePktKey>,
    queued_ack: Option<WirePktKey>,
    total_ce_marks: u64,
    monotone_ok: bool,
    bug8_violated: bool,
    bug10_violated: bool,
    advancing_ce_dropped: bool,
    // Non-vacuity witness latches for every regime.
    saw_clean_ooo_gap_fill: bool,
    saw_clean_ooo_with_mss_shrink: bool,
    saw_reordered_dup_ack_ignored: bool,
    saw_reordered_reverse_payload_ignored: bool,
    saw_reordered_reverse_fin_ignored: bool,
    saw_delayed_eceb_reconciled: bool,
    saw_round7_10_not_ect_retx_delayed_eceb: bool,
    saw_rto_8_sacked_clean_ok: bool,
    saw_rto_s0_ce_counted_once: bool,
    saw_post_rto_reordered_sack_ignored: bool,
    saw_stale_dup_ts_ignored: bool,
    saw_idle_tsval_wrap_ce_ok: bool,
    saw_u24_gap_ce_ok: bool,
    saw_u24_gap_clean_8_ee0b_2_23: bool,
    saw_u24_gap_clean_8_ee0b_2_24: bool,
}

#[derive(Clone, Debug)]
struct StateL4Reord {
    obs: ObsL4Reord,
    trace: Vec<ActionL4Reord>,
}

impl PartialEq for StateL4Reord {
    fn eq(&self, other: &Self) -> bool {
        self.obs == other.obs
    }
}

impl Eq for StateL4Reord {}

impl Hash for StateL4Reord {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.obs.hash(state);
    }
}

struct ModelL4ReorderingAndDelayedEceb {
    max_steps: usize,
}

impl ModelL4ReorderingAndDelayedEceb {
    fn replay(mode: ModeL4Reord, trace: &[ActionL4Reord]) -> Option<ObsL4Reord> {
        let mut pair = match mode {
            ModeL4Reord::MixedOoo { sack } => {
                let cfg = ConnectionConfig {
                    mss: INIT_MSS,
                    sack,
                    frto: false,
                    tlp: false,
                    timestamps: false,
                    initial_window: InitialWindow::Iw10,
                    congestion_algorithm: CongestionAlgorithm::Reno,
                    ..accecn_base_cfg()
                };
                let mut p = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                p.complete_handshake(2);
                // Drain client §3.2.3.2.1 first-data option cleanly so S0..S2 have exact sizes [1000, 1000, 100].
                p.cli_write(b"init");
                let (d_init, _) = p.cli_tx(5)?;
                p.srv_rx(6, 2, &d_init);
                let _ = p.srv_read_all();
                let (a_init, _) = p.srv_tx(6)?;
                p.cli_rx(7, 0, &a_init);
                p
            }
            ModeL4Reord::SackRtoCleanEight => {
                let cfg = ConnectionConfig {
                    mss: INIT_MSS,
                    sack: true,
                    frto: false,
                    tlp: false,
                    timestamps: false,
                    initial_window: InitialWindow::Iw10,
                    congestion_algorithm: CongestionAlgorithm::Reno,
                    ..accecn_base_cfg()
                };
                let mut p = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                p.complete_handshake(2);
                p
            }
            ModeL4Reord::IdleTsWrap => {
                let cli_cfg = ConnectionConfig {
                    timestamps: true,
                    timestamp_granularity: TimestampGranularity::Milliseconds,
                    ..accecn_base_cfg()
                };
                let srv_cfg = ConnectionConfig {
                    timestamps: true,
                    timestamp_granularity: TimestampGranularity::Microseconds,
                    ..accecn_base_cfg()
                };
                let mut p = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, None);
                p.complete_handshake(2);
                p
            }
            ModeL4Reord::U24OptionlessGap => {
                let cfg = ConnectionConfig {
                    mss: 60_000,
                    send_capacity: 1_048_576,
                    send_capacity_max: 1_048_576,
                    receive_capacity: 1_048_576,
                    receive_capacity_max: 1_048_576,
                    timestamps: false,
                    sack: true,
                    initial_window: InitialWindow::Iw10,
                    ..accecn_base_cfg()
                };
                let mut p = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                p.complete_handshake(2);
                p.cli_write(b"u24-init");
                let (d0, _) = p.cli_tx_cap(5, 65_000)?;
                p.srv_rx(6, 2, &d0);
                let _ = p.srv_read_all();
                let (a0, _) = p.srv_tx(6)?;
                p.cli_rx(7, 0, &a0);
                p
            }
        };

        let base_seq = pair.cli_snapshot().snd_una;
        let mut segs: Vec<Vec<u8>> = Vec::new();
        match mode {
            ModeL4Reord::MixedOoo { .. } => {
                for (i, len) in [1000usize, 1000, 100].into_iter().enumerate() {
                    let payload = vec![0x10u8 + i as u8; len];
                    assert_eq!(pair.cli_write(&payload), len);
                    let (pkt, ecn) = pair.cli_tx(10 + i as u64)?;
                    assert_eq!(ecn, 2);
                    assert_eq!(wire::parse(pair.cli_ip(), &pkt).unwrap().payload.len(), len);
                    segs.push(pkt);
                }
            }
            ModeL4Reord::SackRtoCleanEight => {
                assert_eq!(pair.cli_write(&vec![0xaa; 8988]), 8988);
                while let Some((pkt, ecn)) = pair.cli_tx(10) {
                    assert_eq!(ecn, 2);
                    segs.push(pkt);
                }
                assert_eq!(segs.len(), 9);
            }
            ModeL4Reord::IdleTsWrap | ModeL4Reord::U24OptionlessGap => {}
        }

        let mut now = 20u64;
        let mut rx_mask = 0u8;
        let mut retx_s0_done = false;
        let mut retx0: Option<Vec<u8>> = None;
        let mut rev_piggy: Option<ReversePiggyReord> = None;
        let mut rev_sent = false;
        let mut rev_kind: Option<ReversePiggyReord> = None;
        let mut rev_data_delivered = false;
        let mut ce_ctrl_count = 0u8;
        let mut dup_queued_done = false;
        let mut delayed_full_done = false;
        let mut sub_stage = 0u8;
        let mut pending_ack: Option<(Vec<u8>, u64)> = None;
        let mut queued_ack: Option<(Vec<u8>, u64)> = None;
        let mut baseline_ts_ack: Option<(Vec<u8>, u32)> = None;
        let mut total_ce_marks = 0u64;
        let mut prev_s_cep = pair.cli_snapshot().s_cep;
        let mut monotone_ok = true;
        let mut bug8_violated = false;
        let mut bug10_violated = false;
        let mut advancing_ce_dropped = false;

        let mut saw_clean_ooo_gap_fill = false;
        let mut saw_clean_ooo_with_mss_shrink = false;
        let mut saw_reordered_dup_ack_ignored = false;
        let mut saw_reordered_reverse_payload_ignored = false;
        let mut saw_reordered_reverse_fin_ignored = false;
        let mut saw_delayed_eceb_reconciled = false;
        let mut saw_round7_10_not_ect_retx_delayed_eceb = false;
        let mut saw_rto_8_sacked_clean_ok = false;
        let mut saw_rto_s0_ce_counted_once = false;
        let mut saw_post_rto_reordered_sack_ignored = false;
        let mut saw_stale_dup_ts_ignored = false;
        let mut saw_idle_tsval_wrap_ce_ok = false;
        let mut saw_u24_gap_ce_ok = false;
        let mut saw_u24_gap_clean_8_ee0b_2_23 = false;
        let mut saw_u24_gap_clean_8_ee0b_2_24 = false;

        for &act in trace {
            now += 2;
            match act {
                ActionL4Reord::ArmReverse(kind) => {
                    rev_piggy = Some(kind);
                }
                ActionL4Reord::RetxS0NotEct => {
                    let rto = pair.cli_next_deadline()?;
                    now = rto.max(now + 1);
                    pair.cli_timeout(now);
                    let (retx, ecn) = pair.cli_tx(now)?;
                    assert_eq!(ecn, 0);
                    retx0 = Some(retx);
                    retx_s0_done = true;
                }
                ActionL4Reord::ShrinkMss => {
                    pair.cli_lower_mss(SHRUNK_MSS).ok()?;
                }
                ActionL4Reord::DeliverSeg { idx, ecn } => {
                    let i = usize::from(idx);
                    if i >= segs.len() || (rx_mask & (1u8 << idx)) != 0 {
                        return None;
                    }
                    rx_mask |= 1u8 << idx;
                    let (pkt, tc): (&[u8], u8) = if idx == 0 && ecn == SegMarkReord::NotEct {
                        (retx0.as_deref()?, 0)
                    } else {
                        (&segs[i], ecn.tc())
                    };
                    if tc == 3 {
                        total_ce_marks += 1;
                    }
                    pair.srv_rx(now, tc, pkt);
                    let _ = pair.srv_read_all();
                    if let Some(rk) = rev_piggy.take() {
                        match rk {
                            ReversePiggyReord::Data => {
                                assert_eq!(pair.srv_write(b"X"), 1);
                            }
                            ReversePiggyReord::Fin => {
                                pair.srv_shutdown();
                            }
                        }
                        rev_sent = true;
                        rev_kind = Some(rk);
                    }
                    if let Some((a, _)) = pair.srv_tx(now) {
                        pending_ack = Some((a, pair.srv_snapshot().r_cep));
                    }
                }
                ActionL4Reord::DeliverPendingAck(opt_mode) => {
                    let (raw_pkt, rx_r_cep_at_emit) = pending_ack.take()?;
                    let ss = pair.srv_snapshot();
                    let pkt = match opt_mode {
                        PendingOptModeReord::Natural => raw_pkt,
                        PendingOptModeReord::StripOpt => {
                            strip_accecn_opt(pair.srv_ip(), &raw_pkt)
                        }
                        PendingOptModeReord::DelayedFullOpt => {
                            let full_opt = AccEcnOption::new(
                                AccEcnOrder::Order0,
                                3,
                                ss.r_e0b,
                                ss.r_ceb,
                                ss.r_e1b,
                            );
                            replace_accecn_opt(pair.srv_ip(), &raw_pkt, full_opt)
                        }
                    };
                    let cs_before = pair.cli_snapshot();
                    let seg = wire::parse(pair.srv_ip(), &pkt).unwrap();
                    let advancing = seq_after(seg.header.acknowledgment, cs_before.snd_una);
                    let ack_ge_una = seq_at_or_after(seg.header.acknowledgment, cs_before.snd_una);
                    let is_reordered_same_ack =
                        !advancing && ack_ge_una && rx_r_cep_at_emit < cs_before.s_cep;
                    let is_delayed_eceb_reconcile = opt_mode == PendingOptModeReord::DelayedFullOpt
                        && seg.options.accecn.and_then(|o| o.eceb()).is_some_and(|v| {
                            u24_forward_delta(v, cs_before.s_ceb).is_some_and(|d| d > 0)
                        })
                        && cs_before.s_cep > cs_before.s_cep_at_ceb;

                    pair.cli_rx(now, 0, &pkt);
                    let got = pair.cli_read_all();
                    if !rev_data_delivered && !seg.payload.is_empty() {
                        assert_eq!(got, b"X");
                        rev_data_delivered = true;
                    }
                    let cs_after = pair.cli_snapshot();

                    if is_reordered_same_ack && cs_after.s_cep > cs_before.s_cep {
                        bug8_violated = true;
                    }
                    if is_delayed_eceb_reconcile {
                        if cs_after.s_cep > 5 + total_ce_marks
                            || (ss.r_cep == cs_before.s_cep
                                && (cs_after.s_cep > cs_before.s_cep
                                    || cs_after.cwnd < cs_before.cwnd))
                        {
                            bug10_violated = true;
                        } else if cs_after.s_cep == 5 + total_ce_marks
                            && cs_after.s_cep_at_ceb == cs_after.s_cep
                        {
                            saw_delayed_eceb_reconciled = true;
                            if retx_s0_done {
                                saw_round7_10_not_ect_retx_delayed_eceb = true;
                            }
                        }
                    }
                    if total_ce_marks == 0
                        && advancing
                        && seg.options.accecn.is_none()
                        && seq_at_or_after(cs_after.snd_una, base_seq.wrapping_add(2000))
                        && retx_s0_done
                        && cs_after.s_cep == 5
                    {
                        saw_clean_ooo_gap_fill = true;
                        if cs_after.mss == SHRUNK_MSS {
                            saw_clean_ooo_with_mss_shrink = true;
                        }
                    }
                }
                ActionL4Reord::QueuePendingAck => {
                    let p = pending_ack.take()?;
                    queued_ack = Some(p);
                }
                ActionL4Reord::DropPendingAck => {
                    let _ = pending_ack.take()?;
                }
                ActionL4Reord::DeliverCeCtrl => {
                    let (cp, sp) = pair.cli_ports();
                    let cs = pair.cli_snapshot();
                    let mut h = Header {
                        source_port: cp,
                        destination_port: sp,
                        sequence: cs.snd_nxt,
                        acknowledgment: cs.rcv_nxt,
                        flags: ACK,
                        ae: false,
                        window: 65_535,
                        urgent_pointer: 0,
                    };
                    h.set_ace((cs.r_cep & 7) as u8);
                    let pure_ack = encode_raw(pair.cli_ip(), h, &Options::default(), &[]);
                    for k in 0..3u64 {
                        pair.srv_rx(now + k, 3, &pure_ack);
                    }
                    now += 3;
                    total_ce_marks += 3;
                    ce_ctrl_count = ce_ctrl_count.saturating_add(3);
                    if let Some((aoa, _)) = pair.srv_tx(now) {
                        pair.cli_rx(now + 1, 0, &aoa);
                    }
                }
                ActionL4Reord::DeliverQueuedAck | ActionL4Reord::DupDeliverQueuedAck => {
                    let (pkt, rx_r_cep_at_emit) = if act == ActionL4Reord::DeliverQueuedAck {
                        queued_ack.take()?
                    } else {
                        dup_queued_done = true;
                        queued_ack.clone()?
                    };
                    let cs_before = pair.cli_snapshot();
                    let seg = wire::parse(pair.srv_ip(), &pkt).unwrap();
                    let advancing = seq_after(seg.header.acknowledgment, cs_before.snd_una);
                    let ack_ge_una = seq_at_or_after(seg.header.acknowledgment, cs_before.snd_una);
                    let is_reordered_same_ack =
                        !advancing && ack_ge_una && rx_r_cep_at_emit < cs_before.s_cep;
                    let is_ee0b_only = seg
                        .options
                        .accecn
                        .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none());
                    let has_fin = (seg.header.flags & wire::FIN) != 0;

                    pair.cli_rx(now, 0, &pkt);
                    let got = pair.cli_read_all();
                    if !rev_data_delivered && !seg.payload.is_empty() {
                        assert_eq!(got, b"X");
                        rev_data_delivered = true;
                    }
                    let cs_after = pair.cli_snapshot();
                    if has_fin {
                        assert_eq!(cs_after.state, State::CloseWait);
                    }

                    if is_reordered_same_ack {
                        if cs_after.s_cep > cs_before.s_cep {
                            bug8_violated = true;
                        } else {
                            if is_ee0b_only && seg.payload.is_empty() && !has_fin {
                                saw_reordered_dup_ack_ignored = true;
                            }
                            if !seg.payload.is_empty() {
                                saw_reordered_reverse_payload_ignored = true;
                            }
                            if has_fin {
                                saw_reordered_reverse_fin_ignored = true;
                            }
                        }
                    }
                }
                ActionL4Reord::DeliverDelayedFullAck => {
                    delayed_full_done = true;
                    let ss = pair.srv_snapshot();
                    let cs_before = pair.cli_snapshot();
                    let (sp, cp) = pair.srv_ports();
                    let mut h = Header {
                        source_port: sp,
                        destination_port: cp,
                        sequence: ss.snd_nxt,
                        acknowledgment: ss.rcv_nxt,
                        flags: ACK,
                        ae: false,
                        window: 65_535,
                        urgent_pointer: 0,
                    };
                    h.set_ace((ss.r_cep & 7) as u8);
                    let opt = AccEcnOption::new(
                        AccEcnOrder::Order0,
                        3,
                        ss.r_e0b,
                        ss.r_ceb,
                        ss.r_e1b,
                    );
                    let pkt = encode_raw(
                        pair.srv_ip(),
                        h,
                        &Options { accecn: opt, ..Options::default() },
                        &[],
                    );
                    let is_delayed_eceb_reconcile = opt
                        .and_then(|o| o.eceb())
                        .is_some_and(|v| u24_forward_delta(v, cs_before.s_ceb).is_some_and(|d| d > 0))
                        && cs_before.s_cep > cs_before.s_cep_at_ceb;
                    pair.cli_rx(now, 0, &pkt);
                    let cs_after = pair.cli_snapshot();
                    if is_delayed_eceb_reconcile {
                        if cs_after.s_cep > 5 + total_ce_marks
                            || (ss.r_cep == cs_before.s_cep
                                && (cs_after.s_cep > cs_before.s_cep
                                    || cs_after.cwnd < cs_before.cwnd))
                        {
                            bug10_violated = true;
                        } else if cs_after.s_cep == 5 + total_ce_marks
                            && cs_after.s_cep_at_ceb == cs_after.s_cep
                        {
                            saw_delayed_eceb_reconciled = true;
                            if retx_s0_done {
                                saw_round7_10_not_ect_retx_delayed_eceb = true;
                            }
                        }
                    }
                }
                ActionL4Reord::SackDeliverEight { with_ce } => {
                    for (i, s) in segs.iter().enumerate().skip(1) {
                        let tc = if with_ce && i == 8 { 3 } else { 2 };
                        if tc == 3 {
                            total_ce_marks += 1;
                        }
                        pair.srv_rx(now, tc, s);
                        let (a, _) = pair.srv_tx(now)?;
                        if with_ce && i == 7 {
                            queued_ack = Some((a.clone(), pair.srv_snapshot().r_cep));
                        }
                        let wire_ack = if with_ce {
                            a
                        } else {
                            strip_accecn_opt(pair.srv_ip(), &a)
                        };
                        pair.cli_rx(now + 1, 0, &wire_ack);
                        now += 2;
                    }
                    assert_eq!(pair.cli_snapshot().sacked_bytes, 8000);
                    sub_stage = 1;
                }
                ActionL4Reord::RtoClearScoreboard => {
                    let rto = pair.cli_next_deadline()?;
                    now = rto.max(now + 1);
                    pair.cli_timeout(now);
                    assert_eq!(pair.cli_snapshot().sacked_bytes, 0);
                    let (retx, ecn) = pair.cli_tx(now)?;
                    assert_eq!(ecn, 0);
                    retx0 = Some(retx);
                    retx_s0_done = true;
                    sub_stage = 2;
                }
                ActionL4Reord::PostRtoReorderedSack => {
                    let (pkt, rx_r_cep_at_emit) = queued_ack.take()?;
                    let cs_before = pair.cli_snapshot();
                    pair.cli_rx(now, 0, &pkt);
                    let cs_after = pair.cli_snapshot();
                    if rx_r_cep_at_emit < cs_before.s_cep {
                        if cs_after.s_cep > cs_before.s_cep || cs_after.ecn_paused {
                            bug8_violated = true;
                        } else {
                            saw_post_rto_reordered_sack_ignored = true;
                        }
                    }
                }
                ActionL4Reord::PostRtoCumAck { s0_ce } => {
                    if s0_ce {
                        total_ce_marks += 1;
                        pair.srv_rx(now, 3, &segs[0]);
                    } else {
                        pair.srv_rx(now, 0, retx0.as_deref()?);
                    }
                    let _ = pair.srv_read_all();
                    let (cum_ack, _) = pair.srv_tx(now)?;
                    let optless = strip_accecn_opt(pair.srv_ip(), &cum_ack);
                    let cs_before = pair.cli_snapshot();
                    pair.cli_rx(now + 1, 0, &optless);
                    let cs_after = pair.cli_snapshot();
                    if total_ce_marks == 0
                        && cs_after.s_cep == 5
                        && !cs_after.ecn_paused
                        && cs_after.cwnd >= 2000
                    {
                        saw_rto_8_sacked_clean_ok = true;
                    }
                    if s0_ce {
                        if cs_after.s_cep != cs_before.s_cep + 1 {
                            bug10_violated = true;
                        } else {
                            saw_rto_s0_ce_counted_once = true;
                        }
                    }
                    sub_stage = 3;
                }
                ActionL4Reord::InitTsBaseline => {
                    assert_eq!(pair.cli_write(&vec![0x22; 500]), 500);
                    let (d0, ecn0) = pair.cli_tx(now)?;
                    assert_eq!(ecn0, 2);
                    pair.srv_rx(now + 1, 2, &d0);
                    let _ = pair.srv_read_all();
                    let (a0, _) = pair.srv_tx(now + 1)?;
                    let ts0 = wire::parse(pair.srv_ip(), &a0)
                        .unwrap()
                        .options
                        .timestamps
                        .unwrap()
                        .0;
                    baseline_ts_ack = Some((a0.clone(), ts0));
                    pair.cli_rx(now + 2, 0, &a0);
                    now += 2;
                    sub_stage = 1;
                }
                ActionL4Reord::StaleDupTsAck => {
                    let (base_pkt, ts0) = baseline_ts_ack.as_ref()?;
                    let seg = wire::parse(pair.srv_ip(), base_pkt).unwrap();
                    let mut h = seg.header;
                    h.set_ace(6);
                    let mut opts = seg.options;
                    opts.accecn = None;
                    let (_, tsecr) = opts.timestamps.unwrap();
                    opts.timestamps = Some((ts0.wrapping_sub(1), tsecr));
                    let stale = encode_raw(pair.srv_ip(), h, &opts, &[]);
                    let cs_before = pair.cli_snapshot();
                    pair.cli_rx(now + 2, 0, &stale);
                    let cs_after = pair.cli_snapshot();
                    if cs_after.s_cep != cs_before.s_cep || cs_after.cwnd != cs_before.cwnd {
                        bug8_violated = true;
                    } else {
                        saw_stale_dup_ts_ignored = true;
                    }
                    sub_stage = 2;
                }
                ActionL4Reord::IdleTsWrapAdvancingCe { call_timeout } => {
                    let (_, ts0) = baseline_ts_ack.as_ref()?;
                    // Idle for 2,200 seconds (> 2147s PAWS expiry; server's us TSval wraps > 2^31!).
                    now = now.saturating_add(2_200_000_000);
                    if call_timeout {
                        pair.cli_timeout(now);
                        pair.srv_timeout(now);
                    }
                    assert_eq!(pair.cli_write(&vec![0x33; 500]), 500);
                    let (d1, ecn1) = pair.cli_tx(now)?;
                    assert_eq!(ecn1, 2);
                    pair.srv_rx(now + 1, 3, &d1);
                    total_ce_marks += 1;
                    let _ = pair.srv_read_all();
                    let (a1, _) = pair.srv_tx(now + 1)?;
                    let ts1 = wire::parse(pair.srv_ip(), &a1)
                        .unwrap()
                        .options
                        .timestamps
                        .unwrap()
                        .0;
                    assert!(
                        ts1.wrapping_sub(*ts0) >= (1u32 << 31),
                        "expected real server us TSval to wrap > 2^31"
                    );
                    let cwnd_before = pair.cli_snapshot().cwnd;
                    pair.cli_rx(now + 2, 0, &a1);
                    let cs_after = pair.cli_snapshot();
                    if cs_after.s_cep != 6 || cs_after.cwnd >= cwnd_before {
                        advancing_ce_dropped = true;
                    } else {
                        saw_idle_tsval_wrap_ce_ok = true;
                    }
                    sub_stage = 2;
                }
                ActionL4Reord::U24OptionlessGapAdvancingCe => {
                    let chunk = vec![0x42u8; 60_000];
                    for _ in 0..150u32 {
                        assert_eq!(pair.cli_write(&chunk), 60_000);
                        let (d, ecn) = pair.cli_tx_cap(now, 65_000)?;
                        assert_eq!(ecn, 2);
                        pair.srv_rx(now + 1, 2, &d);
                        let _ = pair.srv_read_all();
                        let (a, _) = pair.srv_tx(now + 1)?;
                        let optless = strip_accecn_opt(pair.srv_ip(), &a);
                        pair.cli_rx(now + 2, 0, &optless);
                        now += 4;
                    }
                    // Advancing CE ACK after 9,000,000B (> 2^23) optionless stretch:
                    assert_eq!(pair.cli_write(&chunk), 60_000);
                    let (d_ce, ecn) = pair.cli_tx_cap(now, 65_000)?;
                    assert_eq!(ecn, 2);
                    pair.srv_rx(now + 1, 3, &d_ce);
                    total_ce_marks += 1;
                    let _ = pair.srv_read_all();
                    let (a_ce, _) = pair.srv_tx(now + 1)?;
                    let cwnd_before = pair.cli_snapshot().cwnd;
                    pair.cli_rx(now + 2, 0, &a_ce);
                    let cs_mid = pair.cli_snapshot();
                    if cs_mid.s_cep != 6 || cs_mid.cwnd >= cwnd_before {
                        advancing_ce_dropped = true;
                    } else {
                        // Clean 60,000B follow-up with natural 1-field EE0B MUST NOT fabricate +8!
                        now += 4;
                        assert_eq!(pair.cli_write(&chunk), 60_000);
                        let (d_ok, _) = pair.cli_tx_cap(now, 65_000)?;
                        pair.srv_rx(now + 1, 2, &d_ok);
                        let _ = pair.srv_read_all();
                        let (a_ok, _) = pair.srv_tx(now + 1)?;
                        pair.cli_rx(now + 2, 0, &a_ok);
                        if pair.cli_snapshot().s_cep != 6 {
                            bug10_violated = true;
                        } else {
                            saw_u24_gap_ce_ok = true;
                        }
                    }
                    sub_stage = 2;
                }
                ActionL4Reord::U24OptionlessGapCleanEightEe0b { gap_segs } => {
                    let chunk = vec![0x42u8; 60_000];
                    for _ in 0..gap_segs {
                        assert_eq!(pair.cli_write(&chunk), 60_000);
                        let (d, ecn) = pair.cli_tx_cap(now, 65_000)?;
                        assert_eq!(ecn, 2);
                        pair.srv_rx(now + 1, 2, &d);
                        let _ = pair.srv_read_all();
                        let (a, _) = pair.srv_tx(now + 1)?;
                        let optless = strip_accecn_opt(pair.srv_ip(), &a);
                        pair.cli_rx(now + 2, 0, &optless);
                        now += 4;
                    }
                    // Send 8x60,000B clean in ONE flight, receive natural 1-field EE0B ACK!
                    let burst = vec![0x55u8; 8 * 60_000];
                    assert_eq!(pair.cli_write(&burst), burst.len());
                    let mut last_ack = Vec::new();
                    let mut sent = 0u32;
                    while let Some((d, ecn)) = pair.cli_tx_cap(now, 65_000) {
                        assert_eq!(ecn, 2);
                        pair.srv_rx(now + 1, 2, &d);
                        let _ = pair.srv_read_all();
                        if let Some((a, _)) = pair.srv_tx(now + 1) {
                            last_ack = a;
                        }
                        sent += 1;
                        now += 2;
                    }
                    assert_eq!(sent, 8);
                    let seg = wire::parse(pair.srv_ip(), &last_ack).unwrap();
                    assert!(
                        seg.options
                            .accecn
                            .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none()),
                        "expected natural 1-field EE0B-only ACK after clean 8x60KB burst"
                    );
                    pair.cli_rx(now + 2, 0, &last_ack);
                    if pair.cli_snapshot().s_cep == 5 && !pair.cli_snapshot().ecn_response {
                        if gap_segs >= 280 {
                            saw_u24_gap_clean_8_ee0b_2_24 = true;
                        } else {
                            saw_u24_gap_clean_8_ee0b_2_23 = true;
                        }
                    }
                    sub_stage = 2;
                }
            }
            let cs_now = pair.cli_snapshot();
            if cs_now.s_cep < prev_s_cep || cs_now.s_cep < cs_now.s_cep_at_ceb {
                monotone_ok = false;
            }
            prev_s_cep = cs_now.s_cep;
        }

        let srv_ip = pair.srv_ip();
        Some(ObsL4Reord {
            mode,
            cli: pair.cli_snapshot().into(),
            srv: pair.srv_snapshot().into(),
            base_seq,
            rx_mask,
            retx_s0_done,
            rev_piggy,
            rev_sent,
            rev_kind,
            ce_ctrl_count,
            dup_queued_done,
            delayed_full_done,
            sub_stage,
            pending_ack: pending_ack
                .as_ref()
                .map(|(p, r)| wire_pkt_key(srv_ip, p, *r)),
            queued_ack: queued_ack
                .as_ref()
                .map(|(p, r)| wire_pkt_key(srv_ip, p, *r)),
            total_ce_marks,
            monotone_ok,
            bug8_violated,
            bug10_violated,
            advancing_ce_dropped,
            saw_clean_ooo_gap_fill,
            saw_clean_ooo_with_mss_shrink,
            saw_reordered_dup_ack_ignored,
            saw_reordered_reverse_payload_ignored,
            saw_reordered_reverse_fin_ignored,
            saw_delayed_eceb_reconciled,
            saw_round7_10_not_ect_retx_delayed_eceb,
            saw_rto_8_sacked_clean_ok,
            saw_rto_s0_ce_counted_once,
            saw_post_rto_reordered_sack_ignored,
            saw_stale_dup_ts_ignored,
            saw_idle_tsval_wrap_ce_ok,
            saw_u24_gap_ce_ok,
            saw_u24_gap_clean_8_ee0b_2_23,
            saw_u24_gap_clean_8_ee0b_2_24,
        })
    }
}

impl Model for ModelL4ReorderingAndDelayedEceb {
    type State = StateL4Reord;
    type Action = ActionL4Reord;

    fn init_states(&self) -> Vec<Self::State> {
        [
            ModeL4Reord::MixedOoo { sack: false },
            ModeL4Reord::MixedOoo { sack: true },
            ModeL4Reord::SackRtoCleanEight,
            ModeL4Reord::IdleTsWrap,
            ModeL4Reord::U24OptionlessGap,
        ]
        .into_iter()
        .map(|mode| StateL4Reord {
            obs: Self::replay(mode, &[]).unwrap(),
            trace: Vec::new(),
        })
        .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.trace.len() >= self.max_steps {
            return;
        }
        let obs = &state.obs;
        let last_step = state.trace.len() + 1 >= self.max_steps;
        match obs.mode {
            ModeL4Reord::MixedOoo { .. } => {
                if let Some(pending) = obs.pending_ack {
                    actions.push(ActionL4Reord::DeliverPendingAck(
                        PendingOptModeReord::Natural,
                    ));
                    if pending.opt.is_some() {
                        actions.push(ActionL4Reord::DeliverPendingAck(
                            PendingOptModeReord::StripOpt,
                        ));
                    }
                    let has_eceb_already = pending.opt.is_some_and(|(_, fields, _, _, _)| fields >= 2);
                    if obs.cli.s_cep > obs.cli.s_cep_at_ceb
                        && obs.srv.r_ceb != obs.cli.s_ceb
                        && !has_eceb_already
                    {
                        actions.push(ActionL4Reord::DeliverPendingAck(
                            PendingOptModeReord::DelayedFullOpt,
                        ));
                    }
                    if obs.queued_ack.is_none() && !last_step {
                        actions.push(ActionL4Reord::QueuePendingAck);
                    }
                    if !last_step {
                        actions.push(ActionL4Reord::DropPendingAck);
                    }
                    return;
                }

                // Focused reverse-payload / reverse-FIN same-ACK reordering slice.
                if obs.rev_piggy.is_some() {
                    actions.push(ActionL4Reord::DeliverSeg {
                        idx: 0,
                        ecn: SegMarkReord::Ect0,
                    });
                    return;
                }
                if obs.rev_sent {
                    if (obs.rx_mask & (1u8 << 2)) == 0 && !last_step {
                        actions.push(ActionL4Reord::DeliverSeg {
                            idx: 2,
                            ecn: SegMarkReord::Ce,
                        });
                    }
                    if obs.queued_ack.is_some() {
                        actions.push(ActionL4Reord::DeliverQueuedAck);
                    }
                    return;
                }

                if obs.rx_mask == 0
                    && !obs.retx_s0_done
                    && obs.cli.mss == INIT_MSS
                    && obs.queued_ack.is_none()
                    && !last_step
                {
                    actions.push(ActionL4Reord::ArmReverse(ReversePiggyReord::Data));
                    actions.push(ActionL4Reord::ArmReverse(ReversePiggyReord::Fin));
                }
                if !obs.retx_s0_done
                    && obs.cli.snd_una == obs.base_seq
                    && obs.cli.mss == INIT_MSS
                    && !last_step
                {
                    actions.push(ActionL4Reord::RetxS0NotEct);
                }
                if obs.cli.mss == INIT_MSS
                    && obs.cli.snd_una != obs.cli.snd_nxt
                    && (obs.rx_mask != 0 || obs.retx_s0_done)
                    && !last_step
                {
                    actions.push(ActionL4Reord::ShrinkMss);
                }
                for idx in 0..3u8 {
                    if (obs.rx_mask & (1u8 << idx)) != 0 {
                        continue;
                    }
                    let ecn_choices: &[SegMarkReord] = if idx == 0 && obs.retx_s0_done {
                        &[SegMarkReord::NotEct, SegMarkReord::Ect0]
                    } else {
                        &[SegMarkReord::Ect0, SegMarkReord::Ce]
                    };
                    for &ecn in ecn_choices {
                        actions.push(ActionL4Reord::DeliverSeg { idx, ecn });
                    }
                }
                if obs.queued_ack.is_some() {
                    actions.push(ActionL4Reord::DeliverQueuedAck);
                    if !obs.dup_queued_done && !last_step {
                        actions.push(ActionL4Reord::DupDeliverQueuedAck);
                    }
                    if obs.rx_mask != 0 && obs.total_ce_marks == 0 && obs.ce_ctrl_count == 0 && !last_step {
                        actions.push(ActionL4Reord::DeliverCeCtrl);
                    }
                }
                if obs.cli.s_cep > obs.cli.s_cep_at_ceb
                    && obs.srv.r_ceb != obs.cli.s_ceb
                    && obs.cli.sacked_bytes == 0
                    && !obs.cli.has_sack_blocks
                    && obs.rx_mask != 0
                    && !obs.delayed_full_done
                {
                    actions.push(ActionL4Reord::DeliverDelayedFullAck);
                }
            }
            ModeL4Reord::SackRtoCleanEight => match obs.sub_stage {
                0 => {
                    actions.push(ActionL4Reord::SackDeliverEight { with_ce: false });
                    actions.push(ActionL4Reord::SackDeliverEight { with_ce: true });
                }
                1 => actions.push(ActionL4Reord::RtoClearScoreboard),
                2 => {
                    if obs.queued_ack.is_some() {
                        actions.push(ActionL4Reord::PostRtoReorderedSack);
                    }
                    actions.push(ActionL4Reord::PostRtoCumAck { s0_ce: false });
                    actions.push(ActionL4Reord::PostRtoCumAck { s0_ce: true });
                }
                _ => {}
            },
            ModeL4Reord::IdleTsWrap => match obs.sub_stage {
                0 => actions.push(ActionL4Reord::InitTsBaseline),
                1 => {
                    actions.push(ActionL4Reord::StaleDupTsAck);
                    actions.push(ActionL4Reord::IdleTsWrapAdvancingCe { call_timeout: false });
                    actions.push(ActionL4Reord::IdleTsWrapAdvancingCe { call_timeout: true });
                }
                _ => {}
            },
            ModeL4Reord::U24OptionlessGap => {
                if obs.sub_stage == 0 {
                    actions.push(ActionL4Reord::U24OptionlessGapAdvancingCe);
                    actions.push(ActionL4Reord::U24OptionlessGapCleanEightEe0b { gap_segs: 150 });
                    actions.push(ActionL4Reord::U24OptionlessGapCleanEightEe0b { gap_segs: 280 });
                }
            }
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = state.trace.clone();
        trace.push(action);
        let obs = Self::replay(state.obs.mode, &trace)?;
        Some(StateL4Reord { obs, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("no_phantom_ce_on_clean_traffic", |_, st: &StateL4Reord| {
                let clean_only_ok = st.obs.total_ce_marks != 0
                    || (st.obs.cli.s_cep == 5 && !st.obs.cli.ecn_response);
                clean_only_ok && st.obs.cli.s_cep <= st.obs.srv.r_cep
            }),
            Property::always(
                "reordered_dup_ack_never_inflates_s_cep",
                |_, st: &StateL4Reord| !st.obs.bug8_violated,
            ),
            Property::always(
                "delayed_eceb_never_double_counts_ce",
                |_, st: &StateL4Reord| !st.obs.bug10_violated,
            ),
            Property::always(
                "advancing_ack_ce_never_dropped",
                |_, st: &StateL4Reord| !st.obs.advancing_ce_dropped,
            ),
            Property::always(
                "s_cep_monotone_and_ge_s_cep_at_ceb",
                |_, st: &StateL4Reord| st.obs.monotone_ok && st.obs.cli.s_cep >= st.obs.cli.s_cep_at_ceb,
            ),
            Property::sometimes("witness_clean_ooo_gap_fill", |_, st: &StateL4Reord| {
                st.obs.saw_clean_ooo_gap_fill
            }),
            Property::sometimes("witness_clean_ooo_with_mss_shrink", |_, st: &StateL4Reord| {
                st.obs.saw_clean_ooo_with_mss_shrink
            }),
            Property::sometimes("witness_reordered_dup_ack_ignored", |_, st: &StateL4Reord| {
                st.obs.saw_reordered_dup_ack_ignored
            }),
            Property::sometimes(
                "witness_reordered_reverse_payload_ignored",
                |_, st: &StateL4Reord| st.obs.saw_reordered_reverse_payload_ignored,
            ),
            Property::sometimes(
                "witness_reordered_reverse_fin_ignored",
                |_, st: &StateL4Reord| st.obs.saw_reordered_reverse_fin_ignored,
            ),
            Property::sometimes(
                "witness_delayed_eceb_reconciled_no_phantom_wrap",
                |_, st: &StateL4Reord| st.obs.saw_delayed_eceb_reconciled,
            ),
            Property::sometimes(
                "witness_round7_10_not_ect_retx_delayed_eceb",
                |_, st: &StateL4Reord| st.obs.saw_round7_10_not_ect_retx_delayed_eceb,
            ),
            Property::sometimes(
                "witness_r8_8_rto_8_sacked_clean_no_phantom_wrap",
                |_, st: &StateL4Reord| st.obs.saw_rto_8_sacked_clean_ok,
            ),
            Property::sometimes(
                "witness_rto_s0_ce_counted_once",
                |_, st: &StateL4Reord| st.obs.saw_rto_s0_ce_counted_once,
            ),
            Property::sometimes(
                "witness_post_rto_reordered_sack_ignored",
                |_, st: &StateL4Reord| st.obs.saw_post_rto_reordered_sack_ignored,
            ),
            Property::sometimes("witness_stale_dup_ts_ignored", |_, st: &StateL4Reord| {
                st.obs.saw_stale_dup_ts_ignored
            }),
            Property::sometimes(
                "witness_r8_10_idle_tsval_wrap_ce_delivered",
                |_, st: &StateL4Reord| st.obs.saw_idle_tsval_wrap_ce_ok,
            ),
            Property::sometimes(
                "witness_r8_10_u24_gap_ce_delivered_and_resynced",
                |_, st: &StateL4Reord| st.obs.saw_u24_gap_ce_ok,
            ),
            Property::sometimes(
                "witness_u24_gap_clean_8_ee0b_cross_2_23",
                |_, st: &StateL4Reord| st.obs.saw_u24_gap_clean_8_ee0b_2_23,
            ),
            Property::sometimes(
                "witness_u24_gap_clean_8_ee0b_cross_2_24",
                |_, st: &StateL4Reord| st.obs.saw_u24_gap_clean_8_ee0b_2_24,
            ),
        ]
    }
}

/// L4 BFS 1 (`stateright::Model` Replay-BFS over real paired `Connection`s):
/// Mixed-size OOO delivery, SACK on/off, Not-ECT RTO retx, real `lower_mss(800)` shrink,
/// reverse-payload & reverse-FIN reordered same-ACKs, RTO scoreboard clear over 8 SACKed
/// segments, idle microsecond `TSval` wrap (`> 2^31`), `> 2^23` & `> 2^24` optionless stretches,
/// and delayed full-option `ECEB` reconciliation.
#[test]
fn stateright_l4_reordering_clean_ooo_rto_tswrap_and_delayed_eceb() {
    let checker = ModelL4ReorderingAndDelayedEceb { max_steps: 6 }
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS 1 (Reordering / Clean OOO / MSS Shrink / Reverse Data+FIN / SACK+RTO / Idle TS+u24 Real-Connection Replay-BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS 1", |st| {
        format!(
            "mode={:?} cli.s_cep={} cli.s_cep_at_ceb={} srv.r_cep={} mss={} cwnd={} rx_mask={:#x} ce={}",
            st.obs.mode,
            st.obs.cli.s_cep,
            st.obs.cli.s_cep_at_ceb,
            st.obs.srv.r_cep,
            st.obs.cli.mss,
            st.obs.cli.cwnd,
            st.obs.rx_mask,
            st.obs.total_ce_marks
        )
    });
}

// =============================================================================
// L4 BFS 2: Full-MSS 8x/9x CE Wrap Detection Across All Option Modes, Refuted
//           Conservative Wraps, Sub-MSS Wrap, and Multi-Round MSS-Shrink Explorer
//           (Real-Connection Replay-BFS)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum R1HistoryL4 {
    /// 1x1000B clean segment ACKed with natural 1-field `EE0B`.
    CleanEe0b,
    /// 1x1000B clean (`EE0B`) + 2x500B short CE segments + 1x1000B clean -> natural 1-field `EE0B`.
    TwoShortCe500,
    /// 1x1000B clean (`EE0B`) + 5x50B short CE segments ACKed optionless (`s_cep=10`).
    FiveTinyCe50,
    /// 1x1000B CE + 8x1000B clean ACKed optionless (conservative wrap `s_cep=14`),
    /// then 1x1000B clean with natural 1-field `EE0B` catch-up refuting the conservative wrap.
    PartialErrorConservativeWrap,
    /// Pipelined continuous flight (`flight_after == 1000 > 0`): `S0, S1, S2` in flight;
    /// `S1` delivered TWICE clean OOO (RFC 9293 acceptable duplicate) + `S0` clean -> cumulative
    /// ACK of `S0+S1` carries `EE0B += 3000` while `S2` remains in flight (`flight_after = 1000`).
    DupCleanInFlight,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum R2FeedbackModeL4 {
    Eceb,
    Ee0bOnly,
    Optionless,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum WrapScenarioL4 {
    FullMss8WithEceb,
    FullMss9WithEceb,
    FullMss8Plus1CleanEe0bOnly,
    DelayedEe0bAfterOptionlessCleanThen8Ce,
    MultiRoundRefutedOptionlessWrapThenReal8Ce,
    FullMss8Optionless,
    FullMss8CleanContrast,
    FullMss9CleanContrast,
    SubMssRow3PriorEceb,
    MultiRoundExplorer,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4Wrap {
    DeliverBurst,
    SendAndAckCleanFollowup,
    ShrinkMss,
    DupLastAck,
    MultiRoundSetup(R1HistoryL4),
    MultiRoundSetMss(u16),
    MultiRoundProbeEightCe(R2FeedbackModeL4),
    MultiRoundProbeEightCleanEe0b,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ObsL4Wrap {
    scenario: WrapScenarioL4,
    cli: ConnObs,
    srv: ConnObs,
    burst_delivered: bool,
    followup_done: bool,
    dup_last_done: bool,
    total_ce_marks: u64,
    expected_s_cep: u64,
    burst_cwnd_cut: bool,
    last_ack: Option<WirePktKey>,
    monotone_ok: bool,
    mr_stage: u8,
    mr_history: Option<R1HistoryL4>,
    mr_round2_violated: bool,
    mr_clean_contrast_violated: bool,
    had_conservative_optionless_wrap: bool,
    clean_ack_inflated_s_cep: bool,
    saw_mr_dup_clean_in_flight_8x_ce: bool,
    saw_mr_mss_shrink_500_8x_ce: bool,
}

#[derive(Clone, Debug)]
struct StateL4Wrap {
    obs: ObsL4Wrap,
    trace: Vec<ActionL4Wrap>,
}

impl PartialEq for StateL4Wrap {
    fn eq(&self, other: &Self) -> bool {
        self.obs == other.obs
    }
}

impl Eq for StateL4Wrap {}

impl Hash for StateL4Wrap {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.obs.hash(state);
    }
}

struct ModelL4EightCeWrap;

impl ModelL4EightCeWrap {
    fn send_and_rx_one(
        pair: &mut AccEcnPairHarness,
        now: &mut u64,
        len: usize,
        tc: u8,
        total_ce: &mut u64,
    ) -> Option<Vec<u8>> {
        let payload = vec![0x42u8; len];
        assert_eq!(pair.cli_write(&payload), len);
        let (pkt, ecn) = pair.cli_tx(*now)?;
        assert_eq!(ecn, 2);
        assert_eq!(wire::parse(pair.cli_ip(), &pkt).unwrap().payload.len(), len);
        if tc == 3 {
            *total_ce += 1;
        }
        pair.srv_rx(*now + 1, tc, &pkt);
        let _ = pair.srv_read_all();
        let ack = pair.srv_tx(*now + 1).map(|(a, _)| a);
        *now += 2;
        ack
    }

    fn replay(scenario: WrapScenarioL4, trace: &[ActionL4Wrap]) -> Option<ObsL4Wrap> {
        let sack = scenario != WrapScenarioL4::MultiRoundExplorer;
        let alg = if scenario == WrapScenarioL4::MultiRoundExplorer {
            CongestionAlgorithm::Cubic
        } else {
            CongestionAlgorithm::Reno
        };
        let cfg = ConnectionConfig {
            mss: INIT_MSS,
            sack,
            frto: false,
            tlp: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            congestion_algorithm: alg,
            cubic_hystart: false,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        let mut now = 5u64;

        // Drain client §3.2.3.2.1 first-data option for every scenario EXCEPT P1 #11 (which
        // specifically begins with an optionless 1xMSS clean ACK on the first data segment).
        if scenario != WrapScenarioL4::DelayedEe0bAfterOptionlessCleanThen8Ce {
            pair.cli_write(b"init");
            let (d0, _) = pair.cli_tx(now)?;
            pair.srv_rx(now + 1, 2, &d0);
            let _ = pair.srv_read_all();
            let (a0, _) = pair.srv_tx(now + 1)?;
            pair.cli_rx(now + 2, 0, &a0);
            now += 4;
        }
        // For MultiRoundExplorer, warm cwnd up cleanly in slow start to >= 24,000B so even
        // after a Round-1 ECN cut and MSS shrink (1000 -> 800 -> 500), Round 2 transmits
        // all 8 (or 9) full-MSS segments in a single flight without intermediate ACKs.
        // Under Cubic (RFC 9438 §4.6), cwnd only grows when a burst fills flight >= cwnd.
        if scenario == WrapScenarioL4::MultiRoundExplorer {
            for _round in 0..8 {
                let cwnd = pair.cli_snapshot().cwnd;
                if cwnd >= 24_000 {
                    break;
                }
                let burst = ((cwnd as usize).div_ceil(1000) * 1000).min(32_000);
                assert_eq!(pair.cli_write(&vec![0x42; burst]), burst);
                let mut pkts = Vec::new();
                while let Some((pkt, ecn)) = pair.cli_tx(now) {
                    assert_eq!(ecn, 2, "warm-up segment must be ECT(0)");
                    pkts.push(pkt);
                }
                assert!(!pkts.is_empty());
                for pkt in pkts {
                    pair.srv_rx(now + 1, 2, &pkt);
                    let _ = pair.srv_read_all();
                    let (ack, _) = pair.srv_tx(now + 1)?;
                    pair.cli_rx(now + 2, 0, &ack);
                    now += 3;
                }
                while let Some((pkt, ecn)) = pair.cli_tx(now) {
                    assert_eq!(ecn, 2);
                    pair.srv_rx(now + 1, 2, &pkt);
                    let _ = pair.srv_read_all();
                    let (ack, _) = pair.srv_tx(now + 1)?;
                    pair.cli_rx(now + 2, 0, &ack);
                    now += 3;
                }
            }
            let cs_warm = pair.cli_snapshot();
            assert!(
                cs_warm.cwnd >= 24_000 && cs_warm.snd_una == cs_warm.snd_nxt,
                "MultiRoundExplorer cwnd warm-up failed: cwnd={}, flight={}",
                cs_warm.cwnd,
                cs_warm.snd_nxt.wrapping_sub(cs_warm.snd_una),
            );
        }

        let mut burst_delivered = false;
        let mut followup_done = false;
        let mut dup_last_done = false;
        let mut total_ce_marks = 0u64;
        let mut expected_s_cep = 5u64;
        let mut burst_cwnd_cut = false;
        let mut last_ack: Option<(Vec<u8>, u64)> = None;
        let mut prev_s_cep = pair.cli_snapshot().s_cep;
        let mut monotone_ok = true;
        let mut mr_stage = 0u8;
        let mut mr_history: Option<R1HistoryL4> = None;
        let mut mr_inflight_seg: Option<Vec<u8>> = None;
        let mut mr_round2_violated = false;
        let mut mr_clean_contrast_violated = false;
        let mut had_conservative_optionless_wrap = false;
        let mut clean_ack_inflated_s_cep = false;
        let mut saw_mr_dup_clean_in_flight_8x_ce = false;
        let mut saw_mr_mss_shrink_500_8x_ce = false;

        for &act in trace {
            now += 2;
            match act {
                ActionL4Wrap::DeliverBurst => {
                    burst_delivered = true;
                    match scenario {
                        WrapScenarioL4::FullMss8WithEceb => {
                            let cwnd_before = pair.cli_snapshot().cwnd;
                            let mut a_last = Vec::new();
                            for _ in 0..8 {
                                if let Some(a) =
                                    Self::send_and_rx_one(&mut pair, &mut now, 1000, 3, &mut total_ce_marks)
                                {
                                    a_last = a;
                                }
                            }
                            let seg = wire::parse(pair.srv_ip(), &a_last).unwrap();
                            assert!(seg.options.accecn.and_then(|o| o.eceb()).is_some());
                            pair.cli_rx(now, 0, &a_last);
                            burst_cwnd_cut = pair.cli_snapshot().cwnd < cwnd_before;
                            expected_s_cep = 13;
                            last_ack = Some((a_last, pair.srv_snapshot().r_cep));
                        }
                        WrapScenarioL4::FullMss9WithEceb => {
                            let cwnd_before = pair.cli_snapshot().cwnd;
                            let mut a_last = Vec::new();
                            for _ in 0..9 {
                                if let Some(a) =
                                    Self::send_and_rx_one(&mut pair, &mut now, 1000, 3, &mut total_ce_marks)
                                {
                                    a_last = a;
                                }
                            }
                            let seg = wire::parse(pair.srv_ip(), &a_last).unwrap();
                            assert!(seg.options.accecn.and_then(|o| o.eceb()).is_some());
                            pair.cli_rx(now, 0, &a_last);
                            burst_cwnd_cut = pair.cli_snapshot().cwnd < cwnd_before;
                            expected_s_cep = 14;
                            last_ack = Some((a_last, pair.srv_snapshot().r_cep));
                        }
                        WrapScenarioL4::FullMss8Plus1CleanEe0bOnly => {
                            let cwnd_before = pair.cli_snapshot().cwnd;
                            for _ in 0..8 {
                                let _ = Self::send_and_rx_one(
                                    &mut pair,
                                    &mut now,
                                    1000,
                                    3,
                                    &mut total_ce_marks,
                                );
                            }
                            let a_last = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                1000,
                                2,
                                &mut total_ce_marks,
                            )?;
                            let seg = wire::parse(pair.srv_ip(), &a_last).unwrap();
                            assert!(
                                seg.options
                                    .accecn
                                    .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none())
                            );
                            pair.cli_rx(now, 0, &a_last);
                            burst_cwnd_cut = pair.cli_snapshot().cwnd < cwnd_before;
                            expected_s_cep = 13;
                            last_ack = Some((a_last, pair.srv_snapshot().r_cep));
                        }
                        WrapScenarioL4::DelayedEe0bAfterOptionlessCleanThen8Ce => {
                            // Round-8 P1 #11: initial 988B clean ACK stripped, then 8x1000B CE
                            // (intermediate ACKs dropped) + 1x1000B clean -> natural 1-field EE0B=1989!
                            let a0 = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                988,
                                2,
                                &mut total_ce_marks,
                            )?;
                            let a0_optless = strip_accecn_opt(pair.srv_ip(), &a0);
                            pair.cli_rx(now, 0, &a0_optless);
                            now += 2;
                            let cwnd_before = pair.cli_snapshot().cwnd;
                            for _ in 0..8 {
                                let _ = Self::send_and_rx_one(
                                    &mut pair,
                                    &mut now,
                                    1000,
                                    3,
                                    &mut total_ce_marks,
                                );
                            }
                            let a_last = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                1000,
                                2,
                                &mut total_ce_marks,
                            )?;
                            let seg = wire::parse(pair.srv_ip(), &a_last).unwrap();
                            assert_eq!(seg.options.accecn.and_then(|o| o.ee0b()), Some(1989));
                            assert_eq!(seg.options.accecn.and_then(|o| o.eceb()), None);
                            pair.cli_rx(now, 0, &a_last);
                            burst_cwnd_cut = pair.cli_snapshot().cwnd < cwnd_before;
                            expected_s_cep = 13;
                            last_ack = Some((a_last, pair.srv_snapshot().r_cep));
                        }
                        WrapScenarioL4::MultiRoundRefutedOptionlessWrapThenReal8Ce => {
                            had_conservative_optionless_wrap = true;
                            // Round-8 P2 #12: 2 rounds of conservative optionless +8 wraps
                            // (5 -> 13 -> 21), refuted by clean EE0B ACKs, then real 8x1000B CE
                            // with ECEB=8000 -> MUST advance 21 -> 29 and cut cwnd!
                            for round in 0..2u8 {
                                let mut a_last = Vec::new();
                                for _ in 0..8 {
                                    if let Some(a) = Self::send_and_rx_one(
                                        &mut pair,
                                        &mut now,
                                        1000,
                                        2,
                                        &mut total_ce_marks,
                                    ) {
                                        a_last = a;
                                    }
                                }
                                let optless = strip_accecn_opt(pair.srv_ip(), &a_last);
                                pair.cli_rx(now, 0, &optless);
                                now += 2;
                                if round == 0 {
                                    assert_eq!(pair.cli_snapshot().s_cep, 13);
                                    // Grow cwnd >= 8000 using optionless bursts of at most 7 segments.
                                    while pair.cli_snapshot().cwnd < 8000 {
                                        let burst = ((pair.cli_snapshot().cwnd / 1000) as usize).clamp(1, 7);
                                        let mut g_ack = Vec::new();
                                        for _ in 0..burst {
                                            if let Some(a) = Self::send_and_rx_one(
                                                &mut pair,
                                                &mut now,
                                                1000,
                                                2,
                                                &mut total_ce_marks,
                                            ) {
                                                g_ack = a;
                                            }
                                        }
                                        let optless_g = strip_accecn_opt(pair.srv_ip(), &g_ack);
                                        pair.cli_rx(now, 0, &optless_g);
                                        now += 2;
                                    }
                                }
                            }
                            assert_eq!(pair.cli_snapshot().s_cep, 21);
                            // Refute BOTH conservative wraps via clean natural EE0B ACKs while
                            // growing cwnd >= 8000 for the real 8x1000B CE burst.
                            let mut refuted_once = false;
                            while !refuted_once || pair.cli_snapshot().cwnd < 8000 {
                                let burst = ((pair.cli_snapshot().cwnd / 1000) as usize).clamp(1, 7);
                                let mut r_ack = Vec::new();
                                for _ in 0..burst {
                                    if let Some(a) = Self::send_and_rx_one(
                                        &mut pair,
                                        &mut now,
                                        1000,
                                        2,
                                        &mut total_ce_marks,
                                    ) {
                                        r_ack = a;
                                    }
                                }
                                let seg = wire::parse(pair.srv_ip(), &r_ack).unwrap();
                                assert!(
                                    seg.options
                                        .accecn
                                        .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none())
                                );
                                pair.cli_rx(now, 0, &r_ack);
                                refuted_once = true;
                                now += 2;
                            }
                            assert_eq!(pair.cli_snapshot().s_cep, 21);
                            let cwnd_before = pair.cli_snapshot().cwnd;
                            let mut ce_ack = Vec::new();
                            for _ in 0..8 {
                                if let Some(a) = Self::send_and_rx_one(
                                    &mut pair,
                                    &mut now,
                                    1000,
                                    3,
                                    &mut total_ce_marks,
                                ) {
                                    ce_ack = a;
                                }
                            }
                            let seg = wire::parse(pair.srv_ip(), &ce_ack).unwrap();
                            assert_eq!(seg.options.accecn.and_then(|o| o.eceb()), Some(8000));
                            pair.cli_rx(now, 0, &ce_ack);
                            burst_cwnd_cut = pair.cli_snapshot().cwnd < cwnd_before;
                            expected_s_cep = 29;
                            last_ack = Some((ce_ack, pair.srv_snapshot().r_cep));
                        }
                        WrapScenarioL4::FullMss8Optionless => {
                            let cwnd_before = pair.cli_snapshot().cwnd;
                            let mut a_last = Vec::new();
                            for _ in 0..8 {
                                if let Some(a) =
                                    Self::send_and_rx_one(&mut pair, &mut now, 1000, 3, &mut total_ce_marks)
                                {
                                    a_last = a;
                                }
                            }
                            let optless = strip_accecn_opt(pair.srv_ip(), &a_last);
                            pair.cli_rx(now, 0, &optless);
                            burst_cwnd_cut = pair.cli_snapshot().cwnd < cwnd_before;
                            expected_s_cep = 13;
                            last_ack = Some((optless, pair.srv_snapshot().r_cep));
                        }
                        WrapScenarioL4::FullMss8CleanContrast => {
                            let cwnd_before = pair.cli_snapshot().cwnd;
                            let mut a_last = Vec::new();
                            for _ in 0..8 {
                                if let Some(a) =
                                    Self::send_and_rx_one(&mut pair, &mut now, 1000, 2, &mut total_ce_marks)
                                {
                                    a_last = a;
                                }
                            }
                            pair.cli_rx(now, 0, &a_last);
                            burst_cwnd_cut = pair.cli_snapshot().cwnd < cwnd_before;
                            expected_s_cep = 5;
                            last_ack = Some((a_last, pair.srv_snapshot().r_cep));
                        }
                        WrapScenarioL4::FullMss9CleanContrast => {
                            let cwnd_before = pair.cli_snapshot().cwnd;
                            let mut a_last = Vec::new();
                            for _ in 0..9 {
                                if let Some(a) =
                                    Self::send_and_rx_one(&mut pair, &mut now, 1000, 2, &mut total_ce_marks)
                                {
                                    a_last = a;
                                }
                            }
                            pair.cli_rx(now, 0, &a_last);
                            burst_cwnd_cut = pair.cli_snapshot().cwnd < cwnd_before;
                            expected_s_cep = 5;
                            last_ack = Some((a_last, pair.srv_snapshot().r_cep));
                        }
                        WrapScenarioL4::SubMssRow3PriorEceb => {
                            let a1 = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                100,
                                3,
                                &mut total_ce_marks,
                            )?;
                            pair.cli_rx(now, 0, &a1);
                            assert_eq!(pair.cli_snapshot().s_cep, 6);
                            now += 2;
                            let cwnd_before = pair.cli_snapshot().cwnd;
                            let mut a2 = Vec::new();
                            for _ in 0..8 {
                                if let Some(a) =
                                    Self::send_and_rx_one(&mut pair, &mut now, 100, 3, &mut total_ce_marks)
                                {
                                    a2 = a;
                                }
                            }
                            let seg = wire::parse(pair.srv_ip(), &a2).unwrap();
                            assert_eq!(seg.options.accecn.and_then(|o| o.eceb()), Some(900));
                            pair.cli_rx(now, 0, &a2);
                            burst_cwnd_cut = pair.cli_snapshot().cwnd < cwnd_before;
                            expected_s_cep = 14;
                            last_ack = Some((a2, pair.srv_snapshot().r_cep));
                        }
                        WrapScenarioL4::MultiRoundExplorer => return None,
                    }
                }
                ActionL4Wrap::ShrinkMss => {
                    pair.cli_lower_mss(SHRUNK_MSS).ok()?;
                }
                ActionL4Wrap::SendAndAckCleanFollowup => {
                    followup_done = true;
                    let cs_before = pair.cli_snapshot();
                    let mss = usize::from(cs_before.mss);
                    let a = Self::send_and_rx_one(&mut pair, &mut now, mss, 2, &mut total_ce_marks)?;
                    pair.cli_rx(now, 0, &a);
                    let cs_after = pair.cli_snapshot();
                    if cs_after.s_cep > cs_before.s_cep || cs_after.cwnd < cs_before.cwnd {
                        clean_ack_inflated_s_cep = true;
                    }
                    last_ack = Some((a, pair.srv_snapshot().r_cep));
                }
                ActionL4Wrap::DupLastAck => {
                    dup_last_done = true;
                    let (a, _) = last_ack.clone()?;
                    let cs_before = pair.cli_snapshot();
                    pair.cli_rx(now, 0, &a);
                    let cs_after = pair.cli_snapshot();
                    if cs_after.s_cep > cs_before.s_cep || cs_after.cwnd < cs_before.cwnd {
                        clean_ack_inflated_s_cep = true;
                    }
                }
                ActionL4Wrap::MultiRoundSetup(hist) => {
                    mr_history = Some(hist);
                    mr_stage = 1;
                    match hist {
                        R1HistoryL4::CleanEe0b => {
                            let a = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                1000,
                                2,
                                &mut total_ce_marks,
                            )?;
                            pair.cli_rx(now, 0, &a);
                        }
                        R1HistoryL4::TwoShortCe500 => {
                            let a0 = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                1000,
                                2,
                                &mut total_ce_marks,
                            )?;
                            pair.cli_rx(now, 0, &a0);
                            now += 2;
                            let _ = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                500,
                                3,
                                &mut total_ce_marks,
                            );
                            let _ = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                500,
                                3,
                                &mut total_ce_marks,
                            );
                            let a1 = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                1000,
                                2,
                                &mut total_ce_marks,
                            )?;
                            let seg = wire::parse(pair.srv_ip(), &a1).unwrap();
                            assert!(
                                seg.options
                                    .accecn
                                    .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none())
                            );
                            pair.cli_rx(now, 0, &a1);
                        }
                        R1HistoryL4::FiveTinyCe50 => {
                            let a0 = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                1000,
                                2,
                                &mut total_ce_marks,
                            )?;
                            pair.cli_rx(now, 0, &a0);
                            now += 2;
                            let mut a1 = Vec::new();
                            for _ in 0..5 {
                                if let Some(a) = Self::send_and_rx_one(
                                    &mut pair,
                                    &mut now,
                                    50,
                                    3,
                                    &mut total_ce_marks,
                                ) {
                                    a1 = a;
                                }
                            }
                            let optless = strip_accecn_opt(pair.srv_ip(), &a1);
                            pair.cli_rx(now, 0, &optless);
                        }
                        R1HistoryL4::PartialErrorConservativeWrap => {
                            had_conservative_optionless_wrap = true;
                            let _ = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                1000,
                                3,
                                &mut total_ce_marks,
                            );
                            let mut a0 = Vec::new();
                            for _ in 0..8 {
                                if let Some(a) = Self::send_and_rx_one(
                                    &mut pair,
                                    &mut now,
                                    1000,
                                    2,
                                    &mut total_ce_marks,
                                ) {
                                    a0 = a;
                                }
                            }
                            let optless = strip_accecn_opt(pair.srv_ip(), &a0);
                            pair.cli_rx(now, 0, &optless);
                            now += 2;
                            let catchup = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                1000,
                                2,
                                &mut total_ce_marks,
                            )?;
                            let seg = wire::parse(pair.srv_ip(), &catchup).unwrap();
                            assert!(
                                seg.options
                                    .accecn
                                    .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none())
                            );
                            pair.cli_rx(now, 0, &catchup);
                        }
                        R1HistoryL4::DupCleanInFlight => {
                            // Send 3x1000B (S0, S1, S2): deliver S1 TWICE clean OOO (RFC 9293
                            // acceptable dup), then S0 clean -> ACK covers S0+S1 with EE0B += 3000
                            // while S2 (1000B) remains in flight (`flight_after == 1000 > 0`)!
                            assert_eq!(pair.cli_write(&vec![0x51; 3000]), 3000);
                            let (s0, _) = pair.cli_tx(now)?;
                            let (s1, _) = pair.cli_tx(now)?;
                            let (s2, _) = pair.cli_tx(now)?;
                            pair.srv_rx(now + 1, 2, &s1);
                            let _ = pair.srv_tx(now + 1);
                            pair.srv_rx(now + 2, 2, &s1);
                            let _ = pair.srv_tx(now + 2);
                            pair.srv_rx(now + 3, 2, &s0);
                            let _ = pair.srv_read_all();
                            let (ack0, _) = pair.srv_tx(now + 3)?;
                            pair.cli_rx(now + 4, 0, &ack0);
                            now += 5;
                            mr_inflight_seg = Some(s2);
                        }
                    }
                }
                ActionL4Wrap::MultiRoundSetMss(new_mss) => {
                    if new_mss < pair.cli_snapshot().mss {
                        pair.cli_lower_mss(new_mss).ok()?;
                    }
                    mr_stage = 2;
                }
                ActionL4Wrap::MultiRoundProbeEightCe(mode) => {
                    mr_stage = 3;
                    let cs_before = pair.cli_snapshot();
                    let srv_r_cep_before = pair.srv_snapshot().r_cep;
                    let mss = usize::from(cs_before.mss);
                    let mut ce_sent = 0usize;
                    let mut a_last = Vec::new();
                    if let Some(s_in_flight) = mr_inflight_seg.take() {
                        total_ce_marks += 1;
                        pair.srv_rx(now, 3, &s_in_flight);
                        let _ = pair.srv_read_all();
                        a_last = pair.srv_tx(now)?.0;
                        now += 2;
                        ce_sent = 1;
                    }
                    while ce_sent < 8 {
                        a_last = Self::send_and_rx_one(
                            &mut pair,
                            &mut now,
                            mss,
                            3,
                            &mut total_ce_marks,
                        )?;
                        ce_sent += 1;
                    }
                    assert_eq!(
                        pair.srv_snapshot().r_cep,
                        srv_r_cep_before + 8,
                        "expected all 8 full-MSS CE segments to reach server in one flight"
                    );
                    let wire_ack = match mode {
                        R2FeedbackModeL4::Eceb => {
                            let seg = wire::parse(pair.srv_ip(), &a_last).unwrap();
                            assert!(seg.options.accecn.and_then(|o| o.eceb()).is_some());
                            a_last
                        }
                        R2FeedbackModeL4::Ee0bOnly => {
                            let clean_ack = Self::send_and_rx_one(
                                &mut pair,
                                &mut now,
                                mss,
                                2,
                                &mut total_ce_marks,
                            )?;
                            let seg = wire::parse(pair.srv_ip(), &clean_ack).unwrap();
                            assert!(
                                seg.options
                                    .accecn
                                    .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none())
                            );
                            clean_ack
                        }
                        R2FeedbackModeL4::Optionless => strip_accecn_opt(pair.srv_ip(), &a_last),
                    };
                    pair.cli_rx(now, 0, &wire_ack);
                    let cs_after = pair.cli_snapshot();
                    if cs_after.s_cep < cs_before.s_cep + 8 || cs_after.cwnd >= cs_before.cwnd {
                        mr_round2_violated = true;
                    } else {
                        if mr_history == Some(R1HistoryL4::DupCleanInFlight) {
                            saw_mr_dup_clean_in_flight_8x_ce = true;
                        }
                        if cs_after.mss == 500 {
                            saw_mr_mss_shrink_500_8x_ce = true;
                        }
                    }
                }
                ActionL4Wrap::MultiRoundProbeEightCleanEe0b => {
                    mr_stage = 3;
                    let cs_before = pair.cli_snapshot();
                    let mss = usize::from(cs_before.mss);
                    let mut clean_sent = 0usize;
                    let mut a_last = Vec::new();
                    if let Some(s_in_flight) = mr_inflight_seg.take() {
                        pair.srv_rx(now, 2, &s_in_flight);
                        let _ = pair.srv_read_all();
                        a_last = pair.srv_tx(now)?.0;
                        now += 2;
                        clean_sent = 1;
                    }
                    while clean_sent < 8 {
                        a_last = Self::send_and_rx_one(
                            &mut pair,
                            &mut now,
                            mss,
                            2,
                            &mut total_ce_marks,
                        )?;
                        clean_sent += 1;
                    }
                    pair.cli_rx(now, 0, &a_last);
                    let cs_after = pair.cli_snapshot();
                    if cs_after.s_cep != cs_before.s_cep || cs_after.cwnd < cs_before.cwnd {
                        mr_clean_contrast_violated = true;
                    }
                    if cs_after.s_cep > cs_before.s_cep {
                        clean_ack_inflated_s_cep = true;
                    }
                }
            }
            let cs_now = pair.cli_snapshot();
            if cs_now.s_cep < prev_s_cep || cs_now.s_cep < cs_now.s_cep_at_ceb {
                monotone_ok = false;
            }
            prev_s_cep = cs_now.s_cep;
        }

        let srv_ip = pair.srv_ip();
        Some(ObsL4Wrap {
            scenario,
            cli: pair.cli_snapshot().into(),
            srv: pair.srv_snapshot().into(),
            burst_delivered,
            followup_done,
            dup_last_done,
            total_ce_marks,
            expected_s_cep,
            burst_cwnd_cut,
            last_ack: last_ack
                .as_ref()
                .map(|(p, r)| wire_pkt_key(srv_ip, p, *r)),
            monotone_ok,
            mr_stage,
            mr_history,
            mr_round2_violated,
            mr_clean_contrast_violated,
            had_conservative_optionless_wrap,
            clean_ack_inflated_s_cep,
            saw_mr_dup_clean_in_flight_8x_ce,
            saw_mr_mss_shrink_500_8x_ce,
        })
    }
}

impl Model for ModelL4EightCeWrap {
    type State = StateL4Wrap;
    type Action = ActionL4Wrap;

    fn init_states(&self) -> Vec<Self::State> {
        [
            WrapScenarioL4::FullMss8WithEceb,
            WrapScenarioL4::FullMss9WithEceb,
            WrapScenarioL4::FullMss8Plus1CleanEe0bOnly,
            WrapScenarioL4::DelayedEe0bAfterOptionlessCleanThen8Ce,
            WrapScenarioL4::MultiRoundRefutedOptionlessWrapThenReal8Ce,
            WrapScenarioL4::FullMss8Optionless,
            WrapScenarioL4::FullMss8CleanContrast,
            WrapScenarioL4::FullMss9CleanContrast,
            WrapScenarioL4::SubMssRow3PriorEceb,
            WrapScenarioL4::MultiRoundExplorer,
        ]
        .into_iter()
        .map(|scenario| StateL4Wrap {
            obs: Self::replay(scenario, &[]).unwrap(),
            trace: Vec::new(),
        })
        .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let obs = &state.obs;
        if obs.scenario == WrapScenarioL4::MultiRoundExplorer {
            match obs.mr_stage {
                0 => {
                    actions.push(ActionL4Wrap::MultiRoundSetup(R1HistoryL4::CleanEe0b));
                    actions.push(ActionL4Wrap::MultiRoundSetup(R1HistoryL4::TwoShortCe500));
                    actions.push(ActionL4Wrap::MultiRoundSetup(R1HistoryL4::FiveTinyCe50));
                    actions.push(ActionL4Wrap::MultiRoundSetup(
                        R1HistoryL4::PartialErrorConservativeWrap,
                    ));
                    actions.push(ActionL4Wrap::MultiRoundSetup(R1HistoryL4::DupCleanInFlight));
                }
                1 => {
                    actions.push(ActionL4Wrap::MultiRoundSetMss(1000));
                    if obs.mr_history != Some(R1HistoryL4::DupCleanInFlight) {
                        actions.push(ActionL4Wrap::MultiRoundSetMss(800));
                        actions.push(ActionL4Wrap::MultiRoundSetMss(500));
                    }
                }
                2 => {
                    actions.push(ActionL4Wrap::MultiRoundProbeEightCe(R2FeedbackModeL4::Eceb));
                    actions.push(ActionL4Wrap::MultiRoundProbeEightCe(
                        R2FeedbackModeL4::Ee0bOnly,
                    ));
                    actions.push(ActionL4Wrap::MultiRoundProbeEightCe(
                        R2FeedbackModeL4::Optionless,
                    ));
                    actions.push(ActionL4Wrap::MultiRoundProbeEightCleanEe0b);
                }
                _ => {}
            }
            return;
        }
        if state.trace.len() >= 4 {
            return;
        }
        if !obs.burst_delivered {
            actions.push(ActionL4Wrap::DeliverBurst);
            return;
        }
        if obs.cli.mss == INIT_MSS {
            actions.push(ActionL4Wrap::ShrinkMss);
        }
        if !obs.followup_done {
            actions.push(ActionL4Wrap::SendAndAckCleanFollowup);
        }
        if obs.last_ack.is_some() && !obs.dup_last_done {
            actions.push(ActionL4Wrap::DupLastAck);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = state.trace.clone();
        trace.push(action);
        let obs = Self::replay(state.obs.scenario, &trace)?;
        Some(StateL4Wrap { obs, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("full_mss_eight_ce_wrap_always_detected", |_, st: &StateL4Wrap| {
                if !st.obs.burst_delivered {
                    return true;
                }
                let cut_ok = if st.obs.expected_s_cep > 5 {
                    st.obs.burst_cwnd_cut
                } else {
                    !st.obs.burst_cwnd_cut && !st.obs.cli.ecn_response
                };
                st.obs.cli.s_cep == st.obs.expected_s_cep && cut_ok
            }),
            Property::always(
                "every_independent_8x_full_mss_ce_round_detected",
                |_, st: &StateL4Wrap| !st.obs.mr_round2_violated,
            ),
            Property::always(
                "clean_8x_ee0b_contrast_no_phantom_wrap",
                |_, st: &StateL4Wrap| !st.obs.mr_clean_contrast_violated,
            ),
            Property::always("no_phantom_ce_on_clean_traffic", |_, st: &StateL4Wrap| {
                let clean_only_ok = st.obs.total_ce_marks != 0
                    || st.obs.had_conservative_optionless_wrap
                    || (st.obs.cli.s_cep == 5 && !st.obs.cli.ecn_response);
                let no_ce_overcount = st.obs.had_conservative_optionless_wrap
                    || st.obs.cli.s_cep <= st.obs.srv.r_cep;
                clean_only_ok && !st.obs.clean_ack_inflated_s_cep && no_ce_overcount
            }),
            Property::always(
                "s_cep_monotone_and_ge_s_cep_at_ceb",
                |_, st: &StateL4Wrap| {
                    st.obs.monotone_ok && st.obs.cli.s_cep >= st.obs.cli.s_cep_at_ceb
                },
            ),
            Property::sometimes("witness_8_ce_wrap_detected_with_eceb", |_, st: &StateL4Wrap| {
                st.obs.scenario == WrapScenarioL4::FullMss8WithEceb
                    && st.obs.followup_done
                    && st.obs.cli.s_cep == 13
            }),
            Property::sometimes("witness_9_ce_wrap_detected_with_eceb", |_, st: &StateL4Wrap| {
                st.obs.scenario == WrapScenarioL4::FullMss9WithEceb
                    && st.obs.followup_done
                    && st.obs.cli.s_cep == 14
            }),
            Property::sometimes("witness_8_ce_wrap_detected_ee0b_only", |_, st: &StateL4Wrap| {
                st.obs.scenario == WrapScenarioL4::FullMss8Plus1CleanEe0bOnly
                    && st.obs.followup_done
                    && st.obs.cli.s_cep == 13
            }),
            Property::sometimes(
                "witness_r8_11_delayed_ee0b_after_optionless_clean_detects_8_ce",
                |_, st: &StateL4Wrap| {
                    st.obs.scenario == WrapScenarioL4::DelayedEe0bAfterOptionlessCleanThen8Ce
                        && st.obs.followup_done
                        && st.obs.cli.s_cep == 13
                },
            ),
            Property::sometimes(
                "witness_r8_12_multi_round_refuted_wrap_then_real_8_ce",
                |_, st: &StateL4Wrap| {
                    st.obs.scenario == WrapScenarioL4::MultiRoundRefutedOptionlessWrapThenReal8Ce
                        && st.obs.followup_done
                        && st.obs.cli.s_cep == 29
                },
            ),
            Property::sometimes("witness_8_ce_wrap_detected_optionless", |_, st: &StateL4Wrap| {
                st.obs.scenario == WrapScenarioL4::FullMss8Optionless
                    && st.obs.followup_done
                    && st.obs.cli.s_cep == 13
            }),
            Property::sometimes("witness_8_clean_contrast_no_phantom_ce", |_, st: &StateL4Wrap| {
                st.obs.scenario == WrapScenarioL4::FullMss8CleanContrast
                    && st.obs.followup_done
                    && st.obs.cli.s_cep == 5
            }),
            Property::sometimes("witness_9_clean_contrast_no_phantom_ce", |_, st: &StateL4Wrap| {
                st.obs.scenario == WrapScenarioL4::FullMss9CleanContrast
                    && st.obs.followup_done
                    && st.obs.cli.s_cep == 5
            }),
            Property::sometimes("witness_sub_mss_row3_prior_eceb_wrap", |_, st: &StateL4Wrap| {
                st.obs.scenario == WrapScenarioL4::SubMssRow3PriorEceb
                    && st.obs.followup_done
                    && st.obs.cli.s_cep == 14
            }),
            Property::sometimes(
                "witness_multi_round_dup_clean_in_flight_8x_ce",
                |_, st: &StateL4Wrap| st.obs.saw_mr_dup_clean_in_flight_8x_ce,
            ),
            Property::sometimes(
                "witness_multi_round_mss_shrink_500_8x_ce",
                |_, st: &StateL4Wrap| st.obs.saw_mr_mss_shrink_500_8x_ce,
            ),
        ]
    }
}

/// L4 BFS 2 (`stateright::Model` Replay-BFS over real paired `Connection`s):
/// 8x/9x CE wrap detection across all option modes (`ECEB`, `EE0B`-only, stripped options),
/// delayed `EE0B` after initial optionless clean ACK, multi-round refuted conservative wraps
/// followed by real 8xCE, clean 8x/9x contrasts, sub-MSS wrap, and multi-round MSS shrink.
#[test]
fn stateright_l4_eight_ce_wrap_all_option_modes() {
    let checker = ModelL4EightCeWrap
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS 2 (8x/9x CE Wrap All Option Modes + Multi-Round Explorer Real-Connection Replay-BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS 2", |st| {
        format!(
            "scenario={:?} hist={:?} mss={} cli.s_cep={} expected={} srv.r_cep={} cwnd={} cut={}",
            st.obs.scenario,
            st.obs.mr_history,
            st.obs.cli.mss,
            st.obs.cli.s_cep,
            st.obs.expected_s_cep,
            st.obs.srv.r_cep,
            st.obs.cli.cwnd,
            st.obs.burst_cwnd_cut
        )
    });
}

// =============================================================================
// L4 BFS 3: Passive Server `SynReceived` RFC 9768 §3.2.2.1 Table 4 Handshake,
//           All `synack_sent_ip_ecn` (NotEct/Ect1/Ect0/Ce) x All Wire `ACE`,
//           TFO Early CE w/ Lost 3rd-Leg ACK, Retries w/ In-Flight Data & TSval
//           (Real-Connection Replay-BFS)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum Table4OptShapeL4 {
    None,
    Clean3Field,
    TfoCe1000,
    EstTfo2FieldCe1000,
    TfoTwoShortCe200,
    TfoClean1000PlusCe1000,
    EstTfo2FieldCe3000,
    MiddleboxZeroed,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum TfoProfileL4T4 {
    ExhaustiveMatrix,
    TwoShortCe200,
    Clean1000PlusCe1000,
    DupSynAckLostAck3Order03Field,
    Three1000CeLostAck3,
    CeSynAck29BTwoFieldPlusEarlyCe,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct InitL4T4 {
    profile: TfoProfileL4T4,
    synack_sent_ip_ecn: u8,
    tfo_early_bytes: u32,
    with_ts: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4T4 {
    RecvThirdLegAck {
        wire_ace: u8,
        opt_shape: Table4OptShapeL4,
    },
    RecvDupThirdLegAck {
        inflight_data: bool,
        advancing_ts: bool,
        optionless_retry: bool,
    },
    SendAndRecvPostHsCleanAck,
    SendAndRecvPostHsCeAck,
    SendAndRecvPostHsCeFin,
    RecvInboundCeData,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ObsL4T4 {
    init: InitL4T4,
    srv: ConnObs,
    hs_done: bool,
    hs_wire_ace: Option<u8>,
    hs_opt_shape: Option<Table4OptShapeL4>,
    hs_cwnd_cut: bool,
    post_hs_acked: bool,
    fin_sent: bool,
    post_hs_tx_ecn: Option<u8>,
    expected_peer_r_cep: u64,
    inbound_ce_count: u64,
    monotone_ok: bool,
    p13_violated: bool,
    p15_retry_violated: bool,
    p15_two_short_violated: bool,
    tfo_valid_bleach_or_double_cut_violated: bool,
    tfo_new_ce_swallowed_violated: bool,
    saw_p13_lost_ack3_single_count: bool,
    saw_p15_retry_inflight_ts_ignored: bool,
    saw_p15_retry_optionless_ignored: bool,
    saw_p15_two_short_single_cut: bool,
    saw_tfo_new_ce_fin_signaled: bool,
    saw_tfo_three_ce_note1_fallback: bool,
}

#[derive(Clone, Debug)]
struct StateL4T4 {
    obs: ObsL4T4,
    trace: Vec<ActionL4T4>,
}

impl PartialEq for StateL4T4 {
    fn eq(&self, other: &Self) -> bool {
        self.obs == other.obs
    }
}

impl Eq for StateL4T4 {}

impl Hash for StateL4T4 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.obs.hash(state);
    }
}

struct ModelL4SynRcvdTable4Handshake;

impl ModelL4SynRcvdTable4Handshake {
    fn make_opt(shape: Table4OptShapeL4) -> Option<AccEcnOption> {
        match shape {
            Table4OptShapeL4::None => None,
            Table4OptShapeL4::Clean3Field => AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 0, 1),
            Table4OptShapeL4::TfoCe1000 => AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 1000, 1),
            Table4OptShapeL4::EstTfo2FieldCe1000 => {
                AccEcnOption::new(AccEcnOrder::Order0, 2, 1, 1000, 0)
            }
            Table4OptShapeL4::TfoTwoShortCe200 => {
                AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 200, 1)
            }
            Table4OptShapeL4::TfoClean1000PlusCe1000 => {
                AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 1000, 1)
            }
            Table4OptShapeL4::EstTfo2FieldCe3000 => {
                AccEcnOption::new(AccEcnOrder::Order0, 2, 1, 3000, 0)
            }
            Table4OptShapeL4::MiddleboxZeroed => AccEcnOption::new(AccEcnOrder::Order0, 3, 0, 0, 0),
        }
    }

    fn replay(init: InitL4T4, trace: &[ActionL4T4]) -> Option<ObsL4T4> {
        let has_tfo = init.tfo_early_bytes > 0;
        let cli_cfg = ConnectionConfig {
            timestamps: init.with_ts,
            sack: false,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            cubic_hystart: false,
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let srv_cfg = ConnectionConfig {
            fast_open_early_response: has_tfo,
            ..cli_cfg.clone()
        };
        let mut pair = AccEcnPairHarness::new(
            cli_cfg,
            srv_cfg,
            1000,
            5000,
            1,
            has_tfo.then_some(b"tfo-req"),
        );
        let (synack, _) = pair.srv_tx(2)?;
        let synack_tsval = wire::parse(pair.srv_ip(), &synack)
            .unwrap()
            .options
            .timestamps
            .map_or(0, |(v, _)| v);
        pair.srv_set_synack_sent_ip_ecn(init.synack_sent_ip_ecn);

        let mut now = 4u64;
        // Transmit real early TFO server segments while passive Server is in `State::SynReceived`.
        match init.profile {
            TfoProfileL4T4::ExhaustiveMatrix => {
                if init.tfo_early_bytes > 0 {
                    let len = init.tfo_early_bytes as usize;
                    assert_eq!(pair.srv_write(&vec![0x42; len]), len);
                    let (_, ecn) = pair.srv_tx(now)?;
                    assert_eq!(ecn, 2);
                    now += 1;
                }
            }
            TfoProfileL4T4::TwoShortCe200 => {
                for len in [1000usize, 100, 100] {
                    assert_eq!(pair.srv_write(&vec![0x42; len]), len);
                    let (_, ecn) = pair.srv_tx(now)?;
                    assert_eq!(ecn, 2);
                    now += 1;
                }
            }
            TfoProfileL4T4::Clean1000PlusCe1000 => {
                for _ in 0..2 {
                    assert_eq!(pair.srv_write(&vec![0x42; 1000]), 1000);
                    let (_, ecn) = pair.srv_tx(now)?;
                    assert_eq!(ecn, 2);
                    now += 1;
                }
            }
            TfoProfileL4T4::DupSynAckLostAck3Order03Field
            | TfoProfileL4T4::CeSynAck29BTwoFieldPlusEarlyCe => {
                assert_eq!(pair.srv_write(&vec![0x42; 1000]), 1000);
                let (_, ecn) = pair.srv_tx(now)?;
                assert_eq!(ecn, 2);
                now += 1;
            }
            TfoProfileL4T4::Three1000CeLostAck3 => {
                for _ in 0..3 {
                    assert_eq!(pair.srv_write(&vec![0x42; 1000]), 1000);
                    let (_, ecn) = pair.srv_tx(now)?;
                    assert_eq!(ecn, 2);
                    now += 1;
                }
            }
        }
        assert_eq!(pair.srv_snapshot().state, State::SynReceived);
        let hs_ack = pair.srv_snapshot().snd_nxt;
        let (cp, sp) = pair.cli_ports();
        let cli_ip = pair.cli_ip();

        let mut expected_peer_r_cep = match init.profile {
            TfoProfileL4T4::ExhaustiveMatrix => 5u64,
            TfoProfileL4T4::TwoShortCe200 => 7,
            TfoProfileL4T4::Clean1000PlusCe1000 => 6,
            TfoProfileL4T4::DupSynAckLostAck3Order03Field => 6,
            TfoProfileL4T4::Three1000CeLostAck3 => 8,
            TfoProfileL4T4::CeSynAck29BTwoFieldPlusEarlyCe => 7,
        };
        let mut hs_done = false;
        let mut hs_wire_ace: Option<u8> = None;
        let mut hs_opt_shape: Option<Table4OptShapeL4> = None;
        let mut hs_cwnd_cut = false;
        let mut post_hs_acked = false;
        let mut fin_sent = false;
        let mut post_hs_tx_ecn: Option<u8> = None;
        let mut inbound_ce_count = 0u64;
        let mut prev_s_cep = pair.srv_snapshot().s_cep;
        let mut monotone_ok = true;
        let mut last_cli_tsval = 100u32;

        let mut p13_violated = false;
        let mut p15_retry_violated = false;
        let mut p15_two_short_violated = false;
        let mut tfo_valid_bleach_or_double_cut_violated = false;
        let mut tfo_new_ce_swallowed_violated = false;
        let mut saw_p13_lost_ack3_single_count = false;
        let mut saw_p15_retry_inflight_ts_ignored = false;
        let mut saw_p15_retry_optionless_ignored = false;
        let mut saw_p15_two_short_single_cut = false;
        let mut saw_tfo_new_ce_fin_signaled = false;
        let mut saw_tfo_three_ce_note1_fallback = false;

        for &act in trace {
            now += 2;
            match act {
                ActionL4T4::RecvThirdLegAck {
                    wire_ace,
                    opt_shape,
                } => {
                    let ss_before = pair.srv_snapshot();
                    let mut h = Header {
                        source_port: cp,
                        destination_port: sp,
                        sequence: ss_before.rcv_nxt,
                        acknowledgment: hs_ack,
                        flags: ACK,
                        ae: false,
                        window: 32_768,
                        urgent_pointer: 0,
                    };
                    h.set_ace(wire_ace);
                    let opts = Options {
                        accecn: Self::make_opt(opt_shape),
                        timestamps: init.with_ts.then_some((100, synack_tsval)),
                        ..Options::default()
                    };
                    let pkt = encode_raw(cli_ip, h, &opts, &[]);
                    pair.srv_rx(now, 0, &pkt);
                    let ss_after = pair.srv_snapshot();
                    assert_eq!(ss_after.state, State::Established);
                    hs_done = true;
                    hs_wire_ace = Some(wire_ace);
                    hs_opt_shape = Some(opt_shape);
                    hs_cwnd_cut = ss_after.cwnd < ss_before.cwnd;

                    match init.profile {
                        TfoProfileL4T4::ExhaustiveMatrix => {
                            let is_p13 = init.synack_sent_ip_ecn == 0
                                && init.tfo_early_bytes == 1000
                                && wire_ace == 0b110
                                && matches!(
                                    opt_shape,
                                    Table4OptShapeL4::EstTfo2FieldCe1000 | Table4OptShapeL4::None
                                );
                            if is_p13 {
                                expected_peer_r_cep = 6;
                                if ss_after.s_cep != 6 || !ss_after.send_ect || !hs_cwnd_cut {
                                    p13_violated = true;
                                }
                            } else {
                                expected_peer_r_cep = ss_after.s_cep;
                            }
                        }
                        TfoProfileL4T4::TwoShortCe200 | TfoProfileL4T4::Clean1000PlusCe1000 => {
                            if ss_after.bleached || !ss_after.send_ect || !hs_cwnd_cut {
                                tfo_valid_bleach_or_double_cut_violated = true;
                            }
                        }
                        TfoProfileL4T4::DupSynAckLostAck3Order03Field => {
                            if ss_after.bleached
                                || !ss_after.send_ect
                                || ss_after.s_cep != 6
                                || !hs_cwnd_cut
                            {
                                tfo_valid_bleach_or_double_cut_violated = true;
                            }
                        }
                        TfoProfileL4T4::Three1000CeLostAck3 => {
                            if !ss_after.bleached
                                || !ss_after.s_cep_disabled
                                || ss_after.send_ect
                                || ss_after.s_cep != 5
                                || hs_cwnd_cut
                            {
                                tfo_valid_bleach_or_double_cut_violated = true;
                            } else {
                                saw_tfo_three_ce_note1_fallback = true;
                            }
                        }
                        TfoProfileL4T4::CeSynAck29BTwoFieldPlusEarlyCe => {
                            if ss_after.bleached || !ss_after.send_ect || !hs_cwnd_cut {
                                tfo_valid_bleach_or_double_cut_violated = true;
                            }
                        }
                    }
                }
                ActionL4T4::RecvDupThirdLegAck {
                    inflight_data,
                    advancing_ts,
                    optionless_retry,
                } => {
                    let wire_ace = hs_wire_ace?;
                    let ss_pre = pair.srv_snapshot();
                    if inflight_data && ss_pre.snd_una == ss_pre.snd_nxt {
                        let send_len = 500usize;
                        assert_eq!(pair.srv_write(&vec![0xaa; send_len]), send_len);
                        let (data_pkt, ecn) = pair.srv_tx(now)?;
                        assert_eq!(wire::parse(pair.srv_ip(), &data_pkt).unwrap().payload.len(), send_len);
                        post_hs_tx_ecn = Some(ecn);
                        now += 2;
                    }
                    let ss_before = pair.srv_snapshot();
                    let opt = if optionless_retry {
                        None
                    } else {
                        Self::make_opt(hs_opt_shape?)
                    };
                    let ts_opt = if advancing_ts {
                        last_cli_tsval = 200;
                        Some((200u32, synack_tsval))
                    } else if init.with_ts {
                        Some((last_cli_tsval, synack_tsval))
                    } else {
                        None
                    };
                    let mut h = Header {
                        source_port: cp,
                        destination_port: sp,
                        sequence: ss_before.rcv_nxt,
                        acknowledgment: hs_ack,
                        flags: ACK,
                        ae: false,
                        window: 32_768,
                        urgent_pointer: 0,
                    };
                    h.set_ace(wire_ace);
                    let pkt = encode_raw(
                        cli_ip,
                        h,
                        &Options {
                            accecn: opt,
                            timestamps: ts_opt,
                            ..Options::default()
                        },
                        &[],
                    );
                    pair.srv_rx(now, 0, &pkt);
                    let ss_after = pair.srv_snapshot();
                    if wire_ace == 0b010 && init.synack_sent_ip_ecn == 0 {
                        if ss_after.s_cep != ss_before.s_cep || ss_after.cwnd < ss_before.cwnd {
                            p15_retry_violated = true;
                        } else if inflight_data && advancing_ts {
                            saw_p15_retry_inflight_ts_ignored = true;
                        } else if inflight_data && hs_opt_shape == Some(Table4OptShapeL4::None) {
                            saw_p15_retry_optionless_ignored = true;
                        }
                    }
                }
                ActionL4T4::SendAndRecvPostHsCleanAck => {
                    let ss_pre = pair.srv_snapshot();
                    let ect_bytes = if ss_pre.snd_una == ss_pre.snd_nxt {
                        let send_len = 500usize;
                        assert_eq!(pair.srv_write(&vec![0xdd; send_len]), send_len);
                        let (data_pkt, ecn) = pair.srv_tx(now)?;
                        assert_eq!(wire::parse(pair.srv_ip(), &data_pkt).unwrap().payload.len(), send_len);
                        post_hs_tx_ecn = Some(ecn);
                        if ecn != 0 { send_len as u32 } else { 0 }
                    } else {
                        let flight = ss_pre.snd_nxt.wrapping_sub(ss_pre.snd_una);
                        if ss_pre.send_ect { flight } else { 0 }
                    };
                    now += 2;
                    let ss_before = pair.srv_snapshot();
                    let is_p13 = init.profile == TfoProfileL4T4::ExhaustiveMatrix
                        && init.synack_sent_ip_ecn == 0
                        && init.tfo_early_bytes == 1000
                        && hs_wire_ace == Some(0b110)
                        && matches!(
                            hs_opt_shape,
                            Some(Table4OptShapeL4::EstTfo2FieldCe1000 | Table4OptShapeL4::None)
                        );
                    let e0b = ss_before.s_e0b.wrapping_add(ect_bytes) & 0x00ff_ffff;
                    let opt = if is_p13 && hs_opt_shape == Some(Table4OptShapeL4::None) {
                        AccEcnOption::new(AccEcnOrder::Order0, 3, e0b, 1000, 1)
                    } else if ss_before.peer_opt_seen && !ss_before.rx_opt_disabled {
                        AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0)
                    } else {
                        None
                    };
                    last_cli_tsval = last_cli_tsval.wrapping_add(100);
                    let mut h = Header {
                        source_port: cp,
                        destination_port: sp,
                        sequence: ss_before.rcv_nxt,
                        acknowledgment: ss_before.snd_nxt,
                        flags: ACK,
                        ae: false,
                        window: 32_768,
                        urgent_pointer: 0,
                    };
                    h.set_ace((expected_peer_r_cep & 7) as u8);
                    let pkt = encode_raw(
                        cli_ip,
                        h,
                        &Options {
                            accecn: opt,
                            timestamps: init.with_ts.then_some((last_cli_tsval, synack_tsval)),
                            ..Options::default()
                        },
                        &[],
                    );
                    pair.srv_rx(now, 0, &pkt);
                    post_hs_acked = true;
                    let ss_after = pair.srv_snapshot();
                    let cut = ss_after.cwnd < ss_before.cwnd;
                    if is_p13 {
                        if ss_after.s_cep != expected_peer_r_cep
                            || ss_after.s_cep != ss_before.s_cep
                            || cut
                        {
                            p13_violated = true;
                        } else if expected_peer_r_cep == 6 {
                            saw_p13_lost_ack3_single_count = true;
                        }
                    }
                    if init.profile == TfoProfileL4T4::TwoShortCe200 {
                        if ss_after.s_cep != expected_peer_r_cep || cut {
                            p15_two_short_violated = true;
                        } else if expected_peer_r_cep == 7 {
                            saw_p15_two_short_single_cut = true;
                        }
                    }
                    if matches!(
                        init.profile,
                        TfoProfileL4T4::Clean1000PlusCe1000
                            | TfoProfileL4T4::DupSynAckLostAck3Order03Field
                            | TfoProfileL4T4::CeSynAck29BTwoFieldPlusEarlyCe
                    ) && (ss_after.s_cep != expected_peer_r_cep || cut)
                    {
                        tfo_valid_bleach_or_double_cut_violated = true;
                    }
                    if init.profile == TfoProfileL4T4::Three1000CeLostAck3
                        && (ss_after.s_cep != 5 || cut)
                    {
                        tfo_valid_bleach_or_double_cut_violated = true;
                    }
                }
                ActionL4T4::SendAndRecvPostHsCeAck => {
                    let ss_pre = pair.srv_snapshot();
                    let ect_bytes = if ss_pre.snd_una == ss_pre.snd_nxt {
                        let send_len = 500usize;
                        assert_eq!(pair.srv_write(&vec![0xee; send_len]), send_len);
                        let (data_pkt, ecn) = pair.srv_tx(now)?;
                        assert_eq!(wire::parse(pair.srv_ip(), &data_pkt).unwrap().payload.len(), send_len);
                        post_hs_tx_ecn = Some(ecn);
                        if ecn != 0 { send_len as u32 } else { 0 }
                    } else {
                        let flight = ss_pre.snd_nxt.wrapping_sub(ss_pre.snd_una);
                        if ss_pre.send_ect { flight } else { 0 }
                    };
                    now += 2;
                    let ss_before = pair.srv_snapshot();
                    let opt = if ss_before.peer_opt_seen && !ss_before.rx_opt_disabled {
                        let ceb = ss_before.s_ceb.wrapping_add(ect_bytes) & 0x00ff_ffff;
                        AccEcnOption::new(
                            AccEcnOrder::Order0,
                            3,
                            ss_before.s_e0b,
                            ceb,
                            ss_before.s_e1b,
                        )
                    } else {
                        None
                    };
                    expected_peer_r_cep += 1;
                    last_cli_tsval = last_cli_tsval.wrapping_add(100);
                    let mut h = Header {
                        source_port: cp,
                        destination_port: sp,
                        sequence: ss_before.rcv_nxt,
                        acknowledgment: ss_before.snd_nxt,
                        flags: ACK,
                        ae: false,
                        window: 32_768,
                        urgent_pointer: 0,
                    };
                    h.set_ace((expected_peer_r_cep & 7) as u8);
                    let pkt = encode_raw(
                        cli_ip,
                        h,
                        &Options {
                            accecn: opt,
                            timestamps: init.with_ts.then_some((last_cli_tsval, synack_tsval)),
                            ..Options::default()
                        },
                        &[],
                    );
                    pair.srv_rx(now, 0, &pkt);
                    post_hs_acked = true;
                    let ss_after = pair.srv_snapshot();
                    if init.profile != TfoProfileL4T4::ExhaustiveMatrix
                        && !ss_before.s_cep_disabled
                        && (ss_after.s_cep <= ss_before.s_cep || ss_after.cwnd >= ss_before.cwnd)
                    {
                        tfo_new_ce_swallowed_violated = true;
                    }
                }
                ActionL4T4::SendAndRecvPostHsCeFin => {
                    let ss_pre = pair.srv_snapshot();
                    let ect_bytes = if ss_pre.snd_una == ss_pre.snd_nxt {
                        let send_len = 500usize;
                        assert_eq!(pair.srv_write(&vec![0x77; send_len]), send_len);
                        let (data_pkt, ecn) = pair.srv_tx(now)?;
                        assert_eq!(wire::parse(pair.srv_ip(), &data_pkt).unwrap().payload.len(), send_len);
                        post_hs_tx_ecn = Some(ecn);
                        if ecn != 0 { send_len as u32 } else { 0 }
                    } else {
                        let flight = ss_pre.snd_nxt.wrapping_sub(ss_pre.snd_una);
                        if ss_pre.send_ect { flight } else { 0 }
                    };
                    pair.srv_shutdown();
                    let (fin_pkt, _) = pair.srv_tx(now)?;
                    let fin_seg = wire::parse(pair.srv_ip(), &fin_pkt).unwrap();
                    assert!(
                        fin_seg.payload.is_empty() && (fin_seg.header.flags & wire::FIN) != 0,
                        "expected standalone 0-byte FIN segment"
                    );
                    fin_sent = true;
                    now += 2;
                    let ss_before = pair.srv_snapshot();
                    let e0b = ss_before.s_e0b.wrapping_add(ect_bytes) & 0x00ff_ffff;
                    let opt = if ss_before.peer_opt_seen && !ss_before.rx_opt_disabled {
                        AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0)
                    } else {
                        None
                    };
                    expected_peer_r_cep += 1;
                    last_cli_tsval = last_cli_tsval.wrapping_add(100);
                    let mut h = Header {
                        source_port: cp,
                        destination_port: sp,
                        sequence: ss_before.rcv_nxt,
                        acknowledgment: ss_before.snd_nxt,
                        flags: ACK,
                        ae: false,
                        window: 32_768,
                        urgent_pointer: 0,
                    };
                    h.set_ace((expected_peer_r_cep & 7) as u8);
                    let pkt = encode_raw(
                        cli_ip,
                        h,
                        &Options {
                            accecn: opt,
                            timestamps: init.with_ts.then_some((last_cli_tsval, synack_tsval)),
                            ..Options::default()
                        },
                        &[],
                    );
                    pair.srv_rx(now, 0, &pkt);
                    post_hs_acked = true;
                    let ss_after = pair.srv_snapshot();
                    if !ss_before.s_cep_disabled {
                        if ss_after.s_cep <= ss_before.s_cep || ss_after.cwnd >= ss_before.cwnd {
                            tfo_new_ce_swallowed_violated = true;
                        } else {
                            saw_tfo_new_ce_fin_signaled = true;
                        }
                    }
                }
                ActionL4T4::RecvInboundCeData => {
                    let ss_before = pair.srv_snapshot();
                    let mut h = Header {
                        source_port: cp,
                        destination_port: sp,
                        sequence: ss_before.rcv_nxt,
                        acknowledgment: ss_before.snd_una,
                        flags: ACK,
                        ae: false,
                        window: 32_768,
                        urgent_pointer: 0,
                    };
                    h.set_ace((ss_before.s_cep & 7) as u8);
                    let pkt = encode_raw(
                        cli_ip,
                        h,
                        &Options {
                            timestamps: init.with_ts.then_some((last_cli_tsval, synack_tsval)),
                            ..Options::default()
                        },
                        &[0x5a; 500],
                    );
                    pair.srv_rx(now, 3, &pkt);
                    let _ = pair.srv_read_all();
                    inbound_ce_count += 1;
                }
            }
            let ss_now = pair.srv_snapshot();
            if ss_now.s_cep < prev_s_cep || ss_now.s_cep < ss_now.s_cep_at_ceb {
                monotone_ok = false;
            }
            prev_s_cep = ss_now.s_cep;
        }

        Some(ObsL4T4 {
            init,
            srv: pair.srv_snapshot().into(),
            hs_done,
            hs_wire_ace,
            hs_opt_shape,
            hs_cwnd_cut,
            post_hs_acked,
            fin_sent,
            post_hs_tx_ecn,
            expected_peer_r_cep,
            inbound_ce_count,
            monotone_ok,
            p13_violated,
            p15_retry_violated,
            p15_two_short_violated,
            tfo_valid_bleach_or_double_cut_violated,
            tfo_new_ce_swallowed_violated,
            saw_p13_lost_ack3_single_count,
            saw_p15_retry_inflight_ts_ignored,
            saw_p15_retry_optionless_ignored,
            saw_p15_two_short_single_cut,
            saw_tfo_new_ce_fin_signaled,
            saw_tfo_three_ce_note1_fallback,
        })
    }
}

impl Model for ModelL4SynRcvdTable4Handshake {
    type State = StateL4T4;
    type Action = ActionL4T4;

    fn init_states(&self) -> Vec<Self::State> {
        let mut inits = Vec::new();
        for synack_sent_ip_ecn in [0u8, 1, 2, 3] {
            for tfo_early_bytes in [0u32, 1000] {
                inits.push(InitL4T4 {
                    profile: TfoProfileL4T4::ExhaustiveMatrix,
                    synack_sent_ip_ecn,
                    tfo_early_bytes,
                    with_ts: false,
                });
            }
        }
        inits.push(InitL4T4 {
            profile: TfoProfileL4T4::ExhaustiveMatrix,
            synack_sent_ip_ecn: 0,
            tfo_early_bytes: 0,
            with_ts: true,
        });
        inits.push(InitL4T4 {
            profile: TfoProfileL4T4::TwoShortCe200,
            synack_sent_ip_ecn: 0,
            tfo_early_bytes: 1200,
            with_ts: false,
        });
        inits.push(InitL4T4 {
            profile: TfoProfileL4T4::Clean1000PlusCe1000,
            synack_sent_ip_ecn: 0,
            tfo_early_bytes: 2000,
            with_ts: false,
        });
        inits.push(InitL4T4 {
            profile: TfoProfileL4T4::DupSynAckLostAck3Order03Field,
            synack_sent_ip_ecn: 0,
            tfo_early_bytes: 1000,
            with_ts: false,
        });
        inits.push(InitL4T4 {
            profile: TfoProfileL4T4::Three1000CeLostAck3,
            synack_sent_ip_ecn: 0,
            tfo_early_bytes: 3000,
            with_ts: false,
        });
        inits.push(InitL4T4 {
            profile: TfoProfileL4T4::CeSynAck29BTwoFieldPlusEarlyCe,
            synack_sent_ip_ecn: 2,
            tfo_early_bytes: 1000,
            with_ts: false,
        });
        inits
            .into_iter()
            .map(|init| StateL4T4 {
                obs: Self::replay(init, &[]).unwrap(),
                trace: Vec::new(),
            })
            .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let obs = &state.obs;
        let depth_cap = if obs.init.profile != TfoProfileL4T4::ExhaustiveMatrix
            || obs.init.with_ts
            || obs.hs_wire_ace == Some(0b000)
            || (obs.hs_wire_ace == Some(0b010) && obs.init.synack_sent_ip_ecn == 0)
        {
            3
        } else {
            2
        };
        if state.trace.len() >= depth_cap {
            return;
        }
        if !obs.hs_done {
            match obs.init.profile {
                TfoProfileL4T4::TwoShortCe200 => {
                    actions.push(ActionL4T4::RecvThirdLegAck {
                        wire_ace: 0b010,
                        opt_shape: Table4OptShapeL4::TfoTwoShortCe200,
                    });
                    return;
                }
                TfoProfileL4T4::Clean1000PlusCe1000 => {
                    actions.push(ActionL4T4::RecvThirdLegAck {
                        wire_ace: 0b010,
                        opt_shape: Table4OptShapeL4::TfoClean1000PlusCe1000,
                    });
                    return;
                }
                TfoProfileL4T4::DupSynAckLostAck3Order03Field => {
                    actions.push(ActionL4T4::RecvThirdLegAck {
                        wire_ace: 0b110,
                        opt_shape: Table4OptShapeL4::TfoCe1000,
                    });
                    return;
                }
                TfoProfileL4T4::Three1000CeLostAck3 => {
                    actions.push(ActionL4T4::RecvThirdLegAck {
                        wire_ace: 0b000,
                        opt_shape: Table4OptShapeL4::EstTfo2FieldCe3000,
                    });
                    return;
                }
                TfoProfileL4T4::CeSynAck29BTwoFieldPlusEarlyCe => {
                    actions.push(ActionL4T4::RecvThirdLegAck {
                        wire_ace: 0b110,
                        opt_shape: Table4OptShapeL4::EstTfo2FieldCe1000,
                    });
                    return;
                }
                TfoProfileL4T4::ExhaustiveMatrix => {}
            }
            if obs.init.with_ts {
                for opt_shape in [Table4OptShapeL4::None, Table4OptShapeL4::Clean3Field] {
                    actions.push(ActionL4T4::RecvThirdLegAck {
                        wire_ace: 0b010,
                        opt_shape,
                    });
                }
                return;
            }
            let shapes: &[Table4OptShapeL4] = if obs.init.tfo_early_bytes > 0 {
                &[
                    Table4OptShapeL4::None,
                    Table4OptShapeL4::Clean3Field,
                    Table4OptShapeL4::TfoCe1000,
                    Table4OptShapeL4::EstTfo2FieldCe1000,
                    Table4OptShapeL4::MiddleboxZeroed,
                ]
            } else {
                &[
                    Table4OptShapeL4::None,
                    Table4OptShapeL4::Clean3Field,
                    Table4OptShapeL4::MiddleboxZeroed,
                ]
            };
            for wire_ace in 0u8..8 {
                for &opt_shape in shapes {
                    actions.push(ActionL4T4::RecvThirdLegAck {
                        wire_ace,
                        opt_shape,
                    });
                }
            }
            return;
        }

        actions.push(ActionL4T4::RecvDupThirdLegAck {
            inflight_data: false,
            advancing_ts: false,
            optionless_retry: false,
        });
        if obs.hs_wire_ace == Some(0b010)
            && obs.init.synack_sent_ip_ecn == 0
            && !obs.post_hs_acked
            && !obs.fin_sent
            && obs.srv.snd_una == obs.srv.snd_nxt
        {
            actions.push(ActionL4T4::RecvDupThirdLegAck {
                inflight_data: true,
                advancing_ts: obs.init.with_ts,
                optionless_retry: true,
            });
        }
        if !obs.fin_sent {
            actions.push(ActionL4T4::SendAndRecvPostHsCleanAck);
            actions.push(ActionL4T4::SendAndRecvPostHsCeAck);
            if obs.init.profile != TfoProfileL4T4::ExhaustiveMatrix {
                actions.push(ActionL4T4::SendAndRecvPostHsCeFin);
            }
        }
        actions.push(ActionL4T4::RecvInboundCeData);
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = state.trace.clone();
        trace.push(action);
        let obs = Self::replay(state.obs.init, &trace)?;
        Some(StateL4T4 { obs, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("syn_rcvd_ace_zero_disables_send_ect", |_, st: &StateL4T4| {
                if st.obs.init.profile == TfoProfileL4T4::ExhaustiveMatrix
                    && st.obs.hs_wire_ace == Some(0b000)
                {
                    let wire_not_ect = st.obs.post_hs_tx_ecn.is_none_or(|e| e == 0);
                    !st.obs.srv.send_ect
                        && st.obs.srv.bleached
                        && st.obs.srv.s_cep_disabled
                        && st.obs.srv.s_cep == 5
                        && !st.obs.hs_cwnd_cut
                        && wire_not_ect
                        && st.obs.srv.r_cep == 5 + st.obs.inbound_ce_count
                } else {
                    true
                }
            }),
            Property::always("invalid_transition_disables_send_ect", |_, st: &StateL4T4| {
                if st.obs.init.profile != TfoProfileL4T4::ExhaustiveMatrix {
                    return true;
                }
                let Some(ace) = st.obs.hs_wire_ace else {
                    return true;
                };
                let is_lost_ack3_tfo_ce = st.obs.init.synack_sent_ip_ecn == 0
                    && st.obs.init.tfo_early_bytes > 0
                    && ace == 0b110
                    && matches!(
                        st.obs.hs_opt_shape,
                        Some(
                            Table4OptShapeL4::None
                                | Table4OptShapeL4::EstTfo2FieldCe1000
                                | Table4OptShapeL4::TfoCe1000
                        )
                    );
                let invalid = !is_lost_ack3_tfo_ce
                    && ((st.obs.init.synack_sent_ip_ecn == 0
                        && matches!(ace, 0b011 | 0b100 | 0b110))
                        || (matches!(st.obs.init.synack_sent_ip_ecn, 1 | 2) && ace == 0b010));
                if invalid {
                    let wire_not_ect = st.obs.post_hs_tx_ecn.is_none_or(|e| e == 0);
                    !st.obs.srv.send_ect
                        && st.obs.srv.bleached
                        && wire_not_ect
                        && st.obs.srv.r_cep == 5 + st.obs.inbound_ce_count
                } else {
                    true
                }
            }),
            Property::always(
                "valid_ect_synack_ce_cuts_cwnd_and_keeps_ect",
                |_, st: &StateL4T4| {
                    if st.obs.init.profile == TfoProfileL4T4::ExhaustiveMatrix
                        && matches!(st.obs.init.synack_sent_ip_ecn, 1 | 2 | 3)
                        && st.obs.hs_wire_ace == Some(0b110)
                    {
                        st.obs.srv.s_cep >= 6
                            && st.obs.srv.send_ect
                            && !st.obs.srv.bleached
                            && st.obs.hs_cwnd_cut
                    } else {
                        true
                    }
                },
            ),
            Property::always("tfo_lost_third_ack_ce_counted_once", |_, st: &StateL4T4| {
                !st.obs.p13_violated
            }),
            Property::always("hs_retry_never_fabricates_ce", |_, st: &StateL4T4| {
                !st.obs.p15_retry_violated
            }),
            Property::always("tfo_two_short_ce_no_second_ecn_cut", |_, st: &StateL4T4| {
                !st.obs.p15_two_short_violated
            }),
            Property::always(
                "valid_tfo_no_false_bleach_or_double_cut",
                |_, st: &StateL4T4| !st.obs.tfo_valid_bleach_or_double_cut_violated,
            ),
            Property::always("tfo_new_post_hs_ce_never_swallowed", |_, st: &StateL4T4| {
                !st.obs.tfo_new_ce_swallowed_violated
            }),
            Property::always(
                "s_cep_monotone_and_ge_s_cep_at_ceb",
                |_, st: &StateL4T4| {
                    st.obs.monotone_ok && st.obs.srv.s_cep >= st.obs.srv.s_cep_at_ceb
                },
            ),
            Property::sometimes("witness_syn_rcvd_ace_zero_fallback", |_, st: &StateL4T4| {
                st.obs.hs_wire_ace == Some(0b000)
                    && st.obs.hs_opt_shape == Some(Table4OptShapeL4::TfoCe1000)
                    && st.obs.inbound_ce_count >= 1
                    && st.obs.post_hs_tx_ecn == Some(0)
                    && !st.obs.srv.send_ect
                    && st.obs.srv.s_cep == 5
                    && st.obs.srv.r_cep == 5 + st.obs.inbound_ce_count
            }),
            Property::sometimes("witness_synack_ect1_ce_handled", |_, st: &StateL4T4| {
                st.obs.init.synack_sent_ip_ecn == 1
                    && st.obs.hs_wire_ace == Some(0b110)
                    && st.obs.hs_cwnd_cut
                    && st.obs.srv.send_ect
            }),
            Property::sometimes("witness_synack_ect0_ce_handled", |_, st: &StateL4T4| {
                st.obs.init.synack_sent_ip_ecn == 2
                    && st.obs.hs_wire_ace == Some(0b110)
                    && st.obs.hs_cwnd_cut
                    && st.obs.srv.send_ect
            }),
            Property::sometimes("witness_synack_ce_ce_handled", |_, st: &StateL4T4| {
                st.obs.init.synack_sent_ip_ecn == 3
                    && st.obs.hs_wire_ace == Some(0b110)
                    && st.obs.hs_cwnd_cut
                    && st.obs.srv.send_ect
            }),
            Property::sometimes(
                "witness_r8_13_tfo_lost_ack3_counted_once",
                |_, st: &StateL4T4| st.obs.saw_p13_lost_ack3_single_count,
            ),
            Property::sometimes(
                "witness_r8_15_retry_inflight_ts_ignored",
                |_, st: &StateL4T4| st.obs.saw_p15_retry_inflight_ts_ignored,
            ),
            Property::sometimes(
                "witness_r8_15_retry_optionless_ignored",
                |_, st: &StateL4T4| st.obs.saw_p15_retry_optionless_ignored,
            ),
            Property::sometimes(
                "witness_r8_15_two_short_ce_single_cut",
                |_, st: &StateL4T4| st.obs.saw_p15_two_short_single_cut,
            ),
            Property::sometimes("witness_tfo_new_ce_fin_signaled", |_, st: &StateL4T4| {
                st.obs.saw_tfo_new_ce_fin_signaled
            }),
            Property::sometimes(
                "witness_tfo_three_ce_note1_fallback",
                |_, st: &StateL4T4| st.obs.saw_tfo_three_ce_note1_fallback,
            ),
        ]
    }
}

/// L4 BFS 3 (`stateright::Model` Replay-BFS over real passive Server `Connection` in `SynReceived`):
/// RFC 9768 §3.2.2.1 Table 4 pure 3rd-leg ACK decoding across all `synack_sent_ip_ecn` values
/// (`NotEct`, `Ect1`, `Ect0`, `Ce`) and all 8 wire `ACE` values, TFO early CE responses with lost
/// 3rd-leg ACK, handshake retries with in-flight data / optionless initial ACK / advancing `TSval`,
/// post-handshake CE `FIN`, and receiver inbound CE preservation.
#[test]
fn stateright_l4_syn_rcvd_table4_handshake() {
    let checker = ModelL4SynRcvdTable4Handshake
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS 3 (SYN-RCVD Table 4 + General TFO Handshake Real-Connection Replay-BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS 3", |st| {
        format!(
            "profile={:?} synack_ecn={} tfo={} ace={:?} opt={:?} srv.s_cep={} srv.r_cep={} send_ect={} bleached={} cwnd={}",
            st.obs.init.profile,
            st.obs.init.synack_sent_ip_ecn,
            st.obs.init.tfo_early_bytes,
            st.obs.hs_wire_ace,
            st.obs.hs_opt_shape,
            st.obs.srv.s_cep,
            st.obs.srv.r_cep,
            st.obs.srv.send_ect,
            st.obs.srv.bleached,
            st.obs.srv.cwnd
        )
    });
}

/// Deterministic targeted + 256-seed randomized two-`Connection` differential oracle
/// (honestly labeled as a differential/randomized test, not a BFS model).
#[test]
fn differential_real_connection_adversarial_oracle() {
    verify_real_conn_all_round8_scenarios();
    let seeds = 256u64;
    let mut violations = Vec::new();
    for seed in 1..=seeds {
        // Odd seeds: zero option stripping (enforces EXACT s_cep == r_cep!);
        // Even seeds: adversarial option stripping permitted.
        let allow_strip = (seed & 1) == 0;
        if let Err(err) = run_randomized_real_conn_differential_trace(seed, allow_strip) {
            violations.push(err);
        }
    }
    assert!(
        violations.is_empty(),
        "Differential real-connection oracle found {} violation(s) across {seeds} randomized traces:\n  {}",
        violations.len(),
        violations.join("\n  ")
    );
    eprintln!(
        "Differential real-connection AccECN oracle: 9/9 targeted Round-8 checks + {seeds} randomized two-connection differential traces passed"
    );
}

// =============================================================================
// L4 BFS E: RFC 9768 Handshake Retx Fallback, Conflict RST, CE SYN/ACK Cap,
//           SACK-Free ACK-of-ACKs, Client First-Data Option + Retx Fallback,
//           Non-Zero Initial Option Baseline, and ECEB-without-ACE Mangling
//           (Real-`Connection` Replay-BFS)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ScenarioL4E {
    /// Client SYN timeout fallback (§3.1.4.1 #1-#3) + Server (0,0,0) SYN ECT disable (§3.1.5 #15).
    ClientSynFallback,
    /// Server SYN/ACK timeout fallback (§3.2.3.2.2 #1-#2) + Client repeated CE SYN/ACK cap (§3.2.2.2 #4).
    ServerSynAckFallbackAndCeCap,
    /// Handshake Classic vs AccECN conflict RST (§3.1.5 #5, #6).
    HandshakeConflictRst,
    /// Client first data segment AccECN option + lost first-data retx fallback + SACK-free ACK-of-ACKs
    /// (§3.2.3.2.1 #5, §3.2.3.2.2 #5, §3.2.2.5.1 #8).
    FirstDataOptAndAckOfAcks,
    /// Custom non-zero initial option baseline (§3.2.3.2.4 #4) + feedback mangling (§3.2.3.2.5 #2).
    InitBaselineAndFeedbackMangling,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4E {
    Step1,
    Step2,
    Step3,
    AltBranch,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ObsL4E {
    scenario: ScenarioL4E,
    step: u8,
    alt: bool,
    cli: ConnObs,
    srv: ConnObs,
    syn_retx1_ace: u8,
    syn_retx2_ace: u8,
    syn_same_isn: bool,
    srv_ect_after_plain_syn: u8,
    synack_retx1_has_opt: bool,
    synack_retx1_ace: u8,
    synack_retx2_ace: u8,
    srv_ect_after_plain_synack: u8,
    cli_r_cep_after_2_ce_synacks: u64,
    conflict_rst_emitted: bool,
    first_data_has_opt: bool,
    first_data_retx_has_opt: bool,
    ack_of_acks_has_sack: bool,
    ack_of_acks_emitted: bool,
    custom_init_accepted: bool,
    zero_init_disabled: bool,
    mangled_disabled_ect: bool,
    mangled_next_ecn: u8,
    mangled_s_cep: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StateL4E {
    obs: ObsL4E,
    trace: Vec<ActionL4E>,
}

struct ModelL4E;

impl ModelL4E {
    fn replay(scenario: ScenarioL4E, trace: &[ActionL4E]) -> Option<ObsL4E> {
        let cfg = ConnectionConfig {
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
        };
        let mut obs = ObsL4E {
            scenario,
            step: trace.len() as u8,
            alt: false,
            cli: ConnObs::default(),
            srv: ConnObs::default(),
            syn_retx1_ace: 0xff,
            syn_retx2_ace: 0xff,
            syn_same_isn: true,
            srv_ect_after_plain_syn: 0xff,
            synack_retx1_has_opt: true,
            synack_retx1_ace: 0xff,
            synack_retx2_ace: 0xff,
            srv_ect_after_plain_synack: 0xff,
            cli_r_cep_after_2_ce_synacks: 0,
            conflict_rst_emitted: false,
            first_data_has_opt: false,
            first_data_retx_has_opt: true,
            ack_of_acks_has_sack: true,
            ack_of_acks_emitted: false,
            custom_init_accepted: false,
            zero_init_disabled: false,
            mangled_disabled_ect: false,
            mangled_next_ecn: 0xff,
            mangled_s_cep: 0,
        };

        match scenario {
            ScenarioL4E::ClientSynFallback => {
                let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                let (sa1, _) = pair.srv_tx(2)?;
                let mut now = 2u64;
                let mut syn2 = Vec::new();
                for &act in trace {
                    match act {
                        ActionL4E::Step1 => {
                            let dl = pair.cli_next_deadline()?;
                            now = dl;
                            pair.cli_timeout(now);
                            let (s1, _) = pair.cli_tx(now)?;
                            let seg = wire::parse(pair.cli_ip(), &s1).unwrap();
                            obs.syn_retx1_ace = seg.header.ace();
                            obs.syn_same_isn &= seg.header.sequence == 1000;
                        }
                        ActionL4E::Step2 => {
                            let dl = pair.cli_next_deadline()?;
                            now = dl;
                            pair.cli_timeout(now);
                            let (s2, _) = pair.cli_tx(now)?;
                            let seg = wire::parse(pair.cli_ip(), &s2).unwrap();
                            obs.syn_retx2_ace = seg.header.ace();
                            obs.syn_same_isn &= seg.header.sequence == 1000;
                            syn2 = s2;
                        }
                        ActionL4E::Step3 => {
                            now += 1;
                            pair.srv_rx(now, 0, &syn2);
                            let _ = pair.srv_tx(now);
                            pair.cli_rx(now + 1, 0, &sa1);
                            let (a3, _) = pair.cli_tx(now + 1)?;
                            pair.srv_rx(now + 2, 0, &a3);
                            pair.srv_write(b"srv-data");
                            let (_, ecn) = pair.srv_tx(now + 3)?;
                            obs.srv_ect_after_plain_syn = ecn;
                        }
                        _ => return None,
                    }
                }
                obs.cli = pair.cli_snapshot().into();
                obs.srv = pair.srv_snapshot().into();
            }
            ScenarioL4E::ServerSynAckFallbackAndCeCap => {
                let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                let (sa0, _) = pair.srv_tx(2)?;
                let mut now = 2u64;
                let mut sa1 = Vec::new();
                let mut sa2 = Vec::new();
                for &act in trace {
                    match act {
                        ActionL4E::Step1 => {
                            let dl = pair.srv_next_deadline()?;
                            now = dl;
                            pair.srv_timeout(now);
                            let (p, _) = pair.srv_tx(now)?;
                            let seg = wire::parse(pair.srv_ip(), &p).unwrap();
                            obs.synack_retx1_has_opt = seg.options.accecn.is_some();
                            obs.synack_retx1_ace = seg.header.ace();
                            sa1 = p;
                        }
                        ActionL4E::Step2 => {
                            let dl = pair.srv_next_deadline()?;
                            now = dl;
                            pair.srv_timeout(now);
                            let (p, _) = pair.srv_tx(now)?;
                            let seg = wire::parse(pair.srv_ip(), &p).unwrap();
                            obs.synack_retx2_ace = seg.header.ace();
                            sa2 = p;
                        }
                        ActionL4E::Step3 => {
                            // Deliver 2 CE-marked SYN/ACKs (sa0 then retransmitted sa1) to client:
                            // r_cep MUST increment from 5 to 6 AT MOST ONCE (§3.2.2.2 #4).
                            pair.cli_rx(now + 1, 3, &sa0);
                            let (a3, _) = pair.cli_tx(now + 1)?;
                            pair.cli_rx(now + 2, 3, &sa1);
                            let _ = pair.cli_tx(now + 2);
                            obs.cli_r_cep_after_2_ce_synacks = pair.cli_snapshot().r_cep;
                            // Complete server handshake and confirm server ECT disabled after (0,0,0) SYN/ACK.
                            pair.srv_rx(now + 3, 0, &a3);
                            pair.srv_write(b"srv");
                            let (_, ecn) = pair.srv_tx(now + 4)?;
                            obs.srv_ect_after_plain_synack = ecn;
                            let _ = &sa2;
                        }
                        _ => return None,
                    }
                }
                obs.cli = pair.cli_snapshot().into();
                obs.srv = pair.srv_snapshot().into();
            }
            ScenarioL4E::HandshakeConflictRst => {
                let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                let _ = pair.srv_tx(2)?;
                let (cp, sp) = pair.cli_ports();
                for &act in trace {
                    match act {
                        ActionL4E::Step1 => {
                            // Server saw AccECN SYN (1,1,1); now receives Classic SYN (0,1,1) -> MUST RST (§3.1.5 #5).
                            let mut h = Header {
                                source_port: cp,
                                destination_port: sp,
                                sequence: 1000,
                                acknowledgment: 0,
                                flags: wire::SYN,
                                ae: false,
                                window: 32_768,
                                urgent_pointer: 0,
                            };
                            h.set_ace(0b011);
                            let pkt = encode_raw(pair.cli_ip(), h, &Options { mss: Some(1000), ..Options::default() }, &[]);
                            pair.srv_rx(5, 0, &pkt);
                            if let Some((rst, _)) = pair.srv_tx(5) {
                                let seg = wire::parse(pair.srv_ip(), &rst).unwrap();
                                obs.conflict_rst_emitted = (seg.header.flags & wire::RST) != 0;
                            }
                        }
                        ActionL4E::AltBranch => {
                            // Simultaneous open: client sent AccECN SYN, receives peer AccECN SYN (enters SynReceived),
                            // then receives Classic SYN/ACK (0,0,1) -> MUST RST (§3.1.5 #6).
                            obs.alt = true;
                            let mut syn_h = Header {
                                source_port: sp,
                                destination_port: cp,
                                sequence: 5000,
                                acknowledgment: 0,
                                flags: wire::SYN,
                                ae: false,
                                window: 32_768,
                                urgent_pointer: 0,
                            };
                            syn_h.set_ace(0b111);
                            let syn_pkt = encode_raw(pair.srv_ip(), syn_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
                            pair.cli_rx(3, 0, &syn_pkt);
                            let _ = pair.cli_tx(3);
                            let mut sa_h = Header {
                                acknowledgment: 1001,
                                flags: wire::SYN | wire::ACK,
                                ..syn_h
                            };
                            sa_h.set_ace(0b001);
                            let sa_pkt = encode_raw(pair.srv_ip(), sa_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
                            pair.cli_rx(4, 0, &sa_pkt);
                            if let Some((rst, _)) = pair.cli_tx(4) {
                                let seg = wire::parse(pair.cli_ip(), &rst).unwrap();
                                obs.conflict_rst_emitted = (seg.header.flags & wire::RST) != 0;
                            }
                        }
                        _ => return None,
                    }
                }
                obs.cli = pair.cli_snapshot().into();
                obs.srv = pair.srv_snapshot().into();
            }
            ScenarioL4E::FirstDataOptAndAckOfAcks => {
                let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                let (sa, _) = pair.srv_tx(2)?;
                pair.cli_rx(3, 0, &sa);
                let (ack3, _) = pair.cli_tx(3)?;
                let mut now = 4u64;
                let mut d1 = Vec::new();
                for &act in trace {
                    match act {
                        ActionL4E::Step1 => {
                            // 3rd-leg ACK lost or delivered; client writes first data segment -> MUST carry AccECN option!
                            pair.cli_write(b"hello-accecn");
                            let (p, _) = pair.cli_tx(5)?;
                            let seg = wire::parse(pair.cli_ip(), &p).unwrap();
                            obs.first_data_has_opt = seg.options.accecn.is_some();
                            d1 = p;
                            now = 5;
                        }
                        ActionL4E::Step2 => {
                            // First data segment lost -> RTO retransmission MUST omit AccECN option (§3.2.3.2.2 #5)!
                            let dl = pair.cli_next_deadline()?;
                            now = dl;
                            pair.cli_timeout(now);
                            let (retx, _) = pair.cli_tx(now)?;
                            let seg = wire::parse(pair.cli_ip(), &retx).unwrap();
                            obs.first_data_retx_has_opt = seg.options.accecn.is_some();
                            // Deliver ack3 + retx to establish server cleanly.
                            pair.srv_rx(now + 1, 0, &ack3);
                            pair.srv_rx(now + 2, 0, &retx);
                            let _ = pair.srv_read_all();
                            if let Some((a, _)) = pair.srv_tx(now + 2) {
                                pair.cli_rx(now + 3, 0, &a);
                            }
                        }
                        ActionL4E::AltBranch => {
                            // 3rd-leg ACK was lost; deliver client's first data segment directly -> server receives AccECN option!
                            obs.alt = true;
                            pair.srv_rx(now + 1, 2, &d1);
                            let _ = pair.srv_read_all();
                            if let Some((a, _)) = pair.srv_tx(now + 1) {
                                pair.cli_rx(now + 2, 0, &a);
                            }
                        }
                        ActionL4E::Step3 => {
                            // Deliver 3 CE pure ACKs to server (no unacked/OOO data) -> ACK-of-ACKs MUST NOT carry SACK blocks!
                            let (cp, sp) = pair.cli_ports();
                            let cs = pair.cli_snapshot();
                            let mut h = Header {
                                source_port: cp,
                                destination_port: sp,
                                sequence: cs.snd_nxt,
                                acknowledgment: cs.rcv_nxt,
                                flags: ACK,
                                ae: false,
                                window: 65_535,
                                urgent_pointer: 0,
                            };
                            h.set_ace((cs.r_cep & 7) as u8);
                            let pure = encode_raw(pair.cli_ip(), h, &Options::default(), &[]);
                            for k in 0..3u64 {
                                pair.srv_rx(now + 10 + k, 3, &pure);
                            }
                            if let Some((aoa, _)) = pair.srv_tx(now + 15) {
                                let seg = wire::parse(pair.srv_ip(), &aoa).unwrap();
                                obs.ack_of_acks_emitted = true;
                                obs.ack_of_acks_has_sack = seg.options.sack_blocks.iter().any(Option::is_some);
                            }
                        }
                    }
                }
                obs.cli = pair.cli_snapshot().into();
                obs.srv = pair.srv_snapshot().into();
            }
            ScenarioL4E::InitBaselineAndFeedbackMangling => {
                let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                let (cp, sp) = pair.cli_ports();
                for &act in trace {
                    match act {
                        ActionL4E::Step1 => {
                            // SYN/ACK with non-standard non-zero initial counters (EE0B=42, EE1B=99):
                            // MUST be accepted without phantom credit (§3.2.3.2.4 #4).
                            let mut sa_h = Header {
                                source_port: sp,
                                destination_port: cp,
                                sequence: 5000,
                                acknowledgment: 1001,
                                flags: wire::SYN | wire::ACK,
                                ae: false,
                                window: 32_768,
                                urgent_pointer: 0,
                            };
                            sa_h.set_ace(0b010);
                            let custom_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 42, 0, 99).unwrap();
                            let sa = encode_raw(
                                pair.srv_ip(),
                                sa_h,
                                &Options { mss: Some(1000), accecn: Some(custom_opt), ..Options::default() },
                                &[],
                            );
                            pair.cli_rx(2, 0, &sa);
                            let (a3, _) = pair.cli_tx(2)?;
                            let _ = wire::parse(pair.cli_ip(), &a3).unwrap();
                            let cs = pair.cli_snapshot();
                            obs.custom_init_accepted = cs.is_accecn && cs.s_e0b == 42 && cs.s_e1b == 99 && !cs.bleached;
                        }
                        ActionL4E::Step2 => {
                            // Send 1 ECT data segment, then receive feedback with ECEB += payload_len
                            // while ACE stays 5 (raw_d_cep == 0, < 8 ECT pkts sent) -> feedback mangling!
                            // MUST disable ECT for remainder of half-connection (§3.2.3.2.5 #2).
                            pair.cli_write(&[0x55; 500]);
                            let (d1, ecn1) = pair.cli_tx(10)?;
                            assert_eq!(ecn1, 2);
                            let d1_seg = wire::parse(pair.cli_ip(), &d1).unwrap();
                            let plen = d1_seg.payload.len() as u32;
                            let mut ack_h = Header {
                                source_port: sp,
                                destination_port: cp,
                                sequence: 5001,
                                acknowledgment: 1001 + plen,
                                flags: ACK,
                                ae: false,
                                window: 32_768,
                                urgent_pointer: 0,
                            };
                            ack_h.set_ace(5); // Mangled: ACE did NOT increment!
                            let mangled_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 42, plen, 99).unwrap();
                            let ack = encode_raw(
                                pair.srv_ip(),
                                ack_h,
                                &Options { accecn: Some(mangled_opt), ..Options::default() },
                                &[],
                            );
                            pair.cli_rx(15, 0, &ack);
                            let cs = pair.cli_snapshot();
                            obs.mangled_disabled_ect = cs.bleached;
                            obs.mangled_s_cep = cs.s_cep;
                            pair.cli_write(&[0x66; 500]);
                            let (_, ecn2) = pair.cli_tx(20)?;
                            obs.mangled_next_ecn = ecn2;
                        }
                        ActionL4E::AltBranch => {
                            // SYN/ACK with zeroed EE0B=0 -> disables AccECN options (§3.2.3.2.4 #2).
                            obs.alt = true;
                            let mut sa_h = Header {
                                source_port: sp,
                                destination_port: cp,
                                sequence: 5000,
                                acknowledgment: 1001,
                                flags: wire::SYN | wire::ACK,
                                ae: false,
                                window: 32_768,
                                urgent_pointer: 0,
                            };
                            sa_h.set_ace(0b010);
                            let zero_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 0, 0, 1).unwrap();
                            let sa = encode_raw(
                                pair.srv_ip(),
                                sa_h,
                                &Options { mss: Some(1000), accecn: Some(zero_opt), ..Options::default() },
                                &[],
                            );
                            pair.cli_rx(2, 0, &sa);
                            let (a3, _) = pair.cli_tx(2)?;
                            let a3_seg = wire::parse(pair.cli_ip(), &a3).unwrap();
                            obs.zero_init_disabled = a3_seg.options.accecn.is_none();
                        }
                        _ => return None,
                    }
                }
                obs.cli = pair.cli_snapshot().into();
                obs.srv = pair.srv_snapshot().into();
            }
        }
        Some(obs)
    }
}

impl Model for ModelL4E {
    type State = StateL4E;
    type Action = ActionL4E;

    fn init_states(&self) -> Vec<Self::State> {
        [
            ScenarioL4E::ClientSynFallback,
            ScenarioL4E::ServerSynAckFallbackAndCeCap,
            ScenarioL4E::HandshakeConflictRst,
            ScenarioL4E::FirstDataOptAndAckOfAcks,
            ScenarioL4E::InitBaselineAndFeedbackMangling,
        ]
        .into_iter()
        .map(|s| StateL4E {
            obs: Self::replay(s, &[]).unwrap(),
            trace: Vec::new(),
        })
        .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let step = state.trace.len();
        match state.obs.scenario {
            ScenarioL4E::ClientSynFallback | ScenarioL4E::ServerSynAckFallbackAndCeCap => match step {
                0 => actions.push(ActionL4E::Step1),
                1 => actions.push(ActionL4E::Step2),
                2 => actions.push(ActionL4E::Step3),
                _ => {}
            },
            ScenarioL4E::HandshakeConflictRst => {
                if step == 0 {
                    actions.push(ActionL4E::Step1);
                    actions.push(ActionL4E::AltBranch);
                }
            }
            ScenarioL4E::FirstDataOptAndAckOfAcks => match step {
                0 => actions.push(ActionL4E::Step1),
                1 => {
                    actions.push(ActionL4E::Step2);
                    actions.push(ActionL4E::AltBranch);
                }
                2 => actions.push(ActionL4E::Step3),
                _ => {}
            },
            ScenarioL4E::InitBaselineAndFeedbackMangling => match step {
                0 => {
                    actions.push(ActionL4E::Step1);
                    actions.push(ActionL4E::AltBranch);
                }
                1 if !state.obs.alt => actions.push(ActionL4E::Step2),
                _ => {}
            },
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = state.trace.clone();
        trace.push(action);
        let obs = Self::replay(state.obs.scenario, &trace)?;
        Some(StateL4E { obs, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("syn_fallback_1st_111_2nd_000_same_isn_and_srv_no_ect", |_, st: &StateL4E| {
                let o = &st.obs;
                if o.scenario != ScenarioL4E::ClientSynFallback {
                    return true;
                }
                o.syn_same_isn
                    && (o.syn_retx1_ace == 0xff || o.syn_retx1_ace == 0b111)
                    && (o.syn_retx2_ace == 0xff || o.syn_retx2_ace == 0b000)
                    && (o.srv_ect_after_plain_syn == 0xff || (o.srv_ect_after_plain_syn == 0 && o.srv.is_accecn))
            }),
            Property::always("synack_fallback_and_ce_cap_once", |_, st: &StateL4E| {
                let o = &st.obs;
                if o.scenario != ScenarioL4E::ServerSynAckFallbackAndCeCap {
                    return true;
                }
                (o.step < 1 || (!o.synack_retx1_has_opt && o.synack_retx1_ace == 0b010))
                    && (o.step < 2 || o.synack_retx2_ace == 0b000)
                    && (o.step < 3
                        || (o.cli_r_cep_after_2_ce_synacks == 6
                            && o.srv_ect_after_plain_synack == 0
                            && o.srv.is_accecn))
            }),
            Property::always("handshake_conflict_always_rsts", |_, st: &StateL4E| {
                let o = &st.obs;
                o.scenario != ScenarioL4E::HandshakeConflictRst
                    || o.step == 0
                    || (o.conflict_rst_emitted
                        && if o.alt {
                            o.cli.state_tag == state_tag(State::Closed)
                        } else {
                            o.srv.state_tag == state_tag(State::Closed)
                        })
            }),
            Property::always("first_data_opt_retx_fallback_and_sack_free_aoa", |_, st: &StateL4E| {
                let o = &st.obs;
                if o.scenario != ScenarioL4E::FirstDataOptAndAckOfAcks {
                    return true;
                }
                (o.step < 1 || o.first_data_has_opt)
                    && (o.step < 2 || o.alt || !o.first_data_retx_has_opt)
                    && (o.step < 3 || (o.ack_of_acks_emitted && !o.ack_of_acks_has_sack))
            }),
            Property::always("init_baseline_and_feedback_mangling_disables_ect", |_, st: &StateL4E| {
                let o = &st.obs;
                if o.scenario != ScenarioL4E::InitBaselineAndFeedbackMangling {
                    return true;
                }
                if o.alt {
                    o.zero_init_disabled
                } else {
                    (o.step < 1 || o.custom_init_accepted)
                        && (o.step < 2
                            || (o.mangled_disabled_ect
                                && o.mangled_next_ecn == 0
                                && o.mangled_s_cep == 5))
                }
            }),
            Property::sometimes("reached_syn_fallback_and_srv_no_ect", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::ClientSynFallback && st.obs.step == 3
            }),
            Property::sometimes("reached_synack_fallback_and_ce_cap", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::ServerSynAckFallbackAndCeCap && st.obs.step == 3
            }),
            Property::sometimes("reached_syn_conflict_rst", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::HandshakeConflictRst && st.obs.step == 1 && !st.obs.alt
            }),
            Property::sometimes("reached_synack_conflict_rst", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::HandshakeConflictRst && st.obs.step == 1 && st.obs.alt
            }),
            Property::sometimes("reached_first_data_retx_and_aoa", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::FirstDataOptAndAckOfAcks && st.obs.step == 3 && !st.obs.alt
            }),
            Property::sometimes("reached_lost_ack3_first_data_opt_delivery", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::FirstDataOptAndAckOfAcks && st.obs.step == 3 && st.obs.alt
            }),
            Property::sometimes("reached_feedback_mangling_ect_disable", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::InitBaselineAndFeedbackMangling && st.obs.step == 2
            }),
            Property::sometimes("reached_zeroed_init_option_disable", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::InitBaselineAndFeedbackMangling && st.obs.alt && st.obs.step == 1
            }),
        ]
    }
}

#[test]
fn stateright_l4_e_handshake_fallback_first_data_opt_and_mangling() {
    let checker = ModelL4E
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS E (Handshake Fallback / Conflict RST / First-Data Opt / Mangling Real-Connection Replay-BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS E", |st| {
        format!("scenario={:?} step={} alt={}", st.obs.scenario, st.obs.step, st.obs.alt)
    });
}

fn num_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(2)
}
