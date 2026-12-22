extern crate alloc;
use alloc::{boxed::Box, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::{
    Connection, ConnectionConfig, Error, IpMetadata, RxTimestamps, SharedConfig, State, Tuple,
};
use crate::{
    RxPacketMetadata,
    accecn::AccEcnState,
    tx_pool::TxPool,
    wire::{self, AccEcnOption, Header, Options},
};

/// Canonical observable snapshot of one real `Connection` for L4 AccECN Replay-BFS
/// proofs and differential tests (includes full internal `AccEcnState`, effective MSS,
/// and SACK scoreboard coverage so distinct internal states never alias).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccEcnConnSnapshot {
    pub state: State,
    pub is_accecn: bool,
    pub r_cep: u64,
    pub s_cep: u64,
    pub s_cep_at_ceb: u64,
    pub r_e0b: u32,
    pub r_ceb: u32,
    pub r_e1b: u32,
    pub s_e0b: u32,
    pub s_ceb: u32,
    pub s_e1b: u32,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub ecn_negotiated: bool,
    pub ecn_response: bool,
    pub ecn_paused: bool,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub has_pending_report: bool,
    pub has_sack_blocks: bool,
    pub ack_pending: bool,
    pub third_ack_pending: bool,
    pub bleached: bool,
    pub mss: u16,
    pub sacked_bytes: u32,
    pub send_ect: bool,
    pub s_cep_disabled: bool,
    pub peer_opt_seen: bool,
    pub rx_opt_disabled: bool,
    pub tx_opt_disabled: bool,
    pub synack_sent_ip_ecn: u8,
    pub accecn: AccEcnState,
}

/// Two-endpoint real-`Connection` harness for L4 AccECN Replay-BFS proofs and
/// differential adversarial tests (SACK, TS, TFO, RTO, MSS shrink, reorder, reverse data/FIN,
/// idle wrap, 29B budget).
pub struct AccEcnPairHarness {
    cli: Box<Connection>,
    srv: Box<Connection>,
    pool: TxPool,
    cli_ip: IpMetadata,
    srv_ip: IpMetadata,
    cli_tuple: Tuple,
    srv_tuple: Tuple,
}

impl AccEcnPairHarness {
    pub fn new(
        cli_cfg: ConnectionConfig,
        srv_cfg: ConnectionConfig,
        cli_iss: u32,
        srv_iss: u32,
        now: u64,
        tfo_syn_data: Option<&[u8]>,
    ) -> Self {
        let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1)), 43000);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)), 8080);
        let cli_tuple = Tuple { local: cli_addr, remote: srv_addr };
        let srv_tuple = Tuple { local: srv_addr, remote: cli_addr };
        let cli_ip = IpMetadata { source: cli_addr.ip(), destination: srv_addr.ip() };
        let srv_ip = IpMetadata { source: srv_addr.ip(), destination: cli_addr.ip() };
        let cli_shared = SharedConfig::try_new(cli_cfg).expect("valid cli cfg");
        let srv_shared = SharedConfig::try_new(srv_cfg).expect("valid srv cfg");
        let mut pool = TxPool::heap_default();
        let mut cli = Connection::active_in_endpoint(
            cli_tuple,
            cli_shared,
            cli_iss,
            now,
            None,
            None,
            None,
        )
        .expect("active");
        if let Some(data) = tfo_syn_data {
            let _ = cli
                .prepare_fast_open_without_cookie_in(&mut pool, Some(1000), data, usize::MAX)
                .expect("prepare tfo");
        }
        let mut buf = [0u8; 2048];
        let syn_out = cli
            .transmit_selected_in(&mut pool, now, &mut buf, 1500, true, false)
            .unwrap()
            .expect("SYN");
        let syn_seg = wire::parse(cli_ip, &buf[..syn_out.total_len]).unwrap();
        let mut srv = Connection::passive_in_endpoint(
            srv_tuple,
            srv_shared,
            srv_iss,
            now.saturating_add(1),
            &syn_seg,
            0,
            tfo_syn_data.is_some(),
            RxTimestamps::default(),
            Default::default(),
            None,
            None,
            None,
        )
        .expect("passive");
        if tfo_syn_data.is_some() {
            srv.passive_fast_open(None, true);
        }
        Self {
            cli,
            srv,
            pool,
            cli_ip,
            srv_ip,
            cli_tuple,
            srv_tuple,
        }
    }

    pub fn complete_handshake(&mut self, now: u64) -> (Vec<u8>, Vec<u8>) {
        let (synack, _) = self.srv_tx(now).expect("SYN-ACK");
        self.cli_rx(now + 1, 0, &synack);
        let (ack3, _) = self.cli_tx(now + 1).expect("3rd-leg ACK");
        self.srv_rx(now + 2, 0, &ack3);
        (synack, ack3)
    }

    pub fn cli_ip(&self) -> IpMetadata { self.cli_ip }
    pub fn srv_ip(&self) -> IpMetadata { self.srv_ip }
    pub fn cli_ports(&self) -> (u16, u16) { (self.cli_tuple.local.port(), self.cli_tuple.remote.port()) }
    pub fn srv_ports(&self) -> (u16, u16) { (self.srv_tuple.local.port(), self.srv_tuple.remote.port()) }

    pub fn cli_write(&mut self, data: &[u8]) -> usize {
        self.cli
            .queue_write_in(&mut self.pool, data, true, false, false, None)
            .unwrap_or(0)
    }

    pub fn srv_write(&mut self, data: &[u8]) -> usize {
        self.srv
            .queue_write_in(&mut self.pool, data, true, false, false, None)
            .unwrap_or(0)
    }

    #[allow(dead_code)]
    pub fn cli_shutdown(&mut self) {
        let _ = self.cli.shutdown();
    }

    pub fn srv_shutdown(&mut self) {
        let _ = self.srv.shutdown();
    }

    pub fn cli_tx(&mut self, now: u64) -> Option<(Vec<u8>, u8)> {
        self.cli_tx_cap(now, 1500)
    }

    pub fn cli_tx_cap(&mut self, now: u64, packet_limit: usize) -> Option<(Vec<u8>, u8)> {
        let mut buf = alloc::vec![0u8; packet_limit.max(256)];
        let out = self
            .cli
            .transmit_selected_in(&mut self.pool, now, &mut buf, packet_limit, true, false)
            .unwrap()?;
        buf.truncate(out.total_len);
        Some((buf, self.cli.last_output_ecn()))
    }

    pub fn srv_tx(&mut self, now: u64) -> Option<(Vec<u8>, u8)> {
        self.srv_tx_cap(now, 1500)
    }

    #[allow(dead_code)]
    pub fn srv_tx_cap(&mut self, now: u64, packet_limit: usize) -> Option<(Vec<u8>, u8)> {
        let mut buf = alloc::vec![0u8; packet_limit.max(256)];
        let out = self
            .srv
            .transmit_selected_in(&mut self.pool, now, &mut buf, packet_limit, true, false)
            .unwrap()?;
        buf.truncate(out.total_len);
        Some((buf, self.srv.last_output_ecn()))
    }

    pub fn cli_rx(&mut self, now: u64, tc: u8, bytes: &[u8]) {
        let seg = wire::parse(self.srv_ip, bytes).unwrap();
        self.cli
            .input_validated_in(
                &mut self.pool,
                now,
                tc,
                &seg,
                &RxPacketMetadata::default(),
                None,
            )
            .unwrap();
    }

    pub fn srv_rx(&mut self, now: u64, tc: u8, bytes: &[u8]) {
        let seg = wire::parse(self.cli_ip, bytes).unwrap();
        self.srv
            .input_validated_in(
                &mut self.pool,
                now,
                tc,
                &seg,
                &RxPacketMetadata::default(),
                None,
            )
            .unwrap();
    }

    pub fn cli_timeout(&mut self, now: u64) {
        self.cli.timeout(now).unwrap();
    }

    pub fn srv_timeout(&mut self, now: u64) {
        self.srv.timeout(now).unwrap();
    }

    pub fn cli_next_deadline(&self) -> Option<u64> {
        self.cli.next_deadline()
    }

    pub fn srv_next_deadline(&self) -> Option<u64> {
        self.srv.next_deadline()
    }

    pub fn cli_lower_mss(&mut self, mss: u16) -> Result<(), Error> {
        self.cli.lower_mss(mss)
    }

    pub fn srv_set_synack_sent_ip_ecn(&mut self, ecn: u8) {
        self.srv.cold.accecn.set_synack_sent_ip_ecn(ecn);
    }

    pub fn cli_read_all(&mut self) -> Vec<u8> {
        let n = self.cli.receive.readable();
        if n == 0 {
            return Vec::new();
        }
        let mut out = alloc::vec![0u8; n];
        match self.cli.read_stream(&mut out) {
            Ok((got, _, _)) => {
                out.truncate(got);
                out
            }
            Err(_) => Vec::new(),
        }
    }

    pub fn srv_read_all(&mut self) -> Vec<u8> {
        let n = self.srv.receive.readable();
        if n == 0 {
            return Vec::new();
        }
        let mut out = alloc::vec![0u8; n];
        match self.srv.read_stream(&mut out) {
            Ok((got, _, _)) => {
                out.truncate(got);
                out
            }
            Err(_) => Vec::new(),
        }
    }

    fn snap(c: &Connection) -> AccEcnConnSnapshot {
        let info = c.transport_info_at(c.now);
        let a = &c.cold.accecn;
        let sacked_bytes = c
            .scoreboard
            .ranges()
            .iter()
            .fold(0u32, |acc, &(l, r)| acc.saturating_add(r.distance_from(l)));
        AccEcnConnSnapshot {
            state: c.state,
            is_accecn: c.accecn,
            r_cep: a.r_cep,
            s_cep: a.s_cep,
            s_cep_at_ceb: a.s_cep_at_ceb,
            r_e0b: a.r_e0b(),
            r_ceb: a.r_ceb(),
            r_e1b: a.r_e1b(),
            s_e0b: a.s_e0b(),
            s_ceb: a.s_ceb(),
            s_e1b: a.s_e1b(),
            cwnd: info.cwnd,
            ssthresh: info.ssthresh,
            ecn_negotiated: info.ecn_negotiated,
            ecn_response: info.ecn_response,
            ecn_paused: c.ecn_pause.is_some(),
            snd_una: c.snd_una.0,
            snd_nxt: c.snd_nxt.0,
            rcv_nxt: c.receive.next().0,
            has_pending_report: c.receive.has_pending_report(),
            has_sack_blocks: c.receive.has_sack_blocks(),
            ack_pending: c.ack_pending,
            third_ack_pending: a.third_ack_pending(),
            bleached: a.bleached(),
            mss: c.mss as u16,
            sacked_bytes,
            send_ect: a.send_ect(),
            s_cep_disabled: a.s_cep_disabled(),
            peer_opt_seen: a.peer_opt_seen(),
            rx_opt_disabled: a.rx_opt_disabled(),
            tx_opt_disabled: a.tx_opt_disabled(),
            synack_sent_ip_ecn: a.synack_sent_ip_ecn(),
            accecn: a.clone(),
        }
    }

    pub fn cli_snapshot(&self) -> AccEcnConnSnapshot { Self::snap(&self.cli) }
    pub fn srv_snapshot(&self) -> AccEcnConnSnapshot { Self::snap(&self.srv) }

    pub fn encode_segment(
        ip: IpMetadata,
        h: Header,
        opts: &Options,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut raw_opts = [0u8; 40];
        let olen = wire::write_options(opts, &mut raw_opts);
        let mut out = alloc::vec![0u8; 20 + olen + payload.len()];
        let n = wire::encode(ip, h, &raw_opts[..olen], payload, &mut out).unwrap();
        out.truncate(n);
        out
    }

    pub fn strip_accecn_option(ip: IpMetadata, pkt: &[u8]) -> Vec<u8> {
        Self::replace_accecn_option(ip, pkt, None)
    }

    pub fn replace_accecn_option(
        ip: IpMetadata,
        pkt: &[u8],
        opt: Option<AccEcnOption>,
    ) -> Vec<u8> {
        let seg = wire::parse(ip, pkt).unwrap();
        let mut opts = seg.options;
        opts.accecn = opt;
        Self::encode_segment(ip, seg.header, &opts, seg.payload)
    }
}

impl Drop for AccEcnPairHarness {
    fn drop(&mut self) {
        self.cli.send.clear_chunks(&mut self.pool);
        self.srv.send.clear_chunks(&mut self.pool);
        self.pool.release_tail();
    }
}
