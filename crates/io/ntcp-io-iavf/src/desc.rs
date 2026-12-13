//! Intel IAVF 32-byte RX descriptors (Flex `RXDID=22/16/2/6` and Legacy
//! `RXDID=1`) and 16-byte TX Data / TSO Context descriptors (DPDK 26.03 ABI).

use ntcp_io::RxChecksum;
use std::mem::{align_of, size_of};

pub const RX_DESC_SIZE: usize = 32;
pub const TX_DESC_SIZE: usize = 16;
pub const IAVF_TX_MAX_DATA_SEGS: usize = 8;
pub const IAVF_TX_MIN_PKT_LEN: usize = 17;
pub const IAVF_TX_MAX_DESC_BUF_LEN: usize = 16_383;
pub const IAVF_TX_SPLIT_STRIDE: usize = 16_320;
pub const IAVF_TX_MIN_MSS: u16 = 256;
pub const IAVF_TX_MAX_MSS: u16 = 9668;
pub const IAVF_TX_MAX_TSO_LEN: u32 = 0x3_FFFF;

// 32-Byte RX Descriptor Bitfields (Flex & Legacy)
pub const RX_DESC_QW1_DD: u64 = 1 << 0;

#[cfg(test)]
pub const RX_FLEX_STAT0_DD: u16 = 1 << 0;
pub const RX_FLEX_STAT0_EOF: u16 = 1 << 1;
pub const RX_FLEX_STAT0_HBO: u16 = 1 << 2;
pub const RX_FLEX_STAT0_L3L4P: u16 = 1 << 3;
pub const RX_FLEX_STAT0_IPE: u16 = 1 << 4;
pub const RX_FLEX_STAT0_L4E: u16 = 1 << 5;
pub const RX_FLEX_STAT0_RXE: u16 = 1 << 10;
pub const RX_FLEX_STAT0_RSS_VALID: u16 = 1 << 12;
pub const RX_FLEX_TS_LOW_VALID: u8 = 1 << 0;
pub const RX_FLEX_FLOW_ID_INVALID: u32 = 0xFFFF_FFFF;
pub const RX_FLEX_PTYPE_MASK: u16 = 0x03FF;
pub const RX_PKT_LEN_MASK: u16 = 0x3FFF;

#[cfg(test)]
pub const RX_LEGACY_STAT_DD: u64 = 1 << 0;
pub const RX_LEGACY_STAT_EOF: u64 = 1 << 1;
pub const RX_LEGACY_STAT_L3L4P: u64 = 1 << 3;
pub const RX_LEGACY_STAT_FLM: u64 = 1 << 11;
pub const RX_LEGACY_FLTSTAT_SHIFT: u32 = 12;
pub const RX_LEGACY_FLTSTAT_RSS_HASH: u64 = 0x3;
pub const RX_LEGACY_ERR_RXE: u64 = 1 << 19;
pub const RX_LEGACY_ERR_HBO: u64 = 1 << 21;
pub const RX_LEGACY_ERR_IPE: u64 = 1 << 22;
pub const RX_LEGACY_ERR_L4E: u64 = 1 << 23;
pub const RX_LEGACY_ERR_OVERSIZE: u64 = 1 << 25;
pub const RX_LEGACY_PTYPE_SHIFT: u32 = 30;
pub const RX_LEGACY_PTYPE_MASK: u64 = 0xFF;
pub const RX_LEGACY_PKT_LEN_SHIFT: u32 = 38;
pub const RX_LEGACY_PKT_LEN_MASK: u64 = 0x3FFF;

// 16-Byte TX Descriptor Bitfields (Data & TSO Context)
pub const TX_DESC_DTYPE_MASK: u64 = 0xF;
pub const TX_DESC_DTYPE_DATA: u64 = 0x0;
pub const TX_DESC_DTYPE_CTX: u64 = 0x1;
pub const TX_DESC_DTYPE_DONE: u64 = 0xF;

pub const TX_DESC_CMD_SHIFT: u32 = 4;
pub const TX_DESC_CMD_MASK: u64 = 0x3FF;
pub const TX_DESC_CMD_EOP: u64 = 0x001;
pub const TX_DESC_CMD_RS: u64 = 0x002;
pub const TX_DESC_CMD_ICRC: u64 = 0x004;
pub const TX_DESC_CMD_IL2TAG1: u64 = 0x008;
pub const TX_DESC_CMD_IIPT_IPV4: u64 = 0x040;
pub const TX_DESC_CMD_IIPT_IPV4_CSUM: u64 = 0x060;
pub const TX_DESC_CMD_L4T_TCP: u64 = 0x100;
pub const TX_DESC_CMD_L4T_UDP: u64 = 0x300;

pub const TX_DESC_OFFSET_SHIFT: u32 = 16;
pub const TX_DESC_OFFSET_MASK: u64 = 0x3_FFFF;
pub const TX_DESC_LEN_MACLEN_SHIFT: u32 = 16;
pub const TX_DESC_LEN_MACLEN_MASK: u64 = 0x7F;
pub const TX_DESC_LEN_IPLEN_SHIFT: u32 = 23;
pub const TX_DESC_LEN_IPLEN_MASK: u64 = 0x7F;
pub const TX_DESC_LEN_L4LEN_SHIFT: u32 = 30;
pub const TX_DESC_LEN_L4LEN_MASK: u64 = 0x0F;
pub const TX_DESC_BSZ_SHIFT: u32 = 34;
pub const TX_DESC_BSZ_MASK: u64 = 0x3FFF;
pub const TX_DESC_L2TAG1_SHIFT: u32 = 48;
pub const TX_DESC_L2TAG1_MASK: u64 = 0xFFFF;

pub const TX_CTX_CMD_SHIFT: u32 = 4;
pub const TX_CTX_CMD_MASK: u64 = 0xFFFF;
pub const TX_CTX_CMD_TSO: u64 = 0x0001;
pub const TX_CTX_TLEN_SHIFT: u32 = 30;
pub const TX_CTX_TLEN_MASK: u64 = 0x3_FFFF;
pub const TX_CTX_MSS_SHIFT: u32 = 50;
pub const TX_CTX_MSS_MASK: u64 = 0x3FFF;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const IPPROTO_TCP: u8 = 6;

// --- 32-Byte RX Descriptor (`RxDesc`) & Writeback Decoders ---

/// Active 32-byte RX descriptor writeback layout selected for an RX queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RxDescProfile {
    /// E810 Flex `RXDID=22`: `QW1[12..16] = flow_id`, `QW3[24..28] = rss_hash`, PTP ts.
    FlexCommsOvs1,
    /// E810 Flex `RXDID=16`: `QW1[12..16] = rss_hash`, `QW3[24..28] = flow_id`, PTP ts.
    FlexCommsGeneric,
    /// E810 Flex `RXDID=2/6`: `QW1[12..16] = rss_hash`, no `flow_id`, PTP ts.
    FlexNic,
    /// Legacy 32B `RXDID=1` (X710 & fallback): `QW0[4..8] = rss_hash`, `QW3[28..32] = fd_id`.
    Legacy32B,
}

impl RxDescProfile {
    #[inline]
    pub const fn from_rxdid(rxdid: u8) -> Option<Self> {
        match rxdid {
            crate::RXDID_COMMS_OVS_1 => Some(Self::FlexCommsOvs1),
            crate::RXDID_COMMS_GENERIC => Some(Self::FlexCommsGeneric),
            crate::RXDID_FLEX_NIC | crate::RXDID_FLEX_NIC_2 => Some(Self::FlexNic),
            crate::RXDID_LEGACY_32B => Some(Self::Legacy32B),
            _ => None,
        }
    }

    #[cfg(test)]
    #[inline]
    pub const fn rxdid(self) -> u8 {
        match self {
            Self::FlexCommsOvs1 => crate::RXDID_COMMS_OVS_1,
            Self::FlexCommsGeneric => crate::RXDID_COMMS_GENERIC,
            Self::FlexNic => crate::RXDID_FLEX_NIC,
            Self::Legacy32B => crate::RXDID_LEGACY_32B,
        }
    }

    #[inline]
    pub const fn is_flex(self) -> bool {
        !matches!(self, Self::Legacy32B)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxCompletionMeta {
    pub pkt_len: u16,
    pub eof: bool,
    pub l3_ok: bool,
    pub l4_checksum: RxChecksum,
    pub rx_err: bool,
    pub rss_hash: Option<u32>,
    pub flow_mark: u32,
    pub ts_high: Option<u32>,
    pub ptype: u16,
}

#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxDesc {
    pub qw: [u64; 4],
}

const _: () = assert!(size_of::<RxDesc>() == RX_DESC_SIZE && align_of::<RxDesc>() == 16);

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FlexRxWriteback {
    pub rxdid: u8,
    pub ptype: u16,
    pub pkt_len: u16,
    pub status_error0: u16,
    pub l2tag1: u16,
    pub flex_meta0: u32,
    pub status_error1: u16,
    pub ts_low: u8,
    pub flex_meta1: u32,
    pub ts_high: u32,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LegacyRxWriteback {
    pub l2tag1: u16,
    pub rss_hash: u32,
    pub status_error_len: u64,
    pub fd_id: u32,
}

#[inline]
const fn decode_l3l4_csum(l3l4p: bool, ipe: bool, l4e: bool, rx_err: bool) -> (bool, RxChecksum) {
    if !l3l4p {
        return (false, RxChecksum::Unknown);
    }
    let l4 = if l4e || ipe {
        RxChecksum::Bad
    } else if rx_err {
        RxChecksum::Unknown
    } else {
        RxChecksum::Good
    };
    (!ipe && !rx_err, l4)
}

impl RxDesc {
    /// Post `pkt_addr` IOVA with zeroed `hdr_addr` (`QW1`) so `DD` starts clear.
    #[inline]
    pub const fn read_entry(pkt_addr: u64) -> Self {
        Self { qw: [pkt_addr.to_le(), 0, 0, 0] }
    }

    #[cfg(test)] #[inline] pub const fn read_pkt_addr(&self) -> u64 { u64::from_le(self.qw[0]) }
    #[cfg(test)] #[inline] pub const fn read_hdr_addr(&self) -> u64 { u64::from_le(self.qw[1]) }
    #[cfg(test)] #[inline] pub const fn is_dd(&self) -> bool { (u64::from_le(self.qw[1]) & RX_DESC_QW1_DD) != 0 }

    #[cfg(test)]
    #[inline]
    pub const fn from_flex_wb(wb: FlexRxWriteback) -> Self {
        let qw0 = (wb.rxdid as u64)
            | (((wb.ptype & RX_FLEX_PTYPE_MASK) as u64) << 16)
            | (((wb.pkt_len & RX_PKT_LEN_MASK) as u64) << 32);
        let qw1 = (wb.status_error0 as u64) | ((wb.l2tag1 as u64) << 16) | ((wb.flex_meta0 as u64) << 32);
        let qw2 = (wb.status_error1 as u64) | ((wb.ts_low as u64) << 24);
        let qw3 = (wb.flex_meta1 as u64) | ((wb.ts_high as u64) << 32);
        Self { qw: [qw0.to_le(), qw1.to_le(), qw2.to_le(), qw3.to_le()] }
    }

    #[cfg(test)]
    #[inline]
    pub const fn from_legacy_wb(wb: LegacyRxWriteback) -> Self {
        let qw0 = ((wb.l2tag1 as u64) << 16) | ((wb.rss_hash as u64) << 32);
        Self { qw: [qw0.to_le(), wb.status_error_len.to_le(), 0, ((wb.fd_id as u64) << 32).to_le()] }
    }

    #[inline]
    pub const fn decode(&self, profile: RxDescProfile) -> RxCompletionMeta {
        match profile {
            RxDescProfile::Legacy32B => self.decode_legacy(),
            _ => self.decode_flex(profile),
        }
    }

    #[inline]
    pub const fn decode_flex(&self, profile: RxDescProfile) -> RxCompletionMeta {
        let (qw0, qw1, qw2, qw3) = (
            u64::from_le(self.qw[0]), u64::from_le(self.qw[1]),
            u64::from_le(self.qw[2]), u64::from_le(self.qw[3]),
        );
        let stat0 = (qw1 & 0xFFFF) as u16;
        let rx_err = (stat0 & (RX_FLEX_STAT0_RXE | RX_FLEX_STAT0_HBO)) != 0;
        let (l3_ok, l4_checksum) = decode_l3l4_csum(
            (stat0 & RX_FLEX_STAT0_L3L4P) != 0,
            (stat0 & RX_FLEX_STAT0_IPE) != 0,
            (stat0 & RX_FLEX_STAT0_L4E) != 0,
            rx_err,
        );
        let rss_valid = (stat0 & RX_FLEX_STAT0_RSS_VALID) != 0;
        let (meta0, meta1) = ((qw1 >> 32) as u32, qw3 as u32);
        const fn valid_mark(m: u32) -> u32 {
            if m != RX_FLEX_FLOW_ID_INVALID { m } else { 0 }
        }
        let (rss_hash, flow_mark) = match profile {
            RxDescProfile::FlexCommsOvs1 => (if rss_valid { Some(meta1) } else { None }, valid_mark(meta0)),
            RxDescProfile::FlexCommsGeneric => (if rss_valid { Some(meta0) } else { None }, valid_mark(meta1)),
            RxDescProfile::FlexNic | RxDescProfile::Legacy32B => (if rss_valid { Some(meta0) } else { None }, 0),
        };
        let ts_high = if (((qw2 >> 24) as u8) & RX_FLEX_TS_LOW_VALID) != 0 { Some((qw3 >> 32) as u32) } else { None };
        RxCompletionMeta {
            pkt_len: ((qw0 >> 32) as u16) & RX_PKT_LEN_MASK,
            eof: (stat0 & RX_FLEX_STAT0_EOF) != 0,
            l3_ok,
            l4_checksum,
            rx_err,
            rss_hash,
            flow_mark,
            ts_high,
            ptype: ((qw0 >> 16) as u16) & RX_FLEX_PTYPE_MASK,
        }
    }

    #[inline]
    pub const fn decode_legacy(&self) -> RxCompletionMeta {
        let (qw0, qw1, qw3) = (u64::from_le(self.qw[0]), u64::from_le(self.qw[1]), u64::from_le(self.qw[3]));
        let rx_err = (qw1 & (RX_LEGACY_ERR_RXE | RX_LEGACY_ERR_HBO | RX_LEGACY_ERR_OVERSIZE)) != 0;
        let (l3_ok, l4_checksum) = decode_l3l4_csum(
            (qw1 & RX_LEGACY_STAT_L3L4P) != 0,
            (qw1 & RX_LEGACY_ERR_IPE) != 0,
            (qw1 & RX_LEGACY_ERR_L4E) != 0,
            rx_err,
        );
        let rss_hash = if ((qw1 >> RX_LEGACY_FLTSTAT_SHIFT) & 0x3) == RX_LEGACY_FLTSTAT_RSS_HASH {
            Some((qw0 >> 32) as u32)
        } else {
            None
        };
        RxCompletionMeta {
            pkt_len: ((qw1 >> RX_LEGACY_PKT_LEN_SHIFT) & RX_LEGACY_PKT_LEN_MASK) as u16,
            eof: (qw1 & RX_LEGACY_STAT_EOF) != 0,
            l3_ok,
            l4_checksum,
            rx_err,
            rss_hash,
            flow_mark: if (qw1 & RX_LEGACY_STAT_FLM) != 0 { (qw3 >> 32) as u32 } else { 0 },
            ts_high: None,
            ptype: ((qw1 >> RX_LEGACY_PTYPE_SHIFT) & RX_LEGACY_PTYPE_MASK) as u16,
        }
    }

    #[cfg(test)]
    #[inline]
    pub fn to_bytes(&self) -> [u8; RX_DESC_SIZE] {
        let mut out = [0u8; RX_DESC_SIZE];
        for (i, w) in self.qw.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_ne_bytes());
        }
        out
    }
}

/// Extend E810 32-bit Flex RX `ts_high` to 64-bit PHC ns via signed +/-2^31 ns wrap
/// (DPDK `iavf_tstamp_convert_32b_64b`).
#[inline]
pub const fn extend_rx_timestamp(ts_high: u32, phc_ns: u64) -> u64 {
    let delta = ts_high.wrapping_sub(phc_ns as u32);
    if delta > 0x7FFF_FFFF {
        phc_ns.wrapping_sub((phc_ns as u32).wrapping_sub(ts_high) as u64)
    } else {
        phc_ns.wrapping_add(delta as u64)
    }
}

// --- 16-Byte TX Descriptor (`TxDesc`) — Data & TSO Context ---

#[inline]
pub const fn encode_tx_offset(l2_len: u16, l3_len: u16, l4_len: u16) -> u64 {
    ((((l2_len >> 1) as u64) & TX_DESC_LEN_MACLEN_MASK) << TX_DESC_LEN_MACLEN_SHIFT)
        | ((((l3_len >> 2) as u64) & TX_DESC_LEN_IPLEN_MASK) << TX_DESC_LEN_IPLEN_SHIFT)
        | ((((l4_len >> 2) as u64) & TX_DESC_LEN_L4LEN_MASK) << TX_DESC_LEN_L4LEN_SHIFT)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxOffload {
    pub ipv4_csum: bool,
    pub tcp_csum: bool,
    pub udp_csum: bool,
    pub l2_len: u16,
    pub l3_len: u16,
    pub l4_len: u16,
    pub l2_tag1: u16,
}

impl TxOffload {
    #[inline]
    pub const fn none() -> Self {
        Self { ipv4_csum: false, tcp_csum: false, udp_csum: false, l2_len: 0, l3_len: 0, l4_len: 0, l2_tag1: 0 }
    }

    #[inline]
    pub const fn ipv4_tcp(l2_len: u16, l3_len: u16, l4_len: u16, ipv4_csum: bool, tcp_csum: bool) -> Self {
        Self { ipv4_csum, tcp_csum, udp_csum: false, l2_len, l3_len, l4_len, l2_tag1: 0 }
    }

    #[inline]
    pub const fn has_csum_offload(self) -> bool {
        self.ipv4_csum || self.tcp_csum || self.udp_csum
    }

    #[inline]
    pub const fn cmd_bits(self) -> u64 {
        let mut cmd = if self.ipv4_csum {
            TX_DESC_CMD_IIPT_IPV4_CSUM
        } else if self.tcp_csum || self.udp_csum {
            TX_DESC_CMD_IIPT_IPV4
        } else {
            0
        };
        if self.tcp_csum {
            cmd |= TX_DESC_CMD_L4T_TCP;
        } else if self.udp_csum {
            cmd |= TX_DESC_CMD_L4T_UDP;
        }
        if self.l2_tag1 != 0 {
            cmd |= TX_DESC_CMD_IL2TAG1;
        }
        cmd
    }

    #[inline]
    pub const fn offset_bits(self) -> u64 {
        if self.has_csum_offload() { encode_tx_offset(self.l2_len, self.l3_len, self.l4_len) } else { 0 }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TsoParams {
    pub l2_len: u16,
    pub l3_len: u16,
    pub l4_len: u16,
    pub tlen: u32,
    pub mss: u16,
    pub l2_tag1: u16,
}

impl TsoParams {
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.l2_len >= 14
            && (self.l2_len & 1) == 0
            && ((self.l2_len >> 1) as u64) <= TX_DESC_LEN_MACLEN_MASK
            && self.l3_len >= 20 && self.l3_len <= 60 && (self.l3_len & 3) == 0
            && self.l4_len >= 20 && self.l4_len <= 60 && (self.l4_len & 3) == 0
            && self.tlen > 0 && self.tlen <= IAVF_TX_MAX_TSO_LEN
            && self.mss >= IAVF_TX_MIN_MSS && self.mss <= IAVF_TX_MAX_MSS
    }

    #[inline]
    pub const fn header_len(&self) -> usize {
        (self.l2_len as usize) + (self.l3_len as usize) + (self.l4_len as usize)
    }

    #[inline]
    pub const fn offset_bits(&self) -> u64 {
        encode_tx_offset(self.l2_len, self.l3_len, self.l4_len)
    }
}

#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxDesc {
    pub qw: [u64; 2],
}

const _: () = assert!(size_of::<TxDesc>() == TX_DESC_SIZE && align_of::<TxDesc>() == 16);

#[cfg(test)]
macro_rules! tx_qw1_getters {
    ($($name:ident => ($shift:expr, $mask:expr, $ret:ty)),* $(,)?) => {$(
        #[inline]
        pub const fn $name(&self) -> $ret { ((self.qw1() >> $shift) & $mask) as $ret }
    )*};
}

impl TxDesc {
    #[inline]
    pub const fn data_segment(buffer_addr: u64, buf_size: u16) -> Self {
        debug_assert!(buf_size > 0 && (buf_size as usize) <= IAVF_TX_MAX_DESC_BUF_LEN);
        let qw1 = TX_DESC_DTYPE_DATA | (((buf_size as u64) & TX_DESC_BSZ_MASK) << TX_DESC_BSZ_SHIFT);
        Self { qw: [buffer_addr.to_le(), qw1.to_le()] }
    }

    #[inline]
    pub const fn data(buffer_addr: u64, buf_size: u16, cmd: u64, offset_bits: u64, l2_tag1: u16) -> Self {
        debug_assert!(buf_size > 0 && (buf_size as usize) <= IAVF_TX_MAX_DESC_BUF_LEN);
        let qw1 = TX_DESC_DTYPE_DATA
            | ((cmd & TX_DESC_CMD_MASK) << TX_DESC_CMD_SHIFT)
            | (offset_bits & (TX_DESC_OFFSET_MASK << TX_DESC_OFFSET_SHIFT))
            | (((buf_size as u64) & TX_DESC_BSZ_MASK) << TX_DESC_BSZ_SHIFT)
            | (((l2_tag1 as u64) & TX_DESC_L2TAG1_MASK) << TX_DESC_L2TAG1_SHIFT);
        Self { qw: [buffer_addr.to_le(), qw1.to_le()] }
    }

    #[cfg(test)]
    #[inline]
    pub const fn data_eop(buffer_addr: u64, buf_size: u16, offload: TxOffload, report_status: bool) -> Self {
        let cmd = TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | offload.cmd_bits() | if report_status { TX_DESC_CMD_RS } else { 0 };
        Self::data(buffer_addr, buf_size, cmd, offload.offset_bits(), offload.l2_tag1)
    }

    #[inline]
    pub const fn tso_context(params: TsoParams) -> Self {
        debug_assert!(params.is_valid());
        let qw1 = TX_DESC_DTYPE_CTX
            | ((TX_CTX_CMD_TSO & TX_CTX_CMD_MASK) << TX_CTX_CMD_SHIFT)
            | (((params.tlen as u64) & TX_CTX_TLEN_MASK) << TX_CTX_TLEN_SHIFT)
            | (((params.mss as u64) & TX_CTX_MSS_MASK) << TX_CTX_MSS_SHIFT);
        Self { qw: [0, qw1.to_le()] }
    }

    #[cfg(test)] #[inline] pub const fn qw0(&self) -> u64 { u64::from_le(self.qw[0]) }
    #[cfg(test)] #[inline] pub const fn qw1(&self) -> u64 { u64::from_le(self.qw[1]) }
    #[cfg(test)] #[inline] pub const fn is_done(&self) -> bool { self.dtype() == TX_DESC_DTYPE_DONE }

    #[cfg(test)]
    tx_qw1_getters! {
        dtype => (0, TX_DESC_DTYPE_MASK, u64),
        data_cmd => (TX_DESC_CMD_SHIFT, TX_DESC_CMD_MASK, u64),
        data_buf_size => (TX_DESC_BSZ_SHIFT, TX_DESC_BSZ_MASK, u16),
        data_l2tag1 => (TX_DESC_L2TAG1_SHIFT, TX_DESC_L2TAG1_MASK, u16),
        ctx_cmd => (TX_CTX_CMD_SHIFT, TX_CTX_CMD_MASK, u64),
        ctx_tlen => (TX_CTX_TLEN_SHIFT, TX_CTX_TLEN_MASK, u32),
        ctx_mss => (TX_CTX_MSS_SHIFT, TX_CTX_MSS_MASK, u16),
    }

    #[cfg(test)]
    #[inline]
    pub const fn data_offset_fields(&self) -> (u8, u8, u8) {
        let q = self.qw1();
        (
            ((q >> TX_DESC_LEN_MACLEN_SHIFT) & TX_DESC_LEN_MACLEN_MASK) as u8,
            ((q >> TX_DESC_LEN_IPLEN_SHIFT) & TX_DESC_LEN_IPLEN_MASK) as u8,
            ((q >> TX_DESC_LEN_L4LEN_SHIFT) & TX_DESC_LEN_L4LEN_MASK) as u8,
        )
    }
}

// --- TX Header Parsing & Hardware CSUM / TSO Precondition Helpers ---

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4HeaderInfo {
    pub l2_len: u16,
    pub l3_len: u16,
    pub protocol: u8,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4TcpHeaderInfo {
    pub l2_len: u16,
    pub l3_len: u16,
    pub l4_len: u16,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
}

impl Ipv4TcpHeaderInfo {
    #[inline]
    pub const fn total_header_len(&self) -> usize {
        (self.l2_len as usize) + (self.l3_len as usize) + (self.l4_len as usize)
    }
}

#[inline]
pub fn parse_ipv4_header(header: &[u8]) -> Option<Ipv4HeaderInfo> {
    if header.len() < 34 || u16::from_be_bytes([header[12], header[13]]) != ETHERTYPE_IPV4 || (header[14] >> 4) != 4 {
        return None;
    }
    let l3_len = usize::from(header[14] & 0x0F) * 4;
    if l3_len < 20 || header.len() < 14 + l3_len {
        return None;
    }
    Some(Ipv4HeaderInfo {
        l2_len: 14,
        l3_len: l3_len as u16,
        protocol: header[23],
        src_ip: [header[26], header[27], header[28], header[29]],
        dst_ip: [header[30], header[31], header[32], header[33]],
    })
}

#[inline]
pub fn parse_ipv4_tcp_headers(header: &[u8]) -> Option<Ipv4TcpHeaderInfo> {
    let ipv4 = parse_ipv4_header(header)?;
    let tcp_off = usize::from(ipv4.l2_len) + usize::from(ipv4.l3_len);
    if ipv4.protocol != IPPROTO_TCP || header.len() < tcp_off + 20 {
        return None;
    }
    let l4_len = usize::from(header[tcp_off + 12] >> 4) * 4;
    if l4_len < 20 || header.len() < tcp_off + l4_len {
        return None;
    }
    Some(Ipv4TcpHeaderInfo {
        l2_len: ipv4.l2_len,
        l3_len: ipv4.l3_len,
        l4_len: l4_len as u16,
        src_ip: ipv4.src_ip,
        dst_ip: ipv4.dst_ip,
    })
}

/// Non-inverted 1's-complement IPv4 TCP pseudo-header sum (pass `tcp_len = 0` for TSO).
#[inline]
pub const fn ipv4_tcp_pseudo_header_csum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_len: u16) -> u16 {
    let mut sum = u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32
        + u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32
        + u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32
        + u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32
        + IPPROTO_TCP as u32
        + tcp_len as u32;
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum as u16
}

/// Zero IPv4 checksum and write `tcp_len = 0` TCP pseudo-header seed in place for TSO.
#[inline]
pub fn prepare_ipv4_tcp_tso_header(header: &mut [u8], total_pkt_len: usize, mss: u16) -> Option<TsoParams> {
    if !(IAVF_TX_MIN_MSS..=IAVF_TX_MAX_MSS).contains(&mss) {
        return None;
    }
    let info = parse_ipv4_tcp_headers(header)?;
    let hdr_len = info.total_header_len();
    let tlen = total_pkt_len.checked_sub(hdr_len).and_then(|n| u32::try_from(n).ok())?;
    if tlen == 0 || tlen > IAVF_TX_MAX_TSO_LEN {
        return None;
    }
    let ip_csum = usize::from(info.l2_len) + 10;
    header[ip_csum..ip_csum + 2].fill(0);
    let tcp_csum = usize::from(info.l2_len) + usize::from(info.l3_len) + 16;
    header[tcp_csum..tcp_csum + 2].copy_from_slice(&ipv4_tcp_pseudo_header_csum(info.src_ip, info.dst_ip, 0).to_be_bytes());
    let params = TsoParams { l2_len: info.l2_len, l3_len: info.l3_len, l4_len: info.l4_len, tlen, mss, l2_tag1: 0 };
    debug_assert!(params.is_valid());
    Some(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_tcp_header(src: [u8; 4], dst: [u8; 4], ip_opts: usize, tcp_opts: usize, total: usize) -> Vec<u8> {
        let (l3, l4) = (20 + ip_opts * 4, 20 + tcp_opts * 4);
        let mut b = vec![0u8; 14 + l3 + l4];
        (b[12], b[13], b[14], b[23], b[24], b[25]) = (0x08, 0x00, (4 << 4) | (5 + ip_opts) as u8, IPPROTO_TCP, 0xDE, 0xAD);
        b[16..18].copy_from_slice(&((total - 14).min(u16::MAX as usize) as u16).to_be_bytes());
        b[26..30].copy_from_slice(&src);
        b[30..34].copy_from_slice(&dst);
        let tcp = 14 + l3;
        (b[tcp + 12], b[tcp + 16], b[tcp + 17]) = (((5 + tcp_opts) as u8) << 4, 0xBE, 0xEF);
        b
    }

    fn ones_complement_csum(seg: &[u8], init: u32, skip_word_off: Option<usize>) -> u16 {
        let mut sum = init;
        let mut i = 0;
        while i + 1 < seg.len() {
            if skip_word_off != Some(i) {
                sum += u16::from_be_bytes([seg[i], seg[i + 1]]) as u32;
            }
            i += 2;
        }
        if i < seg.len() { sum += (u16::from(seg[i]) << 8) as u32; }
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16); }
        !(sum as u16)
    }

    #[test]
    fn descriptor_sizes_read_entry_and_flex_rxdid_profiles() {
        assert_eq!((size_of::<RxDesc>(), align_of::<RxDesc>(), size_of::<TxDesc>(), align_of::<TxDesc>()), (32, 16, 16, 16));
        assert_eq!((IAVF_TX_MAX_DATA_SEGS, IAVF_TX_MIN_PKT_LEN, IAVF_TX_MAX_DESC_BUF_LEN, IAVF_TX_SPLIT_STRIDE), (8, 17, 16_383, 16_320));
        const { assert!(IAVF_TX_SPLIT_STRIDE % 64 == 0 && IAVF_TX_SPLIT_STRIDE <= IAVF_TX_MAX_DESC_BUF_LEN) };

        let rd_desc = RxDesc::read_entry(0x0000_0001_2345_6780);
        let rd_raw = rd_desc.to_bytes();
        assert_eq!((rd_desc.read_pkt_addr(), rd_desc.read_hdr_addr(), rd_desc.is_dd()), (0x0000_0001_2345_6780, 0, false));
        assert_eq!((u64::from_le_bytes(rd_raw[0..8].try_into().unwrap()), &rd_raw[8..32]), (0x0000_0001_2345_6780, &[0u8; 24][..]));

        for (rxdid, prof, is_flex) in [
            (crate::RXDID_COMMS_OVS_1, RxDescProfile::FlexCommsOvs1, true),
            (crate::RXDID_COMMS_GENERIC, RxDescProfile::FlexCommsGeneric, true),
            (crate::RXDID_FLEX_NIC, RxDescProfile::FlexNic, true),
            (crate::RXDID_FLEX_NIC_2, RxDescProfile::FlexNic, true),
            (crate::RXDID_LEGACY_32B, RxDescProfile::Legacy32B, false),
        ] {
            assert_eq!((RxDescProfile::from_rxdid(rxdid), prof.is_flex()), (Some(prof), is_flex));
        }

        // RXDID=22 wire bytes + full decode.
        let stat_ok = RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF | RX_FLEX_STAT0_L3L4P | RX_FLEX_STAT0_RSS_VALID;
        let d22 = RxDesc::from_flex_wb(FlexRxWriteback {
            rxdid: crate::RXDID_COMMS_OVS_1, ptype: 0x0123, pkt_len: 1514, status_error0: stat_ok,
            flex_meta0: 0x42, ts_low: RX_FLEX_TS_LOW_VALID, flex_meta1: 0xA5B6_C7D8, ts_high: 0x1234_5678,
            ..Default::default()
        });
        let b = d22.to_bytes();
        assert_eq!((b[0], u16::from_le_bytes([b[2], b[3]]) & 0x03FF, u16::from_le_bytes([b[4], b[5]]) & 0x3FFF, u16::from_le_bytes([b[8], b[9]]), b[19] & 1), (22, 0x0123, 1514, stat_ok, 1));
        assert_eq!((u32::from_le_bytes(b[12..16].try_into().unwrap()), u32::from_le_bytes(b[24..28].try_into().unwrap()), u32::from_le_bytes(b[28..32].try_into().unwrap())), (0x42, 0xA5B6_C7D8, 0x1234_5678));
        assert!(d22.is_dd());
        assert_eq!(d22.decode(RxDescProfile::FlexCommsOvs1), RxCompletionMeta {
            pkt_len: 1514, eof: true, l3_ok: true, l4_checksum: RxChecksum::Good, rx_err: false,
            rss_hash: Some(0xA5B6_C7D8), flow_mark: 0x42, ts_high: Some(0x1234_5678), ptype: 0x0123,
        });

        // Flex profile swap (RXDID=16/2/6) & sentinel/valid-bit checks.
        for (prof, stat, m0, m1, ts_low, exp_rss, exp_mark, exp_ts) in [
            (RxDescProfile::FlexCommsOvs1, RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF, RX_FLEX_FLOW_ID_INVALID, 0xDEAD_BEEF, 0xFE, None, 0u32, None),
            (RxDescProfile::FlexCommsGeneric, stat_ok, 0x1122_3344, 0x777, 0, Some(0x1122_3344), 0x777, None),
            (RxDescProfile::FlexCommsGeneric, RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF | RX_FLEX_STAT0_L3L4P, 0, RX_FLEX_FLOW_ID_INVALID, 0, None, 0, None),
            (RxDescProfile::FlexNic, stat_ok, 0xCAFE_BABE, 0x1234_5678, 0, Some(0xCAFE_BABE), 0, None),
        ] {
            let m = RxDesc::from_flex_wb(FlexRxWriteback { pkt_len: 64, status_error0: stat, flex_meta0: m0, flex_meta1: m1, ts_low, ts_high: 0x9999_9999, ..Default::default() }).decode(prof);
            assert_eq!((m.rss_hash, m.flow_mark, m.ts_high), (exp_rss, exp_mark, exp_ts));
        }

        // Flex checksum & error matrix.
        let base = RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF;
        for (extra, l3_ok, l4, rx_err) in [
            (RX_FLEX_STAT0_L3L4P | RX_FLEX_STAT0_L4E, true, RxChecksum::Bad, false),
            (RX_FLEX_STAT0_L3L4P | RX_FLEX_STAT0_IPE, false, RxChecksum::Bad, false),
            (RX_FLEX_STAT0_L3L4P | RX_FLEX_STAT0_RXE, false, RxChecksum::Unknown, true),
            (RX_FLEX_STAT0_L3L4P | RX_FLEX_STAT0_HBO, false, RxChecksum::Unknown, true),
            (0, false, RxChecksum::Unknown, false),
        ] {
            let m = RxDesc::from_flex_wb(FlexRxWriteback { pkt_len: 64, status_error0: base | extra, ..Default::default() }).decode(RxDescProfile::FlexCommsOvs1);
            assert_eq!((m.l3_ok, m.l4_checksum, m.rx_err), (l3_ok, l4, rx_err));
        }
    }

    #[test]
    fn legacy_rxdid1_timestamp_wrap_and_tx_descriptors() {
        // Legacy RXDID=1 wire bytes + good & error decodes.
        let qw1 = RX_LEGACY_STAT_DD | RX_LEGACY_STAT_EOF | RX_LEGACY_STAT_L3L4P | RX_LEGACY_STAT_FLM
            | (RX_LEGACY_FLTSTAT_RSS_HASH << RX_LEGACY_FLTSTAT_SHIFT) | (0x9Au64 << RX_LEGACY_PTYPE_SHIFT)
            | (9014u64 << RX_LEGACY_PKT_LEN_SHIFT);
        let d = RxDesc::from_legacy_wb(LegacyRxWriteback { l2tag1: 0x64, rss_hash: 0x55AA_1234, status_error_len: qw1, fd_id: 0x99 });
        let raw = d.to_bytes();
        assert_eq!((u32::from_le_bytes(raw[4..8].try_into().unwrap()), u64::from_le_bytes(raw[8..16].try_into().unwrap()), u32::from_le_bytes(raw[28..32].try_into().unwrap())), (0x55AA_1234, qw1, 0x99));
        assert!(d.is_dd());
        assert_eq!(d.decode(RxDescProfile::Legacy32B), RxCompletionMeta {
            pkt_len: 9014, eof: true, l3_ok: true, l4_checksum: RxChecksum::Good, rx_err: false,
            rss_hash: Some(0x55AA_1234), flow_mark: 0x99, ts_high: None, ptype: 0x9A,
        });
        let em = RxDesc::from_legacy_wb(LegacyRxWriteback {
            rss_hash: 0x1111_2222, fd_id: 0x77, l2tag1: 0,
            status_error_len: RX_LEGACY_STAT_DD | RX_LEGACY_STAT_EOF | RX_LEGACY_STAT_L3L4P
                | (2u64 << RX_LEGACY_FLTSTAT_SHIFT) | RX_LEGACY_ERR_OVERSIZE | RX_LEGACY_ERR_L4E
                | (1518u64 << RX_LEGACY_PKT_LEN_SHIFT),
        }).decode(RxDescProfile::Legacy32B);
        assert_eq!((em.rx_err, em.l3_ok, em.l4_checksum, em.rss_hash, em.flow_mark, em.pkt_len), (true, false, RxChecksum::Bad, None, 0, 1518));

        // 32-bit Flex timestamp wrap both directions + exact match.
        assert_eq!(extend_rx_timestamp(0x0000_0020, 0x0000_0005_FFFF_FFF0), 0x0000_0006_0000_0020);
        assert_eq!(extend_rx_timestamp(0xFFFF_FFE0, 0x0000_0006_0000_0010), 0x0000_0005_FFFF_FFE0);
        assert_eq!(extend_rx_timestamp(0x0000_0010, 0x0000_0006_0000_0010), 0x0000_0006_0000_0010);

        // TX Data EOP + TSO Context bit vectors + MSS bounds + DONE writeback.
        let mut offload = TxOffload::ipv4_tcp(14, 20, 32, true, true);
        offload.l2_tag1 = 0x0123;
        let td = TxDesc::data_eop(0x0000_0002_0000_4000, 1514, offload, true);
        let cmd = TX_DESC_CMD_EOP | TX_DESC_CMD_RS | TX_DESC_CMD_ICRC | TX_DESC_CMD_IL2TAG1 | TX_DESC_CMD_IIPT_IPV4_CSUM | TX_DESC_CMD_L4T_TCP;
        assert_eq!((td.qw0(), td.dtype(), td.is_done(), td.data_cmd(), td.data_offset_fields(), td.data_buf_size(), td.data_l2tag1()), (0x0000_0002_0000_4000, TX_DESC_DTYPE_DATA, false, cmd, (7, 5, 8), 1514, 0x0123));
        assert_eq!(td.qw1(), TX_DESC_DTYPE_DATA | (cmd << 4) | (7 << 16) | (5 << 23) | (8 << 30) | (1514 << 34) | (0x0123 << 48));
        assert_eq!(TxOffload::ipv4_tcp(14, 20, 20, false, true).cmd_bits(), TX_DESC_CMD_IIPT_IPV4 | TX_DESC_CMD_L4T_TCP);

        let tso = TsoParams { l2_len: 14, l3_len: 20, l4_len: 32, tlen: 65_280, mss: 1448, l2_tag1: 0 };
        let ctx = TxDesc::tso_context(tso);
        assert_eq!((ctx.qw0(), ctx.dtype(), ctx.ctx_cmd(), ctx.ctx_tlen(), ctx.ctx_mss()), (0, TX_DESC_DTYPE_CTX, TX_CTX_CMD_TSO, 65_280, 1448));
        assert_eq!(ctx.qw1(), TX_DESC_DTYPE_CTX | (TX_CTX_CMD_TSO << 4) | (65_280 << 30) | (1448 << 50));
        for (p, ok) in [
            (TsoParams { mss: 255, ..tso }, false), (TsoParams { mss: 256, ..tso }, true),
            (TsoParams { mss: 9668, ..tso }, true), (TsoParams { mss: 9669, ..tso }, false),
            (TsoParams { tlen: 0, ..tso }, false),
        ] {
            assert_eq!(p.is_valid(), ok);
        }
        assert!(TxDesc { qw: [0, TX_DESC_DTYPE_DONE.to_le()] }.is_done());

        // Header parsing + scalar TCP pseudo-header + TSO header prep.
        let (src, dst, payload) = ([10, 20, 30, 40], [192, 168, 1, 99], b"hello world from intel e810 iavf pure rust!");
        let mut pkt = build_ipv4_tcp_header(src, dst, 1, 3, 14 + 24 + 32 + payload.len());
        pkt.extend_from_slice(payload);
        let info = parse_ipv4_tcp_headers(&pkt).unwrap();
        assert_eq!((info.l2_len, info.l3_len, info.l4_len), (14, 24, 32));
        let tcp_off = 38;
        let phdr = ipv4_tcp_pseudo_header_csum(src, dst, (32 + payload.len()) as u16);
        pkt[tcp_off + 16..tcp_off + 18].copy_from_slice(&phdr.to_be_bytes());
        assert_eq!(ones_complement_csum(&pkt[tcp_off..], 0, None), ones_complement_csum(&pkt[tcp_off..], u32::from(phdr), Some(16)));

        let tso_total = 54 + 65_280;
        let mut tso_hdr = build_ipv4_tcp_header(src, dst, 0, 0, tso_total);
        let prep = prepare_ipv4_tcp_tso_header(&mut tso_hdr, tso_total, 1448).unwrap();
        assert_eq!((prep.l2_len, prep.l3_len, prep.l4_len, prep.tlen, prep.mss), (14, 20, 20, 65_280, 1448));
        assert_eq!((&tso_hdr[24..26], u16::from_be_bytes([tso_hdr[50], tso_hdr[51]])), (&[0u8, 0][..], ipv4_tcp_pseudo_header_csum(src, dst, 0)));
        assert_ne!(ipv4_tcp_pseudo_header_csum(src, dst, 0), ipv4_tcp_pseudo_header_csum(src, dst, 1448));
        assert!(prepare_ipv4_tcp_tso_header(&mut tso_hdr, 54, 1448).is_none());
        assert!(prepare_ipv4_tcp_tso_header(&mut tso_hdr, tso_total, 128).is_none());
        assert!(prepare_ipv4_tcp_tso_header(&mut tso_hdr, tso_total, 9669).is_none());
    }
}
