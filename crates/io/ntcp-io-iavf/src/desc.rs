//! Pure-Rust Intel IAVF 32-byte RX descriptors (Flex `RXDID=22/16/2/6` and
//! Legacy `RXDID=1`) and 16-byte TX Data / TSO Context descriptors.
//!
//! Every descriptor size, byte offset, and bitfield matches Intel's E810 / X710
//! `iavf` hardware specification and DPDK 26.03 (`drivers/net/intel/iavf/`).

use ntcp_io::RxChecksum;
use std::mem::{align_of, size_of};

// ============================================================================
// Hardware Constants
// ============================================================================

/// Byte size of one Intel IAVF 32-byte RX descriptor (Flex or Legacy).
pub const RX_DESC_SIZE: usize = 32;

/// Byte size of one Intel IAVF 16-byte TX descriptor (Data or Context).
pub const TX_DESC_SIZE: usize = 16;

/// Maximum data descriptors per transmitted packet (`IAVF_TX_MAX_MTU_SEG`).
pub const IAVF_TX_MAX_DATA_SEGS: usize = 8;

/// Minimum wire packet length (bytes, excluding FCS) accepted by Intel E810 /
/// X710 TX hardware (`IAVF_TX_MIN_PKT_LEN`). Shorter frames must be zero-padded.
pub const IAVF_TX_MIN_PKT_LEN: usize = 17;

/// Maximum per-descriptor TX buffer length representable in the 14-bit
/// `TX_BUF_SZ` field (`(1 << 14) - 1 = 16_383`).
pub const IAVF_TX_MAX_DESC_BUF_LEN: usize = 16_383;

/// Safe 64-byte-aligned split stride (`<= IAVF_TX_MAX_DESC_BUF_LEN`) used when
/// auto-splitting large zero-copy TX chunks across consecutive TX descriptors.
pub const IAVF_TX_SPLIT_STRIDE: usize = 16_320;

/// Minimum hardware TSO Maximum Segment Size (`IAVF_TX_MIN_MSS`).
pub const IAVF_TX_MIN_MSS: u16 = 256;

/// Maximum hardware TSO Maximum Segment Size (`IAVF_TX_MAX_MSS`).
pub const IAVF_TX_MAX_MSS: u16 = 9668;

/// Maximum 18-bit TSO payload length (`TLEN` field mask `0x3_FFFF`).
pub const IAVF_TX_MAX_TSO_LEN: u32 = 0x3_FFFF;

// ============================================================================
// 32-Byte RX Descriptor Bitfields (Flex & Legacy)
// ============================================================================

/// Descriptor Done bit (`DD`, bit 0 of `QW1` in BOTH Flex and Legacy 32B WB).
pub const RX_DESC_QW1_DD: u64 = 1 << 0;

// Flex RX WB `status_error0` (`QW1` bytes `8..10`, LE `u16`).
pub const RX_FLEX_STAT0_DD: u16 = 1 << 0;
pub const RX_FLEX_STAT0_EOF: u16 = 1 << 1;
pub const RX_FLEX_STAT0_HBO: u16 = 1 << 2;
pub const RX_FLEX_STAT0_L3L4P: u16 = 1 << 3;
pub const RX_FLEX_STAT0_IPE: u16 = 1 << 4;
pub const RX_FLEX_STAT0_L4E: u16 = 1 << 5;
pub const RX_FLEX_STAT0_EIPE: u16 = 1 << 6;
pub const RX_FLEX_STAT0_EUDPE: u16 = 1 << 7;
pub const RX_FLEX_STAT0_RXE: u16 = 1 << 10;
pub const RX_FLEX_STAT0_RSS_VALID: u16 = 1 << 12;
pub const RX_FLEX_STAT0_L2TAG1P: u16 = 1 << 13;

// Flex RX WB `status_error1` (`QW2` bytes `16..18`, LE `u16`).
pub const RX_FLEX_STAT1_L2TAG2P: u16 = 1 << 11;

/// Flex RX WB `ts_low` (`QW2` byte `19`) bit 0: hardware PTP timestamp valid.
pub const RX_FLEX_TS_LOW_VALID: u8 = 1 << 0;

/// Sentinel value written by E810 hardware in `flow_id` when no FDIR rule matched.
pub const RX_FLEX_FLOW_ID_INVALID: u32 = 0xFFFF_FFFF;

/// Flex RX WB 10-bit packet type mask (`QW0` bytes `2..4` bits `0..=9`).
pub const RX_FLEX_PTYPE_MASK: u16 = 0x03FF;

/// 14-bit RX packet length mask (Flex `QW0` bytes `4..6` and Legacy `QW1[51:38]`).
pub const RX_PKT_LEN_MASK: u16 = 0x3FFF;

// Legacy 32B RX WB (`RXDID=1`) `QW1` (`status_error_len`, LE `u64`).
pub const RX_LEGACY_STAT_DD: u64 = 1 << 0;
pub const RX_LEGACY_STAT_EOF: u64 = 1 << 1;
pub const RX_LEGACY_STAT_L2TAG1P: u64 = 1 << 2;
pub const RX_LEGACY_STAT_L3L4P: u64 = 1 << 3;
pub const RX_LEGACY_STAT_FLM: u64 = 1 << 11;
pub const RX_LEGACY_FLTSTAT_SHIFT: u32 = 12;
pub const RX_LEGACY_FLTSTAT_MASK: u64 = 0x3 << RX_LEGACY_FLTSTAT_SHIFT;
pub const RX_LEGACY_FLTSTAT_RSS_HASH: u64 = 0x3;
pub const RX_LEGACY_ERR_RXE: u64 = 1 << 19;
pub const RX_LEGACY_ERR_HBO: u64 = 1 << 21;
pub const RX_LEGACY_ERR_IPE: u64 = 1 << 22;
pub const RX_LEGACY_ERR_L4E: u64 = 1 << 23;
pub const RX_LEGACY_ERR_EIPE: u64 = 1 << 24;
pub const RX_LEGACY_ERR_OVERSIZE: u64 = 1 << 25;
pub const RX_LEGACY_PTYPE_SHIFT: u32 = 30;
pub const RX_LEGACY_PTYPE_MASK: u64 = 0xFF;
pub const RX_LEGACY_PKT_LEN_SHIFT: u32 = 38;
pub const RX_LEGACY_PKT_LEN_MASK: u64 = 0x3FFF;

// ============================================================================
// 16-Byte TX Descriptor Bitfields (Data & TSO Context)
// ============================================================================

/// TX descriptor `DTYPE` field mask (`QW1[3:0]`).
pub const TX_DESC_DTYPE_MASK: u64 = 0xF;
/// TX Data Descriptor (`DTYPE = 0x0`).
pub const TX_DESC_DTYPE_DATA: u64 = 0x0;
/// TX Context Descriptor (`DTYPE = 0x1`).
pub const TX_DESC_DTYPE_CTX: u64 = 0x1;
/// Hardware completion writeback marker (`DTYPE = 0xF`, written on `RS=1`).
pub const TX_DESC_DTYPE_DONE: u64 = 0xF;

// TX Data Descriptor `CMD` field (`QW1[13:4]`).
pub const TX_DESC_CMD_SHIFT: u32 = 4;
pub const TX_DESC_CMD_MASK: u64 = 0x3FF;
/// End of Packet.
pub const TX_DESC_CMD_EOP: u64 = 0x001;
/// Report Status (hardware writes `DTYPE = 0xF` on completion).
pub const TX_DESC_CMD_RS: u64 = 0x002;
/// Insert Ethernet CRC / FCS (required on EOP descriptor).
pub const TX_DESC_CMD_ICRC: u64 = 0x004;
/// Insert VLAN tag from `L2TAG1`.
pub const TX_DESC_CMD_IL2TAG1: u64 = 0x008;
/// Inner IP packet type: IPv6.
pub const TX_DESC_CMD_IIPT_IPV6: u64 = 0x020;
/// Inner IP packet type: IPv4 without IPv4 header checksum offload.
pub const TX_DESC_CMD_IIPT_IPV4: u64 = 0x040;
/// Inner IP packet type: IPv4 with hardware IPv4 header checksum offload.
pub const TX_DESC_CMD_IIPT_IPV4_CSUM: u64 = 0x060;
/// L4 transport type: TCP checksum offload.
pub const TX_DESC_CMD_L4T_TCP: u64 = 0x100;
/// L4 transport type: SCTP checksum offload.
pub const TX_DESC_CMD_L4T_SCTP: u64 = 0x200;
/// L4 transport type: UDP checksum offload.
pub const TX_DESC_CMD_L4T_UDP: u64 = 0x300;

// TX Data Descriptor `OFFSET` field (`QW1[33:16]`).
pub const TX_DESC_OFFSET_SHIFT: u32 = 16;
pub const TX_DESC_OFFSET_MASK: u64 = 0x3_FFFF;
/// `MACLEN = l2_len >> 1` (7 bits at `QW1[22:16]`).
pub const TX_DESC_LEN_MACLEN_SHIFT: u32 = 16;
pub const TX_DESC_LEN_MACLEN_MASK: u64 = 0x7F;
/// `IPLEN = l3_len >> 2` (7 bits at `QW1[29:23]`).
pub const TX_DESC_LEN_IPLEN_SHIFT: u32 = 23;
pub const TX_DESC_LEN_IPLEN_MASK: u64 = 0x7F;
/// `L4LEN = l4_len >> 2` (4 bits at `QW1[33:30]`).
pub const TX_DESC_LEN_L4LEN_SHIFT: u32 = 30;
pub const TX_DESC_LEN_L4LEN_MASK: u64 = 0x0F;

/// TX Data Descriptor 14-bit buffer size (`TX_BUF_SZ` at `QW1[47:34]`).
pub const TX_DESC_BSZ_SHIFT: u32 = 34;
pub const TX_DESC_BSZ_MASK: u64 = 0x3FFF;

/// TX Data Descriptor 16-bit VLAN tag (`L2TAG1` at `QW1[63:48]`).
pub const TX_DESC_L2TAG1_SHIFT: u32 = 48;
pub const TX_DESC_L2TAG1_MASK: u64 = 0xFFFF;

// TX TSO Context Descriptor (`DTYPE = 0x1`) fields in `QW1`.
pub const TX_CTX_CMD_SHIFT: u32 = 4;
pub const TX_CTX_CMD_MASK: u64 = 0xFFFF;
/// Enable hardware TCP Segmentation Offload in context descriptor.
pub const TX_CTX_CMD_TSO: u64 = 0x0001;
/// 18-bit TSO payload length `TLEN = pkt_len - (l2 + l3 + l4)` at `QW1[47:30]`.
pub const TX_CTX_TLEN_SHIFT: u32 = 30;
pub const TX_CTX_TLEN_MASK: u64 = 0x3_FFFF;
/// 14-bit TSO MSS (`256..=9668`) at `QW1[63:50]`.
pub const TX_CTX_MSS_SHIFT: u32 = 50;
pub const TX_CTX_MSS_MASK: u64 = 0x3FFF;

// ============================================================================
// 32-Byte RX Descriptor (`RxDesc`) & Writeback Decoders
// ============================================================================

/// Active 32-byte RX descriptor writeback layout selected for an RX queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RxDescProfile {
    /// E810 Flex Comms OVS 1 (`RXDID=22`): `QW1[12..16] = flow_id` (valid iff
    /// `!= 0xFFFF_FFFF`), `QW3[24..28] = rss_hash`, flex PTP timestamp.
    FlexCommsOvs1,
    /// E810 Flex Comms Generic (`RXDID=16`): `QW1[12..16] = rss_hash`,
    /// `QW3[24..28] = flow_id` (valid iff `!= 0xFFFF_FFFF`), flex PTP timestamp.
    FlexCommsGeneric,
    /// E810 Flex NIC (`RXDID=2` / `RXDID=6`): `QW1[12..16] = rss_hash`, no
    /// `flow_id`, flex PTP timestamp.
    FlexNic,
    /// Legacy 32-byte base descriptor (`RXDID=1`, X710 & fallback):
    /// `QW0[4..8] = rss_hash`, `QW1 = status_error_len`, `QW3[28..32] = fd_id`.
    Legacy32B,
}

impl RxDescProfile {
    /// Map a negotiated hardware `RXDID` (`virtchnl.h`) to its decode profile.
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

    /// Return the canonical hardware `RXDID` number for this profile.
    #[inline]
    pub const fn rxdid(self) -> u8 {
        match self {
            Self::FlexCommsOvs1 => crate::RXDID_COMMS_OVS_1,
            Self::FlexCommsGeneric => crate::RXDID_COMMS_GENERIC,
            Self::FlexNic => crate::RXDID_FLEX_NIC,
            Self::Legacy32B => crate::RXDID_LEGACY_32B,
        }
    }

    /// Returns `true` for 32-byte Flex descriptor profiles (`RXDID=22/16/2/6`).
    #[inline]
    pub const fn is_flex(self) -> bool {
        !matches!(self, Self::Legacy32B)
    }
}

/// Compact hardware metadata decoded from one 32-byte RX writeback descriptor.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxCompletionMeta {
    /// Received byte count in this descriptor (14-bit hardware field; for
    /// reassembled multi-segment packets `RxRing` updates this to total bytes).
    pub pkt_len: u16,
    /// End-of-Frame (`EOF=1`): final descriptor of the packet.
    pub eof: bool,
    /// Hardware verified the L3 (IPv4) header checksum with no error.
    pub l3_ok: bool,
    /// Hardware verdict on transport (L4 TCP/UDP) checksum.
    pub l4_checksum: RxChecksum,
    /// Hardware reported a fatal receive error (`RXE`, `HBO`, or `OVERSIZE`).
    pub rx_err: bool,
    /// Hardware RSS hash when valid (`RSS_VALID` on Flex; `FLTSTAT == 3` on Legacy).
    pub rss_hash: Option<u32>,
    /// Flow Director / FDIR mark (`0` when unmatched or unsupported by profile).
    pub flow_mark: u32,
    /// Lower 32 bits of the 64-bit PHC receive timestamp (ns) when `TS_VALID=1`.
    pub ts_high: Option<u32>,
    /// Hardware packet type (`10`-bit on Flex, `8`-bit on Legacy).
    pub ptype: u16,
}

/// Raw 32-byte Intel IAVF RX descriptor (16-byte aligned, little-endian QWs).
///
/// Used both in Read format (posted to hardware during RX refill) and in
/// Writeback format (written back by hardware upon packet completion).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxDesc {
    /// Four little-endian 64-bit quadwords (`QW0..=QW3`).
    pub qw: [u64; 4],
}

const _: () = assert!(size_of::<RxDesc>() == RX_DESC_SIZE);
const _: () = assert!(align_of::<RxDesc>() == 16);

/// Parameters for synthesizing a Flex RX writeback descriptor (offline tests &
/// software-loopback harnesses).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FlexRxWriteback {
    pub rxdid: u8,
    pub ptype: u16,
    pub pkt_len: u16,
    pub status_error0: u16,
    pub l2tag1: u16,
    /// `QW1[12..16]`: `flow_id` for `RXDID=22`, `rss_hash` for `RXDID=16/2/6`.
    pub flex_meta0: u32,
    pub status_error1: u16,
    pub ts_low: u8,
    /// `QW3[24..28]`: `rss_hash` for `RXDID=22`, `flow_id` for `RXDID=16`.
    pub flex_meta1: u32,
    pub ts_high: u32,
}

/// Parameters for synthesizing a Legacy 32B (`RXDID=1`) RX writeback descriptor.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LegacyRxWriteback {
    pub l2tag1: u16,
    pub rss_hash: u32,
    pub status_error_len: u64,
    pub fd_id: u32,
}

impl RxDesc {
    /// Build a 32-byte RX Read descriptor posting `pkt_addr` (IOVA) to hardware.
    ///
    /// Zeroes `hdr_addr` (`QW1`) so the hardware `DD` bit (bit 0 of `QW1`) is
    /// unconditionally cleared prior to posting.
    #[inline]
    pub const fn read_entry(pkt_addr: u64) -> Self {
        Self {
            qw: [pkt_addr.to_le(), 0, 0, 0],
        }
    }

    /// Return the little-endian decoded `QW0` (`pkt_addr` in Read format).
    #[inline]
    pub const fn read_pkt_addr(&self) -> u64 {
        u64::from_le(self.qw[0])
    }

    /// Return the little-endian decoded `QW1` (`hdr_addr` in Read format).
    #[inline]
    pub const fn read_hdr_addr(&self) -> u64 {
        u64::from_le(self.qw[1])
    }

    /// Returns `true` when hardware has set the Descriptor Done (`DD`) bit.
    ///
    /// Bit 0 of `QW1` is `DD` in both Flex (`status_error0[0]`) and Legacy
    /// (`status_error_len[0]`) 32-byte writeback descriptors.
    #[inline]
    pub const fn is_dd(&self) -> bool {
        (u64::from_le(self.qw[1]) & RX_DESC_QW1_DD) != 0
    }

    /// Construct a Flex RX writeback descriptor from structured fields.
    #[inline]
    pub const fn from_flex_wb(wb: FlexRxWriteback) -> Self {
        let qw0 = (wb.rxdid as u64)
            | (((wb.ptype & RX_FLEX_PTYPE_MASK) as u64) << 16)
            | (((wb.pkt_len & RX_PKT_LEN_MASK) as u64) << 32);
        let qw1 =
            (wb.status_error0 as u64) | ((wb.l2tag1 as u64) << 16) | ((wb.flex_meta0 as u64) << 32);
        let qw2 = (wb.status_error1 as u64) | ((wb.ts_low as u64) << 24);
        let qw3 = (wb.flex_meta1 as u64) | ((wb.ts_high as u64) << 32);
        Self {
            qw: [qw0.to_le(), qw1.to_le(), qw2.to_le(), qw3.to_le()],
        }
    }

    /// Construct a Legacy 32-byte (`RXDID=1`) RX writeback descriptor.
    #[inline]
    pub const fn from_legacy_wb(wb: LegacyRxWriteback) -> Self {
        let qw0 = ((wb.l2tag1 as u64) << 16) | ((wb.rss_hash as u64) << 32);
        let qw1 = wb.status_error_len;
        let qw2 = 0u64;
        let qw3 = (wb.fd_id as u64) << 32;
        Self {
            qw: [qw0.to_le(), qw1.to_le(), qw2.to_le(), qw3.to_le()],
        }
    }

    /// Decode this writeback descriptor according to `profile`.
    #[inline]
    pub const fn decode(&self, profile: RxDescProfile) -> RxCompletionMeta {
        match profile {
            RxDescProfile::FlexCommsOvs1
            | RxDescProfile::FlexCommsGeneric
            | RxDescProfile::FlexNic => self.decode_flex(profile),
            RxDescProfile::Legacy32B => self.decode_legacy(),
        }
    }

    /// Decode a 32-byte Flex RX writeback descriptor (`RXDID=22/16/2/6`).
    #[inline]
    pub const fn decode_flex(&self, profile: RxDescProfile) -> RxCompletionMeta {
        let qw0 = u64::from_le(self.qw[0]);
        let qw1 = u64::from_le(self.qw[1]);
        let qw2 = u64::from_le(self.qw[2]);
        let qw3 = u64::from_le(self.qw[3]);

        let ptype = ((qw0 >> 16) as u16) & RX_FLEX_PTYPE_MASK;
        let pkt_len = ((qw0 >> 32) as u16) & RX_PKT_LEN_MASK;

        let stat0 = (qw1 & 0xFFFF) as u16;
        let eof = (stat0 & RX_FLEX_STAT0_EOF) != 0;
        let l3l4p = (stat0 & RX_FLEX_STAT0_L3L4P) != 0;
        let ipe = (stat0 & RX_FLEX_STAT0_IPE) != 0;
        let l4e = (stat0 & RX_FLEX_STAT0_L4E) != 0;
        let rx_err = (stat0 & (RX_FLEX_STAT0_RXE | RX_FLEX_STAT0_HBO)) != 0;

        let (l3_ok, l4_checksum) = if l3l4p {
            let l3_good = !ipe && !rx_err;
            let l4 = if l4e || ipe {
                RxChecksum::Bad
            } else if rx_err {
                RxChecksum::Unknown
            } else {
                RxChecksum::Good
            };
            (l3_good, l4)
        } else {
            (false, RxChecksum::Unknown)
        };

        let rss_valid = (stat0 & RX_FLEX_STAT0_RSS_VALID) != 0;
        let flex_meta0 = (qw1 >> 32) as u32;
        let flex_meta1 = (qw3 & 0xFFFF_FFFF) as u32;

        let (rss_hash, flow_mark) = match profile {
            RxDescProfile::FlexCommsOvs1 => {
                let mark = if flex_meta0 != RX_FLEX_FLOW_ID_INVALID {
                    flex_meta0
                } else {
                    0
                };
                let hash = if rss_valid { Some(flex_meta1) } else { None };
                (hash, mark)
            }
            RxDescProfile::FlexCommsGeneric => {
                let hash = if rss_valid { Some(flex_meta0) } else { None };
                let mark = if flex_meta1 != RX_FLEX_FLOW_ID_INVALID {
                    flex_meta1
                } else {
                    0
                };
                (hash, mark)
            }
            RxDescProfile::FlexNic | RxDescProfile::Legacy32B => {
                let hash = if rss_valid { Some(flex_meta0) } else { None };
                (hash, 0)
            }
        };

        let ts_low = ((qw2 >> 24) & 0xFF) as u8;
        let ts_high = if (ts_low & RX_FLEX_TS_LOW_VALID) != 0 {
            Some((qw3 >> 32) as u32)
        } else {
            None
        };

        RxCompletionMeta {
            pkt_len,
            eof,
            l3_ok,
            l4_checksum,
            rx_err,
            rss_hash,
            flow_mark,
            ts_high,
            ptype,
        }
    }

    /// Decode a Legacy 32-byte RX writeback descriptor (`RXDID=1`).
    #[inline]
    pub const fn decode_legacy(&self) -> RxCompletionMeta {
        let qw0 = u64::from_le(self.qw[0]);
        let qw1 = u64::from_le(self.qw[1]);
        let qw3 = u64::from_le(self.qw[3]);

        let eof = (qw1 & RX_LEGACY_STAT_EOF) != 0;
        let l3l4p = (qw1 & RX_LEGACY_STAT_L3L4P) != 0;
        let flm = (qw1 & RX_LEGACY_STAT_FLM) != 0;
        let fltstat = (qw1 >> RX_LEGACY_FLTSTAT_SHIFT) & 0x3;

        let rx_err = (qw1 & (RX_LEGACY_ERR_RXE | RX_LEGACY_ERR_HBO | RX_LEGACY_ERR_OVERSIZE)) != 0;
        let ipe = (qw1 & RX_LEGACY_ERR_IPE) != 0;
        let l4e = (qw1 & RX_LEGACY_ERR_L4E) != 0;

        let (l3_ok, l4_checksum) = if l3l4p {
            let l3_good = !ipe && !rx_err;
            let l4 = if l4e || ipe {
                RxChecksum::Bad
            } else if rx_err {
                RxChecksum::Unknown
            } else {
                RxChecksum::Good
            };
            (l3_good, l4)
        } else {
            (false, RxChecksum::Unknown)
        };

        let ptype = ((qw1 >> RX_LEGACY_PTYPE_SHIFT) & RX_LEGACY_PTYPE_MASK) as u16;
        let pkt_len = ((qw1 >> RX_LEGACY_PKT_LEN_SHIFT) & RX_LEGACY_PKT_LEN_MASK) as u16;

        let rss_hash = if fltstat == RX_LEGACY_FLTSTAT_RSS_HASH {
            Some((qw0 >> 32) as u32)
        } else {
            None
        };
        let flow_mark = if flm { (qw3 >> 32) as u32 } else { 0 };

        RxCompletionMeta {
            pkt_len,
            eof,
            l3_ok,
            l4_checksum,
            rx_err,
            rss_hash,
            flow_mark,
            ts_high: None,
            ptype,
        }
    }

    /// Encode this descriptor into its exact 32-byte DMA wire representation.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; RX_DESC_SIZE] {
        let mut out = [0u8; RX_DESC_SIZE];
        let mut i = 0;
        while i < 4 {
            let b = self.qw[i].to_ne_bytes();
            let base = i * 8;
            out[base] = b[0];
            out[base + 1] = b[1];
            out[base + 2] = b[2];
            out[base + 3] = b[3];
            out[base + 4] = b[4];
            out[base + 5] = b[5];
            out[base + 6] = b[6];
            out[base + 7] = b[7];
            i += 1;
        }
        out
    }

    /// Decode a 32-byte DMA wire buffer into an [`RxDesc`].
    #[inline]
    pub const fn from_bytes(bytes: [u8; RX_DESC_SIZE]) -> Self {
        let qw0 = u64::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let qw1 = u64::from_ne_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let qw2 = u64::from_ne_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let qw3 = u64::from_ne_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        Self {
            qw: [qw0, qw1, qw2, qw3],
        }
    }
}

/// Extend an E810 32-bit Flex RX `ts_high` timestamp to a 64-bit PHC nanosecond
/// timestamp using a recently sampled 64-bit PHC reading `phc_ns`.
///
/// Uses signed half-range (`±2^31` ns ≈ ±2.14 s) wrap-around extension matching
/// DPDK `iavf_tstamp_convert_32b_64b`.
#[inline]
pub const fn extend_rx_timestamp(ts_high: u32, phc_ns: u64) -> u64 {
    let delta = ts_high.wrapping_sub(phc_ns as u32);
    if delta > 0x7FFF_FFFF {
        let back = (phc_ns as u32).wrapping_sub(ts_high) as u64;
        phc_ns.wrapping_sub(back)
    } else {
        phc_ns.wrapping_add(delta as u64)
    }
}

// ============================================================================
// 16-Byte TX Descriptor (`TxDesc`) — Data & TSO Context
// ============================================================================

/// Encode the 18-bit TX Data descriptor `OFFSET` bitfield (`QW1[33:16]`):
/// - `MACLEN = l2_len >> 1` (7 bits at `16..=22`)
/// - `IPLEN  = l3_len >> 2` (7 bits at `23..=29`)
/// - `L4LEN  = l4_len >> 2` (4 bits at `30..=33`)
#[inline]
pub const fn encode_tx_offset(l2_len: u16, l3_len: u16, l4_len: u16) -> u64 {
    let maclen = ((l2_len >> 1) as u64) & TX_DESC_LEN_MACLEN_MASK;
    let iplen = ((l3_len >> 2) as u64) & TX_DESC_LEN_IPLEN_MASK;
    let l4len = ((l4_len >> 2) as u64) & TX_DESC_LEN_L4LEN_MASK;
    (maclen << TX_DESC_LEN_MACLEN_SHIFT)
        | (iplen << TX_DESC_LEN_IPLEN_SHIFT)
        | (l4len << TX_DESC_LEN_L4LEN_SHIFT)
}

/// Scalar TX hardware offload configuration encoded into the EOP Data descriptor.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxOffload {
    /// Hardware computes and inserts IPv4 header checksum (`IIPT_IPV4_CSUM`).
    pub ipv4_csum: bool,
    /// Hardware completes TCP checksum (`L4T_TCP`). Requires non-inverted
    /// pseudo-header sum (with `tcp_len`) pre-populated in the TCP checksum field.
    pub tcp_csum: bool,
    /// Hardware completes UDP checksum (`L4T_UDP`).
    pub udp_csum: bool,
    /// L2 header length in bytes (even, typically `14`).
    pub l2_len: u16,
    /// L3 header length in bytes (4-byte multiple, `20..=60` for IPv4).
    pub l3_len: u16,
    /// L4 header length in bytes (4-byte multiple, `20..=60` for TCP, `8` for UDP).
    pub l4_len: u16,
    /// Optional 16-bit VLAN tag (`IL2TAG1` set when nonzero).
    pub l2_tag1: u16,
}

impl TxOffload {
    /// No hardware checksum or VLAN offload.
    #[inline]
    pub const fn none() -> Self {
        Self {
            ipv4_csum: false,
            tcp_csum: false,
            udp_csum: false,
            l2_len: 0,
            l3_len: 0,
            l4_len: 0,
            l2_tag1: 0,
        }
    }

    /// Construct scalar IPv4 / TCP offload settings.
    #[inline]
    pub const fn ipv4_tcp(
        l2_len: u16,
        l3_len: u16,
        l4_len: u16,
        ipv4_csum: bool,
        tcp_csum: bool,
    ) -> Self {
        Self {
            ipv4_csum,
            tcp_csum,
            udp_csum: false,
            l2_len,
            l3_len,
            l4_len,
            l2_tag1: 0,
        }
    }

    /// Returns `true` if any L3 or L4 checksum offload is enabled.
    #[inline]
    pub const fn has_csum_offload(self) -> bool {
        self.ipv4_csum || self.tcp_csum || self.udp_csum
    }

    /// Compute the unshifted `CMD` bits (`TX_DESC_CMD_*`) for this offload.
    ///
    /// Intel E810 / X710 hardware requires `IIPT_IPV4` (or `IIPT_IPV4_CSUM`) to
    /// locate the L4 header whenever L4 checksum offload is requested.
    #[inline]
    pub const fn cmd_bits(self) -> u64 {
        let mut cmd = 0u64;
        if self.ipv4_csum {
            cmd |= TX_DESC_CMD_IIPT_IPV4_CSUM;
        } else if self.tcp_csum || self.udp_csum {
            cmd |= TX_DESC_CMD_IIPT_IPV4;
        }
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

    /// Compute the shifted `OFFSET` field (`QW1[33:16]`) for this offload.
    #[inline]
    pub const fn offset_bits(self) -> u64 {
        if self.has_csum_offload() {
            encode_tx_offset(self.l2_len, self.l3_len, self.l4_len)
        } else {
            0
        }
    }
}

/// Hardware TCP Segmentation Offload (TSO) parameters for one aggregate packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TsoParams {
    /// L2 header length in bytes (typically `14`).
    pub l2_len: u16,
    /// L3 IPv4 header length in bytes (`20..=60`, 4-byte aligned).
    pub l3_len: u16,
    /// L4 TCP header length in bytes (`20..=60`, 4-byte aligned).
    pub l4_len: u16,
    /// Total TCP payload length (`pkt_len - (l2_len + l3_len + l4_len)`),
    /// encoded in the 18-bit `TLEN` field (`1..=262_143`).
    pub tlen: u32,
    /// Maximum Segment Size (`IAVF_TX_MIN_MSS..=IAVF_TX_MAX_MSS`, `256..=9668`).
    pub mss: u16,
    /// Optional 16-bit VLAN tag (`IL2TAG1` set when nonzero).
    pub l2_tag1: u16,
}

impl TsoParams {
    /// Validate that all header lengths, `tlen`, and `mss` satisfy Intel IAVF
    /// hardware bounds.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        let l2_ok = self.l2_len >= 14
            && (self.l2_len & 1) == 0
            && ((self.l2_len >> 1) as u64) <= TX_DESC_LEN_MACLEN_MASK;
        let l3_ok = self.l3_len >= 20 && self.l3_len <= 60 && (self.l3_len & 3) == 0;
        let l4_ok = self.l4_len >= 20 && self.l4_len <= 60 && (self.l4_len & 3) == 0;
        let tlen_ok = self.tlen > 0 && self.tlen <= IAVF_TX_MAX_TSO_LEN;
        let mss_ok = self.mss >= IAVF_TX_MIN_MSS && self.mss <= IAVF_TX_MAX_MSS;
        l2_ok && l3_ok && l4_ok && tlen_ok && mss_ok
    }

    /// Total protocol header length `l2_len + l3_len + l4_len`.
    #[inline]
    pub const fn header_len(&self) -> usize {
        (self.l2_len as usize) + (self.l3_len as usize) + (self.l4_len as usize)
    }

    /// Shifted `OFFSET` bitfield (`QW1[33:16]`) for the final EOP Data descriptor.
    #[inline]
    pub const fn offset_bits(&self) -> u64 {
        encode_tx_offset(self.l2_len, self.l3_len, self.l4_len)
    }
}

/// Raw 16-byte Intel IAVF TX descriptor (Data `DTYPE=0x0` or TSO Context
/// `DTYPE=0x1`, little-endian QWs).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxDesc {
    /// Two little-endian 64-bit quadwords (`QW0`, `QW1`).
    pub qw: [u64; 2],
}

const _: () = assert!(size_of::<TxDesc>() == TX_DESC_SIZE);
const _: () = assert!(align_of::<TxDesc>() == 16);

impl TxDesc {
    /// Build an intermediate TX Data descriptor (`DTYPE = 0x0`, `CMD = 0`,
    /// `OFFSET = 0`, `L2TAG1 = 0`).
    ///
    /// Caller must ensure `1 <= buf_size <= IAVF_TX_MAX_DESC_BUF_LEN` (`16_383`).
    #[inline]
    pub const fn data_segment(buffer_addr: u64, buf_size: u16) -> Self {
        debug_assert!(buf_size > 0 && (buf_size as usize) <= IAVF_TX_MAX_DESC_BUF_LEN);
        let qw1 =
            TX_DESC_DTYPE_DATA | (((buf_size as u64) & TX_DESC_BSZ_MASK) << TX_DESC_BSZ_SHIFT);
        Self {
            qw: [buffer_addr.to_le(), qw1.to_le()],
        }
    }

    /// Build a TX Data descriptor (`DTYPE = 0x0`) with explicit `cmd` (unshifted
    /// `TX_DESC_CMD_*` bits), shifted `offset_bits` (`QW1[33:16]`), `buf_size`
    /// (`1..=16_383`), and `l2_tag1`.
    #[inline]
    pub const fn data(
        buffer_addr: u64,
        buf_size: u16,
        cmd: u64,
        offset_bits: u64,
        l2_tag1: u16,
    ) -> Self {
        debug_assert!(buf_size > 0 && (buf_size as usize) <= IAVF_TX_MAX_DESC_BUF_LEN);
        let qw1 = TX_DESC_DTYPE_DATA
            | ((cmd & TX_DESC_CMD_MASK) << TX_DESC_CMD_SHIFT)
            | (offset_bits & (TX_DESC_OFFSET_MASK << TX_DESC_OFFSET_SHIFT))
            | (((buf_size as u64) & TX_DESC_BSZ_MASK) << TX_DESC_BSZ_SHIFT)
            | (((l2_tag1 as u64) & TX_DESC_L2TAG1_MASK) << TX_DESC_L2TAG1_SHIFT);
        Self {
            qw: [buffer_addr.to_le(), qw1.to_le()],
        }
    }

    /// Build an EOP TX Data descriptor (`DTYPE = 0x0`), automatically setting
    /// `TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC` (required by Intel HW for Ethernet
    /// FCS) plus `offload` bits and optional `RS`.
    #[inline]
    pub const fn data_eop(
        buffer_addr: u64,
        buf_size: u16,
        offload: TxOffload,
        report_status: bool,
    ) -> Self {
        let mut cmd = TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | offload.cmd_bits();
        if report_status {
            cmd |= TX_DESC_CMD_RS;
        }
        Self::data(
            buffer_addr,
            buf_size,
            cmd,
            offload.offset_bits(),
            offload.l2_tag1,
        )
    }

    /// Build a non-tunneled TX TSO Context descriptor (`DTYPE = 0x1`,
    /// `CMD = TSO (0x01)`, `TLEN`, `MSS`).
    #[inline]
    pub const fn tso_context(params: TsoParams) -> Self {
        debug_assert!(params.is_valid());
        let qw1 = TX_DESC_DTYPE_CTX
            | ((TX_CTX_CMD_TSO & TX_CTX_CMD_MASK) << TX_CTX_CMD_SHIFT)
            | (((params.tlen as u64) & TX_CTX_TLEN_MASK) << TX_CTX_TLEN_SHIFT)
            | (((params.mss as u64) & TX_CTX_MSS_MASK) << TX_CTX_MSS_SHIFT);
        Self {
            qw: [0u64.to_le(), qw1.to_le()],
        }
    }

    /// Return the decoded `QW0` (`buffer_addr` for Data, `0` for non-tunneled TSO CTX).
    #[inline]
    pub const fn qw0(&self) -> u64 {
        u64::from_le(self.qw[0])
    }

    /// Return the decoded `QW1`.
    #[inline]
    pub const fn qw1(&self) -> u64 {
        u64::from_le(self.qw[1])
    }

    /// Return the 4-bit `DTYPE` field (`QW1[3:0]`).
    #[inline]
    pub const fn dtype(&self) -> u64 {
        self.qw1() & TX_DESC_DTYPE_MASK
    }

    /// Returns `true` when hardware has written `TX_DESC_DTYPE_DONE` (`0xF`).
    #[inline]
    pub const fn is_done(&self) -> bool {
        self.dtype() == TX_DESC_DTYPE_DONE
    }

    /// Return the unshifted 10-bit Data `CMD` field (`QW1[13:4]`).
    #[inline]
    pub const fn data_cmd(&self) -> u64 {
        (self.qw1() >> TX_DESC_CMD_SHIFT) & TX_DESC_CMD_MASK
    }

    /// Return the 14-bit Data `TX_BUF_SZ` field (`QW1[47:34]`).
    #[inline]
    pub const fn data_buf_size(&self) -> u16 {
        ((self.qw1() >> TX_DESC_BSZ_SHIFT) & TX_DESC_BSZ_MASK) as u16
    }

    /// Return `(maclen, iplen, l4len)` raw encoded fields from Data `OFFSET` (`QW1[33:16]`).
    #[inline]
    pub const fn data_offset_fields(&self) -> (u8, u8, u8) {
        let q = self.qw1();
        let maclen = ((q >> TX_DESC_LEN_MACLEN_SHIFT) & TX_DESC_LEN_MACLEN_MASK) as u8;
        let iplen = ((q >> TX_DESC_LEN_IPLEN_SHIFT) & TX_DESC_LEN_IPLEN_MASK) as u8;
        let l4len = ((q >> TX_DESC_LEN_L4LEN_SHIFT) & TX_DESC_LEN_L4LEN_MASK) as u8;
        (maclen, iplen, l4len)
    }

    /// Return the 16-bit `L2TAG1` field (`QW1[63:48]`).
    #[inline]
    pub const fn data_l2tag1(&self) -> u16 {
        ((self.qw1() >> TX_DESC_L2TAG1_SHIFT) & TX_DESC_L2TAG1_MASK) as u16
    }

    /// Return the 16-bit Context `CMD` field (`QW1[19:4]`).
    #[inline]
    pub const fn ctx_cmd(&self) -> u64 {
        (self.qw1() >> TX_CTX_CMD_SHIFT) & TX_CTX_CMD_MASK
    }

    /// Return the 18-bit Context `TLEN` field (`QW1[47:30]`).
    #[inline]
    pub const fn ctx_tlen(&self) -> u32 {
        ((self.qw1() >> TX_CTX_TLEN_SHIFT) & TX_CTX_TLEN_MASK) as u32
    }

    /// Return the 14-bit Context `MSS` field (`QW1[63:50]`).
    #[inline]
    pub const fn ctx_mss(&self) -> u16 {
        ((self.qw1() >> TX_CTX_MSS_SHIFT) & TX_CTX_MSS_MASK) as u16
    }

    /// Encode this descriptor into its exact 16-byte DMA wire representation.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; TX_DESC_SIZE] {
        let b0 = self.qw[0].to_ne_bytes();
        let b1 = self.qw[1].to_ne_bytes();
        [
            b0[0], b0[1], b0[2], b0[3], b0[4], b0[5], b0[6], b0[7], b1[0], b1[1], b1[2], b1[3],
            b1[4], b1[5], b1[6], b1[7],
        ]
    }
}

// ============================================================================
// TX Header Parsing & Hardware CSUM / TSO Precondition Helpers
// ============================================================================

/// Ethernet II IPv4 EtherType (`0x0800`).
pub const ETHERTYPE_IPV4: u16 = 0x0800;

/// IP protocol number for TCP (`6`).
pub const IPPROTO_TCP: u8 = 6;

/// Parsed Ethernet + IPv4 header lengths and addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4HeaderInfo {
    pub l2_len: u16,
    pub l3_len: u16,
    pub protocol: u8,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
}

/// Parsed Ethernet + IPv4 + TCP header lengths and endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4TcpHeaderInfo {
    pub l2_len: u16,
    pub l3_len: u16,
    pub l4_len: u16,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
}

impl Ipv4TcpHeaderInfo {
    /// Combined L2 + L3 + L4 header length in bytes (`>= 54`).
    #[inline]
    pub const fn total_header_len(&self) -> usize {
        (self.l2_len as usize) + (self.l3_len as usize) + (self.l4_len as usize)
    }
}

/// Parse an Ethernet II + IPv4 header (`l2_len = 14`, `l3_len = 20..=60`).
#[inline]
pub fn parse_ipv4_header(header: &[u8]) -> Option<Ipv4HeaderInfo> {
    if header.len() < 14 + 20 {
        return None;
    }
    if u16::from_be_bytes([header[12], header[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ver_ihl = header[14];
    if (ver_ihl >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ver_ihl & 0x0F);
    if ihl < 5 {
        return None;
    }
    let l3_len = ihl * 4;
    if header.len() < 14 + l3_len {
        return None;
    }
    Some(Ipv4HeaderInfo {
        l2_len: 14,
        l3_len: l3_len as u16,
        protocol: header[14 + 9],
        src_ip: [header[26], header[27], header[28], header[29]],
        dst_ip: [header[30], header[31], header[32], header[33]],
    })
}

/// Parse an Ethernet II + IPv4 + TCP header (`l2_len = 14`, `l3_len = 20..=60`,
/// `l4_len = 20..=60`).
#[inline]
pub fn parse_ipv4_tcp_headers(header: &[u8]) -> Option<Ipv4TcpHeaderInfo> {
    let ipv4 = parse_ipv4_header(header)?;
    if ipv4.protocol != IPPROTO_TCP {
        return None;
    }
    let tcp_off = usize::from(ipv4.l2_len) + usize::from(ipv4.l3_len);
    if header.len() < tcp_off + 20 {
        return None;
    }
    let doff = usize::from(header[tcp_off + 12] >> 4);
    if doff < 5 {
        return None;
    }
    let l4_len = doff * 4;
    if header.len() < tcp_off + l4_len {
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

/// Compute the **non-inverted** 1's-complement IPv4 TCP pseudo-header sum
/// required by Intel E810 / X710 TX checksum offload and TSO hardware.
///
/// - Pass `tcp_len = (total_pkt_len - l2_len - l3_len) as u16` for scalar TCP
///   checksum offload (`L4T_TCP`).
/// - Pass `tcp_len = 0` for hardware TSO (`DTYPE=0x1` + `TSO=0x01`), because
///   hardware adds each emitted segment's TCP length automatically.
#[inline]
pub const fn ipv4_tcp_pseudo_header_csum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_len: u16) -> u16 {
    let mut sum = u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32;
    sum += u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32;
    sum += u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32;
    sum += u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32;
    sum += IPPROTO_TCP as u32;
    sum += tcp_len as u32;
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum as u16
}

/// Prepare an Ethernet + IPv4 header in place for scalar IPv4 header checksum
/// offload (`IIPT_IPV4_CSUM`), zeroing the IPv4 header checksum field.
#[inline]
pub fn prepare_ipv4_csum_header(header: &mut [u8]) -> Option<TxOffload> {
    let info = parse_ipv4_header(header)?;
    let ip_csum_off = usize::from(info.l2_len) + 10;
    header[ip_csum_off] = 0;
    header[ip_csum_off + 1] = 0;
    Some(TxOffload {
        ipv4_csum: true,
        tcp_csum: false,
        udp_csum: false,
        l2_len: info.l2_len,
        l3_len: info.l3_len,
        l4_len: 0,
        l2_tag1: 0,
    })
}

/// Prepare an Ethernet + IPv4 + TCP header in place for scalar hardware IPv4
/// and/or TCP checksum offload.
///
/// - When `ipv4_csum` is `true`, zeroes the IPv4 header checksum field (`IIPT_IPV4_CSUM`).
/// - When `tcp_csum` is `true`, writes the non-inverted 1's-complement IPv4 TCP
///   pseudo-header sum (with `tcp_len = total_pkt_len - l2_len - l3_len`) into
///   the TCP checksum field.
#[inline]
pub fn prepare_ipv4_tcp_csum_header(
    header: &mut [u8],
    total_pkt_len: usize,
    ipv4_csum: bool,
    tcp_csum: bool,
) -> Option<TxOffload> {
    if !ipv4_csum && !tcp_csum {
        return Some(TxOffload::none());
    }
    let info = parse_ipv4_tcp_headers(header)?;
    let l2_l3 = usize::from(info.l2_len) + usize::from(info.l3_len);
    if total_pkt_len < info.total_header_len() {
        return None;
    }
    let tcp_len_usize = total_pkt_len - l2_l3;
    let tcp_len = u16::try_from(tcp_len_usize).ok()?;

    if ipv4_csum {
        let ip_csum_off = usize::from(info.l2_len) + 10;
        header[ip_csum_off] = 0;
        header[ip_csum_off + 1] = 0;
    }
    if tcp_csum {
        let phdr = ipv4_tcp_pseudo_header_csum(info.src_ip, info.dst_ip, tcp_len);
        let tcp_csum_off = l2_l3 + 16;
        header[tcp_csum_off..tcp_csum_off + 2].copy_from_slice(&phdr.to_be_bytes());
    }
    Some(TxOffload::ipv4_tcp(
        info.l2_len,
        info.l3_len,
        info.l4_len,
        ipv4_csum,
        tcp_csum,
    ))
}

/// Prepare an Ethernet + IPv4 + TCP aggregate header in place for Intel IAVF
/// hardware TSO (`DTYPE=0x1` Context + `IIPT_IPV4_CSUM | L4T_TCP` Data).
///
/// - Zeroes the IPv4 header checksum field (required for `IIPT_IPV4_CSUM`).
/// - Writes the non-inverted 1's-complement IPv4 TCP pseudo-header sum with
///   **`tcp_len = 0`** into the TCP checksum field.
/// - Validates `mss` in `IAVF_TX_MIN_MSS..=IAVF_TX_MAX_MSS` and nonzero
///   `tlen <= IAVF_TX_MAX_TSO_LEN`.
#[inline]
pub fn prepare_ipv4_tcp_tso_header(
    header: &mut [u8],
    total_pkt_len: usize,
    mss: u16,
) -> Option<TsoParams> {
    if !(IAVF_TX_MIN_MSS..=IAVF_TX_MAX_MSS).contains(&mss) {
        return None;
    }
    let info = parse_ipv4_tcp_headers(header)?;
    let hdr_len = info.total_header_len();
    if total_pkt_len <= hdr_len {
        return None;
    }
    let tlen = u32::try_from(total_pkt_len - hdr_len).ok()?;
    if tlen > IAVF_TX_MAX_TSO_LEN {
        return None;
    }

    // Zero IPv4 header checksum for `IIPT_IPV4_CSUM`.
    let ip_csum_off = usize::from(info.l2_len) + 10;
    header[ip_csum_off] = 0;
    header[ip_csum_off + 1] = 0;

    // Write non-inverted pseudo-header sum with `tcp_len = 0` for TSO.
    let phdr = ipv4_tcp_pseudo_header_csum(info.src_ip, info.dst_ip, 0);
    let tcp_csum_off = usize::from(info.l2_len) + usize::from(info.l3_len) + 16;
    header[tcp_csum_off..tcp_csum_off + 2].copy_from_slice(&phdr.to_be_bytes());

    let params = TsoParams {
        l2_len: info.l2_len,
        l3_len: info.l3_len,
        l4_len: info.l4_len,
        tlen,
        mss,
        l2_tag1: 0,
    };
    debug_assert!(params.is_valid());
    Some(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_tcp_header(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        ip_opts_words: usize,
        tcp_opts_words: usize,
        total_pkt_len: usize,
    ) -> Vec<u8> {
        let l3_len = 20 + ip_opts_words * 4;
        let l4_len = 20 + tcp_opts_words * 4;
        let mut buf = vec![0u8; 14 + l3_len + l4_len];
        // Ethernet EtherType IPv4
        buf[12] = 0x08;
        buf[13] = 0x00;
        // IPv4 version=4, IHL=5+ip_opts_words
        buf[14] = (4 << 4) | ((5 + ip_opts_words) as u8);
        let ip_total = (total_pkt_len - 14).min(u16::MAX as usize) as u16;
        buf[16..18].copy_from_slice(&ip_total.to_be_bytes());
        buf[23] = IPPROTO_TCP;
        // Put non-zero stale IPv4 checksum to prove prep zeroes it.
        buf[24] = 0xDE;
        buf[25] = 0xAD;
        buf[26..30].copy_from_slice(&src_ip);
        buf[30..34].copy_from_slice(&dst_ip);
        // TCP header
        let tcp_off = 14 + l3_len;
        buf[tcp_off + 12] = ((5 + tcp_opts_words) as u8) << 4;
        // Put non-zero stale TCP checksum to prove prep overwrites it.
        buf[tcp_off + 16] = 0xBE;
        buf[tcp_off + 17] = 0xEF;
        buf
    }

    /// Reference 1's-complement final TCP checksum verifier simulating NIC HW:
    /// sums all 16-bit big-endian words of TCP header + payload (including the
    /// pre-seeded pseudo-header sum in `tcp_hdr[16..18]`), inverts, and checks
    /// equivalence with full software RFC 793 TCP checksum.
    fn hw_complete_tcp_csum(tcp_segment: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut i = 0;
        while i + 1 < tcp_segment.len() {
            sum += u16::from_be_bytes([tcp_segment[i], tcp_segment[i + 1]]) as u32;
            i += 2;
        }
        if i < tcp_segment.len() {
            sum += (u16::from(tcp_segment[i]) << 8) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn sw_full_tcp_csum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_segment: &[u8]) -> u16 {
        let mut sum = u32::from(ipv4_tcp_pseudo_header_csum(
            src_ip,
            dst_ip,
            tcp_segment.len() as u16,
        ));
        let mut i = 0;
        while i + 1 < tcp_segment.len() {
            if i != 16 {
                sum += u16::from_be_bytes([tcp_segment[i], tcp_segment[i + 1]]) as u32;
            }
            i += 2;
        }
        if i < tcp_segment.len() {
            sum += (u16::from(tcp_segment[i]) << 8) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn descriptor_sizes_and_alignment_match_hardware() {
        assert_eq!(size_of::<RxDesc>(), 32);
        assert_eq!(align_of::<RxDesc>(), 16);
        assert_eq!(size_of::<TxDesc>(), 16);
        assert_eq!(align_of::<TxDesc>(), 16);
        assert_eq!(IAVF_TX_MAX_DATA_SEGS, 8);
        assert_eq!(IAVF_TX_MIN_PKT_LEN, 17);
        assert_eq!(IAVF_TX_MAX_DESC_BUF_LEN, 16_383);
        assert_eq!(IAVF_TX_SPLIT_STRIDE, 16_320);
        assert_eq!(IAVF_TX_SPLIT_STRIDE % 64, 0);
        const { assert!(IAVF_TX_SPLIT_STRIDE <= IAVF_TX_MAX_DESC_BUF_LEN) };
    }

    #[test]
    fn rx_read_entry_clears_hdr_addr_and_dd_bit() {
        let desc = RxDesc::read_entry(0x0000_0001_2345_6780);
        assert_eq!(desc.read_pkt_addr(), 0x0000_0001_2345_6780);
        assert_eq!(desc.read_hdr_addr(), 0);
        assert!(!desc.is_dd());
        let raw = desc.to_bytes();
        assert_eq!(
            u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            0x0000_0001_2345_6780
        );
        assert_eq!(&raw[8..32], &[0u8; 24]);
    }

    #[test]
    fn flex_rxdid_22_comms_ovs_1_bit_vectors() {
        assert_eq!(
            RxDescProfile::from_rxdid(crate::RXDID_COMMS_OVS_1),
            Some(RxDescProfile::FlexCommsOvs1)
        );
        assert!(RxDescProfile::FlexCommsOvs1.is_flex());

        // Good packet with FDIR flow mark, RSS hash, and valid PTP timestamp.
        let desc = RxDesc::from_flex_wb(FlexRxWriteback {
            rxdid: crate::RXDID_COMMS_OVS_1,
            ptype: 0x0123,
            pkt_len: 1514,
            status_error0: RX_FLEX_STAT0_DD
                | RX_FLEX_STAT0_EOF
                | RX_FLEX_STAT0_L3L4P
                | RX_FLEX_STAT0_RSS_VALID,
            l2tag1: 0,
            flex_meta0: 0x0000_0042, // flow_id in QW1[12..16]
            status_error1: 0,
            ts_low: RX_FLEX_TS_LOW_VALID,
            flex_meta1: 0xA5B6_C7D8, // rss_hash in QW3[24..28]
            ts_high: 0x1234_5678,    // ts_high in QW3[28..32]
        });

        // Verify exact byte positions against DPDK 26.03 (#406).
        let bytes = desc.to_bytes();
        assert_eq!(bytes[0], 22);
        assert_eq!(u16::from_le_bytes([bytes[2], bytes[3]]) & 0x03FF, 0x0123);
        assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]) & 0x3FFF, 1514);
        assert_eq!(
            u16::from_le_bytes([bytes[8], bytes[9]]),
            RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF | RX_FLEX_STAT0_L3L4P | RX_FLEX_STAT0_RSS_VALID
        );
        assert_eq!(
            u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
            0x0000_0042
        );
        assert_eq!(bytes[19] & 1, 1);
        assert_eq!(
            u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            0xA5B6_C7D8
        );
        assert_eq!(
            u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
            0x1234_5678
        );

        assert!(desc.is_dd());
        let meta = desc.decode(RxDescProfile::FlexCommsOvs1);
        assert_eq!(
            meta,
            RxCompletionMeta {
                pkt_len: 1514,
                eof: true,
                l3_ok: true,
                l4_checksum: RxChecksum::Good,
                rx_err: false,
                rss_hash: Some(0xA5B6_C7D8),
                flow_mark: 0x42,
                ts_high: Some(0x1234_5678),
                ptype: 0x0123,
            }
        );

        // Unmatched flow_id == 0xFFFF_FFFF must decode as flow_mark == 0;
        // TS_VALID == 0 must decode ts_high == None; RSS_VALID == 0 -> None.
        let unmatched = RxDesc::from_flex_wb(FlexRxWriteback {
            rxdid: crate::RXDID_COMMS_OVS_1,
            ptype: 26,
            pkt_len: 64,
            status_error0: RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF,
            flex_meta0: RX_FLEX_FLOW_ID_INVALID,
            ts_low: 0xFE, // bit 0 clear!
            flex_meta1: 0xDEAD_BEEF,
            ts_high: 0x9999_9999,
            ..Default::default()
        });
        let m2 = unmatched.decode(RxDescProfile::FlexCommsOvs1);
        assert_eq!(m2.flow_mark, 0);
        assert_eq!(m2.rss_hash, None);
        assert_eq!(m2.ts_high, None);
        assert!(!m2.l3_ok);
        assert_eq!(m2.l4_checksum, RxChecksum::Unknown);
    }

    #[test]
    fn flex_rxdid_16_and_2_and_6_swap_rss_and_flow_id_and_check_errors() {
        assert_eq!(
            RxDescProfile::from_rxdid(crate::RXDID_COMMS_GENERIC),
            Some(RxDescProfile::FlexCommsGeneric)
        );
        assert_eq!(
            RxDescProfile::from_rxdid(crate::RXDID_FLEX_NIC),
            Some(RxDescProfile::FlexNic)
        );
        assert_eq!(
            RxDescProfile::from_rxdid(crate::RXDID_FLEX_NIC_2),
            Some(RxDescProfile::FlexNic)
        );

        // RXDID=16: QW1[12..16]=rss_hash, QW3[24..28]=flow_id.
        let d16 = RxDesc::from_flex_wb(FlexRxWriteback {
            rxdid: crate::RXDID_COMMS_GENERIC,
            ptype: 44,
            pkt_len: 512,
            status_error0: RX_FLEX_STAT0_DD
                | RX_FLEX_STAT0_EOF
                | RX_FLEX_STAT0_L3L4P
                | RX_FLEX_STAT0_RSS_VALID,
            flex_meta0: 0x1122_3344, // rss_hash
            flex_meta1: 0x0000_0777, // flow_id
            ..Default::default()
        });
        let m16 = d16.decode(RxDescProfile::FlexCommsGeneric);
        assert_eq!(m16.rss_hash, Some(0x1122_3344));
        assert_eq!(m16.flow_mark, 0x777);
        assert!(m16.l3_ok);
        assert_eq!(m16.l4_checksum, RxChecksum::Good);

        // RXDID=16 with invalid flow_id 0xFFFF_FFFF -> flow_mark = 0.
        let d16_unmatched = RxDesc::from_flex_wb(FlexRxWriteback {
            rxdid: crate::RXDID_COMMS_GENERIC,
            pkt_len: 100,
            status_error0: RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF | RX_FLEX_STAT0_L3L4P,
            flex_meta1: RX_FLEX_FLOW_ID_INVALID,
            ..Default::default()
        });
        assert_eq!(
            d16_unmatched
                .decode(RxDescProfile::FlexCommsGeneric)
                .flow_mark,
            0
        );

        // RXDID=2/6 (FlexNic): QW1[12..16]=rss_hash, NO flow_id even if QW3 nonzero.
        let d2 = RxDesc::from_flex_wb(FlexRxWriteback {
            rxdid: crate::RXDID_FLEX_NIC,
            pkt_len: 200,
            status_error0: RX_FLEX_STAT0_DD
                | RX_FLEX_STAT0_EOF
                | RX_FLEX_STAT0_L3L4P
                | RX_FLEX_STAT0_RSS_VALID,
            flex_meta0: 0xCAFE_BABE,
            flex_meta1: 0x1234_5678,
            ..Default::default()
        });
        let m2 = d2.decode(RxDescProfile::FlexNic);
        assert_eq!(m2.rss_hash, Some(0xCAFE_BABE));
        assert_eq!(m2.flow_mark, 0);

        // Checksum error matrix on Flex WB:
        // 1. L4E set -> l3_ok=true, l4_checksum=Bad
        let l4_bad = RxDesc::from_flex_wb(FlexRxWriteback {
            pkt_len: 64,
            status_error0: RX_FLEX_STAT0_DD
                | RX_FLEX_STAT0_EOF
                | RX_FLEX_STAT0_L3L4P
                | RX_FLEX_STAT0_L4E,
            ..Default::default()
        })
        .decode(RxDescProfile::FlexCommsOvs1);
        assert!(l4_bad.l3_ok);
        assert_eq!(l4_bad.l4_checksum, RxChecksum::Bad);
        assert!(!l4_bad.rx_err);

        // 2. IPE set -> l3_ok=false, l4_checksum=Bad
        let ip_bad = RxDesc::from_flex_wb(FlexRxWriteback {
            pkt_len: 64,
            status_error0: RX_FLEX_STAT0_DD
                | RX_FLEX_STAT0_EOF
                | RX_FLEX_STAT0_L3L4P
                | RX_FLEX_STAT0_IPE,
            ..Default::default()
        })
        .decode(RxDescProfile::FlexCommsOvs1);
        assert!(!ip_bad.l3_ok);
        assert_eq!(ip_bad.l4_checksum, RxChecksum::Bad);
        assert!(!ip_bad.rx_err);

        // 3. RXE or HBO set -> rx_err=true, l3_ok=false, l4_checksum!=Good
        for err_bit in [RX_FLEX_STAT0_RXE, RX_FLEX_STAT0_HBO] {
            let err = RxDesc::from_flex_wb(FlexRxWriteback {
                pkt_len: 64,
                status_error0: RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF | RX_FLEX_STAT0_L3L4P | err_bit,
                ..Default::default()
            })
            .decode(RxDescProfile::FlexCommsOvs1);
            assert!(err.rx_err);
            assert!(!err.l3_ok);
            assert_eq!(err.l4_checksum, RxChecksum::Unknown);
        }

        // 4. L3L4P clear -> Unknown even if no error bits set
        let no_l3l4p = RxDesc::from_flex_wb(FlexRxWriteback {
            pkt_len: 64,
            status_error0: RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF,
            ..Default::default()
        })
        .decode(RxDescProfile::FlexCommsOvs1);
        assert!(!no_l3l4p.l3_ok);
        assert_eq!(no_l3l4p.l4_checksum, RxChecksum::Unknown);
    }

    #[test]
    fn legacy_rxdid_1_bit_vectors() {
        assert_eq!(
            RxDescProfile::from_rxdid(crate::RXDID_LEGACY_32B),
            Some(RxDescProfile::Legacy32B)
        );
        assert!(!RxDescProfile::Legacy32B.is_flex());

        let qw1 = RX_LEGACY_STAT_DD
            | RX_LEGACY_STAT_EOF
            | RX_LEGACY_STAT_L3L4P
            | RX_LEGACY_STAT_FLM
            | (RX_LEGACY_FLTSTAT_RSS_HASH << RX_LEGACY_FLTSTAT_SHIFT)
            | (0x9Au64 << RX_LEGACY_PTYPE_SHIFT)
            | (9014u64 << RX_LEGACY_PKT_LEN_SHIFT);

        let desc = RxDesc::from_legacy_wb(LegacyRxWriteback {
            l2tag1: 0x0064,
            rss_hash: 0x55AA_1234,
            status_error_len: qw1,
            fd_id: 0x0000_0099,
        });

        let raw = desc.to_bytes();
        assert_eq!(
            u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            0x55AA_1234
        );
        assert_eq!(u64::from_le_bytes(raw[8..16].try_into().unwrap()), qw1);
        assert_eq!(
            u32::from_le_bytes(raw[28..32].try_into().unwrap()),
            0x0000_0099
        );

        assert!(desc.is_dd());
        let meta = desc.decode(RxDescProfile::Legacy32B);
        assert_eq!(
            meta,
            RxCompletionMeta {
                pkt_len: 9014,
                eof: true,
                l3_ok: true,
                l4_checksum: RxChecksum::Good,
                rx_err: false,
                rss_hash: Some(0x55AA_1234),
                flow_mark: 0x99,
                ts_high: None,
                ptype: 0x9A,
            }
        );

        // Legacy FLTSTAT != 3 -> rss_hash None; FLM == 0 -> flow_mark 0; OVERSIZE -> rx_err
        let err_desc = RxDesc::from_legacy_wb(LegacyRxWriteback {
            rss_hash: 0x1111_2222,
            status_error_len: RX_LEGACY_STAT_DD
                | RX_LEGACY_STAT_EOF
                | RX_LEGACY_STAT_L3L4P
                | (2u64 << RX_LEGACY_FLTSTAT_SHIFT)
                | RX_LEGACY_ERR_OVERSIZE
                | RX_LEGACY_ERR_L4E
                | (1518u64 << RX_LEGACY_PKT_LEN_SHIFT),
            fd_id: 0x77,
            ..Default::default()
        });
        let em = err_desc.decode(RxDescProfile::Legacy32B);
        assert!(em.rx_err);
        assert!(!em.l3_ok);
        assert_eq!(em.l4_checksum, RxChecksum::Bad);
        assert_eq!(em.rss_hash, None);
        assert_eq!(em.flow_mark, 0);
        assert_eq!(em.pkt_len, 1518);
    }

    #[test]
    fn extend_rx_timestamp_handles_32bit_wraparound_both_directions() {
        // Packet slightly ahead of PHC across 32-bit wrap
        let phc = 0x0000_0005_FFFF_FFF0u64;
        assert_eq!(extend_rx_timestamp(0x0000_0020, phc), 0x0000_0006_0000_0020);
        // Packet slightly behind PHC across 32-bit wrap
        let phc2 = 0x0000_0006_0000_0010u64;
        assert_eq!(
            extend_rx_timestamp(0xFFFF_FFE0, phc2),
            0x0000_0005_FFFF_FFE0
        );
        // Exact match
        assert_eq!(extend_rx_timestamp(0x0000_0010, phc2), phc2);
    }

    #[test]
    fn tx_data_and_tso_context_bit_vectors() {
        // Scalar EOP Data descriptor with IPv4+TCP csum, RS, ICRC, VLAN tag.
        let mut offload = TxOffload::ipv4_tcp(14, 20, 32, true, true);
        offload.l2_tag1 = 0x0123;
        let d = TxDesc::data_eop(0x0000_0002_0000_4000, 1514, offload, true);

        assert_eq!(d.qw0(), 0x0000_0002_0000_4000);
        assert_eq!(d.dtype(), TX_DESC_DTYPE_DATA);
        assert!(!d.is_done());
        assert_eq!(
            d.data_cmd(),
            TX_DESC_CMD_EOP
                | TX_DESC_CMD_RS
                | TX_DESC_CMD_ICRC
                | TX_DESC_CMD_IL2TAG1
                | TX_DESC_CMD_IIPT_IPV4_CSUM
                | TX_DESC_CMD_L4T_TCP
        );
        // MACLEN = 14 >> 1 = 7, IPLEN = 20 >> 2 = 5, L4LEN = 32 >> 2 = 8.
        assert_eq!(d.data_offset_fields(), (7, 5, 8));
        assert_eq!(d.data_buf_size(), 1514);
        assert_eq!(d.data_l2tag1(), 0x0123);

        // Verify exact bit positions in QW1 against DPDK 26.03 (#406).
        let expected_qw1 = TX_DESC_DTYPE_DATA
            | ((TX_DESC_CMD_EOP
                | TX_DESC_CMD_RS
                | TX_DESC_CMD_ICRC
                | TX_DESC_CMD_IL2TAG1
                | TX_DESC_CMD_IIPT_IPV4_CSUM
                | TX_DESC_CMD_L4T_TCP)
                << 4)
            | (7u64 << 16)
            | (5u64 << 23)
            | (8u64 << 30)
            | (1514u64 << 34)
            | (0x0123u64 << 48);
        assert_eq!(d.qw1(), expected_qw1);

        // TCP-only checksum offload (no IPv4 csum) must still emit IIPT_IPV4 (0x040).
        let tcp_only = TxOffload::ipv4_tcp(14, 20, 20, false, true);
        assert_eq!(
            tcp_only.cmd_bits(),
            TX_DESC_CMD_IIPT_IPV4 | TX_DESC_CMD_L4T_TCP
        );

        // TSO Context descriptor bit positions (`DTYPE=1`, `TSO=1`, `TLEN`, `MSS`).
        let tso = TsoParams {
            l2_len: 14,
            l3_len: 20,
            l4_len: 32,
            tlen: 65_280,
            mss: 1448,
            l2_tag1: 0,
        };
        assert!(tso.is_valid());
        let ctx = TxDesc::tso_context(tso);
        assert_eq!(ctx.qw0(), 0);
        assert_eq!(ctx.dtype(), TX_DESC_DTYPE_CTX);
        assert_eq!(ctx.ctx_cmd(), TX_CTX_CMD_TSO);
        assert_eq!(ctx.ctx_tlen(), 65_280);
        assert_eq!(ctx.ctx_mss(), 1448);
        let expected_ctx_qw1 =
            TX_DESC_DTYPE_CTX | (TX_CTX_CMD_TSO << 4) | (65_280u64 << 30) | (1448u64 << 50);
        assert_eq!(ctx.qw1(), expected_ctx_qw1);

        // MSS bounds validation.
        assert!(!TsoParams { mss: 255, ..tso }.is_valid());
        assert!(TsoParams { mss: 256, ..tso }.is_valid());
        assert!(TsoParams { mss: 9668, ..tso }.is_valid());
        assert!(!TsoParams { mss: 9669, ..tso }.is_valid());
        assert!(!TsoParams { tlen: 0, ..tso }.is_valid());

        // Hardware completion writeback check (`DTYPE = 0xF`).
        let done = TxDesc {
            qw: [0, TX_DESC_DTYPE_DONE.to_le()],
        };
        assert!(done.is_done());
    }

    #[test]
    fn tx_header_prep_csum_and_tso_match_hw_preconditions() {
        let src = [10, 20, 30, 40];
        let dst = [192, 168, 1, 99];
        let payload = b"hello world from intel e810 iavf pure rust!";

        // 1. Scalar IPv4 + TCP checksum offload with IP options (24B) + TCP options (32B).
        let total_len = 14 + 24 + 32 + payload.len();
        let mut pkt = build_ipv4_tcp_header(src, dst, 1, 3, total_len);
        pkt.extend_from_slice(payload);

        let offload = prepare_ipv4_tcp_csum_header(&mut pkt, total_len, true, true).unwrap();
        assert_eq!(offload.l2_len, 14);
        assert_eq!(offload.l3_len, 24);
        assert_eq!(offload.l4_len, 32);
        assert!(offload.ipv4_csum);
        assert!(offload.tcp_csum);
        // IPv4 checksum zeroed
        assert_eq!(&pkt[24..26], &[0, 0]);
        // TCP checksum holds non-inverted pseudo-header sum with tcp_len
        let tcp_off = 14 + 24;
        let expected_phdr = ipv4_tcp_pseudo_header_csum(src, dst, (32 + payload.len()) as u16);
        assert_eq!(
            u16::from_be_bytes([pkt[tcp_off + 16], pkt[tcp_off + 17]]),
            expected_phdr
        );
        // Simulate NIC completing the TCP checksum: must match full RFC 793 SW checksum!
        let hw_csum = hw_complete_tcp_csum(&pkt[tcp_off..]);
        let sw_csum = sw_full_tcp_csum(src, dst, &pkt[tcp_off..]);
        assert_eq!(hw_csum, sw_csum);

        // 2. TSO header prep: IPv4 csum zeroed, TCP csum holds pseudo-header sum with tcp_len = 0!
        let tso_total = 14 + 20 + 20 + 65_280;
        let mut tso_hdr = build_ipv4_tcp_header(src, dst, 0, 0, tso_total);
        let tso = prepare_ipv4_tcp_tso_header(&mut tso_hdr, tso_total, 1448).unwrap();
        assert_eq!(tso.l2_len, 14);
        assert_eq!(tso.l3_len, 20);
        assert_eq!(tso.l4_len, 20);
        assert_eq!(tso.tlen, 65_280);
        assert_eq!(tso.mss, 1448);
        assert_eq!(&tso_hdr[24..26], &[0, 0]);
        let expected_tso_phdr = ipv4_tcp_pseudo_header_csum(src, dst, 0);
        assert_eq!(
            u16::from_be_bytes([tso_hdr[34 + 16], tso_hdr[34 + 17]]),
            expected_tso_phdr
        );
        assert_ne!(
            expected_tso_phdr,
            ipv4_tcp_pseudo_header_csum(src, dst, 1448)
        );

        // Reject out-of-range MSS or zero payload.
        assert!(prepare_ipv4_tcp_tso_header(&mut tso_hdr, 54, 1448).is_none());
        assert!(prepare_ipv4_tcp_tso_header(&mut tso_hdr, tso_total, 128).is_none());
        assert!(prepare_ipv4_tcp_tso_header(&mut tso_hdr, tso_total, 9669).is_none());
    }
}
