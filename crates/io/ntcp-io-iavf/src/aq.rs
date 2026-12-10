//! Pure-Rust Intel E810 / X710 IAVF Admin Queue (ATQ + ARQ) ring and mailbox
//! driver over [`BarAccess`] and [`DmaRegion`].
//!
//! Hardware ABI matches Intel's `iavf_adminq_cmd.h`, `iavf_adminq.h`, and
//! `iavf_adminq.c` (verified against DPDK 26.03 `drivers/net/intel/iavf/base/`).
//!
//! Critical layout detail: in [`AqDesc`] (32 bytes), the external DMA buffer
//! address fields are **`addr_high` at bytes `24..28`** followed by
//! **`addr_low` at bytes `28..32`** (HIGH before LOW). This is enforced by
//! compile-time `offset_of!` and `size_of` assertions.

use crate::{
    mem::DmaRegion,
    regs::{
        self, BarAccess, MIN_BAR0_CORE_SIZE, VF_ARQBAH, VF_ARQBAL, VF_ARQH, VF_ARQLEN,
        VF_ARQLEN_ARQCRIT, VF_ARQLEN_ARQOVFL, VF_ARQLEN_ARQVFE, VF_ARQLEN_ENABLE, VF_ARQT,
        VF_ATQBAH, VF_ATQBAL, VF_ATQH, VF_ATQLEN, VF_ATQLEN_ATQCRIT, VF_ATQLEN_ATQOVFL,
        VF_ATQLEN_ATQVFE, VF_ATQLEN_ENABLE, VF_ATQT, VfrState,
    },
};
use std::{
    fmt, io,
    mem::{align_of, offset_of, size_of},
    ptr,
    sync::atomic::{self, Ordering},
    thread,
    time::{Duration, Instant},
};

/// Size of one hardware Admin Queue descriptor (`sizeof(struct iavf_aq_desc)`).
pub const AQ_DESC_SIZE: usize = 32;

/// Maximum payload buffer size per Admin Queue descriptor (`IAVF_AQ_BUF_SZ`).
pub const AQ_BUF_SIZE: usize = 4096;

/// Threshold above which `AQ_FLAG_LB` (Large Buffer) must be set on Admin
/// Queue descriptors (`IAVF_AQ_LARGE_BUF`).
pub const AQ_LARGE_BUF_THRESHOLD: usize = 512;

/// Default Admin Queue ring depth (descriptors per ATQ / ARQ ring, matching
/// DPDK `IAVF_AQ_LEN = 32`).
pub const DEFAULT_AQ_RING_LEN: u16 = 32;

/// Minimum supported Admin Queue ring depth (must leave at least one posted
/// ARQ descriptor when `ARQT = num_descs - 1`).
pub const MIN_AQ_RING_LEN: u16 = 2;

/// Maximum Admin Queue ring depth encodable in the 10-bit `ATQLEN`/`ARQLEN`
/// field (`0x3FF`).
pub const MAX_AQ_RING_LEN: u16 = 1023;

/// Default synchronous ATQ completion writeback timeout (`IAVF_ASQ_CMD_TIMEOUT`
/// = 250 ms).
pub const DEFAULT_AQ_TIMEOUT: Duration = Duration::from_millis(250);

// ============================================================================
// Admin Queue Descriptor Flags (`iavf_adminq_cmd.h`)
// ============================================================================

/// Descriptor Done (`IAVF_AQ_FLAG_DD`, bit 0): written by hardware on completion.
pub const AQ_FLAG_DD: u16 = 1 << 0;
/// Command Completed (`IAVF_AQ_FLAG_CMP`, bit 1).
pub const AQ_FLAG_CMP: u16 = 1 << 1;
/// Command Error (`IAVF_AQ_FLAG_ERR`, bit 2).
pub const AQ_FLAG_ERR: u16 = 1 << 2;
/// VF Error (`IAVF_AQ_FLAG_VFE`, bit 3).
pub const AQ_FLAG_VFE: u16 = 1 << 3;
/// Large Buffer (`IAVF_AQ_FLAG_LB`, bit 9): required when buffer > 512 bytes.
pub const AQ_FLAG_LB: u16 = 1 << 9;
/// Read (`IAVF_AQ_FLAG_RD`, bit 10): host -> firmware data transfer.
pub const AQ_FLAG_RD: u16 = 1 << 10;
/// VF Command (`IAVF_AQ_FLAG_VFC`, bit 11).
pub const AQ_FLAG_VFC: u16 = 1 << 11;
/// Indirect External Buffer (`IAVF_AQ_FLAG_BUF`, bit 12).
pub const AQ_FLAG_BUF: u16 = 1 << 12;
/// Set Interrupt (`IAVF_AQ_FLAG_SI`, bit 13).
pub const AQ_FLAG_SI: u16 = 1 << 13;
/// Enable Interrupt (`IAVF_AQ_FLAG_EI`, bit 14).
pub const AQ_FLAG_EI: u16 = 1 << 14;
/// Flush Enable (`IAVF_AQ_FLAG_FE`, bit 15).
pub const AQ_FLAG_FE: u16 = 1 << 15;

// ============================================================================
// Admin Queue Opcodes & Return Codes (`iavf_adminq_cmd.h`)
// ============================================================================

/// Admin Queue shutdown command (`iavf_aqc_opc_queue_shutdown`).
pub const AQ_OPC_QUEUE_SHUTDOWN: u16 = 0x0003;
/// VF -> PF virtual channel mailbox send (`iavf_aqc_opc_send_msg_to_pf`).
pub const AQ_OPC_SEND_MSG_TO_PF: u16 = 0x0801;
/// PF -> VF virtual channel mailbox receive (`iavf_aqc_opc_send_msg_to_vf`).
pub const AQ_OPC_SEND_MSG_TO_VF: u16 = 0x0802;

/// Admin Queue hardware return codes (`enum iavf_admin_queue_err`).
pub const AQ_RC_OK: u16 = 0;
pub const AQ_RC_EPERM: u16 = 1;
pub const AQ_RC_ENOENT: u16 = 2;
pub const AQ_RC_ESRCH: u16 = 3;
pub const AQ_RC_EINTR: u16 = 4;
pub const AQ_RC_EIO: u16 = 5;
pub const AQ_RC_ENXIO: u16 = 6;
pub const AQ_RC_E2BIG: u16 = 7;
pub const AQ_RC_EAGAIN: u16 = 8;
pub const AQ_RC_ENOMEM: u16 = 9;
pub const AQ_RC_EACCES: u16 = 10;
pub const AQ_RC_EFAULT: u16 = 11;
pub const AQ_RC_EBUSY: u16 = 12;
pub const AQ_RC_EEXIST: u16 = 13;
pub const AQ_RC_EINVAL: u16 = 14;
pub const AQ_RC_ENOSPC: u16 = 16;
pub const AQ_RC_ENOSYS: u16 = 17;
pub const AQ_RC_ERANGE: u16 = 18;
pub const AQ_RC_EFLUSHED: u16 = 19;
pub const AQ_RC_BAD_ADDR: u16 = 20;
pub const AQ_RC_EMODE: u16 = 21;
pub const AQ_RC_EFBIG: u16 = 22;

const ATQ_ERR_MASK: u32 = VF_ATQLEN_ATQVFE | VF_ATQLEN_ATQOVFL | VF_ATQLEN_ATQCRIT;
const ARQ_ERR_MASK: u32 = VF_ARQLEN_ARQVFE | VF_ARQLEN_ARQOVFL | VF_ARQLEN_ARQCRIT;

// ============================================================================
// Hardware 32-Byte Admin Queue Descriptor (`struct iavf_aq_desc`)
// ============================================================================

/// Exact 32-byte Intel IAVF Admin Queue descriptor (`struct iavf_aq_desc`).
///
/// All multi-byte fields are stored in little-endian wire order (use the
/// accessor helpers or explicit `.to_le()` / `from_le()` conversions).
///
/// Note the hardware external-buffer DMA address field order:
/// `addr_high` occupies bytes `24..28` and `addr_low` occupies bytes `28..32`
/// (HIGH before LOW).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AqDesc {
    /// Descriptor flags (`AQ_FLAG_*`, little-endian).
    pub flags: u16,
    /// Admin Queue command opcode (`AQ_OPC_*`, little-endian).
    pub opcode: u16,
    /// External DMA buffer length in bytes (little-endian).
    pub datalen: u16,
    /// Firmware completion status code (`AQ_RC_*`, little-endian).
    pub retval: u16,
    /// Upper 32 bits of firmware-preserved cookie (`virtchnl` `v_opcode`).
    pub cookie_high: u32,
    /// Lower 32 bits of firmware-preserved cookie (`virtchnl` `v_retval`).
    pub cookie_low: u32,
    /// Command-specific parameter 0 (little-endian).
    pub param0: u32,
    /// Command-specific parameter 1 (little-endian).
    pub param1: u32,
    /// Upper 32 bits of external DMA buffer IOVA (**bytes 24..28**, HIGH first).
    pub addr_high: u32,
    /// Lower 32 bits of external DMA buffer IOVA (**bytes 28..32**, LOW second).
    pub addr_low: u32,
}

const _: () = {
    assert!(size_of::<AqDesc>() == AQ_DESC_SIZE);
    assert!(align_of::<AqDesc>() == 4);
    assert!(offset_of!(AqDesc, flags) == 0);
    assert!(offset_of!(AqDesc, opcode) == 2);
    assert!(offset_of!(AqDesc, datalen) == 4);
    assert!(offset_of!(AqDesc, retval) == 6);
    assert!(offset_of!(AqDesc, cookie_high) == 8);
    assert!(offset_of!(AqDesc, cookie_low) == 12);
    assert!(offset_of!(AqDesc, param0) == 16);
    assert!(offset_of!(AqDesc, param1) == 20);
    assert!(offset_of!(AqDesc, addr_high) == 24);
    assert!(offset_of!(AqDesc, addr_low) == 28);
};

impl AqDesc {
    /// Build a pre-posted ARQ receive descriptor referencing `buf_iova` of
    /// length `buf_len` bytes (`BUF`, plus `LB` when `buf_len > 512`).
    #[inline]
    pub const fn for_arq_buffer(buf_iova: u64, buf_len: u16) -> Self {
        let mut flags = AQ_FLAG_BUF;
        if (buf_len as usize) > AQ_LARGE_BUF_THRESHOLD {
            flags |= AQ_FLAG_LB;
        }
        Self {
            flags: flags.to_le(),
            opcode: 0,
            datalen: buf_len.to_le(),
            retval: 0,
            cookie_high: 0,
            cookie_low: 0,
            param0: 0,
            param1: 0,
            addr_high: ((buf_iova >> 32) as u32).to_le(),
            addr_low: (buf_iova as u32).to_le(),
        }
    }

    /// Build an ATQ `SEND_MSG_TO_PF` (`0x0801`) descriptor carrying `v_opcode`
    /// in `cookie_high` and optional external payload DMA buffer.
    #[inline]
    pub const fn for_send_msg_to_pf(
        v_opcode: u32,
        v_retval: i32,
        payload_len: u16,
        buf_iova: Option<u64>,
    ) -> Self {
        let mut flags = AQ_FLAG_SI;
        let (datalen, addr_high, addr_low) = match (payload_len, buf_iova) {
            (len, Some(iova)) if len > 0 => {
                flags |= AQ_FLAG_BUF | AQ_FLAG_RD;
                if (len as usize) > AQ_LARGE_BUF_THRESHOLD {
                    flags |= AQ_FLAG_LB;
                }
                (len, (iova >> 32) as u32, iova as u32)
            }
            _ => (0, 0, 0),
        };
        Self {
            flags: flags.to_le(),
            opcode: AQ_OPC_SEND_MSG_TO_PF.to_le(),
            datalen: datalen.to_le(),
            retval: 0,
            cookie_high: v_opcode.to_le(),
            cookie_low: (v_retval as u32).to_le(),
            param0: 0,
            param1: 0,
            addr_high: addr_high.to_le(),
            addr_low: addr_low.to_le(),
        }
    }

    /// Store a 64-bit DMA address into `addr_high` (`24..28`) and `addr_low`
    /// (`28..32`) in little-endian wire order.
    #[inline]
    pub fn set_dma_addr(&mut self, iova: u64) {
        self.addr_high = ((iova >> 32) as u32).to_le();
        self.addr_low = (iova as u32).to_le();
    }

    /// Read the 64-bit DMA address from `addr_high` and `addr_low`.
    #[inline]
    pub const fn dma_addr(&self) -> u64 {
        ((u32::from_le(self.addr_high) as u64) << 32) | (u32::from_le(self.addr_low) as u64)
    }

    #[inline]
    pub const fn flags_host(&self) -> u16 {
        u16::from_le(self.flags)
    }

    #[inline]
    pub const fn opcode_host(&self) -> u16 {
        u16::from_le(self.opcode)
    }

    #[inline]
    pub const fn datalen_host(&self) -> u16 {
        u16::from_le(self.datalen)
    }

    #[inline]
    pub const fn retval_host(&self) -> u16 {
        u16::from_le(self.retval)
    }

    #[inline]
    pub const fn cookie_high_host(&self) -> u32 {
        u32::from_le(self.cookie_high)
    }

    #[inline]
    pub const fn cookie_low_host(&self) -> u32 {
        u32::from_le(self.cookie_low)
    }

    #[inline]
    pub const fn param0_host(&self) -> u32 {
        u32::from_le(self.param0)
    }

    #[inline]
    pub const fn param1_host(&self) -> u32 {
        u32::from_le(self.param1)
    }
}

// ============================================================================
// Reset / Error Reason & Decoded ARQ Message
// ============================================================================

/// Reason detected by [`AdminQueue::check_reset_or_error`] indicating the VF
/// is undergoing reset or the Admin Queue hardware reported a fatal error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfResetReason {
    /// `VFGEN_RSTAT[1:0]` is `VIRTCHNL_VFR_INPROGRESS` (`0`).
    ResetInProgress,
    /// `VFGEN_RSTAT[1:0]` is `VIRTCHNL_VFR_COMPLETED` (`1`) rather than
    /// `VIRTCHNL_VFR_VFACTIVE` (`2`).
    ResetCompleted,
    /// `VFGEN_RSTAT[1:0]` is `3` (e.g. `0xDEAD_BEEF` while VF is unreachable).
    HardwareDead,
    /// `VF_ATQLEN` reported `ATQVFE | ATQOVFL | ATQCRIT` or lost `ENABLE`.
    AtqError(u32),
    /// `VF_ARQLEN` reported `ARQVFE | ARQOVFL | ARQCRIT` or lost `ENABLE`.
    ArqError(u32),
}

impl fmt::Display for VfResetReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResetInProgress => f.write_str("VF reset in progress (VFGEN_RSTAT=INPROGRESS)"),
            Self::ResetCompleted => {
                f.write_str("VF reset completed / not active (VFGEN_RSTAT=COMPLETED)")
            }
            Self::HardwareDead => f.write_str("VF hardware unreachable (VFGEN_RSTAT=DEAD)"),
            Self::AtqError(reg) => write!(f, "ATQ hardware error or disabled (VF_ATQLEN={reg:#x})"),
            Self::ArqError(reg) => write!(f, "ARQ hardware error or disabled (VF_ARQLEN={reg:#x})"),
        }
    }
}

impl VfResetReason {
    /// Convert this hardware reset/error state into a `ConnectionReset`
    /// [`io::Error`].
    pub fn into_io_error(self) -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionReset, self.to_string())
    }
}

/// One completed Admin Receive Queue (PF -> VF) message drained from the ARQ.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArqMessage {
    /// Admin Queue descriptor opcode (normally [`AQ_OPC_SEND_MSG_TO_VF`]).
    pub aq_opcode: u16,
    /// Admin Queue descriptor flags as written back by hardware.
    pub aq_flags: u16,
    /// Admin Queue descriptor `retval`.
    pub aq_retval: u16,
    /// `virtchnl` opcode (`desc.cookie_high`).
    pub v_opcode: u32,
    /// `virtchnl` status code (`desc.cookie_low` as signed `i32`).
    pub v_retval: i32,
    /// Copied message payload bytes (`0..=AQ_BUF_SIZE`).
    pub payload: Vec<u8>,
}

// ============================================================================
// Pure-Rust AdminQueue<B: BarAccess>
// ============================================================================

/// Intel IAVF Admin Queue (ATQ + ARQ) controller generic over [`BarAccess`].
///
/// Works identically against physical VFIO BAR0 MMIO ([`crate::vfio::VfioBar0`],
/// [`crate::vfio::VfioDevice`], [`regs::MmioBar`]) and software-simulated
/// [`regs::MockBar`] with [`DmaRegion::allocate_ring_unmapped`].
///
/// Dropping [`AdminQueue`] invokes [`Self::disable`] before dropping the DMA
/// rings and buffers so hardware never accesses unmapped memory.
pub struct AdminQueue<B: BarAccess> {
    bar: B,
    num_descs: u16,
    atq_ring: DmaRegion,
    arq_ring: DmaRegion,
    atq_bufs: DmaRegion,
    arq_bufs: DmaRegion,
    atq_next_to_use: u16,
    arq_next_to_clean: u16,
    enabled: bool,
    saw_vf_active: bool,
}

impl<B: BarAccess> fmt::Debug for AdminQueue<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminQueue")
            .field("num_descs", &self.num_descs)
            .field("atq_iova", &format_args!("{:#x}", self.atq_ring.iova()))
            .field("arq_iova", &format_args!("{:#x}", self.arq_ring.iova()))
            .field("atq_next_to_use", &self.atq_next_to_use)
            .field("arq_next_to_clean", &self.arq_next_to_clean)
            .field("enabled", &self.enabled)
            .field("saw_vf_active", &self.saw_vf_active)
            .finish()
    }
}

impl<B: BarAccess> AdminQueue<B> {
    /// Allocate ATQ/ARQ descriptor rings and 4 KiB DMA payload buffers via
    /// `alloc_dma`, program BAR0 Admin Queue registers, and pre-post all ARQ
    /// receive buffers.
    pub fn new(
        bar: B,
        num_descs: u16,
        mut alloc_dma: impl FnMut(usize) -> io::Result<DmaRegion>,
    ) -> io::Result<Self> {
        validate_aq_params(&bar, num_descs)?;
        let ring_bytes = usize::from(num_descs) * AQ_DESC_SIZE;
        let buf_bytes = usize::from(num_descs) * AQ_BUF_SIZE;

        let atq_ring = alloc_dma(ring_bytes)?;
        let arq_ring = alloc_dma(ring_bytes)?;
        let atq_bufs = alloc_dma(buf_bytes)?;
        let arq_bufs = alloc_dma(buf_bytes)?;

        Self::from_regions(bar, num_descs, atq_ring, arq_ring, atq_bufs, arq_bufs)
    }

    /// Initialize an [`AdminQueue`] over caller-provided DMA regions.
    ///
    /// Programs `VF_ATQ*` and `VF_ARQ*` registers, enables both queues,
    /// pre-posts all ARQ descriptors with 4 KiB DMA buffers, and advances
    /// `VF_ARQT` to `num_descs - 1`.
    pub fn from_regions(
        bar: B,
        num_descs: u16,
        atq_ring: DmaRegion,
        arq_ring: DmaRegion,
        atq_bufs: DmaRegion,
        arq_bufs: DmaRegion,
    ) -> io::Result<Self> {
        validate_aq_params(&bar, num_descs)?;
        let ring_bytes = usize::from(num_descs) * AQ_DESC_SIZE;
        let buf_bytes = usize::from(num_descs) * AQ_BUF_SIZE;

        check_region("atq_ring", &atq_ring, ring_bytes)?;
        check_region("arq_ring", &arq_ring, ring_bytes)?;
        check_region("atq_bufs", &atq_bufs, buf_bytes)?;
        check_region("arq_bufs", &arq_bufs, buf_bytes)?;

        let initial_state = bar.read_vfr_state();
        if initial_state.is_resetting() {
            return Err(match initial_state {
                VfrState::InProgress => VfResetReason::ResetInProgress.into_io_error(),
                _ => VfResetReason::HardwareDead.into_io_error(),
            });
        }

        let mut aq = Self {
            bar,
            num_descs,
            atq_ring,
            arq_ring,
            atq_bufs,
            arq_bufs,
            atq_next_to_use: 0,
            arq_next_to_clean: 0,
            enabled: false,
            saw_vf_active: initial_state == VfrState::VfActive,
        };
        aq.init_hardware()?;
        Ok(aq)
    }

    fn init_hardware(&mut self) -> io::Result<()> {
        // Zero ATQ and ARQ descriptor rings before exposing them to hardware.
        let ring_bytes = usize::from(self.num_descs) * AQ_DESC_SIZE;
        self.atq_ring.as_mut_slice()[..ring_bytes].fill(0);
        self.arq_ring.as_mut_slice()[..ring_bytes].fill(0);

        // Pre-post every ARQ descriptor with its 4 KiB DMA buffer.
        for idx in 0..usize::from(self.num_descs) {
            let buf_iova = self
                .arq_bufs
                .iova_at(idx * AQ_BUF_SIZE)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ARQ IOVA overflow"))?;
            let desc = AqDesc::for_arq_buffer(buf_iova, AQ_BUF_SIZE as u16);
            // SAFETY: `idx < self.num_descs` and `arq_ring` is 4 KiB-aligned
            // and covers `num_descs * size_of::<AqDesc>()` bytes.
            unsafe {
                ptr::write_volatile(self.arq_desc_ptr_mut(idx), desc);
            }
        }

        // Ensure descriptor writes are visible before programming BAR0 bases
        // and enabling the rings.
        atomic::fence(Ordering::Release);

        // Configure ATQ (VF -> PF).
        let atq_iova = self.atq_ring.iova();
        let atq_bal = atq_iova as u32;
        let atq_bah = (atq_iova >> 32) as u32;
        self.bar.write32(VF_ATQH, 0);
        self.bar.write32(VF_ATQT, 0);
        self.bar
            .write32(VF_ATQLEN, u32::from(self.num_descs) | VF_ATQLEN_ENABLE);
        self.bar.write32(VF_ATQBAL, atq_bal);
        self.bar.write32(VF_ATQBAH, atq_bah);
        if self.bar.read32(VF_ATQBAL) != atq_bal {
            self.clear_hw_regs();
            return Err(io::Error::other(format!(
                "VF_ATQBAL readback mismatch after ATQ init (expected {atq_bal:#x})"
            )));
        }

        // Configure ARQ (PF -> VF).
        let arq_iova = self.arq_ring.iova();
        let arq_bal = arq_iova as u32;
        let arq_bah = (arq_iova >> 32) as u32;
        self.bar.write32(VF_ARQH, 0);
        self.bar.write32(VF_ARQT, 0);
        self.bar
            .write32(VF_ARQLEN, u32::from(self.num_descs) | VF_ARQLEN_ENABLE);
        self.bar.write32(VF_ARQBAL, arq_bal);
        self.bar.write32(VF_ARQBAH, arq_bah);
        // Post `num_descs - 1` buffers (ring full condition is tail == head - 1).
        self.bar.write32(VF_ARQT, u32::from(self.num_descs - 1));
        if self.bar.read32(VF_ARQBAL) != arq_bal {
            self.clear_hw_regs();
            return Err(io::Error::other(format!(
                "VF_ARQBAL readback mismatch after ARQ init (expected {arq_bal:#x})"
            )));
        }
        self.bar.flush();

        self.atq_next_to_use = 0;
        self.arq_next_to_clean = 0;
        self.enabled = true;
        Ok(())
    }

    fn clear_hw_regs(&self) {
        self.bar.write32(VF_ATQLEN, 0);
        self.bar.write32(VF_ATQH, 0);
        self.bar.write32(VF_ATQT, 0);
        self.bar.write32(VF_ATQBAL, 0);
        self.bar.write32(VF_ATQBAH, 0);

        self.bar.write32(VF_ARQLEN, 0);
        self.bar.write32(VF_ARQH, 0);
        self.bar.write32(VF_ARQT, 0);
        self.bar.write32(VF_ARQBAL, 0);
        self.bar.write32(VF_ARQBAH, 0);

        self.bar.flush();
    }

    /// Disable both ATQ and ARQ by clearing `VF_ATQLEN`/`VF_ARQLEN` enable bits
    /// and zeroing base/head/tail registers.
    pub fn disable(&mut self) {
        if !self.enabled {
            return;
        }
        self.clear_hw_regs();
        self.enabled = false;
    }

    /// Non-destructive check of `VFGEN_RSTAT` (`!= VfrState::VfActive`) and
    /// `VF_ATQLEN`/`VF_ARQLEN` error (`VFE | OVFL | CRIT`) or disable bits.
    pub fn check_reset_or_error(&self) -> Option<VfResetReason> {
        match self.bar.read_vfr_state() {
            VfrState::InProgress => return Some(VfResetReason::ResetInProgress),
            VfrState::Completed => return Some(VfResetReason::ResetCompleted),
            VfrState::Dead => return Some(VfResetReason::HardwareDead),
            VfrState::VfActive => {}
        }
        self.check_aq_len_errors()
    }

    fn check_aq_len_errors(&self) -> Option<VfResetReason> {
        let atqlen = self.bar.read32(VF_ATQLEN);
        if (atqlen & ATQ_ERR_MASK) != 0 || (self.enabled && (atqlen & VF_ATQLEN_ENABLE) == 0) {
            return Some(VfResetReason::AtqError(atqlen));
        }
        let arqlen = self.bar.read32(VF_ARQLEN);
        if (arqlen & ARQ_ERR_MASK) != 0 || (self.enabled && (arqlen & VF_ARQLEN_ENABLE) == 0) {
            return Some(VfResetReason::ArqError(arqlen));
        }
        None
    }

    /// Operational reset/error check used during active ATQ/ARQ operations.
    ///
    /// Permits `VfrState::Completed` during initial post-reset boot handshake
    /// until `VfrState::VfActive` has been observed, while still failing fast
    /// on `InProgress`, `Dead`, a subsequent regression from `VfActive` back to
    /// `Completed`, or any `ATQLEN`/`ARQLEN` error bit.
    fn check_operational_error(&mut self) -> Option<VfResetReason> {
        match self.bar.read_vfr_state() {
            VfrState::VfActive => {
                self.saw_vf_active = true;
            }
            VfrState::Completed if !self.saw_vf_active => {}
            VfrState::Completed => return Some(VfResetReason::ResetCompleted),
            VfrState::InProgress => return Some(VfResetReason::ResetInProgress),
            VfrState::Dead => return Some(VfResetReason::HardwareDead),
        }
        self.check_aq_len_errors()
    }

    /// Submit one `AQ_OPC_SEND_MSG_TO_PF` (`0x0801`) descriptor carrying
    /// `v_opcode` and `payload` (`0..=4096` bytes) to the PF and poll until
    /// firmware writes back `AQ_FLAG_DD` or `timeout` expires.
    ///
    /// Checks `VFGEN_RSTAT` and `VF_ATQLEN`/`VF_ARQLEN` error bits on every
    /// poll iteration for fail-fast PF reset detection.
    pub fn send_msg_to_pf(
        &mut self,
        v_opcode: u32,
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<()> {
        if !self.enabled {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "AdminQueue is disabled",
            ));
        }
        if payload.len() > AQ_BUF_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "AdminQueue payload length {} exceeds AQ_BUF_SIZE ({AQ_BUF_SIZE})",
                    payload.len()
                ),
            ));
        }
        if let Some(reason) = self.check_operational_error() {
            return Err(reason.into_io_error());
        }

        let idx = usize::from(self.atq_next_to_use);
        let buf_iova = if !payload.is_empty() {
            let offset = idx * AQ_BUF_SIZE;
            self.atq_bufs.as_mut_slice()[offset..offset + payload.len()].copy_from_slice(payload);
            Some(
                self.atq_bufs
                    .iova_at(offset)
                    .ok_or_else(|| io::Error::other("ATQ buffer IOVA overflow"))?,
            )
        } else {
            None
        };

        let desc = AqDesc::for_send_msg_to_pf(v_opcode, 0, payload.len() as u16, buf_iova);
        let desc_ptr = self.atq_desc_ptr_mut(idx);
        // SAFETY: `idx < self.num_descs`, `desc_ptr` is aligned and in-bounds
        // within `self.atq_ring`, and `&mut self` serializes ATQ producers.
        unsafe {
            ptr::write_volatile(desc_ptr, desc);
        }

        // Order DMA payload + descriptor stores before the MMIO tail doorbell.
        atomic::fence(Ordering::Release);

        let next_tail = (self.atq_next_to_use + 1) % self.num_descs;
        self.atq_next_to_use = next_tail;
        self.bar.write32(VF_ATQT, u32::from(next_tail));

        let deadline = Instant::now() + timeout;
        let mut spins: u32 = 0;
        loop {
            // SAFETY: `desc_ptr` points to the live ATQ descriptor slot `idx`.
            let flags =
                u16::from_le(unsafe { ptr::read_volatile(ptr::addr_of!((*desc_ptr).flags)) });
            if (flags & AQ_FLAG_DD) != 0 {
                // Order completion fields after observing `DD`.
                atomic::fence(Ordering::Acquire);
                // SAFETY: `desc_ptr` points to the completed ATQ descriptor.
                let completed = unsafe { ptr::read_volatile(desc_ptr) };
                // Scrub completed slot after reading writeback state.
                // SAFETY: slot `idx` has completed (`DD` set) and is owned by SW again.
                unsafe {
                    ptr::write_volatile(desc_ptr, AqDesc::default());
                }

                let raw_retval = completed.retval_host();
                let rc = raw_retval & 0x00FF;
                if (completed.flags_host() & AQ_FLAG_ERR) != 0 || rc != AQ_RC_OK {
                    return Err(aq_retval_to_io_error(
                        v_opcode,
                        completed.flags_host(),
                        raw_retval,
                    ));
                }
                return Ok(());
            }

            if let Some(reason) = self.check_operational_error() {
                return Err(reason.into_io_error());
            }

            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "ATQ command writeback timed out for virtchnl opcode {v_opcode} after {timeout:?}"
                    ),
                ));
            }

            spins = spins.saturating_add(1);
            if spins < 64 {
                std::hint::spin_loop();
            } else {
                thread::sleep(Duration::from_micros(50));
            }
        }
    }

    /// Poll the Admin Receive Queue (PF -> VF) for one completed message.
    ///
    /// When the descriptor at `next_to_clean` has `AQ_FLAG_DD` set, copies
    /// `(v_opcode, v_retval, payload[..datalen])`, re-arms the ARQ descriptor
    /// with its 4 KiB DMA buffer (`flags = BUF | LB`, `datalen = 4096`,
    /// `retval = 0`), and advances `VF_ARQT`.
    pub fn poll_arq_msg(&mut self) -> io::Result<Option<ArqMessage>> {
        if !self.enabled {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "AdminQueue is disabled",
            ));
        }
        if let Some(reason) = self.check_operational_error() {
            return Err(reason.into_io_error());
        }

        let ntc = usize::from(self.arq_next_to_clean);
        let desc_ptr = self.arq_desc_ptr_mut(ntc);
        // SAFETY: `ntc < self.num_descs` and `desc_ptr` is aligned/in-bounds.
        let flags = u16::from_le(unsafe { ptr::read_volatile(ptr::addr_of!((*desc_ptr).flags)) });
        if (flags & AQ_FLAG_DD) == 0 {
            return Ok(None);
        }

        // Order descriptor body and DMA payload reads after observing `DD`.
        atomic::fence(Ordering::Acquire);
        // SAFETY: hardware has completed writing slot `ntc` (`DD` set).
        let desc = unsafe { ptr::read_volatile(desc_ptr) };

        let aq_flags = desc.flags_host();
        let aq_opcode = desc.opcode_host();
        let aq_retval = desc.retval_host();
        let v_opcode = desc.cookie_high_host();
        let v_retval = desc.cookie_low_host() as i32;
        let datalen = usize::from(desc.datalen_host()).min(AQ_BUF_SIZE);

        let buf_offset = ntc * AQ_BUF_SIZE;
        let payload = self.arq_bufs.as_slice()[buf_offset..buf_offset + datalen].to_vec();

        // Re-arm slot `ntc` for hardware reuse before returning.
        let buf_iova = self
            .arq_bufs
            .iova_at(buf_offset)
            .ok_or_else(|| io::Error::other("ARQ buffer IOVA overflow"))?;
        let rearmed = AqDesc::for_arq_buffer(buf_iova, AQ_BUF_SIZE as u16);
        // SAFETY: slot `ntc` is exclusively owned by software until `VF_ARQT` is written.
        unsafe {
            ptr::write_volatile(desc_ptr, rearmed);
        }
        atomic::fence(Ordering::Release);

        self.arq_next_to_clean = (self.arq_next_to_clean + 1) % self.num_descs;
        self.bar.write32(VF_ARQT, ntc as u32);

        if (aq_flags & AQ_FLAG_ERR) != 0 {
            return Err(io::Error::other(format!(
                "ARQ message received with AQ_FLAG_ERR (aq_opcode={aq_opcode:#x}, aq_retval={aq_retval:#x}, v_opcode={v_opcode})"
            )));
        }

        Ok(Some(ArqMessage {
            aq_opcode,
            aq_flags,
            aq_retval,
            v_opcode,
            v_retval,
            payload,
        }))
    }

    /// Borrow the underlying BAR0 accessor.
    #[inline]
    pub fn bar(&self) -> &B {
        &self.bar
    }

    /// Number of descriptors in each ATQ / ARQ ring.
    #[inline]
    pub const fn num_descs(&self) -> u16 {
        self.num_descs
    }

    /// Returns `true` if ATQ/ARQ hardware registers are currently enabled.
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns `true` once `VFGEN_RSTAT` has been observed in `VfActive`.
    #[inline]
    pub const fn saw_vf_active(&self) -> bool {
        self.saw_vf_active
    }

    /// Borrow the ATQ descriptor ring DMA region.
    #[inline]
    pub fn atq_ring(&self) -> &DmaRegion {
        &self.atq_ring
    }

    /// Borrow the ARQ descriptor ring DMA region.
    #[inline]
    pub fn arq_ring(&self) -> &DmaRegion {
        &self.arq_ring
    }

    /// Borrow the ATQ payload buffer DMA region.
    #[inline]
    pub fn atq_bufs(&self) -> &DmaRegion {
        &self.atq_bufs
    }

    /// Borrow the ARQ payload buffer DMA region.
    #[inline]
    pub fn arq_bufs(&self) -> &DmaRegion {
        &self.arq_bufs
    }

    #[inline]
    fn atq_desc_ptr_mut(&mut self, idx: usize) -> *mut AqDesc {
        debug_assert!(idx < usize::from(self.num_descs));
        // SAFETY: `atq_ring` is 4 KiB-aligned and validated to hold
        // `num_descs * size_of::<AqDesc>()` bytes.
        unsafe { self.atq_ring.as_mut_ptr().cast::<AqDesc>().add(idx) }
    }

    #[inline]
    fn arq_desc_ptr_mut(&mut self, idx: usize) -> *mut AqDesc {
        debug_assert!(idx < usize::from(self.num_descs));
        // SAFETY: `arq_ring` is 4 KiB-aligned and validated to hold
        // `num_descs * size_of::<AqDesc>()` bytes.
        unsafe { self.arq_ring.as_mut_ptr().cast::<AqDesc>().add(idx) }
    }
}

impl<B: BarAccess> Drop for AdminQueue<B> {
    fn drop(&mut self) {
        self.disable();
    }
}

fn validate_aq_params(bar: &impl BarAccess, num_descs: u16) -> io::Result<()> {
    if !(MIN_AQ_RING_LEN..=MAX_AQ_RING_LEN).contains(&num_descs) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "AdminQueue num_descs ({num_descs}) must be in {MIN_AQ_RING_LEN}..={MAX_AQ_RING_LEN}"
            ),
        ));
    }
    if bar.len() < MIN_BAR0_CORE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "BAR0 length {:#x} too small for Admin Queue registers (need >= {MIN_BAR0_CORE_SIZE:#x})",
                bar.len()
            ),
        ));
    }
    Ok(())
}

fn check_region(name: &str, region: &DmaRegion, min_bytes: usize) -> io::Result<()> {
    if region.mapped_len() < min_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "AdminQueue {name} DMA region mapped_len {} is smaller than required {min_bytes} bytes",
                region.mapped_len()
            ),
        ));
    }
    if !(region.as_ptr() as usize).is_multiple_of(align_of::<AqDesc>()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("AdminQueue {name} backing pointer is misaligned"),
        ));
    }
    Ok(())
}

fn aq_retval_to_io_error(v_opcode: u32, flags: u16, raw_retval: u16) -> io::Error {
    let rc = raw_retval & 0x00FF;
    let kind = match rc {
        AQ_RC_EPERM | AQ_RC_EACCES => io::ErrorKind::PermissionDenied,
        AQ_RC_ENOENT | AQ_RC_ENXIO => io::ErrorKind::NotFound,
        AQ_RC_EAGAIN | AQ_RC_EBUSY => io::ErrorKind::WouldBlock,
        AQ_RC_ENOMEM | AQ_RC_ENOSPC => io::ErrorKind::OutOfMemory,
        AQ_RC_EINVAL | AQ_RC_ERANGE | AQ_RC_E2BIG | AQ_RC_EFBIG | AQ_RC_BAD_ADDR => {
            io::ErrorKind::InvalidInput
        }
        AQ_RC_ENOSYS | AQ_RC_EMODE => io::ErrorKind::Unsupported,
        AQ_RC_EFLUSHED => io::ErrorKind::ConnectionReset,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(
        kind,
        format!(
            "ATQ firmware rejected virtchnl opcode {v_opcode} (flags={flags:#x}, retval={raw_retval:#x}, rc={rc})"
        ),
    )
}

/// Convenience helper for checking `VFGEN_RSTAT` on any [`BarAccess`].
#[inline]
pub fn read_vf_reset_state(bar: &impl BarAccess) -> VfrState {
    bar.read_vfr_state()
}

/// Non-destructive check of `VFGEN_RSTAT`, `VF_ATQLEN`, and `VF_ARQLEN`
/// directly on a [`BarAccess`].
pub fn inspect_bar_aq_health(bar: &impl BarAccess) -> Option<VfResetReason> {
    if bar.len() < regs::MIN_BAR0_CORE_SIZE {
        return Some(VfResetReason::HardwareDead);
    }
    match bar.read_vfr_state() {
        VfrState::InProgress => return Some(VfResetReason::ResetInProgress),
        VfrState::Completed => return Some(VfResetReason::ResetCompleted),
        VfrState::Dead => return Some(VfResetReason::HardwareDead),
        VfrState::VfActive => {}
    }
    let atqlen = bar.read32(VF_ATQLEN);
    if (atqlen & ATQ_ERR_MASK) != 0 {
        return Some(VfResetReason::AtqError(atqlen));
    }
    let arqlen = bar.read32(VF_ARQLEN);
    if (arqlen & ARQ_ERR_MASK) != 0 {
        return Some(VfResetReason::ArqError(arqlen));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        mem::{HugepagePolicy, IovaAllocator},
        regs::{MIN_BAR0_SIZE, MockBar},
    };
    use std::sync::{Arc, Mutex};

    struct DmaMapping {
        iova: u64,
        ptr: *mut u8,
        len: usize,
    }

    // SAFETY: test-only mock DMA table synchronized behind a Mutex; all mapped
    // `DmaRegion`s are owned by `AdminQueue` and remain live for the duration
    // of every MMIO doorbell in tests.
    unsafe impl Send for DmaMapping {}

    struct AqResponderState {
        dma_maps: Vec<DmaMapping>,
        atq_complete_mode: AtqCompleteMode,
        observed_atq: Vec<(AqDesc, Vec<u8>)>,
    }

    #[derive(Clone, Copy)]
    enum AtqCompleteMode {
        CompleteOk,
        CompleteWithError { flags: u16, retval: u16 },
        NeverComplete,
        TriggerResetOnDoorbell(VfrState),
        TriggerAtqCritOnDoorbell,
    }

    struct MockAqBar {
        inner: MockBar,
        state: Mutex<AqResponderState>,
    }

    impl MockAqBar {
        fn new_active(mode: AtqCompleteMode) -> Arc<Self> {
            Arc::new(Self {
                inner: MockBar::new_active(),
                state: Mutex::new(AqResponderState {
                    dma_maps: Vec::new(),
                    atq_complete_mode: mode,
                    observed_atq: Vec::new(),
                }),
            })
        }

        fn new_with_state(vfr: VfrState, mode: AtqCompleteMode) -> Arc<Self> {
            let inner = MockBar::new(MIN_BAR0_SIZE);
            inner.set_vfr_state(vfr);
            Arc::new(Self {
                inner,
                state: Mutex::new(AqResponderState {
                    dma_maps: Vec::new(),
                    atq_complete_mode: mode,
                    observed_atq: Vec::new(),
                }),
            })
        }

        fn register_dma(&self, region: &DmaRegion) {
            self.state.lock().unwrap().dma_maps.push(DmaMapping {
                iova: region.iova(),
                ptr: region.as_ptr().cast_mut(),
                len: region.mapped_len(),
            });
        }

        fn translate_locked(maps: &[DmaMapping], iova: u64, len: usize) -> *mut u8 {
            for m in maps {
                if iova >= m.iova {
                    let off = (iova - m.iova) as usize;
                    if off.checked_add(len).is_some_and(|end| end <= m.len) {
                        // SAFETY: offset + len lies within registered DMA region.
                        return unsafe { m.ptr.add(off) };
                    }
                }
            }
            panic!("unmapped mock DMA access iova={iova:#x} len={len}");
        }

        fn inject_arq_msg(
            &self,
            aq_opcode: u16,
            aq_flags_extra: u16,
            aq_retval: u16,
            v_opcode: u32,
            v_retval: i32,
            payload: &[u8],
        ) {
            let state = self.state.lock().unwrap();
            let arq_base = (u64::from(self.inner.read32(VF_ARQBAH)) << 32)
                | u64::from(self.inner.read32(VF_ARQBAL));
            let arq_len = (self.inner.read32(VF_ARQLEN) & 0x3FF) as usize;
            let arqh = (self.inner.read32(VF_ARQH) & 0x3FF) as usize;

            let desc_ptr = Self::translate_locked(
                &state.dma_maps,
                arq_base + (arqh * AQ_DESC_SIZE) as u64,
                AQ_DESC_SIZE,
            )
            .cast::<AqDesc>();

            // SAFETY: `desc_ptr` is within registered `arq_ring`.
            let mut desc = unsafe { ptr::read_volatile(desc_ptr) };
            assert_ne!(desc.flags_host() & AQ_FLAG_BUF, 0, "ARQ slot not armed");
            assert_eq!(desc.flags_host() & AQ_FLAG_DD, 0, "ARQ slot still dirty");
            assert_eq!(desc.datalen_host() as usize, AQ_BUF_SIZE);

            if !payload.is_empty() {
                let buf_ptr =
                    Self::translate_locked(&state.dma_maps, desc.dma_addr(), payload.len());
                // SAFETY: `buf_ptr` is within registered `arq_bufs`.
                unsafe {
                    ptr::copy_nonoverlapping(payload.as_ptr(), buf_ptr, payload.len());
                }
            }

            desc.opcode = aq_opcode.to_le();
            desc.datalen = (payload.len() as u16).to_le();
            desc.retval = aq_retval.to_le();
            desc.cookie_high = v_opcode.to_le();
            desc.cookie_low = (v_retval as u32).to_le();
            desc.flags = (desc.flags_host() | AQ_FLAG_DD | AQ_FLAG_CMP | aq_flags_extra).to_le();

            atomic::fence(Ordering::Release);
            // SAFETY: writing simulated firmware ARQ completion descriptor.
            unsafe {
                ptr::write_volatile(desc_ptr, desc);
            }
            self.inner.write32(VF_ARQH, ((arqh + 1) % arq_len) as u32);
        }
    }

    impl BarAccess for MockAqBar {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read32(&self, offset: usize) -> u32 {
            self.inner.read32(offset)
        }

        fn write32(&self, offset: usize, value: u32) {
            self.inner.write32(offset, value);
            if offset != VF_ATQT {
                return;
            }
            let mut state = self.state.lock().unwrap();
            let atq_len = (self.inner.read32(VF_ATQLEN) & 0x3FF) as usize;
            if atq_len == 0 || (self.inner.read32(VF_ATQLEN) & VF_ATQLEN_ENABLE) == 0 {
                return;
            }
            let atq_base = (u64::from(self.inner.read32(VF_ATQBAH)) << 32)
                | u64::from(self.inner.read32(VF_ATQBAL));
            let mut atqh = (self.inner.read32(VF_ATQH) & 0x3FF) as usize;
            let atqt = (value & 0x3FF) as usize;

            while atqh != atqt {
                let desc_ptr = Self::translate_locked(
                    &state.dma_maps,
                    atq_base + (atqh * AQ_DESC_SIZE) as u64,
                    AQ_DESC_SIZE,
                )
                .cast::<AqDesc>();
                // SAFETY: `desc_ptr` lies in registered `atq_ring`.
                let mut desc = unsafe { ptr::read_volatile(desc_ptr) };
                let dlen = usize::from(desc.datalen_host());
                let payload = if dlen > 0 {
                    let buf_ptr = Self::translate_locked(&state.dma_maps, desc.dma_addr(), dlen);
                    // SAFETY: `buf_ptr` lies in registered `atq_bufs`.
                    unsafe { std::slice::from_raw_parts(buf_ptr, dlen).to_vec() }
                } else {
                    Vec::new()
                };
                state.observed_atq.push((desc, payload));

                match state.atq_complete_mode {
                    AtqCompleteMode::CompleteOk => {
                        desc.flags = (desc.flags_host() | AQ_FLAG_DD | AQ_FLAG_CMP).to_le();
                        desc.retval = AQ_RC_OK.to_le();
                        // SAFETY: writing simulated firmware ATQ writeback.
                        unsafe {
                            ptr::write_volatile(desc_ptr, desc);
                        }
                        atqh = (atqh + 1) % atq_len;
                        self.inner.write32(VF_ATQH, atqh as u32);
                    }
                    AtqCompleteMode::CompleteWithError { flags, retval } => {
                        desc.flags = (desc.flags_host() | AQ_FLAG_DD | flags).to_le();
                        desc.retval = retval.to_le();
                        // SAFETY: writing simulated firmware error writeback.
                        unsafe {
                            ptr::write_volatile(desc_ptr, desc);
                        }
                        atqh = (atqh + 1) % atq_len;
                        self.inner.write32(VF_ATQH, atqh as u32);
                    }
                    AtqCompleteMode::NeverComplete => break,
                    AtqCompleteMode::TriggerResetOnDoorbell(vfr) => {
                        self.inner.set_vfr_state(vfr);
                        break;
                    }
                    AtqCompleteMode::TriggerAtqCritOnDoorbell => {
                        let cur = self.inner.read32(VF_ATQLEN);
                        self.inner.write32(VF_ATQLEN, cur | VF_ATQLEN_ATQCRIT);
                        break;
                    }
                }
            }
        }
    }

    fn make_aq(bar: Arc<MockAqBar>, num_descs: u16) -> AdminQueue<Arc<MockAqBar>> {
        let alloc = IovaAllocator::new();
        AdminQueue::new(bar.clone(), num_descs, |len| {
            let reg = DmaRegion::allocate_ring_unmapped(len, HugepagePolicy::RegularOnly, &alloc)?;
            bar.register_dma(&reg);
            Ok(reg)
        })
        .unwrap()
    }

    #[test]
    fn aq_desc_layout_and_high_before_low_wire_bytes() {
        assert_eq!(size_of::<AqDesc>(), 32);
        assert_eq!(offset_of!(AqDesc, flags), 0);
        assert_eq!(offset_of!(AqDesc, opcode), 2);
        assert_eq!(offset_of!(AqDesc, datalen), 4);
        assert_eq!(offset_of!(AqDesc, retval), 6);
        assert_eq!(offset_of!(AqDesc, cookie_high), 8);
        assert_eq!(offset_of!(AqDesc, cookie_low), 12);
        assert_eq!(offset_of!(AqDesc, param0), 16);
        assert_eq!(offset_of!(AqDesc, param1), 20);
        assert_eq!(offset_of!(AqDesc, addr_high), 24);
        assert_eq!(offset_of!(AqDesc, addr_low), 28);

        let iova = 0x1234_5678_9ABC_DEF0u64;
        let desc = AqDesc::for_send_msg_to_pf(47, 0, 2616, Some(iova));
        assert_eq!(desc.opcode_host(), AQ_OPC_SEND_MSG_TO_PF);
        assert_eq!(
            desc.flags_host(),
            AQ_FLAG_SI | AQ_FLAG_BUF | AQ_FLAG_RD | AQ_FLAG_LB
        );
        assert_eq!(desc.datalen_host(), 2616);
        assert_eq!(desc.cookie_high_host(), 47);
        assert_eq!(desc.dma_addr(), iova);

        // Verify raw wire byte order: bytes 24..28 = addr_high LE, 28..32 = addr_low LE.
        // SAFETY: `AqDesc` is `#[repr(C)]` with no padding bytes.
        let raw: [u8; 32] = unsafe { std::mem::transmute(desc) };
        assert_eq!(&raw[24..28], &0x1234_5678u32.to_le_bytes());
        assert_eq!(&raw[28..32], &0x9ABC_DEF0u32.to_le_bytes());
    }

    #[test]
    fn admin_queue_init_registers_preposts_arq_and_disables_cleanly() {
        let bar = MockAqBar::new_active(AtqCompleteMode::CompleteOk);
        let mut aq = make_aq(bar.clone(), 8);

        assert!(aq.is_enabled());
        assert_eq!(aq.num_descs(), 8);
        assert_eq!(aq.check_reset_or_error(), None);

        // Verify ATQ BAR0 registers
        let atq_iova = aq.atq_ring().iova();
        assert_eq!(bar.read32(VF_ATQBAL), atq_iova as u32);
        assert_eq!(bar.read32(VF_ATQBAH), (atq_iova >> 32) as u32);
        assert_eq!(bar.read32(VF_ATQLEN), 8 | VF_ATQLEN_ENABLE);
        assert_eq!(bar.read32(VF_ATQH), 0);
        assert_eq!(bar.read32(VF_ATQT), 0);

        // Verify ARQ BAR0 registers
        let arq_iova = aq.arq_ring().iova();
        assert_eq!(bar.read32(VF_ARQBAL), arq_iova as u32);
        assert_eq!(bar.read32(VF_ARQBAH), (arq_iova >> 32) as u32);
        assert_eq!(bar.read32(VF_ARQLEN), 8 | VF_ARQLEN_ENABLE);
        assert_eq!(bar.read32(VF_ARQH), 0);
        assert_eq!(bar.read32(VF_ARQT), 7);

        // Verify every pre-posted ARQ descriptor carries BUF|LB, datalen=4096, and exact IOVA.
        for i in 0..8usize {
            // SAFETY: `arq_ring` holds 8 `AqDesc` entries.
            let d = unsafe { ptr::read_volatile(aq.arq_ring().as_ptr().cast::<AqDesc>().add(i)) };
            assert_eq!(d.flags_host(), AQ_FLAG_BUF | AQ_FLAG_LB);
            assert_eq!(d.datalen_host(), AQ_BUF_SIZE as u16);
            assert_eq!(d.retval_host(), 0);
            assert_eq!(
                d.dma_addr(),
                aq.arq_bufs().iova_at(i * AQ_BUF_SIZE).unwrap()
            );
        }

        aq.disable();
        assert!(!aq.is_enabled());
        assert_eq!(bar.read32(VF_ATQLEN), 0);
        assert_eq!(bar.read32(VF_ARQLEN), 0);
        assert_eq!(bar.read32(VF_ATQBAL), 0);
        assert_eq!(bar.read32(VF_ARQBAL), 0);
    }

    #[test]
    fn send_msg_to_pf_empty_small_large_and_ring_wraparound() {
        let bar = MockAqBar::new_active(AtqCompleteMode::CompleteOk);
        let mut aq = make_aq(bar.clone(), 4);

        // 1. Empty payload (no BUF|RD, datalen=0)
        aq.send_msg_to_pf(44, &[], Duration::from_millis(50))
            .unwrap();

        // 2. Small payload (<= 512 B: BUF|RD, no LB)
        let small = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        aq.send_msg_to_pf(1, &small, Duration::from_millis(50))
            .unwrap();

        // 3. Large payload (> 512 B: BUF|RD|LB)
        let large = vec![0xA5u8; 2616];
        aq.send_msg_to_pf(47, &large, Duration::from_millis(50))
            .unwrap();

        // 4. Wrap around ring multiple times
        for i in 0..7u32 {
            let p = i.to_le_bytes();
            aq.send_msg_to_pf(100 + i, &p, Duration::from_millis(50))
                .unwrap();
        }

        let observed = &bar.state.lock().unwrap().observed_atq;
        assert_eq!(observed.len(), 10);

        assert_eq!(observed[0].0.opcode_host(), AQ_OPC_SEND_MSG_TO_PF);
        assert_eq!(observed[0].0.flags_host(), AQ_FLAG_SI);
        assert_eq!(observed[0].0.datalen_host(), 0);
        assert_eq!(observed[0].0.cookie_high_host(), 44);
        assert!(observed[0].1.is_empty());

        assert_eq!(
            observed[1].0.flags_host(),
            AQ_FLAG_SI | AQ_FLAG_BUF | AQ_FLAG_RD
        );
        assert_eq!(observed[1].0.datalen_host(), 8);
        assert_eq!(observed[1].1, small);

        assert_eq!(
            observed[2].0.flags_host(),
            AQ_FLAG_SI | AQ_FLAG_BUF | AQ_FLAG_RD | AQ_FLAG_LB
        );
        assert_eq!(observed[2].0.datalen_host(), 2616);
        assert_eq!(observed[2].1, large);

        // Oversized payload rejected cleanly before touching HW.
        let too_big = vec![0u8; AQ_BUF_SIZE + 1];
        assert_eq!(
            aq.send_msg_to_pf(1, &too_big, Duration::from_millis(50))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn poll_arq_msg_copies_rearms_wraps_and_reports_errors() {
        let bar = MockAqBar::new_active(AtqCompleteMode::CompleteOk);
        let mut aq = make_aq(bar.clone(), 4);

        assert_eq!(aq.poll_arq_msg().unwrap(), None);

        // Deliver 6 messages through a 4-descriptor ring to exercise wraparound and re-arming.
        for i in 0..6u32 {
            let payload = vec![i as u8; (i as usize + 1) * 16];
            bar.inject_arq_msg(AQ_OPC_SEND_MSG_TO_VF, 0, 0, 10 + i, -(i as i32), &payload);
            let msg = aq.poll_arq_msg().unwrap().expect("ARQ message expected");
            assert_eq!(msg.aq_opcode, AQ_OPC_SEND_MSG_TO_VF);
            assert_eq!(msg.v_opcode, 10 + i);
            assert_eq!(msg.v_retval, -(i as i32));
            assert_eq!(msg.payload, payload);
            // ARQT was advanced to the slot we just cleaned (`i % 4`).
            assert_eq!(bar.read32(VF_ARQT), i % 4);
        }
        assert_eq!(aq.poll_arq_msg().unwrap(), None);

        // AQ_FLAG_ERR returns error AND still re-arms the slot so the next message works.
        bar.inject_arq_msg(
            AQ_OPC_SEND_MSG_TO_VF,
            AQ_FLAG_ERR,
            AQ_RC_EIO,
            99,
            0,
            &[1, 2],
        );
        assert!(aq.poll_arq_msg().is_err());

        bar.inject_arq_msg(AQ_OPC_SEND_MSG_TO_VF, 0, 0, 100, 0, &[3, 4, 5]);
        let recovered = aq.poll_arq_msg().unwrap().unwrap();
        assert_eq!(recovered.v_opcode, 100);
        assert_eq!(recovered.payload, vec![3, 4, 5]);
    }

    #[test]
    fn fail_fast_reset_detection_and_error_paths() {
        // 1. VFGEN_RSTAT transitions to InProgress mid-command -> immediate ConnectionReset
        let bar = MockAqBar::new_active(AtqCompleteMode::TriggerResetOnDoorbell(
            VfrState::InProgress,
        ));
        let mut aq = make_aq(bar.clone(), 4);
        let err = aq
            .send_msg_to_pf(1, &[1, 2, 3, 4], Duration::from_secs(5))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(
            aq.check_reset_or_error(),
            Some(VfResetReason::ResetInProgress)
        );

        // 2. ATQLEN CRIT bit -> immediate ConnectionReset
        let bar2 = MockAqBar::new_active(AtqCompleteMode::TriggerAtqCritOnDoorbell);
        let mut aq2 = make_aq(bar2.clone(), 4);
        let err2 = aq2
            .send_msg_to_pf(1, &[1, 2, 3, 4], Duration::from_secs(5))
            .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::ConnectionReset);
        assert!(matches!(
            aq2.check_reset_or_error(),
            Some(VfResetReason::AtqError(_))
        ));

        // 3. ARQLEN OVFL bit detected non-destructively
        let bar3 = MockAqBar::new_active(AtqCompleteMode::CompleteOk);
        let aq3 = make_aq(bar3.clone(), 4);
        let cur = bar3.read32(VF_ARQLEN);
        bar3.write32(VF_ARQLEN, cur | VF_ARQLEN_ARQOVFL);
        assert!(matches!(
            aq3.check_reset_or_error(),
            Some(VfResetReason::ArqError(_))
        ));

        // 4. AQ firmware retval error mapped cleanly
        let bar4 = MockAqBar::new_active(AtqCompleteMode::CompleteWithError {
            flags: AQ_FLAG_ERR,
            retval: AQ_RC_ENOSYS,
        });
        let mut aq4 = make_aq(bar4, 4);
        assert_eq!(
            aq4.send_msg_to_pf(47, &[0; 8], Duration::from_millis(50))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );

        // 5. Timeout when firmware never sets DD
        let bar5 = MockAqBar::new_active(AtqCompleteMode::NeverComplete);
        let mut aq5 = make_aq(bar5, 4);
        assert_eq!(
            aq5.send_msg_to_pf(1, &[0; 8], Duration::from_millis(2))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );

        // 6. Post-reset Completed state allows initial boot handshake until VfActive is seen,
        //    while check_reset_or_error() still reports ResetCompleted (!= VfActive).
        let bar6 = MockAqBar::new_with_state(VfrState::Completed, AtqCompleteMode::CompleteOk);
        let mut aq6 = make_aq(bar6.clone(), 4);
        assert_eq!(
            aq6.check_reset_or_error(),
            Some(VfResetReason::ResetCompleted)
        );
        aq6.send_msg_to_pf(1, &[1, 0, 0, 0, 1, 0, 0, 0], Duration::from_millis(50))
            .unwrap();
        // Once PF promotes VF to VfActive, a later regression to Completed fails fast.
        bar6.inner.set_vfr_state(VfrState::VfActive);
        assert_eq!(aq6.check_reset_or_error(), None);
        aq6.send_msg_to_pf(3, &[0; 4], Duration::from_millis(50))
            .unwrap();
        bar6.inner.set_vfr_state(VfrState::Completed);
        assert_eq!(
            aq6.send_msg_to_pf(15, &[0; 12], Duration::from_millis(50))
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionReset
        );
    }
}
