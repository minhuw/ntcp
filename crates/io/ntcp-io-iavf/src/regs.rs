//! Intel E810 / X710 Adaptive Virtual Function (`iavf`) BAR0 MMIO register
//! definitions and safe MMIO access abstraction.
//!
//! Every register offset and bitfield constant matches Intel's `iavf_register.h`
//! and `virtchnl.h` (verified against DPDK 26.03 `drivers/net/intel/iavf/base/`).
//!
//! [`BarAccess`] decouples control-plane and ring code from physical MMIO so
//! Wave 1B (`aq`, `virtchnl`, `ring`) and Wave 2 can run full unit and loopback
//! tests against [`MockBar`] with zero NIC hardware, while [`MmioBar`] exposes
//! direct pre-validated `reg_ptr()` pointers for zero-overhead hot-path
//! `QTX_TAIL` / `QRX_TAIL` doorbells.

use std::{
    fmt, io,
    ptr::{self, NonNull},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

/// Standard Intel IAVF BAR0 aperture size (64 KiB, covering all VF registers
/// including legacy `VFQF_HLUT` through `0xD03C`).
pub const MIN_BAR0_SIZE: usize = 0x1_0000;

/// Minimum BAR0 span required to cover `VFGEN_RSTAT` (`0x8800`) and all Admin
/// Queue / queue tail doorbell registers.
pub const MIN_BAR0_CORE_SIZE: usize = VFGEN_RSTAT + 4;

// ============================================================================
// Reset Status Register (`IAVF_VFGEN_RSTAT`)
// ============================================================================

/// VF General Reset Status (`IAVF_VFGEN_RSTAT`).
pub const VFGEN_RSTAT: usize = 0x8800;
pub const VFGEN_RSTAT_VFR_STATE_SHIFT: u32 = 0;
pub const VFGEN_RSTAT_VFR_STATE_MASK: u32 = 0x3 << VFGEN_RSTAT_VFR_STATE_SHIFT;

/// Value returned by PCIe reads while the VF is undergoing hardware reset
/// (`0xDEAD_BEEF & 0x3 == 3`).
pub const VF_RESET_READ_DEAD: u32 = 0xDEAD_BEEF;

/// Decoded VF reset state from `VFGEN_RSTAT[1:0]` (`enum virtchnl_vfr_states`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum VfrState {
    /// `VIRTCHNL_VFR_INPROGRESS = 0`: VF reset is currently executing.
    InProgress = 0,
    /// `VIRTCHNL_VFR_COMPLETED = 1`: VF reset completed; Admin Queue ready.
    Completed = 1,
    /// `VIRTCHNL_VFR_VFACTIVE = 2`: VF is active and operational.
    VfActive = 2,
    /// `0x3` (`0xDEAD_BEEF & 0x3`): hardware inaccessible / reset in flight.
    Dead = 3,
}

impl VfrState {
    /// Decode `VFGEN_RSTAT` raw register value into [`VfrState`].
    #[inline]
    pub const fn from_reg(raw: u32) -> Self {
        match (raw & VFGEN_RSTAT_VFR_STATE_MASK) >> VFGEN_RSTAT_VFR_STATE_SHIFT {
            0 => Self::InProgress,
            1 => Self::Completed,
            2 => Self::VfActive,
            _ => Self::Dead,
        }
    }

    /// Returns `true` when the VF is out of reset and ready for Admin Queue traffic.
    #[inline]
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Completed | Self::VfActive)
    }

    /// Returns `true` when the VF is currently in reset or unreachable.
    #[inline]
    pub const fn is_resetting(self) -> bool {
        matches!(self, Self::InProgress | Self::Dead)
    }
}

// ============================================================================
// Admin Transmit Queue (VF -> PF) Registers (`IAVF_VF_ATQ*1`)
// ============================================================================

/// Admin Transmit Queue Head (`IAVF_VF_ATQH1`).
pub const VF_ATQH: usize = 0x6400;
/// Admin Transmit Queue Length & Control (`IAVF_VF_ATQLEN1`).
pub const VF_ATQLEN: usize = 0x6800;
/// Admin Transmit Queue Base Address High (`IAVF_VF_ATQBAH1`).
pub const VF_ATQBAH: usize = 0x7800;
/// Admin Transmit Queue Base Address Low (`IAVF_VF_ATQBAL1`).
pub const VF_ATQBAL: usize = 0x7C00;
/// Admin Transmit Queue Tail (`IAVF_VF_ATQT1`).
pub const VF_ATQT: usize = 0x8400;

pub const VF_ATQLEN_LEN_MASK: u32 = 0x3FF;
pub const VF_ATQLEN_ATQVFE: u32 = 1 << 28;
pub const VF_ATQLEN_ATQOVFL: u32 = 1 << 29;
pub const VF_ATQLEN_ATQCRIT: u32 = 1 << 30;
pub const VF_ATQLEN_ENABLE: u32 = 1 << 31;

// ============================================================================
// Admin Receive Queue (PF -> VF) Registers (`IAVF_VF_ARQ*1`)
// ============================================================================

/// Admin Receive Queue Base Address High (`IAVF_VF_ARQBAH1`).
pub const VF_ARQBAH: usize = 0x6000;
/// Admin Receive Queue Base Address Low (`IAVF_VF_ARQBAL1`).
pub const VF_ARQBAL: usize = 0x6C00;
/// Admin Receive Queue Tail (`IAVF_VF_ARQT1`).
pub const VF_ARQT: usize = 0x7000;
/// Admin Receive Queue Head (`IAVF_VF_ARQH1`).
pub const VF_ARQH: usize = 0x7400;
/// Admin Receive Queue Length & Control (`IAVF_VF_ARQLEN1`).
pub const VF_ARQLEN: usize = 0x8000;

pub const VF_ARQH_MASK: u32 = 0x3FF;
pub const VF_ARQLEN_LEN_MASK: u32 = 0x3FF;
pub const VF_ARQLEN_ARQVFE: u32 = 1 << 28;
pub const VF_ARQLEN_ARQOVFL: u32 = 1 << 29;
pub const VF_ARQLEN_ARQCRIT: u32 = 1 << 30;
pub const VF_ARQLEN_ENABLE: u32 = 1 << 31;

// ============================================================================
// TX / RX Queue Tail Doorbells (`IAVF_QTX_TAIL1` / `IAVF_QRX_TAIL1`)
// ============================================================================

/// TX Queue Tail Doorbell base (`IAVF_QTX_TAIL1(q) = 0x0000 + 4 * q`).
pub const QTX_TAIL_BASE: usize = 0x0000;
/// RX Queue Tail Doorbell base (`IAVF_QRX_TAIL1(q) = 0x2000 + 4 * q`).
pub const QRX_TAIL_BASE: usize = 0x2000;

/// Compute BAR0 byte offset for `IAVF_QTX_TAIL1(queue)`.
#[inline]
pub const fn qtx_tail(queue: u16) -> usize {
    QTX_TAIL_BASE + (queue as usize) * 4
}

/// Compute BAR0 byte offset for `IAVF_QRX_TAIL1(queue)`.
#[inline]
pub const fn qrx_tail(queue: u16) -> usize {
    QRX_TAIL_BASE + (queue as usize) * 4
}

// ============================================================================
// Interrupt / ITR Control & Status Registers
// ============================================================================

/// Dynamic interrupt control for vector 0 (`IAVF_VFINT_DYN_CTL01`).
pub const VFINT_DYN_CTL0: usize = 0x5C00;
/// Dynamic interrupt control base for queue vectors (`IAVF_VFINT_DYN_CTLN1(n)`).
pub const VFINT_DYN_CTLN_BASE: usize = 0x3800;
/// Maximum vector index for `IAVF_VFINT_DYN_CTLN1(0..=63)`.
pub const VFINT_DYN_CTLN_MAX_INDEX: u16 = 63;

/// Compute BAR0 byte offset for `IAVF_VFINT_DYN_CTLN1(vec_idx)`.
#[inline]
pub const fn vfint_dyn_ctln(vec_idx: u16) -> usize {
    VFINT_DYN_CTLN_BASE + (vec_idx as usize) * 4
}

pub const VFINT_DYN_CTL_INTENA: u32 = 1 << 0;
pub const VFINT_DYN_CTL_CLEARPBA: u32 = 1 << 1;
pub const VFINT_DYN_CTL_SWINT_TRIG: u32 = 1 << 2;
pub const VFINT_DYN_CTL_ITR_INDX_SHIFT: u32 = 3;
pub const VFINT_DYN_CTL_ITR_INDX_MASK: u32 = 0x3 << VFINT_DYN_CTL_ITR_INDX_SHIFT;
pub const VFINT_DYN_CTL_INTERVAL_SHIFT: u32 = 5;
pub const VFINT_DYN_CTL_INTERVAL_MASK: u32 = 0xFFF << VFINT_DYN_CTL_INTERVAL_SHIFT;
pub const VFINT_DYN_CTL_SW_ITR_INDX_ENA: u32 = 1 << 24;
pub const VFINT_DYN_CTL_SW_ITR_INDX_SHIFT: u32 = 25;
pub const VFINT_DYN_CTL_SW_ITR_INDX_MASK: u32 = 0x3 << VFINT_DYN_CTL_SW_ITR_INDX_SHIFT;
pub const VFINT_DYN_CTL_WB_ON_ITR: u32 = 1 << 30;

/// Interrupt Cause Register 0 (`IAVF_VFINT_ICR01`).
pub const VFINT_ICR01: usize = 0x4800;
pub const VFINT_ICR01_QUEUE_0: u32 = 1 << 1;
pub const VFINT_ICR01_LINK_STAT_CHANGE: u32 = 1 << 25;
pub const VFINT_ICR01_ADMINQ: u32 = 1 << 30;

/// Interrupt Cause Enable 0 (`IAVF_VFINT_ICR0_ENA1`).
pub const VFINT_ICR0_ENA1: usize = 0x5000;
pub const VFINT_ICR0_ENA1_ADMINQ: u32 = 1 << 30;

/// Interrupt Status Control 0 (`IAVF_VFINT_STAT_CTL01`).
pub const VFINT_STAT_CTL01: usize = 0x5400;

/// Interrupt Throttling Rate 0 base (`IAVF_VFINT_ITR01(i) = 0x4C00 + 4 * i`, `i = 0..=2`).
pub const VFINT_ITR01_BASE: usize = 0x4C00;

#[inline]
pub const fn vfint_itr01(idx: u16) -> usize {
    VFINT_ITR01_BASE + (idx as usize) * 4
}

/// Interrupt Throttling Rate N base (`IAVF_VFINT_ITRN1(i, n) = 0x2800 + 64 * i + 4 * n`).
pub const VFINT_ITRN1_BASE: usize = 0x2800;

#[inline]
pub const fn vfint_itrn1(itr_idx: u16, vec_idx: u16) -> usize {
    VFINT_ITRN1_BASE + (itr_idx as usize) * 64 + (vec_idx as usize) * 4
}

// ============================================================================
// Legacy Register-Based RSS (`VIRTCHNL_VF_OFFLOAD_RSS_REG`)
// ============================================================================

/// RSS Hash Enable (`IAVF_VFQF_HENA(i) = 0xC400 + 4 * i`, `i = 0..=1`).
pub const VFQF_HENA_BASE: usize = 0xC400;
/// RSS Hash Key (`IAVF_VFQF_HKEY(i) = 0xCC00 + 4 * i`, `i = 0..=12`, 52 bytes).
pub const VFQF_HKEY_BASE: usize = 0xCC00;
pub const VFQF_HKEY_MAX_INDEX: u16 = 12;
/// RSS Lookup Table (`IAVF_VFQF_HLUT(i) = 0xD000 + 4 * i`, `i = 0..=15`, 64 bytes).
pub const VFQF_HLUT_BASE: usize = 0xD000;
pub const VFQF_HLUT_MAX_INDEX: u16 = 15;

#[inline]
pub const fn vfqf_hena(idx: u16) -> usize {
    VFQF_HENA_BASE + (idx as usize) * 4
}

#[inline]
pub const fn vfqf_hkey(idx: u16) -> usize {
    VFQF_HKEY_BASE + (idx as usize) * 4
}

#[inline]
pub const fn vfqf_hlut(idx: u16) -> usize {
    VFQF_HLUT_BASE + (idx as usize) * 4
}

// ============================================================================
// BAR0 MMIO Access Trait, Hardware MmioBar, and Software MockBar
// ============================================================================

/// Safe 32-bit BAR0 MMIO register access abstraction.
///
/// Implemented by [`MmioBar`], [`crate::vfio::VfioBar0`],
/// [`crate::vfio::VfioDevice`], and [`MockBar`].
pub trait BarAccess: Send + Sync {
    /// Byte length of the mapped BAR0 aperture.
    fn len(&self) -> usize;

    /// Returns `true` when the BAR0 aperture has zero length.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Read a 32-bit little-endian MMIO register at 4-byte-aligned `offset`.
    ///
    /// Panics if `offset` is not 4-byte aligned or `offset + 4 > self.len()`.
    fn read32(&self, offset: usize) -> u32;

    /// Write a 32-bit little-endian MMIO register at 4-byte-aligned `offset`.
    ///
    /// Panics if `offset` is not 4-byte aligned or `offset + 4 > self.len()`.
    fn write32(&self, offset: usize, value: u32);

    /// Flush posted PCIe writes by performing a read-back from [`VFGEN_RSTAT`].
    #[inline]
    fn flush(&self) {
        let _ = self.read32(VFGEN_RSTAT);
    }

    /// Read and decode [`VFGEN_RSTAT`].
    #[inline]
    fn read_vfr_state(&self) -> VfrState {
        VfrState::from_reg(self.read32(VFGEN_RSTAT))
    }

    /// Ring TX queue tail doorbell `IAVF_QTX_TAIL1(queue)`.
    #[inline]
    fn write_tx_tail(&self, queue: u16, tail: u16) {
        self.write32(qtx_tail(queue), u32::from(tail));
    }

    /// Ring RX queue tail doorbell `IAVF_QRX_TAIL1(queue)`.
    #[inline]
    fn write_rx_tail(&self, queue: u16, tail: u16) {
        self.write32(qrx_tail(queue), u32::from(tail));
    }
}

impl<T: BarAccess + ?Sized> BarAccess for &T {
    #[inline]
    fn len(&self) -> usize {
        (**self).len()
    }

    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        (**self).read32(offset)
    }

    #[inline]
    fn write32(&self, offset: usize, value: u32) {
        (**self).write32(offset, value)
    }
}

impl<T: BarAccess + ?Sized> BarAccess for Arc<T> {
    #[inline]
    fn len(&self) -> usize {
        (**self).len()
    }

    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        (**self).read32(offset)
    }

    #[inline]
    fn write32(&self, offset: usize, value: u32) {
        (**self).write32(offset, value)
    }
}

/// Non-owning view over an `mmap`-backed BAR0 MMIO aperture.
///
/// Validates alignment and bounds on every [`Self::read32`] / [`Self::write32`]
/// and uses volatile MMIO loads/stores. Lifetime ownership of the underlying
/// `mmap` belongs to [`crate::vfio::VfioBar0`] (or the caller in tests).
pub struct MmioBar {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: MMIO register reads/writes via volatile accesses are safe to invoke
// from any thread; higher-level callers synchronize multi-step control-plane
// register sequences (Admin Queue) while per-queue tail doorbells occupy
// disjoint 32-bit registers.
unsafe impl Send for MmioBar {}
unsafe impl Sync for MmioBar {}

impl fmt::Debug for MmioBar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MmioBar")
            .field("base", &format_args!("{:p}", self.ptr.as_ptr()))
            .field("len", &self.len)
            .finish()
    }
}

impl MmioBar {
    /// Construct an [`MmioBar`] from a 4-byte-aligned base pointer and length.
    ///
    /// # Safety
    ///
    /// `ptr..ptr + len` must remain a valid, readable/writable MMIO (or RAM in
    /// tests) mapping for the entire lifetime of this `MmioBar` and any
    /// pointers obtained via [`Self::reg_ptr`].
    pub unsafe fn from_raw_parts(ptr: NonNull<u8>, len: usize) -> Self {
        assert_eq!(
            (ptr.as_ptr() as usize) & 3,
            0,
            "MmioBar base pointer must be 4-byte aligned"
        );
        Self { ptr, len }
    }

    /// Raw base pointer of the mapped aperture.
    #[inline]
    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    /// Byte length of the mapped aperture.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if `len == 0`.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return a validated raw `*mut u32` pointer to the 32-bit register at
    /// `offset`, or `None` if `offset` is misaligned or out of bounds.
    ///
    /// Queue initialization caches this pointer once for `QTX_TAIL(q)` /
    /// `QRX_TAIL(q)` so the hot path issues a single volatile write with zero
    /// bounds checking or dynamic dispatch.
    #[inline]
    pub fn reg_ptr(&self, offset: usize) -> Option<NonNull<u32>> {
        if (offset & 3) != 0 {
            return None;
        }
        let end = offset.checked_add(4)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `offset` is 4-byte aligned, `self.ptr` is 4-byte aligned, and
        // `offset + 4 <= self.len` stays within the mapped aperture.
        let reg = unsafe { self.ptr.as_ptr().add(offset).cast::<u32>() };
        NonNull::new(reg)
    }

    /// Fallible 32-bit MMIO read with alignment and bounds checking.
    #[inline]
    pub fn try_read32(&self, offset: usize) -> io::Result<u32> {
        let reg = self.reg_ptr(offset).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "BAR0 read32 offset {offset:#x} misaligned or out of bounds (len={:#x})",
                    self.len
                ),
            )
        })?;
        // SAFETY: `reg` is validated in-bounds and 4-byte aligned within the live mapping.
        Ok(u32::from_le(unsafe { ptr::read_volatile(reg.as_ptr()) }))
    }

    /// Fallible 32-bit MMIO write with alignment and bounds checking.
    #[inline]
    pub fn try_write32(&self, offset: usize, value: u32) -> io::Result<()> {
        let reg = self.reg_ptr(offset).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "BAR0 write32 offset {offset:#x} misaligned or out of bounds (len={:#x})",
                    self.len
                ),
            )
        })?;
        // SAFETY: `reg` is validated in-bounds and 4-byte aligned within the live mapping.
        unsafe {
            ptr::write_volatile(reg.as_ptr(), value.to_le());
        }
        Ok(())
    }

    /// Read a 32-bit little-endian MMIO register at `offset`.
    #[inline]
    pub fn read32(&self, offset: usize) -> u32 {
        let reg = self.reg_ptr(offset).unwrap_or_else(|| {
            panic!(
                "BAR0 read32 offset {offset:#x} misaligned or out of bounds (len={:#x})",
                self.len
            )
        });
        // SAFETY: `reg` is validated in-bounds and 4-byte aligned within the live mapping.
        u32::from_le(unsafe { ptr::read_volatile(reg.as_ptr()) })
    }

    /// Write a 32-bit little-endian MMIO register at `offset`.
    #[inline]
    pub fn write32(&self, offset: usize, value: u32) {
        let reg = self.reg_ptr(offset).unwrap_or_else(|| {
            panic!(
                "BAR0 write32 offset {offset:#x} misaligned or out of bounds (len={:#x})",
                self.len
            )
        });
        // SAFETY: `reg` is validated in-bounds and 4-byte aligned within the live mapping.
        unsafe {
            ptr::write_volatile(reg.as_ptr(), value.to_le());
        }
    }
}

impl BarAccess for MmioBar {
    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        MmioBar::read32(self, offset)
    }

    #[inline]
    fn write32(&self, offset: usize, value: u32) {
        MmioBar::write32(self, offset, value)
    }
}

/// Thread-safe, software-simulated BAR0 register file implementing [`BarAccess`].
///
/// Used by Wave 1B (`aq`, `virtchnl`, `ring`) and Wave 2 unit/loopback tests
/// without requiring physical NIC hardware.
pub struct MockBar {
    regs: Box<[AtomicU32]>,
}

impl fmt::Debug for MockBar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockBar")
            .field("len", &(self.regs.len() * 4))
            .finish()
    }
}

impl MockBar {
    /// Allocate a zero-initialized simulated BAR0 of `byte_len` bytes (must be
    /// a positive multiple of 4).
    pub fn new(byte_len: usize) -> Self {
        assert!(
            byte_len > 0 && (byte_len & 3) == 0,
            "MockBar length must be a nonzero multiple of 4"
        );
        let words = byte_len / 4;
        let regs = (0..words)
            .map(|_| AtomicU32::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { regs }
    }

    /// Allocate a standard 64 KiB simulated BAR0 with `VFGEN_RSTAT` set to
    /// [`VfrState::VfActive`].
    pub fn new_active() -> Self {
        let bar = Self::new(MIN_BAR0_SIZE);
        bar.set_vfr_state(VfrState::VfActive);
        bar
    }

    /// Set `VFGEN_RSTAT` to represent `state` (writes `0xDEAD_BEEF` for
    /// [`VfrState::Dead`]).
    pub fn set_vfr_state(&self, state: VfrState) {
        let val = match state {
            VfrState::Dead => VF_RESET_READ_DEAD,
            other => other as u32,
        };
        self.write32(VFGEN_RSTAT, val);
    }

    #[inline]
    fn word_index(&self, offset: usize) -> usize {
        assert_eq!(
            offset & 3,
            0,
            "MockBar offset {offset:#x} must be 4-byte aligned"
        );
        let idx = offset / 4;
        assert!(
            idx < self.regs.len(),
            "MockBar offset {offset:#x} out of bounds (len={:#x})",
            self.regs.len() * 4
        );
        idx
    }
}

impl BarAccess for MockBar {
    #[inline]
    fn len(&self) -> usize {
        self.regs.len() * 4
    }

    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        let idx = self.word_index(offset);
        self.regs[idx].load(Ordering::Acquire)
    }

    #[inline]
    fn write32(&self, offset: usize, value: u32) {
        let idx = self.word_index(offset);
        self.regs[idx].store(value, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar0_register_offsets_match_dpdk_iavf_register_h() {
        // Reset status
        assert_eq!(VFGEN_RSTAT, 0x8800);

        // Admin Receive Queue (PF -> VF)
        assert_eq!(VF_ARQBAH, 0x6000);
        assert_eq!(VF_ARQBAL, 0x6C00);
        assert_eq!(VF_ARQT, 0x7000);
        assert_eq!(VF_ARQH, 0x7400);
        assert_eq!(VF_ARQLEN, 0x8000);
        assert_eq!(VF_ARQLEN_ENABLE, 1 << 31);
        assert_eq!(VF_ARQLEN_ARQCRIT, 1 << 30);
        assert_eq!(VF_ARQLEN_ARQOVFL, 1 << 29);
        assert_eq!(VF_ARQLEN_ARQVFE, 1 << 28);

        // Admin Transmit Queue (VF -> PF)
        assert_eq!(VF_ATQH, 0x6400);
        assert_eq!(VF_ATQLEN, 0x6800);
        assert_eq!(VF_ATQBAH, 0x7800);
        assert_eq!(VF_ATQBAL, 0x7C00);
        assert_eq!(VF_ATQT, 0x8400);
        assert_eq!(VF_ATQLEN_ENABLE, 1 << 31);
        assert_eq!(VF_ATQLEN_ATQCRIT, 1 << 30);
        assert_eq!(VF_ATQLEN_ATQOVFL, 1 << 29);
        assert_eq!(VF_ATQLEN_ATQVFE, 1 << 28);

        // Queue tail doorbells
        assert_eq!(qtx_tail(0), 0x0000);
        assert_eq!(qtx_tail(1), 0x0004);
        assert_eq!(qtx_tail(15), 0x003C);
        assert_eq!(qrx_tail(0), 0x2000);
        assert_eq!(qrx_tail(1), 0x2004);
        assert_eq!(qrx_tail(15), 0x203C);

        // Interrupt / ITR registers
        assert_eq!(VFINT_DYN_CTL0, 0x5C00);
        assert_eq!(vfint_dyn_ctln(0), 0x3800);
        assert_eq!(vfint_dyn_ctln(1), 0x3804);
        assert_eq!(vfint_dyn_ctln(63), 0x38FC);
        assert_eq!(VFINT_ICR01, 0x4800);
        assert_eq!(VFINT_ICR0_ENA1, 0x5000);
        assert_eq!(VFINT_STAT_CTL01, 0x5400);
        assert_eq!(vfint_itr01(0), 0x4C00);
        assert_eq!(vfint_itr01(2), 0x4C08);
        assert_eq!(vfint_itrn1(0, 0), 0x2800);
        assert_eq!(vfint_itrn1(1, 3), 0x284C);
        assert_eq!(VFINT_DYN_CTL_WB_ON_ITR, 1 << 30);

        // Legacy RSS registers
        assert_eq!(vfqf_hena(0), 0xC400);
        assert_eq!(vfqf_hena(1), 0xC404);
        assert_eq!(vfqf_hkey(0), 0xCC00);
        assert_eq!(vfqf_hkey(12), 0xCC30);
        assert_eq!(vfqf_hlut(0), 0xD000);
        assert_eq!(vfqf_hlut(15), 0xD03C);
    }

    #[test]
    fn vfr_state_decoding() {
        assert_eq!(VfrState::from_reg(0), VfrState::InProgress);
        assert!(VfrState::InProgress.is_resetting());
        assert!(!VfrState::InProgress.is_ready());

        assert_eq!(VfrState::from_reg(1), VfrState::Completed);
        assert!(VfrState::Completed.is_ready());
        assert!(!VfrState::Completed.is_resetting());

        assert_eq!(VfrState::from_reg(2), VfrState::VfActive);
        assert!(VfrState::VfActive.is_ready());

        assert_eq!(VfrState::from_reg(VF_RESET_READ_DEAD), VfrState::Dead);
        assert!(VfrState::Dead.is_resetting());
        assert!(!VfrState::Dead.is_ready());
    }

    #[test]
    fn mmio_bar_read_write_and_bounds_checks() {
        let mut backing = vec![0u32; MIN_BAR0_SIZE / 4];
        let ptr = NonNull::new(backing.as_mut_ptr().cast::<u8>()).unwrap();
        // SAFETY: `backing` outlives `mmio` and is 4-byte aligned.
        let mmio = unsafe { MmioBar::from_raw_parts(ptr, MIN_BAR0_SIZE) };

        assert_eq!(mmio.len(), MIN_BAR0_SIZE);
        assert!(!mmio.is_empty());

        mmio.write32(VFGEN_RSTAT, VfrState::VfActive as u32);
        assert_eq!(mmio.read_vfr_state(), VfrState::VfActive);

        mmio.write_tx_tail(3, 512);
        assert_eq!(mmio.read32(qtx_tail(3)), 512);
        mmio.write_rx_tail(7, 1023);
        assert_eq!(mmio.read32(qrx_tail(7)), 1023);
        mmio.flush();

        // Direct reg_ptr works for aligned in-bounds offsets and rejects bad ones.
        let tx_ptr = mmio.reg_ptr(qtx_tail(0)).unwrap();
        // SAFETY: `tx_ptr` points inside `backing`.
        unsafe { ptr::write_volatile(tx_ptr.as_ptr(), 77u32.to_le()) };
        assert_eq!(mmio.read32(qtx_tail(0)), 77);

        assert!(mmio.reg_ptr(1).is_none());
        assert!(mmio.reg_ptr(MIN_BAR0_SIZE).is_none());
        assert!(mmio.reg_ptr(MIN_BAR0_SIZE - 2).is_none());
        assert_eq!(
            mmio.try_read32(3).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            mmio.try_write32(MIN_BAR0_SIZE, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn mock_bar_implements_bar_access_and_arc_forwarding() {
        let bar = Arc::new(MockBar::new_active());
        assert_eq!(bar.len(), MIN_BAR0_SIZE);
        assert_eq!(bar.read_vfr_state(), VfrState::VfActive);

        bar.write32(VF_ATQLEN, 64 | VF_ATQLEN_ENABLE);
        assert_eq!(bar.read32(VF_ATQLEN), 64 | VF_ATQLEN_ENABLE);

        bar.write_tx_tail(2, 128);
        assert_eq!(bar.read32(qtx_tail(2)), 128);

        bar.set_vfr_state(VfrState::Dead);
        assert_eq!(bar.read32(VFGEN_RSTAT), VF_RESET_READ_DEAD);
        assert_eq!(bar.read_vfr_state(), VfrState::Dead);
    }

    #[test]
    #[should_panic(expected = "misaligned or out of bounds")]
    fn mmio_bar_panics_on_oob_read() {
        let mut backing = vec![0u32; 4];
        let ptr = NonNull::new(backing.as_mut_ptr().cast::<u8>()).unwrap();
        // SAFETY: `backing` is live for the duration of the call.
        let mmio = unsafe { MmioBar::from_raw_parts(ptr, 16) };
        let _ = mmio.read32(16);
    }
}
