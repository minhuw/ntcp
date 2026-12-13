//! Intel E810 / X710 IAVF BAR0 MMIO register offsets and safe [`BarAccess`]
//! abstraction ([`MmioBar`] for hardware, [`MockBar`] for offline tests).

use std::{
    fmt, io,
    ptr::{self, NonNull},
    sync::Arc,
};
#[cfg(test)]
use std::sync::atomic::{AtomicU32, Ordering};

#[cfg(test)]
pub const MIN_BAR0_SIZE: usize = 0x1_0000;
pub const MIN_BAR0_CORE_SIZE: usize = VFGEN_RSTAT + 4;

// Reset Status (`IAVF_VFGEN_RSTAT`)
pub const VFGEN_RSTAT: usize = 0x8800;
pub const VFGEN_RSTAT_VFR_STATE_MASK: u32 = 0x3;
#[cfg(test)]
pub const VF_RESET_READ_DEAD: u32 = 0xDEAD_BEEF;

/// Decoded VF reset state from `VFGEN_RSTAT[1:0]` (`enum virtchnl_vfr_states`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum VfrState {
    InProgress = 0,
    Completed = 1,
    VfActive = 2,
    Dead = 3,
}

impl VfrState {
    #[inline]
    pub const fn from_reg(raw: u32) -> Self {
        match raw & VFGEN_RSTAT_VFR_STATE_MASK {
            0 => Self::InProgress,
            1 => Self::Completed,
            2 => Self::VfActive,
            _ => Self::Dead,
        }
    }

    #[inline]
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Completed | Self::VfActive)
    }

    #[inline]
    pub const fn is_resetting(self) -> bool {
        matches!(self, Self::InProgress | Self::Dead)
    }
}

// Admin Transmit / Receive Queue Registers (`IAVF_VF_ATQ*1` / `IAVF_VF_ARQ*1`)
pub const VF_ATQH: usize = 0x6400;
pub const VF_ATQLEN: usize = 0x6800;
pub const VF_ATQBAH: usize = 0x7800;
pub const VF_ATQBAL: usize = 0x7C00;
pub const VF_ATQT: usize = 0x8400;
pub const VF_ATQLEN_ATQVFE: u32 = 1 << 28;
pub const VF_ATQLEN_ATQOVFL: u32 = 1 << 29;
pub const VF_ATQLEN_ATQCRIT: u32 = 1 << 30;
pub const VF_ATQLEN_ENABLE: u32 = 1 << 31;

pub const VF_ARQBAH: usize = 0x6000;
pub const VF_ARQBAL: usize = 0x6C00;
pub const VF_ARQT: usize = 0x7000;
pub const VF_ARQH: usize = 0x7400;
pub const VF_ARQLEN: usize = 0x8000;
pub const VF_ARQLEN_ARQVFE: u32 = 1 << 28;
pub const VF_ARQLEN_ARQOVFL: u32 = 1 << 29;
pub const VF_ARQLEN_ARQCRIT: u32 = 1 << 30;
pub const VF_ARQLEN_ENABLE: u32 = 1 << 31;

// Queue Tail Doorbells, Interrupt/ITR, and Legacy Register-Based RSS (`VFQF_*`)
pub const QTX_TAIL_BASE: usize = 0x0000;
pub const QRX_TAIL_BASE: usize = 0x2000;
pub const VFINT_DYN_CTLN_BASE: usize = 0x3800;
pub const VFINT_ICR0_ENA1: usize = 0x5000;
pub const VFINT_DYN_CTL0: usize = 0x5C00;
#[cfg(test)]
pub const VFINT_DYN_CTL_INTENA: u32 = 1 << 0;
pub const VFINT_DYN_CTL_ITR_INDX_SHIFT: u32 = 3;
pub const VFINT_DYN_CTL_INTERVAL_SHIFT: u32 = 5;
pub const VFINT_DYN_CTL_WB_ON_ITR: u32 = 1 << 30;
#[cfg(test)]
pub const VFINT_ICR0_ENA1_ADMINQ: u32 = 1 << 30;

pub const VFQF_HENA_BASE: usize = 0xC400;
pub const VFQF_HKEY_BASE: usize = 0xCC00;
pub const VFQF_HKEY_MAX_INDEX: u16 = 12;
pub const VFQF_HLUT_BASE: usize = 0xD000;
pub const VFQF_HLUT_MAX_INDEX: u16 = 15;

macro_rules! indexed_reg {
    ($($name:ident => $base:expr),* $(,)?) => {$(
        #[inline]
        pub const fn $name(idx: u16) -> usize { $base + (idx as usize) * 4 }
    )*};
}
indexed_reg!(
    qtx_tail => QTX_TAIL_BASE,
    qrx_tail => QRX_TAIL_BASE,
    vfint_dyn_ctln => VFINT_DYN_CTLN_BASE,
    vfqf_hena => VFQF_HENA_BASE,
    vfqf_hkey => VFQF_HKEY_BASE,
    vfqf_hlut => VFQF_HLUT_BASE,
);

/// Safe 32-bit BAR0 MMIO register access abstraction.
pub trait BarAccess: Send + Sync {
    fn len(&self) -> usize;
    #[inline] fn is_empty(&self) -> bool { self.len() == 0 }
    fn read32(&self, offset: usize) -> u32;
    fn write32(&self, offset: usize, value: u32);
    #[inline] fn flush(&self) { let _ = self.read32(VFGEN_RSTAT); }
    #[inline] fn read_vfr_state(&self) -> VfrState { VfrState::from_reg(self.read32(VFGEN_RSTAT)) }
    #[inline] fn write_tx_tail(&self, queue: u16, tail: u16) { self.write32(qtx_tail(queue), u32::from(tail)); }
    #[inline] fn write_rx_tail(&self, queue: u16, tail: u16) { self.write32(qrx_tail(queue), u32::from(tail)); }
}

macro_rules! forward_bar_access {
    ($($ty:ty),* $(,)?) => {$(
        impl<T: BarAccess + ?Sized> BarAccess for $ty {
            #[inline] fn len(&self) -> usize { (**self).len() }
            #[inline] fn read32(&self, offset: usize) -> u32 { (**self).read32(offset) }
            #[inline] fn write32(&self, offset: usize, value: u32) { (**self).write32(offset, value) }
        }
    )*};
}
forward_bar_access!(&T, Arc<T>);

/// Non-owning view over an `mmap`-backed BAR0 MMIO aperture.
pub struct MmioBar {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: volatile MMIO register loads/stores are safe across threads; callers
// serialize multi-step AQ operations while per-queue tail doorbells are disjoint.
unsafe impl Send for MmioBar {}
unsafe impl Sync for MmioBar {}

impl fmt::Debug for MmioBar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MmioBar").field("base", &format_args!("{:p}", self.ptr.as_ptr())).field("len", &self.len).finish()
    }
}

impl MmioBar {
    /// # Safety
    /// `ptr..ptr + len` must remain a valid mapped MMIO (or test RAM) range for
    /// the lifetime of this `MmioBar` and any pointers from [`Self::reg_ptr`].
    pub unsafe fn from_raw_parts(ptr: NonNull<u8>, len: usize) -> Self {
        assert_eq!((ptr.as_ptr() as usize) & 3, 0, "MmioBar base pointer must be 4-byte aligned");
        Self { ptr, len }
    }

    #[inline] pub fn as_ptr(&self) -> *mut u8 { self.ptr.as_ptr() }
    #[inline] pub fn len(&self) -> usize { self.len }
    #[inline] pub fn is_empty(&self) -> bool { self.len == 0 }

    /// Return a validated direct `*mut u32` pointer for a 4-byte-aligned register.
    #[inline]
    pub fn reg_ptr(&self, offset: usize) -> Option<NonNull<u32>> {
        if (offset & 3) != 0 || offset.checked_add(4)? > self.len {
            return None;
        }
        // SAFETY: `offset` and `self.ptr` are 4-byte aligned and in bounds.
        NonNull::new(unsafe { self.ptr.as_ptr().add(offset).cast::<u32>() })
    }

    #[inline]
    fn reg_ptr_or_err(&self, op: &str, offset: usize) -> io::Result<NonNull<u32>> {
        self.reg_ptr(offset).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("BAR0 {op} offset {offset:#x} misaligned or out of bounds (len={:#x})", self.len),
            )
        })
    }

    #[inline]
    pub fn try_read32(&self, offset: usize) -> io::Result<u32> {
        let reg = self.reg_ptr_or_err("read32", offset)?;
        // SAFETY: `reg` is validated in-bounds and 4-byte aligned.
        Ok(u32::from_le(unsafe { ptr::read_volatile(reg.as_ptr()) }))
    }

    #[inline]
    pub fn try_write32(&self, offset: usize, value: u32) -> io::Result<()> {
        let reg = self.reg_ptr_or_err("write32", offset)?;
        // SAFETY: `reg` is validated in-bounds and 4-byte aligned.
        unsafe { ptr::write_volatile(reg.as_ptr(), value.to_le()) };
        Ok(())
    }

    #[inline]
    pub fn read32(&self, offset: usize) -> u32 {
        self.try_read32(offset).unwrap_or_else(|e| panic!("{e}"))
    }

    #[inline]
    pub fn write32(&self, offset: usize, value: u32) {
        self.try_write32(offset, value).unwrap_or_else(|e| panic!("{e}"))
    }
}

impl BarAccess for MmioBar {
    #[inline] fn len(&self) -> usize { self.len }
    #[inline] fn read32(&self, offset: usize) -> u32 { MmioBar::read32(self, offset) }
    #[inline] fn write32(&self, offset: usize, value: u32) { MmioBar::write32(self, offset, value) }
}

/// Thread-safe, software-simulated BAR0 register file for offline tests.
#[cfg(test)]
pub struct MockBar {
    regs: Box<[AtomicU32]>,
}

#[cfg(test)]
impl fmt::Debug for MockBar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockBar").field("len", &(self.regs.len() * 4)).finish()
    }
}

#[cfg(test)]
impl MockBar {
    pub fn new(byte_len: usize) -> Self {
        assert!(byte_len > 0 && (byte_len & 3) == 0, "MockBar length must be a nonzero multiple of 4");
        Self { regs: (0..byte_len / 4).map(|_| AtomicU32::new(0)).collect::<Vec<_>>().into_boxed_slice() }
    }

    pub fn new_active() -> Self {
        let bar = Self::new(MIN_BAR0_SIZE);
        bar.set_vfr_state(VfrState::VfActive);
        bar
    }

    pub fn set_vfr_state(&self, state: VfrState) {
        let val = match state {
            VfrState::Dead => VF_RESET_READ_DEAD,
            other => other as u32,
        };
        self.write32(VFGEN_RSTAT, val);
    }

    #[inline]
    fn word_index(&self, offset: usize) -> usize {
        assert_eq!(offset & 3, 0, "MockBar offset {offset:#x} must be 4-byte aligned");
        let idx = offset / 4;
        assert!(idx < self.regs.len(), "MockBar offset {offset:#x} out of bounds (len={:#x})", self.regs.len() * 4);
        idx
    }
}

#[cfg(test)]
impl BarAccess for MockBar {
    #[inline] fn len(&self) -> usize { self.regs.len() * 4 }
    #[inline] fn read32(&self, offset: usize) -> u32 { self.regs[self.word_index(offset)].load(Ordering::Acquire) }
    #[inline] fn write32(&self, offset: usize, value: u32) { self.regs[self.word_index(offset)].store(value, Ordering::Release); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_offsets_vfr_state_mmio_and_mock_bar() {
        for (actual, expect) in [
            (VFGEN_RSTAT, 0x8800), (VF_ARQBAH, 0x6000), (VF_ARQBAL, 0x6C00), (VF_ARQT, 0x7000),
            (VF_ARQH, 0x7400), (VF_ARQLEN, 0x8000), (VF_ATQH, 0x6400), (VF_ATQLEN, 0x6800),
            (VF_ATQBAH, 0x7800), (VF_ATQBAL, 0x7C00), (VF_ATQT, 0x8400), (qtx_tail(0), 0x0000),
            (qtx_tail(1), 0x0004), (qtx_tail(15), 0x003C), (qrx_tail(0), 0x2000), (qrx_tail(15), 0x203C),
            (VFINT_DYN_CTL0, 0x5C00), (vfint_dyn_ctln(0), 0x3800), (vfint_dyn_ctln(63), 0x38FC),
            (VFINT_ICR0_ENA1, 0x5000), (vfqf_hena(0), 0xC400), (vfqf_hena(1), 0xC404),
            (vfqf_hkey(0), 0xCC00), (vfqf_hkey(12), 0xCC30), (vfqf_hlut(0), 0xD000), (vfqf_hlut(15), 0xD03C),
        ] {
            assert_eq!(actual, expect);
        }
        assert_eq!((VF_ARQLEN_ENABLE, VF_ARQLEN_ARQCRIT, VF_ARQLEN_ARQOVFL, VF_ARQLEN_ARQVFE), (1 << 31, 1 << 30, 1 << 29, 1 << 28));
        assert_eq!((VF_ATQLEN_ENABLE, VF_ATQLEN_ATQCRIT, VF_ATQLEN_ATQOVFL, VF_ATQLEN_ATQVFE, VFINT_DYN_CTL_WB_ON_ITR), (1 << 31, 1 << 30, 1 << 29, 1 << 28, 1 << 30));

        for (raw, state, ready, resetting) in [
            (0, VfrState::InProgress, false, true),
            (1, VfrState::Completed, true, false),
            (2, VfrState::VfActive, true, false),
            (VF_RESET_READ_DEAD, VfrState::Dead, false, true),
        ] {
            let decoded = VfrState::from_reg(raw);
            assert_eq!((decoded, decoded.is_ready(), decoded.is_resetting()), (state, ready, resetting));
        }

        let mut backing = vec![0u32; MIN_BAR0_SIZE / 4];
        let mmio = unsafe { MmioBar::from_raw_parts(NonNull::new(backing.as_mut_ptr().cast::<u8>()).unwrap(), MIN_BAR0_SIZE) };
        assert_eq!((mmio.len(), mmio.is_empty()), (MIN_BAR0_SIZE, false));
        mmio.write32(VFGEN_RSTAT, VfrState::VfActive as u32);
        mmio.write_tx_tail(3, 512);
        mmio.write_rx_tail(7, 1023);
        mmio.flush();
        assert_eq!((mmio.read_vfr_state(), mmio.read32(qtx_tail(3)), mmio.read32(qrx_tail(7))), (VfrState::VfActive, 512, 1023));
        unsafe { ptr::write_volatile(mmio.reg_ptr(qtx_tail(0)).unwrap().as_ptr(), 77u32.to_le()) };
        assert_eq!(mmio.read32(qtx_tail(0)), 77);
        assert!(mmio.reg_ptr(1).is_none() && mmio.reg_ptr(MIN_BAR0_SIZE).is_none() && mmio.reg_ptr(MIN_BAR0_SIZE - 2).is_none());
        assert_eq!((mmio.try_read32(3).unwrap_err().kind(), mmio.try_write32(MIN_BAR0_SIZE, 0).unwrap_err().kind()), (io::ErrorKind::InvalidInput, io::ErrorKind::InvalidInput));

        let bar = Arc::new(MockBar::new_active());
        bar.write32(VF_ATQLEN, 64 | VF_ATQLEN_ENABLE);
        bar.write_tx_tail(2, 128);
        assert_eq!((bar.len(), bar.read_vfr_state(), bar.read32(VF_ATQLEN), bar.read32(qtx_tail(2))), (MIN_BAR0_SIZE, VfrState::VfActive, 64 | VF_ATQLEN_ENABLE, 128));
        bar.set_vfr_state(VfrState::Dead);
        assert_eq!((bar.read32(VFGEN_RSTAT), bar.read_vfr_state()), (VF_RESET_READ_DEAD, VfrState::Dead));
    }

    #[test]
    #[should_panic(expected = "misaligned or out of bounds")]
    fn mmio_bar_panics_on_oob_read() {
        let mut backing = vec![0u32; 4];
        let mmio = unsafe { MmioBar::from_raw_parts(NonNull::new(backing.as_mut_ptr().cast::<u8>()).unwrap(), 16) };
        let _ = mmio.read32(16);
    }
}
