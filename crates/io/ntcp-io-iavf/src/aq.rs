//! Intel E810 / X710 IAVF Admin Queue (ATQ + ARQ) ring and mailbox driver over
//! [`BarAccess`] and [`DmaRegion`] (DPDK 26.03 `iavf_adminq*.h` ABI).
//!
//! Note: in [`AqDesc`] (32 B), external DMA address fields are `addr_high` at
//! bytes `24..28` followed by `addr_low` at `28..32` (HIGH before LOW).

use crate::{
    mem::DmaRegion,
    regs::{
        BarAccess, MIN_BAR0_CORE_SIZE, VF_ARQBAH, VF_ARQBAL, VF_ARQH, VF_ARQLEN,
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

pub const AQ_DESC_SIZE: usize = 32;
pub const AQ_BUF_SIZE: usize = 4096;
pub const AQ_LARGE_BUF_THRESHOLD: usize = 512;
pub const DEFAULT_AQ_RING_LEN: u16 = 32;
pub const MIN_AQ_RING_LEN: u16 = 2;
pub const MAX_AQ_RING_LEN: u16 = 1023;

// Descriptor Flags (`iavf_adminq_cmd.h`)
pub const AQ_FLAG_DD: u16 = 1 << 0;
#[cfg(test)]
pub const AQ_FLAG_CMP: u16 = 1 << 1;
pub const AQ_FLAG_ERR: u16 = 1 << 2;
pub const AQ_FLAG_LB: u16 = 1 << 9;
pub const AQ_FLAG_RD: u16 = 1 << 10;
pub const AQ_FLAG_BUF: u16 = 1 << 12;
pub const AQ_FLAG_SI: u16 = 1 << 13;

// Opcodes & Return Codes (`iavf_adminq_cmd.h`)
pub const AQ_OPC_SEND_MSG_TO_PF: u16 = 0x0801;
#[cfg(test)]
pub const AQ_OPC_SEND_MSG_TO_VF: u16 = 0x0802;

pub const AQ_RC_OK: u16 = 0;
pub const AQ_RC_EPERM: u16 = 1;
pub const AQ_RC_ENOENT: u16 = 2;
#[cfg(test)]
pub const AQ_RC_EIO: u16 = 5;
pub const AQ_RC_ENXIO: u16 = 6;
pub const AQ_RC_E2BIG: u16 = 7;
pub const AQ_RC_EAGAIN: u16 = 8;
pub const AQ_RC_ENOMEM: u16 = 9;
pub const AQ_RC_EACCES: u16 = 10;
pub const AQ_RC_EBUSY: u16 = 12;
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

/// Exact 32-byte Intel IAVF Admin Queue descriptor (`struct iavf_aq_desc`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AqDesc {
    pub flags: u16,
    pub opcode: u16,
    pub datalen: u16,
    pub retval: u16,
    pub cookie_high: u32,
    pub cookie_low: u32,
    pub param0: u32,
    pub param1: u32,
    /// Upper 32 bits of DMA buffer IOVA (**bytes 24..28**, HIGH before LOW).
    pub addr_high: u32,
    /// Lower 32 bits of DMA buffer IOVA (**bytes 28..32**).
    pub addr_low: u32,
}

const _: () = {
    assert!(size_of::<AqDesc>() == AQ_DESC_SIZE && align_of::<AqDesc>() == 4);
    assert!(offset_of!(AqDesc, flags) == 0 && offset_of!(AqDesc, opcode) == 2);
    assert!(offset_of!(AqDesc, datalen) == 4 && offset_of!(AqDesc, retval) == 6);
    assert!(offset_of!(AqDesc, cookie_high) == 8 && offset_of!(AqDesc, cookie_low) == 12);
    assert!(offset_of!(AqDesc, param0) == 16 && offset_of!(AqDesc, param1) == 20);
    assert!(offset_of!(AqDesc, addr_high) == 24 && offset_of!(AqDesc, addr_low) == 28);
};

macro_rules! le_getters {
    ($($method:ident => $field:ident : $ty:ty),* $(,)?) => {$(
        #[inline]
        pub const fn $method(&self) -> $ty { <$ty>::from_le(self.$field) }
    )*};
}

impl AqDesc {
    #[inline]
    pub const fn for_arq_buffer(buf_iova: u64, buf_len: u16) -> Self {
        let flags = AQ_FLAG_BUF | if (buf_len as usize) > AQ_LARGE_BUF_THRESHOLD { AQ_FLAG_LB } else { 0 };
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

    #[inline]
    pub const fn for_send_msg_to_pf(v_opcode: u32, v_retval: i32, payload_len: u16, buf_iova: Option<u64>) -> Self {
        let mut flags = AQ_FLAG_SI;
        let (datalen, addr_high, addr_low) = match (payload_len, buf_iova) {
            (len, Some(iova)) if len > 0 => {
                flags |= AQ_FLAG_BUF | AQ_FLAG_RD | if (len as usize) > AQ_LARGE_BUF_THRESHOLD { AQ_FLAG_LB } else { 0 };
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

    #[cfg(test)]
    #[inline]
    pub const fn dma_addr(&self) -> u64 {
        ((u32::from_le(self.addr_high) as u64) << 32) | (u32::from_le(self.addr_low) as u64)
    }

    le_getters! {
        flags_host => flags : u16,
        opcode_host => opcode : u16,
        datalen_host => datalen : u16,
        retval_host => retval : u16,
        cookie_high_host => cookie_high : u32,
        cookie_low_host => cookie_low : u32,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfResetReason {
    ResetInProgress,
    ResetCompleted,
    HardwareDead,
    AtqError(u32),
    ArqError(u32),
}

impl fmt::Display for VfResetReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResetInProgress => f.write_str("VF reset in progress (VFGEN_RSTAT=INPROGRESS)"),
            Self::ResetCompleted => f.write_str("VF reset completed / not active (VFGEN_RSTAT=COMPLETED)"),
            Self::HardwareDead => f.write_str("VF hardware unreachable (VFGEN_RSTAT=DEAD)"),
            Self::AtqError(reg) => write!(f, "ATQ hardware error or disabled (VF_ATQLEN={reg:#x})"),
            Self::ArqError(reg) => write!(f, "ARQ hardware error or disabled (VF_ARQLEN={reg:#x})"),
        }
    }
}

impl VfResetReason {
    pub fn into_io_error(self) -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionReset, self.to_string())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArqMessage {
    pub aq_opcode: u16,
    pub aq_flags: u16,
    pub aq_retval: u16,
    pub v_opcode: u32,
    pub v_retval: i32,
    pub payload: Vec<u8>,
}

/// Intel IAVF Admin Queue (ATQ + ARQ) controller generic over [`BarAccess`].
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
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[inline]
fn aq_desc_ptr(ring: &DmaRegion, num_descs: u16, idx: usize) -> *mut AqDesc {
    debug_assert!(idx < usize::from(num_descs));
    // SAFETY: `ring` is validated >= `num_descs * size_of::<AqDesc>()` and aligned.
    unsafe { ring.as_mut_ptr().cast::<AqDesc>().add(idx) }
}

impl<B: BarAccess> AdminQueue<B> {
    pub fn new(bar: B, num_descs: u16, mut alloc_dma: impl FnMut(usize) -> io::Result<DmaRegion>) -> io::Result<Self> {
        validate_aq_params(&bar, num_descs)?;
        let (ring_bytes, buf_bytes) = (usize::from(num_descs) * AQ_DESC_SIZE, usize::from(num_descs) * AQ_BUF_SIZE);
        let (atq_ring, arq_ring, atq_bufs, arq_bufs) =
            (alloc_dma(ring_bytes)?, alloc_dma(ring_bytes)?, alloc_dma(buf_bytes)?, alloc_dma(buf_bytes)?);
        Self::from_regions(bar, num_descs, atq_ring, arq_ring, atq_bufs, arq_bufs)
    }

    pub fn from_regions(
        bar: B,
        num_descs: u16,
        atq_ring: DmaRegion,
        arq_ring: DmaRegion,
        atq_bufs: DmaRegion,
        arq_bufs: DmaRegion,
    ) -> io::Result<Self> {
        validate_aq_params(&bar, num_descs)?;
        let (ring_bytes, buf_bytes) = (usize::from(num_descs) * AQ_DESC_SIZE, usize::from(num_descs) * AQ_BUF_SIZE);
        for (name, reg, min) in [("atq_ring", &atq_ring, ring_bytes), ("arq_ring", &arq_ring, ring_bytes), ("atq_bufs", &atq_bufs, buf_bytes), ("arq_bufs", &arq_bufs, buf_bytes)] {
            check_region(name, reg, min)?;
        }
        let initial_state = bar.read_vfr_state();
        if initial_state.is_resetting() {
            return Err(match initial_state {
                VfrState::InProgress => VfResetReason::ResetInProgress.into_io_error(),
                _ => VfResetReason::HardwareDead.into_io_error(),
            });
        }
        let mut aq = Self {
            bar, num_descs, atq_ring, arq_ring, atq_bufs, arq_bufs,
            atq_next_to_use: 0, arq_next_to_clean: 0, enabled: false,
            saw_vf_active: initial_state == VfrState::VfActive,
        };
        aq.init_hardware()?;
        Ok(aq)
    }

    fn program_ring_regs(&self, iova: u64, h: usize, t: usize, len: usize, bal: usize, bah: usize, enable_bit: u32, initial_tail: u32, label: &str) -> io::Result<()> {
        let (lo, hi) = (iova as u32, (iova >> 32) as u32);
        self.bar.write32(h, 0);
        self.bar.write32(t, 0);
        self.bar.write32(len, u32::from(self.num_descs) | enable_bit);
        self.bar.write32(bal, lo);
        self.bar.write32(bah, hi);
        if initial_tail != 0 {
            self.bar.write32(t, initial_tail);
        }
        if self.bar.read32(bal) != lo {
            self.clear_hw_regs();
            return Err(io::Error::other(format!("{label} readback mismatch after init (expected {lo:#x})")));
        }
        Ok(())
    }

    fn init_hardware(&mut self) -> io::Result<()> {
        let ring_bytes = usize::from(self.num_descs) * AQ_DESC_SIZE;
        self.atq_ring.as_mut_slice()[..ring_bytes].fill(0);
        self.arq_ring.as_mut_slice()[..ring_bytes].fill(0);
        for idx in 0..usize::from(self.num_descs) {
            let iova = self.arq_bufs.iova_at(idx * AQ_BUF_SIZE)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ARQ IOVA overflow"))?;
            let desc = AqDesc::for_arq_buffer(iova, AQ_BUF_SIZE as u16);
            unsafe { ptr::write_volatile(aq_desc_ptr(&self.arq_ring, self.num_descs, idx), desc) };
        }
        atomic::fence(Ordering::Release);
        self.program_ring_regs(self.atq_ring.iova(), VF_ATQH, VF_ATQT, VF_ATQLEN, VF_ATQBAL, VF_ATQBAH, VF_ATQLEN_ENABLE, 0, "VF_ATQBAL")?;
        self.program_ring_regs(self.arq_ring.iova(), VF_ARQH, VF_ARQT, VF_ARQLEN, VF_ARQBAL, VF_ARQBAH, VF_ARQLEN_ENABLE, u32::from(self.num_descs - 1), "VF_ARQBAL")?;
        self.bar.flush();
        (self.atq_next_to_use, self.arq_next_to_clean, self.enabled) = (0, 0, true);
        Ok(())
    }

    fn clear_hw_regs(&self) {
        for reg in [VF_ATQLEN, VF_ATQH, VF_ATQT, VF_ATQBAL, VF_ATQBAH, VF_ARQLEN, VF_ARQH, VF_ARQT, VF_ARQBAL, VF_ARQBAH] {
            self.bar.write32(reg, 0);
        }
        self.bar.flush();
    }

    pub fn disable(&mut self) {
        if self.enabled {
            self.clear_hw_regs();
            self.enabled = false;
        }
    }

    #[cfg(test)]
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

    fn check_operational_error(&mut self) -> Option<VfResetReason> {
        match self.bar.read_vfr_state() {
            VfrState::VfActive => self.saw_vf_active = true,
            VfrState::Completed if !self.saw_vf_active => {}
            VfrState::Completed => return Some(VfResetReason::ResetCompleted),
            VfrState::InProgress => return Some(VfResetReason::ResetInProgress),
            VfrState::Dead => return Some(VfResetReason::HardwareDead),
        }
        self.check_aq_len_errors()
    }

    fn check_ready(&mut self) -> io::Result<()> {
        if !self.enabled {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "AdminQueue is disabled"));
        }
        if let Some(reason) = self.check_operational_error() {
            return Err(reason.into_io_error());
        }
        Ok(())
    }

    pub fn send_msg_to_pf(&mut self, v_opcode: u32, payload: &[u8], timeout: Duration) -> io::Result<()> {
        self.check_ready()?;
        if payload.len() > AQ_BUF_SIZE {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("AQ payload {} > {AQ_BUF_SIZE}", payload.len())));
        }
        let idx = usize::from(self.atq_next_to_use);
        let buf_iova = if !payload.is_empty() {
            let off = idx * AQ_BUF_SIZE;
            self.atq_bufs.as_mut_slice()[off..off + payload.len()].copy_from_slice(payload);
            Some(self.atq_bufs.iova_at(off).ok_or_else(|| io::Error::other("ATQ buffer IOVA overflow"))?)
        } else {
            None
        };
        let desc = AqDesc::for_send_msg_to_pf(v_opcode, 0, payload.len() as u16, buf_iova);
        let desc_ptr = aq_desc_ptr(&self.atq_ring, self.num_descs, idx);
        unsafe { ptr::write_volatile(desc_ptr, desc) };
        atomic::fence(Ordering::Release);

        let next_tail = (self.atq_next_to_use + 1) % self.num_descs;
        self.atq_next_to_use = next_tail;
        self.bar.write32(VF_ATQT, u32::from(next_tail));

        let deadline = Instant::now() + timeout;
        let mut spins: u32 = 0;
        loop {
            let flags = u16::from_le(unsafe { ptr::read_volatile(ptr::addr_of!((*desc_ptr).flags)) });
            if (flags & AQ_FLAG_DD) != 0 {
                atomic::fence(Ordering::Acquire);
                let completed = unsafe { ptr::read_volatile(desc_ptr) };
                unsafe { ptr::write_volatile(desc_ptr, AqDesc::default()) };
                let raw_retval = completed.retval_host();
                if (completed.flags_host() & AQ_FLAG_ERR) != 0 || (raw_retval & 0xFF) != AQ_RC_OK {
                    return Err(aq_retval_to_io_error(v_opcode, completed.flags_host(), raw_retval));
                }
                return Ok(());
            }
            if let Some(reason) = self.check_operational_error() {
                return Err(reason.into_io_error());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, format!("ATQ writeback timed out for opcode {v_opcode} after {timeout:?}")));
            }
            spins = spins.saturating_add(1);
            if spins < 64 { std::hint::spin_loop(); } else { thread::sleep(Duration::from_micros(50)); }
        }
    }

    pub fn poll_arq_msg(&mut self) -> io::Result<Option<ArqMessage>> {
        self.check_ready()?;
        let ntc = usize::from(self.arq_next_to_clean);
        let desc_ptr = aq_desc_ptr(&self.arq_ring, self.num_descs, ntc);
        let flags = u16::from_le(unsafe { ptr::read_volatile(ptr::addr_of!((*desc_ptr).flags)) });
        if (flags & AQ_FLAG_DD) == 0 {
            return Ok(None);
        }
        atomic::fence(Ordering::Acquire);
        let desc = unsafe { ptr::read_volatile(desc_ptr) };
        let (aq_flags, aq_opcode, aq_retval) = (desc.flags_host(), desc.opcode_host(), desc.retval_host());
        let (v_opcode, v_retval) = (desc.cookie_high_host(), desc.cookie_low_host() as i32);
        let datalen = usize::from(desc.datalen_host()).min(AQ_BUF_SIZE);
        let buf_offset = ntc * AQ_BUF_SIZE;
        let payload = self.arq_bufs.as_slice()[buf_offset..buf_offset + datalen].to_vec();

        // Re-arm slot `ntc` before returning (even if `AQ_FLAG_ERR` was set).
        let buf_iova = self.arq_bufs.iova_at(buf_offset).ok_or_else(|| io::Error::other("ARQ buffer IOVA overflow"))?;
        unsafe { ptr::write_volatile(desc_ptr, AqDesc::for_arq_buffer(buf_iova, AQ_BUF_SIZE as u16)) };
        atomic::fence(Ordering::Release);
        self.arq_next_to_clean = (self.arq_next_to_clean + 1) % self.num_descs;
        self.bar.write32(VF_ARQT, ntc as u32);

        if (aq_flags & AQ_FLAG_ERR) != 0 {
            return Err(io::Error::other(format!(
                "ARQ message received with AQ_FLAG_ERR (aq_opcode={aq_opcode:#x}, aq_retval={aq_retval:#x}, v_opcode={v_opcode})"
            )));
        }
        Ok(Some(ArqMessage { aq_opcode, aq_flags, aq_retval, v_opcode, v_retval, payload }))
    }

    #[inline] pub fn bar(&self) -> &B { &self.bar }
    #[inline] pub const fn is_enabled(&self) -> bool { self.enabled }
    #[cfg(test)] #[inline] pub const fn num_descs(&self) -> u16 { self.num_descs }
    #[cfg(test)] #[inline] pub fn atq_ring(&self) -> &DmaRegion { &self.atq_ring }
    #[cfg(test)] #[inline] pub fn arq_ring(&self) -> &DmaRegion { &self.arq_ring }
    #[cfg(test)] #[inline] pub fn arq_bufs(&self) -> &DmaRegion { &self.arq_bufs }
}

impl<B: BarAccess> Drop for AdminQueue<B> {
    fn drop(&mut self) {
        self.disable();
    }
}

fn validate_aq_params(bar: &impl BarAccess, num_descs: u16) -> io::Result<()> {
    if !(MIN_AQ_RING_LEN..=MAX_AQ_RING_LEN).contains(&num_descs) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("AdminQueue num_descs ({num_descs}) out of {MIN_AQ_RING_LEN}..={MAX_AQ_RING_LEN}")));
    }
    if bar.len() < MIN_BAR0_CORE_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("BAR0 len {:#x} < {MIN_BAR0_CORE_SIZE:#x}", bar.len())));
    }
    Ok(())
}

fn check_region(name: &str, region: &DmaRegion, min_bytes: usize) -> io::Result<()> {
    if region.mapped_len() < min_bytes || !(region.as_ptr() as usize).is_multiple_of(align_of::<AqDesc>()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("AdminQueue {name} DMA region too small or misaligned")));
    }
    Ok(())
}

fn aq_retval_to_io_error(v_opcode: u32, flags: u16, raw_retval: u16) -> io::Error {
    let rc = raw_retval & 0xFF;
    let kind = match rc {
        AQ_RC_EPERM | AQ_RC_EACCES => io::ErrorKind::PermissionDenied,
        AQ_RC_ENOENT | AQ_RC_ENXIO => io::ErrorKind::NotFound,
        AQ_RC_EAGAIN | AQ_RC_EBUSY => io::ErrorKind::WouldBlock,
        AQ_RC_ENOMEM | AQ_RC_ENOSPC => io::ErrorKind::OutOfMemory,
        AQ_RC_EINVAL | AQ_RC_ERANGE | AQ_RC_E2BIG | AQ_RC_EFBIG | AQ_RC_BAD_ADDR => io::ErrorKind::InvalidInput,
        AQ_RC_ENOSYS | AQ_RC_EMODE => io::ErrorKind::Unsupported,
        AQ_RC_EFLUSHED => io::ErrorKind::ConnectionReset,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("ATQ rejected opcode {v_opcode} (flags={flags:#x}, retval={raw_retval:#x}, rc={rc})"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{mem::{HugepagePolicy, IovaAllocator}, regs::{MIN_BAR0_SIZE, MockBar}};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    enum Mode { Ok, Err { flags: u16, retval: u16 }, Hang, Reset(VfrState), AtqCrit }

    struct MockAqBar {
        inner: MockBar,
        state: Mutex<(Vec<(u64, usize, usize)>, Mode, Vec<(AqDesc, Vec<u8>)>)>,
    }

    impl MockAqBar {
        fn with_state(vfr: VfrState, mode: Mode) -> Arc<Self> {
            let inner = MockBar::new(MIN_BAR0_SIZE);
            inner.set_vfr_state(vfr);
            Arc::new(Self { inner, state: Mutex::new((Vec::new(), mode, Vec::new())) })
        }

        fn active(mode: Mode) -> Arc<Self> { Self::with_state(VfrState::VfActive, mode) }

        fn translate(maps: &[(u64, usize, usize)], iova: u64, len: usize) -> *mut u8 {
            for &(base, addr, mlen) in maps {
                if iova >= base && ((iova - base) as usize).checked_add(len).is_some_and(|e| e <= mlen) {
                    return (addr + (iova - base) as usize) as *mut u8;
                }
            }
            panic!("unmapped mock DMA iova={iova:#x} len={len}");
        }

        fn inject_arq(&self, aq_op: u16, extra_flags: u16, aq_rc: u16, v_op: u32, v_rc: i32, payload: &[u8]) {
            let st = self.state.lock().unwrap();
            let base = (u64::from(self.inner.read32(VF_ARQBAH)) << 32) | u64::from(self.inner.read32(VF_ARQBAL));
            let (len, arqh) = ((self.inner.read32(VF_ARQLEN) & 0x3FF) as usize, (self.inner.read32(VF_ARQH) & 0x3FF) as usize);
            let dp = Self::translate(&st.0, base + (arqh * AQ_DESC_SIZE) as u64, AQ_DESC_SIZE).cast::<AqDesc>();
            let mut d = unsafe { ptr::read_volatile(dp) };
            assert!(d.flags_host() & AQ_FLAG_BUF != 0 && d.flags_host() & AQ_FLAG_DD == 0 && d.datalen_host() as usize == AQ_BUF_SIZE);
            if !payload.is_empty() {
                unsafe { ptr::copy_nonoverlapping(payload.as_ptr(), Self::translate(&st.0, d.dma_addr(), payload.len()), payload.len()) };
            }
            (d.opcode, d.datalen, d.retval, d.cookie_high, d.cookie_low) = (aq_op.to_le(), (payload.len() as u16).to_le(), aq_rc.to_le(), v_op.to_le(), (v_rc as u32).to_le());
            d.flags = (d.flags_host() | AQ_FLAG_DD | AQ_FLAG_CMP | extra_flags).to_le();
            atomic::fence(Ordering::Release);
            unsafe { ptr::write_volatile(dp, d) };
            self.inner.write32(VF_ARQH, ((arqh + 1) % len) as u32);
        }
    }

    impl BarAccess for MockAqBar {
        fn len(&self) -> usize { self.inner.len() }
        fn read32(&self, off: usize) -> u32 { self.inner.read32(off) }
        fn write32(&self, off: usize, val: u32) {
            self.inner.write32(off, val);
            if off != VF_ATQT || (self.inner.read32(VF_ATQLEN) & VF_ATQLEN_ENABLE) == 0 { return; }
            let mut st = self.state.lock().unwrap();
            let atq_len = (self.inner.read32(VF_ATQLEN) & 0x3FF) as usize;
            let base = (u64::from(self.inner.read32(VF_ATQBAH)) << 32) | u64::from(self.inner.read32(VF_ATQBAL));
            let (mut atqh, atqt) = ((self.inner.read32(VF_ATQH) & 0x3FF) as usize, (val & 0x3FF) as usize);
            while atqh != atqt {
                let dp = Self::translate(&st.0, base + (atqh * AQ_DESC_SIZE) as u64, AQ_DESC_SIZE).cast::<AqDesc>();
                let mut d = unsafe { ptr::read_volatile(dp) };
                let dlen = usize::from(d.datalen_host());
                let payload = if dlen > 0 { unsafe { std::slice::from_raw_parts(Self::translate(&st.0, d.dma_addr(), dlen), dlen).to_vec() } } else { Vec::new() };
                st.2.push((d, payload));
                match st.1 {
                    Mode::Ok => {
                        (d.flags, d.retval) = ((d.flags_host() | AQ_FLAG_DD | AQ_FLAG_CMP).to_le(), AQ_RC_OK.to_le());
                        unsafe { ptr::write_volatile(dp, d) };
                        atqh = (atqh + 1) % atq_len;
                        self.inner.write32(VF_ATQH, atqh as u32);
                    }
                    Mode::Err { flags, retval } => {
                        (d.flags, d.retval) = ((d.flags_host() | AQ_FLAG_DD | flags).to_le(), retval.to_le());
                        unsafe { ptr::write_volatile(dp, d) };
                        atqh = (atqh + 1) % atq_len;
                        self.inner.write32(VF_ATQH, atqh as u32);
                    }
                    Mode::Hang => break,
                    Mode::Reset(vfr) => { self.inner.set_vfr_state(vfr); break; }
                    Mode::AtqCrit => { let c = self.inner.read32(VF_ATQLEN); self.inner.write32(VF_ATQLEN, c | VF_ATQLEN_ATQCRIT); break; }
                }
            }
        }
    }

    fn make_aq(bar: Arc<MockAqBar>, num_descs: u16) -> AdminQueue<Arc<MockAqBar>> {
        let alloc = IovaAllocator::new();
        AdminQueue::new(bar.clone(), num_descs, |len| {
            let r = DmaRegion::allocate_ring_unmapped(len, HugepagePolicy::RegularOnly, &alloc)?;
            bar.state.lock().unwrap().0.push((r.iova(), r.as_ptr() as usize, r.mapped_len()));
            Ok(r)
        }).unwrap()
    }

    #[test]
    fn aq_desc_wire_layout_init_disable_send_and_arq_wraparound() {
        let iova = 0x1234_5678_9ABC_DEF0u64;
        let desc = AqDesc::for_send_msg_to_pf(47, 0, 2616, Some(iova));
        assert_eq!((desc.opcode_host(), desc.flags_host(), desc.datalen_host(), desc.cookie_high_host(), desc.dma_addr()), (AQ_OPC_SEND_MSG_TO_PF, AQ_FLAG_SI | AQ_FLAG_BUF | AQ_FLAG_RD | AQ_FLAG_LB, 2616, 47, iova));
        let raw: [u8; 32] = unsafe { std::mem::transmute(desc) };
        assert_eq!((&raw[24..28], &raw[28..32]), (&0x1234_5678u32.to_le_bytes()[..], &0x9ABC_DEF0u32.to_le_bytes()[..]));

        // Register init, pre-posted ARQ descriptors, and clean disable.
        let bar = MockAqBar::active(Mode::Ok);
        let mut aq = make_aq(bar.clone(), 8);
        let (atq_iova, arq_iova) = (aq.atq_ring().iova(), aq.arq_ring().iova());
        assert_eq!((aq.is_enabled(), aq.num_descs(), aq.check_reset_or_error()), (true, 8, None));
        assert_eq!((bar.read32(VF_ATQBAL), bar.read32(VF_ATQBAH), bar.read32(VF_ATQLEN), bar.read32(VF_ATQH), bar.read32(VF_ATQT)), (atq_iova as u32, (atq_iova >> 32) as u32, 8 | VF_ATQLEN_ENABLE, 0, 0));
        assert_eq!((bar.read32(VF_ARQBAL), bar.read32(VF_ARQBAH), bar.read32(VF_ARQLEN), bar.read32(VF_ARQH), bar.read32(VF_ARQT)), (arq_iova as u32, (arq_iova >> 32) as u32, 8 | VF_ARQLEN_ENABLE, 0, 7));
        for i in 0..8usize {
            let d = unsafe { ptr::read_volatile(aq.arq_ring().as_ptr().cast::<AqDesc>().add(i)) };
            assert_eq!((d.flags_host(), d.datalen_host(), d.retval_host(), d.dma_addr()), (AQ_FLAG_BUF | AQ_FLAG_LB, AQ_BUF_SIZE as u16, 0, aq.arq_bufs().iova_at(i * AQ_BUF_SIZE).unwrap()));
        }
        aq.disable();
        assert_eq!((aq.is_enabled(), bar.read32(VF_ATQLEN), bar.read32(VF_ARQLEN), bar.read32(VF_ATQBAL), bar.read32(VF_ARQBAL)), (false, 0, 0, 0, 0));

        // Send empty / small / large (>512 B sets LB) + wraparound + oversize reject.
        let bar2 = MockAqBar::active(Mode::Ok);
        let mut aq2 = make_aq(bar2.clone(), 4);
        let (small, large) = ([0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88], vec![0xA5u8; 2616]);
        aq2.send_msg_to_pf(44, &[], Duration::from_millis(50)).unwrap();
        aq2.send_msg_to_pf(1, &small, Duration::from_millis(50)).unwrap();
        aq2.send_msg_to_pf(47, &large, Duration::from_millis(50)).unwrap();
        for i in 0..7u32 { aq2.send_msg_to_pf(100 + i, &i.to_le_bytes(), Duration::from_millis(50)).unwrap(); }
        {
            let obs = &bar2.state.lock().unwrap().2;
            assert_eq!(obs.len(), 10);
            assert_eq!((obs[0].0.opcode_host(), obs[0].0.flags_host(), obs[0].0.datalen_host(), obs[0].0.cookie_high_host()), (AQ_OPC_SEND_MSG_TO_PF, AQ_FLAG_SI, 0, 44));
            assert_eq!((obs[1].0.flags_host(), obs[1].0.datalen_host(), &obs[1].1[..]), (AQ_FLAG_SI | AQ_FLAG_BUF | AQ_FLAG_RD, 8, &small[..]));
            assert_eq!((obs[2].0.flags_host(), obs[2].0.datalen_host(), &obs[2].1[..]), (AQ_FLAG_SI | AQ_FLAG_BUF | AQ_FLAG_RD | AQ_FLAG_LB, 2616, &large[..]));
        }
        assert_eq!(aq2.send_msg_to_pf(1, &vec![0u8; AQ_BUF_SIZE + 1], Duration::from_millis(50)).unwrap_err().kind(), io::ErrorKind::InvalidInput);

        // ARQ wraparound, re-arming, and recovery after AQ_FLAG_ERR.
        assert_eq!(aq2.poll_arq_msg().unwrap(), None);
        for i in 0..6u32 {
            let payload = vec![i as u8; (i as usize + 1) * 16];
            bar2.inject_arq(AQ_OPC_SEND_MSG_TO_VF, 0, 0, 10 + i, -(i as i32), &payload);
            let msg = aq2.poll_arq_msg().unwrap().unwrap();
            assert_eq!((msg.aq_opcode, msg.v_opcode, msg.v_retval, msg.payload, bar2.read32(VF_ARQT)), (AQ_OPC_SEND_MSG_TO_VF, 10 + i, -(i as i32), payload, i % 4));
        }
        bar2.inject_arq(AQ_OPC_SEND_MSG_TO_VF, AQ_FLAG_ERR, AQ_RC_EIO, 99, 0, &[1, 2]);
        assert!(aq2.poll_arq_msg().is_err());
        bar2.inject_arq(AQ_OPC_SEND_MSG_TO_VF, 0, 0, 100, 0, &[3, 4, 5]);
        let rec = aq2.poll_arq_msg().unwrap().unwrap();
        assert_eq!((rec.v_opcode, rec.payload), (100, vec![3, 4, 5]));
    }

    #[test]
    fn fail_fast_reset_detection_and_error_paths() {
        for (mode, timeout, expect_kind) in [
            (Mode::Reset(VfrState::InProgress), Duration::from_secs(5), io::ErrorKind::ConnectionReset),
            (Mode::AtqCrit, Duration::from_secs(5), io::ErrorKind::ConnectionReset),
            (Mode::Err { flags: AQ_FLAG_ERR, retval: AQ_RC_ENOSYS }, Duration::from_millis(50), io::ErrorKind::Unsupported),
            (Mode::Hang, Duration::from_millis(2), io::ErrorKind::TimedOut),
        ] {
            let bar = MockAqBar::active(mode);
            let mut aq = make_aq(bar, 4);
            assert_eq!(aq.send_msg_to_pf(1, &[1, 2, 3, 4], timeout).unwrap_err().kind(), expect_kind);
            if matches!(mode, Mode::Reset(_)) { assert_eq!(aq.check_reset_or_error(), Some(VfResetReason::ResetInProgress)); }
            if matches!(mode, Mode::AtqCrit) { assert!(matches!(aq.check_reset_or_error(), Some(VfResetReason::AtqError(_)))); }
        }

        // ARQ OVFL detected non-destructively.
        let bar = MockAqBar::active(Mode::Ok);
        let aq = make_aq(bar.clone(), 4);
        bar.write32(VF_ARQLEN, bar.read32(VF_ARQLEN) | VF_ARQLEN_ARQOVFL);
        assert!(matches!(aq.check_reset_or_error(), Some(VfResetReason::ArqError(_))));

        // Post-reset Completed allows boot until VfActive is seen, then fails fast on regression.
        let bar6 = MockAqBar::with_state(VfrState::Completed, Mode::Ok);
        let mut aq6 = make_aq(bar6.clone(), 4);
        assert_eq!(aq6.check_reset_or_error(), Some(VfResetReason::ResetCompleted));
        aq6.send_msg_to_pf(1, &[1, 0, 0, 0, 1, 0, 0, 0], Duration::from_millis(50)).unwrap();
        bar6.inner.set_vfr_state(VfrState::VfActive);
        assert_eq!(aq6.check_reset_or_error(), None);
        aq6.send_msg_to_pf(3, &[0; 4], Duration::from_millis(50)).unwrap();
        bar6.inner.set_vfr_state(VfrState::Completed);
        assert_eq!(aq6.send_msg_to_pf(15, &[0; 12], Duration::from_millis(50)).unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    }
}
