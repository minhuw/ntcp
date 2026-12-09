//! Elastic hugepage and page-aligned DMA memory region allocator for `mlx5`.
//!
//! ConnectX DevX queues (`CQ`, `RQ`, `SQ`, doorbell records) and packet slabs
//! require page-aligned virtual memory registered as DevX UMEMs or Verbs MRs.
//! [`AlignedRegion`] implements the elastic hugepage policy:
//!
//! 1. [`HugepagePolicy::Elastic`] (default): attempts 2 MiB `MAP_HUGETLB`
//!    first; if hugepages are not reserved on the host, transparently falls
//!    back to anonymous 4 KiB `mmap` with best-effort `MADV_HUGEPAGE` (THP).
//! 2. [`HugepagePolicy::RequireHugepages`]: strict fail-closed 2 MiB
//!    `MAP_HUGETLB` allocation (no fallback).
//! 3. [`HugepagePolicy::RegularOnly`]: 4 KiB anonymous `mmap` directly (useful
//!    for tiny control rings / doorbell records and deterministic unit tests).

use std::{
    io,
    ptr::{self, NonNull},
    slice,
};

/// Standard Linux 4 KiB page size.
pub const PAGE_SIZE_4K: usize = 4096;

/// Linux 2 MiB hugepage size.
pub const HUGEPAGE_SIZE_2M: usize = 2 * 1024 * 1024;

/// Allocation policy for DMA-capable backing memory.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HugepagePolicy {
    /// Try 2 MiB `MAP_HUGETLB` first; transparently fall back to anonymous
    /// `mmap` + `MADV_HUGEPAGE`.
    #[default]
    Elastic,
    /// Fail closed if 2 MiB `MAP_HUGETLB` cannot be allocated.
    RequireHugepages,
    /// Allocate 4 KiB-aligned anonymous `mmap` pages without requesting
    /// `MAP_HUGETLB`.
    RegularOnly,
}

/// Actual kernel page backing obtained for an [`AlignedRegion`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageBacking {
    /// Explicit 2 MiB `MAP_HUGETLB` hugepages.
    Huge2M,
    /// Anonymous 4 KiB pages with `MADV_HUGEPAGE` (THP) hint accepted.
    RegularThp,
    /// Plain anonymous 4 KiB pages.
    Regular,
}

/// Round `len` up to a multiple of power-of-two `align`.
#[inline]
pub const fn align_up(len: usize, align: usize) -> Option<usize> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    match len.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Page-aligned, zero-initialized `mmap`-backed memory region suitable for
/// ConnectX DevX UMEMs, Verbs MRs, hardware queues, and packet slabs.
pub struct AlignedRegion {
    ptr: NonNull<u8>,
    usable_len: usize,
    mapped_len: usize,
    backing: PageBacking,
}

// SAFETY: `AlignedRegion` owns a private anonymous `mmap` allocation. Moving
// ownership across threads (`Send`) or sharing immutable views (`Sync`) is
// sound; mutable access requires `&mut self` or caller-synchronized raw
// pointer access for DMA/lock-free slab ownership.
unsafe impl Send for AlignedRegion {}
unsafe impl Sync for AlignedRegion {}

impl AlignedRegion {
    /// Allocate at least `min_len` zero-initialized bytes according to `policy`.
    ///
    /// - Under [`HugepagePolicy::Elastic`], tries 2 MiB `MAP_HUGETLB` first,
    ///   then falls back transparently to anonymous `mmap` + `MADV_HUGEPAGE`.
    /// - Under [`HugepagePolicy::RequireHugepages`], returns an error if 2 MiB
    ///   `MAP_HUGETLB` is unavailable.
    /// - Under [`HugepagePolicy::RegularOnly`], maps 4 KiB anonymous pages.
    pub fn allocate(min_len: usize, policy: HugepagePolicy) -> io::Result<Self> {
        if min_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AlignedRegion size must be nonzero",
            ));
        }

        match policy {
            HugepagePolicy::RequireHugepages => Self::mmap_huge_2m(min_len),
            HugepagePolicy::Elastic => match Self::mmap_huge_2m(min_len) {
                Ok(region) => Ok(region),
                Err(_) => Self::mmap_regular(min_len, true),
            },
            HugepagePolicy::RegularOnly => Self::mmap_regular(min_len, false),
        }
    }

    /// Allocate a small page-aligned region (typically a 4 KiB doorbell record
    /// page or small control ring) without burning a full 2 MiB hugepage unless
    /// `policy` is [`HugepagePolicy::RequireHugepages`].
    pub fn allocate_ring(min_len: usize, policy: HugepagePolicy) -> io::Result<Self> {
        if min_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AlignedRegion size must be nonzero",
            ));
        }
        match policy {
            HugepagePolicy::RequireHugepages => Self::mmap_huge_2m(min_len),
            HugepagePolicy::Elastic if min_len >= HUGEPAGE_SIZE_2M => {
                Self::allocate(min_len, HugepagePolicy::Elastic)
            }
            HugepagePolicy::Elastic => Self::mmap_regular(min_len, true),
            HugepagePolicy::RegularOnly => Self::mmap_regular(min_len, false),
        }
    }

    fn mmap_huge_2m(min_len: usize) -> io::Result<Self> {
        let mapped_len = align_up(min_len, HUGEPAGE_SIZE_2M)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "hugepage size overflow"))?;
        // MAP_HUGE_2MB = 21 << MAP_HUGE_SHIFT (26) on Linux.
        let flags =
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_HUGETLB | libc::MAP_HUGE_2MB;
        // SAFETY: anonymous private mapping with validated nonzero aligned length.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                mapped_len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| io::Error::other("mmap returned null without MAP_FAILED"))?;
        Ok(Self {
            ptr,
            usable_len: min_len,
            mapped_len,
            backing: PageBacking::Huge2M,
        })
    }

    fn mmap_regular(min_len: usize, advise_thp: bool) -> io::Result<Self> {
        let mapped_len = align_up(min_len, PAGE_SIZE_4K)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "page size overflow"))?;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        // SAFETY: anonymous private mapping with validated nonzero aligned length.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                mapped_len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| io::Error::other("mmap returned null without MAP_FAILED"))?;

        let backing = if advise_thp {
            // SAFETY: `ptr..ptr + mapped_len` is a valid anonymous mapping.
            let rc = unsafe { libc::madvise(raw, mapped_len, libc::MADV_HUGEPAGE) };
            if rc == 0 {
                PageBacking::RegularThp
            } else {
                PageBacking::Regular
            }
        } else {
            PageBacking::Regular
        };

        Ok(Self {
            ptr,
            usable_len: min_len,
            mapped_len,
            backing,
        })
    }

    /// Best-effort `mlock` to pin pages in RAM (useful before DMA registration
    /// when `RLIMIT_MEMLOCK` permits).
    pub fn try_mlock(&self) -> io::Result<()> {
        // SAFETY: `ptr..ptr + mapped_len` is a live mmap owned by `self`.
        let rc = unsafe { libc::mlock(self.ptr.as_ptr().cast(), self.mapped_len) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Base virtual address pointer (immutable).
    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    /// Base virtual address pointer (mutable).
    #[inline]
    pub fn as_mut_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    /// Non-null base pointer.
    #[inline]
    pub fn as_non_null(&self) -> NonNull<u8> {
        self.ptr
    }

    /// Base virtual address as a `u64` for ConnectX MR/UMEM WQE `addr` fields.
    #[inline]
    pub fn addr(&self) -> u64 {
        self.ptr.as_ptr() as usize as u64
    }

    /// Requested usable length in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.usable_len
    }

    /// Always false for a valid [`AlignedRegion`].
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.usable_len == 0
    }

    /// Actual page-rounded `mmap` length in bytes (passed to `mlx5dv_devx_umem_reg`
    /// / `ibv_reg_mr` and `munmap`).
    #[inline]
    pub fn mapped_len(&self) -> usize {
        self.mapped_len
    }

    /// Actual kernel page backing obtained.
    #[inline]
    pub fn backing(&self) -> PageBacking {
        self.backing
    }

    /// View the usable byte range as an immutable slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr..ptr + usable_len` is mapped, zero-initialized, and live.
        unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.usable_len) }
    }

    /// View the usable byte range as a mutable slice.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `&mut self` grants exclusive access to the mapped bytes.
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.usable_len) }
    }

    /// View the entire page-rounded mapping as a mutable slice.
    #[inline]
    pub fn mapped_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `&mut self` grants exclusive access to `ptr..ptr + mapped_len`.
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.mapped_len) }
    }
}

impl Drop for AlignedRegion {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.mapped_len` came directly from a
        // successful `libc::mmap` call and are unmapped exactly once.
        let rc = unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.mapped_len) };
        debug_assert_eq!(rc, 0, "munmap failed on AlignedRegion");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_up_handles_powers_of_two_and_overflow() {
        assert_eq!(align_up(0, 4096), Some(0));
        assert_eq!(align_up(1, 4096), Some(4096));
        assert_eq!(align_up(4096, 4096), Some(4096));
        assert_eq!(align_up(4097, 4096), Some(8192));
        assert_eq!(align_up(1, HUGEPAGE_SIZE_2M), Some(HUGEPAGE_SIZE_2M));
        assert_eq!(align_up(usize::MAX, 4096), None);
        assert_eq!(align_up(16, 3), None);
    }

    #[test]
    fn elastic_allocation_succeeds_zeroed_and_page_aligned() {
        let mut region = AlignedRegion::allocate(64 * 1024, HugepagePolicy::Elastic).unwrap();
        assert_eq!(region.len(), 64 * 1024);
        assert!(region.mapped_len() >= 64 * 1024);
        assert_eq!(region.addr() as usize % PAGE_SIZE_4K, 0);
        if region.backing() == PageBacking::Huge2M {
            assert_eq!(region.mapped_len(), HUGEPAGE_SIZE_2M);
            assert_eq!(region.addr() as usize % HUGEPAGE_SIZE_2M, 0);
        } else {
            assert_eq!(region.mapped_len(), 64 * 1024);
        }
        assert!(region.as_slice().iter().all(|&b| b == 0));
        region.as_mut_slice()[0] = 0x5a;
        region.as_mut_slice()[64 * 1024 - 1] = 0xa5;
        assert_eq!(region.as_slice()[0], 0x5a);
        assert_eq!(region.as_slice()[64 * 1024 - 1], 0xa5);
    }

    #[test]
    fn regular_only_and_ring_allocations_are_4k_aligned() {
        let ring = AlignedRegion::allocate_ring(8192, HugepagePolicy::Elastic).unwrap();
        assert_eq!(ring.mapped_len(), 8192);
        assert_eq!(ring.addr() as usize % PAGE_SIZE_4K, 0);
        assert_ne!(ring.backing(), PageBacking::Huge2M);

        let reg = AlignedRegion::allocate(128, HugepagePolicy::RegularOnly).unwrap();
        assert_eq!(reg.mapped_len(), PAGE_SIZE_4K);
        assert_eq!(reg.backing(), PageBacking::Regular);
    }

    #[test]
    fn zero_length_allocation_rejected() {
        assert_eq!(
            AlignedRegion::allocate(0, HugepagePolicy::Elastic)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            AlignedRegion::allocate_ring(0, HugepagePolicy::RegularOnly)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn strict_hugepage_policy_either_returns_huge2m_or_fails_closed() {
        match AlignedRegion::allocate(HUGEPAGE_SIZE_2M, HugepagePolicy::RequireHugepages) {
            Ok(region) => {
                assert_eq!(region.backing(), PageBacking::Huge2M);
                assert_eq!(region.mapped_len(), HUGEPAGE_SIZE_2M);
                assert_eq!(region.addr() as usize % HUGEPAGE_SIZE_2M, 0);
            }
            Err(err) => {
                // On hosts without reserved 2 MiB hugepages, RequireHugepages
                // must fail closed rather than silently falling back.
                assert!(
                    matches!(
                        err.raw_os_error(),
                        Some(libc::ENOMEM | libc::EINVAL | libc::EPERM)
                    ),
                    "unexpected strict hugepage error: {err:?}"
                );
            }
        }
    }
}
