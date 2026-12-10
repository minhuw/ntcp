//! Elastic hugepage / page-aligned DMA memory region allocator and monotonic
//! IOVA allocator for Intel IAVF VFIO-PCI.
//!
//! Intel E810/X710 VF Admin Queue rings, RX/TX descriptor rings, and packet
//! slabs require page-aligned virtual memory mapped into the VFIO IOMMU (or
//! pinned contiguous physical memory under `allow_noiommu`).
//!
//! [`AlignedRegion`] implements the elastic hugepage policy matching
//! `ntcp-io-mlx5`:
//!
//! 1. [`HugepagePolicy::Elastic`] (default): attempts 2 MiB `MAP_HUGETLB`
//!    first; if hugepages are not reserved on the host, transparently falls
//!    back to anonymous 4 KiB `mmap` with best-effort `MADV_HUGEPAGE` (THP).
//! 2. [`HugepagePolicy::RequireHugepages`]: strict fail-closed 2 MiB
//!    `MAP_HUGETLB` allocation (no fallback).
//! 3. [`HugepagePolicy::RegularOnly`]: 4 KiB anonymous `mmap` directly (useful
//!    for small control rings and deterministic unit tests).
//!
//! [`IovaAllocator`] hands out non-overlapping, monotonically increasing IOVA
//! ranges starting at [`IOVA_ALLOC_BASE`] (`0x1000_0000`) aligned to
//! [`IOVA_ALLOC_STRIDE`] (2 MiB) so IOMMU Type1v2 can back hugepage regions
//! with 2 MiB superpages.
//!
//! [`DmaRegion`] pairs an [`AlignedRegion`] with its assigned IOVA (or
//! physical address in `noiommu` mode) and optional RAII IOMMU unmap guard
//! that unmaps DMA *before* `AlignedRegion::drop` calls `munmap`.

use std::{
    fmt, io,
    ptr::{self, NonNull},
    slice,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Standard Linux 4 KiB page size.
pub const PAGE_SIZE_4K: usize = 4096;

/// Linux 2 MiB hugepage size.
pub const HUGEPAGE_SIZE_2M: usize = 2 * 1024 * 1024;

/// Default base IOVA for [`IovaAllocator`] (256 MiB, 2 MiB-aligned and well
/// above reserved low-memory regions).
pub const IOVA_ALLOC_BASE: u64 = 0x1000_0000;

/// Default alignment stride for [`IovaAllocator`] (2 MiB for IOMMU superpages).
pub const IOVA_ALLOC_STRIDE: u64 = HUGEPAGE_SIZE_2M as u64;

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

/// Round `len` (`u64`) up to a multiple of power-of-two `align`.
#[inline]
pub const fn align_up_u64(len: u64, align: u64) -> Option<u64> {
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
/// VFIO DMA mappings, Admin Queue / RX / TX descriptor rings, and packet slabs.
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

impl fmt::Debug for AlignedRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlignedRegion")
            .field("addr", &format_args!("{:#x}", self.addr()))
            .field("usable_len", &self.usable_len)
            .field("mapped_len", &self.mapped_len)
            .field("backing", &self.backing)
            .finish()
    }
}

impl AlignedRegion {
    /// Allocate at least `min_len` zero-initialized bytes according to `policy`.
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

    /// Allocate a small page-aligned region (typically an Admin Queue or
    /// descriptor ring) without burning a full 2 MiB hugepage unless `policy`
    /// is [`HugepagePolicy::RequireHugepages`] or `min_len >= HUGEPAGE_SIZE_2M`.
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

    /// Fault every 4 KiB page in the mapping into resident RAM by writing zero
    /// to the first byte of each page.
    ///
    /// Required before reading `/proc/self/pagemap` in VFIO `noiommu` mode and
    /// useful to eliminate first-touch page faults on data-plane slabs.
    pub fn touch_pages(&mut self) {
        let step = PAGE_SIZE_4K;
        let len = self.mapped_len;
        let base = self.ptr.as_ptr();
        let mut off = 0;
        while off < len {
            // SAFETY: `off < self.mapped_len` and `&mut self` grants exclusive access.
            unsafe {
                ptr::write_volatile(base.add(off), 0);
            }
            off += step;
        }
    }

    /// Pin pages in RAM with `mlock` (required for `noiommu` DMA safety and
    /// useful before IOMMU mapping when `RLIMIT_MEMLOCK` permits).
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

    /// Base virtual address as a `u64`.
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

    /// Actual page-rounded `mmap` length in bytes (passed to
    /// `VFIO_IOMMU_MAP_DMA` and `munmap`).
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

/// Lock-free, monotonic IOVA allocator for VFIO IOMMU mappings.
///
/// Hands out non-overlapping IOVA windows starting at `base` (default
/// [`IOVA_ALLOC_BASE`] = `0x1000_0000`), advancing each allocation by
/// `align_up_u64(size, stride)` (default [`IOVA_ALLOC_STRIDE`] = 2 MiB) so
/// 2 MiB hugepages map directly to IOMMU superpages.
#[derive(Debug)]
pub struct IovaAllocator {
    next_iova: AtomicU64,
    stride: u64,
}

impl Default for IovaAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl IovaAllocator {
    /// Create a new allocator starting at [`IOVA_ALLOC_BASE`] with
    /// [`IOVA_ALLOC_STRIDE`] (2 MiB) alignment.
    pub const fn new() -> Self {
        Self {
            next_iova: AtomicU64::new(IOVA_ALLOC_BASE),
            stride: IOVA_ALLOC_STRIDE,
        }
    }

    /// Create an allocator with custom `base` and power-of-two `stride`
    /// (both must be page-aligned and `base` must be a multiple of `stride`).
    pub fn with_base_and_stride(base: u64, stride: u64) -> io::Result<Self> {
        if stride < PAGE_SIZE_4K as u64 || !stride.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IOVA stride must be a power of two >= 4096",
            ));
        }
        if base == 0 || !base.is_multiple_of(stride) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IOVA base must be nonzero and aligned to stride",
            ));
        }
        Ok(Self {
            next_iova: AtomicU64::new(base),
            stride,
        })
    }

    /// Reserve a non-overlapping, stride-aligned IOVA window covering at least
    /// `size` bytes.
    pub fn alloc(&self, size: usize) -> io::Result<u64> {
        if size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IOVA allocation size must be nonzero",
            ));
        }
        let step = align_up_u64(size as u64, self.stride).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "IOVA allocation size overflow")
        })?;
        self.next_iova
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                cur.checked_add(step)
            })
            .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "IOVA address space exhausted"))
    }

    /// Return the next IOVA to be handed out (diagnostic / test helper).
    #[inline]
    pub fn current(&self) -> u64 {
        self.next_iova.load(Ordering::Relaxed)
    }

    /// Return the alignment stride in bytes.
    #[inline]
    pub const fn stride(&self) -> u64 {
        self.stride
    }
}

/// Crate-internal hook allowing [`DmaRegion`] to unmap its IOMMU range on drop
/// without coupling `mem.rs` directly to `vfio.rs`.
pub(crate) trait DmaUnmapper: Send + Sync {
    fn unmap_dma(&self, iova: u64, size: u64);
}

struct DmaMappingGuard {
    unmapper: Arc<dyn DmaUnmapper>,
    iova: u64,
    size: u64,
}

impl Drop for DmaMappingGuard {
    fn drop(&mut self) {
        self.unmapper.unmap_dma(self.iova, self.size);
    }
}

/// DMA-capable memory region pairing an [`AlignedRegion`] with its assigned
/// IOVA (or pinned physical address in `noiommu` mode).
///
/// When created through [`crate::vfio::VfioDevice::map_region`], holds an RAII
/// IOMMU guard declared *before* `region` so `VFIO_IOMMU_UNMAP_DMA` always runs
/// before `AlignedRegion::drop` calls `munmap`.
///
/// Offline unit tests and simulated rings can construct an unmapped
/// [`DmaRegion`] via [`Self::from_parts`] or [`Self::allocate_unmapped`] with
/// zero VFIO syscalls.
pub struct DmaRegion {
    // Field order is load-bearing: `mapping` MUST drop before `region` so
    // IOMMU DMA unmap completes while the backing `mmap` is still live.
    mapping: Option<DmaMappingGuard>,
    region: AlignedRegion,
    iova: u64,
}

impl fmt::Debug for DmaRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmaRegion")
            .field("iova", &format_args!("{:#x}", self.iova))
            .field("iommu_mapped", &self.mapping.is_some())
            .field("region", &self.region)
            .finish()
    }
}

impl DmaRegion {
    /// Pair an existing [`AlignedRegion`] with a caller-supplied `iova`
    /// without installing an IOMMU unmap guard (for software-simulated rings
    /// or `noiommu` physical-address mappings).
    pub fn from_parts(region: AlignedRegion, iova: u64) -> Self {
        Self {
            mapping: None,
            region,
            iova,
        }
    }

    /// Crate-internal constructor attaching an RAII IOMMU unmap guard.
    pub(crate) fn with_unmapper(
        region: AlignedRegion,
        iova: u64,
        unmapper: Arc<dyn DmaUnmapper>,
    ) -> Self {
        let size = region.mapped_len() as u64;
        Self {
            mapping: Some(DmaMappingGuard {
                unmapper,
                iova,
                size,
            }),
            region,
            iova,
        }
    }

    /// Allocate an [`AlignedRegion`] and reserve an IOVA from `allocator`
    /// without invoking VFIO ioctls (useful for offline unit tests and
    /// simulated Admin Queue / descriptor rings).
    pub fn allocate_unmapped(
        min_len: usize,
        policy: HugepagePolicy,
        allocator: &IovaAllocator,
    ) -> io::Result<Self> {
        let region = AlignedRegion::allocate(min_len, policy)?;
        let iova = allocator.alloc(region.mapped_len())?;
        Ok(Self::from_parts(region, iova))
    }

    /// Allocate a ring-sized [`AlignedRegion`] and reserve an IOVA from
    /// `allocator` without invoking VFIO ioctls.
    pub fn allocate_ring_unmapped(
        min_len: usize,
        policy: HugepagePolicy,
        allocator: &IovaAllocator,
    ) -> io::Result<Self> {
        let region = AlignedRegion::allocate_ring(min_len, policy)?;
        let iova = allocator.alloc(region.mapped_len())?;
        Ok(Self::from_parts(region, iova))
    }

    /// Unmap the IOMMU mapping (if any) and return the underlying
    /// [`AlignedRegion`].
    pub fn into_aligned_region(self) -> AlignedRegion {
        let Self {
            mapping, region, ..
        } = self;
        drop(mapping);
        region
    }

    /// Base IOVA (or physical address in `noiommu` mode) of this region.
    #[inline]
    pub fn iova(&self) -> u64 {
        self.iova
    }

    /// Compute the IOVA at byte `offset` within the mapped region, returning
    /// `None` if `offset >= self.mapped_len()` or arithmetic overflows.
    #[inline]
    pub fn iova_at(&self, offset: usize) -> Option<u64> {
        if offset >= self.region.mapped_len() {
            return None;
        }
        self.iova.checked_add(offset as u64)
    }

    /// Whether this region holds an active VFIO IOMMU unmap guard.
    #[inline]
    pub fn is_iommu_mapped(&self) -> bool {
        self.mapping.is_some()
    }

    /// Borrow the backing [`AlignedRegion`].
    #[inline]
    pub fn region(&self) -> &AlignedRegion {
        &self.region
    }

    /// Mutably borrow the backing [`AlignedRegion`].
    #[inline]
    pub fn region_mut(&mut self) -> &mut AlignedRegion {
        &mut self.region
    }

    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.region.as_ptr()
    }

    #[inline]
    pub fn as_mut_ptr(&self) -> *mut u8 {
        self.region.as_mut_ptr()
    }

    #[inline]
    pub fn as_non_null(&self) -> NonNull<u8> {
        self.region.as_non_null()
    }

    #[inline]
    pub fn vaddr(&self) -> u64 {
        self.region.addr()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.region.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.region.is_empty()
    }

    #[inline]
    pub fn mapped_len(&self) -> usize {
        self.region.mapped_len()
    }

    #[inline]
    pub fn backing(&self) -> PageBacking {
        self.region.backing()
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.region.as_slice()
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.region.as_mut_slice()
    }

    #[inline]
    pub fn mapped_mut_slice(&mut self) -> &mut [u8] {
        self.region.mapped_mut_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn align_up_handles_powers_of_two_and_overflow() {
        assert_eq!(align_up(0, 4096), Some(0));
        assert_eq!(align_up(1, 4096), Some(4096));
        assert_eq!(align_up(4096, 4096), Some(4096));
        assert_eq!(align_up(4097, 4096), Some(8192));
        assert_eq!(align_up(1, HUGEPAGE_SIZE_2M), Some(HUGEPAGE_SIZE_2M));
        assert_eq!(align_up(usize::MAX, 4096), None);
        assert_eq!(align_up(16, 3), None);
        assert_eq!(align_up_u64(1, IOVA_ALLOC_STRIDE), Some(IOVA_ALLOC_STRIDE));
        assert_eq!(align_up_u64(u64::MAX, 4096), None);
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
        region.touch_pages();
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
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            AlignedRegion::allocate_ring(0, HugepagePolicy::RegularOnly)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn iova_allocator_monotonic_2m_aligned_and_checked() {
        let alloc = IovaAllocator::new();
        assert_eq!(alloc.current(), IOVA_ALLOC_BASE);
        assert_eq!(alloc.stride(), IOVA_ALLOC_STRIDE);

        let a = alloc.alloc(4096).unwrap();
        assert_eq!(a, IOVA_ALLOC_BASE);
        let b = alloc.alloc(HUGEPAGE_SIZE_2M + 1).unwrap();
        assert_eq!(b, IOVA_ALLOC_BASE + IOVA_ALLOC_STRIDE);
        let c = alloc.alloc(4096).unwrap();
        assert_eq!(c, IOVA_ALLOC_BASE + 3 * IOVA_ALLOC_STRIDE);

        assert_eq!(
            alloc.alloc(0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let near_end = IovaAllocator::with_base_and_stride(
            u64::MAX - (IOVA_ALLOC_STRIDE - 1),
            IOVA_ALLOC_STRIDE,
        )
        .unwrap();
        assert_eq!(
            near_end.alloc(4096).unwrap_err().kind(),
            io::ErrorKind::OutOfMemory
        );
    }

    #[test]
    fn iova_allocator_rejects_bad_base_or_stride() {
        assert!(IovaAllocator::with_base_and_stride(0, IOVA_ALLOC_STRIDE).is_err());
        assert!(IovaAllocator::with_base_and_stride(0x1000, IOVA_ALLOC_STRIDE).is_err());
        assert!(IovaAllocator::with_base_and_stride(0x1000_0000, 1024).is_err());
        assert!(IovaAllocator::with_base_and_stride(0x1000_0000, 6000).is_err());
    }

    struct RecordingUnmapper {
        calls: Mutex<Vec<(u64, u64)>>,
    }

    impl DmaUnmapper for RecordingUnmapper {
        fn unmap_dma(&self, iova: u64, size: u64) {
            self.calls.lock().unwrap().push((iova, size));
        }
    }

    #[test]
    fn dma_region_unmaps_on_drop_and_checks_offsets() {
        let alloc = IovaAllocator::new();
        let region = AlignedRegion::allocate(8192, HugepagePolicy::RegularOnly).unwrap();
        let iova = alloc.alloc(region.mapped_len()).unwrap();
        let recorder = Arc::new(RecordingUnmapper {
            calls: Mutex::new(Vec::new()),
        });

        let dma = DmaRegion::with_unmapper(region, iova, recorder.clone());
        assert!(dma.is_iommu_mapped());
        assert_eq!(dma.iova(), IOVA_ALLOC_BASE);
        assert_eq!(dma.iova_at(0), Some(IOVA_ALLOC_BASE));
        assert_eq!(dma.iova_at(4096), Some(IOVA_ALLOC_BASE + 4096));
        assert_eq!(dma.iova_at(8191), Some(IOVA_ALLOC_BASE + 8191));
        assert_eq!(dma.iova_at(8192), None);
        assert!(recorder.calls.lock().unwrap().is_empty());

        drop(dma);
        assert_eq!(
            *recorder.calls.lock().unwrap(),
            vec![(IOVA_ALLOC_BASE, 8192)]
        );
    }

    #[test]
    fn dma_region_unmapped_helper_works_without_vfio() {
        let alloc = IovaAllocator::new();
        let mut dma =
            DmaRegion::allocate_ring_unmapped(4096, HugepagePolicy::RegularOnly, &alloc).unwrap();
        assert!(!dma.is_iommu_mapped());
        assert_eq!(dma.iova(), IOVA_ALLOC_BASE);
        assert_eq!(dma.mapped_len(), 4096);
        dma.as_mut_slice()[128] = 0x42;
        let aligned = dma.into_aligned_region();
        assert_eq!(aligned.as_slice()[128], 0x42);
    }
}
