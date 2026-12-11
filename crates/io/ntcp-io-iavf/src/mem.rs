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

pub use ntcp_io::mem::{
    AlignedRegion, HUGEPAGE_SIZE_2M, HugepagePolicy, PAGE_SIZE_4K, PageBacking, align_up,
    align_up_u64,
};
use std::{
    fmt, io,
    ops::{Deref, DerefMut},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Default base IOVA for [`IovaAllocator`] (256 MiB, 2 MiB-aligned and well
/// above reserved low-memory regions).
pub const IOVA_ALLOC_BASE: u64 = 0x1000_0000;

/// Default alignment stride for [`IovaAllocator`] (2 MiB for IOMMU superpages).
pub const IOVA_ALLOC_STRIDE: u64 = HUGEPAGE_SIZE_2M as u64;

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
    #[cfg(test)]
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
    #[cfg(test)]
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
    pub fn vaddr(&self) -> u64 {
        self.region.addr()
    }
}

impl Deref for DmaRegion {
    type Target = AlignedRegion;

    #[inline]
    fn deref(&self) -> &AlignedRegion {
        &self.region
    }
}

impl ntcp_io::slab::SlabMemory for DmaRegion {
    #[inline]
    fn as_mut_ptr(&self) -> *mut u8 {
        self.region.as_mut_ptr()
    }

    #[inline]
    fn len(&self) -> usize {
        self.region.len()
    }

    #[inline]
    fn dma_base(&self) -> u64 {
        self.iova
    }
}

impl DerefMut for DmaRegion {
    #[inline]
    fn deref_mut(&mut self) -> &mut AlignedRegion {
        &mut self.region
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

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
