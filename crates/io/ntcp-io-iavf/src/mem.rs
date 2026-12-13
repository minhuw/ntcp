//! Monotonic 2 MiB-strided [`IovaAllocator`] and RAII [`DmaRegion`] over
//! [`AlignedRegion`] for Intel IAVF VFIO-PCI.

pub use ntcp_io::mem::{
    AlignedRegion, HUGEPAGE_SIZE_2M, HugepagePolicy, PAGE_SIZE_4K, PageBacking, align_up,
    align_up_u64,
};
use std::{
    fmt, io,
    ops::{Deref, DerefMut},
    sync::{Arc, atomic::{AtomicU64, Ordering}},
};

pub const IOVA_ALLOC_BASE: u64 = 0x1000_0000;
pub const IOVA_ALLOC_STRIDE: u64 = HUGEPAGE_SIZE_2M as u64;

/// Lock-free monotonic IOVA allocator (2 MiB stride for IOMMU superpages).
#[derive(Debug)]
pub struct IovaAllocator {
    next_iova: AtomicU64,
    stride: u64,
}

impl Default for IovaAllocator {
    fn default() -> Self { Self::new() }
}

impl IovaAllocator {
    pub const fn new() -> Self {
        Self { next_iova: AtomicU64::new(IOVA_ALLOC_BASE), stride: IOVA_ALLOC_STRIDE }
    }

    pub fn with_base_and_stride(base: u64, stride: u64) -> io::Result<Self> {
        if stride < PAGE_SIZE_4K as u64 || !stride.is_power_of_two() || base == 0 || !base.is_multiple_of(stride) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid IOVA base or stride"));
        }
        Ok(Self { next_iova: AtomicU64::new(base), stride })
    }

    pub fn alloc(&self, size: usize) -> io::Result<u64> {
        if size == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "IOVA allocation size must be nonzero"));
        }
        let step = align_up_u64(size as u64, self.stride)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "IOVA allocation size overflow"))?;
        self.next_iova
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| cur.checked_add(step))
            .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "IOVA address space exhausted"))
    }

    #[inline] pub fn current(&self) -> u64 { self.next_iova.load(Ordering::Relaxed) }
    #[inline] pub const fn stride(&self) -> u64 { self.stride }
}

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

/// DMA-capable memory region pairing an [`AlignedRegion`] with its IOVA (or
/// pinned physical address) and optional RAII IOMMU unmap guard.
pub struct DmaRegion {
    // Field order is load-bearing: `mapping` drops before `region` so
    // `VFIO_IOMMU_UNMAP_DMA` completes while the backing `mmap` is live.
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
    pub fn from_parts(region: AlignedRegion, iova: u64) -> Self {
        Self { mapping: None, region, iova }
    }

    pub(crate) fn with_unmapper(region: AlignedRegion, iova: u64, unmapper: Arc<dyn DmaUnmapper>) -> Self {
        let size = region.mapped_len() as u64;
        Self { mapping: Some(DmaMappingGuard { unmapper, iova, size }), region, iova }
    }

    #[cfg(test)]
    pub fn allocate_unmapped(min_len: usize, policy: HugepagePolicy, allocator: &IovaAllocator) -> io::Result<Self> {
        let region = AlignedRegion::allocate(min_len, policy)?;
        let iova = allocator.alloc(region.mapped_len())?;
        Ok(Self::from_parts(region, iova))
    }

    #[cfg(test)]
    pub fn allocate_ring_unmapped(min_len: usize, policy: HugepagePolicy, allocator: &IovaAllocator) -> io::Result<Self> {
        let region = AlignedRegion::allocate_ring(min_len, policy)?;
        let iova = allocator.alloc(region.mapped_len())?;
        Ok(Self::from_parts(region, iova))
    }

    pub fn into_aligned_region(self) -> AlignedRegion {
        let Self { mapping, region, .. } = self;
        drop(mapping);
        region
    }

    #[inline] pub fn iova(&self) -> u64 { self.iova }
    #[inline] pub fn is_iommu_mapped(&self) -> bool { self.mapping.is_some() }
    #[inline] pub fn region(&self) -> &AlignedRegion { &self.region }
    #[inline] pub fn region_mut(&mut self) -> &mut AlignedRegion { &mut self.region }
    #[inline] pub fn vaddr(&self) -> u64 { self.region.addr() }

    #[inline]
    pub fn iova_at(&self, offset: usize) -> Option<u64> {
        (offset < self.region.mapped_len()).then(|| self.iova.checked_add(offset as u64))?
    }
}

impl Deref for DmaRegion {
    type Target = AlignedRegion;
    #[inline] fn deref(&self) -> &AlignedRegion { &self.region }
}

impl DerefMut for DmaRegion {
    #[inline] fn deref_mut(&mut self) -> &mut AlignedRegion { &mut self.region }
}

impl ntcp_io::slab::SlabMemory for DmaRegion {
    #[inline] fn as_mut_ptr(&self) -> *mut u8 { self.region.as_mut_ptr() }
    #[inline] fn len(&self) -> usize { self.region.len() }
    #[inline] fn dma_base(&self) -> u64 { self.iova }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct RecordingUnmapper(Mutex<Vec<(u64, u64)>>);
    impl DmaUnmapper for RecordingUnmapper {
        fn unmap_dma(&self, iova: u64, size: u64) { self.0.lock().unwrap().push((iova, size)); }
    }

    #[test]
    fn iova_allocator_and_dma_region_lifecycle() {
        let alloc = IovaAllocator::new();
        assert_eq!((alloc.current(), alloc.stride()), (IOVA_ALLOC_BASE, IOVA_ALLOC_STRIDE));
        assert_eq!(alloc.alloc(4096).unwrap(), IOVA_ALLOC_BASE);
        assert_eq!(alloc.alloc(HUGEPAGE_SIZE_2M + 1).unwrap(), IOVA_ALLOC_BASE + IOVA_ALLOC_STRIDE);
        assert_eq!(alloc.alloc(4096).unwrap(), IOVA_ALLOC_BASE + 3 * IOVA_ALLOC_STRIDE);
        assert_eq!(alloc.alloc(0).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let near_end = IovaAllocator::with_base_and_stride(u64::MAX - (IOVA_ALLOC_STRIDE - 1), IOVA_ALLOC_STRIDE).unwrap();
        assert_eq!(near_end.alloc(4096).unwrap_err().kind(), io::ErrorKind::OutOfMemory);
        for (b, s) in [(0, IOVA_ALLOC_STRIDE), (0x1000, IOVA_ALLOC_STRIDE), (0x1000_0000, 1024), (0x1000_0000, 6000)] {
            assert!(IovaAllocator::with_base_and_stride(b, s).is_err());
        }

        let alloc2 = IovaAllocator::new();
        let region = AlignedRegion::allocate(8192, HugepagePolicy::RegularOnly).unwrap();
        let iova = alloc2.alloc(region.mapped_len()).unwrap();
        let rec = Arc::new(RecordingUnmapper(Mutex::new(Vec::new())));
        let dma = DmaRegion::with_unmapper(region, iova, rec.clone());
        assert!(dma.is_iommu_mapped() && rec.0.lock().unwrap().is_empty());
        assert_eq!((dma.iova(), dma.iova_at(0), dma.iova_at(4096), dma.iova_at(8191), dma.iova_at(8192)), (IOVA_ALLOC_BASE, Some(IOVA_ALLOC_BASE), Some(IOVA_ALLOC_BASE + 4096), Some(IOVA_ALLOC_BASE + 8191), None));
        drop(dma);
        assert_eq!(*rec.0.lock().unwrap(), vec![(IOVA_ALLOC_BASE, 8192)]);

        let mut unmapped = DmaRegion::allocate_ring_unmapped(4096, HugepagePolicy::RegularOnly, &IovaAllocator::new()).unwrap();
        assert_eq!((unmapped.is_iommu_mapped(), unmapped.iova(), unmapped.mapped_len()), (false, IOVA_ALLOC_BASE, 4096));
        unmapped.as_mut_slice()[128] = 0x42;
        assert_eq!(unmapped.into_aligned_region().as_slice()[128], 0x42);
    }
}
