//! Pure-Rust Linux VFIO-PCI container, group, device, BAR0 MMIO, and DMA
//! mapping wrapper using `libc::ioctl` directly (`<linux/vfio.h>` ABI).
//!
//! Supports `VFIO_TYPE1v2_IOMMU` (default) and opt-in `VFIO_NOIOMMU_IOMMU`
//! (with `mlock` + `/proc/self/pagemap` contiguity verification). Enforces
//! RAII teardown order: BAR0 `munmap` -> device fd close (quiesces Bus Master)
//! -> remaining DMA unmaps -> group unset/close -> container close.

use crate::{
    mem::{AlignedRegion, DmaRegion, DmaUnmapper, HugepagePolicy, IovaAllocator, PAGE_SIZE_4K},
    regs::{BarAccess, MIN_BAR0_CORE_SIZE, MmioBar},
    sysfs::{IommuGroup, ResolvedVfDevice, resolve_vf_device},
};
use ntcp_io::lock_unpoisoned;
use std::{
    ffi::CString,
    fmt,
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::{fd::{AsRawFd, FromRawFd, OwnedFd}, unix::fs::FileExt},
    path::Path,
    ptr::{self, NonNull},
    sync::{Arc, Mutex},
};

// Linux <linux/vfio.h> ABI Constants
pub const VFIO_API_VERSION: i32 = 0;
pub const VFIO_TYPE1V2_IOMMU: u64 = 3;
pub const VFIO_NOIOMMU_IOMMU: u64 = 8;
pub const VFIO_TYPE: u32 = b';' as u32;
pub const VFIO_BASE: u32 = 100;

#[inline]
const fn vfio_io(nr: u32) -> libc::Ioctl {
    ((VFIO_TYPE << 8) | (VFIO_BASE + nr)) as libc::Ioctl
}

pub const VFIO_GET_API_VERSION: libc::Ioctl = vfio_io(0);
pub const VFIO_CHECK_EXTENSION: libc::Ioctl = vfio_io(1);
pub const VFIO_SET_IOMMU: libc::Ioctl = vfio_io(2);
pub const VFIO_GROUP_GET_STATUS: libc::Ioctl = vfio_io(3);
pub const VFIO_GROUP_SET_CONTAINER: libc::Ioctl = vfio_io(4);
pub const VFIO_GROUP_UNSET_CONTAINER: libc::Ioctl = vfio_io(5);
pub const VFIO_GROUP_GET_DEVICE_FD: libc::Ioctl = vfio_io(6);
pub const VFIO_DEVICE_GET_INFO: libc::Ioctl = vfio_io(7);
pub const VFIO_DEVICE_GET_REGION_INFO: libc::Ioctl = vfio_io(8);
pub const VFIO_DEVICE_RESET: libc::Ioctl = vfio_io(11);
pub const VFIO_IOMMU_GET_INFO: libc::Ioctl = vfio_io(12);
pub const VFIO_IOMMU_MAP_DMA: libc::Ioctl = vfio_io(13);
pub const VFIO_IOMMU_UNMAP_DMA: libc::Ioctl = vfio_io(14);

pub const VFIO_GROUP_FLAGS_VIABLE: u32 = 1 << 0;
pub const VFIO_DEVICE_FLAGS_RESET: u32 = 1 << 0;
pub const VFIO_DEVICE_FLAGS_PCI: u32 = 1 << 1;
pub const VFIO_REGION_INFO_FLAG_READ: u32 = 1 << 0;
pub const VFIO_REGION_INFO_FLAG_WRITE: u32 = 1 << 1;
pub const VFIO_REGION_INFO_FLAG_MMAP: u32 = 1 << 2;
pub const VFIO_PCI_BAR0_REGION_INDEX: u32 = 0;
pub const VFIO_PCI_CONFIG_REGION_INDEX: u32 = 7;
pub const VFIO_DMA_MAP_FLAG_READ: u32 = 1 << 0;
pub const VFIO_DMA_MAP_FLAG_WRITE: u32 = 1 << 1;

pub const PCI_COMMAND_OFFSET: u64 = 0x04;
pub const PCI_COMMAND_MEMORY: u16 = 1 << 1;
pub const PCI_COMMAND_MASTER: u16 = 1 << 2;
pub const PCI_COMMAND_MEMORY_AND_MASTER: u16 = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;

const PAGEMAP_PRESENT_BIT: u64 = 1 << 63;
const PAGEMAP_PFN_MASK: u64 = (1u64 << 55) - 1;

macro_rules! vfio_abi_structs {
    ($($name:ident { $($field:ident : $ty:ty),* $(,)? })*) => {$(
        #[repr(C)]
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct $name { $(pub $field: $ty,)* }
    )*};
}

vfio_abi_structs! {
    VfioGroupStatus { argsz: u32, flags: u32 }
    VfioDeviceInfo { argsz: u32, flags: u32, num_regions: u32, num_irqs: u32, cap_offset: u32, pad: u32 }
    VfioRegionInfo { argsz: u32, flags: u32, index: u32, cap_offset: u32, size: u64, offset: u64 }
    VfioIommuType1Info { argsz: u32, flags: u32, iova_pgsizes: u64, cap_offset: u32, pad: u32 }
    VfioIommuType1DmaMap { argsz: u32, flags: u32, vaddr: u64, iova: u64, size: u64 }
    VfioIommuType1DmaUnmap { argsz: u32, flags: u32, iova: u64, size: u64 }
}

// --- Ioctl Helpers ---

#[inline]
fn ioctl_res(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc) }
}

unsafe fn ioctl_noarg(fd: i32, req: libc::Ioctl) -> io::Result<libc::c_int> {
    ioctl_res(unsafe { libc::ioctl(fd, req) })
}

unsafe fn ioctl_ulong(fd: i32, req: libc::Ioctl, arg: u64) -> io::Result<libc::c_int> {
    ioctl_res(unsafe { libc::ioctl(fd, req, arg as libc::c_ulong) })
}

unsafe fn ioctl_ptr<T>(fd: i32, req: libc::Ioctl, arg: *const T) -> io::Result<libc::c_int> {
    ioctl_res(unsafe { libc::ioctl(fd, req, arg) })
}

unsafe fn ioctl_mut<T>(fd: i32, req: libc::Ioctl, arg: *mut T) -> io::Result<libc::c_int> {
    ioctl_res(unsafe { libc::ioctl(fd, req, arg) })
}

// --- IOMMU Mode, Container, BAR0, and Device ---

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfioIommuMode {
    Type1V2,
    NoIommu,
}

impl VfioIommuMode {
    #[inline]
    const fn extension_id(self) -> u64 {
        match self { Self::Type1V2 => VFIO_TYPE1V2_IOMMU, Self::NoIommu => VFIO_NOIOMMU_IOMMU }
    }
}

struct VfioContainer {
    fd: OwnedFd,
    mode: VfioIommuMode,
    mappings: Mutex<Vec<(u64, u64)>>,
}

impl VfioContainer {
    fn new(fd: OwnedFd, mode: VfioIommuMode) -> Self {
        Self { fd, mode, mappings: Mutex::new(Vec::new()) }
    }

    #[inline]
    fn raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    fn dma_map(&self, vaddr: u64, iova: u64, size: u64) -> io::Result<()> {
        if self.mode != VfioIommuMode::Type1V2 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "VFIO_IOMMU_MAP_DMA unavailable in noiommu mode"));
        }
        validate_dma_range(vaddr, iova, size)?;
        let mut mappings = lock_unpoisoned(&self.mappings);
        let map = VfioIommuType1DmaMap {
            argsz: size_of::<VfioIommuType1DmaMap>() as u32,
            flags: VFIO_DMA_MAP_FLAG_READ | VFIO_DMA_MAP_FLAG_WRITE,
            vaddr, iova, size,
        };
        unsafe { ioctl_ptr(self.raw_fd(), VFIO_IOMMU_MAP_DMA, &map)? };
        mappings.push((iova, size));
        Ok(())
    }

    fn dma_unmap(&self, iova: u64, size: u64) -> io::Result<()> {
        if self.mode != VfioIommuMode::Type1V2 {
            return Ok(());
        }
        let pg = PAGE_SIZE_4K as u64;
        if size == 0 || !iova.is_multiple_of(pg) || !size.is_multiple_of(pg) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "DMA unmap IOVA/size must be nonzero and 4 KiB-aligned"));
        }
        let mut mappings = lock_unpoisoned(&self.mappings);
        let unmapped = self.unmap_ioctl_raw(iova, size)?;
        if let Some(pos) = mappings.iter().position(|&r| r == (iova, size)) {
            mappings.swap_remove(pos);
        }
        if unmapped != size {
            return Err(io::Error::other(format!("VFIO_IOMMU_UNMAP_DMA unmapped {unmapped} bytes instead of {size}")));
        }
        Ok(())
    }

    fn unmap_ioctl_raw(&self, iova: u64, size: u64) -> io::Result<u64> {
        let mut unmap = VfioIommuType1DmaUnmap {
            argsz: size_of::<VfioIommuType1DmaUnmap>() as u32, flags: 0, iova, size,
        };
        unsafe { ioctl_mut(self.raw_fd(), VFIO_IOMMU_UNMAP_DMA, &mut unmap)? };
        Ok(unmap.size)
    }

    fn unmap_all_remaining(&self) {
        if self.mode != VfioIommuMode::Type1V2 {
            return;
        }
        let mut mappings = lock_unpoisoned(&self.mappings);
        while let Some((iova, size)) = mappings.pop() {
            let _ = self.unmap_ioctl_raw(iova, size);
        }
    }
}

impl DmaUnmapper for VfioContainer {
    fn unmap_dma(&self, iova: u64, size: u64) {
        if self.mode != VfioIommuMode::Type1V2 {
            return;
        }
        let mut mappings = lock_unpoisoned(&self.mappings);
        if let Some(pos) = mappings.iter().position(|&r| r == (iova, size)) {
            mappings.swap_remove(pos);
            let _ = self.unmap_ioctl_raw(iova, size);
        }
    }
}

/// RAII wrapper owning an `mmap`ped VFIO-PCI BAR0 MMIO aperture.
pub struct VfioBar0 {
    mmio: MmioBar,
}

impl fmt::Debug for VfioBar0 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VfioBar0").field("mmio", &self.mmio).finish()
    }
}

impl VfioBar0 {
    fn map(device_fd: &OwnedFd, region: &VfioRegionInfo) -> io::Result<Self> {
        let req_flags = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE | VFIO_REGION_INFO_FLAG_MMAP;
        if (region.flags & req_flags) != req_flags {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("VFIO BAR0 flags {:#x} missing READ|WRITE|MMAP", region.flags)));
        }
        if region.size < MIN_BAR0_CORE_SIZE as u64 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("VFIO BAR0 size {:#x} < {MIN_BAR0_CORE_SIZE:#x}", region.size)));
        }
        let map_len = usize::try_from(region.size).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "BAR0 size overflow"))?;
        let map_off = libc::off_t::try_from(region.offset).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "BAR0 offset overflow"))?;
        let raw = unsafe {
            libc::mmap(ptr::null_mut(), map_len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, device_fd.as_raw_fd(), map_off)
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = NonNull::new(raw.cast::<u8>()).ok_or_else(|| io::Error::other("VFIO BAR0 mmap returned null"))?;
        Ok(Self { mmio: unsafe { MmioBar::from_raw_parts(ptr, map_len) } })
    }

    #[inline] pub fn as_mmio(&self) -> &MmioBar { &self.mmio }
    #[inline] pub fn reg_ptr(&self, offset: usize) -> Option<NonNull<u32>> { self.mmio.reg_ptr(offset) }
}

impl BarAccess for VfioBar0 {
    #[inline] fn len(&self) -> usize { self.mmio.len() }
    #[inline] fn read32(&self, offset: usize) -> u32 { self.mmio.read32(offset) }
    #[inline] fn write32(&self, offset: usize, value: u32) { self.mmio.write32(offset, value) }
}

impl Drop for VfioBar0 {
    fn drop(&mut self) {
        let rc = unsafe { libc::munmap(self.mmio.as_ptr().cast(), self.mmio.len()) };
        debug_assert_eq!(rc, 0, "munmap failed on VfioBar0");
    }
}

/// Pure-Rust RAII handle to a Linux VFIO-PCI Intel IAVF SR-IOV VF.
pub struct VfioDevice {
    resolved: ResolvedVfDevice,
    iommu_mode: VfioIommuMode,
    iova_allocator: IovaAllocator,
    device_flags: u32,
    config_region: VfioRegionInfo,
    // Teardown order enforced in `Drop`: BAR0 -> device_fd -> DMA unmaps -> group_fd -> container.
    bar0: Option<VfioBar0>,
    device_fd: Option<OwnedFd>,
    group_fd: Option<OwnedFd>,
    container: Arc<VfioContainer>,
}

impl fmt::Debug for VfioDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VfioDevice")
            .field("resolved", &self.resolved)
            .field("iommu_mode", &self.iommu_mode)
            .field("device_flags", &format_args!("{:#x}", self.device_flags))
            .field("bar0", &self.bar0)
            .finish()
    }
}

impl VfioDevice {
    pub fn open(bdf: &str, allow_noiommu: bool) -> io::Result<Self> {
        let mut resolved = resolve_vf_device(bdf, allow_noiommu)?;
        let container_fd = open_rw_cloexec(Path::new("/dev/vfio/vfio"))?;
        let api = unsafe { ioctl_noarg(container_fd.as_raw_fd(), VFIO_GET_API_VERSION)? };
        if api != VFIO_API_VERSION {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("unsupported VFIO API version {api}")));
        }

        let (group_fd, iommu_mode) = open_vfio_group(&mut resolved.iommu_group, allow_noiommu)?;
        let ext_id = iommu_mode.extension_id();
        if unsafe { ioctl_ulong(container_fd.as_raw_fd(), VFIO_CHECK_EXTENSION, ext_id)? } == 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("VFIO container lacks {iommu_mode:?} (ext={ext_id})")));
        }

        let mut group_status = VfioGroupStatus { argsz: size_of::<VfioGroupStatus>() as u32, flags: 0 };
        unsafe { ioctl_mut(group_fd.as_raw_fd(), VFIO_GROUP_GET_STATUS, &mut group_status)? };
        if (group_status.flags & VFIO_GROUP_FLAGS_VIABLE) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("VFIO group {} not viable (bind all devices in group to vfio-pci)", resolved.iommu_group.group_id()),
            ));
        }

        let container_raw = container_fd.as_raw_fd();
        unsafe { ioctl_ptr(group_fd.as_raw_fd(), VFIO_GROUP_SET_CONTAINER, &container_raw)? };
        unsafe { ioctl_ulong(container_fd.as_raw_fd(), VFIO_SET_IOMMU, ext_id)? };

        let c_bdf = CString::new(resolved.pci_addr.as_str()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PCI BDF contains NUL"))?;
        let raw_dev_fd = unsafe { ioctl_ptr(group_fd.as_raw_fd(), VFIO_GROUP_GET_DEVICE_FD, c_bdf.as_ptr())? };
        let device_fd = unsafe { OwnedFd::from_raw_fd(raw_dev_fd) };
        set_cloexec(&device_fd)?;

        let mut dev_info = VfioDeviceInfo { argsz: size_of::<VfioDeviceInfo>() as u32, ..Default::default() };
        unsafe { ioctl_mut(device_fd.as_raw_fd(), VFIO_DEVICE_GET_INFO, &mut dev_info)? };
        if (dev_info.flags & VFIO_DEVICE_FLAGS_PCI) == 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("VFIO device {} is not vfio-pci", resolved.pci_addr)));
        }

        let config_region = get_region_info(&device_fd, VFIO_PCI_CONFIG_REGION_INDEX)?;
        let cfg_req = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
        if (config_region.flags & cfg_req) != cfg_req || config_region.size < 0x40 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("VFIO PCI config region unavailable for {}", resolved.pci_addr)));
        }
        enable_pci_bus_master_and_mem(&device_fd, &config_region)?;

        let bar0 = VfioBar0::map(&device_fd, &get_region_info(&device_fd, VFIO_PCI_BAR0_REGION_INDEX)?)?;
        Ok(Self {
            resolved,
            iommu_mode,
            iova_allocator: IovaAllocator::new(),
            device_flags: dev_info.flags,
            config_region,
            bar0: Some(bar0),
            device_fd: Some(device_fd),
            group_fd: Some(group_fd),
            container: Arc::new(VfioContainer::new(container_fd, iommu_mode)),
        })
    }

    #[inline] pub fn bar0(&self) -> &VfioBar0 { self.bar0.as_ref().expect("VfioBar0 live until Drop") }
    #[inline] pub fn device_info(&self) -> &ResolvedVfDevice { &self.resolved }
    #[inline] pub const fn iommu_mode(&self) -> VfioIommuMode { self.iommu_mode }
    #[inline] pub fn iova_allocator(&self) -> &IovaAllocator { &self.iova_allocator }
    #[inline] fn dev_fd(&self) -> &OwnedFd { self.device_fd.as_ref().expect("device_fd live until Drop") }

    pub fn query_iommu_info(&self) -> io::Result<VfioIommuType1Info> {
        if self.iommu_mode != VfioIommuMode::Type1V2 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "VFIO_IOMMU_GET_INFO requires Type1v2 IOMMU"));
        }
        let mut info = VfioIommuType1Info { argsz: size_of::<VfioIommuType1Info>() as u32, ..Default::default() };
        unsafe { ioctl_mut(self.container.raw_fd(), VFIO_IOMMU_GET_INFO, &mut info)? };
        Ok(info)
    }

    pub fn reset(&self) -> io::Result<()> {
        if (self.device_flags & VFIO_DEVICE_FLAGS_RESET) == 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("VFIO device {} lacks RESET", self.resolved.pci_addr)));
        }
        let dev_fd = self.dev_fd();
        unsafe { ioctl_noarg(dev_fd.as_raw_fd(), VFIO_DEVICE_RESET)? };
        enable_pci_bus_master_and_mem(dev_fd, &self.config_region)
    }

    pub fn read_pci_config_u16(&self, offset: u64) -> io::Result<u16> {
        read_pci_config_u16_raw(self.dev_fd(), &self.config_region, offset)
    }

    pub fn write_pci_config_u16(&self, offset: u64, value: u16) -> io::Result<()> {
        write_pci_config_u16_raw(self.dev_fd(), &self.config_region, offset, value)
    }

    pub fn dma_map(&self, vaddr: u64, iova: u64, size: u64) -> io::Result<()> {
        self.container.dma_map(vaddr, iova, size)
    }

    pub fn dma_unmap(&self, iova: u64, size: u64) -> io::Result<()> {
        self.container.dma_unmap(iova, size)
    }

    pub fn map_region(&self, mut region: AlignedRegion) -> io::Result<DmaRegion> {
        match self.iommu_mode {
            VfioIommuMode::Type1V2 => {
                let len = region.mapped_len();
                let iova = self.iova_allocator.alloc(len)?;
                self.container.dma_map(region.addr(), iova, len as u64)?;
                Ok(DmaRegion::with_unmapper(region, iova, self.container.clone()))
            }
            VfioIommuMode::NoIommu => {
                region.touch_pages();
                region.try_mlock().map_err(|e| io::Error::new(e.kind(), format!("VFIO noiommu requires mlock(): {e}")))?;
                let phys = resolve_contiguous_physical_addr(region.as_ptr() as usize, region.mapped_len())?;
                Ok(DmaRegion::from_parts(region, phys))
            }
        }
    }

    pub fn alloc_dma_region(&self, min_len: usize, policy: HugepagePolicy) -> io::Result<DmaRegion> {
        self.map_region(AlignedRegion::allocate(min_len, policy)?)
    }

    pub fn alloc_dma_ring(&self, min_len: usize, policy: HugepagePolicy) -> io::Result<DmaRegion> {
        let region = if ring_needs_hugepage_backing(self.iommu_mode, min_len) {
            AlignedRegion::allocate(min_len, policy)?
        } else {
            AlignedRegion::allocate_ring(min_len, policy)?
        };
        self.map_region(region)
    }
}

impl BarAccess for VfioDevice {
    #[inline] fn len(&self) -> usize { self.bar0().len() }
    #[inline] fn read32(&self, offset: usize) -> u32 { self.bar0().read32(offset) }
    #[inline] fn write32(&self, offset: usize, value: u32) { self.bar0().write32(offset, value) }
}

impl Drop for VfioDevice {
    fn drop(&mut self) {
        drop(self.bar0.take());
        drop(self.device_fd.take());
        self.container.unmap_all_remaining();
        if let Some(group_fd) = self.group_fd.take() {
            let _ = unsafe { libc::ioctl(group_fd.as_raw_fd(), VFIO_GROUP_UNSET_CONTAINER) };
            drop(group_fd);
        }
    }
}

#[inline]
const fn ring_needs_hugepage_backing(mode: VfioIommuMode, min_len: usize) -> bool {
    matches!(mode, VfioIommuMode::NoIommu) && min_len > PAGE_SIZE_4K
}

// --- Internal Helpers & `/proc/self/pagemap` Resolver ---

fn open_rw_cloexec(path: &Path) -> io::Result<OwnedFd> {
    Ok(OwnedFd::from(OpenOptions::new().read(true).write(true).open(path)?))
}

fn set_cloexec(fd: &OwnedFd) -> io::Result<()> {
    let flags = ioctl_res(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) })?;
    ioctl_res(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) })?;
    Ok(())
}

fn open_vfio_group(group: &mut IommuGroup, allow_noiommu: bool) -> io::Result<(OwnedFd, VfioIommuMode)> {
    match *group {
        IommuGroup::Standard(id) => match open_rw_cloexec(&IommuGroup::Standard(id).dev_vfio_path()) {
            Ok(fd) => Ok((fd, VfioIommuMode::Type1V2)),
            Err(err) if err.kind() == io::ErrorKind::NotFound && allow_noiommu => {
                let fd = open_rw_cloexec(&IommuGroup::NoIommu(id).dev_vfio_path())?;
                *group = IommuGroup::NoIommu(id);
                Ok((fd, VfioIommuMode::NoIommu))
            }
            Err(err) => Err(err),
        },
        IommuGroup::NoIommu(id) => {
            if !allow_noiommu {
                return Err(io::Error::new(io::ErrorKind::Unsupported, format!("VFIO noiommu group {id} requires allow_noiommu = true")));
            }
            Ok((open_rw_cloexec(&IommuGroup::NoIommu(id).dev_vfio_path())?, VfioIommuMode::NoIommu))
        }
    }
}

fn get_region_info(device_fd: &OwnedFd, index: u32) -> io::Result<VfioRegionInfo> {
    let mut info = VfioRegionInfo { argsz: size_of::<VfioRegionInfo>() as u32, index, ..Default::default() };
    unsafe { ioctl_mut(device_fd.as_raw_fd(), VFIO_DEVICE_GET_REGION_INFO, &mut info)? };
    Ok(info)
}

fn pci_config_file_off(region: &VfioRegionInfo, offset: u64) -> io::Result<libc::off_t> {
    let end = offset.checked_add(2).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "PCI config offset overflow"))?;
    if end > region.size {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("PCI config offset {offset:#x} exceeds region size {:#x}", region.size)));
    }
    region.offset.checked_add(offset)
        .and_then(|v| libc::off_t::try_from(v).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "PCI config off_t overflow"))
}

fn read_pci_config_u16_raw(fd: &OwnedFd, region: &VfioRegionInfo, offset: u64) -> io::Result<u16> {
    let file_off = pci_config_file_off(region, offset)?;
    let mut buf = [0u8; 2];
    loop {
        let n = unsafe { libc::pread(fd.as_raw_fd(), buf.as_mut_ptr().cast(), 2, file_off) };
        if n == 2 { return Ok(u16::from_le_bytes(buf)); }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted { continue; }
            return Err(err);
        }
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("short pread ({n}/2) from PCI config")));
    }
}

fn write_pci_config_u16_raw(fd: &OwnedFd, region: &VfioRegionInfo, offset: u64, value: u16) -> io::Result<()> {
    let file_off = pci_config_file_off(region, offset)?;
    let buf = value.to_le_bytes();
    loop {
        let n = unsafe { libc::pwrite(fd.as_raw_fd(), buf.as_ptr().cast(), 2, file_off) };
        if n == 2 { return Ok(()); }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted { continue; }
            return Err(err);
        }
        return Err(io::Error::new(io::ErrorKind::WriteZero, format!("short pwrite ({n}/2) to PCI config")));
    }
}

fn enable_pci_bus_master_and_mem(fd: &OwnedFd, region: &VfioRegionInfo) -> io::Result<()> {
    let cmd = read_pci_config_u16_raw(fd, region, PCI_COMMAND_OFFSET)?;
    if (cmd & PCI_COMMAND_MEMORY_AND_MASTER) != PCI_COMMAND_MEMORY_AND_MASTER {
        write_pci_config_u16_raw(fd, region, PCI_COMMAND_OFFSET, cmd | PCI_COMMAND_MEMORY_AND_MASTER)?;
    }
    Ok(())
}

fn validate_dma_range(vaddr: u64, iova: u64, size: u64) -> io::Result<()> {
    let pg = PAGE_SIZE_4K as u64;
    if size == 0 || !vaddr.is_multiple_of(pg) || !iova.is_multiple_of(pg) || !size.is_multiple_of(pg)
        || vaddr.checked_add(size).is_none() || iova.checked_add(size).is_none()
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid DMA range vaddr={vaddr:#x} iova={iova:#x} size={size:#x}")));
    }
    Ok(())
}

pub fn parse_pagemap_pfn(entry: u64) -> io::Result<u64> {
    if (entry & PAGEMAP_PRESENT_BIT) == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "pagemap page not resident in RAM"));
    }
    let pfn = entry & PAGEMAP_PFN_MASK;
    if pfn == 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "pagemap PFN 0 (CAP_SYS_ADMIN required for noiommu)"));
    }
    Ok(pfn)
}

pub fn resolve_contiguous_pagemap_entries(entries: &[u64]) -> io::Result<u64> {
    let (&first, rest) = entries.split_first().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty pagemap slice"))?;
    let base_pfn = parse_pagemap_pfn(first)?;
    for (idx, &entry) in rest.iter().enumerate() {
        let pfn = parse_pagemap_pfn(entry)?;
        let expected = base_pfn.checked_add((idx + 1) as u64).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "PFN overflow"))?;
        if pfn != expected {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("VFIO noiommu buffer non-contiguous at page {} (got {pfn:#x}, expected {expected:#x})", idx + 1)));
        }
    }
    base_pfn.checked_mul(PAGE_SIZE_4K as u64).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "physical address overflow"))
}

pub fn resolve_contiguous_physical_addr(vaddr: usize, len: usize) -> io::Result<u64> {
    if len == 0 || !vaddr.is_multiple_of(PAGE_SIZE_4K) || !len.is_multiple_of(PAGE_SIZE_4K) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "pagemap lookup requires nonzero 4 KiB-aligned vaddr and len"));
    }
    let file_off = ((vaddr / PAGE_SIZE_4K) as u64).checked_mul(8)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pagemap offset overflow"))?;
    let mut raw = vec![0u8; (len / PAGE_SIZE_4K) * 8];
    File::open("/proc/self/pagemap")?.read_exact_at(&mut raw, file_off)?;
    let entries: Vec<u64> = raw.as_chunks::<8>().0.iter().map(|&c| u64::from_ne_bytes(c)).collect();
    resolve_contiguous_pagemap_entries(&entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn vfio_abi_ioctls_structs_dma_pagemap_and_noiommu_policy() {
        for (actual, expect) in [
            (VFIO_GET_API_VERSION, 0x3b64), (VFIO_CHECK_EXTENSION, 0x3b65), (VFIO_SET_IOMMU, 0x3b66),
            (VFIO_GROUP_GET_STATUS, 0x3b67), (VFIO_GROUP_SET_CONTAINER, 0x3b68), (VFIO_GROUP_UNSET_CONTAINER, 0x3b69),
            (VFIO_GROUP_GET_DEVICE_FD, 0x3b6a), (VFIO_DEVICE_GET_INFO, 0x3b6b), (VFIO_DEVICE_GET_REGION_INFO, 0x3b6c),
            (VFIO_DEVICE_RESET, 0x3b6f), (VFIO_IOMMU_GET_INFO, 0x3b70), (VFIO_IOMMU_MAP_DMA, 0x3b71), (VFIO_IOMMU_UNMAP_DMA, 0x3b72),
        ] {
            assert_eq!(actual, expect);
        }
        assert_eq!((VFIO_API_VERSION, VFIO_TYPE1V2_IOMMU, VFIO_NOIOMMU_IOMMU, VFIO_PCI_BAR0_REGION_INDEX, VFIO_PCI_CONFIG_REGION_INDEX), (0, 3, 8, 0, 7));
        assert_eq!((VFIO_GROUP_FLAGS_VIABLE, VFIO_REGION_INFO_FLAG_READ, VFIO_REGION_INFO_FLAG_WRITE, VFIO_REGION_INFO_FLAG_MMAP, VFIO_DMA_MAP_FLAG_READ, VFIO_DMA_MAP_FLAG_WRITE, PCI_COMMAND_OFFSET, PCI_COMMAND_MEMORY_AND_MASTER), (1, 1, 2, 4, 1, 2, 0x04, 0x06));

        assert_eq!((size_of::<VfioGroupStatus>(), size_of::<VfioDeviceInfo>(), size_of::<VfioRegionInfo>(), size_of::<VfioIommuType1Info>(), size_of::<VfioIommuType1DmaMap>(), size_of::<VfioIommuType1DmaUnmap>()), (8, 24, 32, 24, 32, 24));
        assert_eq!((offset_of!(VfioRegionInfo, argsz), offset_of!(VfioRegionInfo, flags), offset_of!(VfioRegionInfo, index), offset_of!(VfioRegionInfo, cap_offset), offset_of!(VfioRegionInfo, size), offset_of!(VfioRegionInfo, offset)), (0, 4, 8, 12, 16, 24));
        assert_eq!((offset_of!(VfioIommuType1DmaMap, argsz), offset_of!(VfioIommuType1DmaMap, flags), offset_of!(VfioIommuType1DmaMap, vaddr), offset_of!(VfioIommuType1DmaMap, iova), offset_of!(VfioIommuType1DmaMap, size)), (0, 4, 8, 16, 24));
        assert_eq!((offset_of!(VfioIommuType1DmaUnmap, argsz), offset_of!(VfioIommuType1DmaUnmap, flags), offset_of!(VfioIommuType1DmaUnmap, iova), offset_of!(VfioIommuType1DmaUnmap, size)), (0, 4, 8, 16));

        assert!(validate_dma_range(0x1000, 0x1000_0000, 0x2000).is_ok());
        for (v, i, s) in [(0x1000, 0x1000_0000, 0), (0x1001, 0x1000_0000, 0x1000), (0x1000, 0x1000_0001, 0x1000), (0x1000, 0x1000_0000, 0x1800), (u64::MAX - 0xfff, 0x1000, 0x2000)] {
            assert!(validate_dma_range(v, i, s).is_err());
        }

        assert_eq!(parse_pagemap_pfn(0x1234).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(parse_pagemap_pfn(PAGEMAP_PRESENT_BIT).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let (e0, e1, e2, e_gap) = (PAGEMAP_PRESENT_BIT | 0x1_0000, PAGEMAP_PRESENT_BIT | 0x1_0001, PAGEMAP_PRESENT_BIT | 0x1_0002, PAGEMAP_PRESENT_BIT | 0x1_0005);
        assert_eq!((parse_pagemap_pfn(e0).unwrap(), resolve_contiguous_pagemap_entries(&[e0]).unwrap(), resolve_contiguous_pagemap_entries(&[e0, e1, e2]).unwrap()), (0x1_0000, 0x1_0000 * PAGE_SIZE_4K as u64, 0x1_0000 * PAGE_SIZE_4K as u64));
        assert_eq!(resolve_contiguous_pagemap_entries(&[e0, e_gap]).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(VfioDevice::open("not-a-bdf", false).unwrap_err().kind(), io::ErrorKind::InvalidInput);

        for (mode, len, expect) in [
            (VfioIommuMode::Type1V2, 4096, false), (VfioIommuMode::Type1V2, 32 * 1024, false),
            (VfioIommuMode::NoIommu, 4096, false), (VfioIommuMode::NoIommu, 16 * 1024, true), (VfioIommuMode::NoIommu, 32 * 1024, true),
        ] {
            assert_eq!(ring_needs_hugepage_backing(mode, len), expect);
        }
    }
}
