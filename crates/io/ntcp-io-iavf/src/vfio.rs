//! Pure-Rust Linux VFIO-PCI container, group, device, BAR0 MMIO, and DMA
//! mapping wrapper using `libc::ioctl` directly (zero C code, zero external C
//! libraries).
//!
//! ABI constants and `#[repr(C)]` structures match `/usr/include/linux/vfio.h`.
//!
//! Supported IOMMU modes:
//! - [`VfioIommuMode::Type1V2`] (default): standard `VFIO_TYPE1v2_IOMMU` with
//!   explicit `VFIO_IOMMU_MAP_DMA` / `VFIO_IOMMU_UNMAP_DMA` IOVA translation.
//! - [`VfioIommuMode::NoIommu`] (opt-in via `allow_noiommu: true`): uses
//!   `VFIO_NOIOMMU_IOMMU`, locks pages via `mlock`, and resolves physically
//!   contiguous host addresses via `/proc/self/pagemap` (requires
//!   `CAP_SYS_ADMIN` and physically contiguous memory such as 2 MiB hugepages
//!   for multi-page buffers; fails cleanly otherwise).
//!
//! RAII teardown order enforced by [`VfioDevice::drop`] and [`DmaRegion`]:
//! 1. `munmap` BAR0 MMIO aperture,
//! 2. Close VFIO device fd (kernel `vfio_pci_core_close_device` clears PCI Bus
//!    Master and resets the VF so hardware DMA is quiesced before unmapping),
//! 3. Unmap any remaining active DMA regions (`VFIO_IOMMU_UNMAP_DMA`) while
//!    the group and IOMMU are still attached to the container,
//! 4. Detach group (`VFIO_GROUP_UNSET_CONTAINER`) and close group fd,
//! 5. Close VFIO container fd (`/dev/vfio/vfio`).

use crate::{
    mem::{AlignedRegion, DmaRegion, DmaUnmapper, HugepagePolicy, IovaAllocator, PAGE_SIZE_4K},
    regs::{BarAccess, MIN_BAR0_CORE_SIZE, MmioBar},
    sysfs::{IommuGroup, ResolvedVfDevice, resolve_vf_device},
};
use std::{
    ffi::CString,
    fmt,
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::FileExt,
    },
    path::Path,
    ptr::{self, NonNull},
    sync::{Arc, Mutex},
};

// ============================================================================
// Linux <linux/vfio.h> ABI Constants
// ============================================================================

/// `VFIO_API_VERSION` from `<linux/vfio.h>`.
pub const VFIO_API_VERSION: i32 = 0;

/// VFIO IOMMU extension IDs from `<linux/vfio.h>`.
pub const VFIO_TYPE1_IOMMU: u64 = 1;
pub const VFIO_TYPE1V2_IOMMU: u64 = 3;
pub const VFIO_NOIOMMU_IOMMU: u64 = 8;

/// VFIO ioctl magic type (`';'` = `0x3B`) and base number (`100`).
pub const VFIO_TYPE: u32 = b';' as u32;
pub const VFIO_BASE: u32 = 100;

/// Compute Linux `_IO(VFIO_TYPE, VFIO_BASE + nr)` (`(0x3B << 8) | (100 + nr)`).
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
pub const VFIO_DEVICE_GET_IRQ_INFO: libc::Ioctl = vfio_io(9);
pub const VFIO_DEVICE_SET_IRQS: libc::Ioctl = vfio_io(10);
pub const VFIO_DEVICE_RESET: libc::Ioctl = vfio_io(11);
pub const VFIO_IOMMU_GET_INFO: libc::Ioctl = vfio_io(12);
pub const VFIO_IOMMU_MAP_DMA: libc::Ioctl = vfio_io(13);
pub const VFIO_IOMMU_UNMAP_DMA: libc::Ioctl = vfio_io(14);

pub const VFIO_GROUP_FLAGS_VIABLE: u32 = 1 << 0;
pub const VFIO_GROUP_FLAGS_CONTAINER_SET: u32 = 1 << 1;

pub const VFIO_DEVICE_FLAGS_RESET: u32 = 1 << 0;
pub const VFIO_DEVICE_FLAGS_PCI: u32 = 1 << 1;

pub const VFIO_REGION_INFO_FLAG_READ: u32 = 1 << 0;
pub const VFIO_REGION_INFO_FLAG_WRITE: u32 = 1 << 1;
pub const VFIO_REGION_INFO_FLAG_MMAP: u32 = 1 << 2;
pub const VFIO_REGION_INFO_FLAG_CAPS: u32 = 1 << 3;

pub const VFIO_PCI_BAR0_REGION_INDEX: u32 = 0;
pub const VFIO_PCI_CONFIG_REGION_INDEX: u32 = 7;

pub const VFIO_IOMMU_INFO_PGSIZES: u32 = 1 << 0;
pub const VFIO_IOMMU_INFO_CAPS: u32 = 1 << 1;

pub const VFIO_DMA_MAP_FLAG_READ: u32 = 1 << 0;
pub const VFIO_DMA_MAP_FLAG_WRITE: u32 = 1 << 1;

/// PCI Configuration Space Command Register offset (`PCI_COMMAND`).
pub const PCI_COMMAND_OFFSET: u64 = 0x04;
/// PCI Command bit 1: Memory Space Enable (`PCI_COMMAND_MEMORY`).
pub const PCI_COMMAND_MEMORY: u16 = 1 << 1;
/// PCI Command bit 2: Bus Master Enable (`PCI_COMMAND_MASTER`).
pub const PCI_COMMAND_MASTER: u16 = 1 << 2;
/// Combined Memory Space + Bus Master Enable mask (`0x0006`).
pub const PCI_COMMAND_MEMORY_AND_MASTER: u16 = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;

const PAGEMAP_PRESENT_BIT: u64 = 1 << 63;
const PAGEMAP_PFN_MASK: u64 = (1u64 << 55) - 1;

// ============================================================================
// Linux <linux/vfio.h> `#[repr(C)]` Kernel ABI Structs
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfioGroupStatus {
    pub argsz: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfioDeviceInfo {
    pub argsz: u32,
    pub flags: u32,
    pub num_regions: u32,
    pub num_irqs: u32,
    pub cap_offset: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfioRegionInfo {
    pub argsz: u32,
    pub flags: u32,
    pub index: u32,
    pub cap_offset: u32,
    pub size: u64,
    pub offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfioIommuType1Info {
    pub argsz: u32,
    pub flags: u32,
    pub iova_pgsizes: u64,
    pub cap_offset: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfioIommuType1DmaMap {
    pub argsz: u32,
    pub flags: u32,
    pub vaddr: u64,
    pub iova: u64,
    pub size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfioIommuType1DmaUnmap {
    pub argsz: u32,
    pub flags: u32,
    pub iova: u64,
    pub size: u64,
}

// ============================================================================
// IOMMU Mode & RAII Container / BAR0 / Device Wrappers
// ============================================================================

/// Active VFIO IOMMU backend mode for a [`VfioDevice`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfioIommuMode {
    /// Standard hardware-isolated `VFIO_TYPE1v2_IOMMU`.
    Type1V2,
    /// Explicit opt-in `VFIO_NOIOMMU_IOMMU` (physical addresses via
    /// `/proc/self/pagemap`; requires `allow_noiommu: true` and
    /// `CAP_SYS_ADMIN`).
    NoIommu,
}

impl VfioIommuMode {
    #[inline]
    const fn extension_id(self) -> u64 {
        match self {
            Self::Type1V2 => VFIO_TYPE1V2_IOMMU,
            Self::NoIommu => VFIO_NOIOMMU_IOMMU,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MappedRange {
    iova: u64,
    size: u64,
}

struct VfioContainer {
    fd: OwnedFd,
    mode: VfioIommuMode,
    mappings: Mutex<Vec<MappedRange>>,
}

impl VfioContainer {
    fn new(fd: OwnedFd, mode: VfioIommuMode) -> Self {
        Self {
            fd,
            mode,
            mappings: Mutex::new(Vec::new()),
        }
    }

    #[inline]
    fn raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    fn dma_map(&self, vaddr: u64, iova: u64, size: u64) -> io::Result<()> {
        if self.mode != VfioIommuMode::Type1V2 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "VFIO_IOMMU_MAP_DMA is unavailable in VFIO noiommu mode; use map_region() for physical-address DMA",
            ));
        }
        validate_dma_range(vaddr, iova, size)?;

        let mut mappings = self.mappings.lock().unwrap_or_else(|e| e.into_inner());
        let map = VfioIommuType1DmaMap {
            argsz: size_of::<VfioIommuType1DmaMap>() as u32,
            flags: VFIO_DMA_MAP_FLAG_READ | VFIO_DMA_MAP_FLAG_WRITE,
            vaddr,
            iova,
            size,
        };
        // SAFETY: `self.fd` is a valid VFIO container with Type1v2 IOMMU set,
        // and `map` has exact kernel ABI layout and `argsz`.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), VFIO_IOMMU_MAP_DMA, &map) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        mappings.push(MappedRange { iova, size });
        Ok(())
    }

    fn dma_unmap(&self, iova: u64, size: u64) -> io::Result<()> {
        if self.mode != VfioIommuMode::Type1V2 {
            return Ok(());
        }
        if size == 0
            || !iova.is_multiple_of(PAGE_SIZE_4K as u64)
            || !size.is_multiple_of(PAGE_SIZE_4K as u64)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DMA unmap IOVA and size must be nonzero and 4 KiB page-aligned",
            ));
        }

        let mut mappings = self.mappings.lock().unwrap_or_else(|e| e.into_inner());
        let rc = self.unmap_ioctl_raw(iova, size)?;
        if let Some(pos) = mappings
            .iter()
            .position(|r| r.iova == iova && r.size == size)
        {
            mappings.swap_remove(pos);
        }
        if rc != size {
            return Err(io::Error::other(format!(
                "VFIO_IOMMU_UNMAP_DMA unmapped {rc} bytes instead of requested {size}"
            )));
        }
        Ok(())
    }

    fn unmap_ioctl_raw(&self, iova: u64, size: u64) -> io::Result<u64> {
        let mut unmap = VfioIommuType1DmaUnmap {
            argsz: size_of::<VfioIommuType1DmaUnmap>() as u32,
            flags: 0,
            iova,
            size,
        };
        // SAFETY: `self.fd` is a valid VFIO container and `unmap` matches
        // `struct vfio_iommu_type1_dma_unmap`.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), VFIO_IOMMU_UNMAP_DMA, &mut unmap) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unmap.size)
    }

    /// Unmap every tracked DMA region in LIFO order. Called by
    /// [`VfioDevice::drop`] before unmapping BAR0 or closing device/group fds.
    fn unmap_all_remaining(&self) {
        if self.mode != VfioIommuMode::Type1V2 {
            return;
        }
        let mut mappings = self.mappings.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(range) = mappings.pop() {
            let _ = self.unmap_ioctl_raw(range.iova, range.size);
        }
    }
}

impl DmaUnmapper for VfioContainer {
    fn unmap_dma(&self, iova: u64, size: u64) {
        if self.mode != VfioIommuMode::Type1V2 {
            return;
        }
        let mut mappings = self.mappings.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = mappings
            .iter()
            .position(|r| r.iova == iova && r.size == size)
        {
            mappings.swap_remove(pos);
            let _ = self.unmap_ioctl_raw(iova, size);
        }
    }
}

/// RAII wrapper owning an `mmap`ped VFIO-PCI BAR0 MMIO aperture.
///
/// Implements [`BarAccess`] and calls `libc::munmap` on drop.
pub struct VfioBar0 {
    mmio: MmioBar,
}

impl fmt::Debug for VfioBar0 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VfioBar0")
            .field("mmio", &self.mmio)
            .finish()
    }
}

impl VfioBar0 {
    fn map(device_fd: &OwnedFd, region: &VfioRegionInfo) -> io::Result<Self> {
        let required_flags =
            VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE | VFIO_REGION_INFO_FLAG_MMAP;
        if (region.flags & required_flags) != required_flags {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "VFIO BAR0 region flags {:#x} missing required READ|WRITE|MMAP ({required_flags:#x})",
                    region.flags
                ),
            ));
        }
        if region.size < MIN_BAR0_CORE_SIZE as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "VFIO BAR0 size {:#x} is smaller than required core IAVF span {MIN_BAR0_CORE_SIZE:#x}",
                    region.size
                ),
            ));
        }
        let map_len = usize::try_from(region.size).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "VFIO BAR0 size overflows usize")
        })?;
        let map_off = libc::off_t::try_from(region.offset).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VFIO BAR0 offset overflows off_t",
            )
        })?;

        // SAFETY: `device_fd` is a valid VFIO PCI device fd, and `region`
        // advertised `VFIO_REGION_INFO_FLAG_MMAP` at `(map_off, map_len)`.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                device_fd.as_raw_fd(),
                map_off,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| io::Error::other("VFIO BAR0 mmap returned null"))?;
        // SAFETY: `ptr..ptr + map_len` is a live `MAP_SHARED` BAR0 mapping
        // owned by `Self` until `Drop::drop` calls `munmap`.
        let mmio = unsafe { MmioBar::from_raw_parts(ptr, map_len) };
        Ok(Self { mmio })
    }

    /// Borrow the underlying [`MmioBar`] view.
    #[inline]
    pub fn as_mmio(&self) -> &MmioBar {
        &self.mmio
    }

    /// Return a validated direct `*mut u32` pointer for a 4-byte-aligned BAR0
    /// register (e.g., `QTX_TAIL(q)` / `QRX_TAIL(q)` for zero-overhead
    /// hot-path doorbells).
    #[inline]
    pub fn reg_ptr(&self, offset: usize) -> Option<NonNull<u32>> {
        self.mmio.reg_ptr(offset)
    }
}

impl BarAccess for VfioBar0 {
    #[inline]
    fn len(&self) -> usize {
        self.mmio.len()
    }

    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        self.mmio.read32(offset)
    }

    #[inline]
    fn write32(&self, offset: usize, value: u32) {
        self.mmio.write32(offset, value)
    }
}

impl Drop for VfioBar0 {
    fn drop(&mut self) {
        // SAFETY: `self.mmio` came directly from `libc::mmap` in `VfioBar0::map`
        // and is unmapped exactly once here.
        let rc = unsafe { libc::munmap(self.mmio.as_ptr().cast(), self.mmio.len()) };
        debug_assert_eq!(rc, 0, "munmap failed on VfioBar0");
    }
}

/// Pure-Rust RAII handle to a Linux VFIO-PCI Intel IAVF SR-IOV Virtual Function.
///
/// Manages the VFIO container, IOMMU group, PCI device fd, PCI Bus Master /
/// Memory Space enablement, BAR0 MMIO mapping, and IOMMU DMA mappings with
/// deterministic teardown ordering.
pub struct VfioDevice {
    resolved: ResolvedVfDevice,
    iommu_mode: VfioIommuMode,
    iova_allocator: IovaAllocator,
    device_flags: u32,
    config_region: VfioRegionInfo,
    // Teardown order is explicitly enforced in `impl Drop for VfioDevice`:
    // BAR0 munmap -> device_fd close (quiesces Bus Master / DMA) ->
    // remaining DMA unmaps -> group unset/close -> container close.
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
    /// Open an Intel IAVF SR-IOV VF pre-bound to `vfio-pci` at PCI address `bdf`
    /// (e.g. `"0000:af:01.0"` or `"af:01.0"`).
    ///
    /// Uses `VFIO_TYPE1v2_IOMMU` by default. Only permits `VFIO_NOIOMMU_IOMMU`
    /// when `allow_noiommu` is explicitly `true`.
    pub fn open(bdf: &str, allow_noiommu: bool) -> io::Result<Self> {
        let mut resolved = resolve_vf_device(bdf, allow_noiommu)?;

        // 1. Open VFIO container `/dev/vfio/vfio` and check API version == 0.
        let container_fd = open_rw_cloexec(Path::new("/dev/vfio/vfio"))?;
        // SAFETY: `VFIO_GET_API_VERSION` takes no argument and returns API version.
        let api_version = unsafe { libc::ioctl(container_fd.as_raw_fd(), VFIO_GET_API_VERSION) };
        if api_version < 0 {
            return Err(io::Error::last_os_error());
        }
        if api_version != VFIO_API_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported VFIO API version {api_version} (expected {VFIO_API_VERSION})"),
            ));
        }

        // 2. Open VFIO group `/dev/vfio/<group>` (or `noiommu-<group>` if allowed).
        let (group_fd, iommu_mode) = open_vfio_group(&mut resolved.iommu_group, allow_noiommu)?;

        // 3. Verify container supports the selected IOMMU extension.
        let ext_id = iommu_mode.extension_id();
        // SAFETY: `VFIO_CHECK_EXTENSION` takes the extension ID by value.
        let ext_ok = unsafe {
            libc::ioctl(
                container_fd.as_raw_fd(),
                VFIO_CHECK_EXTENSION,
                ext_id as libc::c_ulong,
            )
        };
        if ext_ok < 0 {
            return Err(io::Error::last_os_error());
        }
        if ext_ok == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("VFIO container does not support IOMMU mode {iommu_mode:?} (ext={ext_id})"),
            ));
        }

        // 4. Verify group viability (`VFIO_GROUP_FLAGS_VIABLE`).
        let mut group_status = VfioGroupStatus {
            argsz: size_of::<VfioGroupStatus>() as u32,
            flags: 0,
        };
        // SAFETY: `group_fd` is a valid VFIO group fd and `group_status` matches ABI.
        let rc = unsafe {
            libc::ioctl(
                group_fd.as_raw_fd(),
                VFIO_GROUP_GET_STATUS,
                &mut group_status,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if (group_status.flags & VFIO_GROUP_FLAGS_VIABLE) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "VFIO group {} is not viable (all devices in the IOMMU group must be bound to vfio-pci)",
                    resolved.iommu_group.group_id()
                ),
            ));
        }

        // 5. Attach group to container (`VFIO_GROUP_SET_CONTAINER`).
        let container_raw = container_fd.as_raw_fd();
        // SAFETY: `VFIO_GROUP_SET_CONTAINER` reads a `const int *` container fd.
        let rc = unsafe {
            libc::ioctl(
                group_fd.as_raw_fd(),
                VFIO_GROUP_SET_CONTAINER,
                &container_raw,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        // 6. Select IOMMU backend (`VFIO_SET_IOMMU`).
        // SAFETY: group is attached and `ext_id` was verified via `VFIO_CHECK_EXTENSION`.
        let rc = unsafe {
            libc::ioctl(
                container_fd.as_raw_fd(),
                VFIO_SET_IOMMU,
                ext_id as libc::c_ulong,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        // 7. Acquire device fd (`VFIO_GROUP_GET_DEVICE_FD`).
        let c_bdf = CString::new(resolved.pci_addr.as_str()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "PCI BDF contains NUL byte")
        })?;
        // SAFETY: `c_bdf` is a valid NUL-terminated string naming the device in this group.
        let raw_dev_fd = unsafe {
            libc::ioctl(
                group_fd.as_raw_fd(),
                VFIO_GROUP_GET_DEVICE_FD,
                c_bdf.as_ptr(),
            )
        };
        if raw_dev_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_dev_fd` is a newly created valid file descriptor.
        let device_fd = unsafe { OwnedFd::from_raw_fd(raw_dev_fd) };
        set_cloexec(&device_fd)?;

        // 8. Query device info and confirm PCI device flag.
        let mut dev_info = VfioDeviceInfo {
            argsz: size_of::<VfioDeviceInfo>() as u32,
            ..Default::default()
        };
        // SAFETY: `device_fd` is valid and `dev_info` matches `struct vfio_device_info`.
        let rc = unsafe { libc::ioctl(device_fd.as_raw_fd(), VFIO_DEVICE_GET_INFO, &mut dev_info) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if (dev_info.flags & VFIO_DEVICE_FLAGS_PCI) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("VFIO device {} is not a vfio-pci device", resolved.pci_addr),
            ));
        }

        // 9. Query PCI config region and enable Bus Master + Memory Space (`0x06`).
        let config_region = get_region_info(&device_fd, VFIO_PCI_CONFIG_REGION_INDEX)?;
        let cfg_req = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
        if (config_region.flags & cfg_req) != cfg_req || config_region.size < 0x40 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "VFIO PCI config region unavailable for {} (flags={:#x}, size={:#x})",
                    resolved.pci_addr, config_region.flags, config_region.size
                ),
            ));
        }
        enable_pci_bus_master_and_mem(&device_fd, &config_region)?;

        // 10. Query and `mmap` BAR0 MMIO aperture.
        let bar0_region = get_region_info(&device_fd, VFIO_PCI_BAR0_REGION_INDEX)?;
        let bar0 = VfioBar0::map(&device_fd, &bar0_region)?;

        let container = Arc::new(VfioContainer::new(container_fd, iommu_mode));

        Ok(Self {
            resolved,
            iommu_mode,
            iova_allocator: IovaAllocator::new(),
            device_flags: dev_info.flags,
            config_region,
            bar0: Some(bar0),
            device_fd: Some(device_fd),
            group_fd: Some(group_fd),
            container,
        })
    }

    /// Borrow the mapped BAR0 MMIO aperture.
    #[inline]
    pub fn bar0(&self) -> &VfioBar0 {
        self.bar0
            .as_ref()
            .expect("VfioBar0 is always live until Drop")
    }

    /// Borrow the validated sysfs device metadata.
    #[inline]
    pub fn device_info(&self) -> &ResolvedVfDevice {
        &self.resolved
    }

    /// Active VFIO IOMMU mode (`Type1V2` or `NoIommu`).
    #[inline]
    pub const fn iommu_mode(&self) -> VfioIommuMode {
        self.iommu_mode
    }

    /// Borrow the monotonic IOVA allocator associated with this device.
    #[inline]
    pub fn iova_allocator(&self) -> &IovaAllocator {
        &self.iova_allocator
    }

    /// Query `VFIO_IOMMU_GET_INFO` (supported IOMMU page sizes bitmap) on a
    /// `Type1V2` container.
    pub fn query_iommu_info(&self) -> io::Result<VfioIommuType1Info> {
        if self.iommu_mode != VfioIommuMode::Type1V2 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "VFIO_IOMMU_GET_INFO requires Type1v2 IOMMU",
            ));
        }
        let mut info = VfioIommuType1Info {
            argsz: size_of::<VfioIommuType1Info>() as u32,
            ..Default::default()
        };
        // SAFETY: `self.container` holds a valid Type1v2 container fd.
        let rc = unsafe { libc::ioctl(self.container.raw_fd(), VFIO_IOMMU_GET_INFO, &mut info) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info)
    }

    /// Issue `VFIO_DEVICE_RESET` (PCIe Function Level Reset) if supported by
    /// the device.
    pub fn reset(&self) -> io::Result<()> {
        if (self.device_flags & VFIO_DEVICE_FLAGS_RESET) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "VFIO device {} does not advertise VFIO_DEVICE_FLAGS_RESET",
                    self.resolved.pci_addr
                ),
            ));
        }
        let dev_fd = self
            .device_fd
            .as_ref()
            .expect("device_fd is always live until Drop");
        // SAFETY: `VFIO_DEVICE_RESET` takes no arguments.
        let rc = unsafe { libc::ioctl(dev_fd.as_raw_fd(), VFIO_DEVICE_RESET) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // Re-assert Bus Master + Memory Space after PCIe FLR.
        enable_pci_bus_master_and_mem(dev_fd, &self.config_region)?;
        Ok(())
    }

    /// Read a 16-bit little-endian word from PCI configuration space at `offset`.
    pub fn read_pci_config_u16(&self, offset: u64) -> io::Result<u16> {
        let dev_fd = self
            .device_fd
            .as_ref()
            .expect("device_fd is always live until Drop");
        read_pci_config_u16_raw(dev_fd, &self.config_region, offset)
    }

    /// Write a 16-bit little-endian word to PCI configuration space at `offset`.
    pub fn write_pci_config_u16(&self, offset: u64, value: u16) -> io::Result<()> {
        let dev_fd = self
            .device_fd
            .as_ref()
            .expect("device_fd is always live until Drop");
        write_pci_config_u16_raw(dev_fd, &self.config_region, offset, value)
    }

    /// Map `(vaddr, size)` at `iova` into the VFIO Type1v2 IOMMU (`READ | WRITE`).
    ///
    /// Fails with `Unsupported` in `NoIommu` mode (use [`Self::map_region`]
    /// instead so physical addresses are pinned and resolved via
    /// `/proc/self/pagemap`).
    pub fn dma_map(&self, vaddr: u64, iova: u64, size: u64) -> io::Result<()> {
        self.container.dma_map(vaddr, iova, size)
    }

    /// Unmap `(iova, size)` from the VFIO Type1v2 IOMMU.
    pub fn dma_unmap(&self, iova: u64, size: u64) -> io::Result<()> {
        self.container.dma_unmap(iova, size)
    }

    /// Map an [`AlignedRegion`] for DMA and wrap it in a [`DmaRegion`].
    ///
    /// - Under [`VfioIommuMode::Type1V2`], allocates a 2 MiB-aligned IOVA from
    ///   [`Self::iova_allocator`], maps `region.mapped_len()` bytes via
    ///   `VFIO_IOMMU_MAP_DMA`, and attaches an RAII unmap guard so dropping
    ///   the returned [`DmaRegion`] cleanly unmaps DMA before `munmap`.
    /// - Under [`VfioIommuMode::NoIommu`], faults every page into RAM, pins it
    ///   with `mlock`, verifies physical contiguity via `/proc/self/pagemap`,
    ///   and returns the base physical address as `DmaRegion::iova()`.
    pub fn map_region(&self, mut region: AlignedRegion) -> io::Result<DmaRegion> {
        match self.iommu_mode {
            VfioIommuMode::Type1V2 => {
                let mapped_len = region.mapped_len();
                let iova = self.iova_allocator.alloc(mapped_len)?;
                self.container
                    .dma_map(region.addr(), iova, mapped_len as u64)?;
                let unmapper: Arc<dyn DmaUnmapper> = self.container.clone();
                Ok(DmaRegion::with_unmapper(region, iova, unmapper))
            }
            VfioIommuMode::NoIommu => {
                region.touch_pages();
                region.try_mlock().map_err(|err| {
                    io::Error::new(
                        err.kind(),
                        format!("VFIO noiommu requires mlock() to pin DMA pages in RAM: {err}"),
                    )
                })?;
                let phys = resolve_contiguous_physical_addr(
                    region.as_ptr() as usize,
                    region.mapped_len(),
                )?;
                Ok(DmaRegion::from_parts(region, phys))
            }
        }
    }

    /// Allocate and DMA-map a general buffer region (e.g., packet slab).
    pub fn alloc_dma_region(
        &self,
        min_len: usize,
        policy: HugepagePolicy,
    ) -> io::Result<DmaRegion> {
        let region = AlignedRegion::allocate(min_len, policy)?;
        self.map_region(region)
    }

    /// Allocate and DMA-map a ring-sized region (Admin Queue / RX / TX rings).
    ///
    /// In [`VfioIommuMode::NoIommu`], any multi-page ring (`min_len > 4 KiB`)
    /// must be physically contiguous, so it allocates via
    /// [`AlignedRegion::allocate`] (attempting 2 MiB `MAP_HUGETLB` under
    /// [`HugepagePolicy::Elastic`]) rather than `allocate_ring`'s 4 KiB path.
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
    #[inline]
    fn len(&self) -> usize {
        self.bar0().len()
    }

    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        self.bar0().read32(offset)
    }

    #[inline]
    fn write32(&self, offset: usize, value: u32) {
        self.bar0().write32(offset, value)
    }
}

impl Drop for VfioDevice {
    fn drop(&mut self) {
        // 1. Unmap BAR0 MMIO before closing device_fd.
        drop(self.bar0.take());
        // 2. Close device_fd first so kernel `vfio_pci_core_close_device`
        //    clears PCI Bus Master and resets the VF, quiescing any in-flight
        //    hardware DMA before IOMMU mappings are torn down.
        drop(self.device_fd.take());
        // 3. Unmap all remaining DMA mappings while group + IOMMU are still
        //    attached to the container.
        self.container.unmap_all_remaining();
        // 4. Detach group from container and close group_fd.
        if let Some(group_fd) = self.group_fd.take() {
            // SAFETY: `device_fd` is already closed; `VFIO_GROUP_UNSET_CONTAINER`
            // takes no argument.
            let _ = unsafe { libc::ioctl(group_fd.as_raw_fd(), VFIO_GROUP_UNSET_CONTAINER) };
            drop(group_fd);
        }
        // 5. `self.container` drops last, closing `/dev/vfio/vfio` once the
        //    final `Arc` reference is released.
    }
}

#[inline]
const fn ring_needs_hugepage_backing(iommu_mode: VfioIommuMode, min_len: usize) -> bool {
    matches!(iommu_mode, VfioIommuMode::NoIommu) && min_len > PAGE_SIZE_4K
}

// ============================================================================
// Internal Helpers & `/proc/self/pagemap` Resolver (for `noiommu`)
// ============================================================================

fn open_rw_cloexec(path: &Path) -> io::Result<OwnedFd> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    Ok(OwnedFd::from(file))
}

fn set_cloexec(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: `F_GETFD`/`F_SETFD` with `FD_CLOEXEC` on a valid owned fd.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn open_vfio_group(
    group: &mut IommuGroup,
    allow_noiommu: bool,
) -> io::Result<(OwnedFd, VfioIommuMode)> {
    match *group {
        IommuGroup::Standard(id) => {
            let std_path = IommuGroup::Standard(id).dev_vfio_path();
            match open_rw_cloexec(&std_path) {
                Ok(fd) => Ok((fd, VfioIommuMode::Type1V2)),
                Err(err) if err.kind() == io::ErrorKind::NotFound && allow_noiommu => {
                    let noiommu_path = IommuGroup::NoIommu(id).dev_vfio_path();
                    let fd = open_rw_cloexec(&noiommu_path)?;
                    *group = IommuGroup::NoIommu(id);
                    Ok((fd, VfioIommuMode::NoIommu))
                }
                Err(err) => Err(err),
            }
        }
        IommuGroup::NoIommu(id) => {
            if !allow_noiommu {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("VFIO noiommu group {id} requires allow_noiommu = true"),
                ));
            }
            let path = IommuGroup::NoIommu(id).dev_vfio_path();
            let fd = open_rw_cloexec(&path)?;
            Ok((fd, VfioIommuMode::NoIommu))
        }
    }
}

fn get_region_info(device_fd: &OwnedFd, index: u32) -> io::Result<VfioRegionInfo> {
    let mut info = VfioRegionInfo {
        argsz: size_of::<VfioRegionInfo>() as u32,
        index,
        ..Default::default()
    };
    // SAFETY: `device_fd` is valid and `info` matches `struct vfio_region_info`.
    let rc = unsafe {
        libc::ioctl(
            device_fd.as_raw_fd(),
            VFIO_DEVICE_GET_REGION_INFO,
            &mut info,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

fn read_pci_config_u16_raw(
    device_fd: &OwnedFd,
    config_region: &VfioRegionInfo,
    offset: u64,
) -> io::Result<u16> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "PCI config offset overflow"))?;
    if end > config_region.size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "PCI config read at {offset:#x} exceeds region size {:#x}",
                config_region.size
            ),
        ));
    }
    let file_off = config_region
        .offset
        .checked_add(offset)
        .and_then(|v| libc::off_t::try_from(v).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "PCI config off_t overflow"))?;

    let mut buf = [0u8; 2];
    loop {
        // SAFETY: `buf` is 2 valid writable bytes and `device_fd` is open.
        let n = unsafe {
            libc::pread(
                device_fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                file_off,
            )
        };
        if n == 2 {
            return Ok(u16::from_le_bytes(buf));
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("short pread ({n}/2 bytes) from VFIO PCI config space"),
        ));
    }
}

fn write_pci_config_u16_raw(
    device_fd: &OwnedFd,
    config_region: &VfioRegionInfo,
    offset: u64,
    value: u16,
) -> io::Result<()> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "PCI config offset overflow"))?;
    if end > config_region.size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "PCI config write at {offset:#x} exceeds region size {:#x}",
                config_region.size
            ),
        ));
    }
    let file_off = config_region
        .offset
        .checked_add(offset)
        .and_then(|v| libc::off_t::try_from(v).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "PCI config off_t overflow"))?;

    let buf = value.to_le_bytes();
    loop {
        // SAFETY: `buf` is 2 valid readable bytes and `device_fd` is open.
        let n = unsafe {
            libc::pwrite(
                device_fd.as_raw_fd(),
                buf.as_ptr().cast(),
                buf.len(),
                file_off,
            )
        };
        if n == 2 {
            return Ok(());
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("short pwrite ({n}/2 bytes) to VFIO PCI config space"),
        ));
    }
}

fn enable_pci_bus_master_and_mem(
    device_fd: &OwnedFd,
    config_region: &VfioRegionInfo,
) -> io::Result<()> {
    let cmd = read_pci_config_u16_raw(device_fd, config_region, PCI_COMMAND_OFFSET)?;
    if (cmd & PCI_COMMAND_MEMORY_AND_MASTER) != PCI_COMMAND_MEMORY_AND_MASTER {
        write_pci_config_u16_raw(
            device_fd,
            config_region,
            PCI_COMMAND_OFFSET,
            cmd | PCI_COMMAND_MEMORY_AND_MASTER,
        )?;
    }
    Ok(())
}

fn validate_dma_range(vaddr: u64, iova: u64, size: u64) -> io::Result<()> {
    let pg = PAGE_SIZE_4K as u64;
    if size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DMA mapping size must be nonzero",
        ));
    }
    if !vaddr.is_multiple_of(pg) || !iova.is_multiple_of(pg) || !size.is_multiple_of(pg) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "DMA mapping vaddr={vaddr:#x}, iova={iova:#x}, size={size:#x} must be 4 KiB page-aligned"
            ),
        ));
    }
    if vaddr.checked_add(size).is_none() || iova.checked_add(size).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DMA mapping address range overflows u64",
        ));
    }
    Ok(())
}

/// Decode one 64-bit Linux `/proc/self/pagemap` entry into a Page Frame Number
/// (PFN).
///
/// Fails if the page is not resident in RAM or if the kernel masked the PFN to
/// zero (which Linux does when the caller lacks `CAP_SYS_ADMIN`).
pub fn parse_pagemap_pfn(entry: u64) -> io::Result<u64> {
    if (entry & PAGEMAP_PRESENT_BIT) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pagemap entry reports page is not resident in RAM",
        ));
    }
    let pfn = entry & PAGEMAP_PFN_MASK;
    if pfn == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pagemap returned PFN 0 (CAP_SYS_ADMIN is required to resolve physical addresses in VFIO noiommu mode)",
        ));
    }
    Ok(pfn)
}

/// Verify that a sequence of `/proc/self/pagemap` entries describes a
/// physically contiguous span of 4 KiB pages and return the base physical
/// address.
pub fn resolve_contiguous_pagemap_entries(entries: &[u64]) -> io::Result<u64> {
    let (&first, rest) = entries
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty pagemap entry slice"))?;
    let base_pfn = parse_pagemap_pfn(first)?;
    for (idx, &entry) in rest.iter().enumerate() {
        let pfn = parse_pagemap_pfn(entry)?;
        let expected = base_pfn.checked_add((idx + 1) as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "physical frame number overflow")
        })?;
        if pfn != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "VFIO noiommu DMA buffer is not physically contiguous at page {} (got PFN {pfn:#x}, expected {expected:#x}); reserve 2 MiB hugepages or enable IOMMU",
                    idx + 1
                ),
            ));
        }
    }
    base_pfn
        .checked_mul(PAGE_SIZE_4K as u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "physical address overflow"))
}

/// Resolve the base host physical address of a resident, page-aligned virtual
/// span `[vaddr, vaddr + len)` via `/proc/self/pagemap`, verifying physical
/// contiguity across every 4 KiB page.
///
/// Limitation: Linux requires `CAP_SYS_ADMIN` to expose physical PFNs in
/// `/proc/self/pagemap`, and multi-page buffers in `noiommu` mode must be
/// physically contiguous (e.g., 2 MiB `MAP_HUGETLB` hugepages).
pub fn resolve_contiguous_physical_addr(vaddr: usize, len: usize) -> io::Result<u64> {
    if len == 0 || !vaddr.is_multiple_of(PAGE_SIZE_4K) || !len.is_multiple_of(PAGE_SIZE_4K) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pagemap lookup requires nonzero 4 KiB page-aligned vaddr and len",
        ));
    }
    let page_count = len / PAGE_SIZE_4K;
    let first_vpn = (vaddr / PAGE_SIZE_4K) as u64;
    let file_offset = first_vpn
        .checked_mul(8)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pagemap offset overflow"))?;

    let file = File::open("/proc/self/pagemap")?;
    let mut raw = vec![0u8; page_count * 8];
    file.read_exact_at(&mut raw, file_offset)?;

    let entries: Vec<u64> = raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&chunk| u64::from_ne_bytes(chunk))
        .collect();
    resolve_contiguous_pagemap_entries(&entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn vfio_ioctl_numbers_match_linux_vfio_h() {
        assert_eq!(VFIO_API_VERSION, 0);
        assert_eq!(VFIO_TYPE1_IOMMU, 1);
        assert_eq!(VFIO_TYPE1V2_IOMMU, 3);
        assert_eq!(VFIO_NOIOMMU_IOMMU, 8);

        assert_eq!(VFIO_GET_API_VERSION, 0x3b64);
        assert_eq!(VFIO_CHECK_EXTENSION, 0x3b65);
        assert_eq!(VFIO_SET_IOMMU, 0x3b66);
        assert_eq!(VFIO_GROUP_GET_STATUS, 0x3b67);
        assert_eq!(VFIO_GROUP_SET_CONTAINER, 0x3b68);
        assert_eq!(VFIO_GROUP_UNSET_CONTAINER, 0x3b69);
        assert_eq!(VFIO_GROUP_GET_DEVICE_FD, 0x3b6a);
        assert_eq!(VFIO_DEVICE_GET_INFO, 0x3b6b);
        assert_eq!(VFIO_DEVICE_GET_REGION_INFO, 0x3b6c);
        assert_eq!(VFIO_DEVICE_GET_IRQ_INFO, 0x3b6d);
        assert_eq!(VFIO_DEVICE_SET_IRQS, 0x3b6e);
        assert_eq!(VFIO_DEVICE_RESET, 0x3b6f);
        assert_eq!(VFIO_IOMMU_GET_INFO, 0x3b70);
        assert_eq!(VFIO_IOMMU_MAP_DMA, 0x3b71);
        assert_eq!(VFIO_IOMMU_UNMAP_DMA, 0x3b72);

        assert_eq!(VFIO_PCI_BAR0_REGION_INDEX, 0);
        assert_eq!(VFIO_PCI_CONFIG_REGION_INDEX, 7);
        assert_eq!(VFIO_GROUP_FLAGS_VIABLE, 1);
        assert_eq!(VFIO_GROUP_FLAGS_CONTAINER_SET, 2);
        assert_eq!(VFIO_REGION_INFO_FLAG_READ, 1);
        assert_eq!(VFIO_REGION_INFO_FLAG_WRITE, 2);
        assert_eq!(VFIO_REGION_INFO_FLAG_MMAP, 4);
        assert_eq!(VFIO_DMA_MAP_FLAG_READ, 1);
        assert_eq!(VFIO_DMA_MAP_FLAG_WRITE, 2);
        assert_eq!(PCI_COMMAND_OFFSET, 0x04);
        assert_eq!(PCI_COMMAND_MEMORY_AND_MASTER, 0x06);
    }

    #[test]
    fn vfio_abi_struct_sizes_and_offsets_match_linux_vfio_h() {
        assert_eq!(size_of::<VfioGroupStatus>(), 8);
        assert_eq!(size_of::<VfioDeviceInfo>(), 24);
        assert_eq!(size_of::<VfioRegionInfo>(), 32);
        assert_eq!(size_of::<VfioIommuType1Info>(), 24);
        assert_eq!(size_of::<VfioIommuType1DmaMap>(), 32);
        assert_eq!(size_of::<VfioIommuType1DmaUnmap>(), 24);

        assert_eq!(offset_of!(VfioRegionInfo, argsz), 0);
        assert_eq!(offset_of!(VfioRegionInfo, flags), 4);
        assert_eq!(offset_of!(VfioRegionInfo, index), 8);
        assert_eq!(offset_of!(VfioRegionInfo, cap_offset), 12);
        assert_eq!(offset_of!(VfioRegionInfo, size), 16);
        assert_eq!(offset_of!(VfioRegionInfo, offset), 24);

        assert_eq!(offset_of!(VfioIommuType1DmaMap, argsz), 0);
        assert_eq!(offset_of!(VfioIommuType1DmaMap, flags), 4);
        assert_eq!(offset_of!(VfioIommuType1DmaMap, vaddr), 8);
        assert_eq!(offset_of!(VfioIommuType1DmaMap, iova), 16);
        assert_eq!(offset_of!(VfioIommuType1DmaMap, size), 24);

        assert_eq!(offset_of!(VfioIommuType1DmaUnmap, argsz), 0);
        assert_eq!(offset_of!(VfioIommuType1DmaUnmap, flags), 4);
        assert_eq!(offset_of!(VfioIommuType1DmaUnmap, iova), 8);
        assert_eq!(offset_of!(VfioIommuType1DmaUnmap, size), 16);
    }

    #[test]
    fn dma_range_validation_checks_alignment_and_overflow() {
        assert!(validate_dma_range(0x1000, 0x1000_0000, 0x2000).is_ok());
        assert!(validate_dma_range(0x1000, 0x1000_0000, 0).is_err());
        assert!(validate_dma_range(0x1001, 0x1000_0000, 0x1000).is_err());
        assert!(validate_dma_range(0x1000, 0x1000_0001, 0x1000).is_err());
        assert!(validate_dma_range(0x1000, 0x1000_0000, 0x1800).is_err());
        assert!(validate_dma_range(u64::MAX - 0xfff, 0x1000, 0x2000).is_err());
    }

    #[test]
    fn pagemap_parser_validates_presence_cap_sys_admin_and_contiguity() {
        // Not present
        assert_eq!(
            parse_pagemap_pfn(0x1234).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // Present but PFN == 0 (unprivileged process)
        assert_eq!(
            parse_pagemap_pfn(PAGEMAP_PRESENT_BIT).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        // Valid single page
        let e0 = PAGEMAP_PRESENT_BIT | 0x0001_0000;
        assert_eq!(parse_pagemap_pfn(e0).unwrap(), 0x0001_0000);
        assert_eq!(
            resolve_contiguous_pagemap_entries(&[e0]).unwrap(),
            0x0001_0000 * PAGE_SIZE_4K as u64
        );
        // Contiguous 3-page span
        let e1 = PAGEMAP_PRESENT_BIT | 0x0001_0001;
        let e2 = PAGEMAP_PRESENT_BIT | 0x0001_0002;
        assert_eq!(
            resolve_contiguous_pagemap_entries(&[e0, e1, e2]).unwrap(),
            0x0001_0000 * PAGE_SIZE_4K as u64
        );
        // Non-contiguous span rejected
        let e_gap = PAGEMAP_PRESENT_BIT | 0x0001_0005;
        assert_eq!(
            resolve_contiguous_pagemap_entries(&[e0, e_gap])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn open_fails_cleanly_on_invalid_bdf_without_hardware() {
        let err = VfioDevice::open("not-a-bdf", false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn ring_hugepage_policy_selects_contiguous_allocation_for_multipage_noiommu() {
        assert!(!ring_needs_hugepage_backing(VfioIommuMode::Type1V2, 4096));
        assert!(!ring_needs_hugepage_backing(
            VfioIommuMode::Type1V2,
            32 * 1024
        ));
        assert!(!ring_needs_hugepage_backing(VfioIommuMode::NoIommu, 4096));
        assert!(ring_needs_hugepage_backing(
            VfioIommuMode::NoIommu,
            16 * 1024
        ));
        assert!(ring_needs_hugepage_backing(
            VfioIommuMode::NoIommu,
            32 * 1024
        ));
    }
}
