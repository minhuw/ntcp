//! Linux sysfs PCI BDF validation, Intel IAVF device classification,
//! `vfio-pci` binding checks, and IOMMU / `noiommu` group resolution.

use ntcp_io::{read_hex_u16, read_numa_node, read_trimmed};
use std::{fs, io, path::{Path, PathBuf}};

pub use ntcp_io::normalize_pci_addr;

const SYSFS_ROOT: &str = "/sys";
const VFIO_PCI_DRIVER: &str = "vfio-pci";
const VFIO_NOIOMMU_GROUP_NAME: &str = "vfio-noiommu";

pub const INTEL_VENDOR_ID: u16 = 0x8086;
pub const PCI_DEV_ID_X710_VF: u16 = 0x154C;
pub const PCI_DEV_ID_X710_VF_HV: u16 = 0x1571;
pub const PCI_DEV_ID_ADAPTIVE_VF: u16 = 0x1889;
pub const PCI_DEV_ID_X722_VF: u16 = 0x37CD;
pub const PCI_DEV_ID_X722_A0_VF: u16 = 0x374D;

/// Intel IAVF hardware generation classified from PCI device ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceGeneration {
    /// Intel E810 / Adaptive VF (`0x1889`): Flex RX (`RXDID=22`), FDIR, PTP RX timestamps.
    E810,
    /// Intel 700-series VF (`0x154C`, `0x1571`, `0x37CD`, `0x374D`): 32B Legacy RX.
    X710,
    Unknown(u16),
}

impl DeviceGeneration {
    #[inline]
    pub const fn from_pci_device_id(device_id: u16) -> Self {
        match device_id {
            PCI_DEV_ID_ADAPTIVE_VF => Self::E810,
            PCI_DEV_ID_X710_VF | PCI_DEV_ID_X710_VF_HV | PCI_DEV_ID_X722_VF | PCI_DEV_ID_X722_A0_VF => Self::X710,
            other => Self::Unknown(other),
        }
    }

    #[inline] pub const fn is_known_iavf(self) -> bool { !matches!(self, Self::Unknown(_)) }
    #[inline] pub const fn prefers_flex_rx(self) -> bool { matches!(self, Self::E810) }
}

/// Linux VFIO IOMMU group identity for a bound `vfio-pci` device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IommuGroup {
    Standard(u32),
    NoIommu(u32),
}

impl IommuGroup {
    #[inline]
    pub const fn group_id(self) -> u32 {
        match self { Self::Standard(id) | Self::NoIommu(id) => id }
    }

    #[inline]
    pub const fn is_noiommu(self) -> bool {
        matches!(self, Self::NoIommu(_))
    }

    pub fn dev_vfio_path(self) -> PathBuf {
        match self {
            Self::Standard(id) => PathBuf::from(format!("/dev/vfio/{id}")),
            Self::NoIommu(id) => PathBuf::from(format!("/dev/vfio/noiommu-{id}")),
        }
    }
}

/// Validated sysfs metadata for a pre-bound `vfio-pci` Intel IAVF SR-IOV VF.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedVfDevice {
    pub pci_addr: String,
    pub vendor_id: u16,
    pub device_id: u16,
    pub generation: DeviceGeneration,
    pub driver: String,
    pub iommu_group: IommuGroup,
    pub numa_node: i32,
}

/// Parse an `iommu_group` basename (`"42"` or `"noiommu-42"`).
pub fn parse_iommu_group_name(name: &str) -> io::Result<IommuGroup> {
    let trimmed = name.trim();
    if let Some(rest) = trimmed.strip_prefix("noiommu-") {
        let id = rest.parse::<u32>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("invalid noiommu group {trimmed:?}")))?;
        return Ok(IommuGroup::NoIommu(id));
    }
    let id = trimmed.parse::<u32>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("invalid iommu_group {trimmed:?}")))?;
    Ok(IommuGroup::Standard(id))
}

/// Resolve and validate an Intel IAVF SR-IOV VF under `/sys`.
pub fn resolve_vf_device(bdf: &str, allow_noiommu: bool) -> io::Result<ResolvedVfDevice> {
    resolve_vf_device_under(Path::new(SYSFS_ROOT), bdf, allow_noiommu)
}

/// Resolve and validate an Intel IAVF SR-IOV VF under an arbitrary `sysfs_root`.
pub fn resolve_vf_device_under(sysfs_root: &Path, bdf: &str, allow_noiommu: bool) -> io::Result<ResolvedVfDevice> {
    let pci_addr = normalize_pci_addr(bdf).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("invalid PCI BDF {bdf:?} (expected DDDD:BB:DD.F or BB:DD.F)"))
    })?;
    let dev_dir = sysfs_root.join("bus/pci/devices").join(&pci_addr);
    if !dev_dir.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("PCI device {pci_addr} not found at {}", dev_dir.display())));
    }

    let vendor_id = read_hex_u16(&dev_dir.join("vendor"))?;
    if vendor_id != INTEL_VENDOR_ID {
        return Err(io::Error::new(io::ErrorKind::Unsupported, format!("PCI device {pci_addr} vendor {vendor_id:#06x} != Intel {INTEL_VENDOR_ID:#06x}")));
    }
    let device_id = read_hex_u16(&dev_dir.join("device"))?;
    let generation = DeviceGeneration::from_pci_device_id(device_id);
    if !generation.is_known_iavf() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, format!("PCI device {pci_addr} ({device_id:#06x}) is not a supported Intel IAVF VF")));
    }

    let driver = read_symlink_basename(&dev_dir.join("driver")).map_err(|err| {
        io::Error::new(io::ErrorKind::NotFound, format!("PCI device {pci_addr} has no bound driver: {err}"))
    })?;
    if driver != VFIO_PCI_DRIVER {
        return Err(io::Error::new(io::ErrorKind::Unsupported, format!("PCI device {pci_addr} bound to {driver:?}, expected {VFIO_PCI_DRIVER:?}")));
    }

    let iommu_group_path = dev_dir.join("iommu_group");
    let group_basename = read_symlink_basename(&iommu_group_path).map_err(|err| {
        io::Error::new(io::ErrorKind::NotFound, format!("PCI device {pci_addr} has no iommu_group: {err}"))
    })?;
    let mut iommu_group = parse_iommu_group_name(&group_basename)?;

    // Linux `vfio_noiommu_group_alloc` uses numeric `<N>` with `iommu_group/name == "vfio-noiommu"`.
    if let IommuGroup::Standard(id) = iommu_group
        && read_trimmed(&iommu_group_path.join("name")).is_ok_and(|n| n == VFIO_NOIOMMU_GROUP_NAME)
    {
        iommu_group = IommuGroup::NoIommu(id);
    }
    if iommu_group.is_noiommu() && !allow_noiommu {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("PCI device {pci_addr} is in VFIO noiommu group {}; set allow_noiommu = true", iommu_group.group_id()),
        ));
    }

    Ok(ResolvedVfDevice {
        pci_addr,
        vendor_id,
        device_id,
        generation,
        driver,
        iommu_group,
        numa_node: read_numa_node(&dev_dir),
    })
}

fn read_symlink_basename(link_path: &Path) -> io::Result<String> {
    fs::read_link(link_path)?
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("symlink {} has invalid UTF-8 basename", link_path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn make_fixture(
        tag: &str, bdf: &str, vendor: &str, device: &str,
        driver: Option<&str>, group: Option<&str>, group_name: Option<&str>,
    ) -> TempDirGuard {
        let root = std::env::temp_dir().join(format!("ntcp_iavf_sysfs_test_{}_{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dev = root.join("bus/pci/devices").join(bdf);
        fs::create_dir_all(&dev).unwrap();
        fs::write(dev.join("vendor"), format!("{vendor}\n")).unwrap();
        fs::write(dev.join("device"), format!("{device}\n")).unwrap();
        fs::write(dev.join("numa_node"), "1\n").unwrap();
        if let Some(drv) = driver {
            let d = root.join("bus/pci/drivers").join(drv);
            fs::create_dir_all(&d).unwrap();
            symlink(&d, dev.join("driver")).unwrap();
        }
        if let Some(grp) = group {
            let g = root.join("kernel/iommu_groups").join(grp);
            fs::create_dir_all(&g).unwrap();
            if let Some(name) = group_name { fs::write(g.join("name"), format!("{name}\n")).unwrap(); }
            symlink(&g, dev.join("iommu_group")).unwrap();
        }
        TempDirGuard(root)
    }

    #[test]
    fn pci_bdf_device_generation_and_iommu_group_parsing() {
        for (raw, expect) in [
            ("0000:af:01.0", Some("0000:af:01.0")), ("0000:AF:01.7", Some("0000:af:01.7")),
            ("af:01.0", Some("0000:af:01.0")), ("AF:0B.3", Some("0000:af:0b.3")),
            ("", None), ("0000:af:01.8", None), ("0000:zz:01.0", None), ("eth0", None), ("0000:af:01.0/extra", None),
        ] {
            assert_eq!(normalize_pci_addr(raw).as_deref(), expect);
        }

        assert_eq!((DeviceGeneration::from_pci_device_id(PCI_DEV_ID_ADAPTIVE_VF), DeviceGeneration::E810.is_known_iavf(), DeviceGeneration::E810.prefers_flex_rx()), (DeviceGeneration::E810, true, true));
        for id in [PCI_DEV_ID_X710_VF, PCI_DEV_ID_X710_VF_HV, PCI_DEV_ID_X722_VF, PCI_DEV_ID_X722_A0_VF] {
            let g = DeviceGeneration::from_pci_device_id(id);
            assert_eq!((g, g.is_known_iavf(), g.prefers_flex_rx()), (DeviceGeneration::X710, true, false));
        }
        let pf = DeviceGeneration::from_pci_device_id(0x1592);
        assert_eq!((pf, pf.is_known_iavf()), (DeviceGeneration::Unknown(0x1592), false));

        assert_eq!((parse_iommu_group_name("42").unwrap(), IommuGroup::Standard(42).dev_vfio_path()), (IommuGroup::Standard(42), PathBuf::from("/dev/vfio/42")));
        assert_eq!((parse_iommu_group_name("noiommu-7").unwrap(), IommuGroup::NoIommu(7).dev_vfio_path()), (IommuGroup::NoIommu(7), PathBuf::from("/dev/vfio/noiommu-7")));
        assert!(parse_iommu_group_name("noiommu-abc").is_err());
    }

    #[test]
    fn resolve_vf_device_valid_rejected_and_noiommu_fixtures() {
        let e810 = make_fixture("e810_ok", "0000:af:01.0", "0x8086", "0x1889", Some("vfio-pci"), Some("64"), None);
        let d = resolve_vf_device_under(&e810.0, "AF:01.0", false).unwrap();
        assert_eq!((d.pci_addr.as_str(), d.vendor_id, d.device_id, d.generation, d.driver.as_str(), d.iommu_group, d.numa_node), ("0000:af:01.0", INTEL_VENDOR_ID, PCI_DEV_ID_ADAPTIVE_VF, DeviceGeneration::E810, "vfio-pci", IommuGroup::Standard(64), 1));

        let x722 = make_fixture("x722_a0", "0000:3b:02.1", "0x8086", "0x374d", Some("vfio-pci"), Some("12"), None);
        let d2 = resolve_vf_device_under(&x722.0, "0000:3b:02.1", false).unwrap();
        assert_eq!((d2.generation, d2.device_id), (DeviceGeneration::X710, PCI_DEV_ID_X722_A0_VF));

        for (tag, bdf, ven, dev, drv, kind) in [
            ("wrong_vendor", "0000:af:01.0", "0x15b3", "0x1889", Some("vfio-pci"), io::ErrorKind::Unsupported),
            ("pf_dev", "0000:af:00.0", "0x8086", "0x1592", Some("vfio-pci"), io::ErrorKind::Unsupported),
            ("kernel_drv", "0000:af:01.0", "0x8086", "0x1889", Some("iavf"), io::ErrorKind::Unsupported),
            ("unbound", "0000:af:01.0", "0x8086", "0x1889", None, io::ErrorKind::NotFound),
        ] {
            let fx = make_fixture(tag, bdf, ven, dev, drv, Some("10"), None);
            assert_eq!(resolve_vf_device_under(&fx.0, bdf, false).unwrap_err().kind(), kind);
        }

        for (tag, bdf, dev, grp, name, exp_grp, exp_gen) in [
            ("noiommu_sym", "0000:af:01.0", "0x1889", "noiommu-5", None, IommuGroup::NoIommu(5), DeviceGeneration::E810),
            ("noiommu_name", "0000:af:01.1", "0x154c", "9", Some("vfio-noiommu"), IommuGroup::NoIommu(9), DeviceGeneration::X710),
        ] {
            let fx = make_fixture(tag, bdf, "0x8086", dev, Some("vfio-pci"), Some(grp), name);
            assert_eq!(resolve_vf_device_under(&fx.0, bdf, false).unwrap_err().kind(), io::ErrorKind::Unsupported);
            let ok = resolve_vf_device_under(&fx.0, bdf, true).unwrap();
            assert_eq!((ok.iommu_group, ok.generation), (exp_grp, exp_gen));
        }
    }
}
