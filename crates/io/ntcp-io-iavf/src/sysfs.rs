//! Pure-Rust Linux sysfs PCI BDF validation, Intel IAVF device classification,
//! `vfio-pci` binding verification, and IOMMU group resolution.
//!
//! Reads `/sys/bus/pci/devices/<bdf>/{vendor,device,driver,iommu_group,numa_node}`
//! directly without external tools or C libraries. Supports offline unit tests
//! via [`resolve_vf_device_under`].

use std::{
    fs, io,
    path::{Path, PathBuf},
};

const SYSFS_ROOT: &str = "/sys";
const VFIO_PCI_DRIVER: &str = "vfio-pci";
const VFIO_NOIOMMU_GROUP_NAME: &str = "vfio-noiommu";

/// Intel PCI Vendor ID (`IAVF_INTEL_VENDOR_ID`).
pub const INTEL_VENDOR_ID: u16 = 0x8086;

/// Intel 700-series (X710 / XL710 / XXV710) SR-IOV VF (`IAVF_DEV_ID_VF`).
pub const PCI_DEV_ID_X710_VF: u16 = 0x154C;
/// Intel 700-series Hyper-V SR-IOV VF (`IAVF_DEV_ID_VF_HV`).
pub const PCI_DEV_ID_X710_VF_HV: u16 = 0x1571;
/// Intel Adaptive VF — E810 and newer generations (`IAVF_DEV_ID_ADAPTIVE_VF`).
pub const PCI_DEV_ID_ADAPTIVE_VF: u16 = 0x1889;
/// Intel X722 SR-IOV VF (`IAVF_DEV_ID_X722_VF`).
pub const PCI_DEV_ID_X722_VF: u16 = 0x37CD;
/// Intel X722 A0 SR-IOV VF (`IAVF_DEV_ID_X722_A0_VF`).
pub const PCI_DEV_ID_X722_A0_VF: u16 = 0x374D;

/// Intel IAVF hardware generation classified from PCI device ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceGeneration {
    /// Intel E810 / Adaptive VF (`0x1889`): first-class 32B Flex RX
    /// (`RXDID=22`), FDIR flow steering, and PTP RX timestamps.
    E810,
    /// Intel 700-series VF (`0x154C`, `0x1571`, `0x37CD`, `0x374D`): 32B
    /// Legacy RX compatibility mode.
    X710,
    /// Unrecognized PCI device ID.
    Unknown(u16),
}

impl DeviceGeneration {
    /// Classify an Intel PCI device ID (verified against DPDK 26.03
    /// `iavf_devids.h`).
    #[inline]
    pub const fn from_pci_device_id(device_id: u16) -> Self {
        match device_id {
            PCI_DEV_ID_ADAPTIVE_VF => Self::E810,
            PCI_DEV_ID_X710_VF
            | PCI_DEV_ID_X710_VF_HV
            | PCI_DEV_ID_X722_VF
            | PCI_DEV_ID_X722_A0_VF => Self::X710,
            other => Self::Unknown(other),
        }
    }

    /// Returns `true` for known Intel IAVF SR-IOV VF device IDs.
    #[inline]
    pub const fn is_known_iavf(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }

    /// Returns `true` when this device generation natively prefers 32-byte Flex
    /// RX descriptors (`RXDID=22`).
    #[inline]
    pub const fn prefers_flex_rx(self) -> bool {
        matches!(self, Self::E810)
    }
}

/// Linux VFIO IOMMU group identity for a bound `vfio-pci` device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IommuGroup {
    /// Standard hardware IOMMU group (`/dev/vfio/<group_id>`).
    Standard(u32),
    /// Unsafe VFIO no-IOMMU group (`/dev/vfio/noiommu-<group_id>`).
    NoIommu(u32),
}

impl IommuGroup {
    /// Numeric Linux IOMMU group ID.
    #[inline]
    pub const fn group_id(self) -> u32 {
        match self {
            Self::Standard(id) | Self::NoIommu(id) => id,
        }
    }

    /// Returns `true` if this device uses VFIO no-IOMMU mode.
    #[inline]
    pub const fn is_noiommu(self) -> bool {
        matches!(self, Self::NoIommu(_))
    }

    /// Character device path under `/dev/vfio/` for opening this group.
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
    /// Canonical lowercase PCI BDF address (`"dddd:bb:dd.f"`, e.g. `"0000:af:01.0"`).
    pub pci_addr: String,
    /// PCI Vendor ID (always [`INTEL_VENDOR_ID`] = `0x8086`).
    pub vendor_id: u16,
    /// PCI Device ID (e.g. `0x1889` for E810 Adaptive VF).
    pub device_id: u16,
    /// Classified Intel IAVF generation.
    pub generation: DeviceGeneration,
    /// Bound kernel driver basename (verified `"vfio-pci"`).
    pub driver: String,
    /// Resolved VFIO IOMMU group (standard or no-IOMMU).
    pub iommu_group: IommuGroup,
    /// PCI NUMA node (`-1` if unavailable or single-node system).
    pub numa_node: i32,
}

/// Normalize a PCI BDF string (`"0000:af:01.0"`, `"0000:AF:01.0"`, or short
/// `"af:01.0"`) into canonical lowercase `"dddd:bb:dd.f"` form.
///
/// Returns `None` if `spec` is not a syntactically valid PCI BDF address.
pub fn normalize_pci_addr(spec: &str) -> Option<String> {
    let bytes = spec.as_bytes();
    let is_hex = |b: u8| b.is_ascii_hexdigit();
    let is_func = |b: u8| matches!(b, b'0'..=b'7');

    match bytes.len() {
        // Short form: "bb:dd.f" (7 chars)
        7 if is_hex(bytes[0])
            && is_hex(bytes[1])
            && bytes[2] == b':'
            && is_hex(bytes[3])
            && is_hex(bytes[4])
            && bytes[5] == b'.'
            && is_func(bytes[6]) =>
        {
            Some(format!("0000:{}", spec.to_ascii_lowercase()))
        }
        // Full form: "dddd:bb:dd.f" (12 chars)
        12 if is_hex(bytes[0])
            && is_hex(bytes[1])
            && is_hex(bytes[2])
            && is_hex(bytes[3])
            && bytes[4] == b':'
            && is_hex(bytes[5])
            && is_hex(bytes[6])
            && bytes[7] == b':'
            && is_hex(bytes[8])
            && is_hex(bytes[9])
            && bytes[10] == b'.'
            && is_func(bytes[11]) =>
        {
            Some(spec.to_ascii_lowercase())
        }
        _ => None,
    }
}

/// Parse a sysfs hexadecimal `u16` attribute such as `"0x8086\n"` or `"0x1889\n"`.
pub fn parse_hex_u16(text: &str) -> io::Result<u16> {
    let trimmed = text.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("empty PCI hex attribute {trimmed:?}"),
        ));
    }
    u16::from_str_radix(hex, 16).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid PCI hex u16 attribute {trimmed:?}"),
        )
    })
}

/// Parse an `iommu_group` basename (`"42"` or `"noiommu-42"`).
pub fn parse_iommu_group_name(name: &str) -> io::Result<IommuGroup> {
    let trimmed = name.trim();
    if let Some(rest) = trimmed.strip_prefix("noiommu-") {
        let id = rest.parse::<u32>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid noiommu group name {trimmed:?}"),
            )
        })?;
        return Ok(IommuGroup::NoIommu(id));
    }
    let id = trimmed.parse::<u32>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid iommu_group name {trimmed:?}"),
        )
    })?;
    Ok(IommuGroup::Standard(id))
}

/// Resolve and validate an Intel IAVF SR-IOV VF under `/sys`.
pub fn resolve_vf_device(bdf: &str, allow_noiommu: bool) -> io::Result<ResolvedVfDevice> {
    resolve_vf_device_under(Path::new(SYSFS_ROOT), bdf, allow_noiommu)
}

/// Resolve and validate an Intel IAVF SR-IOV VF under an arbitrary `sysfs_root`
/// (used by offline unit tests and custom sysfs mounts).
pub fn resolve_vf_device_under(
    sysfs_root: &Path,
    bdf: &str,
    allow_noiommu: bool,
) -> io::Result<ResolvedVfDevice> {
    let pci_addr = normalize_pci_addr(bdf).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid PCI BDF address {bdf:?} (expected DDDD:BB:DD.F or BB:DD.F)"),
        )
    })?;

    let dev_dir = sysfs_root.join("bus/pci/devices").join(&pci_addr);
    if !dev_dir.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("PCI device {pci_addr} not found at {}", dev_dir.display()),
        ));
    }

    let vendor_id = parse_hex_u16(&fs::read_to_string(dev_dir.join("vendor"))?)?;
    if vendor_id != INTEL_VENDOR_ID {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "PCI device {pci_addr} has vendor {vendor_id:#06x}, expected Intel {INTEL_VENDOR_ID:#06x}"
            ),
        ));
    }

    let device_id = parse_hex_u16(&fs::read_to_string(dev_dir.join("device"))?)?;
    let generation = DeviceGeneration::from_pci_device_id(device_id);
    if !generation.is_known_iavf() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "PCI device {pci_addr} (device ID {device_id:#06x}) is not a supported Intel IAVF SR-IOV VF"
            ),
        ));
    }

    let driver = read_symlink_basename(&dev_dir.join("driver")).map_err(|err| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "PCI device {pci_addr} has no bound kernel driver (expected {VFIO_PCI_DRIVER:?}): {err}"
            ),
        )
    })?;
    if driver != VFIO_PCI_DRIVER {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "PCI device {pci_addr} is bound to driver {driver:?}; bind it to {VFIO_PCI_DRIVER:?} first"
            ),
        ));
    }

    let iommu_group_path = dev_dir.join("iommu_group");
    let group_basename = read_symlink_basename(&iommu_group_path).map_err(|err| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("PCI device {pci_addr} has no sysfs iommu_group: {err}"),
        )
    })?;
    let mut iommu_group = parse_iommu_group_name(&group_basename)?;

    // Linux's `vfio_noiommu_group_alloc` creates `/sys/kernel/iommu_groups/<N>`
    // with numeric basename `<N>` and `iommu_group/name == "vfio-noiommu"`.
    if let IommuGroup::Standard(id) = iommu_group
        && let Ok(group_name) = fs::read_to_string(iommu_group_path.join("name"))
        && group_name.trim() == VFIO_NOIOMMU_GROUP_NAME
    {
        iommu_group = IommuGroup::NoIommu(id);
    }

    if iommu_group.is_noiommu() && !allow_noiommu {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "PCI device {pci_addr} is in VFIO noiommu group {}; set allow_noiommu = true to opt in",
                iommu_group.group_id()
            ),
        ));
    }

    let numa_node = fs::read_to_string(dev_dir.join("numa_node"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(-1);

    Ok(ResolvedVfDevice {
        pci_addr,
        vendor_id,
        device_id,
        generation,
        driver,
        iommu_group,
        numa_node,
    })
}

fn read_symlink_basename(link_path: &Path) -> io::Result<String> {
    let target = fs::read_link(link_path)?;
    target
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("symlink {} has invalid UTF-8 basename", link_path.display()),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_sysfs_fixture(
        tag: &str,
        bdf: &str,
        vendor: &str,
        device: &str,
        driver: Option<&str>,
        iommu_group: Option<&str>,
        iommu_group_name: Option<&str>,
    ) -> TempDirGuard {
        let root =
            std::env::temp_dir().join(format!("ntcp_iavf_sysfs_test_{}_{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let dev_dir = root.join("bus/pci/devices").join(bdf);
        fs::create_dir_all(&dev_dir).unwrap();
        fs::write(dev_dir.join("vendor"), format!("{vendor}\n")).unwrap();
        fs::write(dev_dir.join("device"), format!("{device}\n")).unwrap();
        fs::write(dev_dir.join("numa_node"), "1\n").unwrap();

        if let Some(drv) = driver {
            let drv_dir = root.join("bus/pci/drivers").join(drv);
            fs::create_dir_all(&drv_dir).unwrap();
            symlink(&drv_dir, dev_dir.join("driver")).unwrap();
        }

        if let Some(grp) = iommu_group {
            let grp_dir = root.join("kernel/iommu_groups").join(grp);
            fs::create_dir_all(&grp_dir).unwrap();
            if let Some(name) = iommu_group_name {
                fs::write(grp_dir.join("name"), format!("{name}\n")).unwrap();
            }
            symlink(&grp_dir, dev_dir.join("iommu_group")).unwrap();
        }

        TempDirGuard(root)
    }

    #[test]
    fn pci_bdf_normalization_handles_full_short_uppercase_and_invalid() {
        assert_eq!(
            normalize_pci_addr("0000:af:01.0").as_deref(),
            Some("0000:af:01.0")
        );
        assert_eq!(
            normalize_pci_addr("0000:AF:01.7").as_deref(),
            Some("0000:af:01.7")
        );
        assert_eq!(
            normalize_pci_addr("af:01.0").as_deref(),
            Some("0000:af:01.0")
        );
        assert_eq!(
            normalize_pci_addr("AF:0B.3").as_deref(),
            Some("0000:af:0b.3")
        );
        assert_eq!(normalize_pci_addr(""), None);
        assert_eq!(normalize_pci_addr("0000:af:01.8"), None);
        assert_eq!(normalize_pci_addr("0000:zz:01.0"), None);
        assert_eq!(normalize_pci_addr("eth0"), None);
        assert_eq!(normalize_pci_addr("0000:af:01.0/extra"), None);
    }

    #[test]
    fn device_generation_classifies_all_iavf_ids() {
        assert_eq!(
            DeviceGeneration::from_pci_device_id(PCI_DEV_ID_ADAPTIVE_VF),
            DeviceGeneration::E810
        );
        assert!(DeviceGeneration::E810.is_known_iavf());
        assert!(DeviceGeneration::E810.prefers_flex_rx());

        for id in [
            PCI_DEV_ID_X710_VF,
            PCI_DEV_ID_X710_VF_HV,
            PCI_DEV_ID_X722_VF,
            PCI_DEV_ID_X722_A0_VF,
        ] {
            let generation = DeviceGeneration::from_pci_device_id(id);
            assert_eq!(generation, DeviceGeneration::X710);
            assert!(generation.is_known_iavf());
            assert!(!generation.prefers_flex_rx());
        }

        // E810 PF device ID (0x1592) must be rejected as Unknown.
        let pf = DeviceGeneration::from_pci_device_id(0x1592);
        assert_eq!(pf, DeviceGeneration::Unknown(0x1592));
        assert!(!pf.is_known_iavf());
    }

    #[test]
    fn parse_hex_u16_and_iommu_group_names() {
        assert_eq!(parse_hex_u16("0x8086\n").unwrap(), 0x8086);
        assert_eq!(parse_hex_u16("0X1889").unwrap(), 0x1889);
        assert_eq!(parse_hex_u16("154c").unwrap(), 0x154C);
        assert!(parse_hex_u16("").is_err());
        assert!(parse_hex_u16("0x10000").is_err());

        assert_eq!(
            parse_iommu_group_name("42").unwrap(),
            IommuGroup::Standard(42)
        );
        assert_eq!(
            IommuGroup::Standard(42).dev_vfio_path(),
            PathBuf::from("/dev/vfio/42")
        );
        assert_eq!(
            parse_iommu_group_name("noiommu-7").unwrap(),
            IommuGroup::NoIommu(7)
        );
        assert_eq!(
            IommuGroup::NoIommu(7).dev_vfio_path(),
            PathBuf::from("/dev/vfio/noiommu-7")
        );
        assert!(parse_iommu_group_name("noiommu-abc").is_err());
    }

    #[test]
    fn resolve_e810_and_x710_vf_from_sysfs_fixture() {
        let e810 = make_sysfs_fixture(
            "e810_ok",
            "0000:af:01.0",
            "0x8086",
            "0x1889",
            Some("vfio-pci"),
            Some("64"),
            None,
        );
        let dev = resolve_vf_device_under(&e810.0, "AF:01.0", false).unwrap();
        assert_eq!(dev.pci_addr, "0000:af:01.0");
        assert_eq!(dev.vendor_id, INTEL_VENDOR_ID);
        assert_eq!(dev.device_id, PCI_DEV_ID_ADAPTIVE_VF);
        assert_eq!(dev.generation, DeviceGeneration::E810);
        assert_eq!(dev.driver, "vfio-pci");
        assert_eq!(dev.iommu_group, IommuGroup::Standard(64));
        assert_eq!(dev.numa_node, 1);

        let x722 = make_sysfs_fixture(
            "x722_a0",
            "0000:3b:02.1",
            "0x8086",
            "0x374d",
            Some("vfio-pci"),
            Some("12"),
            None,
        );
        let dev2 = resolve_vf_device_under(&x722.0, "0000:3b:02.1", false).unwrap();
        assert_eq!(dev2.generation, DeviceGeneration::X710);
        assert_eq!(dev2.device_id, PCI_DEV_ID_X722_A0_VF);
    }

    #[test]
    fn resolve_rejects_wrong_vendor_non_vf_and_non_vfio_driver() {
        let wrong_vendor = make_sysfs_fixture(
            "wrong_vendor",
            "0000:af:01.0",
            "0x15b3",
            "0x1889",
            Some("vfio-pci"),
            Some("10"),
            None,
        );
        assert_eq!(
            resolve_vf_device_under(&wrong_vendor.0, "0000:af:01.0", false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );

        let pf_dev = make_sysfs_fixture(
            "pf_dev",
            "0000:af:00.0",
            "0x8086",
            "0x1592",
            Some("vfio-pci"),
            Some("10"),
            None,
        );
        assert_eq!(
            resolve_vf_device_under(&pf_dev.0, "0000:af:00.0", false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );

        let kernel_drv = make_sysfs_fixture(
            "kernel_drv",
            "0000:af:01.0",
            "0x8086",
            "0x1889",
            Some("iavf"),
            Some("10"),
            None,
        );
        assert_eq!(
            resolve_vf_device_under(&kernel_drv.0, "0000:af:01.0", false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );

        let unbound = make_sysfs_fixture(
            "unbound",
            "0000:af:01.0",
            "0x8086",
            "0x1889",
            None,
            Some("10"),
            None,
        );
        assert_eq!(
            resolve_vf_device_under(&unbound.0, "0000:af:01.0", false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn resolve_enforces_allow_noiommu_for_both_symlink_and_group_name() {
        // Case 1: symlink basename is `noiommu-5`
        let f1 = make_sysfs_fixture(
            "noiommu_sym",
            "0000:af:01.0",
            "0x8086",
            "0x1889",
            Some("vfio-pci"),
            Some("noiommu-5"),
            None,
        );
        assert_eq!(
            resolve_vf_device_under(&f1.0, "0000:af:01.0", false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        let dev1 = resolve_vf_device_under(&f1.0, "0000:af:01.0", true).unwrap();
        assert_eq!(dev1.iommu_group, IommuGroup::NoIommu(5));

        // Case 2: Linux kernel style numeric group `9` with `iommu_group/name == "vfio-noiommu"`
        let f2 = make_sysfs_fixture(
            "noiommu_name",
            "0000:af:01.1",
            "0x8086",
            "0x154c",
            Some("vfio-pci"),
            Some("9"),
            Some("vfio-noiommu"),
        );
        assert_eq!(
            resolve_vf_device_under(&f2.0, "0000:af:01.1", false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        let dev2 = resolve_vf_device_under(&f2.0, "0000:af:01.1", true).unwrap();
        assert_eq!(dev2.iommu_group, IommuGroup::NoIommu(9));
        assert_eq!(dev2.generation, DeviceGeneration::X710);
    }
}
