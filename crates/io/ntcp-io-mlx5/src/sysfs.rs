//! Pure-Rust Linux sysfs device resolution and non-owner `SIOCETHTOOL` stats reader for `mlx5`.

use ntcp_io::{DeviceCounters, lock_unpoisoned, read_numa_node, read_trimmed};
pub use ntcp_io::{normalize_pci_addr, parse_mac_address};
use std::{
    ffi::c_char,
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Mutex,
};

const SYSFS_ROOT: &str = "/sys";
const SIOCETHTOOL: libc::Ioctl = 0x8946 as libc::Ioctl;
const ETHTOOL_GSTRINGS: u32 = 0x0000_001b;
const ETHTOOL_GSTATS: u32 = 0x0000_001d;
const ETHTOOL_GSSET_INFO: u32 = 0x0000_0037;
const ETH_SS_STATS: u32 = 1;
const ETH_GSTRING_LEN: usize = 32;
const MAX_ETHTOOL_STATS: usize = 65_536;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedDevice {
    pub ibdev_name: String,
    pub rdma_port_num: u8,
    pub netdev_name: String,
    pub pci_addr: String,
    pub mac_address: [u8; 6],
    pub mtu: u32,
    pub numa_node: i32,
}

fn not_found(msg: String) -> io::Error { io::Error::new(io::ErrorKind::NotFound, msg) }

pub fn resolve_device(spec: &str) -> io::Result<ResolvedDevice> {
    resolve_device_under(Path::new(SYSFS_ROOT), spec)
}

pub fn resolve_device_under(sysfs_root: &Path, spec: &str) -> io::Result<ResolvedDevice> {
    if spec.is_empty() || spec.contains('\0') || spec.contains('/') || matches!(spec, "." | "..") {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid device specifier {spec:?}")));
    }
    let (ib_class, net_class) = (sysfs_root.join("class/infiniband"), sysfs_root.join("class/net"));

    if let Some(pci) = normalize_pci_addr(spec) {
        let ibdev = find_ibdev_by_pci(&ib_class, &pci)?
            .ok_or_else(|| not_found(format!("no RDMA device in sysfs for PCI {pci}")))?;
        let ib_path = ib_class.join(&ibdev);
        let netdev = find_netdev_for_ibdev(&ib_path, &net_class, &pci)?
            .ok_or_else(|| not_found(format!("no netdev for RDMA device {ibdev} ({pci})")))?;
        return build_resolved_device(&ib_path, &net_class.join(&netdev), ibdev, netdev, pci);
    }

    let ib_path = ib_class.join(spec);
    if ib_path.exists() {
        let pci = read_pci_addr_from_device_link(&ib_path.join("device"))?;
        let netdev = find_netdev_for_ibdev(&ib_path, &net_class, &pci)?
            .ok_or_else(|| not_found(format!("no netdev for RDMA device {spec} ({pci})")))?;
        return build_resolved_device(&ib_path, &net_class.join(&netdev), spec.to_owned(), netdev, pci);
    }

    let net_path = net_class.join(spec);
    if net_path.exists() {
        let pci = read_pci_addr_from_device_link(&net_path.join("device"))
            .map_err(|e| not_found(format!("netdev {spec} has no backing PCI device: {e}")))?;
        let ibdev = find_ibdev_for_netdev(&net_path, &ib_class, &pci)?
            .ok_or_else(|| not_found(format!("no RDMA device for netdev {spec} ({pci})")))?;
        return build_resolved_device(&ib_class.join(&ibdev), &net_path, ibdev, spec.to_owned(), pci);
    }

    Err(not_found(format!("device {spec:?} not found as PCI address, RDMA device, or netdev")))
}

fn sorted_dir_names(dir: &Path) -> io::Result<Vec<String>> {
    let mut names: Vec<String> = fs::read_dir(dir)?
        .filter_map(|e| e.ok()?.file_name().to_str().map(str::to_owned))
        .collect();
    names.sort();
    Ok(names)
}

fn read_pci_addr_from_device_link(link: &Path) -> io::Result<String> {
    let target = fs::canonicalize(link).or_else(|_| fs::read_link(link))?;
    let base = target.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, format!("cannot read PCI from {}", link.display()))
    })?;
    normalize_pci_addr(base).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, format!("non-PCI basename {base:?} from {}", link.display()))
    })
}

fn find_by_pci(class_dir: &Path, target_pci: &str) -> Vec<String> {
    sorted_dir_names(class_dir).unwrap_or_default().into_iter()
        .filter(|name| read_pci_addr_from_device_link(&class_dir.join(name).join("device")).ok().as_deref() == Some(target_pci))
        .collect()
}

fn find_ibdev_by_pci(ib_class: &Path, target_pci: &str) -> io::Result<Option<String>> {
    Ok(find_by_pci(ib_class, target_pci).into_iter().next())
}

fn find_ibdev_for_netdev(netdev_path: &Path, ib_class: &Path, target_pci: &str) -> io::Result<Option<String>> {
    if let Ok(names) = sorted_dir_names(&netdev_path.join("device/infiniband"))
        && let Some(first) = names.into_iter().next()
    {
        return Ok(Some(first));
    }
    find_ibdev_by_pci(ib_class, target_pci)
}

fn find_netdev_for_ibdev(ibdev_path: &Path, net_class: &Path, target_pci: &str) -> io::Result<Option<String>> {
    let direct_dir = ibdev_path.join("device/net");
    if let Ok(names) = sorted_dir_names(&direct_dir) && !names.is_empty() {
        return Ok(pick_primary_netdev(&direct_dir, names));
    }
    Ok(pick_primary_netdev(net_class, find_by_pci(net_class, target_pci)))
}

fn pick_primary_netdev(dir: &Path, names: Vec<String>) -> Option<String> {
    if names.len() <= 1 { return names.into_iter().next(); }
    names.iter()
        .find(|n| read_parsed::<u32>(&dir.join(n).join("dev_port")).ok() == Some(0))
        .cloned()
        .or_else(|| names.into_iter().next())
}

fn build_resolved_device(
    ib_path: &Path,
    net_path: &Path,
    ibdev_name: String,
    netdev_name: String,
    pci_addr: String,
) -> io::Result<ResolvedDevice> {
    let mac_address = parse_mac_address(&read_trimmed(&net_path.join("address"))?)?;
    let mtu: u32 = read_parsed(&net_path.join("mtu"))?;
    if mtu == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("netdev {netdev_name} reported zero MTU")));
    }
    Ok(ResolvedDevice {
        ibdev_name,
        rdma_port_num: resolve_rdma_port_num(ib_path, net_path),
        netdev_name,
        pci_addr,
        mac_address,
        mtu,
        numa_node: read_numa_node(&ib_path.join("device")),
    })
}

fn resolve_rdma_port_num(ib_path: &Path, net_path: &Path) -> u8 {
    let ports_dir = ib_path.join("ports");
    if let Ok(dev_port) = read_parsed::<u32>(&net_path.join("dev_port"))
        && let Some(cand) = dev_port.checked_add(1).and_then(|p| u8::try_from(p).ok())
        && cand > 0
        && (!ports_dir.exists() || ports_dir.join(cand.to_string()).exists())
    {
        return cand;
    }
    sorted_dir_names(&ports_dir).ok()
        .and_then(|ns| ns.into_iter().filter_map(|n| n.parse::<u8>().ok()).filter(|&p| p > 0).min())
        .unwrap_or(1)
}

fn read_parsed<T: FromStr>(path: &Path) -> io::Result<T> {
    let raw = read_trimmed(path)?;
    raw.parse::<T>().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, format!("invalid value {raw:?} in {}", path.display()))
    })
}

// ============================================================================
// Non-owner `SIOCETHTOOL` stats reader (`ETHTOOL_GSTATS`)
// ============================================================================

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EthtoolStatIndices {
    pub rx_out_of_buffer: Option<usize>,
    pub rx_missed_errors: Option<usize>,
    pub rx_discards_phy: Option<usize>,
    pub rx_steer_missed_packets: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EthtoolStatsSnapshot {
    pub rx_out_of_buffer: Option<u64>,
    pub rx_missed_errors: Option<u64>,
    pub rx_discards_phy: Option<u64>,
    pub rx_steer_missed_packets: Option<u64>,
}

impl EthtoolStatsSnapshot {
    #[inline]
    pub const fn rx_missed(&self) -> Option<u64> {
        match self.rx_out_of_buffer { Some(v) => Some(v), None => self.rx_missed_errors }
    }
}

pub fn parse_ethtool_stat_indices(strings_data: &[u8], count: usize) -> EthtoolStatIndices {
    let mut indices = EthtoolStatIndices::default();
    for idx in 0..count.min(strings_data.len() / ETH_GSTRING_LEN) {
        let entry = &strings_data[idx * ETH_GSTRING_LEN..(idx + 1) * ETH_GSTRING_LEN];
        let end = entry.iter().position(|&b| b == 0).unwrap_or(ETH_GSTRING_LEN);
        match std::str::from_utf8(&entry[..end]) {
            Ok("rx_out_of_buffer") => indices.rx_out_of_buffer = Some(idx),
            Ok("rx_missed_errors") => indices.rx_missed_errors = Some(idx),
            Ok("rx_discards_phy") => indices.rx_discards_phy = Some(idx),
            Ok("rx_steer_missed_packets") => indices.rx_steer_missed_packets = Some(idx),
            _ => {}
        }
    }
    indices
}

pub fn extract_ethtool_stats(values: &[u64], indices: EthtoolStatIndices) -> EthtoolStatsSnapshot {
    let get = |opt: Option<usize>| opt.and_then(|i| values.get(i).copied());
    EthtoolStatsSnapshot {
        rx_out_of_buffer: get(indices.rx_out_of_buffer),
        rx_missed_errors: get(indices.rx_missed_errors),
        rx_discards_phy: get(indices.rx_discards_phy),
        rx_steer_missed_packets: get(indices.rx_steer_missed_packets),
    }
}

#[repr(C)]
struct EthtoolSsetInfo { cmd: u32, reserved: u32, sset_mask: u64, data: [u32; 1] }

#[derive(Default)]
struct EthtoolCache {
    n_stats: usize,
    indices: EthtoolStatIndices,
    strings_loaded: bool,
    stats_buf: Vec<u64>,
}

/// Non-owner `SIOCETHTOOL` stats reader with fallback to sysfs `rx_missed_errors` / `0`.
pub struct EthtoolStatsReader {
    netdev_name: String,
    ifr_name: [c_char; libc::IFNAMSIZ],
    sysfs_rx_missed_path: PathBuf,
    sock: Result<OwnedFd, Option<i32>>,
    cache: Mutex<EthtoolCache>,
}

impl std::fmt::Debug for EthtoolStatsReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EthtoolStatsReader")
            .field("netdev_name", &self.netdev_name)
            .field("has_socket", &self.sock.is_ok())
            .finish()
    }
}

impl EthtoolStatsReader {
    pub fn new(netdev_name: impl Into<String>) -> Self {
        Self::new_with_sysfs_root(netdev_name, Path::new(SYSFS_ROOT))
    }

    pub fn new_with_sysfs_root(netdev_name: impl Into<String>, sysfs_root: &Path) -> Self {
        let netdev_name = netdev_name.into();
        let mut ifr_name = [0 as c_char; libc::IFNAMSIZ];
        let valid = !netdev_name.is_empty() && netdev_name.len() < libc::IFNAMSIZ && !netdev_name.contains('\0');
        let sock = if valid {
            for (dst, &src) in ifr_name.iter_mut().zip(netdev_name.as_bytes()) { *dst = src as c_char; }
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
            if fd >= 0 { Ok(unsafe { OwnedFd::from_raw_fd(fd) }) } else { Err(io::Error::last_os_error().raw_os_error()) }
        } else {
            Err(None)
        };
        let sysfs_rx_missed_path = sysfs_root.join("class/net").join(&netdev_name).join("statistics/rx_missed_errors");
        Self { netdev_name, ifr_name, sysfs_rx_missed_path, sock, cache: Mutex::new(EthtoolCache::default()) }
    }

    pub fn query_ethtool(&self) -> io::Result<EthtoolStatsSnapshot> {
        let fd = match &self.sock {
            Ok(sock) => sock.as_raw_fd(),
            Err(Some(errno)) => return Err(io::Error::from_raw_os_error(*errno)),
            Err(None) => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid netdev name {:?}", self.netdev_name))),
        };
        let mut cache = lock_unpoisoned(&self.cache);

        let n_stats = self.query_stat_count(fd)?;
        if n_stats == 0 { return Ok(EthtoolStatsSnapshot::default()); }
        if n_stats > MAX_ETHTOOL_STATS {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("implausible ethtool stat count {n_stats}")));
        }
        if !cache.strings_loaded || cache.n_stats != n_stats {
            cache.indices = self.query_stat_indices(fd, n_stats)?;
            cache.n_stats = n_stats;
            cache.strings_loaded = true;
        }
        if cache.stats_buf.len() < 1 + n_stats {
            cache.stats_buf.resize(1 + n_stats, 0);
        }
        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(&ETHTOOL_GSTATS.to_ne_bytes());
        hdr[4..8].copy_from_slice(&(n_stats as u32).to_ne_bytes());
        cache.stats_buf[0] = u64::from_ne_bytes(hdr);
        self.do_ethtool_ioctl(fd, cache.stats_buf.as_mut_ptr().cast())?;

        let ret_hdr = cache.stats_buf[0].to_ne_bytes();
        let valid_n = (u32::from_ne_bytes(ret_hdr[4..8].try_into().unwrap()) as usize).min(n_stats);
        Ok(extract_ethtool_stats(&cache.stats_buf[1..1 + valid_n], cache.indices))
    }

    pub fn read_rx_missed(&self) -> io::Result<u64> {
        resolve_rx_missed(self.query_ethtool(), &self.sysfs_rx_missed_path)
    }

    pub fn device_counters(&self) -> io::Result<DeviceCounters> {
        self.device_counters_with_rx_nombuf(0)
    }

    pub fn device_counters_with_rx_nombuf(&self, rx_nombuf: u64) -> io::Result<DeviceCounters> {
        Ok(DeviceCounters { rx_nombuf, rx_missed: self.read_rx_missed()?, tx_nombuf: 0 })
    }

    fn query_stat_count(&self, fd: i32) -> io::Result<usize> {
        let mut info = EthtoolSsetInfo { cmd: ETHTOOL_GSSET_INFO, reserved: 0, sset_mask: 1u64 << ETH_SS_STATS, data: [0] };
        self.do_ethtool_ioctl(fd, (&mut info as *mut EthtoolSsetInfo).cast())?;
        Ok(if (info.sset_mask & (1u64 << ETH_SS_STATS)) == 0 { 0 } else { info.data[0] as usize })
    }

    fn query_stat_indices(&self, fd: i32, n_stats: usize) -> io::Result<EthtoolStatIndices> {
        let mut buf = vec![0u32; 3 + (n_stats * ETH_GSTRING_LEN) / 4];
        (buf[0], buf[1], buf[2]) = (ETHTOOL_GSTRINGS, ETH_SS_STATS, n_stats as u32);
        self.do_ethtool_ioctl(fd, buf.as_mut_ptr().cast())?;
        let ret_len = (buf[2] as usize).min(n_stats);
        let bytes = unsafe { std::slice::from_raw_parts(buf[3..].as_ptr().cast::<u8>(), n_stats * ETH_GSTRING_LEN) };
        Ok(parse_ethtool_stat_indices(bytes, ret_len))
    }

    fn do_ethtool_ioctl(&self, fd: i32, data: *mut libc::c_void) -> io::Result<()> {
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        ifr.ifr_name = self.ifr_name;
        ifr.ifr_ifru.ifru_data = data.cast::<c_char>();
        if unsafe { libc::ioctl(fd, SIOCETHTOOL, &mut ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn is_ethtool_unsupported(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Unsupported
        || matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS))
}

fn resolve_rx_missed(ethtool: io::Result<EthtoolStatsSnapshot>, sysfs_path: &Path) -> io::Result<u64> {
    match ethtool {
        Ok(snap) => match snap.rx_missed() {
            Some(val) => Ok(val),
            None => read_parsed::<u64>(sysfs_path),
        },
        Err(err) if is_ethtool_unsupported(&err) => read_parsed::<u64>(sysfs_path),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn add_pci_dev(root: &Path, rel_pci: &str, ibdev: &str, ports: &[u8], numa: Option<i32>, netdevs: &[(&str, &str, u32, u32)]) {
        let pci = root.join(rel_pci);
        fs::create_dir_all(root.join("class/infiniband")).unwrap();
        fs::create_dir_all(root.join("class/net")).unwrap();
        for &p in ports {
            fs::create_dir_all(pci.join(format!("infiniband/{ibdev}/ports/{p}"))).unwrap();
        }
        if let Some(n) = numa { fs::write(pci.join("numa_node"), format!("{n}\n")).unwrap(); }
        symlink(&pci, pci.join(format!("infiniband/{ibdev}/device"))).unwrap();
        symlink(pci.join(format!("infiniband/{ibdev}")), root.join(format!("class/infiniband/{ibdev}"))).unwrap();
        for &(name, mac, mtu, dev_port) in netdevs {
            let nd = pci.join(format!("net/{name}"));
            fs::create_dir_all(nd.join("statistics")).unwrap();
            fs::write(nd.join("address"), format!("{mac}\n")).unwrap();
            fs::write(nd.join("mtu"), format!("{mtu}\n")).unwrap();
            fs::write(nd.join("dev_port"), format!("{dev_port}\n")).unwrap();
            symlink(&pci, nd.join("device")).unwrap();
            symlink(&nd, root.join(format!("class/net/{name}"))).unwrap();
        }
    }

    #[test]
    fn pci_mac_and_sysfs_resolution_single_and_multi_port() {
        for (inp, exp) in [
            ("0000:3b:00.0", Some("0000:3b:00.0")), ("0000:3B:0A.1", Some("0000:3b:0a.1")),
            ("3b:00.0", Some("0000:3b:00.0")), ("AF:12.7", Some("0000:af:12.7")),
            ("3b:00.8", None), ("data0", None), ("mlx5_0", None), ("0000:3b:00", None), ("", None),
        ] {
            assert_eq!(normalize_pci_addr(inp).as_deref(), exp);
        }
        assert_eq!(parse_mac_address("04:3f:72:dc:20:b4\n").unwrap(), [0x04, 0x3f, 0x72, 0xdc, 0x20, 0xb4]);
        for bad in ["04:3f:72:dc:20", "04:3f:72:dc:20:b4:00", "04:3f:72:dc:20:zz"] {
            assert_eq!(parse_mac_address(bad).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }

        let root = std::env::temp_dir().join(format!("ntcp_mlx5_sysfs_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        add_pci_dev(&root, "devices/pci0000:3a/0000:3b:00.0", "mlx5_0", &[1], Some(0), &[("data0", "04:3f:72:dc:20:b4", 1500, 0)]);
        add_pci_dev(&root, "devices/pci0000:3a/0000:3b:00.1", "mlx5_1", &[1], Some(1), &[("data1", "04:3f:72:dc:20:b5", 9000, 0)]);
        add_pci_dev(&root, "devices/pci0000:00/0000:05:00.0", "mlx5_mp0", &[1, 2], None, &[("eth_p0", "02:00:00:00:00:01", 1500, 0), ("eth_p1", "02:00:00:00:00:02", 4096, 1)]);
        fs::create_dir_all(root.join("class/net/lo")).unwrap();

        let exp0 = ResolvedDevice {
            ibdev_name: "mlx5_0".into(), rdma_port_num: 1, netdev_name: "data0".into(),
            pci_addr: "0000:3b:00.0".into(), mac_address: [0x04, 0x3f, 0x72, 0xdc, 0x20, 0xb4], mtu: 1500, numa_node: 0,
        };
        for sel in ["data0", "mlx5_0", "0000:3b:00.0", "3b:00.0"] {
            assert_eq!(resolve_device_under(&root, sel).unwrap(), exp0);
        }
        assert_eq!(resolve_device_under(&root, "3B:00.1").unwrap().mtu, 9000);
        assert_eq!(resolve_device_under(&root, "eth_p0").unwrap().rdma_port_num, 1);
        let p1 = resolve_device_under(&root, "eth_p1").unwrap();
        assert_eq!((p1.ibdev_name.as_str(), p1.rdma_port_num, p1.mtu, p1.numa_node), ("mlx5_mp0", 2, 4096, -1));
        assert_eq!(resolve_device_under(&root, "05:00.0").unwrap().netdev_name, "eth_p0");

        assert_eq!(resolve_device_under(&root, "lo").unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(resolve_device_under(&root, "../etc").unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(resolve_device_under(&root, "").unwrap_err().kind(), io::ErrorKind::InvalidInput);

        let lo_stats = root.join("class/net/lo/statistics");
        fs::create_dir_all(&lo_stats).unwrap();
        fs::write(lo_stats.join("rx_missed_errors"), "4242\n").unwrap();
        let reader = EthtoolStatsReader::new_with_sysfs_root("lo", &root);
        assert_eq!(reader.device_counters_with_rx_nombuf(7).unwrap(), DeviceCounters { rx_nombuf: 7, rx_missed: 4242, tx_nombuf: 0 });
        let err = EthtoolStatsReader::new_with_sysfs_root("nonexistent_if0", &root).device_counters().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENODEV), "{err}");

        let sysfs_path = lo_stats.join("rx_missed_errors");
        let missing_path = root.join("class/net/missing/statistics/rx_missed_errors");
        let snap = EthtoolStatsSnapshot { rx_out_of_buffer: Some(11), rx_missed_errors: Some(22), ..Default::default() };
        assert_eq!(resolve_rx_missed(Ok(snap), &missing_path).unwrap(), 11);
        assert_eq!(resolve_rx_missed(Ok(EthtoolStatsSnapshot::default()), &sysfs_path).unwrap(), 4242);
        assert_eq!(resolve_rx_missed(Ok(EthtoolStatsSnapshot::default()), &missing_path).unwrap_err().kind(), io::ErrorKind::NotFound);
        for errno in [libc::EOPNOTSUPP, libc::ENOSYS] {
            assert_eq!(resolve_rx_missed(Err(io::Error::from_raw_os_error(errno)), &sysfs_path).unwrap(), 4242);
            assert_eq!(resolve_rx_missed(Err(io::Error::from_raw_os_error(errno)), &missing_path).unwrap_err().kind(), io::ErrorKind::NotFound);
        }
        for errno in [libc::EIO, libc::EPERM, libc::ENODEV, libc::EINVAL] {
            assert_eq!(resolve_rx_missed(Err(io::Error::from_raw_os_error(errno)), &sysfs_path).unwrap_err().raw_os_error(), Some(errno));
        }
        assert_eq!(EthtoolStatsReader::new_with_sysfs_root("", &root).device_counters().unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ethtool_string_table_parser_extractor_and_send_sync() {
        let names = ["rx_packets", "rx_out_of_buffer", "rx_steer_missed_packets", "rx_discards_phy", "rx_missed_errors"];
        let mut buf = vec![0u8; names.len() * ETH_GSTRING_LEN];
        for (i, n) in names.iter().enumerate() {
            buf[i * ETH_GSTRING_LEN..i * ETH_GSTRING_LEN + n.len()].copy_from_slice(n.as_bytes());
        }
        let idx = parse_ethtool_stat_indices(&buf, names.len());
        assert_eq!(idx, EthtoolStatIndices { rx_out_of_buffer: Some(1), rx_missed_errors: Some(4), rx_discards_phy: Some(3), rx_steer_missed_packets: Some(2) });
        let vals = [100u64, 555, 12, 9, 444];
        let snap = extract_ethtool_stats(&vals, idx);
        assert_eq!((snap.rx_out_of_buffer, snap.rx_missed_errors, snap.rx_discards_phy, snap.rx_steer_missed_packets, snap.rx_missed()), (Some(555), Some(444), Some(9), Some(12), Some(555)));
        assert_eq!(extract_ethtool_stats(&vals, EthtoolStatIndices { rx_out_of_buffer: None, ..idx }).rx_missed(), Some(444));
        assert_eq!(extract_ethtool_stats(&vals, EthtoolStatIndices::default()).rx_missed(), None);

        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ResolvedDevice>();
        assert_send_sync::<EthtoolStatsReader>();
    }
}
