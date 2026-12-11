//! Pure-Rust Linux sysfs device resolution and non-owner `SIOCETHTOOL`
//! statistics reader for ConnectX (`mlx5`) interfaces.
//!
//! - Resolves a Linux netdev name (`"data0"`), PCI BDF address
//!   (`"0000:3b:00.0"` or `"3b:00.0"`), or RDMA device name (`"mlx5_0"`) via
//!   `/sys/class/infiniband` and `/sys/class/net` without EAL or global locks.
//! - Reads hardware `rx_out_of_buffer` / `rx_missed_errors` via `SIOCETHTOOL`
//!   (`ETHTOOL_GSSET_INFO` / `ETHTOOL_GSTRINGS` / `ETHTOOL_GSTATS`) from any
//!   control/publisher thread without touching worker queues, falling back to
//!   sysfs `statistics/rx_missed_errors` only when the driver does not expose
//!   the stat via ethtool and propagating real syscall/I/O errors.

use ntcp_io::DeviceCounters;
use std::{
    ffi::c_char,
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::Mutex,
};

const SYSFS_ROOT: &str = "/sys";

// Linux <linux/sockios.h> and <linux/ethtool.h> ABI constants.
const SIOCETHTOOL: libc::Ioctl = 0x8946 as libc::Ioctl;
const ETHTOOL_GSTRINGS: u32 = 0x0000_001b;
const ETHTOOL_GSTATS: u32 = 0x0000_001d;
const ETHTOOL_GSSET_INFO: u32 = 0x0000_0037;
const ETH_SS_STATS: u32 = 1;
const ETH_GSTRING_LEN: usize = 32;
const MAX_ETHTOOL_STATS: usize = 65_536;

/// Resolved Linux / RDMA / PCI identity and interface properties for an mlx5
/// port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedDevice {
    /// Kernel RDMA / InfiniBand device name (e.g. `"mlx5_0"`).
    pub ibdev_name: String,
    /// 1-based RDMA port number (e.g. `1`).
    pub rdma_port_num: u8,
    /// Associated Linux netdev interface name (e.g. `"data0"`).
    pub netdev_name: String,
    /// Canonical lowercase PCI BDF address (`"DDDD:BB:DD.F"`, e.g. `"0000:3b:00.0"`).
    pub pci_addr: String,
    /// Current Ethernet MAC address read from sysfs `address`.
    pub mac_address: [u8; 6],
    /// Current IP MTU read from sysfs `mtu`.
    pub mtu: u32,
    /// PCI NUMA node (`-1` if unavailable / single-node system).
    pub numa_node: i32,
}

/// Normalize a PCI BDF string (`"0000:3b:00.0"`, `"0000:3B:00.0"`, or short
/// `"3b:00.0"`) into canonical lowercase `"dddd:bb:dd.f"` form.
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

/// Parse a colon-separated 6-octet MAC address string (`"04:3f:72:dc:20:b4"`).
pub fn parse_mac_address(text: &str) -> io::Result<[u8; 6]> {
    let trimmed = text.trim();
    let mut octets = [0u8; 6];
    let mut parts = trimmed.split(':');
    for slot in &mut octets {
        let part = parts.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid MAC address {trimmed:?}: expected 6 octets"),
            )
        })?;
        if part.len() != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid MAC octet {part:?} in {trimmed:?}"),
            ));
        }
        *slot = u8::from_str_radix(part, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("non-hex MAC octet {part:?} in {trimmed:?}"),
            )
        })?;
    }
    if parts.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid MAC address {trimmed:?}: too many octets"),
        ));
    }
    Ok(octets)
}

/// Resolve a device identifier — Linux netdev name (`"data0"`), PCI address
/// (`"0000:3b:00.0"` or `"3b:00.0"`), or RDMA device name (`"mlx5_0"`) — using
/// `/sys/class/infiniband` and `/sys/class/net`.
pub fn resolve_device(spec: &str) -> io::Result<ResolvedDevice> {
    resolve_device_under(Path::new(SYSFS_ROOT), spec)
}

/// Resolve a device identifier under an arbitrary sysfs root (used by offline
/// unit tests and custom sysfs mounts).
pub fn resolve_device_under(sysfs_root: &Path, spec: &str) -> io::Result<ResolvedDevice> {
    validate_device_spec(spec)?;

    let ib_class = sysfs_root.join("class/infiniband");
    let net_class = sysfs_root.join("class/net");

    // 1. PCI BDF address (`0000:3b:00.0` or `3b:00.0`)
    if let Some(target_pci) = normalize_pci_addr(spec) {
        let ibdev_name = find_ibdev_by_pci(&ib_class, &target_pci)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no RDMA device found in sysfs for PCI address {target_pci}"),
            )
        })?;
        let ibdev_path = ib_class.join(&ibdev_name);
        let netdev_name = find_netdev_for_ibdev(&ibdev_path, &net_class, &target_pci)?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no netdev found for RDMA device {ibdev_name} ({target_pci})"),
                )
            })?;
        return build_resolved_device(&ibdev_path, &net_class.join(&netdev_name), ibdev_name, netdev_name, target_pci);
    }

    // 2. RDMA / InfiniBand device name (e.g., `mlx5_0`)
    let ibdev_path = ib_class.join(spec);
    if ibdev_path.exists() {
        let pci_addr = read_pci_addr_from_device_link(&ibdev_path.join("device"))?;
        let netdev_name = find_netdev_for_ibdev(&ibdev_path, &net_class, &pci_addr)?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no netdev found for RDMA device {spec} ({pci_addr})"),
                )
            })?;
        return build_resolved_device(
            &ibdev_path,
            &net_class.join(&netdev_name),
            spec.to_owned(),
            netdev_name,
            pci_addr,
        );
    }

    // 3. Linux netdev interface name (e.g., `data0`)
    let netdev_path = net_class.join(spec);
    if netdev_path.exists() {
        let pci_addr = read_pci_addr_from_device_link(&netdev_path.join("device")).map_err(
            |e| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("netdev {spec} has no backing PCI device: {e}"),
                )
            },
        )?;
        let ibdev_name = find_ibdev_for_netdev(&netdev_path, &ib_class, &pci_addr)?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no RDMA device found for netdev {spec} ({pci_addr})"),
                )
            })?;
        return build_resolved_device(
            &ib_class.join(&ibdev_name),
            &netdev_path,
            ibdev_name,
            spec.to_owned(),
            pci_addr,
        );
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("device {spec:?} not found as PCI address, RDMA device, or netdev"),
    ))
}

/// Enumerate all RDMA devices backed by a PCI device and Linux netdev under
/// `/sys`. Devices that lack a netdev or PCI address are skipped.
pub fn enumerate_devices() -> io::Result<Vec<ResolvedDevice>> {
    enumerate_devices_under(Path::new(SYSFS_ROOT))
}

/// Enumerate all resolved RDMA devices under `sysfs_root`.
pub fn enumerate_devices_under(sysfs_root: &Path) -> io::Result<Vec<ResolvedDevice>> {
    let ib_class = sysfs_root.join("class/infiniband");
    let mut entries = sorted_dir_names(&ib_class)?;
    let mut devices = Vec::with_capacity(entries.len());
    for ibdev_name in entries.drain(..) {
        if let Ok(resolved) = resolve_device_under(sysfs_root, &ibdev_name) {
            devices.push(resolved);
        }
    }
    Ok(devices)
}

fn validate_device_spec(spec: &str) -> io::Result<()> {
    if spec.is_empty()
        || spec.contains('\0')
        || spec.contains('/')
        || spec == "."
        || spec == ".."
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid device specifier {spec:?}"),
        ));
    }
    Ok(())
}

fn sorted_dir_names(dir: &Path) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn read_pci_addr_from_device_link(device_link: &Path) -> io::Result<String> {
    let target = fs::canonicalize(device_link).or_else(|_| fs::read_link(device_link))?;
    let basename = target
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cannot determine PCI address from {}", device_link.display()),
            )
        })?;
    normalize_pci_addr(basename).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "device symlink {} resolved to non-PCI basename {basename:?}",
                device_link.display()
            ),
        )
    })
}

fn find_ibdev_by_pci(ib_class: &Path, target_pci: &str) -> io::Result<Option<String>> {
    let Ok(names) = sorted_dir_names(ib_class) else {
        return Ok(None);
    };
    for name in names {
        let dev_link = ib_class.join(&name).join("device");
        if let Ok(pci) = read_pci_addr_from_device_link(&dev_link)
            && pci == target_pci
        {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

fn find_ibdev_for_netdev(
    netdev_path: &Path,
    ib_class: &Path,
    target_pci: &str,
) -> io::Result<Option<String>> {
    let direct_dir = netdev_path.join("device/infiniband");
    if let Ok(names) = sorted_dir_names(&direct_dir)
        && let Some(first) = names.into_iter().next()
    {
        return Ok(Some(first));
    }
    find_ibdev_by_pci(ib_class, target_pci)
}

fn find_netdev_for_ibdev(
    ibdev_path: &Path,
    net_class: &Path,
    target_pci: &str,
) -> io::Result<Option<String>> {
    let direct_dir = ibdev_path.join("device/net");
    if let Ok(names) = sorted_dir_names(&direct_dir)
        && !names.is_empty()
    {
        return Ok(pick_primary_netdev(&direct_dir, names));
    }
    let Ok(names) = sorted_dir_names(net_class) else {
        return Ok(None);
    };
    let mut matching = Vec::new();
    for name in names {
        let dev_link = net_class.join(&name).join("device");
        if let Ok(pci) = read_pci_addr_from_device_link(&dev_link)
            && pci == target_pci
        {
            matching.push(name);
        }
    }
    Ok(pick_primary_netdev(net_class, matching))
}

fn pick_primary_netdev(dir: &Path, names: Vec<String>) -> Option<String> {
    if names.len() <= 1 {
        return names.into_iter().next();
    }
    // Prefer `dev_port == 0` when a single PCI function exposes multiple ports.
    for name in &names {
        if read_u32_file(&dir.join(name).join("dev_port")).ok() == Some(0) {
            return Some(name.clone());
        }
    }
    names.into_iter().next()
}

fn build_resolved_device(
    ibdev_path: &Path,
    netdev_path: &Path,
    ibdev_name: String,
    netdev_name: String,
    pci_addr: String,
) -> io::Result<ResolvedDevice> {
    let mac_text = fs::read_to_string(netdev_path.join("address"))?;
    let mac_address = parse_mac_address(&mac_text)?;
    let mtu = read_u32_file(&netdev_path.join("mtu"))?;
    if mtu == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("netdev {netdev_name} reported zero MTU"),
        ));
    }
    let rdma_port_num = resolve_rdma_port_num(ibdev_path, netdev_path);
    let numa_node = read_i32_file(&ibdev_path.join("device/numa_node")).unwrap_or(-1);
    Ok(ResolvedDevice {
        ibdev_name,
        rdma_port_num,
        netdev_name,
        pci_addr,
        mac_address,
        mtu,
        numa_node,
    })
}

fn resolve_rdma_port_num(ibdev_path: &Path, netdev_path: &Path) -> u8 {
    let ports_dir = ibdev_path.join("ports");
    if let Ok(dev_port) = read_u32_file(&netdev_path.join("dev_port"))
        && let Some(candidate) = dev_port.checked_add(1).and_then(|p| u8::try_from(p).ok())
        && candidate > 0
        && (!ports_dir.exists() || ports_dir.join(candidate.to_string()).exists())
    {
        return candidate;
    }
    if let Ok(names) = sorted_dir_names(&ports_dir) {
        let mut parsed: Vec<u8> = names
            .into_iter()
            .filter_map(|n| n.parse::<u8>().ok())
            .filter(|&p| p > 0)
            .collect();
        parsed.sort_unstable();
        if let Some(first) = parsed.first().copied() {
            return first;
        }
    }
    1
}

fn read_u32_file(path: &Path) -> io::Result<u32> {
    let text = fs::read_to_string(path)?;
    text.trim().parse::<u32>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid unsigned integer in {}: {:?}", path.display(), text.trim()),
        )
    })
}

fn read_u64_file(path: &Path) -> io::Result<u64> {
    let text = fs::read_to_string(path)?;
    text.trim().parse::<u64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid u64 in {}: {:?}", path.display(), text.trim()),
        )
    })
}

fn read_i32_file(path: &Path) -> io::Result<i32> {
    let text = fs::read_to_string(path)?;
    text.trim().parse::<i32>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid signed integer in {}: {:?}", path.display(), text.trim()),
        )
    })
}

// ============================================================================
// Non-owner `SIOCETHTOOL` stats reader (`ETHTOOL_GSTATS`)
// ============================================================================

/// Indices discovered inside an interface's `ETH_SS_STATS` string table.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EthtoolStatIndices {
    pub rx_out_of_buffer: Option<usize>,
    pub rx_missed_errors: Option<usize>,
    pub rx_discards_phy: Option<usize>,
    pub rx_steer_missed_packets: Option<usize>,
}

/// Snapshot of NIC drop/miss counters returned by `ETHTOOL_GSTATS`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EthtoolStatsSnapshot {
    pub rx_out_of_buffer: Option<u64>,
    pub rx_missed_errors: Option<u64>,
    pub rx_discards_phy: Option<u64>,
    pub rx_steer_missed_packets: Option<u64>,
}

impl EthtoolStatsSnapshot {
    /// Primary `DeviceCounters::rx_missed` value: prefers ConnectX's
    /// `rx_out_of_buffer`, falling back to `rx_missed_errors`.
    #[inline]
    pub const fn rx_missed(&self) -> Option<u64> {
        match self.rx_out_of_buffer {
            Some(v) => Some(v),
            None => self.rx_missed_errors,
        }
    }
}

/// Parse an `ETHTOOL_GSTRINGS` payload (`count * ETH_GSTRING_LEN` bytes, each
/// 32-byte entry NUL-padded) and locate relevant mlx5 / generic RX miss stat
/// indices.
pub fn parse_ethtool_stat_indices(strings_data: &[u8], count: usize) -> EthtoolStatIndices {
    let mut indices = EthtoolStatIndices::default();
    let available = strings_data.len() / ETH_GSTRING_LEN;
    let total = count.min(available);
    for idx in 0..total {
        let entry = &strings_data[idx * ETH_GSTRING_LEN..(idx + 1) * ETH_GSTRING_LEN];
        let end = entry.iter().position(|&b| b == 0).unwrap_or(ETH_GSTRING_LEN);
        let Ok(name) = std::str::from_utf8(&entry[..end]) else {
            continue;
        };
        match name {
            "rx_out_of_buffer" => indices.rx_out_of_buffer = Some(idx),
            "rx_missed_errors" => indices.rx_missed_errors = Some(idx),
            "rx_discards_phy" => indices.rx_discards_phy = Some(idx),
            "rx_steer_missed_packets" => indices.rx_steer_missed_packets = Some(idx),
            _ => {}
        }
    }
    indices
}

/// Extract an [`EthtoolStatsSnapshot`] from raw `ETHTOOL_GSTATS` values using
/// previously parsed [`EthtoolStatIndices`].
pub fn extract_ethtool_stats(
    values: &[u64],
    indices: EthtoolStatIndices,
) -> EthtoolStatsSnapshot {
    EthtoolStatsSnapshot {
        rx_out_of_buffer: indices.rx_out_of_buffer.and_then(|i| values.get(i).copied()),
        rx_missed_errors: indices.rx_missed_errors.and_then(|i| values.get(i).copied()),
        rx_discards_phy: indices.rx_discards_phy.and_then(|i| values.get(i).copied()),
        rx_steer_missed_packets: indices
            .rx_steer_missed_packets
            .and_then(|i| values.get(i).copied()),
    }
}

#[repr(C)]
struct EthtoolSsetInfo {
    cmd: u32,
    reserved: u32,
    sset_mask: u64,
    data: [u32; 1],
}

#[derive(Default)]
struct EthtoolCache {
    n_stats: usize,
    indices: EthtoolStatIndices,
    strings_loaded: bool,
    stats_buf: Vec<u64>,
}

/// Non-owner port hardware counter reader using Linux `SIOCETHTOOL` ioctls
/// (`ETHTOOL_GSSET_INFO` / `ETHTOOL_GSTRINGS` / `ETHTOOL_GSTATS`), falling
/// back to sysfs `statistics/rx_missed_errors` only when the driver does not
/// expose those stats via ethtool and propagating real syscall/I/O errors.
///
/// Safe to share across threads (`Send + Sync`); never locks or touches any
/// worker RX/TX queue thread.
pub struct EthtoolStatsReader {
    netdev_name: String,
    ifr_name: [c_char; libc::IFNAMSIZ],
    sysfs_rx_missed_path: PathBuf,
    // `Ok(fd)` on success; `Err(None)` for invalid netdev name; `Err(Some(errno))`
    // if creating the control socket failed.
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
    /// Construct a non-owner stats reader for `netdev_name` (e.g. `"data0"`).
    ///
    /// Any socket creation or query failure is reported when
    /// [`Self::read_rx_missed`] / [`Self::device_counters`] is called rather
    /// than silently returning zeros.
    pub fn new(netdev_name: impl Into<String>) -> Self {
        Self::new_with_sysfs_root(netdev_name, Path::new(SYSFS_ROOT))
    }

    /// Construct a stats reader with a custom sysfs root (for testing).
    pub fn new_with_sysfs_root(netdev_name: impl Into<String>, sysfs_root: &Path) -> Self {
        let netdev_name = netdev_name.into();
        let mut ifr_name = [0 as c_char; libc::IFNAMSIZ];
        let valid_name = !netdev_name.is_empty()
            && netdev_name.len() < libc::IFNAMSIZ
            && !netdev_name.contains('\0');
        if valid_name {
            for (dst, &src) in ifr_name.iter_mut().zip(netdev_name.as_bytes().iter()) {
                *dst = src as c_char;
            }
        }
        let sock = if valid_name {
            // SAFETY: creates an unbound UDP control socket solely for read-only
            // SIOCETHTOOL ioctls; owned immediately via `OwnedFd`.
            let fd = unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if fd >= 0 {
                // SAFETY: `fd` is a newly created valid file descriptor.
                Ok(unsafe { OwnedFd::from_raw_fd(fd) })
            } else {
                Err(io::Error::last_os_error().raw_os_error())
            }
        } else {
            Err(None)
        };
        let sysfs_rx_missed_path = sysfs_root
            .join("class/net")
            .join(&netdev_name)
            .join("statistics/rx_missed_errors");
        Self {
            netdev_name,
            ifr_name,
            sysfs_rx_missed_path,
            sock,
            cache: Mutex::new(EthtoolCache::default()),
        }
    }

    #[inline]
    pub fn netdev_name(&self) -> &str {
        &self.netdev_name
    }

    /// Query hardware `ETHTOOL_GSTATS` counters directly, returning any ioctl
    /// error to the caller.
    pub fn query_ethtool(&self) -> io::Result<EthtoolStatsSnapshot> {
        let sock = match &self.sock {
            Ok(sock) => sock,
            Err(Some(errno)) => return Err(io::Error::from_raw_os_error(*errno)),
            Err(None) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid netdev name {:?}", self.netdev_name),
                ));
            }
        };
        let fd = sock.as_raw_fd();
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());

        let n_stats = self.query_stat_count(fd)?;
        if n_stats == 0 {
            return Ok(EthtoolStatsSnapshot::default());
        }
        if n_stats > MAX_ETHTOOL_STATS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ethtool reported implausible stat count {n_stats}"),
            ));
        }

        // Refresh string indices on first call or whenever the driver changes
        // its stat table size (e.g. after a channel count reconfiguration).
        if !cache.strings_loaded || cache.n_stats != n_stats {
            let indices = self.query_stat_indices(fd, n_stats)?;
            cache.n_stats = n_stats;
            cache.indices = indices;
            cache.strings_loaded = true;
        }

        let needed_u64s = 1 + n_stats;
        if cache.stats_buf.len() < needed_u64s {
            cache.stats_buf.resize(needed_u64s, 0);
        }
        // Populate `struct ethtool_stats { u32 cmd; u32 n_stats; u64 data[]; }`
        // in the first 8-byte word (native endian).
        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(&ETHTOOL_GSTATS.to_ne_bytes());
        hdr[4..8].copy_from_slice(&(n_stats as u32).to_ne_bytes());
        cache.stats_buf[0] = u64::from_ne_bytes(hdr);

        self.do_ethtool_ioctl(fd, cache.stats_buf.as_mut_ptr().cast::<libc::c_void>())?;

        let returned_hdr = cache.stats_buf[0].to_ne_bytes();
        let returned_n = u32::from_ne_bytes([
            returned_hdr[4],
            returned_hdr[5],
            returned_hdr[6],
            returned_hdr[7],
        ]) as usize;
        let valid_n = returned_n.min(n_stats);
        let values = &cache.stats_buf[1..1 + valid_n];
        Ok(extract_ethtool_stats(values, cache.indices))
    }

    /// Read cumulative hardware `rx_missed` packets (`rx_out_of_buffer`,
    /// falling back to `rx_missed_errors`, or to sysfs
    /// `statistics/rx_missed_errors` only when the driver does not expose
    /// those stats via ethtool). Propagates real ethtool and sysfs errors
    /// instead of silently returning `0`.
    pub fn read_rx_missed(&self) -> io::Result<u64> {
        resolve_rx_missed(self.query_ethtool(), &self.sysfs_rx_missed_path)
    }

    /// Read kernel netdev [`DeviceCounters`] (`rx_nombuf: 0`, `rx_missed` from
    /// kernel `SIOCETHTOOL` / sysfs, `tx_nombuf: 0`), never touching worker
    /// threads.
    ///
    /// Note: on ConnectX this reads the kernel `mlx5e` netdev's counter set
    /// (`counter_set_id: 0`), which does not observe drops on user-space DevX
    /// RQs; `Port::device_counters()` therefore does not delegate here.
    pub fn device_counters(&self) -> io::Result<DeviceCounters> {
        self.device_counters_with_rx_nombuf(0)
    }

    /// Same as [`Self::device_counters`], combining hardware `rx_missed` with
    /// caller-aggregated software `rx_nombuf` across queues.
    pub fn device_counters_with_rx_nombuf(&self, rx_nombuf: u64) -> io::Result<DeviceCounters> {
        Ok(DeviceCounters {
            rx_nombuf,
            rx_missed: self.read_rx_missed()?,
            tx_nombuf: 0,
        })
    }

    fn query_stat_count(&self, fd: i32) -> io::Result<usize> {
        let mut info = EthtoolSsetInfo {
            cmd: ETHTOOL_GSSET_INFO,
            reserved: 0,
            sset_mask: 1u64 << ETH_SS_STATS,
            data: [0],
        };
        self.do_ethtool_ioctl(fd, (&mut info as *mut EthtoolSsetInfo).cast())?;
        if (info.sset_mask & (1u64 << ETH_SS_STATS)) == 0 {
            return Ok(0);
        }
        Ok(info.data[0] as usize)
    }

    fn query_stat_indices(&self, fd: i32, n_stats: usize) -> io::Result<EthtoolStatIndices> {
        // `struct ethtool_gstrings { u32 cmd; u32 string_set; u32 len; u8 data[]; }`
        let data_words = (n_stats * ETH_GSTRING_LEN) / 4;
        let mut buf = vec![0u32; 3 + data_words];
        buf[0] = ETHTOOL_GSTRINGS;
        buf[1] = ETH_SS_STATS;
        buf[2] = n_stats as u32;
        self.do_ethtool_ioctl(fd, buf.as_mut_ptr().cast())?;
        let returned_len = (buf[2] as usize).min(n_stats);
        // SAFETY: `buf[3..]` contains `data_words * 4 == n_stats * 32` initialized bytes.
        let bytes = unsafe {
            std::slice::from_raw_parts(buf[3..].as_ptr().cast::<u8>(), n_stats * ETH_GSTRING_LEN)
        };
        Ok(parse_ethtool_stat_indices(bytes, returned_len))
    }

    fn do_ethtool_ioctl(&self, fd: i32, data: *mut libc::c_void) -> io::Result<()> {
        // SAFETY: all-zero `libc::ifreq` is valid; `ifr_name` is NUL-terminated.
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        ifr.ifr_name = self.ifr_name;
        ifr.ifr_ifru.ifru_data = data.cast::<c_char>();
        // SAFETY: `fd` is a valid AF_INET socket, `ifr` points to a properly
        // sized `SIOCETHTOOL` command buffer for the duration of the ioctl.
        let rc = unsafe { libc::ioctl(fd, SIOCETHTOOL, &mut ifr) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn is_ethtool_unsupported(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Unsupported
        || matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS))
}

fn resolve_rx_missed(
    ethtool: io::Result<EthtoolStatsSnapshot>,
    sysfs_rx_missed_path: &Path,
) -> io::Result<u64> {
    match ethtool {
        Ok(snap) => match snap.rx_missed() {
            Some(val) => Ok(val),
            // Driver supports ethtool stats (or reports 0 stats) without
            // `rx_out_of_buffer` / `rx_missed_errors`: read standard netdev
            // sysfs `statistics/rx_missed_errors`.
            None => read_u64_file(sysfs_rx_missed_path),
        },
        // Driver does not implement ethtool stats: fall back to sysfs
        // `statistics/rx_missed_errors` (propagating any sysfs error).
        Err(err) if is_ethtool_unsupported(&err) => read_u64_file(sysfs_rx_missed_path),
        // Real syscall / device / permission / invalid-data error: propagate
        // without masking it behind sysfs or a fabricated zero.
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn make_fake_sysfs(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "ntcp_mlx5_sysfs_test_{}_{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let pci0 = root.join("devices/pci0000:3a/0000:3a:00.0/0000:3b:00.0");
        let pci1 = root.join("devices/pci0000:3a/0000:3a:00.0/0000:3b:00.1");
        fs::create_dir_all(pci0.join("infiniband/mlx5_0/ports/1")).unwrap();
        fs::create_dir_all(pci0.join("net/data0/statistics")).unwrap();
        fs::create_dir_all(pci1.join("infiniband/mlx5_1/ports/1")).unwrap();
        fs::create_dir_all(pci1.join("net/data1/statistics")).unwrap();
        fs::create_dir_all(root.join("class/infiniband")).unwrap();
        fs::create_dir_all(root.join("class/net")).unwrap();

        fs::write(pci0.join("numa_node"), "0\n").unwrap();
        fs::write(pci0.join("net/data0/address"), "04:3f:72:dc:20:b4\n").unwrap();
        fs::write(pci0.join("net/data0/mtu"), "1500\n").unwrap();
        fs::write(pci0.join("net/data0/dev_port"), "0\n").unwrap();
        fs::write(pci0.join("net/data0/statistics/rx_missed_errors"), "4242\n").unwrap();

        fs::write(pci1.join("numa_node"), "1\n").unwrap();
        fs::write(pci1.join("net/data1/address"), "04:3f:72:dc:20:b5\n").unwrap();
        fs::write(pci1.join("net/data1/mtu"), "9000\n").unwrap();
        fs::write(pci1.join("net/data1/dev_port"), "0\n").unwrap();

        symlink(&pci0, pci0.join("infiniband/mlx5_0/device")).unwrap();
        symlink(&pci0, pci0.join("net/data0/device")).unwrap();
        symlink(&pci1, pci1.join("infiniband/mlx5_1/device")).unwrap();
        symlink(&pci1, pci1.join("net/data1/device")).unwrap();

        symlink(
            pci0.join("infiniband/mlx5_0"),
            root.join("class/infiniband/mlx5_0"),
        )
        .unwrap();
        symlink(
            pci1.join("infiniband/mlx5_1"),
            root.join("class/infiniband/mlx5_1"),
        )
        .unwrap();
        symlink(pci0.join("net/data0"), root.join("class/net/data0")).unwrap();
        symlink(pci1.join("net/data1"), root.join("class/net/data1")).unwrap();

        // Virtual non-PCI netdev (e.g. lo)
        fs::create_dir_all(root.join("class/net/lo")).unwrap();
        fs::write(root.join("class/net/lo/address"), "00:00:00:00:00:00\n").unwrap();
        fs::write(root.join("class/net/lo/mtu"), "65536\n").unwrap();
        root
    }

    #[test]
    fn pci_address_normalization_handles_short_full_and_invalid_inputs() {
        assert_eq!(
            normalize_pci_addr("0000:3b:00.0").as_deref(),
            Some("0000:3b:00.0")
        );
        assert_eq!(
            normalize_pci_addr("0000:3B:0A.1").as_deref(),
            Some("0000:3b:0a.1")
        );
        assert_eq!(
            normalize_pci_addr("3b:00.0").as_deref(),
            Some("0000:3b:00.0")
        );
        assert_eq!(
            normalize_pci_addr("AF:12.7").as_deref(),
            Some("0000:af:12.7")
        );
        assert_eq!(normalize_pci_addr("3b:00.8"), None);
        assert_eq!(normalize_pci_addr("data0"), None);
        assert_eq!(normalize_pci_addr("mlx5_0"), None);
        assert_eq!(normalize_pci_addr("0000:3b:00"), None);
        assert_eq!(normalize_pci_addr(""), None);
    }

    #[test]
    fn mac_address_parser_accepts_valid_and_rejects_malformed() {
        assert_eq!(
            parse_mac_address("04:3f:72:dc:20:b4\n").unwrap(),
            [0x04, 0x3f, 0x72, 0xdc, 0x20, 0xb4]
        );
        assert_eq!(
            parse_mac_address("AA:BB:CC:DD:EE:FF").unwrap(),
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
        );
        assert_eq!(
            parse_mac_address("04:3f:72:dc:20").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            parse_mac_address("04:3f:72:dc:20:b4:00").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            parse_mac_address("04:3f:72:dc:20:zz").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn sysfs_resolves_by_netdev_pci_short_pci_and_ibdev() {
        let root = make_fake_sysfs("resolve");
        let expected0 = ResolvedDevice {
            ibdev_name: "mlx5_0".into(),
            rdma_port_num: 1,
            netdev_name: "data0".into(),
            pci_addr: "0000:3b:00.0".into(),
            mac_address: [0x04, 0x3f, 0x72, 0xdc, 0x20, 0xb4],
            mtu: 1500,
            numa_node: 0,
        };
        let expected1 = ResolvedDevice {
            ibdev_name: "mlx5_1".into(),
            rdma_port_num: 1,
            netdev_name: "data1".into(),
            pci_addr: "0000:3b:00.1".into(),
            mac_address: [0x04, 0x3f, 0x72, 0xdc, 0x20, 0xb5],
            mtu: 9000,
            numa_node: 1,
        };

        assert_eq!(resolve_device_under(&root, "data0").unwrap(), expected0);
        assert_eq!(resolve_device_under(&root, "mlx5_0").unwrap(), expected0);
        assert_eq!(
            resolve_device_under(&root, "0000:3b:00.0").unwrap(),
            expected0
        );
        assert_eq!(resolve_device_under(&root, "3b:00.0").unwrap(), expected0);
        assert_eq!(resolve_device_under(&root, "3B:00.1").unwrap(), expected1);
        assert_eq!(resolve_device_under(&root, "data1").unwrap(), expected1);
        assert_eq!(resolve_device_under(&root, "mlx5_1").unwrap(), expected1);

        let all = enumerate_devices_under(&root).unwrap();
        assert_eq!(all, vec![expected0, expected1]);

        // Non-PCI virtual interface fails cleanly with NotFound
        assert_eq!(
            resolve_device_under(&root, "lo").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        // Path traversal / invalid spec rejected with InvalidInput
        assert_eq!(
            resolve_device_under(&root, "../etc").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            resolve_device_under(&root, "").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        // `lo` exists on Linux and exposes no ethtool `rx_out_of_buffer` /
        // `rx_missed_errors` stat (0 stats or EOPNOTSUPP), exercising the
        // legitimate sysfs fallback against our custom sysfs root.
        let lo_stats_dir = root.join("class/net/lo/statistics");
        fs::create_dir_all(&lo_stats_dir).unwrap();
        fs::write(lo_stats_dir.join("rx_missed_errors"), "4242\n").unwrap();
        let reader = EthtoolStatsReader::new_with_sysfs_root("lo", &root);
        assert_eq!(
            reader.device_counters_with_rx_nombuf(7).unwrap(),
            DeviceCounters {
                rx_nombuf: 7,
                rx_missed: 4242,
                tx_nombuf: 0,
            }
        );
        // Nonexistent interface MUST return Err (ENODEV), never silently 0.
        let missing = EthtoolStatsReader::new_with_sysfs_root("nonexistent_if0", &root);
        let err = missing.device_counters().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENODEV), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rx_missed_propagates_errors_and_only_falls_back_when_unsupported() {
        let root = std::env::temp_dir().join(format!(
            "ntcp_mlx5_sysfs_err_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let stats_dir = root.join("class/net/test0/statistics");
        fs::create_dir_all(&stats_dir).unwrap();
        let sysfs_path = stats_dir.join("rx_missed_errors");
        let missing_path = root.join("class/net/missing/statistics/rx_missed_errors");
        fs::write(&sysfs_path, "4242\n").unwrap();

        // 1. Ethtool stat present wins without needing sysfs.
        let snap = EthtoolStatsSnapshot {
            rx_out_of_buffer: Some(11),
            rx_missed_errors: Some(22),
            ..Default::default()
        };
        assert_eq!(resolve_rx_missed(Ok(snap), &missing_path).unwrap(), 11);

        // 2. Driver reports ethtool stats without rx_missed keys -> falls back to sysfs.
        assert_eq!(
            resolve_rx_missed(Ok(EthtoolStatsSnapshot::default()), &sysfs_path).unwrap(),
            4242
        );
        assert_eq!(
            resolve_rx_missed(Ok(EthtoolStatsSnapshot::default()), &missing_path)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );

        // 3. Driver reports EOPNOTSUPP / ENOSYS -> falls back to sysfs, propagates sysfs Err.
        for errno in [libc::EOPNOTSUPP, libc::ENOSYS] {
            assert_eq!(
                resolve_rx_missed(Err(io::Error::from_raw_os_error(errno)), &sysfs_path).unwrap(),
                4242
            );
            assert_eq!(
                resolve_rx_missed(Err(io::Error::from_raw_os_error(errno)), &missing_path)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
        }

        // 4. Real syscall/device/permission errors MUST propagate even if sysfs exists.
        for errno in [libc::EIO, libc::EPERM, libc::ENODEV, libc::EINVAL] {
            let err =
                resolve_rx_missed(Err(io::Error::from_raw_os_error(errno)), &sysfs_path)
                    .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(errno), "{err}");
        }

        // 5. Invalid netdev name fails with InvalidInput instead of fabricating 0.
        let invalid = EthtoolStatsReader::new_with_sysfs_root("", &root);
        assert_eq!(
            invalid.device_counters().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_port_ibdev_resolves_rdma_port_from_dev_port() {
        let root = std::env::temp_dir().join(format!(
            "ntcp_mlx5_sysfs_multiport_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let pci = root.join("devices/pci0000:00/0000:05:00.0");
        fs::create_dir_all(pci.join("infiniband/mlx5_mp0/ports/1")).unwrap();
        fs::create_dir_all(pci.join("infiniband/mlx5_mp0/ports/2")).unwrap();
        fs::create_dir_all(pci.join("net/eth_p0")).unwrap();
        fs::create_dir_all(pci.join("net/eth_p1")).unwrap();
        fs::create_dir_all(root.join("class/infiniband")).unwrap();
        fs::create_dir_all(root.join("class/net")).unwrap();

        fs::write(pci.join("net/eth_p0/address"), "02:00:00:00:00:01\n").unwrap();
        fs::write(pci.join("net/eth_p0/mtu"), "1500\n").unwrap();
        fs::write(pci.join("net/eth_p0/dev_port"), "0\n").unwrap();

        fs::write(pci.join("net/eth_p1/address"), "02:00:00:00:00:02\n").unwrap();
        fs::write(pci.join("net/eth_p1/mtu"), "4096\n").unwrap();
        fs::write(pci.join("net/eth_p1/dev_port"), "1\n").unwrap();

        symlink(&pci, pci.join("infiniband/mlx5_mp0/device")).unwrap();
        symlink(&pci, pci.join("net/eth_p0/device")).unwrap();
        symlink(&pci, pci.join("net/eth_p1/device")).unwrap();
        symlink(
            pci.join("infiniband/mlx5_mp0"),
            root.join("class/infiniband/mlx5_mp0"),
        )
        .unwrap();
        symlink(pci.join("net/eth_p0"), root.join("class/net/eth_p0")).unwrap();
        symlink(pci.join("net/eth_p1"), root.join("class/net/eth_p1")).unwrap();

        let p0 = resolve_device_under(&root, "eth_p0").unwrap();
        assert_eq!(p0.ibdev_name, "mlx5_mp0");
        assert_eq!(p0.rdma_port_num, 1);
        assert_eq!(p0.mtu, 1500);

        let p1 = resolve_device_under(&root, "eth_p1").unwrap();
        assert_eq!(p1.ibdev_name, "mlx5_mp0");
        assert_eq!(p1.rdma_port_num, 2);
        assert_eq!(p1.mtu, 4096);

        let by_pci = resolve_device_under(&root, "05:00.0").unwrap();
        assert_eq!(by_pci.netdev_name, "eth_p0");
        assert_eq!(by_pci.rdma_port_num, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ethtool_string_table_parser_and_extractor() {
        let names = [
            "rx_packets",
            "rx_out_of_buffer",
            "rx_steer_missed_packets",
            "rx_discards_phy",
            "rx_missed_errors",
        ];
        let mut buf = vec![0u8; names.len() * ETH_GSTRING_LEN];
        for (i, name) in names.iter().enumerate() {
            buf[i * ETH_GSTRING_LEN..i * ETH_GSTRING_LEN + name.len()]
                .copy_from_slice(name.as_bytes());
        }
        let indices = parse_ethtool_stat_indices(&buf, names.len());
        assert_eq!(
            indices,
            EthtoolStatIndices {
                rx_out_of_buffer: Some(1),
                rx_missed_errors: Some(4),
                rx_discards_phy: Some(3),
                rx_steer_missed_packets: Some(2),
            }
        );

        let vals = [100u64, 555, 12, 9, 444];
        let snap = extract_ethtool_stats(&vals, indices);
        assert_eq!(snap.rx_out_of_buffer, Some(555));
        assert_eq!(snap.rx_missed_errors, Some(444));
        assert_eq!(snap.rx_discards_phy, Some(9));
        assert_eq!(snap.rx_steer_missed_packets, Some(12));
        // Prefers rx_out_of_buffer over rx_missed_errors
        assert_eq!(snap.rx_missed(), Some(555));

        // When rx_out_of_buffer is absent, falls back to rx_missed_errors
        let no_oob = EthtoolStatIndices {
            rx_out_of_buffer: None,
            ..indices
        };
        assert_eq!(extract_ethtool_stats(&vals, no_oob).rx_missed(), Some(444));

        // When neither is present, returns None
        assert_eq!(
            extract_ethtool_stats(&vals, EthtoolStatIndices::default()).rx_missed(),
            None
        );
    }

    #[test]
    fn sysfs_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ResolvedDevice>();
        assert_send_sync::<EthtoolStatsReader>();
    }
}
