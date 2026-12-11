//! Live Intel E810 / X710 SR-IOV VF hardware smoke tests (opt-in via
//! `-- --ignored`, or `cargo nextest run --run-ignored only`).
//!
//! Environment:
//! - `NTCP_IAVF_BDF`: PCI BDF of a `vfio-pci`-bound VF (e.g. `0000:af:01.0`).
//!   Unset: every test prints a skip note and passes.
//! - `NTCP_IAVF_ALLOW_NOIOMMU=1`: opt into `VFIO_NOIOMMU_IOMMU`.
//! - `NTCP_IAVF_QUEUES`: queue pairs for the RSS test (default 2).
//! - `NTCP_IAVF_LOCAL_IP` / `NTCP_IAVF_PEER_IP`: addresses of the FDIR test
//!   rule (default RFC 5737 TEST-NET-2 `198.51.100.77` / `198.51.100.78`, which
//!   never match live traffic).
//!
//! Safety invariants:
//! - A VF is an isolated function: booting it never touches the PF netdev or
//!   host kernel networking, and promiscuous mode is never requested.
//! - Without VFIO access (`EPERM`/`EACCES`) or with the device absent or not
//!   bound to `vfio-pci` (`NotFound`), a test prints the error and returns
//!   cleanly; any virtchnl/firmware/teardown error fails it.
//! - Tests serialize on an exclusive lock of the test binary itself (nextest
//!   runs each test in its own process, and a VFIO group opens only once).

use ntcp_io::{PacketIo, PacketLayer, TxCompletion};
use ntcp_io_iavf::{
    ClockCalibration, DEFAULT_RSS_KEY_LEN, MAX_PACKET_LEN, Port, PortConfig, bracketed_reading,
};
use std::{
    fs::File,
    io,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

const TEST_LOCAL_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);
const TEST_PEER_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 78);
const TEST_LOCAL_PORT: u16 = 59999;
const TEST_PEER_PORT: u16 = 40000;

/// A booted port plus the cross-process lock that serializes hardware tests.
/// Field order is drop order: the port tears down before the lock releases.
struct Hw {
    port: Port,
    bdf: String,
    _lock: File,
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| matches!(v.as_str(), "1" | "true" | "yes" | "on"))
}

fn env_ip(name: &str, default: Ipv4Addr) -> Ipv4Addr {
    std::env::var(name)
        .ok()
        .map(|v| v.parse().unwrap_or_else(|_| panic!("bad {name}={v}")))
        .unwrap_or(default)
}

fn is_no_access(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
    ) || matches!(
        err.raw_os_error(),
        Some(libc::EPERM) | Some(libc::EACCES) | Some(libc::ENOENT)
    )
}

fn hw_lock() -> File {
    let exe = std::env::current_exe().expect("current_exe");
    let file = File::open(&exe).expect("open test binary for locking");
    file.lock().expect("lock test binary");
    file
}

/// Boot the VF named by `NTCP_IAVF_BDF`, or `None` (after a skip note) when
/// it is unset or not accessible.
fn start(test: &str, configure: impl FnOnce(&mut PortConfig)) -> Option<Hw> {
    let Ok(bdf) = std::env::var("NTCP_IAVF_BDF") else {
        eprintln!("SKIPPED {test}: NTCP_IAVF_BDF is not set");
        return None;
    };
    let lock = hw_lock();
    let mut cfg = PortConfig::new(&bdf);
    cfg.queues = 1;
    cfg.rx_desc = 512;
    cfg.tx_desc = 512;
    cfg.rx_buffers_per_queue = 2048;
    cfg.tx_chunks_per_queue = 16;
    cfg.tx_bounce_buffers_per_queue = 128;
    cfg.allow_noiommu = env_flag("NTCP_IAVF_ALLOW_NOIOMMU");
    configure(&mut cfg);
    match Port::start(cfg) {
        Ok(port) => Some(Hw {
            port,
            bdf,
            _lock: lock,
        }),
        Err(err) if is_no_access(&err) => {
            eprintln!("SKIPPED {test} on {bdf}: {err}");
            None
        }
        Err(err) => panic!("Port::start({bdf}) failed unexpectedly: {err}"),
    }
}

/// Boot, report capabilities, and check the `PacketIo` contract of a hosted
/// queue plus the lock-free and control-plane health/counter paths.
#[test]
#[ignore = "requires a vfio-pci-bound E810/X710 VF in NTCP_IAVF_BDF (run with -- --ignored)"]
fn boot_capabilities_and_queue_packet_io() {
    let Some(hw) = start("boot_capabilities_and_queue_packet_io", |cfg| {
        cfg.tcp_segmentation = true;
    }) else {
        return;
    };
    let port = &hw.port;
    let caps = port.capabilities();
    let mac = port.mac();
    eprintln!(
        "HW_SMOKE bdf={} generation={:?} vsi={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} \
         mtu={} max_mtu={} rxdid={} supported_rxdids={:#x} max_qp={} rss_key={} rss_lut={} \
         rss_pf={} rss_aq={} rss_reg={} adv_rss={} fdir={} flex={} req_queues={} wb_on_itr={} \
         ptp_rx_ts={} vf_cap_flags={:#x}",
        hw.bdf,
        caps.generation,
        port.vsi_id(),
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        port.mtu(),
        caps.max_mtu,
        port.rxdid(),
        caps.supported_rxdids,
        caps.max_queue_pairs,
        caps.rss_key_size,
        caps.rss_lut_size,
        caps.rss_pf,
        caps.rss_aq,
        caps.rss_reg,
        caps.adv_rss_pf,
        caps.supports_fdir(),
        caps.supports_flex_rx(),
        caps.req_queues,
        caps.wb_on_itr,
        caps.supports_rx_timestamps(),
        caps.vf_cap_flags,
    );
    assert_ne!(mac, [0; 6], "PF assigned an all-zero MAC");
    assert_eq!(mac[0] & 1, 0, "PF assigned a multicast MAC");
    assert_eq!(port.queues(), 1);
    assert_eq!(port.mtu(), 1500);
    assert_eq!(caps.active_rxdid, port.rxdid());
    assert!(caps.max_queue_pairs >= 1);
    assert!(port.tcp_segmentation());
    assert!(port.checksum_offload());
    assert!(port.rss().is_none(), "RSS must stay off unless requested");
    assert_eq!(
        port.set_rss_reta(&[0]).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert!(port.clock().is_none(), "PTP must stay off unless requested");
    assert_eq!(
        port.read_clock().unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );

    let events = port.check_events().expect("Port::check_events");
    eprintln!("HW_SMOKE events={events:?}");
    assert!(!port.reset_detected(), "PF reset observed right after boot");

    let counters = port.device_counters().expect("Port::device_counters");
    eprintln!(
        "HW_SMOKE device_counters rx_missed={} rx_nombuf={} tx_nombuf={}",
        counters.rx_missed, counters.rx_nombuf, counters.tx_nombuf
    );
    assert_eq!(counters.tx_nombuf, 0);

    assert_eq!(
        port.take_queue(1).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    let queue = port.take_queue(0).expect("take_queue(0)").into_hosted();
    assert_eq!(
        port.take_queue(0).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(queue.queue(), 0);
    assert_eq!(queue.mac(), mac);
    assert_eq!(queue.layer(), PacketLayer::Ethernet);
    assert_eq!(queue.tx_completion(), TxCompletion::Counter);
    assert_eq!(queue.tx_submissions_completed(), 0);
    assert_eq!(queue.local_ip_mtu().expect("local_ip_mtu"), Some(1500));
    assert!(queue.tcp_checksum_offload());
    // No PTP RX timestamps on this port, so the burst fast path is available.
    assert!(queue.fast_path_burst_supported());
    assert!(!queue.timestamp_capabilities().rx_hardware);
    assert!(!queue.rx_lro_enabled(), "IAVF has no hardware LRO");
    let tso = queue
        .tcp_segmentation_capabilities()
        .expect("TSO capabilities with tcp_segmentation = true");
    eprintln!(
        "HW_SMOKE tso max_aggregate_len={} max_segments={} max_wire_bytes={}",
        tso.max_aggregate_len, tso.max_segments, tso.max_wire_bytes
    );
    assert_eq!(tso.max_aggregate_len, MAX_PACKET_LEN);
    assert!(tso.max_segments > 0);
    assert!(!queue.reset_detected());
    let qc = queue.device_counters().expect("HostedQueue::device_counters");
    assert_eq!(qc.tx_nombuf, 0);
    let rxs = queue.rx_queue_stats();
    eprintln!(
        "HW_SMOKE rx_stats packets={} error_descs={} rx_nombuf={}",
        rxs.packets, rxs.error_descs, rxs.rx_nombuf
    );

    // Explicit teardown order: queue (disables its pair) -> port.
    drop(queue);
    assert!(!hw.port.reset_detected());
    drop(hw);
}

/// Without `tcp_segmentation` the queue must not advertise TSO.
#[test]
#[ignore = "requires a vfio-pci-bound E810/X710 VF in NTCP_IAVF_BDF (run with -- --ignored)"]
fn tso_disabled_advertises_no_segmentation() {
    let Some(hw) = start("tso_disabled_advertises_no_segmentation", |cfg| {
        cfg.tcp_segmentation = false;
    }) else {
        return;
    };
    assert!(!hw.port.tcp_segmentation());
    let queue = hw.port.take_queue(0).expect("take_queue(0)").into_hosted();
    assert!(queue.tcp_segmentation_capabilities().is_none());
    drop(queue);
}

/// PHC reads through virtchnl are monotonic and calibrate to the host clock
/// at a rate near 1 ns/ns. Skips when PTP RX timestamps are unavailable
/// (X710, or a PF without `VIRTCHNL_VF_CAP_PTP`).
#[test]
#[ignore = "requires a vfio-pci-bound E810/X710 VF in NTCP_IAVF_BDF (run with -- --ignored)"]
fn ptp_clock_monotonic_and_calibrates() {
    let test = "ptp_clock_monotonic_and_calibrates";
    let Some(hw) = start(test, |cfg| cfg.rx_timestamps = true) else {
        return;
    };
    let port = &hw.port;
    if port.clock().is_none() {
        eprintln!(
            "SKIPPED {test} on {}: PTP RX timestamps unavailable (generation={:?})",
            hw.bdf,
            port.capabilities().generation
        );
        return;
    }
    let t0 = match port.read_clock() {
        Ok(t) => t,
        Err(err) if err.kind() == io::ErrorKind::Unsupported => {
            eprintln!("SKIPPED {test} on {}: {err}", hw.bdf);
            return;
        }
        Err(err) => panic!("Port::read_clock failed: {err}"),
    };
    let t1 = port.read_clock().expect("Port::read_clock #2");
    assert!(t1 >= t0, "PHC regressed: t0={t0} t1={t1}");

    let queue = port.take_queue(0).expect("take_queue(0)").into_hosted();
    // RX timestamps need per-packet metadata, which the burst path omits.
    assert!(!queue.fast_path_burst_supported());
    assert!(queue.timestamp_capabilities().rx_hardware);
    assert_eq!(queue.clock(), port.clock());
    let tq = queue.read_clock().expect("HostedQueue::read_clock");
    assert!(tq >= t1, "PHC regressed via queue: t1={t1} tq={tq}");

    let origin = Instant::now();
    let host_ns = || origin.elapsed().as_nanos() as u64;
    let mut cal = ClockCalibration::new(8).expect("ClockCalibration::new");
    for _ in 0..8 {
        let (caller, device) =
            bracketed_reading(4, host_ns, || port.read_clock()).expect("bracketed PHC read");
        cal.push(caller, device)
            .expect("monotonic calibration sample");
        std::thread::sleep(Duration::from_millis(20));
    }
    let fit = cal.fit().expect("calibration fit over 8 samples");
    eprintln!(
        "HW_SMOKE ptp rate={:.9} stderr={:.3e} residual_rms_ns={:.1} max_residual_ns={:.1} \
         inliers={} outliers={}",
        fit.rate(),
        fit.rate_stderr(),
        fit.residual_rms(),
        fit.max_residual(),
        fit.inliers(),
        fit.outliers(),
    );
    assert!(
        (fit.rate() - 1.0).abs() < 0.01,
        "PHC rate {} far from 1 ns/ns",
        fit.rate()
    );
    let now_dev = port.read_clock().expect("Port::read_clock (convert)");
    assert!(cal.to_caller(now_dev).is_some());
    drop(queue);
}

/// Create and drop an E810 Flow Director 4-tuple rule (port-level RAII flow
/// and a queue-owned fast-path mark). X710 / untrusted VFs report
/// `Unsupported`, which skips the remainder.
#[test]
#[ignore = "requires a vfio-pci-bound E810/X710 VF in NTCP_IAVF_BDF (run with -- --ignored)"]
fn fdir_tcp_4tuple_flow_lifecycle() {
    let test = "fdir_tcp_4tuple_flow_lifecycle";
    let Some(hw) = start(test, |_| {}) else {
        return;
    };
    let port = &hw.port;
    let local = env_ip("NTCP_IAVF_LOCAL_IP", TEST_LOCAL_IP);
    let peer = env_ip("NTCP_IAVF_PEER_IP", TEST_PEER_IP);

    // Out-of-range target queue is rejected before reaching the PF.
    let fdir = port.capabilities().supports_fdir();
    let bad = port
        .flow_tcp_4tuple(peer, local, TEST_PEER_PORT, TEST_LOCAL_PORT, 1, None)
        .unwrap_err();
    assert_eq!(
        bad.kind(),
        if fdir {
            io::ErrorKind::InvalidInput
        } else {
            io::ErrorKind::Unsupported
        }
    );

    let flow = match port.flow_tcp_4tuple(peer, local, TEST_PEER_PORT, TEST_LOCAL_PORT, 0, Some(1))
    {
        Ok(flow) => flow,
        Err(err) if err.kind() == io::ErrorKind::Unsupported => {
            eprintln!(
                "SKIPPED {test} on {} (generation={:?}, fdir_cap={fdir}): {err}",
                hw.bdf,
                port.capabilities().generation
            );
            return;
        }
        Err(err) => panic!("flow_tcp_4tuple failed: {err}"),
    };
    eprintln!(
        "HW_SMOKE fdir 4tuple {peer}:{TEST_PEER_PORT} -> {local}:{TEST_LOCAL_PORT} flow_id={}",
        flow.flow_id()
    );
    drop(flow);
    // The PF deleted the rule, so the identical rule installs again.
    let again = port
        .flow_tcp_4tuple(peer, local, TEST_PEER_PORT, TEST_LOCAL_PORT, 0, Some(1))
        .expect("re-adding a dropped FDIR rule");
    drop(again);

    let mut queue = port.take_queue(0).expect("take_queue(0)").into_hosted();
    let mark = queue
        .install_fast_path_flow_mark(local, peer, TEST_LOCAL_PORT, TEST_PEER_PORT, 1)
        .expect("install_fast_path_flow_mark with FDIR support");
    assert_eq!(queue.fast_path_flow_marks_len(), 1);
    queue.remove_fast_path_flow_mark(mark);
    assert_eq!(queue.fast_path_flow_marks_len(), 0);
    assert!(!port.reset_detected());
    drop(queue);
}

/// Multi-queue boot with RSS: the default RETA spreads over every queue, a
/// reprogrammed RETA reads back, and malformed tables are rejected.
#[test]
#[ignore = "requires a vfio-pci-bound E810/X710 VF in NTCP_IAVF_BDF (run with -- --ignored)"]
fn multi_queue_rss_reta_round_trip() {
    let test = "multi_queue_rss_reta_round_trip";
    let queues: u16 = std::env::var("NTCP_IAVF_QUEUES")
        .ok()
        .map(|v| {
            v.parse()
                .unwrap_or_else(|_| panic!("bad NTCP_IAVF_QUEUES={v}"))
        })
        .unwrap_or(2);
    if queues < 2 {
        eprintln!("SKIPPED {test}: NTCP_IAVF_QUEUES={queues} (< 2)");
        return;
    }
    let Some(hw) = start(test, |cfg| {
        cfg.queues = queues;
        cfg.rss = true;
    }) else {
        return;
    };
    let port = &hw.port;
    assert_eq!(port.queues(), queues);

    let rss = port.rss().expect("RSS must be active when rss = true");
    eprintln!(
        "HW_SMOKE rss queues={queues} algorithm={:?} key_len={} reta_len={} rss_pf={} rss_aq={}",
        rss.algorithm,
        rss.key.len(),
        rss.reta.len(),
        port.capabilities().rss_pf,
        port.capabilities().rss_aq,
    );
    assert_eq!(rss.key.len(), DEFAULT_RSS_KEY_LEN);
    if port.capabilities().rss_key_size != 0 {
        assert_eq!(rss.key.len(), usize::from(port.capabilities().rss_key_size));
    }
    assert!(!rss.reta.is_empty());
    for q in 0..queues {
        assert!(rss.reta.contains(&q), "default RETA misses queue {q}");
    }

    let reversed: Vec<u16> = rss.reta.iter().rev().copied().collect();
    port.set_rss_reta(&reversed).expect("Port::set_rss_reta");
    assert_eq!(port.rss().expect("RSS after set_rss_reta").reta, reversed);

    let mut out_of_range = reversed.clone();
    out_of_range[0] = queues;
    assert_eq!(
        port.set_rss_reta(&out_of_range).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        port.set_rss_reta(&reversed[1..]).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(port.rss().unwrap().reta, reversed, "rejected RETA applied");

    let hosted: Vec<_> = (0..queues)
        .map(|q| {
            port.take_queue(q)
                .unwrap_or_else(|e| panic!("take_queue({q}): {e}"))
                .into_hosted()
        })
        .collect();
    for q in &hosted {
        assert!(q.fast_path_burst_supported());
        assert_eq!(q.rx_rss_toeplitz_key(), Some(&rss.key[..]));
    }
    assert!(!port.reset_detected());
    drop(hosted);
}
