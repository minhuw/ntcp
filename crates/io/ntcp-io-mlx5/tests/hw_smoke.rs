//! Isolated ConnectX hardware smoke tests (opt-in via `-- --ignored`).
//!
//! Always sets `isolate = true` and uses RFC 5737 TEST-NET-2 dummy addresses
//! (`198.51.100.77` / `198.51.100.78`) so host networking is never disrupted.

use ntcp_io::PacketIo;
use ntcp_io_mlx5::{Port, PortConfig, RxMode};
use std::{io, net::Ipv4Addr};

const TEST_LOCAL_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);
const TEST_REMOTE_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 78);
const TEST_LOCAL_PORT: u16 = 59999;
const TEST_REMOTE_PORT: u16 = 40000;

fn test_device() -> String {
    std::env::var("NTCP_MLX5_TEST_DEV").unwrap_or_else(|_| "mlx5_1".to_owned())
}

fn is_permission_denied(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES))
}

#[test]
#[ignore = "requires live ConnectX hardware and CAP_NET_RAW (run with -- --ignored)"]
fn isolated_single_queue_devx_lifecycle() {
    let dev = test_device();
    let mut cfg = PortConfig::new(&dev);
    cfg.queues = 1;
    cfg.isolate = true;
    cfg.rss = false;
    cfg.rx_desc = 256;
    cfg.tx_desc = 256;
    cfg.rx_buffers_per_queue = 1024;
    cfg.tx_chunks_per_queue = 16;
    cfg.tx_bounce_buffers_per_queue = 128;
    cfg.rx_timestamps = true;
    cfg.tx_timestamps = true;
    cfg.tcp_segmentation = true;

    let port = match Port::start(cfg) {
        Ok(p) => p,
        Err(err) if is_permission_denied(&err) => {
            eprintln!("SKIPPED isolated_single_queue_devx_lifecycle on {dev}: {err}");
            return;
        }
        Err(err) => panic!("Port::start({dev}) failed unexpectedly: {err}"),
    };

    assert!(port.is_isolated());
    assert_eq!(port.queues(), 1);
    assert_eq!(port.driver_name().unwrap(), "mlx5_devx");
    let _ = port.mac_address().expect("mac_address");

    let t0 = port.read_clock().expect("Port::read_clock");
    let t1 = port.read_clock().expect("Port::read_clock #2");
    assert!(t1 >= t0, "HCA clock regressed: t0={t0} t1={t1}");
    assert_eq!(port.device_counters().tx_nombuf, 0);

    let ip_flow = port.steer_ipv4(TEST_LOCAL_IP, 0).expect("steer_ipv4");
    let tcp_flow = port
        .steer_tcp_port(TEST_LOCAL_IP, TEST_LOCAL_PORT, 0xffff, 0)
        .expect("steer_tcp_port");

    let mut queue = port.take_queue(0).expect("take_queue(0)").attach().expect("attach(0)");
    assert_eq!(queue.rx_frames_outstanding(), Some(0));
    assert_eq!(queue.tx_nombuf(), 0);
    assert!(!queue.fast_path_burst_supported());
    assert!(queue.read_clock().expect("queue.read_clock") >= t0);
    let _ = queue.device_counters();

    let mark_handle = queue
        .install_fast_path_flow_mark(TEST_LOCAL_IP, TEST_REMOTE_IP, TEST_LOCAL_PORT, TEST_REMOTE_PORT, 1)
        .expect("install_fast_path_flow_mark");
    queue.remove_fast_path_flow_mark(mark_handle);

    drop((queue, tcp_flow, ip_flow, port));
}

#[test]
#[ignore = "requires live ConnectX hardware and CAP_NET_RAW (run with -- --ignored)"]
fn isolated_multi_queue_rss_and_mprq_lro_lifecycle() {
    let dev = test_device();
    let mut cfg = PortConfig::new(&dev);
    cfg.queues = 2;
    cfg.isolate = true;
    cfg.rss = true;
    cfg.tcp_lro = true;
    cfg.tcp_segmentation = true;
    cfg.rx_desc = 128;
    cfg.tx_desc = 256;
    cfg.mprq_chunks_per_queue = 64;
    cfg.tx_chunks_per_queue = 16;
    cfg.tx_bounce_buffers_per_queue = 128;

    let port = match Port::start(cfg) {
        Ok(p) => p,
        Err(err) if is_permission_denied(&err) => {
            eprintln!("SKIPPED isolated_multi_queue_rss_and_mprq_lro_lifecycle on {dev}: {err}");
            return;
        }
        Err(err) => panic!("Port::start({dev}, 2q RSS+LRO) failed unexpectedly: {err}"),
    };

    assert!(port.is_isolated());
    assert_eq!(port.queues(), 2);

    let rss = port.rss().expect("Port::rss").expect("RSS must be active");
    assert!(!rss.reta.is_empty() && rss.key.len() == 40);
    let reversed: Vec<u16> = rss.reta.iter().rev().copied().collect();
    port.set_reta(&reversed).expect("Port::set_reta");
    assert_eq!(port.rss().expect("Port::rss after set_reta").unwrap().reta, reversed);

    let rss_flow = port.steer_ipv4_rss(TEST_LOCAL_IP).expect("steer_ipv4_rss");
    let q0 = port.take_queue(0).expect("take_queue(0)").attach().expect("attach(0)");
    let q1 = port.take_queue(1).expect("take_queue(1)").attach().expect("attach(1)");

    if port.capabilities().striding_rq {
        assert!(matches!(port.rx_mode(), RxMode::StridingMprq { .. }));
    }
    assert!(q0.fast_path_burst_supported() && q1.fast_path_burst_supported());

    drop((q1, q0, rss_flow, port));
}
