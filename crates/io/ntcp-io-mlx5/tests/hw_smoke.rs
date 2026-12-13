//! Isolated ConnectX hardware smoke tests (opt-in via `-- --ignored`).

use ntcp_io::PacketIo;
use ntcp_io_mlx5::{DrTableKind, Port, PortConfig, RxMode};
use std::{io, net::Ipv4Addr};

fn expected_steering_table() -> DrTableKind {
    match std::env::var("NTCP_MLX5_TEST_STEERING_TABLE").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("software") => DrTableKind::Software,
        Ok("root") => DrTableKind::Root,
        other => panic!("NTCP_MLX5_TEST_STEERING_TABLE must be software or root, got {other:?}"),
    }
}

const TEST_LOCAL_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);
const TEST_REMOTE_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 78);
const TEST_LOCAL_PORT: u16 = 59999;
const TEST_REMOTE_PORT: u16 = 40000;

fn start_or_skip(test_name: &str, cfg: PortConfig) -> Option<Port> {
    let dev = cfg.device.clone();
    match Port::start(cfg) {
        Ok(p) => Some(p),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES)) => {
            eprintln!("SKIPPED {test_name} on {dev}: {e}");
            None
        }
        Err(e) => panic!("Port::start({dev}) failed unexpectedly: {e}"),
    }
}

fn base_cfg(queues: u16) -> PortConfig {
    let dev = std::env::var("NTCP_MLX5_TEST_DEV").unwrap_or_else(|_| "mlx5_1".to_owned());
    let mut cfg = PortConfig::new(dev);
    cfg.queues = queues;
    cfg.isolate = true;
    cfg.tx_desc = 256;
    cfg.tx_chunks_per_queue = 16;
    cfg.tx_bounce_buffers_per_queue = 128;
    cfg.tcp_segmentation = true;
    cfg
}

#[test]
#[ignore = "requires live ConnectX hardware and CAP_NET_RAW (run with -- --ignored)"]
fn isolated_single_queue_devx_lifecycle() {
    let mut cfg = base_cfg(1);
    (cfg.rx_desc, cfg.rx_buffers_per_queue, cfg.rx_timestamps, cfg.tx_timestamps) = (256, 1024, true, true);
    let Some(port) = start_or_skip("isolated_single_queue_devx_lifecycle", cfg) else { return };

    assert!(port.is_isolated() && port.queues() == 1 && port.driver_name().unwrap() == "mlx5_devx");
    assert_eq!(port.steering_table(), expected_steering_table());
    let _ = port.mac_address().expect("mac_address");
    let t0 = port.read_clock().expect("Port::read_clock");
    assert!(port.read_clock().expect("Port::read_clock #2") >= t0);
    assert_eq!(port.device_counters().unwrap_err().kind(), io::ErrorKind::Unsupported);

    let ip_flow = port.steer_ipv4(TEST_LOCAL_IP, 0).expect("steer_ipv4");
    let tcp_flow = port.steer_tcp_port(TEST_LOCAL_IP, TEST_LOCAL_PORT, 0xffff, 0).expect("steer_tcp_port");
    let mut q = port.take_queue(0).expect("take_queue(0)").attach().expect("attach(0)");
    assert!((q.rx_frames_outstanding(), q.tx_nombuf(), q.fast_path_burst_supported()) == (Some(0), 0, false));
    assert!(q.read_clock().expect("queue.read_clock") >= t0);
    assert_eq!(q.device_counters().unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert_eq!(PacketIo::device_counters(&q).unwrap_err().kind(), io::ErrorKind::Unsupported);

    let h = q.install_fast_path_flow_mark(TEST_LOCAL_IP, TEST_REMOTE_IP, TEST_LOCAL_PORT, TEST_REMOTE_PORT, 1).expect("install_fast_path_flow_mark");
    q.remove_fast_path_flow_mark(h);
    drop((q, tcp_flow, ip_flow, port));
}

#[test]
#[ignore = "requires live ConnectX hardware and CAP_NET_RAW (run with -- --ignored)"]
fn isolated_multi_queue_rss_and_mprq_lro_lifecycle() {
    let mut cfg = base_cfg(2);
    (cfg.rss, cfg.tcp_lro, cfg.rx_desc, cfg.mprq_chunks_per_queue) = (true, true, 128, 64);
    let Some(port) = start_or_skip("isolated_multi_queue_rss_and_mprq_lro_lifecycle", cfg) else { return };

    assert!(port.is_isolated() && port.queues() == 2);
    assert_eq!(port.steering_table(), expected_steering_table());
    let rss = port.rss().expect("Port::rss").expect("RSS must be active");
    assert!(!rss.reta.is_empty() && rss.key.len() == 40);
    let rev: Vec<u16> = rss.reta.iter().rev().copied().collect();
    port.set_reta(&rev).expect("Port::set_reta");
    assert_eq!(port.rss().expect("Port::rss after set_reta").unwrap().reta, rev);

    let rss_flow = port.steer_ipv4_rss(TEST_LOCAL_IP).expect("steer_ipv4_rss");
    let q0 = port.take_queue(0).expect("take_queue(0)").attach().expect("attach(0)");
    let q1 = port.take_queue(1).expect("take_queue(1)").attach().expect("attach(1)");
    if port.capabilities().striding_rq {
        assert!(matches!(port.rx_mode(), RxMode::StridingMprq { .. }));
    }
    assert!(q0.fast_path_burst_supported() && q1.fast_path_burst_supported());
    drop((q1, q0, rss_flow, port));
}
