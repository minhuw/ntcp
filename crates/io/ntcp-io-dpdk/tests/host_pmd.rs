mod common;

use common::{
    CrossQueue, ReceiveWhole, Stepped, eal_args, lcore, make_cross_net_cfg, network, pools, port_named,
    teardown_cross,
};
use ntcp_io::{DeviceCounters, Measurement, PacketIo, PacketLayer, TxOutcome};
use ntcp_io_dpdk::{Eal, Port, PortConfig, Rss, RssAlgorithm};
use ntcp_native::{ReadOutcome, WorkBudget, WriteOptions};
use std::{cell::RefCell, io::ErrorKind, net::Ipv4Addr, rc::Rc};

unsafe extern "C" {
    fn ntcp_host_test_pool_geometry(size: *mut u32, object: *mut u32) -> i32;
    fn ntcp_host_test_pool_hold(leave: u32) -> i32;
    fn ntcp_host_test_pool_release();
    fn ntcp_host_test_mac(port: u16, mac: *mut u8) -> i32;
    fn ntcp_host_test_set_mac(port: u16, mac: *const u8) -> i32;
    fn ntcp_host_test_rss_conf(port: u16, rss: *mut i32, hf: *mut u64, key: *mut u8, key_len: *mut u8) -> i32;
    fn ntcp_host_test_rss_ipv4_hf() -> u64;
    fn ntcp_host_test_rss_key(port: u16, key: *mut u8, key_len: *mut u8, algorithm: *mut i32) -> i32;
    fn ntcp_host_test_reta(port: u16, reta: *mut u16, size: u16) -> i32;
}

const NO_LCORE: u32 = u32::MAX;

fn frame(fill: u8, len: usize) -> Vec<u8> {
    let mut f = vec![fill; len];
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f
}

fn pool_geometry() -> (u32, u32) {
    let (mut size, mut object) = (0, 0);
    assert_eq!(unsafe { ntcp_host_test_pool_geometry(&mut size, &mut object) }, 0);
    (size, object)
}

#[test]
fn hosted_ring_ports() {
    let args = eal_args("ntcp-host", "512");

    // Refused before EAL runs without --no-pci.
    let probing: Vec<_> = args.iter().filter(|a| *a != "--no-pci").cloned().collect();
    let refusal = Eal::init(probing).unwrap_err();
    assert_eq!(refusal.kind(), ErrorKind::InvalidInput);
    assert!(refusal.to_string().contains("--no-pci"), "{refusal}");

    let eal = Eal::init(args.clone()).unwrap();
    assert!(std::ptr::eq(eal, Eal::init(args.clone()).unwrap()));
    assert_eq!((eal.args(), eal.main_lcore(), lcore()), (args.as_slice(), 0, 0));
    let mut different = args;
    different.push("--log-level=8".into());
    assert_eq!(Eal::init(different).unwrap_err().kind(), ErrorKind::InvalidInput);

    port_lifecycle(eal);
    rejected_configurations(eal);
    mac_addresses(eal);
    rss_ports(eal);
    segmentation_not_offered(eal);
    receive_pool_exhausted(eal);
    held_frames(eal);
    hosted_network_e2e(eal);
    fast_path_burst_tso_and_fast_free_ports(eal);
    fast_path_unaligned_cap_and_tx_copy_matrix(eal);
    multi_queue_budget_and_lro_fallback(eal);
    outstanding_mbufs_retain_pool(eal);
}

fn port_lifecycle(eal: &'static Eal) {
    let mut config = PortConfig::new("net_ring0");
    (config.queues, config.rx_desc, config.tx_desc, config.mbufs_per_queue) = (4, 64, 64, 511);
    #[cfg(feature = "arrival-log")]
    let probed_port = {
        assert!(!eal.supports_arrival_stamps(&config.device).unwrap());
        port_named(&config.device).unwrap()
    };
    let port = Port::start(eal, config.clone()).unwrap();
    #[cfg(feature = "arrival-log")]
    {
        assert_eq!(port.port_id(), probed_port);
        assert_eq!(eal.supports_arrival_stamps(&config.device).unwrap_err().kind(), ErrorKind::ResourceBusy);
    }
    assert_eq!((port_named("net_ring0"), port.driver_name().unwrap().as_str(), port.queues(), pools(), port.clock()),
        (Some(port.port_id()), "net_ring", 4, (4, 4), None));
    assert!(!port.tcp_segmentation() && config.checksum_offload && !port.rx_checksum() && !port.tx_checksum());
    assert_eq!(port.read_clock().unwrap_err().kind(), ErrorKind::Unsupported);
    assert_eq!(port.mac_address().unwrap(), [0; 6]);
    assert_eq!(Port::start(eal, config).err().unwrap().kind(), ErrorKind::ResourceBusy);
    assert_eq!(pools(), (4, 4));

    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let err = port.steer_ipv4(addr, 1).err().unwrap();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert!(err.to_string().contains("rte_flow_validate (eth / ipv4 / tcp priority 1)"), "{err}");
    assert_eq!(port.steer_ipv4(addr, 4).err().unwrap().kind(), ErrorKind::InvalidInput);
    let err = port.steer_tcp_port(addr, 0x0003, 0x0003, 3).err().unwrap();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert!(err.to_string().contains("rte_flow_validate"), "{err}");
    for (v, m, q) in [(0x0003, 0x0003, 4), (0x0004, 0x0003, 1)] {
        assert_eq!(port.steer_tcp_port(addr, v, m, q).err().unwrap().kind(), ErrorKind::InvalidInput);
    }
    assert_eq!(port.rss().unwrap(), None);
    assert_eq!(port.set_reta(&[0; 4]).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(port.take_queue(4).err().unwrap().kind(), ErrorKind::InvalidInput);

    drop(port.take_queue(0).unwrap());
    let handles: Vec<_> = (0..4).map(|q| port.take_queue(q).unwrap()).collect();
    for q in 0..4 {
        assert_eq!(port.take_queue(q).err().unwrap().kind(), ErrorKind::AlreadyExists);
    }
    let [q0, q1, q2, q3] = <[_; 4]>::try_from(handles).ok().unwrap();

    let mut main = q0.attach().unwrap();
    assert_eq!((main.queue(), lcore()), (0, 0));

    std::thread::spawn(move || {
        assert_eq!(lcore(), NO_LCORE);
        let mut one = q1.attach().unwrap();
        let registered = lcore();
        assert_ne!(registered, NO_LCORE);
        let mut two = q2.attach().unwrap();
        assert_eq!((lcore(), one.queue(), two.queue()), (registered, 1, 2));
        assert_eq!((one.layer(), one.local_ip_mtu().unwrap(), one.clock(), one.timestamp_capabilities().rx_hardware),
            (PacketLayer::Ethernet, Some(1500), None, false));
        let mut out = vec![0; 4096];
        for len in [64, 1514, 3000] {
            let sent = frame(len as u8, len);
            assert_eq!(one.transmit(&sent).unwrap(), TxOutcome::Submitted);
            one.flush_transmit().unwrap();
            assert_eq!((two.receive(&mut out).unwrap(), one.receive(&mut out).unwrap()), (None, Some(len)));
            assert_eq!(&out[..len], sent.as_slice());
        }
        let sent = frame(2, 128);
        assert_eq!(two.transmit(&sent).unwrap(), TxOutcome::Submitted);
        two.flush_transmit().unwrap();
        let pkt = two.receive_with_metadata(&mut out).unwrap().unwrap();
        assert_eq!((&out[..pkt.len], pkt.timestamps.hardware), (sent.as_slice(), None));
        drop(one);
        assert_eq!(lcore(), registered);
        drop(two);
        assert_eq!(lcore(), NO_LCORE);
    })
    .join()
    .unwrap();
    assert_eq!(port.take_queue(1).err().unwrap().kind(), ErrorKind::AlreadyExists);

    let mut out = vec![0; 2048];
    let sent = frame(9, 60);
    assert_eq!(main.transmit(&sent).unwrap(), TxOutcome::Submitted);
    main.flush_transmit().unwrap();
    assert_eq!(main.receive(&mut out).unwrap(), Some(60));
    assert_eq!(&out[..60], sent.as_slice());
    assert_eq!((main.rx_frame_budget(), main.rx_frames_outstanding()), (Some(0), main.dpdk().rx_frames_outstanding()));
    assert_eq!(main.rx_frame_budget(), main.dpdk().rx_frame_budget());
    let sent = frame(4, 200);
    assert_eq!(main.transmit(&sent).unwrap(), TxOutcome::Submitted);
    main.flush_transmit().unwrap();
    let rec = main.receive_whole(&mut out).unwrap().unwrap();
    assert_eq!((rec.frame.as_slice(), rec.metadata.len), (sent.as_slice(), 200));
    drop((rec, main));
    assert_eq!((lcore(), pools()), (0, (4, 4)));

    // Dropping Port does not stop it while a queue stays attached.
    let mut last = q3.attach().unwrap();
    let id = port.port_id();
    drop(port);
    assert_eq!((port_named("net_ring0"), last.read_clock().unwrap_err().kind()), (Some(id), ErrorKind::Unsupported));
    let sent = frame(3, 100);
    assert_eq!(last.transmit(&sent).unwrap(), TxOutcome::Submitted);
    last.flush_transmit().unwrap();
    assert_eq!((last.receive(&mut out).unwrap(), pools()), (Some(100), (4, 4)));
    drop(last);
    assert_eq!((port_named("net_ring0"), pools()), (None, (0, 0)));
}

fn rejected_configurations(eal: &'static Eal) {
    let cases: [(&str, fn(&mut PortConfig), ErrorKind, &str); 7] = [
        ("net_ring1", |c| c.rx_timestamps = true, ErrorKind::Unsupported, "RTE_ETH_RX_OFFLOAD_TIMESTAMP"),
        ("net_ring2", |c| c.isolate = true, ErrorKind::Unsupported, "rte_flow_isolate"),
        ("net_ring3", |c| c.queues = 17, ErrorKind::InvalidInput, "queue count"),
        ("net_ring4", |c| c.mbufs_per_queue = 2048, ErrorKind::InvalidInput, "mbufs_per_queue"),
        ("net_ring6", |c| { c.queues = 2; c.rss = true; }, ErrorKind::Unsupported, "rss hash types"),
        ("net_ring5", |c| c.queues = 0, ErrorKind::InvalidInput, ""),
        ("net_bogus0", |_| {}, ErrorKind::NotFound, "claim net_bogus0"),
    ];
    for (name, edit, kind, needle) in cases {
        let mut cfg = PortConfig::new(name);
        edit(&mut cfg);
        let err = Port::start(eal, cfg).err().unwrap();
        if !needle.is_empty() {
            assert!(err.to_string().contains(needle), "{name}: {err}");
        }
        if name != "net_bogus0" {
            assert_eq!(err.kind(), kind, "{name}: {err}");
        }
        assert_eq!(port_named(name), None);
    }
    assert_eq!(pools(), (0, 0));
}

fn device_mac(port: u16) -> [u8; 6] {
    let mut mac = [0; 6];
    assert_eq!(unsafe { ntcp_host_test_mac(port, mac.as_mut_ptr()) }, 0);
    mac
}

fn mac_addresses(eal: &'static Eal) {
    let config = PortConfig::new("net_null0");
    assert_eq!(config.mbufs_per_queue, 16383);
    let port = Port::start(eal, config).unwrap();
    assert_eq!((pool_geometry(), port.driver_name().unwrap().as_str()), ((16383, 2368), "net_null"));
    let drawn = port.mac_address().unwrap();
    assert_eq!((drawn, drawn[0] & 0b11, port.mac_address().unwrap()), (device_mac(port.port_id()), 0b10, drawn));

    let mut queue = port.take_queue(0).unwrap().attach().unwrap();
    assert_eq!(queue.tx_copybreak(), ntcp_io_dpdk::DEFAULT_TX_COPYBREAK);
    queue.set_tx_copybreak(256);
    assert_eq!(queue.tx_copybreak(), 256);
    let mut chunk = queue.tx_chunk_source().allocate().unwrap();
    assert_eq!(chunk.append(&[0x5a; 32]), 32);
    let parts = [ntcp_io::TxPart::Chunk(ntcp_io::ChunkSlice::new(&chunk, 0..32).unwrap())];
    assert_eq!(queue.transmit_packet(&ntcp_io::TxPacket { header: &[0x11; 34], payload: &parts }, ntcp_io::TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
    queue.flush_transmit().unwrap();
    assert_eq!(queue.mac_address().unwrap(), drawn);
    let chosen = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    assert_eq!(unsafe { ntcp_host_test_set_mac(port.port_id(), chosen.as_ptr()) }, 0);
    assert_eq!((port.mac_address().unwrap(), queue.mac_address().unwrap()), (chosen, chosen));
    drop((port, queue));
    assert_eq!((port_named("net_null0"), pools()), (None, (0, 0)));
}

fn rss_conf(port: u16) -> (bool, u64, Vec<u8>) {
    let (mut rss, mut hf, mut key, mut len) = (0, 0, [0; 255], 0);
    assert_eq!(unsafe { ntcp_host_test_rss_conf(port, &mut rss, &mut hf, key.as_mut_ptr(), &mut len) }, 0);
    (rss != 0, hf, key[..usize::from(len)].to_vec())
}

fn device_rss(port: u16, reta_size: u16) -> (Vec<u8>, RssAlgorithm, Vec<u16>) {
    let (mut key, mut len, mut alg) = ([0; 255], 0, -1);
    assert_eq!(unsafe { ntcp_host_test_rss_key(port, key.as_mut_ptr(), &mut len, &mut alg) }, 0);
    let algorithm = match alg {
        0 => RssAlgorithm::Default,
        1 => RssAlgorithm::Toeplitz,
        other => panic!("unexpected hash function class {other}"),
    };
    let mut reta = vec![0; usize::from(reta_size)];
    assert_eq!(unsafe { ntcp_host_test_reta(port, reta.as_mut_ptr(), reta_size) }, 0);
    (key[..usize::from(len)].to_vec(), algorithm, reta)
}

fn rss_ports(eal: &'static Eal) {
    let ipv4 = unsafe { ntcp_host_test_rss_ipv4_hf() };
    let key: Vec<u8> = (1..=40).collect();
    let mut config = PortConfig::new("net_null1");
    (config.queues, config.rss, config.rss_key) = (4, true, Some(key.clone()));
    let port = Port::start(eal, config).unwrap();
    let id = port.port_id();
    assert_eq!(rss_conf(id), (true, ipv4, key.clone()));
    let rss = port.rss().unwrap().unwrap();
    let (d_key, d_alg, d_reta) = device_rss(id, 128);
    assert_eq!(d_alg, RssAlgorithm::Default);
    assert_eq!(rss, Rss { key: d_key, algorithm: d_alg, ipv4_tcp: true, ipv4: true, ipv4_fragments: true, reta: d_reta });
    assert!(rss.key.len() == 40 && rss.key != key);
    assert_eq!(port.steer_tcp_port(Ipv4Addr::new(10, 0, 0, 1), 0xc001, 0xc003, 1).err().unwrap().kind(), ErrorKind::Unsupported);

    let reta: Vec<u16> = (0..128).map(|i| (i * 7 % 4) as u16).collect();
    port.set_reta(&reta).unwrap();
    assert_eq!((device_rss(id, 128).2, port.rss().unwrap().unwrap().reta), (reta.clone(), reta.clone()));
    let err = port.set_reta(&reta[..64]).unwrap_err();
    assert!(err.kind() == ErrorKind::InvalidInput && err.to_string().contains("128"));
    let mut wrong = reta.clone();
    wrong[5] = 4;
    assert_eq!(port.set_reta(&wrong).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(port.rss().unwrap().unwrap().reta, reta);
    drop(port);
    assert_eq!(port_named("net_null1"), None);

    let mut cfg2 = PortConfig::new("net_null2");
    (cfg2.queues, cfg2.rss) = (2, true);
    let port = Port::start(eal, cfg2).unwrap();
    assert_eq!(rss_conf(port.port_id()), (true, ipv4, Vec::new()));
    let rss = port.rss().unwrap().unwrap();
    assert!(rss.key == device_rss(port.port_id(), 128).0 && rss.ipv4_tcp && rss.ipv4 && rss.ipv4_fragments);
    drop(port);

    for (name, queues) in [("net_null3", 1), ("net_null4", 2)] {
        let mut cfg = PortConfig::new(name);
        (cfg.queues, cfg.rss, cfg.rss_key) = (queues, true, Some(vec![0; 39]));
        let err = Port::start(eal, cfg.clone()).err().unwrap();
        assert!(err.kind() == ErrorKind::InvalidInput && err.to_string().contains("39 octets") && err.to_string().contains("has 40"));
        assert_eq!(port_named(name), None);
        if queues == 1 {
            cfg.rss_key = Some(vec![0; 40]);
            let port = Port::start(eal, cfg).unwrap();
            assert_eq!((rss_conf(port.port_id()), port.rss().unwrap(), port.set_reta(&[0; 128]).unwrap_err().kind()),
                ((false, 0, Vec::new()), None, ErrorKind::InvalidInput));
        }
    }

    let mut iso = PortConfig::new("net_null5");
    (iso.queues, iso.rss, iso.isolate) = (2, true, true);
    let err = Port::start(eal, iso).err().unwrap();
    assert!(err.kind() == ErrorKind::InvalidInput && err.to_string().contains("isolated"));
    let mut keyed = PortConfig::new("net_null5");
    keyed.rss_key = Some(key);
    assert_eq!(Port::start(eal, keyed).err().unwrap().kind(), ErrorKind::InvalidInput);
    assert_eq!((port_named("net_null5"), pools()), (None, (0, 0)));
}

fn segmentation_not_offered(eal: &'static Eal) {
    let mut cfg = PortConfig::new("net_ring7");
    cfg.tcp_segmentation = true;
    let port = Port::start(eal, cfg).unwrap();
    assert!(!port.tcp_segmentation());
    let mut queue = port.take_queue(0).unwrap().attach().unwrap();
    assert_eq!(queue.tcp_segmentation_capabilities(), None);
    let (sent, mut out) = (frame(4, 3000), vec![0; 4096]);
    assert_eq!(queue.transmit(&sent).unwrap(), TxOutcome::Submitted);
    queue.flush_transmit().unwrap();
    assert_eq!(queue.receive(&mut out).unwrap(), Some(sent.len()));
    assert_eq!(&out[..sent.len()], sent.as_slice());
    drop((port, queue));
    assert_eq!((port_named("net_ring7"), pools()), (None, (0, 0)));
}

fn pcap_file(path: &std::path::Path, count: u8) {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    for word in [0u32, 0, 65535, 1] { bytes.extend_from_slice(&word.to_le_bytes()); }
    for index in 0..count {
        for word in [0u32, 0, 60, 60] { bytes.extend_from_slice(&word.to_le_bytes()); }
        bytes.extend_from_slice(&frame(index, 60));
    }
    std::fs::write(path, bytes).unwrap();
}

struct TempFile(std::path::PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        if !std::thread::panicking() { let _ = std::fs::remove_file(&self.0); }
    }
}

fn receive_pool_exhausted(eal: &'static Eal) {
    let pcap = TempFile(std::env::temp_dir().join(format!("ntcp-nombuf-{}.pcap", std::process::id())));
    pcap_file(&pcap.0, 6);
    let mut cfg = PortConfig::new(format!("net_pcap0,rx_pcap={}", pcap.0.display()));
    (cfg.rx_desc, cfg.tx_desc, cfg.mbufs_per_queue) = (64, 64, 511);
    let port = Port::start(eal, cfg).unwrap();
    assert_eq!(port.driver_name().unwrap(), "net_pcap");
    let mut queue = port.take_queue(0).unwrap().attach().unwrap();
    let idle = DeviceCounters { rx_missed: Measurement::Measured(0), ..Default::default() };
    assert_eq!((port.device_counters().unwrap(), queue.device_counters().unwrap(), queue.tx_nombuf()), (idle.clone(), idle, 0));
    let mut out = vec![0; 2048];
    assert_eq!(unsafe { ntcp_host_test_pool_hold(0) }, 0);
    for _ in 0..2 { assert_eq!(queue.receive(&mut out).unwrap(), None); }
    let starved_port = std::thread::scope(|s| s.spawn(|| port.device_counters().unwrap()).join().unwrap());
    assert_eq!((starved_port.rx_nombuf, starved_port.rx_missed.value(), starved_port.tx_nombuf), (2, Some(0), 0));
    assert_eq!((queue.device_counters().unwrap(), queue.tx_nombuf()), (starved_port, 0));
    unsafe { ntcp_host_test_pool_release() };
    for index in 2..6 {
        assert_eq!(queue.receive(&mut out).unwrap(), Some(60));
        assert_eq!(&out[..60], frame(index, 60).as_slice());
    }
    assert_eq!((queue.receive(&mut out).unwrap(), port.device_counters().unwrap().rx_nombuf, queue.device_counters().unwrap().rx_nombuf), (None, 2, 2));
    drop((port, queue, pcap));
    assert_eq!(pools(), (0, 0));
}

fn held_frames(eal: &'static Eal) {
    let mut cfg = PortConfig::new("net_ring8");
    (cfg.rx_desc, cfg.tx_desc, cfg.mbufs_per_queue) = (64, 64, 4095);
    let port = Port::start(eal, cfg).unwrap();
    let mut queue = port.take_queue(0).unwrap().attach().unwrap();
    assert_eq!((queue.rx_frame_budget(), pool_geometry()), (Some(3487), (4095, 2368)));
    let mut scratch = vec![0; 4096];

    let burst: Vec<Vec<u8>> = (0..40u8).map(|i| frame(i + 1, 60 + usize::from(i % 12) * 100)).collect();
    for sent in &burst {
        assert_eq!(queue.transmit(sent).unwrap(), TxOutcome::Submitted);
        queue.flush_transmit().unwrap();
    }
    let (mut by_view, mut held_burst) = (Vec::new(), Vec::new());
    for _ in 0..burst.len() {
        let rec = queue.receive_whole(&mut scratch).unwrap().unwrap();
        assert!(!rec.frame.is_heap() && rec.frame.truesize() == 2368);
        by_view.push((rec.frame.as_slice().to_vec(), rec.metadata));
        held_burst.push(rec.frame);
    }
    assert_eq!((queue.receive_whole(&mut scratch).unwrap().map(|_| ()), queue.rx_frames_outstanding()), (None, Some(burst.len())));
    drop(held_burst);
    assert_eq!(queue.rx_frames_outstanding(), Some(0));

    let mut by_copy = Vec::new();
    for sent in &burst {
        assert_eq!(queue.transmit(sent).unwrap(), TxOutcome::Submitted);
        queue.flush_transmit().unwrap();
    }
    for _ in 0..burst.len() {
        let meta = queue.receive_with_metadata(&mut scratch).unwrap().unwrap();
        by_copy.push((scratch[..meta.len].to_vec(), meta));
    }
    assert_eq!((queue.receive_with_metadata(&mut scratch).unwrap(), by_view), (None, by_copy));

    let mut frames = Vec::new();
    for len in [60, 1514] {
        let sent = frame(len as u8, len);
        assert_eq!(queue.transmit(&sent).unwrap(), TxOutcome::Submitted);
        queue.flush_transmit().unwrap();
        let rec = queue.receive_whole(&mut scratch).unwrap().unwrap();
        assert_eq!((rec.frame.as_slice(), rec.frame.truesize()), (sent.as_slice(), 2368));
        frames.push(rec.frame);
    }
    assert_eq!((queue.rx_frames_outstanding(), pools()), (Some(2), (1, 0)));
    drop(frames.pop());
    assert_eq!(queue.rx_frames_outstanding(), Some(1));
    drop(queue);
    assert_eq!(pools(), (1, 0));
    drop(frames);
    assert_eq!(pools(), (1, 1));
    drop(port);
    assert_eq!(pools(), (0, 0));
}

fn hosted_network_e2e(eal: &'static Eal) {
    let mut cfg = PortConfig::new("net_ring_e2e");
    (cfg.queues, cfg.rx_desc, cfg.tx_desc, cfg.mbufs_per_queue) = (2, 64, 64, 2047);
    let port = Port::start(eal, cfg).unwrap();
    let q0 = Rc::new(RefCell::new(port.take_queue(0).unwrap().attach().unwrap()));
    let q1 = Rc::new(RefCell::new(port.take_queue(1).unwrap().attach().unwrap()));

    let reason = format!("rte_eth_tx_queue_info_get: {}", std::io::Error::from_raw_os_error(95));
    for q in [&q0, &q1] {
        let q = q.borrow();
        let err = q.zero_copy_error().unwrap();
        assert_eq!((err.kind(), err.to_string()), (ErrorKind::Unsupported, reason.clone()));
    }
    assert_eq!(q0.borrow_mut().enable_zero_copy().unwrap_err().to_string(), reason);
    assert_eq!(q0.borrow().zero_copy_error().map(ToString::to_string), Some(reason));
    assert!(q0.borrow().lease_zero_copy_error().is_none());
    assert_eq!((q0.borrow().pool_in_use(), q1.borrow().pool_in_use()), (0, 0));

    let mut a = network(make_cross_net_cfg("10.77.0.1", 1500, 0, 1, 128 * 1024, 4 << 20), CrossQueue::plain(Rc::clone(&q0), Rc::clone(&q1)), [5; 32]);
    let mut b = network(make_cross_net_cfg("10.77.0.2", 1500, 0, 2, 128 * 1024, 4 << 20), CrossQueue::plain(Rc::clone(&q1), Rc::clone(&q0)), [6; 32]);
    let listener = b.listen(9200, 1).unwrap();
    let client = a.connect("10.77.0.2:9200".parse().unwrap()).unwrap();

    let c_to_s: Vec<u8> = (0..128 + 32 * 1024).map(|i| ((i * 29 + 1) % 251) as u8).collect();
    let s_to_c: Vec<u8> = (0..96 + 16 * 1024).map(|i| ((i * 37 + 3) % 251) as u8).collect();
    let (budget, mut server, mut out) = (WorkBudget::new(64, 64, 64, 64), None, vec![0u8; 16384]);
    let (mut sent_c, mut sent_s, mut got_s, mut got_c) = (0usize, 0usize, Vec::new(), Vec::new());

    for step in 1..20_000u64 {
        let now = step * 1000;
        if sent_c < c_to_s.len() {
            let n = if sent_c < 128 { (128 - sent_c).min(64) } else { (c_to_s.len() - sent_c).min(8192) };
            if let Ok(r) = a.try_write(client, &c_to_s[sent_c..sent_c + n], WriteOptions::default()) { sent_c += r.accepted; }
        }
        a.drive_step(now, budget);
        b.drive_step(now, budget);
        server = server.or_else(|| b.accept(listener).ok());
        if let Some(srv) = server {
            if sent_s < s_to_c.len() {
                let n = if sent_s < 96 { (96 - sent_s).min(48) } else { (s_to_c.len() - sent_s).min(8192) };
                if let Ok(r) = b.try_write(srv, &s_to_c[sent_s..sent_s + n], WriteOptions::default()) { sent_s += r.accepted; }
            }
            while let Ok(ReadOutcome::Data { len, .. }) = b.try_read(srv, &mut out) { got_s.extend_from_slice(&out[..len]); }
        }
        while let Ok(ReadOutcome::Data { len, .. }) = a.try_read(client, &mut out) { got_c.extend_from_slice(&out[..len]); }
        if got_s.len() == c_to_s.len() && got_c.len() == s_to_c.len() { break; }
    }
    assert_eq!((got_s, got_c, a.stack_counters().tcp_checksum_errors, b.stack_counters().tcp_checksum_errors), (c_to_s, s_to_c, 0, 0));
    assert_eq!((q0.borrow().tx_external(), q1.borrow().tx_external()), (0, 0));

    let _ = a.close(client);
    if let Some(srv) = server { let _ = b.close(srv); }
    teardown_cross(a, b, q0, q1, port, "net_ring_e2e", 25_000_000, budget, 2048);
}

fn fast_path_burst_tso_and_fast_free_ports(eal: &'static Eal) {
    for (name, tso, fast_free) in [("net_ring_rpc_tso", true, false), ("net_ring_rpc_ff", false, true)] {
        let mut cfg = PortConfig::new(name);
        (cfg.queues, cfg.rx_desc, cfg.tx_desc, cfg.mbufs_per_queue, cfg.tcp_segmentation, cfg.fast_free_tx) = (1, 64, 64, 511, tso, fast_free);
        let port = Port::start(eal, cfg).unwrap();
        let mut q = port.take_queue(0).unwrap().attach().unwrap();
        assert!(q.fast_path_burst_supported());
        assert_eq!(q.install_fast_path_flow_mark(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2), 2117, 40000, 1), None);
        let (hdr, payload) = (frame(0x42, 54), b"tso-and-fast-free-rpc");
        assert_eq!(q.transmit_fast_path_copy_staged(&hdr, payload, ntcp_io::FastPathTxFlags::default()).unwrap(), TxOutcome::Submitted);
        assert_eq!(q.flush_fast_path_staged().unwrap(), 0);
        let mut slots = [ntcp_io::RxBurstSlot::default(); 8];
        let n = q.receive_rx_burst(&mut slots).unwrap();
        assert!(n == 1 && !slots[0].data.is_null() && slots[0].len as usize == hdr.len() + payload.len());
        let rx = unsafe { std::slice::from_raw_parts(slots[0].data, usize::from(slots[0].len)) };
        assert_eq!((&rx[..hdr.len()], &rx[hdr.len()..]), (hdr.as_slice(), &payload[..]));
        q.release_rx_burst(n);
        drop((q, port));
        assert_eq!((port_named(name), pools()), (None, (0, 0)));
    }
}

fn fast_path_unaligned_cap_and_tx_copy_matrix(eal: &'static Eal) {
    let mut cfg = PortConfig::new("net_ring_fp");
    (cfg.queues, cfg.rx_desc, cfg.tx_desc, cfg.mbuf_data_size, cfg.mbufs_per_queue) =
        (1, 256, 256, 2048, 2047);
    let port = Port::start(eal, cfg).unwrap();
    let mut q = port.take_queue(0).unwrap().attach().unwrap();
    let flags = ntcp_io::FastPathTxFlags::default();

    let send_seq_frames = |q: &mut ntcp_io_dpdk::HostedQueue, count: usize, base: u8| {
        for i in 0..count {
            let mut pkt = frame(base.wrapping_add(i as u8), 64);
            pkt[0] = base.wrapping_add(i as u8);
            pkt[1] = i as u8;
            assert_eq!(q.transmit_fast_path_copy_staged(&pkt, &[], flags).unwrap(), TxOutcome::Submitted);
        }
        assert_eq!(q.flush_fast_path_staged().unwrap(), 0);
    };

    // 1. Unaligned cap=49 (conns<=16 cliff) must clamp to poll_cap=48 (NOT 32-pkt refill fallback!).
    send_seq_frames(&mut q, 55, 10);
    let mut slots = [ntcp_io::RxBurstSlot::default(); 70];
    assert_eq!(q.receive_rx_burst(&mut slots[..0]).unwrap(), 0);
    let n = q.receive_rx_burst(&mut slots[..49]).unwrap();
    assert_eq!(n, 48, "cap=49 must clamp to poll_cap=48 on direct fast path");
    for (i, slot) in slots[..n].iter().enumerate() {
        assert!(!slot.data.is_null() && slot.len == 64 && slot.slot_token == i as u32);
        let bytes = unsafe { std::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
        assert_eq!((bytes[0], bytes[1]), (10u8.wrapping_add(i as u8), i as u8));
    }
    q.release_rx_burst(n);
    let rem = q.receive_rx_burst(&mut slots[..49]).unwrap();
    assert_eq!(rem, 7);
    for (i, slot) in slots[..rem].iter().enumerate() {
        let idx = 48 + i;
        assert!(!slot.data.is_null() && slot.len == 64 && slot.slot_token == i as u32);
        let bytes = unsafe { std::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
        assert_eq!((bytes[0], bytes[1]), (10u8.wrapping_add(idx as u8), idx as u8));
    }
    q.release_rx_burst(rem);
    assert_eq!(q.receive_rx_burst(&mut slots[..49]).unwrap(), 0);

    // 2. Sweep aligned & unaligned caps across 1..=70 with count=0..=64 and verify strict FIFO,
    //    including cap<8 prefetch leftover handoff into cap>=8.
    for cap in [1usize, 2, 3, 4, 7, 8, 9, 15, 16, 17, 23, 24, 31, 32, 33, 47, 48, 49, 55, 56, 63, 64, 70] {
        let queued = (cap + 5).min(64);
        send_seq_frames(&mut q, queued, 100);
        let mut got = 0usize;
        let expected_first = if cap >= 8 { (cap.min(64) & !7).min(queued) } else { cap.min(queued) };
        let mut first = true;
        while got < queued {
            let n = q.receive_rx_burst(&mut slots[..cap]).unwrap();
            assert!(n > 0 && n <= cap);
            if first {
                assert_eq!(n, expected_first, "cap={cap} queued={queued}");
                first = false;
            }
            for (i, slot) in slots[..n].iter().enumerate() {
                assert!(!slot.data.is_null() && slot.len == 64 && slot.slot_token == i as u32);
                let bytes = unsafe { std::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                let idx = got + i;
                assert_eq!((bytes[0], bytes[1]), (100u8.wrapping_add(idx as u8), idx as u8));
            }
            q.release_rx_burst(n);
            got += n;
        }
        assert_eq!(q.receive_rx_burst(&mut slots[..cap]).unwrap(), 0);
    }

    // Interleaved cap=3 (triggers 32-pkt refill) -> cap=49 (drains 29 leftovers first, then direct burst).
    send_seq_frames(&mut q, 60, 200);
    let mut got = 0usize;
    let n0 = q.receive_rx_burst(&mut slots[..3]).unwrap();
    assert_eq!(n0, 3);
    q.release_rx_burst(n0);
    got += n0;
    while got < 60 {
        let n = q.receive_rx_burst(&mut slots[..49]).unwrap();
        assert!(n > 0);
        for (i, slot) in slots[..n].iter().enumerate() {
            let bytes = unsafe { std::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
            let idx = got + i;
            assert_eq!((bytes[0], bytes[1]), (200u8.wrapping_add(idx as u8), idx as u8));
        }
        q.release_rx_burst(n);
        got += n;
    }
    assert_eq!(q.receive_rx_burst(&mut slots[..64]).unwrap(), 0);

    #[cfg(feature = "rx-poll-window")]
    {
        let w0 = q.take_rx_poll_window().unwrap();
        send_seq_frames(&mut q, 48, 30);
        assert_eq!(q.receive_rx_burst(&mut slots[..49]).unwrap(), 48);
        q.release_rx_burst(48);
        let w1 = q.take_rx_poll_window().unwrap();
        assert_eq!(w1.full_bursts, w0.full_bursts + 1, "received==poll_cap (48) must record a full burst");
        send_seq_frames(&mut q, 47, 80);
        assert_eq!(q.receive_rx_burst(&mut slots[..49]).unwrap(), 47);
        q.release_rx_burst(47);
        let w2 = q.take_rx_poll_window().unwrap();
        assert_eq!(w2.full_bursts, w1.full_bursts, "received<poll_cap (47<48) must not record a full burst");
    }

    // 3. Pre-dirty mempool mbufs so recycled buffers contain 0xCC before testing TX copy & padding.
    let dirty = vec![0xccu8; 1500];
    for _ in 0..80 {
        assert_eq!(q.transmit_fast_path_copy_staged(&dirty[..66], &dirty[66..], flags).unwrap(), TxOutcome::Submitted);
    }
    assert_eq!(q.flush_fast_path_staged().unwrap(), 0);
    let mut drained = 0usize;
    while drained < 80 {
        let n = q.receive_rx_burst(&mut slots[..64]).unwrap();
        assert!(n > 0);
        q.release_rx_burst(n);
        drained += n;
    }

    // 4. Exhaustive small & large TX copy matrix (all copy_small_tx_inline tiers + >128B fallback +
    //    header_length==0 + payload_length==0 + every short padding length total=1..=60).
    let make_bytes = |seed: u8, len: usize| -> Vec<u8> {
        (0..len).map(|i| seed.wrapping_mul(37).wrapping_add((i * 13 + 7) as u8)).collect()
    };
    let mut cases: Vec<(usize, usize)> = Vec::new();
    // Every short total 1..=60 (header-only and split header+payload) to verify exact zero padding.
    for total in 1..=60usize {
        cases.push((total, 0));
        if total >= 2 {
            cases.push((total / 2, total - total / 2));
        }
    }
    // header_length == 0 with small and large payloads.
    for pay_len in [1usize, 2, 3, 4, 6, 7, 8, 15, 16, 18, 31, 32, 33, 59, 60, 63, 64, 66, 71, 89, 127, 128, 129, 256, 512, 1448] {
        cases.push((0, pay_len));
    }
    // Realistic 54B (no-TS) and 66B (TS) headers + large >128B headers across all payload tiers.
    for hdr_len in [54usize, 66, 128, 129, 200] {
        for pay_len in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 18, 31, 32, 33, 63, 64, 65, 71, 89, 127, 128, 129, 256, 1448] {
            cases.push((hdr_len, pay_len));
        }
    }

    // Process in batches of 40 (crosses NTCP_TX_STAGE=32 auto-flush & NTCP_TX_ALLOC_CACHE=32 refill!).
    for chunk in cases.chunks(40) {
        let mut expected: Vec<Vec<u8>> = Vec::with_capacity(chunk.len());
        for (idx, &(h_len, p_len)) in chunk.iter().enumerate() {
            let hdr = make_bytes((idx as u8).wrapping_add(1), h_len);
            let pay = make_bytes((idx as u8).wrapping_add(97), p_len);
            assert_eq!(q.transmit_fast_path_copy_staged(&hdr, &pay, flags).unwrap(), TxOutcome::Submitted);
            let mut wire = Vec::with_capacity((h_len + p_len).max(60));
            wire.extend_from_slice(&hdr);
            wire.extend_from_slice(&pay);
            if wire.len() < 60 {
                wire.resize(60, 0);
            }
            expected.push(wire);
        }
        assert_eq!(q.flush_fast_path_staged().unwrap(), 0);
        let mut got = 0usize;
        while got < expected.len() {
            let n = q.receive_rx_burst(&mut slots[..49]).unwrap();
            assert!(n > 0);
            for slot in &slots[..n] {
                assert!(!slot.data.is_null());
                let rx = unsafe { std::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                assert_eq!(rx, expected[got].as_slice(), "case {:?}", chunk[got]);
                got += 1;
            }
            q.release_rx_burst(n);
        }
    }

    drop((q, port));
    assert_eq!((port_named("net_ring_fp"), pools()), (None, (0, 0)));
}

fn multi_queue_budget_and_lro_fallback(eal: &'static Eal) {
    let mut cfg = PortConfig::new("net_ring8");
    (cfg.queues, cfg.rx_desc, cfg.tx_desc, cfg.mbufs_per_queue, cfg.tcp_lro) = (4, 64, 64, 4095, true);
    let port = Port::start(eal, cfg).unwrap();
    let q0 = port.take_queue(0).unwrap().attach().unwrap();
    assert!(!port.tcp_lro() && !q0.tcp_lro() && !q0.rx_lro_enabled() && q0.rx_frame_budget().unwrap() > 3000);
    drop((q0, port));
    assert_eq!((port_named("net_ring8"), pools()), (None, (0, 0)));
}

fn outstanding_mbufs_retain_pool(eal: &'static Eal) {
    let port = Port::start(eal, PortConfig::new("net_ring9")).unwrap();
    let mut queue = port.take_queue(0).unwrap().attach().unwrap();
    assert_eq!(queue.transmit(&frame(1, 64)).unwrap(), TxOutcome::Submitted);
    queue.flush_transmit().unwrap();
    drop((port, queue));
    assert_eq!((port_named("net_ring9"), pools()), (None, (1, 0)));
}
