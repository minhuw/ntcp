//! Isolated ConnectX hardware smoke tests (opt-in via `-- --ignored`).
//!
//! Safety invariants:
//! - ALWAYS sets `isolate = true` so host kernel networking is never disrupted.
//! - Uses RFC 5737 TEST-NET-2 dummy addresses (`198.51.100.77` / `198.51.100.78`,
//!   port `59999`) that never collide with live host traffic.
//! - If invoked without `CAP_NET_RAW`/root (`EPERM`/`EACCES`), prints the exact
//!   permission error and returns cleanly instead of failing the test suite;
//!   any firmware/PRM/EINVAL/teardown error fails the test immediately.

use ntcp_io::PacketIo;
use ntcp_io_mlx5::{
    HugepagePolicy, Port, PortConfig, RxMode,
    dr::DrTableKind,
    ffi::{DevxContext, MrAccessFlags, UarPreference},
    mem::{AlignedRegion, PAGE_SIZE_4K},
    prm::{
        self, CMD_OUT_MIN_LEN, CapMode, CapType, CqeCompLayout, CqeSize, CreateCqParams,
        CreateRqParams, CreateTirParams, HcaCapabilities, L3ProtType, L4ProtType,
        MLX5_CMD_OP_MODIFY_RQT, MiniCqeResFormat, RqState, RxHashFieldSelect, RxHashFn,
        TirDispatch, TsFormat, WqEndPadMode, WqParams, WqType,
    },
    sysfs::{EthtoolStatsReader, resolve_device},
    wqe::DS_SIZE,
};
use std::{io, net::Ipv4Addr};

const TEST_LOCAL_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);
const TEST_REMOTE_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 78);
const TEST_LOCAL_PORT: u16 = 59999;
const TEST_REMOTE_PORT: u16 = 40000;

fn test_device() -> String {
    std::env::var("NTCP_MLX5_TEST_DEV").unwrap_or_else(|_| "mlx5_1".to_owned())
}

/// The steering table `Port::start` must pick on the test device. ConnectX-5,
/// ConnectX-6 Dx and ConnectX-7 PFs (Guava, r650) have DR software steering,
/// so the default is `software`; `NTCP_MLX5_TEST_DEV` may name any device, so a
/// run on one without it (e.g. a restricted VF) must say
/// `NTCP_MLX5_TEST_STEERING_TABLE=root` rather than have the test accept
/// either table and miss a silent fall back to the root table.
fn expected_steering_table() -> DrTableKind {
    match std::env::var("NTCP_MLX5_TEST_STEERING_TABLE").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("software") => DrTableKind::Software,
        Ok("root") => DrTableKind::Root,
        other => panic!("NTCP_MLX5_TEST_STEERING_TABLE must be software or root, got {other:?}"),
    }
}

fn is_permission_denied(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES))
}

/// Hardware-verify all unprivileged DevX + PRM + sysfs operations directly
/// against live ConnectX firmware (`mlx5_1` by default): sysfs resolution across
/// netdev/PCI/ibdev, `QUERY_HCA_CAP` (general/eth_offloads/qos),
/// `QUERY_NIC_VPORT_CONTEXT`, clock reads, `EthtoolStatsReader`, PD/MR/UAR/UMEM,
/// `ALLOC_TRANSPORT_DOMAIN`, `CREATE_CQ`, `CREATE_RQ`, `MODIFY_RQ` (RST->RDY->RST),
/// `CREATE_TIR` (Direct + RSS Indirect), `CREATE_RQT`, `MODIFY_RQT`, and clean
/// reverse-dependency teardown. Does not create any steering rules or disrupt
/// host traffic.
#[test]
#[ignore = "requires live ConnectX hardware (run with -- --ignored)"]
fn unprivileged_connectx_devx_prm_probe() {
    let dev = test_device();
    let resolved = resolve_device(&dev).expect("sysfs::resolve_device");
    // Cross-check netdev and PCI resolution map to the same RDMA device.
    let by_net = resolve_device(&resolved.netdev_name).expect("resolve by netdev");
    let by_pci = resolve_device(&resolved.pci_addr).expect("resolve by pci");
    assert_eq!(by_net.ibdev_name, resolved.ibdev_name);
    assert_eq!(by_pci.ibdev_name, resolved.ibdev_name);

    let ctx = match DevxContext::open(&resolved.ibdev_name) {
        Ok(c) => c,
        Err(err) if is_permission_denied(&err) => {
            eprintln!("SKIPPED unprivileged_connectx_devx_prm_probe on {dev}: {err}");
            return;
        }
        Err(err) => panic!("DevxContext::open({}) failed: {err}", resolved.ibdev_name),
    };

    let dev_caps = ctx.query_device_caps().expect("query_device_caps");
    let mut caps = HcaCapabilities::default();
    let mut out = vec![0u8; prm::QUERY_HCA_CAP_OUT_LEN];
    let in_gen = prm::encode_query_hca_cap_in(CapType::General, CapMode::Current);
    ctx.general_cmd(&in_gen, &mut out)
        .expect("QUERY_HCA_CAP(General)");
    prm::parse_hca_cap_general(&out, &mut caps).expect("parse_hca_cap_general");
    if caps.eth_net_offloads {
        out.fill(0);
        let in_eth = prm::encode_query_hca_cap_in(CapType::EthernetOffloads, CapMode::Current);
        ctx.general_cmd(&in_eth, &mut out)
            .expect("QUERY_HCA_CAP(EthOffloads)");
        prm::parse_hca_cap_eth_offloads(&out, &mut caps).expect("parse_hca_cap_eth_offloads");
    }
    if caps.qos {
        out.fill(0);
        let in_qos = prm::encode_query_hca_cap_in(CapType::Qos, CapMode::Current);
        if ctx.general_cmd(&in_qos, &mut out).is_ok() {
            let _ = prm::parse_hca_cap_qos(&out, &mut caps);
        }
    }

    eprintln!(
        "HW_PROBE ibdev={} netdev={} pci={} fw={} cqe_comp={} empw={} striding_rq={} \
         lro={} tso={} wait_on_time={} log_max_rqt_size={} freq_khz={} mmio_clock={}",
        resolved.ibdev_name,
        resolved.netdev_name,
        resolved.pci_addr,
        dev_caps.fw_ver,
        caps.cqe_compression,
        caps.supports_empw(),
        caps.striding_rq,
        caps.supports_lro(),
        caps.supports_tso(),
        caps.supports_wait_on_time(),
        caps.log_max_rqt_size,
        caps.device_frequency_khz,
        ctx.read_clock_mmio().is_some(),
    );

    // Clock & ethtool stats check.
    let c0 = ctx.read_clock().expect("read_clock");
    let c1 = ctx.read_clock().expect("read_clock #2");
    assert!(c1 >= c0);
    if let Some(mmio) = ctx.read_clock_mmio() {
        assert!(mmio >= c0, "MMIO clock {mmio} behind rt_clock {c0}");
    }
    // Kernel netdev `SIOCETHTOOL` probe (separate from DevX `Port::device_counters()`).
    let ethtool = EthtoolStatsReader::new(&resolved.netdev_name);
    let counters = ethtool
        .device_counters()
        .expect("EthtoolStatsReader::device_counters");
    eprintln!(
        "HW_PROBE rt_clock={c1} rx_missed={} rx_nombuf={}",
        counters.rx_missed, counters.rx_nombuf
    );

    // PD + MR + UAR + TD + CQ + RQ + MODIFY_RQ + Direct TIR + RQT + MODIFY_RQT + RSS TIR.
    let pd = ctx.alloc_pd().expect("alloc_pd");
    let mr_region = AlignedRegion::allocate_ring(64 * 1024, HugepagePolicy::RegularOnly)
        .expect("alloc mr_region");
    let mr = unsafe {
        pd.reg_mr(
            mr_region.as_mut_ptr(),
            mr_region.mapped_len(),
            MrAccessFlags::LOCAL_WRITE,
        )
        .expect("reg_mr")
    };
    assert_ne!(mr.lkey(), 0);

    let uar = ctx.alloc_uar(UarPreference::PreferNc).expect("alloc_uar");
    let eqn = ctx.query_eqn(0).expect("query_eqn");

    let (td_obj, tdn) = {
        let cmd_in = prm::encode_alloc_transport_domain_in();
        let mut cmd_out = [0u8; prm::ALLOC_TD_OUT_LEN];
        let obj = ctx
            .create_obj(&cmd_in, &mut cmd_out)
            .expect("ALLOC_TRANSPORT_DOMAIN");
        let tdn = prm::decode_alloc_transport_domain_out(&cmd_out).expect("decode TD");
        (obj, tdn)
    };

    let cqe_size = caps.default_cqe_size();
    let log_cq_sz = 8u8; // 256 CQEs
    let cq_slots = 1usize << log_cq_sz;
    let cq_region =
        AlignedRegion::allocate_ring(cq_slots * cqe_size.bytes(), HugepagePolicy::RegularOnly)
            .expect("cq_region");
    // Initialize CQE ownership bit to HW-owned (op_own = 0xf1).
    let op_own_off = match cqe_size {
        CqeSize::Bytes64 => 63,
        CqeSize::Bytes128 => 127,
    };
    for i in 0..cq_slots {
        unsafe {
            *cq_region.as_mut_ptr().add(i * cqe_size.bytes() + op_own_off) = 0xf1;
        }
    }
    let dbr_region =
        AlignedRegion::allocate_ring(PAGE_SIZE_4K, HugepagePolicy::RegularOnly)
            .expect("dbr_region");
    let rq_region =
        AlignedRegion::allocate_ring(64 * DS_SIZE, HugepagePolicy::RegularOnly).expect("rq_region");

    let cq_umem = unsafe {
        ctx.reg_umem(
            cq_region.as_mut_ptr(),
            cq_region.mapped_len(),
            MrAccessFlags::LOCAL_WRITE,
        )
        .expect("cq_umem")
    };
    let dbr_umem = unsafe {
        ctx.reg_umem(
            dbr_region.as_mut_ptr(),
            dbr_region.mapped_len(),
            MrAccessFlags::LOCAL_WRITE,
        )
        .expect("dbr_umem")
    };
    let rq_umem = unsafe {
        ctx.reg_umem(
            rq_region.as_mut_ptr(),
            rq_region.mapped_len(),
            MrAccessFlags::LOCAL_WRITE,
        )
        .expect("rq_umem")
    };

    let (cq_obj, cqn) = {
        let cq_in = prm::encode_create_cq_in(&CreateCqParams {
            cqe_size,
            log_cq_size: log_cq_sz,
            uar_page: uar.page_id(),
            eqn,
            cq_umem_id: cq_umem.umem_id(),
            cq_umem_offset: 0,
            dbr_umem_id: dbr_umem.umem_id(),
            dbr_umem_offset: 0,
            cqe_comp_en: false,
            mini_cqe_res_format: MiniCqeResFormat::Hash,
            cqe_compression_layout: CqeCompLayout::Basic,
            collapsed: false,
            overrun_ignore: false,
            cq_period: 0,
            cq_max_count: 0,
        });
        let mut cq_out = [0u8; CMD_OUT_MIN_LEN];
        let obj = ctx.create_obj(&cq_in, &mut cq_out).expect("CREATE_CQ");
        let cqn = prm::decode_create_cq_out(&cq_out).expect("decode CREATE_CQ");
        (obj, cqn)
    };

    let (rq_obj, rqn) = {
        let rq_in = prm::encode_create_rq_in(&CreateRqParams {
            cqn,
            user_index: 0,
            counter_set_id: 0,
            ts_format: TsFormat::FreeRunning,
            scatter_fcs: false,
            vlan_strip_disable: true,
            flush_in_error_en: true,
            wq: WqParams {
                wq_type: WqType::Cyclic,
                end_padding_mode: WqEndPadMode::None,
                pdn: pd.pdn(),
                uar_page: 0,
                log_wq_stride: 4,
                log_wq_sz: 6, // 64
                log_wq_pg_sz: 0,
                wq_umem_id: rq_umem.umem_id(),
                wq_umem_offset: 0,
                dbr_umem_id: dbr_umem.umem_id(),
                dbr_umem_offset: 64,
                striding: None,
            },
        });
        let mut rq_out = [0u8; CMD_OUT_MIN_LEN];
        let obj = ctx.create_obj(&rq_in, &mut rq_out).expect("CREATE_RQ");
        let rqn = prm::decode_create_rq_out(&rq_out).expect("decode CREATE_RQ");
        (obj, rqn)
    };

    // Transition RQ RST -> RDY -> RST.
    {
        let mod_in = prm::encode_modify_rq_state_in(rqn, RqState::Rst, RqState::Rdy);
        let mut mod_out = [0u8; CMD_OUT_MIN_LEN];
        rq_obj
            .modify(&mod_in, &mut mod_out)
            .expect("MODIFY_RQ RST->RDY");
    }

    let (direct_tir, direct_tirn) = {
        let tir_in = prm::encode_create_tir_in(&CreateTirParams {
            transport_domain: tdn,
            dispatch: TirDispatch::Direct { rqn },
            lro: None,
            self_lb_block: 0,
        });
        let mut tir_out = [0u8; CMD_OUT_MIN_LEN];
        let obj = ctx
            .create_obj(&tir_in, &mut tir_out)
            .expect("CREATE_TIR(direct)");
        let out = prm::decode_create_tir_out(&tir_out).expect("decode CREATE_TIR");
        (obj, out.tirn)
    };

    let rqns = [rqn; 4];
    let (rqt_obj, rqtn) = {
        let rqt_in = prm::encode_create_rqt_in(4, &rqns);
        let mut rqt_out = [0u8; CMD_OUT_MIN_LEN];
        let obj = ctx.create_obj(&rqt_in, &mut rqt_out).expect("CREATE_RQT");
        let rqtn = prm::decode_create_rqt_out(&rqt_out).expect("decode CREATE_RQT");
        (obj, rqtn)
    };
    {
        let mod_rqt_in = prm::encode_modify_rqt_in(rqtn, &rqns);
        let mut mod_rqt_out = [0u8; CMD_OUT_MIN_LEN];
        rqt_obj
            .modify(&mod_rqt_in, &mut mod_rqt_out)
            .expect("MODIFY_RQT");
        prm::check_cmd_out(MLX5_CMD_OP_MODIFY_RQT, &mod_rqt_out, CMD_OUT_MIN_LEN)
            .expect("check MODIFY_RQT");
    }

    let (rss_tir, rss_tirn) = {
        let tir_in = prm::encode_create_tir_in(&CreateTirParams {
            transport_domain: tdn,
            dispatch: TirDispatch::Indirect {
                rqtn,
                rx_hash_fn: RxHashFn::Toeplitz,
                rx_hash_symmetric: false,
                toeplitz_key: [0x6d; 40],
                outer_hash_fields: RxHashFieldSelect {
                    l3_prot_type: L3ProtType::Ipv4,
                    l4_prot_type: L4ProtType::Tcp,
                    selected_fields: prm::HASH_FIELD_SEL_4TUPLE,
                },
            },
            lro: None,
            self_lb_block: 0,
        });
        let mut tir_out = [0u8; CMD_OUT_MIN_LEN];
        let obj = ctx
            .create_obj(&tir_in, &mut tir_out)
            .expect("CREATE_TIR(rss)");
        let out = prm::decode_create_tir_out(&tir_out).expect("decode CREATE_TIR(rss)");
        (obj, out.tirn)
    };

    eprintln!(
        "HW_PROBE created tdn={tdn:#x} cqn={cqn:#x} rqn={rqn:#x} direct_tirn={direct_tirn:#x} \
         rqtn={rqtn:#x} rss_tirn={rss_tirn:#x}"
    );

    // Also hardware-verify Striding MPRQ + LRO TIR + CQE-compressed CQ when HCA supports them.
    if caps.striding_rq && caps.supports_lro() {
        let mut mprq_cq_in = CreateCqParams {
            cqe_size,
            log_cq_size: log_cq_sz,
            uar_page: uar.page_id(),
            eqn,
            cq_umem_id: cq_umem.umem_id(),
            cq_umem_offset: 0,
            dbr_umem_id: dbr_umem.umem_id(),
            dbr_umem_offset: 128,
            cqe_comp_en: false,
            mini_cqe_res_format: MiniCqeResFormat::CsumStridx,
            cqe_compression_layout: CqeCompLayout::Basic,
            collapsed: false,
            overrun_ignore: false,
            cq_period: 0,
            cq_max_count: 0,
        };
        // First test compressed CQ creation + destroy if supported.
        if caps.cqe_compression {
            mprq_cq_in.cqe_comp_en = true;
            let comp_in = prm::encode_create_cq_in(&mprq_cq_in);
            let mut comp_out = [0u8; CMD_OUT_MIN_LEN];
            let comp_cq = ctx
                .create_obj(&comp_in, &mut comp_out)
                .expect("CREATE_CQ(compressed)");
            let comp_cqn = prm::decode_create_cq_out(&comp_out).expect("decode compressed CQ");
            eprintln!("HW_PROBE created compressed cqn={comp_cqn:#x}");
            drop(comp_cq);
            mprq_cq_in.cqe_comp_en = false;
        }

        let mprq_cq_bytes = prm::encode_create_cq_in(&mprq_cq_in);
        let mut mprq_cq_out = [0u8; CMD_OUT_MIN_LEN];
        let mprq_cq_obj = ctx
            .create_obj(&mprq_cq_bytes, &mut mprq_cq_out)
            .expect("CREATE_CQ(mprq)");
        let mprq_cqn = prm::decode_create_cq_out(&mprq_cq_out).expect("decode mprq CQ");

        let mprq_region = AlignedRegion::allocate_ring(
            16 * ntcp_io_mlx5::ring::MPRQ_WQE_SIZE,
            HugepagePolicy::RegularOnly,
        )
        .expect("mprq_region");
        let mprq_umem = unsafe {
            ctx.reg_umem(
                mprq_region.as_mut_ptr(),
                mprq_region.mapped_len(),
                MrAccessFlags::LOCAL_WRITE,
            )
            .expect("mprq_umem")
        };

        let mprq_in = prm::encode_create_rq_in(&CreateRqParams {
            cqn: mprq_cqn,
            user_index: 1,
            counter_set_id: 0,
            ts_format: TsFormat::FreeRunning,
            scatter_fcs: false,
            vlan_strip_disable: true,
            flush_in_error_en: true,
            wq: WqParams {
                wq_type: WqType::LinkedListStridingRq,
                end_padding_mode: WqEndPadMode::None,
                pdn: pd.pdn(),
                uar_page: 0,
                log_wq_stride: 5, // 32 B `mlx5_wqe_mprq` (next_seg + dseg)
                log_wq_sz: 4,     // 16 MPRQ WQEs
                log_wq_pg_sz: 0,
                wq_umem_id: mprq_umem.umem_id(),
                wq_umem_offset: 0,
                dbr_umem_id: dbr_umem.umem_id(),
                dbr_umem_offset: 192,
                striding: Some(prm::StridingRqParams {
                    log_stride_bytes: 8,
                    log_num_strides: 9,
                    ext_stride_num_range: caps.ext_stride_num_range,
                    two_byte_shift_en: true,
                }),
            },
        });
        let mut mprq_out = [0u8; CMD_OUT_MIN_LEN];
        let mprq_obj = ctx
            .create_obj(&mprq_in, &mut mprq_out)
            .expect("CREATE_RQ(MPRQ)");
        let mprq_rqn = prm::decode_create_rq_out(&mprq_out).expect("decode MPRQ RQ");
        {
            let mod_in = prm::encode_modify_rq_state_in(mprq_rqn, RqState::Rst, RqState::Rdy);
            let mut mod_out = [0u8; CMD_OUT_MIN_LEN];
            mprq_obj
                .modify(&mod_in, &mut mod_out)
                .expect("MODIFY_RQ(MPRQ) RST->RDY");
        }

        let lro_tir_in = prm::encode_create_tir_in(&CreateTirParams {
            transport_domain: tdn,
            dispatch: TirDispatch::Direct { rqn: mprq_rqn },
            lro: Some(prm::TirLroParams {
                timeout_period_usecs: ntcp_io_mlx5::host::select_lro_timeout_usecs(&caps),
                max_ip_payload_size_units: 250,
                packet_merge_mask: prm::TIRC_PACKET_MERGE_IPV4_LRO as u8,
            }),
            self_lb_block: 0,
        });
        let mut lro_tir_out = [0u8; CMD_OUT_MIN_LEN];
        let lro_tir = ctx
            .create_obj(&lro_tir_in, &mut lro_tir_out)
            .expect("CREATE_TIR(LRO)");
        let lro_out = prm::decode_create_tir_out(&lro_tir_out).expect("decode LRO TIR");
        eprintln!(
            "HW_PROBE created MPRQ rqn={mprq_rqn:#x} LRO tirn={:#x}",
            lro_out.tirn
        );
        drop(lro_tir);
        {
            let mod_in = prm::encode_modify_rq_state_in(mprq_rqn, RqState::Rdy, RqState::Rst);
            let mut mod_out = [0u8; CMD_OUT_MIN_LEN];
            mprq_obj
                .modify(&mod_in, &mut mod_out)
                .expect("MODIFY_RQ(MPRQ) RDY->RST");
        }
        drop(mprq_obj);
        drop(mprq_cq_obj);
        drop(mprq_umem);
        drop(mprq_region);
    }

    // Reverse-dependency teardown: TIRs -> RQT -> RQ(RDY->RST) -> RQ -> CQ -> UMEMs -> TD -> UAR -> MR -> PD -> CTX.
    drop(rss_tir);
    drop(rqt_obj);
    drop(direct_tir);
    {
        let mod_in = prm::encode_modify_rq_state_in(rqn, RqState::Rdy, RqState::Rst);
        let mut mod_out = [0u8; CMD_OUT_MIN_LEN];
        rq_obj
            .modify(&mod_in, &mut mod_out)
            .expect("MODIFY_RQ RDY->RST");
    }
    drop(rq_obj);
    drop(cq_obj);
    drop(rq_umem);
    drop(dbr_umem);
    drop(cq_umem);
    drop(rq_region);
    drop(dbr_region);
    drop(cq_region);
    drop(td_obj);
    drop(uar);
    drop(mr);
    drop(mr_region);
    drop(pd);
    drop(ctx);
}

#[test]
#[ignore = "requires live ConnectX hardware and CAP_NET_RAW (run with -- --ignored)"]
fn isolated_single_queue_devx_lifecycle() {
    let dev = test_device();
    let mut cfg = PortConfig::new(&dev);
    cfg.queues = 1;
    cfg.isolate = true; // NEVER false on a live host port!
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
    assert_eq!(port.steering_table(), expected_steering_table());

    let caps = port.capabilities();
    let mac = port.mac_address().expect("mac_address");
    eprintln!(
        "HW_SMOKE single-q dev={dev} ibdev={} netdev={} pci={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} \
         mtu={} cqe_comp={} empw={} striding_rq={} lro={} tso={} wait_on_time={} freq_khz={}",
        port.resolved_device().ibdev_name,
        port.resolved_device().netdev_name,
        port.resolved_device().pci_addr,
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        port.mtu(),
        caps.cqe_compression,
        port.empw(),
        caps.striding_rq,
        caps.supports_lro(),
        port.tcp_segmentation(),
        port.wait_on_time(),
        caps.device_frequency_khz,
    );

    let t0 = port.read_clock().expect("Port::read_clock");
    let t1 = port.read_clock().expect("Port::read_clock #2");
    assert!(t1 >= t0, "HCA clock regressed: t0={t0} t1={t1}");
    if let Some(mmio) = port.read_clock_mmio() {
        eprintln!("HW_SMOKE read_clock_mmio={mmio} (vs read_clock={t1})");
    }

    let port_counters_err = port
        .device_counters()
        .expect_err("Port::device_counters must return Unsupported until DevX q_counter is wired");
    assert_eq!(port_counters_err.kind(), io::ErrorKind::Unsupported);

    // Install isolated dummy-IP steering rules.
    let ip_flow = port
        .steer_ipv4(TEST_LOCAL_IP, 0)
        .expect("Port::steer_ipv4(198.51.100.77, 0)");
    let tcp_flow = port
        .steer_tcp_port(TEST_LOCAL_IP, TEST_LOCAL_PORT, 0xffff, 0)
        .expect("Port::steer_tcp_port(198.51.100.77, 59999, 0xffff, 0)");

    // Attach queue 0 (creates slabs, MRs, TX UAR/CQ/SQ, posts RQ WQEs, RST->RDY).
    let mut queue = port
        .take_queue(0)
        .expect("take_queue(0)")
        .attach()
        .expect("QueueHandle::attach(0)");

    assert_eq!(queue.rx_frames_outstanding(), Some(0));
    assert_eq!(queue.tx_nombuf(), 0);
    // Hardware RX timestamps are enabled on this port, so fast-path burst mode is disabled.
    assert!(!queue.fast_path_burst_supported());
    let qt = queue.read_clock().expect("HostedQueue::read_clock");
    assert!(qt >= t0);
    let queue_counters_err = queue
        .device_counters()
        .expect_err("HostedQueue::device_counters must return Unsupported until DevX q_counter is wired");
    assert_eq!(queue_counters_err.kind(), io::ErrorKind::Unsupported);
    let io_counters_err = PacketIo::device_counters(&queue)
        .expect_err("<HostedQueue as PacketIo>::device_counters must return Unsupported");
    assert_eq!(io_counters_err.kind(), io::ErrorKind::Unsupported);

    // Install & remove a hardware FLOW_TAG fast-path mark rule on our dummy 4-tuple.
    let mark_handle = queue
        .install_fast_path_flow_mark(
            TEST_LOCAL_IP,
            TEST_REMOTE_IP,
            TEST_LOCAL_PORT,
            TEST_REMOTE_PORT,
            1,
        )
        .expect("install_fast_path_flow_mark must succeed on ConnectX");
    queue.remove_fast_path_flow_mark(mark_handle);

    // Explicit teardown order check: queue -> flows -> port.
    drop(queue);
    drop(tcp_flow);
    drop(ip_flow);
    drop(port);
}

#[test]
#[ignore = "requires live ConnectX hardware and CAP_NET_RAW (run with -- --ignored)"]
fn isolated_multi_queue_rss_and_mprq_lro_lifecycle() {
    let dev = test_device();
    let mut cfg = PortConfig::new(&dev);
    cfg.queues = 2;
    cfg.isolate = true; // NEVER false on a live host port!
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
    assert_eq!(port.steering_table(), expected_steering_table());

    let rss = port
        .rss()
        .expect("Port::rss")
        .expect("RSS must be active when rss=true");
    assert!(!rss.reta.is_empty());
    assert_eq!(rss.key.len(), 40);

    // Reprogram RETA to reversed queue pattern and verify read-back.
    let reversed: Vec<u16> = rss.reta.iter().rev().copied().collect();
    port.set_reta(&reversed).expect("Port::set_reta");
    let rss_after = port.rss().expect("Port::rss after set_reta").unwrap();
    assert_eq!(rss_after.reta, reversed);

    // Test isolated IPv4 RSS steering on dummy test IP (never touches host IPs).
    let rss_flow = port
        .steer_ipv4_rss(TEST_LOCAL_IP)
        .expect("Port::steer_ipv4_rss(198.51.100.77)");

    let q0 = port
        .take_queue(0)
        .expect("take_queue(0)")
        .attach()
        .expect("attach(0)");
    let q1 = port
        .take_queue(1)
        .expect("take_queue(1)")
        .attach()
        .expect("attach(1)");

    eprintln!(
        "HW_SMOKE multi-q dev={dev} rx_mode={:?} lro={} rqt_len={}",
        port.rx_mode(),
        port.tcp_lro(),
        rss_after.reta.len()
    );
    if port.capabilities().striding_rq {
        assert!(matches!(port.rx_mode(), RxMode::StridingMprq { .. }));
    }
    assert!(q0.fast_path_burst_supported());
    assert!(q1.fast_path_burst_supported());

    drop(q1);
    drop(q0);
    drop(rss_flow);
    drop(port);
}
