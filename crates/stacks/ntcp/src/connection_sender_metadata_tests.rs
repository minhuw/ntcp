use super::*;
use alloc::format;

fn storage(a: &Connection) -> alloc::string::String {
    format!("{:?} {:?} {:?} {:?}", a.send, a.rack, a.scoreboard, a.send_progress())
}

fn queued(a: &Connection) -> alloc::vec::Vec<u8> {
    let arena = a.local_tx.as_ref().unwrap().arena();
    let (mut out, mut at) = (alloc::vec![0; a.send.len()], 0);
    while at < out.len() { at += a.send.copy(arena, at, &mut out[at..]); }
    out
}

fn metadata_bytes(a: &Connection) -> usize {
    a.rack.allocation_bytes() + a.scoreboard.storage_bytes()
}

fn usage(a: &Connection) -> usize {
    let info = a.transport_info();
    assert_eq!(info.send_used < info.send_space, a.send_admission_room(None) != 0, "{info:?}");
    info.send_used
}

#[test]
fn idle_backing_geometric_growth_oom_and_multiblock_preservation() {
    for limit in [64, 65536, 2 * 1024 * 1024] {
        let (mut a, _) = pair(config(limit, 64), 100);
        assert_eq!((a.rack.allocation_bytes(), a.scoreboard.storage_bytes()), (Rack::storage_bytes(crate::rack::SPARE).unwrap(), Scoreboard::allocation_bytes(0).unwrap()));
        let (charge, idle) = (a.buffer_charge(), metadata_bytes(&a));
        assert!(a.send.storage_bytes() == 0 && a.local_tx.as_ref().unwrap().storage_bytes() == 0);
        a.write(&[1; 18]).unwrap();
        let entries = a.send.storage_bytes();
        assert_eq!(metadata_bytes(&a), Rack::storage_bytes(32).unwrap() + Scoreboard::allocation_bytes(32).unwrap());
        assert!(entries > 0 && entries <= SEND_RING_RESERVE && a.buffer_charge() == charge + entries + metadata_bytes(&a) - idle && a.local_tx.as_ref().unwrap().live() == 1 && metadata_bytes(&a) < 4096);
    }

    for limit in [3000, 1 << 20] {
        let (mut a, _) = pair(config(limit, 1000), u32::MAX - 20);
        let chunk_size = a.local_tx.as_ref().unwrap().chunk_size();
        let mut written = alloc::vec::Vec::new();
        while a.send.len() < limit {
            let chunk: alloc::vec::Vec<u8> = (0..1000).map(|i| (written.len() + i) as u8).collect();
            let count = a.write(&chunk).unwrap();
            written.extend_from_slice(&chunk[..count]);
            let pool = a.local_tx.as_ref().unwrap();
            let exp = a.send.len().div_ceil(chunk_size);
            assert_eq!((pool.live(), pool.chunk_bytes()), (exp, exp * chunk_size));
        }
        assert_eq!(queued(&a), written);
    }

    // Failed growth takes what storage holds, throttles, and recovers cleanly; multiblock preserves history.
    for failed in 0..3 {
        let (mut a, _) = pair(config(128, 8), u32::MAX - 20);
        a.write_with_options(b"abcdefgh", true, false).unwrap();
        let taken = match crate::allocation_tests::fail_after(failed, || a.write_with_options(b"ijklmnopq", false, true)) {
            Ok(n) => n, Err(Error::WouldBlock) => 0, other => panic!("{other:?}"),
        };
        assert_eq!(a.send.len(), 8 + taken);
        if taken < 9 { assert!(a.send_memory_throttled()); a.memory_released(); }
        assert_eq!(a.write_with_options(&b"ijklmnopq"[taken..], false, true), Ok(9 - taken));
        assert_eq!(queued(&a), b"abcdefghijklmnopq");
    }

    for failed in 0..6 {
        let (mut a, _) = pair(config(8192, 1024), 100);
        a.write(&[1; 1024]).unwrap();
        packet(&mut a, 40);
        let (before, data) = (queued(&a), [2; 3072]);
        let taken = match crate::allocation_tests::fail_after(failed, || a.write(&data)) {
            Ok(n) => n, Err(Error::WouldBlock) => 0, other => panic!("{other:?}"),
        };
        assert!(queued(&a)[..1024] == before[..] && a.send.len() == 1024 + taken);
        if taken < 3072 { a.memory_released(); }
        assert!(a.write(&data[taken..]) == Ok(3072 - taken) && a.send.len() == 4096);
    }

    // Large queued writes fit within original pool budget.
    let mut cfg = config(400_000, 1460);
    cfg.receive_capacity = 65535;
    let (mut a, _) = pair(cfg, 100);
    let (data, budget) = (vec![5; 150_000], 32 * 1024 * 1024);
    for count in [150_000, 65_536, 65_536, 18_928] {
        a.prepare_send_metadata(count, None, budget, None).unwrap();
        assert!(a.write(&data[..count]) == Ok(count) && a.buffer_charge() <= budget);
    }
    assert_eq!(a.send.len(), 300_000);
}

#[test]
fn metadata_growth_preservation_zero_alloc_resize_timestamps_and_fast_open() {
    // Peak rejection happens before allocating; throttles subsequent writes.
    let (mut a, _) = pair(config(128, 8), 100);
    let before = storage(&a);
    assert!(crate::allocation_tests::fail_after(0, || {
        assert_eq!(a.prepare_send_metadata(64, None, 0, None), Ok(true));
        SendBuffer::new(1).is_err()
    }));
    assert!(storage(&a) == before && a.send_memory_throttled() && a.write(&[1; 64]) == Err(Error::WouldBlock));

    // Growing with live SACK + retry history preserves ledgers and deadlines.
    let mut cfg = config(1024, 8);
    cfg.sack = true;
    cfg.rack = true;
    let (mut a, _) = pair(cfg, u32::MAX - 20);
    a.write(&[1; 24]).unwrap();
    for _ in 0..3 { packet(&mut a, 40); }
    let (base, next) = (a.snd_una, a.receive.next());
    inject_sack(&mut a, 50, next, base, ACK, 256, &[], &[(base.wrapping_add(9).0, base.wrapping_add(15).0)]);
    a.rack.transmit(base, base.wrapping_add(3), 60, true);
    let (rack, sb, dl, acked) = (format!("{:?}", a.rack.grown(64).unwrap()), format!("{:?}", a.scoreboard.grown(64).unwrap()), a.loss_timer, a.acknowledged);
    a.prepare_send_metadata(200, None, usize::MAX, None).unwrap();
    assert!(format!("{:?}", a.rack) == rack && format!("{:?}", a.scoreboard) == sb && a.loss_timer == dl && a.acknowledged == acked);
    let before = a.scoreboard.ranges().to_vec();
    inject_sack(&mut a, 70, next, base, ACK, 256, &[], &[(base.wrapping_add(9).0, base.wrapping_add(15).0)]);
    assert_eq!(a.scoreboard.ranges(), before);

    // Prepared write/output/ACK/reuse runs with zero further allocations.
    let (mut a, mut b) = pair(config(128, 64), u32::MAX - 20);
    a.prepare_send_metadata(64, None, usize::MAX, None).unwrap();
    let (retained, mut bytes, mut ack) = (metadata_bytes(&a), [0; 256], [0; 256]);
    let n = crate::allocation_tests::fail_after(0, || { assert_eq!(a.write(&[7; 64]), Ok(64)); a.transmit(40, &mut bytes).unwrap().unwrap() });
    b.input(40, &wire::parse(ip(a.tuple()), &bytes[..n]).unwrap()).unwrap();
    b.timeout(300_040).unwrap();
    let n = b.transmit(300_040, &mut ack).unwrap().unwrap();
    crate::allocation_tests::fail_after(0, || {
        a.input(300_040, &wire::parse(ip(b.tuple()), &ack[..n]).unwrap()).unwrap();
        assert!(a.send.len() == 0 && a.write(&[8; 64]) == Ok(64) && a.transmit(300_050, &mut bytes).unwrap().is_some());
    });
    assert_eq!(metadata_bytes(&a), retained);

    // Resize, empty, and backpressured writes do not eagerly expand ledgers.
    let (mut a, _) = pair(config(64, 8), 100);
    let initial = metadata_bytes(&a);
    crate::allocation_tests::fail_after(0, || assert_eq!(a.write(&[]), Ok(0)));
    assert_eq!(metadata_bytes(&a), initial);
    a.write(&[1; 64]).unwrap();
    let (backed, rack, sb) = (metadata_bytes(&a), format!("{:?}", a.rack), format!("{:?}", a.scoreboard));
    crate::allocation_tests::fail_after(0, || assert_eq!(a.write(b"x"), Err(Error::WouldBlock)));
    a.set_buffer_capacities(65536, 64, usize::MAX).unwrap();
    a.set_buffer_capacities(8, 64, usize::MAX).unwrap();
    assert!(metadata_bytes(&a) == backed && a.write(b"x") == Err(Error::WouldBlock) && format!("{:?}", a.rack) == rack && format!("{:?}", a.scoreboard) == sb);

    // TX timestamp request consumed only when refused growth actually takes bytes.
    let req = TxTimestampRequest { cookie: 9, scheduled: true, ..Default::default() };
    for failed in 0..3 {
        let (mut a, _) = pair(config(128, 8), 100);
        a.tx_timestamps.resize(1, usize::MAX).unwrap();
        match crate::allocation_tests::fail_after(failed, || a.write_with_timestamp(&[3; 64], false, true, None, req)) {
            Ok(n) => assert!(a.send.len() == n && !a.tx_timestamps.is_empty()),
            Err(Error::WouldBlock) => {
                assert!(a.tx_timestamps.is_empty() && a.send.len() == 0);
                a.memory_released();
                assert!(a.write_with_timestamp(&[3; 64], false, true, None, req) == Ok(64) && !a.tx_timestamps.is_empty());
            }
            other => panic!("{other:?}"),
        }
    }

    // Fast Open reserves metadata before accepting SYN payload, falling back cleanly on OOM/0 budget.
    let mut cache = crate::fast_open::FastOpen::new().unwrap();
    cache.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(536));
    let cached = cache.get(0, 100, tuple().local.ip(), tuple().remote.ip());
    for fail in [None, Some(0), Some(1), Some(2)] {
        let mut a = Connection::active(tuple(), config(8192, 536), 100, 0).unwrap();
        let res = match fail {
            None => a.prepare_fast_open_with_budget(cached, &[4; 64], 0),
            Some(n) => crate::allocation_tests::fail_after(n, || a.prepare_fast_open_with_budget(cached, &[4; 64], usize::MAX)),
        };
        assert!(res == Ok(0) && !a.send_memory_throttled() && a.send.len() == 0 && a.fast_open_initial == 0 && a.snd_nxt == a.iss);
        assert_eq!(a.prepare_fast_open_with_budget(cached, &[4; 64], usize::MAX), Ok(64));
        assert_eq!(wire::parse(ip(a.tuple()), &packet(&mut a, 0)).unwrap().payload, &[4; 64]);
    }
    let mut a = Connection::active(tuple(), config(8192, 536), 100, 0).unwrap();
    let before = metadata_bytes(&a);
    assert!(a.prepare_fast_open_with_budget(None, &[4; 64], 0) == Ok(0) && metadata_bytes(&a) == before);
}

#[test]
fn send_usage_one_byte_full_size_and_short_tails() {
    let mut out = [0; 2048];
    // 1-byte NODELAY writes stop by entry+payload usage and release on ACK with zero-alloc reuse.
    let limit = 16384;
    let mut cfg = config(limit, 1000);
    cfg.nagle = false;
    cfg.initial_window = crate::InitialWindow::Iw10;
    let (mut a, mut b) = pair(cfg.clone(), u32::MAX - 20);
    let mut segs = alloc::vec::Vec::new();
    loop {
        let before = usage(&a);
        match a.write(&[5]) {
            Ok(1) => assert!(before < limit),
            Err(Error::WouldBlock) => { assert!(before >= limit); break; }
            other => panic!("{other:?}"),
        }
        let n = a.transmit(100, &mut out).unwrap().unwrap();
        assert!(wire::parse(ip(a.tuple()), &out[..n]).unwrap().payload == [5] && a.transmit(100, &mut out) == Ok(None));
        segs.push(out[..n].to_vec());
    }
    let (entries, bound) = (a.rack.len(), limit / (1 + crate::rack::ENTRY_BYTES));
    let used = entries + crate::rack::ENTRY_BYTES * (entries - entries.div_ceil(1000));
    assert!((bound..=bound + 2).contains(&entries) && entries == segs.len() && (a.send.len(), a.notsent_bytes()) == (entries, 0));
    assert!(usage(&a) == used && used < limit + 1 + crate::rack::ENTRY_BYTES && a.rack.capacity() < crate::rack::SplitBound::entries(limit) / 4 && metadata_bytes(&a) < 64 * 1024);
    assert_eq!(a.check_write_admission(None, TxTimestampRequest::default()), Err(Error::WouldBlock));
    let ack = a.snd_nxt;
    for bytes in &segs { b.input(150, &wire::parse(ip(a.tuple()), bytes).unwrap()).unwrap(); }
    a.take_events();
    while let Some(n) = b.transmit(150, &mut out).unwrap() { a.input(200, &wire::parse(ip(b.tuple()), &out[..n]).unwrap()).unwrap(); }
    assert!(a.snd_una == ack && usage(&a) == 0 && a.take_events().writable);
    let charged = metadata_bytes(&a);
    let n = crate::allocation_tests::fail_after(0, || { assert_eq!(a.write(&[6; 1000]), Ok(1000)); a.transmit(200, &mut out) }).unwrap().unwrap();
    assert!(wire::parse(ip(a.tuple()), &out[..n]).unwrap().payload.len() == 1000 && metadata_bytes(&a) == charged);

    // Full-size writes admitted on payload alone.
    let (limit_full, mut sent) = (16000, 0u32);
    let mut fcfg = config(limit_full, 1000);
    fcfg.nagle = false;
    fcfg.initial_window = crate::InitialWindow::Iw10;
    let (mut a, _) = pair(fcfg, u32::MAX - 20);
    let base = a.snd_una;
    let mut step = |a: &mut Connection, now: Instant, sent: &mut u32| {
        let room = limit_full - a.send.len();
        assert_eq!(a.write(&[7; 3000]), if room == 0 { Err(Error::WouldBlock) } else { Ok(room.min(3000)) });
        while let Some(n) = a.transmit(now, &mut out).unwrap() {
            let s = wire::parse(ip(a.tuple()), &out[..n]).unwrap();
            assert!(s.header.sequence == base.wrapping_add(*sent).0 && s.payload.len() == 1000);
            *sent += 1000;
        }
        assert_eq!(usage(a), a.send.len());
    };
    for _ in 0..7 { step(&mut a, 100, &mut sent); }
    assert_eq!((a.send.len(), sent), (limit_full, 10_000));
    let next = a.receive.next();
    inject_sack(&mut a, 110, next, base.wrapping_add(2000), ACK, 65535, &[], &[]);
    assert_eq!(usage(&a), limit_full - 2000);
    step(&mut a, 110, &mut sent);
    inject_sack(&mut a, 120, next, base.wrapping_add(5000), ACK, 65535, &[], &[]);
    assert_eq!(usage(&a), limit_full - 3000);
    for _ in 0..2 { step(&mut a, 120, &mut sent); }
    assert!(a.send.len() == limit_full && sent > 10_000);

    // Short tails charge ENTRY_BYTES only for entries beyond ceil(queued / MSS).
    let (mut a, _) = pair(cfg, u32::MAX - 20);
    let (base, next, entry) = (a.snd_una, a.receive.next(), crate::rack::ENTRY_BYTES);
    let mut drain = |a: &mut Connection, now: Instant| {
        let mut sizes = alloc::vec::Vec::new();
        while let Some(n) = a.transmit(now, &mut out).unwrap() { sizes.push(wire::parse(ip(a.tuple()), &out[..n]).unwrap().payload.len()); }
        sizes
    };
    assert!(a.write(&[1; 3100]) == Ok(3100) && drain(&mut a, 100) == [1000, 1000, 1000, 100] && usage(&a) == 3100);
    assert!(a.write(&[2; 3100]) == Ok(3100) && drain(&mut a, 100) == [1000, 1000, 1000, 100] && usage(&a) == 6200 + entry && a.send_admission_room(None) == limit - 6200 - entry);
    assert!(a.write(&[3; 2000]) == Ok(2000) && usage(&a) == 8200 + entry);
    inject_sack(&mut a, 120, next, base.wrapping_add(3100), ACK, 65535, &[], &[]);
    assert!(usage(&a) == 5100 && drain(&mut a, 120) == [1000, 1000] && usage(&a) == 5100);
    assert!(a.write(&[4; 16384]) == Ok(limit - 5100) && usage(&a) == limit + entry && a.send_admission_room(None) == 0);
    inject_sack(&mut a, 130, next, base.wrapping_add(6100), ACK, 65535, &[], &[]);
    assert!(usage(&a) == limit - 3000 + entry && a.send_admission_room(None) == 3000 - entry);
}
