use super::common::{STD_REASSEMBLY, Side, echo_packet, fragment_packet, ip_meta, read_all};
use super::*;
use ntcp::RxFrame;

fn deliver(s: &mut Side, as_frame: bool, now: u64, pkt: &[u8]) -> Option<usize> {
    let frame = RxFrame::copy_from_slice(pkt);
    // SAFETY: `frame` stays alive until dropped below or taken by the connection after `bytes` is last used.
    let bytes = unsafe { core::slice::from_raw_parts(frame.as_ptr(), frame.len()) };
    let mut out = vec![0; 8192];
    let Received::Datagram(d) = s.0.receive(s.2, now, bytes, false, &mut out).unwrap() else { return Some(frame.len()); };
    let proc = s.0.process(d, None).unwrap();
    if as_frame { let mut slot = Some(frame); s.0.input_datagram_frame(&mut s.1, now, proc, &mut slot, RxPacketMetadata::default(), 0).unwrap(); slot.map(|f| f.len()) }
    else { s.0.input_datagram(&mut s.1, now, proc, RxPacketMetadata::default(), 0).unwrap(); Some(frame.len()) }
}
fn exchange(a: &mut Side, b: &mut Side, now: &mut u64) -> usize {
    let mut held = 0;
    for _ in 0..256 {
        *now += 10; let mut work = false;
        while let Some(f) = emit(&mut a.0, &mut a.1, *now) { if deliver(b, true, *now + 1, &f).is_none() { held += 1; } work = true; }
        while let Some(f) = emit(&mut b.0, &mut b.1, *now + 2) { deliver(a, false, *now + 3, &f); work = true; }
        if !work { return held; }
    }
    panic!("wire exchange did not quiesce");
}

#[test]
fn frame_input_holds_in_place_tcp_and_returns_external_or_non_tcp_frames() {
    let ((local, remote), cfg) = (addresses(false), config(4));
    let (mut a, mut b) = (managed(local, 1, cfg.clone()), managed(remote, 2, cfg.clone()));
    let (l, mut now) = (b.1.listen(remote, 4).unwrap(), 0);
    let client = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    exchange(&mut a, &mut b, &mut now); let server = b.1.accept(l).unwrap();
    let (data, mut written, mut read, mut held): (Vec<u8>, _, _, _) = ((0..40_000).map(|i| (i % 251) as u8).collect(), 0, Vec::new(), 0);
    while read.len() < data.len() { written += a.1.write(client, &data[written..]).unwrap_or(0); held += exchange(&mut a, &mut b, &mut now); read.extend(read_all(&mut b, server)); }
    assert!(read == data && held >= data.len().div_ceil(1448));
    b.1.write(server, b"done").unwrap(); exchange(&mut a, &mut b, &mut now); assert_eq!(read_all(&mut a, client), b"done");
    for (s, id) in [(&mut a, client), (&mut b, server)] { s.1.close(id).unwrap(); } exchange(&mut a, &mut b, &mut now);

    let mut a = managed(local, 1, cfg.clone());
    let mut b = managed_limited(remote, 2, cfg.clone(), false, None, None, |p, mut l| { l.reassembly = STD_REASSEMBLY; (p, l, 1) });
    let l = b.1.listen(remote, 4).unwrap(); now = 0;
    let client = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    exchange(&mut a, &mut b, &mut now); let server = b.1.accept(l).unwrap();
    a.1.write(client, &[9; 1000]).unwrap();
    let pcs = fragment_packet(&emit(&mut a.0, &mut a.1, now + 10).unwrap(), 7, 512); assert!(pcs.len() > 1);
    for (i, p) in pcs.iter().enumerate() { assert_eq!(deliver(&mut b, true, now + 11 + i as u64, p), Some(p.len())); }
    let echo = echo_packet(ip_meta(local.ip(), remote.ip()), ntcp_icmp::EchoKind::Request, 0, 0, &[0; 8]);
    assert_eq!((b.0.reassembly_counters().completed, read_all(&mut b, server), deliver(&mut b, true, now + 13, &echo)), (1, vec![9; 1000], Some(echo.len())));
}
