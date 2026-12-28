// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! What the adapter itself allocates for octets of the stream, measured at the allocator, at a small `tcp.mem`.
use crate::test_support::mock_abi::{LOCAL_IP, Wire};
use crate::test_support::{held, run_child};
use crate::*;
use ntcp::wire;

const SOCKETS: usize = 300;
const LIMIT: usize = 8 << 20;
const SEGMENT: usize = 1400;

fn start(limit: usize) -> Wire {
    let mut cfg = SocketConfig::new("held", LOCAL_IP, limit);
    cfg.io.prefix = Some(24);
    cfg.io.egress_capacity = 8;
    cfg.tcp.connection.timestamps = false;
    cfg.tcp.connection.nagle = false;
    cfg.tcp.connection.delayed_ack_us = 0;
    cfg.tcp.connection.adaptive_ack = false;
    Wire::start(cfg)
}
/// What the limit leaves to allocate beside what the runtime and idle sockets have.
fn left(limit: usize, fd: i32) -> usize { limit - call(owned(fd).unwrap().unwrap(), Op::Charged).unwrap().value as usize }
/// Forgets the frames that the wire has kept.
fn forget_frames(wire: &Wire) {
    let mut state = wire.state.lock().unwrap();
    (state.offered, state.marks) = (Vec::new(), Vec::new());
    state.sent.clear();
}
fn deliver(wire: &Wire, h: &mut wire::Header, octets: &[u8]) {
    for chunk in octets.chunks(SEGMENT) {
        wire.inject_peer(*h, &[], chunk);
        h.sequence = h.sequence.wrapping_add(chunk.len() as u32);
    }
    wire.inject_peer_and_flush(*h, &[], &[]);
}
unsafe fn receive(fd: i32, out: &mut [u8], message: bool, flags: i32) -> isize {
    unsafe {
        let mut peer: sockaddr_in = std::mem::zeroed();
        let n = if message {
            let mut v = iovec { iov_base: out.as_mut_ptr().cast(), iov_len: out.len() };
            let mut m: msghdr = std::mem::zeroed();
            (m.msg_name, m.msg_namelen, m.msg_iov, m.msg_iovlen) = ((&raw mut peer).cast(), 16, &mut v, 1);
            recvmsg(fd, &mut m, flags)
        } else {
            let mut len = 16;
            recvfrom(fd, out.as_mut_ptr().cast(), out.len(), flags, (&raw mut peer).cast(), &mut len)
        };
        if n >= 0 { assert_eq!(peer.sin_port, 8080u16.to_be()); }
        n
    }
}

/// The first urgent mark arrives in an overlapping segment after the program has received the marked octets.
#[test]
fn an_urgent_mark_after_delivery_cannot_repeat_octets() {
    if !run_child("held_memory_tests::an_urgent_mark_after_delivery_cannot_repeat_octets", "NTCP_LATE_MARK_CHILD") { return; }
    let wire = Arc::new(start(LIMIT));
    let open = [(); 3].map(|()| wire.connected_pair(&[]));
    let mut tails = Vec::new();
    for (how, (fd, mut h)) in ["recvmsg", "recvfrom", "splice"].into_iter().zip(open) {
        deliver(&wire, &mut h, b"hello");
        let peer = wire.clone();
        BEFORE_SKIP.with(|hook| *hook.borrow_mut() = Some(Box::new(move || {
            h.sequence = h.sequence.wrapping_sub(3);
            h.flags |= wire::URG;
            h.urgent_pointer = 1;
            peer.inject_peer_and_flush(h, &[], b"llo!");
        })));
        let mut out = [0; 8];
        unsafe {
            if how == "splice" {
                let pipe = program_pipe(O_NONBLOCK, 4096);
                assert_eq!(splice_out(fd, pipe[1], out.len(), SPLICE_F_NONBLOCK), 5);
                assert_eq!(libc::read(pipe[0], out.as_mut_ptr().cast(), out.len()), 5);
                for end in pipe { assert_eq!(close(end), 0); }
            } else {
                assert_eq!(receive(fd, &mut out, how == "recvmsg", MSG_DONTWAIT), 5);
            }
            assert_eq!(&out[..5], b"hello");
            let n = recv(fd, out.as_mut_ptr().cast(), out.len(), MSG_DONTWAIT);
            assert!(n > 0, "{how}");
            tails.push(out[..n as usize].to_vec());
            assert_eq!(close(fd), 0);
        }
    }
    assert_eq!(tails, [b"!"; 3]);
}

/// 300 sockets have each read 44,800 octets with `recvmsg` or `recvfrom`, 13.4 MB together.
#[test]
fn reads_with_an_address_leave_nothing_allocated_and_stay_below_the_limit() {
    if !run_child("held_memory_tests::reads_with_an_address_leave_nothing_allocated_and_stay_below_the_limit", "NTCP_HELD_READS_CHILD") { return; }
    let wire = start(LIMIT);
    let mut open: Vec<_> = (0..SOCKETS).map(|_| wire.connected_pair(&[])).collect();
    let octets: Vec<u8> = (0..32 * SEGMENT).map(|n| (n % 251) as u8).collect();
    let mut out = vec![0; runtime::BYTES];
    forget_frames(&wire);
    let left = left(LIMIT, open[0].0);
    let idle = held::now();
    held::take_peak();
    let mut most = 0;
    for (i, (fd, h)) in open.iter_mut().enumerate() {
        deliver(&wire, h, &octets);
        for flags in [MSG_PEEK, 0] {
            out.fill(0);
            assert_eq!(unsafe { receive(*fd, &mut out, i % 2 == 0, flags) }, octets.len() as isize, "{i} {flags}");
            assert!(out[..octets.len()] == octets);
        }
        forget_frames(&wire);
        most = most.max(held::take_peak() - idle);
    }
    let kept = held::now() as isize - idle as isize;
    eprintln!("limit {LIMIT}: at most {most} octets allocated beside what idle sockets have, {kept} after the last read");
    assert!(most <= left, "{most} octets where the limit leaves {left}");
    assert!(kept < (SOCKETS * SEGMENT / 2) as isize, "{kept} octets left with nothing unread");
    for (fd, _) in open { assert_eq!(unsafe { close(fd) }, 0); }
}

/// What `call` had allocated for a while, beyond what was there before it or stayed after it.
fn in_passing(call: impl FnOnce() -> isize) -> (isize, usize) {
    let before = held::now();
    held::take_peak();
    let result = call();
    (result, held::take_peak() - before.max(held::now()))
}

/// The copies on the way between program and stack go through one buffer that the runtime has from its start.
#[test]
fn a_call_allocates_no_copy_of_its_own() {
    if !run_child("held_memory_tests::a_call_allocates_no_copy_of_its_own", "NTCP_HELD_COPIES_CHILD") { return; }
    let wire = start(LIMIT);
    let octets: Vec<u8> = (0..11 * SEGMENT).map(|n| (n % 251) as u8).collect();
    let file = unsafe { memfd_create(c"ntcp-held".as_ptr(), MFD_CLOEXEC) };
    assert_eq!(unsafe { libc::write(file, octets.as_ptr().cast(), octets.len()) }, octets.len() as isize);
    let mut pipe = [-1; 2];
    assert_eq!(unsafe { syscall(SYS_pipe2, pipe.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) }, 0);
    let mut found = Vec::new();
    for what in ["read", "recvfrom", "recvmsg", "recvmsg, MSG_PEEK", "splice out", "write", "sendfile", "splice in"] {
        let (fd, mut h) = wire.connected_pair(&[]);
        let (mut out, n) = (vec![0; octets.len()], octets.len());
        let reads = !matches!(what, "write" | "sendfile" | "splice in");
        if reads { deliver(&wire, &mut h, &octets); } else {
            // Nothing leaves, so that the wire keeps no frames.
            h.window = 0;
            wire.inject_peer_and_flush(h, &[], b"x");
            if what == "splice in" { assert_eq!(unsafe { libc::write(pipe[1], octets.as_ptr().cast(), n) }, n as isize); }
        }
        let (result, passing) = in_passing(|| unsafe {
            match what {
                "read" => read(fd, out.as_mut_ptr().cast(), n),
                "recvfrom" => receive(fd, &mut out, false, 0),
                "recvmsg" => receive(fd, &mut out, true, 0),
                "recvmsg, MSG_PEEK" => receive(fd, &mut out, true, MSG_PEEK),
                "splice out" => file_transfer::splice(fd, ptr::null_mut(), pipe[1], ptr::null_mut(), n, 0),
                "write" => write(fd, octets.as_ptr().cast(), n),
                "sendfile" => file_transfer::sendfile(fd, file, &mut 0, n),
                _ => file_transfer::splice(pipe[0], ptr::null_mut(), fd, ptr::null_mut(), n, 0),
            }
        });
        assert_eq!(result, n as isize, "{what}");
        if what == "splice out" { assert_eq!(unsafe { libc::read(pipe[0], out.as_mut_ptr().cast(), n) }, n as isize); }
        assert!(!reads || out == octets, "{what}");
        found.push((what, passing));
        assert_eq!(unsafe { close(fd) }, 0);
        forget_frames(&wire);
    }
    eprintln!("{n} octets each: {found:?}", n = octets.len());
    assert!(found.iter().all(|&(_, passing)| passing < SEGMENT), "{found:?}");
    unsafe { for fd in [file, pipe[0], pipe[1]] { syscall(SYS_close, fd); } }
}

/// Joins a thread that a broken build may leave asleep.
fn join<T>(thread: std::thread::JoinHandle<T>, what: &str) -> T {
    let start = std::time::Instant::now();
    while !thread.is_finished() {
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{what} still sleeps");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    thread.join().unwrap()
}
fn set_blocking(fd: i32) { call(owned(fd).unwrap().unwrap(), Op::Flags(F_SETFL, 0)).unwrap(); }
fn unread(fd: i32) -> usize { call(owned(fd).unwrap().unwrap(), Op::Available).unwrap().value as usize }

/// Unread data of other sockets fills the limit. A reader needs no room for its copy, so it ends while the limit is
/// still full. A writer waits for room and ends once the others have read.
#[test]
fn at_a_full_limit_a_blocked_reader_and_a_blocked_writer_finish() {
    if !run_child("held_memory_tests::at_a_full_limit_a_blocked_reader_and_a_blocked_writer_finish", "NTCP_HELD_FULL_CHILD") { return; }
    const FULL: usize = 4 << 20;
    const WRITTEN: usize = 300_000;
    let wire = start(FULL);
    let octets = vec![7; 40 * SEGMENT];
    let mut readers: Vec<_> = (0..2).map(|_| wire.connected_pair(&[])).collect();
    let (writer, mut acked) = wire.connected_pair(&[]);
    let mut others: Vec<_> = (0..120).map(|_| wire.connected_pair(&[])).collect();
    forget_frames(&wire);
    // The program's own memory doesn't count.
    let mut outs = [(); 2].map(|()| vec![0; runtime::BYTES]);
    let bytes: Vec<u8> = (0..WRITTEN).map(|n| (n % 251) as u8).collect();
    let left = left(FULL, writer);
    let idle = held::now();
    held::take_peak();
    for (_, h) in &mut others { deliver(&wire, h, &octets); }
    let held_back = |others: &[(i32, wire::Header)]| others.iter().filter(|(fd, _)| unread(*fd) < octets.len()).count();
    assert!(held_back(&others) > 0, "the limit isn't full");
    forget_frames(&wire);

    for &(fd, _) in &readers { set_blocking(fd); }
    set_blocking(writer);
    let blocked: Vec<_> = readers.iter().enumerate().map(|(i, &(fd, _))| (i, fd, std::mem::take(&mut outs[i]))).map(|(i, fd, mut out)| std::thread::spawn(move || {
        let n = unsafe { receive(fd, &mut out, i == 0, 0) };
        (n, out[..5].to_vec())
    })).collect();
    let sender = std::thread::spawn(move || unsafe { send(writer, bytes.as_ptr().cast(), WRITTEN, 0) });
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!sender.is_finished() && blocked.iter().all(|b| !b.is_finished()));

    for (_, h) in &mut readers { deliver(&wire, h, b"hello"); }
    for b in blocked { assert_eq!(join(b, "the reader"), (5, b"hello".to_vec())); }
    assert!(held_back(&others) > 0 && !sender.is_finished(), "the limit was no longer full");
    let most = held::take_peak() - idle;
    eprintln!("limit {FULL}: at most {most} octets allocated beside what idle sockets have, {} sockets were refused some", held_back(&others));
    assert!(most <= left, "{most} octets where the limit leaves {left}");

    let mut out = vec![0; octets.len()];
    for (fd, _) in &others { while unread(*fd) != 0 { assert!(unsafe { receive(*fd, &mut out, true, 0) } > 0); } }
    let (first, mut got) = (acked.acknowledgment, 0);
    while got < WRITTEN {
        let ip = wire.capture_ip();
        let (_, segment) = crate::test_support::parse_tcp(&ip);
        if segment.header.source_port != acked.destination_port || segment.payload.is_empty() { continue; }
        let at = segment.header.sequence.wrapping_sub(first) as usize;
        if at <= got {
            assert!(segment.payload.iter().enumerate().all(|(i, &b)| b == ((at + i) % 251) as u8));
            got = got.max(at + segment.payload.len());
        }
        acked.acknowledgment = first.wrapping_add(got as u32);
        wire.inject_peer(acked, &[], &[]);
    }
    assert_eq!(join(sender, "the writer"), WRITTEN as isize);
}

/// `recvmsg` and `recvfrom` for no octets answer at once, also on a blocking socket whose connect waits for the first
/// write.
#[test]
fn a_read_of_nothing_with_an_address_never_waits() {
    if !run_child("held_memory_tests::a_read_of_nothing_with_an_address_never_waits", "NTCP_HELD_NOTHING_CHILD") { return; }
    let _wire = start(LIMIT);
    set_fast_open_client_default_policy(FastOpenClientPolicy::ApplicationProtected).unwrap();
    unsafe {
        let (fd, on) = (ntcp_managed_socket(AF_INET, SOCK_STREAM, 0), 1i32);
        assert_eq!(setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, (&raw const on).cast(), 4), 0);
        let peer = crate::test_support::sockaddr_v4(crate::test_support::mock_abi::PEER_IP, 8080);
        assert_eq!(connect(fd, (&raw const peer).cast(), 16), 0);
        for message in [true, false] {
            let reader = std::thread::spawn(move || (receive(fd, &mut [], message, 0), errno()));
            assert_eq!(join(reader, "a read of nothing"), (-1, EAGAIN));
        }
        assert_eq!(close(fd), 0);
    }
}

/// The link takes nothing, so the answer to these octets stays in the runtime as reserved output, for up to 1,000 ms.
fn reserve_output(wire: &Wire, fd: i32, h: &mut wire::Header, octets: &[u8]) {
    wire.state.lock().unwrap().block = true;
    deliver(wire, h, octets);
    // Only then a socket that has unread data and room to send isn't ready.
    assert_eq!(call(owned(fd).unwrap().unwrap(), Op::Ready).unwrap().value, 0);
}

/// A handler may jump out of `recvmsg` or `recvfrom` with an address, so the runtime must not keep the addresses of
/// such a call: it answers at once, also where other requests wait until the connection's output has left.
#[test]
fn a_message_is_answered_while_the_output_is_reserved() {
    if !run_child("held_memory_tests::a_message_is_answered_while_the_output_is_reserved", "NTCP_HELD_RESERVED_CHILD") { return; }
    let wire = start(LIMIT);
    let (fd, mut h) = wire.connected_pair(&[]);
    let began = std::time::Instant::now();
    reserve_output(&wire, fd, &mut h, b"hello");
    for message in [true, false] {
        let mut out = [0; 8];
        assert_eq!((unsafe { receive(fd, &mut out, message, MSG_PEEK | MSG_DONTWAIT) }, &out[..5]), (5, &b"hello"[..]));
    }
    assert!(began.elapsed() < std::time::Duration::from_millis(500), "{:?}", began.elapsed());
    wire.state.lock().unwrap().block = false;
    let mut out = [0; 8];
    assert_eq!((unsafe { receive(fd, &mut out, true, 0) }, unread(fd)), (5, 0));
}

static COUNTED: AtomicUsize = AtomicUsize::new(0);
extern "C" fn count_signal(_: i32) { COUNTED.fetch_add(1, Ordering::SeqCst); }

/// And no handler can jump out while the runtime uses the addresses. It runs before the call is over.
#[test]
fn a_handler_waits_while_the_runtime_stores_a_message() {
    if !run_child("held_memory_tests::a_handler_waits_while_the_runtime_stores_a_message", "NTCP_HELD_STORING_CHILD") { return; }
    let wire = start(LIMIT);
    let mut action: sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = count_signal as extern "C" fn(i32) as usize;
    assert_eq!(unsafe { sigaction(SIGUSR1, &action, ptr::null_mut()) }, 0);
    for (i, message) in [true, false].into_iter().enumerate() {
        let (fd, mut h) = wire.connected_pair(&[2, 4, 5, 180]);
        deliver(&wire, &mut h, b"hello");
        forget_frames(&wire);
        let (reader, seen) = (unsafe { pthread_self() }, Arc::new(AtomicUsize::new(usize::MAX)));
        let meanwhile = seen.clone();
        *WHILE_STORING.lock().unwrap() = Some(Box::new(move || {
            assert_eq!(unsafe { pthread_kill(reader, SIGUSR1) }, 0);
            std::thread::sleep(std::time::Duration::from_millis(20));
            meanwhile.store(COUNTED.load(Ordering::SeqCst), Ordering::SeqCst);
        }));
        assert_eq!(unsafe { receive(fd, &mut [0; 8], message, 0) }, 5);
        assert_eq!((seen.load(Ordering::SeqCst), COUNTED.load(Ordering::SeqCst)), (i, i + 1));
    }
}

/// How often this thread has slept while `call` ran.
fn sleeps_in(call: impl FnOnce()) -> c_long {
    let count = || { let mut u: rusage = unsafe { std::mem::zeroed() }; unsafe { getrusage(RUSAGE_THREAD, &mut u) }; u.ru_nvcsw };
    let before = count();
    call();
    count() - before
}
/// A record in the error queue makes `poll` say EPOLLERR, but it's nothing that a reader waits for.
fn with_a_record(wire: &Wire, (fd, mut h): (i32, wire::Header)) -> (i32, wire::Header) {
    let flags = timestamping::TX_ACK | timestamping::SOFTWARE | timestamping::OPT_TSONLY;
    assert_eq!(unsafe { setsockopt(fd, SOL_SOCKET, timestamping::OLD, (&raw const flags).cast(), 4) }, 0);
    assert_eq!(unsafe { send(fd, b"x".as_ptr().cast(), 1, 0) }, 1);
    while crate::test_support::parse_tcp(&wire.capture_ip()).1.payload != b"x" {}
    h.acknowledgment = h.acknowledgment.wrapping_add(1);
    wire.inject_peer_and_flush(h, &[], &[]);
    assert_ne!(call(owned(fd).unwrap().unwrap(), Op::Ready).unwrap().value & EPOLLERR, 0);
    set_blocking(fd);
    (fd, h)
}

#[test]
fn a_blocked_message_sleeps_beside_a_record_in_the_error_queue() {
    if !run_child("held_memory_tests::a_blocked_message_sleeps_beside_a_record_in_the_error_queue", "NTCP_HELD_RECORD_CHILD") { return; }
    let wire = start(LIMIT);
    let open = [(); 2].map(|()| wire.connected_pair(&[]));
    for (message, pair) in [true, false].into_iter().zip(open) {
        let (fd, mut h) = with_a_record(&wire, pair);
        let reader = std::thread::spawn(move || sleeps_in(|| assert_eq!(unsafe { receive(fd, &mut [0; 8], message, 0) }, 5)));
        std::thread::sleep(std::time::Duration::from_millis(200));
        deliver(&wire, &mut h, b"hello");
        let sleeps = join(reader, "a reader beside a record");
        assert!(sleeps < 40, "{sleeps} sleeps in one call");
    }
}

const STAMPED: usize = 32;
const SENDS: usize = 120;
unsafe fn read_error_queue(fd: i32, out: &mut [u8]) -> isize {
    let mut v = iovec { iov_base: out.as_mut_ptr().cast(), iov_len: out.len() };
    let mut m: msghdr = unsafe { std::mem::zeroed() };
    (m.msg_iov, m.msg_iovlen) = (&mut v, 1);
    unsafe { recvmsg(fd, &mut m, MSG_ERRQUEUE) }
}
/// Each socket sends its share with a timestamp for every send, and all of it is acknowledged. Nobody reads the
/// error queues. Answers the most that was allocated meanwhile.
fn send_stamped(wire: &Wire, open: &mut [(i32, wire::Header)], flags: u32) -> usize {
    for (fd, _) in &mut *open {
        for (name, value) in [(SO_RCVBUF, 1 << 20), (timestamping::OLD, flags as i32)] {
            assert_eq!(unsafe { setsockopt(*fd, SOL_SOCKET, name, (&raw const value).cast(), 4) }, 0);
        }
    }
    forget_frames(wire);
    let (idle, octets) = (held::now(), [7u8; SEGMENT]);
    held::take_peak();
    for (fd, h) in open {
        let mut done = 0;
        while done < SENDS {
            let mut out = 0;
            for turn in 0..10.min(SENDS - done) {
                let n = unsafe { send(*fd, octets.as_ptr().cast(), SEGMENT, MSG_DONTWAIT) };
                // At a full limit a socket with nothing on its way can still send.
                assert!(n > 0 || (turn != 0 && errno() == EAGAIN), "{turn} {n} {}", errno());
                if n < 0 { break; }
                (out, done) = (out + n as usize, done + 1);
            }
            let end = h.acknowledgment.wrapping_add(out as u32);
            while h.acknowledgment != end {
                let ip = wire.capture_ip();
                let (_, segment) = crate::test_support::parse_tcp(&ip);
                if segment.header.source_port != h.destination_port || segment.header.sequence != h.acknowledgment { continue; }
                h.acknowledgment = h.acknowledgment.wrapping_add(segment.payload.len() as u32);
                if h.acknowledgment == end { wire.inject_peer_and_flush(*h, &[], &[]); } else { wire.inject_peer(*h, &[], &[]); }
            }
        }
        forget_frames(wire);
    }
    held::take_peak() - idle
}

/// Each timed send keeps its packet until the program reads the error queue. They stop at the limit, and the
/// timestamps of further sends are lost. A writer that found no room beside them goes on once they are read, or
/// their sockets closed.
#[test]
fn packets_kept_for_the_error_queue_stay_below_the_limit_and_leave_it_to_a_writer() {
    if !run_child("held_memory_tests::packets_kept_for_the_error_queue_stay_below_the_limit_and_leave_it_to_a_writer", "NTCP_HELD_STAMPS_CHILD") { return; }
    const FULL: usize = 4 << 20;
    const WRITTEN: usize = 200_000;
    const { assert!(STAMPED * SENDS * SEGMENT > FULL + FULL / 4) };
    let wire = start(FULL);
    let stamps = timestamping::TX_ACK | timestamping::SOFTWARE | timestamping::OPT_ID;
    // The peer's MSS is 1,460.
    let mut open: Vec<_> = (0..3 * STAMPED + 2).map(|_| wire.connected_pair(&[2, 4, 5, 180])).collect();
    let writers: Vec<_> = open.drain(..2).map(|(fd, _)| fd).collect();
    // A closed socket is gone at once, with a reset.
    let abort = linger { l_onoff: 1, l_linger: 0 };
    for (fd, _) in &open { assert_eq!(unsafe { setsockopt(*fd, SOL_SOCKET, SO_LINGER, (&raw const abort).cast(), 8) }, 0); }
    // The same records without their packets.
    let records = send_stamped(&wire, &mut open[..STAMPED], stamps | timestamping::OPT_TSONLY);
    for (fd, _) in open.drain(..STAMPED) { assert_eq!(unsafe { close(fd) }, 0); }
    let mut out = [0; 2048];
    for (close_them, writer) in [false, true].into_iter().zip(writers) {
        let mut group: Vec<_> = open.drain(..STAMPED).collect();
        let left = left(FULL, writer);
        let packets = send_stamped(&wire, &mut group, stamps).saturating_sub(records);
        assert!(packets <= left, "{packets} octets where the limit leaves {left}");
        assert!(packets > FULL / 4, "the packets, {packets} octets, don't fill the limit");

        let large = 4 * WRITTEN as i32;
        assert_eq!(unsafe { setsockopt(writer, SOL_SOCKET, SO_SNDBUF, (&raw const large).cast(), 4) }, 0);
        set_blocking(writer);
        let sender = std::thread::spawn(move || unsafe { send(writer, vec![7u8; WRITTEN].as_ptr().cast(), WRITTEN, 0) });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!sender.is_finished(), "the limit wasn't full");
        let mut read = 0;
        for &(fd, _) in &group {
            set_blocking(fd);
            if close_them { assert_eq!(unsafe { close(fd) }, 0); continue; }
            loop {
                let n = unsafe { read_error_queue(fd, &mut out) };
                // The queue never makes its reader wait, whether it has been read or never got a record.
                if n < 0 { assert_eq!(errno(), EAGAIN); break; }
                assert!(n > 40 && n <= 1500, "{n}");
                read += 1;
            }
        }
        assert_eq!(join(sender, "the writer"), WRITTEN as isize);
        eprintln!("limit {FULL}: at most {packets} octets of packets, {read} of {} timestamps read", STAMPED * SENDS);
        assert!(close_them || read > 0 && read < STAMPED * SENDS);
        if !close_them { for (fd, _) in group { assert_eq!(unsafe { close(fd) }, 0); } }
    }
}

unsafe fn splice_out(fd: i32, pipe: i32, n: usize, flags: u32) -> isize {
    unsafe { file_transfer::splice(fd, ptr::null_mut(), pipe, ptr::null_mut(), n, flags) }
}
fn program_pipe(flags: i32, size: i32) -> [i32; 2] {
    let mut pipe = [-1; 2];
    raw(unsafe { syscall(SYS_pipe2, pipe.as_mut_ptr(), O_CLOEXEC | flags) }).unwrap();
    raw(unsafe { syscall(SYS_fcntl, pipe[1], F_SETPIPE_SZ, size) }).unwrap();
    pipe
}
/// Also after a panic, which only marks the lock.
fn turn_is_free() -> bool { !matches!(file_transfer::STAGING.try_lock(), Err(std::sync::TryLockError::WouldBlock)) }
/// Forks a child that keeps the descriptors, but for the test's output, and ends by itself if nobody ends it.
fn fork_and_stay() -> i32 {
    let child = unsafe { fork() };
    if child == 0 {
        for fd in 0..3 { unsafe { syscall(SYS_close, fd) }; }
        unsafe { alarm(20) };
        loop { unsafe { pause() }; }
    }
    child
}
/// Ends the process if a caller in this thread never gets its turn.
fn give_up_after(seconds: u64) {
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
        eprintln!("a caller of splice still waits for its turn");
        std::process::abort();
    });
}
fn pattern(n: usize) -> Vec<u8> { (0..n).map(|i| (i % 251) as u8).collect() }

/// Two callers for each of six sockets, whose pipes have room for a part only and are read slowly, while children
/// are forked that keep every descriptor.
#[test]
fn callers_of_splice_never_fill_more_than_one_private_pipe() {
    if !run_child("held_memory_tests::callers_of_splice_never_fill_more_than_one_private_pipe", "NTCP_HELD_TURNS_CHILD") { return; }
    const N: usize = 32 * SEGMENT;
    let wire = start(LIMIT);
    let open: Vec<_> = (0..6).map(|_| wire.connected_pair(&[])).collect();
    let open: Vec<_> = open.into_iter().map(|(fd, mut h)| {
        deliver(&wire, &mut h, &pattern(N));
        (fd, program_pipe(0, 8192), Arc::new(AtomicUsize::new(N)))
    }).collect();
    *file_transfer::staged::SEEN.lock().unwrap() = Some(Default::default());
    let mut threads = Vec::new();
    for (i, (fd, pipe, left)) in open.iter().enumerate() {
        for caller in 0..2 {
            let (fd, output, left, flags) = (*fd, pipe[1], left.clone(), if (i + caller) % 2 == 0 { SPLICE_F_NONBLOCK } else { 0 });
            threads.push(std::thread::spawn(move || while left.load(Ordering::SeqCst) != 0 {
                let n = unsafe { splice_out(fd, output, N, flags) };
                if n > 0 { left.fetch_sub(n as usize, Ordering::SeqCst); continue; }
                assert_eq!((n, errno()), (-1, EAGAIN));
                std::thread::sleep(std::time::Duration::from_micros(100));
            }));
        }
        let input = pipe[0];
        threads.push(std::thread::spawn(move || {
            let (mut got, mut out) = (Vec::new(), [0u8; 3000]);
            while got.len() < N {
                let n = raw(unsafe { syscall(SYS_read, input, out.as_mut_ptr(), out.len()) }).unwrap() as usize;
                got.extend_from_slice(&out[..n]);
                std::thread::sleep(std::time::Duration::from_micros(300));
            }
            assert!(got == pattern(N), "an octet is missing, doubled or out of order");
        }));
    }
    let children: Vec<_> = (0..4).map(|_| {
        std::thread::sleep(std::time::Duration::from_millis(3));
        fork_and_stay()
    }).collect();
    for t in threads { join(t, "a caller of splice or its reader"); }
    for child in children { unsafe { assert!(kill(child, SIGKILL) == 0 && waitpid(child, ptr::null_mut(), 0) == child); } }
    let seen = file_transfer::staged::SEEN.lock().unwrap().take().unwrap();
    eprintln!("private pipes of {} octets, at most {} octets in them at once", seen.capacity, seen.most);
    assert!(seen.most > 8192 && seen.most <= file_transfer::STAGING_BYTES, "{} octets", seen.most);
    assert!(turn_is_free());
}

static HANDLED: AtomicUsize = AtomicUsize::new(0);
static HANDLED_IN_A_TURN: AtomicUsize = AtomicUsize::new(0);
extern "C" fn handle(_: i32) {
    HANDLED.fetch_add(1, Ordering::SeqCst);
    if !turn_is_free() { HANDLED_IN_A_TURN.fetch_add(1, Ordering::SeqCst); }
}

/// Whatever happens in the middle of an attempt, the next caller gets its turn, and the octets that haven't
/// reached the program's pipe are still in the stream.
#[test]
fn the_turn_with_the_private_pipe_comes_back_on_every_way_out() {
    if !run_child("held_memory_tests::the_turn_with_the_private_pipe_comes_back_on_every_way_out", "NTCP_HELD_WAYS_CHILD") { return; }
    const N: usize = 8 * SEGMENT;
    give_up_after(20);
    let wire = Arc::new(start(LIMIT));
    let mut action: sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handle as extern "C" fn(i32) as usize;
    assert_eq!(unsafe { sigaction(SIGUSR1, &action, ptr::null_mut()) }, 0);
    let on_another_thread = |f: Box<dyn FnOnce() + Send>| std::thread::spawn(f).join().unwrap();
    const WAYS: [&str; 10] = ["nothing", "no data", "partial", "pipe filled", "reader gone", "signal", "closed", "forked", "reset", "panic"];
    let mut open: Vec<_> = (0..2 * WAYS.len() + 3).map(|_| wire.connected_pair(&[])).collect();
    // Two callers sleep all the while, one for data, one for room in its pipe. They don't hold the turn.
    let ((for_data, mut data), (for_room, mut h)) = (open.pop().unwrap(), open.pop().unwrap());
    deliver(&wire, &mut h, &pattern(N));
    let (empty, full) = (program_pipe(0, 65536), program_pipe(0, 4096));
    raw(unsafe { syscall(SYS_write, full[1], [0u8; 4096].as_ptr(), 4096) }).unwrap();
    let sleepers = [(for_data, empty[1]), (for_room, full[1])].map(|(fd, output)| {
        set_blocking(fd);
        std::thread::spawn(move || unsafe { splice_out(fd, output, N, 0) })
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(sleepers.iter().all(|s| !s.is_finished()));
    for what in WAYS {
        let (fd, mut h) = open.pop().unwrap();
        if what != "no data" { deliver(&wire, &mut h, &pattern(N)); }
        let pipe = program_pipe(O_NONBLOCK, if what == "partial" { 4096 } else { 65536 });
        let peer = wire.clone();
        let child = Arc::new(AtomicI32::new(0));
        let forked = child.clone();
        *file_transfer::staged::MEANWHILE.lock().unwrap() = Some(Box::new(move || match what {
            "pipe filled" => while raw(unsafe { syscall(SYS_write, pipe[1], [0u8; 4096].as_ptr(), 4096) }).is_ok() {},
            "reader gone" => { unsafe { syscall(SYS_close, pipe[0]) }; }
            "signal" => { unsafe { syscall(SYS_tgkill, syscall(SYS_getpid), syscall(SYS_gettid), SIGUSR1) }; }
            "closed" => on_another_thread(Box::new(move || assert_eq!(unsafe { close(fd) }, 0))),
            "forked" => on_another_thread(Box::new(move || forked.store(fork_and_stay(), Ordering::SeqCst))),
            "reset" => peer.inject_peer_and_flush(wire::Header { flags: wire::RST | wire::ACK, ..h }, &[], &[]),
            "panic" => panic!("in the middle of an attempt"),
            _ => (),
        }));
        let n = unsafe { splice_out(fd, pipe[1], N, 0) };
        let error = if n < 0 { errno() } else { 0 };
        eprintln!("{what}: {n} {error}");
        // Without data the attempt ends before its middle.
        assert_eq!(file_transfer::staged::MEANWHILE.lock().unwrap().take().is_some(), what == "no data", "{what}");
        assert!(turn_is_free(), "{what}");
        let expected = match what {
            "no data" | "pipe filled" => (-1, EAGAIN),
            "reader gone" => (-1, EPIPE),
            "panic" => (-1, EIO),
            "partial" => (4096, 0),
            _ => (N as isize, 0),
        };
        assert_eq!((n, error), expected, "{what}");
        if n > 0 {
            let mut out = vec![0; N];
            assert_eq!(unsafe { libc::read(pipe[0], out.as_mut_ptr().cast(), N) }, n);
            assert!(out[..n as usize] == pattern(N)[..n as usize], "{what}");
        }
        if !matches!(what, "closed" | "reset" | "no data") { assert_eq!(unread(fd), N - n.max(0) as usize, "{what}"); }
        let child = child.load(Ordering::SeqCst);
        if child != 0 { unsafe { assert!(kill(child, SIGKILL) == 0 && waitpid(child, ptr::null_mut(), 0) == child); } }
        // The next caller.
        let (fd, mut h) = open.pop().unwrap();
        deliver(&wire, &mut h, b"next");
        let after = program_pipe(O_NONBLOCK, 65536);
        assert_eq!(join(std::thread::spawn(move || unsafe { splice_out(fd, after[1], 100, 0) }), "the next caller"), 4, "{what}");
    }
    assert!(sleepers.iter().all(|s| !s.is_finished()));
    deliver(&wire, &mut data, b"data");
    assert_eq!(raw(unsafe { syscall(SYS_read, full[0], [0u8; 4096].as_mut_ptr(), 4096) }), Ok(4096));
    assert_eq!(sleepers.map(|s| join(s, "a caller that waited")), [4, 4096]);
    assert_eq!((HANDLED.load(Ordering::SeqCst), HANDLED_IN_A_TURN.load(Ordering::SeqCst)), (1, 0));

    // A private pipe with fewer pages gets no more than it can hold.
    let (fd, mut h) = open.pop().unwrap();
    deliver(&wire, &mut h, &pattern(N));
    let (id, small) = (owned(fd).unwrap().unwrap(), program_pipe(O_NONBLOCK, 4096));
    assert_eq!(call(id, Op::Stage(small[1], N)).unwrap().value, 4096);
    call(id, Op::Discard(small[0])).unwrap();
    assert_eq!((raw(unsafe { syscall(SYS_read, small[0], [0u8; 1].as_mut_ptr(), 1) }), unread(fd)), (Err(EAGAIN), N));
}

/// The program's pipe blocks and is filled by somebody else in the middle of an attempt, on a socket that doesn't
/// block. The caller waits for room, without the turn, and then moves the octets.
#[test]
fn a_pipe_that_fills_up_meanwhile_is_waited_for_without_the_turn() {
    if !run_child("held_memory_tests::a_pipe_that_fills_up_meanwhile_is_waited_for_without_the_turn", "NTCP_HELD_FILLED_CHILD") { return; }
    give_up_after(20);
    let wire = start(LIMIT);
    let (fd, mut h) = wire.connected_pair(&[]);
    deliver(&wire, &mut h, &pattern(3000));
    let pipe = program_pipe(0, 4096);
    *file_transfer::staged::MEANWHILE.lock().unwrap() = Some(Box::new(move || { raw(unsafe { syscall(SYS_write, pipe[1], [1u8; 4096].as_ptr(), 4096) }).unwrap(); }));
    let caller = std::thread::spawn(move || (unsafe { splice_out(fd, pipe[1], 3000, 0) }, errno()));
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!caller.is_finished() && turn_is_free(), "{} {}", caller.is_finished(), turn_is_free());
    // The retry asks for the urgent mark with signals held. Reserve output before making room in the pipe.
    reserve_output(&wire, fd, &mut h, b"more");
    let mut out = [0u8; 4096];
    assert_eq!(raw(unsafe { syscall(SYS_read, pipe[0], out.as_mut_ptr(), 4096) }), Ok(4096));
    let mut ready = pollfd { fd: pipe[0], events: POLLIN, revents: 0 };
    let delivered = raw(unsafe { syscall(SYS_poll, &mut ready, 1, 500) });
    wire.state.lock().unwrap().block = false;
    assert_eq!(join(caller, "a caller whose pipe was full").0, 3000);
    assert_eq!(raw(unsafe { syscall(SYS_read, pipe[0], out.as_mut_ptr(), 4096) }), Ok(3000));
    assert!(out[..3000] == pattern(3000));
    assert_eq!(delivered, Ok(1), "the retry waited for output before delivery");
}

/// Unread data fills the limit. `splice` asks for no memory, so it goes on: for a socket with a lot unread, and
/// for a caller that sleeps until something arrives.
#[test]
fn a_splice_goes_on_at_a_full_limit() {
    if !run_child("held_memory_tests::a_splice_goes_on_at_a_full_limit", "NTCP_HELD_SPLICE_CHILD") { return; }
    let wire = start(4 << 20);
    let octets = pattern(40 * SEGMENT);
    let (quiet, mut h) = wire.connected_pair(&[]);
    let mut others: Vec<_> = (0..120).map(|_| wire.connected_pair(&[])).collect();
    for (_, h) in &mut others { deliver(&wire, h, &octets); }
    let refused = || others.iter().filter(|(fd, _)| unread(*fd) < octets.len()).count();
    assert!(refused() > 0, "the limit isn't full");
    let pipe = program_pipe(O_NONBLOCK, 65536);
    set_blocking(quiet);
    let sleeper = std::thread::spawn(move || unsafe { splice_out(quiet, pipe[1], 100, 0) });
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(!sleeper.is_finished());
    deliver(&wire, &mut h, b"hello");
    assert_eq!(join(sleeper, "splice at a full limit"), 5);
    assert!(refused() > 0, "the limit was no longer full");
    let mut out = vec![0; octets.len()];
    assert_eq!(unsafe { libc::read(pipe[0], out.as_mut_ptr().cast(), 100) }, 5);
    let (fd, n) = (others[0].0, unread(others[0].0));
    assert_eq!(unsafe { splice_out(fd, pipe[1], octets.len(), 0) }, n as isize);
    assert_eq!(unsafe { libc::read(pipe[0], out.as_mut_ptr().cast(), n) }, n as isize);
    assert!(out[..n] == octets[..n]);
}

/// From the middle of its attempt on, the output of a caller's connection is reserved for up to 1,000 ms, and the
/// caller has to wait for that before its octets leave the stream. The turn goes on to the others meanwhile.
#[test]
fn callers_of_splice_dont_wait_for_the_output_of_another_connection() {
    if !run_child("held_memory_tests::callers_of_splice_dont_wait_for_the_output_of_another_connection", "NTCP_HELD_OUTPUT_CHILD") { return; }
    let wire = Arc::new(start(LIMIT));
    let mut action: sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = count_signal as extern "C" fn(i32) as usize;
    assert_eq!(unsafe { sigaction(SIGUSR1, &action, ptr::null_mut()) }, 0);
    let ((slow, mut h), (quick, mut q)) = (wire.connected_pair(&[]), wire.connected_pair(&[]));
    deliver(&wire, &mut h, &pattern(SEGMENT));
    deliver(&wire, &mut q, b"quick");
    let [first, second, third] = [(); 3].map(|()| program_pipe(O_NONBLOCK, 65536));
    let (tell, told) = std::sync::mpsc::channel();
    let peer = wire.clone();
    *file_transfer::staged::MEANWHILE.lock().unwrap() = Some(Box::new(move || {
        reserve_output(&peer, slow, &mut h, b"more");
        tell.send(std::time::Instant::now()).unwrap();
    }));
    let caller = std::thread::spawn(move || unsafe { splice_out(slow, first[1], SEGMENT, SPLICE_F_NONBLOCK) });
    let began = told.recv().unwrap();
    assert_eq!(unsafe { splice_out(quick, second[1], 100, SPLICE_F_NONBLOCK) }, 5);
    assert!(began.elapsed() < std::time::Duration::from_millis(500), "waited {:?} for another connection", began.elapsed());
    // Nor is there anything to wait for in an attempt whose own connection has reserved output.
    let id = owned(slow).unwrap().unwrap();
    assert_eq!(call(id, Op::Stage(third[1], 100)).unwrap().value, 100);
    call(id, Op::Discard(third[0])).unwrap();
    assert!(began.elapsed() < std::time::Duration::from_millis(500), "waited {:?} in an attempt", began.elapsed());
    // The slow caller waits for its own connection, and signals come through.
    assert!(!caller.is_finished());
    assert_eq!(unsafe { pthread_kill(std::os::unix::thread::JoinHandleExt::as_pthread_t(&caller), SIGUSR1) }, 0);
    while COUNTED.load(Ordering::SeqCst) == 0 && began.elapsed() < std::time::Duration::from_millis(700) { std::thread::yield_now(); }
    assert!(COUNTED.load(Ordering::SeqCst) == 1 && !caller.is_finished(), "the signal waited, too");
    // The runtime still has to consume the splice. Even a peek that bypasses reserved output must wait.
    let mut out = [0; 4];
    assert_eq!((unsafe { receive(slow, &mut out, true, MSG_PEEK | MSG_DONTWAIT) }, errno()), (-1, EAGAIN));
    wire.state.lock().unwrap().block = false;
    assert_eq!(join(caller, "the slow caller"), SEGMENT as isize);
    assert_eq!(unread(slow), 4);
    assert_eq!((unsafe { receive(slow, &mut out, true, MSG_DONTWAIT) }, &out), (4, b"more"));
}

#[test]
fn a_blocked_splice_sleeps_beside_a_record_in_the_error_queue() {
    if !run_child("held_memory_tests::a_blocked_splice_sleeps_beside_a_record_in_the_error_queue", "NTCP_HELD_RECORD_CHILD") { return; }
    let wire = start(LIMIT);
    let (fd, mut h) = with_a_record(&wire, wire.connected_pair(&[]));
    let pipe = program_pipe(O_NONBLOCK, 65536);
    let caller = std::thread::spawn(move || sleeps_in(|| assert_eq!(unsafe { splice_out(fd, pipe[1], 100, 0) }, 5)));
    std::thread::sleep(std::time::Duration::from_millis(200));
    deliver(&wire, &mut h, b"hello");
    let sleeps = join(caller, "splice beside a record");
    assert!(sleeps < 60, "{sleeps} sleeps in one call");
}
