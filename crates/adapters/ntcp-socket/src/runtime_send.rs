// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;

pub(super) fn max_rw_count() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
            .ok().filter(|p| p.is_power_of_two()).unwrap_or(4096);
        (i32::MAX as usize) & !(page - 1)
    })
}

#[derive(Clone, Copy)]
pub(super) struct SendBatch {
    pub connection: ConnectionId,
    pub start: u64,
    pub end: u64,
}

pub(super) fn batch_goal(info: &ntcp::TransportInfo) -> usize {
    let mss = (info.mss as usize).max(1);
    ((info.max_send_window as usize / 2 / mss) * mss)
        .max(mss)
        .min((BYTES / mss).max(1) * mss)
        .min(info.send_capacity)
}

impl Owner {
    pub(super) fn send_batch_admission(&self, id: u64, cid: ConnectionId) -> Result<(usize, u64)> {
        let s = self.sockets.get(&id).ok_or(EBADF)?;
        let info = self.endpoint.transport_info(cid).map_err(engine)?;
        let progress = self.endpoint.send_progress(cid).map_err(engine)?;
        let room = self.endpoint.send_admission_room(cid, None).map_err(engine)?;
        let lowat = effective_notsent_lowat(s.notsent_lowat, self.socket_policy.notsent_lowat);
        let goal = batch_goal(&info);
        let transmitted = progress.queued_end.saturating_sub(info.notsent_bytes as u64);
        let tail = s.send_batch
            .filter(|b| b.connection == cid && b.end == progress.queued_end && b.start <= b.end)
            .map(|b| b.start.max(transmitted))
            .filter(|&start| progress.queued_end - start < goal as u64);
        if lowat == u32::MAX {
            Ok((room, tail.unwrap_or(progress.queued_end)))
        } else if lowat == 0 {
            Ok((0, progress.queued_end))
        } else if let Some(start) = tail {
            Ok((room.min(goal - (progress.queued_end - start) as usize), start))
        } else {
            Ok((if info.notsent_bytes < lowat as usize { room.min(goal) } else { 0 }, progress.queued_end))
        }
    }

    pub(super) fn socket_send_room(&self, id: u64, cid: ConnectionId) -> Result<usize> {
        self.send_batch_admission(id, cid).map(|(room, _)| room)
    }

    fn batched_send(&self, id: u64) -> bool {
        self.sockets.get(&id).is_some_and(|s| {
            effective_notsent_lowat(s.notsent_lowat, self.socket_policy.notsent_lowat) != u32::MAX
        })
    }

    pub(super) fn update_send_batch(&mut self, id: u64, cid: ConnectionId, queued_end: u64, n: usize, goal: usize, batch_start: u64, flags: i32) {
        let end = queued_end + n as u64;
        self.sockets.get_mut(&id).unwrap().send_batch = (flags & MSG_EOR == 0 && goal != 0).then(|| SendBatch {
            connection: cid,
            start: batch_start + ((end - batch_start - 1) / goal as u64) * goal as u64,
            end,
        });
    }
}

pub(super) struct LogicalSend {
    sources: Vec<(usize, usize)>,
    total: usize,
    pub(super) accepted: usize,
    index: usize,
    offset: usize,
    pub(super) flags: i32,
    pub(super) bits: u32,
    cid: Option<ConnectionId>,
    end: u64,
    cookie: Option<u64>,
    zc: Option<u32>,
    lease: Option<std::sync::Arc<crate::zerocopy::LeaseState>>,
    zc_pending: bool,
    pub(super) zerocopy: bool,
    pub(super) destination: Option<SocketAddr>,
    fast_open_started: bool,
    wait_handshake: bool,
    pending_fast_open: Option<ConnectionId>,
    batch_turns: usize,
    short: bool,
}

impl LogicalSend {
    pub(super) fn new(owner: &Owner, id: u64, sources: Vec<(usize, usize)>, flags: i32, stamp: Option<u32>, destination: Option<SocketAddr>) -> Result<Self> {
        let total = sources.iter()
            .try_fold(0usize, |n, p| n.checked_add(p.1).filter(|&n| n <= isize::MAX as usize).ok_or(EINVAL))?
            .min(max_rw_count());
        let socket = owner.sockets.get(&id).ok_or(EBADF)?;
        let opts = socket.timestamps.options;
        let bits = stamp.map(|s| opts.per_send(s)).transpose()?.unwrap_or(opts.flags);
        Ok(Self {
            sources, total, accepted: 0, index: 0, offset: 0, flags, bits,
            cid: None, end: 0, cookie: None, zc: None, lease: None, zc_pending: false,
            zerocopy: socket.zerocopy && flags & MSG_ZEROCOPY != 0,
            destination, fast_open_started: false, wait_handshake: false, pending_fast_open: None, batch_turns: 0, short: false,
        })
    }
    #[cfg(test)]
    pub(super) fn total_for_test(&self) -> usize { self.total }
    pub(super) fn waiting_fast_open(&self) -> bool { self.wait_handshake }
    pub(super) fn continuing_nonblocking(&self) -> bool { self.batch_turns != 0 && self.accepted != 0 && !self.wait_handshake }
    fn done(&self) -> bool { self.accepted == self.total && !self.wait_handshake }
    fn copy_chunk<'a>(&self, bytes: &'a mut [u8]) -> Result<&'a [u8]> {
        let (count, mut copied, mut index, mut offset) = (bytes.len(), 0, self.index, self.offset);
        while copied < count {
            let (addr, len) = self.sources[index];
            let n = (len - offset).min(count - copied);
            if n == 0 { index += 1; offset = 0; continue; }
            memory(bytes[copied..].as_mut_ptr(), addr.checked_add(offset).ok_or(EFAULT)? as *mut u8, n, false)?;
            copied += n;
            offset += n;
            if offset == len { index += 1; offset = 0; }
        }
        Ok(bytes)
    }
    fn advance(&mut self, mut count: usize) {
        self.accepted += count;
        while count != 0 {
            let n = count.min(self.sources[self.index].1 - self.offset);
            self.offset += n;
            count -= n;
            if self.offset == self.sources[self.index].1 { self.index += 1; self.offset = 0; }
        }
    }
}

impl Owner {
    pub(super) fn collect_zero_copy(&mut self) {
        if self.leased.is_empty() { return; }
        let Self { sockets, leased, changed, timestamp_total, .. } = self;
        leased.retain(|&id| {
            let Some(socket) = sockets.get_mut(&id) else { return false };
            let (mut i, mut collected) = (0, false);
            while i < socket.zc_leases.len() {
                let Some(copied) = socket.zc_leases[i].state.complete() else { i += 1; continue };
                let pending = socket.zc_leases.remove(i).unwrap();
                socket.zc_reserved -= 1;
                if let Some(Completion::SharedZeroCopy(lo, hi, old)) = socket.completions.back_mut()
                    && *old == copied && extends_completion((*lo, *hi), pending.id)
                {
                    *hi = pending.id;
                } else {
                    socket.push_completion(Completion::SharedZeroCopy(pending.id, pending.id, copied));
                }
                socket.readiness_generations[2] = socket.readiness_generations[2].wrapping_add(1);
                collected = true;
            }
            if collected {
                socket.settle_timestamp_charge(timestamp_total);
                if !socket.in_changed {
                    socket.in_changed = true;
                    changed.push(id);
                }
            }
            !socket.zc_leases.is_empty()
        });
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.1
    //# MSG_FASTOPEN marks the attempt to send data in the SYN like a combination of connect() and sendto(),
    //# by performing an implicit connect() operation.
    //= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.1
    //# It blocks until the handshake has completed and the data is buffered.
    //= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.1
    //# For a non-blocking socket, it returns the number of bytes buffered and sent in the SYN packet.
    //= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.1
    //# If the cookie is not available locally, it returns -1 with errno EINPROGRESS, and sends a SYN with a
    //# TFO cookie request automatically. The caller needs to write the data again when the socket is
    //# connected.
    fn send_step(&mut self, id: u64, send: &mut LogicalSend, blocking: bool) -> Result<()> {
        send.short = false;
        let deferred = self.sockets.get(&id).ok_or(EBADF)?.deferred_peer.is_some();
        if !send.fast_open_started && (send.flags & MSG_FASTOPEN != 0 || deferred) && !self.socket_policy.fast_open_client_enabled {
            return Err(EOPNOTSUPP);
        }
        if !send.fast_open_started && send.flags & MSG_FASTOPEN != 0 && !deferred {
            send.fast_open_started = !self.check_connect(id)?;
        }
        if !send.fast_open_started && (send.flags & MSG_FASTOPEN != 0 || deferred) {
            let s = &self.sockets[&id];
            let (remote, zone) = if let Some(remote) = s.deferred_peer {
                (remote, s.zone)
            } else {
                let dst = send.destination.ok_or(EINVAL)?;
                (s.normalize_address(dst, self.local, false)?, self.connect_zone(id, dst)?)
            };
            let s = &self.sockets[&id];
            if remote.port() == 0 { return Err(EINVAL); }
            if send.bits & crate::timestamping::TX_RECORD != 0 { return Err(EOPNOTSUPP); }
            let lowat = effective_notsent_lowat(s.notsent_lowat, self.socket_policy.notsent_lowat);
            if lowat == 0 && send.total != 0 { return Err(EAGAIN); }
            let count = send.total.min(BYTES).min(s.send_capacity);
            let completion = self.reserve_send_completion(id, count != 0, send.zerocopy, 0, true)?;
            let n = self.with_copy(|owner, copy| {
                let bytes = send.copy_chunk(&mut copy[..count])?;
                let (local, binding) = owner.connect_local(id, remote, zone)?;
                owner.start_connection(id, local, binding, remote, zone, Some(bytes))
            })?;
            send.fast_open_started = true;
            send.advance(n);
            if n != 0 && completion {
                let s = self.sockets.get_mut(&id).unwrap();
                if blocking { send.zc_pending = true; } else { send.zc = Some(s.zc_next); s.zc_next = s.zc_next.wrapping_add(1); }
                s.zc_reserved += 1;
            }
            send.wait_handshake = blocking;
            if blocking {
                let Handle::Connection(cid) = self.sockets[&id].handle else { unreachable!() };
                self.endpoint.set_fast_open_write_pending(cid, send.total != 0).map_err(engine)?;
                send.pending_fast_open = Some(cid);
            }
            return if n == 0 && !blocking { Err(EINPROGRESS) } else { Ok(()) };
        }
        if send.wait_handshake {
            if !self.sockets.get(&id).is_some_and(|s| matches!(s.handle, Handle::Connection(cid) if Some(cid) == send.pending_fast_open)) {
                return Err(EBADF);
            }
            self.complete_connect(id)?;
            send.wait_handshake = false;
            if core::mem::take(&mut send.zc_pending) {
                let s = self.sockets.get_mut(&id).unwrap();
                send.zc = Some(s.zc_next);
                s.zc_next = s.zc_next.wrapping_add(1);
            }
        }
        let cid = self.send_state(id, send.accepted)?;
        let remaining = send.total - send.accepted;
        if remaining == 0 { return Ok(()); }
        let room = self.socket_send_room(id, cid)?;
        if room == 0 {
            self.endpoint.record_send_backpressure(cid).map_err(engine)?;
            return Err(EAGAIN);
        }
        let deferred = blocking || self.batched_send(id);
        let completion = self.reserve_send_completion(id, true, send.zerocopy && send.zc.is_none(), send.bits, deferred)?;
        let mut observed = Vec::new();
        if deferred && send.bits & crate::timestamping::TX_RECORD != 0 {
            observed.try_reserve_exact(4).map_err(|_| ENOBUFS)?;
        }
        let count = remaining.min(BYTES).min(room);
        let shared = if send.zerocopy && send.bits & crate::timestamping::TX_RECORD == 0 && self.egress.as_ref().is_some_and(|e| e.shared_enabled()) {
            let (mut i, mut off) = (send.index, send.offset);
            while i < send.sources.len() && send.sources[i].1 == off { i += 1; off = 0; }
            let (addr, len) = send.sources[i];
            crate::zerocopy::lookup(addr.checked_add(off).ok_or(EFAULT)?, count.min(len - off))?
                .filter(|p| self.ports.iter().all(|port| port.ethernet.as_ref().is_some_and(|b| b.io.zero_copy_payload_supported(p))))
        } else {
            None
        };
        let admitted = shared.as_ref().map_or(count, ntcp_io::Payload::len);
        let flags = if deferred && admitted < remaining { (send.flags | MSG_MORE) & !MSG_EOR } else { send.flags };
        let cookie = self.timestamp_cookie;
        let n = if let Some(payload) = shared {
            let s = self.sockets.get_mut(&id).unwrap();
            let pending = s.zc_reserved + usize::from(send.zc.is_none());
            s.zc_leases.try_reserve_exact(pending.saturating_sub(s.zc_leases.len())).map_err(|_| ENOBUFS)?;
            s.settle_timestamp_charge(&mut self.timestamp_total);
            let state = send.lease.get_or_insert_with(|| {
                let st = crate::zerocopy::LeaseState::new();
                if send.accepted != 0 { st.copied(); }
                st
            });
            let progress = self.endpoint.send_progress(cid).map_err(engine)?;
            let goal = batch_goal(&self.endpoint.transport_info(cid).map_err(engine)?);
            let (_, batch_start) = self.send_batch_admission(id, cid)?;
            let n = self.endpoint.write_shared(cid, state.borrow(payload), flags & MSG_MORE != 0, flags & MSG_EOR != 0, None).map_err(engine)?;
            if n != 0 { self.update_send_batch(id, cid, progress.queued_end, n, goal, batch_start, flags); }
            n
        } else {
            let n = self.with_copy(|owner, copy| {
                owner.timestamp_write_bits(id, cid, send.copy_chunk(&mut copy[..count])?, flags, send.bits)
            })?;
            if n != 0 && let Some(state) = &send.lease { state.copied(); }
            send.short = n < count;
            n
        };
        send.advance(n);
        send.cid = Some(cid);
        send.end = self.endpoint.send_progress(cid).map_err(engine)?.queued_end;
        if let Some(old) = send.cookie.take() { self.discard_timestamp(id, cid, old); }
        if self.timestamp_cookie != cookie {
            if deferred { self.defer_timestamp(id, cookie, observed); }
            send.cookie = Some(cookie);
        }
        if completion && send.zc.is_none() {
            let s = self.sockets.get_mut(&id).unwrap();
            send.zc = Some(s.zc_next);
            s.zc_next = s.zc_next.wrapping_add(1);
            s.zc_reserved += 1;
        }
        Ok(())
    }

    pub(super) fn finish_send(&mut self, id: u64, send: &mut LogicalSend, result: Result<()>) -> Result<Reply> {
        if core::mem::take(&mut send.zc_pending) && let Some(s) = self.sockets.get_mut(&id) { s.zc_reserved -= 1; }
        if let Some(cid) = send.pending_fast_open.take() { let _ = self.endpoint.set_fast_open_write_pending(cid, false); }
        if let Some(cid) = send.cid {
            let full = !send.done() && self.endpoint.send_admission_room(cid, None) == Ok(0);
            let eor = send.flags & MSG_EOR != 0;
            let res = self.endpoint.finish_send(cid, send.end, send.flags & MSG_MORE != 0, eor, full);
            // Without memory a send that was cut short, and that another one follows, ends in no record. In
            // Linux it never does: only a whole send ends one (`tcp_sendmsg_locked`).
            debug_assert!(matches!(res, Ok(()) | Err(ntcp::EndpointError::InvalidHandle | ntcp::EndpointError::Connection(ntcp::Error::NoMemory))), "{res:?}");
            if eor && let Some(s) = self.sockets.get_mut(&id) { s.send_batch = None; }
        }
        if let Some(cookie) = send.cookie.take() { self.finish_timestamp(id, cookie); }
        let lease = send.lease.take();
        if let Some(st) = &lease { st.finish(); }
        let mut leased = false;
        if let Some(next) = send.zc.take() && let Some(s) = self.sockets.get_mut(&id) {
            if let Some(state) = lease {
                s.zc_leases.push_back(crate::zerocopy::Pending { id: next, state });
                leased = true;
            } else {
                s.zc_reserved -= 1;
                if let Some(Completion::ZeroCopy(lo, hi)) = s.completions.back_mut() && extends_completion((*lo, *hi), next) {
                    *hi = next;
                } else {
                    s.push_completion(Completion::ZeroCopy(next, next));
                }
                s.readiness_generations[2] = s.readiness_generations[2].wrapping_add(1);
            }
            s.settle_timestamp_charge(&mut self.timestamp_total);
        }
        if leased { self.leased.insert(id); }
        self.touch(id);
        self.collect_zero_copy();
        if send.accepted == 0 || send.wait_handshake { result?; }
        Ok(Reply { value: send.accepted as i32, ..Reply::default() })
    }

    pub(super) fn service_send(&mut self, request: &mut Request, wait: bool) -> bool {
        let mut send = request.send.take().unwrap();
        let blocking = wait && send.flags & MSG_DONTWAIT == 0 && self.sockets.get(&request.id).is_some_and(|s| s.flags & SOCK_NONBLOCK == 0);
        let expired = request.deadline.is_some_and(|d| self.monotonic_now() >= d);
        let result = if expired {
            Err(EAGAIN)
        } else {
            match self.clock().and_then(|now| {
                self.endpoint.advance_clock(now).map_err(engine)?;
                self.collect_paths()
            }) {
                Ok(()) => self.send_step(request.id, &mut send, blocking),
                Err(e) => Err(e),
            }
        };
        let continuing = !blocking && !expired && !send.done() && !send.short && send.cid.is_some() && !send.wait_handshake
            && result.is_ok() && (self.batched_send(request.id) || send.lease.is_some()) && send.batch_turns < BUDGET;
        if (blocking || continuing) && !expired && !send.done() && (result.is_ok() || matches!(result, Err(EAGAIN))) {
            if let Some(s) = self.sockets.get(&request.id) && let Handle::Connection(cid) = s.handle {
                if send.short || self.socket_send_room(request.id, cid).unwrap_or(0) == 0 || matches!(result, Err(EAGAIN)) {
                    let more = !self.batched_send(request.id) || send.flags & MSG_MORE != 0;
                    let _ = self.endpoint.finish_send(cid, send.end, more, false, true);
                }
            }
            if continuing { send.batch_turns += 1; }
            let _ = self.refresh_readiness(request.id);
            self.touch(request.id);
            if send.accepted != 0 && !send.wait_handshake && let Some(waiter) = &request.waiter { waiter.partial(); }
            request.send = Some(send);
            return false;
        }
        let result = self.finish_send(request.id, &mut send, result);
        let _ = self.refresh_readiness(request.id);
        self.touch(request.id);
        let _ = request.reply.send(result);
        true
    }

    pub(super) fn send_once(&mut self, id: u64, sources: Vec<(usize, usize)>, flags: i32, stamp: Option<u32>, destination: Option<SocketAddr>) -> Result<Reply> {
        let mut send = LogicalSend::new(self, id, sources, flags, stamp, destination)?;
        let result = self.send_step(id, &mut send, false);
        self.finish_send(id, &mut send, result)
    }

    pub(super) fn transfer_once(&mut self, id: u64, source: i32, staging: [i32; 2], offset: Option<usize>, count: usize, flags: i32) -> Result<i32> {
        if self.sockets.get(&id).ok_or(EBADF)?.deferred_peer.is_some() { return Err(EOPNOTSUPP); }
        if count == 0 {
            return match offset {
                Some(off) => raw(unsafe { syscall(SYS_sendfile, staging[1], source, off as *mut off_t, 0) }).map(|n| n as i32),
                None => Ok(0),
            };
        }
        let cid = self.send_state(id, 0)?;
        let bits = self.sockets[&id].timestamps.options.flags;
        self.reserve_send_completion(id, true, false, bits, false)?;
        let mut source_error = None;
        let cap = self.tx_chunk_size.map_or(BYTES, |s| s.min(BYTES));
        let transferred = self.with_copy(|owner, copy| owner.timestamp_write_from(id, cid, count.min(cap).min(max_rw_count()), flags, bits, |room| {
            let bytes = &mut copy[..room];
            let res = raw(unsafe {
                match offset {
                    Some(off) => syscall(SYS_sendfile, staging[1], source, off as *mut off_t, bytes.len()),
                    None => syscall(SYS_splice, source, ptr::null_mut::<loff_t>(), staging[1], ptr::null_mut::<loff_t>(), bytes.len(), SPLICE_F_NONBLOCK),
                }
            });
            let mut avail = 0i32;
            raw(unsafe { syscall(SYS_ioctl, staging[0], FIONREAD, &mut avail) })?;
            if avail == 0 {
                source_error = res.as_ref().err().copied();
                res?;
                return Ok(&bytes[..0]);
            }
            source_error = res.err();
            let n = raw(unsafe { syscall(SYS_read, staging[0], bytes.as_mut_ptr(), avail as usize) })?;
            assert_eq!(n, avail as i64);
            Ok(&bytes[..n as usize])
        }));
        if source_error == Some(EAGAIN) { return Ok(-EAGAIN); }
        let n = transferred?;
        let end = self.endpoint.send_progress(cid).map_err(engine)?.queued_end;
        self.endpoint.finish_send(cid, end, flags & MSG_MORE != 0, false, false).map_err(engine)?;
        self.refresh_readiness(id)?;
        source_error.map_or(Ok(n as i32), Err)
    }
}
