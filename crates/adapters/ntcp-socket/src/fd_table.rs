// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
// Lock-free, async-signal-safe doubling segment table indexed by fd number.
use crate::Result;
use libc::{EBADF, EMFILE, ENOMEM, RLIMIT_NOFILE, SYS_getrlimit, rlim_t, rlimit, syscall};
use std::{
    alloc::{Layout, alloc_zeroed, dealloc},
    ptr,
    sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering},
};

const BASE: usize = 64;
const SEGMENTS: usize = (i32::MAX as usize / BASE).ilog2() as usize + 2;

pub(crate) struct FdTable {
    segments: [AtomicPtr<AtomicU32>; SEGMENTS],
    live: [AtomicUsize; SEGMENTS],
}

fn locate(fd: usize) -> (usize, usize, usize) {
    let block = fd / BASE;
    if block == 0 {
        return (0, fd, BASE);
    }
    let k = block.ilog2() as usize + 1;
    let start = BASE << (k - 1);
    (k, fd - start, start)
}

fn start(segment: usize) -> usize {
    if segment == 0 { 0 } else { BASE << (segment - 1) }
}

fn nofile_limit() -> Result<rlim_t> {
    let mut limit: rlimit = unsafe { std::mem::zeroed() };
    if unsafe { syscall(SYS_getrlimit, RLIMIT_NOFILE, &mut limit) } < 0 {
        return Err(crate::errno());
    }
    Ok(limit.rlim_cur)
}

impl FdTable {
    pub(crate) const fn new() -> Self {
        Self {
            segments: [const { AtomicPtr::new(ptr::null_mut()) }; SEGMENTS],
            live: [const { AtomicUsize::new(0) }; SEGMENTS],
        }
    }
    fn entry(&self, fd: usize) -> Option<&AtomicU32> {
        let (segment, offset, _) = locate(fd);
        let base = self.segments[segment].load(Ordering::Acquire);
        (!base.is_null()).then(|| unsafe { &*base.add(offset) })
    }
    pub(crate) fn contains(&self, fd: i32) -> bool {
        fd >= 0 && self.entry(fd as usize).is_some_and(|e| e.load(Ordering::Acquire) != 0)
    }
    pub(crate) fn any(&self) -> bool {
        self.live.iter().any(|n| n.load(Ordering::Acquire) != 0)
    }
    pub(crate) fn find_below<T>(&self, n: i32, mut f: impl FnMut(i32) -> Option<T>) -> Option<T> {
        let n = n.max(0) as usize;
        for segment in 0..SEGMENTS {
            let first = start(segment);
            if first >= n { break; }
            if self.live[segment].load(Ordering::Acquire) == 0 { continue; }
            for fd in first..n.min(first + locate(first).2) {
                if self.contains(fd as i32) && let Some(found) = f(fd as i32) {
                    return Some(found);
                }
            }
        }
        None
    }
    pub(crate) fn reserve(&self, fd: i32) -> Result<usize> {
        if fd >= 0 && self.entry(fd as usize).is_some() {
            return self.reserve_within(fd, rlim_t::MAX);
        }
        self.reserve_within(fd, nofile_limit()?)
    }
    fn grow_within(&self, fd: i32, limit: rlim_t) -> Result<()> {
        if fd < 0 { return Err(EBADF); }
        let (segment, _, len) = locate(fd as usize);
        if !self.segments[segment].load(Ordering::Acquire).is_null() { return Ok(()); }
        if fd as rlim_t >= limit { return Err(EMFILE); }
        let layout = Layout::array::<AtomicU32>(len).map_err(|_| ENOMEM)?;
        let fresh = unsafe { alloc_zeroed(layout) }.cast::<AtomicU32>();
        if fresh.is_null() { return Err(ENOMEM); }
        if self.segments[segment].compare_exchange(ptr::null_mut(), fresh, Ordering::AcqRel, Ordering::Acquire).is_err() {
            unsafe { dealloc(fresh.cast(), layout) };
        }
        Ok(())
    }
    fn reserve_within(&self, fd: i32, limit: rlim_t) -> Result<usize> {
        self.grow_within(fd, limit)?;
        let fd = fd as usize;
        self.live[locate(fd).0].fetch_add(1, Ordering::AcqRel);
        self.entry(fd).unwrap().fetch_add(1, Ordering::AcqRel);
        Ok(fd)
    }
    /// As a set: `insert` and `remove` may be repeated.
    pub(crate) fn insert(&self, fd: i32) -> Result<()> {
        if fd < 0 || self.entry(fd as usize).is_none() { self.grow_within(fd, nofile_limit()?)?; }
        if self.entry(fd as usize).unwrap().swap(1, Ordering::AcqRel) == 0 { self.live[locate(fd as usize).0].fetch_add(1, Ordering::AcqRel); }
        Ok(())
    }
    pub(crate) fn remove(&self, fd: i32) {
        if fd >= 0 && self.entry(fd as usize).is_some_and(|e| e.swap(0, Ordering::AcqRel) != 0) {
            self.live[locate(fd as usize).0].fetch_sub(1, Ordering::AcqRel);
        }
    }
    pub(crate) fn release(&self, fd: usize) {
        let claims = self.entry(fd).expect("released fd was never reserved").fetch_sub(1, Ordering::AcqRel);
        assert_ne!(claims, 0, "released fd {fd} has no claim");
        self.live[locate(fd).0].fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for FdTable {
    fn drop(&mut self) {
        for (segment, base) in self.segments.iter_mut().enumerate() {
            let base = *base.get_mut();
            if !base.is_null() {
                unsafe { dealloc(base.cast(), Layout::array::<AtomicU32>(locate(start(segment)).2).unwrap()) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn locate_claims_limits_and_concurrent_growth() {
        let mut expected = 0;
        for seg in 0..SEGMENTS {
            let (k, off, len) = locate(start(seg));
            assert_eq!((k, off, start(seg), locate(start(seg) + len - 1)), (seg, 0, expected, (seg, len - 1, len)));
            expected = start(seg) + len;
            assert_eq!(expected, BASE << seg);
        }
        assert!(expected > i32::MAX as usize && locate(i32::MAX as usize).0 == SEGMENTS - 1);

        let t = FdTable::new();
        let fds = [0, 63, 64, 511, 512, 513, 4095, 65_536, 1 << 20];
        for fd in fds {
            assert!(!t.contains(fd) && t.reserve_within(fd, rlim_t::MAX) == Ok(fd as usize) && t.contains(fd) && !t.contains(fd + 1));
        }
        t.reserve_within(513, rlim_t::MAX).unwrap();
        t.release(513);
        assert!(t.contains(513) && t.find_below(4096, |f| (f > 512).then_some(f)) == Some(513) && t.find_below(4095, |f| (f > 513).then_some(f)).is_none());
        for fd in fds { t.release(fd as usize); assert!(!t.contains(fd)); }
        assert!(!t.any() && !t.contains(-1) && t.reserve_within(-1, rlim_t::MAX) == Err(EBADF));

        let t = FdTable::new();
        assert_eq!((t.reserve_within(1000, 1000), t.reserve_within(999, 1000), t.reserve_within(1000, 1000), t.reserve_within(1024, 1000)), (Err(EMFILE), Ok(999), Ok(1000), Err(EMFILE)));
        let set = FdTable::new();
        for _ in 0..2 { set.insert(3).unwrap(); set.insert(70).unwrap(); set.insert(3).unwrap(); assert!(set.contains(3) && set.contains(70)); set.remove(3); set.remove(3); set.remove(70); set.remove(-1); assert!(!set.any() && !set.contains(3)); }
        assert_eq!(set.insert(-1), Err(EBADF));
        let fresh = FdTable::new();
        let limit = nofile_limit().unwrap();
        if limit < i32::MAX as rlim_t { assert_eq!(fresh.reserve(limit as i32), Err(EMFILE)); }
        assert_eq!(fresh.reserve(1), Ok(1));

        const THREADS: usize = 8;
        const TOP: i32 = 1 << 15;
        let table = Arc::new(FdTable::new());
        let start_b = Arc::new(Barrier::new(THREADS));
        let workers: Vec<_> = (0..THREADS).map(|tid| {
            let (table, start_b) = (table.clone(), start_b.clone());
            std::thread::spawn(move || {
                start_b.wait();
                let mine: Vec<i32> = (0..TOP).rev().filter(|f| *f as usize % THREADS == tid).collect();
                for &fd in &mine { table.reserve_within(fd, rlim_t::MAX).unwrap(); assert!(table.contains(fd)); }
                for &fd in &mine { table.release(fd as usize); }
                mine.len()
            })
        }).collect();
        assert_eq!(workers.into_iter().map(|w| w.join().unwrap()).sum::<usize>(), TOP as usize);
        assert!(!table.any());
        let first: Vec<_> = table.segments.iter().map(|s| s.load(Ordering::Acquire)).collect();
        table.reserve_within(TOP - 1, rlim_t::MAX).unwrap();
        let again: Vec<_> = table.segments.iter().map(|s| s.load(Ordering::Acquire)).collect();
        assert_eq!(first, again);
    }
}
