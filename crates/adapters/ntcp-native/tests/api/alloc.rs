//! The allocator of all these tests. What it counts, it counts for each thread: in one process other tests run beside.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

thread_local! {
    /// The largest block since it was last set to 0.
    pub static LARGEST: Cell<usize> = const { Cell::new(0) };
    /// How many blocks were as large as a chunk for data.
    pub static CHUNKS: Cell<usize> = const { Cell::new(0) };
    /// While it is set, the octets in blocks as large as a segment, whatever becomes of them. The smaller blocks are
    /// lists and ACKs.
    pub static TAKEN: Cell<Option<usize>> = const { Cell::new(None) };
    /// Octets that the thread has in blocks of alignment 1: buffers for data.
    pub static KEPT: Cell<isize> = const { Cell::new(0) };
    /// There is no memory for blocks from this size on.
    pub static REFUSED: Cell<usize> = const { Cell::new(usize::MAX) };
}
const CHUNK: usize = 16 * 1024;
const SEGMENT: usize = 1_000;

fn allocated(size: usize) {
    LARGEST.set(LARGEST.get().max(size));
    if size >= CHUNK { CHUNKS.set(CHUNKS.get() + 1); }
    if size >= SEGMENT { TAKEN.set(TAKEN.get().map(|n| n + size)); }
}
fn keep(layout: Layout, change: isize) {
    if layout.align() == 1 { KEPT.set(KEPT.get() + change); }
}

struct Counted;
#[global_allocator]
static ALLOCATOR: Counted = Counted;
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        allocated(layout.size());
        if layout.size() >= REFUSED.get() { return std::ptr::null_mut(); }
        keep(layout, layout.size() as isize);
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        allocated(layout.size());
        keep(layout, layout.size() as isize);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        allocated(size);
        keep(layout, size as isize - layout.size() as isize);
        unsafe { System.realloc(ptr, layout, size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        keep(layout, -(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }
}
