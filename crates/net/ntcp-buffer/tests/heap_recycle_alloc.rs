use ntcp_buffer::{HeapChunkSource, TxChunk, TxChunkSource};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

struct CountingAlloc;

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: delegates directly to `System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: delegates directly to `System`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: delegates directly to `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: delegates directly to `System`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[test]
fn heap_chunk_source_steady_state_zero_allocs() {
    const CHUNK_SIZE: usize = HeapChunkSource::DEFAULT_CHUNK_SIZE;
    const CHUNKS_PER_CYCLE: usize = 4; // 64 KiB
    const STEADY_CYCLES: usize = 200;

    // Lazy recycler: constructing a `HeapChunkSource` must do 0 allocations.
    ALLOC_CALLS.store(0, Ordering::SeqCst);
    COUNTING.store(true, Ordering::SeqCst);
    let mut source = HeapChunkSource::default();
    COUNTING.store(false, Ordering::SeqCst);
    assert_eq!(
        ALLOC_CALLS.load(Ordering::SeqCst),
        0,
        "HeapChunkSource::default() must not allocate"
    );

    let payload = [0x5Au8; CHUNK_SIZE];

    // Warm up 4 chunks (64 KiB) so the LIFO recycler holds 4 cached chunks,
    // confirming the allocator hook actively observes warmup allocations.
    ALLOC_CALLS.store(0, Ordering::SeqCst);
    COUNTING.store(true, Ordering::SeqCst);
    let mut warm: [Option<TxChunk>; CHUNKS_PER_CYCLE] = [None, None, None, None];
    for slot in &mut warm {
        let mut chunk = source.allocate().expect("warmup chunk");
        assert_eq!(chunk.append(&payload), CHUNK_SIZE);
        *slot = Some(chunk);
    }
    for slot in &mut warm {
        *slot = None;
    }
    COUNTING.store(false, Ordering::SeqCst);
    let warmup_allocs = ALLOC_CALLS.load(Ordering::SeqCst);
    assert!(
        warmup_allocs >= CHUNKS_PER_CYCLE,
        "expected warmup to allocate at least {CHUNKS_PER_CYCLE} chunks, got {warmup_allocs}"
    );

    // Measure 200 consecutive 64 KiB (4 x 16 KiB) steady-state cycles.
    ALLOC_CALLS.store(0, Ordering::SeqCst);
    COUNTING.store(true, Ordering::SeqCst);
    for _ in 0..STEADY_CYCLES {
        for slot in &mut warm {
            let mut chunk = source.allocate().expect("recycled chunk");
            assert_eq!(chunk.len(), 0);
            assert_eq!(chunk.capacity(), CHUNK_SIZE);
            assert_eq!(chunk.append(&payload), CHUNK_SIZE);
            *slot = Some(chunk);
        }
        for slot in &mut warm {
            *slot = None;
        }
    }
    COUNTING.store(false, Ordering::SeqCst);

    let steady_allocs = ALLOC_CALLS.load(Ordering::SeqCst);
    assert_eq!(
        steady_allocs, 0,
        "expected 0 global allocations across {STEADY_CYCLES} x 64 KiB steady-state cycles, got {steady_allocs}"
    );
}
