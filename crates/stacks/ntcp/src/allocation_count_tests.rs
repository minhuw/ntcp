// What a call allocates, for this crate's tests. The allocator itself is in a file of its own, because a test of
// ntcp-native uses it, too.
#[path = "allocation_tests.rs"]
mod allocator;
pub(crate) use allocator::fail_after;
use allocator::{COUNTING, PEAK};

// Runs `call` with this thread's allocations counted into `live`: the net
// bytes allocated by everything `call` does, frees of memory allocated
// earlier included.
pub(crate) fn counting<T>(live: &mut isize, call: impl FnOnce() -> T) -> T {
    COUNTING.with(|count| count.set(Some(*live)));
    let result = call();
    *live = COUNTING.with(|count| count.take()).unwrap();
    result
}

// Runs `call`, and tells how far this thread's allocations rose above where they were before.
pub(crate) fn peak<T>(call: impl FnOnce() -> T) -> (T, usize) {
    PEAK.set(0);
    let result = counting(&mut 0, call);
    (result, PEAK.get() as usize)
}
