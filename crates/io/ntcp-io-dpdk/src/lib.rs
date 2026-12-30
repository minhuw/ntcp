//! Caller-driven native DPDK packet I/O.
//!
//! EAL device contract: [`Eal::init`] refuses arguments that would let EAL
//! probe PCI devices implicitly. They must name each device with an
//! allow-list entry (`-a <pci>`, `-a<pci>`, `-a=<pci>`, `--allow <pci>`,
//! `--allow=<pci>`) or exclude PCI with `--no-pci` (virtual devices only).
//! Without either, DPDK probes every supported PCI device, and on bifurcated
//! mlx5 that takes all traffic of every ConnectX port from the kernel, the
//! management (SSH) port included.
//!
//! Hugepage memory: `Port::start` creates one mbuf pool per queue,
//! `PortConfig::mbufs_per_queue` mbufs (default 16383) of 2368 octets each
//! with the default 2048-octet data room, plus 1.06 MB of per-lcore caches
//! and ring. On 2 MiB pages that is 40.01 MB a queue (10.80 MB at 4095
//! mbufs), 160.0 MB for a port of 4 queues; EAL must be given that much
//! hugepage memory on the device's NUMA socket (`-m`/`--socket-mem`, or the
//! hugepages reserved) besides its own.
//!
//! Transmit chunks come out of EAL's memory as well, 64 KiB each: what a
//! Network writes lies in them until the peer acknowledges it. They count
//! against `tcp.max_buffer_bytes` whole, whatever lies in them, until the
//! device has given them back. A Network keeps up to 64 empty ones for reuse,
//! 4 MiB, which count from the start. They come from the NUMA socket that the
//! Network's thread is pinned to, not the device's, and from the others once that one has none
//! left. EAL adds hugepages as they are needed, so `-m` and `--socket-mem`
//! alone don't cap them. A `--socket-limit` for every socket does, or `-m`
//! together with `--legacy-mem` or `--no-huge`, and so do the hugepages
//! reserved. While EAL has no memory left, writes with room in the budget
//! go to the ordinary heap and are copied into mbufs when sent. If the device
//! fails the check for zero copy (`HostedQueue::zero_copy_error`), all chunks
//! come from the ordinary heap.
//!
//! Received frames: `Dpdk::receive_frame` hands the mbuf itself over (one
//! segment of the queue's own pool), released back to the pool from any
//! thread when the frame drops, also after the adapter and its queue have
//! gone (the pool is kept while any mbuf is out). `HostedQueue` reports
//! the frame budget a Network holds them within (`PortConfig::
//! mbufs_per_queue`).

pub use ntcp_io::{
    CalibrationError, ClockCalibration, ClockFit, MAX_CALIBRATION_WINDOW, bracketed_reading,
};
#[cfg(any(feature = "native", test))]
mod eal_args;
#[cfg(feature = "native")]
mod host;
#[cfg(feature = "native")]
pub use host::{Eal, Flow, HostedQueue, Port, PortConfig, QueueHandle, Rss, RssAlgorithm};
#[cfg(feature = "arrival-log")]
pub use host::read_clock;
#[cfg(feature = "native")]
mod native;
#[cfg(feature = "native")]
pub use native::{
    DEFAULT_TX_COPYBREAK, Dpdk, DpdkBuffer, MAX_PACKET_LEN, RxTimestampStatus, TxCopied,
    TxCopyRefusals, TxQueueStats,
};

#[cfg(feature = "tx-acceptance")]
pub use native::tx_acceptance::{TxAcceptanceBatch, TxAcceptanceReader, TxAcceptanceSeal, TxAcceptedData};

/// Compiled-in C compiler predefined macros captured when `src/shim.c` was
/// compiled, or `None` when this crate was built without the `native` feature
/// (in which case `shim.c` is neither compiled nor linked).
///
/// Cold-only startup diagnostic with zero hot-path cost: under `native`, the C
/// shim returns a pointer to a compile-time `static const char[]` in `.rodata`
/// populated directly from the C compiler's actual predefined macros (not
/// requested build flags).
///
/// Format: single-line, ASCII, space-separated `key=value` tokens with no
/// whitespace inside any key or value, in fixed order:
/// `optimized=<__OPTIMIZE__|0> opt_size=<__OPTIMIZE_SIZE__|0> no_inline=<__NO_INLINE__|0> sse4_2=<__SSE4_2__|0> avx2=<__AVX2__|0> avx512f=<__AVX512F__|0> avx512bw=<__AVX512BW__|0> avx512vl=<__AVX512VL__|0> bmi2=<__BMI2__|0> cc=<gcc|clang|unknown> cc_ver=<major.minor.patch|unknown>`
///
/// Note: GCC/Clang define `__OPTIMIZE__` as `1` for any optimization level
/// (`-O1`, `-O2`, `-O3`) and leave it undefined at `-O0` (reported as `0`),
/// so `optimized=1` reports that optimization was enabled across `-O1/-O2/-O3`
/// without implying `-O1`, while the ISA tokens (`sse4_2`, `avx2`, `avx512f`,
/// `avx512bw`, `avx512vl`, `bmi2`) prove compiled-in target features.
pub fn shim_build_info() -> Option<&'static str> {
    #[cfg(feature = "native")]
    {
        Some(native::shim_build_info())
    }
    #[cfg(not(feature = "native"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::shim_build_info;

    #[cfg(feature = "native")]
    #[test]
    fn shim_build_info_reports_compiled_macros() {
        let info = shim_build_info().expect("native build must expose shim_build_info");
        assert_eq!(
            info.as_ptr(),
            shim_build_info().unwrap().as_ptr(),
            "shim_build_info must return the same static .rodata pointer"
        );
        eprintln!("ntcp_io_dpdk::shim_build_info() = {info}");
        assert!(!info.is_empty());
        assert!(info.is_ascii());
        assert!(!info.contains('\n'));

        let expected_keys = [
            "optimized",
            "opt_size",
            "no_inline",
            "sse4_2",
            "avx2",
            "avx512f",
            "avx512bw",
            "avx512vl",
            "bmi2",
            "cc",
            "cc_ver",
        ];
        let pairs: Vec<(&str, &str)> = info
            .split(' ')
            .map(|token| {
                token
                    .split_once('=')
                    .unwrap_or_else(|| panic!("malformed shim_build_info token: {token:?}"))
            })
            .collect();
        let keys: Vec<&str> = pairs.iter().map(|&(k, _)| k).collect();
        assert_eq!(keys, expected_keys, "unexpected key order in {info:?}");

        for &(key, val) in &pairs[..9] {
            assert!(
                !val.is_empty() && val.parse::<u32>().is_ok(),
                "macro flag {key} must be an unsigned integer, got {val:?} in {info:?}"
            );
        }
        let cc = pairs[9].1;
        let cc_ver = pairs[10].1;
        assert!(
            matches!(cc, "gcc" | "clang" | "unknown"),
            "unexpected cc={cc:?} in {info:?}"
        );
        assert!(!cc_ver.is_empty(), "cc_ver must be non-empty in {info:?}");
        if matches!(cc, "gcc" | "clang") {
            let parts: Vec<&str> = cc_ver.split('.').collect();
            assert_eq!(
                parts.len(),
                3,
                "cc_ver must be major.minor.patch, got {cc_ver:?}"
            );
            for part in parts {
                assert!(
                    part.parse::<u32>().is_ok(),
                    "non-numeric version component {part:?} in {cc_ver:?}"
                );
            }
        }
    }

    #[cfg(not(feature = "native"))]
    #[test]
    fn shim_build_info_is_none_without_native() {
        assert_eq!(shim_build_info(), None);
    }
}
