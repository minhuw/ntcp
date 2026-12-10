//! Pure-Rust Intel IAVF RX/TX descriptor rings, borrowed `RxFrame` buffer
//! pools, multi-segment `EOP=0` reassembly, and pre-mapped TX bounce/chunk
//! slabs.
//!
//! Populated in Wave 1B by `iavf-ring`.
