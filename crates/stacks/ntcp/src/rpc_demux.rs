//! Frozen contract for the 4-way 64-byte-aligned SIMD RPC demux table.
//!
//! Replaces `TupleTable::hints` (eliminating its `u16` truncation above 32,768
//! connections and SipHash fallback) when hardware `rte_flow` MARK is absent.

use alloc::vec::Vec;

use crate::rpc_fast::RpcDemuxKey;

/// Sentinel slot value for an unoccupied lane in [`RpcDemuxBucket`].
pub const RPC_DEMUX_EMPTY: u32 = u32::MAX;

/// One 64-byte cache-line-aligned 4-way associative bucket.
///
/// Each lane stores a packed 8-byte `(peer_ipv4_be, wire_ports)` key, a 4-byte
/// `u32` connection slot index (`RPC_DEMUX_EMPTY` when unoccupied), and a
/// 4-byte hash tag for fast filtering / linear-probe chaining.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct RpcDemuxBucket {
    pub keys: [u64; 4],
    pub slots: [u32; 4],
    pub hashes: [u32; 4],
}

impl Default for RpcDemuxBucket {
    fn default() -> Self {
        Self {
            keys: [0; 4],
            slots: [RPC_DEMUX_EMPTY; 4],
            hashes: [0; 4],
        }
    }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<RpcDemuxBucket>() == 64);
    assert!(align_of::<RpcDemuxBucket>() == 64);
    assert!(offset_of!(RpcDemuxBucket, keys) == 0);
    assert!(offset_of!(RpcDemuxBucket, slots) == 32);
    assert!(offset_of!(RpcDemuxBucket, hashes) == 48);
};

/// 4-way SIMD-probeable hash table mapping `(peer_ipv4_be, wire_ports)` to
/// `HotRpcConn` slot index.
///
/// Contract shell only; `impl-tcp` implements SIMD lookup, backward-shift /
/// linear probing, and insertion/removal.
#[derive(Debug, Default)]
pub struct RpcDemuxTable {
    buckets: Vec<RpcDemuxBucket>,
    mask: usize,
}

impl RpcDemuxTable {
    pub fn new(min_entries: usize) -> Self {
        if min_entries == 0 {
            return Self::default();
        }
        let bucket_count = min_entries.div_ceil(4).next_power_of_two();
        let mut buckets = Vec::with_capacity(bucket_count);
        buckets.resize(bucket_count, RpcDemuxBucket::default());
        Self {
            buckets,
            mask: bucket_count - 1,
        }
    }

    #[inline]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    #[inline]
    pub fn mask(&self) -> usize {
        self.mask
    }

    #[inline]
    pub fn lookup(&self, _hash: u32, _key: RpcDemuxKey) -> Option<u32> {
        None
    }

    #[inline]
    pub fn insert(&mut self, _hash: u32, _key: RpcDemuxKey, _slot: u32) -> bool {
        false
    }

    #[inline]
    pub fn remove(&mut self, _hash: u32, _key: RpcDemuxKey) -> bool {
        false
    }
}
