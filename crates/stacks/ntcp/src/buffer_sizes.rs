// A direction's buffer sizes, Linux's tcp_wmem/tcp_rmem triple, and an
// endpoint's buffer configuration as the three sysctls print it.
use crate::{
    BufferMemory, EndpointConfig, Error,
    buffer::{ENTRY_SPLIT_SPARE, SendBuffer},
    connection::LEDGER_INITIAL_SEGMENTS,
    rack::{Rack, SPARE, SplitBound},
    rx_queue::RX_ENTRY_TRUESIZE,
    sack::Scoreboard,
    tx_pool::TxPool,
};
use alloc::boxed::Box;
use core::fmt;

/// One direction's buffer sizes in bytes, Linux's tcp_wmem or tcp_rmem
/// triple: `min` is the floor memory pressure leaves (tcp_wmem[0]), `initial`
/// the size a connection opens with (tcp_wmem[1]) and `max` the ceiling
/// autotuning grows to (tcp_wmem[2]). A direction is tuned when `max`
/// exceeds `initial`. Displays as `"min initial max"`, as the sysctl prints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BufferSizes {
    pub min: usize,
    pub initial: usize,
    pub max: usize,
}

impl BufferSizes {
    // 1 ≤ min ≤ initial ≤ max ≤ `limit`.
    pub(crate) fn validate(self, limit: usize) -> Result<(), Error> {
        if self.min == 0 || self.min > self.initial || self.initial > self.max || self.max > limit {
            return Err(Error::InvalidArgument);
        }
        Ok(())
    }
}

impl fmt::Display for BufferSizes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.min, self.initial, self.max)
    }
}

/// An endpoint's buffer configuration (`EndpointConfig::buffers`): the send
/// and receive sizes and the memory thresholds, Linux's tcp_wmem, tcp_rmem
/// and tcp_mem. Displays as `"wmem=… rmem=… mem=…"`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Buffers {
    pub send: BufferSizes,
    pub receive: BufferSizes,
    pub memory: BufferMemory,
}

impl fmt::Display for Buffers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wmem={} rmem={} mem={}",
            self.send, self.receive, self.memory
        )
    }
}

impl EndpointConfig {
    /// What `connections` connections are charged for full buffers of `send` and `receive` octets, beyond
    /// what each costs before it holds data (`connection_charge`). The peers send full segments, each in a
    /// frame that counts as `frame` octets. Writes are whole chunks long, those of `source`, and start
    /// anywhere in one.
    pub fn full_buffers_charge(
        &self,
        connections: usize,
        send: usize,
        receive: usize,
        frame: usize,
        source: Box<dyn ntcp_buffer::TxChunkSource>,
    ) -> Option<usize> {
        let options = if self.connection.timestamps { 12 } else { 0 };
        let segment = usize::from(self.connection.mss).saturating_sub(options).max(1);
        // As `Connection::receive_limit`: twice the window until a full-size segment has been measured, from
        // then on the window times that segment's ratio.
        let measured = receive.checked_mul(frame.max(segment).checked_add(RX_ENTRY_TRUESIZE)?)?.div_ceil(segment);
        let received = receive.checked_mul(2)?.max(measured);
        // All connections fill the same tail, so a write of one chunk can lie in two. A slow connection keeps
        // both after the others' data in them is gone, and also the chunk that its oldest data has partly left.
        let pool = TxPool::new(source);
        let chunk = pool.chunk_size();
        let sent = send.checked_mul(2)?.checked_add(chunk)?.checked_mul(connections)?.checked_add(chunk)?;
        // Lists grow to twice what is needed, up to a power of two (`Connection::ledger_growth`). A write can
        // end in a short segment.
        let writes = send.checked_div(chunk)?.checked_add(2)?;
        let segments = send.div_ceil(segment).checked_add(writes)?.max(LEDGER_INITIAL_SEGMENTS);
        let places = segments.checked_mul(2)?.checked_add(SPARE)?.checked_next_power_of_two()?;
        let places = places.min(SplitBound::entries(send).saturating_add(SPARE));
        let pieces = writes.checked_mul(2)?;
        let entries = pieces.checked_add(ENTRY_SPLIT_SPARE)?.checked_mul(2)?.checked_next_power_of_two()?;
        let lists = Rack::storage_bytes(places)?
            .checked_add(Scoreboard::allocation_bytes(places)?)?
            .checked_add(SendBuffer::entry_bytes(entries)?)?;
        received
            .checked_add(lists)?
            .checked_mul(connections)?
            .checked_add(pool.growth_bytes(sent))
    }
}
