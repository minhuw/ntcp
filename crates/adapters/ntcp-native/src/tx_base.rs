use crate::{ConnId, Error, Network, Result, SendProgress};
use ntcp_io::PacketIo;

/// A connection's identity in the TX acceptance recording and its send cursors in the same
/// owner turn. See [`Network::tx_base`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxBase {
    /// The TCP endpoint's connection slot.
    pub core_index: u32,
    /// Reuse generation of that core slot.
    pub core_generation: u64,
    /// Next accepted packet position on this queue. Each control packet and TSO aggregate
    /// counts once. Staging alone does not advance it.
    pub position: u64,
    /// [`Network::send_progress`] including pending fast-path bytes. `queued_end` measures
    /// application bytes admitted to the stream. It cannot prove driver acceptance.
    pub progress: SendProgress,
}

impl<P: PacketIo> Network<P> {
    /// Read the recording position and connection state without driving or flushing the queue.
    /// Returns `Ok(None)` for a valid connection if recording is unsupported or inactive.
    ///
    /// Require `Some` on the owning thread before the first application write, including warmup.
    /// Keep the owner and queue stable. From this position bind `(core_index, core_generation)`
    /// in this queue's recording to `(id.instance(), id.slot(), id.generation())`. The two slot
    /// spaces are independent. Bind each new connection afresh and retain old bindings through
    /// the full drain, even across slot reuse.
    ///
    /// Track accepted byte ranges from the stream origin, preserving holes across warmup.
    /// Reject a recording if `queued_end` moves backwards, for example after a TCP FLUSH.
    pub fn tx_base(&self, id: ConnId) -> Result<Option<TxBase>> {
        let core = self.conn(id)?.core;
        let progress = self.send_progress(id)?;
        let Some(position) = self.io.tx_acceptance_position() else { return Ok(None) };
        Ok(Some(TxBase {
            core_index: u32::try_from(core.index()).map_err(|_| Error::Capacity)?,
            core_generation: core.generation(),
            position,
            progress,
        }))
    }
}

#[cfg(test)]
#[path = "tx_base_tests.rs"]
mod tests;
