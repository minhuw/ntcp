use super::{ConnectionId, Endpoint, Instant};

impl Endpoint {
    /// Run a scalar stream operation across an adapter's exclusive borrow.
    /// Kept as a zero-overhead inline pass-through for adapter compatibility;
    /// socket deadlines publish directly into the O(1) lazy-rearm `SocketWheel`.
    #[doc(hidden)]
    #[inline(always)]
    pub fn with_stream_turn<T, R>(
        context: &mut T,
        _endpoint: impl Fn(&mut T) -> &mut Endpoint,
        operation: impl FnOnce(&mut T) -> R,
    ) -> R {
        operation(context)
    }

    #[inline(always)]
    pub(super) fn with_owner_turn<R>(
        &mut self,
        id: ConnectionId,
        operation: impl FnOnce(&mut Self, bool) -> R,
    ) -> R {
        self.rpc_ensure_cold_slot(id.slot);
        operation(self, true)
    }

    #[inline(always)]
    pub(super) fn first_connection_deadline(&self) -> Option<(Instant, usize)> {
        self.deadlines.first()
    }
}
