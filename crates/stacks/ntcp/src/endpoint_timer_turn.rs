use super::{ConnectionId, Endpoint, Instant, Slot, SocketTimers};

// One slot may be changing under an exclusive endpoint or adapter call. All
// other slots stay indexed, including writers woken by this slot's charge.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TimerTurn {
    Outside,
    Open,
    Owner(ConnectionId),
}

impl TimerTurn {
    // The final refresh already borrows the slot after settling its charge.
    // Use that borrow for publication. A nested refresh of the same owner
    // can still be followed by more work in the enclosing turn.
    #[inline]
    pub(super) fn refresh(
        &mut self,
        timers: &SocketTimers,
        index: usize,
        slot: &Slot,
        reserved: bool,
        finish: bool,
    ) {
        if *self
            == Self::Owner(ConnectionId {
                slot: index,
                generation: slot.generation,
            })
        {
            if !finish {
                return;
            }
            *self = Self::Open;
        }
        timers.set(index, if reserved { None } else { slot.deadline() });
    }
}

struct Scope<'a, T, E: Fn(&mut T) -> &mut Endpoint> {
    context: &'a mut T,
    endpoint: E,
    previous: TimerTurn,
}

impl<T, E: Fn(&mut T) -> &mut Endpoint> Drop for Scope<'_, T, E> {
    #[inline]
    fn drop(&mut self) {
        let endpoint = (self.endpoint)(self.context);
        endpoint.publish_timer_turn();
        endpoint.timer_turn = self.previous;
    }
}

impl Endpoint {
    /// Run a scalar stream operation across an adapter's exclusive borrow.
    /// The first addressed transport operation selects its timer owner. The
    /// projection must return the same endpoint for the duration of the call.
    #[doc(hidden)]
    #[inline]
    pub fn with_stream_turn<T, R>(
        context: &mut T,
        endpoint: impl Fn(&mut T) -> &mut Endpoint,
        operation: impl FnOnce(&mut T) -> R,
    ) -> R {
        let ep = endpoint(context);
        if ep.timer_turn != TimerTurn::Outside {
            return operation(context);
        }
        ep.timer_turn = TimerTurn::Open;
        let scope = Scope {
            context,
            endpoint,
            previous: TimerTurn::Outside,
        };
        operation(scope.context)
    }

    // The adapter can keep the first owner through write and push. A nested
    // operation on a different owner publishes the suspended slot before it
    // switches, and finishes its own slot before the caller resumes.
    #[inline]
    pub(super) fn with_owner_turn<R>(
        &mut self,
        id: ConnectionId,
        operation: impl FnOnce(&mut Self, bool) -> R,
    ) -> R {
        let previous = self.timer_turn;
        match previous {
            TimerTurn::Open => {
                self.timer_turn = TimerTurn::Owner(id);
                return operation(self, false);
            }
            TimerTurn::Owner(current) if current == id => return operation(self, false),
            TimerTurn::Owner(_) => self.publish_timer_turn(),
            TimerTurn::Outside => {}
        }
        self.timer_turn = TimerTurn::Owner(id);
        let scope = Scope {
            context: self,
            endpoint: |ep| ep,
            previous,
        };
        operation(scope.context, true)
    }

    // A query during the borrow sees the slot as it stands at that instant.
    // Reclaim clears its index immediately, before returning its storage.
    #[inline]
    pub(super) fn publish_timer_turn(&self) {
        if let TimerTurn::Owner(id) = self.timer_turn
            && let Ok(slot) = id.retained_slot(&self.slots)
        {
            let next = if self.slot_output_reserved(id.slot) {
                None
            } else {
                slot.deadline()
            };
            self.deadlines.set(id.slot, next);
        }
    }

    #[inline]
    pub(super) fn first_connection_deadline(&self) -> Option<(Instant, usize)> {
        self.publish_timer_turn();
        self.deadlines.first()
    }
}
