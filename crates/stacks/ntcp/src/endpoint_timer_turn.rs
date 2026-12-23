use super::{ConnectionId, Endpoint, EndpointError, Instant, Slot, SocketWheel};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TimerTurn {
    Outside,
    Open,
    Owner(ConnectionId),
}

impl TimerTurn {
    #[inline(always)]
    pub(super) fn refresh(
        &mut self,
        timers: &mut SocketWheel,
        index: usize,
        slot: &Slot,
        reserved: bool,
        finish: bool,
    ) {
        if *self == Self::Owner(ConnectionId { slot: index, generation: slot.generation }) {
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
        let scope = Scope { context, endpoint, previous: TimerTurn::Outside };
        operation(scope.context)
    }

    #[inline(always)]
    pub(super) fn with_owner_turn<R, E: From<EndpointError>>(
        &mut self,
        id: ConnectionId,
        operation: impl FnOnce(&mut Self, bool) -> Result<R, E>,
    ) -> Result<R, E> {
        self.ensure_cold(id)?;
        self.with_owner_turn_cold(id, operation)
    }

    /// `with_owner_turn` for a slot known to be off the fast path and not parked.
    #[inline(always)]
    pub(super) fn with_owner_turn_cold<R>(
        &mut self,
        id: ConnectionId,
        operation: impl FnOnce(&mut Self, bool) -> R,
    ) -> R {
        let previous = self.timer_turn;
        let scope;
        let (endpoint, finish) = match previous {
            TimerTurn::Open => {
                self.timer_turn = TimerTurn::Owner(id);
                (self, false)
            }
            TimerTurn::Owner(current) if current == id => (self, false),
            _ => {
                if let TimerTurn::Owner(_) = previous {
                    self.publish_timer_turn();
                }
                self.timer_turn = TimerTurn::Owner(id);
                scope = Scope { context: self, endpoint: |ep| ep, previous };
                (&mut *scope.context, true)
            }
        };
        operation(endpoint, finish)
    }

    #[inline(always)]
    pub(crate) fn clear_timer_turn_if_owner(&mut self, index: usize) {
        if let TimerTurn::Owner(id) = self.timer_turn
            && id.slot == index
        {
            self.timer_turn = TimerTurn::Open;
        }
    }

    #[inline(always)]
    pub(super) fn publish_timer_turn(&mut self) {
        if let TimerTurn::Owner(id) = self.timer_turn {
            self.publish_timer_owner(id);
        }
    }

    #[inline(never)]
    fn publish_timer_owner(&mut self, id: ConnectionId) {
        if let Ok(slot) = id.retained_slot(&self.slots) {
            let next = (!self.slot_output_reserved(id.slot)).then(|| slot.deadline()).flatten();
            self.deadlines.set(id.slot, next);
        }
    }

    #[inline]
    pub(super) fn first_connection_deadline(&self) -> Option<(Instant, usize)> {
        if let TimerTurn::Owner(id) = self.timer_turn {
            return self.first_connection_deadline_with_owner(id);
        }
        self.deadlines.first()
    }

    #[cold]
    #[inline(never)]
    fn first_connection_deadline_with_owner(&self, id: ConnectionId) -> Option<(Instant, usize)> {
        let owner_deadline = id.retained_slot(&self.slots).ok().and_then(|slot| {
            (!self.slot_output_reserved(id.slot))
                .then(|| slot.deadline())
                .flatten()
                .map(|at| (at, id.slot))
        });
        let wheel_first = self.deadlines.first();
        if wheel_first.is_none_or(|(_, slot)| slot != id.slot) {
            return match (wheel_first, owner_deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        self.occupied
            .iter()
            .filter(|&index| !self.slot_output_reserved(index))
            .filter_map(|index| self.slots[index].as_ref()?.deadline().map(|at| (at, index)))
            .min()
    }
}
