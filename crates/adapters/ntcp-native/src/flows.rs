// Partitioned IPv4 TCP flow ownership, cross-queue handoff inboxes,
// SO_REUSEPORT SYN redirects, and shared buffer memory across port workers.
use crate::{
    Error, Result,
    inbox::{Handed, Inbox},
    toeplitz::Toeplitz,
};
use std::{
    collections::{HashMap, hash_map::Entry},
    fs::File, io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    num::NonZeroU16, ops::{Range, RangeInclusive},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering, fence},
    },
};

/// Internal crate-private 4-tuple ownership, redirect, and pending-cookie
/// decision kernel used by [`SharedFlows`] and `driver`.
pub(crate) mod ownership_kernel {
    /// Snapshot of a single 4-tuple's in-flight pending-cookie state as seen by
    /// worker `me`.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub struct PendingSnapshot {
        pub target: Option<usize>,
        pub target_gen: u8,
        pub owner_claimed: bool,
        pub me_refs: u32,
    }

    /// Snapshot of a single 4-tuple's authoritative ownership entry in its RSS
    /// owner's slot.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
    pub struct FlowRecord {
        pub holder: Option<usize>,
        pub pending: Option<PendingSnapshot>,
    }

    /// Exact mutation to apply to the RSS owner's 4-tuple entry.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub enum FlowMutation {
        None,
        InsertHolder { holder: usize },
        InsertHolderAndClearPending { holder: usize },
        InsertPending { target: usize },
        AddPendingRef { member: usize },
        AddPendingRefAndSetTarget { member: usize, target: usize, target_gen: u8 },
        SetPendingTarget { target: usize },
        SubPendingRef { member: usize },
        TransferPendingRef { from: usize, to: usize },
        TransferPendingRefAndSetTarget { from: usize, to: usize, target: usize, target_gen: u8 },
        ClearPending,
        PromoteOwnerPending { owner: usize, release_self_ref: bool },
    }

    /// Direct-RX routing decision for an arriving TCP flow packet.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub enum IngressRoute {
        Local { held: bool },
        HandOff { target: usize, held: bool, pending: bool, cookie_hops: u8 },
        Drop,
    }

    /// Pending-cookie reservation decision for an unmatched ACK on a worker
    /// without a local open cookie listener.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub enum CookieReserve {
        Pending { target: usize, cookie_hops: u8 },
        Redirected(usize),
        Local,
        Full,
        None,
    }

    /// Resolution decision for a queued `pending_cookie` handoff packet.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub enum PendingDecision {
        DeliverLocal { holds_pending_ref: bool },
        /// Re-enqueue a stale-generation packet behind newer-generation packets
        /// already queued in `me`'s own inbox (preserves FIFO across B->A->B
        /// listener ping-pong migrations).
        RequeueSelf { target_gen: u8 },
        Pending { target: usize, to_claimed_owner: bool, next_hops: u8 },
        Redirected(usize),
        ForwardToOwner(usize),
        Drop,
        None,
    }

    /// Resolution decision for a queued non-`pending_cookie` handoff packet
    /// (`held`, `Redirect::Stateless`, or RSS-owner-forwarded segment).
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub enum NonPendingHandoffDecision {
        DeliverLocal { still_held: bool },
        ForwardHeld { holder: usize },
        ForwardPending { target: usize, to_claimed_owner: bool, next_hops: u8 },
        ForwardToOwner { owner: usize },
        Drop,
    }

    /// Redirect decision when the RSS owner receives a SYN for an unheard port.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub enum SynRedirectDecision {
        To { holder: usize, inserted: bool },
        Stateless(usize),
        Full,
        Nobody,
    }

    /// Ownership claim decision when a worker materializes a local connection.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub enum ClaimDecision {
        Accepted { hold_redirect: bool },
        Rejected,
    }

    /// Direct-RX routing decision for a TCP segment arriving on worker `me`.
    #[inline]
    pub fn decide_ingress_route(
        me: usize,
        rss_owner: usize,
        local_exists: bool,
        inlet_pending: bool,
        record: FlowRecord,
        can_add_pending_ref: impl FnOnce(usize) -> bool,
    ) -> (FlowMutation, IngressRoute) {
        if let Some(holder) = record.holder {
            if holder != me {
                return (
                    FlowMutation::None,
                    IngressRoute::HandOff {
                        target: holder,
                        held: true,
                        pending: false,
                        cookie_hops: 0,
                    },
                );
            }
            if !local_exists && inlet_pending {
                return (
                    FlowMutation::None,
                    IngressRoute::HandOff {
                        target: me,
                        held: true,
                        pending: false,
                        cookie_hops: 0,
                    },
                );
            }
            return (FlowMutation::None, IngressRoute::Local { held: true });
        }
        if let Some(p) = record.pending {
            if p.owner_claimed {
                if rss_owner != me {
                    return if can_add_pending_ref(rss_owner) {
                        (
                            FlowMutation::AddPendingRef { member: rss_owner },
                            IngressRoute::HandOff {
                                target: rss_owner,
                                held: false,
                                pending: true,
                                cookie_hops: 0,
                            },
                        )
                    } else {
                        (FlowMutation::None, IngressRoute::Drop)
                    };
                }
                if !local_exists && p.me_refs > 0 {
                    return if can_add_pending_ref(me) {
                        (
                            FlowMutation::AddPendingRef { member: me },
                            IngressRoute::HandOff {
                                target: me,
                                held: false,
                                pending: true,
                                cookie_hops: 0,
                            },
                        )
                    } else {
                        (FlowMutation::None, IngressRoute::Drop)
                    };
                }
                return (FlowMutation::None, IngressRoute::Local { held: false });
            }
            if let Some(target) = p.target {
                if target != me {
                    return if can_add_pending_ref(target) {
                        (
                            FlowMutation::AddPendingRef { member: target },
                            IngressRoute::HandOff {
                                target,
                                held: false,
                                pending: true,
                                cookie_hops: p.target_gen,
                            },
                        )
                    } else {
                        (FlowMutation::None, IngressRoute::Drop)
                    };
                }
                // Earlier pending-cookie packets for this 4-tuple are already queued in
                // `me`'s inbox; self-enqueue behind them so direct-RX Data/ACK cannot
                // overtake the queued 3rd-leg CookieAck or trigger a closed-listener RST.
                if !local_exists && p.me_refs > 0 {
                    return if can_add_pending_ref(me) {
                        (
                            FlowMutation::AddPendingRef { member: me },
                            IngressRoute::HandOff {
                                target: me,
                                held: false,
                                pending: true,
                                cookie_hops: p.target_gen,
                            },
                        )
                    } else {
                        (FlowMutation::None, IngressRoute::Drop)
                    };
                }
                return (FlowMutation::None, IngressRoute::Local { held: false });
            }
            if rss_owner != me {
                return (
                    FlowMutation::None,
                    IngressRoute::HandOff {
                        target: rss_owner,
                        held: false,
                        pending: false,
                        cookie_hops: 0,
                    },
                );
            }
            if !local_exists && p.me_refs > 0 {
                return if can_add_pending_ref(me) {
                    (
                        FlowMutation::AddPendingRef { member: me },
                        IngressRoute::HandOff {
                            target: me,
                            held: false,
                            pending: true,
                            cookie_hops: p.target_gen,
                        },
                    )
                } else {
                    (FlowMutation::None, IngressRoute::Drop)
                };
            }
            return (FlowMutation::None, IngressRoute::Local { held: false });
        }
        if rss_owner != me {
            (
                FlowMutation::None,
                IngressRoute::HandOff {
                    target: rss_owner,
                    held: false,
                    pending: false,
                    cookie_hops: 0,
                },
            )
        } else {
            (FlowMutation::None, IngressRoute::Local { held: false })
        }
    }

    /// Pending-cookie reservation decision when an unmatched ACK arrives on
    /// worker `me` which has NO local connection and NO open cookie listener.
    #[inline]
    pub fn decide_unmatched_cookie_reserve(
        me: usize,
        rss_owner: usize,
        candidate: Option<usize>,
        target_is_cookie_listener: impl FnOnce(usize) -> bool,
        record: FlowRecord,
        can_insert_pending: bool,
        can_add_pending_ref: impl FnOnce(usize) -> bool,
    ) -> (FlowMutation, CookieReserve) {
        if let Some(holder) = record.holder {
            return if holder == me {
                (FlowMutation::None, CookieReserve::Local)
            } else {
                (FlowMutation::None, CookieReserve::Redirected(holder))
            };
        }
        if let Some(p) = record.pending {
            if p.owner_claimed {
                if rss_owner == me {
                    return (FlowMutation::None, CookieReserve::Local);
                }
                return if can_add_pending_ref(rss_owner) {
                    (
                        FlowMutation::AddPendingRef { member: rss_owner },
                        CookieReserve::Pending { target: rss_owner, cookie_hops: 0 },
                    )
                } else {
                    (FlowMutation::None, CookieReserve::Full)
                };
            }
            if let Some(target) = p.target
                && target != me
                && target_is_cookie_listener(target)
            {
                return if can_add_pending_ref(target) {
                    (
                        FlowMutation::AddPendingRef { member: target },
                        CookieReserve::Pending { target, cookie_hops: p.target_gen },
                    )
                } else {
                    (FlowMutation::None, CookieReserve::Full)
                };
            }
            // `me` has no open cookie listener (so even if `p.target == Some(me)` from
            // before a listener close, NEVER return `Local`), or `p.target` is unassigned
            // or closed its listener: retarget cleanly to a live cookie listener.
            let Some(next) = candidate else {
                return (FlowMutation::None, CookieReserve::None);
            };
            let next_gen = p.target_gen.saturating_add(1);
            return if can_add_pending_ref(next) {
                (
                    FlowMutation::AddPendingRefAndSetTarget {
                        member: next,
                        target: next,
                        target_gen: next_gen,
                    },
                    CookieReserve::Pending { target: next, cookie_hops: next_gen },
                )
            } else {
                (FlowMutation::None, CookieReserve::Full)
            };
        }
        let Some(target) = candidate else {
            return (FlowMutation::None, CookieReserve::None);
        };
        if !can_insert_pending {
            return (FlowMutation::None, CookieReserve::Full);
        }
        (FlowMutation::InsertPending { target }, CookieReserve::Pending { target, cookie_hops: 0 })
    }

    /// Resolution decision for a queued `pending_cookie == true` handoff packet
    /// drained on worker `me` when `!local_exists`.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn decide_pending_handoff(
        me: usize,
        rss_owner: usize,
        handoff_hops: u8,
        has_local_cookie_listener: bool,
        allow_retarget: bool,
        candidate: Option<usize>,
        record: FlowRecord,
        can_insert_pending: bool,
        can_add_pending_ref: impl FnOnce(usize) -> bool,
    ) -> (FlowMutation, PendingDecision) {
        if let Some(holder) = record.holder {
            return if holder != me {
                (FlowMutation::SubPendingRef { member: me }, PendingDecision::Redirected(holder))
            } else {
                (FlowMutation::None, PendingDecision::DeliverLocal { holds_pending_ref: true })
            };
        }
        if let Some(p) = record.pending {
            if p.owner_claimed {
                if rss_owner != me {
                    return if can_add_pending_ref(rss_owner) {
                        (
                            FlowMutation::TransferPendingRef { from: me, to: rss_owner },
                            PendingDecision::Pending {
                                target: rss_owner,
                                to_claimed_owner: true,
                                next_hops: 0,
                            },
                        )
                    } else {
                        (FlowMutation::SubPendingRef { member: me }, PendingDecision::Drop)
                    };
                }
                return (
                    FlowMutation::None,
                    PendingDecision::DeliverLocal { holds_pending_ref: true },
                );
            }
            if let Some(target) = p.target
                && target != me
            {
                let next_hops = p.target_gen.max(handoff_hops.saturating_add(1));
                return if allow_retarget && can_add_pending_ref(target) {
                    (
                        FlowMutation::TransferPendingRef { from: me, to: target },
                        PendingDecision::Pending { target, to_claimed_owner: false, next_hops },
                    )
                } else {
                    (FlowMutation::SubPendingRef { member: me }, PendingDecision::Drop)
                };
            }
            // If `me` was re-targeted BACK after a ping-pong listener migration
            // (e.g. B -> A -> B), an older-generation packet still sitting in `me`'s
            // inbox (`handoff_hops < p.target_gen`) must move behind the newer-generation
            // leading packet (`CookieAck`) already queued in `me`'s inbox!
            if p.target == Some(me) && handoff_hops < p.target_gen && p.me_refs > 1 {
                return (
                    FlowMutation::None,
                    PendingDecision::RequeueSelf { target_gen: p.target_gen },
                );
            }
            if has_local_cookie_listener {
                let mutation = if p.target.is_none() {
                    FlowMutation::SetPendingTarget { target: me }
                } else {
                    FlowMutation::None
                };
                return (mutation, PendingDecision::DeliverLocal { holds_pending_ref: true });
            }
            if allow_retarget
                && let Some(next) = candidate
                && can_add_pending_ref(next)
            {
                let next_gen = p.target_gen.max(handoff_hops).saturating_add(1);
                return (
                    FlowMutation::TransferPendingRefAndSetTarget {
                        from: me,
                        to: next,
                        target: next,
                        target_gen: next_gen,
                    },
                    PendingDecision::Pending {
                        target: next,
                        to_claimed_owner: false,
                        next_hops: next_gen,
                    },
                );
            }
            return (FlowMutation::SubPendingRef { member: me }, PendingDecision::None);
        }
        // Neither active redirect nor pending record remains.
        if me != rss_owner {
            // Re-verify with the authoritative RSS owner before a non-owner can
            // materialize a connection from an orphaned pending packet.
            return if allow_retarget {
                (FlowMutation::None, PendingDecision::ForwardToOwner(rss_owner))
            } else {
                (FlowMutation::None, PendingDecision::Drop)
            };
        }
        if has_local_cookie_listener {
            return (
                FlowMutation::None,
                PendingDecision::DeliverLocal { holds_pending_ref: false },
            );
        }
        if allow_retarget
            && let Some(next) = candidate
            && can_insert_pending
        {
            return (
                FlowMutation::InsertPending { target: next },
                PendingDecision::Pending {
                    target: next,
                    to_claimed_owner: false,
                    next_hops: handoff_hops.saturating_add(1),
                },
            );
        }
        (FlowMutation::None, PendingDecision::None)
    }

    /// Resolution decision for a queued non-`pending_cookie` handoff packet
    /// drained on worker `me` when `!local_exists`.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn decide_non_pending_handoff(
        me: usize,
        rss_owner: usize,
        handoff_held: bool,
        handoff_syn: bool,
        handoff_redirected: bool,
        handoff_rst: bool,
        has_local_cookie_listener: bool,
        has_local_stateless_syn_listener: bool,
        allow_retarget: bool,
        candidate: Option<usize>,
        record: FlowRecord,
        can_add_pending_ref: impl FnOnce(usize) -> bool,
    ) -> (FlowMutation, NonPendingHandoffDecision) {
        if let Some(holder) = record.holder {
            return if holder != me {
                (FlowMutation::None, NonPendingHandoffDecision::ForwardHeld { holder })
            } else {
                (FlowMutation::None, NonPendingHandoffDecision::DeliverLocal { still_held: true })
            };
        }
        if !handoff_syn
            && let Some(p) = record.pending
        {
            if p.owner_claimed {
                if rss_owner != me {
                    return if can_add_pending_ref(rss_owner) {
                        (
                            FlowMutation::AddPendingRef { member: rss_owner },
                            NonPendingHandoffDecision::ForwardPending {
                                target: rss_owner,
                                to_claimed_owner: true,
                                next_hops: 0,
                            },
                        )
                    } else {
                        (FlowMutation::None, NonPendingHandoffDecision::Drop)
                    };
                }
                if p.me_refs > 0 {
                    return if allow_retarget && can_add_pending_ref(me) {
                        (
                            FlowMutation::AddPendingRef { member: me },
                            NonPendingHandoffDecision::ForwardPending {
                                target: me,
                                to_claimed_owner: true,
                                next_hops: 0,
                            },
                        )
                    } else {
                        (FlowMutation::None, NonPendingHandoffDecision::Drop)
                    };
                }
                return (
                    FlowMutation::None,
                    NonPendingHandoffDecision::DeliverLocal { still_held: false },
                );
            }
            if let Some(target) = p.target
                && target != me
            {
                return if can_add_pending_ref(target) {
                    (
                        FlowMutation::AddPendingRef { member: target },
                        NonPendingHandoffDecision::ForwardPending {
                            target,
                            to_claimed_owner: false,
                            next_hops: p.target_gen,
                        },
                    )
                } else {
                    (FlowMutation::None, NonPendingHandoffDecision::Drop)
                };
            }
            // Earlier pending-cookie packets (e.g. a bounced 3rd-leg CookieAck)
            // are already queued behind this non-pending handoff in `me`'s own
            // inbox; self-enqueue behind them so a trailing held Data/ACK
            // cannot overtake the 3rd-leg CookieAck and trigger a spurious RST.
            if p.me_refs > 0 {
                return if allow_retarget && can_add_pending_ref(me) {
                    (
                        FlowMutation::AddPendingRef { member: me },
                        NonPendingHandoffDecision::ForwardPending {
                            target: me,
                            to_claimed_owner: false,
                            next_hops: p.target_gen,
                        },
                    )
                } else {
                    (FlowMutation::None, NonPendingHandoffDecision::Drop)
                };
            }
            if me == rss_owner {
                return (
                    FlowMutation::None,
                    NonPendingHandoffDecision::DeliverLocal { still_held: false },
                );
            }
            if p.target == Some(me) && has_local_cookie_listener {
                return (
                    FlowMutation::None,
                    NonPendingHandoffDecision::DeliverLocal { still_held: false },
                );
            }
            if allow_retarget {
                if !handoff_rst
                    && let Some(next) = candidate
                    && can_add_pending_ref(next)
                {
                    let next_gen = p.target_gen.saturating_add(1);
                    return (
                        FlowMutation::AddPendingRefAndSetTarget {
                            member: next,
                            target: next,
                            target_gen: next_gen,
                        },
                        NonPendingHandoffDecision::ForwardPending {
                            target: next,
                            to_claimed_owner: false,
                            next_hops: next_gen,
                        },
                    );
                }
                return (
                    FlowMutation::None,
                    NonPendingHandoffDecision::ForwardToOwner { owner: rss_owner },
                );
            }
            return (FlowMutation::None, NonPendingHandoffDecision::Drop);
        }
        // Neither active redirect nor pending record exists.
        if me == rss_owner {
            return (
                FlowMutation::None,
                NonPendingHandoffDecision::DeliverLocal { still_held: false },
            );
        }
        // Non-owner has no local connection and no authoritative redirect/pending
        // entry. Only stateless SYN-ACKs (while still in stateless-SYN mode) and
        // unmatched cookie RSTs may run locally; every other stale `held` or
        // drained-Overflow packet MUST return to the RSS owner for arbitration.
        if handoff_syn && handoff_redirected && !handoff_held && has_local_stateless_syn_listener {
            return (
                FlowMutation::None,
                NonPendingHandoffDecision::DeliverLocal { still_held: false },
            );
        }
        if handoff_rst && handoff_redirected && !handoff_held && has_local_cookie_listener {
            return (
                FlowMutation::None,
                NonPendingHandoffDecision::DeliverLocal { still_held: false },
            );
        }
        if allow_retarget {
            (FlowMutation::None, NonPendingHandoffDecision::ForwardToOwner { owner: rss_owner })
        } else {
            (FlowMutation::None, NonPendingHandoffDecision::Drop)
        }
    }

    /// Redirect decision when RSS owner `me` receives a SYN for an unheard port.
    #[inline]
    pub fn decide_syn_redirect(
        selected_listener: Option<(usize, bool)>,
        record: FlowRecord,
        can_insert_redirect: bool,
    ) -> (FlowMutation, SynRedirectDecision) {
        if let Some(holder) = record.holder {
            return (
                FlowMutation::None,
                SynRedirectDecision::To { holder, inserted: false },
            );
        }
        let Some((listener, stateless_syn)) = selected_listener else {
            return (FlowMutation::None, SynRedirectDecision::Nobody);
        };
        if let Some(p) = record.pending {
            if p.owner_claimed {
                return (FlowMutation::None, SynRedirectDecision::Nobody);
            }
            if stateless_syn {
                return (FlowMutation::None, SynRedirectDecision::Stateless(listener));
            }
            if p.target.is_some_and(|t| t != listener) {
                return (FlowMutation::None, SynRedirectDecision::Nobody);
            }
        }
        if stateless_syn {
            return (FlowMutation::None, SynRedirectDecision::Stateless(listener));
        }
        if !can_insert_redirect {
            return (FlowMutation::None, SynRedirectDecision::Full);
        }
        (
            FlowMutation::InsertHolder { holder: listener },
            SynRedirectDecision::To { holder: listener, inserted: true },
        )
    }

    /// Ownership claim decision when worker `me` materializes a connection for
    /// a 4-tuple whose RSS owner is `rss_owner`.
    #[inline]
    pub fn decide_claim_on_open(
        me: usize,
        rss_owner: usize,
        from_pending: bool,
        already_held_in_time_wait: bool,
        record: FlowRecord,
        can_insert_redirect: bool,
    ) -> (FlowMutation, ClaimDecision) {
        if me != rss_owner {
            if already_held_in_time_wait {
                return (
                    FlowMutation::ClearPending,
                    ClaimDecision::Accepted { hold_redirect: false },
                );
            }
            if let Some(holder) = record.holder {
                return if holder == me {
                    (FlowMutation::ClearPending, ClaimDecision::Accepted { hold_redirect: true })
                } else {
                    let m = if from_pending {
                        FlowMutation::SubPendingRef { member: me }
                    } else {
                        FlowMutation::None
                    };
                    (m, ClaimDecision::Rejected)
                };
            }
            if record.pending.is_some_and(|p| p.owner_claimed) {
                let m = if from_pending {
                    FlowMutation::SubPendingRef { member: me }
                } else {
                    FlowMutation::None
                };
                return (m, ClaimDecision::Rejected);
            }
            if can_insert_redirect {
                return (
                    FlowMutation::InsertHolderAndClearPending { holder: me },
                    ClaimDecision::Accepted { hold_redirect: true },
                );
            }
            let m = if from_pending {
                FlowMutation::SubPendingRef { member: me }
            } else {
                FlowMutation::None
            };
            return (m, ClaimDecision::Rejected);
        }
        if record.holder.is_some_and(|h| h != me) {
            let m = if from_pending {
                FlowMutation::SubPendingRef { member: me }
            } else {
                FlowMutation::None
            };
            return (m, ClaimDecision::Rejected);
        }
        (
            FlowMutation::PromoteOwnerPending { owner: me, release_self_ref: from_pending },
            ClaimDecision::Accepted { hold_redirect: false },
        )
    }

    /// Whether a non-owner worker finishing a `held` SYN without a connection
    /// (e.g., Overflow stateless cookie SYN-ACK) should release its redirect.
    #[inline]
    pub const fn decide_syn_held_release(
        time_wait_holds: bool,
        before_exists: bool,
        after_exists: bool,
    ) -> bool {
        !time_wait_holds && !before_exists && !after_exists
    }
}

pub use crate::toeplitz::DEFAULT_KEY as DEFAULT_FLOW_KEY;

/// How members of a [`SharedFlows`] group partition IPv4 flows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FlowOwnership {
    /// Each member owns flows addressed to its distinct local IPv4 address.
    ByAddress,
    /// Members share one IPv4 address; RSS Toeplitz `key` and indirection `table` select owners.
    Hash { key: Vec<u8>, table: Vec<usize> },
    /// Like `Hash`, except local ports matching `prefix`/`prefix_mask` map directly by low bits.
    TaggedPorts { key: Vec<u8>, table: Vec<usize>, prefix: u16, prefix_mask: u16 },
}

/// Capacity limits and shared buffer-memory settings for [`SharedFlows::new`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedFlowLimits {
    /// Number of member slots (`0..members`).
    pub members: usize,
    /// Per-member handoff inbox capacity in packets.
    pub inbox_packets: usize,
    /// Preallocated byte capacity per inbox slot (at least the largest member IP packet).
    pub packet_bytes: usize,
    /// Max flows of each member's share concurrently held elsewhere via SYN redirect.
    pub redirected_flows: usize,
    /// The limit for the buffer memory of all members together, which they never pass: what is queued to
    /// send or unread, the lists for it, what is set aside for the connections, what each member allocates for
    /// itself, the inboxes, and the packets that one member hands to another. What a member that has gone leaves in
    /// its device counts until the device has given it back. The source's empty chunks count until then too. Only the
    /// program knows what it can spare, so there is no default. The limits in the members' own `tcp` don't hold in a
    /// group, nor does this grow or shrink with its members.
    ///
    /// An inbox takes `inbox_packets + 1` times `packet_bytes`, and a sole member has none. A member that finds no
    /// room for what it allocates for itself isn't built: [`Error::LimitTooSmall`].
    ///
    /// So that all connections of all members can have full buffers at the same time, `high` is what
    /// [`NetworkConfig::memory_for`] gives for each member, and twice its inbox and `memory_batch_bytes`, added up.
    /// `low` is half of that and `pressure` two thirds: then no write waits for memory, and there is no pressure, on
    /// the conditions that `memory_for` names.
    pub buffer_memory: ntcp::BufferMemory,
    /// The most that a member takes of `buffer_memory` in advance. All members together take at most an eighth of
    /// what the inboxes and the members' own memory leave of it, and nothing while a member is missing. With `0`
    /// each takes just what it needs.
    pub memory_batch_bytes: usize,
}

impl SharedFlowLimits {
    /// Limits with which a member takes up to 1 MiB of `buffer_memory` in advance.
    pub fn new(
        members: usize, inbox_packets: usize, packet_bytes: usize, redirected_flows: usize, buffer_memory: ntcp::BufferMemory,
    ) -> Self {
        let memory_batch_bytes = ntcp::SharedBufferMemory::DEFAULT_BATCH;
        Self { members, inbox_packets, packet_bytes, redirected_flows, buffer_memory, memory_batch_bytes }
    }
}

/// Port-wide flow partition shared by per-queue `Network`s via `Network::with_shared_flows`.
#[derive(Clone)]
pub struct SharedFlows {
    shared: Arc<Shared>,
}

struct Shared {
    ownership: Ownership,
    limits: SharedFlowLimits,
    slots: Box<[Slot]>,
    registry: Mutex<Registry>,
    listened: Box<[AtomicU64]>,
    cookie_listened: Box<[AtomicU64]>,
    cookie_listeners: AtomicUsize,
    syn_cookie_keys: OnceLock<[[u8; 16]; 2]>,
    memory: ntcp::SharedBufferMemory,
    /// Whether a slot's `asks_for_wake` is set.
    asks_for_wake: AtomicBool,
}

enum Ownership {
    ByAddress,
    Hashed { key: Box<[u8]>, hash: Toeplitz, table: Box<[usize]>, tags: Option<Tags> },
}

struct Tags {
    prefix: u16,
    mask: u16,
    low: u16,
    members: usize,
}

impl Tags {
    fn new(prefix: u16, mask: u16, members: usize) -> Result<Self> {
        let low = members.checked_next_power_of_two().and_then(|n| u16::try_from(n - 1).ok());
        match low {
            Some(low) if mask != 0 && mask & low == 0 && prefix & !mask == 0 => {
                Ok(Self { prefix, mask, low, members })
            }
            _ => Err(Error::InvalidConfig(
                "a port tag is a prefix within a nonzero mask that spares the member bits",
            )),
        }
    }
    #[inline]
    fn member(&self, port: u16) -> Option<usize> {
        let member = usize::from(port & self.low);
        (port & self.mask == self.prefix && member < self.members).then_some(member)
    }
    fn rule(&self, member: usize) -> Option<PortRule> {
        (member < self.members).then(|| PortRule { value: self.prefix | member as u16, mask: self.mask | self.low })
    }
}

/// Bitmask rule `(value, mask)` describing one member's tagged local ports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PortRule {
    value: u16,
    mask: u16,
}

impl PortRule {
    pub(crate) fn first_in(self, ports: RangeInclusive<u16>) -> Option<u16> {
        let (start, end) = ports.into_inner();
        let near = start & !self.mask | self.value;
        let first = match (near ^ start).checked_ilog2() {
            None => start,
            Some(top) if near > start => near & !(!self.mask & ((1 << top) - 1)),
            Some(top) => {
                let carried = (start | self.mask | u16::MAX >> (15 - top)).checked_add(1)?;
                carried & !self.mask | self.value
            }
        };
        (first <= end).then_some(first)
    }
}

fn reserve_vec<T>(cap: usize) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap).map_err(|_| Error::Capacity)?;
    Ok(v)
}

fn reserve_with<T>(len: usize, f: impl FnMut() -> T) -> Result<Vec<T>> {
    let mut v = reserve_vec(len)?;
    v.resize_with(len, f);
    Ok(v)
}

fn hashed_ownership(key: Vec<u8>, table: Vec<usize>, tag: Option<(u16, u16)>, members: usize) -> Result<Ownership> {
    if !table.len().is_power_of_two() || table.iter().any(|&m| m >= members) {
        return Err(Error::InvalidConfig("a flow table has a power-of-two length and names members"));
    }
    let hash = Toeplitz::new(&key).ok_or(Error::InvalidConfig("a flow key covers IPv4 addresses and ports"))?;
    let tags = tag.map(|(p, m)| Tags::new(p, m, members)).transpose()?;
    let table = match table[..] {
        [first, ..] if table.iter().all(|&m| m == first) => vec![first],
        _ => table,
    };
    Ok(Ownership::Hashed { key: key.into_boxed_slice(), hash, table: table.into_boxed_slice(), tags })
}

#[inline]
fn select(table: &[usize], toeplitz: &Toeplitz, hash: impl FnOnce(&Toeplitz) -> u32) -> usize {
    match table {
        [member] => *member,
        _ => table[hash(toeplitz) as usize & (table.len() - 1)],
    }
}

const HELD_MASK: u64 = u32::MAX as u64;

#[inline]
fn pack_counts(held: usize, pending: usize) -> u64 {
    debug_assert!(held <= u32::MAX as usize && pending <= u32::MAX as usize);
    ((pending as u64) << 32) | (held as u64)
}

#[inline]
fn unpack_held(counts: u64) -> usize {
    (counts & HELD_MASK) as usize
}

#[inline]
fn unpack_pending(counts: u64) -> usize {
    (counts >> 32) as usize
}

struct Slot {
    address: AtomicU64,
    // Low 32 bits: active redirected flows in `redirected.map`.
    // High 32 bits: in-flight pending cookie handoffs in `redirected.pending`.
    // Packed in one atomic so `claim()` promoting pending -> held never exposes
    // a tear window where a lock-free reader sees both counts as zero.
    counts: AtomicU64,
    redirected: Mutex<Redirected>,
    /// With each packet goes what it has taken of the shared memory.
    inbox: Inbox<(Handoff, usize)>,
    wake: Wake,
    handoff_memory_woken: AtomicBool,
    /// The member's device holds chunks, and nobody was short of memory when the member last looked.
    asks_for_wake: AtomicBool,
    /// Somebody is short of memory, and the member is to ask its device for the chunks that it has given back.
    look: AtomicBool,
}

impl Slot {
    fn wake_for_memory(&self, handoff: bool) {
        if handoff {
            self.handoff_memory_woken.store(true, Ordering::Release);
        }
        // Pair with Inlet::begin so a coalesced wake leaves the memory notification visible.
        fence(Ordering::SeqCst);
        self.wake.wake();
    }

    #[inline]
    fn publish_counts(&self, redirected: &Redirected) {
        self.counts.store(
            pack_counts(redirected.map.len(), redirected.pending.len()),
            Ordering::Release,
        );
    }
}

const PENDING_UNASSIGNED: usize = usize::MAX;
const INLINE_PENDING_HOLDERS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingEntry {
    target: usize,
    owner_claimed: bool,
    target_gen: u8,
    total: u32,
    holders: [(u32, u32); INLINE_PENDING_HOLDERS],
    holder_len: u8,
}

impl PendingEntry {
    fn single(target: usize) -> Self {
        let mut holders = [(0u32, 0u32); INLINE_PENDING_HOLDERS];
        holders[0] = (target as u32, 1);
        Self {
            target,
            owner_claimed: false,
            target_gen: 0,
            total: 1,
            holders,
            holder_len: 1,
        }
    }

    fn inline_pos(&self, member: u32) -> Option<usize> {
        let len = usize::from(self.holder_len);
        self.holders[..len].iter().position(|&(m, _)| m == member)
    }

    fn remove_inline_at(&mut self, pos: usize) -> u32 {
        let count = self.holders[pos].1;
        let last = usize::from(self.holder_len) - 1;
        self.holders[pos] = self.holders[last];
        self.holders[last] = (0, 0);
        self.holder_len -= 1;
        count
    }

    fn inline_count(&self, member: u32) -> u32 {
        self.inline_pos(member).map_or(0, |pos| self.holders[pos].1)
    }
}

// Pre-reserved SipHash maps bounded to `bound` active redirects and `pending_bound`
// in-flight cookie handoffs; reserving 2*bound keeps load < 0.5 so hashbrown
// rehashes in place without allocating on the packet path.
struct Redirected {
    map: HashMap<u64, usize>,
    bound: usize,
    pending: HashMap<u64, PendingEntry>,
    pending_bound: usize,
    pending_overflow: HashMap<(u64, usize), u32>,
    pending_overflow_bound: usize,
}

impl Redirected {
    fn new(bound: usize, pending_bound: usize, members: usize) -> Result<Self> {
        if u32::try_from(bound).is_err()
            || u32::try_from(pending_bound).is_err()
            || u32::try_from(members).is_err()
        {
            return Err(Error::Capacity);
        }
        let mut map = HashMap::new();
        map.try_reserve(bound.checked_mul(2).ok_or(Error::Capacity)?).map_err(|_| Error::Capacity)?;
        let mut pending = HashMap::new();
        pending
            .try_reserve(pending_bound.checked_mul(2).ok_or(Error::Capacity)?)
            .map_err(|_| Error::Capacity)?;
        let pending_overflow_bound = if members > INLINE_PENDING_HOLDERS { pending_bound } else { 0 };
        let mut pending_overflow = HashMap::new();
        if pending_overflow_bound != 0 {
            pending_overflow
                .try_reserve(pending_overflow_bound.checked_mul(2).ok_or(Error::Capacity)?)
                .map_err(|_| Error::Capacity)?;
        }
        Ok(Self { map, bound, pending, pending_bound, pending_overflow, pending_overflow_bound })
    }
    fn get(&self, key: u64) -> Option<usize> { self.map.get(&key).copied() }
    fn insert(&mut self, key: u64, member: usize) -> Result<usize> {
        if let Some(&holder) = self.map.get(&key) {
            return Ok(holder);
        }
        if self.map.len() == self.bound {
            return Err(Error::Capacity);
        }
        self.map.insert(key, member);
        Ok(member)
    }
    fn remove(&mut self, key: u64, member: usize) -> bool {
        match self.map.entry(key) {
            Entry::Occupied(e) if *e.get() == member => { e.remove(); true }
            _ => false,
        }
    }
    fn insert_pending(&mut self, key: u64, target: usize) -> bool {
        if self.pending.len() >= self.pending_bound {
            return false;
        }
        self.pending.insert(key, PendingEntry::single(target));
        true
    }
    fn add_pending_ref(&mut self, key: u64, member: usize) -> bool {
        let Some(entry) = self.pending.get_mut(&key) else {
            return false;
        };
        let member_u32 = member as u32;
        if let Some(pos) = entry.inline_pos(member_u32) {
            entry.holders[pos].1 = entry.holders[pos].1.saturating_add(1);
            entry.total = entry.total.saturating_add(1);
            return true;
        }
        if usize::from(entry.holder_len) < INLINE_PENDING_HOLDERS {
            let pos = usize::from(entry.holder_len);
            entry.holders[pos] = (member_u32, 1);
            entry.holder_len += 1;
            entry.total = entry.total.saturating_add(1);
            return true;
        }
        if let Some(count) = self.pending_overflow.get_mut(&(key, member)) {
            *count = count.saturating_add(1);
            entry.total = entry.total.saturating_add(1);
            return true;
        }
        if self.pending_overflow.len() >= self.pending_overflow_bound {
            return false;
        }
        self.pending_overflow.insert((key, member), 1);
        entry.total = entry.total.saturating_add(1);
        true
    }
    fn sub_pending_ref(&mut self, key: u64, member: usize) -> bool {
        let Entry::Occupied(mut occupied) = self.pending.entry(key) else {
            return false;
        };
        let member_u32 = member as u32;
        let decremented = {
            let entry = occupied.get_mut();
            if let Some(pos) = entry.inline_pos(member_u32) {
                if entry.holders[pos].1 <= 1 {
                    let _ = entry.remove_inline_at(pos);
                } else {
                    entry.holders[pos].1 -= 1;
                }
                entry.total = entry.total.saturating_sub(1);
                true
            } else if let Entry::Occupied(mut ov) = self.pending_overflow.entry((key, member)) {
                if *ov.get() <= 1 {
                    ov.remove();
                } else {
                    *ov.get_mut() -= 1;
                }
                entry.total = entry.total.saturating_sub(1);
                true
            } else {
                false
            }
        };
        if !decremented {
            return false;
        }
        if occupied.get().total == 0 {
            occupied.remove();
            if !self.pending_overflow.is_empty() {
                self.pending_overflow.retain(|&(k, _), _| k != key);
            }
        }
        true
    }
    fn transfer_pending_ref(&mut self, key: u64, from: usize, to: usize) -> bool {
        if from == to {
            return self.pending.contains_key(&key);
        }
        if !self.add_pending_ref(key, to) {
            return false;
        }
        let _ = self.sub_pending_ref(key, from);
        true
    }
    fn remove_pending(&mut self, key: u64) -> bool {
        let removed = self.pending.remove(&key).is_some();
        if removed && !self.pending_overflow.is_empty() {
            self.pending_overflow.retain(|&(k, _), _| k != key);
        }
        removed
    }
    fn snapshot(&self, key: u64, me: usize) -> ownership_kernel::FlowRecord {
        ownership_kernel::FlowRecord {
            holder: self.map.get(&key).copied(),
            pending: self.pending.get(&key).map(|entry| {
                let inline = entry.inline_count(me as u32);
                let me_refs = if inline != 0 {
                    inline
                } else if !self.pending_overflow.is_empty() {
                    self.pending_overflow.get(&(key, me)).copied().unwrap_or(0)
                } else {
                    0
                };
                ownership_kernel::PendingSnapshot {
                    target: (entry.target != PENDING_UNASSIGNED).then_some(entry.target),
                    target_gen: entry.target_gen,
                    owner_claimed: entry.owner_claimed,
                    me_refs,
                }
            }),
        }
    }
    fn can_insert_redirect(&self, key: u64) -> bool {
        self.map.contains_key(&key) || self.map.len() < self.bound
    }
    fn can_insert_pending(&self) -> bool {
        self.pending.len() < self.pending_bound
    }
    fn can_add_pending_ref(&self, key: u64, member: usize) -> bool {
        let Some(entry) = self.pending.get(&key) else {
            return false;
        };
        let member_u32 = member as u32;
        if entry.inline_pos(member_u32).is_some()
            || usize::from(entry.holder_len) < INLINE_PENDING_HOLDERS
        {
            return true;
        }
        self.pending_overflow.contains_key(&(key, member))
            || self.pending_overflow.len() < self.pending_overflow_bound
    }
    fn apply(&mut self, key: u64, mutation: ownership_kernel::FlowMutation) -> bool {
        use ownership_kernel::FlowMutation;
        match mutation {
            FlowMutation::None => false,
            FlowMutation::InsertHolder { holder } => {
                let inserted = self.insert(key, holder).is_ok();
                debug_assert!(inserted);
                inserted
            }
            FlowMutation::InsertHolderAndClearPending { holder } => {
                let ok = self.insert(key, holder).ok() == Some(holder);
                debug_assert!(ok);
                if ok {
                    self.remove_pending(key);
                }
                true
            }
            FlowMutation::InsertPending { target } => {
                let ok = self.insert_pending(key, target);
                debug_assert!(ok);
                ok
            }
            FlowMutation::AddPendingRef { member } => {
                let ok = self.add_pending_ref(key, member);
                debug_assert!(ok);
                ok
            }
            FlowMutation::AddPendingRefAndSetTarget { member, target, target_gen } => {
                let ok = self.add_pending_ref(key, member);
                debug_assert!(ok);
                if ok && let Some(entry) = self.pending.get_mut(&key) {
                    entry.target = target;
                    entry.target_gen = target_gen;
                }
                ok
            }
            FlowMutation::SetPendingTarget { target } => {
                if let Some(entry) = self.pending.get_mut(&key) {
                    entry.target = target;
                }
                false
            }
            FlowMutation::SubPendingRef { member } => self.sub_pending_ref(key, member),
            FlowMutation::TransferPendingRef { from, to } => {
                let ok = self.transfer_pending_ref(key, from, to);
                debug_assert!(ok);
                ok
            }
            FlowMutation::TransferPendingRefAndSetTarget { from, to, target, target_gen } => {
                let ok = self.transfer_pending_ref(key, from, to);
                debug_assert!(ok);
                if ok && let Some(entry) = self.pending.get_mut(&key) {
                    entry.target = target;
                    entry.target_gen = target_gen;
                }
                ok
            }
            FlowMutation::ClearPending => self.remove_pending(key),
            FlowMutation::PromoteOwnerPending { owner, release_self_ref } => {
                let mut changed = false;
                if release_self_ref {
                    changed |= self.sub_pending_ref(key, owner);
                }
                if let Some(entry) = self.pending.get_mut(&key) {
                    entry.target = owner;
                    entry.owner_claimed = true;
                    changed = true;
                }
                changed
            }
        }
    }
    fn purge(&mut self, member: usize) {
        self.map.retain(|_, &mut m| m != member);
        let member_u32 = member as u32;
        let overflow = &mut self.pending_overflow;
        self.pending.retain(|&key, entry| {
            let mut dropped = 0u32;
            if let Some(pos) = entry.inline_pos(member_u32) {
                dropped = dropped.saturating_add(entry.remove_inline_at(pos));
            }
            if !overflow.is_empty()
                && let Some(ov_count) = overflow.remove(&(key, member))
            {
                dropped = dropped.saturating_add(ov_count);
            }
            entry.total = entry.total.saturating_sub(dropped);
            if entry.total == 0 {
                if !overflow.is_empty() {
                    overflow.retain(|&(k, _), _| k != key);
                }
                return false;
            }
            if entry.target == member {
                if entry.owner_claimed {
                    if !overflow.is_empty() {
                        overflow.retain(|&(k, _), _| k != key);
                    }
                    return false;
                }
                entry.target = PENDING_UNASSIGNED;
            }
            true
        });
    }
}

#[inline]
fn flow_key(local: SocketAddrV4, remote: SocketAddrV4) -> u64 {
    u64::from(u32::from(*remote.ip())) << 32 | u64::from(remote.port()) << 16 | u64::from(local.port())
}

// Store-buffering wake state paired with `Inlet::begin` and `Member::woke` SeqCst fences.
#[derive(Default)]
#[repr(align(128))]
struct Wake {
    woken: AtomicBool,
    armed: AtomicBool,
    file: Mutex<Option<Arc<File>>>,
}

impl Wake {
    #[inline]
    fn wake(&self) {
        if !self.woken.load(Ordering::Relaxed)
            && !self.woken.swap(true, Ordering::Relaxed)
            && self.armed.load(Ordering::Relaxed)
            && let Some(file) = &*lock(&self.file)
        {
            let _ = (&**file).write(&1u64.to_ne_bytes());
        }
    }
}

pub(crate) const LISTENER_STATELESS_SYN: u8 = 1 << 0;
pub(crate) const LISTENER_COOKIES_ENABLED: u8 = 1 << 1;

struct Registry {
    listening: Vec<(u16, usize, u8)>,
    next_cookie_epoch: u64,
    port_epochs: HashMap<u16, (u64, Arc<AtomicU64>)>,
    reserved: usize,
    reassembly: Vec<Option<Option<usize>>>,
}

impl Registry {
    fn listeners(&self, port: u16) -> Range<usize> {
        let start = self.listening.partition_point(|&(p, _, _)| p < port);
        start..self.listening.partition_point(|&(p, _, _)| p <= port)
    }
    fn is_cookie_listener(&self, port: u16, member: usize) -> bool {
        self.listening
            .binary_search_by_key(&(port, member), |&(p, m, _)| (p, m))
            .is_ok_and(|at| (self.listening[at].2 & LISTENER_COOKIES_ENABLED) != 0)
    }
    fn listen(
        &mut self,
        port: u16,
        member: usize,
        flags: u8,
        listened: &[AtomicU64],
        cookie_listened: &[AtomicU64],
        cookie_listeners: &AtomicUsize,
    ) -> (u64, Arc<AtomicU64>) {
        let was_empty = self.listeners(port).is_empty();
        let at = self.listening.partition_point(|&(p, m, _)| (p, m) < (port, member));
        self.listening.insert(at, (port, member, flags));
        let word = usize::from(port) / 64;
        let bit = 1u64 << (port % 64);
        listened[word].fetch_or(bit, Ordering::Release);
        if (flags & LISTENER_COOKIES_ENABLED) != 0 {
            cookie_listened[word].fetch_or(bit, Ordering::Release);
            cookie_listeners.fetch_add(1, Ordering::Release);
        }
        if was_empty {
            self.next_cookie_epoch = self.next_cookie_epoch.wrapping_add(1).max(1);
            let epoch = self.next_cookie_epoch;
            let last_cookie_us = Arc::new(AtomicU64::new(0));
            self.port_epochs.insert(port, (epoch, last_cookie_us.clone()));
            (epoch, last_cookie_us)
        } else {
            let (epoch, last_cookie_us) = self
                .port_epochs
                .get(&port)
                .expect("active port has cookie epoch");
            (*epoch, last_cookie_us.clone())
        }
    }
    fn set_cookie_flags(
        &mut self,
        port: u16,
        member: usize,
        flags: u8,
        cookie_listened: &[AtomicU64],
        cookie_listeners: &AtomicUsize,
    ) {
        if let Ok(at) = self.listening.binary_search_by_key(&(port, member), |&(p, m, _)| (p, m)) {
            let old = self.listening[at].2;
            self.listening[at].2 = flags;
            let old_en = (old & LISTENER_COOKIES_ENABLED) != 0;
            let new_en = (flags & LISTENER_COOKIES_ENABLED) != 0;
            if old_en != new_en {
                let word = usize::from(port) / 64;
                let bit = 1u64 << (port % 64);
                if new_en {
                    cookie_listened[word].fetch_or(bit, Ordering::Release);
                    cookie_listeners.fetch_add(1, Ordering::Release);
                } else {
                    cookie_listeners.fetch_sub(1, Ordering::Release);
                    let range = self.listeners(port);
                    if !self.listening[range]
                        .iter()
                        .any(|&(_, _, f)| (f & LISTENER_COOKIES_ENABLED) != 0)
                    {
                        cookie_listened[word].fetch_and(!bit, Ordering::Release);
                    }
                }
            }
        }
    }
    fn unlisten(
        &mut self,
        port: u16,
        member: usize,
        listened: &[AtomicU64],
        cookie_listened: &[AtomicU64],
        cookie_listeners: &AtomicUsize,
    ) {
        if let Ok(at) = self.listening.binary_search_by_key(&(port, member), |&(p, m, _)| (p, m)) {
            let (_, _, old) = self.listening.remove(at);
            let range = self.listeners(port);
            let word = usize::from(port) / 64;
            let bit = 1u64 << (port % 64);
            if range.is_empty() {
                listened[word].fetch_and(!bit, Ordering::Release);
                self.port_epochs.remove(&port);
            }
            if (old & LISTENER_COOKIES_ENABLED) != 0 {
                cookie_listeners.fetch_sub(1, Ordering::Release);
                if !self.listening[range]
                    .iter()
                    .any(|&(_, _, f)| (f & LISTENER_COOKIES_ENABLED) != 0)
                {
                    cookie_listened[word].fetch_and(!bit, Ordering::Release);
                }
            }
        }
    }
}

const PACKET_BYTES: Error =
    Error::InvalidConfig("the packets of shared flows hold a member's largest IP packet");

#[inline]
fn present(address: Ipv4Addr) -> u64 { 1 << 32 | u64::from(u32::from(address)) }

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SharedFlows {
    pub fn new(ownership: FlowOwnership, limits: SharedFlowLimits) -> Result<Self> {
        if limits.members == 0 || limits.inbox_packets == 0 || limits.packet_bytes == 0 {
            return Err(Error::InvalidConfig("shared flows need members, inbox packets and packet octets"));
        }
        let ownership = match ownership {
            FlowOwnership::ByAddress => Ownership::ByAddress,
            FlowOwnership::Hash { key, table } => hashed_ownership(key, table, None, limits.members)?,
            FlowOwnership::TaggedPorts { key, table, prefix, prefix_mask } => {
                hashed_ownership(key, table, Some((prefix, prefix_mask)), limits.members)?
            }
        };
        // Nobody hands a packet to a sole member. The others' inboxes hold a packet more each, the one being read.
        let (packets, bytes) = if limits.members == 1 { (1, 0) } else { (limits.inbox_packets, limits.packet_bytes) };
        let inboxes = packets.checked_add(1).and_then(|n| n.checked_mul(bytes)?.checked_mul(limits.members)).ok_or(Error::Capacity)?;
        let mut memory = ntcp::SharedBufferMemory::new(limits.members, limits.buffer_memory, limits.memory_batch_bytes)
            .map_err(|_| Error::InvalidConfig("shared buffer memory needs low < pressure <= its cap"))?;
        if !memory.take_fixed(inboxes) {
            return Err(Error::LimitTooSmall { limit: limits.buffer_memory.high, needed: inboxes });
        }
        let pending_bound = limits.inbox_packets.max(limits.redirected_flows);
        let mut slots = reserve_vec(limits.members)?;
        for _ in 0..limits.members {
            slots.push(Slot {
                address: AtomicU64::new(0),
                counts: AtomicU64::new(0),
                redirected: Mutex::new(Redirected::new(limits.redirected_flows, pending_bound, limits.members)?),
                inbox: Inbox::new(packets, bytes)?,
                wake: Wake::default(),
                handoff_memory_woken: AtomicBool::new(false),
                asks_for_wake: AtomicBool::new(false),
                look: AtomicBool::new(false),
            });
        }
        let reassembly = reserve_with(limits.members, || None)?;
        let listened = reserve_with(1 << 10, AtomicU64::default)?;
        let cookie_listened = reserve_with(1 << 10, AtomicU64::default)?;
        Ok(Self {
            shared: Arc::new_cyclic(|weak: &std::sync::Weak<Shared>| Shared {
                ownership,
                limits,
                slots: slots.into_boxed_slice(),
                registry: Mutex::new(Registry {
                    listening: Vec::new(),
                    next_cookie_epoch: 0,
                    port_epochs: HashMap::new(),
                    reserved: 0,
                    reassembly,
                }),
                listened: listened.into_boxed_slice(),
                cookie_listened: cookie_listened.into_boxed_slice(),
                cookie_listeners: AtomicUsize::new(0),
                syn_cookie_keys: OnceLock::new(),
                memory: {
                    // A bare endpoint may be the one that finds the returned chunks. Keep no
                    // strong reference back to the flows that own this group.
                    let flows = weak.clone();
                    memory.set_departure_wake(move |polling| {
                        if let Some(shared) = flows.upgrade() {
                            shared.wake_memory_waiters(polling);
                        }
                    }).expect("new buffer group is still private");
                    memory
                },
                asks_for_wake: AtomicBool::new(false),
            }),
        })
    }
    pub fn limits(&self) -> SharedFlowLimits { self.shared.limits }
    /// The buffer memory that the group shares.
    pub fn buffer_memory(&self) -> &ntcp::SharedBufferMemory { &self.shared.memory }
    /// The group's limit, and what a member needs of it that takes `bytes` beside what is taken by now.
    pub(crate) fn limit_and_need(&self, bytes: usize) -> (usize, usize) {
        self.shared.memory.collect_departed();
        (self.shared.memory.buffer_memory().high, self.shared.memory.buffer_bytes().saturating_add(bytes))
    }
    #[cfg(test)]
    pub(crate) fn woken(&self, member: usize) -> bool { self.shared.slots[member].wake.woken.load(Ordering::Relaxed) }
    /// What the packets in all inboxes have taken of the shared memory. For tests that stand still meanwhile.
    #[doc(hidden)]
    pub fn inbox_bytes(&self) -> usize { self.shared.slots.iter().map(|slot| slot.inbox.sum(|&(_, taken)| taken)).sum() }
    /// Member currently owning the IPv4 TCP flow between `local` and `remote` (including redirects).
    pub fn owner(&self, local: SocketAddrV4, remote: SocketAddrV4) -> Option<usize> {
        self.shared.flow(local, remote, None).map(|(member, _, _)| member)
    }
    /// Count of flows in `member`'s share currently held by other members via SYN redirect.
    pub fn redirected(&self, member: usize) -> usize {
        self.shared
            .slots
            .get(member)
            .map_or(0, |slot| unpack_held(slot.counts.load(Ordering::Acquire)))
    }
    /// Member responsible for reassembling IPv4 fragments from `source` to `destination`.
    pub fn reassembler(&self, source: Ipv4Addr, destination: Ipv4Addr) -> Option<usize> {
        self.shared.route(destination, None, None, |hash| hash.ipv4(source, destination))
    }
    /// Under `TaggedPorts`, returns `(value, mask)` for NIC destination-port steering of `member`.
    pub fn port_rule(&self, member: usize) -> Option<(u16, u16)> {
        self.tagged(member).map(|rule| (rule.value, rule.mask))
    }
    pub(crate) fn tagged(&self, member: usize) -> Option<PortRule> { self.shared.tagged(member) }
    #[cfg(test)]
    pub(crate) fn flow_key_for_test(local: SocketAddrV4, remote: SocketAddrV4) -> u64 {
        flow_key(local, remote)
    }
    #[cfg(test)]
    pub(crate) fn internal_snapshot(&self) -> SharedFlowsInternalSnap {
        let shared = &self.shared;
        let registry = lock(&shared.registry);
        let listening = registry.listening.clone();
        let mut port_epochs: Vec<(u16, u64)> =
            registry.port_epochs.iter().map(|(&p, &(e, _))| (p, e)).collect();
        port_epochs.sort_unstable();
        drop(registry);
        let cookie_listeners_count = shared.cookie_listeners.load(Ordering::Acquire);
        let mut slots = Vec::with_capacity(shared.slots.len());
        for slot in shared.slots.iter() {
            let counts = slot.counts.load(Ordering::Acquire);
            let redirected = lock(&slot.redirected);
            let mut redirects: Vec<(u64, usize)> =
                redirected.map.iter().map(|(&k, &m)| (k, m)).collect();
            redirects.sort_unstable();
            let mut pending: Vec<PendingEntrySnap> = redirected
                .pending
                .iter()
                .map(|(&k, entry)| {
                    let mut holders: Vec<(usize, u32)> = entry.holders
                        [..usize::from(entry.holder_len)]
                        .iter()
                        .map(|&(m, c)| (m as usize, c))
                        .collect();
                    for (&(ok, member), &count) in &redirected.pending_overflow {
                        if ok == k {
                            holders.push((member, count));
                        }
                    }
                    holders.sort_unstable();
                    PendingEntrySnap {
                        key: k,
                        target: (entry.target != PENDING_UNASSIGNED).then_some(entry.target),
                        owner_claimed: entry.owner_claimed,
                        target_gen: entry.target_gen,
                        total: entry.total,
                        holders,
                    }
                })
                .collect();
            pending.sort_by_key(|p| p.key);
            drop(redirected);

            let inbox: Vec<HandoffSnap> = slot
                .inbox
                .snapshot_items()
                .into_iter()
                .map(|(bytes, (h, _))| {
                    let (k, flags, seq, payload_len) = match key(&bytes) {
                        Key::Flow { local, remote, .. } => {
                            let ihl = bytes.first().map_or(0, |b| usize::from(b & 0x0f) * 4);
                            let total = if bytes.len() >= 4 {
                                usize::from(u16::from_be_bytes([bytes[2], bytes[3]])).min(bytes.len())
                            } else {
                                bytes.len()
                            };
                            let tcp = bytes.get(ihl..total).unwrap_or(&[]);
                            let flags = tcp.get(13).copied().unwrap_or(0);
                            let seq = if tcp.len() >= 8 {
                                u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]])
                            } else {
                                0
                            };
                            let tcp_hdr_len = tcp.get(12).map_or(20, |b| usize::from(b >> 4) * 4);
                            let pay =
                                tcp.len().saturating_sub(tcp_hdr_len).min(usize::from(u16::MAX)) as u16;
                            (Some(flow_key(local, remote)), flags, seq, pay)
                        }
                        _ => (None, 0, 0, 0),
                    };
                    HandoffSnap {
                        key: k,
                        flags,
                        seq,
                        payload_len,
                        syn: h.syn,
                        ack: h.ack,
                        rst: h.rst,
                        held: h.held,
                        redirected: h.redirected,
                        pending_cookie: h.pending_cookie,
                        cookie_hops: h.cookie_hops,
                    }
                })
                .collect();
            slots.push(SlotSnap {
                counts_held: unpack_held(counts),
                counts_pending: unpack_pending(counts),
                redirects,
                pending,
                inbox,
            });
        }
        SharedFlowsInternalSnap {
            listening,
            port_epochs,
            cookie_listeners_count,
            slots,
        }
    }
    pub(crate) fn join(&self, index: usize, address: IpAddr, mtu: usize, listeners: usize) -> Result<Member> {
        let IpAddr::V4(address) = address else {
            return Err(Error::Unsupported("shared flows of IPv6 addresses"));
        };
        let shared = &self.shared;
        let slot = shared
            .slots
            .get(index)
            .ok_or(Error::InvalidConfig("members of shared flows are numbered below their count"))?;
        if let Ownership::Hashed { table, tags: None, .. } = &shared.ownership && !table.contains(&index) {
            return Err(Error::InvalidConfig("members of hashed shared flows are named by their table"));
        }
        if mtu > shared.limits.packet_bytes {
            return Err(PACKET_BYTES);
        }
        let listeners = if shared.registers() { listeners } else { 0 };
        let mut registry = lock(&shared.registry);
        if slot.address.load(Ordering::Relaxed) != 0 {
            return Err(Error::InvalidConfig("a member of shared flows joins them once"));
        }
        let word = present(address);
        let mut joined = shared.slots.iter().map(|s| s.address.load(Ordering::Relaxed)).filter(|&a| a != 0);
        match shared.ownership {
            Ownership::ByAddress if joined.any(|a| a == word) => {
                return Err(Error::InvalidConfig("members of shared flows by address have distinct addresses"));
            }
            Ownership::Hashed { .. } if joined.any(|a| a != word) => {
                return Err(Error::InvalidConfig("members of hashed shared flows serve one address"));
            }
            _ => {}
        }
        let mut listening = HashMap::new();
        listening
            .try_reserve(listeners.checked_mul(2).ok_or(Error::Capacity)?)
            .map_err(|_| Error::Capacity)?;
        let reserved = registry.reserved.checked_add(listeners).ok_or(Error::Capacity)?;
        let len = registry.listening.len();
        registry.listening.try_reserve_exact(reserved - len).map_err(|_| Error::Capacity)?;
        let epoch_cap = reserved.checked_mul(2).ok_or(Error::Capacity)?;
        let epoch_len = registry.port_epochs.len();
        if epoch_cap > epoch_len {
            registry.port_epochs.try_reserve(epoch_cap - epoch_len).map_err(|_| Error::Capacity)?;
        }
        registry.reserved = reserved;
        shared.empty_inbox(&registry, index);
        slot.wake.woken.store(false, Ordering::Relaxed);
        slot.address.store(word, Ordering::Release);
        Ok(Member {
            shared: shared.clone(),
            index,
            address,
            listeners,
            listening,
            initial_cookie_flags: AtomicU8::new(0),
            look_at: None,
        })
    }
}

impl Shared {
    #[inline(never)]
    fn wake_memory_waiters(&self, but: Option<usize>) {
        for (index, slot) in self.slots.iter().enumerate() {
            if Some(index) != but {
                let (writer, handoff) = self.memory.memory_waiters(index);
                if handoff || writer {
                    slot.wake_for_memory(handoff);
                }
            }
        }
    }
    /// Room for a packet in an inbox, as [`ntcp::SharedBufferMemory::take_packet`] says.
    fn take_packet(&self, bytes: usize) -> Option<usize> {
        self.memory.take_packet(bytes)
    }
    fn return_packet(&self, taken: usize) {
        self.memory.return_packet(taken);
    }
    /// Frees what lies in the inbox of a member that isn't there, and gives its room back. The registry's lock
    /// keeps others from doing the same, and a new member from joining meanwhile. True if there was any.
    #[cold]
    fn empty_inbox(&self, _registry: &std::sync::MutexGuard<'_, Registry>, index: usize) -> bool {
        let slot = &self.slots[index];
        if slot.address.load(Ordering::Relaxed) != 0 { return false; }
        let (mut frames, mut copies) = (0, 0);
        slot.inbox.drain_handed(self.limits.inbox_packets, |packet, (_, taken)| match packet {
            Handed::Frame(frame) => {
                drop(frame);
                self.return_packet(taken);
                frames += taken;
            }
            // The inbox frees it after this call.
            Handed::Bytes(_) => copies += taken,
        });
        self.return_packet(copies);
        frames + copies != 0
    }
    fn flow_owner(&self, local: SocketAddrV4, remote: SocketAddrV4, me: Option<(usize, Ipv4Addr)>) -> Option<usize> {
        self.route(*local.ip(), me, Some(local.port()), |hash| {
            hash.ipv4_ports(*remote.ip(), *local.ip(), remote.port(), local.port())
        })
    }
    fn flow(&self, local: SocketAddrV4, remote: SocketAddrV4, me: Option<(usize, Ipv4Addr)>) -> Option<(usize, bool, bool)> {
        let owner = self.flow_owner(local, remote, me)?;
        let slot = &self.slots[owner];
        if slot.counts.load(Ordering::Acquire) == 0 {
            return Some((owner, false, false));
        }
        let key = flow_key(local, remote);
        let redirected = lock(&slot.redirected);
        if let Some(holder) = redirected.get(key) {
            Some((holder, true, false))
        } else if let Some(entry) = redirected.pending.get(&key) {
            if entry.target == PENDING_UNASSIGNED {
                Some((owner, false, false))
            } else {
                Some((entry.target, false, !entry.owner_claimed))
            }
        } else {
            Some((owner, false, false))
        }
    }
    fn flow_for_handoff_with_local(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        me: (usize, Ipv4Addr),
        inlet_pending: bool,
        is_local_connection: impl FnOnce(SocketAddrV4, SocketAddrV4) -> bool,
    ) -> Option<ownership_kernel::IngressRoute> {
        let owner = self.flow_owner(local, remote, Some(me))?;
        let slot = &self.slots[owner];
        let counts = slot.counts.load(Ordering::Acquire);
        if counts == 0 {
            return Some(if owner != me.0 {
                ownership_kernel::IngressRoute::HandOff {
                    target: owner,
                    held: false,
                    pending: false,
                    cookie_hops: 0,
                }
            } else {
                ownership_kernel::IngressRoute::Local { held: false }
            });
        }
        // When no active redirects exist (`held == 0`), an established local
        // connection on the RSS owner cannot collide with any in-flight pending
        // cookie handoff for another 4-tuple; bypass the mutex/map path.
        let local_exists = is_local_connection(local, remote);
        if owner == me.0 && unpack_held(counts) == 0 && local_exists {
            return Some(ownership_kernel::IngressRoute::Local { held: false });
        }
        let key = flow_key(local, remote);
        let mut redirected = lock(&slot.redirected);
        let record = redirected.snapshot(key, me.0);
        let (mutation, route) = ownership_kernel::decide_ingress_route(
            me.0,
            owner,
            local_exists,
            inlet_pending,
            record,
            |member| redirected.can_add_pending_ref(key, member),
        );
        if redirected.apply(key, mutation) {
            slot.publish_counts(&redirected);
        }
        Some(route)
    }
    fn route(
        &self,
        address: Ipv4Addr,
        me: Option<(usize, Ipv4Addr)>,
        port: Option<u16>,
        hash: impl FnOnce(&Toeplitz) -> u32,
    ) -> Option<usize> {
        match &self.ownership {
            Ownership::ByAddress => match me {
                Some((index, own)) if own == address => Some(index),
                _ => self.serving(address),
            },
            Ownership::Hashed { hash: toeplitz, table, tags, .. } => self.serves(address, me).then(|| {
                tags.as_ref()
                    .and_then(|t| port.and_then(|p| t.member(p)))
                    .unwrap_or_else(|| select(table, toeplitz, hash))
            }),
        }
    }
    fn serves(&self, address: Ipv4Addr, me: Option<(usize, Ipv4Addr)>) -> bool {
        match me {
            Some((_, own)) => own == address,
            None => self.serving(address).is_some(),
        }
    }
    fn tagged(&self, member: usize) -> Option<PortRule> {
        match &self.ownership {
            Ownership::Hashed { tags: Some(tags), .. } => tags.rule(member),
            _ => None,
        }
    }
    fn registers(&self) -> bool { !matches!(self.ownership, Ownership::ByAddress) }
    fn serving(&self, address: Ipv4Addr) -> Option<usize> {
        let word = present(address);
        self.slots.iter().position(|s| s.address.load(Ordering::Acquire) == word)
    }
}

/// Classification key deciding which member owns an arriving IPv4 packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Key {
    Local,
    Fragment { source: Ipv4Addr, destination: Ipv4Addr },
    Flow { local: SocketAddrV4, remote: SocketAddrV4, syn: bool, ack: bool, rst: bool },
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Route {
    pub(crate) to: Option<usize>,
    pub(crate) held: bool,
    pub(crate) pending: bool,
}

pub(crate) use ownership_kernel::{
    ClaimDecision, CookieReserve, IngressRoute, NonPendingHandoffDecision, PendingDecision,
    SynRedirectDecision,
};

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CookieRetarget {
    Pending(usize),
    Redirected(usize),
    None,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Redirect {
    To(usize),
    Stateless(usize),
    Full,
    Nobody,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Held {
    owner: usize,
    key: u64,
}

impl Held {
    pub(crate) fn key(self) -> u64 { self.key }
}

const ICMP: u8 = 1;
const TCP: u8 = 6;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;
const SYN_ACK_RST: u8 = 0x16;
const MORE: u16 = 0x2000;
const OFFSET: u16 = 0x1fff;

struct Header {
    len: usize,
    fragment: u16,
    protocol: u8,
    source: Ipv4Addr,
    destination: Ipv4Addr,
}

#[inline]
fn header(packet: &[u8]) -> Option<Header> {
    let first = *packet.first()?;
    let len = usize::from(first & 15) * 4;
    if first >> 4 != 4 || len < 20 || packet.len() < len {
        return None;
    }
    let addr = |i: usize| Ipv4Addr::new(packet[i], packet[i + 1], packet[i + 2], packet[i + 3]);
    Some(Header {
        len,
        fragment: u16::from_be_bytes([packet[6], packet[7]]),
        protocol: packet[9],
        source: addr(12),
        destination: addr(16),
    })
}

#[inline]
fn ports(transport: &[u8]) -> Option<(u16, u16)> {
    let p = transport.get(..4)?;
    Some((u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]])))
}

/// Classify a raw IPv4 packet (Ethernet padding allowed) for flow steering.
#[inline]
pub(crate) fn key(packet: &[u8]) -> Key {
    let Some(header) = header(packet) else { return Key::Local };
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let Some(payload) = packet.get(header.len..total) else { return Key::Local };
    if header.fragment & (MORE | OFFSET) != 0 {
        return Key::Fragment { source: header.source, destination: header.destination };
    }
    match header.protocol {
        TCP => match ports(payload) {
            Some((source, destination)) => {
                let flags = payload.get(13).copied().unwrap_or(0) & SYN_ACK_RST;
                Key::Flow {
                    local: SocketAddrV4::new(header.destination, destination),
                    remote: SocketAddrV4::new(header.source, source),
                    syn: flags == SYN,
                    ack: flags == ACK,
                    rst: (flags & RST) != 0,
                }
            }
            None => Key::Local,
        },
        ICMP => quoted(payload).unwrap_or(Key::Local),
        _ => Key::Local,
    }
}

fn quoted(message: &[u8]) -> Option<Key> {
    if !matches!(message.first()?, 3 | 4 | 5 | 11 | 12) {
        return None;
    }
    let quote = message.get(8..)?;
    let header = header(quote)?;
    if header.protocol != TCP || header.fragment & OFFSET != 0 {
        return None;
    }
    let (source, destination) = ports(quote.get(header.len..header.len + 8)?)?;
    Some(Key::Flow {
        local: SocketAddrV4::new(header.source, source),
        remote: SocketAddrV4::new(header.destination, destination),
        syn: false,
        ack: false,
        rst: false,
    })
}

#[derive(Clone, Copy)]
pub(crate) struct Handoff {
    pub(crate) timestamps: ntcp_io::PacketTimestamps,
    #[cfg(feature = "arrival-log")]
    pub(crate) poll_stamp: Option<crate::arrival::SavedStamp>,
    pub(crate) tcp_segment_size: Option<NonZeroU16>,
    pub(crate) fragment: bool,
    pub(crate) reassembled: Option<ntcp_host::Envelope>,
    pub(crate) syn: bool,
    pub(crate) ack: bool,
    pub(crate) rst: bool,
    pub(crate) held: bool,
    pub(crate) redirected: bool,
    pub(crate) pending_cookie: bool,
    pub(crate) cookie_hops: u8,
}

pub(crate) struct Member {
    shared: Arc<Shared>,
    index: usize,
    address: Ipv4Addr,
    listeners: usize,
    listening: HashMap<u16, (u8, u64, Arc<AtomicU64>, bool)>,
    initial_cookie_flags: AtomicU8,
    /// When to look once more at what the device has given back.
    look_at: Option<ntcp::Instant>,
}

pub(crate) struct Inlet {
    shared: Arc<Shared>,
    index: usize,
}

impl Inlet {
    #[inline]
    pub(crate) fn begin(&self) {
        let wake = &self.shared.slots[self.index].wake;
        if wake.woken.load(Ordering::Relaxed) {
            wake.woken.store(false, Ordering::Relaxed);
            fence(Ordering::SeqCst);
        }
    }
    #[inline]
    pub(crate) fn pending(&self) -> bool { !self.shared.slots[self.index].inbox.is_empty() }
    #[inline]
    pub(crate) fn drain(&self, budget: usize, f: impl FnMut(Handed<'_>, (Handoff, usize))) -> usize {
        self.shared.slots[self.index].inbox.drain_handed(budget, f)
    }
}

impl Member {
    fn me(&self) -> Option<(usize, Ipv4Addr)> { Some((self.index, self.address)) }
    #[cfg(test)]
    pub(crate) fn elsewhere(&self, key: Key) -> Route {
        let (to, held, pending) = match key {
            Key::Local => (None, false, false),
            Key::Fragment { source, destination } => (
                self.shared.route(destination, self.me(), None, |h| h.ipv4(source, destination)),
                false,
                false,
            ),
            Key::Flow { local, remote, .. } => self
                .shared
                .flow(local, remote, self.me())
                .map_or((None, false, false), |(to, held, pending)| (Some(to), held, pending)),
        };
        let to = to.filter(|&m| m != self.index);
        Route { to, held, pending: to.is_some() && pending }
    }
    #[cfg(test)]
    pub(crate) fn route_for_handoff(&self, key: Key) -> Route {
        match self.route_for_handoff_with_local(key, |_, _| false) {
            IngressRoute::Local { held } => Route { to: None, held, pending: false },
            IngressRoute::HandOff { target, held, pending, .. } => {
                Route { to: Some(target), held, pending }
            }
            IngressRoute::Drop => Route { to: None, held: false, pending: false },
        }
    }
    pub(crate) fn route_for_handoff_with_local(
        &self,
        key: Key,
        is_local_connection: impl FnOnce(SocketAddrV4, SocketAddrV4) -> bool,
    ) -> IngressRoute {
        match key {
            Key::Local => IngressRoute::Local { held: false },
            Key::Fragment { source, destination } => match self
                .shared
                .route(destination, self.me(), None, |h| h.ipv4(source, destination))
                .filter(|&m| m != self.index)
            {
                Some(target) => {
                    IngressRoute::HandOff { target, held: false, pending: false, cookie_hops: 0 }
                }
                None => IngressRoute::Local { held: false },
            },
            Key::Flow { local, remote, .. } => {
                let inlet_pending = !self.shared.slots[self.index].inbox.is_empty();
                self.shared
                    .flow_for_handoff_with_local(
                        local,
                        remote,
                        (self.index, self.address),
                        inlet_pending,
                        is_local_connection,
                    )
                    .unwrap_or(IngressRoute::Local { held: false })
            }
        }
    }
    pub(crate) fn rss_key_matches(&self, nic_key: &[u8]) -> bool {
        matches!(&self.shared.ownership, Ownership::Hashed { key, .. } if key.as_ref() == nic_key)
    }
    /// Fast-path ownership check for an unfragmented, optionless IPv4/TCP segment;
    /// defers bare SYNs and shares with active redirects (`held != 0`).
    /// Pending cookie handoffs do NOT disable this check: established local flows
    /// hit local endpoint lookup lock-free, while local misses check
    /// [`Self::has_steered_flows`].
    #[inline]
    pub(crate) fn fast_owns_plain_tcp(
        &self,
        dst_ip: Ipv4Addr,
        src_ip: Ipv4Addr,
        dst_port: u16,
        src_port: u16,
        syn: bool,
        trusted_rss_hash: Option<u32>,
    ) -> bool {
        if syn || dst_ip != self.address {
            return false;
        }
        let owner = match &self.shared.ownership {
            Ownership::ByAddress => self.index,
            Ownership::Hashed { hash, table, tags, .. } => {
                if let Some(member) = tags.as_ref().and_then(|t| t.member(dst_port)) {
                    member
                } else {
                    select(table, hash, |h| {
                        trusted_rss_hash.unwrap_or_else(|| h.ipv4_ports(src_ip, dst_ip, src_port, dst_port))
                    })
                }
            }
        };
        owner == self.index
            && unpack_held(self.shared.slots[self.index].counts.load(Ordering::Acquire)) == 0
    }
    /// Whether this member's RSS share has any active redirects or in-flight
    /// pending cookie handoffs. Checked only on cold local-lookup misses.
    #[inline]
    pub(crate) fn has_steered_flows(&self) -> bool {
        self.shared.slots[self.index].counts.load(Ordering::Acquire) != 0
    }
    pub(crate) fn owns(&self, port: u16, peer: SocketAddr) -> bool {
        let SocketAddr::V4(peer) = peer else { return true };
        self.shared
            .flow(SocketAddrV4::new(self.address, port), peer, self.me())
            .is_none_or(|(m, _, _)| m == self.index)
    }
    #[inline]
    pub(crate) fn has_cookie_listeners(&self) -> bool {
        self.shared.cookie_listeners.load(Ordering::Acquire) != 0
    }
    #[inline]
    pub(crate) fn cookie_listened(&self, port: u16) -> bool {
        self.shared.cookie_listened[usize::from(port) / 64].load(Ordering::Acquire) & 1 << (port % 64) != 0
    }
    #[inline]
    pub(crate) fn locally_cookie_listening(&self, port: u16) -> bool {
        self.listening
            .get(&port)
            .is_some_and(|&(flags, _, _, _)| (flags & LISTENER_COOKIES_ENABLED) != 0)
    }
    #[cfg(test)]
    #[inline]
    pub(crate) fn listener_cookie_epoch(&self, port: u16) -> Option<u64> {
        self.listening.get(&port).map(|&(_, epoch, _, _)| epoch)
    }
    #[inline]
    pub(crate) fn take_listener_cookie_sync(&mut self, port: u16) -> Option<(u64, Arc<AtomicU64>)> {
        let (_, epoch, last_cookie_us, synced) = self.listening.get_mut(&port)?;
        if *synced {
            return None;
        }
        *synced = true;
        Some((*epoch, last_cookie_us.clone()))
    }
    #[inline]
    pub(crate) fn unheard(&self, port: u16) -> bool {
        !self.listening.contains_key(&port) && self.listened(port)
    }
    fn select_cookie_listener(
        &self,
        registry: &Registry,
        local: SocketAddrV4,
        remote: SocketAddrV4,
    ) -> Option<usize> {
        let listeners = &registry.listening[registry.listeners(local.port())];
        let Ownership::Hashed { hash, .. } = &self.shared.ownership else { return None };
        if listeners.is_empty() {
            return None;
        }
        let h = hash.ipv4_ports(*remote.ip(), *local.ip(), remote.port(), local.port());
        let start = ((u64::from(h) * listeners.len() as u64) >> 32) as usize;
        let (_, listener, flags) = listeners[start];
        if listener != self.index && (flags & LISTENER_COOKIES_ENABLED) != 0 {
            return Some(listener);
        }
        for offset in 1..listeners.len() {
            let (_, candidate, cflags) = listeners[(start + offset) % listeners.len()];
            if candidate != self.index && (cflags & LISTENER_COOKIES_ENABLED) != 0 {
                return Some(candidate);
            }
        }
        None
    }
    pub(crate) fn listener_for_cookie_target(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
    ) -> Option<usize> {
        let registry = lock(&self.shared.registry);
        self.select_cookie_listener(&registry, local, remote)
    }
    pub(crate) fn reserve_pending_cookie(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
    ) -> CookieReserve {
        let Some(owner) = self.shared.flow_owner(local, remote, self.me()) else {
            return CookieReserve::None;
        };
        let registry = lock(&self.shared.registry);
        let candidate = self.select_cookie_listener(&registry, local, remote);
        let slot = &self.shared.slots[owner];
        let mut redirected = lock(&slot.redirected);
        let key = flow_key(local, remote);
        let record = redirected.snapshot(key, self.index);
        let can_insert = redirected.can_insert_pending();
        let (mutation, decision) = ownership_kernel::decide_unmatched_cookie_reserve(
            self.index,
            owner,
            candidate,
            |target| registry.is_cookie_listener(local.port(), target),
            record,
            can_insert,
            |member| redirected.can_add_pending_ref(key, member),
        );
        if redirected.apply(key, mutation) {
            slot.publish_counts(&redirected);
        }
        decision
    }
    pub(crate) fn resolve_pending_cookie(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        handoff_hops: u8,
        has_local_cookie_listener: bool,
        allow_retarget: bool,
    ) -> PendingDecision {
        let Some(owner) = self.shared.flow_owner(local, remote, self.me()) else {
            return PendingDecision::None;
        };
        let registry = lock(&self.shared.registry);
        let candidate = if !has_local_cookie_listener && allow_retarget {
            self.select_cookie_listener(&registry, local, remote)
        } else {
            None
        };
        let slot = &self.shared.slots[owner];
        let mut redirected = lock(&slot.redirected);
        let key = flow_key(local, remote);
        let record = redirected.snapshot(key, self.index);
        let can_insert = redirected.can_insert_pending();
        let (mutation, decision) = ownership_kernel::decide_pending_handoff(
            self.index,
            owner,
            handoff_hops,
            has_local_cookie_listener,
            allow_retarget,
            candidate,
            record,
            can_insert,
            |member| redirected.can_add_pending_ref(key, member),
        );
        if redirected.apply(key, mutation) {
            slot.publish_counts(&redirected);
        }
        decision
    }
    #[cfg(test)]
    pub(crate) fn retarget_pending_cookie(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        allow_retarget: bool,
    ) -> CookieRetarget {
        match self.resolve_pending_cookie(local, remote, 0, false, allow_retarget) {
            PendingDecision::Pending { target, .. } => CookieRetarget::Pending(target),
            PendingDecision::Redirected(holder) => CookieRetarget::Redirected(holder),
            PendingDecision::DeliverLocal { .. }
            | PendingDecision::RequeueSelf { .. }
            | PendingDecision::ForwardToOwner(_)
            | PendingDecision::Drop
            | PendingDecision::None => CookieRetarget::None,
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolve_non_pending_handoff(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        handoff_held: bool,
        handoff_syn: bool,
        handoff_redirected: bool,
        handoff_rst: bool,
        has_local_cookie_listener: bool,
        has_local_stateless_syn_listener: bool,
        allow_retarget: bool,
    ) -> NonPendingHandoffDecision {
        let Some(owner) = self.shared.flow_owner(local, remote, self.me()) else {
            return NonPendingHandoffDecision::DeliverLocal { still_held: handoff_held };
        };
        let slot = &self.shared.slots[owner];
        if owner == self.index && slot.counts.load(Ordering::Acquire) == 0 {
            return NonPendingHandoffDecision::DeliverLocal { still_held: false };
        }
        let registry = lock(&self.shared.registry);
        let candidate = if !has_local_cookie_listener && allow_retarget {
            self.select_cookie_listener(&registry, local, remote)
        } else {
            None
        };
        let mut redirected = lock(&slot.redirected);
        let key = flow_key(local, remote);
        let record = redirected.snapshot(key, self.index);
        let (mutation, decision) = ownership_kernel::decide_non_pending_handoff(
            self.index,
            owner,
            handoff_held,
            handoff_syn,
            handoff_redirected,
            handoff_rst,
            has_local_cookie_listener,
            has_local_stateless_syn_listener,
            allow_retarget,
            candidate,
            record,
            |member| redirected.can_add_pending_ref(key, member),
        );
        if redirected.apply(key, mutation) {
            slot.publish_counts(&redirected);
        }
        decision
    }
    pub(crate) fn release_pending_cookie(&self, local: SocketAddrV4, remote: SocketAddrV4) {
        self.release_pending_cookie_for(local, remote, self.index);
    }
    pub(crate) fn release_pending_cookie_for(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        member: usize,
    ) {
        let Some(owner) = self.shared.flow_owner(local, remote, self.me()) else {
            return;
        };
        let slot = &self.shared.slots[owner];
        if unpack_pending(slot.counts.load(Ordering::Acquire)) == 0 {
            return;
        }
        let mut redirected = lock(&slot.redirected);
        if redirected.sub_pending_ref(flow_key(local, remote), member) {
            slot.publish_counts(&redirected);
        }
    }
    pub(crate) fn claim_on_open(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        from_pending: bool,
        already_held_in_time_wait: bool,
    ) -> (ClaimDecision, Option<Held>) {
        let Some(owner) = self.shared.flow_owner(local, remote, self.me()) else {
            return (ClaimDecision::Accepted { hold_redirect: false }, None);
        };
        let slot = &self.shared.slots[owner];
        if owner == self.index && slot.counts.load(Ordering::Acquire) == 0 {
            return (ClaimDecision::Accepted { hold_redirect: false }, None);
        }
        let key = flow_key(local, remote);
        let mut redirected = lock(&slot.redirected);
        let record = redirected.snapshot(key, self.index);
        let can_insert = redirected.can_insert_redirect(key);
        let (mutation, decision) = ownership_kernel::decide_claim_on_open(
            self.index,
            owner,
            from_pending,
            already_held_in_time_wait,
            record,
            can_insert,
        );
        if redirected.apply(key, mutation) {
            slot.publish_counts(&redirected);
        }
        let held = (owner != self.index).then_some(Held { owner, key });
        (decision, held)
    }
    pub(crate) fn clear_pending_cookie(&self, local: SocketAddrV4, remote: SocketAddrV4) {
        let Some(owner) = self.shared.flow_owner(local, remote, self.me()) else {
            return;
        };
        let slot = &self.shared.slots[owner];
        if unpack_pending(slot.counts.load(Ordering::Acquire)) == 0 {
            return;
        }
        let mut redirected = lock(&slot.redirected);
        if redirected.remove_pending(flow_key(local, remote)) {
            slot.publish_counts(&redirected);
        }
    }
    pub(crate) fn redirect_syn(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
    ) -> SynRedirectDecision {
        let shared = &*self.shared;
        let registry = lock(&shared.registry);
        let listeners = &registry.listening[registry.listeners(local.port())];
        let Ownership::Hashed { hash, .. } = &shared.ownership else {
            return SynRedirectDecision::Nobody;
        };
        let selected = (!listeners.is_empty()).then(|| {
            let h = hash.ipv4_ports(*remote.ip(), *local.ip(), remote.port(), local.port());
            let (_, listener, flags) =
                listeners[((u64::from(h) * listeners.len() as u64) >> 32) as usize];
            debug_assert_ne!(listener, self.index);
            (listener, (flags & LISTENER_STATELESS_SYN) != 0)
        });
        let slot = &shared.slots[self.index];
        let mut redirected = lock(&slot.redirected);
        let key = flow_key(local, remote);
        let record = redirected.snapshot(key, self.index);
        let can_insert = redirected.can_insert_redirect(key);
        let (mutation, decision) =
            ownership_kernel::decide_syn_redirect(selected, record, can_insert);
        if redirected.apply(key, mutation) {
            slot.publish_counts(&redirected);
        }
        decision
    }
    #[cfg(test)]
    pub(crate) fn redirect(&self, local: SocketAddrV4, remote: SocketAddrV4) -> Redirect {
        match self.redirect_syn(local, remote) {
            SynRedirectDecision::To { holder, .. } => Redirect::To(holder),
            SynRedirectDecision::Stateless(listener) => Redirect::Stateless(listener),
            SynRedirectDecision::Full => Redirect::Full,
            SynRedirectDecision::Nobody => Redirect::Nobody,
        }
    }
    #[cfg(test)]
    pub(crate) fn claim(&self, held: Held) -> Result<bool> {
        let slot = &self.shared.slots[held.owner];
        let mut redirected = lock(&slot.redirected);
        let record = redirected.snapshot(held.key, self.index);
        let can_insert = redirected.can_insert_redirect(held.key);
        let (mutation, decision) = ownership_kernel::decide_claim_on_open(
            self.index,
            held.owner,
            true,
            false,
            record,
            can_insert,
        );
        if redirected.apply(held.key, mutation) {
            slot.publish_counts(&redirected);
        }
        match decision {
            ClaimDecision::Accepted { .. } => Ok(true),
            ClaimDecision::Rejected => {
                if record.holder.is_none() && !record.pending.is_some_and(|p| p.owner_claimed) {
                    Err(Error::Capacity)
                } else {
                    Ok(false)
                }
            }
        }
    }
    pub(crate) fn release_for(&self, local: SocketAddrV4, remote: SocketAddrV4, holder: usize) {
        let Some(owner) = self.shared.flow_owner(local, remote, self.me()) else {
            return;
        };
        let slot = &self.shared.slots[owner];
        let mut redirected = lock(&slot.redirected);
        if redirected.remove(flow_key(local, remote), holder) {
            slot.publish_counts(&redirected);
        }
    }
    pub(crate) fn held(&self, local: SocketAddrV4, remote: SocketAddrV4) -> Option<Held> {
        let owner = self.shared.flow_owner(local, remote, self.me())?;
        (owner != self.index).then(|| Held { owner, key: flow_key(local, remote) })
    }
    pub(crate) fn tuple(&self, held: Held) -> (SocketAddrV4, SocketAddrV4) {
        (
            SocketAddrV4::new(self.address, held.key as u16),
            SocketAddrV4::new(Ipv4Addr::from((held.key >> 32) as u32), (held.key >> 16) as u16),
        )
    }
    pub(crate) fn release(&self, held: Held) {
        let slot = &self.shared.slots[held.owner];
        let mut redirected = lock(&slot.redirected);
        if redirected.remove(held.key, self.index) {
            slot.publish_counts(&redirected);
        }
    }
    pub(crate) fn index(&self) -> usize { self.index }
    pub(crate) fn tagged(&self) -> Option<PortRule> { self.shared.tagged(self.index) }
    pub(crate) fn may_listen(&self, port: u16) -> bool {
        match &self.shared.ownership {
            Ownership::Hashed { tags: Some(tags), .. } => tags.member(port).is_none_or(|m| m == self.index),
            _ => true,
        }
    }
    #[inline]
    pub(crate) fn hand_off(&self, to: usize, packet: &[u8], handoff: Handoff) -> bool {
        let slot = &self.shared.slots[to];
        if slot.address.load(Ordering::Acquire) == 0 {
            return false;
        }
        // One that fits lies in the inbox's own storage. For a longer one the inbox allocates.
        let own = if packet.len() > self.shared.limits.packet_bytes { packet.len() } else { 0 };
        let Some(taken) = self.shared.take_packet(own) else { return false };
        if !slot.inbox.push(packet, (handoff, taken)) {
            self.shared.return_packet(taken);
            return false;
        }
        self.woke(to);
        true
    }
    /// Says whether the frame itself went. If there is no room for its buffer, a packet that fits the inbox's own
    /// storage goes there as a copy: with the limit full of what a flow has sent, its ACKs are what makes room.
    #[inline]
    pub(crate) fn hand_off_frame(&self, to: usize, frame: ntcp::RxFrame, handoff: Handoff) -> core::result::Result<bool, ntcp::RxFrame> {
        let slot = &self.shared.slots[to];
        if slot.address.load(Ordering::Acquire) == 0 {
            return Err(frame);
        }
        let Some(taken) = self.shared.take_packet(frame.truesize()) else {
            let fits = frame.len() <= self.shared.limits.packet_bytes;
            return if fits && self.hand_off(to, &frame, handoff) { Ok(false) } else { Err(frame) };
        };
        slot.inbox.push_frame(frame, (handoff, taken)).inspect_err(|_| self.shared.return_packet(taken))?;
        self.woke(to);
        Ok(true)
    }
    #[inline]
    fn woke(&self, to: usize) {
        fence(Ordering::SeqCst);
        let slot = &self.shared.slots[to];
        if slot.address.load(Ordering::Relaxed) == 0 {
            // It left meanwhile, and may have emptied its inbox before the packet was there.
            self.left_behind(to);
        }
        slot.wake.wake();
    }
    #[cold]
    #[inline(never)]
    fn left_behind(&self, to: usize) {
        let registry = lock(&self.shared.registry);
        let returned = self.shared.empty_inbox(&registry, to);
        drop(registry);
        if returned { self.wake_memory_waiters(); }
    }
    pub(crate) fn begin_sharing_buffer_memory(&self, endpoint: &mut ntcp::Endpoint) -> Result<()> {
        endpoint.begin_sharing_buffer_memory(&self.shared.memory, self.index)?;
        let initial_flags = match endpoint.syn_cookies() {
            ntcp::SynCookies::Off => 0,
            ntcp::SynCookies::Overflow => LISTENER_COOKIES_ENABLED,
            ntcp::SynCookies::Always => LISTENER_COOKIES_ENABLED | LISTENER_STATELESS_SYN,
        };
        self.initial_cookie_flags.store(initial_flags, Ordering::Relaxed);
        if self.shared.registers() {
            let keys = *self.shared.syn_cookie_keys.get_or_init(|| endpoint.syn_cookie_keys());
            endpoint.set_syn_cookie_keys(keys);
        }
        Ok(())
    }
    #[inline]
    pub(crate) fn set_handoff_memory_waiting(&self, waiting: bool) {
        self.shared.memory.set_handoff_waiting(self.index, waiting);
        if !waiting {
            self.shared.slots[self.index].handoff_memory_woken.store(false, Ordering::Relaxed);
        }
    }
    #[inline]
    pub(crate) fn handoff_returns(&self) -> Option<u64> {
        self.can_hand_off().then(|| self.shared.memory.handoff_returns())
    }
    pub(crate) fn arm_handoff_memory_wait(
        &self, endpoint: &ntcp::Endpoint, room: usize, before: Option<u64>, returned: bool,
    ) {
        let (new, after) = self.shared.memory.arm_handoff_wait(self.index);
        // A return can already be in the room sampled after refusal. Count even our own on
        // first registration, since a peer may have returned memory too. On a rearm peers
        // already see HANDOFF, so our own rollback must not keep us retrying.
        let changed = before.is_some_and(|n| n != after) && (new || !returned);
        if self.can_hand_off() && (endpoint.buffer_room() > room || changed) {
            self.shared.slots[self.index].wake_for_memory(true);
        }
    }
    #[inline]
    pub(crate) fn handoff_memory_woken(&self) -> bool {
        self.shared.slots[self.index]
            .handoff_memory_woken
            .load(Ordering::Acquire)
    }
    #[inline]
    pub(crate) fn take_handoff_memory_woken(&self) -> bool {
        self.shared.slots[self.index]
            .handoff_memory_woken
            .swap(false, Ordering::AcqRel)
    }
    pub(crate) fn wake_memory_waiters(&self) { self.shared.wake_memory_waiters(Some(self.index)); }
    #[cfg(test)]
    pub(crate) fn collect_left(&self) { self.shared.memory.collect_departed(); }
    /// As a drive ends. Only a drive hears of the chunks that a device has given back, so a member whose device `holds`
    /// some asks to be woken once somebody is short of memory, and one that is `short` wakes those that have asked. If
    /// somebody was short already, the member looks again at `again` before it asks once more.
    #[cold]
    pub(crate) fn device_holds(&mut self, holds: bool, short: bool, again: ntcp::Instant) {
        let shared = &self.shared;
        let slot = &shared.slots[self.index];
        self.look_at = (holds && (slot.look.swap(false, Ordering::AcqRel) || short)).then_some(again);
        let asks = holds && self.look_at.is_none();
        slot.asks_for_wake.store(asks, Ordering::Relaxed);
        if asks { shared.asks_for_wake.store(true, Ordering::Relaxed); }
        // Whoever comes second, the one that asks or the one that is short, sees what the other one has stored.
        fence(Ordering::SeqCst);
        if short && shared.asks_for_wake.swap(false, Ordering::AcqRel) {
            for slot in &shared.slots {
                if slot.asks_for_wake.swap(false, Ordering::AcqRel) {
                    slot.look.store(true, Ordering::Release);
                    slot.wake.wake();
                }
            }
        }
    }
    /// When a member whose device holds chunks is to look at `now` or `again` what it has given back.
    pub(crate) fn device_deadline(&self, short: bool, now: ntcp::Instant, again: ntcp::Instant) -> Option<ntcp::Instant> {
        if self.shared.slots[self.index].look.load(Ordering::Acquire) { return Some(now); }
        if short { Some(again) } else { self.look_at }
    }
    pub(crate) fn redirects(&self) -> bool { self.shared.registers() }
    #[inline]
    pub(crate) fn can_hand_off(&self) -> bool { self.shared.slots.len() > 1 }
    pub(crate) fn inlet(&self) -> Inlet { Inlet { shared: self.shared.clone(), index: self.index } }
    pub(crate) fn reassemble(&self, capacity: Option<usize>) -> Result<()> {
        if matches!(self.shared.ownership, Ownership::ByAddress) {
            return Ok(());
        }
        if capacity.is_some_and(|c| c > self.shared.limits.packet_bytes) {
            return Err(PACKET_BYTES);
        }
        let mut registry = lock(&self.shared.registry);
        if registry.reassembly.iter().flatten().any(|&c| c != capacity) {
            return Err(Error::InvalidConfig("members of hashed shared flows reassemble alike"));
        }
        registry.reassembly[self.index] = Some(capacity);
        Ok(())
    }
    pub(crate) fn set_wake(&self, file: Arc<File>) {
        let wake = &self.shared.slots[self.index].wake;
        *lock(&wake.file) = Some(file);
        wake.armed.store(true, Ordering::Relaxed);
    }
    #[inline]
    pub(crate) fn listened(&self, port: u16) -> bool {
        self.shared.listened[usize::from(port) / 64].load(Ordering::Acquire) & 1 << (port % 64) != 0
    }
    pub(crate) fn listen(&mut self, port: u16) {
        if !self.shared.registers() { return; }
        debug_assert!(self.listening.len() < self.listeners);
        let flags = self.initial_cookie_flags.load(Ordering::Relaxed);
        let (epoch, last_cookie_us) = lock(&self.shared.registry).listen(
            port,
            self.index,
            flags,
            &self.shared.listened,
            &self.shared.cookie_listened,
            &self.shared.cookie_listeners,
        );
        self.listening.insert(port, (flags, epoch, last_cookie_us, false));
    }
    #[inline]
    pub(crate) fn set_listener_cookie_flags(&mut self, port: u16, flags: u8) {
        if let Some((cur, _, _, _)) = self.listening.get_mut(&port)
            && *cur != flags
        {
            *cur = flags;
            lock(&self.shared.registry).set_cookie_flags(
                port,
                self.index,
                flags,
                &self.shared.cookie_listened,
                &self.shared.cookie_listeners,
            );
        }
    }
    pub(crate) fn unlisten(&mut self, port: u16) {
        if self.listening.remove(&port).is_none() {
            return;
        }
        lock(&self.shared.registry).unlisten(
            port,
            self.index,
            &self.shared.listened,
            &self.shared.cookie_listened,
            &self.shared.cookie_listeners,
        );
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        let slot = &self.shared.slots[self.index];
        let mut registry = lock(&self.shared.registry);
        for &port in self.listening.keys() {
            registry.unlisten(
                port,
                self.index,
                &self.shared.listened,
                &self.shared.cookie_listened,
                &self.shared.cookie_listeners,
            );
        }
        for other in &self.shared.slots {
            let mut redirected = lock(&other.redirected);
            if other.counts.load(Ordering::Relaxed) != 0 {
                redirected.purge(self.index);
                other.publish_counts(&redirected);
            }
        }
        registry.reserved -= self.listeners;
        registry.reassembly[self.index] = None;
        slot.address.store(0, Ordering::Release);
        slot.wake.armed.store(false, Ordering::Relaxed);
        *lock(&slot.wake.file) = None;
        // Whoever pushes a packet after this finds no address any more.
        fence(Ordering::SeqCst);
        let returned = self.shared.empty_inbox(&registry, self.index);
        drop(registry);
        if returned { self.wake_memory_waiters(); }
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct PendingEntrySnap {
    pub(crate) key: u64,
    pub(crate) target: Option<usize>,
    pub(crate) owner_claimed: bool,
    pub(crate) target_gen: u8,
    pub(crate) total: u32,
    pub(crate) holders: Vec<(usize, u32)>,
}

#[cfg(test)]
impl PendingEntrySnap {
    pub(crate) fn member_refs(&self, member: usize) -> u32 {
        self.holders
            .iter()
            .find_map(|&(m, c)| (m == member).then_some(c))
            .unwrap_or(0)
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct HandoffSnap {
    pub(crate) key: Option<u64>,
    pub(crate) flags: u8,
    pub(crate) seq: u32,
    pub(crate) payload_len: u16,
    pub(crate) syn: bool,
    pub(crate) ack: bool,
    pub(crate) rst: bool,
    pub(crate) held: bool,
    pub(crate) redirected: bool,
    pub(crate) pending_cookie: bool,
    pub(crate) cookie_hops: u8,
}

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct SlotSnap {
    pub(crate) counts_held: usize,
    pub(crate) counts_pending: usize,
    pub(crate) redirects: Vec<(u64, usize)>,
    pub(crate) pending: Vec<PendingEntrySnap>,
    pub(crate) inbox: Vec<HandoffSnap>,
}

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct SharedFlowsInternalSnap {
    pub(crate) listening: Vec<(u16, usize, u8)>,
    pub(crate) port_epochs: Vec<(u16, u64)>,
    pub(crate) cookie_listeners_count: usize,
    pub(crate) slots: Vec<SlotSnap>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::summed_memory;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
    const MTU: usize = 64;

    fn ipv4(len: usize, total: usize, frag: u16, proto: u8, src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut h = vec![0; len];
        h[0] = 0x40 | (len / 4) as u8;
        h[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        h[6..8].copy_from_slice(&frag.to_be_bytes());
        h[8] = 64;
        h[9] = proto;
        h[12..16].copy_from_slice(&src.octets());
        h[16..20].copy_from_slice(&dst.octets());
        h
    }
    fn tcp(src: u16, dst: u16, len: usize) -> Vec<u8> {
        let mut s = vec![0; len.max(4)];
        s[..2].copy_from_slice(&src.to_be_bytes());
        s[2..4].copy_from_slice(&dst.to_be_bytes());
        s.truncate(len);
        s
    }
    fn packet(frag: u16, proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = ipv4(20, 20 + payload.len(), frag, proto, REMOTE, LOCAL);
        p.extend_from_slice(payload);
        p
    }
    fn seg(remote: SocketAddrV4, local_port: u16) -> Vec<u8> {
        let mut p = ipv4(20, 40, 0, TCP, *remote.ip(), LOCAL);
        p.extend_from_slice(&tcp(remote.port(), local_port, 20));
        p
    }
    fn icmp(kind: u8, quote: &[u8]) -> Vec<u8> {
        let mut p = ipv4(20, 28 + quote.len(), 0, ICMP, ROUTER, LOCAL);
        p.extend_from_slice(&[kind, 0, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(quote);
        p
    }
    fn sent(len: usize, frag: u16, proto: u8, transport: usize) -> Vec<u8> {
        let mut q = ipv4(len, 1500, frag, proto, LOCAL, REMOTE);
        q.extend_from_slice(&tcp(40000, 80, transport));
        q
    }
    fn flow(local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16)) -> Key {
        Key::Flow { local: SocketAddrV4::new(local.0, local.1), remote: SocketAddrV4::new(remote.0, remote.1), syn: false, ack: false, rst: false }
    }
    fn limits(members: usize) -> SharedFlowLimits { SharedFlowLimits::new(members, 2, MTU, 2, summed_memory(members, &Default::default())) }
    fn hashed(members: usize, table: Vec<usize>) -> SharedFlows {
        SharedFlows::new(FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table }, limits(members)).unwrap()
    }
    fn tagged(members: usize, table: Vec<usize>, prefix: u16, prefix_mask: u16) -> Result<SharedFlows> {
        SharedFlows::new(FlowOwnership::TaggedPorts { key: DEFAULT_FLOW_KEY.to_vec(), table, prefix, prefix_mask }, limits(members))
    }
    fn join_all(flows: &SharedFlows, n: usize, listeners: usize) -> Vec<Member> {
        (0..n).map(|k| flows.join(k, LOCAL.into(), MTU, listeners).unwrap()).collect()
    }
    fn handoff() -> Handoff {
        Handoff {
            #[cfg(feature = "arrival-log")]
            poll_stamp: None,
            timestamps: Default::default(), tcp_segment_size: None, fragment: false, reassembled: None,
            syn: false, ack: false, rst: false, held: false, redirected: false, pending_cookie: false, cookie_hops: 0,
        }
    }
    fn assert_invalid<T>(res: Result<T>) { assert!(matches!(res, Err(Error::InvalidConfig(_)))); }
    fn assert_owner(members: &[Member], port: u16, remote: SocketAddrV4, owner: usize) {
        let segment = seg(remote, port);
        for m in members {
            assert_eq!(m.to(key(&segment)), (owner != m.index).then_some(owner));
            assert_eq!(m.owns(port, remote.into()), owner == m.index);
        }
    }
    impl Member {
        fn to(&self, key: Key) -> Option<usize> { self.elsewhere(key).to }
    }

    #[test]
    fn key_parses_tcp_fragments_and_icmp_and_rejects_malformed() {
        for frag in [0, 0x4000] {
            assert_eq!(key(&packet(frag, TCP, &tcp(40000, 80, 20))), flow((LOCAL, 80), (REMOTE, 40000)));
        }
        let mut padded = ipv4(28, 32, 0, TCP, REMOTE, LOCAL);
        padded.extend_from_slice(&tcp(1, 2, 4));
        padded.resize(46, 0xee);
        assert_eq!(key(&padded), flow((LOCAL, 2), (REMOTE, 1)));
        for (word, proto) in [(MORE, TCP), (MORE | 185, TCP), (370, TCP), (0x4000 | 3, TCP), (MORE, 17), (MORE, ICMP)] {
            assert_eq!(key(&packet(word, proto, &tcp(40000, 80, 24))), Key::Fragment { source: REMOTE, destination: LOCAL });
        }
        for kind in [3, 4, 5, 11, 12] {
            assert_eq!(key(&icmp(kind, &sent(20, 0, TCP, 8))), flow((LOCAL, 40000), (REMOTE, 80)));
        }
        for (len, word) in [(24, 0), (20, MORE), (20, 0x4000), (32, MORE | 0x4000)] {
            assert_eq!(key(&icmp(3, &sent(len, word, TCP, 8))), flow((LOCAL, 40000), (REMOTE, 80)));
        }
        let segment = packet(0, TCP, &tcp(40000, 80, 20));
        let mut short = ipv4(20, 22, 0, TCP, REMOTE, LOCAL);
        short.extend_from_slice(&tcp(40000, 80, 4));
        let mut short_total = segment.clone();
        short_total[2..4].copy_from_slice(&19u16.to_be_bytes());
        let mut v6 = segment.clone();
        v6[0] = 0x60;
        let mut bad_quote = sent(20, 0, TCP, 8);
        bad_quote[0] = 0x65;
        for bad in [
            &segment[..19], &segment[..39], &[], &short, &short_total, &v6,
            &packet(0, 17, &tcp(53, 53, 8)), &icmp(8, &[0; 8]), &icmp(0, &sent(20, 0, TCP, 8)),
            &icmp(3, &sent(20, 0, TCP, 7)), &icmp(3, &sent(24, 0, TCP, 0)[..22]),
            &icmp(3, &sent(20, 185, TCP, 8)), &icmp(3, &sent(20, MORE | 1, TCP, 8)),
            &icmp(11, &sent(20, 0, 17, 8)), &icmp(3, &bad_quote), &icmp(3, &[]),
        ] {
            assert_eq!(key(bad), Key::Local);
        }
        for ihl in [0, 4, 15] {
            let mut bad = segment.clone();
            bad[0] = 0x40 | ihl;
            assert_eq!(key(&bad), Key::Local);
        }
    }

    #[test]
    fn hashed_and_single_member_tables_route_flows_and_fragments() {
        let flows = hashed(2, vec![0, 1, 1, 0]);
        let toeplitz = Toeplitz::new(&DEFAULT_FLOW_KEY).unwrap();
        let (local, remote) = (SocketAddrV4::new(LOCAL, 80), SocketAddrV4::new(REMOTE, 40000));
        assert_eq!((flows.owner(local, remote), flows.reassembler(REMOTE, LOCAL)), (None, None));
        let members = join_all(&flows, 2, 1);
        let owner = [0, 1, 1, 0][toeplitz.ipv4_ports(REMOTE, LOCAL, 40000, 80) as usize & 3];
        let reassembler = [0, 1, 1, 0][toeplitz.ipv4(REMOTE, LOCAL) as usize & 3];
        assert_eq!((flows.owner(local, remote), flows.reassembler(REMOTE, LOCAL)), (Some(owner), Some(reassembler)));
        assert_owner(&members, 80, remote, owner);
        for m in &members {
            assert_eq!(m.to(key(&packet(MORE, TCP, &[0; 8]))), (reassembler != m.index).then_some(reassembler));
            assert_eq!(m.to(Key::Local), None);
        }
        let other = SocketAddrV4::new(ROUTER, 80);
        assert_eq!((flows.owner(other, remote), members[0].to(Key::Flow { local: other, remote, syn: false, ack: false, rst: false })), (None, None));
        let c = hashed(3, vec![0, 1, 2, 0]);
        let _c0 = c.join(0, LOCAL.into(), MTU, 0).unwrap();
        assert_invalid(c.join(1, REMOTE.into(), MTU, 0));

        for table in [vec![0], vec![0; 8]] {
            let (one, two) = (hashed(1, table.clone()), tagged(2, table, 0xc000, 0xc000).unwrap());
            let (m1, m2) = (join_all(&one, 1, 0), join_all(&two, 2, 0));
            for port in (0..=u16::MAX).step_by(61).chain([0xc000, 0xc001]) {
                let local = SocketAddrV4::new(LOCAL, port);
                let owner2 = (port & 0xc000 == 0xc000).then_some(usize::from(port & 1)).unwrap_or(0);
                for remote in [SocketAddrV4::new(REMOTE, 80), SocketAddrV4::new(ROUTER, 40000)] {
                    assert_eq!((one.owner(local, remote), two.owner(local, remote)), (Some(0), Some(owner2)));
                    assert_owner(&m1, port, remote, 0);
                    assert_owner(&m2, port, remote, owner2);
                }
            }
            let frag = key(&packet(MORE, TCP, &[0; 8]));
            assert_eq!((one.reassembler(REMOTE, LOCAL), m1[0].to(frag)), (Some(0), None));
            assert_eq!((two.reassembler(REMOTE, LOCAL), m2[0].to(frag), m2[1].to(frag)), (Some(0), None, Some(0)));
        }
    }

    #[test]
    fn flows_by_address_belong_to_the_member_addressed() {
        let flows = SharedFlows::new(FlowOwnership::ByAddress, limits(3)).unwrap();
        let a = flows.join(0, LOCAL.into(), MTU, 1).unwrap();
        let b = flows.join(2, ROUTER.into(), MTU, 1).unwrap();
        let remote = SocketAddrV4::new(REMOTE, 1234);
        assert_eq!((flows.owner(SocketAddrV4::new(LOCAL, 80), remote), flows.owner(SocketAddrV4::new(ROUTER, 80), remote)), (Some(0), Some(2)));
        assert_eq!((flows.reassembler(REMOTE, ROUTER), flows.reassembler(LOCAL, REMOTE)), (Some(2), None));
        assert_eq!((b.to(key(&packet(0, TCP, &tcp(1234, 80, 20)))), a.to(key(&packet(MORE, TCP, &[0; 8])))), (Some(0), None));
        assert!(a.owns(1, remote.into()) && b.owns(1, remote.into()));
        assert_invalid(flows.join(1, LOCAL.into(), MTU, 0));
        assert!(matches!(flows.join(1, "2001:db8::1".parse().unwrap(), MTU, 0), Err(Error::Unsupported(_))));
        assert_invalid(flows.join(2, REMOTE.into(), MTU, 0));
        assert_invalid(flows.join(3, REMOTE.into(), MTU, 0));
        drop(b);
        assert_eq!(flows.owner(SocketAddrV4::new(ROUTER, 80), remote), None);
        let mut quote = ipv4(20, 40, 0, TCP, ROUTER, REMOTE);
        quote.extend_from_slice(&tcp(80, 1234, 8));
        assert_eq!(a.to(key(&icmp(3, &quote))), None);
        let _b = flows.join(2, REMOTE.into(), MTU, 0).unwrap();
    }

    #[test]
    fn handoffs_reach_present_members_and_trigger_wakes() {
        let flows = hashed(2, vec![0, 1]);
        let [a, b]: [Member; 2] = join_all(&flows, 2, 0).try_into().ok().unwrap();
        let inlet = b.inlet();
        assert!(!inlet.pending());
        inlet.begin();
        assert!(a.hand_off(1, &[1, 2, 3], handoff()) && a.hand_off(1, &[4], handoff()));
        assert!(!a.hand_off(1, &[5], handoff()) && inlet.pending());
        let mut taken = Vec::new();
        assert_eq!(inlet.drain(8, |p, _| taken.push(match p { Handed::Bytes(b) => b.to_vec(), Handed::Frame(f) => f.to_vec() })), 2);
        assert_eq!(taken, [vec![1, 2, 3], vec![4]]);
        assert!(!inlet.pending() && a.hand_off(1, &[6], handoff()));
        drop((b, inlet));
        assert!(!a.hand_off(1, &[7], handoff()));
        let b = flows.join(1, LOCAL.into(), MTU, 0).unwrap();
        assert!(!b.inlet().pending());

        #[cfg(unix)]
        {
            use std::io::Read;
            let (mut reader, writer) = std::io::pipe().unwrap();
            assert!(a.hand_off(1, &[0], handoff()));
            b.set_wake(Arc::new(File::from(std::os::fd::OwnedFd::from(writer))));
            let inlet = b.inlet();
            inlet.begin();
            inlet.drain(8, |_, _| {});
            assert!(a.hand_off(1, &[1], handoff()) && a.hand_off(1, &[1], handoff()));
            inlet.begin();
            inlet.drain(8, |_, _| {});
            inlet.begin();
            assert!(a.hand_off(1, &[2], handoff()));
            drop((b, inlet, a, flows));
            let mut written = Vec::new();
            reader.read_to_end(&mut written).unwrap();
            assert_eq!(written.len(), 16);
        }
    }

    #[test]
    fn handoff_memory_wakes_for_packet_credit_returned_before_or_after_arming() {
        let flows = hashed(2, vec![0, 1]);
        let [member, peer]: [Member; 2] = join_all(&flows, 2, 0).try_into().ok().unwrap();
        let mut endpoint = ntcp::Endpoint::new(Default::default(), [1; 32], 0, |_| true).unwrap();
        member.begin_sharing_buffer_memory(&mut endpoint).unwrap();
        endpoint.finish_sharing_buffer_memory();
        let memory = flows.buffer_memory();
        let inlet = member.inlet();
        #[cfg(unix)]
        let reader = {
            let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
            reader.set_nonblocking(true).unwrap();
            member.set_wake(Arc::new(File::from(std::os::fd::OwnedFd::from(writer))));
            reader
        };
        let check_wake = |woken: bool| {
            assert_eq!(member.handoff_memory_woken(), woken);
            assert_eq!(flows.woken(0), woken);
            assert!(!memory.waiting(0) && !flows.woken(1));
            #[cfg(unix)]
            {
                use std::io::{ErrorKind, Read};
                let mut bytes = [0; 8];
                if woken {
                    (&reader).read_exact(&mut bytes).unwrap();
                    assert_eq!(u64::from_ne_bytes(bytes), 1);
                }
                assert_eq!((&reader).read(&mut bytes).unwrap_err().kind(), ErrorKind::WouldBlock);
            }
        };

        // The peer returns the packet between the room snapshot and registration.
        let before = memory.buffer_bytes();
        let full = endpoint.buffer_room();
        let taken = memory.take_packet(MTU).unwrap();
        let room = endpoint.buffer_room();
        assert_eq!(room + MTU, full);
        peer.shared.return_packet(taken);
        peer.wake_memory_waiters();
        assert_eq!(endpoint.buffer_room(), full);
        assert!(!memory.handoff_waiting(0));
        check_wake(false);
        member.arm_handoff_memory_wait(&endpoint, room, None, false);
        assert!(memory.handoff_waiting(0));
        check_wake(true);

        // A second arm with the same stale snapshot coalesces into the pending wake.
        member.arm_handoff_memory_wait(&endpoint, room, None, false);
        inlet.begin();
        assert!(member.take_handoff_memory_woken());
        assert!(!member.take_handoff_memory_woken());
        check_wake(false);

        // Neither unchanged nor reduced room warrants a retry. The next return does.
        member.arm_handoff_memory_wait(&endpoint, full, member.handoff_returns(), false);
        check_wake(false);
        let taken = memory.take_packet(MTU).unwrap();
        assert_eq!(endpoint.buffer_room(), room);
        member.arm_handoff_memory_wait(&endpoint, full, member.handoff_returns(), false);
        assert!(memory.handoff_waiting(0));
        check_wake(false);
        peer.shared.return_packet(taken);
        peer.wake_memory_waiters();
        check_wake(true);
        inlet.begin();
        member.set_handoff_memory_waiting(false);
        assert!(!memory.handoff_waiting(0));
        check_wake(false);

        // The peer returns the packet before we even sample room. On rearm let its scan
        // come last, so only the changed counter can account for the immediate wake.
        for armed in [false, true] {
            let taken = memory.take_packet(MTU).unwrap();
            let returns = member.handoff_returns();
            peer.shared.return_packet(taken);
            if !armed { peer.wake_memory_waiters(); }
            let sampled = endpoint.buffer_room();
            assert_eq!(sampled, full);
            assert_eq!(memory.handoff_waiting(0), armed);
            check_wake(false);
            member.arm_handoff_memory_wait(&endpoint, sampled, returns, false);
            check_wake(true);
            if armed { peer.wake_memory_waiters(); }
            inlet.begin();
            assert!(member.take_handoff_memory_woken());
            check_wake(false);
        }

        // Giving back our own charge on a retry must not schedule another retry.
        let returns = member.handoff_returns();
        endpoint.set_embedding_charge(MTU);
        endpoint.set_embedding_charge(0);
        let returned = endpoint.take_memory_returned();
        assert!(returned && member.handoff_returns() != returns);
        member.arm_handoff_memory_wait(&endpoint, full, returns, returned);
        check_wake(false);
        member.set_handoff_memory_waiting(false);
        assert_eq!(memory.buffer_bytes(), before);
    }

    #[test]
    fn redirected_flows_table_and_syn_redirect_lifecycle() {
        let mut table = Redirected::new(4, 4, 2).unwrap();
        for k in 0..4 { assert_eq!(table.insert(k, k as usize % 2).unwrap(), k as usize % 2); }
        assert!(table.insert(0, 9).unwrap() == 0 && table.insert(99, 0).is_err());
        assert!(!table.remove(0, 1) && table.remove(0, 0) && table.get(0).is_none());
        table.purge(1);
        assert_eq!((table.get(1), table.get(2), table.get(3)), (None, Some(0), None));
        let mut none = Redirected::new(0, 0, 2).unwrap();
        assert!(none.insert(1, 0).is_err() && none.get(1).is_none() && !none.remove(1, 0));
        none.purge(0);

        let flows = hashed(3, vec![0, 1, 2, 0]);
        let mut members = join_all(&flows, 3, 2);
        let local = SocketAddrV4::new(LOCAL, 80);
        let remotes: Vec<_> = (40000..)
            .map(|p| SocketAddrV4::new(REMOTE, p))
            .filter(|&r| flows.owner(local, r) == Some(0))
            .take(3)
            .collect();
        assert!(!members[0].unheard(80) && members[0].redirect(local, remotes[0]) == Redirect::Nobody);
        members[1].listen(80);
        members[2].listen(80);
        assert!(members[0].unheard(80) && !members[1].unheard(80));
        let toeplitz = Toeplitz::new(&DEFAULT_FLOW_KEY).unwrap();
        let mut holders = Vec::new();
        for &remote in &remotes[..2] {
            let expected = 1 + ((u64::from(toeplitz.ipv4_ports(REMOTE, LOCAL, remote.port(), 80)) * 2) >> 32) as usize;
            assert_eq!(members[0].redirect(local, remote), Redirect::To(expected));
            members[3 - expected].unlisten(80);
            assert_eq!(members[0].redirect(local, remote), Redirect::To(expected));
            members[3 - expected].listen(80);
            assert_eq!(flows.owner(local, remote), Some(expected));
            assert_eq!(members[0].elsewhere(Key::Flow { local, remote, syn: false, ack: false, rst: false }), Route { to: Some(expected), held: true, pending: false });
            assert!(members[expected].owns(80, remote.into()) && !members[0].owns(80, remote.into()));
            holders.push(expected);
        }
        assert_eq!((flows.redirected(0), members[0].redirect(local, remotes[2])), (2, Redirect::Full));
        let held = members[holders[0]].held(local, remotes[0]).unwrap();
        members[3 - holders[0]].release(held);
        assert_eq!(flows.redirected(0), 2);
        members[holders[0]].release(held);
        assert_eq!((flows.redirected(0), flows.owner(local, remotes[0]), members[0].held(local, remotes[0])), (1, Some(0), None));
        drop(members.remove(holders[1]));
        assert_eq!((flows.redirected(0), flows.owner(local, remotes[1])), (0, Some(0)));
    }

    #[test]
    fn listeners_join_checks_and_reassembly_bounds() {
        let flows = hashed(2, vec![0, 1]);
        let [mut a, mut b]: [Member; 2] = join_all(&flows, 2, 2).try_into().ok().unwrap();
        a.listen(80);
        b.listen(80);
        a.listen(443);
        assert!(a.listened(80) && b.listened(443));
        a.unlisten(80);
        assert!(b.listened(80));
        b.unlisten(80);
        assert!(!a.listened(80));
        b.listen(8080);
        drop(b);
        assert!(!a.listened(8080) && a.listened(443));
        a.unlisten(443);
        assert!(!a.listened(443));

        let by_addr = SharedFlows::new(FlowOwnership::ByAddress, limits(2)).unwrap();
        let mut a = by_addr.join(0, LOCAL.into(), MTU, 1).unwrap();
        let b = by_addr.join(1, ROUTER.into(), MTU, 1).unwrap();
        a.listen(80);
        assert!(!b.listened(80));
        a.unlisten(80);
        a.reassemble(Some(MTU + 1)).unwrap();

        let flows = hashed(3, vec![0, 1, 0, 1]);
        assert_invalid(flows.join(2, LOCAL.into(), MTU, 0));
        assert_invalid(flows.join(1, LOCAL.into(), MTU + 1, 0));
        let _a = flows.join(0, LOCAL.into(), MTU, 0).unwrap();
        let b = flows.join(1, LOCAL.into(), MTU, 0).unwrap();
        assert_invalid(b.reassemble(Some(MTU + 1)));
        b.reassemble(Some(MTU)).unwrap();

        let tags = tagged(3, vec![0, 1], 0xc000, 0xc000).unwrap();
        let _c = tags.join(2, LOCAL.into(), MTU, 0).unwrap();
        assert_eq!(tags.owner(SocketAddrV4::new(LOCAL, 0xc002), SocketAddrV4::new(REMOTE, 80)), Some(2));
    }

    #[test]
    fn tagged_ports_routing_icmp_validation_and_range_search() {
        let toeplitz = Toeplitz::new(&DEFAULT_FLOW_KEY).unwrap();
        let remotes = [SocketAddrV4::new(REMOTE, 80), SocketAddrV4::new(ROUTER, 40000)];
        for (n, low) in [(1, 0), (2, 1), (3, 3), (4, 3), (8, 7)] {
            let table: Vec<usize> = (0..8).map(|i| i % n).collect();
            let flows = tagged(n, table.clone(), 0xc000, 0xc000).unwrap();
            let members = join_all(&flows, n, 0);
            for k in 0..n {
                let rule = (0xc000 | k as u16, 0xc000 | low);
                assert_eq!((flows.port_rule(k), members[k].tagged().map(|r| (r.value, r.mask))), (Some(rule), Some(rule)));
            }
            assert_eq!(flows.port_rule(n), None);
            for port in 0..=u16::MAX {
                let tag = Some(usize::from(port & low)).filter(|&m| port & 0xc000 == 0xc000 && m < n);
                assert!((0..n).filter(|&k| { let (v, m) = flows.port_rule(k).unwrap(); port & m == v }).eq(tag));
                for m in &members { assert_eq!(m.may_listen(port), tag.is_none_or(|t| t == m.index)); }
                if port % 61 != 0 && port < 0xfff0 { continue; }
                let local = SocketAddrV4::new(LOCAL, port);
                for remote in remotes {
                    let owner = tag.unwrap_or(table[toeplitz.ipv4_ports(*remote.ip(), LOCAL, remote.port(), port) as usize & 7]);
                    assert_eq!(flows.owner(local, remote), Some(owner));
                    assert_owner(&members, port, remote, owner);
                }
            }
            assert_eq!(flows.reassembler(REMOTE, LOCAL), Some(table[toeplitz.ipv4(REMOTE, LOCAL) as usize & 7]));
            assert_eq!(flows.owner(SocketAddrV4::new(ROUTER, 0xc000), remotes[0]), None);
            if n > 1 { assert_invalid(flows.join(n - 1, REMOTE.into(), MTU, 0)); }
        }
        let h_flows = hashed(2, vec![0, 1]);
        let h_member = h_flows.join(0, LOCAL.into(), MTU, 0).unwrap();
        assert!(h_flows.port_rule(0).is_none() && h_member.tagged().is_none() && h_member.may_listen(0xc001));
        assert_eq!(SharedFlows::new(FlowOwnership::ByAddress, limits(2)).unwrap().port_rule(0), None);

        let tflows = tagged(4, vec![0, 1, 2, 3], 0xc000, 0xc000).unwrap();
        let tmembers = join_all(&tflows, 4, 0);
        for tag in 0..4 {
            let port = 0xd000 | tag as u16;
            let mut quote = ipv4(20, 1500, 0x4000, TCP, LOCAL, REMOTE);
            quote.extend_from_slice(&tcp(port, 80, 8));
            for kind in [3, 4, 5, 11, 12] {
                let err = icmp(kind, &quote);
                assert_eq!(key(&err), flow((LOCAL, port), (REMOTE, 80)));
                for m in &tmembers { assert_eq!(m.to(key(&err)), (m.index != tag).then_some(tag)); }
            }
            assert_eq!(tflows.owner(SocketAddrV4::new(LOCAL, port), remotes[0]), Some(tag));
        }

        for (n, p, m) in [(1, 1, 1), (2, 0, 0x8000), (4, 0x8000, 0xfffc), (5, 0xc000, 0xfff8)] {
            assert!(tagged(n, vec![0], p, m).is_ok());
        }
        for (n, p, m) in [
            (2, 0, 0), (2, 0xc000, 0x8000), (2, 0xc001, 0xc001), (3, 0xc000, 0xc002),
            (4, 0xc000, 0xc002), (8, 0xc004, 0xc004), (1 << 16, 0, 0x8000), ((1 << 16) + 1, 0, 0x8000),
        ] {
            assert_invalid(tagged(n, vec![0], p, m));
        }
        for table in [vec![0, 1, 0], vec![0, 2]] { assert_invalid(tagged(2, table, 0xc000, 0xc000)); }
        assert_invalid(SharedFlows::new(
            FlowOwnership::TaggedPorts { key: vec![0; 15], table: vec![0], prefix: 0xc000, prefix_mask: 0xc000 },
            limits(1),
        ));

        for (value, mask) in [
            (0xc000, 0xc000), (0xc002, 0xc003), (0xc005, 0xc007), (0x0005, 0x000f),
            (0x8001, 0x8001), (0x0000, 0x0001), (0x1040, 0x5a5a), (0x0000, 0xffff), (0xffff, 0xffff),
        ] {
            let (rule, mut least) = (PortRule { value, mask }, None);
            for start in (0..=u16::MAX).rev() {
                if start & mask == value { least = Some(start); }
                assert_eq!(rule.first_in(start..=u16::MAX), least);
                if let Some(port) = least {
                    assert_eq!(rule.first_in(start..=port), Some(port));
                    if port > start { assert_eq!(rule.first_in(start..=port - 1), None); }
                }
            }
        }
        assert_eq!(PortRule { value: 0, mask: 1 }.first_in(RangeInclusive::new(5, 4)), None);
    }

    #[test]
    fn fast_owns_plain_tcp_uses_trusted_rss_hash_and_defers_syn_and_held() {
        let key_vec = DEFAULT_FLOW_KEY.to_vec();
        let flows = hashed(4, vec![0, 1, 2, 3]);
        let mut members = join_all(&flows, 4, 4);
        assert!(members[0].rss_key_matches(&key_vec) && !members[0].rss_key_matches(&[0u8; 40]));

        let h = Toeplitz::new(&key_vec).unwrap().ipv4_ports(REMOTE, LOCAL, 40000, 8080);
        let (owner, other) = ((h as usize) & 3, ((h as usize) + 1) & 3);
        assert!(members[owner].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, false, Some(h)));
        assert!(members[owner].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, false, None));
        assert!(!members[other].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, false, Some(h)));
        assert!(members[other].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, false, Some(other as u32)));
        assert!(!members[owner].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, true, Some(h)));
        assert!(!members[owner].fast_owns_plain_tcp(REMOTE, REMOTE, 8080, 40000, false, Some(h)));

        members[other].listen(8080);
        assert_eq!(members[owner].redirect(SocketAddrV4::new(LOCAL, 8080), SocketAddrV4::new(REMOTE, 40000)), Redirect::To(other));
        assert!(!members[owner].fast_owns_plain_tcp(LOCAL, REMOTE, 8080, 40000, false, Some(h)));

        let tflows = tagged(4, vec![0, 1, 2, 3], 0xc000, 0xc000).unwrap();
        let tmembers = join_all(&tflows, 4, 0);
        assert!(tmembers[2].fast_owns_plain_tcp(LOCAL, REMOTE, 0xc002, 40000, false, Some(0)));
        assert!(!tmembers[0].fast_owns_plain_tcp(LOCAL, REMOTE, 0xc002, 40000, false, Some(0)));
    }

    #[test]
    fn cookie_flags_epochs_rst_key_and_fast_owns_without_unheard() {
        let flows = hashed(3, vec![0, 1, 2, 0]);
        let mut members = join_all(&flows, 3, 4);
        let local = SocketAddrV4::new(LOCAL, 8080);
        let remote = (40_000..)
            .map(|p| SocketAddrV4::new(REMOTE, p))
            .find(|&r| flows.owner(local, r) == Some(1))
            .unwrap();
        let h = Toeplitz::new(&DEFAULT_FLOW_KEY)
            .unwrap()
            .ipv4_ports(*remote.ip(), LOCAL, remote.port(), 8080);

        // Configure member 0 and 2 with immediate Always flags.
        members[0]
            .initial_cookie_flags
            .store(LISTENER_COOKIES_ENABLED | LISTENER_STATELESS_SYN, Ordering::Relaxed);
        members[2]
            .initial_cookie_flags
            .store(LISTENER_COOKIES_ENABLED | LISTENER_STATELESS_SYN, Ordering::Relaxed);

        assert!(!members[1].has_cookie_listeners());
        assert!(!members[1].cookie_listened(8080));

        // Immediate flags published on listen() (P2 #6g) + bind-group cookie epoch assigned.
        members[0].listen(8080);
        let epoch1 = members[0].listener_cookie_epoch(8080).unwrap();
        assert!(epoch1 >= 1);
        assert!(members[1].has_cookie_listeners());
        assert!(members[1].cookie_listened(8080));
        assert_eq!(members[1].redirect(local, remote), Redirect::Stateless(0));
        assert_eq!(members[1].listener_for_cookie_target(local, remote), Some(0));

        // fast_owns_plain_tcp does NOT reject on unheard(8080): established fast path pays zero listener cost!
        assert!(members[1].fast_owns_plain_tcp(LOCAL, *remote.ip(), 8080, remote.port(), false, Some(h)));

        // Sibling listener joining active bind group shares the exact same cookie_epoch.
        members[2].listen(8080);
        assert_eq!(members[2].listener_cookie_epoch(8080), Some(epoch1));
        // Closing member 0 while member 2 stays open preserves the bind group epoch.
        members[0].unlisten(8080);
        assert!(members[1].has_cookie_listeners() && members[1].cookie_listened(8080));
        assert_eq!(members[1].listener_for_cookie_target(local, remote), Some(2));
        // Closing the last listener clears cookie_listened and bumps epoch on next bind group.
        members[2].unlisten(8080);
        assert!(!members[1].has_cookie_listeners() && !members[1].cookie_listened(8080));
        members[0].listen(8080);
        let epoch2 = members[0].listener_cookie_epoch(8080).unwrap();
        assert!(epoch2 > epoch1, "new bind group after full close must get a fresh cookie epoch");

        // Verify Key::Flow classifies bare RST and RST|ACK as rst=true, ack=false.
        let mut rst_pkt = seg(remote, 8080);
        rst_pkt[20 + 13] = RST;
        assert_eq!(
            key(&rst_pkt),
            Key::Flow { local, remote, syn: false, ack: false, rst: true }
        );
        rst_pkt[20 + 13] = RST | ACK;
        assert_eq!(
            key(&rst_pkt),
            Key::Flow { local, remote, syn: false, ack: false, rst: true }
        );
    }

    #[test]
    fn pending_cookie_reserve_retarget_promote_release_and_drop_purge() {
        let flows = hashed(3, vec![0, 1, 2, 0]);
        let mut members = join_all(&flows, 3, 4);
        let local = SocketAddrV4::new(LOCAL, 8080);
        let remotes: Vec<_> = (41_000..)
            .map(|p| SocketAddrV4::new(REMOTE, p))
            .filter(|&r| flows.owner(local, r) == Some(1))
            .take(3)
            .collect();
        let h0 = Toeplitz::new(&DEFAULT_FLOW_KEY)
            .unwrap()
            .ipv4_ports(*remotes[0].ip(), LOCAL, remotes[0].port(), 8080);

        for idx in [0, 2] {
            members[idx]
                .initial_cookie_flags
                .store(LISTENER_COOKIES_ENABLED | LISTENER_STATELESS_SYN, Ordering::Relaxed);
        }
        members[0].listen(8080);
        members[2].listen(8080);

        // Reserve pending cookie handoff from RSS owner (member 1).
        let CookieReserve::Pending { target: first_target, .. } =
            members[1].reserve_pending_cookie(local, remotes[0])
        else {
            panic!("expected pending cookie reservation");
        };
        assert!(first_target == 0 || first_target == 2);
        let other_target = 2 - first_target;
        assert_eq!(flows.redirected(1), 0, "pending reservation must not inflate active redirect count");
        assert_eq!(flows.owner(local, remotes[0]), Some(first_target));
        assert!(
            members[1].fast_owns_plain_tcp(LOCAL, *remotes[0].ip(), 8080, remotes[0].port(), false, Some(h0)),
            "pending cookie handoff must keep RSS owner plain-TCP fast path enabled for established flows"
        );
        assert!(
            members[1].has_steered_flows(),
            "local-miss check must still observe pending cookie handoffs"
        );

        // Unrelated established local flow bypasses pending mutex/map path on RSS owner when held == 0.
        let k_other = Key::Flow { local, remote: remotes[1], syn: false, ack: true, rst: false };
        assert_eq!(
            members[1].route_for_handoff_with_local(k_other, |_, _| true),
            IngressRoute::Local { held: false }
        );

        // Follow-up packet for pending flow misses local lookup and attaches to the same target (count 1 -> 2).
        let k0 = Key::Flow { local, remote: remotes[0], syn: false, ack: true, rst: false };
        assert_eq!(
            members[1].route_for_handoff(k0),
            Route { to: Some(first_target), held: false, pending: true }
        );

        // Target closes its listener -> retargets to sibling listener, preserving refcount.
        members[first_target].unlisten(8080);
        assert_eq!(
            members[first_target].retarget_pending_cookie(local, remotes[0], true),
            CookieRetarget::Pending(other_target)
        );
        // Second packet still in old target's inbox sees updated target immediately.
        assert_eq!(
            members[first_target].retarget_pending_cookie(local, remotes[0], true),
            CookieRetarget::Pending(other_target)
        );
        assert_eq!(flows.owner(local, remotes[0]), Some(other_target));

        // New target materializes connection and atomically promotes pending -> active redirect.
        let held = members[other_target].held(local, remotes[0]).unwrap();
        assert!(matches!(members[other_target].claim(held), Ok(true)));
        assert_eq!(flows.redirected(1), 1);
        assert!(
            !members[1].fast_owns_plain_tcp(LOCAL, *remotes[0].ip(), 8080, remotes[0].port(), false, Some(h0)),
            "active redirect (held > 0) must disable plain-TCP fast path on RSS owner"
        );
        assert!(members[1].has_steered_flows());
        assert_eq!(
            members[1].route_for_handoff(k0),
            Route { to: Some(other_target), held: true, pending: false }
        );

        // Invalid cookie path: reserve, attach, release twice -> cleanly returns to RSS owner.
        assert_eq!(
            members[1].reserve_pending_cookie(local, remotes[1]),
            CookieReserve::Pending { target: other_target, cookie_hops: 0 }
        );
        let k1 = Key::Flow { local, remote: remotes[1], syn: false, ack: true, rst: false };
        assert_eq!(
            members[1].route_for_handoff(k1),
            Route { to: Some(other_target), held: false, pending: true }
        );
        members[other_target].release_pending_cookie(local, remotes[1]);
        assert_eq!(flows.owner(local, remotes[1]), Some(other_target), "1 ref still pending");
        members[other_target].release_pending_cookie(local, remotes[1]);
        assert_eq!(flows.owner(local, remotes[1]), Some(1), "all refs released -> back to RSS owner");

        // Hop limit reached -> decrements pending and returns None (no livelock).
        assert_eq!(
            members[1].reserve_pending_cookie(local, remotes[2]),
            CookieReserve::Pending { target: other_target, cookie_hops: 0 }
        );
        assert_eq!(
            members[other_target].retarget_pending_cookie(local, remotes[2], false),
            CookieRetarget::None
        );
        assert_eq!(flows.owner(local, remotes[2]), Some(1));

        // Member drop purges pending entries targeting the dropped member.
        assert_eq!(
            members[1].reserve_pending_cookie(local, remotes[2]),
            CookieReserve::Pending { target: other_target, cookie_hops: 0 }
        );
        assert_eq!(flows.owner(local, remotes[2]), Some(other_target));
        drop(members.remove(other_target));
        assert_eq!(flows.owner(local, remotes[2]), Some(1));
        assert_eq!(flows.redirected(1), 0);
    }

    #[test]
    fn retargeted_old_worker_drop_cleans_unconsumed_pending_refcounts() {
        let flows = hashed(3, vec![0, 1, 2, 0]);
        let mut members: Vec<Option<Member>> = join_all(&flows, 3, 4).into_iter().map(Some).collect();
        let local = SocketAddrV4::new(LOCAL, 8080);
        let remote = (42_000..)
            .map(|p| SocketAddrV4::new(REMOTE, p))
            .find(|&r| flows.owner(local, r) == Some(1))
            .unwrap();
        for idx in [0, 2] {
            members[idx]
                .as_ref()
                .unwrap()
                .initial_cookie_flags
                .store(LISTENER_COOKIES_ENABLED | LISTENER_STATELESS_SYN, Ordering::Relaxed);
            members[idx].as_mut().unwrap().listen(8080);
        }

        // RSS owner (1) queues 2 pending packets to `first` (per-worker count: first=2).
        let CookieReserve::Pending { target: first, .. } =
            members[1].as_ref().unwrap().reserve_pending_cookie(local, remote)
        else {
            panic!("expected pending reserve");
        };
        let other = 2 - first;
        let k = Key::Flow { local, remote, syn: false, ack: true, rst: false };
        assert_eq!(
            members[1].as_ref().unwrap().route_for_handoff(k),
            Route { to: Some(first), held: false, pending: true }
        );

        // `first` unlistens and retargets packet 1 to `other` (per-worker counts: first=1, other=1).
        members[first].as_mut().unwrap().unlisten(8080);
        assert_eq!(
            members[first].as_ref().unwrap().retarget_pending_cookie(local, remote, true),
            CookieRetarget::Pending(other)
        );
        assert_eq!(flows.owner(local, remote), Some(other));

        // `first` drops while its 2nd queued packet is still unconsumed!
        // `Member::drop` MUST subtract `first`'s dangling ref (total 2 -> 1) without clearing `other`.
        drop(members[first].take());
        assert_eq!(flows.owner(local, remote), Some(other));
        assert!(members[1].as_ref().unwrap().has_steered_flows());

        // When `other` finishes its 1 packet and releases, total drops 1 -> 0 with ZERO leak!
        members[other].as_ref().unwrap().release_pending_cookie(local, remote);
        assert_eq!(flows.owner(local, remote), Some(1));
        assert!(
            !members[1].as_ref().unwrap().has_steered_flows(),
            "dropping retargeted old worker must not leak dangling pending refcount"
        );
    }

    /// A limit as given, beside the inboxes.
    fn sharing(high: usize, inbox_packets: usize) -> SharedFlows {
        let high = high + 2 * (inbox_packets + 1) * limits(2).packet_bytes;
        let buffer_memory = ntcp::BufferMemory { low: 1, pressure: high, high };
        SharedFlows::new(FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: vec![0, 1] }, SharedFlowLimits { inbox_packets, buffer_memory, ..limits(2) }).unwrap()
    }
    /// What the group has taken beside the inboxes.
    fn used(flows: &SharedFlows) -> usize {
        let l = flows.limits();
        flows.buffer_memory().buffer_bytes() - l.members * (l.inbox_packets + 1) * l.packet_bytes
    }

    #[test]
    fn packets_in_an_inbox_count_until_they_are_freed() {
        let flows = sharing(40_000, 8);
        let memory = flows.buffer_memory().clone();
        let mut members = join_all(&flows, 2, 0);
        let (short, long) = (vec![1; 60], vec![2; MTU + 500]);
        // A frame counts with its whole buffer, however little lies in it.
        let frame = |bytes: &[u8]| ntcp::RxFrame::from_vec({ let mut v = Vec::with_capacity(2_048); v.extend_from_slice(bytes); v });
        let size = |bytes: &[u8]| frame(bytes).truesize();
        // One that fits lies in the inbox's own storage. A longer one and a frame have memory of their own.
        assert!(members[0].hand_off(1, &short, handoff()) && used(&flows) == 0);
        assert!(members[0].hand_off(1, &long, handoff()) && used(&flows) == long.len());
        assert!(matches!(members[0].hand_off_frame(1, frame(&short), handoff()), Ok(true)));
        let held = long.len() + size(&short);
        assert!(size(&short) >= 2_048);
        assert_eq!((used(&flows), flows.inbox_bytes()), (held, held));

        // The rest of the limit is used up. There is no room for what would allocate, but an ACK gets through.
        let rest = memory.take_packet(40_000 - held).unwrap();
        assert!(!members[0].hand_off(1, &long, handoff()));
        assert!(matches!(members[0].hand_off_frame(1, frame(&long), handoff()), Err(back) if back[..] == long));
        assert!(matches!(members[0].hand_off_frame(1, frame(&short), handoff()), Ok(false)));
        assert_eq!((used(&flows), flows.inbox_bytes()), (40_000, held));
        memory.return_packet(rest);

        // Whoever takes them out has what they took.
        let mut got = Vec::new();
        members[1].inlet().drain(usize::MAX, |packet, (_, taken)| got.push((match packet { Handed::Bytes(b) => b.to_vec(), Handed::Frame(f) => f.to_vec() }, taken)));
        assert_eq!(got, [(short.clone(), 0), (long.clone(), long.len()), (short.clone(), size(&short)), (short.clone(), 0)]);
        assert_eq!((used(&flows), flows.inbox_bytes()), (held, 0));
        memory.return_packet(held);

        // A full inbox takes none, and its room is as before. A member that leaves frees all that it had not taken.
        while matches!(members[0].hand_off_frame(1, frame(&short), handoff()), Ok(true)) {}
        assert_eq!(used(&flows), 8 * size(&short));
        assert!(!members[0].hand_off(1, &long, handoff()) && used(&flows) == 8 * size(&short));
        members.pop();
        assert_eq!((used(&flows), flows.inbox_bytes()), (0, 0));
        assert!(!members[0].hand_off(1, &long, handoff()) && used(&flows) == 0);
    }

    /// The sender has seen the member, the member leaves, and only then the packet is there. Nobody drains that inbox any
    /// more, so the sender does.
    #[test]
    fn a_packet_that_comes_too_late_for_a_member_is_freed_by_its_sender() {
        let flows = sharing(10_000, 8);
        let memory = flows.buffer_memory().clone();
        let mut members = join_all(&flows, 2, 0);
        for joined_again in [false, true] {
            members.truncate(1);
            for (long, frame) in [(vec![2; MTU + 500], None), (vec![], Some(ntcp::RxFrame::copy_from_slice(&[1; 60])))] {
                // The second half of `hand_off` and of `hand_off_frame`.
                let taken = memory.take_packet(frame.as_ref().map_or(long.len(), ntcp::RxFrame::truesize)).unwrap();
                let inbox = &flows.shared.slots[1].inbox;
                assert!(match frame { Some(frame) => inbox.push_frame(frame, (handoff(), taken)).is_ok(), None => inbox.push(&long, (handoff(), taken)) });
                assert!(taken != 0 && used(&flows) == taken);
                // A new member finds nothing of its predecessor's, and the sender leaves the inbox to it.
                if joined_again { members.push(flows.join(1, LOCAL.into(), MTU, 0).unwrap()); }
                members[0].woke(1);
                assert_eq!((used(&flows), flows.inbox_bytes(), flows.shared.slots[1].inbox.is_empty()), (0, 0, true));
                members.truncate(1);
            }
        }
    }

    /// One member leaves and joins again and again while two threads hand it frames. None is left behind.
    #[test]
    fn a_packet_for_a_member_that_leaves_is_freed_by_one_of_both() {
        const HIGH: usize = 60_000;
        let flows = sharing(HIGH, 4);
        let memory = flows.buffer_memory().clone();
        let sender = flows.join(0, LOCAL.into(), MTU, 0).unwrap();
        let (sent, stop) = (AtomicUsize::new(0), AtomicBool::new(false));
        std::thread::scope(|scope| {
            for long in [false, true] {
                let (sender, sent, stop, flows) = (&sender, &sent, &stop, &flows);
                scope.spawn(move || {
                    let bytes = vec![3; if long { MTU + 1 } else { 100 }];
                    while !stop.load(Ordering::Relaxed) {
                        let went = if long { sender.hand_off(1, &bytes, handoff()) } else { sender.hand_off_frame(1, ntcp::RxFrame::copy_from_slice(&bytes), handoff()).is_ok() };
                        sent.fetch_add(usize::from(went), Ordering::Relaxed);
                        assert!(used(flows) <= HIGH);
                    }
                });
            }
            // On a busy machine the senders can start late.
            for round in (0..1_000_000).take_while(|&round| round < 3_000 || sent.load(Ordering::Relaxed) <= 1_000) {
                let member = flows.join(1, LOCAL.into(), MTU, 0).unwrap();
                for _ in 0..round % 4 {
                    member.inlet().drain(1, |packet, (_, taken)| { drop(packet); memory.return_packet(taken); });
                    std::thread::yield_now();
                }
                drop(member);
                if round % 16 == 0 { std::thread::yield_now(); }
            }
            stop.store(true, Ordering::Relaxed);
        });
        assert!(sent.into_inner() > 1_000);
        assert_eq!((used(&flows), flows.inbox_bytes()), (0, 0));
    }
}
