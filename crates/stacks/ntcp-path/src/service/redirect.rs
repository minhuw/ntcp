//! Redirect overrides (RFC 1122 3.2.2.2; RFC 4861 8.3, 7.3.3).

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Redirect {
    route: RouteId, link: LinkId, destination: ScopedAddress,
    dscp: Option<Dscp>, sender: ScopedAddress, target: ScopedAddress, generation: u64,
}
impl Redirect {
    pub(super) const fn target(self) -> ScopedAddress { self.target }
    pub(super) const fn generation(self) -> u64 { self.generation }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NeighborLoss { Unreachable, NotRouter }

impl PathService {
    pub(super) fn redirect_for(&self, route: RouteId, destination: ScopedAddress, dscp: Dscp) -> Option<Redirect> {
        let mut found = None;
        for &r in &self.redirects {
            if r.route == route && r.destination == destination {
                if r.dscp == Some(dscp) { return Some(r); }
                if r.dscp.is_none() { found = Some(r); }
            }
        }
        found
    }

    pub fn redirect(&mut self, key: PathKey, sender: ScopedAddress, target: ScopedAddress, type_of_service: bool) -> Result<(), Error> {
        self.validate_selection(key)?;
        let destination = key.forwarding_destination();
        if key.next_hop() != ResolvedNextHop::Address(sender) || sender == destination || target == sender
            || target.address.is_ipv4() != destination.address.is_ipv4()
            || target.zone.is_some_and(|z| z != key.link)
            || self.sources().any(|(_, own)| own == target)
        {
            return Err(Error::InvalidArgument);
        }
        let dscp = type_of_service.then_some(key.dscp);
        let existing = self.redirects.iter().position(|r| r.route == key.route() && r.destination == destination && r.dscp == dscp);
        let installs = dscp.is_some() || {
            let hop = match existing.map(|i| self.redirects[i]) {
                Some(g) => ResolvedNextHop::Address(g.target),
                None => match self.route(key.route())?.next_hop {
                    NextHop::OnLink => ResolvedNextHop::Address(destination),
                    NextHop::Gateway(g) => ResolvedNextHop::Address(g),
                    NextHop::Forwarder(id) => ResolvedNextHop::Forwarder(id),
                },
            };
            hop == ResolvedNextHop::Address(sender)
        };
        let replace = if installs {
            match existing {
                Some(i) => Some(i),
                None if self.redirects.len() < self.paths.slots.len() => None,
                None => Some(self.redirects.iter().enumerate().min_by_key(|(_, r)| r.generation).map(|(i, _)| i).ok_or(Error::Capacity)?),
            }
        } else { None };
        let moves = |i: usize, r: &Redirect| dscp.is_none() && Some(i) != replace
            && r.route == key.route() && r.destination == destination && r.dscp.is_some() && r.target == sender;
        let moved = self.redirects.iter().enumerate().filter(|(i, r)| moves(*i, r)).count();
        let changed = u64::try_from(moved + usize::from(installs)).map_err(|_| Error::Exhausted)?;
        self.generation.checked_add(changed).ok_or(Error::Exhausted)?;
        let revision = self.next_revision()?;
        let make = |dscp, generation| Redirect { route: key.route(), link: key.link, destination, dscp, sender, target, generation };
        for i in 0..self.redirects.len() {
            let next_dscp = if installs && Some(i) == replace { dscp } else if moves(i, &self.redirects[i]) { self.redirects[i].dscp } else { continue };
            let generation = self.next_generation()?;
            self.redirects[i] = make(next_dscp, generation);
            self.generation = generation;
        }
        if installs && replace.is_none() {
            let generation = self.next_generation()?;
            self.redirects.push(make(dscp, generation));
            self.generation = generation;
        }
        self.commit_revision(revision);
        Ok(())
    }

    pub fn end_redirects(&mut self, link: LinkId, neighbor: ScopedAddress, loss: NeighborLoss) -> Result<usize, Error> {
        let affected = |r: &Redirect| r.link == link && match loss {
            NeighborLoss::Unreachable => r.target == neighbor || r.sender == neighbor,
            NeighborLoss::NotRouter => r.target == neighbor && r.target != r.destination,
        };
        let ended = self.redirects.iter().filter(|r| affected(r)).count();
        if ended == 0 { return Ok(0); }
        let revision = self.next_revision()?;
        self.redirects.retain(|r| !affected(r));
        self.commit_revision(revision);
        Ok(ended)
    }

    pub fn redirect_router(&self, link: LinkId, neighbor: ScopedAddress) -> bool {
        self.redirects.iter().any(|r| r.link == link && r.target == neighbor && r.target != r.destination)
    }

    pub(super) fn forwarding_transition(&self, key: PathKey) -> bool {
        let current = if self.route_segments(key.route()).is_ok_and(<[_]>::is_empty) {
            self.resolve_via(key.request(), key.forwarding_destination())
        } else {
            self.resolve(key.request())
        };
        current.is_ok_and(|c| c.key != key && same_flow(c.key, key))
    }

    pub(super) fn prune_redirects(&mut self) {
        let mut write = 0;
        for read in 0..self.redirects.len() {
            let r = self.redirects[read];
            if self.route(r.route).is_ok_and(|rt| rt.link == r.link) && self.link(r.link).is_ok() {
                self.redirects[write] = r;
                write += 1;
            }
        }
        self.redirects.truncate(write);
    }
}

pub(super) fn same_flow(a: PathKey, b: PathKey) -> bool {
    PathKey { next_hop: b.next_hop, forwarding: b.forwarding, ..a } == b
}
