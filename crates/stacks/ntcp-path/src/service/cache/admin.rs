//! Owner administrative policy of forwarding routes and resolved paths (RFC 1191 6.6, RFC 8201 5.6).

use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdminPolicy { pub discovery_disabled: bool, pub estimate: Option<u32> }
impl AdminPolicy { pub const fn is_empty(self) -> bool { !self.discovery_disabled && self.estimate.is_none() } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicySource { Route, Path, RouteAndPath }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdministrativeEstimate { pub value: u32, pub source: PolicySource }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EffectivePolicy { pub discovery_disabled: Option<PolicySource>, pub estimate: Option<AdministrativeEstimate> }

impl EffectivePolicy {
    pub fn of(route: AdminPolicy, path: AdminPolicy) -> Self {
        let src = |r, p| match (r, p) {
            (true, true) => Some(PolicySource::RouteAndPath), (true, false) => Some(PolicySource::Route),
            (false, true) => Some(PolicySource::Path), _ => None,
        };
        let estimate = match (route.estimate, path.estimate) {
            (Some(r), Some(p)) => Some(AdministrativeEstimate { value: r.min(p), source: src(r <= p, p <= r).unwrap() }),
            (Some(value), None) => Some(AdministrativeEstimate { value, source: PolicySource::Route }),
            (None, Some(value)) => Some(AdministrativeEstimate { value, source: PolicySource::Path }),
            (None, None) => None,
        };
        Self { discovery_disabled: src(route.discovery_disabled, path.discovery_disabled), estimate }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EstimateProvenance { Unlearned, Learned, OwnerTrustedApplication, Administrative }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcceptedEstimate { pub value: u32, pub provenance: EstimateProvenance }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminTarget { Route(RouteId), Path(PathId) }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdminChange { pub target: AdminTarget, pub expected: u64, pub policy: AdminPolicy }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdminPlan { change: AdminChange, revision: u64, admin_revision: u64, generation: u64, restriction: Option<u64> }
impl AdminPlan {
    pub const fn change(self) -> AdminChange { self.change }
    pub const fn is_noop(self) -> bool { self.generation == self.change.expected }
    pub const fn generation(self) -> u64 { self.generation }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteAdministration { pub route: RouteId, pub definition: Route, pub policy: AdminPolicy, pub generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathAdministration {
    pub snapshot: PathSnapshot, pub pins: usize, pub policy: AdminPolicy, pub generation: u64,
    pub route_policy: Option<AdminPolicy>, pub effective: EffectivePolicy, pub accepted: Option<AcceptedEstimate>,
}

#[derive(Clone, Copy, Default)]
pub(in crate::service) struct RouteAdmin {
    route_generation: u64, pub(super) policy: AdminPolicy, generation: u64, pub(super) hold: u64, pub(super) restriction: Option<u32>,
}
#[derive(Clone, Copy, Default)]
pub(in crate::service) struct PathAdmin { pub(super) policy: AdminPolicy, pub(super) generation: u64 }

impl PathService {
    pub(in crate::service) fn route_admin(&self, route: RouteId) -> Option<RouteAdmin> {
        let r = *self.route_admin.get(route.0.slot)?;
        (route.0.context == self.context && r.route_generation == route.0.generation.get() && self.route(route).is_ok()).then_some(r)
    }
    pub(in crate::service) fn route_administration(&self, route: RouteId) -> Result<RouteAdministration, Error> {
        let (definition, r) = (self.route(route)?, self.route_admin(route).unwrap_or_default());
        Ok(RouteAdministration { route, definition, policy: r.policy, generation: r.generation })
    }
    pub fn route_administrations(&self) -> impl Iterator<Item = RouteAdministration> + '_ {
        self.routes.iter_live(self.context).map(|(h, _)| self.route_administration(RouteId(h)).unwrap())
    }

    pub fn select_route(&self, destination: IpPrefix) -> Result<RouteId, Error> {
        let mut found = None;
        for route in self.route_administrations() {
            if route.definition.destination == destination {
                if found.is_some() { return Err(Error::Ambiguous); }
                found = Some(route.route);
            }
        }
        found.ok_or(Error::NoRoute)
    }

    pub fn path_administration(&self, path: PathId) -> Result<PathAdministration, Error> {
        let cached = self.paths.get(self.context, path.0)?;
        let snapshot = cached.snapshot;
        let route_policy = self.route_admin(snapshot.key.route()).map(|r| r.policy);
        let accepted = (snapshot.status == PathStatus::Valid).then(|| {
            let value = cached.accepted_estimate();
            let provenance = if value < cached.network_estimate() { EstimateProvenance::Administrative }
                else if snapshot.learned_mtu.is_some() && snapshot.learned_mtu == cached.application_mtu { EstimateProvenance::OwnerTrustedApplication }
                else if snapshot.learned_mtu.is_some() { EstimateProvenance::Learned }
                else { EstimateProvenance::Unlearned };
            AcceptedEstimate { value, provenance }
        });
        Ok(PathAdministration {
            snapshot, pins: cached.pins, policy: cached.admin.policy, generation: cached.admin.generation,
            route_policy, effective: EffectivePolicy::of(route_policy.unwrap_or_default(), cached.admin.policy), accepted,
        })
    }

    pub fn path_administrations(&self) -> impl Iterator<Item = PathAdministration> + '_ {
        self.paths.slots.iter().filter_map(|r| r.value).map(|c| self.path_administration(c.snapshot.path()).unwrap())
    }
    pub const fn admin_revision(&self) -> u64 { self.admin_revision }
    pub(in crate::service) fn admin_cap(&self, path: PathId) -> Option<u32> {
        self.path_administration(path).ok()?.effective.estimate.map(|e| e.value)
    }
    fn check_plan(&self, plan: AdminPlan) -> Result<(), Error> {
        (plan.revision == self.revision && plan.admin_revision == self.admin_revision).then_some(()).ok_or(Error::StaleGeneration)
    }

    fn admin_next(&self, change: AdminChange, index: usize, generation: u64, not_before: u64, revision: Option<u64>) -> Option<(PathSnapshot, bool)> {
        let cached = self.paths.slots[index].value?;
        let mut snapshot = cached.snapshot;
        if snapshot.status != PathStatus::Valid { return None; }
        let (route, exact) = match change.target {
            AdminTarget::Route(route) if snapshot.key.route() == route => (change.policy, cached.admin.policy),
            AdminTarget::Path(target) if target == snapshot.path() => (self.route_admin(snapshot.key.route()).map(|r| r.policy).unwrap_or_default(), change.policy),
            _ => return None,
        };
        let effective = EffectivePolicy::of(route, exact);
        let (estimate, disabled) = (effective.estimate.map(|e| e.value), effective.discovery_disabled.is_some());
        snapshot.admin_estimate = estimate;
        if disabled != snapshot.discovery_disabled {
            snapshot.discovery_disabled = disabled;
            snapshot.discovery_revision = generation;
        }
        let restricted = estimate.filter(|&e| e < cached.accepted_estimate());
        if let Some(e) = restricted {
            snapshot.learned_mtu = Some(e);
            snapshot.retry_not_before = snapshot.retry_not_before.max(not_before);
        }
        snapshot.refresh_non_probe_packet_limit();
        if let Some(base_rev) = revision && (restricted.is_some() || snapshot != cached.snapshot) {
            let rev = base_rev.checked_add(1)?;
            if restricted.is_some() { snapshot.negative_revision = rev; }
            snapshot.stamp.version = rev;
        }
        Some((snapshot, restricted.is_some()))
    }

    pub fn prepare_admin(&self, change: AdminChange, now: u64, hold: u64) -> Result<AdminPlan, Error> {
        let (current, generation, ipv4, first_hop) = match change.target {
            AdminTarget::Route(route) => {
                let a = self.route_administration(route)?;
                (a.policy, a.generation, a.definition.destination.network.is_ipv4(), self.link(a.definition.link)?.mtu)
            }
            AdminTarget::Path(path) => {
                let a = self.path_administration(path)?;
                if a.snapshot.status != PathStatus::Valid { return Err(Error::Invalidated); }
                self.validate_selection(a.snapshot.key)?;
                (a.policy, a.generation, a.snapshot.key.destination.is_ipv4(), a.snapshot.first_hop_mtu)
            }
        };
        if change.expected != generation { return Err(Error::StaleGeneration); }
        if let Some(v) = change.policy.estimate {
            let (floor, ceiling) = family_bounds(ipv4);
            if v < floor || v > ceiling.min(first_hop) { return Err(Error::InvalidArgument); }
        }
        if current == change.policy {
            return Ok(AdminPlan { change, revision: self.revision, admin_revision: self.admin_revision, generation, restriction: None });
        }
        let generation = self.admin_revision.checked_add(1).ok_or(Error::Exhausted)?;
        let (mut restricts, mut delivers) = (false, false);
        for i in 0..self.paths.slots.len() {
            if let Some((snap, restricted)) = self.admin_next(change, i, generation, 0, None) {
                restricts |= restricted;
                delivers |= snap != self.paths.slots[i].value.unwrap().snapshot;
            }
        }
        if restricts || delivers { self.next_revision()?; }
        let restriction = if restricts { Some(now.checked_add(hold).ok_or(Error::Exhausted)?) } else { None };
        Ok(AdminPlan { change, revision: self.revision, admin_revision: self.admin_revision, generation, restriction })
    }

    pub fn preview_admin(&self, plan: AdminPlan) -> Result<impl Iterator<Item = (PathSnapshot, PathSnapshot)> + '_, Error> {
        self.check_plan(plan)?;
        Ok((0..self.paths.slots.len()).filter_map(move |i| {
            if plan.is_noop() { return None; }
            let cur = self.paths.slots[i].value?.snapshot;
            Some((cur, self.admin_next(plan.change, i, plan.generation, plan.restriction.unwrap_or(0), Some(plan.revision))?.0))
        }))
    }

    pub fn commit_admin(&mut self, plan: AdminPlan) -> Result<(), Error> {
        self.check_plan(plan)?;
        if plan.is_noop() { return Ok(()); }
        let policy = plan.change.policy;
        match plan.change.target {
            AdminTarget::Route(route) => {
                let old = self.route_admin(route).unwrap_or_default();
                self.route_admin[route.0.slot] = RouteAdmin {
                    route_generation: route.0.generation.get(), policy, generation: plan.generation,
                    hold: old.hold.max(plan.restriction.unwrap_or(0)),
                    restriction: policy.estimate.and(lower(old.restriction, plan.restriction.and(policy.estimate))),
                };
            }
            AdminTarget::Path(path) => {
                self.paths.slots[path.0.slot].value.as_mut().unwrap().admin = PathAdmin { policy, generation: plan.generation };
                self.refresh_idle(path.0.slot);
            }
        }
        self.admin_revision = plan.generation;
        let mut changed = false;
        for i in 0..self.paths.slots.len() {
            let Some((snap, _)) = self.admin_next(plan.change, i, plan.generation, plan.restriction.unwrap_or(0), Some(plan.revision)) else { continue };
            let cached = self.paths.slots[i].value.as_mut().unwrap();
            if snap != cached.snapshot {
                cached.snapshot = snap;
                changed = true;
                self.mark_dirty(snap.path());
            }
        }
        if changed { self.revision = self.next_revision()?; }
        Ok(())
    }

    pub(in crate::service) fn transfer_route_admin(&mut self, old: RouteId, generation: u64, route: Route) {
        let same_family = self.route(old).is_ok_and(|r| r.destination.network.is_ipv4() == route.destination.network.is_ipv4());
        self.route_admin[old.0.slot] = match self.route_admin(old) {
            Some(record) if same_family => RouteAdmin { route_generation: generation, ..record },
            _ => RouteAdmin::default(),
        };
    }

    pub(in crate::service) fn retain_route_restriction(&mut self, route: RouteId, imposed: u32) {
        if let Some(mut record) = self.route_admin(route) {
            record.restriction = lower(record.restriction, Some(imposed));
            self.route_admin[route.0.slot] = record;
        }
    }
}

pub(super) fn lower(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) }
}
