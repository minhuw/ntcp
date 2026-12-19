//! Owner-authorized path administration (RFC 1191 §6.6, RFC 8201 §5.6).

use crate::{Error, Host, path, udp::UdpFlowId};
use core::sync::atomic::{AtomicU64, Ordering};
use ntcp::{ConnectionId, Endpoint, Instant, PreparedPath, SearchAging, TransmitAttempt, TransportCeilings};
use path::{
    AdminChange, AdminPlan, AdminTarget, EffectivePolicy, IpPrefix, Ipv4Plateaus,
    PathAdministration, PathId, PathSnapshot, PathStatus, RouteAdministration, RouteId,
};

static INSTANCES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn next_instance() -> Result<u64, Error> {
    INSTANCES
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map(|n| n + 1)
        .map_err(|_| Error::Capacity)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Administration { instance: u64 }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminClient {
    Tcp(ConnectionId),
    Udp(UdpFlowId),
    OutputLease(TransmitAttempt),
    Adjunct,
    Echo { queued: usize },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientReport {
    pub client: AdminClient,
    pub usable_ip_packet: Option<u32>,
    pub transport: Option<TransportCeilings>,
    pub search: Option<ntcp::AdministrativeSearch>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdminCandidate {
    instance: u64,
    plan: AdminPlan,
}

impl AdminCandidate {
    #[cfg(test)]
    pub(crate) const fn plan(self) -> AdminPlan { self.plan }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AffectedPath {
    pub path: PathId,
    pub current: EffectivePolicy,
    pub candidate: EffectivePolicy,
}

impl Host {
    pub fn administration(&mut self) -> Administration { Administration { instance: self.instance } }

    pub(crate) fn authorize(&self, cap: &Administration) -> Result<(), Error> {
        if cap.instance != self.instance { Err(Error::Unauthorized) } else { Ok(()) }
    }

    pub fn admin_routes<'a>(&'a self, cap: &Administration) -> Result<impl Iterator<Item = RouteAdministration> + 'a, Error> {
        self.authorize(cap)?;
        Ok(self.paths.route_administrations())
    }

    pub fn admin_select_route(&self, cap: &Administration, destination: IpPrefix) -> Result<RouteId, Error> {
        self.authorize(cap)?;
        Ok(self.paths.select_route(destination)?)
    }

    pub fn admin_paths<'a>(&'a self, cap: &Administration) -> Result<impl Iterator<Item = PathAdministration> + 'a, Error> {
        self.authorize(cap)?;
        Ok(self.paths.path_administrations())
    }

    pub fn admin_path(&self, cap: &Administration, path: PathId) -> Result<PathAdministration, Error> {
        self.authorize(cap)?;
        Ok(self.paths.path_administration(path)?)
    }

    pub fn admin_clients<'a>(&'a self, cap: &Administration, endpoint: &'a Endpoint, path: PathId) -> Result<impl Iterator<Item = ClientReport> + 'a, Error> {
        self.authorize(cap)?;
        self.check_endpoint(endpoint)?;
        self.paths.path_administration(path)?;
        let report = |client, usable_ip_packet, transport, search| ClientReport { client, usable_ip_packet, transport, search };
        let tcp = self.bindings.iter().flatten().filter_map(move |b| {
            let owner = b.owner?;
            (b.prepared.snapshot.path() == path).then(|| report(
                AdminClient::Tcp(owner),
                endpoint.managed_path(owner).ok().map(|i| i.ordinary_ip_budget),
                endpoint.transport_ceilings(owner).ok(),
                endpoint.administrative_search(owner).ok().flatten(),
            ))
        });
        let udp = self.udp.flows_on(path).map(move |(flow, p)| {
            report(AdminClient::Udp(flow), self.udp_flow_size(flow, p.snapshot).ok(), None, None)
        });
        let leases = self.leases.iter().flatten().filter_map(move |l| {
            (l.prepared.snapshot.path() == path)
                .then(|| report(AdminClient::OutputLease(l.attempt), l.prepared.snapshot.ip_packet_budget().ok(), None, None))
        });
        let snap = self.paths.path_snapshot(path).ok();
        let adjunct = self.adjunct.administrative_searches(path).map(move |(fl, s)| {
            report(AdminClient::Adjunct, snap.and_then(|snap| self.connectionless_size_for(snap, Some(fl)).ok()), None, s)
        });
        let key = self.paths.path_snapshot(path)?.key();
        let echo = self.icmp_output_on(key).map(|queued| {
            let usable = snap.and_then(|s| {
                if self.icmp_source_routed_on(key) { self.connectionless_unconfirmed_size(s).ok() }
                else { self.connectionless_size(s).ok() }
            });
            report(AdminClient::Echo { queued }, usable, None, None)
        });
        Ok(tcp.chain(udp).chain(leases).chain(adjunct).chain(echo))
    }

    pub fn admin_ipv4_plateaus(&self, cap: &Administration) -> Result<Ipv4Plateaus, Error> {
        self.authorize(cap)?;
        Ok(self.paths.ipv4_plateaus())
    }

    pub fn admin_validate(&self, cap: &Administration, now: Instant, change: AdminChange) -> Result<AdminCandidate, Error> {
        self.authorize(cap)?;
        Ok(AdminCandidate { instance: self.instance, plan: self.paths.prepare_admin(change, now, self.decrease_hold()?)? })
    }

    pub fn admin_affected<'a>(&'a self, cap: &Administration, cand: &AdminCandidate) -> Result<impl Iterator<Item = AffectedPath> + 'a, Error> {
        self.authorize(cap)?;
        if cand.instance != self.instance { return Err(Error::Unauthorized); }
        let change = cand.plan.change();
        Ok(self.paths.path_administrations().filter_map(move |admin| {
            if admin.snapshot.status() != PathStatus::Valid { return None; }
            let path = admin.snapshot.path();
            let (route, exact) = match change.target {
                AdminTarget::Route(r) if admin.snapshot.key().route() == r => (change.policy, admin.policy),
                AdminTarget::Path(t) if t == path => (admin.route_policy.unwrap_or_default(), change.policy),
                _ => return None,
            };
            Some(AffectedPath { path, current: admin.effective, candidate: EffectivePolicy::of(route, exact) })
        }))
    }

    pub fn admin_apply(&mut self, cap: &Administration, endpoint: &mut Endpoint, cand: AdminCandidate) -> Result<u64, Error> {
        self.authorize(cap)?;
        if cand.instance != self.instance { return Err(Error::Unauthorized); }
        self.check_endpoint(endpoint)?;
        for (current, next) in self.paths.preview_admin(cand.plan)? {
            if current != next { self.admin_check_clients(endpoint, next)?; }
        }
        let since = self.paths.revision();
        self.paths.commit_admin(cand.plan)?;
        self.admin_fanout(endpoint, since);
        if self.paths.revision() != since { self.invalidate_fast_path_egress_with_endpoint(endpoint); }
        Ok(cand.plan.generation())
    }

    pub fn admin_set_ipv4_plateaus(&mut self, cap: &Administration, endpoint: &mut Endpoint, plateaus: Ipv4Plateaus) -> Result<(), Error> {
        self.authorize(cap)?;
        self.check_endpoint(endpoint)?;
        let since = self.paths.revision();
        self.paths.set_ipv4_plateaus(plateaus)?;
        self.admin_fanout(endpoint, since);
        if self.paths.revision() != since { self.invalidate_fast_path_egress_with_endpoint(endpoint); }
        Ok(())
    }

    pub fn admin_search_aging(&self, cap: &Administration) -> Result<Option<SearchAging>, Error> {
        self.authorize(cap)?;
        Ok(self.search_aging)
    }

    pub fn admin_set_search_aging(&mut self, cap: &Administration, endpoint: &mut Endpoint, now: Instant, aging: SearchAging) -> Result<(), Error> {
        self.authorize(cap)?;
        self.check_endpoint(endpoint)?;
        let units = endpoint.caller_timebase().units_per_second;
        if let SearchAging::Seconds(s) = aging && (s < 300 || s.checked_mul(units).is_none()) {
            return Err(Error::Endpoint(ntcp::Error::InvalidArgument.into()));
        }
        for owner in self.bindings.iter().flatten().filter_map(|b| b.owner) {
            if endpoint.pmtud_policy(owner).is_ok_and(|p| p.is_some()) {
                endpoint.validate_search_aging(now, owner, aging)?;
            }
        }
        self.search_aging = Some(aging);
        for index in 0..self.bindings.len() {
            if let Some(owner) = self.bindings[index].as_ref().and_then(|b| b.owner) {
                let _ = self.apply_search_aging(endpoint, now, owner);
            }
        }
        self.invalidate_fast_path_egress_with_endpoint(endpoint);
        Ok(())
    }

    pub(crate) fn apply_search_aging(&mut self, endpoint: &mut Endpoint, now: Instant, owner: ConnectionId) -> Result<(), Error> {
        let Some(aging) = self.search_aging else { return Ok(()) };
        match endpoint.pmtud_policy(owner) {
            Ok(Some(policy)) if policy.search_aging != aging => Ok(endpoint.set_search_aging(now, owner, aging)?),
            _ => Ok(()),
        }
    }

    fn admin_fanout(&mut self, endpoint: &mut Endpoint, since: u64) {
        let rev = self.paths.revision();
        if rev != since {
            for index in 0..self.bindings.len() {
                let Some(b) = self.bindings[index] else { continue };
                let Some(owner) = b.owner else { continue };
                if (!endpoint.connection_exists(owner) && !endpoint.is_output_reserved(owner))
                    || !self.paths.is_dirty(b.prepared.client).unwrap_or(false)
                {
                    continue;
                }
                let Ok(snap) = self.paths.snapshot(b.prepared.client) else { continue };
                if snap.version() != rev
                    || snap.status() != PathStatus::Valid
                    || !endpoint.managed_path(owner).is_ok_and(|cur| {
                        cur.binding.client == b.prepared.client
                            && crate::scoped(cur.forwarding_destination, cur.zone)
                                .is_ok_and(|via| self.forwards_via(snap.key(), via))
                    })
                    || self.forwarding(&snap).is_err()
                {
                    continue;
                }
                let prepared = PreparedPath { client: b.prepared.client, snapshot: snap };
                if endpoint.apply_path_budget(owner, prepared).is_ok() {
                    self.bindings[index].as_mut().unwrap().rebind(prepared, self.now);
                    let _ = self.paths.acknowledge(prepared.client, snap.stamp());
                }
            }
        }
        for slot in 0..self.udp.limits.flows { let _ = self.udp_service(slot); }
        self.adjunct_observe();
        self.udp_observe_bounds();
    }

    fn admin_check_clients(&self, endpoint: &Endpoint, next: PathSnapshot) -> Result<(), Error> {
        let path = next.path();
        for b in self.bindings.iter().flatten() {
            let Some(owner) = b.owner else { continue };
            if (!endpoint.connection_exists(owner) && !endpoint.is_output_reserved(owner))
                || self.paths.snapshot(b.prepared.client)?.path() != path
            {
                continue;
            }
            endpoint.validate_path_budget(owner, &PreparedPath { client: b.prepared.client, snapshot: next })?;
            self.forwarding(&next)?;
        }
        Ok(())
    }
}
