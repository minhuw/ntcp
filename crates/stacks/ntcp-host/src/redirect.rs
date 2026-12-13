// IPv4/ICMPv6 Redirect reception, quote validation, and bounded PathService overrides.
use core::net::{IpAddr, Ipv6Addr};
use ntcp::Instant;
use ntcp_icmp::{Ipv6Redirect, Quote};
use ntcp_path::{PathKey, PathStatus, ResolvedNextHop, ScopedAddress};

use crate::{Error, Host, IngressContext, IngressPacket, ledger::QuotedSelector, path, quote_key};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedirectOutcome {
    Installed,
    Rejected(RedirectRejection),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedirectRejection {
    NoEvidence,
    Uncorrelated,
    OutOfWindow,
    Stale,
    WrongLink,
    NotFirstHop,
    Destination,
    Target,
}

impl Host {
    fn redirected_path(
        &self,
        endpoint: Option<&ntcp::Endpoint>,
        context: IngressContext,
        now: Instant,
        sender: ScopedAddress,
        quoted: &Quote,
        quoted_message: &[u8],
    ) -> Result<PathKey, RedirectRejection> {
        use RedirectRejection::*;
        let key = quote_key(quoted);
        let zone = matches!(key.source, IpAddr::V6(v) if v.is_unicast_link_local()).then_some(context.link);
        let connection = match (endpoint, key.transport) {
            (Some(ep), _) => match self.tcp_quote(ep, &key, zone) {
                Some(Ok((.., path))) => Some(path),
                Some(Err(crate::OutOfWindow)) => return Err(OutOfWindow),
                None => None,
            },
            (None, QuotedSelector::Tcp { source_port, destination_port, .. })
                if key.protocol == ntcp_icmp::PROTOCOL_TCP =>
            {
                self.live_bindings
                    .iter()
                    .filter_map(|i| self.bindings[i].as_ref())
                    .find(|b| {
                        let pk = b.prepared.snapshot.key();
                        b.owner.is_some()
                            && b.ports == (source_port, destination_port)
                            && pk.source_address().address() == key.source
                            && pk.destination().address() == key.destination
                            && zone.is_none_or(|z| pk.link() == z)
                    })
                    .map(|b| b.prepared.snapshot.path())
            }
            _ => None,
        };
        let path = connection
            .or_else(|| self.ledger.correlate_in(now, &key, zone).path)
            .filter(|p| self.quote_authorized(*p, quoted_message))
            .ok_or(Uncorrelated)?;
        let snap = self.paths.path_snapshot(path).map_err(|_| Stale)?;
        if snap.status() != PathStatus::Valid { return Err(Stale); }
        let key = snap.key();
        self.paths.validate_selection(key).map_err(|_| Stale)?;
        if key.link() != context.link { return Err(WrongLink); }
        if key.next_hop() != ResolvedNextHop::Address(sender)
            || key.next_hop() == ResolvedNextHop::Address(key.forwarding_destination())
        {
            return Err(NotFirstHop);
        }
        Ok(key)
    }

    pub(crate) fn redirect_ipv4(
        &mut self,
        endpoint: &ntcp::Endpoint,
        context: IngressContext,
        now: Instant,
        packet: &IngressPacket,
    ) -> Result<RedirectOutcome, Error> {
        let redirect = ntcp_icmp::decode_ipv4_redirect(packet.ip, packet.payload)?;
        self.owned_on_link(context, packet.ip.destination)?;
        self.now = self.now.max(now);
        let sender = ScopedAddress::new(packet.ip.source, None)?;
        let key = match self.redirected_path(Some(endpoint), context, now, sender, &redirect.quoted, packet.payload) {
            Ok(k) => k,
            Err(r) => return Ok(RedirectOutcome::Rejected(r)),
        };
        let Ok(gateway) = ScopedAddress::new(IpAddr::V4(redirect.gateway), None) else {
            return Ok(RedirectOutcome::Rejected(RedirectRejection::Target));
        };
        let direct = self.paths.resolve(path::PathRequest { source: key.source(), destination: gateway, dscp: key.dscp() }).ok()
            .filter(|gw| gw.key().link() == key.link() && self.paths.route(gw.key().route()).is_ok_and(|r| r.next_hop == path::NextHop::OnLink));
        if direct.is_none() { return Ok(RedirectOutcome::Rejected(RedirectRejection::Target)); }
        self.install_redirect(key, sender, gateway, redirect.code.type_of_service())
    }

    pub(crate) fn redirect_ipv6(
        &mut self,
        context: IngressContext,
        now: Instant,
        source: Ipv6Addr,
        redirect: Ipv6Redirect,
    ) -> Result<RedirectOutcome, Error> {
        use RedirectRejection::*;
        self.now = self.now.max(now);
        let Some((quoted, option)) = redirect.redirected else { return Ok(RedirectOutcome::Rejected(NoEvidence)) };
        let sender = ScopedAddress::new(IpAddr::V6(source), Some(context.link))?;
        let key = match self.redirected_path(None, context, now, sender, &quoted, option) {
            Ok(k) => k,
            Err(r) => return Ok(RedirectOutcome::Rejected(r)),
        };
        let dst = key.forwarding_destination();
        if dst.address() != IpAddr::V6(redirect.destination) { return Ok(RedirectOutcome::Rejected(Destination)); }
        let on_link = redirect.target == redirect.destination;
        let target = if on_link { dst } else {
            let Ok(t) = ScopedAddress::new(IpAddr::V6(redirect.target), Some(context.link)) else {
                return Ok(RedirectOutcome::Rejected(Target));
            };
            t
        };
        let outcome = self.install_redirect(key, sender, target, false)?;
        if outcome == RedirectOutcome::Installed && self.neighbors.port(context.link).is_some() {
            self.neighbors.redirect(context.link, redirect.target, redirect.target_link_layer, !on_link, now);
        }
        Ok(outcome)
    }

    fn install_redirect(&mut self, key: PathKey, sender: ScopedAddress, target: ScopedAddress, tos: bool) -> Result<RedirectOutcome, Error> {
        match self.paths.redirect(key, sender, target, tos) {
            Ok(()) => { self.invalidate_fast_path_egress(); Ok(RedirectOutcome::Installed) }
            Err(path::Error::InvalidArgument) => Ok(RedirectOutcome::Rejected(RedirectRejection::Target)),
            Err(e) => Err(e.into()),
        }
    }
}
