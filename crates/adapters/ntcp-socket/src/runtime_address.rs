// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Zone {
    pub(super) index: u32,
    pub(super) link: ntcp_host::path::LinkId,
}
pub(super) fn scoped(addr: SocketAddr, zone: Option<Zone>) -> SocketAddr {
    match (addr, zone) {
        (SocketAddr::V6(mut v), Some(zone)) if v.ip().is_unicast_link_local() => {
            v.set_scope_id(zone.index);
            v.into()
        }
        _ => addr,
    }
}
pub(super) fn binding_overlap(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port()
        && a.is_ipv4() == b.is_ipv4()
        && (a.ip().is_unspecified() || b.ip().is_unspecified() || a.ip() == b.ip())
}
fn zone_overlap(a: Option<Zone>, b: Option<Zone>) -> bool {
    a.zip(b).is_none_or(|(a, b)| a.link == b.link)
}
pub(super) fn binding_scopes(api: SocketAddr, wire: SocketAddr, only: bool) -> [Option<SocketAddr>; 2] {
    if api.is_ipv6() && api.ip().is_unspecified() && !only {
        [
            Some(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), api.port())),
            Some(SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), api.port())),
        ]
    } else {
        [Some(wire), None]
    }
}
impl Socket {
    pub(super) fn conflicts_binding(
        &self,
        api: SocketAddr,
        wire: SocketAddr,
        only: bool,
        zone: Option<Zone>,
    ) -> bool {
        let Some(local) = self.local else { return false };
        if !zone_overlap(self.zone, zone) {
            return false;
        }
        let old_api = if matches!(self.handle, Handle::Connection(_)) {
            self.api_address(local)
        } else {
            self.bound_addr.unwrap_or_else(|| self.api_address(local))
        };
        binding_scopes(old_api, local, self.v6only)
            .into_iter()
            .flatten()
            .any(|a| binding_scopes(api, wire, only).into_iter().flatten().any(|b| binding_overlap(a, b)))
    }
    pub(super) fn api_unspecified(&self) -> IpAddr {
        if self.domain == AF_INET6 { std::net::Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() }
    }
    //= https://www.rfc-editor.org/rfc/rfc3493#section-3.7
    //# The IPv4 address is encoded into the low-order 32 bits of the IPv6
    //# address, and the high-order 96 bits hold the fixed prefix
    //# 0:0:0:0:0:FFFF.
    pub(super) fn api_address(&self, addr: SocketAddr) -> SocketAddr {
        if self.domain == AF_INET6 && let SocketAddr::V4(v) = addr {
            return SocketAddr::new(v.ip().to_ipv6_mapped().into(), v.port());
        }
        addr
    }
    pub(super) fn normalize_address(&self, addr: SocketAddr, wire: IpAddr, bind: bool) -> Result<SocketAddr> {
        if crate::ip::family(addr.ip()) != self.domain {
            return Err(EAFNOSUPPORT);
        }
        let normalized = match addr {
            SocketAddr::V6(v) => {
                if v.flowinfo() != 0 {
                    return Err(EOPNOTSUPP);
                }
                if let Some(ip) = v.ip().to_ipv4_mapped() {
                    if self.v6only {
                        return Err(if bind { EINVAL } else { ENETUNREACH });
                    }
                    SocketAddr::new(ip.into(), v.port())
                } else if v.ip().is_unspecified() && !self.v6only && wire.is_ipv4() && bind {
                    SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), v.port())
                } else {
                    SocketAddr::new((*v.ip()).into(), v.port())
                }
            }
            _ => addr,
        };
        if !bind && normalized.is_ipv4() != wire.is_ipv4() {
            return Err(ENETUNREACH);
        }
        Ok(normalized)
    }
    pub(super) fn wire_tos(&self, wire: IpAddr) -> u8 {
        if wire.is_ipv4() { self.tos } else { self.ipv6_tclass }
    }
    pub(super) fn wire_discover(&self, wire: IpAddr) -> i32 {
        if wire.is_ipv4() { self.discover } else { self.ipv6_discover }
    }
    pub(super) fn wire_hop_limit(&self, wire: IpAddr, default: u8) -> u8 {
        if wire.is_ipv4() { self.ttl } else { self.ipv6_unicast_hops }.unwrap_or(default)
    }
    pub(super) fn set_wire_ip_policy(&mut self, wire: IpAddr, tos: u8, discover: i32) {
        if wire.is_ipv4() { (self.tos, self.discover) = (tos, discover); }
        else { (self.ipv6_tclass, self.ipv6_discover) = (tos, discover); }
    }
    pub(super) fn other_ip_policy(&self, wire: IpAddr) -> (u8, i32) {
        if wire.is_ipv4() { (self.ipv6_tclass, self.ipv6_discover) } else { (self.tos, self.discover) }
    }
    pub(super) fn set_other_ip_policy(&mut self, wire: IpAddr, tos: u8, discover: i32) {
        if wire.is_ipv4() { (self.ipv6_tclass, self.ipv6_discover) = (tos, discover); }
        else { (self.tos, self.discover) = (tos, discover); }
    }
}
