use crate::Error;

const IPV4_MIN_MTU: u32 = 68;
const IPV6_MIN_MTU: u32 = 1280;
pub(crate) fn min_mtu(ipv4: bool) -> u32 { if ipv4 { IPV4_MIN_MTU } else { IPV6_MIN_MTU } }
pub(crate) fn default_search_low(ipv4: bool) -> u32 { if ipv4 { 1024 } else { IPV6_MIN_MTU } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SearchAging { Seconds(u64), Infinity }
impl SearchAging {
    pub(crate) fn ticks(self, units_per_second: u64) -> Result<Option<u64>, Error> {
        match self {
            Self::Seconds(s) if s >= 300 => s.checked_mul(units_per_second).map(Some).ok_or(Error::InvalidArgument),
            Self::Infinity => Ok(None),
            _ => Err(Error::InvalidArgument),
        }
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Plateaus(Option<ntcp_path::Ipv4Plateaus>);
impl Ipv4Plateaus {
    pub const CAPACITY: usize = ntcp_path::Ipv4Plateaus::CAPACITY;
    pub const INHERIT: Self = Self(None);
    pub const RFC1191: Self = Self(Some(ntcp_path::Ipv4Plateaus::RFC1191));
    pub const HISTORICAL: Self = Self::RFC1191;
    pub const CONTEMPORARY: Self = Self(Some(ntcp_path::Ipv4Plateaus::CONTEMPORARY));
    pub fn new(values: &[u32]) -> Result<Self, Error> { ntcp_path::Ipv4Plateaus::new(values).map(|t| Self(Some(t))).map_err(|_| Error::InvalidArgument) }
    pub fn as_slice(&self) -> &[u32] { self.0.as_ref().unwrap_or(&ntcp_path::Ipv4Plateaus::RFC1191).as_slice() }
    pub(crate) fn for_path(self, path: Option<crate::PreparedPath>) -> Self {
        if self.0.is_none() { path.map_or(Self::RFC1191, |p| Self(p.snapshot.ipv4_plateaus())) } else { self }
    }
}
impl Default for Ipv4Plateaus { fn default() -> Self { Self::INHERIT } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PmtudPolicy { pub search_aging: SearchAging, pub ipv4_plateaus: Ipv4Plateaus }
impl PmtudPolicy { pub const DEFAULT: Self = Self { search_aging: SearchAging::Seconds(600), ipv4_plateaus: Ipv4Plateaus::INHERIT }; }
impl Default for PmtudPolicy { fn default() -> Self { Self::DEFAULT } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PmtudConfig {
    pub first_hop_mtu: u32,
    pub route_mtu: Option<u32>,
    pub initial_mtu: Option<u32>,
    pub initial_search_low: Option<u32>,
    pub initial_search_high: Option<u32>,
    pub policy: PmtudPolicy,
}
impl PmtudConfig {
    pub const fn new(first_hop_mtu: u32) -> Self {
        Self { first_hop_mtu, route_mtu: None, initial_mtu: None, initial_search_low: None, initial_search_high: None, policy: PmtudPolicy::DEFAULT }
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.2
    //= reason=Reviewed 0030a96: independent creation-only initial_search_low is validated with initial_mtu/initial_search_high, family and allocation bounds. Defaults remain conservative IPv4 min(mtu,1024) and IPv6 min(mtu,1280); explicit transport bounds use packet/header limits independently of physical IPv6 link and PTB minimums. Tests assert defaults, independent overrides, rejection rather than silent clamping, and subsequent peer caps. Destination policy configuration is independently covered at071/119.
    //# It is RECOMMENDED that search_low be initially set to an MTU size that is likely
    //# to work over a very wide range of environments. Given today's technologies, a
    //# value of 1024 bytes is probably safe enough. The initial value for search_low
    //# SHOULD be configurable.
    pub(crate) fn initial_values(self, bound: u32, ipv4: bool) -> Result<(u32, u32, u32), Error> {
        let (floor, max) = (min_mtu(ipv4), if ipv4 { 65535 } else { 65575 });
        let bound = bound.min(self.route_mtu.unwrap_or(bound));
        let cap = bound.min(self.first_hop_mtu);
        if !(floor..=max).contains(&self.first_hop_mtu)
            || self.route_mtu.is_some_and(|m| !(68..=max).contains(&m))
            || [self.initial_mtu, self.initial_search_low, self.initial_search_high].into_iter().flatten().any(|v| !(68..=cap).contains(&v))
        {
            return Err(Error::InvalidArgument);
        }
        let high = self.initial_search_high.unwrap_or(bound);
        let mtu = self.initial_mtu.unwrap_or(high);
        let low = self.initial_search_low.unwrap_or(mtu.min(default_search_low(ipv4)));
        if low > mtu || mtu > high { return Err(Error::InvalidArgument); }
        Ok((mtu, low, high))
    }
}
