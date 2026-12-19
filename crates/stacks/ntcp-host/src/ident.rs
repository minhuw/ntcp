//! Identification allocation for non-atomic Host datagrams (RFC 6864 / RFC 7739).

use alloc::{boxed::Box, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use ntcp::Instant;

use crate::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyError;

pub type Entropy = Box<dyn FnMut(&mut [u8]) -> Result<(), EntropyError> + Send>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdentifierLimits {
    pub lifetime_seconds: u32,
    pub ipv4_tuples: usize,
    pub ipv6_leases: usize,
}
impl Default for IdentifierLimits {
    fn default() -> Self {
        Self { lifetime_seconds: DEFAULT_LIFETIME_SECONDS, ipv4_tuples: 0, ipv6_leases: 0 }
    }
}

pub const DEFAULT_LIFETIME_SECONDS: u32 = 120;
const IPV6_RETRIES: usize = 4;
const BLOCKS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentifierBackpressure {
    Unavailable,
    Exhausted { retry_at: Instant },
    Entropy,
}

pub enum Continuity {
    Fresh,
    Transfer(IdentifierAllocator),
}

#[derive(Clone, Copy)]
struct Tuple {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    next: u16,
    fresh: bool,
}

#[derive(Clone, Copy)]
struct Lease6 {
    source: Ipv6Addr,
    destination: Ipv6Addr,
    identification: u32,
    expires: Instant,
}

pub struct IdentifierAllocator {
    limits: IdentifierLimits,
    units_per_second: u64,
    lifetime: Instant,
    running: bool,
    tuples: Vec<Option<Tuple>>,
    blocks: Vec<Instant>,
    leases: Vec<Option<Lease6>>,
}

impl IdentifierAllocator {
    pub fn new(limits: IdentifierLimits, units_per_second: u64) -> Result<Self, Error> {
        if (limits.ipv4_tuples != 0 || limits.ipv6_leases != 0) && limits.lifetime_seconds == 0 {
            return Err(Error::Capacity);
        }
        let lifetime = u64::from(limits.lifetime_seconds).checked_mul(units_per_second).ok_or(Error::Capacity)?;
        Ok(Self {
            limits,
            units_per_second,
            lifetime,
            running: false,
            tuples: crate::table(limits.ipv4_tuples, None)?,
            blocks: crate::table(limits.ipv4_tuples.checked_mul(BLOCKS).ok_or(Error::Capacity)?, 0)?,
            leases: crate::table(limits.ipv6_leases, None)?,
        })
    }
    pub fn limits(&self) -> IdentifierLimits { self.limits }
    pub(crate) fn units_per_second(&self) -> u64 { self.units_per_second }
    pub(crate) fn start(&mut self) { self.running = true; }
    pub(crate) fn running(&self) -> bool { self.running }

    pub(crate) fn issue(
        &mut self,
        now: Instant,
        source: IpAddr,
        destination: IpAddr,
        protocol: u8,
        entropy: Option<&mut Entropy>,
    ) -> Result<u32, IdentifierBackpressure> {
        if !self.running { return Err(IdentifierBackpressure::Unavailable); }
        match (source, destination) {
            (IpAddr::V4(s), IpAddr::V4(d)) => self.issue_v4(now, s, d, protocol, entropy).map(u32::from),
            (IpAddr::V6(s), IpAddr::V6(d)) => self.issue_v6(now, s, d, entropy),
            _ => Err(IdentifierBackpressure::Unavailable),
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc6864#section-4.3
    //# Sources emitting non-atomic datagrams MUST NOT repeat IPv4 ID values
    //# within one MDL for a given source address/destination address/protocol
    //# tuple.
    fn issue_v4(
        &mut self,
        now: Instant,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        protocol: u8,
        entropy: Option<&mut Entropy>,
    ) -> Result<u16, IdentifierBackpressure> {
        let index = match self.tuples.iter().position(|t| {
            t.as_ref().is_some_and(|t| t.source == source && t.destination == destination && t.protocol == protocol)
        }) {
            Some(i) => i,
            None => {
                let blocks = &self.blocks;
                let Some(i) = (0..self.tuples.len()).find(|&i| {
                    self.tuples[i].is_none() || blocks[i * BLOCKS..][..BLOCKS].iter().all(|e| *e <= now)
                }) else {
                    let retry_at = (0..self.tuples.len())
                        .filter_map(|i| self.blocks[i * BLOCKS..][..BLOCKS].iter().copied().max())
                        .min();
                    return Err(retry_at.map_or(IdentifierBackpressure::Unavailable, |retry_at| IdentifierBackpressure::Exhausted { retry_at }));
                };
                let mut start = [0; 2];
                entropy.ok_or(IdentifierBackpressure::Entropy)?(&mut start).map_err(|_| IdentifierBackpressure::Entropy)?;
                self.tuples[i] = Some(Tuple { source, destination, protocol, next: u16::from_be_bytes([start[0], 0]), fresh: true });
                self.blocks[i * BLOCKS..][..BLOCKS].fill(0);
                i
            }
        };
        let tuple = self.tuples[index].as_mut().unwrap();
        let id = tuple.next;
        let block = &mut self.blocks[index * BLOCKS + usize::from(id >> 8)];
        if (tuple.fresh || id & 0xff == 0) && *block > now {
            return Err(IdentifierBackpressure::Exhausted { retry_at: *block });
        }
        *block = (*block).max(now.saturating_add(self.lifetime));
        tuple.next = id.wrapping_add(1);
        tuple.fresh = false;
        Ok(id)
    }

    //= https://www.rfc-editor.org/rfc/rfc7739#section-4
    //# From a security standpoint, unpredictable Identification values are
    //# desirable. However, this is somewhat at odds with the "reuse"
    //# requirements specified in [RFC2460], that specifies that an
    //# Identification value must be different than that employed for any other
    //# fragmented packet sent recently with the same Source Address and
    //# Destination Address.
    //= https://www.rfc-editor.org/rfc/rfc7739#section-5.2
    //# With such a scheme, the Identification of each fragmented datagram would
    //# be selected as:
    //#
    //#    Identification = random()
    //#
    //# where "random()" is the PRNG.
    fn issue_v6(&mut self, now: Instant, source: Ipv6Addr, destination: Ipv6Addr, entropy: Option<&mut Entropy>) -> Result<u32, IdentifierBackpressure> {
        let Some(slot) = self.leases.iter().position(|l| l.is_none_or(|l| l.expires <= now)) else {
            return Err(self.leases.iter().flatten().map(|l| l.expires).min()
                .map_or(IdentifierBackpressure::Unavailable, |retry_at| IdentifierBackpressure::Exhausted { retry_at }));
        };
        let entropy = entropy.ok_or(IdentifierBackpressure::Entropy)?;
        for _ in 0..IPV6_RETRIES {
            let mut val = [0; 4];
            entropy(&mut val).map_err(|_| IdentifierBackpressure::Entropy)?;
            let identification = u32::from_be_bytes(val);
            if !self.leases.iter().flatten().any(|l| l.expires > now && l.source == source && l.destination == destination && l.identification == identification) {
                self.leases[slot] = Some(Lease6 { source, destination, identification, expires: now.saturating_add(self.lifetime) });
                return Ok(identification);
            }
        }
        Err(IdentifierBackpressure::Exhausted { retry_at: now.saturating_add(1) })
    }
}
