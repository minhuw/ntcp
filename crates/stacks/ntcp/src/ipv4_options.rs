use core::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv4OptionsError {
    Malformed,
    Capacity,
    InvalidAddress,
    InvalidTimestamp,
    SourceRouteDisabled,
    IncompleteRoute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Timestamp(u32);
impl Ipv4Timestamp {
    pub fn utc_milliseconds(value: u32) -> Result<Self, Ipv4OptionsError> {
        if value < 86_400_000 { Ok(Self(value)) } else { Err(Ipv4OptionsError::InvalidTimestamp) }
    }
    pub const fn nonstandard(value: u32) -> Self { Self(value | 0x8000_0000) }
    pub fn from_wire(value: u32) -> Result<Self, Ipv4OptionsError> {
        if value & 0x8000_0000 != 0 { Ok(Self(value)) } else { Self::utc_milliseconds(value) }
    }
    pub const fn wire_value(self) -> u32 { self.0 }
}

pub trait Ipv4TimestampProvider {
    fn ipv4_timestamp(&mut self) -> Option<Ipv4Timestamp>;
}

fn unicast(ip: Ipv4Addr) -> bool {
    ip.octets()[0] != 0 && ip.octets()[0] < 224
}

fn address(bytes: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceRoute {
    hops: [Ipv4Addr; 9],
    len: u8,
    pub strict: bool,
}
impl SourceRoute {
    pub fn new(hops: &[Ipv4Addr], strict: bool) -> Result<Self, Ipv4OptionsError> {
        if hops.len() > 9 { return Err(Ipv4OptionsError::Capacity); }
        if hops.iter().any(|&ip| !unicast(ip)) { return Err(Ipv4OptionsError::InvalidAddress); }
        let mut r = Self { hops: [Ipv4Addr::UNSPECIFIED; 9], len: hops.len() as u8, strict };
        r.hops[..hops.len()].copy_from_slice(hops);
        Ok(r)
    }
    pub fn hops(&self) -> &[Ipv4Addr] { &self.hops[..usize::from(self.len)] }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimestampRequest {
    Times(u8),
    AddressTimes(u8),
    Prespecified { addresses: [Ipv4Addr; 4], len: u8 },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OutgoingIpv4Options {
    pub source_route: Option<SourceRoute>,
    pub record_route_slots: Option<u8>,
    pub timestamp: Option<TimestampRequest>,
}

// Keep `len` first so `Option<Ipv4Options>` empty checks read the first two bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct Ipv4Options {
    len: u8,
    bytes: [u8; 40],
}
impl Default for Ipv4Options {
    fn default() -> Self { Self { bytes: [0; 40], len: 0 } }
}
impl Ipv4Options {
    pub fn as_bytes(&self) -> &[u8] { &self.bytes[..usize::from(self.len)] }
    pub fn is_empty(&self) -> bool { self.len == 0 }

    pub fn unrecognized(&self) -> Self {
        let (mut result, mut off) = (Self::default(), 0);
        while off < usize::from(self.len) {
            let len = usize::from(self.bytes[off + 1]);
            if !matches!(self.bytes[off], 7 | 68 | 131 | 137) {
                let s = usize::from(result.len);
                result.bytes[s..s + len].copy_from_slice(&self.bytes[off..off + len]);
                result.len += len as u8;
            }
            off += len;
        }
        result
    }

    pub(crate) fn has_source_route(&self) -> bool {
        let mut off = 0;
        while off < usize::from(self.len) {
            if matches!(self.bytes[off], 131 | 137) { return true; }
            off += usize::from(self.bytes[off + 1]);
        }
        false
    }

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# The option-length octet counts the option-type octet and the
    //# option-length octet as well as the option-data octets.

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# This option indicates the end of the option list. This might not
    //# coincide with the end of the internet header according to the internet
    //# header length. This is used at the end of all options, not the end of
    //# each option, and need only be used if the end of the options would not
    //# otherwise coincide with the end of the internet header.

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# This option may be used between options, for example, to align the
    //# beginning of a subsequent option on a 32 bit boundary.

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# The option begins with the option type code. The second octet is the
    //# option length which includes the option type code and the length
    //# octet, the pointer octet, and length-3 octets of route data. The third
    //# octet is the pointer into the route data indicating the octet which
    //# begins the next source address to be processed. The pointer is
    //# relative to this option, and the smallest legal value for the pointer
    //# is 4.

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# The option begins with the option type code. The second octet is the
    //# option length which includes the option type code and the length
    //# octet, the pointer octet, and length-3 octets of route data. The third
    //# octet is the pointer into the route data indicating the octet which
    //# begins the next area to store a route address. The pointer is relative
    //# to this option, and the smallest legal value for the pointer is 4.

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# The Option Length is the number of octets in the option counting the
    //# type, length, pointer, and overflow/flag octets (maximum length 40).

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# The Pointer is the number of octets from the beginning of this option
    //# to the end of timestamps plus one (i.e., it points to the octet
    //# beginning the space for next timestamp). The smallest legal value is
    //# 5. The timestamp area is full when the pointer is greater than the
    //# length.

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# The IP layer must not crash as the result of an option length that is
    //# outside the possible range. For example, erroneous option lengths
    //# have been observed to put some IP implementations into infinite loops.
    pub fn parse(bytes: &[u8], source_routes_enabled: bool) -> Result<Self, Ipv4OptionsError> {
        if bytes.is_empty() { return Ok(Self::default()); }
        Self::parse_options(bytes, source_routes_enabled)
    }

    fn parse_options(bytes: &[u8], source_routes_enabled: bool) -> Result<Self, Ipv4OptionsError> {
        use Ipv4OptionsError::*;
        if bytes.len() > 40 { return Err(Capacity); }
        let (mut result, mut off, mut seen) = (Self::default(), 0, [false; 3]);
        while off < bytes.len() {
            let kind = bytes[off];
            if kind == 0 { break; }
            if kind == 1 { off += 1; continue; }
            let len = usize::from(*bytes.get(off + 1).ok_or(Malformed)?);
            if len < 2 || len > bytes.len() - off { return Err(Malformed); }
            let opt = &bytes[off..off + len];
            if let Some(idx) = match kind { 131 | 137 => Some(0), 7 => Some(1), 68 => Some(2), _ => None } {
                if seen[idx] { return Err(Malformed); }
                seen[idx] = true;
                if idx == 0 && !source_routes_enabled { return Err(SourceRouteDisabled); }
                let (base, stride) = if kind == 68 {
                    if len < 4 { return Err(Malformed); }
                    (4, match opt[3] & 15 { 0 => 4, 1 | 3 => 8, _ => return Err(Malformed) })
                } else {
                    (3, 4)
                };
                if len < base || (len - base) % stride != 0 { return Err(Malformed); }
                let ptr = usize::from(opt[2]);
                if ptr < base + 1 || (ptr <= len && (ptr - base - 1) % stride != 0) {
                    return Err(Malformed);
                }
                if idx == 0 && ptr <= len { return Err(IncompleteRoute); }
                if idx == 0 && opt[3..].chunks_exact(4).any(|b| !unicast(address(b))) {
                    return Err(InvalidAddress);
                }
            }
            let s = usize::from(result.len);
            result.bytes[s..s + len].copy_from_slice(opt);
            result.len += len as u8;
            off += len;
        }
        Ok(result)
    }

    /// Cold-path RFC 1122 §3.2.2.5 pointer diagnosis for malformed IPv4 options.
    ///
    /// Takes the raw wire option area (`&ip_header[20..ihl]`) and returns the
    /// byte offset from the start of the IPv4 header (`20..60`) for option
    /// syntax/value errors. Returns `None` for valid options, capacity
    /// violations, disabled source routes, and incomplete source routes.
    #[cold]
    #[inline(never)]
    pub fn parameter_problem_pointer(bytes: &[u8], source_routes_enabled: bool) -> Option<u8> {
        if bytes.len() > 40 {
            return None;
        }
        let (mut off, mut seen) = (0usize, [false; 3]);
        while off < bytes.len() {
            let kind = bytes[off];
            if kind == 0 {
                break;
            }
            if kind == 1 {
                off += 1;
                continue;
            }
            let Some(&raw_len) = bytes.get(off + 1) else {
                return Some((20 + off) as u8);
            };
            let len = usize::from(raw_len);
            if len < 2 || len > bytes.len() - off {
                return Some((20 + off + 1) as u8);
            }
            let opt = &bytes[off..off + len];
            if let Some(idx) = match kind {
                131 | 137 => Some(0),
                7 => Some(1),
                68 => Some(2),
                _ => None,
            } {
                if seen[idx] {
                    return Some((20 + off) as u8);
                }
                seen[idx] = true;
                if idx == 0 && !source_routes_enabled {
                    return None;
                }
                let (base, stride) = if kind == 68 {
                    if len < 4 {
                        return Some((20 + off + 1) as u8);
                    }
                    match opt[3] & 15 {
                        0 => (4, 4),
                        1 | 3 => (4, 8),
                        _ => return Some((20 + off + 3) as u8),
                    }
                } else {
                    (3, 4)
                };
                if len < base || (len - base) % stride != 0 {
                    return Some((20 + off + 1) as u8);
                }
                let ptr = usize::from(opt[2]);
                if ptr < base + 1 || (ptr <= len && (ptr - base - 1) % stride != 0) {
                    return Some((20 + off + 2) as u8);
                }
                if idx == 0 && ptr <= len {
                    return None;
                }
                if idx == 0
                    && let Some(bad_hop) = opt[3..].chunks_exact(4).position(|b| !unicast(address(b)))
                {
                    return Some((20 + off + 3 + 4 * bad_hop) as u8);
                }
            }
            off += len;
        }
        None
    }

    /// Cold-path RFC 791 §3.1 pointer diagnosis when recording into a full
    /// IPv4 Timestamp option whose 4-bit overflow counter is already 15.
    ///
    /// Scans the raw wire option area (`&ip_header[20..ihl]`) so leading NOP
    /// bytes are reflected in the returned offset (`20 + off + 3`).
    #[cold]
    #[inline(never)]
    pub fn timestamp_overflow_pointer(bytes: &[u8]) -> Option<u8> {
        if bytes.len() > 40 {
            return None;
        }
        let mut off = 0usize;
        while off < bytes.len() {
            match bytes[off] {
                0 => break,
                1 => off += 1,
                kind => {
                    let len = usize::from(*bytes.get(off + 1)?);
                    if len < 2 || len > bytes.len() - off {
                        return None;
                    }
                    if kind == 68 && len >= 4 {
                        let opt = &bytes[off..off + len];
                        if usize::from(opt[2]).saturating_sub(1) >= len && (opt[3] >> 4) == 15 {
                            return Some((20 + off + 3) as u8);
                        }
                    }
                    off += len;
                }
            }
        }
        None
    }

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# If host receives a datagram containing a completed source route (i.e.,
    //# the pointer points beyond the last field), the datagram has reached
    //# its final destination; the option as received (the recorded route)
    //# MUST be passed up to the transport layer (or to ICMP message
    //# processing). This recorded route will be reversed and used to form a
    //# return source route for reply datagrams (see discussion of IP Options
    //# in Section 4). When a return source route is built, it MUST be
    //# correctly formed even if the recorded route included the source host
    //# (see case (B) in the discussion below).
    pub fn return_route(&self, source: Ipv4Addr) -> Option<SourceRoute> {
        let mut off = 0;
        while off < usize::from(self.len) {
            let opt = &self.bytes[off..off + usize::from(self.bytes[off + 1])];
            if matches!(opt[0], 131 | 137) {
                let (mut hops, mut n) = ([Ipv4Addr::UNSPECIFIED; 9], 0);
                let rec = if opt.len() >= 7 && address(&opt[3..7]) == source { &opt[7..] } else { &opt[3..] };
                for hop in rec.chunks_exact(4).rev() {
                    hops[n] = address(hop);
                    n += 1;
                }
                return SourceRoute::new(&hops[..n], opt[0] == 137).ok();
            }
            off += opt.len();
        }
        None
    }

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# The Flag (flg) [4 bits] values are
    //# 0 -- time stamps only, stored in consecutive 32-bit words,
    //# 1 -- each timestamp is preceded with internet address of the
    //# registering entity,
    //# 3 -- the internet address fields are prespecified. An IP module only
    //# registers its timestamp if it matches its own address with the next
    //# specified internet address.

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# Implementation of originating and processing the Record Route option
    //# is OPTIONAL.

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# Implementation of originating and processing the Timestamp option is
    //# OPTIONAL. If it is implemented, the following rules apply:
    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# The Timestamp is a right-justified, 32-bit timestamp in milliseconds
    //# since midnight UT. If the time is not available in milliseconds or
    //# cannot be provided with respect to midnight UT then any time may be
    //# inserted as a timestamp provided the high order bit of the timestamp
    //# field is set to one to indicate the use of a non-standard value.

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
    //# the ICMP Timestamp message.
    pub fn record(self, local: Ipv4Addr, timestamp: u32) -> Result<Self, Ipv4OptionsError> {
        self.record_sampled(local, || Ipv4Timestamp::from_wire(timestamp).map(Some))
    }

    pub fn record_with<P: Ipv4TimestampProvider + ?Sized>(
        self,
        local: Ipv4Addr,
        provider: &mut P,
    ) -> Result<Self, Ipv4OptionsError> {
        self.record_sampled(local, || Ok(provider.ipv4_timestamp()))
    }

    fn record_sampled(
        mut self,
        local: Ipv4Addr,
        mut sample: impl FnMut() -> Result<Option<Ipv4Timestamp>, Ipv4OptionsError>,
    ) -> Result<Self, Ipv4OptionsError> {
        if !unicast(local) { return Err(Ipv4OptionsError::InvalidAddress); }
        let mut off = 0;
        while off < usize::from(self.len) {
            let len = usize::from(self.bytes[off + 1]);
            let o = &mut self.bytes[off..off + len];
            match o[0] {
                7 => {
                    let p = usize::from(o[2]) - 1;
                    if p < len {
                        o[p..p + 4].copy_from_slice(&local.octets());
                        o[2] += 4;
                    }
                }
                68 => {
                    let (p, flag) = (usize::from(o[2]) - 1, o[3] & 15);
                    if p >= len {
                        if o[3] >> 4 == 15 { return Err(Ipv4OptionsError::Malformed); }
                        o[3] += 16;
                    } else if (flag != 3 || address(&o[p..p + 4]) == local)
                        && let Some(ts) = sample()?
                    {
                        let t = if flag == 0 { p } else { p + 4 };
                        if flag == 1 { o[p..p + 4].copy_from_slice(&local.octets()); }
                        o[t..t + 4].copy_from_slice(&ts.wire_value().to_be_bytes());
                        o[2] += if flag == 0 { 4 } else { 8 };
                    }
                }
                _ => {}
            }
            off += len;
        }
        Ok(self)
    }
}

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//# The copied flag indicates that this option is copied into all fragments on
//# fragmentation.
//#
//#   0 = not copied
//#   1 = copied
pub fn copied_fragment_options(encoded: &[u8], out: &mut [u8]) -> Result<usize, Ipv4OptionsError> {
    use Ipv4OptionsError::*;
    if encoded.len() > 40 { return Err(Capacity); }
    let (mut copied, mut len, mut off) = ([0u8; 40], 0, 0);
    while off < encoded.len() {
        match encoded[off] {
            0 => break,
            1 => off += 1,
            kind => {
                let sz = usize::from(*encoded.get(off + 1).ok_or(Malformed)?);
                if sz < 2 || sz > encoded.len() - off { return Err(Malformed); }
                if kind & 0x80 != 0 {
                    copied[len..len + sz].copy_from_slice(&encoded[off..off + sz]);
                    len += sz;
                }
                off += sz;
            }
        }
    }
    let padded = (len + 3) & !3;
    out.get_mut(..padded).ok_or(Capacity)?.copy_from_slice(&copied[..padded]);
    Ok(padded)
}

fn encode_route(route: Option<&SourceRoute>, final_dest: Ipv4Addr, bytes: &mut [u8; 40]) -> (Ipv4Addr, usize) {
    let Some(route) = route.filter(|r| !r.hops().is_empty()) else { return (final_dest, 0); };
    let len = 3 + route.hops().len() * 4;
    bytes[..3].copy_from_slice(&[if route.strict { 137 } else { 131 }, len as u8, 4]);
    for (i, hop) in route.hops()[1..].iter().chain(core::iter::once(&final_dest)).enumerate() {
        bytes[3 + i * 4..7 + i * 4].copy_from_slice(&hop.octets());
    }
    (route.hops()[0], len)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EncodedIpv4Options {
    bytes: [u8; 40],
    len: u8,
    destination: Ipv4Addr,
    final_destination: Ipv4Addr,
}

impl EncodedIpv4Options {
    pub fn new(
        route: Option<&SourceRoute>,
        final_destination: Ipv4Addr,
        carried: &[u8],
    ) -> Result<Self, Ipv4OptionsError> {
        use Ipv4OptionsError::*;
        if !unicast(final_destination) { return Err(InvalidAddress); }
        let parsed = Ipv4Options::parse(carried, false).map_err(|e| match e {
            SourceRouteDisabled | IncompleteRoute => Malformed,
            e => e,
        })?;
        if parsed.as_bytes() != carried { return Err(Malformed); }
        let mut bytes = [0; 40];
        let (destination, route_len) = encode_route(route, final_destination, &mut bytes);
        let len = route_len + carried.len();
        if len > 40 { return Err(Capacity); }
        bytes[route_len..len].copy_from_slice(carried);
        Ok(Self { bytes, len: ((len + 3) & !3) as u8, destination, final_destination })
    }
    pub fn as_bytes(&self) -> &[u8] { &self.bytes[..usize::from(self.len)] }
    pub const fn destination(&self) -> Ipv4Addr { self.destination }
    pub const fn final_destination(&self) -> Ipv4Addr { self.final_destination }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
//# A TCP implementation MAY support the Timestamp (MAY-10) and Record
//# Route (MAY-11) Options.
impl OutgoingIpv4Options {
    pub fn is_empty(&self) -> bool {
        self.source_route.is_none() && self.record_route_slots.is_none() && self.timestamp.is_none()
    }

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# The internet header padding is used to ensure that the internet
    //# header ends on a 32 bit boundary. The padding is zero.

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# An IP header containing more than one Source Route option MUST NOT be
    //# sent; the effect on routing of multiple Source Route options is
    //# implementation-specific.

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# The originating host MUST record a timestamp in a Timestamp option
    //# whose Internet address fields are not pre-specified or whose first
    //# pre-specified address is the host's interface address.
    pub fn encode(
        &self,
        source: Ipv4Addr,
        final_destination: Ipv4Addr,
        timestamp: u32,
        out: &mut [u8],
    ) -> Result<(Ipv4Addr, usize), Ipv4OptionsError> {
        self.encode_recorded(source, final_destination, out, |a| a.record(source, timestamp))
    }

    pub fn encode_with<P: Ipv4TimestampProvider + ?Sized>(
        &self,
        source: Ipv4Addr,
        final_destination: Ipv4Addr,
        provider: &mut P,
        out: &mut [u8],
    ) -> Result<(Ipv4Addr, usize), Ipv4OptionsError> {
        self.encode_recorded(source, final_destination, out, |a| a.record_with(source, provider))
    }

    fn encode_recorded(
        &self,
        source: Ipv4Addr,
        final_destination: Ipv4Addr,
        out: &mut [u8],
        record: impl FnOnce(Ipv4Options) -> Result<Ipv4Options, Ipv4OptionsError>,
    ) -> Result<(Ipv4Addr, usize), Ipv4OptionsError> {
        if !unicast(source) || !unicast(final_destination) {
            return Err(Ipv4OptionsError::InvalidAddress);
        }
        if self.is_empty() { return Ok((final_destination, 0)); }
        let mut bytes = [0u8; 40];
        let (dest, route_len, len) = self.initialize(final_destination, &mut bytes)?;
        if len == 0 { return Ok((dest, 0)); }
        let padded = (len + 3) & !3;
        let out = out.get_mut(..padded).ok_or(Ipv4OptionsError::Capacity)?;
        let recorded = record(Ipv4Options::parse(&bytes[route_len..len], false)?)?;
        bytes[route_len..len].copy_from_slice(recorded.as_bytes());
        out.copy_from_slice(&bytes[..padded]);
        Ok((dest, padded))
    }

    fn initialize(
        &self,
        final_destination: Ipv4Addr,
        bytes: &mut [u8; 40],
    ) -> Result<(Ipv4Addr, usize, usize), Ipv4OptionsError> {
        use Ipv4OptionsError::*;
        *bytes = [0; 40];
        let (dest, mut len) = encode_route(self.source_route.as_ref(), final_destination, bytes);
        let route_len = len;
        if let Some(slots) = self.record_route_slots {
            let sz = 3 + usize::from(slots) * 4;
            if slots > 9 || len + sz > 40 { return Err(Capacity); }
            bytes[len..len + 3].copy_from_slice(&[7, sz as u8, 4]);
            len += sz;
        }
        if let Some(req) = self.timestamp {
            let (flag, slots, addrs) = match req {
                TimestampRequest::Times(n) => (0, n, None),
                TimestampRequest::AddressTimes(n) => (1, n, None),
                TimestampRequest::Prespecified { addresses, len } => {
                    if len > 4 || addresses[..usize::from(len)].iter().any(|&a| !unicast(a)) {
                        return Err(InvalidAddress);
                    }
                    (3, len, Some(addresses))
                }
            };
            if slots == 0 { return Err(Malformed); }
            let sz = 4 + usize::from(slots) * if flag == 0 { 4 } else { 8 };
            if len + sz > 40 { return Err(Capacity); }
            bytes[len..len + 4].copy_from_slice(&[68, sz as u8, 5, flag]);
            if let Some(addrs) = addrs {
                for (i, a) in addrs[..usize::from(slots)].iter().enumerate() {
                    bytes[len + 4 + i * 8..len + 8 + i * 8].copy_from_slice(&a.octets());
                }
            }
            len += sz;
        }
        Ok((dest, route_len, len))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisteredOption {
    RecordRoute,
    Timestamp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpectedTimestamps<'a> {
    Count(u8),
    Prespecified(&'a [Ipv4Addr]),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExpectedRegistrations<'a> {
    pub record_route: Option<u8>,
    pub timestamp: Option<ExpectedTimestamps<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv4RegistrationError {
    InsufficientRecords { option: RegisteredOption, expected: usize, available: usize },
    CombinedCapacity { required_octets: usize, maximum: usize },
    InvalidPrespecifiedAddress { index: usize },
    WrongFamily,
    MissingExpectation { option: RegisteredOption },
    PlanMismatch,
    Options(Ipv4OptionsError),
}

const MAX_OPTION_OCTETS: usize = 40;

fn requested_octets(options: &OutgoingIpv4Options) -> Option<usize> {
    let route = match options.source_route.map_or(0, |r| r.hops().len()) {
        0 => 0,
        h => h.checked_mul(4)?.checked_add(3)?,
    };
    let rr = match options.record_route_slots {
        Some(s) => usize::from(s).checked_mul(4)?.checked_add(3)?,
        None => 0,
    };
    let ts = match options.timestamp {
        Some(TimestampRequest::Times(s)) => usize::from(s).checked_mul(4)?.checked_add(4)?,
        Some(TimestampRequest::AddressTimes(s) | TimestampRequest::Prespecified { len: s, .. }) => {
            usize::from(s).checked_mul(8)?.checked_add(4)?
        }
        None => 0,
    };
    route.checked_add(rr)?.checked_add(ts)
}

fn check_expectations(
    options: &OutgoingIpv4Options,
    expected: &ExpectedRegistrations<'_>,
) -> Result<(), Ipv4RegistrationError> {
    use Ipv4RegistrationError::*;
    use RegisteredOption::*;
    let check = |option, expected: usize, available: usize| {
        if expected > available { Err(InsufficientRecords { option, expected, available }) } else { Ok(()) }
    };
    match (options.record_route_slots, expected.record_route) {
        (Some(_), None) => return Err(MissingExpectation { option: RecordRoute }),
        (slots, Some(n)) => check(RecordRoute, usize::from(n), usize::from(slots.unwrap_or(0)))?,
        (None, None) => {}
    }
    match (options.timestamp, expected.timestamp) {
        (None, None) => Ok(()),
        (
            Some(TimestampRequest::Times(s) | TimestampRequest::AddressTimes(s)),
            Some(ExpectedTimestamps::Count(n)),
        ) => check(Timestamp, usize::from(n), usize::from(s)),
        (
            Some(TimestampRequest::Prespecified { addresses, len }),
            Some(ExpectedTimestamps::Prespecified(visits)),
        ) => {
            check(Timestamp, visits.len(), usize::from(len))?;
            match visits.iter().zip(addresses).position(|(v, a)| *v != a) {
                Some(index) => Err(InvalidPrespecifiedAddress { index }),
                None => Ok(()),
            }
        }
        (None, Some(ExpectedTimestamps::Count(n))) => check(Timestamp, usize::from(n), 0),
        (None, Some(ExpectedTimestamps::Prespecified(v))) => check(Timestamp, v.len(), 0),
        (Some(_), _) => Err(MissingExpectation { option: Timestamp }),
    }
}

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//# A recorded route is composed of a series of internet addresses. Each
//# internet address is 32 bits or 4 octets. If the pointer is greater than
//# the length, the recorded route data area is full. The originating host
//# must compose this option with a large enough route data area to hold all
//# the address expected. The size of the option does not change due to
//# adding addresses. The intitial contents of the route data area must be
//# zero.

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//# The originating host must compose this option with a large enough
//# timestamp data area to hold all the timestamp information expected. The
//# size of the option does not change due to adding timestamps. The
//# intitial contents of the timestamp data area must be zero or internet
//# address/zero pairs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4RegistrationPlan {
    options: OutgoingIpv4Options,
    source: Ipv4Addr,
    final_destination: Ipv4Addr,
    octets: u8,
}

impl Ipv4RegistrationPlan {
    pub fn new(
        local: IpAddr,
        remote: IpAddr,
        options: OutgoingIpv4Options,
        expected: &ExpectedRegistrations<'_>,
    ) -> Result<Self, Ipv4RegistrationError> {
        use Ipv4RegistrationError::*;
        let (IpAddr::V4(source), IpAddr::V4(final_destination)) = (local, remote) else {
            return Err(WrongFamily);
        };
        if !unicast(source) || !unicast(final_destination) {
            return Err(Options(Ipv4OptionsError::InvalidAddress));
        }
        if let Some(req) = options.timestamp {
            let (TimestampRequest::Times(s)
            | TimestampRequest::AddressTimes(s)
            | TimestampRequest::Prespecified { len: s, .. }) = req;
            if s == 0 { return Err(Options(Ipv4OptionsError::Malformed)); }
            if let TimestampRequest::Prespecified { addresses, len } = req
                && let Some(index) = addresses.iter().take(usize::from(len)).position(|&a| !unicast(a))
            {
                return Err(InvalidPrespecifiedAddress { index });
            }
        }
        let required_octets = requested_octets(&options)
            .and_then(|n| n.checked_add(3))
            .map_or(usize::MAX, |n| n & !3);
        if required_octets > MAX_OPTION_OCTETS {
            return Err(CombinedCapacity { required_octets, maximum: MAX_OPTION_OCTETS });
        }
        check_expectations(&options, expected)?;
        Ok(Self { options, source, final_destination, octets: required_octets as u8 })
    }

    pub const fn options(&self) -> &OutgoingIpv4Options { &self.options }
    pub const fn option_octets(&self) -> usize { self.octets as usize }

    pub(crate) fn check_request(
        &self,
        local: IpAddr,
        remote: IpAddr,
        options: &OutgoingIpv4Options,
    ) -> Result<(), Ipv4RegistrationError> {
        let (IpAddr::V4(source), IpAddr::V4(final_destination)) = (local, remote) else {
            return Err(Ipv4RegistrationError::WrongFamily);
        };
        if source != self.source || final_destination != self.final_destination || *options != self.options {
            return Err(Ipv4RegistrationError::PlanMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> Ipv4Addr { Ipv4Addr::new(192, 0, 2, n) }
    fn v4(n: u8) -> IpAddr { IpAddr::V4(ip(n)) }
    fn plan(o: OutgoingIpv4Options, e: &ExpectedRegistrations<'_>) -> Result<Ipv4RegistrationPlan, Ipv4RegistrationError> {
        Ipv4RegistrationPlan::new(v4(1), v4(2), o, e)
    }
    fn ts_cap(r: TimestampRequest) -> (u8, usize) {
        match r { TimestampRequest::Times(n) => (n, 4), TimestampRequest::AddressTimes(n) | TimestampRequest::Prespecified { len: n, .. } => (n, 8) }
    }
    fn exact<'a>(o: &OutgoingIpv4Options, pre: &'a [Ipv4Addr; 4]) -> ExpectedRegistrations<'a> {
        ExpectedRegistrations {
            record_route: o.record_route_slots,
            timestamp: o.timestamp.map(|r| match r {
                TimestampRequest::Prespecified { len, .. } => ExpectedTimestamps::Prespecified(&pre[..usize::from(len).min(4)]),
                r => ExpectedTimestamps::Count(ts_cap(r).0),
            }),
        }
    }
    struct Clock { sample: Option<Ipv4Timestamp>, calls: usize }
    impl Ipv4TimestampProvider for Clock {
        fn ipv4_timestamp(&mut self) -> Option<Ipv4Timestamp> { self.calls += 1; self.sample }
    }
    fn provider(sample: Option<u32>) -> Clock { Clock { sample: sample.map(Ipv4Timestamp::nonstandard), calls: 0 } }

    #[test]
    fn opaque_tlvs_survive_all_scanners_and_mixed_recording() {
        for len in 2..=40 {
            let mut b = [0xff; 40];
            b[..2].copy_from_slice(&[158, len as u8]);
            let p = Ipv4Options::parse(&b[..len], false).unwrap();
            assert_eq!((p.as_bytes(), p.unrecognized(), p.record(ip(2), u32::MAX).unwrap(), p.return_route(ip(1))), (&b[..len], p, p, None));
            for cut in 1..len { assert!(Ipv4Options::parse(&b[..cut], false).is_err()); }
        }
        let raw = [1, 30, 2, 30, 3, 0, 158, 4, 255, 255, 1, 0, 68];
        let p = Ipv4Options::parse(&raw, false).unwrap();
        assert_eq!((p.as_bytes(), p.record(ip(2), u32::MAX).unwrap(), p.return_route(ip(1))), (&raw[1..10], p, None));
        for len in [0, 1, 41, 255] { assert!(Ipv4Options::parse(&[30, len], false).is_err()); }
        let rec = Ipv4Options::parse(&[30, 2, 7, 7, 4, 0, 0, 0, 0, 158, 3, 0], false).unwrap().record(ip(2), u32::MAX).unwrap();
        assert_eq!((rec.as_bytes(), rec.unrecognized().as_bytes()), (&[30, 2, 7, 7, 8, 192, 0, 2, 2, 158, 3, 0][..], &[30, 2, 158, 3, 0][..]));
        for kind in [131, 137] {
            let raw = [30, 2, kind, 7, 8, 192, 0, 2, 9, 158, 3, 255];
            assert_eq!(Ipv4Options::parse(&raw, false), Err(Ipv4OptionsError::SourceRouteDisabled));
            let p = Ipv4Options::parse(&raw, true).unwrap();
            let rt = p.return_route(ip(1)).unwrap();
            assert_eq!((p.record(ip(2), u32::MAX).unwrap(), rt.hops(), rt.strict), (p, &[ip(9)][..], kind == 137));
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //= type=test
    //# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
    //# the ICMP Timestamp message.
    #[test]
    fn timestamp_value_contract_only_applies_to_local_writes() {
        for v in [0, 1, 86_399_999] {
            assert_eq!((Ipv4Timestamp::utc_milliseconds(v).unwrap().wire_value(), Ipv4Timestamp::from_wire(v).unwrap().wire_value()), (v, v));
        }
        for v in [86_400_000, 0x7fff_ffff, u32::MAX] {
            assert_eq!(Ipv4Timestamp::utc_milliseconds(v), Err(Ipv4OptionsError::InvalidTimestamp));
        }
        for v in [0, 1, 86_400_000, 0x7fff_ffff, u32::MAX] {
            let w = Ipv4Timestamp::nonstandard(v).wire_value();
            assert_eq!((w, Ipv4Timestamp::from_wire(w).unwrap().wire_value()), (v | 0x8000_0000, w));
        }
        let invalid = 86_400_000;
        assert_eq!(Ipv4Options::default().record(ip(1), invalid).unwrap(), Ipv4Options::default());
        for flag in [0, 1, 3] {
            let (mut b, len) = ([0; 12], if flag == 0 { 8 } else { 12 });
            b[..4].copy_from_slice(&[68, len, 5, flag]);
            if flag == 3 {
                b[4..8].copy_from_slice(&ip(1).octets());
                let p = Ipv4Options::parse(&b, false).unwrap();
                assert_eq!(p.record(ip(2), invalid).unwrap(), p);
            }
            let p = Ipv4Options::parse(&b[..usize::from(len)], false).unwrap();
            assert_eq!(p.record(ip(1), invalid), Err(Ipv4OptionsError::InvalidTimestamp));
            let rec = p.record(ip(1), 86_399_999).unwrap();
            assert_eq!((rec.as_bytes()[2], &rec.as_bytes()[usize::from(len) - 4..]), (len + 1, &86_399_999u32.to_be_bytes()[..]));
            let full = rec.record(ip(1), invalid).unwrap();
            assert_eq!((full.as_bytes()[3], full.as_bytes().len()), (flag | 0x10, usize::from(len)));
            b[2] = 255; b[3] |= 0xf0;
            assert_eq!(Ipv4Options::parse(&b[..usize::from(len)], false).unwrap().record(ip(1), invalid), Err(Ipv4OptionsError::Malformed));
        }
        let remote = [68, 12, 9, 0, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0];
        let rec = Ipv4Options::parse(&remote, false).unwrap().record(ip(1), 123).unwrap();
        assert_eq!((&rec.as_bytes()[4..8], &rec.as_bytes()[8..12]), (&remote[4..8], &123u32.to_be_bytes()[..]));
        for flag in [TimestampRequest::Times(2), TimestampRequest::AddressTimes(2), TimestampRequest::Prespecified { addresses: [ip(1); 4], len: 2 }] {
            let (req, mut out) = (OutgoingIpv4Options { timestamp: Some(flag), ..Default::default() }, [0xa5; 40]);
            assert_eq!((req.encode(ip(1), ip(2), invalid, &mut out), out), (Err(Ipv4OptionsError::InvalidTimestamp), [0xa5; 40]));
            req.encode(ip(1), ip(2), Ipv4Timestamp::nonstandard(invalid).wire_value(), &mut out).unwrap();
        }
        let mut out = [0; 40];
        OutgoingIpv4Options { timestamp: Some(TimestampRequest::Prespecified { addresses: [ip(2); 4], len: 1 }), ..Default::default() }
            .encode(ip(1), ip(2), invalid, &mut out).unwrap();
        assert_eq!((&out[..4], &out[8..12]), (&[68, 12, 5, 3][..], &[0; 4][..]));
    }

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# The Pointer is the number of octets from the beginning of this option
    //# to the end of timestamps plus one (i.e., it points to the octet
    //# beginning the space for next timestamp). The smallest legal value is
    //# 5. The timestamp area is full when the pointer is greater than the
    //# length.
    #[test]
    fn completed_option_pointers_need_not_be_slot_aligned() {
        for ptr in [8, 9, 255] {
            for kind in [131, 137, 7] {
                let o = Ipv4Options::parse(&[kind, 7, ptr, 192, 0, 2, 9], true).unwrap();
                assert_eq!(o.record(ip(2), 42).unwrap(), o);
                if kind != 7 {
                    let rt = o.return_route(ip(1)).unwrap();
                    assert_eq!((rt.hops(), rt.strict), (&[ip(9)][..], kind == 137));
                }
            }
        }
        for (flag, len) in [(0, 8), (1, 12), (3, 12)] {
            for ptr in [len + 1, len + 2, 255] {
                let mut b = [0; 12];
                b[..4].copy_from_slice(&[68, len, ptr, flag]);
                let rec = Ipv4Options::parse(&b[..usize::from(len)], true).unwrap().record(ip(2), 42).unwrap();
                assert_eq!((rec.as_bytes()[2], rec.as_bytes()[3]), (ptr, 0x10 | flag));
                b[3] |= 0xf0;
                assert_eq!(Ipv4Options::parse(&b[..usize::from(len)], true).unwrap().record(ip(2), 42), Err(Ipv4OptionsError::Malformed));
            }
            for ptr in 0..5 {
                assert_eq!(Ipv4Options::parse(&[68, 4, ptr, flag], true), Err(Ipv4OptionsError::Malformed));
            }
        }
        assert_eq!(Ipv4Options::parse(&[7, 7, 5, 0, 0, 0, 0], true), Err(Ipv4OptionsError::Malformed));
    }

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# This option indicates the end of the option list. This might not
    //# coincide with the end of the internet header according to the internet
    //# header length. This is used at the end of all options, not the end of
    //# each option, and need only be used if the end of the options would not
    //# otherwise coincide with the end of the internet header.

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# This option may be used between options, for example, to align the
    //# beginning of a subsequent option on a 32 bit boundary.

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# The internet header padding is used to ensure that the internet
    //# header ends on a 32 bit boundary. The padding is zero.
    #[test]
    fn end_nop_and_padding_preserve_option_boundaries() {
        let raw = [1, 7, 7, 4, 0, 0, 0, 0, 1, 68, 8, 5, 0, 0, 0, 0, 0, 0, 255];
        assert_eq!(Ipv4Options::parse(&raw, false).unwrap().as_bytes(), &[7, 7, 4, 0, 0, 0, 0, 68, 8, 5, 0, 0, 0, 0, 0]);
        assert!(Ipv4Options::parse(&[0, 255], false).unwrap().is_empty());
        for slots in 0..=9 {
            let req = OutgoingIpv4Options { record_route_slots: Some(slots), ..Default::default() };
            let mut out = [0xa5; 40];
            let (_, padded) = req.encode(ip(1), ip(2), 0, &mut out).unwrap();
            let olen = 3 + usize::from(slots) * 4;
            assert_eq!((padded % 4, padded, out[1], out[olen]), (0, olen + 1, olen as u8, 0));
            assert!(out[padded..].iter().all(|&b| b == 0xa5));
            assert_eq!(Ipv4Options::parse(&out[..padded], false).unwrap().as_bytes(), &out[..olen]);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# The option begins with the option type code. The second octet is the
    //# option length which includes the option type code and the length
    //# octet, the pointer octet, and length-3 octets of route data. The third
    //# octet is the pointer into the route data indicating the octet which
    //# begins the next source address to be processed. The pointer is
    //# relative to this option, and the smallest legal value for the pointer
    //# is 4.

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# The option begins with the option type code. The second octet is the
    //# option length which includes the option type code and the length
    //# octet, the pointer octet, and length-3 octets of route data. The third
    //# octet is the pointer into the route data indicating the octet which
    //# begins the next area to store a route address. The pointer is relative
    //# to this option, and the smallest legal value for the pointer is 4.
    #[test]
    fn source_route_wire_format_and_pointer_bounds() {
        for kind in [7, 131, 137] {
            for slots in 0..=9 {
                let (len, mut b) = (3 + slots * 4, [0; 40]);
                b[..3].copy_from_slice(&[kind, len as u8, 4]);
                for i in 0..slots { b[3 + i * 4..7 + i * 4].copy_from_slice(&ip(i as u8 + 3).octets()); }
                for ptr in 0..4 { b[2] = ptr; assert_eq!(Ipv4Options::parse(&b[..len], true), Err(Ipv4OptionsError::Malformed)); }
                b[2] = 4;
                if kind == 7 {
                    let rec = Ipv4Options::parse(&b[..len], true).unwrap().record(ip(1), 0).unwrap();
                    assert_eq!(rec.as_bytes().len(), len);
                    if slots > 0 { assert_eq!((rec.as_bytes()[2], &rec.as_bytes()[3..7]), (8, &ip(1).octets()[..])); }
                } else if slots > 0 {
                    assert_eq!(Ipv4Options::parse(&b[..len], true), Err(Ipv4OptionsError::IncompleteRoute));
                }
                b[2] = (len + 1) as u8;
                assert_eq!(Ipv4Options::parse(&b[..len], true).unwrap().as_bytes(), &b[..len]);
                if slots > 0 { b[2] = 5; assert_eq!(Ipv4Options::parse(&b[..len], true), Err(Ipv4OptionsError::Malformed)); }
            }
        }
        // Strict/loose route encode, swap, reverse, legacy RFC1122-3.2.1.8(c), and invalid hops.
        let hops: [Ipv4Addr; 9] = core::array::from_fn(|i| ip(i as u8 + 10));
        for strict in [false, true] {
            for count in 0..=9 {
                let opts = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&hops[..count], strict).unwrap()), ..Default::default() };
                let mut b = [0; 40];
                let (dest, len) = opts.encode(ip(1), ip(2), 0, &mut b).unwrap();
                if count == 0 { assert_eq!((dest, len), (ip(2), 0)); continue; }
                assert_eq!((dest, b[0], b[2], address(&b[3 + 4 * (count - 1)..])), (hops[0], if strict { 137 } else { 131 }, 4, ip(2)));
                assert_eq!(Ipv4Options::parse(&b[..len], true), Err(Ipv4OptionsError::IncompleteRoute));
                for (i, hop) in hops[..count].iter().enumerate() { b[3 + i * 4..7 + i * 4].copy_from_slice(&hop.octets()); b[2] += 4; }
                let rev = Ipv4Options::parse(&b[..len], true).unwrap().return_route(ip(1)).unwrap();
                assert!(rev.strict == strict && rev.hops().iter().eq(hops[..count].iter().rev()));
                assert_eq!(Ipv4Options::parse(&b[..len], false), Err(Ipv4OptionsError::SourceRouteDisabled));
            }
        }
        assert_eq!(Ipv4Options::parse(&[131, 11, 12, 192, 0, 2, 1, 192, 0, 2, 9], true).unwrap().return_route(ip(1)).unwrap().hops(), &[ip(9)]);
        assert!(SourceRoute::new(&[ip(1); 10], false).is_err() && SourceRoute::new(&[Ipv4Addr::BROADCAST], false).is_err() && SourceRoute::new(&[Ipv4Addr::UNSPECIFIED], false).is_err());
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
    //= type=test
    //# A TCP implementation MAY support the Timestamp (MAY-10) and Record
    //# Route (MAY-11) Options.
    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# The Option Length is the number of octets in the option counting the
    //# type, length, pointer, and overflow/flag octets (maximum length 40).

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# The Flag (flg) [4 bits] values are
    //# 0 -- time stamps only, stored in consecutive 32-bit words,
    //# 1 -- each timestamp is preceded with internet address of the
    //# registering entity,
    //# 3 -- the internet address fields are prespecified. An IP module only
    //# registers its timestamp if it matches its own address with the next
    //# specified internet address.

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //= type=test
    //# Implementation of originating and processing the Record Route option
    //# is OPTIONAL.

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //= type=test
    //# Implementation of originating and processing the Timestamp option is
    //# OPTIONAL. If it is implemented, the following rules apply:

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //= type=test
    //# The originating host MUST record a timestamp in a Timestamp option
    //# whose Internet address fields are not pre-specified or whose first
    //# pre-specified address is the host's interface address.
    #[test]
    fn record_route_and_timestamp_slots_flags_and_overflow() {
        let mut out = [0; 40];
        let req = OutgoingIpv4Options { record_route_slots: Some(2), timestamp: Some(TimestampRequest::AddressTimes(2)), ..Default::default() };
        let (_, len) = req.encode(ip(1), ip(2), 0x8000_0001, &mut out).unwrap();
        assert_eq!(len, 32);
        let rec = Ipv4Options::parse(&out[..len], false).unwrap().record(ip(2), 0x8000_0002).unwrap();
        let b = rec.as_bytes();
        assert_eq!((b[2], &b[3..11], b[13], &b[15..31]), (12, &[192, 0, 2, 1, 192, 0, 2, 2][..], 21, &[192, 0, 2, 1, 128, 0, 0, 1, 192, 0, 2, 2, 128, 0, 0, 2][..]));
        let mut full = rec.record(ip(2), 0).unwrap();
        assert_eq!(full.as_bytes()[14], 0x11);
        for _ in 1..15 { full = full.record(ip(2), 0).unwrap(); }
        assert_eq!(full.record(ip(2), 0), Err(Ipv4OptionsError::Malformed));

        let (_, len) = OutgoingIpv4Options { timestamp: Some(TimestampRequest::Times(2)), ..Default::default() }.encode(ip(1), ip(2), 123, &mut out).unwrap();
        assert_eq!(Ipv4Options::parse(&out[..len], false).unwrap().record(ip(2), 456).unwrap().as_bytes(), &[68, 12, 13, 0, 0, 0, 0, 123, 0, 0, 1, 200]);

        let (_, len) = OutgoingIpv4Options { timestamp: Some(TimestampRequest::Prespecified { addresses: [ip(2); 4], len: 1 }), ..Default::default() }.encode(ip(1), ip(2), 123, &mut out).unwrap();
        assert_eq!(out[2], 5);
        let p = Ipv4Options::parse(&out[..len], false).unwrap();
        assert_eq!(p.record(ip(3), 1).unwrap(), p);
        let rec = p.record(ip(2), 456).unwrap();
        assert_eq!((rec.as_bytes()[2], &rec.as_bytes()[8..12]), (13, &456u32.to_be_bytes()[..]));

        let (_, len) = OutgoingIpv4Options { timestamp: Some(TimestampRequest::Prespecified { addresses: [ip(1); 4], len: 1 }), ..Default::default() }.encode(ip(1), ip(2), 789, &mut out).unwrap();
        assert_eq!((len, &out[..4], &out[4..8], &out[8..12]), (12, &[68, 12, 13, 3][..], &ip(1).octets()[..], &789u32.to_be_bytes()[..]));

        for slots in 1..=9 {
            let (_, len) = OutgoingIpv4Options { timestamp: Some(TimestampRequest::Times(slots)), ..Default::default() }.encode(ip(1), ip(2), 123, &mut out).unwrap();
            assert_eq!((len, out[1], out[2]), (4 + usize::from(slots) * 4, len as u8, 9));
            assert!(out[8..len].iter().all(|&x| x == 0));
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# The option-length octet counts the option-type octet and the
    //# option-length octet as well as the option-data octets.

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //= type=test
    //# The IP layer must not crash as the result of an option length that is
    //# outside the possible range. For example, erroneous option lengths
    //# have been observed to put some IP implementations into infinite loops.
    #[test]
    fn fragment_copy_projection_keeps_only_copied_options() {
        for strict in [false, true] {
            let opts = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[ip(3), ip(4)], strict).unwrap()), record_route_slots: Some(2), timestamp: Some(TimestampRequest::Times(2)) };
            let (mut enc, mut out) = ([0; 40], [0xa5; 40]);
            let (_, len) = opts.encode(ip(1), ip(2), 7, &mut enc).unwrap();
            assert_eq!(copied_fragment_options(&enc[..len], &mut out), Ok(12));
            assert_eq!((&out[..11], out[0], out[11], &out[12..]), (&enc[..11], if strict { 137 } else { 131 }, 0, &[0xa5; 28][..]));
        }
        let mut enc = [0; 40];
        let (_, len) = OutgoingIpv4Options { source_route: None, record_route_slots: Some(3), timestamp: Some(TimestampRequest::AddressTimes(1)) }.encode(ip(1), ip(2), 7, &mut enc).unwrap();
        assert_eq!(copied_fragment_options(&enc[..len], &mut []), Ok(0));
        let mut out = [0; 40];
        let n = copied_fragment_options(&[1, 158, 4, 9, 9, 30, 3, 0, 1, 0, 148, 2], &mut out).unwrap();
        assert_eq!(&out[..n], &[158, 4, 9, 9]);
        for bad in [&[7][..], &[131, 1], &[131, 9, 4, 0], &[1; 41]] { assert!(copied_fragment_options(bad, &mut [0; 40]).is_err()); }
        assert_eq!(copied_fragment_options(&[131, 7, 4, 192, 0, 2, 3, 0], &mut [0; 7]), Err(Ipv4OptionsError::Capacity));
    }

    #[test]
    fn combined_bounds_atomic_output_and_malformed_options() {
        let mut opts = OutgoingIpv4Options {
            source_route: Some(SourceRoute::new(&[ip(3)], false).unwrap()),
            record_route_slots: Some(2),
            timestamp: Some(TimestampRequest::Times(4)),
        };
        let mut out = [0xa5; 40];
        assert_eq!(opts.encode(ip(1), ip(2), 1, &mut out).unwrap().1, 40);
        out.fill(0xa5);
        assert!(opts.encode(ip(1), ip(2), 1, &mut out[..39]).is_err() && out == [0xa5; 40]);
        for ts in [TimestampRequest::Times(0), TimestampRequest::Times(5)] {
            opts.timestamp = Some(ts);
            assert!(opts.encode(ip(1), ip(2), 1, &mut out).is_err() && out == [0xa5; 40]);
        }
        for bad in [
            &[7][..], &[7, 2], &[7, 4, 4, 0], &[7, 7, 3, 0, 0, 0, 0], &[7, 7, 5, 0, 0, 0, 0],
            &[68, 3, 5], &[68, 4, 4, 0], &[68, 4, 5, 2], &[68, 8, 5, 1, 0, 0, 0, 0],
            &[131, 3, 4, 137, 3, 4], &[7, 3, 4, 7, 3, 4], &[68, 4, 5, 0, 68, 4, 5, 0],
            &[131, 7, 8, 224, 0, 0, 1], &[131, 7, 8, 0, 0, 0, 0], &[30, 1], &[30, 4, 0], &[1; 41],
        ] {
            assert!(Ipv4Options::parse(bad, true).is_err(), "{bad:?}");
        }
        assert_eq!(Ipv4Options::parse(&[30, 4, 99, 99, 1, 0, 255], true).unwrap().as_bytes(), &[30, 4, 99, 99]);
        let valid = [131, 11, 12, 192, 0, 2, 3, 192, 0, 2, 4];
        for n in 1..valid.len() { assert!(Ipv4Options::parse(&valid[..n], true).is_err()); }
        for kind in [7, 68, 131, 137] {
            for len in 0..=40 {
                for ptr in 0..=255 {
                    let mut b = [0; 40];
                    b[0] = kind; b[1] = len; b[2] = ptr;
                    if let Ok(p) = Ipv4Options::parse(&b, true) { let _ = p.record(ip(1), 0); }
                }
            }
        }
    }

    #[test]
    fn provider_recording_forty_octet_retention_and_encoded_options() {
        let (rr, rec_rr) = ([7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0], [7, 11, 8, 192, 0, 2, 2, 0, 0, 0, 0]);
        for s in [None, Some(5)] {
            let mut clk = provider(s);
            let r = Ipv4Options::parse(&rr, false).unwrap().record_with(ip(2), &mut clk).unwrap();
            assert_eq!((r.as_bytes(), clk.calls), (&rec_rr[..], 0));
        }
        for flag in [0u8, 1, 3] {
            let (len, mut ts) = (if flag == 0 { 8 } else { 12 }, [0u8; 12]);
            ts[..4].copy_from_slice(&[68, len, 5, flag]);
            if flag == 3 { ts[4..8].copy_from_slice(&ip(2).octets()); }
            let ts = &ts[..usize::from(len)];
            let mut both = [0u8; 23];
            both[..11].copy_from_slice(&rr);
            both[11..11 + ts.len()].copy_from_slice(ts);
            let p = Ipv4Options::parse(&both[..11 + ts.len()], false).unwrap();

            let mut clk = provider(Some(7));
            let rec = p.record_with(ip(2), &mut clk).unwrap();
            let out = rec.as_bytes();
            assert_eq!((clk.calls, &out[..11], out[13], &out[out.len() - 4..]), (1, &rec_rr[..], len + 1, &0x8000_0007u32.to_be_bytes()[..]));
            if flag != 0 { assert_eq!(&out[15..19], &ip(2).octets()); }
            assert_eq!(p.record(ip(2), 0x8000_0007).unwrap(), rec);

            let mut clk = provider(None);
            let u = p.record_with(ip(2), &mut clk).unwrap();
            assert_eq!((clk.calls, &u.as_bytes()[..11], &u.as_bytes()[11..]), (1, &rec_rr[..], ts));
            if flag == 3 {
                let mut clk = provider(Some(7));
                let o = p.record_with(ip(3), &mut clk).unwrap();
                assert_eq!((clk.calls, &o.as_bytes()[3..7], &o.as_bytes()[11..]), (0, &ip(3).octets()[..], ts));
            }
            let mut full = [0u8; 12];
            full[..ts.len()].copy_from_slice(ts);
            full[2] = len + 1; full[3] = 0xe0 | flag;
            let mut clk = provider(Some(7));
            let adv = Ipv4Options::parse(&full[..ts.len()], false).unwrap().record_with(ip(2), &mut clk).unwrap();
            assert_eq!((clk.calls, adv.as_bytes()[3], &adv.as_bytes()[4..]), (0, 0xf0 | flag, &full[4..ts.len()]));
            assert_eq!((adv.record_with(ip(2), &mut clk), clk.calls), (Err(Ipv4OptionsError::Malformed), 0));
        }
        let mut clk = provider(Some(7));
        assert_eq!((Ipv4Options::parse(&rr, false).unwrap().record_with(Ipv4Addr::BROADCAST, &mut clk), clk.calls), (Err(Ipv4OptionsError::InvalidAddress), 0));

        // 40-octet mixed retention + EOL/NOP stripping.
        let mut raw = [0u8; 40];
        raw[..7].copy_from_slice(&[131, 7, 8, 192, 0, 2, 9]);
        raw[7..14].copy_from_slice(&[7, 7, 4, 0, 0, 0, 0]);
        raw[14..26].copy_from_slice(&[68, 12, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        raw[26..32].copy_from_slice(&[158, 4, 1, 2, 30, 10]);
        raw[32..].fill(0xee);
        let p = Ipv4Options::parse(&raw, true).unwrap();
        assert_eq!((p.as_bytes(), Ipv4Options::parse(&raw, false)), (&raw[..], Err(Ipv4OptionsError::SourceRouteDisabled)));
        let mut longer = [1u8; 41]; longer[1..].copy_from_slice(&raw);
        assert_eq!(Ipv4Options::parse(&longer, true), Err(Ipv4OptionsError::Capacity));
        let mut clk = provider(Some(1));
        let rec = p.record_with(ip(2), &mut clk).unwrap();
        let o = rec.as_bytes();
        assert_eq!((clk.calls, &o[..7], &o[7..14], &o[14..22], &o[22..]), (1, &raw[..7], &[7, 7, 8, 192, 0, 2, 2][..], &[68, 12, 9, 0, 0x80, 0, 0, 1][..], &raw[22..]));
        let mut cp = [0; 40];
        let n = copied_fragment_options(o, &mut cp).unwrap();
        assert_eq!(&cp[..n], &[131, 7, 8, 192, 0, 2, 9, 158, 4, 1, 2, 0]);
        assert_eq!(Ipv4Options::parse(&[1, 7, 3, 4, 1, 1, 68, 4, 5, 0, 1, 30, 2, 1, 158, 3, 7, 0, 158, 2], false).unwrap().as_bytes(), &[7, 3, 4, 68, 4, 5, 0, 30, 2, 158, 3, 7]);

        // EncodedIpv4Options carried options behind one route.
        let carried = [7, 11, 8, 192, 0, 2, 7, 0, 0, 0, 0, 68, 12, 13, 1, 192, 0, 2, 8, 0x7f, 0xff, 0xff, 0xff];
        for strict in [false, true] {
            let rt = SourceRoute::new(&[ip(3), ip(4)], strict).unwrap();
            let enc = EncodedIpv4Options::new(Some(&rt), ip(2), &carried).unwrap();
            let b = enc.as_bytes();
            assert_eq!((enc.destination(), enc.final_destination(), b.len(), &b[11..34], &b[34..]), (ip(3), ip(2), 36, &carried[..], &[0, 0][..]));
            let mut out = [0; 40];
            let (hop, len) = OutgoingIpv4Options { source_route: Some(rt), ..Default::default() }.encode(ip(1), ip(2), 0, &mut out).unwrap();
            assert_eq!((hop, len, &out[..11]), (ip(3), 12, &b[..11]));
        }
        let empty = SourceRoute::new(&[], true).unwrap();
        for rt in [None, Some(&empty)] {
            let enc = EncodedIpv4Options::new(rt, ip(2), &carried).unwrap();
            assert_eq!((enc.destination(), enc.as_bytes().len(), &enc.as_bytes()[..23]), (ip(2), 24, &carried[..]));
            assert!(EncodedIpv4Options::new(rt, ip(2), &[]).unwrap().as_bytes().is_empty());
        }
        let nine = SourceRoute::new(&core::array::from_fn::<_, 9, _>(|i| ip(10 + i as u8)), false).unwrap();
        let enc = EncodedIpv4Options::new(Some(&nine), ip(2), &[]).unwrap();
        assert_eq!((enc.as_bytes().len(), enc.as_bytes()[39]), (40, 0));
        assert_eq!(EncodedIpv4Options::new(Some(&nine), ip(2), &[68, 4, 5, 0]), Err(Ipv4OptionsError::Capacity));
        let mut adm = [0u8; 38]; adm[..7].copy_from_slice(&[131, 7, 8, 192, 0, 2, 9]); adm[7..10].copy_from_slice(&[7, 31, 32]);
        let rev = Ipv4Options::parse(&adm, true).unwrap().return_route(ip(2)).unwrap();
        let enc = EncodedIpv4Options::new(Some(&rev), ip(2), &adm[7..]).unwrap();
        assert_eq!((enc.as_bytes().len(), enc.destination()), (40, ip(9)));
        for bad in [&[1, 68, 4, 5, 0][..], &[68, 4, 5, 0, 0], &[131, 7, 8, 192, 0, 2, 9], &[137, 7, 4, 192, 0, 2, 9], &[7, 7, 4, 0], &[7, 7, 5, 0, 0, 0, 0]] {
            assert_eq!(EncodedIpv4Options::new(None, ip(2), bad), Err(Ipv4OptionsError::Malformed));
        }
        assert_eq!((EncodedIpv4Options::new(None, ip(2), &[30; 41]), EncodedIpv4Options::new(None, Ipv4Addr::BROADCAST, &[])), (Err(Ipv4OptionsError::Capacity), Err(Ipv4OptionsError::InvalidAddress)));
    }

    #[test]
    fn plan_budget_boundaries_expectations_and_validation() {
        use Ipv4RegistrationError::*;
        use RegisteredOption::*;
        let hops: [Ipv4Addr; 9] = core::array::from_fn(|i| ip(10 + i as u8));
        let addrs = [ip(1), ip(3), ip(4), ip(1)];
        let mut routes = [None; 21];
        for c in 0..=9 { for st in [false, true] { routes[1 + c * 2 + usize::from(st)] = Some(SourceRoute::new(&hops[..c], st).unwrap()); } }
        let mut ts_list = [None; 21];
        for n in 1..=10 { ts_list[usize::from(n)] = Some(TimestampRequest::Times(n)); }
        for n in 1..=5 {
            ts_list[10 + usize::from(n)] = Some(TimestampRequest::AddressTimes(n));
            ts_list[15 + usize::from(n)] = Some(TimestampRequest::Prespecified { addresses: addrs, len: n });
        }
        let (mut smallest_over, mut largest_fit) = (usize::MAX, 0);
        for source_route in routes {
            for record_route_slots in core::iter::once(None).chain((0..=10).map(Some)) {
                for timestamp in ts_list {
                    let opts = OutgoingIpv4Options { source_route, record_route_slots, timestamp };
                    let rlen = match source_route.map_or(0, |r| r.hops().len()) { 0 => 0, n => 3 + 4 * n };
                    let unpadded = rlen + record_route_slots.map_or(0, |r| 3 + 4 * usize::from(r)) + timestamp.map_or(0, |t| { let (n, s) = ts_cap(t); 4 + s * usize::from(n) });
                    let padded = unpadded.div_ceil(4) * 4;
                    let res = plan(opts, &exact(&opts, &addrs));
                    let mut raw = [0xa5; 40];
                    let raw_res = opts.encode(ip(1), ip(2), 0x8000_0007, &mut raw);
                    if padded > 40 {
                        smallest_over = smallest_over.min(unpadded);
                        assert_eq!(res, Err(CombinedCapacity { required_octets: padded, maximum: 40 }));
                        assert!(raw_res.is_err());
                        continue;
                    }
                    largest_fit = largest_fit.max(unpadded);
                    let pl = res.unwrap();
                    assert_eq!((pl.option_octets(), pl.options()), (padded, &opts));
                    let (mut out, mut clk) = ([0xa5; 40], provider(Some(7)));
                    let (dest, len) = pl.options().encode_with(ip(1), ip(2), &mut clk, &mut out).unwrap();
                    assert_eq!((len, raw_res, &raw[..len], dest), (padded, Ok((dest, len)), &out[..len], source_route.and_then(|r| r.hops().first().copied()).unwrap_or(ip(2))));
                    assert!(out[padded..].iter().all(|&b| b == 0xa5) && out[unpadded..padded].iter().all(|&b| b == 0));
                }
            }
        }
        assert_eq!((largest_fit, smallest_over), (40, 42));

        // Expectation mismatches, insufficient counts, prespecified validation, family & 0-slot checks.
        let rt1 = Some(SourceRoute::new(&[ip(3)], true).unwrap());
        let opts = OutgoingIpv4Options { source_route: rt1, record_route_slots: Some(2), timestamp: Some(TimestampRequest::Times(2)) };
        let exp = |rr, ts| ExpectedRegistrations { record_route: Some(rr), timestamp: Some(ExpectedTimestamps::Count(ts)) };
        let ins = |option, expected, available| Err(InsufficientRecords { option, expected, available });
        for (rr, ts) in [(0, 0), (1, 2), (2, 1), (2, 2)] { assert_eq!(plan(opts, &exp(rr, ts)).unwrap().option_octets(), 32); }
        assert_eq!((plan(opts, &exp(3, 2)), plan(opts, &exp(2, 3))), (ins(RecordRoute, 3, 2), ins(Timestamp, 3, 2)));
        let addr_opts = OutgoingIpv4Options { timestamp: Some(TimestampRequest::AddressTimes(2)), ..opts };
        assert_eq!((plan(addr_opts, &exp(2, 2)).unwrap().option_octets(), plan(addr_opts, &exp(2, 3))), (40, ins(Timestamp, 3, 2)));
        let none = OutgoingIpv4Options { source_route: rt1, ..Default::default() };
        let rr_only = |rr| ExpectedRegistrations { record_route: Some(rr), timestamp: None };
        fn visits(v: &[Ipv4Addr]) -> ExpectedRegistrations<'_> { ExpectedRegistrations { record_route: None, timestamp: Some(ExpectedTimestamps::Prespecified(v)) } }
        assert_eq!(plan(OutgoingIpv4Options { record_route_slots: Some(0), timestamp: None, ..opts }, &rr_only(1)), ins(RecordRoute, 1, 0));
        assert_eq!(plan(none, &rr_only(1)), ins(RecordRoute, 1, 0));
        assert_eq!(plan(none, &ExpectedRegistrations { record_route: None, timestamp: Some(ExpectedTimestamps::Count(1)) }), ins(Timestamp, 1, 0));
        assert_eq!(plan(none, &visits(&[ip(1)])), ins(Timestamp, 1, 0));
        assert!(plan(none, &exp(0, 0)).is_ok() && plan(none, &visits(&[])).is_ok());
        assert_eq!(plan(OutgoingIpv4Options { record_route_slots: Some(9), ..Default::default() }, &rr_only(10)), ins(RecordRoute, 10, 9));

        let pre_addrs = [ip(1), ip(3), ip(1), ip(4)];
        let pre = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[], false).unwrap()), record_route_slots: None, timestamp: Some(TimestampRequest::Prespecified { addresses: pre_addrs, len: 3 }) };
        for n in 0..=3 { assert_eq!(plan(pre, &visits(&pre_addrs[..n])).unwrap().option_octets(), 28); }
        assert_eq!(plan(pre, &visits(&pre_addrs)), ins(Timestamp, 4, 3));
        assert_eq!((plan(pre, &visits(&[ip(1), ip(1)])), plan(pre, &visits(&[ip(3)]))), (Err(InvalidPrespecifiedAddress { index: 1 }), Err(InvalidPrespecifiedAddress { index: 0 })));
        for bad in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, Ipv4Addr::new(224, 0, 0, 1)] {
            let mut a = pre_addrs; a[2] = bad;
            assert_eq!(plan(OutgoingIpv4Options { timestamp: Some(TimestampRequest::Prespecified { addresses: a, len: 3 }), ..pre }, &visits(&a[..2])), Err(InvalidPrespecifiedAddress { index: 2 }));
            assert!(plan(OutgoingIpv4Options { timestamp: Some(TimestampRequest::Prespecified { addresses: a, len: 2 }), ..pre }, &visits(&a[..2])).is_ok());
        }
        assert_eq!(plan(OutgoingIpv4Options { record_route_slots: Some(1), timestamp: None, ..pre }, &ExpectedRegistrations::default()), Err(MissingExpectation { option: RecordRoute }));
        let cnt = ExpectedRegistrations { record_route: None, timestamp: Some(ExpectedTimestamps::Count(1)) };
        assert_eq!((plan(pre, &ExpectedRegistrations::default()), plan(pre, &cnt)), (Err(MissingExpectation { option: Timestamp }), Err(MissingExpectation { option: Timestamp })));
        for r in [TimestampRequest::Times(2), TimestampRequest::AddressTimes(2)] {
            let o = OutgoingIpv4Options { timestamp: Some(r), ..pre };
            assert!(plan(o, &cnt).is_ok() && plan(o, &visits(&[ip(1)])) == Err(MissingExpectation { option: Timestamp }));
        }
        let (v6, mapped, e1) = (IpAddr::V6(core::net::Ipv6Addr::LOCALHOST), IpAddr::V6(ip(2).to_ipv6_mapped()), visits(&pre_addrs[..1]));
        for (l, r) in [(v6, v4(2)), (v4(1), v6), (v6, v6), (v4(1), mapped)] {
            assert_eq!((Ipv4RegistrationPlan::new(l, r, pre, &e1), Ipv4RegistrationPlan::new(l, r, OutgoingIpv4Options::default(), &e1)), (Err(WrongFamily), Err(WrongFamily)));
        }
        for (l, r) in [(Ipv4Addr::BROADCAST, ip(2)), (ip(1), Ipv4Addr::UNSPECIFIED), (ip(1), Ipv4Addr::new(224, 0, 0, 1))] {
            assert_eq!(Ipv4RegistrationPlan::new(l.into(), r.into(), pre, &e1), Err(Options(Ipv4OptionsError::InvalidAddress)));
        }
        for r in [TimestampRequest::Times(0), TimestampRequest::AddressTimes(0), TimestampRequest::Prespecified { addresses: pre_addrs, len: 0 }] {
            assert_eq!(plan(OutgoingIpv4Options { timestamp: Some(r), ..pre }, &visits(&[])), Err(Options(Ipv4OptionsError::Malformed)));
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# A recorded route is composed of a series of internet addresses. Each
    //# internet address is 32 bits or 4 octets. If the pointer is greater than
    //# the length, the recorded route data area is full. The originating host
    //# must compose this option with a large enough route data area to hold all
    //# the address expected. The size of the option does not change due to
    //# adding addresses. The intitial contents of the route data area must be
    //# zero.

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //= type=test
    //# The originating host must compose this option with a large enough
    //# timestamp data area to hold all the timestamp information expected. The
    //# size of the option does not change due to adding timestamps. The
    //# intitial contents of the timestamp data area must be zero or internet
    //# address/zero pairs.
    #[test]
    fn plan_initializes_fixed_size_area_before_origin_recording() {
        let rt = SourceRoute::new(&[ip(3)], false).unwrap();
        for (req, flag, stride) in [
            (TimestampRequest::Times(3), 0, 4),
            (TimestampRequest::AddressTimes(2), 1, 8),
            (TimestampRequest::Prespecified { addresses: [ip(1), ip(5), ip(2), ip(6)], len: 2 }, 3, 8),
            (TimestampRequest::Prespecified { addresses: [ip(5), ip(1), ip(2), ip(6)], len: 2 }, 3, 8),
        ] {
            let opts = OutgoingIpv4Options { source_route: Some(rt), record_route_slots: Some(2), timestamp: Some(req) };
            let pre = match req { TimestampRequest::Prespecified { addresses, .. } => addresses, _ => [ip(1); 4] };
            let pl = plan(opts, &exact(&opts, &pre)).unwrap();
            let mut init = [0xa5; 40];
            let (_, rlen, len) = opts.initialize(ip(2), &mut init).unwrap();
            let ts_len = len - 18;
            assert_eq!((rlen, &init[..7], &init[7..18], &init[18..22], pl.option_octets()), (7, &[131, 7, 4, 192, 0, 2, 2][..], &[7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0][..], &[68, ts_len as u8, 5, flag][..], (len + 3) & !3));
            for (i, slot) in init[22..len].chunks_exact(stride).enumerate() {
                let addr = if flag == 3 { &pre[i].octets()[..] } else { &[0; 4] };
                assert_eq!((&slot[..stride - 4], &slot[stride - 4..]), (&addr[..stride - 4], &[0; 4][..]));
            }
            assert!(init[len..].iter().all(|&b| b == 0));

            let writes = flag != 3 || pre[0] == ip(1);
            for sample in [Some(9), None] {
                let (mut clk, mut out) = (provider(sample), [0xa5; 40]);
                let (dest, octets) = pl.options().encode_with(ip(1), ip(2), &mut clk, &mut out).unwrap();
                assert_eq!((dest, octets, clk.calls, &out[..7], &out[7..18]), (ip(3), pl.option_octets(), usize::from(writes), &init[..7], &[7, 11, 8, 192, 0, 2, 1, 0, 0, 0, 0][..]));
                let mut exp = init;
                if writes && sample.is_some() {
                    exp[20] += stride as u8;
                    if flag == 1 { exp[22..26].copy_from_slice(&ip(1).octets()); }
                    exp[18 + stride..22 + stride].copy_from_slice(&0x8000_0009u32.to_be_bytes());
                }
                assert_eq!(&out[18..octets], &exp[18..octets]);
                assert!(out[octets..].iter().all(|&b| b == 0xa5));
                let mut short = provider(sample);
                assert_eq!((pl.options().encode_with(ip(1), ip(2), &mut short, &mut out[..octets - 1]), short.calls), (Err(Ipv4OptionsError::Capacity), 0));

                let mut rec = Ipv4Options::parse(&out[7..len], false).unwrap();
                for _ in 0..4 {
                    rec = rec.record(ip(2), 0x8000_0001).unwrap();
                    assert_eq!((rec.as_bytes().len(), &rec.as_bytes()[..2], &rec.as_bytes()[11..13]), (len - 7, &[7, 11][..], &[68, ts_len as u8][..]));
                }
                assert_eq!(rec.as_bytes()[2], 12);
                if flag != 3 { assert!(rec.as_bytes()[13] == ts_len as u8 + 1 && rec.as_bytes()[14] >> 4 > 0); }
            }
        }
        // Plan output fragment copy projection.
        for strict in [false, true] {
            let opts = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[ip(3), ip(4)], strict).unwrap()), record_route_slots: Some(2), timestamp: Some(TimestampRequest::Times(2)) };
            let pl = plan(opts, &exact(&opts, &[ip(1); 4])).unwrap();
            let (mut enc, mut out) = ([0; 40], [0xa5; 40]);
            let (_, len) = pl.options().encode_with(ip(1), ip(2), &mut provider(Some(7)), &mut enc).unwrap();
            assert_eq!((copied_fragment_options(&enc[..len], &mut out), &out[..11], out[11]), (Ok(12), &enc[..11], 0));
        }
        let opts = OutgoingIpv4Options { source_route: None, record_route_slots: Some(3), timestamp: Some(TimestampRequest::Times(3)) };
        let pl = plan(opts, &exact(&opts, &[ip(1); 4])).unwrap();
        let mut enc = [0; 40];
        let (_, len) = pl.options().encode_with(ip(1), ip(2), &mut provider(Some(7)), &mut enc).unwrap();
        assert_eq!((len, copied_fragment_options(&enc[..len], &mut [])), (32, Ok(0)));
    }

    #[test]
    fn parameter_problem_and_timestamp_overflow_pointers() {
        // Missing length octet at end of options (after 2 NOPs -> off 2 -> ptr 22).
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[1, 1, 7], false), Some(22));
        // Invalid option lengths: len < 2, len > rem, TS len < 4, misaligned stride.
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[1, 7, 1, 0], false), Some(22));
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[7, 11, 4, 0], false), Some(21));
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[1, 68, 3, 5], false), Some(22));
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[7, 6, 4, 0, 0, 0, 0, 0], false), Some(21));
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[68, 8, 5, 1, 0, 0, 0, 0], false), Some(21));
        // Duplicate RR / TS / LSRR+SSRR points to second option type byte.
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[7, 3, 4, 1, 7, 3, 4, 0], false), Some(24));
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[68, 4, 5, 0, 68, 4, 5, 0], false), Some(24));
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[131, 7, 8, 192, 0, 2, 1, 137, 7, 8, 192, 0, 2, 2, 0, 0], true), Some(27));
        // Bad Timestamp flags nibble (2 or 4) -> oflw/flg byte (20 + off + 3).
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[1, 68, 8, 5, 2, 0, 0, 0, 0, 0, 0, 0], false), Some(24));
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[68, 8, 5, 4, 0, 0, 0, 0], false), Some(23));
        // Bad pointer (< base + 1 or misaligned within length) -> pointer byte (20 + off + 2).
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[1, 7, 7, 3, 0, 0, 0, 0], false), Some(23));
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[7, 7, 5, 0, 0, 0, 0, 0], false), Some(22));
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[68, 8, 4, 0, 0, 0, 0, 0], false), Some(22));
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[68, 12, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0], false), Some(22));
        // Non-unicast hop in LSRR/SSRR -> first octet of offending hop.
        assert_eq!(
            Ipv4Options::parameter_problem_pointer(&[1, 131, 11, 12, 192, 0, 2, 1, 224, 0, 0, 1], true),
            Some(28)
        );
        assert_eq!(
            Ipv4Options::parameter_problem_pointer(&[137, 7, 8, 0, 0, 0, 1, 0], true),
            Some(23)
        );
        // Silent drops: SourceRouteDisabled, IncompleteRoute, valid options, >40B.
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[131, 7, 8, 192, 0, 2, 1, 0], false), None);
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[131, 7, 4, 192, 0, 2, 1, 0], true), None);
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[1, 7, 7, 4, 0, 0, 0, 0], false), None);
        assert_eq!(Ipv4Options::parameter_problem_pointer(&[0u8; 41], false), None);
        // Timestamp overflow == 15 on full TS option (with leading NOPs -> 20 + 2 + 3 = 25).
        assert_eq!(Ipv4Options::timestamp_overflow_pointer(&[1, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1, 0, 0]), Some(25));
        // Overflow < 15 or non-full TS option -> None.
        assert_eq!(Ipv4Options::timestamp_overflow_pointer(&[1, 1, 68, 8, 9, 0xe0, 0, 0, 0, 1, 0, 0]), None);
        assert_eq!(Ipv4Options::timestamp_overflow_pointer(&[1, 1, 68, 8, 5, 0xf0, 0, 0, 0, 0, 0, 0]), None);
    }
}
