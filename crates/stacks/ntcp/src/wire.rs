use core::net::IpAddr;
use ntcp_buffer::TxPart;

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//# The currently assigned control bits are CWR, ECE, URG, ACK,
//# PSH, RST, SYN, and FIN.
//#
//# CWR:  1 bit
//#
//# Congestion Window Reduced (see [6]).
//#
//# ECE:  1 bit
//#
//# ECN-Echo (see [6]).
//#
//# URG:  1 bit
//#
//# Urgent pointer field is significant.
//#
//# ACK:  1 bit
//#
//# Acknowledgment field is significant.
//#
//# PSH:  1 bit
//#
//# Push function (see the Send Call description in Section 3.9.1).
//#
//# RST:  1 bit
//#
//# Reset the connection.
//#
//# SYN:  1 bit
//#
//# Synchronize sequence numbers.
//#
//# FIN:  1 bit
//#
//# No more data from sender.
pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1
//= reason=TCP flag layout: existing endpoint parses emitted SYN/SYN-ACK ECE/CWR; wire constants and encoder use the assigned low-byte positions. Erratum 2307 corrects only the RFC793 figure reference.
//# Bit 9 in the Reserved field of the TCP header is designated as the ECN-Echo flag.
pub const ECE: u8 = 0x40;
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1
//= reason=TCP flag layout: existing endpoint asserts emitted CWR in setup SYN and fresh data, absent from SYN-ACK/retransmissions.
//# The CWR flag is assigned to Bit 8 in the Reserved field of the TCP header.
pub const CWR: u8 = 0x80;
/// TCP byte 12 bit 0: Accurate ECN (AE) flag (RFC 9768 §3.1; 0x0100 in 16-bit flags word).
//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
//# Given the ECN-nonce [RFC3540] has been reclassified as Historic [RFC8311], the TCP flag that was previously called NS (Nonce Sum) is renamed as the AE (Accurate ECN) flag (the TCP header flag at bit offset 7 in Figure 2).

//= https://www.rfc-editor.org/rfc/rfc9768#section-7
//# The flag is now defined as the following in the "TCP Header Flags" registry in the "Transmission Control Protocol (TCP) Parameters" registry group: +=====+==============+===========+==============================+ | Bit | Name | Reference | Assignment Notes | +=====+==============+===========+==============================+ | 7 | AE (Accurate | RFC 9768 | Previously used as NS (Nonce | | | ECN) | | Sum) by [RFC3540], which is | | | | | now Historic [RFC8311] | +-----+--------------+-----------+------------------------------+ Table 6: TCP Header Flag Reassignment
pub const AE_BIT: u8 = 0x01;
/// TCP Option Kind 172: AccECN0 (Order 0: EE0B, ECEB, EE1B; RFC 9768 §3.2.3).
//= https://www.rfc-editor.org/rfc/rfc9768#section-7
//# This document also defines two new TCP Options for AccECN from the TCP Option space. These values are defined as the following in the "TCP Option Kind Numbers" registry in the "Transmission Control Protocol (TCP) Parameters" registry group: +======+========+================================+===========+ | Kind | Length | Meaning | Reference | +======+========+================================+===========+ | 172 | N | Accurate ECN Order 0 (AccECN0) | RFC 9768 | +------+--------+--------------------------------+-----------+ | 174 | N | Accurate ECN Order 1 (AccECN1) | RFC 9768 | +------+--------+--------------------------------+-----------+ Table 7: New TCP Option Assignments
pub const ACCECN0_KIND: u8 = 172;
/// TCP Option Kind 174: AccECN1 (Order 1: EE1B, ECEB, EE0B; RFC 9768 §3.2.3).
pub const ACCECN1_KIND: u8 = 174;

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.1
//# TCP implementations should not rely on or typically interact
//# with this IPv4 header field in any way.  It is not a reasonable way
//# to indicate duplicate sent segments nor to identify duplicate
//# received segments.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IpMetadata {
    pub source: IpAddr,
    pub destination: IpAddr,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgment: u32,
    pub flags: u8,
    /// Accurate ECN (AE) flag, TCP byte 12 bit 0 (RFC 9768 §3.1).
    pub ae: bool,
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //# The window size MUST be treated as an unsigned number, or else large window sizes
    //# will appear like negative windows and TCP will not work (MUST-1).
    pub window: u16,
    pub urgent_pointer: u16,
}

impl Header {
    /// 3-bit Accurate ECN field `(AE, CWR, ECE)` (RFC 9768 §3.1).
    //= https://www.rfc-editor.org/rfc/rfc9768#section-7
    //# Uses of these experimental
    //# options SHOULD migrate to use the new option kinds (172 and 174).

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2
    //# The least significant bit is at bit offset 9 in Figure 3.
    #[inline]
    pub const fn ace(&self) -> u8 {
        ((self.ae as u8) << 2)
            | ((((self.flags & CWR) != 0) as u8) << 1)
            | (((self.flags & ECE) != 0) as u8)
    }

    /// Set the 3-bit Accurate ECN field `(AE, CWR, ECE)` (RFC 9768 §3.1).
    #[inline]
    pub fn set_ace(&mut self, ace: u8) {
        self.ae = (ace & 0b100) != 0;
        self.flags = (self.flags & !(CWR | ECE))
            | if (ace & 0b010) != 0 { CWR } else { 0 }
            | if (ace & 0b001) != 0 { ECE } else { 0 };
    }
}

/// Wire order of the 24-bit byte counters inside an RFC 9768 AccECN TCP Option.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AccEcnOrder {
    /// Kind 172 (`AccECN0`): EE0B, ECEB, EE1B.
    Order0,
    /// Kind 174 (`AccECN1`): EE1B, ECEB, EE0B.
    Order1,
}

/// Decoded or outgoing RFC 9768 §3.2.3 AccECN TCP Option (Kind 172 or 174).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AccEcnOption {
    order: AccEcnOrder,
    fields: u8,
    counters: [[u8; 3]; 3],
}

const _: () = {
    assert!(core::mem::size_of::<AccEcnOption>() == 11);
    assert!(core::mem::size_of::<Option<AccEcnOption>>() == 11);
};

impl AccEcnOption {
    const fn encode_u24(value: u32) -> [u8; 3] {
        let b = value.to_be_bytes();
        [b[1], b[2], b[3]]
    }

    const fn decode_u24(bytes: [u8; 3]) -> u32 {
        u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]])
    }

    pub const fn empty(order: AccEcnOrder) -> Self {
        Self { order, fields: 0, counters: [[0; 3]; 3] }
    }

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //# Figure 4 shows two option field orders; order 0 and order 1. They both consist of three 24-bit fields. Order 0 provides the 24 least significant bits of the r.e0b, r.ceb, and r.e1b counters, respectively. Order 1 provides the same fields, but in the opposite order. On each packet, the Data Receiver can use whichever order is more efficient. In either case, the bytes within the fields are in network byte order (big-endian).
    pub const fn new(
        order: AccEcnOrder,
        fields: u8,
        ee0b: u32,
        eceb: u32,
        ee1b: u32,
    ) -> Option<Self> {
        if fields > 3 {
            return None;
        }
        let (e0, ce, e1) = (Self::encode_u24(ee0b), Self::encode_u24(eceb), Self::encode_u24(ee1b));
        let all = match order {
            AccEcnOrder::Order0 => [e0, ce, e1],
            AccEcnOrder::Order1 => [e1, ce, e0],
        };
        let counters = [
            if fields >= 1 { all[0] } else { [0; 3] },
            if fields >= 2 { all[1] } else { [0; 3] },
            if fields >= 3 { all[2] } else { [0; 3] },
        ];
        Some(Self { order, fields, counters })
    }

    pub const fn from_wire_fields(order: AccEcnOrder, fields: u8, counters: [u32; 3]) -> Option<Self> {
        if fields > 3 {
            return None;
        }
        Some(Self {
            order,
            fields,
            counters: [
                if fields >= 1 { Self::encode_u24(counters[0]) } else { [0; 3] },
                if fields >= 2 { Self::encode_u24(counters[1]) } else { [0; 3] },
                if fields >= 3 { Self::encode_u24(counters[2]) } else { [0; 3] },
            ],
        })
    }

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //# When a Data Receiver sends an AccECN Option, it MUST set the Kind
    //# field to 172 if using Order 0, or to 174 if using Order 1.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //# The length field MUST indicate which fields are
    //# present as follows:
    pub const fn kind(self) -> u8 {
        match self.order {
            AccEcnOrder::Order0 => ACCECN0_KIND,
            AccEcnOrder::Order1 => ACCECN1_KIND,
        }
    }

    pub const fn order(self) -> AccEcnOrder { self.order }
    pub const fn fields(self) -> u8 { self.fields }
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //# +========+==================+==================+ | Length | Order 0 | Order 1 | +========+==================+==================+ | 11 | EE0B, ECEB, EE1B | EE1B, ECEB, EE0B | +--------+------------------+------------------+ | 8 | EE0B, ECEB | EE1B, ECEB | +--------+------------------+------------------+ | 5 | EE0B | EE1B | +--------+------------------+------------------+ | 2 | (empty) | (empty) | +--------+------------------+------------------+ Table 5: Fields included in AccECN TCP Options of each length and order
    pub const fn wire_len(self) -> usize { 2 + (self.fields as usize) * 3 }
    pub const fn padded_len(self) -> usize { (self.wire_len() + 3) & !3 }

    pub const fn ee0b(self) -> Option<u32> {
        match self.order {
            AccEcnOrder::Order0 if self.fields >= 1 => Some(Self::decode_u24(self.counters[0])),
            AccEcnOrder::Order1 if self.fields >= 3 => Some(Self::decode_u24(self.counters[2])),
            _ => None,
        }
    }

    pub const fn eceb(self) -> Option<u32> {
        if self.fields >= 2 { Some(Self::decode_u24(self.counters[1])) } else { None }
    }

    pub const fn ee1b(self) -> Option<u32> {
        match self.order {
            AccEcnOrder::Order0 if self.fields >= 3 => Some(Self::decode_u24(self.counters[2])),
            AccEcnOrder::Order1 if self.fields >= 1 => Some(Self::decode_u24(self.counters[0])),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FastOpenCookie {
    bytes: [u8; 16],
    len_plus_one: core::num::NonZeroU8,
}

const _: () = {
    assert!(core::mem::size_of::<FastOpenCookie>() == 17);
    assert!(core::mem::size_of::<Option<FastOpenCookie>>() == 17);
};

impl FastOpenCookie {
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
    //= reason=Original published table interpreted with verified erratum 4238: Length 2 requests an empty cookie; nonempty cookies have even Length 6..18.
    //# Kind 1 byte: value = 34 Length 1 byte: range 6 to 18 (bytes); limited by remaining space in the
    //# options field. The number MUST be even. Cookie 0, or 4 to 16 bytes (Length - 2)
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
    //# The minimum cookie size is 4 bytes.
    pub fn new(bytes: &[u8]) -> Result<Self, WireError> {
        if !matches!(bytes.len(), 0 | 4 | 6 | 8 | 10 | 12 | 14 | 16) {
            return Err(WireError::InvalidOption);
        }
        let mut cookie = Self::request();
        cookie.bytes[..bytes.len()].copy_from_slice(bytes);
        cookie.len_plus_one = core::num::NonZeroU8::new(bytes.len() as u8 + 1).unwrap();
        Ok(cookie)
    }

    pub const fn request() -> Self {
        Self { bytes: [0; 16], len_plus_one: core::num::NonZeroU8::MIN }
    }
    pub fn as_bytes(&self) -> &[u8] { &self.bytes[..(self.len_plus_one.get() - 1) as usize] }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub invalid_window_scale: Option<u8>,
    pub timestamps: Option<(u32, u32)>,
    pub fast_open: Option<FastOpenCookie>,
    pub accecn: Option<AccEcnOption>,
    pub sack_permitted: bool,
    pub sack_blocks: [Option<(u32, u32)>; 4],
}

pub struct Segment<'a> {
    pub header: Header,
    pub options: Options,
    pub raw_options: &'a [u8],
    pub payload: &'a [u8],
}

impl Segment<'_> {
    pub(crate) fn carries_sack(&self) -> bool {
        let present = self.options.sack_blocks[0].is_some();
        debug_assert_eq!(present, self.options.sack_blocks.iter().any(Option::is_some));
        present
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    InvalidHeader,
    InvalidOption,
    InvalidChecksum,
    AddressFamily,
    TooLong,
    OutputTooSmall,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PseudoHeader {
    limit: u32,
    sum: u32,
}

impl PseudoHeader {
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //# Pseudo-header components for IPv4:
    //# Source Address:  the IPv4 source address in network byte order
    //#
    //# Destination Address:  the IPv4 destination address in network
    //# byte order
    //#
    //# zero:  bits set to zero
    //#
    //# PTCL:  the protocol number from the IP header
    //#
    //# TCP Length:  the TCP header length plus the data length in octets
    //# (this is not an explicitly transmitted quantity but is
    //# computed), and it does not count the 12 octets of the pseudo-
    //# header.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //# For IPv6, the pseudo-header is defined in Section 8.1 of RFC 8200
    //# [13] and contains the IPv6 Source Address and Destination Address,
    //# an Upper-Layer Packet Length (a 32-bit value otherwise equivalent
    //# to TCP Length in the IPv4 pseudo-header), three bytes of zero
    //# padding, and a Next Header value, which differs from the IPv6
    //# header value if there are extension headers present between IPv6
    //# and TCP.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
    //# Any lower-level protocol will have to provide the source address,
    //# destination address, and protocol fields, and some way to determine
    //# the "TCP length", both to provide the functional equivalent service
    //# of IP and to be used in the TCP checksum.
    pub(crate) fn new(ip: IpMetadata) -> Result<Self, WireError> {
        let (limit, addresses) = match (ip.source, ip.destination) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => (
                u32::from(u16::MAX) - 20,
                u64::from(u32::from(src)) + u64::from(u32::from(dst)),
            ),
            (IpAddr::V6(src), IpAddr::V6(dst)) => (
                u32::MAX,
                u64::from(add_words(add_words(0, &src.octets()), &dst.octets())),
            ),
            _ => return Err(WireError::AddressFamily),
        };
        let sum = addresses + 6;
        let sum = (sum & 0xffff) + (sum >> 16);
        let sum = (sum & 0xffff) + (sum >> 16);
        Ok(Self { limit, sum: ((sum & 0xffff) + (sum >> 16)) as u32 })
    }

    pub(crate) fn address_protocol_sum(self) -> u16 { self.sum as u16 }

    pub(crate) fn parse(self, bytes: &[u8], verified: bool) -> Result<Segment<'_>, WireError> {
        parse_segment(bytes, self.input_sum(bytes.len(), verified)?)
    }

    pub(crate) fn parse_into<'a>(
        self,
        bytes: &'a [u8],
        verified: bool,
        parsed: &mut Result<Segment<'a>, WireError>,
    ) {
        match self.input_sum(bytes.len(), verified) {
            Ok(sum) => parse_segment_into(bytes, sum, parsed),
            Err(error) => *parsed = Err(error),
        }
    }

    fn input_sum(self, len: usize, verified: bool) -> Result<Option<u64>, WireError> {
        if len > self.limit as usize { return Err(WireError::TooLong); }
        Ok((!verified).then(|| u64::from(self.sum) + len as u64))
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //# The checksum also covers a pseudo-header (Figure 2) conceptually prefixed to the TCP
    //# header. The pseudo-header is 96 bits for IPv4 and 320 bits for IPv6.
    fn sum(self, len: u32) -> u32 {
        let sum = self.sum + (len & 0xffff) + (len >> 16);
        let sum = (sum & 0xffff) + (sum >> 16);
        (sum & 0xffff) + (sum >> 16)
    }

    fn checked_sum(self, len: usize) -> Result<u32, WireError> {
        if len > self.limit as usize { return Err(WireError::TooLong); }
        Ok(self.sum(len as u32))
    }
}

fn checked_length(ip: IpMetadata, len: usize) -> Result<u32, WireError> {
    let limit = match (ip.source, ip.destination) {
        (IpAddr::V4(_), IpAddr::V4(_)) => u16::MAX as u32 - 20,
        (IpAddr::V6(_), IpAddr::V6(_)) => u32::MAX,
        _ => return Err(WireError::AddressFamily),
    };
    let len = u32::try_from(len).map_err(|_| WireError::TooLong)?;
    if len > limit { return Err(WireError::TooLong); }
    Ok(len)
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//# If a segment contains an odd number of header and text octets, alignment can be achieved
//# by padding the last octet with zeros on its right to form a 16-bit word for checksum
//# purposes. The pad is not transmitted as part of the segment.
fn add_words(sum: u32, bytes: &[u8]) -> u32 {
    debug_assert!(sum <= 0xffff);
    let sum = sum + u32::from(!ntcp_ip_common::checksum(bytes));
    (sum & 0xffff) + (sum >> 16)
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//# The checksum field is the 16-bit ones' complement of the ones' complement sum of all
//# 16-bit words in the header and text.
pub fn checksum(ip: IpMetadata, segment: &[u8]) -> Result<u16, WireError> {
    let sum = PseudoHeader::new(ip)?.checked_sum(segment.len())?;
    Ok(!(add_words(sum, segment) as u16))
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
//# There is no guarantee that senders will use this option, so receivers MUST
//# be prepared to process options even if they do not begin on a word
//# boundary (MUST-64).
//= https://www.rfc-editor.org/rfc/rfc2018#section-2
//= reason=Kind 4 accepts exactly length 2; malformed lengths/truncation are rejected. SYN authorization is separately cited.
//# This two-byte option may be sent in a SYN by a TCP that has been extended to
//# receive (and presumably process) the SACK option once the connection has
//# opened.
//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= reason=Codec decodes two full-width big-endian u32 edges per block and preserves wire order, including wrapping values.
//# Each contiguous block of data queued at the data receiver is defined in the
//# SACK option by two 32-bit unsigned integers in network byte order:
//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= reason=Parser accepts lengths 10/18/26/34; encoder 40-byte option cap admits 3 with padded timestamps and rejects 4.
//# A SACK option that specifies n blocks will have a length of 8*n+2 bytes, so
//# the 40 bytes available for TCP options can specify a maximum of 4 blocks. It
//# is expected that SACK will often be used in conjunction with the Timestamp
//# option used for RTTM [Jacobson92], which takes an additional 10 bytes (plus
//# two bytes of padding); thus a maximum of 3 SACK blocks will be allowed in
//# this case.
//= https://www.rfc-editor.org/rfc/rfc2018#section-2
//= reason=Wire codec recognizes the specified option kind; tests parse literal raw kind bytes and round-trip them.
//# Kind: 4
//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= reason=Wire codec recognizes the specified option kind; tests parse literal raw kind bytes and round-trip them.
//# Kind: 5
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
//= reason=Verified erratum 4238 permits the empty Length 2 request; this published table is retained for provenance.
//# Kind 1 byte: value = 34 Length 1 byte: range 6 to 18 (bytes); limited by remaining space in the
//# options field. The number MUST be even. Cookie 0, or 4 to 16 bytes (Length - 2)
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
//# Although the diagram shows a cookie aligned on 32-bit boundaries, alignment is not required.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
//= reason=Invalid incoming Kind 34 lengths discard credential metadata; an unframeable suffix stops traversal without guessing boundaries, preserving validated prefix options and DataOffset payload. Non-SYN credentials are ignored. Strict output, checksum/header and unrelated malformed-option rejection remain enforced.
//# Options with invalid Length values or without the SYN flag set MUST be ignored.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//# Options may occupy space at the end of the TCP header and are a
//# multiple of 8 bits in length.  All options are included in the
//# checksum.  An option may begin on any octet boundary.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//# Case 2:  An octet of option-kind (Kind), an octet of option-length,
//# and the actual option-data octets.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.2.1
//# Additional RFCs define some other commonly used options that are
//# recommended to implement for high performance but are not necessary
//# for basic TCP interoperability.  These are the TCP Selective
//# Acknowledgment (SACK) Option [22] [26], TCP Timestamp (TS) Option
//# [47], and TCP Window Scale (WS) Option [47].
fn walk_options_into(mut bytes: &[u8], outgoing: bool, options: &mut Options) -> Result<(), WireError> {
    let mut fast_open_seen = false;
    while let Some(&kind) = bytes.first() {
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
        //# A given TCP implementation can support any currently defined options, but the
        //# following options MUST be supported (MUST-4 -- note Maximum Segment Size Option
        //# support is also part of MUST-14 in Section 3.7.1):
        match kind {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
            //# This option code indicates the end of the option list.

            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
            //# Note that the list of options may be shorter than the Data Offset
            //# field might imply.

            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
            //# Kind:  1 byte; Kind == 0.
            0 => {
                if outgoing && bytes.iter().any(|&b| b != 0) {
                    return Err(WireError::InvalidOption);
                }
                break;
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
            //# Case 1: A single octet of option-kind.

            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
            //# Kind:  1 byte; Kind == 1.
            //#
            //# This option code can be used between options, for example, to align
            //# the beginning of a subsequent option on a word boundary.
            1 => bytes = &bytes[1..],
            _ => {
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
                //# All TCP Options except End of Option List Option (EOL) and No-Operation
                //# (NOP) MUST have length fields, including all future options (MUST-68).
                if kind == 34
                    && !outgoing
                    && !bytes.get(1).is_some_and(|&len| len >= 2 && usize::from(len) <= bytes.len())
                {
                    options.fast_open = None;
                    break;
                }
                let len = *bytes.get(1).ok_or(WireError::InvalidOption)? as usize;
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
                //# TCP implementations MUST be prepared to handle
                //# an illegal option length (e.g., zero); a suggested procedure is to
                //# reset the connection and log the error cause (MUST-7).
                if len < 2 || len > bytes.len() {
                    return Err(WireError::InvalidOption);
                }
                match kind {
                    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
                    //# Length: 1 byte; Length == 4.

                    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
                    //# Kind:  1 byte; Kind == 2.
                    2 if len == 4 => {
                        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
                        //# Maximum Segment Size (MSS): 2 bytes.
                        options.mss = Some(u16::from_be_bytes([bytes[2], bytes[3]]));
                    }
                    3 if len == 3 => {
                        if outgoing && bytes[2] > 14 { return Err(WireError::InvalidOption); }
                        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
                        //= reason=Parser clamps peer exponent to 14; local exponent search bounded 0..=14. Erratum 5585 is editorial; rejected 5586 does not replace the <2^30 requirement.
                        //# Thus, the shift count
                        //# MUST be limited to 14 (which allows windows of 2^30 = 1 GiB).
                        //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
                        //= reason=Parser preserves one invalid raw exponent for the bounded connection diagnostic while keeping the effective WS clamp at 14. Wire 15/255 vectors and connection event coalescing test the notification path.
                        //# If a
                        //# Window Scale option is received with a shift.cnt value larger than
                        //# 14, the TCP SHOULD log the error but MUST use 14 instead of the
                        //# specified value.
                        options.window_scale = Some(bytes[2].min(14));
                        if bytes[2] > 14 { options.invalid_window_scale.get_or_insert(bytes[2]); }
                    }
                    4 if len == 2 => options.sack_permitted = true,
                    5 if matches!(len, 10 | 18 | 26 | 34) && options.sack_blocks[0].is_none() => {
                        for (slot, block) in options.sack_blocks.iter_mut().zip(bytes[2..len].chunks_exact(8)) {
                            *slot = Some((
                                u32::from_be_bytes(block[..4].try_into().unwrap()),
                                u32::from_be_bytes(block[4..].try_into().unwrap()),
                            ));
                        }
                    }
                    //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
                    //= reason=TS parser/output literal kind 8.
                    //# Kind: 8
                    //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
                    //= reason=TS has two four-byte fields plus kind/length, padding external to length.
                    //# Length: 10 bytes

                    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
                    //# Please note that for modern networks that support high data
                    //# rates where the connection might start and quickly advance sequence
                    //# numbers to overlap within the MSL, it is recommended to implement the
                    //# Timestamp Option as mentioned later in Section 3.4.3.
                    8 if len == 10 && options.timestamps.is_none() => {
                        options.timestamps = Some((
                            u32::from_be_bytes(bytes[2..6].try_into().unwrap()),
                            u32::from_be_bytes(bytes[6..10].try_into().unwrap()),
                        ));
                    }
                    34 => {
                        let cookie = FastOpenCookie::new(&bytes[2..len]);
                        if outgoing && (cookie.is_err() || fast_open_seen) {
                            return Err(WireError::InvalidOption);
                        }
                        options.fast_open = if fast_open_seen { None } else { cookie.ok() };
                        fast_open_seen = true;
                    }
                    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
                    //# All implementations of a Data Sender that read any AccECN Option MUST
                    //# be able to read AccECN Options of any of the above lengths.
                    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
                    //# For
                    //# forward compatibility, if the AccECN Option is of any other length,
                    //# implementations MUST use those whole 3-octet fields that fit within
                    //# the length and ignore the remainder of the option, treating it as
                    //# padding.
                    ACCECN0_KIND | ACCECN1_KIND => {
                        let order = if kind == ACCECN0_KIND {
                            AccEcnOrder::Order0
                        } else {
                            AccEcnOrder::Order1
                        };
                        if outgoing && (!matches!(len, 2 | 5 | 8 | 11) || options.accecn.is_some()) {
                            return Err(WireError::InvalidOption);
                        }
                        // RFC 9768 §3.2.3: parse min(3, (len - 2) / 3) complete 3-byte
                        // big-endian fields and ignore any trailing extra bytes on RX.
                        let fields = ((len - 2) / 3).min(3) as u8;
                        if options.accecn.is_none() {
                            let mut counters = [0u32; 3];
                            for (i, slot) in counters.iter_mut().take(usize::from(fields)).enumerate() {
                                let at = 2 + i * 3;
                                *slot = u32::from_be_bytes([0, bytes[at], bytes[at + 1], bytes[at + 2]]);
                            }
                            options.accecn = AccEcnOption::from_wire_fields(order, fields, counters);
                        }
                    }
                    2 | 3 | 4 | 5 | 8 => return Err(WireError::InvalidOption),
                    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
                    //# A TCP implementation MUST (MUST-6) ignore without error any TCP
                    //# Option it does not implement, assuming that the option has a length
                    //# field.
                    _ => {}
                }
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
                //# The option-length counts the two octets of option-kind and option-
                //# length as well as the option-data octets.
                bytes = &bytes[len..];
            }
        }
    }
    Ok(())
}

#[inline]
fn aligned_timestamp(options: &[u8]) -> bool {
    options.len() == 12 && options.starts_with(&[1, 1, 8, 10])
}

#[inline]
fn read_fast_options(bytes: &[u8], options: &mut Options) -> bool {
    if bytes.is_empty() { return true; }
    if !aligned_timestamp(bytes) { return false; }
    let ts = &bytes[4..];
    options.timestamps = Some((
        u32::from_be_bytes(ts[..4].try_into().unwrap()),
        u32::from_be_bytes(ts[4..].try_into().unwrap()),
    ));
    true
}

//= https://www.rfc-editor.org/rfc/rfc7323#appendix-A
//= reason=Non-SYN segments encode TSopt with two leading NOP bytes ([1, 1, 8, 10, TSval, TSecr]) so both 4-byte timestamp fields align to 32-bit word boundaries.
//# The following layout is recommended for sending options on
//# non-<SYN> segments to achieve maximum feasible alignment of 32-bit
//# and 64-bit machines.
//#
//# +--------+--------+--------+--------+
//# |   NOP  |  NOP   |  TSopt |   10   |
//# +--------+--------+--------+--------+
//# |          TSval timestamp          |
//# +--------+--------+--------+--------+
//# |          TSecr timestamp          |
//# +--------+--------+--------+--------+
pub(crate) fn write_options(options: &Options, out: &mut [u8; 40]) -> usize {
    let mut n = 0;
    if let Some(mss) = options.mss {
        let b = mss.to_be_bytes();
        out[..4].copy_from_slice(&[2, 4, b[0], b[1]]);
        n = 4;
    }
    if let Some((value, echo)) = options.timestamps {
        out[n..n + 4].copy_from_slice(if options.sack_permitted { &[4, 2, 8, 10] } else { &[1, 1, 8, 10] });
        out[n + 4..n + 8].copy_from_slice(&value.to_be_bytes());
        out[n + 8..n + 12].copy_from_slice(&echo.to_be_bytes());
        n += 12;
    } else if options.sack_permitted {
        out[n..n + 4].copy_from_slice(&[1, 1, 4, 2]);
        n += 4;
    }
    if let Some(scale) = options.window_scale {
        out[n..n + 4].copy_from_slice(&[1, 3, 3, scale]);
        n += 4;
    }
    if let Some(cookie) = &options.fast_open {
        let bytes = cookie.as_bytes();
        let len = bytes.len() + 2;
        out[n] = 34;
        out[n + 1] = len as u8;
        out[n + 2..n + len].copy_from_slice(bytes);
        n += len;
        while n % 4 != 0 { out[n] = 1; n += 1; }
    }
    let blocks = options.sack_blocks.iter().map_while(|b| *b).count();
    if blocks != 0 {
        out[n..n + 4].copy_from_slice(&[1, 1, 5, (2 + blocks * 8) as u8]);
        for (i, (l, r)) in options.sack_blocks[..blocks].iter().flatten().enumerate() {
            let at = n + 4 + i * 8;
            out[at..at + 4].copy_from_slice(&l.to_be_bytes());
            out[at + 4..at + 8].copy_from_slice(&r.to_be_bytes());
        }
        n += 4 + blocks * 8;
    }
    if let Some(accecn) = options.accecn {
        let len = accecn.wire_len();
        out[n] = accecn.kind();
        out[n + 1] = len as u8;
        let mut at = n + 2;
        for i in 0..usize::from(accecn.fields()) {
            out[at..at + 3].copy_from_slice(&accecn.counters[i]);
            at += 3;
        }
        n += len;
        while n % 4 != 0 { out[n] = 1; n += 1; }
    }
    n
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//# The TCP checksum is never optional.
pub fn parse(ip: IpMetadata, bytes: &[u8]) -> Result<Segment<'_>, WireError> {
    PseudoHeader::new(ip)?.parse(bytes, false)
}

pub(crate) fn parse_unchecked(ip: IpMetadata, bytes: &[u8]) -> Result<Segment<'_>, WireError> {
    checked_length(ip, bytes.len())?;
    parse_segment(bytes, None)
}

#[inline]
fn parse_segment(bytes: &[u8], pseudo: Option<u64>) -> Result<Segment<'_>, WireError> {
    let mut parsed = Err(WireError::Truncated);
    parse_segment_into(bytes, pseudo, &mut parsed);
    parsed
}

fn parse_segment_into<'a>(bytes: &'a [u8], pseudo: Option<u64>, parsed: &mut Result<Segment<'a>, WireError>) {
    *parsed = parse_header(bytes, pseudo);
    if let Ok(seg) = parsed {
        if read_fast_options(seg.raw_options, &mut seg.options) { return; }
        parse_slow_options_into(parsed);
    }
}

#[cold]
#[inline(never)]
fn parse_slow_options_into(parsed: &mut Result<Segment<'_>, WireError>) {
    if let Ok(seg) = parsed {
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
        //# A TCP implementation MUST be able to receive a TCP Option in any segment (MUST-5).
        if let Err(err) = walk_options_into(seg.raw_options, false, &mut seg.options) {
            *parsed = Err(err);
        } else {
            if seg.header.flags & SYN == 0 {
                seg.options.fast_open = None;
            }
            //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.1
            //# If there is somehow an AccECN Option on a SYN, it MUST be ignored when forwarded or received.
            if seg.header.flags & (SYN | ACK) == SYN {
                seg.options.accecn = None;
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//# Source Port:  16 bits
//#
//# The source port number.
//#
//# Destination Port:  16 bits
//#
//# The destination port number.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//# Options:  [TCP Option]; size(Options) == (DOffset-5)*32; present only
//# when DOffset > 5.  Note that this size expression also includes any
//# padding trailing the actual options present.
#[inline(always)]
fn parse_header(bytes: &[u8], pseudo: Option<u64>) -> Result<Segment<'_>, WireError> {
    if bytes.len() < 20 { return Err(WireError::Truncated); }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //# The number of 32-bit words in the TCP header. This indicates where the data begins.
    //# The TCP header (even one including options) is an integer multiple of 32 bits long.
    let header_len = (bytes[12] >> 4) as usize * 4;
    if header_len < 20 { return Err(WireError::InvalidHeader); }
    if header_len > bytes.len() { return Err(WireError::Truncated); }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //# and the receiver MUST check it (MUST-3).
    if pseudo.is_some_and(|sum| ntcp_ip_common::checksum_with_sum(bytes, sum) != 0) {
        return Err(WireError::InvalidChecksum);
    }
    Ok(Segment {
        header: Header {
            source_port: u16::from_be_bytes([bytes[0], bytes[1]]),
            destination_port: u16::from_be_bytes([bytes[2], bytes[3]]),
            sequence: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            acknowledgment: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
            //# Must be zero in generated segments and must be ignored in received segments
            //# if the corresponding future features are not implemented by the sending or
            //# receiving host.

            //= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.3
            //# | For the avoidance of doubt, the behaviour described in the | present specification applies whether or not the three | remaining reserved TCP header flags are zero.
            flags: bytes[13],
            ae: (bytes[12] & AE_BIT) != 0,
            window: u16::from_be_bytes([bytes[14], bytes[15]]),
            urgent_pointer: u16::from_be_bytes([bytes[18], bytes[19]]),
        },
        options: Options::default(),
        raw_options: &bytes[20..header_len],
        payload: &bytes[header_len..],
    })
}

//= https://www.rfc-editor.org/rfc/rfc2018#section-2
//= reason=Output rejects kind 4 without SYN; parsing remains flag-independent.
//# It MUST NOT be sent on non-SYN segments.
pub fn encode(ip: IpMetadata, header: Header, options: &[u8], payload: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
    encode_with(ip, header, options, payload, out, false)
}

fn validate_output_options(flags: u8, options: &[u8]) -> Result<(), WireError> {
    if options.len() > 40 { return Err(WireError::TooLong); }
    let mut parsed = Options::default();
    walk_options_into(options, true, &mut parsed)?;
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
    //# This field may be sent in the initial connection request (i.e., in
    //# segments with the SYN control bit set) and MUST NOT be sent in other
    //# segments (MUST-65).
    if flags & SYN == 0
        && (parsed.mss.is_some()
            || parsed.window_scale.is_some()
            || parsed.sack_permitted
            || parsed.fast_open.is_some())
    {
        return Err(WireError::InvalidOption);
    }
    if flags & (SYN | ACK) == SYN && parsed.accecn.is_some() {
        return Err(WireError::InvalidOption);
    }
    Ok(())
}

pub(crate) fn encode_with(
    ip: IpMetadata,
    header: Header,
    options: &[u8],
    payload: &[u8],
    out: &mut [u8],
    partial: bool,
) -> Result<usize, WireError> {
    encode_slice_with(ip, header, options, payload, payload.len(), out, partial, true)
}

#[cfg(test)]
pub(crate) fn encode_stream(
    pseudo_header: PseudoHeader,
    ports: u32,
    header: Header,
    timestamps: Option<(u32, u32)>,
    payload: &[u8],
    out: &mut [u8],
    partial: bool,
) -> Result<usize, WireError> {
    encode_stream_slice(pseudo_header, ports, header, timestamps, payload, payload.len(), out, partial, true)
}

#[inline(always)]
fn validate_and_prepare(ip: IpMetadata, header: Header, options: &[u8]) -> Result<(PseudoHeader, u32, usize), WireError> {
    if !options.is_empty() && !aligned_timestamp(options) {
        validate_output_options(header.flags, options)?;
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //# The number of 32-bit words in the TCP header. This indicates where the data begins.
    //# The TCP header (even one including options) is an integer multiple of 32 bits long.
    let pseudo = PseudoHeader::new(ip)?;
    let option_len = options.len().div_ceil(4) * 4;
    let ports = (u32::from(header.source_port) << 16) | u32::from(header.destination_port);
    Ok((pseudo, ports, option_len))
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
//# This might
//# not coincide with the end of the TCP header according to the Data
//# Offset field.  This is used at the end of all options, not the end
//# of each option, and need only be used if the end of the options
//# would not otherwise coincide with the end of the TCP header.
#[inline(always)]
fn write_raw_options(options: &[u8], area: &mut [u8]) -> Option<u64> {
    let (encoded, padding) = area.split_at_mut(options.len());
    encoded.copy_from_slice(options);
    padding.fill(0);
    None
}

#[inline(always)]
fn write_timestamp_option(timestamps: Option<(u32, u32)>, area: &mut [u8]) -> Option<u64> {
    if let Some((value, echo)) = timestamps {
        let opt = &mut area[..12];
        opt[..4].copy_from_slice(&[1, 1, 8, 10]);
        opt[4..8].copy_from_slice(&value.to_be_bytes());
        opt[8..].copy_from_slice(&echo.to_be_bytes());
        Some(0x0101 + 0x080a + u64::from(value) + u64::from(echo))
    } else {
        Some(0)
    }
}

#[inline(always)]
fn write_tcp_header(out: &mut [u8], ports: u32, header: Header, header_len: usize) {
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //# The content of the header beyond the End of Option List Option MUST
    //# be header padding of zeros (MUST-69).
    out[..4].copy_from_slice(&ports.to_be_bytes());
    out[4..8].copy_from_slice(&header.sequence.to_be_bytes());
    out[8..12].copy_from_slice(&header.acknowledgment.to_be_bytes());
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //# Must be zero in generated segments and must be ignored in received segments if the
    //# corresponding future features are not implemented by the sending or receiving host.

    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1
    //# This specification of the ECN Field leaves the Reserved field as a 4-bit field using bits 4-7.
    out[12] = (((header_len / 4) as u8) << 4) | u8::from(header.ae);
    out[13] = header.flags;
    out[14..16].copy_from_slice(&header.window.to_be_bytes());
    out[18..20].copy_from_slice(&header.urgent_pointer.to_be_bytes());
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//# The
//# checksum computation needs to ensure the 16-bit alignment of the
//# data being summed.
fn sum_slices<'a>(mut sum: u32, slices: impl IntoIterator<Item = &'a [u8]>) -> u32 {
    let mut odd = None;
    for mut bytes in slices {
        if let Some(high) = odd && let Some((&low, rest)) = bytes.split_first() {
            sum = add_words(sum, &[high, low]);
            bytes = rest;
            odd = None;
        }
        let even = bytes.len() & !1;
        if even != 0 { sum = add_words(sum, &bytes[..even]); }
        if let Some(&last) = bytes.get(even) { odd = Some(last); }
    }
    if let Some(high) = odd { sum = add_words(sum, &[high]); }
    sum
}

#[inline]
fn fold_wide(wide: u64) -> u32 {
    let f = (wide & 0xffff_ffff) + (wide >> 32);
    let f = (f & 0xffff) + (f >> 16);
    let f = ((f & 0xffff) + (f >> 16)) as u32;
    (f & 0xffff) + (f >> 16)
}

trait SegmentPayload {
    fn debug_len(&self) -> usize;
    fn checksum_with_wide(&self, wide: u64) -> u16;
    fn checksum_with_header(&self, header_sum: u32) -> u16;
    fn copy_into(&self, dst: &mut [u8]);
}

impl SegmentPayload for &[u8] {
    #[inline(always)]
    fn debug_len(&self) -> usize { self.len() }
    #[inline(always)]
    fn checksum_with_wide(&self, wide: u64) -> u16 {
        if self.is_empty() { !(fold_wide(wide) as u16) } else { ntcp_ip_common::checksum_with_sum(self, wide) }
    }
    #[inline(always)]
    fn checksum_with_header(&self, header_sum: u32) -> u16 {
        if self.is_empty() { !(header_sum as u16) } else { ntcp_ip_common::checksum_with_sum(self, u64::from(header_sum)) }
    }
    #[inline(always)]
    fn copy_into(&self, dst: &mut [u8]) { dst.copy_from_slice(self); }
}

impl SegmentPayload for &[TxPart<'_>] {
    #[inline(always)]
    fn debug_len(&self) -> usize { self.iter().map(TxPart::len).sum() }
    #[inline(always)]
    fn checksum_with_wide(&self, wide: u64) -> u16 {
        match *self {
            [] => !(fold_wide(wide) as u16),
            [only] => ntcp_ip_common::checksum_with_sum(only.bytes(), wide),
            many => !(sum_slices(fold_wide(wide), many.iter().map(TxPart::bytes)) as u16),
        }
    }
    #[inline(always)]
    fn checksum_with_header(&self, header_sum: u32) -> u16 {
        match *self {
            [] => !(header_sum as u16),
            [only] => ntcp_ip_common::checksum_with_sum(only.bytes(), u64::from(header_sum)),
            many => !(sum_slices(header_sum, many.iter().map(TxPart::bytes)) as u16),
        }
    }
    #[inline(always)]
    fn copy_into(&self, dst: &mut [u8]) {
        let mut at = 0;
        for part in *self {
            let b = part.bytes();
            dst[at..at + b.len()].copy_from_slice(b);
            at += b.len();
        }
        debug_assert_eq!(at, dst.len());
    }
}

impl SegmentPayload for &[crate::Payload] {
    #[inline(always)]
    fn debug_len(&self) -> usize { self.iter().map(crate::Payload::len).sum() }
    #[inline(always)]
    fn checksum_with_wide(&self, wide: u64) -> u16 {
        !(sum_slices(fold_wide(wide), self.iter().map(crate::Payload::as_slice)) as u16)
    }
    #[inline(always)]
    fn checksum_with_header(&self, header_sum: u32) -> u16 {
        !(sum_slices(header_sum, self.iter().map(crate::Payload::as_slice)) as u16)
    }
    #[inline(always)]
    fn copy_into(&self, _: &mut [u8]) { unreachable!() }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn encode_segment_inner<P: SegmentPayload>(
    pseudo_header: PseudoHeader,
    ports: u32,
    header: Header,
    option_len: usize,
    payload: P,
    payload_len: usize,
    out: &mut [u8],
    partial: bool,
    gather: bool,
    write_options: impl FnOnce(&mut [u8]) -> Option<u64>,
) -> Result<usize, WireError> {
    let header_len = 20 + option_len;
    let total = header_len.checked_add(payload_len).ok_or(WireError::TooLong)?;
    if total > pseudo_header.limit as usize { return Err(WireError::TooLong); }
    let required = if gather { total } else { header_len };
    if out.len() < required { return Err(WireError::OutputTooSmall); }
    debug_assert!((partial && !gather) || payload.debug_len() == payload_len, "payload length mismatch");
    write_tcp_header(out, ports, header, header_len);
    let option_sum = write_options(&mut out[20..header_len]);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= reason=encode generates the checksum; parse rejects a nonzero checksum before exposing a segment.
    //# The sender MUST generate it
    //# (MUST-2) and the receiver MUST check it (MUST-3).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //# While computing the checksum, the checksum field itself is replaced with zeros.
    let sum = if partial {
        pseudo_header.sum(total as u32) as u16
    } else if let Some(options) = option_sum {
        let data_off_ae = (((header_len / 4) as u8) << 4) | u8::from(header.ae);
        let fixed = pseudo_header.sum
            + u32::from(u16::from_be_bytes([data_off_ae, header.flags]))
            + u32::from(header.window)
            + u32::from(header.urgent_pointer);
        let wide = u64::from(fixed) + u64::from(ports) + total as u64 + options
            + u64::from(header.sequence) + u64::from(header.acknowledgment);
        payload.checksum_with_wide(wide)
    } else {
        out[16..18].fill(0);
        let header_sum = add_words(pseudo_header.sum(total as u32), &out[..header_len]);
        payload.checksum_with_header(header_sum)
    };
    out[16..18].copy_from_slice(&sum.to_be_bytes());
    if gather {
        payload.copy_into(&mut out[header_len..total]);
        Ok(total)
    } else {
        Ok(header_len)
    }
}

pub fn encode_shared(ip: IpMetadata, header: Header, options: &[u8], payload: &[crate::Payload], out: &mut [u8]) -> Result<usize, WireError> {
    encode_shared_with(ip, header, options, payload, out, false)
}

pub(crate) fn encode_shared_with(
    ip: IpMetadata,
    header: Header,
    options: &[u8],
    payload: &[crate::Payload],
    out: &mut [u8],
    partial: bool,
) -> Result<usize, WireError> {
    let payload_len = payload.iter().try_fold(0usize, |n, p| n.checked_add(p.len()).ok_or(WireError::TooLong))?;
    let (pseudo, ports, option_len) = validate_and_prepare(ip, header, options)?;
    encode_segment_inner(pseudo, ports, header, option_len, payload, payload_len, out, partial, false, |a| write_raw_options(options, a))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_parts_with(
    ip: IpMetadata, header: Header, options: &[u8], payload: &[TxPart<'_>], payload_len: usize,
    out: &mut [u8], partial: bool, gather: bool,
) -> Result<usize, WireError> {
    let (pseudo, ports, option_len) = validate_and_prepare(ip, header, options)?;
    encode_segment_inner(pseudo, ports, header, option_len, payload, payload_len, out, partial, gather, |a| write_raw_options(options, a))
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_slice_with(
    ip: IpMetadata, header: Header, options: &[u8], payload: &[u8], payload_len: usize,
    out: &mut [u8], partial: bool, gather: bool,
) -> Result<usize, WireError> {
    let (pseudo, ports, option_len) = validate_and_prepare(ip, header, options)?;
    encode_segment_inner(pseudo, ports, header, option_len, payload, payload_len, out, partial, gather, |a| write_raw_options(options, a))
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_stream_slice(
    pseudo_header: PseudoHeader, ports: u32, header: Header, timestamps: Option<(u32, u32)>,
    payload: &[u8], payload_len: usize, out: &mut [u8], partial: bool, gather: bool,
) -> Result<usize, WireError> {
    encode_segment_inner(pseudo_header, ports, header, if timestamps.is_some() { 12 } else { 0 }, payload, payload_len, out, partial, gather, |a| write_timestamp_option(timestamps, a))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_stream_parts(
    pseudo_header: PseudoHeader, ports: u32, header: Header, timestamps: Option<(u32, u32)>,
    payload: &[TxPart<'_>], payload_len: usize, out: &mut [u8], partial: bool, gather: bool,
) -> Result<usize, WireError> {
    encode_segment_inner(pseudo_header, ports, header, if timestamps.is_some() { 12 } else { 0 }, payload, payload_len, out, partial, gather, |a| write_timestamp_option(timestamps, a))
}

pub fn encode_header_zero_checksum(ip: IpMetadata, header: Header, options: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
    let (pseudo, ports, option_len) = validate_and_prepare(ip, header, options)?;
    let header_len = 20 + option_len;
    if header_len > pseudo.limit as usize { return Err(WireError::TooLong); }
    if out.len() < header_len { return Err(WireError::OutputTooSmall); }
    write_tcp_header(out, ports, header, header_len);
    out[16..18].fill(0);
    write_raw_options(options, &mut out[20..header_len]);
    Ok(header_len)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use core::net::{Ipv4Addr, Ipv6Addr};
    use std::{vec, vec::Vec};

    fn read_options(bytes: &[u8], outgoing: bool) -> Result<Options, WireError> {
        let mut o = Options::default();
        if !read_fast_options(bytes, &mut o) { walk_options_into(bytes, outgoing, &mut o)?; }
        Ok(o)
    }

    fn walk_options(bytes: &[u8], outgoing: bool) -> Result<Options, WireError> {
        let mut o = Options::default();
        walk_options_into(bytes, outgoing, &mut o)?;
        Ok(o)
    }

    fn ips() -> [IpMetadata; 2] {
        [
            IpMetadata { source: Ipv4Addr::new(192, 0, 2, 1).into(), destination: Ipv4Addr::new(198, 51, 100, 2).into() },
            IpMetadata { source: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(), destination: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).into() },
        ]
    }

    fn header() -> Header {
        Header { source_port: 12345, destination_port: 80, sequence: 0x12345678, acknowledgment: 0xabcdef01, flags: SYN | ACK | ECE | CWR, ae: false, window: 0xfedc, urgent_pointer: 0x3456 }
    }

    fn reference(ip: IpMetadata, packet: &[u8]) -> u16 {
        let mut b = Vec::new();
        match (ip.source, ip.destination) {
            (IpAddr::V4(x), IpAddr::V4(y)) => { b.extend(x.octets()); b.extend(y.octets()); b.extend([0, 6]); b.extend((packet.len() as u16).to_be_bytes()); }
            (IpAddr::V6(x), IpAddr::V6(y)) => { b.extend(x.octets()); b.extend(y.octets()); b.extend((packet.len() as u32).to_be_bytes()); b.extend([0, 0, 0, 6]); }
            _ => panic!("mixed addresses"),
        }
        b.extend(packet);
        let mut s = b.into_iter().enumerate().fold(0u64, |acc, (i, x)| acc + ((x as u64) << if i % 2 == 0 { 8 } else { 0 }));
        while s >> 16 != 0 { s = (s & 0xffff) + (s >> 16); }
        !(s as u16)
    }

    fn seal(ip: IpMetadata, pkt: &mut [u8]) {
        pkt[16..18].fill(0);
        let sum = reference(ip, pkt).to_be_bytes();
        pkt[16..18].copy_from_slice(&sum);
    }

    fn packet(ip: IpMetadata, opts: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0; 20 + opts.len().div_ceil(4) * 4 + payload.len()];
        encode(ip, header(), opts, payload, &mut b).unwrap();
        b
    }

    fn parse_error(ip: IpMetadata, bytes: &[u8], err: WireError) {
        assert_eq!(parse(ip, bytes).err(), Some(err));
    }

    fn assert_atomic_encode_err(ip: IpMetadata, h: Header, opts: &[u8], payload: &[u8], err: WireError) {
        let mut out = [0xa5; 100];
        assert_eq!(encode(ip, h, opts, payload, &mut out), Err(err));
        assert_eq!(out, [0xa5; 100]);
    }

    fn sack_option(blocks: &[(u32, u32)]) -> Vec<u8> {
        let mut raw = vec![5, (8 * blocks.len() + 2) as u8];
        for &(l, r) in blocks { raw.extend(l.to_be_bytes()); raw.extend(r.to_be_bytes()); }
        raw
    }

    fn fast_open_option(cookie: &[u8]) -> Vec<u8> {
        let mut raw = vec![34, (cookie.len() + 2) as u8];
        raw.extend_from_slice(cookie);
        raw
    }

    fn incoming_options(ip: IpMetadata, raw: &[u8], flags: u8) -> Vec<u8> {
        let prefix = (4 - raw.len() % 4) % 4;
        let mut bytes = packet(ip, &vec![1; prefix + raw.len()], b"odd");
        bytes[20 + prefix..20 + prefix + raw.len()].copy_from_slice(raw);
        bytes[13] = flags;
        seal(ip, &mut bytes);
        bytes
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# The sender MUST generate it (MUST-2) and the receiver MUST check it
    //# (MUST-3).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# Options may occupy space at the end of the TCP header and are a
    //# multiple of 8 bits in length.  All options are included in the
    //# checksum.  An option may begin on any octet boundary.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
    //= type=test
    //# Any lower-level protocol will have to provide the source address,
    //# destination address, and protocol fields, and some way to determine
    //# the "TCP length", both to provide the functional equivalent service
    //# of IP and to be used in the TCP checksum.
    #[test]
    fn checksum_reference_and_round_trip() {
        for ip in ips() {
            for payload in [&b""[..], b"a", b"ab", b"abc"] {
                let options = [1, 2, 4, 0x05, 0xb4, 3, 3, 14];
                let bytes = packet(ip, &options, payload);
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
                //= type=test
                //# The checksum field is the 16-bit ones' complement of the ones'
                //# complement sum of all 16-bit words in the header and text.
                assert_eq!((reference(ip, &bytes), checksum(ip, &bytes)), (0, Ok(0)));
                let parsed = parse(ip, &bytes).unwrap();
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
                //= type=test
                //# The window size MUST be treated as an unsigned number, or else large
                //# window sizes will appear like negative windows and TCP will not work
                //# (MUST-1).
                assert_eq!((parsed.header, parsed.raw_options), (header(), &options[..]));
                assert_eq!(parsed.options, Options { mss: Some(1460), window_scale: Some(14), ..Options::default() });
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
                //= type=test
                //# If a segment contains an odd number of header and text octets, alignment
                //# can be achieved by padding the last octet with zeros on its right to
                //# form a 16-bit word for checksum purposes. The pad is not transmitted as
                //# part of the segment.
                assert_eq!((parsed.payload, parsed.payload.as_ptr()), (payload, bytes[28..].as_ptr()));
                for idx in 0..bytes.len() {
                    let mut c = bytes.clone();
                    c[idx] ^= 1;
                    assert!(checksum(ip, &c) != Ok(0) && parse(ip, &c).is_err());
                }
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
                //= type=test
                //# The checksum also covers a pseudo-header (Figure 2) conceptually
                //# prefixed to the TCP header. The pseudo-header is 96 bits for IPv4 and
                //# 320 bits for IPv6.
                for src in [true, false] {
                    let mut wrong = ip;
                    let a = if src { &mut wrong.source } else { &mut wrong.destination };
                    *a = match *a { IpAddr::V4(_) => Ipv4Addr::new(192, 0, 2, 99).into(), IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into() };
                    parse_error(wrong, &bytes, WireError::InvalidChecksum);
                }
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# The number of 32-bit words in the TCP header. This indicates where the data begins.
    //# The TCP header (even one including options) is an integer multiple of 32 bits long.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# Options:  [TCP Option]; size(Options) == (DOffset-5)*32; present only
    //# when DOffset > 5.  Note that this size expression also includes any
    //# padding trailing the actual options present.
    #[test]
    fn all_offsets_and_truncations() {
        let ip = ips()[0];
        let mut bytes = packet(ip, &[1; 40], &[]);
        for end in 0..bytes.len() { parse_error(ip, &bytes[..end], WireError::Truncated); }
        for off in 0..=15 {
            bytes[12] = off << 4;
            seal(ip, &mut bytes);
            if off < 5 {
                parse_error(ip, &bytes, WireError::InvalidHeader);
            } else {
                let p = parse(ip, &bytes).unwrap();
                assert_eq!((p.raw_options.len(), p.payload.len()), ((off as usize - 5) * 4, 60 - off as usize * 4));
            }
        }
        for off in 6..=15 {
            let mut short = packet(ip, &[], &[]);
            short[12] = off << 4;
            seal(ip, &mut short);
            parse_error(ip, &short, WireError::Truncated);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# A TCP implementation MUST (MUST-6) ignore without error any TCP
    //# Option it does not implement, assuming that the option has a length
    //# field.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
    //= type=test
    //# There is no guarantee that senders will use this option, so receivers MUST
    //# be prepared to process options even if they do not begin on a word
    //# boundary (MUST-64).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# Case 2:  An octet of option-kind (Kind), an octet of option-length,
    //# and the actual option-data octets.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# Note that the list of options may be shorter than the Data Offset
    //# field might imply.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
    //= type=test
    //# Kind:  1 byte; Kind == 0.
    #[test]
    fn option_alignment_unknowns_and_input_tolerance() {
        let ip = ips()[0];
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
        //= type=test
        //# A given TCP implementation can support any currently defined options, but the
        //# following options MUST be supported (MUST-4 -- note Maximum Segment Size Option
        //# support is also part of MUST-14 in Section 3.7.1):
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
        //= type=test
        //# Case 1: A single octet of option-kind.
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
        //= type=test
        //# The option-length counts the two octets of option-kind and option-
        //# length as well as the option-data octets.
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
        //= type=test
        //# Length: 1 byte; Length == 4.
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
        //= type=test
        //# Maximum Segment Size (MSS): 2 bytes.
        for prefix in 0..4 {
            let mut opts = vec![1; prefix];
            opts.extend([254, 3, 77, 2, 4, 0x12, 0x34, 3, 3, 7]);
            let raw = packet(ip, &opts, b"payload");
            let p = parse(ip, &raw).unwrap();
            assert_eq!(p.options, Options { mss: Some(0x1234), window_scale: Some(7), ..Options::default() });
            assert!(p.raw_options[opts.len()..].iter().all(|&b| b == 0));
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
        //= type=test
        //# A TCP implementation MUST be able to receive a TCP Option in any segment
        //# (MUST-5).
        for scale in [0, 14, 15, 255] {
            let mut b = packet(ip, &[2, 4, 0, 0, 3, 3, 0], &[]);
            b[26] = scale;
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
            //= type=test
            //# Must be zero in generated segments and must be ignored in received segments
            //# if the corresponding future features are not implemented by the sending or
            //# receiving host.
            b[12] |= 0x0f;
            b[13] = ACK | FIN | RST | PSH | URG;
            seal(ip, &mut b);
            let p = parse(ip, &b).unwrap();
            assert_eq!(p.options.mss, Some(0));
            //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
            //= type=test
            //= reason=Parser clamps peer exponent to 14; local exponent search bounded 0..=14. Erratum 5585 is editorial; rejected 5586 does not replace the <2^30 requirement.
            //# Thus, the shift count
            //# MUST be limited to 14 (which allows windows of 2^30 = 1 GiB).
            //= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
            //= type=test
            //= reason=Parser preserves one invalid raw exponent for the bounded connection diagnostic while keeping the effective WS clamp at 14. Wire 15/255 vectors and connection event coalescing test the notification path.
            //# If a
            //# Window Scale option is received with a shift.cnt value larger than
            //# 14, the TCP SHOULD log the error but MUST use 14 instead of the
            //# specified value.
            assert_eq!((p.options.window_scale, p.options.invalid_window_scale, p.header.flags), (Some(scale.min(14)), (scale > 14).then_some(scale), ACK | FIN | RST | PSH | URG));
        }
        let mut b = packet(ip, &[0; 4], &[]);
        b[21..24].copy_from_slice(&[2, 255, 255]);
        seal(ip, &mut b);
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
        //= type=test
        //# This option code indicates the end of the option list.
        let p = parse(ip, &b).unwrap();
        assert_eq!((p.options, p.raw_options), (Options::default(), &[0, 2, 255, 255][..]));
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# TCP implementations MUST be prepared to handle
    //# an illegal option length (e.g., zero); a suggested procedure is to
    //# reset the connection and log the error cause (MUST-7).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
    //= type=test
    //# This field may be sent in the initial connection request (i.e., in
    //# segments with the SYN control bit set) and MUST NOT be sent in other
    //# segments (MUST-65).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# All TCP Options except End of Option List Option (EOL) and No-Operation (NOP) MUST
    //# have length fields, including all future options (MUST-68).
    #[test]
    fn malformed_options_and_atomic_output_errors() {
        let ip = ips()[0];
        for raw in [
            &b"\x02"[..], b"\x03", b"\xfe", b"\xfe\x00", b"\xfe\x01", b"\xfe\x05\x00\x00",
            b"\x02\x03\x00", b"\x02\x05\x00\x00\x00", b"\x03\x02", b"\x03\x04\x00\x00",
        ] {
            assert_eq!(read_options(raw, false), Err(WireError::InvalidOption));
            assert_atomic_encode_err(ip, header(), raw, &[], WireError::InvalidOption);
            parse_error(ip, &incoming_options(ip, raw, header().flags), WireError::InvalidOption);
        }
        for raw in [&[0, 1][..], &[3, 3, 15], &[3, 3, 255]] {
            assert_atomic_encode_err(ip, header(), raw, &[], WireError::InvalidOption);
        }
        let mut ack = header();
        ack.flags = ACK;
        for raw in [&[2, 4, 5, 180][..], &[3, 3, 0]] {
            assert_atomic_encode_err(ip, ack, raw, &[], WireError::InvalidOption);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# The content of the header beyond the End of Option List Option MUST
    //# be header padding of zeros (MUST-69).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
    //= type=test
    //# This might
    //# not coincide with the end of the TCP header according to the Data
    //# Offset field.  This is used at the end of all options, not the end
    //# of each option, and need only be used if the end of the options
    //# would not otherwise coincide with the end of the TCP header.
    #[test]
    fn output_padding_capacity_and_max_options() {
        for ip in ips() {
            for olen in 0..=40 {
                let (opts, exp) = (vec![1; olen], 20 + olen.div_ceil(4) * 4 + 3);
                for cap in 0..exp {
                    let mut out = vec![0xa5; cap];
                    assert_eq!(encode(ip, header(), &opts, b"odd", &mut out), Err(WireError::OutputTooSmall));
                    assert!(out.iter().all(|&b| b == 0xa5));
                }
                let mut out = vec![0xa5; exp + 8];
                assert_eq!(encode(ip, header(), &opts, b"odd", &mut out), Ok(exp));
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
                //= type=test
                //# Must be zero in generated segments and must be ignored in received
                //# segments if the corresponding future features are not implemented by the
                //# sending or receiving host.
                assert_eq!(out[12] & 0x0f, 0);
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
                //= type=test
                //# While computing the checksum, the checksum field itself is replaced with zeros.
                let mut z = out[..exp].to_vec();
                z[16..18].fill(0);
                assert_eq!((u16::from_be_bytes([out[16], out[17]]), reference(ip, &out[..exp]), &out[exp..]), (reference(ip, &z), 0, &[0xa5; 8][..]));
                let p = parse(ip, &out[..exp]).unwrap();
                assert_eq!((&p.raw_options[..olen], p.payload), (&opts[..], &b"odd"[..]));
                assert!(p.raw_options[olen..].iter().all(|&b| b == 0));
            }
        }
        assert_atomic_encode_err(ips()[0], header(), &[1; 41], &[], WireError::TooLong);
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= type=test
    //= reason=Codec decodes two full-width big-endian u32 edges per block and preserves wire order, including wrapping values.
    //# Each contiguous block of data queued at the data receiver is defined in the
    //# SACK option by two 32-bit unsigned integers in network byte order:
    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= type=test
    //= reason=One through four blocks retain full edges across alignment offsets, IPv4/IPv6 and independent checksum checks.
    //# A SACK option that specifies n blocks will have a length of 8*n+2 bytes, so
    //# the 40 bytes available for TCP options can specify a maximum of 4 blocks. It
    //# is expected that SACK will often be used in conjunction with the Timestamp
    //# option used for RTTM [Jacobson92], which takes an additional 10 bytes (plus
    //# two bytes of padding); thus a maximum of 3 SACK blocks will be allowed in
    //# this case.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= type=test
    //= reason=Wire codec recognizes the specified option kind; tests parse literal raw kind bytes and round-trip them.
    //# Kind: 5
    fn sack_round_trip_preserves_full_edges_and_dsack_order() {
        let blocks = [(0x01234567, 0x89abcdef), (u32::MAX - 7, 8), (0xf1234567, 0xf2345678), (0, u32::MAX)];
        let mut h = header(); h.flags = ACK;
        for ip in ips() {
            for count in 1..=4 {
                for prefix in 0..4 {
                    let mut raw = vec![1; prefix];
                    raw.extend(sack_option(&blocks[..count]));
                    let mut out = [0xa5; 80];
                    let len = encode(ip, h, &raw, b"odd", &mut out).unwrap();
                    let p = parse(ip, &out[..len]).unwrap();
                    let mut exp = Options::default();
                    for (s, &b) in exp.sack_blocks.iter_mut().zip(&blocks[..count]) { *s = Some(b); }
                    assert_eq!((p.options, &p.raw_options[..raw.len()], p.payload, reference(ip, &out[..len])), (exp, &raw[..], &b"odd"[..], 0));
                    let mut small = vec![0xa5; len - 1];
                    assert_eq!(encode(ip, h, &raw, b"odd", &mut small), Err(WireError::OutputTooSmall));
                    assert!(small.iter().all(|&b| b == 0xa5));
                }
            }
        }
        assert_eq!(read_options(&sack_option(&[(7, 7), (9, 3)]), false).unwrap().sack_blocks[..2], [Some((7, 7)), Some((9, 3))]);
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc2018#section-2
    //= type=test
    //= reason=Output rejects kind 4 without SYN; parsing remains flag-independent.
    //# It MUST NOT be sent on non-SYN segments.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-2
    //= type=test
    //= reason=Wire codec recognizes the specified option kind; tests parse literal raw kind bytes and round-trip them.
    //# Kind: 4
    fn sack_permitted_syn_only_on_output_and_idempotent() {
        let (raw, mut ack) = ([4, 2, 4, 2], header());
        ack.flags = ACK;
        for ip in ips() {
            let mut b = packet(ip, &raw, &[]);
            assert!(parse(ip, &b).unwrap().options.sack_permitted);
            b[13] = ACK;
            seal(ip, &mut b);
            assert!(parse(ip, &b).unwrap().options.sack_permitted);
            assert_atomic_encode_err(ip, ack, &raw, &[], WireError::InvalidOption);
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc2018#section-2
    //= type=test
    //= reason=Kind 4 accepts exactly length 2; malformed lengths/truncation are rejected. SYN authorization is separately cited.
    //# This two-byte option may be sent in a SYN by a TCP that has been extended to
    //# receive (and presumably process) the SACK option once the connection has
    //# opened.
    fn sack_malformed_lengths_truncation_and_repeated_option() {
        let ip = ips()[0];
        let mut bad = vec![vec![4], vec![4, 0], vec![4, 1], vec![4, 3, 0], vec![5], vec![5, 2]];
        for len in [3u8, 9, 11, 18, 26, 34] {
            let mut r = vec![5, len];
            r.resize(if len % 8 == 2 { len as usize - 1 } else { len as usize }, 1);
            bad.push(r);
        }
        let b = sack_option(&[(1, 2)]);
        bad.push([b.clone(), b].concat());
        for raw in bad {
            assert_eq!((read_options(&raw, false), read_options(&raw, true)), (Err(WireError::InvalidOption), Err(WireError::InvalidOption)));
            assert_atomic_encode_err(ip, header(), &raw, &[], WireError::InvalidOption);
            parse_error(ip, &incoming_options(ip, &raw, header().flags), WireError::InvalidOption);
        }
        let extra = sack_option(&[(1, 2); 5]);
        assert_eq!(read_options(&extra, false), Err(WireError::InvalidOption));
        assert_atomic_encode_err(ip, header(), &extra, &[], WireError::TooLong);
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= type=test
    //= reason=Parser accepts lengths 10/18/26/34; encoder 40-byte option cap admits 3 with padded timestamps and rejects 4.
    //# A SACK option that specifies n blocks will have a length of 8*n+2 bytes, so
    //# the 40 bytes available for TCP options can specify a maximum of 4 blocks. It
    //# is expected that SACK will often be used in conjunction with the Timestamp
    //# option used for RTTM [Jacobson92], which takes an additional 10 bytes (plus
    //# two bytes of padding); thus a maximum of 3 SACK blocks will be allowed in
    //# this case.
    fn sack_timestamp_option_budget() {
        let (ip, mut h) = (ips()[0], header());
        h.flags = ACK;
        for count in 1..=4 {
            let mut raw = vec![1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 9];
            raw.extend(sack_option(&[(u32::MAX, 1); 4][..count]));
            if count == 4 {
                assert_atomic_encode_err(ip, h, &raw, &[], WireError::TooLong);
            } else {
                let mut out = [0xa5; 80];
                let len = encode(ip, h, &raw, &[], &mut out).unwrap();
                let p = parse(ip, &out[..len]).unwrap();
                assert_eq!((p.options.timestamps, p.options.sack_blocks.iter().flatten().count()), (Some((7, 9)), count));
                assert!(p.raw_options.len() <= 40 && (count != 3 || p.raw_options.len() == 40));
            }
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
    //= type=test
    //= reason=TS parser/output literal kind 8.
    //# Kind: 8
    //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
    //= type=test
    //= reason=TS has two four-byte fields plus kind/length, padding external to length.
    //# Length: 10 bytes
    fn timestamp_option_parses_and_rejects_malformed_or_duplicate_values() {
        let opt = [8, 10, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 7];
        assert_eq!(read_options(&opt, false).unwrap().timestamps, Some((u32::MAX, 7)));
        for bad in [&opt[..9], &[8, 2][..], &[opt, opt].concat()] {
            assert_eq!(read_options(bad, false), Err(WireError::InvalidOption));
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
    //= type=test
    //# The minimum cookie size is 4 bytes.
    #[test]
    fn fast_open_cookie_checked_value() {
        fn traits<T: Copy + Eq + core::fmt::Debug>() {}
        traits::<FastOpenCookie>();
        traits::<Options>();
        assert_eq!((FastOpenCookie::request().as_bytes(), FastOpenCookie::new(&[])), (&[][..], Ok(FastOpenCookie::request())));
        for len in 0..=64 {
            let b = vec![0xa5; len];
            let c = FastOpenCookie::new(&b);
            if len == 0 || ((4..=16).contains(&len) && len % 2 == 0) {
                assert_eq!(c.unwrap().as_bytes(), b);
            } else {
                assert_eq!(c, Err(WireError::InvalidOption));
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
    //= type=test
    //= reason=Verified erratum 4238 permits empty requests of Length 2; the original table is retained and the corrected behavior is asserted.
    //# Kind 1 byte: value = 34 Length 1 byte: range 6 to 18 (bytes); limited by remaining space in the
    //# options field. The number MUST be even. Cookie 0, or 4 to 16 bytes (Length - 2)
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
    //= type=test
    //# Although the diagram shows a cookie aligned on 32-bit boundaries, alignment is not required.
    #[test]
    fn fast_open_ipv4_ipv6_round_trip_and_syn_only() {
        for ip in ips() {
            for clen in [0, 4, 6, 8, 10, 12, 14, 16] {
                let cookie: Vec<u8> = (0..clen).collect();
                let opt = fast_open_option(&cookie);
                assert_eq!(opt[1] as usize, cookie.len() + 2);
                for prefix in 0..4 {
                    let mut raw = vec![1; prefix]; raw.extend_from_slice(&opt);
                    for flags in [SYN, SYN | ACK] {
                        let (mut h, mut out) = (header(), [0xa5; 80]);
                        h.flags = flags;
                        let len = encode(ip, h, &raw, b"odd", &mut out).unwrap();
                        let p = parse(ip, &out[..len]).unwrap();
                        assert_eq!((reference(ip, &out[..len]), p.header, p.options.fast_open, &p.raw_options[..raw.len()], p.payload), (0, h, Some(FastOpenCookie::new(&cookie).unwrap()), &raw[..], &b"odd"[..]));
                    }
                }
                for flags in [0, ACK, FIN | ACK, RST] {
                    assert_eq!(parse(ip, &incoming_options(ip, &opt, flags)).unwrap().options.fast_open, None);
                    let mut h = header(); h.flags = flags;
                    assert_atomic_encode_err(ip, h, &opt, &[], WireError::InvalidOption);
                }
            }
        }
    }

    #[test]
    fn fast_open_bounds_suffix_duplicates_and_budget() {
        let prefix = [2, 4, 5, 180, 3, 3, 7, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 9];
        for ip in ips() {
            for len in (2..=36).filter(|l| !matches!(l, 2 | 6 | 8 | 10 | 12 | 14 | 16 | 18)) {
                let mut raw = vec![0xa5; len];
                raw[..2].copy_from_slice(&[34, len as u8]);
                raw.extend_from_slice(&[2, 4, 5, 180]);
                for flags in [SYN, ACK] {
                    let pkt = incoming_options(ip, &raw, flags);
                    let p = parse(ip, &pkt).unwrap();
                    assert_eq!((p.options.fast_open, p.options.mss, p.payload), (None, Some(1460), &b"odd"[..]));
                }
                assert_atomic_encode_err(ip, header(), &raw, &[], WireError::InvalidOption);
            }
            for suffix in [
                &[34][..], &[34, 0], &[34, 1], &[34, 6, 2, 4, 0], &[34, 255],
                &[34, 0, 2, 4, 0, 64, 3, 3, 9, 4, 2], &[34, 1, 2, 4, 0, 64, 3, 3, 9, 4, 2],
                &[34, 255, 2, 4, 0, 64, 3, 3, 9, 4, 2],
            ] {
                for prior in [false, true] {
                    let mut raw = prefix.to_vec();
                    if prior { raw.extend_from_slice(&[34, 6, 1, 2, 3, 4]); }
                    raw.extend_from_slice(suffix);
                    for flags in [SYN, SYN | ACK, ACK, FIN | ACK, RST] {
                        let bytes = incoming_options(ip, &raw, flags);
                        let p = parse(ip, &bytes).unwrap();
                        assert_eq!((p.options.fast_open, p.options.mss, p.options.window_scale, p.options.sack_permitted, p.options.timestamps, p.payload, p.raw_options.len()), (None, Some(1460), Some(7), true, Some((7, 9)), &b"odd"[..], (raw.len() + 3) / 4 * 4));
                        let mut bad = bytes.clone(); *bad.last_mut().unwrap() ^= 1;
                        parse_error(ip, &bad, WireError::InvalidChecksum);
                        bad = bytes.clone(); bad[12] = 4 << 4; seal(ip, &mut bad);
                        parse_error(ip, &bad, WireError::InvalidHeader);
                        bad[12] = 15 << 4; seal(ip, &mut bad);
                        parse_error(ip, &bad, WireError::Truncated);
                    }
                    assert_atomic_encode_err(ip, header(), &raw, b"odd", WireError::InvalidOption);
                }
            }
            for suffix in [&[2, 3, 0][..], &[8, 0], &[254, 255]] {
                let mut raw = prefix.to_vec(); raw.extend_from_slice(suffix);
                parse_error(ip, &incoming_options(ip, &raw, SYN), WireError::InvalidOption);
            }
            let mut full = fast_open_option(&[0xa5; 16]);
            full.extend_from_slice(&prefix);
            full.resize(40, 1);
            let pkt = packet(ip, &full, b"odd");
            let p = parse(ip, &pkt).unwrap();
            assert_eq!((p.raw_options.len(), p.options.fast_open.unwrap().as_bytes(), p.options.mss, p.options.window_scale, p.options.sack_permitted, p.options.timestamps), (40, &[0xa5; 16][..], Some(1460), Some(7), true, Some((7, 9))));
            full.push(1);
            assert_atomic_encode_err(ip, header(), &full, &[], WireError::TooLong);
            let bytes = packet(ip, &fast_open_option(&[0xa5; 16]), &[]);
            for end in 0..bytes.len() { parse_error(ip, &bytes[..end], WireError::Truncated); }
        }
        // Exhaustive Kind 34 TLV bounds + duplicates.
        for decl in 0..=255u8 {
            for avail in 1..=40 {
                let mut raw = vec![1; avail]; raw[0] = 34;
                if avail > 1 { raw[1] = decl; }
                let valid = avail > 1 && decl >= 2 && decl as usize <= avail && matches!(decl, 2 | 6 | 8 | 10 | 12 | 14 | 16 | 18);
                assert_eq!((read_options(&raw, false).unwrap().fast_open.is_some(), read_options(&raw, true).is_ok()), (valid, valid));
                for ip in ips() {
                    for flags in [SYN, ACK] {
                        let pkt = incoming_options(ip, &raw, flags);
                        let s = parse(ip, &pkt).unwrap();
                        assert_eq!((s.options.fast_open.is_some(), s.payload), (valid && flags & SYN != 0, &b"odd"[..]));
                    }
                    let mut out = [0xa5; 80];
                    assert_eq!(encode(ip, header(), &raw, b"odd", &mut out).is_ok(), valid);
                    if !valid { assert_eq!(out, [0xa5; 80]); }
                }
            }
        }
        let vars = [fast_open_option(&[]), fast_open_option(&[1; 4]), fast_open_option(&[2; 4]), fast_open_option(&[3]), vec![34], vec![34, 0], vec![34, 1], vec![34, 255]];
        for ip in ips() {
            for a in &vars {
                for b in &vars {
                    for third in [false, true] {
                        let mut raw = [a.as_slice(), b.as_slice()].concat();
                        if third { raw.extend_from_slice(&[34, 2]); }
                        assert_eq!(parse(ip, &incoming_options(ip, &raw, SYN)).unwrap().options.fast_open, None);
                        assert_atomic_encode_err(ip, header(), &raw, &[], WireError::InvalidOption);
                    }
                }
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# The
    //# checksum computation needs to ensure the 16-bit alignment of the
    //# data being summed.
    #[test]
    fn shared_partial_wide_sums_limits_and_stream_encoders() {
        use crate::Payload;
        use ntcp_buffer::{ChunkSlice, PayloadSlice, TxChunk};

        // Shared & partial checksum equivalence.
        let ts_opt = [1u8, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 9];
        for ip in ips() {
            for len in 1..70 {
                let data: Vec<u8> = (0..len).map(|n| (n * 17) as u8).collect();
                let base = Payload::from_vec(data.clone());
                for chunk in [1, 3, 7, 16] {
                    let parts: Vec<_> = (0..len).step_by(chunk).map(|n| base.slice(n..(n + chunk).min(len)).unwrap()).collect();
                    for opts in [&[][..], &ts_opt] {
                        let mut ord = vec![0; 20 + opts.len() + len];
                        encode(ip, header(), opts, &data, &mut ord).unwrap();
                        let mut sh = vec![0xa5; ord.len()];
                        let n = encode_shared(ip, header(), opts, &parts, &mut sh).unwrap();
                        assert_eq!(&sh[..n], &ord[..n]);
                        assert!(sh[n..].iter().all(|&v| v == 0xa5));
                        sh.truncate(n); sh.extend_from_slice(&data);
                        assert_eq!(sh, ord);
                        parse(ip, &sh).unwrap();
                    }
                }
            }
            for len in [0, 1, 2, 31, 1000] {
                let data: Vec<u8> = (0..len).map(|n| (n * 29 + 3) as u8).collect();
                let (mut full, mut part, mut sh) = (vec![0; 32 + len], vec![0; 32 + len], vec![0; 32]);
                encode(ip, header(), &ts_opt, &data, &mut full).unwrap();
                encode_with(ip, header(), &ts_opt, &data, &mut part, true).unwrap();
                let pseudo = PseudoHeader::new(ip).unwrap().sum(part.len() as u32) as u16;
                assert_eq!((&part[16..18], parse(ip, &part).err()), (&pseudo.to_be_bytes()[..], Some(WireError::InvalidChecksum)));
                assert_eq!(encode_shared_with(ip, header(), &ts_opt, &[Payload::from_vec(data.clone())], &mut sh, true), Ok(32));
                sh.extend_from_slice(&data);
                assert_eq!(sh, part);
                let dev = (!(add_words(0, &part) as u16)).to_be_bytes();
                part[16..18].copy_from_slice(&dev);
                assert_eq!(part, full);
                parse(ip, &part).unwrap();
            }
        }

        // Wide sums across alignments + length limits + mixed families.
        let mut st = 0x2545_f491_u32;
        let rnd: Vec<u8> = (0..1600).map(|_| { st ^= st << 13; st ^= st >> 17; st ^= st << 5; st as u8 }).collect();
        let [v4, v6] = ips();
        for ip in [v4, v6] {
            for start in 0..4 {
                for len in (0..300).chain([1459, 1460, 1461, 1595]) {
                    assert_eq!(checksum(ip, &rnd[start..start + len]), Ok(reference(ip, &rnd[start..start + len])));
                }
            }
        }
        for len in [0, 1, 2, 65515, 65516, 65535, 65536, 131073, 262144] {
            let b = vec![0xff; len];
            assert_eq!(checksum(v6, &b), Ok(reference(v6, &b)));
            if len <= 65515 { assert_eq!(checksum(v4, &b), Ok(reference(v4, &b))); }
            else { assert_eq!(checksum(v4, &b), Err(WireError::TooLong)); parse_error(v4, &b, WireError::TooLong); }
        }
        for ip in [v4, v6] {
            let p = vec![0xff; if ip == v4 { 65495 } else { 131053 }];
            let b = packet(ip, &[], &p);
            assert_eq!((reference(ip, &b), parse(ip, &b).unwrap().payload), (0, &p[..]));
        }
        assert_atomic_encode_err(v4, header(), &[], &vec![0; 65496], WireError::TooLong);
        assert_eq!(checked_length(v6, u32::MAX as usize), Ok(u32::MAX));
        if let Some(n) = (u32::MAX as usize).checked_add(1) { assert_eq!(checked_length(v6, n), Err(WireError::TooLong)); }
        for mixed in [IpMetadata { source: v4.source, destination: v6.destination }, IpMetadata { source: v6.source, destination: v4.destination }] {
            assert_eq!((checksum(mixed, &[]), PseudoHeader::new(mixed).err()), (Err(WireError::AddressFamily), Some(WireError::AddressFamily)));
            parse_error(mixed, &[0; 20], WireError::AddressFamily);
            assert_atomic_encode_err(mixed, header(), &[], &[], WireError::AddressFamily);
        }

        // Dirty buffer overwrite, output validation, stream/parts/zero-checksum encoders & PseudoHeader::parse.
        let hdr = header();
        let ports = (u32::from(hdr.source_port) << 16) | u32::from(hdr.destination_port);
        let ts = Some((0x1234_5678, 0x9abc_def0));
        let aligned_ts = [1u8, 1, 8, 10, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        for flags in [0, ACK, SYN, SYN | ACK] {
            assert_eq!((validate_output_options(flags, &[]), validate_output_options(flags, &aligned_ts), validate_output_options(flags, &[1, 1, 8, 9, 0, 0, 0, 1, 0, 0, 0, 2])), (Ok(()), Ok(()), Err(WireError::InvalidOption)));
            assert_eq!(validate_output_options(flags, &[2, 4, 5, 180]), if flags & SYN != 0 { Ok(()) } else { Err(WireError::InvalidOption) });
        }
        for ip in ips() {
            let pseudo = PseudoHeader::new(ip).unwrap();
            for &(opts, flags) in &[(&[][..], ACK), (&[1], ACK), (&[1, 1], ACK), (&[1, 1, 1], ACK), (&aligned_ts, ACK), (&[8, 10, 0, 0, 1, 2, 0, 0, 3, 4], ACK), (&[2, 4, 5, 180], SYN)] {
                let mut h = hdr; h.flags = flags; h.urgent_pointer = 0;
                let mut out = [0xffu8; 96];
                let len = encode(ip, h, opts, b"hello-tcp", &mut out).unwrap();
                let hlen = 20 + opts.len().div_ceil(4) * 4;
                assert_eq!((len, out[12], &out[18..20], checksum(ip, &out[..len])), (hlen + 9, ((hlen / 4) as u8) << 4, &[0, 0][..], Ok(0)));
                assert!(out[20 + opts.len()..hlen].iter().all(|&b| b == 0));
                let p = parse(ip, &out[..len]).unwrap();
                assert_eq!((p.header, p.payload), (h, &b"hello-tcp"[..]));
            }
            for t in [None, ts] {
                let mut out = [0u8; 128];
                let n = encode_stream(pseudo, ports, hdr, t, &[0x37; 65], &mut out, false).unwrap();
                let p = pseudo.parse(&out[..n], false).unwrap();
                assert_eq!((p.header, p.options.timestamps, p.payload), (hdr, t, &[0x37; 65][..]));
            }
            for partial in [false, true] {
                let mut pkt = [0; 35];
                encode_with(ip, hdr, &aligned_ts, b"abc", &mut pkt, partial).unwrap();
                for gather in [false, true] {
                    let req = if gather { 35 } else { 32 };
                    let src = if partial && !gather { &[][..] } else { b"abc" };
                    for cap in 0..=36 {
                        let (mut act, mut exp) = ([0xa5; 40], [0xa5; 40]);
                        let r = encode_stream_slice(pseudo, ports, hdr, ts, src, 3, &mut act[2..2 + cap], partial, gather);
                        if cap < req { assert_eq!(r, Err(WireError::OutputTooSmall)); }
                        else { assert_eq!(r, Ok(req)); exp[2..2 + req].copy_from_slice(&pkt[..req]); }
                        assert_eq!(act, exp);
                    }
                }
            }
            let mut untouched = [0xa5; 1];
            assert_eq!((encode_stream_slice(pseudo, ports, hdr, ts, &[], usize::MAX, &mut untouched, true, false), untouched), (Err(WireError::TooLong), [0xa5]));
            // PseudoHeader::parse verified vs unverified.
            let mut raw = [0u8; 64];
            let n = encode(ip, hdr, &[], b"pseudo-parse-test", &mut raw).unwrap();
            assert_eq!(pseudo.parse(&raw[..n], false).unwrap().payload, b"pseudo-parse-test");
            raw[16] ^= 1;
            assert_eq!(pseudo.parse(&raw[..n], false).err(), Some(WireError::InvalidChecksum));
            assert_eq!(pseudo.parse(&raw[..n], true).unwrap().payload, b"pseudo-parse-test");
            // TxPart gather + stream_parts + zero-checksum template.
            let mut chunk = TxChunk::heap(64);
            let data: Vec<u8> = (0..21u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
            chunk.append(&data);
            let sh = Payload::from_vec(data.clone());
            let parts = [TxPart::Chunk(ChunkSlice::new(&chunk, 0..7).unwrap()), TxPart::Shared(PayloadSlice::new(&sh, 7..21).unwrap())];
            let (mut out, mut sout, mut zout) = ([0u8; 64], [0u8; 64], [0xccu8; 32]);
            let n = encode_parts_with(ip, hdr, &aligned_ts, &parts, data.len(), &mut out, false, true).unwrap();
            let sn = encode_stream_parts(pseudo, ports, hdr, ts, &parts, data.len(), &mut sout, false, true).unwrap();
            assert_eq!((&sout[..sn], pseudo.parse(&out[..n], false).unwrap().payload), (&out[..n], &data[..]));
            assert_eq!((encode_header_zero_checksum(ip, hdr, &aligned_ts, &mut zout), &zout[16..18]), (Ok(32), &[0, 0][..]));
        }
        let p4 = PseudoHeader::new(v4).unwrap();
        assert_eq!(encode_stream(p4, ports, hdr, Some((1, 2)), &[], &mut [0; 31], false), Err(WireError::OutputTooSmall));
        assert_eq!(encode_stream(p4, ports, hdr, None, &vec![0; usize::from(u16::MAX) - 20], &mut vec![0; 65560], false), Err(WireError::TooLong));
        let too_long = vec![0u8; usize::from(u16::MAX) - 19];
        assert_eq!((p4.parse(&too_long, true).err(), p4.parse(&too_long, false).err()), (Some(WireError::TooLong), Some(WireError::TooLong)));
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
    //= type=test
    //# Kind:  1 byte; Kind == 1.
    //#
    //# This option code can be used between options, for example, to align
    //# the beginning of a subsequent option on a word boundary.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2
    //= type=test
    //# Kind:  1 byte; Kind == 2.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.2.1
    //= type=test
    //# Additional RFCs define some other commonly used options that are
    //# recommended to implement for high performance but are not necessary
    //# for basic TCP interoperability.  These are the TCP Selective
    //# Acknowledgment (SACK) Option [22] [26], TCP Timestamp (TS) Option
    //# [47], and TCP Window Scale (WS) Option [47].

    //= https://www.rfc-editor.org/rfc/rfc7323#appendix-A
    //= type=test
    //= reason=Asserts exact non-SYN aligned 12-byte wire encoding [1, 1, 8, 10, TSval(4), TSecr(4)] both standalone and ahead of SACK blocks, plus aligned parser round-trip.
    //# The following layout is recommended for sending options on
    //# non-<SYN> segments to achieve maximum feasible alignment of 32-bit
    //# and 64-bit machines.
    //#
    //# +--------+--------+--------+--------+
    //# |   NOP  |  NOP   |  TSopt |   10   |
    //# +--------+--------+--------+--------+
    //# |          TSval timestamp          |
    //# +--------+--------+--------+--------+
    //# |          TSecr timestamp          |
    //# +--------+--------+--------+--------+
    #[test]
    fn write_options_aligned_ts_sack_bounds_and_carries_sack() {
        let cookie = FastOpenCookie::new(&[9, 8, 7, 6]).unwrap();
        let cases: [(Options, &[u8]); 5] = [
            (Options { mss: Some(1460), sack_permitted: true, timestamps: Some((7, 0)), window_scale: Some(7), ..Options::default() }, &[2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 1, 3, 3, 7]),
            (Options { mss: Some(536), sack_permitted: true, window_scale: Some(0), fast_open: Some(cookie), ..Options::default() }, &[2, 4, 2, 24, 1, 1, 4, 2, 1, 3, 3, 0, 34, 6, 9, 8, 7, 6, 1, 1]),
            (Options { timestamps: Some((1, 2)), ..Options::default() }, &[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]),
            (Options { timestamps: Some((1, 2)), sack_blocks: [Some((10, 20)), Some((30, 40)), Some((50, 60)), None], ..Options::default() }, &[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 1, 5, 26, 0, 0, 0, 10, 0, 0, 0, 20, 0, 0, 0, 30, 0, 0, 0, 40, 0, 0, 0, 50, 0, 0, 0, 60]),
            (Options { sack_blocks: [Some((10, 20)); 4], ..Options::default() }, &[1, 1, 5, 34, 0, 0, 0, 10, 0, 0, 0, 20, 0, 0, 0, 10, 0, 0, 0, 20, 0, 0, 0, 10, 0, 0, 0, 20, 0, 0, 0, 10, 0, 0, 0, 20]),
        ];
        for (set, layout) in cases {
            let mut out = [0xff; 40];
            let n = write_options(&set, &mut out);
            assert_eq!((&out[..n], n % 4, walk_options(&out[..n], true).unwrap()), (layout, 0, set));
        }

        let aligned = [1, 1, 8, 10, 0x80, 1, 2, 3, 0xff, 4, 5, 6];
        assert_eq!((read_options(&aligned, false).unwrap().timestamps, read_options(&[], false).unwrap()), (Some((0x8001_0203, 0xff04_0506)), Options::default()));
        assert_eq!((read_options(&[1, 1, 8, 9, 0, 0, 0, 1, 0, 0, 0, 2], false), read_options(&aligned[..11], false)), (Err(WireError::InvalidOption), Err(WireError::InvalidOption)));

        // Exhaustive SACK bounds + random option fuzz.
        for kind in [4, 5] {
            for len in 0..=255u8 {
                for avail in 2..=40 {
                    let mut raw = vec![1; avail]; raw[0] = kind; raw[1] = len;
                    let valid = len as usize <= avail && if kind == 4 { len == 2 } else { (10..=34).contains(&len) && (len - 2) % 8 == 0 };
                    assert_eq!((read_options(&raw, false).is_ok(), read_options(&raw, true).is_ok()), (valid, valid));
                }
            }
        }
        let (ip, mut state) = (ips()[0], 0x12345678u32);
        for size in 0..=40 {
            for _ in 0..64 {
                let mut b = packet(ip, &vec![1; size], &[]);
                for x in &mut b[20..] { state = state.wrapping_mul(1664525).wrapping_add(1013904223); *x = (state >> 24) as u8; }
                seal(ip, &mut b);
                assert_eq!(parse(ip, &b).map(|s| s.options), read_options(&b[20..], false));
            }
        }

        // carries_sack across empty, TS, SACK-permitted, and 1..=4 SACK blocks.
        let (pseudo, mut buf, mut opts) = (PseudoHeader::new(ip).unwrap(), [0u8; 80], [0u8; 40]);
        for opt_set in [Options::default(), Options { timestamps: Some((10, 20)), ..Options::default() }, Options { sack_permitted: true, ..Options::default() }] {
            let mut h = header(); h.flags = SYN;
            let olen = write_options(&opt_set, &mut opts);
            let n = encode(ip, h, &opts[..olen], &[], &mut buf).unwrap();
            assert!(!pseudo.parse(&buf[..n], false).unwrap().carries_sack());
        }
        for count in 1..=4usize {
            for with_ts in [false, true] {
                if with_ts && count == 4 { continue; }
                let mut sb = [None; 4];
                for (i, slot) in sb[..count].iter_mut().enumerate() { let b = 1000 + (i as u32) * 100; *slot = Some((b, b + 50)); }
                let olen = write_options(&Options { timestamps: with_ts.then_some((11, 22)), sack_blocks: sb, ..Options::default() }, &mut opts);
                let n = encode(ip, header(), &opts[..olen], b"data", &mut buf).unwrap();
                let seg = pseudo.parse(&buf[..n], false).unwrap();
                assert!(seg.carries_sack() && seg.options.sack_blocks == sb);
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# Source Port:  16 bits
    //#
    //# The source port number.
    //#
    //# Destination Port:  16 bits
    //#
    //# The destination port number.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# Pseudo-header components for IPv4:
    //# Source Address:  the IPv4 source address in network byte order
    //#
    //# Destination Address:  the IPv4 destination address in network
    //# byte order
    //#
    //# zero:  bits set to zero
    //#
    //# PTCL:  the protocol number from the IP header
    //#
    //# TCP Length:  the TCP header length plus the data length in octets
    //# (this is not an explicitly transmitted quantity but is
    //# computed), and it does not count the 12 octets of the pseudo-
    //# header.
    #[test]
    fn wire_golden_vectors() {
        fn rfc1071_words(mut acc: u32, bytes: &[u8]) -> u32 {
            for pair in bytes.chunks_exact(2) {
                acc += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
            }
            if let Some(&last) = bytes.chunks_exact(2).remainder().first() {
                acc += u32::from(last) << 8;
            }
            while acc >> 16 != 0 {
                acc = (acc & 0xffff) + (acc >> 16);
            }
            acc
        }
        fn verify_tcp_rfc1071(ip: IpMetadata, seg: &[u8]) -> u16 {
            let mut acc = match (ip.source, ip.destination) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    let a = rfc1071_words(0, &s.octets());
                    let a = rfc1071_words(a, &d.octets());
                    rfc1071_words(a, &[0, 6, (seg.len() >> 8) as u8, seg.len() as u8])
                }
                (IpAddr::V6(s), IpAddr::V6(d)) => {
                    let a = rfc1071_words(0, &s.octets());
                    let a = rfc1071_words(a, &d.octets());
                    let len = (seg.len() as u32).to_be_bytes();
                    rfc1071_words(a, &[len[0], len[1], len[2], len[3], 0, 0, 0, 6])
                }
                _ => unreachable!(),
            };
            acc = rfc1071_words(acc, seg);
            !(acc as u16)
        }

        let v4_ip = IpMetadata {
            source: core::net::Ipv4Addr::new(192, 0, 2, 10).into(),
            destination: core::net::Ipv4Addr::new(198, 51, 100, 20).into(),
        };
        let v6_srv_to_cli = IpMetadata {
            source: core::net::Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).into(),
            destination: core::net::Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2).into(),
        };
        let v6_cli_to_srv = IpMetadata {
            source: v6_srv_to_cli.destination,
            destination: v6_srv_to_cli.source,
        };

        // 1. Real-world IPv4 Linux-style SYN with ECN (SYN|ECE|CWR), MSS=1460, SACK-Perm, TS, WScale=7, TFO 8B cookie.
        const V4_SYN_ECN_TFO_TCP: [u8; 52] = [
            0xd4, 0x31, 0x01, 0xbb, 0x90, 0xab, 0xcd, 0xef, 0x00, 0x00, 0x00, 0x00, 0xd0, 0xc2,
            0xfa, 0xf0, 0xd1, 0x8b, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4, 0x04, 0x02, 0x08, 0x0a,
            0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x03, 0x07, 0x01, 0x01,
            0x22, 0x0a, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        ];
        // 2. Real-world IPv6 BSD-style SYN-ACK (different option order + EOL padding) with ECN (SYN|ACK|ECE),
        //    MSS=1440, WScale=6, TS, SACK-Perm, TFO 4B cookie.
        const V6_SYNACK_ECN_TFO_TCP: [u8; 52] = [
            0x01, 0xbb, 0xd4, 0x31, 0x20, 0x00, 0x10, 0x00, 0x90, 0xab, 0xcd, 0xf0, 0xd0, 0x52,
            0xff, 0xff, 0xb4, 0xb9, 0x00, 0x00, 0x02, 0x04, 0x05, 0xa0, 0x01, 0x03, 0x03, 0x06,
            0x01, 0x01, 0x08, 0x0a, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x04, 0x02,
            0x22, 0x06, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00,
        ];
        // 3. IPv4 ACK|CWR with TS + RFC 2018 priority-ordered NON-SORTED SACK blocks: [3000,4000), [1000,2000), [5000,6000).
        const V4_ACK_CWR_UNSORTED_SACK_TCP: [u8; 60] = [
            0xd4, 0x31, 0x01, 0xbb, 0x90, 0xab, 0xcd, 0xf0, 0x00, 0x00, 0x01, 0xf4, 0xf0, 0x90,
            0x80, 0x00, 0x8b, 0x29, 0x00, 0x00, 0x01, 0x01, 0x08, 0x0a, 0x00, 0x01, 0x00, 0x02,
            0x00, 0x00, 0x80, 0x01, 0x01, 0x01, 0x05, 0x1a, 0x00, 0x00, 0x0b, 0xb8, 0x00, 0x00,
            0x0f, 0xa0, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x07, 0xd0, 0x00, 0x00, 0x13, 0x88,
            0x00, 0x00, 0x17, 0x70,
        ];
        // 4a. IPv6 ACK with RFC 2883 D-SACK below cumulative ACK (ack=5000, DSACK [4000,4500), OOO [6000,7000)) + TS.
        const V6_DSACK_BELOW_ACK_TCP: [u8; 52] = [
            0xd4, 0x31, 0x01, 0xbb, 0x90, 0xab, 0xcd, 0xf0, 0x00, 0x00, 0x13, 0x88, 0xd0, 0x10,
            0x80, 0x00, 0xa9, 0x07, 0x00, 0x00, 0x01, 0x01, 0x08, 0x0a, 0x00, 0x02, 0x00, 0x04,
            0x00, 0x01, 0x00, 0x02, 0x01, 0x01, 0x05, 0x12, 0x00, 0x00, 0x0f, 0xa0, 0x00, 0x00,
            0x11, 0x94, 0x00, 0x00, 0x17, 0x70, 0x00, 0x00, 0x1b, 0x58,
        ];
        // 4b. IPv6 ACK with RFC 2883 D-SACK contained inside 2nd block crossing 32-bit wrap.
        const V6_DSACK_CONTAINED_WRAP_TCP: [u8; 40] = [
            0xd4, 0x31, 0x01, 0xbb, 0x90, 0xab, 0xcd, 0xf0, 0xff, 0xff, 0xfe, 0x00, 0xa0, 0x10,
            0x80, 0x00, 0x49, 0xa9, 0x00, 0x00, 0x01, 0x01, 0x05, 0x12, 0xff, 0xff, 0xff, 0x00,
            0x00, 0x00, 0x01, 0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x03, 0x00,
        ];

        let vectors: [(IpMetadata, &[u8], Header, Options); 5] = [
            (
                v4_ip,
                &V4_SYN_ECN_TFO_TCP,
                Header {
                    source_port: 54321,
                    destination_port: 443,
                    sequence: 0x90ab_cdef,
                    acknowledgment: 0,
                    flags: SYN | ECE | CWR,
                    ae: false,
                    window: 64240,
                    urgent_pointer: 0,
                },
                Options {
                    mss: Some(1460),
                    window_scale: Some(7),
                    timestamps: Some((0x1234_5678, 0)),
                    fast_open: Some(FastOpenCookie::new(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]).unwrap()),
                    sack_permitted: true,
                    ..Options::default()
                },
            ),
            (
                v6_srv_to_cli,
                &V6_SYNACK_ECN_TFO_TCP,
                Header {
                    source_port: 443,
                    destination_port: 54321,
                    sequence: 0x2000_1000,
                    acknowledgment: 0x90ab_cdf0,
                    flags: SYN | ACK | ECE,
                    ae: false,
                    window: 65535,
                    urgent_pointer: 0,
                },
                Options {
                    mss: Some(1440),
                    window_scale: Some(6),
                    timestamps: Some((0x9abc_def0, 0x1234_5678)),
                    fast_open: Some(FastOpenCookie::new(&[0xde, 0xad, 0xbe, 0xef]).unwrap()),
                    sack_permitted: true,
                    ..Options::default()
                },
            ),
            (
                v4_ip,
                &V4_ACK_CWR_UNSORTED_SACK_TCP,
                Header {
                    source_port: 54321,
                    destination_port: 443,
                    sequence: 0x90ab_cdf0,
                    acknowledgment: 500,
                    flags: ACK | CWR,
                    ae: false,
                    window: 32768,
                    urgent_pointer: 0,
                },
                Options {
                    timestamps: Some((0x0001_0002, 0x0000_8001)),
                    sack_blocks: [Some((3000, 4000)), Some((1000, 2000)), Some((5000, 6000)), None],
                    ..Options::default()
                },
            ),
            (
                v6_cli_to_srv,
                &V6_DSACK_BELOW_ACK_TCP,
                Header {
                    source_port: 54321,
                    destination_port: 443,
                    sequence: 0x90ab_cdf0,
                    acknowledgment: 5000,
                    flags: ACK,
                    ae: false,
                    window: 32768,
                    urgent_pointer: 0,
                },
                Options {
                    timestamps: Some((0x0002_0004, 0x0001_0002)),
                    sack_blocks: [Some((4000, 4500)), Some((6000, 7000)), None, None],
                    ..Options::default()
                },
            ),
            (
                v6_cli_to_srv,
                &V6_DSACK_CONTAINED_WRAP_TCP,
                Header {
                    source_port: 54321,
                    destination_port: 443,
                    sequence: 0x90ab_cdf0,
                    acknowledgment: 0xffff_fe00,
                    flags: ACK,
                    ae: false,
                    window: 32768,
                    urgent_pointer: 0,
                },
                Options {
                    sack_blocks: [
                        Some((0xffff_ff00, 0x0000_0100)),
                        Some((0xffff_ff00, 0x0000_0300)),
                        None,
                        None,
                    ],
                    ..Options::default()
                },
            ),
        ];

        for (ip, raw, expected_hdr, expected_opts) in vectors {
            // Exact decode of real-world captured-format bytes.
            assert_eq!(verify_tcp_rfc1071(ip, raw), 0);
            let parsed = parse(ip, raw).unwrap();
            assert_eq!(
                (parsed.header, parsed.options, parsed.payload.is_empty()),
                (expected_hdr, expected_opts, true)
            );
            let mut corrupted = raw.to_vec();
            corrupted[13] ^= 0x01;
            assert_eq!(parse(ip, &corrupted).err(), Some(WireError::InvalidChecksum));

            // Stable-field RFC wire invariants on ntcp-encoded output (no brittle NOP/option-order pinning).
            let mut raw_opts = [0u8; 40];
            let olen = write_options(&expected_opts, &mut raw_opts);
            let mut encoded = [0u8; 80];
            let elen = encode(ip, expected_hdr, &raw_opts[..olen], &[], &mut encoded).unwrap();
            let out = &encoded[..elen];
            let data_offset = usize::from(out[12] >> 4) * 4;
            assert!((20..=60).contains(&data_offset) && data_offset == elen && out[12] & 0x0f == 0);
            assert_eq!(verify_tcp_rfc1071(ip, out), 0);
            assert_eq!(out[13], expected_hdr.flags);
            let reparsed = parse(ip, out).unwrap();
            assert_eq!(
                (reparsed.header, reparsed.options, reparsed.payload.is_empty()),
                (expected_hdr, expected_opts, true)
            );
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1
    //= type=test
    //# This specification of the ECN Field leaves the Reserved field as a 4-bit field using bits 4-7.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.1
    //= type=test
    //# Given the ECN-nonce [RFC3540] has been reclassified as Historic [RFC8311], the TCP flag that was previously called NS (Nonce Sum) is renamed as the AE (Accurate ECN) flag (the TCP header flag at bit offset 7 in Figure 2).

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2
    //= type=test
    //# The least significant bit is at bit offset 9 in Figure 3.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //= type=test
    //# Figure 4 shows two option field orders; order 0 and order 1. They both consist of three 24-bit fields. Order 0 provides the 24 least significant bits of the r.e0b, r.ceb, and r.e1b counters, respectively. Order 1 provides the same fields, but in the opposite order. On each packet, the Data Receiver can use whichever order is more efficient. In either case, the bytes within the fields are in network byte order (big-endian).

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //= type=test
    //# When a Data Receiver sends an AccECN Option, it MUST set the Kind
    //# field to 172 if using Order 0, or to 174 if using Order 1.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //= type=test
    //# The length field MUST indicate which fields are
    //# present as follows:

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //= type=test
    //# +========+==================+==================+ | Length | Order 0 | Order 1 | +========+==================+==================+ | 11 | EE0B, ECEB, EE1B | EE1B, ECEB, EE0B | +--------+------------------+------------------+ | 8 | EE0B, ECEB | EE1B, ECEB | +--------+------------------+------------------+ | 5 | EE0B | EE1B | +--------+------------------+------------------+ | 2 | (empty) | (empty) | +--------+------------------+------------------+ Table 5: Fields included in AccECN TCP Options of each length and order

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //= type=test
    //# All implementations of a Data Sender that read any AccECN Option MUST
    //# be able to read AccECN Options of any of the above lengths.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //= type=test
    //# For
    //# forward compatibility, if the AccECN Option is of any other length,
    //# implementations MUST use those whole 3-octet fields that fit within
    //# the length and ignore the remainder of the option, treating it as
    //# padding.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.1
    //= type=test
    //# If
    //# there is somehow an AccECN Option on a SYN, it MUST be ignored when
    //# forwarded or received.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-7
    //= type=test
    //# Uses of these experimental
    //# options SHOULD migrate to use the new option kinds (172 and 174).

    //= https://www.rfc-editor.org/rfc/rfc9768#section-7
    //= type=test
    //# The flag is now defined as the following in the "TCP Header Flags" registry in the "Transmission Control Protocol (TCP) Parameters" registry group: +=====+==============+===========+==============================+ | Bit | Name | Reference | Assignment Notes | +=====+==============+===========+==============================+ | 7 | AE (Accurate | RFC 9768 | Previously used as NS (Nonce | | | ECN) | | Sum) by [RFC3540], which is | | | | | now Historic [RFC8311] | +-----+--------------+-----------+------------------------------+ Table 6: TCP Header Flag Reassignment

    //= https://www.rfc-editor.org/rfc/rfc9768#section-7
    //= type=test
    //# This document also defines two new TCP Options for AccECN from the TCP Option space. These values are defined as the following in the "TCP Option Kind Numbers" registry in the "Transmission Control Protocol (TCP) Parameters" registry group: +======+========+================================+===========+ | Kind | Length | Meaning | Reference | +======+========+================================+===========+ | 172 | N | Accurate ECN Order 0 (AccECN0) | RFC 9768 | +------+--------+--------------------------------+-----------+ | 174 | N | Accurate ECN Order 1 (AccECN1) | RFC 9768 | +------+--------+--------------------------------+-----------+ Table 7: New TCP Option Assignments
    #[test]
    fn accecn_ae_flag_ace_helper_and_options_codec() {
        for ip in ips() {
            // AE flag round-trip across all 8 ACE values; reserved bits 3..1 always zero on TX.
            for ace in 0u8..8 {
                let mut h = Header {
                    source_port: 12345,
                    destination_port: 443,
                    sequence: 100,
                    acknowledgment: 200,
                    flags: ACK,
                    ae: false,
                    window: 32768,
                    urgent_pointer: 0,
                };
                h.set_ace(ace);
                assert_eq!(h.ace(), ace);
                assert_eq!(h.ae, (ace & 4) != 0);
                assert_eq!(h.flags & CWR != 0, (ace & 2) != 0);
                assert_eq!(h.flags & ECE != 0, (ace & 1) != 0);
                let mut out = [0u8; 64];
                let n = encode(ip, h, &[], b"hi", &mut out).unwrap();
                assert_eq!(out[12] & 0x0e, 0, "reserved bits 3..1 must be zero on TX");
                assert_eq!(out[12] & AE_BIT, u8::from((ace & 4) != 0));
                assert_eq!(reference(ip, &out[..n]), 0);
                let p = parse(ip, &out[..n]).unwrap();
                assert_eq!((p.header, p.header.ace(), p.payload), (h, ace, &b"hi"[..]));
            }

            // AccECN0 (Kind 172) and AccECN1 (Kind 174) for all valid lengths: 2, 5, 8, 11.
            for order in [AccEcnOrder::Order0, AccEcnOrder::Order1] {
                for fields in 0u8..=3 {
                    let opt = AccEcnOption::new(order, fields, 0x12_3456, 0xab_cdef, 0x78_9abc).unwrap();
                    assert_eq!(opt.wire_len(), 2 + usize::from(fields) * 3);
                    let opts = Options { accecn: Some(opt), ..Options::default() };
                    let mut raw_opts = [0u8; 40];
                    let olen = write_options(&opts, &mut raw_opts);
                    assert_eq!(olen, opt.padded_len());
                    assert_eq!((raw_opts[0], raw_opts[1]), (opt.kind(), opt.wire_len() as u8));

                    // Valid on ACK and SYN|ACK.
                    for flags in [ACK, SYN | ACK] {
                        let h = Header {
                            source_port: 1000, destination_port: 2000, sequence: 1, acknowledgment: 2,
                            flags, ae: true, window: 1024, urgent_pointer: 0,
                        };
                        let mut out = [0u8; 80];
                        let n = encode(ip, h, &raw_opts[..olen], b"ok", &mut out).unwrap();
                        assert_eq!(reference(ip, &out[..n]), 0);
                        let parsed = parse(ip, &out[..n]).unwrap();
                        assert_eq!(parsed.options.accecn, Some(opt));
                        let dec = parsed.options.accecn.unwrap();
                        match (order, fields) {
                            (_, 0) => assert_eq!((dec.ee0b(), dec.eceb(), dec.ee1b()), (None, None, None)),
                            (AccEcnOrder::Order0, 1) => assert_eq!((dec.ee0b(), dec.eceb(), dec.ee1b()), (Some(0x12_3456), None, None)),
                            (AccEcnOrder::Order0, 2) => assert_eq!((dec.ee0b(), dec.eceb(), dec.ee1b()), (Some(0x12_3456), Some(0xab_cdef), None)),
                            (AccEcnOrder::Order0, 3) => assert_eq!((dec.ee0b(), dec.eceb(), dec.ee1b()), (Some(0x12_3456), Some(0xab_cdef), Some(0x78_9abc))),
                            (AccEcnOrder::Order1, 1) => assert_eq!((dec.ee0b(), dec.eceb(), dec.ee1b()), (None, None, Some(0x78_9abc))),
                            (AccEcnOrder::Order1, 2) => assert_eq!((dec.ee0b(), dec.eceb(), dec.ee1b()), (None, Some(0xab_cdef), Some(0x78_9abc))),
                            (AccEcnOrder::Order1, 3) => assert_eq!((dec.ee0b(), dec.eceb(), dec.ee1b()), (Some(0x12_3456), Some(0xab_cdef), Some(0x78_9abc))),
                            _ => unreachable!(),
                        }
                    }

                    // NEVER emitted on SYN (SYN=1, ACK=0).
                    let syn_h = Header {
                        source_port: 1000, destination_port: 2000, sequence: 1, acknowledgment: 0,
                        flags: SYN | CWR | ECE, ae: true, window: 1024, urgent_pointer: 0,
                    };
                    assert_atomic_encode_err(ip, syn_h, &raw_opts[..olen], &[], WireError::InvalidOption);

                    // Incoming AccECN option on SYN (SYN=1, ACK=0) is ignored.
                    let raw_syn = incoming_options(ip, &raw_opts[..opt.wire_len()], SYN | CWR | ECE);
                    let parsed_syn = parse(ip, &raw_syn).unwrap();
                    assert_eq!(parsed_syn.options.accecn, None);
                }
            }

            // RFC 9768 §3.2.3: non-standard lengths (3, 4, 6, 7, 9, 10, 12, 15) MUST parse
            // min(3, (len - 2) / 3) complete 3-byte big-endian fields on RX, ignoring trailing
            // bytes (and preserving following options), while TX still rejects them.
            let payload_bytes: [u8; 13] = [
                0x12, 0x34, 0x56, // field 0
                0xab, 0xcd, 0xef, // field 1
                0x78, 0x9a, 0xbc, // field 2
                0xde, 0xf0, 0x11, 0x22, // trailing extra bytes ignored
            ];
            for (kind, order) in [(ACCECN0_KIND, AccEcnOrder::Order0), (ACCECN1_KIND, AccEcnOrder::Order1)] {
                for nonstd_len in [3usize, 4, 6, 7, 9, 10, 12, 15] {
                    let mut raw = vec![kind, nonstd_len as u8];
                    raw.extend_from_slice(&payload_bytes[..nonstd_len - 2]);
                    raw.extend_from_slice(&[8, 10, 0, 0, 0, 7, 0, 0, 0, 9]);
                    let pkt = incoming_options(ip, &raw, ACK);
                    let parsed = parse(ip, &pkt).unwrap();
                    let exp_fields = ((nonstd_len - 2) / 3).min(3) as u8;
                    let exp_opt = AccEcnOption::from_wire_fields(
                        order,
                        exp_fields,
                        [0x12_3456, 0xab_cdef, 0x78_9abc],
                    );
                    assert_eq!(
                        parsed.options.accecn, exp_opt,
                        "kind={kind} len={nonstd_len} must parse {exp_fields} complete 3B fields"
                    );
                    assert_eq!(parsed.options.timestamps, Some((7, 9)));
                    let ack_h = Header {
                        source_port: 1000, destination_port: 2000, sequence: 1, acknowledgment: 2,
                        flags: ACK, ae: false, window: 1024, urgent_pointer: 0,
                    };
                    assert_atomic_encode_err(ip, ack_h, &raw, &[], WireError::InvalidOption);
                }
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
    //= type=test
    //# The currently assigned control bits are CWR, ECE, URG, ACK,
    //# PSH, RST, SYN, and FIN.
    //#
    //# CWR:  1 bit
    //#
    //# Congestion Window Reduced (see [6]).
    //#
    //# ECE:  1 bit
    //#
    //# ECN-Echo (see [6]).
    //#
    //# URG:  1 bit
    //#
    //# Urgent pointer field is significant.
    //#
    //# ACK:  1 bit
    //#
    //# Acknowledgment field is significant.
    //#
    //# PSH:  1 bit
    //#
    //# Push function (see the Send Call description in Section 3.9.1).
    //#
    //# RST:  1 bit
    //#
    //# Reset the connection.
    //#
    //# SYN:  1 bit
    //#
    //# Synchronize sequence numbers.
    //#
    //# FIN:  1 bit
    //#
    //# No more data from sender.
    #[test]
    fn control_bits_wire_positions_encode_and_parse() {
        let single_flags: [(u8, u8); 8] = [
            (FIN, 0x01),
            (SYN, 0x02),
            (RST, 0x04),
            (PSH, 0x08),
            (ACK, 0x10),
            (URG, 0x20),
            (ECE, 0x40),
            (CWR, 0x80),
        ];
        // Verify each constant maps to its exact RFC 9293 Figure 1 byte-13 literal bit
        // and that all 8 bits cover byte 13 without overlap.
        let mut union = 0u8;
        for &(flag, literal_byte13) in &single_flags {
            assert_eq!(flag, literal_byte13);
            assert_eq!(union & literal_byte13, 0);
            union |= literal_byte13;
        }
        assert_eq!(union, 0xff);

        for ip in ips() {
            // Single-bit encode and literal raw-wire parse for every one of the 8 flags.
            for &(flag, literal_byte13) in &single_flags {
                let h = Header {
                    source_port: 40000,
                    destination_port: 8080,
                    sequence: 0x0102_0304,
                    acknowledgment: 0x0506_0708,
                    flags: flag,
                    ae: false,
                    window: 0x4000,
                    urgent_pointer: if flag == URG { 0x0010 } else { 0 },
                };
                let mut encoded = [0u8; 20];
                assert_eq!(encode(ip, h, &[], &[], &mut encoded), Ok(20));
                assert_eq!(encoded[12], 0x50);
                assert_eq!(encoded[13], literal_byte13);
                assert_eq!(reference(ip, &encoded), 0);

                // Parse independently constructed raw wire bytes using literal byte 13.
                let mut raw = [0u8; 20];
                raw[0..2].copy_from_slice(&40000u16.to_be_bytes());
                raw[2..4].copy_from_slice(&8080u16.to_be_bytes());
                raw[4..8].copy_from_slice(&0x0102_0304u32.to_be_bytes());
                raw[8..12].copy_from_slice(&0x0506_0708u32.to_be_bytes());
                raw[12] = 0x50;
                raw[13] = literal_byte13;
                raw[14..16].copy_from_slice(&0x4000u16.to_be_bytes());
                raw[18..20].copy_from_slice(&h.urgent_pointer.to_be_bytes());
                seal(ip, &mut raw);
                assert_eq!(encoded, raw);

                let parsed = parse(ip, &raw).unwrap();
                assert_eq!(parsed.header.flags, flag);
                assert!(!parsed.header.ae);
                for &(other_flag, other_bit) in &single_flags {
                    assert_eq!(parsed.header.flags & other_flag != 0, other_bit == literal_byte13);
                }
            }

            // Exhaustive 256-combination check across all 8 byte-13 control bits.
            let pseudo = PseudoHeader::new(ip).unwrap();
            let ports = (40000u32 << 16) | 8080u32;
            for mask in 0u8..=0xff {
                let mut flags = 0u8;
                if mask & 0x01 != 0 { flags |= FIN; }
                if mask & 0x02 != 0 { flags |= SYN; }
                if mask & 0x04 != 0 { flags |= RST; }
                if mask & 0x08 != 0 { flags |= PSH; }
                if mask & 0x10 != 0 { flags |= ACK; }
                if mask & 0x20 != 0 { flags |= URG; }
                if mask & 0x40 != 0 { flags |= ECE; }
                if mask & 0x80 != 0 { flags |= CWR; }
                let h = Header {
                    source_port: 40000,
                    destination_port: 8080,
                    sequence: 0x1122_3344,
                    acknowledgment: 0x5566_7788,
                    flags,
                    ae: false,
                    window: 0x2000,
                    urgent_pointer: 0,
                };
                let mut out = [0u8; 20];
                assert_eq!(encode(ip, h, &[], &[], &mut out), Ok(20));
                assert_eq!((out[12], out[13]), (0x50, mask));

                let mut stream_out = [0u8; 20];
                assert_eq!(
                    encode_stream_slice(pseudo, ports, h, None, &[], 0, &mut stream_out, false, false),
                    Ok(20)
                );
                assert_eq!(stream_out, out);

                let parsed = parse(ip, &out).unwrap();
                assert_eq!(parsed.header.flags, flags);
                assert_eq!((parsed.header.flags & FIN) != 0, (mask & 0x01) != 0);
                assert_eq!((parsed.header.flags & SYN) != 0, (mask & 0x02) != 0);
                assert_eq!((parsed.header.flags & RST) != 0, (mask & 0x04) != 0);
                assert_eq!((parsed.header.flags & PSH) != 0, (mask & 0x08) != 0);
                assert_eq!((parsed.header.flags & ACK) != 0, (mask & 0x10) != 0);
                assert_eq!((parsed.header.flags & URG) != 0, (mask & 0x20) != 0);
                assert_eq!((parsed.header.flags & ECE) != 0, (mask & 0x40) != 0);
                assert_eq!((parsed.header.flags & CWR) != 0, (mask & 0x80) != 0);
            }
        }
    }
}
