use std::num::NonZeroU16;

/// Recording metadata for one submission to [`crate::PacketIo`]. It cannot
/// change TX outcomes, offload choices or whether a fallback is safe.
///
/// A recorder stores the token alongside the frame at the actual append,
/// before any inline flush. Keep each staged suffix paired across retries.
/// A refusal without an append leaves no token for the next call, even if
/// making room flushed older frames. At append, latch loss with
/// `lost |= token.invalidates_recording()` for the rest of the recording.
/// Encode the fields explicitly when crossing an ABI boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxToken {
    /// An untagged call reached the stage while recording.
    Missing,
    /// Unknown data owner or unrepresentable metadata.
    Invalid,
    /// A frame known to carry no stream bytes, including non-TCP traffic.
    Control,
    Data {
        /// Index and generation of the core connection owning these bytes.
        core_index: u32,
        core_generation: u64,
        /// Offset of the first payload byte from the start of the stream.
        /// Preserve the original offset through retries and sequence wrap.
        absolute_start: u64,
        /// All stream bytes in the submission, excluding FIN and padding.
        /// For TSO this covers the entire aggregate.
        payload_len: NonZeroU16,
    },
}

impl TxToken {
    /// Pass the result through even if a field or the exclusive end overflows.
    /// A zero length here is invalid so only `Control` can certify no data.
    #[inline]
    pub fn data(core_index: usize, core_generation: u64, absolute_start: u64, payload_len: usize) -> Self {
        let payload_len = u16::try_from(payload_len).ok().and_then(NonZeroU16::new);
        let (Ok(core_index), Some(payload_len)) = (u32::try_from(core_index), payload_len) else {
            return Self::Invalid;
        };
        let token = Self::Data { core_index, core_generation, absolute_start, payload_len };
        if token.invalidates_recording() { Self::Invalid } else { token }
    }

    /// Whether appending the frame permanently invalidates the recording.
    #[inline]
    pub fn invalidates_recording(self) -> bool {
        match self {
            Self::Missing | Self::Invalid => true,
            Self::Control => false,
            Self::Data { absolute_start, payload_len, .. } => {
                absolute_start.checked_add(u64::from(payload_len.get())).is_none()
            }
        }
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __delegate_packet_io_tx_acceptance {
    ($field:ident) => {
        #[inline]
        fn tx_acceptance_position(&self) -> ::core::option::Option<u64> {
            self.$field.tx_acceptance_position()
        }
        #[inline]
        fn transmit_tagged(&mut self, packet: &[u8], token: $crate::TxToken) -> ::std::io::Result<$crate::TxOutcome> {
            self.$field.transmit_tagged(packet, token)
        }
        #[inline]
        fn transmit_packet_tagged(
            &mut self,
            packet: &$crate::TxPacket<'_>,
            request: $crate::TransmitRequest,
            token: $crate::TxToken,
        ) -> ::core::result::Result<$crate::TxOutcome, $crate::TransmitError> {
            self.$field.transmit_packet_tagged(packet, request, token)
        }
        #[inline(always)]
        fn transmit_fast_path_copy_staged_tagged(
            &mut self,
            header: &[u8],
            payload: &[u8],
            flags: $crate::FastPathTxFlags,
            token: $crate::TxToken,
        ) -> ::core::result::Result<$crate::TxOutcome, $crate::TransmitError> {
            self.$field.transmit_fast_path_copy_staged_tagged(header, payload, flags, token)
        }
        #[inline(always)]
        fn transmit_fast_path_in_place_staged_tagged(
            &mut self,
            len: usize,
            flags: $crate::FastPathTxFlags,
            token: $crate::TxToken,
            write: impl ::core::ops::FnOnce(&mut [u8]),
        ) -> ::core::result::Result<$crate::TxOutcome, $crate::TransmitError> {
            self.$field.transmit_fast_path_in_place_staged_tagged(len, flags, token, write)
        }
    };
}
