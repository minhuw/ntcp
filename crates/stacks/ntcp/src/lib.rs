//! # ntcp
//!
//! A standards-first, event-driven TCP stack in Rust.
//!
//! The intended design separates TCP protocol state from packet I/O, clocks,
//! and scheduling so callers can embed it in their own runtime.

#![no_std]

extern crate alloc;

pub use ntcp_buffer::{Payload, RxFrame, TxChunkReturns, TxChunkSource, TxPacket, TxPart};

#[cfg(test)]
#[path = "allocation_count_tests.rs"]
mod allocation_tests;
#[cfg(test)]
pub(crate) mod test_support;
mod buffer;
mod buffer_sizes;
mod rx_queue;
pub use buffer_sizes::{BufferSizes, Buffers};
mod accecn;
mod connection;
mod connection_events;
mod cubic;
mod drop;
pub use drop::{DropCounts, DropEvent, DropReason, DropRecorder, DropSubject, drain_drop_events};
mod endpoint;
mod ephemeral;
pub use ephemeral::EphemeralPorts;
mod fast_open;
#[cfg(feature = "tfo-linux-cookie")]
pub use fast_open::LinuxSipHash24Key;
pub use fast_open::{
    FastOpenClientPolicy, FastOpenCookieLifetime, FastOpenCookiePolicy, FastOpenEarlyDataPolicy,
    FastOpenKeyLease, FastOpenServerKey,
};
#[cfg(test)]
mod fast_open_policy_tests;
#[cfg(test)]
mod fast_open_tests;
mod managed_path;
pub use managed_path::{DiscoveryIntent, FactoryRole, ManagedError, ManagedOpenOptions, ManagedPathInfo, ManagedRoute, PathFactoryRequest, PathProvider, PreparedFactory, PreparedPath, ReceiveIpCapability, ReplyBudget, TransportCeilings};
mod output_reservation;
pub use output_reservation::{
    GsoLimits, TransmitAttempt, TransmitGroup, TransmitGroupLimits, TransmitGroupView,
    TransmitSegmentation,
};
#[cfg(test)]
mod endpoint_tests;
mod hystart;
mod ipv4_options;
mod loss_counters;
mod memory;
pub use memory::{BufferMemory, LeavingShare, MemoryCounters, SharedBufferMemory};
mod pacing;
mod pmtud;
pub use pmtud::{
    AdministrativeClip, AdministrativeDeferral, AdministrativeSearch, PathMtuInfo, PmtuFeedback,
    PmtuReport,
};
mod pmtud_config;
pub use pmtud_config::{Ipv4Plateaus, PmtudConfig, PmtudPolicy, SearchAging};
mod route_policy;
pub use route_policy::RoutePolicy;
mod rack;
mod receive_metadata;
#[cfg(test)]
mod receive_metadata_tests;
mod recovery;
mod fast_path_demux;
#[cfg(test)]
mod rpc_demux {
    mod tests {
        #[test]
        fn ipv4_flow_demux_preserves_colliding_flows_after_removal() {
            crate::fast_path_demux::tests::ipv4_flow_demux_preserves_colliding_flows_after_removal();
        }
    }
}
mod fast_path;
mod rx_timestamp;
pub use receive_metadata::RxPacketMetadata;
pub use fast_path_demux::{FAST_PATH_DEMUX_EMPTY, FastPathDemuxBucket, FastPathDemuxTable};
pub use fast_path::{
    FAST_PATH_RX_ENTRY_TRUESIZE,
    HotFastPathConn, FAST_PATH_CFG_ID_MASK, FAST_PATH_CFG_ID_SHIFT, FAST_PATH_OK,
    FAST_PATH_FLAG_ACK_DELAYED, FAST_PATH_FLAG_ACK_PENDING, FAST_PATH_FLAG_HAS_COLD, FAST_PATH_FLAG_HAS_FLIGHT,
    FAST_PATH_FLAG_SCALING, FAST_PATH_FLAG_TIMESTAMPS, FAST_PATH_FLAG_TX_CSUM_OFFLOAD, FAST_PATH_LOCAL_SCALE_MASK,
    FAST_PATH_LOCAL_SCALE_SHIFT, FAST_PATH_MAX_PIPE_FLIGHT, FAST_PATH_MIN_RTT_COLD, FAST_PATH_NONE_U16,
    FAST_PATH_PEER_SCALE_MASK, FAST_PATH_PEER_SCALE_SHIFT, FAST_PATH_STATE_MASK, FAST_PATH_STATE_SHIFT,
    FastPathCoreConnState, FastPathDemuxKey, FastPathExitReason, FastPathExtractedFlight, FastPathFlightSlice,
    FastPathGraduateRejectReason, FastPathInjectOutcome, FastPathMultiTxPrepared, FastPathParkedTimer, FastPathPipeAckPrepared, FastPathPipeRxOutcome,
    FastPathPipeTxOutcome, FastPathPipeTxPrepared, FastPathPipeTxWithOutcome,
    FastPathRxFallbackReason, FastPathSlowSync, FastPathTcpHdr, FastPathTxFallbackReason,
    FastPathTxLimits, FastPathUnsent,
};
mod sack;
mod schedule;
pub use schedule::ReadyQueue;
mod seq;
mod time_wait;
mod tx_pool;
pub use tx_pool::{TxPool as TxStore, TxStoreMut};
#[cfg(test)]
mod tx_pool_prop_tests;
mod tx_timestamp;
mod wheel;
pub use wheel::{TimerWheel, TimerWheelGeometry};
pub mod wire;

pub use connection::{
    CallerTimebase, CloseReason, ConnectionConfig, ConnectionEvents, Error, Instant,
    KeepaliveConfig, NetworkError, PacingConfig, State, TimestampGranularity, ScopedTuple, TransportInfo, Tuple,
};
pub use endpoint::{
    ActiveOpenOptions, AddressValidation, BatchInputSummary, BatchSegment, ConfirmedProbe,
    ConnectedIpHeader, ConnectionId, CorrelatedPmtu, CorrelatedSegment, Endpoint, EndpointConfig,
    EndpointError, Event, FreshGroupPoll, FreshPoll, FreshTransmit, FreshTransmitGroup,
    InputDisposition, IpHeader, ListenerId, ManagedProgress, PendingPmtuApplied, PhysicalReceipt,
    PollTransmit, PreparedTransmit, StreamIo, StreamRead, StreamReadFrames, StreamState,
    SynCookies, Taken, Transmit, TxChunkError,
};
pub use ipv4_options::{
    EncodedIpv4Options, ExpectedRegistrations, ExpectedTimestamps, Ipv4Options, Ipv4OptionsError,
    Ipv4RegistrationError, Ipv4RegistrationPlan, Ipv4Timestamp, Ipv4TimestampProvider,
    OutgoingIpv4Options, RegisteredOption, SourceRoute, TimestampRequest, copied_fragment_options,
};
pub use loss_counters::LossCounters;
pub use recovery::{CongestionAlgorithm, InitialWindow, RecoveryAlgorithm};
pub use wire::{IpMetadata, WireError};

pub use tx_timestamp::{
    TxStreamRange, TxTimestampClock, TxTimestampEvent, TxTimestampOutcome, TxTimestampRequest,
    TxTimestampSource, TxTimestampStage, TxTimestampToken,
};

pub use rx_timestamp::{
    RxPacketTimestamps, RxReadTimestamps, RxTimestamp, RxTimestampStatus, SendProgress,
    TimestampClock,
};

#[cfg(test)]
mod accecn_tests;
#[cfg(test)]
mod destination_route_tests;
#[cfg(test)]
mod rfc9293_operative_tests;
#[cfg(test)]
mod stateright_accecn;
#[cfg(test)]
mod stateright_recovery;
#[cfg(test)]
mod syn_cookie_tests;
