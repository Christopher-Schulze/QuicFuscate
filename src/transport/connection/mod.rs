#[cfg(test)]
use super::config::PmtuPolicy;
use super::{
    anti_replay, cid, config::Config, config::TrafficAnalysisDefense, frames, packet, pnspace,
    rand, recovery, udpfast, version, ConnectionId, EcnCounts, EcnMark, Frame, PacketType,
    PathStats, RecvInfo, SendInfo, Stats, Stream, TransportObserver, INITIAL_WINDOW,
    MAX_CONN_ID_LEN, MAX_STREAM_SIZE, MIN_CLIENT_INITIAL_LEN, PROTOCOL_VERSION,
    PROTOCOL_VERSION_V2,
};
use qf_transport_recovery::PmtuState;
pub use qf_transport_types::path::PathEvent;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const PATH_VALIDATION_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_STREAM_RETRANSMIT_BYTES: usize = 16 * 1024 * 1024;
const MAX_STREAM_ORIGINAL_TRANSMISSIONS: usize = 16 * 1024;
const MAX_STREAM_TRANSMISSIONS: usize = 2 * MAX_STREAM_ORIGINAL_TRANSMISSIONS;
const MAX_STREAM_LOST_PACKET_HISTORY: usize = 32;
const MAX_PENDING_CONTROL_FRAMES: usize = 256;
const MAX_PENDING_STREAM_RESETS: usize = 1024;

mod api;
#[cfg(any(test, feature = "benches"))]
mod bench;
mod lifecycle;
mod pmtu;
mod recv;
mod send;
mod state;
mod streams;
#[cfg(feature = "wire-proof")]
mod wire_proof;

pub(crate) use pmtu::FecCallbackFeedback;
use pmtu::{
    trace_send_packet, PathValidationOrigin, PendingPathFrame, PendingPathValidation,
    StreamTransmission, MAX_PEER_MAX_DATA,
};
pub use state::Connection;
use state::DatagramSendEntry;

#[cfg(any(test, feature = "benches"))]
pub use bench::{
    bench_paired_1rtt_connections, bench_paired_1rtt_connections_stealth,
    bench_paired_standard_1rtt_connections, BenchConnectionPair,
};
#[cfg(feature = "benches")]
pub use bench::{bench_retry_case, bench_rustls_quic_handshake_latency, BenchRetryCase};

#[cfg(test)]
mod tests;

/// Adapts the concrete connection state machine to the root-independent controller policy target.
impl qf_transport_types::TransportPolicyTarget for Connection {
    fn controller_permissions(&self) -> qf_transport_types::ControllerPermissions {
        self.controller_permissions()
    }

    fn ack_eliciting_threshold(&self) -> u64 {
        self.config.ack_eliciting_threshold
    }

    fn set_ack_eliciting_threshold(&mut self, threshold: u64) {
        self.set_ack_eliciting_threshold(threshold)
    }

    fn rtt(&self) -> Option<qf_transport_types::RttObservation> {
        self.recovery.latest_rtt().map(|latest| qf_transport_types::RttObservation {
            latest,
            smoothed: self.recovery.rtt,
            variance: self.recovery.rtt_var(),
        })
    }
}
