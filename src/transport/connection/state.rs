// ============================================================================
// QUIC Connection - Core Transport State Machine
// ============================================================================

use super::*;
use crate::time_source::ProtocolClock;

/// QUIC connection
pub struct Connection {
    /// Monotonic clock shared by every protocol-facing transport owner.
    pub(crate) clock: ProtocolClock,
    // Internal state
    pub(super) scid: ConnectionId,
    pub(super) dcid: ConnectionId,
    /// Destination Connection ID retained for the Initial packet space.
    /// Client: the original DCID used to verify Retry integrity.
    /// Server: the DCID from the accepted Initial, including the Retry SCID
    /// selected by the server when Retry occurred.
    pub(super) initial_dcid: ConnectionId,
    /// Original client-selected Destination Connection ID retained independently from the
    /// Initial key-derivation CID. On a server this remains the pre-Retry ODCID.
    pub(super) original_dcid: ConnectionId,
    pub(super) is_server: bool,
    pub(super) is_established: bool,
    /// Server has queued RFC 9000 HANDSHAKE_DONE for the client.
    pub(super) handshake_done_queued: bool,
    pub(super) is_closed: bool,
    pub(super) is_draining: bool,
    pub(super) received_non_vn_packet: bool,
    /// An accepted Retry permanently disables 0-RTT for this connection attempt.
    pub(super) retry_accepted: bool,
    /// Retry SCID from an accepted Retry or validated server token.
    pub(super) retry_source_cid: Option<ConnectionId>,
    /// Source CID of the first authenticated peer Initial; presence is distinct from length.
    pub(super) peer_initial_scid: Option<ConnectionId>,
    /// Authenticated peer CID parameters match the observed Initial and Retry history.
    pub(super) peer_cids_validated: bool,
    /// The TLS handshake is complete and everything derived from it is applied.
    /// Later key changes update their own state.
    pub(super) handshake_settled: bool,
    /// Explicitly unauthenticated transport-only test/benchmark fixture.
    #[cfg(any(test, feature = "benches"))]
    pub(super) test_only_transport_fixture: bool,
    /// Stream storage. HashMap provides O(1) amortized lookup but poor cache locality
    /// at high stream counts (>10k). Hash table entries scatter across memory, causing
    /// L1/L2 cache misses during iteration and lookup. Consider replacing with a slot map
    /// (slotmap crate) or arena-based structure for better cache locality at scale.
    /// See: todo-181
    pub(super) streams: HashMap<u64, Stream>,
    pub(super) local_addr: SocketAddr,
    pub(super) peer_addr: SocketAddr,
    pub(super) config: Config,
    pub(super) version_negotiation: super::version::VersionNegotiationState,
    pub(super) stats: Stats,
    /// Received DATAGRAMs with the number of their packet, in the order of these numbers.
    pub(super) dgram_recv_queue: VecDeque<(u64, Vec<u8>)>,
    pub(super) dgram_send_queue: DatagramSendQueue,
    /// FEC frames at the head of `dgram_send_queue`.
    /// The link loses enough that packets with bulk data only are protected as well.
    pub(super) protects_bulk: bool,
    /// Wire bytes paid for each queued FEC frame. These frames lead `dgram_send_queue`.
    pub(super) fec_frame_costs: VecDeque<u32>,
    /// Received FEC frames the core has not consumed yet.
    pub(super) fec_recv_queue: VecDeque<Vec<u8>>,
    /// Source tag of the packet received last.
    pub(super) received_fec_tag: Option<[u8; crate::transport::FEC_SOURCE_TAG_LEN]>,
    /// Bounded free-list of drained queue buffers; enqueue reuses them instead
    /// of a fresh `Vec` allocation per DATAGRAM.
    pub(super) dgram_recv_freelist: Vec<Vec<u8>>,
    pub(super) dgram_send_freelist: Vec<Vec<u8>>,
    pub(super) dgram_send_max_size: usize,
    pub(super) timeout_count: u32,
    pub(in crate::transport) rtt: Duration,
    pub(super) cwnd: usize,
    pub(super) bytes_in_flight: usize,
    pub(super) path_id: u64,
    pub(super) path_events: VecDeque<PathEvent>,
    pub(super) validated_paths: HashSet<(SocketAddr, SocketAddr)>,
    pub(super) pending_path_validation: Option<PendingPathValidation>,
    pub(super) pending_path_frames: VecDeque<PendingPathFrame>,
    pub(super) last_migration_at: Option<Instant>,
    pub(super) dest_cids: cid::ConnectionIdSet,
    pub(super) pkt_spaces: [pnspace::PktNumSpace; 3],
    /// Next outbound packet number for each QUIC packet-number space.
    ///
    /// The connection owner never resets these counters during a 1-RTT key update or
    /// after Retry. Only a new connection attempt after Version Negotiation resets them.
    pub(super) next_send_pn_by_space: [u64; 3],
    // Current key phase (short-header KEY_PHASE bit); key updates keep packet numbers.
    pub(super) key_phase: bool,
    pub(super) write_key: WriteKeyUse,
    pub(super) readable_streams: VecDeque<u64>,
    pub(super) readable_stream_ids: HashSet<u64>,
    /// Stream, error code and final size of resets that the application did not take yet.
    pub(super) reset_streams: VecDeque<(u64, u64, u64)>,
    pub(super) reset_stream_ids: HashSet<u64>,
    pub(super) writable_streams: VecDeque<u64>,
    pub(super) writable_stream_ids: HashSet<u64>,
    /// First locally decided terminal/protocol error.
    pub(super) local_error: Option<crate::error::ConnectionError>,
    /// First peer-provided close reason, kept separate from local failures.
    pub(super) remote_error: Option<crate::error::ConnectionError>,
    #[cfg(any(test, feature = "rust-tests"))]
    pub(super) retired_scids: VecDeque<ConnectionId>,
    pub(super) bytes_in_flight_started: Option<Instant>,
    /// Last time an inbound packet was successfully received. Drives the idle
    /// timeout: run loops call on_timeout() every tick, but it must only act once
    /// the connection has actually been idle for `timeout()`, not on every tick.
    pub(super) last_activity: Instant,
    // Basic flow-control (local receive limits)
    // Receive-side connection window (what we allow peer to send)
    pub(super) conn_max_data: u64,
    pub(super) conn_bytes_recvd: u64,
    // Send-side connection window (what peer allows us to send)
    pub(super) peer_max_data: u64,
    pub(super) stream_limits: super::streams::StreamLimits,
    /// Running total of bytes buffered across all stream send buffers.
    /// Maintained at the push/drain sites so `total_send_buffered_bytes` is
    /// O(1) instead of scanning `self.streams` on every `stream_send`.
    pub(super) send_buffered_bytes: usize,

    // TLS provider (rustls)
    pub(super) tls_provider: Option<Box<dyn crate::qftls::QuicTlsProvider>>,
    pub(super) tls_profile: Option<qf_stealth::TlsProfile>,
    /// Where the persona cuts its ClientHello. Found when the message starts to leave, for all of its packets.
    pub(super) client_hello_cut: Option<u64>,
    /// Both ends of a ClientHello while they are on their way in one packet, as offset and length. They are acknowledged and
    /// lost together.
    pub(super) client_hello_ends: Option<[(u64, u64); 2]>,
    /// Immutable environment generation used by all TLS provider rebuilds for this connection.
    pub(super) environment: Arc<crate::env_utils::EnvSnapshot>,
    pub(super) conn_bytes_sent: u64,
    /// Control frames admitted through `queue_control_frame`; bounded and window-update coalesced.
    pub(super) pending_control: VecDeque<Frame<'static>>,
    /// Control frames in flight by packet number that a loss must bring back.
    pub(super) sent_control:
        std::collections::BTreeMap<u64, smallvec::SmallVec<[Frame<'static>; 2]>>,
    // Crypto context (AEAD/HP) hooks for header and payload processing
    pub(super) crypto: Arc<parking_lot::RwLock<packet::CryptoContext>>,
    /// Lock-free 1-RTT crypto keys for the data-plane hot path.
    /// Loaded via `arc_swap::ArcSwapOption::load()` - no lock acquisition in steady state.
    pub(super) crypto_1rtt: arc_swap::ArcSwapOption<packet::OneRttCrypto>,
    /// Cached AEAD tag reserve (0 or 16) after 1-RTT seal key installation.
    pub(super) short_header_tag_reserve: u8,
    // ECN counters (for ACK ECN section)
    pub(super) ecn_ect0: u64,
    pub(super) ecn_ect1: u64,
    pub(super) ecn_ce: u64,
    // Recovery / CC
    pub(super) recovery: crate::transport::recovery::Recovery,
    // Deep FEC integration hooks (transport-level hints only; core applies)
    pub(super) fec_escalation_threshold: f32,
    // Recovery callback feedback counters for live FEC adaptation wiring.
    pub(super) fec_cb_sent_packets: Arc<std::sync::atomic::AtomicU64>,
    pub(super) fec_cb_lost_packets: Arc<std::sync::atomic::AtomicU64>,
    pub(super) fec_cb_sent_bytes: Arc<std::sync::atomic::AtomicU64>,
    pub(super) fec_cb_lost_bytes: Arc<std::sync::atomic::AtomicU64>,
    // ACK classification is owned by this connection, so no callback/atomic is needed.
    pub(super) fec_acked_packets: u64,
    // Packet spaces pending an RFC 9002 sec. 6.2.4 PTO probe. Filled by
    // `on_recovery_timeout`, consumed by the handshake flight loop and the
    // 1-RTT assembly. Probes bypass the congestion gate (sec. 7.5) but count in flight.
    pub(super) pending_probe_spaces: VecDeque<recovery::PacketSpace>,
    pub(super) zero_rtt_streams: HashSet<u64>,
    pub(super) zero_rtt_received_streams: HashSet<u64>,
    pub(super) zero_rtt_sent_pns: HashSet<u64>,
    pub(super) zero_rtt_received_bytes: u64,
    // Reliable STREAM ownership. Packet maps hold compact transmission IDs while
    // payload bytes remain owned exactly once until any packet copy is ACKed.
    pub(super) stream_transmissions: HashMap<u64, StreamTransmission>,
    pub(super) stream_retransmit_queue: VecDeque<u64>,
    pub(super) stream_transmission_by_pn: BTreeMap<u64, u64>,
    pub(super) lost_stream_transmission_by_pn: BTreeMap<u64, Vec<u64>>,
    pub(super) next_stream_transmission_id: u64,
    pub(super) stream_retransmit_bytes: usize,
    // Stealth timing: next eligible send time (if timing obfuscation enabled)
    // Fine-grained lock surface for explicit operator transport overrides.
    pub(super) controller_permissions: crate::transport::ControllerPermissions,
    // Optional observer for external modules (Stealth/controller) to tap into telemetry
    pub(super) observer: Option<Arc<dyn TransportObserver>>,
    // Optional HTTP/3 connection bound to this QUIC transport
    pub(super) h3: Option<crate::transport::h3::Connection>,
    // Shared 0-RTT anti-replay strike register (server-side only).
    pub(super) strike_register: Option<Arc<super::anti_replay::StrikeRegister>>,
    // DPLPMTUD (RFC 8899) state for path MTU discovery.
    pub(super) pmtu: PmtuState,
    // Packet number of the in-flight DPLPMTUD probe (if any). Used to detect
    // probe ACK/loss in the ACK processing path.
    pub(super) pmtu_probe_pn: Option<u64>,
    // Packet numbers whose complete outer datagram exercised capacity above
    // the configured safe MTU floor.
    pub(super) pmtu_above_floor_pns: HashSet<u64>,
    // Single transport-owned deadline and bounded pending slot for idle chaff
    // and constant-rate traffic-analysis defense.
    pub(super) traffic_analysis: Option<qf_stealth::TrafficAnalysisScheduler>,
    // Authenticated baseline restored when Intelligent escalation deactivates.
    pub(super) traffic_analysis_base_policy: crate::transport::config::TrafficAnalysisPolicy,
    // Post-authentication Intelligent escalation ceiling. None is fail-closed.
    pub(super) traffic_analysis_escalation_ceiling:
        Option<crate::transport::config::TrafficAnalysisPolicy>,
    /// When set, 1-RTT short-header sends frame and return before AEAD.
    /// `send_admitted_batch` seals the gathered run with one `seal_batch`.
    pub(super) admitted_batch_defer: bool,
    /// Bytes already framed in the open batch, counted against cwnd before
    /// `on_packet_sent` runs.
    pub(super) admitted_batch_reserved: usize,
    /// DATAGRAM queue index of the next unstaged payload in the open batch.
    pub(super) admitted_batch_dgram_skip: usize,
    pub(super) admitted_batch_frames: Vec<AdmittedShortHeader>,
    /// Original control-queue indices already framed by the open batch.
    pub(super) admitted_batch_control_indices: Vec<usize>,
    /// Ledger bytes reserved by unsealed packets in the open batch.
    pub(super) admitted_batch_wire_reserved: u64,
    /// Shared wire byte budget for repairs, padding, and cover traffic
    /// (TODO-1052). `None` on `off`/`performance` profiles - the connection
    /// adds zero stealth bytes. Installed by the owning runtime from
    /// `StealthManager::build_wire_ledger`.
    pub(super) wire_ledger: Option<qf_stealth::BudgetLedger>,
    /// Inbound-activity marker the idle keepalive already fired for
    /// (TODO-1054). One PING per silent stretch - re-armed only when the
    /// peer speaks again and `last_activity` moves past the mark.
    pub(super) idle_keepalive_mark: Option<std::time::Instant>,
    #[cfg(test)]
    pub(crate) admitted_seal_batch_calls: u64,
    #[cfg(test)]
    pub(crate) admitted_seal_batch_packets: u64,
}

/// Packets that one AES-GCM key may protect (RFC 9001 section 6.6).
pub(super) const KEY_PACKET_LIMIT: u64 = 1 << 23;

/// How long the current 1-RTT write key has been in use.
pub(super) struct WriteKeyUse {
    /// First packet number that this key protects.
    pub(super) start: u64,
    /// Packets after which the next key is due.
    pub(super) update_after: u64,
    /// Releases up to 0.6.1 lose the connection when their peer updates its key.
    pub(super) peer_follows_updates: bool,
    /// The key reached [`KEY_PACKET_LIMIT`], and that was counted.
    pub(super) over_limit: bool,
}

impl Default for WriteKeyUse {
    fn default() -> Self {
        Self {
            start: 0,
            update_after: KEY_PACKET_LIMIT / 2,
            peer_follows_updates: false,
            over_limit: false,
        }
    }
}

/// One framed 1-RTT short header waiting for the admitted-run seal.
pub(crate) struct AdmittedShortHeader {
    pub(super) pn: u64,
    pub(super) pn_off: usize,
    pub(super) pn_len: usize,
    pub(super) plaintext_end: usize,
    pub(super) staged_datagram: bool,
    pub(super) staged_controls: Vec<usize>,
    pub(super) staged_terminal_close: bool,
    pub(super) staged_ack: Option<StagedApplicationAck>,
    pub(super) staged_probe_index: Option<usize>,
    pub(super) staged_wire_spend: u64,
    pub(super) emitted_chaff: bool,
    pub(super) wrote_ack_eliciting: bool,
    pub(super) staged_stream: Option<StagedStreamFrame>,
    pub(super) packet_contents: crate::transport::recovery::SentPacketContents,
    pub(super) pmtu_probe_size: Option<usize>,
    pub(super) pmtu_probe_bypassed_congestion: bool,
    pub(super) staged_bulk: bool,
    pub(super) fec: crate::transport::FecRole,
    pub(super) now: std::time::Instant,
}

pub(super) struct StagedApplicationAck {
    pub(super) delay: u64,
    pub(super) ranges: qf_transport_types::AckRanges,
    pub(super) at: std::time::Instant,
}

pub(super) struct StagedControls {
    pub(super) end: usize,
    pub(super) indices: Vec<usize>,
    pub(super) ack_eliciting: bool,
    pub(super) terminal_close: bool,
}

pub(super) enum StagedStreamFrame {
    Retained { source_id: u64, start: usize, len: usize, offset: u64, fin: bool },
    Fresh { stream_id: u64, offset: u64, data: Arc<[u8]>, fin: bool, early_data: bool },
}

impl Connection {
    /// Returns the next packet number only while it remains valid for QUIC's 62-bit
    /// packet-number field. The stateless AEAD primitives rely on this connection-owned
    /// guard to prevent counter reuse after overflow under one traffic-secret/IV epoch.
    #[inline(always)]
    pub(super) fn next_send_packet_number(
        &self,
        space_idx: usize,
    ) -> Result<u64, crate::error::ConnectionError> {
        let packet_number = self.next_send_pn_by_space[space_idx];
        if packet_number > pnspace::PktNumSpace::MAX_PACKET_NUMBER {
            return Err(crate::error::ConnectionError::AeadLimitReached);
        }
        Ok(packet_number)
    }

    /// Advances an outbound packet number without allowing a wrapping reuse.
    #[inline(always)]
    pub(super) fn advance_send_packet_number(
        &mut self,
        space_idx: usize,
    ) -> Result<(), crate::error::ConnectionError> {
        let packet_number = self.next_send_pn_by_space[space_idx];
        if packet_number > pnspace::PktNumSpace::MAX_PACKET_NUMBER {
            return Err(crate::error::ConnectionError::AeadLimitReached);
        }
        self.next_send_pn_by_space[space_idx] =
            packet_number.checked_add(1).ok_or(crate::error::ConnectionError::AeadLimitReached)?;
        Ok(())
    }
}

/// One queued outgoing DATAGRAM plus its FEC protection class (TODO-1011).
/// `Bulk` payloads skip connection-level FEC framing entirely; the inner
/// protocol's own reliability mechanism (e.g. TCP inside the tunnel)
/// recovers losses instead.
pub(crate) struct DatagramSendEntry {
    pub(crate) data: Vec<u8>,
    pub(crate) class: crate::transport::DatagramClass,
}

type DatagramSendQueue = VecDeque<DatagramSendEntry>;
