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
    pub(super) dgram_recv_queue: DatagramQueue,
    pub(super) dgram_send_queue: DatagramSendQueue,
    /// FEC frames at the head of `dgram_send_queue`.
    pub(super) queued_fec_frames: usize,
    /// Received FEC frames the core has not consumed yet.
    pub(super) fec_recv_queue: VecDeque<Vec<u8>>,
    /// Source tag of the packet received last.
    pub(super) received_fec_tag: Option<[u8; crate::transport::FEC_SOURCE_TAG_LEN]>,
    #[cfg(not(feature = "zero_copy_dgram"))]
    /// Bounded free-list of drained queue buffers; enqueue reuses them instead
    /// of a fresh `Vec` allocation per DATAGRAM.
    pub(super) dgram_recv_freelist: Vec<Vec<u8>>,
    #[cfg(not(feature = "zero_copy_dgram"))]
    pub(super) dgram_send_freelist: Vec<Vec<u8>>,
    #[cfg(feature = "zero_copy_dgram")]
    /// Pool whose fixed block-size contract bounds every zero-copy datagram payload.
    pub(super) dgram_pool: Arc<crate::optimize::MemoryPool>,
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
    pub(super) readable_streams: VecDeque<u64>,
    pub(super) readable_stream_ids: HashSet<u64>,
    pub(super) reset_streams: VecDeque<(u64, u64)>,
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
    /// Running total of bytes buffered across all stream send buffers.
    /// Maintained at the push/drain sites so `total_send_buffered_bytes` is
    /// O(1) instead of scanning `self.streams` on every `stream_send`.
    pub(super) send_buffered_bytes: usize,

    // Unified TLS provider (rustls + optional TLS Cover)
    pub(super) tls_provider: Option<Box<dyn crate::qftls::QuicTlsProvider>>,
    pub(super) tls_profile: Option<qf_stealth::TlsProfile>,
    /// Immutable environment generation used by all TLS provider rebuilds for this connection.
    pub(super) environment: Arc<crate::env_utils::EnvSnapshot>,
    pub(super) conn_bytes_sent: u64,
    /// Control frames admitted through `queue_control_frame`; bounded and window-update coalesced.
    pub(super) pending_control: VecDeque<Frame<'static>>,
    /// Reusable staging buffer for STREAM payload extraction from the send
    /// ring: `StreamRingBuffer::read` needs a mutable contiguous target, so
    /// payloads stage here before the retained `Arc` copy. Reusing it across
    /// packets removes one allocation per sent STREAM frame (TODO-917).
    #[cfg(feature = "stream_ring_buffer")]
    pub(super) stream_tx_scratch: Vec<u8>,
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
    pub(super) fec_ctrl_delta: FecControlDelta,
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
    /// Control frames of unacknowledged 1-RTT packets that a loss must not swallow.
    pub(super) sent_controls: HashMap<u64, Vec<Frame<'static>>>,
    pub(super) stream_retransmit_queue: VecDeque<u64>,
    pub(super) stream_transmission_by_pn: BTreeMap<u64, u64>,
    pub(super) lost_stream_transmission_by_pn: BTreeMap<u64, Vec<u64>>,
    pub(super) next_stream_transmission_id: u64,
    pub(super) stream_retransmit_bytes: usize,
    // Stealth timing: next eligible send time (if timing obfuscation enabled)
    // Fine-grained lock surface for explicit operator transport overrides.
    pub(super) brain_runtime_permissions: crate::transport::BrainRuntimePermissions,
    // Optional observer for external modules (Stealth/Brain) to tap into telemetry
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
    /// When set, the next short-header packet is padded so its sealed length matches.
    pub(super) pad_short_header_to: Option<usize>,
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
    pub(super) staged_pad_target: bool,
    pub(super) staged_wire_spend: u64,
    pub(super) emitted_chaff: bool,
    pub(super) wrote_ack_eliciting: bool,
    pub(super) staged_stream: Option<StagedStreamFrame>,
    pub(super) packet_contents: crate::transport::recovery::SentPacketContents,
    pub(super) pmtu_probe_size: Option<usize>,
    pub(super) pmtu_probe_bypassed_congestion: bool,
    pub(super) staged_bulk: bool,
    pub(super) fec: crate::transport::FecRole,
    pub(super) datagram_overhead: usize,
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

#[cfg(not(feature = "zero_copy_dgram"))]
type DatagramQueue = VecDeque<Vec<u8>>;

#[cfg(feature = "zero_copy_dgram")]
type DatagramQueue = VecDeque<DatagramBuffer>;

/// One queued outgoing DATAGRAM plus its FEC protection class (TODO-1011).
/// `Bulk` payloads skip connection-level FEC framing entirely; the inner
/// protocol's own reliability mechanism (e.g. TCP inside the tunnel)
/// recovers losses instead.
#[cfg(not(feature = "zero_copy_dgram"))]
pub(crate) struct DatagramSendEntry {
    pub(crate) data: Vec<u8>,
    pub(crate) class: crate::transport::DatagramClass,
}

#[cfg(feature = "zero_copy_dgram")]
pub(crate) struct DatagramSendEntry {
    pub(crate) data: crate::optimize::PooledBlock,
    pub(crate) len: usize,
    pub(crate) class: crate::transport::DatagramClass,
}

type DatagramSendQueue = VecDeque<DatagramSendEntry>;

/// Owned entry popped from `dgram_recv_queue` for zero-copy dispatch. The
/// element type differs per feature: a reused `Vec` whose capacity doubles as
/// normalization headroom, or a pooled fixed block.
#[cfg(not(feature = "zero_copy_dgram"))]
pub(crate) type DatagramEntry = Vec<u8>;
#[cfg(feature = "zero_copy_dgram")]
pub(crate) type DatagramEntry = DatagramBuffer;

#[cfg(feature = "zero_copy_dgram")]
pub(crate) struct DatagramBuffer {
    /// Pool-aware ownership guard. Dropping this buffer returns its block to `dgram_pool`.
    pub(crate) data: crate::optimize::PooledBlock,
    pub(crate) len: usize,
}

/// Fixed-size 64 KB ring buffer for zero-copy stream I/O (feature-gated).
#[cfg(feature = "stream_ring_buffer")]
pub(super) const STREAM_RING_BUFFER_CAPACITY: usize = 65_536;

#[cfg(feature = "stream_ring_buffer")]
#[derive(Debug)]
pub struct StreamRingBuffer {
    buffer: Box<[u8; STREAM_RING_BUFFER_CAPACITY]>, // Fixed 64KB ring
    head: usize,
    tail: usize,
    size: usize,
}

#[cfg(feature = "stream_ring_buffer")]
impl StreamRingBuffer {
    #[inline(always)]
    pub(super) fn new() -> Self {
        Self { buffer: Box::new([0u8; 65536]), head: 0, tail: 0, size: 0 }
    }

    #[inline(always)]
    pub(super) fn write(&mut self, data: &[u8]) -> usize {
        let capacity = self.buffer.len();
        let available = capacity - self.size;
        let to_write = data.len().min(available);

        let first = to_write.min(capacity - self.tail);
        self.buffer[self.tail..self.tail + first].copy_from_slice(&data[..first]);
        if first < to_write {
            let second = to_write - first;
            self.buffer[..second].copy_from_slice(&data[first..to_write]);
        }
        self.tail = (self.tail + to_write) & (capacity - 1);
        self.size += to_write;
        to_write
    }

    #[inline(always)]
    pub(super) fn read(&mut self, buf: &mut [u8]) -> usize {
        let to_read = buf.len().min(self.size);
        let capacity = self.buffer.len();

        let first = to_read.min(capacity - self.head);
        buf[..first].copy_from_slice(&self.buffer[self.head..self.head + first]);
        if first < to_read {
            let second = to_read - first;
            buf[first..to_read].copy_from_slice(&self.buffer[..second]);
        }
        self.head = (self.head + to_read) & (capacity - 1);
        self.size -= to_read;
        to_read
    }

    #[inline(always)]
    pub(super) fn peek_from(&self, offset: usize, buf: &mut [u8]) -> usize {
        let to_read = buf.len().min(self.size.saturating_sub(offset));
        if to_read == 0 {
            return 0;
        }
        let capacity = self.buffer.len();
        let head = (self.head + offset) & (capacity - 1);
        let first = to_read.min(capacity - head);
        buf[..first].copy_from_slice(&self.buffer[head..head + first]);
        if first < to_read {
            buf[first..to_read].copy_from_slice(&self.buffer[..to_read - first]);
        }
        to_read
    }

    #[inline(always)]
    pub(super) fn discard(&mut self, len: usize) -> bool {
        if len > self.size {
            return false;
        }
        self.head = (self.head + len) & (self.buffer.len() - 1);
        self.size -= len;
        true
    }

    #[inline(always)]
    pub(super) fn len(&self) -> usize {
        self.size
    }

    #[inline(always)]
    pub(super) fn is_empty(&self) -> bool {
        self.size == 0
    }
}

#[cfg(all(test, feature = "stream_ring_buffer"))]
#[test]
fn stream_ring_buffer_roundtrip() {
    let mut ring = StreamRingBuffer::new();
    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let written = ring.write(&payload);
    assert_eq!(written, payload.len());
    let mut out = vec![0u8; payload.len()];
    let read = ring.read(&mut out);
    assert_eq!(read, payload.len());
    assert_eq!(out, payload);
}

#[cfg(all(test, feature = "stream_ring_buffer"))]
#[test]
fn stream_ring_buffer_peek_and_discard_across_wrap() {
    let mut ring = StreamRingBuffer::new();
    let fill = vec![0xA5; STREAM_RING_BUFFER_CAPACITY - 8];
    assert_eq!(ring.write(&fill), fill.len());
    assert!(ring.discard(fill.len() - 4));
    let tail = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    assert_eq!(ring.write(&tail), tail.len());
    let mut peeked = [0; 14];
    assert_eq!(ring.peek_from(2, &mut peeked), 14);
    assert_eq!(peeked, [0xA5, 0xA5, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    assert_eq!(ring.len(), 16, "peek must not consume");
    assert_eq!(ring.peek_from(usize::MAX, &mut peeked), 0);
    assert!(!ring.discard(17));
    assert_eq!(ring.len(), 16);
    assert!(ring.discard(2));
    let mut actual = [0; 14];
    assert_eq!(ring.read(&mut actual), actual.len());
    assert_eq!(actual, peeked);
    assert!(ring.is_empty());
}
