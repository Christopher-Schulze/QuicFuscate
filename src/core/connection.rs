// Portions derived from Quinn (https://github.com/quinn-rs/quinn)
// Original code licensed under MIT/Apache-2.0
// Modifications: Copyright (c) QuicFuscate Team, MIT License

// # Core Forked Connection Runtime
//
// This module provides the central `QuicFuscateConnection` struct for the
// forked QuicFuscate runtime. It orchestrates crypto, FEC, transport, and
// stealth ownership for the canonical connection lifecycle used by this fork.

mod h3_runtime;
mod maybenot;
mod private_packet_protection;
mod request_headers;
mod send;
#[cfg(test)]
mod tests;
mod types;

use crate::brain::{CombinedObserver, StealthBrain};
use crate::crypto::CryptoManager;
use crate::fec::wire::{self, SourceTag, WireFecReceiver, WirePacketMeta, WireProfile};
use crate::fec::{AdaptiveFec, FecConfig, FecPacket, FecTransportObserver};
use crate::optimize::{AlignedBox, MemoryPool, OptimizationManager, OptimizeConfig, PooledBlock};
use crate::stealth::{
    IcmpUnreachablePolicy, NormalizeResult, OsFingerprintProfile, PacketNormalizer, StealthConfig,
    StealthManager, StealthMode, StealthRuntimeOwner,
};
#[cfg(test)]
use qf_cpu::transport::{self as transport_accel, CongestionSample};
use std::sync::Arc;
// unused on current code path; keep import minimal
use crate::telemetry;
use log::{debug, info, warn};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use std::net::SocketAddr;
#[cfg(test)]
use types::MAX_H3_TUNNEL_PENDING_LEN;
pub use types::{ConnectionParams, MasqueRelayHandler, PendingMasqueFlow};
use types::{
    FecPeerSupport, H3TunnelFrameDecoder, Http3PollBindings, MasqueDispatchContext,
    MasqueFlowBinding, OutboundPacer, OutgoingFecPacket, H3_TUNNEL_FRAME_HEADER_LEN,
    H3_TUNNEL_FRAME_MAGIC, IPV6_MINIMUM_LINK_MTU, MAX_BOUND_MASQUE_FLOWS, MAX_INNER_IP_PACKET_LEN,
};

// Type aliases to simplify handler types
pub use qf_fec::ActiveFecPolicyChange;
pub use qf_transport_cc::ConnectionStats;
pub use qf_transport_types::{CapsuleHandler, DatagramHandler};
pub use qf_transport_types::{MasqueDownlinkQueue, MasqueDownlinkQueueReject};
pub use qf_transport_types::{MasqueFlowPurpose, MasqueUdpTarget};
pub use qf_transport_types::{MasqueRelayResponse, MasqueRelayResponseQueue};

/// Private packet-protection control messages are delivered on a dedicated callback so the
/// existing assignment and MASQUE control consumers remain independent.
pub type PrivatePacketProtectionHandler = Arc<std::sync::Mutex<Box<dyn FnMut(&[u8]) + Send>>>;

/// Represents a single QuicFuscate connection and manages its state.
pub struct QuicFuscateConnection {
    /// Monotonic clock shared by every protocol-facing child owner.
    clock: crate::time_source::ProtocolClock,
    /// Underlying QUIC transport connection handle.
    pub conn: Box<crate::transport::Connection>,
    /// Current peer address (may change on migration).
    pub peer_addr: SocketAddr,
    local_addr: SocketAddr,
    host_header: String,
    qkey_auth_token_hex: Option<qf_engine_types::QKeyToken>,
    /// Secret-free QKey transcript binding set only after the authenticated control gate passes.
    authenticated_qkey_transcript_hash: Option<[u8; 32]>,
    /// Client-selected generation echoed by the server assignment capsule.
    client_connection_generation: Option<u64>,
    circuit_id: Option<[u8; 16]>,
    circuit_hop_budget: Option<u8>,

    // Core Modules
    fec: AdaptiveFec,

    // Stealth & Optimization Modules
    stealth_manager: Arc<StealthManager>,
    optimization_manager: Arc<OptimizationManager>,
    tunnel_ingress_normalizer: PacketNormalizer,

    // State
    stats: ConnectionStats,
    packet_id_counter: u64,
    // Each queued packet retains the wire contract selected when it was encoded.
    // Mode transitions can occur before the queue drains, so framing cannot be
    // derived at dequeue time.
    outgoing_fec_packets: VecDeque<OutgoingFecPacket>,
    // Reused FEC emission scratch to avoid allocating a Vec for every packet on the send path.
    fec_send_scratch: Vec<FecPacket>,
    // Reused FEC recovery scratch to avoid allocating a Vec for every packet on the receive path.
    fec_receive_scratch: Vec<FecPacket>,
    // Reused delivery scratch for the borrowed-range receive path.
    fec_delivery_scratch: Vec<wire::WireDelivery>,
    fec_wire_receiver: WireFecReceiver,
    fec_tx_seed: Option<u64>,
    fec_rx_seed: Option<u64>,
    fec_tx_profile: Option<WireProfile>,
    fec_tx_epoch: u32,
    fec_tx_sequence: u64,
    fec_tx_active: bool,
    /// Whether the peer accepts in-QUIC FEC frames.
    fec_peer: FecPeerSupport,
    /// Short-header packets still worth copying before decryption; refilled by
    /// every in-QUIC FEC frame of the peer, zero on a link without FEC.
    fec_capture_budget: u32,
    fec_source_copies: u64,
    fec_wrapper_drops: u64,
    fec_epoch_rejects: u64,
    /// Encoder state the current epoch describes.
    fec_tx_generation: u64,
    fec_coding_failures: u64,
    h3_conn: Option<crate::transport::h3::Connection>,
    rejected_early_h3_streams: HashSet<u64>,
    /// Reusable pooled buffer for HTTP/3 body reads. The default pool block is 64 KiB.
    h3_body_buffer: Option<AlignedBox<[u8]>>,
    h3_tunnel_rx: HashMap<u64, H3TunnelFrameDecoder>,
    h3_tunnel_tx_frame: Vec<u8>,
    h3_peer_tunnel_stream_id: Option<u64>,
    h3_tunnel_response_started: HashSet<u64>,
    h3_tunnel_uplink_fallback_reported: bool,
    h3_tunnel_downlink_fallback_reported: bool,
    /// In-flight disguise migration (new_local, peer) awaiting path validation
    /// (TODO-1056). The runtime keeps the old socket as standby until the
    /// outcome settles.
    pending_disguise_migration: Option<(SocketAddr, SocketAddr)>,
    /// Settled disguise-migration outcome for the runtime loop (TODO-1056):
    /// `true` = validated, commit the new socket; `false` = failed, roll back.
    disguise_migration_outcome: Option<bool>,
    /// TODO-1061: Maybenot wire-defense runtime. `None` unless the operator
    /// pins a serialized machine on a stealth-family mode.
    maybenot: Option<maybenot::MaybenotRuntime>,
    last_telemetry: std::time::Instant,
    // Observer for transport telemetry -> FEC/ACK policy coupling.
    transport_observer: Arc<FecTransportObserver>,
    masque_cb: Option<CapsuleHandler>,
    masque_datagram_cb: Option<DatagramHandler>,
    // Persistent MASQUE uplink state shared with the 'static datagram sink so
    // the callback can be installed once instead of rebound per datagram.
    masque_datagram_auth_gate: Arc<std::sync::atomic::AtomicBool>,
    masque_logical_addr: Arc<arc_swap::ArcSwap<SocketAddr>>,
    masque_downlink_queue: Option<Arc<std::sync::Mutex<MasqueDownlinkQueue>>>,
    masque_downlink_retry: Option<Vec<u8>>,
    masque_control_cb: Option<CapsuleHandler>,
    masque_relay_cb: Option<MasqueRelayHandler>,
    private_packet_protection_cb: Option<PrivatePacketProtectionHandler>,
    private_packet_protection_runtime:
        Option<Arc<std::sync::Mutex<private_packet_protection::PrivatePacketProtectionRuntime>>>,
    private_packet_protection_mode: qf_crypto::PacketProtectionMode,
    private_packet_protection_family: Option<qf_crypto::PrivateAeadFamily>,
    /// Deployment-seeded private protocol wire layout (TODO-1014).
    /// Canonical unless provisioning installed a seed; never negotiated.
    private_protocol_shape: crate::qftls::PrivateProtocolShape,
    /// One-shot latch so the private upgrade is counted once per connection.
    private_upgrade_observed: bool,
    /// Start of the post-handshake wait for advanced-required prerequisites
    /// (QKey transcript binding plus the authenticated MASQUE control flow).
    /// Bounded by the shared private negotiation deadline so an unsupported or
    /// silent peer fails closed instead of idling on standard protection.
    private_required_pending_since: Option<std::time::Instant>,
    /// Why an advanced-required connection can never carry payload. Kept
    /// because the negotiation itself reports each cause only once.
    private_protection_failure: Option<String>,
    masque_relay_response_queue: Option<Arc<std::sync::Mutex<MasqueRelayResponseQueue>>>,
    /// Locally-initiated MASQUE CONNECT-UDP stream id (client side).
    masque_stream_id: Option<u64>,
    /// Purpose-bound local and peer MASQUE flows keyed by quarter stream id.
    masque_local_flows: HashMap<u64, MasqueFlowBinding>,
    masque_peer_flows: HashMap<u64, MasqueFlowBinding>,
    tls_ch_override_template: Option<String>,

    // Async Stealth Scheduler State
    /// Last time a bulk-only datagram entered `outgoing_fec_packets`;
    /// trains closer than `REORDER_BURST_WINDOW` share one reorder window.
    last_bulk_queued: std::cell::Cell<Option<std::time::Instant>>,
    /// TODO-1017: ChameleonFlow quiet phase. A reorder window may not
    /// arm before this instant; armed at the window edge with a fresh
    /// uniform draw. Without it every sustained train re-arms a window
    /// on the first tick after a drain, so nearly all bulk traffic pays
    /// the gather-stall cadence and the emitted rate falls below the
    /// offered rate - the difference drops in the kernel TUN queue
    /// (test-host: 21k/55k datagrams). The quiet phase keeps reordering
    /// occasional inside an otherwise FIFO stream.
    reorder_quiet_until: std::cell::Cell<Option<std::time::Instant>>,
    /// Gather-timer edge of the current bulk reorder window (TODO-1015/
    /// TODO-1016). The window is a timer, not a packet hold: the opener
    /// emits immediately as the train head, production stalls while it is
    /// open so the transport datagram queue gathers the backlog, and the
    /// edge arms a drain that emits the batch permuted in one burst.
    bulk_window_release: std::cell::Cell<Option<std::time::Instant>>,
    /// Gather-timer edge of the current stealth-deferral window
    /// (TODO-1016). A jitter draw arms the timer instead of holding the
    /// produced packet - produced-and-held packets would count in-flight
    /// from `conn.send` and read as spurious PTO loss. The packet rides
    /// out as the train head; the window's edge arms the budgeted drain
    /// that emits the backlog the window gathered.
    stealth_window_release: std::cell::Cell<Option<std::time::Instant>>,
    /// TODO-1016: set while the transport backlog accumulated during an
    /// open stealth window drains after the window edge. Produced packets
    /// skip their jitter draw and ride the expired edge so their in-flight
    /// clock starts at real emission time - holding produced packets would
    /// inflate QUIC's RTT/cwnd pacing with the hold duration. Cleared when
    /// the budgeted batch is emitted or the transport backlog empties;
    /// the next produced packet then draws a fresh window edge.
    burst_draining: std::cell::Cell<bool>,
    /// TODO-1016: packets the armed drain may still materialize, counted
    /// down per produced datagram. Armed at the window edge from the
    /// transport backlog (capped): under sustained load the backlog never
    /// reaches zero, so an unbounded drain would hold the pacer bypass
    /// open and flood the path - the budget closes each burst train after
    /// the gathered batch and hands cadence back to the window cycle.
    drain_budget: std::cell::Cell<usize>,
    /// TODO-1016 diagnostics: per-cause counts of `send()` polls that
    /// returned an empty result, used by the runtime stats line to tell
    /// armed-window yields, pacer yields, all-held pick misses, and
    /// transport Done drains apart without trace-level logging.
    pub(crate) send_yield_counts: [std::cell::Cell<u64>; 6],
    outbound_pacer: OutboundPacer,
    /// Linux UDP_GSO emission was rejected by this peer's route (EMSGSIZE);
    /// further sends to it skip run planning and go out per-packet. Path MTU
    /// is a property of the route, so the block lasts for the connection.
    #[cfg(target_os = "linux")]
    pub(crate) udp_gso_path_blocked: bool,
}

/// Source symbol of one short-header packet: both length prefixes, then the
/// packet without its connection ID, which the receiver knows and restores.
fn quic_source_symbol(
    pool: Arc<MemoryPool>,
    packet: &[u8],
    connection_id_len: usize,
) -> Option<(PooledBlock, usize)> {
    let first = packet.first()?;
    let protected = packet.get(1 + connection_id_len..)?;
    let source = 2 * wire::SOURCE_LENGTH_LEN;
    let quic_len = u16::try_from(1 + protected.len()).ok()?;
    let source_len = quic_len.checked_add(wire::SOURCE_LENGTH_LEN as u16)?;
    let symbol_len = source + usize::from(quic_len);
    let mut block = PooledBlock::new(pool);
    let symbol = block.get_mut(..symbol_len)?;
    symbol[..wire::SOURCE_LENGTH_LEN].copy_from_slice(&source_len.to_be_bytes());
    symbol[wire::SOURCE_LENGTH_LEN..source].copy_from_slice(&quic_len.to_be_bytes());
    symbol[source] = *first;
    symbol[source + 1..].copy_from_slice(protected);
    Some((block, symbol_len))
}

impl Drop for QuicFuscateConnection {
    fn drop(&mut self) {
        if let Some(buffer) = self.h3_body_buffer.take() {
            self.optimization_manager.free_block(buffer);
        }
    }
}

impl QuicFuscateConnection {
    /// `BufferTooShort` carries no site context and surfaces across the
    /// whole datapath, so each raise reports its caller location under debug.
    #[track_caller]
    fn buffer_too_short() -> crate::error::ConnectionError {
        log::debug!("BufferTooShort raised at {}", std::panic::Location::caller());
        crate::error::ConnectionError::BufferTooShort
    }

    /// Cap the packetization MTU after a nested carrier reported the packet
    /// too big; returns the confirmed MTU after the cap.
    pub fn apply_inner_mtu_ceiling(&mut self, ceiling: usize) -> usize {
        self.conn.apply_path_mtu_ceiling(ceiling)
    }

    /// Lift an earlier MTU cap when the carrier budget grew again; the
    /// transport re-discovers the ceiling through measured probes.
    pub fn relax_inner_mtu_ceiling(&mut self, ceiling: usize) {
        self.conn.relax_path_mtu_ceiling(ceiling);
    }

    /// Returns the clock shared by protocol-facing connection state.
    pub fn protocol_clock(&self) -> crate::time_source::ProtocolClock {
        self.clock.clone()
    }

    /// Record the secret-free QKey transcript binding only after the authenticated QKey gate has
    /// succeeded. This does not activate private packet protection by itself.
    pub fn set_authenticated_qkey_transcript_hash(&mut self, hash: [u8; 32]) {
        if hash.iter().any(|byte| *byte != 0) {
            self.authenticated_qkey_transcript_hash = Some(hash);
        }
    }

    /// Return the authenticated QKey transcript binding without exposing credential material.
    pub fn authenticated_qkey_transcript_hash(&self) -> Option<[u8; 32]> {
        self.authenticated_qkey_transcript_hash
    }

    /// Configure the authenticated private packet-protection policy for this connection.
    /// No negotiation is started until TLS, QKey authentication, and the accepted MASQUE flow
    /// are all present.
    ///
    /// Flipping to `standard` mid-flight is the emergency standards-only rollback
    /// (TODO-885): a still-pending negotiation is retired so the payload gate opens,
    /// the negotiation deadline can no longer fire, and no further control capsules
    /// leave. An already-installed private owner stays; rolling back across
    /// activation requires a fresh connection by design.
    pub fn set_private_packet_protection_policy(
        &mut self,
        mode: qf_crypto::PacketProtectionMode,
        family: Option<qf_crypto::PrivateAeadFamily>,
    ) {
        self.private_packet_protection_mode = mode;
        self.private_packet_protection_family = family;
        if mode == qf_crypto::PacketProtectionMode::Standard {
            self.private_required_pending_since = None;
            self.private_protection_failure = None;
            if let Some(runtime) = self.private_packet_protection_runtime.as_ref() {
                let mut runtime = runtime.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                if !runtime.owner_activation_attempted() {
                    runtime.rollback_to_standard();
                }
            }
        }
    }

    /// Install the deployment-seeded private protocol wire layout.
    ///
    /// The shape derives from a seed provisioned with the deployment's
    /// credential material; it is never negotiated on the wire. Canonical
    /// when no seed was provisioned. A peer holding a different seed
    /// fails closed at the message authenticator.
    pub fn set_private_protocol_shape(&mut self, shape: crate::qftls::PrivateProtocolShape) {
        self.private_protocol_shape = shape;
    }

    /// Commit the client-side QKey transcript binding after the server's authenticated
    /// assignment/control response has been accepted.
    pub fn mark_qkey_authenticated_from_token(&mut self) -> bool {
        let Some(hash) = self
            .qkey_auth_token_hex
            .as_ref()
            .and_then(qf_engine_types::QKeyToken::authenticated_transcript_hash)
        else {
            return false;
        };
        self.set_authenticated_qkey_transcript_hash(hash);
        true
    }

    #[cfg(test)]
    fn env_optional_trimmed(name: &str) -> Option<String> {
        std::env::var(name).ok().and_then(|value| {
            let trimmed = value.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
    }

    /// Creates a new client connection.
    #[allow(clippy::too_many_arguments)]
    pub fn new_client(
        server_name: &str,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        config: crate::transport::Config,
        stealth_config: StealthConfig,
        fec_config: FecConfig,
        opt_cfg: OptimizeConfig,
        qkey_auth_token_hex: Option<qf_engine_types::QKeyToken>,
        qkey_initial_token: Option<Vec<u8>>,
        use_utls: bool,
    ) -> Result<Self, crate::error::ConnectionError> {
        Self::new_client_with_runtime(
            server_name,
            local_addr,
            remote_addr,
            config,
            stealth_config,
            fec_config,
            opt_cfg,
            qkey_auth_token_hex,
            qkey_initial_token,
            use_utls,
            None,
            None,
        )
    }

    /// Creates a new client connection attached to a runtime-owned stealth service.
    #[allow(clippy::too_many_arguments)]
    pub fn new_client_with_runtime(
        server_name: &str,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        config: crate::transport::Config,
        stealth_config: StealthConfig,
        fec_config: FecConfig,
        opt_cfg: OptimizeConfig,
        qkey_auth_token_hex: Option<qf_engine_types::QKeyToken>,
        qkey_initial_token: Option<Vec<u8>>,
        use_utls: bool,
        runtime_owner: Option<Arc<StealthRuntimeOwner>>,
        http_authority: Option<&str>,
    ) -> Result<Self, crate::error::ConnectionError> {
        Self::new_client_with_runtime_and_clock(
            server_name,
            local_addr,
            remote_addr,
            config,
            stealth_config,
            fec_config,
            opt_cfg,
            qkey_auth_token_hex,
            qkey_initial_token,
            use_utls,
            runtime_owner,
            http_authority,
            crate::time_source::ProtocolClock::default(),
        )
    }

    /// Creates a new client connection with an explicit protocol clock.
    #[allow(clippy::too_many_arguments)]
    pub fn new_client_with_runtime_and_clock(
        server_name: &str,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        mut config: crate::transport::Config,
        stealth_config: StealthConfig,
        fec_config: FecConfig,
        opt_cfg: OptimizeConfig,
        qkey_auth_token_hex: Option<qf_engine_types::QKeyToken>,
        qkey_initial_token: Option<Vec<u8>>,
        use_utls: bool,
        runtime_owner: Option<Arc<StealthRuntimeOwner>>,
        http_authority: Option<&str>,
        clock: crate::time_source::ProtocolClock,
    ) -> Result<Self, crate::error::ConnectionError> {
        let crypto_manager = Arc::new(CryptoManager::new());
        let optimization_manager = Arc::new(OptimizationManager::from_cfg(opt_cfg));
        let stealth_manager = Arc::new(StealthManager::new_with_runtime_owner_and_clock(
            stealth_config,
            optimization_manager.clone(),
            crypto_manager.clone(),
            runtime_owner,
            clock.clone(),
        ));

        if use_utls {
            stealth_manager.apply_utls_profile(&mut config);
        } else {
            stealth_manager.apply_stealth_transport_knobs(&mut config);
        }

        // Each client connection should use a fresh, unpredictable SCID to avoid linkability.
        let mut scid_bytes = [0u8; crate::transport::MAX_CONN_ID_LEN];
        crate::transport::rand::rand_bytes(&mut scid_bytes);
        let scid = crate::transport::ConnectionId::from_ref(&scid_bytes);

        // TODO-1048: the SNI always equals the hop's certificate name; the
        // removed domain-fronting path no longer substitutes a fronted alias.
        let sni = server_name.to_string();
        let host_header =
            http_authority.map(|authority| authority.to_owned()).unwrap_or_else(|| sni.clone());

        // When a QKey is provided, embed its 12-char hex ID as the QUIC Initial packet
        // token so the server can look up the QKey record during connection acceptance.
        if let Some(token_bytes) = qkey_initial_token {
            config.set_initial_token(Some(token_bytes));
        }

        let mut conn = crate::transport::packet::connect_with_clock(
            Some(&sni),
            scid.as_ref(),
            local_addr,
            remote_addr,
            &mut config,
            clock.clone(),
        )?;

        // TODO-1052: one shared wire budget for repairs, padding, and cover.
        // Modes without stealth padding install no ledger at all.
        conn.set_wire_ledger(stealth_manager.build_wire_ledger(clock.now()));

        Self::new(ConnectionParams {
            clock,
            conn: Box::new(conn),
            local_addr,
            peer_addr: remote_addr,
            host_header,
            sni_host: Some(sni),
            qkey_auth_token_hex,
            stealth_manager,
            optimization_manager,
            fec_config,
            tunnel_ingress_normalizer: PacketNormalizer::new(OsFingerprintProfile::Disabled),
            private_packet_protection_mode: qf_crypto::PacketProtectionMode::Standard,
            private_packet_protection_family: None,
            private_protocol_shape: crate::qftls::PrivateProtocolShape::canonical(),
        })
    }

    /// Creates a new server-side connection accepted from a remote client.
    #[allow(clippy::too_many_arguments)]
    pub fn new_server(
        scid: &crate::transport::ConnectionId,
        initial_key_dcid: Option<&crate::transport::ConnectionId>,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        config: &mut crate::transport::Config,
        stealth_config: StealthConfig,
        fec_config: FecConfig,
        opt_cfg: OptimizeConfig,
    ) -> Result<Self, crate::error::ConnectionError> {
        Self::new_server_with_runtime(
            scid,
            initial_key_dcid,
            local_addr,
            remote_addr,
            config,
            stealth_config,
            fec_config,
            opt_cfg,
            None,
        )
    }

    /// Creates a new server-side connection attached to a runtime-owned stealth service.
    #[allow(clippy::too_many_arguments)]
    pub fn new_server_with_runtime(
        scid: &crate::transport::ConnectionId,
        initial_key_dcid: Option<&crate::transport::ConnectionId>,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        config: &mut crate::transport::Config,
        stealth_config: StealthConfig,
        fec_config: FecConfig,
        opt_cfg: OptimizeConfig,
        runtime_owner: Option<Arc<StealthRuntimeOwner>>,
    ) -> Result<Self, crate::error::ConnectionError> {
        Self::new_server_with_runtime_and_clock(
            scid,
            initial_key_dcid,
            local_addr,
            remote_addr,
            config,
            stealth_config,
            fec_config,
            opt_cfg,
            runtime_owner,
            crate::time_source::ProtocolClock::default(),
        )
    }

    /// Creates a new server-side connection with an explicit protocol clock.
    #[allow(clippy::too_many_arguments)]
    pub fn new_server_with_runtime_and_clock(
        scid: &crate::transport::ConnectionId,
        initial_key_dcid: Option<&crate::transport::ConnectionId>,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        config: &mut crate::transport::Config,
        stealth_config: StealthConfig,
        fec_config: FecConfig,
        opt_cfg: OptimizeConfig,
        runtime_owner: Option<Arc<StealthRuntimeOwner>>,
        clock: crate::time_source::ProtocolClock,
    ) -> Result<Self, crate::error::ConnectionError> {
        Self::new_server_with_runtime_and_clock_and_original(
            scid,
            initial_key_dcid,
            None,
            None,
            local_addr,
            remote_addr,
            config,
            stealth_config,
            fec_config,
            opt_cfg,
            runtime_owner,
            clock,
        )
    }

    /// Creates a server-side connection while retaining the original client DCID separately from
    /// the Retry-selected Initial key-derivation DCID.
    #[allow(clippy::too_many_arguments)]
    pub fn new_server_with_runtime_and_clock_and_original(
        scid: &crate::transport::ConnectionId,
        initial_key_dcid: Option<&crate::transport::ConnectionId>,
        original_dcid: Option<&crate::transport::ConnectionId>,
        retry_source_cid: Option<&crate::transport::ConnectionId>,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        config: &mut crate::transport::Config,
        stealth_config: StealthConfig,
        fec_config: FecConfig,
        opt_cfg: OptimizeConfig,
        runtime_owner: Option<Arc<StealthRuntimeOwner>>,
        clock: crate::time_source::ProtocolClock,
    ) -> Result<Self, crate::error::ConnectionError> {
        if initial_key_dcid.is_none_or(crate::transport::ConnectionId::is_empty) {
            return Err(crate::error::ConnectionError::TlsError(
                "server Initial destination connection ID is unavailable".to_string(),
            ));
        }
        if original_dcid.is_some_and(crate::transport::ConnectionId::is_empty) {
            return Err(crate::error::ConnectionError::TlsError(
                "server original destination connection ID is unavailable".to_string(),
            ));
        }
        if retry_source_cid.is_some()
            && (retry_source_cid.is_some_and(crate::transport::ConnectionId::is_empty)
                || original_dcid.is_none()
                || retry_source_cid != initial_key_dcid)
        {
            return Err(crate::error::ConnectionError::TlsError(
                "validated Retry connection ID history is incomplete".to_string(),
            ));
        }
        let tunnel_ingress_profile = if !stealth_config.enable_network_fingerprint_normalization
            || matches!(stealth_config.mode, StealthMode::Off)
        {
            OsFingerprintProfile::Disabled
        } else {
            OsFingerprintProfile::from_stealth_os(stealth_config.initial_os)
        };
        let icmp_unreachable_policy = if stealth_config.suppress_icmp_unreachable {
            IcmpUnreachablePolicy::SuppressNonPmtud
        } else {
            IcmpUnreachablePolicy::Preserve
        };
        let crypto_manager = Arc::new(CryptoManager::new());
        let optimization_manager = Arc::new(OptimizationManager::from_cfg(opt_cfg));
        let stealth_manager = Arc::new(StealthManager::new_with_runtime_owner_and_clock(
            stealth_config,
            optimization_manager.clone(),
            crypto_manager.clone(),
            runtime_owner,
            clock.clone(),
        ));

        let mut conn = crate::transport::packet::accept_with_clock_and_original(
            scid.as_ref(),
            initial_key_dcid.as_ref().map(|id| id.as_ref()),
            original_dcid.as_ref().map(|id| id.as_ref()),
            local_addr,
            remote_addr,
            config,
            clock.clone(),
        )?;

        if let Some(retry_source_cid) = retry_source_cid {
            conn.set_retry_source_cid(*retry_source_cid);
        }

        // TODO-1052: the server side of a stealth connection shares the
        // same wire budget discipline - its repairs, padding, and cover
        // bytes come out of one account as well.
        conn.set_wire_ledger(stealth_manager.build_wire_ledger(clock.now()));

        Self::new(ConnectionParams {
            clock,
            conn: Box::new(conn),
            local_addr,
            peer_addr: remote_addr,
            host_header: String::new(),
            sni_host: None,
            qkey_auth_token_hex: None,
            stealth_manager,
            optimization_manager,
            fec_config,
            tunnel_ingress_normalizer: PacketNormalizer::with_icmp_unreachable_policy(
                tunnel_ingress_profile,
                icmp_unreachable_policy,
            ),
            private_packet_protection_mode: qf_crypto::PacketProtectionMode::Standard,
            private_packet_protection_family: None,
            private_protocol_shape: crate::qftls::PrivateProtocolShape::canonical(),
        })
    }

    fn new(params: ConnectionParams) -> Result<Self, crate::error::ConnectionError> {
        let clock = params.clock.clone();
        let environment = params.stealth_manager.environment_snapshot();
        let obs = FecTransportObserver::new_with_snapshot(&environment);
        let fec_mem_pool = params.optimization_manager.memory_pool().clone();
        let h3_body_buffer = params.optimization_manager.alloc_block();
        let mut s = Self {
            clock: clock.clone(),
            conn: params.conn,
            peer_addr: params.peer_addr,
            local_addr: params.local_addr,
            host_header: params.host_header,
            qkey_auth_token_hex: params.qkey_auth_token_hex,
            authenticated_qkey_transcript_hash: None,
            client_connection_generation: None,
            circuit_id: None,
            circuit_hop_budget: None,
            fec: qf_fec::AdaptiveFec::new_with_snapshot_and_pool(
                params.fec_config,
                &environment,
                crate::optimize::global_pool(),
            ),
            stealth_manager: params.stealth_manager.clone(),
            optimization_manager: params.optimization_manager,
            tunnel_ingress_normalizer: params.tunnel_ingress_normalizer,
            stats: ConnectionStats::default(),
            packet_id_counter: 0,
            outgoing_fec_packets: VecDeque::new(),
            fec_send_scratch: Vec::with_capacity(1),
            fec_receive_scratch: Vec::with_capacity(1),
            fec_delivery_scratch: Vec::with_capacity(1),
            fec_wire_receiver: WireFecReceiver::new(fec_mem_pool),
            fec_tx_seed: None,
            fec_rx_seed: None,
            fec_tx_profile: None,
            fec_tx_epoch: 0,
            fec_tx_sequence: 0,
            fec_tx_active: false,
            fec_peer: FecPeerSupport::Unknown,
            fec_capture_budget: 0,
            fec_source_copies: 0,
            fec_wrapper_drops: 0,
            fec_epoch_rejects: 0,
            fec_tx_generation: 0,
            fec_coding_failures: 0,
            h3_conn: None,
            rejected_early_h3_streams: HashSet::new(),
            h3_body_buffer: Some(h3_body_buffer),
            h3_tunnel_rx: HashMap::new(),
            h3_tunnel_tx_frame: Vec::new(),
            h3_peer_tunnel_stream_id: None,
            h3_tunnel_response_started: HashSet::new(),
            h3_tunnel_uplink_fallback_reported: false,
            h3_tunnel_downlink_fallback_reported: false,
            pending_disguise_migration: None,
            disguise_migration_outcome: None,
            maybenot: params.stealth_manager.maybenot_machine().and_then(|serialized| {
                maybenot::MaybenotRuntime::new(serialized, clock.now())
                    .map_err(|error| {
                        log::warn!("maybenot adapter disabled: {error}");
                    })
                    .ok()
            }),
            last_telemetry: clock.now(),
            transport_observer: obs.clone(),
            masque_cb: None,
            masque_datagram_cb: None,
            masque_datagram_auth_gate: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            masque_logical_addr: Arc::new(arc_swap::ArcSwap::from_pointee(SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                0,
            ))),
            masque_downlink_queue: None,
            masque_downlink_retry: None,
            masque_control_cb: None,
            masque_relay_cb: None,
            private_packet_protection_cb: None,
            private_packet_protection_runtime: None,
            private_packet_protection_mode: params.private_packet_protection_mode,
            private_packet_protection_family: params.private_packet_protection_family,
            private_protocol_shape: params.private_protocol_shape,
            private_upgrade_observed: false,
            private_required_pending_since: None,
            private_protection_failure: None,
            masque_relay_response_queue: None,
            masque_stream_id: None,
            masque_local_flows: HashMap::new(),
            masque_peer_flows: HashMap::new(),
            tls_ch_override_template: environment.first(["QUICFUSCATE_TLS_CH_OVERRIDE_TEMPLATE"]),

            last_bulk_queued: std::cell::Cell::new(None),
            reorder_quiet_until: std::cell::Cell::new(None),
            bulk_window_release: std::cell::Cell::new(None),
            stealth_window_release: std::cell::Cell::new(None),
            burst_draining: std::cell::Cell::new(false),
            drain_budget: std::cell::Cell::new(0),
            send_yield_counts: std::array::from_fn(|_| std::cell::Cell::new(0)),
            outbound_pacer: OutboundPacer::default(),
            #[cfg(target_os = "linux")]
            udp_gso_path_blocked: false,
        };
        s.fec.enable_simd_acceleration();
        s.conn.set_brain_runtime_permissions(s.stealth_manager.brain_runtime_permissions());
        // Attach observers to transport for live telemetry callbacks
        // Combine FEC observer with StealthBrain when enabled (default on, disable via QUICFUSCATE_BRAIN=0|false)
        let obs_dyn: Arc<dyn crate::transport::TransportObserver> = obs.clone();
        let brain_enabled = environment.flag("QUICFUSCATE_BRAIN", true);
        if brain_enabled {
            let brain = StealthBrain::new_with_level_hints(
                crate::brain::StealthBrainConfig::from_env_with_snapshot(&environment),
                s.stealth_manager.intelligent_level_hints(),
            );
            obs.attach_brain_hints(brain.fec_hints());
            let brain_dyn: Arc<dyn crate::transport::TransportObserver> = brain.clone();
            let combined = CombinedObserver::new(vec![obs_dyn.clone(), brain_dyn]);
            let combined_dyn: Arc<dyn crate::transport::TransportObserver> = combined.clone();
            s.conn.set_observer(Some(combined_dyn));
        } else {
            s.conn.set_observer(Some(obs_dyn));
        }

        // Enable and configure RealTLS (always on, including Performance mode)
        // Map stealth fingerprint to TLS profile and apply the connection SNI
        s.conn.set_environment_snapshot(environment.clone());
        s.conn.enable_tls("unified")?;
        let tls_prof = s.stealth_manager.runtime_tls_profile(params.sni_host.as_deref());
        let sni_str = tls_prof.sni.as_deref().unwrap_or(s.host_header.as_str());
        s.conn.configure_tls(&tls_prof, sni_str)?;

        Ok(s)
    }

    fn ensure_masque_tunnel(&mut self) -> Result<Option<u64>, crate::transport::h3::Error> {
        self.ensure_masque_tunnel_with_requirement(false)
    }

    fn ensure_masque_tunnel_with_requirement(
        &mut self,
        required: bool,
    ) -> Result<Option<u64>, crate::transport::h3::Error> {
        // When TUN bridging is active (a MASQUE datagram sink is installed),
        // always use MASQUE CONNECT-IP as the tunnel transport regardless of
        // the stealth escalation state. Without this, TUN traffic would fall
        // back to H3 DATA frames (Option B) and the downlink MASQUE path would
        // be inconsistent with the uplink.
        let tun_bridging = self.masque_datagram_cb.is_some();
        if !required && !self.stealth_manager.masque_preferred_runtime() && !tun_bridging {
            return Ok(None);
        }

        if let Some(sid) = self.masque_stream_id {
            return Ok(Some(sid));
        }

        // For TUN bridging, fall back to the connection's host header as the
        // MASQUE proxy authority when the stealth manager has no explicit
        // MASQUE proxy / cover-target config. The proxy authority is just
        // the H3 :authority header - the server validates it against itself.
        let proxy = self
            .stealth_manager
            .masque_proxy()
            .unwrap_or_else(|| format!("{}:443", self.host_header));

        let mut extra_headers = self.build_masque_request_headers();
        // TODO-1055: the MASQUE CONNECT request is the outer hop - the only
        // place a middlebox could attribute HTTP/3. Persona headers ride it
        // when masquerade is enabled; their encoded delta is cover traffic
        // paid from the shared wire budget. Inner tunnel streams stay bare.
        if let Some(persona) =
            self.stealth_manager.get_http3_header_list(&proxy, "/.well-known/masque/ip/")
        {
            let delta = Self::h3_header_list_bytes(&persona);
            if self.conn.try_spend_wire_cover(delta) {
                extra_headers.extend(persona.into_iter().filter(|h| !h.name().starts_with(b":")));
            }
        }
        let Some(ref mut h3) = self.h3_conn else {
            return Ok(None);
        };

        let sid = h3.connect_ip_with_headers(&mut self.conn, &proxy, &extra_headers)?;
        info!("MASQUE CONNECT-IP opened (proxy={}, sid={})", proxy, sid);
        crate::telemetry::MASQUE_ACTIVE.store(1, std::sync::atomic::Ordering::Relaxed);

        match h3.enable_masque_datagram(&mut self.conn, sid) {
            Ok(flow_id) => {
                self.masque_local_flows.insert(
                    flow_id,
                    MasqueFlowBinding {
                        stream_id: sid,
                        target: None,
                        purpose: MasqueFlowPurpose::TunIp,
                        generation: self.client_connection_generation,
                        circuit_id: self.circuit_id,
                        hop_budget: self.circuit_hop_budget,
                        accepted: true,
                        control_sent: false,
                    },
                );
                debug!("MASQUE DATAGRAM enabled (flow-id={flow_id}, ctx=0)");
            }
            Err(e) => {
                warn!("MASQUE DATAGRAM enable failed: {:?}", e);
            }
        }

        self.masque_stream_id = Some(sid);
        Ok(Some(sid))
    }

    fn sync_intelligent_runtime_controls(&self, intelligent_level: u32) {
        self.stealth_manager.sync_intelligent_runtime_controls(intelligent_level);
    }

    fn sync_poll_intelligent_runtime_controls(&self, intelligent_level: u32) {
        self.sync_intelligent_runtime_controls(intelligent_level);
    }

    fn ensure_masque_tunnel_for_send(
        &mut self,
    ) -> Result<Option<u64>, crate::transport::h3::Error> {
        match self.ensure_masque_tunnel() {
            Ok(sid) => Ok(sid),
            Err(e) => {
                crate::telemetry::MASQUE_ACTIVE.store(0, std::sync::atomic::Ordering::Relaxed);
                Err(e)
            }
        }
    }

    /// Starts the locally initiated CONNECT-UDP flow without sending tunnel data.
    pub fn begin_masque_tunnel(&mut self) -> Result<u64, crate::error::ConnectionError> {
        self.ensure_http3_initialized()?;
        self.ensure_masque_tunnel_for_send()?.ok_or_else(|| "MASQUE tunnel unavailable".into())
    }

    /// Starts the canonical MASQUE flow required for authenticated control exchange.
    pub fn begin_masque_control_tunnel(&mut self) -> Result<u64, crate::error::ConnectionError> {
        self.ensure_http3_initialized()?;
        self.ensure_masque_tunnel_with_requirement(true)?.ok_or_else(|| {
            crate::error::ConnectionError::Transport(
                "MASQUE control tunnel unavailable".to_string(),
            )
        })
    }

    /// Returns true only after the peer acknowledged CONNECT-UDP with a 2xx response.
    pub fn masque_tunnel_established(&self) -> bool {
        let Some(stream_id) = self.masque_stream_id else {
            return false;
        };
        self.h3_conn.as_ref().is_some_and(|h3| h3.masque_established(stream_id))
    }

    pub fn masque_stream_established(&self, stream_id: u64) -> bool {
        self.h3_conn.as_ref().is_some_and(|h3| h3.masque_established(stream_id))
    }

    /// Accepts the recorded peer CONNECT-UDP flow after application authentication.
    pub fn accept_peer_masque_tunnel(&mut self) -> Result<bool, crate::error::ConnectionError> {
        let Some(stream_id) = self
            .masque_peer_flows
            .values()
            .find(|flow| flow.purpose == MasqueFlowPurpose::TunIp)
            .map(|flow| flow.stream_id)
        else {
            return Ok(false);
        };
        self.accept_peer_masque_flow(stream_id)
    }

    fn prepare_http3_poll_iteration(&self) {
        let intelligent_level = self.stealth_manager.intelligent_runtime_level();
        self.sync_poll_intelligent_runtime_controls(intelligent_level);
    }

    /// Processes an incoming raw buffer, parsing it into an FEC packet and handling recovery.
    /// This now avoids any serialization overhead.
    pub fn recv(&mut self, data: &[u8]) -> Result<usize, crate::error::ConnectionError> {
        self.recv_on_path(data, self.peer_addr, self.local_addr)
    }

    /// Mutable-buffer receive: framed systematic payloads are delivered by
    /// slicing `data` in place (zero-copy - `conn.recv` decrypts in place), and
    /// non-framed datagrams skip the pool-block copy entirely. Callers holding
    /// a mutable receive buffer should prefer this over [`Self::recv`].
    pub fn recv_mut(&mut self, data: &mut [u8]) -> Result<usize, crate::error::ConnectionError> {
        self.recv_on_path_mut(data, self.peer_addr, self.local_addr)
    }

    /// Processes an incoming raw datagram on its observed network path.
    pub fn recv_on_path(
        &mut self,
        data: &[u8],
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<usize, crate::error::ConnectionError> {
        // Framed wire datagrams only need a slice read - skip the pool block
        // checkout + copy + free round-trip entirely for the common FEC path.
        if wire::is_framed(data) {
            if self.reject_cleartext_fec_wrapper() {
                return Ok(data.len());
            }
            // TODO-1006: a repair-ACK report is sender feedback, not a
            // coded packet - consume it before the decoder sees it.
            if wire::is_repair_ack(data) {
                self.consume_repair_ack(data);
                return Ok(data.len());
            }
            let mut recovered_packets = std::mem::take(&mut self.fec_receive_scratch);
            let receive_report = match self.framed_wire_report(data, &mut recovered_packets) {
                Ok(report) => report,
                Err(()) => {
                    self.fec_receive_scratch = recovered_packets;
                    return Ok(data.len());
                }
            };
            return self.finish_wire_receive(
                receive_report,
                recovered_packets,
                data.len(),
                from,
                to,
            );
        }

        let mut block = self.optimization_manager.alloc_block();
        if data.len() > block.len() {
            // Avoid silent truncation; return a clear error and recycle the block.
            self.optimization_manager.free_block(block);
            return Err(Self::buffer_too_short());
        }
        let copy_len = data.len();
        block[..copy_len].copy_from_slice(&data[..copy_len]);
        self.recv_pooled_block_on_path(block, copy_len, from, to)
    }

    /// Mutable-buffer variant of [`Self::recv_on_path`]: framed systematic
    /// payloads are delivered by slicing `data` in place (zero-copy), and raw
    /// datagrams reach `conn.recv` without the pool-block copy.
    pub fn recv_on_path_mut(
        &mut self,
        data: &mut [u8],
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<usize, crate::error::ConnectionError> {
        let len = data.len();
        if wire::is_framed(data) {
            if self.reject_cleartext_fec_wrapper() {
                return Ok(len);
            }
            if wire::is_repair_ack(data) {
                self.consume_repair_ack(data);
                return Ok(len);
            }
            let mut deliveries = std::mem::take(&mut self.fec_delivery_scratch);
            let receive_report = match self.framed_wire_report_borrowed(data, &mut deliveries) {
                Ok(report) => report,
                Err(()) => {
                    self.fec_delivery_scratch = deliveries;
                    return Ok(len);
                }
            };
            return self.finish_wire_receive_borrowed(
                receive_report,
                deliveries,
                data,
                len,
                from,
                to,
            );
        }

        self.deliver_raw_packet(data, from, to)?;
        self.conn
            .do_tls_handshake(self.tls_ch_override_template.as_deref())
            .map_err(|e| crate::error::ConnectionError::Transport(e.to_string()))?;
        Ok(len)
    }

    /// TODO-1006 repair-ACK consumer (sender side): the peer reports which
    /// wire sources its FEC decoder recovered - exactly the slice of wire
    /// loss our loss detector never saw because recovered QUIC packets get
    /// ACKed normally (RFC 9265 masking). Each reported entry feeds
    /// congestion control as a real loss event and the FEC callback
    /// counters so the adaptive controller's sender-side estimate tracks
    /// wire truth instead of only post-recovery declared loss. Reports
    /// stamped with a stale epoch are dropped: a profile rotation already
    /// reset the sequence space they refer to. Malformed reports are
    /// logged and ignored - feedback never tears down the connection.
    fn consume_repair_ack(&mut self, data: &[u8]) {
        let report = match wire::parse_repair_ack(data) {
            Ok(report) => report,
            Err(error) => {
                debug!("dropping malformed FEC repair-ack datagram: {error}");
                return;
            }
        };
        if self.fec_tx_profile.map(|profile| profile.epoch) != Some(report.epoch) {
            crate::telemetry::FEC_REPAIR_ACK_STALE.inc();
            return;
        }
        let now = self.clock.now();
        let mut count = 0u64;
        for entry in report.entries() {
            self.conn.record_fec_wire_loss(entry.payload_len as usize, now);
            count += 1;
        }
        crate::telemetry::FEC_REPAIR_ACK_ENTRIES_RECEIVED.inc_by(count);
    }

    /// Parse a framed wire datagram through the FEC receiver. Returns `Err(())`
    /// for malformed/unsupported datagrams (caller treats them as consumed).
    fn framed_wire_report(
        &mut self,
        data: &[u8],
        recovered_packets: &mut Vec<FecPacket>,
    ) -> Result<wire::WireReceiveReport, ()> {
        self.install_fec_receive_seed();
        let result = if self.fec.control_policy() == crate::fec::FecControlPolicy::Off {
            self.fec_wire_receiver.receive_source_only(data, recovered_packets)
        } else {
            self.fec_wire_receiver.receive(data, recovered_packets)
        };
        self.count_fec_admission(result)
    }

    fn install_fec_receive_seed(&mut self) {
        if self.fec_rx_seed.is_none() {
            if let Some(seed) = self.conn.fec_receive_fountain_seed() {
                self.fec_wire_receiver.set_fountain_seed(seed);
                self.fec_rx_seed = Some(seed);
            }
        }
    }

    /// Count one admission outcome. Rejected symbols are consumed here, so FEC
    /// bytes never reach the probe fallback.
    fn count_fec_admission(
        &mut self,
        result: Result<wire::WireReceiveReport, wire::WireError>,
    ) -> Result<wire::WireReceiveReport, ()> {
        match result {
            Ok(report) => {
                match report.admission {
                    wire::WireAdmission::Accepted => {}
                    wire::WireAdmission::Duplicate => telemetry::FEC_SYMBOL_DUPLICATES.inc(),
                    wire::WireAdmission::Stale => {
                        self.fec_epoch_rejects = self.fec_epoch_rejects.saturating_add(1);
                        telemetry::FEC_SYMBOL_EPOCH_REJECTS.inc();
                    }
                }
                Ok(report)
            }
            Err(error) => {
                if error == wire::WireError::ResourceExhausted {
                    telemetry::FEC_SYMBOL_RESOURCE_LIMITED.inc();
                } else {
                    telemetry::FEC_SYMBOL_INVALID.inc();
                }
                debug!("dropping FEC symbol: {error}");
                Err(())
            }
        }
    }

    /// Borrowed-range variant of [`Self::framed_wire_report`]: systematic
    /// payloads are emitted as ranges into `data` rather than pooled copies.
    fn framed_wire_report_borrowed(
        &mut self,
        data: &[u8],
        deliveries: &mut Vec<wire::WireDelivery>,
    ) -> Result<wire::WireReceiveReport, ()> {
        self.install_fec_receive_seed();
        let result = if self.fec.control_policy() == crate::fec::FecControlPolicy::Off {
            self.fec_wire_receiver.receive_source_only_borrowed(data, deliveries)
        } else {
            self.fec_wire_receiver.receive_borrowed(data, deliveries)
        };
        self.count_fec_admission(result)
    }

    /// Processes an incoming packet that already resides in a pooled block.
    pub fn recv_pooled_block(
        &mut self,
        block: AlignedBox<[u8]>,
        len: usize,
    ) -> Result<usize, crate::error::ConnectionError> {
        self.recv_pooled_block_on_path(block, len, self.peer_addr, self.local_addr)
    }

    /// Processes a pooled incoming datagram on its observed network path.
    /// Borrowed deliveries slice the block in place; the block is recycled only
    /// after every delivery has been consumed.
    pub fn recv_pooled_block_on_path(
        &mut self,
        mut block: AlignedBox<[u8]>,
        len: usize,
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<usize, crate::error::ConnectionError> {
        if len > block.len() {
            self.optimization_manager.free_block(block);
            return Err(Self::buffer_too_short());
        }

        if wire::is_framed(&block[..len]) {
            if self.reject_cleartext_fec_wrapper() {
                self.optimization_manager.free_block(block);
                return Ok(len);
            }
            if wire::is_repair_ack(&block[..len]) {
                self.consume_repair_ack(&block[..len]);
                self.optimization_manager.free_block(block);
                return Ok(len);
            }
            let mut deliveries = std::mem::take(&mut self.fec_delivery_scratch);
            let receive_report =
                match self.framed_wire_report_borrowed(&block[..len], &mut deliveries) {
                    Ok(report) => report,
                    Err(()) => {
                        self.fec_delivery_scratch = deliveries;
                        self.optimization_manager.free_block(block);
                        return Ok(len);
                    }
                };
            let result = self.finish_wire_receive_borrowed(
                receive_report,
                deliveries,
                &mut block[..len],
                len,
                from,
                to,
            );
            self.optimization_manager.free_block(block);
            return result;
        }

        // Raw datagram: decrypt in place inside the pooled block - no
        // FecPacket wrap, no second buffer.
        let result = self.deliver_raw_packet(&mut block[..len], from, to);
        self.optimization_manager.free_block(block);
        result?;

        self.conn
            .do_tls_handshake(self.tls_ch_override_template.as_deref())
            .map_err(|e| crate::error::ConnectionError::Transport(e.to_string()))?;
        Ok(len)
    }

    /// How many packets without in-QUIC FEC data end the capture of sources.
    const FEC_CAPTURE_PACKETS: u32 = 256;

    /// Open one unwrapped QUIC datagram and feed its FEC content to the decoder.
    fn deliver_raw_packet(
        &mut self,
        data: &mut [u8],
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<(), crate::error::ConnectionError> {
        let captured = self.capture_fec_source(data);
        self.deliver_wire_payload(data, from, to, true)?;
        let tag = self.conn.take_received_fec_tag();
        let mut next_frame = self.conn.take_received_fec_frame();
        // FEC frames are observed one by one below, not as a source packet.
        let mut packet_report =
            next_frame.is_none().then(|| wire::WireReceiveReport::raw_source(data.len()));
        let mut recovered = std::mem::take(&mut self.fec_delivery_scratch);
        if (tag.is_some() || next_frame.is_some())
            && self.fec.control_policy() != crate::fec::FecControlPolicy::Off
        {
            self.fec_capture_budget = Self::FEC_CAPTURE_PACKETS;
            self.install_fec_receive_seed();
        }
        if let (Some(tag), Some((symbol, symbol_len))) = (tag, captured) {
            let result = SourceTag::decode(&tag).and_then(|meta| {
                self.fec_wire_receiver.receive_source_symbol(
                    meta,
                    symbol,
                    symbol_len,
                    &mut recovered,
                )
            });
            packet_report = self.count_fec_admission(result).ok().or(packet_report);
            self.deliver_recovered_quic_packets(&mut recovered, from, to)?;
        }
        if let Some(report) = packet_report.filter(|_| self.fec.telemetry_enabled()) {
            self.fec.observe_wire_receive(report);
        }
        // A recovered packet may carry further frames; the queue keeps that flat.
        while let Some(frame) = next_frame {
            self.receive_fec_frame(&frame, &mut recovered);
            self.deliver_recovered_quic_packets(&mut recovered, from, to)?;
            next_frame = self.conn.take_received_fec_frame();
        }
        self.fec_delivery_scratch = recovered;
        Ok(())
    }

    /// Copy a short-header packet before QUIC decrypts it in place. Only a peer
    /// that recently used in-QUIC FEC causes this copy.
    fn capture_fec_source(&mut self, packet: &[u8]) -> Option<(PooledBlock, usize)> {
        if self.fec_capture_budget == 0 || packet.first()? & 0x80 != 0 {
            return None;
        }
        self.fec_capture_budget -= 1;
        self.fec_source_copies = self.fec_source_copies.saturating_add(1);
        let connection_id_len = self.conn.source_id().as_ref().len();
        quic_source_symbol(self.optimization_manager.memory_pool(), packet, connection_id_len)
    }

    /// Empty content announces FEC; every other frame is a report or a repair.
    fn receive_fec_frame(&mut self, frame: &[u8], recovered: &mut Vec<wire::WireDelivery>) {
        if frame.is_empty() || self.fec.control_policy() == crate::fec::FecControlPolicy::Off {
            return;
        }
        if wire::is_repair_ack(frame) {
            self.consume_repair_ack(frame);
            return;
        }
        let result = self.fec_wire_receiver.receive_repair_symbol(frame, recovered);
        if let Ok(report) = self.count_fec_admission(result) {
            if self.fec.telemetry_enabled() {
                self.fec.observe_wire_receive(report);
            }
        }
    }

    /// Open recovered packets like received ones. They are neither captured
    /// again nor passed to the probe fallback.
    fn deliver_recovered_quic_packets(
        &mut self,
        recovered: &mut Vec<wire::WireDelivery>,
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<(), crate::error::ConnectionError> {
        for delivery in recovered.drain(..) {
            let wire::WireDelivery::Owned(packet) = delivery else {
                continue;
            };
            let Some((first, protected)) = packet.payload_slice().and_then(<[u8]>::split_first)
            else {
                continue;
            };
            let connection_id = *self.conn.source_id();
            let protected_start = 1 + connection_id.as_ref().len();
            let mut block = PooledBlock::new(self.optimization_manager.memory_pool());
            let Some(data) = block.get_mut(..protected_start + protected.len()) else {
                continue;
            };
            data[0] = *first;
            data[1..protected_start].copy_from_slice(connection_id.as_ref());
            data[protected_start..].copy_from_slice(protected);
            self.deliver_wire_payload(data, from, to, false)?;
            self.conn.take_received_fec_tag();
        }
        Ok(())
    }

    /// Stealth pre-processing + `conn.recv` for one QUIC datagram already
    /// staged in mutable memory. Only failures before QUIC packet opening
    /// may enter probe fallback; a local close remains available for send.
    fn deliver_wire_payload(
        &mut self,
        data: &mut [u8],
        from: SocketAddr,
        to: SocketAddr,
        probe_fallback: bool,
    ) -> Result<(), crate::error::ConnectionError> {
        if self.conn.is_closed() {
            return Ok(());
        }
        self.stealth_manager.process_incoming_packet(data, from);
        let recv_info = crate::transport::RecvInfo { from, to, ecn: None };
        let (result, packet_opened) = self.conn.recv_with_packet_open_state(data, &recv_info);
        match result {
            Ok(_) => {
                if let Some(runtime) = self.maybenot.as_mut() {
                    runtime.note_wire_recv(self.clock.now());
                }
                Ok(())
            }
            Err(error) if self.conn.is_closed() => {
                debug!("transport::recv closed connection after protected or terminal input: {error:?}");
                Ok(())
            }
            Err(
                error @ (crate::error::ConnectionError::TlsError(_)
                | crate::error::ConnectionError::TlsAlert(_)
                | crate::error::ConnectionError::PeerCertificateUnsupported),
            ) => Err(error),
            Err(error) if packet_opened => {
                debug!(
                    "transport::recv rejected protected packet without probe fallback: {error:?}"
                );
                Ok(())
            }
            Err(error) => {
                debug!("transport::recv failed (possible probe) len={}: {:?}", data.len(), error);
                if probe_fallback {
                    self.stealth_manager.handle_fallback(data, from);
                }
                Ok(())
            }
        }
    }

    /// Shared receive tail: telemetry observe, dispatch of recovered/source
    /// packets through stealth processing + `conn.recv`, then TLS handshake.
    fn finish_wire_receive(
        &mut self,
        receive_report: wire::WireReceiveReport,
        mut recovered_packets: Vec<FecPacket>,
        len: usize,
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<usize, crate::error::ConnectionError> {
        if self.fec.telemetry_enabled() {
            self.fec.observe_wire_receive(receive_report);
        }

        let mut terminal_receive_error = None;
        for mut packet in recovered_packets.drain(..) {
            // payload_mut_unique() returns None when the FEC decoder still
            // holds an Arc clone of the shared buffer. In that case, copy the
            // payload into a fresh pooled buffer so conn.recv() can mutate it
            // (header protection removal + AEAD decryption are in-place).
            let result = if let Some(data) = packet.payload_mut_unique() {
                self.deliver_wire_payload(data, from, to, true)
            } else if let Some(slice) = packet.payload_slice() {
                let mut buf = PooledBlock::new(self.optimization_manager.memory_pool());
                let n = slice.len().min(buf.len());
                buf[..n].copy_from_slice(&slice[..n]);
                self.deliver_wire_payload(&mut buf[..n], from, to, true)
            } else {
                Ok(())
            };
            if let Err(error) = result {
                terminal_receive_error = Some(error);
                break;
            }
            if self.conn.is_closed() {
                break;
            }
        }
        self.fec_receive_scratch = recovered_packets;

        if let Some(error) = terminal_receive_error {
            return Err(error);
        }

        self.conn
            .do_tls_handshake(self.tls_ch_override_template.as_deref())
            .map_err(|e| crate::error::ConnectionError::Transport(e.to_string()))?;

        Ok(len)
    }

    /// Borrowed-delivery receive tail: systematic payloads are sliced in place
    /// from `base` (the original socket/pool buffer - zero-copy), while decoder
    /// recoveries arrive as pooled owned packets on the same dispatch path.
    fn finish_wire_receive_borrowed(
        &mut self,
        receive_report: wire::WireReceiveReport,
        mut deliveries: Vec<wire::WireDelivery>,
        base: &mut [u8],
        len: usize,
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<usize, crate::error::ConnectionError> {
        if self.fec.telemetry_enabled() {
            self.fec.observe_wire_receive(receive_report);
        }

        let mut terminal_receive_error = None;
        for delivery in deliveries.drain(..) {
            let result = match delivery {
                wire::WireDelivery::Borrowed { start, len: payload_len, .. } => {
                    let end = start + payload_len;
                    if end <= base.len() {
                        self.deliver_wire_payload(&mut base[start..end], from, to, true)
                    } else {
                        // Ranges are validated at parse time; out-of-bounds
                        // here would indicate receiver corruption - skip safely.
                        Ok(())
                    }
                }
                wire::WireDelivery::Owned(mut packet) => {
                    if let Some(data) = packet.payload_mut_unique() {
                        self.deliver_wire_payload(data, from, to, false)
                    } else if let Some(slice) = packet.payload_slice() {
                        let mut buf = PooledBlock::new(self.optimization_manager.memory_pool());
                        let n = slice.len().min(buf.len());
                        buf[..n].copy_from_slice(&slice[..n]);
                        self.deliver_wire_payload(&mut buf[..n], from, to, false)
                    } else {
                        Ok(())
                    }
                }
            };
            if let Err(error) = result {
                terminal_receive_error = Some(error);
                break;
            }
            if self.conn.is_closed() {
                break;
            }
        }
        self.fec_delivery_scratch = deliveries;

        if let Some(error) = terminal_receive_error {
            return Err(error);
        }

        self.conn
            .do_tls_handshake(self.tls_ch_override_template.as_deref())
            .map_err(|e| crate::error::ConnectionError::Transport(e.to_string()))?;

        Ok(len)
    }

    /// Shared receive-side memory pool for socket fast paths.
    pub fn recv_memory_pool(&self) -> Arc<MemoryPool> {
        self.optimization_manager.memory_pool().clone()
    }

    /// Starts validation for connection migration to a new network path.
    /// Triggers migration probing toward a new peer address.
    ///
    /// The underlying QUIC connection emits a new path candidate immediately,
    /// sends PATH_CHALLENGE probing on that candidate path, and only switches
    /// the active path after a matching PATH_RESPONSE validates it.
    pub fn migrate_connection(
        &mut self,
        new_peer: SocketAddr,
    ) -> Result<u64, crate::transport::Error> {
        // Initiate path migration using the transport API. The local address remains
        // unchanged, but a new peer address is supplied. The transport handles sending
        // the probing packets required for validation.
        self.conn
            .migrate(self.local_addr, new_peer)
            .map_err(|_| crate::transport::Error::NoViablePath)
    }

    /// Whether the stealth disguise-migration timer fired (TODO-1056).
    ///
    /// Speed profiles (`off`, `performance`) never report due. The runtime
    /// loop calls this on its housekeeping tick and, when due, binds a fresh
    /// UDP socket and calls [`Self::begin_disguise_migration`].
    pub fn disguise_migration_due(&self) -> bool {
        self.stealth_manager.disguise_migration_due()
    }

    /// Starts a disguise migration onto `new_local` (TODO-1056).
    ///
    /// Issues PATH_CHALLENGE validation for the new local address through the
    /// existing path API. The outcome surfaces via
    /// [`Self::take_disguise_migration_outcome`]; the caller keeps the old
    /// socket alive as a standby until then so a failed validation falls back
    /// to the old path instead of dropping the tunnel.
    pub fn begin_disguise_migration(
        &mut self,
        new_local: SocketAddr,
    ) -> Result<u64, crate::transport::Error> {
        if new_local == self.local_addr {
            return Err(crate::transport::Error::NoViablePath);
        }
        let path_id = self
            .conn
            .migrate(new_local, self.peer_addr)
            .map_err(|_| crate::transport::Error::NoViablePath)?;
        self.pending_disguise_migration = Some((new_local, self.peer_addr));
        Ok(path_id)
    }

    /// Drains the settled disguise-migration outcome: `true` = the new path
    /// validated (caller commits the new socket), `false` = validation failed
    /// (caller rolls back to the standby socket). `None` = still pending or
    /// none in flight.
    pub fn take_disguise_migration_outcome(&mut self) -> Option<bool> {
        self.disguise_migration_outcome.take()
    }

    /// Whether a disguise migration is awaiting validation.
    pub fn disguise_migration_pending(&self) -> bool {
        self.pending_disguise_migration.is_some()
    }

    /// Redraws the disguise-migration timer without a path event (TODO-1056).
    /// Callers use this when the attempt could not even start (socket bind or
    /// `migrate` failure) so a due timer does not retry every loop tick.
    pub fn note_disguise_migration_attempt(&self) {
        self.stealth_manager.note_disguise_migration();
    }

    /// Returns the Host header used for HTTP requests on this connection.
    /// With domain fronting removed (TODO-1048) it always equals the SNI host.
    pub fn host_header(&self) -> &str {
        &self.host_header
    }

    /// Returns the stealth manager for dynamic profile updates.
    pub fn stealth_manager(&self) -> Arc<StealthManager> {
        self.stealth_manager.clone()
    }

    /// Returns the network-stack profile frozen with this connection persona.
    pub fn tunnel_ingress_profile(&self) -> OsFingerprintProfile {
        self.tunnel_ingress_normalizer.profile
    }

    fn apply_fec_transport_feedback(
        fec: &mut AdaptiveFec,
        feedback: crate::transport::connection::FecCallbackFeedback,
        transport_loss_rate: f32,
        diagnostics_enabled: bool,
    ) {
        // A send callback only establishes that a packet entered recovery. It
        // cannot establish loss or delivery, and replaying the congestion
        // controller's current smoothed rate for each send turns stale loss
        // into self-amplifying FEC pressure. ACK and loss callbacks are the
        // only admissible controller evidence.
        if feedback.acked_packets == 0 && feedback.lost_packets == 0 {
            return;
        }

        let sent_packets = feedback.sent_packets.min(usize::MAX as u64) as usize;
        let acknowledged_packets = feedback.acked_packets.min(usize::MAX as u64) as usize;
        let lost_packets = feedback.lost_packets.min(usize::MAX as u64) as usize;
        if diagnostics_enabled {
            fec.report_transport_loss_with_slow_phase_diagnostics(
                sent_packets,
                acknowledged_packets,
                lost_packets,
                transport_loss_rate,
            );
        } else {
            fec.report_transport_loss(
                sent_packets,
                acknowledged_packets,
                lost_packets,
                transport_loss_rate,
            );
        }
    }

    fn run_update_state_phase<T>(
        clock: &crate::time_source::ProtocolClock,
        diagnostics_enabled: bool,
        phase: &'static str,
        operation: impl FnOnce() -> T,
    ) -> T {
        if !diagnostics_enabled {
            return operation();
        }
        let started = clock.now();
        let result = operation();
        let elapsed = clock.elapsed_since(started);
        if elapsed >= std::time::Duration::from_millis(100) {
            info!(
                "Connection update_state slow phase: phase={phase} duration_ms={}",
                elapsed.as_millis()
            );
        }
        result
    }

    /// Update internal state, e.g., FEC mode based on statistics.
    pub fn update_state(&mut self) {
        self.update_state_inner(false);
    }

    /// Update internal state while retaining opt-in slow-subphase diagnostics.
    pub fn update_state_with_slow_phase_diagnostics(&mut self) {
        self.update_state_inner(true);
    }

    fn update_state_inner(&mut self, diagnostics_enabled: bool) {
        let clock = self.clock.clone();
        Self::run_update_state_phase(&clock, diagnostics_enabled, "transport-stats", || {
            let stats = self.conn.stats();
            let rtt_seconds =
                self.conn.path_stats().next().map(|ps| ps.rtt.as_secs_f32()).unwrap_or(0.0);
            self.stats.update_from_transport_stats(stats, rtt_seconds);
        });

        Self::run_update_state_phase(&clock, diagnostics_enabled, "resource-telemetry", || {
            if clock.elapsed_since(self.last_telemetry) >= std::time::Duration::from_secs(1) {
                telemetry!(telemetry::refresh_resource_metrics_if_due());
                self.last_telemetry = clock.now();
            }
        });

        Self::run_update_state_phase(&clock, diagnostics_enabled, "path-events", || {
            while let Some(event) = self.conn.path_event_next() {
                match event {
                    crate::transport::PathEvent::New(local, peer) => {
                        info!("New path detected: {local}->{peer}");
                    }
                    crate::transport::PathEvent::Validated(local, peer) => {
                        info!("Path validated: {local}->{peer}");
                        self.peer_addr = peer;
                        self.local_addr = local;
                        telemetry!(telemetry::PATH_MIGRATIONS.inc());
                        // TODO-1056: every validated path counts as the disguise
                        // event - a real path change redraws the next timer.
                        if self.pending_disguise_migration == Some((local, peer)) {
                            self.pending_disguise_migration = None;
                            self.disguise_migration_outcome = Some(true);
                        }
                        self.stealth_manager.note_disguise_migration();
                    }
                    crate::transport::PathEvent::FailedValidation(local, peer) => {
                        warn!("Path validation failed: {local}->{peer}");
                        if self.pending_disguise_migration == Some((local, peer)) {
                            self.pending_disguise_migration = None;
                            self.disguise_migration_outcome = Some(false);
                            self.stealth_manager.note_disguise_migration();
                            telemetry!(telemetry::DISGUISE_MIGRATION_FAILURES.inc());
                        }
                    }
                    crate::transport::PathEvent::Closed(local, peer) => {
                        info!("Path closed: {local}->{peer}");
                    }
                    crate::transport::PathEvent::ReusedSourceConnectionId(seq, old, new) => {
                        info!("CID {seq} reused from {old:?} to {new:?}");
                    }
                    crate::transport::PathEvent::PeerMigrated(old_peer, peer) => {
                        info!("Peer migrated: {old_peer}->{peer}");
                    }
                }
            }
        });

        Self::run_update_state_phase(&clock, diagnostics_enabled, "masque-state", || {
            if self.masque_flow_active() {
                crate::telemetry::MASQUE_ACTIVE.store(1, std::sync::atomic::Ordering::Relaxed);
            } else {
                crate::telemetry::MASQUE_ACTIVE.store(0, std::sync::atomic::Ordering::Relaxed);
                self.masque_stream_id = None;
                self.masque_local_flows.clear();
                self.masque_peer_flows.clear();
            }
        });

        Self::run_update_state_phase(&clock, diagnostics_enabled, "fec-observer-sync", || {
            self.transport_observer.sync_runtime_hints(&mut self.conn);
        });

        Self::run_update_state_phase(&clock, diagnostics_enabled, "fec-observer-interval", || {
            let interval = self.transport_observer.compute_streaming_interval() as usize;
            if (1..=32).contains(&interval) {
                self.conn.set_fec_stream_every(interval);
            }
        });

        Self::run_update_state_phase(&clock, diagnostics_enabled, "fec-control-delta", || {
            let delta = self.conn.take_fec_control_delta();
            if let Some(every) = delta.stream_every {
                self.fec.set_stream_every(every);
            }
            if delta.force_streaming {
                self.fec.force_streaming_mode();
            }
            if let Some(ppm) = delta.redundancy_ppm {
                self.fec.set_redundancy_ppm(ppm);
            }
        });

        let (feedback, transport_loss_rate) =
            Self::run_update_state_phase(&clock, diagnostics_enabled, "fec-feedback-read", || {
                (self.conn.take_fec_callback_feedback(), self.conn.recovery_loss_rate())
            });
        Self::run_update_state_phase(&clock, diagnostics_enabled, "fec-feedback-apply", || {
            Self::apply_fec_transport_feedback(
                &mut self.fec,
                feedback,
                transport_loss_rate,
                diagnostics_enabled,
            );
        });
        Self::run_update_state_phase(&clock, diagnostics_enabled, "fec-rtt-hint", || {
            let rtt_ms = self.stats.rtt.max(0.0) as u32;
            self.fec.set_rtt_hint(rtt_ms);
        });

        Self::run_update_state_phase(&clock, diagnostics_enabled, "stealth-intelligence", || {
            self.stealth_manager.sync_intelligent_level();
            // TODO-1059: no `apply_intelligent_traffic_analysis_level` call
            // here - the traffic-analysis policy (chaff rate/size, constant
            // rate, defense) is part of the frozen wire image. The probe
            // level still reaches the Brain through the level hints and may
            // only move the repair ratio and the Reality/MASQUE armed bit.
        });
    }

    /// Returns the current estimated RTT in milliseconds.
    pub fn rtt_ms(&self) -> f32 {
        self.stats.rtt
    }

    /// TODO-1016 diagnostics: empty-`send()` counts by cause -
    /// [armed stealth window, outbound pacer, all-held pick miss,
    /// transport Done, drain-phase emits, drain-phase entries]. Read-only
    /// snapshot for the runtime stats line.
    pub fn send_yield_counts(&self) -> [u64; 6] {
        std::array::from_fn(|i| self.send_yield_counts[i].get())
    }

    /// Returns the current estimated packet loss rate in [0.0, 1.0].
    pub fn loss_rate(&self) -> f32 {
        self.stats.loss_rate
    }

    /// Return exact connection-local FEC policy, mode, and wire evidence.
    pub fn fec_telemetry_snapshot(&self) -> crate::fec::FecTelemetrySnapshot {
        self.fec.telemetry_snapshot()
    }

    /// Returns current stealth mode for this connection.
    pub fn stealth_mode(&self) -> StealthMode {
        self.stealth_manager.mode()
    }

    pub(crate) fn fec_framing(&self) -> crate::engine::FecFraming {
        crate::engine::runtime_mode_fec_framing(self.stealth_mode())
    }

    #[cfg(test)]
    pub(crate) fn fec_wrapper_drops(&self) -> u64 {
        self.fec_wrapper_drops
    }

    #[cfg(test)]
    pub(crate) fn fec_epoch_rejects(&self) -> u64 {
        self.fec_epoch_rejects
    }

    #[cfg(test)]
    pub(crate) fn fec_coding_failures(&self) -> u64 {
        self.fec_coding_failures
    }

    #[cfg(test)]
    pub(crate) fn fec_source_copies(&self) -> u64 {
        self.fec_source_copies
    }

    fn reject_cleartext_fec_wrapper(&mut self) -> bool {
        if self.fec_framing() == crate::engine::FecFraming::QuicFrame {
            self.fec_wrapper_drops = self.fec_wrapper_drops.saturating_add(1);
            crate::telemetry::FEC_WRAPPER_DROPS.inc();
            true
        } else {
            false
        }
    }

    /// Returns the effective TLS SNI currently configured on the live transport connection.
    pub fn server_name(&self) -> Option<String> {
        self.conn.server_name().map(|name| name.to_string())
    }
}
