pub use qf_transport_types::{
    BrainRuntimePermissions, BrowserProfile, CongestionControlAlgorithm, ConnectionId,
    DatagramClass, EcnCounts, EcnMark, Epoch, FecControlDelta, FecRole, Frame, Header, PacketType,
    PathStats, RecvInfo, SendInfo, Stats, TransportError as Error, TransportObserver,
    TransportPolicyTarget, FEC_SOURCE_TAG_LEN, MAX_CONN_ID_LEN,
};
pub use qf_transport_version::{is_supported_version, PROTOCOL_VERSION, PROTOCOL_VERSION_V2};
use std::collections::BTreeMap;

/// 0-RTT anti-replay protection via strike register.
pub mod anti_replay;
/// Pluggable congestion control: Reno, BBR3, StealthShaper wrapper.
pub mod cc;
/// QUIC connection configuration and transport parameter setters.
pub mod config;
/// QUIC connection state machine and stream/datagram I/O.
pub mod connection;
/// QUIC frame encoding and decoding.
pub mod frames;
/// HTTP/3 layer over QUIC transport.
pub mod h3;
/// NAT traversal: STUN (RFC 5389), TURN (RFC 5766), and ICE (RFC 8445).
pub mod nat;
/// QUIC packet header parsing, protection, and encryption.
pub mod packet;
/// Multipath connection management (TODO-449): per-path state and selection.
pub mod path;
/// Path selection scheduler for multipath send distribution (TODO-449).
pub mod path_scheduler;
/// Packet number spaces, connection IDs, varint codec, range sets, and RNG.
pub mod pn;
/// Loss recovery and congestion control integration.
pub mod recovery;
/// Branch hints used by the packet hot paths.
pub(crate) mod udpfast {
    pub(crate) use qf_transport_udp::{likely, unlikely};
}
/// QUIC version mapping, negotiation state, downgrade protection, and greasing.
pub mod version;

pub use anti_replay::{AntiReplayConfig, StrikeRegister};
pub use config::{
    Config, MigrationPolicy, MigrationProbeTarget, NatDiscoveryReason, NatTraversalConfig,
    NatTraversalMode, PmtuPolicy,
};
#[cfg(feature = "stream_ring_buffer")]
pub use connection::StreamRingBuffer;
#[cfg(feature = "benches")]
pub use connection::{
    bench_paired_1rtt_connections, bench_paired_1rtt_connections_stealth,
    bench_paired_standard_1rtt_connections, bench_retry_case, bench_rustls_quic_handshake_latency,
    BenchConnectionPair, BenchRetryCase,
};
pub use connection::{Connection, PathEvent};
pub use nat::{IceAgent, NatPathDiscovery, StunClient, TurnClient};
pub use pn::{cid, pnspace, rand, range_buf, ranges, varint};
/// Best-effort socket capability setup for callers that own only a raw socket fd.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub(crate) fn init_socket_acceleration_fd(socket_fd: std::os::fd::RawFd) -> std::io::Result<()> {
    let gso_enabled = qf_transport_udp::probe_udp_gso(socket_fd);

    log::info!("Network acceleration initialized:");
    log::info!("  GSO: {}", gso_enabled);

    Ok(())
}

// ============================================================================
// Transport configuration and types
// ============================================================================

// Core Constants

/// Maximum packet number encoding length in bytes (RFC 9000).
pub const MAX_PKT_NUM_LEN: usize = 4;

// =========================================================================
// Integration Hooks (no-op unless set)
// =========================================================================

/// Minimum size of a client Initial packet per RFC 9000 Section 14.1 (1200 bytes).
pub const MIN_CLIENT_INITIAL_LEN: usize = 1200;

/// Representative 1-RTT datagram payload size for data-plane AEAD backend selection.
/// Slightly below typical path MTU (1500) minus IP/UDP/QUIC short-header overhead.
pub const TYPICAL_1RTT_PAYLOAD_LEN: usize = 1400;

/// Initial congestion window size in bytes.
pub const INITIAL_WINDOW: usize = 14720;

/// QUIC stream state including send/receive buffers, offsets, and flow control limits.
#[derive(Debug)]
pub struct Stream {
    #[cfg(not(feature = "stream_ring_buffer"))]
    send_buf: Vec<u8>,
    #[cfg(not(feature = "stream_ring_buffer"))]
    recv_buf: Vec<u8>,
    #[cfg(feature = "stream_ring_buffer")]
    send_ring: StreamRingBuffer,
    #[cfg(feature = "stream_ring_buffer")]
    recv_ring: StreamRingBuffer,
    send_fin: bool,
    recv_fin: bool,
    send_off: u64,
    /// Highest byte offset observed on the receive side (flow control accounting).
    recv_off: u64,
    /// Next contiguous byte offset available for the application to read.
    recv_next: u64,
    /// Final size of the stream once FIN is received (offset + data_len).
    recv_final_size: Option<u64>,
    /// Out-of-order fragments keyed by starting offset.
    recv_frags: BTreeMap<u64, Vec<u8>>,
    priority_urgency: u8,
    #[cfg(any(test, feature = "rust-tests"))]
    priority_incremental: bool,
    // Receive-side flow control (what we allow peer to send to us)
    max_stream_data_rx: u64,
    // Send-side flow control (what peer allows us to send to them)
    max_stream_data_tx: u64,
    /// Sent pieces that are not acknowledged yet.
    unacknowledged: u32,
    /// Everything up to our FIN is acknowledged, or the peer stopped us.
    send_done: bool,
    /// The application read everything up to the FIN, or the peer reset it.
    recv_done: bool,
}

impl Stream {
    fn new(max_stream_data_rx: u64, max_stream_data_tx: u64) -> Self {
        Self {
            #[cfg(not(feature = "stream_ring_buffer"))]
            send_buf: Vec::new(),
            #[cfg(not(feature = "stream_ring_buffer"))]
            recv_buf: Vec::new(),
            #[cfg(feature = "stream_ring_buffer")]
            send_ring: StreamRingBuffer::new(),
            #[cfg(feature = "stream_ring_buffer")]
            recv_ring: StreamRingBuffer::new(),
            send_fin: false,
            recv_fin: false,
            send_off: 0,
            recv_off: 0,
            recv_next: 0,
            recv_final_size: None,
            recv_frags: BTreeMap::new(),
            priority_urgency: 3,
            #[cfg(any(test, feature = "rust-tests"))]
            priority_incremental: false,
            max_stream_data_rx,
            max_stream_data_tx,
            unacknowledged: 0,
            send_done: false,
            recv_done: false,
        }
    }

    fn unsent_len(&self) -> usize {
        #[cfg(not(feature = "stream_ring_buffer"))]
        return self.send_buf.len();
        #[cfg(feature = "stream_ring_buffer")]
        return self.send_ring.len();
    }

    /// Whether either side has used the stream. A higher stream opens all lower ones.
    fn is_used(&self) -> bool {
        self.send_off > 0 || self.recv_off > 0 || self.send_fin || self.unsent_len() > 0
    }

    /// End the send half and return the number of dropped bytes.
    fn discard_unsent(&mut self) -> usize {
        let discarded = self.unsent_len();
        #[cfg(not(feature = "stream_ring_buffer"))]
        self.send_buf.clear();
        #[cfg(feature = "stream_ring_buffer")]
        {
            self.send_ring = StreamRingBuffer::new();
        }
        self.send_fin = true;
        self.send_done = true;
        discarded
    }

    /// End the receive half and drop everything that was not read.
    fn discard_received(&mut self) {
        #[cfg(not(feature = "stream_ring_buffer"))]
        self.recv_buf.clear();
        #[cfg(feature = "stream_ring_buffer")]
        {
            self.recv_ring = StreamRingBuffer::new();
        }
        self.recv_frags.clear();
        self.recv_done = true;
    }
}

/// Maximum wire overhead for a CRYPTO frame header (type + offset + length varints).
pub const MAX_CRYPTO_OVERHEAD: usize = 8;
/// Maximum wire overhead for a DATAGRAM frame header.
pub const MAX_DGRAM_OVERHEAD: usize = 2;
/// Maximum wire overhead for a STREAM frame header (type + stream_id + offset + length varints).
pub const MAX_STREAM_OVERHEAD: usize = 12;
/// Maximum stream data offset/size per RFC 9000 (2^62).
pub const MAX_STREAM_SIZE: u64 = 1 << 62;
/// Maximum UDP datagrams emitted before yielding to receive-side work.
pub const UDP_DATAGRAM_BURST_LIMIT: usize = 64;

/// Whether a UDP socket is unusable for good. Any other error concerns one
/// datagram or a network that can come back: a packet above the MTU of a changed
/// route, or no route while the host switches networks. That is packet loss, and
/// QUIC repairs it.
pub fn is_socket_gone(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    let gone = matches!(error.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK));
    #[cfg(windows)]
    let gone = error.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAENOTSOCK);
    gone
}

/// Requested kernel buffer per UDP direction for sustained tunnel traffic.
pub const UDP_SOCKET_BUFFER_BYTES: usize = 2 * 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    fn make_conn_with_padding(enabled: bool, strategy: u8, max_size: usize) -> Connection {
        let mut cfg = Config::new_with_version(PROTOCOL_VERSION).unwrap();
        cfg.set_stealth_padding(enabled, strategy, max_size);
        // dummy addresses
        let local: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let peer: std::net::SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let scid = [0u8; 8];
        packet::connect(None, &scid, local, peer, &mut cfg).unwrap()
    }

    fn make_conn_with_defense(mode: config::TrafficAnalysisDefense) -> Connection {
        let mut cfg = Config::new_with_version(PROTOCOL_VERSION).unwrap();
        cfg.set_traffic_analysis_defense(mode);
        // Set a low padding rate to prove FullPadding ignores it.
        cfg.set_stealth_padding_rate(0);
        cfg.set_stealth_padding(true, 1, 64);
        let local: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let peer: std::net::SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let scid = [0u8; 8];
        packet::connect(None, &scid, local, peer, &mut cfg).unwrap()
    }

    #[test]
    fn test_padding_random_bounds() {
        let mut conn = make_conn_with_padding(true, 1, 64);
        for _ in 0..16 {
            let v = conn.compute_stealth_padding(100, 1000);
            assert!(v <= 64);
        }
    }

    #[test]
    fn test_padding_fixed_exact_max() {
        let mut conn = make_conn_with_padding(true, 2, 128);
        let v = conn.compute_stealth_padding(200, 1000);
        assert_eq!(v, 128);
        // Budget caps
        let v2 = conn.compute_stealth_padding(200, 10);
        assert_eq!(v2, 10);
    }

    #[test]
    fn test_padding_adaptive_to_next_64() {
        let mut conn = make_conn_with_padding(true, 3, 64);
        let v = conn.compute_stealth_padding(48, 1000);
        assert_eq!(v, 16); // 48 -> pad 16 to reach 64 boundary
                           // already aligned => 0
        let v2 = conn.compute_stealth_padding(128, 1000);
        assert_eq!(v2, 0);
        // cap by max
        let v3 = conn.compute_stealth_padding(1, 8);
        assert_eq!(v3, 8);
    }

    #[test]
    fn test_padding_adaptive_non_power_of_two_granularity() {
        let mut cfg = Config::new_with_version(PROTOCOL_VERSION).unwrap();
        cfg.set_stealth_padding(true, 3, 128);
        cfg.set_stealth_adaptive_granularity(30);
        let local: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let peer: std::net::SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let scid = [0u8; 8];
        let mut conn = packet::connect(None, &scid, local, peer, &mut cfg).unwrap();

        assert_eq!(conn.compute_stealth_padding(44, 1000), 16);
        assert_eq!(conn.compute_stealth_padding(60, 1000), 0);
        assert_eq!(conn.compute_stealth_padding(61, 8), 8);
    }

    #[test]
    fn test_padding_browser_mimic_quarter_cap() {
        let mut conn = make_conn_with_padding(true, 4, 100);
        for _ in 0..16 {
            let v = conn.compute_stealth_padding(500, 1000);
            assert!(v <= 25);
        }
    }

    // --- Traffic analysis defense (TODO-455) ---

    #[test]
    fn test_full_padding_pads_all_packets_regardless_of_rate() {
        // FullPadding mode must pad every packet to the full budget, ignoring
        // stealth_padding_rate (set to 0 here, which would skip all padding in
        // the legacy Off path).
        let mut conn = make_conn_with_defense(config::TrafficAnalysisDefense::FullPadding);
        for _ in 0..32 {
            // Various payload sizes - every call must return the full budget.
            let v = conn.compute_stealth_padding(1, 1000);
            assert_eq!(v, 1000, "FullPadding must pad to full budget");
            let v = conn.compute_stealth_padding(500, 800);
            assert_eq!(v, 800, "FullPadding must pad to full budget");
            let v = conn.compute_stealth_padding(0, 64);
            assert_eq!(v, 64, "FullPadding must pad to full budget even for empty payload");
        }
    }

    #[test]
    fn test_constant_rate_pads_all_packets_regardless_of_rate() {
        let mut conn = make_conn_with_defense(config::TrafficAnalysisDefense::ConstantRate);
        for _ in 0..16 {
            let v = conn.compute_stealth_padding(100, 512);
            assert_eq!(v, 512, "ConstantRate must pad to full budget at the compute layer");
        }
    }

    #[test]
    fn test_off_mode_preserves_probabilistic_padding() {
        // Off mode with rate 0 should never pad (legacy behavior preserved).
        let mut conn = make_conn_with_defense(config::TrafficAnalysisDefense::Off);
        for _ in 0..32 {
            let v = conn.compute_stealth_padding(100, 1000);
            assert_eq!(v, 0, "Off mode with rate 0 must not pad");
        }
    }

    // --- Wire byte budget ledger (TODO-1052) ---

    fn ledger_conn(shape: qf_stealth::WireShape, cap_sec: u64, cap_burst: u64) -> Connection {
        let mut conn = make_conn_with_padding(true, 1, 64);
        let budget = qf_stealth::WireBudget {
            cap_bytes_per_sec: cap_sec,
            cap_bytes_per_burst: cap_burst,
            shape,
        };
        let trace = match shape {
            qf_stealth::WireShape::PersonaTrace => Some(qf_stealth::wire_budget::persona_trace(
                qf_stealth::transport_params::EngineFamily::Chromium,
            )),
            qf_stealth::WireShape::FixedCell => None,
        };
        conn.set_wire_ledger(Some(qf_stealth::BudgetLedger::new(
            budget,
            trace,
            1200,
            std::time::Instant::now(),
        )));
        conn
    }

    #[test]
    fn ledger_is_the_only_padding_authority_when_installed() {
        // With a ledger the legacy RNG strategy (code 1, max 64) is dead:
        // the padder must follow the persona trace classes, which means
        // pads can exceed the strategy's 64-byte ceiling.
        let mut conn = ledger_conn(qf_stealth::WireShape::PersonaTrace, 1 << 20, 1 << 20);
        // The smallest trace class above the payload is the pad target —
        // for Chromium that is the request class, far past the dead
        // strategy's 64-byte ceiling.
        let next_class = qf_stealth::wire_budget::persona_trace(
            qf_stealth::transport_params::EngineFamily::Chromium,
        )
        .length_classes()
        .iter()
        .copied()
        .find(|class| *class as usize > 100)
        .expect("fixture has a class above 100") as usize;
        let v = conn.compute_stealth_padding(100, 1200);
        assert!(v > 64, "trace-shaped pad must ignore the strategy cap: {v}");
        assert_eq!(v, next_class - 100, "pad must land exactly on the next class");
    }

    #[test]
    fn ledger_gates_deny_repairs_cover_and_pad_once_spent() {
        // Tiny budget: 100/sec, 60 burst. Repairs are the first spender.
        let mut conn = ledger_conn(qf_stealth::WireShape::FixedCell, 100, 60);
        assert!(conn.try_spend_wire_repair(40));
        // 60 burst left minus 40 spent = 20.
        assert!(conn.try_spend_wire_cover(20));
        // Burst is exhausted: every spender class is denied.
        assert!(!conn.try_spend_wire_repair(1));
        assert!(!conn.try_spend_wire_cover(1));
        assert!(!conn.can_stage_wire_spend(1, 0, std::time::Instant::now()));
    }

    #[test]
    fn ledgerless_connection_never_blocks_stealth_spenders() {
        // `off`/`performance` own no ledger: the gates are pass-through so
        // functional traffic is never gated by a budget that does not exist.
        let mut conn = make_conn_with_padding(false, 0, 0);
        for _ in 0..8 {
            assert!(conn.try_spend_wire_repair(1 << 20));
            assert!(conn.try_spend_wire_cover(1 << 20));
            assert!(conn.can_stage_wire_spend(1 << 20, 0, std::time::Instant::now()));
        }
    }

    // --- Trace-driven cover PING + idle keepalive (TODO-1054) ---

    #[test]
    fn idle_keepalive_fires_once_per_silent_stretch() {
        use qf_common::time_source::test_support::ManualTimeSource;
        let clock = ManualTimeSource::new(std::time::Instant::now(), std::time::SystemTime::now());
        let _guard = crate::time_source::install_for_test(clock.clone());
        let mut conn = make_conn_with_padding(false, 0, 0);
        // Default max_idle_timeout is 30 s: past 15 s of peer silence one
        // keepalive is due — it is a keepalive, not mimicry, and it does
        // not form a grid.
        assert!(!conn.idle_keepalive_due());
        clock.advance(std::time::Duration::from_secs(16));
        assert!(conn.idle_keepalive_due(), "past idle/2 a keepalive is due");
        assert!(!conn.idle_keepalive_due(), "one per silent stretch, not per poll");
        clock.advance(std::time::Duration::from_secs(60));
        assert!(!conn.idle_keepalive_due(), "still no second keepalive without inbound");
    }

    #[test]
    fn cover_ping_due_requires_a_ledger_and_trace() {
        // Ledgerless connection: never due.
        let mut conn = make_conn_with_padding(false, 0, 0);
        assert_eq!(conn.cover_ping_due(), None);
        // FixedCell ledger: no trace, never due.
        let mut conn = ledger_conn(qf_stealth::WireShape::FixedCell, 1 << 20, 1 << 20);
        assert_eq!(conn.cover_ping_due(), None);
        // PersonaTrace ledger: the first captured send is due once the
        // connection has been quiet for its delta.
        let mut conn = ledger_conn(qf_stealth::WireShape::PersonaTrace, 1 << 20, 1 << 20);
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(conn.cover_ping_due().is_some(), "first trace send is nearly immediate");
    }

    // --- QUIC version negotiation (TODO-453) ---

    #[test]
    fn test_is_supported_version_recognizes_v1_and_v2() {
        assert!(is_supported_version(PROTOCOL_VERSION));
        assert!(is_supported_version(PROTOCOL_VERSION_V2));
        assert!(!is_supported_version(0x00000002));
        assert!(!is_supported_version(0xdeadbeef));
        assert!(!is_supported_version(0));
    }
}

// Additional integrated tests to exercise transport public API used by scripts
#[cfg(test)]
mod core_extra_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn addrs() -> (SocketAddr, SocketAddr) {
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 44330);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 44331);
        (local, peer)
    }

    #[test]
    fn connection_state_establish_teardown() {
        let (local, peer) = addrs();
        let mut cfg = Config::new_with_version(1).expect("config");
        let scid = ConnectionId::from_ref(&[0; MAX_CONN_ID_LEN]);
        let conn = packet::connect(Some("example.com"), scid.as_ref(), local, peer, &mut cfg)
            .expect("connect");
        assert!(conn.max_send_udp_payload_size() > 0);
        assert!(!conn.is_closed());
    }

    #[test]
    fn stream_multiplex_send_two_streams() {
        let (local, peer) = addrs();
        let mut cfg = Config::new_with_version(1).expect("config");
        let scid = ConnectionId::from_ref(&[1; MAX_CONN_ID_LEN]);
        let mut conn =
            packet::connect(Some("sni"), scid.as_ref(), local, peer, &mut cfg).expect("connect");
        let s1 = 0u64;
        let s2 = 2u64;
        let n1 = conn.stream_send(s1, b"hello", false).expect("stream1 send");
        let n2 = conn.stream_send(s2, b"world", true).expect("stream2 send");
        assert!(n1 > 0 && n2 > 0);
    }

    #[test]
    fn flow_control_basic_caps() {
        let (local, peer) = addrs();
        let mut cfg = Config::new_with_version(1).expect("config");
        cfg.set_initial_max_stream_data_bidi_local(1024);
        cfg.set_initial_max_stream_data_bidi_remote(1024);
        let scid = ConnectionId::from_ref(&[2; MAX_CONN_ID_LEN]);
        let mut conn =
            packet::connect(None, scid.as_ref(), local, peer, &mut cfg).expect("connect");
        let s = 4u64;
        let data = vec![0u8; 256];
        let n = conn.stream_send(s, &data, false).expect("send within window");
        assert!(n > 0);
    }

    #[test]
    fn packet_pacing_toggle() {
        let (local, peer) = addrs();
        let mut cfg = Config::new_with_version(1).expect("config");
        let scid = ConnectionId::from_ref(&[3; MAX_CONN_ID_LEN]);
        let mut conn =
            packet::connect(None, scid.as_ref(), local, peer, &mut cfg).expect("connect");
        conn.set_external_pacing_for_test(true);
        assert!(conn.external_pacing_enabled());
    }

    #[test]
    fn loss_recovery_ack_threshold() {
        let (local, peer) = addrs();
        let mut cfg = Config::new_with_version(1).expect("config");
        let scid = ConnectionId::from_ref(&[4; MAX_CONN_ID_LEN]);
        let mut conn =
            packet::connect(None, scid.as_ref(), local, peer, &mut cfg).expect("connect");
        conn.set_ack_eliciting_threshold(4);
        assert!(conn.max_send_udp_payload_size() > 0);
    }

    #[test]
    fn connection_migration_path_id_increments() {
        let (local, peer) = addrs();
        let mut cfg = Config::new_with_version(1).expect("config");
        let scid = ConnectionId::from_ref(&[5; MAX_CONN_ID_LEN]);
        let mut conn =
            packet::connect(None, scid.as_ref(), local, peer, &mut cfg).expect("connect");
        let new_local = SocketAddr::new(Ipv4Addr::new(10, 0, 0, 1).into(), 55555);
        let new_peer = SocketAddr::new(Ipv4Addr::new(10, 0, 0, 2).into(), 44444);
        let new_id = conn.migrate(new_local, new_peer).expect("migrate");
        assert!(new_id > 0);
        assert_eq!(conn.path_stats().next().expect("path").peer_addr, peer);
    }

    #[test]
    fn datagram_frames_basic_send_queue_len() {
        let (local, peer) = addrs();
        let mut cfg = Config::new_with_version(1).expect("config");
        cfg.enable_dgram(8, 8);
        let scid = ConnectionId::from_ref(&[6; MAX_CONN_ID_LEN]);
        let mut conn =
            packet::connect(None, scid.as_ref(), local, peer, &mut cfg).expect("connect");
        let buf = vec![0xAB; 32];
        conn.dgram_send(&buf).expect("queue dgram");
        assert!(conn.dgram_send_queue_len() > 0);
    }
}
