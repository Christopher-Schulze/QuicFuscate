pub use qf_transport_types::{
    BrowserProfile, CongestionControlAlgorithm, ConnectionId, ControllerPermissions, DatagramClass,
    EcnCounts, EcnMark, Epoch, FecRole, Frame, Header, PacketType, PathStats, RecvInfo, SendInfo,
    Stats, TransportError as Error, TransportObserver, TransportPolicyTarget, FEC_SOURCE_TAG_LEN,
    MAX_CONN_ID_LEN,
};
/// Former name of [`ControllerPermissions`].
#[deprecated(note = "use ControllerPermissions")]
pub type BrainRuntimePermissions = ControllerPermissions;
pub use qf_transport_version::{is_supported_version, PROTOCOL_VERSION, PROTOCOL_VERSION_V2};
use std::collections::BTreeMap;

/// 0-RTT anti-replay protection via strike register.
pub mod anti_replay;
/// Pluggable congestion control: Reno, CUBIC, BBR2 and BBR3.
pub mod cc;
/// QUIC connection configuration and transport parameter setters.
pub mod config;
/// QUIC connection state machine and stream/datagram I/O.
pub mod connection;
/// QUIC frame encoding and decoding.
pub mod frames;
/// HTTP/3 layer over QUIC transport.
pub mod h3;
/// QUIC packet header parsing, protection, and encryption.
pub mod packet;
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
pub use config::{Config, MigrationPolicy, MigrationProbeTarget, PmtuPolicy};
#[cfg(feature = "benches")]
pub use connection::{
    bench_paired_1rtt_connections, bench_paired_1rtt_connections_stealth,
    bench_paired_standard_1rtt_connections, bench_retry_case, bench_rustls_quic_handshake_latency,
    BenchConnectionPair, BenchRetryCase,
};
pub use connection::{Connection, PathEvent};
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
    send_buf: Vec<u8>,
    recv_buf: Vec<u8>,
    send_fin: bool,
    /// A reset ends the stream instead of a FIN.
    send_reset: bool,
    recv_fin: bool,
    send_off: u64,
    /// Highest byte offset observed on the receive side (flow control accounting).
    recv_off: u64,
    /// Next contiguous byte offset available for the application to read.
    recv_next: u64,
    /// Final size of the stream once FIN is received (offset + data_len).
    recv_final_size: Option<u64>,
    /// The peer ended the stream early, but its first bytes still arrive.
    recv_reset: Option<ReliableReset>,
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

/// End of a stream by RESET_STREAM_AT.
#[derive(Clone, Copy, Debug)]
struct ReliableReset {
    error_code: u64,
    /// The application still gets at least this many bytes.
    reliable_size: u64,
}

impl Stream {
    fn new(max_stream_data_rx: u64, max_stream_data_tx: u64) -> Self {
        Self {
            send_buf: Vec::new(),
            recv_buf: Vec::new(),
            send_fin: false,
            send_reset: false,
            recv_fin: false,
            send_off: 0,
            recv_off: 0,
            recv_next: 0,
            recv_final_size: None,
            recv_reset: None,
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
        self.send_buf.len()
    }

    /// Whether either side has used the stream. A higher stream opens all lower ones.
    fn is_used(&self) -> bool {
        self.send_off > 0 || self.recv_off > 0 || self.send_fin || self.unsent_len() > 0
    }

    /// Whether a FIN still has to be sent.
    fn wants_fin(&self) -> bool {
        self.send_fin && !self.send_reset
    }

    /// End the send half and return the number of dropped bytes.
    fn discard_unsent(&mut self) -> usize {
        let discarded = self.unsent_len();
        self.send_buf.clear();
        self.send_fin = true;
        self.send_reset = true;
        self.send_done = true;
        discarded
    }

    /// End the receive half and drop everything that was not read.
    fn discard_received(&mut self) {
        self.recv_buf.clear();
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

    fn make_conn_with_padding(enabled: bool) -> Connection {
        let mut cfg = Config::new_with_version(PROTOCOL_VERSION).unwrap();
        cfg.set_stealth_padding(enabled);
        // dummy addresses
        let local: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let peer: std::net::SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let scid = [0u8; 8];
        packet::connect(None, &scid, local, peer, &mut cfg).unwrap()
    }

    // --- Wire byte budget ledger (TODO-1052) ---

    fn ledger_conn(cap_sec: u64, cap_burst: u64) -> Connection {
        let mut conn = make_conn_with_padding(true);
        let budget =
            qf_stealth::WireBudget { cap_bytes_per_sec: cap_sec, cap_bytes_per_burst: cap_burst };
        let now = std::time::Instant::now();
        conn.set_wire_ledger(Some(qf_stealth::BudgetLedger::new(budget, &[1200], now)));
        conn
    }

    #[test]
    fn ledger_gates_deny_repairs_cover_and_pad_once_spent() {
        // Tiny budget: 100/sec, 60 burst. Repairs are the first spender.
        let mut conn = ledger_conn(100, 60);
        assert!(conn.try_spend_wire_repair(40));
        // 60 burst left minus 40 spent = 20.
        assert!(conn.try_spend_wire_cover(20));
        // Burst is exhausted: every spender class is denied.
        assert!(!conn.try_spend_wire_repair(1));
        assert!(!conn.try_spend_wire_cover(1));
    }

    #[test]
    fn ledgerless_connection_never_blocks_stealth_spenders() {
        // `off`/`performance` own no ledger: the gates are pass-through so
        // functional traffic is never gated by a budget that does not exist.
        let mut conn = make_conn_with_padding(false);
        for _ in 0..8 {
            assert!(conn.try_spend_wire_repair(1 << 20));
            assert!(conn.try_spend_wire_cover(1 << 20));
        }
    }

    // --- Idle keepalive ---

    #[test]
    fn idle_keepalive_fires_once_per_silent_stretch() {
        use qf_common::time_source::test_support::ManualTimeSource;
        let clock = ManualTimeSource::new(std::time::Instant::now(), std::time::SystemTime::now());
        let _guard = crate::time_source::install_for_test(clock.clone());
        let mut conn = make_conn_with_padding(false);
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
