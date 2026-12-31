use super::*;
use crate::implementations::server::service_shutdown::ServiceShutdown;

#[test]
fn test_server_runtime_new() {
    let engine_config = EngineConfig::default();
    let server_config = ServerConfig::default();
    let runtime = ServerRuntime::new(engine_config, server_config);
    assert!(runtime.is_ok());
}

#[test]
fn server_assignment_mtu_follows_inner_masque_budget() {
    let engine_config = EngineConfig::default();
    assert_eq!(engine_config.interface.tun_mtu, 1500);
    let server_config = ServerConfig::default();
    assert!(server_config.ipv6_server_ip.is_some());
    let runtime = ServerRuntime::new(engine_config, server_config).expect("default server runtime");
    assert_eq!(runtime.assignment_settings.mtu, qf_engine_types::inner_tun_mtu(1500, true));
    assert_eq!(runtime.assignment_settings.mtu, 1392);
}

#[test]
fn server_assignment_mtu_ipv4_only_still_subtracts_masque_overhead() {
    let engine_config = EngineConfig::default();
    let server_config = ServerConfig {
        ipv6_server_ip: None,
        ipv6_pool_start: None,
        ipv6_pool_end: None,
        ipv6_dns_servers: Vec::new(),
        ..ServerConfig::default()
    };
    let runtime =
        ServerRuntime::new(engine_config, server_config).expect("ipv4-only server runtime");
    assert_eq!(runtime.assignment_settings.mtu, 1392);
}

#[test]
fn server_runtime_accepts_matching_embedded_tun_override() {
    let mut engine_config = EngineConfig::default();
    engine_config.interface.tun_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1)));
    engine_config.interface.tun_netmask = Some(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)));
    engine_config.interface.tun_ip6 = Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    engine_config.interface.tun_prefix6 = Some(64);

    let server_config = ServerConfig::default();
    let runtime = ServerRuntime::new(engine_config, server_config.clone())
        .expect("matching embedded server TUN override must be accepted");
    let tun_config = server_config.server_tun_config(Some("qfserver0".to_string()), 1500, true);
    assert_eq!(tun_config.ip, Some(IpAddr::V4(server_config.server_ip)));
    assert_eq!(tun_config.netmask, Some(IpAddr::V4(server_config.server_netmask)));
    assert_eq!(tun_config.ip6, server_config.ipv6_server_ip);
    assert_eq!(tun_config.prefix6, Some(server_config.ipv6_prefix_len));

    let (_, _, assigned) = runtime
        .domain
        .accept("127.0.0.1:54323".parse().unwrap())
        .expect("default client pool must allocate on the effective network");
    assert_eq!(assigned.ipv4, server_config.ip_pool_start);
    assert_eq!(assigned.ipv6, server_config.ipv6_pool_start);
}

#[test]
fn server_runtime_rejects_conflicting_embedded_tun_override_before_start() {
    let mut engine_config = EngineConfig::default();
    engine_config.interface.tun_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)));
    engine_config.interface.tun_netmask = Some(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)));

    let error = match ServerRuntime::new(engine_config, ServerConfig::default()) {
        Ok(_) => panic!("conflicting embedded server TUN override must fail closed"),
        Err(error) => error,
    };
    match error {
        EngineError::Config(message) => {
            assert!(message.contains("server TUN IPv4 conflict"));
            assert!(message.contains("ServerConfig is authoritative"));
        }
        other => panic!("unexpected error for conflicting embedded TUN: {other:?}"),
    }
}

#[test]
fn server_runtime_rejects_conflicting_embedded_ipv6_tun_override_before_start() {
    let mut engine_config = EngineConfig::default();
    engine_config.interface.tun_ip6 = Some(Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 1));
    engine_config.interface.tun_prefix6 = Some(64);

    let error = match ServerRuntime::new(engine_config, ServerConfig::default()) {
        Ok(_) => panic!("conflicting embedded IPv6 TUN override must fail closed"),
        Err(error) => error,
    };
    assert!(
        matches!(error, EngineError::Config(message) if message.contains("server TUN IPv6 conflict"))
    );
}

#[test]
fn standalone_tun_config_is_reconciled_to_server_network() {
    let server_config = ServerConfig::default();
    let tun_config = server_config
        .reconcile_standalone_tun_config(TunConfig {
            name: Some("qfserver0".to_string()),
            ip: Some(IpAddr::V4(server_config.server_ip)),
            netmask: Some(IpAddr::V4(server_config.server_netmask)),
            mtu: 1500,
            ip6: server_config.ipv6_server_ip,
            prefix6: server_config.ipv6_server_ip.map(|_| server_config.ipv6_prefix_len),
            ..TunConfig::default()
        })
        .expect("standalone TUN config without address overrides must inherit ServerConfig");
    assert_eq!(tun_config.ip, Some(IpAddr::V4(server_config.server_ip)));
    assert_eq!(tun_config.netmask, Some(IpAddr::V4(server_config.server_netmask)));
    assert_eq!(tun_config.ip6, server_config.ipv6_server_ip);
    assert_eq!(tun_config.prefix6, Some(server_config.ipv6_prefix_len));
}

#[test]
fn standalone_lifecycle_rejects_conflicting_tun_config_before_open() {
    let server_config =
        ServerConfig { listen: "127.0.0.1:0".parse().unwrap(), ..ServerConfig::default() };
    let blocked_ips = Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new()));
    let qkey_registry = Arc::new(std::sync::Mutex::new(QKeyRegistry::new_in_memory(16, None)));
    let error = match ServerRuntime::new_standalone_default(
        EngineConfig::default(),
        server_config,
        Some(TunConfig {
            ip: Some(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1))),
            netmask: Some(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0))),
            ..TunConfig::default()
        }),
        crate::optimize::OptimizeConfig::default(),
        blocked_ips,
        qkey_registry,
        StandaloneAdminWebBootstrap::default(),
    ) {
        Ok(_) => panic!("conflicting standalone TUN override must fail before opening TUN"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("standalone server TUN IPv4 conflict"));
}

#[test]
fn server_runtime_rejects_ipv4_pool_outside_effective_tun_network() {
    let server_config = ServerConfig {
        ip_pool_start: Ipv4Addr::new(10, 9, 0, 2),
        ip_pool_end: Ipv4Addr::new(10, 9, 0, 254),
        ..ServerConfig::default()
    };
    let error = match ServerRuntime::new(EngineConfig::default(), server_config) {
        Ok(_) => panic!("client pool outside the server TUN network must fail closed"),
        Err(EngineError::Config(error)) => error,
        Err(other) => panic!("unexpected pool validation error: {other:?}"),
    };
    assert!(error.contains("IPv4 client pool"));
    assert!(error.contains("outside server network"));
}

#[test]
fn server_runtime_rejects_ipv6_pool_outside_effective_tun_network() {
    let server_config = ServerConfig {
        ipv6_pool_start: Some("fd01::2".parse().unwrap()),
        ipv6_pool_end: Some("fd01::fe".parse().unwrap()),
        ..ServerConfig::default()
    };
    let error = match ServerRuntime::new(EngineConfig::default(), server_config) {
        Ok(_) => panic!("IPv6 client pool outside the server TUN network must fail closed"),
        Err(EngineError::Config(error)) => error,
        Err(other) => panic!("unexpected IPv6 pool validation error: {other:?}"),
    };
    assert!(error.contains("IPv6 client pool"));
    assert!(error.contains("outside server network"));
}

#[test]
fn test_server_runtime_rejects_invalid_engine_projection() {
    let mut engine_config = EngineConfig::default();
    // Shape keys are inert under `dynamic`; use an explicit mode to reach validation.
    engine_config.stealth.mode = qf_engine_types::StealthMode::Stealth;
    engine_config.stealth.padding_strategy = Some("invalid".to_string());
    let error = match ServerRuntime::new(engine_config, ServerConfig::default()) {
        Ok(_) => panic!("invalid stealth must fail closed"),
        Err(error) => error,
    };
    assert!(matches!(error, EngineError::Config(_)));
}

#[test]
fn test_server_runtime_traffic_snapshot_aggregates_session_stats() {
    let engine_config = EngineConfig::default();
    let server_config = ServerConfig::default();
    let runtime = ServerRuntime::new(engine_config, server_config).unwrap();
    let session_id = runtime.accept_client("127.0.0.1:54321".parse().unwrap()).unwrap();
    assert!(runtime.domain.sessions.read().bandwidth_stats(session_id).is_some());
    let stats = runtime.session_stats(session_id).unwrap();
    stats.record_received(120);
    stats.record_sent(64);
    stats.record_sent(32);

    let snapshot = runtime.traffic_snapshot();
    assert_eq!(snapshot.active_connections, 1);
    assert_eq!(snapshot.total_connections, 1);
    assert_eq!(snapshot.bytes_in, 120);
    assert_eq!(snapshot.bytes_out, 96);
    assert_eq!(snapshot.packets_in, 1);
    assert_eq!(snapshot.packets_out, 2);
}

#[test]
fn test_live_server_domain_resolves_session_identity_to_remote_addr() {
    let remote_addr = "127.0.0.1:54322".parse().unwrap();
    let domain = LiveServerDomain::try_new(&ServerConfig::default())
        .unwrap_or_else(|error| panic!("live server domain construction failed: {error}"));
    let (session_id, _, _) = domain.accept(remote_addr).unwrap();

    assert!(domain.shared.sessions.read().bandwidth_stats(session_id).is_none());
    assert_eq!(
        domain.remote_addr_for_identity(&ClientIdentity::Session(session_id)),
        Some(remote_addr)
    );
    assert_eq!(domain.session_id_by_remote(remote_addr), Some(session_id));
}

#[test]
fn test_live_state_kick_client_accepts_canonical_session_identity() {
    let mut live_state = LiveServerState::try_new(ServerConfig::default())
        .unwrap_or_else(|error| panic!("live server state construction failed: {error}"));
    let accept_loop = AcceptLoop::new(AcceptConfig::default());
    let metrics = Metrics::new();
    let local_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let remote_addr: SocketAddr = "127.0.0.1:54326".parse().unwrap();
    let (session_id, _, _) = live_state.domain.accept(remote_addr).unwrap();
    let mut transport =
        crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION).unwrap();
    let connection = create_live_server_connection(
        local_addr,
        remote_addr,
        &mut transport,
        StealthConfig::default(),
        FecConfig::default(),
        Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default())),
        &crate::transport::ConnectionId::from_ref(b"admin-kick-sess-id"),
    )
    .expect("live server connection must be creatable");

    live_state.clients.insert(remote_addr, connection);
    live_state.kick_client(&ClientIdentity::Session(session_id), &accept_loop, &metrics);

    assert!(!live_state.clients.contains_key(&remote_addr));
    assert_eq!(live_state.domain.session_id_by_remote(remote_addr), None);
    assert_eq!(metrics.clients_active.load(Ordering::Relaxed), 0);
}

/// Two live clients; the send path of the first one is broken.
async fn live_state_with_one_failing_client() -> (LiveServerState, UdpSocket, SocketAddr, UdpSocket)
{
    let mut live_state = LiveServerState::try_new(ServerConfig::default())
        .unwrap_or_else(|error| panic!("live server state construction failed: {error}"));
    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let healthy_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let failing_addr: SocketAddr = "127.0.0.1:54390".parse().unwrap();
    let healthy_addr = healthy_peer.local_addr().unwrap();
    for (addr, id, valid) in
        [(failing_addr, b"failing-client-cid", false), (healthy_addr, b"healthy-client-cid", true)]
    {
        live_state.domain.accept(addr).unwrap();
        let mut transport =
            crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION).unwrap();
        let mut connection = create_live_server_connection(
            server_socket.local_addr().unwrap(),
            addr,
            &mut transport,
            StealthConfig::default(),
            FecConfig::default(),
            Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default())),
            &crate::transport::ConnectionId::from_ref(id),
        )
        .expect("live server connection must be creatable");
        connection.queue_wire_datagram_for_test(&[0x41; 100], valid);
        live_state.clients.insert(addr, connection);
    }
    (live_state, server_socket, failing_addr, healthy_peer)
}

async fn assert_only_the_failing_client_closed(
    live_state: &LiveServerState,
    metrics: &Metrics,
    failing_addr: SocketAddr,
    healthy_peer: &UdpSocket,
) {
    let mut received = [0u8; 2048];
    let length = tokio::time::timeout(Duration::from_secs(5), healthy_peer.recv(&mut received))
        .await
        .expect("the healthy client must still be served")
        .unwrap();
    assert_eq!(&received[..length], &[0x41; 100]);
    assert_eq!(metrics.connection_failures.load(Ordering::Relaxed), 1);
    assert!(live_state
        .clients
        .get(&failing_addr)
        .is_none_or(|connection| connection.conn.is_closed()));
    assert!(!live_state.clients[&healthy_peer.local_addr().unwrap()].conn.is_closed());
}

#[tokio::test]
async fn a_failing_client_does_not_end_the_housekeeping_flush() {
    let (mut live_state, socket, failing_addr, healthy_peer) =
        live_state_with_one_failing_client().await;
    let accept_loop = AcceptLoop::new(AcceptConfig::default());
    let metrics = Metrics::new();
    let mut out = [0u8; 1460];
    for _ in 0..2 {
        live_state
            .run_housekeeping_tick(&socket, &mut out, &metrics, &accept_loop)
            .await
            .expect("one client's error must not become a server fault");
    }
    assert_only_the_failing_client_closed(&live_state, &metrics, failing_addr, &healthy_peer).await;
    assert!(!live_state.clients.contains_key(&failing_addr), "the failed session is removed");
}

#[tokio::test]
async fn a_receive_burst_is_answered_once_per_client() {
    use crate::implementations::server::live_state::{note_received, ReceivedClients};
    let (mut live_state, socket, failing_addr, healthy_peer) =
        live_state_with_one_failing_client().await;
    let healthy_addr = healthy_peer.local_addr().unwrap();
    let metrics = Metrics::new();
    let mut received = ReceivedClients::new();
    for addr in [failing_addr, healthy_addr, healthy_addr, failing_addr, healthy_addr] {
        note_received(&mut received, addr);
    }
    assert_eq!(received[..], [(failing_addr, 2), (healthy_addr, 3)]);
    // A client that left during the burst is no fault.
    note_received(&mut received, "127.0.0.1:9".parse().unwrap());

    live_state
        .flush_received_clients(&mut received, &socket, &mut [0u8; 1460], &metrics)
        .await
        .expect("one client's error must not become a server fault");
    assert!(received.is_empty(), "nobody is served twice");
    assert_only_the_failing_client_closed(&live_state, &metrics, failing_addr, &healthy_peer).await;
}

#[tokio::test]
async fn a_failing_client_does_not_end_the_downlink_flush() {
    let (mut live_state, socket, failing_addr, healthy_peer) =
        live_state_with_one_failing_client().await;
    let metrics = Metrics::new();
    let targets = [failing_addr, healthy_peer.local_addr().unwrap()];
    // Tokio reports a fresh socket as busy until its readiness was polled once.
    socket.writable().await.unwrap();
    crate::implementations::server::tun_path::flush_tun_downlink_queue(
        &mut live_state,
        &targets,
        &mut [0u8; 1460],
        &socket,
        &metrics,
    )
    .expect("one client's error must not become a server fault");
    assert_only_the_failing_client_closed(&live_state, &metrics, failing_addr, &healthy_peer).await;
}

#[cfg(feature = "rate_limiter")]
#[test]
fn test_live_server_domain_remove_remote_clears_packet_rate_limit_ip_state() {
    let remote_addr = "127.0.0.1:54323".parse().unwrap();
    let domain = LiveServerDomain::try_new(&ServerConfig::default())
        .unwrap_or_else(|error| panic!("live server domain construction failed: {error}"));
    let _ = domain.accept(remote_addr).unwrap();
    *domain.shared.packet_rate_limiter.lock() = PacketRateLimiterDomain {
        limiter: RateLimiter::new(crate::implementations::server::limits::RateLimitConfig {
            max_pps: 1,
            max_bps: 0,
            refill_interval: Duration::from_secs(60),
            burst_size: 1,
        }),
        last_prune: Instant::now(),
        last_sample: Instant::now(),
    };

    let packet = [0u8; 64];
    assert!(admission_allowed(&domain, remote_addr, &packet));
    assert!(!admission_allowed(&domain, remote_addr, &packet));

    domain.remove_remote(remote_addr);

    assert!(admission_allowed(&domain, remote_addr, &packet));
}

/// One authenticated client on an unsharded server or on shard 1 of 2, driven
/// by a manual clock.
struct TimedSession {
    source: Arc<crate::time_source::test_support::ManualTimeSource>,
    state: LiveServerState,
    remote: SocketAddr,
    session_id: SessionId,
    socket: UdpSocket,
    accept_loop: AcceptLoop,
    metrics: Metrics,
}

/// Wall-clock start of the timed session tests.
const SESSION_TEST_EPOCH: u64 = 1_800_000_000;

impl TimedSession {
    async fn start(sharded: bool, idle_timeout_ms: u64, expires_at: Option<u64>) -> Self {
        let wall_clock =
            std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(SESSION_TEST_EPOCH);
        Self::start_at(wall_clock, sharded, idle_timeout_ms, expires_at).await
    }

    async fn start_at(
        wall_clock: std::time::SystemTime,
        sharded: bool,
        idle_timeout_ms: u64,
        expires_at: Option<u64>,
    ) -> Self {
        use crate::implementations::server::sharding::{shard_channels, ShardRouter};

        let source =
            crate::time_source::test_support::ManualTimeSource::new(Instant::now(), wall_clock);
        let clock = crate::time_source::ProtocolClock::from_source(source.clone());
        let mut state = LiveServerState::try_new_with_clock(ServerConfig::default(), clock.clone())
            .unwrap_or_else(|error| panic!("live server state construction failed: {error}"));
        let router = sharded.then(|| ShardRouter::new(shard_channels(2, 4).0));
        if let Some(router) = &router {
            state = state.shard_clone(1, Arc::clone(router));
        }
        let remote: SocketAddr = "127.0.0.1:54324".parse().unwrap();
        let (session_id, _, _) = state.domain.accept(remote).expect("session accepted");
        let mut transport =
            crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION).unwrap();
        transport.set_max_idle_timeout(idle_timeout_ms);
        let connection = create_live_server_connection_with_runtime_and_clock(
            "127.0.0.1:4433".parse().unwrap(),
            remote,
            &mut transport,
            StealthConfig::default(),
            FecConfig::default(),
            Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default())),
            &crate::transport::ConnectionId::from_ref(b"timed-session"),
            None,
            clock,
        )
        .expect("live server connection must be creatable");
        let conn_id = *connection.conn.source_id();
        if let Some(router) = &router {
            router.register(remote, conn_id, 1, OsFingerprintProfile::default());
        }
        state.clients.insert(remote, connection);
        state.qkey_auth.insert(
            conn_id,
            QKeyAuthState {
                key_id: "timed-key".to_string(),
                expected_token_sha256: "deadbeef".to_string(),
                bandwidth_policy: None,
                traffic_analysis_policy: None,
                expires_at,
                authed: true,
                post_handshake_started_at: None,
                auth_attempt: None,
            },
        );
        state.qkey_tracker.associate(session_id.as_u64(), "timed-key");
        Self {
            source,
            state,
            remote,
            session_id,
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            accept_loop: AcceptLoop::new(AcceptConfig::default()),
            metrics: Metrics::new(),
        }
    }

    async fn tick_after(&mut self, elapsed: Duration) {
        self.source.advance(elapsed);
        let mut out = [0; 1460];
        self.state
            .run_housekeeping_tick(&self.socket, &mut out, &self.metrics, &self.accept_loop)
            .await
            .expect("housekeeping");
    }

    fn assert_alive(&self) {
        assert_eq!(self.state.domain.session_id_by_remote(self.remote), Some(self.session_id));
        assert!(!self.state.clients[&self.remote].conn.is_closed());
        assert_eq!(self.state.qkey_tracker.connections_for_key("timed-key").len(), 1);
    }

    fn assert_released(&self) {
        assert!(self.state.clients.is_empty() && self.state.qkey_auth.is_empty());
        assert_eq!(self.state.domain.active_session_count(), 0);
        let shared = &self.state.domain.shared;
        assert_eq!(shared.ip_pool.lock().allocated_count(), 0);
        assert_eq!(shared.ipv6_pool.as_ref().expect("dual stack").lock().allocated_count(), 0);
        assert_eq!(shared.connection_limiter.lock().count(self.remote.ip()), 0);
        assert!(self.state.qkey_tracker.connections_for_key("timed-key").is_empty());
        assert_eq!(self.metrics.clients_active.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn a_session_never_ends_only_because_it_is_old() {
    for sharded in [false, true] {
        // Zero disables the idle timeout, which leaves age as the only reason.
        let mut session = TimedSession::start(sharded, 0, None).await;
        for _ in 0..24 {
            session.tick_after(Duration::from_secs(3600)).await;
        }
        session.assert_alive();
    }
}

#[tokio::test]
async fn a_silent_peer_releases_everything_after_the_idle_timeout() {
    for sharded in [false, true] {
        let mut session = TimedSession::start(sharded, 30_000, None).await;
        session.tick_after(Duration::from_secs(29)).await;
        session.assert_alive();
        session.tick_after(Duration::from_secs(2)).await;
        session.assert_released();
    }
}

#[tokio::test]
async fn an_expired_qkey_ends_its_running_session_within_one_housekeeping_tick() {
    for sharded in [false, true] {
        let mut session = TimedSession::start(sharded, 0, Some(SESSION_TEST_EPOCH + 7_200)).await;
        session.tick_after(Duration::from_secs(7_199)).await;
        session.assert_alive();
        session.tick_after(Duration::from_secs(1)).await;
        session.assert_released();
    }
}

#[tokio::test]
async fn an_unusable_wall_clock_never_ends_a_running_session() {
    let before_epoch = std::time::SystemTime::UNIX_EPOCH - Duration::from_secs(86_400);
    let mut session = TimedSession::start_at(before_epoch, false, 0, Some(1)).await;
    session.tick_after(Duration::from_secs(60)).await;
    session.assert_alive();
}

#[tokio::test]
async fn test_standalone_runtime_shutdown_trips_registered_service_signals() {
    let server_config =
        ServerConfig { listen: "127.0.0.1:0".parse().unwrap(), ..ServerConfig::default() };
    let blocked_ips = Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new()));
    let qkey_registry = Arc::new(std::sync::Mutex::new(QKeyRegistry::new_in_memory(16, None)));
    let mut runtime = ServerRuntime::new_standalone_default(
        EngineConfig::default(),
        server_config,
        None,
        crate::optimize::OptimizeConfig::default(),
        blocked_ips,
        qkey_registry,
        StandaloneAdminWebBootstrap::default(),
    )
    .unwrap();
    let admin = Arc::new(ServiceShutdown::default());
    let admin_web = Arc::new(ServiceShutdown::default());
    let metrics = Arc::new(ServiceShutdown::default());

    runtime.register_admin_shutdown(admin.clone());
    runtime.register_admin_web_shutdown(admin_web.clone());
    runtime.register_metrics_shutdown(metrics.clone());
    runtime.shutdown_live(b"test_shutdown");

    assert!(admin.is_requested());
    assert!(admin_web.is_requested());
    assert!(metrics.is_requested());
}

/// Direct `stop()` must signal every auxiliary service, not only the drain paths.
///
/// The async drain and live-shutdown paths already called `shutdown_all()`, but direct stop
/// did not, so admin, web, and metrics listeners could stay alive holding their ports and
/// serving stale state while the runtime published Stopped.
#[tokio::test]
async fn direct_stop_signals_every_registered_service_and_is_idempotent() {
    let server_config =
        ServerConfig { listen: "127.0.0.1:0".parse().unwrap(), ..ServerConfig::default() };
    let blocked_ips = Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new()));
    let qkey_registry = Arc::new(std::sync::Mutex::new(QKeyRegistry::new_in_memory(16, None)));
    let mut runtime = ServerRuntime::new_standalone_default(
        EngineConfig::default(),
        server_config,
        None,
        crate::optimize::OptimizeConfig::default(),
        blocked_ips,
        qkey_registry,
        StandaloneAdminWebBootstrap::default(),
    )
    .unwrap();

    let admin = Arc::new(ServiceShutdown::default());
    let admin_web = Arc::new(ServiceShutdown::default());
    let metrics = Arc::new(ServiceShutdown::default());
    runtime.register_admin_shutdown(admin.clone());
    runtime.register_admin_web_shutdown(admin_web.clone());
    runtime.register_metrics_shutdown(metrics.clone());

    runtime.stop().expect("direct stop");

    assert!(admin.is_requested(), "direct stop must signal the admin service");
    assert!(admin_web.is_requested(), "direct stop must signal the web service");
    assert!(metrics.is_requested(), "direct stop must signal the metrics service");

    // A service registered after the first stop must still be signalled by a repeated stop,
    // and the repeat itself must stay successful.
    let late = Arc::new(ServiceShutdown::default());
    runtime.register_admin_shutdown(late.clone());
    runtime.stop().expect("repeated stop stays successful");
    assert!(late.is_requested(), "a repeated stop must not skip signalling");
}

#[tokio::test]
async fn test_standalone_runtime_drain_rejects_new_clients_and_reports_lifecycle() {
    let engine_config = EngineConfig {
        engine: qf_engine_types::EngineSection {
            shutdown_timeout_ms: 250,
            ..qf_engine_types::EngineSection::default()
        },
        ..EngineConfig::default()
    };
    let server_config =
        ServerConfig { listen: "127.0.0.1:0".parse().unwrap(), ..ServerConfig::default() };
    let blocked_ips = Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new()));
    let qkey_registry = Arc::new(std::sync::Mutex::new(QKeyRegistry::new_in_memory(16, None)));
    let mut runtime = ServerRuntime::new_standalone_default(
        engine_config,
        server_config,
        None,
        crate::optimize::OptimizeConfig::default(),
        blocked_ips,
        qkey_registry,
        StandaloneAdminWebBootstrap::default(),
    )
    .unwrap();

    runtime.start().unwrap();
    assert!(runtime.initiate_drain(b"test_drain"));
    assert!(!runtime.initiate_drain(b"duplicate_drain"));
    assert_eq!(runtime.state(), ServerState::Draining);
    assert_eq!(runtime.graceful_shutdown.lifecycle(), ShutdownLifecycle::Draining);
    assert_eq!(runtime.graceful_shutdown.grace(), Duration::from_millis(250));
    assert!(runtime.live().accept_loop.is_shutdown());
    assert_eq!(
        runtime.live().accept_loop.should_accept(
            "127.0.0.1:54321".parse().unwrap(),
            0,
            runtime.live().accept_max_clients,
        ),
        AcceptDecision::Reject(RejectReason::Shutdown)
    );
    let status = serde_json::to_value(runtime.graceful_shutdown.status(3)).unwrap();
    assert_eq!(status["state"], "draining");
    assert_eq!(status["active_connections"], 3);
    assert_eq!(status["grace_period_ms"], 250);

    runtime.stop().unwrap();
    assert_eq!(runtime.graceful_shutdown.lifecycle(), ShutdownLifecycle::Stopped);
}

/// Pool size of a configuration file without `[optimization]`. The pool is fixed at
/// start, so a reload test must begin with the size its file selects.
fn automatic_pool_size() -> OptimizeConfig {
    EngineConfig::default().optimization.to_runtime_config().expect("automatic pool size")
}

#[tokio::test]
async fn test_runtime_reload_updates_shutdown_grace_without_stopping_server() {
    static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let config_path = std::env::temp_dir().join(format!(
        "quicfuscate-reload-grace-{}-{}.toml",
        std::process::id(),
        TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut config_file =
        std::fs::OpenOptions::new().write(true).create_new(true).open(&config_path).unwrap();
    config_file
        .write_all(
            b"[engine]\nshutdown_timeout_ms = 175\n[connection]\npublic_address = \"vpn.example.com\"\n",
        )
        .unwrap();
    drop(config_file);

    let server_config =
        ServerConfig { listen: "127.0.0.1:0".parse().unwrap(), ..ServerConfig::default() };
    let blocked_ips = Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new()));
    let qkey_registry = Arc::new(std::sync::Mutex::new(QKeyRegistry::new_in_memory(16, None)));
    let mut runtime = ServerRuntime::new_standalone_default(
        EngineConfig::default(),
        server_config,
        None,
        automatic_pool_size(),
        blocked_ips,
        qkey_registry,
        StandaloneAdminWebBootstrap::default(),
    )
    .unwrap();
    let transport =
        crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION).unwrap();
    let mut runtime_config = PreparedStandaloneRuntimeConfig::new(
        Some(config_path.clone()),
        transport,
        FecConfig::default(),
        automatic_pool_size(),
        StealthConfig::default(),
        qf_engine_types::StealthSettings::for_mode(qf_engine_types::StealthMode::Stealth),
        qf_engine_types::StealthFlags::default(),
        None,
        false,
    );
    runtime.sync_standalone_runtime_metadata(&runtime_config.standalone_runtime_metadata);
    runtime.start().unwrap();

    runtime.reload_standalone_runtime(&mut runtime_config, "test");

    assert_eq!(runtime.state(), ServerState::Running);
    assert_eq!(runtime.graceful_shutdown.grace(), Duration::from_millis(175));
    assert_eq!(*runtime.public_address.read(), "vpn.example.com");
    assert_eq!(runtime_config.runtime_policy_generation.current(), 2);
    runtime.stop().unwrap();
    std::fs::remove_file(config_path).unwrap();
}

#[tokio::test]
async fn test_runtime_reload_rejects_startup_owned_memory_settings() {
    static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let config_path = std::env::temp_dir().join(format!(
        "quicfuscate-reload-memory-lock-{}-{}.toml",
        std::process::id(),
        TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut config_file =
        std::fs::OpenOptions::new().write(true).create_new(true).open(&config_path).unwrap();
    config_file.write_all(b"[security]\nlock_memory = false\nlock_blocks = false\n").unwrap();
    drop(config_file);

    let server_config =
        ServerConfig { listen: "127.0.0.1:0".parse().unwrap(), ..ServerConfig::default() };
    let blocked_ips = Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new()));
    let qkey_registry = Arc::new(std::sync::Mutex::new(QKeyRegistry::new_in_memory(16, None)));
    let mut runtime = ServerRuntime::new_standalone_default(
        EngineConfig::default(),
        server_config,
        None,
        automatic_pool_size(),
        blocked_ips,
        qkey_registry,
        StandaloneAdminWebBootstrap::default(),
    )
    .unwrap();
    let transport =
        crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION).unwrap();
    let mut runtime_config = PreparedStandaloneRuntimeConfig::new(
        Some(config_path.clone()),
        transport,
        FecConfig::default(),
        automatic_pool_size(),
        StealthConfig::default(),
        qf_engine_types::StealthSettings::for_mode(qf_engine_types::StealthMode::Stealth),
        qf_engine_types::StealthFlags::default(),
        None,
        false,
    );
    runtime.sync_standalone_runtime_metadata(&runtime_config.standalone_runtime_metadata);
    runtime.start().unwrap();

    runtime.reload_standalone_runtime(&mut runtime_config, "test");

    assert_eq!(runtime.state(), ServerState::Running);
    assert!(runtime.engine_config.security.lock_memory);
    assert!(runtime.engine_config.security.lock_blocks);
    assert_eq!(runtime.graceful_shutdown.grace(), Duration::from_secs(5));
    runtime.stop().unwrap();
    std::fs::remove_file(config_path).unwrap();
}
